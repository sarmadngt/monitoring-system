#!/usr/bin/env bash
#
# Deploy the generated SNMP polling config to the running Telegraf.
#
# Runs the whole cutover as one command: regenerates from the registry so
# what ships matches telegraf/snmp/, installs the SNMPv3 credentials into
# /etc/default/telegraf, backs up /etc/telegraf, deploys, validates the
# config before touching the service, restarts, then confirms SNMP metrics
# are actually landing in VictoriaMetrics. Rolls itself back if they aren't.
#
# Safe to re-run. Refuses to proceed if any precondition is not met.
#
# Credentials are read from pipeline/probe/.env — the same file the probe
# uses — and written to /etc/default/telegraf (root:root, 0600). They are
# never echoed, never passed on a command line, and never written into any
# file under telegraf/telegraf.d/.
#
# Usage:   sudo ./scripts/deploy-snmp-telegraf.sh
#          sudo ./scripts/deploy-snmp-telegraf.sh --rollback
#
set -euo pipefail

VM_URL="http://127.0.0.1:8428"
ENV_SRC="pipeline/probe/.env"
ENV_DST="/etc/default/telegraf"
CONF_DIR="/etc/telegraf/telegraf.d"
BACKUP_GLOB="/etc/telegraf.bak-snmp-*"

die() { echo "ERROR: $*" >&2; exit 1; }
note() { echo "  $*"; }

[[ $EUID -eq 0 ]] || die "must run as root (sudo $0)"

# Resolve the repo root from this script's location, so it works from anywhere.
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO"

# The invoking user, not root — gen_telegraf.py reads a 0600 .env owned by them.
RUN_AS="${SUDO_USER:-}"

rollback() {
  local backup
  backup="$(ls -1d $BACKUP_GLOB 2>/dev/null | tail -1 || true)"
  [[ -n "$backup" ]] || die "no backup found matching $BACKUP_GLOB"
  echo "Rolling back from $backup"
  # Clear both generated naming conventions before restoring — a fleet
  # config file left behind here would linger alongside the restored
  # profile-path files, polling that device twice.
  rm -f "$CONF_DIR"/snmp_*.conf
  find "$CONF_DIR" -maxdepth 1 -regextype posix-extended -regex '.*_[0-9a-f]{10}\.conf' -delete
  cp -a "$backup"/telegraf.d/. "$CONF_DIR"/
  systemctl restart telegraf
  echo "Rolled back. Telegraf restarted with the previous config."
  exit 0
}

[[ "${1:-}" == "--rollback" ]] && rollback

echo "==> 1/7  Preconditions"
command -v telegraf >/dev/null || die "telegraf is not installed"
systemctl is-enabled telegraf >/dev/null 2>&1 || die "telegraf unit is not enabled"
[[ -f "$ENV_SRC" ]] || die "$ENV_SRC not found — the SNMPv3 credentials live there"
curl -sf -o /dev/null "$VM_URL/health" || die "VictoriaMetrics not healthy at $VM_URL"
# Telegraf's unit must actually read the env file, or ${SNMP_V3_*} stays unset
# and (on 1.38+, which is strict) the service refuses to start.
systemctl cat telegraf | grep -q "EnvironmentFile=.*$ENV_DST" \
  || die "telegraf.service has no EnvironmentFile for $ENV_DST"
note "telegraf present, VictoriaMetrics healthy, EnvironmentFile wired"

echo "==> 2/7  Regenerating config from telegraf/snmp/ (profile path, if in use)"
# The profile-driven path (telegraf/snmp/devices.json + profiles/*.json) is
# optional — the MIB-driven fleet path (pipeline/mib/gen_fleet_config.py,
# driven from the web UI's Telegraf config step) writes straight into
# telegraf/telegraf.d/ and never touches devices.json or profiles/ at all.
# Regenerating here is only meaningful if that profile registry has actual
# entries in it — checking mere file EXISTENCE is not enough: services.py's
# sync_devices_registry() writes an empty `[]` any time the webui backend's
# device-delete endpoint runs, regardless of which config path is in use, so
# an empty file is normal steady-state after deleting a device, not a signal
# the profile path is active. Treating it as "in use" made this die on a
# profiles/ directory that was deliberately removed when this installation
# switched fully to the MIB-driven path.
DEVICES_JSON=telegraf/snmp/devices.json
profile_path_active=false
if [[ -f "$DEVICES_JSON" ]] && grep -q '"ip"' "$DEVICES_JSON" 2>/dev/null; then
  profile_path_active=true
fi

if [[ -n "$RUN_AS" && "$profile_path_active" == true ]]; then
  runuser -u "$RUN_AS" -- pipeline/probe/gen_telegraf.py >/dev/null \
    || die "gen_telegraf.py failed — fix devices.json or the profiles first"
  runuser -u "$RUN_AS" -- pipeline/probe/gen_telegraf.py --check >/dev/null \
    || die "generated config is still out of date after regenerating"
  note "regenerated profile-path config as $RUN_AS and confirmed up to date"
elif [[ -z "$RUN_AS" ]]; then
  note "SUDO_USER unset — skipping regeneration, deploying the files as they stand"
else
  note "$DEVICES_JSON has no devices — profile path not in use, deploying the MIB-driven config as it stands"
fi
shopt -s nullglob
# Matches both naming conventions: snmp_<profile>.conf (gen_telegraf.py, the
# profile path) and <family>_<10-hex-signature>.conf (gen_fleet_config.py,
# the MIB-driven path the web UI's Telegraf config step uses).
GENERATED=(telegraf/telegraf.d/snmp_*.conf)
for f in telegraf/telegraf.d/*.conf; do
  [[ "$f" =~ _[0-9a-f]{10}\.conf$ ]] && GENERATED+=("$f")
done
(( ${#GENERATED[@]} )) || die "no generated SNMP config in telegraf/telegraf.d/ to deploy"
note "${#GENERATED[@]} file(s) to deploy: ${GENERATED[*]##*/}"

echo "==> 3/7  Installing SNMPv3 credentials into $ENV_DST"
# Take only the SNMP_V3_* keys. Anything else in .env (INVENTORY_FILE has
# spaces in its value, for one) would be invalid in a systemd EnvironmentFile.
UMASK_OLD="$(umask)"; umask 077
TMP_ENV="$(mktemp)"
{
  echo "# SNMPv3 credentials for Telegraf's snmp_*.conf inputs."
  echo "# Installed by scripts/deploy-snmp-telegraf.sh from $ENV_SRC."
  echo "# Source of truth is $ENV_SRC — edit there and re-run the script."
  grep -E '^\s*SNMP_V3_[A-Z_]+\s*=' "$ENV_SRC" | sed 's/^\s*//; s/\s*=\s*/=/'
} > "$TMP_ENV"
umask "$UMASK_OLD"
for key in SNMP_V3_USER SNMP_V3_AUTH_PROTO SNMP_V3_AUTH_PASS SNMP_V3_PRIV_PROTO SNMP_V3_PRIV_PASS; do
  grep -q "^$key=" "$TMP_ENV" || { rm -f "$TMP_ENV"; die "$key missing from $ENV_SRC"; }
done
# Preserve any non-SNMP settings already in the destination (the packaged
# file may carry unrelated Telegraf env vars worth keeping).
if [[ -f "$ENV_DST" ]]; then
  grep -vE '^\s*(#.*)?$|^\s*SNMP_V3_' "$ENV_DST" >> "$TMP_ENV" || true
fi
install -o root -g root -m 600 "$TMP_ENV" "$ENV_DST"
rm -f "$TMP_ENV"
note "wrote $ENV_DST (root:root, 0600, $(grep -c '^SNMP_V3_' "$ENV_DST") credential vars)"

echo "==> 4/7  Backing up /etc/telegraf"
BACKUP="/etc/telegraf.bak-snmp-$(date +%Y%m%d-%H%M%S)"
cp -a /etc/telegraf "$BACKUP"
note "$BACKUP"

echo "==> 5/7  Deploying and validating before restart"
# Clear every generated SNMP file this deploy is NOT about to (re)write —
# either naming convention. Without this, a device moved from the profile
# path to the MIB/fleet path (or vice versa, or re-signed after a firmware
# change) leaves its OLD file behind in $CONF_DIR, and Telegraf polls it
# twice: this is exactly the bug caught in production the first time this
# script ran after telegraf/snmp/profiles/ was retired in favor of the
# fleet path. victoriametrics.conf and any non-generated file are untouched
# — only files matching our own two naming patterns are ever removed here.
declare -A WANT
for f in "${GENERATED[@]}"; do WANT["$(basename "$f")"]=1; done
shopt -s nullglob
for existing in "$CONF_DIR"/*.conf; do
  name="$(basename "$existing")"
  # snmp_ping.conf is ICMP reachability, not SNMP polling — a distinct
  # concern generated (or not) independently of which SNMP config path is
  # active; never pruned here regardless of whether this run produced it.
  [[ "$name" == "snmp_ping.conf" ]] && continue
  # Only ever remove OUR OWN generated naming conventions: snmp_<profile>.conf
  # (gen_telegraf.py, profile path) or <family>_<10-hex-sig>.conf
  # (gen_fleet_config.py, MIB/fleet path). Everything else (victoriametrics.conf,
  # anything hand-written) is left alone.
  if [[ "$name" == snmp_*.conf || "$name" =~ _[0-9a-f]{10}\.conf$ ]] && [[ -z "${WANT[$name]:-}" ]]; then
    rm -f "$existing"
    note "removed stale $name (no longer generated)"
  fi
done
cp "${GENERATED[@]}" "$CONF_DIR"/
for f in "${GENERATED[@]}"; do chmod 644 "$CONF_DIR/$(basename "$f")"; done
# Validate with the real environment loaded, so ${SNMP_V3_*} resolve exactly
# as they will under systemd. A bad config is caught here, with the old
# service still running, rather than by a restart that then fails.
if ! ( set -a; . "$ENV_DST"; set +a; telegraf config check \
        --config /etc/telegraf/telegraf.conf --config-directory "$CONF_DIR" \
      ) >/tmp/tg-validate.$$ 2>&1; then
  echo "--- validation output ---"; cat /tmp/tg-validate.$$; rm -f /tmp/tg-validate.$$
  rm -f "$CONF_DIR"/snmp_*.conf
  find "$CONF_DIR" -maxdepth 1 -regextype posix-extended -regex '.*_[0-9a-f]{10}\.conf' -delete
  die "config failed validation; generated SNMP config removed, service untouched"
fi
rm -f /tmp/tg-validate.$$
note "config validates with credentials resolved"

echo "==> 6/7  Restarting Telegraf"
systemctl restart telegraf
sleep 3
systemctl is-active --quiet telegraf || {
  journalctl -u telegraf -n 30 --no-pager
  die "telegraf did not come back up — run '$0 --rollback'"
}
note "active"

echo "==> 7/7  Confirming SNMP metrics reach VictoriaMetrics"
# One full poll interval (60s) plus the flush interval, with margin.
echo "  waiting 90s for the first poll cycle to land..."
sleep 90
FOUND=0
for metric in snmp_device_cpu_percent snmp_interface_ifHCInOctets ping_result_code; do
  count="$(curl -sf --get "$VM_URL/api/v1/query" --data-urlencode "query=count($metric)" \
    | python3 -c 'import sys,json; r=json.load(sys.stdin)["data"]["result"]; print(r[0]["value"][1] if r else 0)' 2>/dev/null || echo 0)"
  if [[ "$count" != "0" ]]; then
    note "$metric: $count series"
    FOUND=$((FOUND + 1))
  else
    note "$metric: NOT FOUND"
  fi
done

if (( FOUND == 0 )); then
  echo
  echo "No SNMP metrics arrived. Recent Telegraf log:"
  journalctl -u telegraf -n 30 --no-pager
  die "deployment did not produce data — run '$0 --rollback' to revert"
fi

echo
echo "Deployed. $FOUND/3 metric families confirmed in VictoriaMetrics."
echo "Backup: $BACKUP"
echo "Revert: sudo $0 --rollback"
