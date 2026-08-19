#!/usr/bin/env bash
#
# Point Telegraf at vmagent instead of writing to VictoriaMetrics directly.
#
# Runs the full checked cutover as one command: verifies vmagent is healthy
# and actually forwarding, backs up /etc/telegraf, deploys the new output
# config, restarts Telegraf, then confirms metrics are still landing. If the
# post-cutover check fails, it rolls itself back automatically.
#
# Safe to re-run. Refuses to proceed if any precondition is not met.
#
# Usage:   ./scripts/cutover-vmagent.sh
#          ./scripts/cutover-vmagent.sh --rollback
#
set -euo pipefail

VM_URL="http://127.0.0.1:8428"
VMAGENT_URL="http://127.0.0.1:8429"
SRC_CONF="telegraf/telegraf.d/victoriametrics.conf"
DST_CONF="/etc/telegraf/telegraf.d/victoriametrics.conf"
# Seconds since the last sample, above which we consider the write path broken.
FRESHNESS_LIMIT=45

cd "$(dirname "$0")/.."

say()  { printf '\n\033[1m==> %s\033[0m\n' "$*"; }
ok()   { printf '    \033[32mok\033[0m   %s\n' "$*"; }
fail() { printf '    \033[31mFAIL\033[0m %s\n' "$*" >&2; }

# Seconds since the newest system_uptime sample, or "none" if no data at all.
freshness() {
  curl -sS -m 10 "${VM_URL}/api/v1/query?query=time()-timestamp(system_uptime)" \
    | python3 -c '
import sys, json
r = json.load(sys.stdin).get("data", {}).get("result", [])
print("%.1f" % float(r[0]["value"][1]) if r else "none")
'
}

restart_telegraf() {
  sudo systemctl restart telegraf
  # Telegraf flushes on its own interval; give it a full cycle plus margin.
  sleep 25
}

# ---------------------------------------------------------------- rollback --
if [[ "${1:-}" == "--rollback" ]]; then
  say "Rolling back: pointing Telegraf at VictoriaMetrics directly"
  sudo sed -i 's|127\.0\.0\.1:8429|127.0.0.1:8428|' "$DST_CONF"
  grep -q '127\.0\.0\.1:8428' "$DST_CONF" || { fail "sed did not apply"; exit 1; }
  ok "deployed config now targets 8428"
  restart_telegraf
  f=$(freshness)
  [[ "$f" != "none" ]] && (( $(echo "$f < $FRESHNESS_LIMIT" | bc -l) )) \
    && { ok "metrics flowing again (${f}s old)"; exit 0; } \
    || { fail "metrics NOT flowing after rollback (${f}) — investigate now"; exit 1; }
fi

# ----------------------------------------------------------- preconditions --
say "Checking preconditions"

[[ -f "$SRC_CONF" ]] || { fail "$SRC_CONF not found — run from the repo"; exit 1; }
ok "source config present"

grep -q '127\.0\.0\.1:8429' "$SRC_CONF" \
  || { fail "$SRC_CONF does not target 8429 — nothing to cut over to"; exit 1; }
ok "source config targets vmagent on 8429"

[[ "$(curl -sS -m 5 "${VMAGENT_URL}/health" || true)" == "OK" ]] \
  || { fail "vmagent not healthy on 8429 — run 'docker compose up -d'"; exit 1; }
ok "vmagent healthy"

[[ "$(curl -sS -m 5 "${VM_URL}/health" || true)" == "OK" ]] \
  || { fail "VictoriaMetrics not healthy on 8428"; exit 1; }
ok "VictoriaMetrics healthy"

# ------------------------------------------------------- prove the vm leg ---
say "Proving the vmagent -> VictoriaMetrics leg"

# Fixed metric name, not a timestamped one: re-running this script should
# reuse one series rather than leaving a new orphan behind every time. To
# avoid a stale sample from an earlier run reading as success, we check how
# old the sample is rather than merely that it exists.
curl -sS -m 10 -XPOST "${VMAGENT_URL}/write" \
  --data-binary "vmagent_cutover_probe,host=$(hostname -s) value=1" >/dev/null

# The write path is asynchronous — vmagent batches, flushes on its own
# interval, and VictoriaMetrics then has to make the sample queryable. A
# single check a few seconds later is a race, so poll instead of guessing a
# sleep long enough to always work.
#
# NOTE the _value suffix: line protocol stores measurement_field, so what
# lands is vmagent_cutover_probe_value, never the bare measurement name.
# Querying the bare name returns empty even on a perfectly successful write.
probe_age=none
for _ in $(seq 1 10); do
  sleep 3
  probe_age=$(curl -sS -m 10 \
    "${VM_URL}/api/v1/query?query=time()-timestamp(vmagent_cutover_probe_value)" \
    | python3 -c '
import sys, json
r = json.load(sys.stdin).get("data", {}).get("result", [])
print("%.1f" % float(r[0]["value"][1]) if r else "none")
')
  # Fresh sample means *this* run's write landed, not a leftover from an
  # earlier run still inside the query lookbehind window.
  [[ "$probe_age" != "none" ]] && (( $(echo "$probe_age < 60" | bc -l) )) && break
  probe_age=none
done

[[ "$probe_age" != "none" ]] || {
  fail "probe did not reach VictoriaMetrics within 30s"
  fail "check: docker compose logs vmagent"
  fail "check: curl -sS ${VMAGENT_URL}/metrics | grep -E 'influx|2XX|5XX'"
  exit 1
}
ok "probe written via vmagent and read back from VictoriaMetrics (${probe_age}s)"

# --------------------------------------------------------------- cutover ----
if grep -q '127\.0\.0\.1:8429' "$DST_CONF" 2>/dev/null; then
  say "Already cut over — deployed config targets 8429; nothing to do"
  ok "freshness $(freshness)s"
  exit 0
fi

say "Cutting Telegraf over (sudo required)"

backup="/etc/telegraf.bak-$(date +%Y%m%d-%H%M%S)"
sudo cp -r /etc/telegraf "$backup"
ok "backed up /etc/telegraf -> $backup"

sudo cp "$SRC_CONF" "$DST_CONF"
ok "deployed new output config"

restart_telegraf
ok "telegraf restarted"

# ---------------------------------------------------------------- verify ----
say "Verifying metrics still land"

f=$(freshness)
if [[ "$f" != "none" ]] && (( $(echo "$f < $FRESHNESS_LIMIT" | bc -l) )); then
  ok "metrics flowing through vmagent (${f}s old)"
  say "Cutover complete"
  echo "    Telegraf -> vmagent(8429) -> VictoriaMetrics(8428)"
  echo "    Rollback any time with: $0 --rollback"
  exit 0
fi

fail "metrics stale or absent after cutover (${f}) — rolling back automatically"
sudo cp "$backup/telegraf.d/victoriametrics.conf" "$DST_CONF"
restart_telegraf
f=$(freshness)
fail "rolled back; freshness now ${f}s. Investigate before retrying."
exit 1
