#!/usr/bin/env bash
#
# Copy this host's NetBox overlay (netbox-local/) into the netbox/ submodule.
#
# The submodule is upstream netbox-docker, unmodified in git terms; the local
# port mapping and credentials live in netbox-local/ so they survive a fresh
# clone without putting secrets in this repo. See netbox-local/README.md.
#
# Safe to re-run: never overwrites an env file that already exists, so it
# cannot clobber working credentials. Delete the target first if you really
# want to reset it to the template.
#
# Usage: ./scripts/netbox-apply-local.sh
#
set -euo pipefail
cd "$(dirname "$0")/.."

say()  { printf '\n\033[1m==> %s\033[0m\n' "$*"; }
ok()   { printf '    \033[32mok\033[0m   %s\n' "$*"; }
skip() { printf '    \033[33mskip\033[0m %s\n' "$*"; }
fail() { printf '    \033[31mFAIL\033[0m %s\n' "$*" >&2; }

say "Checking the submodule is checked out"
if [[ ! -f netbox/docker-compose.yml ]]; then
  fail "netbox/ is empty — run: git submodule update --init"
  exit 1
fi
ok "netbox/ present"

say "Applying overlay"
cp netbox-local/docker-compose.override.yml netbox/docker-compose.override.yml
ok "docker-compose.override.yml (web UI on :8000)"

# A file counts as already configured only if it has no CHANGEME left AND
# differs from upstream's committed version. "Exists" is not enough: the
# submodule checkout ships upstream's own demo env files, which have no
# CHANGEME in them and would otherwise read as configured.
configured() {
  local f=$1
  [[ -e "netbox/env/$f" ]] || return 1
  grep -q '=CHANGEME' "netbox/env/$f" && return 1
  git -C netbox diff --quiet -- "env/$f" 2>/dev/null && return 1
  return 0
}

needs_edit=0
for f in netbox.env postgres.env redis.env redis-cache.env; do
  if configured "$f"; then
    skip "env/$f already customised — left alone"
    continue
  fi
  cp "netbox-local/env/$f.example" "netbox/env/$f"
  ok "env/$f written from template"
  needs_edit=1
done

if (( needs_edit )); then
  say "ACTION REQUIRED"
  echo "    Fill in every CHANGEME in netbox/env/*.env before starting NetBox."
  echo "    Passwords that must match across files: see netbox-local/README.md"
  echo
  grep -rn 'CHANGEME' netbox/env/ || true
  exit 1
fi

say "Overlay applied — netbox/env/ already carries real values"
echo "    Start it with: cd netbox && docker compose up -d"
