#!/usr/bin/env bash
#
# Start the monitoring web UI.
#
# Binds to 127.0.0.1 by design: this UI can launch SNMP sweeps across your
# network and rewrite the Telegraf registry, so it is not something to expose
# without a deliberate decision and an authenticating proxy in front of it.
# Reach it over an SSH tunnel instead:
#   ssh -L 8088:127.0.0.1:8088 ngtdev@NGT-monitor01
#
# Usage:  ./run.sh            # serve the built UI on 127.0.0.1:8088
#         ./run.sh --dev      # same, plus Vite on :5173 with hot reload
#         ./run.sh --build    # rebuild the frontend first, then serve
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

[[ -d venv ]] || { echo "No venv. Run: python3 -m venv venv && venv/bin/pip install -r ../requirements.txt"; exit 1; }

if [[ "${1:-}" == "--build" || ! -d frontend/dist ]]; then
  echo "Building the frontend..."
  (cd frontend && npm install --no-fund --no-audit --silent && npm run build)
fi

if [[ "${1:-}" == "--dev" ]]; then
  (cd frontend && npm run dev) &
  trap 'kill 0' EXIT
fi

exec venv/bin/uvicorn app:app --app-dir backend --host 127.0.0.1 --port "${PORT:-8088}"
