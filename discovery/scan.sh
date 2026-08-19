#!/usr/bin/env bash
# Host discovery + light service scan over SCAN_TARGET, output as nmap XML
# for import_to_netbox.py to parse.
#
# Two phases in one nmap invocation:
#   1. Host discovery (ICMP if nmap has cap_net_raw, TCP SYN/ACK probes on
#      common ports otherwise) to find live hosts.
#   2. -sV --top-ports 100 service scan, but ONLY against hosts found live
#      in phase 1 (nmap's default behavior when host discovery isn't
#      disabled with -Pn) — keeps the scan fast and low-noise.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

set -a
source .env
set +a

mkdir -p output
OUT="output/scan-$(date +%Y%m%d-%H%M%S).xml"

echo "Scanning ${SCAN_TARGET} ..."
nmap -sV --top-ports 100 \
  -PE -PS22,80,443,3389,8080,8443 -PA80,443 \
  -T4 \
  -oX "$OUT" \
  "${SCAN_TARGET}"

# Stable filename import_to_netbox.py reads by default, in addition to the
# timestamped copy above.
cp "$OUT" output/latest.xml
echo "Wrote $OUT (and output/latest.xml)"
