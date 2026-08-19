# discovery

Nmap-based device discovery for the `172.17.2.0/24` LAN, imported into
NetBox (`../netbox`) as structured DCIM Device + IPAM records.

## Prerequisites

- `nmap` installed (`sudo dnf install -y nmap`)
- Ideally, `nmap` has raw-socket capability so host discovery uses
  ICMP/ARP instead of falling back to TCP-probe-only discovery:
  ```bash
  sudo setcap cap_net_raw,cap_net_admin+eip /usr/bin/nmap
  ```
  Without this, `scan.sh` still works, but may miss hosts that don't
  respond on the specific TCP ports it probes for liveness (22, 80, 443,
  3389, 8080, 8443).
- NetBox running (`cd ../netbox && docker compose up -d`) and reachable at
  `NETBOX_URL` in `.env`.

## Usage

```bash
./scan.sh                              # writes output/latest.xml
venv/bin/python import_to_netbox.py    # imports output/latest.xml into NetBox
```

Re-running both is safe — devices are matched by IP address (device name),
so re-scans update existing NetBox records (open ports, hostname, last
scanned time) instead of creating duplicates.

## What gets created in NetBox

- **Site**: `NGT-monitor01 LAN` — one site representing this network.
- **Manufacturer**: `Unknown` / **Device Type**: `Generic Host` — nmap alone
  can't identify hardware vendor/model, so discovered hosts get a generic
  placeholder type. Refine manually in NetBox once a device is identified.
- **Device Role**: `Discovered Host` — distinguishes auto-discovered
  devices from manually-modeled ones.
- **Prefix**: `172.17.2.0/24`, assigned to the site.
- One **Device** per live host (named by IP address), each with:
  - a virtual interface (`scanned0`) carrying the discovered IP as
    `primary_ip4`
  - `comments` listing last-scan time, hostname (if resolved), MAC/vendor
    (if on the same L2 segment), and open ports from the `-sV` scan
- All created objects are tagged `nmap-discovered`.

## SNMP check

```bash
venv/bin/python snmp_check.py
```

Probes every NetBox device's `primary_ip4` with SNMPv2c (`snmpget`, community
strings from `SNMP_COMMUNITIES` in `.env`, tried in order). Requires
`net-snmp-utils` (`sudo dnf install -y net-snmp-utils`).

Writes results as NetBox custom fields on each Device: `snmp_reachable`,
`snmp_sys_descr`, `snmp_sys_name`, `snmp_sys_object_id`, `snmp_sys_uptime`,
`snmp_sys_contact`, `snmp_sys_location`, `snmp_checked_at`,
`snmp_communities_tried`. Confirmed-reachable devices are tagged
`snmp-enabled` (filter for them at `<NETBOX_URL>/dcim/devices/?tag=snmp-enabled`).
The community string that worked is intentionally **not** written to
NetBox — custom fields are visible to any NetBox viewer, credentials
shouldn't be. Re-running is safe and updates existing devices in place.

**On a wrong-community vs. no-agent result:** SNMPv1/v2c agents silently
drop requests with an unrecognized community string — there's no "auth
failed" response, so a non-response can't be distinguished from "no SNMP
agent at all" through probing alone. This script does not overclaim: on no
response, `snmp_reachable` is left **blank/null**, not set to `false` —
`snmp_communities_tried` records exactly which strings were attempted, so
the result stays honest and auditable rather than asserting a negative it
can't actually verify.

As of the last run (2026-08-12): 0/30 devices confirmed via community
`public` (verified this isn't a network-level false negative — UDP/53 to
the same hosts works fine). Add real community string(s) to
`SNMP_COMMUNITIES` in `.env` (comma-separated to try more than one, e.g.
whatever Zabbix at `172.17.2.51` is already configured with) and re-run to
get a fuller picture.

## Notes

- Scan scope is deliberately limited to `SCAN_TARGET` in `.env`
  (`172.17.2.0/24` — the subnet this host's `ens32` interface is on).
  Don't widen it without checking who else is on that range.
- `scan.sh` uses `-sV --top-ports 100`, a light service scan, not a full
  65535-port / OS-detection audit — see the runbook conversation for why
  this depth was chosen.
- `.env` holds a live NetBox API token — gitignored, don't commit it.
