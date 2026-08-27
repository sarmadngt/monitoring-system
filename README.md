# NGT Network Monitoring

SNMP monitoring for network hardware — discover devices, work out what each one
can actually report, generate the collector config for it, deploy, and query the
results.

The problem this solves: hand-writing a Telegraf SNMP config for 60+ devices
(1000+ within a year) does not scale, and every vendor names its OIDs
differently. So the config is **generated** from what each device actually
answers on the wire, matched against real vendor MIB files — not typed by hand
and not guessed from a model string.

```
Devices ──SNMP──> Telegraf ──> vmagent ──> VictoriaMetrics <── queries
   ▲                  ▲
   │                  │ generated config
   └── pipeline/ ─────┘  (probe → walk → MIB match → generate)
```

---

## Quick start

Assumes a fresh Linux host. ~15 minutes.

### 1. System packages

```bash
# RHEL / Rocky / Alma
sudo dnf install -y net-snmp-utils nmap python3 git

# Debian / Ubuntu
sudo apt install -y snmp nmap python3 python3-venv git
```

| Needed | Why | Check |
| --- | --- | --- |
| `net-snmp-utils` | `snmpget`/`snmpwalk`/`snmpbulkwalk` — every SNMP call shells out to these | `snmpget --version` |
| `nmap` | fast subnet sweeps (falls back to parallel `ping` if absent) | `nmap --version` |
| `python3` ≥ 3.9 | backend + pipeline | `python3 --version` |
| Docker + Compose | runs VictoriaMetrics and vmagent | `docker ps` |
| Telegraf ≥ 1.30 | the actual SNMP collector | `telegraf --version` |
| Node ≥ 16 | only to build the web UI | `node --version` |

### 2. Telegraf

Not in most default repos — add InfluxData's:

```bash
# RHEL family
cat <<'EOF' | sudo tee /etc/yum.repos.d/influxdata.repo
[influxdata]
name = InfluxData Repository - Stable
baseurl = https://repos.influxdata.com/stable/$basearch/main
enabled = 1
gpgcheck = 1
gpgkey = file:///etc/pki/rpm-gpg/influxdata-archive.key
EOF
sudo cp telegraf/influxdata-archive.key /etc/pki/rpm-gpg/
sudo dnf install -y telegraf

# Debian family
curl -s https://repos.influxdata.com/influxdata-archive.key | sudo gpg --dearmor -o /usr/share/keyrings/influxdata.gpg
echo "deb [signed-by=/usr/share/keyrings/influxdata.gpg] https://repos.influxdata.com/debian stable main" | sudo tee /etc/apt/sources.list.d/influxdata.list
sudo apt update && sudo apt install -y telegraf
```

### 3. Storage (VictoriaMetrics + vmagent)

```bash
cp .env.example .env          # defaults are fine to start
docker compose up -d
curl -s http://127.0.0.1:8428/health     # expect: OK
curl -s http://127.0.0.1:8429/health     # expect: OK
```

### 4. Credentials — the two files you must create

Both are gitignored. They hold the same SNMPv3 user; **rotate them together.**

```bash
# (a) For the pipeline (probing, walking, config generation)
cp pipeline/probe/.env.example pipeline/probe/.env
vi pipeline/probe/.env            # set SNMP_V3_USER / _AUTH_PASS / _PRIV_PASS

# (b) For Telegraf itself (the running collector)
sudo cp telegraf/snmp/telegraf.env.example /etc/default/telegraf
sudo chmod 600 /etc/default/telegraf
sudo vi /etc/default/telegraf     # same values as (a)
```

Confirm the Telegraf unit actually reads that file, or `${SNMP_V3_*}` stays
unset and Telegraf 1.38+ refuses to start:

```bash
systemctl cat telegraf | grep EnvironmentFile   # expect /etc/default/telegraf
```

### 5. Base Telegraf config

```bash
sudo cp telegraf/telegraf.conf /etc/telegraf/telegraf.conf
sudo cp telegraf/telegraf.d/victoriametrics.conf /etc/telegraf/telegraf.d/
sudo systemctl enable --now telegraf
```

### 6. Web UI

```bash
python3 -m venv venv && venv/bin/pip install -r requirements.txt
cd webui/frontend && npm install && npm run build && cd ../..
./webui/run.sh                    # http://127.0.0.1:8088
```

Bound to `127.0.0.1` deliberately — it can sweep your network and rewrite the
collector config. Reach it remotely over a tunnel:

```bash
ssh -L 8088:127.0.0.1:8088 you@monitor-host
```

### 7. Let the UI deploy config (optional but recommended)

Deploying writes `/etc/telegraf/` and restarts the service, so it needs root.
Grant exactly one command, no arguments, to the user running the backend:

```bash
echo "$USER ALL=(root) NOPASSWD: $(pwd)/scripts/deploy-snmp-telegraf.sh" \
  | sudo tee /etc/sudoers.d/webui-telegraf-deploy
sudo chmod 440 /etc/sudoers.d/webui-telegraf-deploy
sudo visudo -c                    # expect: parsed OK
```

Run that in a real terminal — `sudo` needs a TTY to prompt once. Nothing stores
the password; afterwards the Deploy button never prompts again. Deliberately not
wildcarded and `--rollback` is **not** granted: rollback stays a human action.

---

## Using it — the four steps

The UI is four numbered pages, in order. Each depends on the one before it.

### 1. Discover
Enter IPs and/or subnets (`10.0.0.0/24`). Presses one button and:
ICMP → SNMPv3 auth → a UDP/161 tiebreak on anything that stayed silent, then
**automatically fetches all OIDs** from every device that authenticated.

The reachability result is deliberately four-way, not "up/down":

| State | Means | Fix where |
| --- | --- | --- |
| `OK` | answered and authenticated | ready for step 2 |
| `REJECTED` | an agent is there, credentials are wrong | your credentials |
| `NO AGENT` | nothing on UDP/161, path is clean | the device |
| `NO ANSWER` | total silence — filtered, allowlisted, or ignoring us | the network path |

`NO AGENT` vs `NO ANSWER` matters: a host with nothing bound to UDP/161 replies
with an ICMP port-unreachable, and only the destination host can send that — so
receiving one proves the packet arrived *and* no agent is listening. Silence
stays ambiguous. Merging them sends you auditing firewall rules for a camera
that simply has SNMP switched off.

### 2. MIB mapping
Select walked devices, press **Map against MIBs**. Matches each device's real
OIDs against the parsed MIB catalog and identifies its vendor family from
`sysObjectID`. Shows two buckets — matched, and *no MIB match* with the
offending `sysObjectID`, so a gap is visible rather than silent.

No match means no vendor MIB in `pipeline/mib/` covers that device. Drop the
vendor's `.mib` file in there, rebuild the catalog, map again.

### 3. Telegraf config
Select one, several, or all mapped devices → generates config into
`telegraf/telegraf.d/`. Devices are grouped by **capability signature** (same
MIB family + identical resolved object set), so three identical switches share
one `[[inputs.snmp]]` block with three entries in `agents`, not three files.

If a vendor family has no hand-picked `pipeline/mib/selection/<family>.txt`,
every resolved object common to the group is polled automatically. Add a
selection file later to narrow it.

### 4. Deploy
One button. Backs up `/etc/telegraf`, installs the config, validates it
**before** restarting, restarts Telegraf, then waits ~90s and confirms metrics
actually arrived in VictoriaMetrics. Rolls back automatically if validation
fails.

There is no per-device deploy: the service restarts as a whole regardless, so
offering a per-device selector would be a choice with no real effect.

Then **Query** — raw PromQL, charted and tabulated.

---

## Queries

VictoriaMetrics' own UI: **http://127.0.0.1:8428/vmui/**

```promql
# Every device currently reporting (excludes ones that stopped)
group by (agent_host) (last_over_time({agent_host!=""}[2m]))

# ... with their hostnames
group by (agent_host, sysName) (last_over_time({agent_host!=""}[2m]))

# Device CPU (metric name is vendor-specific — there is no unified name)
snmp_device_fgSysCpuUsage            # FortiGate
snmp_device_fsSysCpuUsage            # FortiSwitch
snmp_device_fgSysCpuUsage or snmp_device_fsSysCpuUsage

# One device, by IP or by name
snmp_device_fgSysCpuUsage{agent_host="172.17.0.1"}
snmp_device_fgSysCpuUsage{sysName="EDGE_FW01"}

# Interface throughput, bits/sec (counters must be rated, never graphed raw)
rate(snmp_interface_ifHCInOctets[5m]) * 8
topk(8, rate(snmp_interface_ifHCOutOctets[5m]) * 8)

# Interface errors per minute
rate(snmp_interface_ifInErrors[5m]) * 60

# ICMP reachability (independent of SNMP)
ping_average_response_ms
ping_percent_packet_loss

# This monitoring host itself
100 - cpu_usage_idle{cpu="cpu-total"}
mem_used_percent
disk_used_percent
```

An instant query only looks back ~5 minutes, but the label index remembers every
device that ever reported. If a decommissioned device reappears in results, wrap
the query in `last_over_time(...[2m])` to bound it to what is genuinely live.

---

## What each folder does

```
monitoring/
├── docker-compose.yml    VictoriaMetrics + vmagent
├── .env                  image tags, ports, data path (no secrets)
├── requirements.txt      Python deps for the web UI backend
│
├── pipeline/             THE CORE. No UI dependency, stdlib only.
│   ├── probe/            reachability + OID walks + config generation
│   │   ├── probe_inventory.py   ICMP → SNMPv3, the OK/REJECTED/NO AGENT logic
│   │   ├── fetch_oids.py        subtree walks (snmpbulkwalk)
│   │   └── gen_telegraf.py      profile-driven config generator (legacy path)
│   │   └── .env                 SNMPv3 credentials — YOU CREATE THIS
│   └── mib/              MIB catalog + OID resolution
│       ├── *.mib                vendor MIB source files — ADD YOURS HERE
│       ├── mib_catalog.py       parses .mib files → output/*_oids.json
│       ├── mib_match.py         device's walked OIDs → named, typed, MIB-matched
│       ├── gen_fleet_config.py  capability-signature config generator (main path)
│       └── selection/           optional per-family OID pick-lists
│
├── webui/                React + FastAPI over pipeline/
│   ├── backend/          FastAPI app; services.py is the work
│   ├── frontend/         the four-step UI
│   └── data/             device list, probe results, walks, resolutions
│
├── telegraf/
│   ├── telegraf.conf     agent config → /etc/telegraf/
│   ├── telegraf.d/       GENERATED SNMP configs — never hand-edit
│   └── snmp/
│       ├── profiles/     hand-written vendor profiles (legacy path)
│       └── devices.json  registry (legacy path) — gitignored
│
└── scripts/
    ├── deploy-snmp-telegraf.sh   checked deploy, self-rolling-back
    └── cutover-vmagent.sh        one-time Telegraf → vmagent cutover
```

**Two config-generation paths exist.** The MIB/fleet path (step 3 above) is the
main one — it derives everything from what devices actually answered. The older
profile path (`telegraf/snmp/profiles/*.json` + `gen_telegraf.py`) needs a
human-assigned profile per device and is kept for hand-tuned cases. A device
onboarded through the fleet path is marked `fleet_managed` and excluded from the
profile path, so it can never be polled twice.

---

## Files you must create

Everything else is in git. These are not:

| File | What | Restore from |
| --- | --- | --- |
| `pipeline/probe/.env` | SNMPv3 credentials for the pipeline | `.env.example` in that folder |
| `/etc/default/telegraf` | same credentials, for the collector | `telegraf/snmp/telegraf.env.example` |
| `.env` | image tags / ports / data path | `.env.example` |
| `telegraf/snmp/devices.json` | legacy-path registry (optional) | `devices.json.example` |
| `pipeline/mib/output/` | parsed MIB catalog | rebuild from the UI |
| `webui/data/` | discovered devices, walks, resolutions | re-discover |

---

## Development

```bash
python3 -m venv venv && venv/bin/pip install -r requirements-dev.txt

venv/bin/pytest webui/backend/tests          # backend + walk-planner tests
cd pipeline/mib && ../../venv/bin/pytest      # MIB resolver tests

./webui/run.sh --dev                          # Vite hot reload on :5173
```

The pipeline itself has **zero** third-party dependencies — deliberately. It
needs only a system `python3` plus the net-snmp binaries, so it runs on a
locked-down host with no pip access. `requirements.txt` is for the web UI only.

---

## Why it works this way

Non-obvious decisions that look wrong until you know the reason. Changing these
without knowing why will break things that currently work.

**ICMP uses `method = "exec"`, not `"native"`.** Native ping opens a raw ICMP
socket needing `CAP_NET_RAW` on the telegraf binary. Without it *every* host
returns `result_code=2`, which reads as "device down" — you'd page on the entire
estate at once. `exec` shells out to `/usr/bin/ping`, which works unprivileged
because `net.ipv4.ping_group_range` already spans all groups.

**vmagent sits between Telegraf and VictoriaMetrics.** If VictoriaMetrics is
restarting or briefly unreachable, Telegraf would drop metrics. vmagent buffers
them to disk and forwards when it recovers. Capped at 1 GiB so an outage cannot
fill the host disk.

**The walk is aimed, not blind.** A FortiGate's `1.3.6.1.4.1.12356` subtree is
19,000+ OIDs and does not finish in four minutes. The MIB catalog already says
which objects exist, so only those branches are walked. Two traps found on real
hardware: (a) one enterprise number covers a vendor's *whole product line*, so
walking a FortiSwitch against all of Fortinet's catalogued branches wasted ~350
useless round-trips — the walk is narrowed to the device's own product subtree
plus the vendor's documented shared tree; (b) `fgIpSessTable`, the live firewall
session table, never finishes (thousands of constantly-changing rows) and
`snmpbulkwalk` ignores `-t`/`-r` for it — it is skipped by name, with a hard
10s-per-branch cap as a backstop. Result: minutes → ~3s on a switch.

**Deploy waits ~90 seconds.** Not padding. The SNMP input polls on a 60s
interval and Telegraf flushes on a 10s interval, so after a restart that is the
real floor before a metric can have gone device → Telegraf → VictoriaMetrics.
The wait is what lets deploy *prove* it worked instead of only reporting that
the process came back up.

**Generated configs carry a "do not edit" header.** The next generator run
overwrites them. Change the inputs (device registry, MIB selection files), not
the output.

**A standalone FortiGate reports phantom HA data.** `fgHaStatsTable` returns one
all-zeros row with `sync_status=0` even with no cluster. A naive "critical on
sync_status=0" rule would page forever on every standalone unit, so `ha_mode` is
polled specifically to gate that alert.

**`sysName` must be a tag, not a field.** Telegraf's SNMP input cannot store a
string as a numeric field value — it silently coerces the hostname to `0`.
Tagging it makes the real name queryable per device.

**The eligibility gate is a hard gate.** A device reaches a generated config
only if it is enabled, SNMP-verified reachable in the *last actual probe*, and
has a resolved MIB mapping. Not "someone typed a profile into the UI" — that is
an assertion, not proof. This closed a real bug where a dead access point had a
stray config deployed against it and errored every poll cycle.

---

## Troubleshooting

**Telegraf won't start after deploy.** Almost always a missing `${SNMP_V3_*}`.
1.38+ treats an unset referenced variable as a startup error (deliberately — it
fails loudly instead of polling with empty credentials).
`journalctl -u telegraf -n 50`

**Deploy fails with "sudo: a password is required".** The sudoers rule from step
7 isn't installed, or names a different user than the one running the backend.

**A device shows `NO ANSWER` but you can ping it.** SNMP host-allowlist on the
device, or a firewall dropping UDP/161. `NO AGENT` instead would mean the path
is fine and SNMP is simply off.

**Metrics stopped for a device you deleted.** Expected until you deploy —
Telegraf keeps polling whatever it was last given. The UI's drift banner says
so; the Deploy page reconciles it.

**A decommissioned device still appears in queries.** Its history is retained.
Bound the query: `last_over_time({...}[2m])`.

**"No MIB match" for a device.** No vendor MIB in `pipeline/mib/` covers its
`sysObjectID`. Add the `.mib` file, rebuild the catalog, map again.

---

## Security

- The web UI binds to `127.0.0.1` and has no authentication. It can sweep your
  network and rewrite collector config — do not expose it without an
  authenticating proxy. Use an SSH tunnel.
- Credentials never reach the browser. The backend reports only the profile
  *label* (`SNMPv3 user=x level=authPriv auth=SHA priv=AES`).
- Passphrases never appear on a command line or in a generated config — they
  reach net-snmp through a 0600 temp `snmp.conf`, and Telegraf through a 0600
  `/etc/default/telegraf`.
- Generated configs reference `${SNMP_V3_*}` only, so they are safe to commit
  and to read.
- The deploy sudoers rule grants exactly one script, no arguments, no
  `--rollback`.

## License

MIT — see `LICENSE`.
