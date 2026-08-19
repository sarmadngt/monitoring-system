# Operations

## Project layout

```
monitoring/
├── docker-compose.yml       # VictoriaMetrics + vmagent, parameterized via .env
├── .env                     # active values — PRODUCTION as of 2026-08-12.
│                            #   committed: it holds no credentials, only
│                            #   image tags, ports and the data path
├── .env.example             # documents validation vs production values
├── telegraf/
│   ├── telegraf.conf        # agent + inputs (clean, no default bloat)
│   ├── telegraf.d/
│   │   └── victoriametrics.conf   # outputs.influxdb -> vmagent
│   └── influxdata-archive.key     # InfluxData repo signing key, for installing
│                                  #   Telegraf on a new host (docs/bootstrap.md)
│   (telegraf.conf + telegraf.d/ are mirrored onto /etc/telegraf/ on the host
│    — see "Redeploying Telegraf config" below)
├── netbox/                  # git SUBMODULE -> netbox-community/netbox-docker
│                            #   (tag 5.0.2). Empty until `git submodule update
│                            #   --init`. Own compose project, own lifecycle.
├── netbox-local/            # this host's NetBox overlay: port mapping + env
│                            #   templates with secrets stubbed. Applied by
│                            #   scripts/netbox-apply-local.sh
├── discovery/               # nmap -> NetBox importer + SNMP probe (own README,
│                            #   own .env and venv, both gitignored)
├── scripts/
│   ├── cutover-vmagent.sh   # checked Telegraf -> vmagent cutover, self-rolling-back
│   └── netbox-apply-local.sh # copy netbox-local/ into the submodule
├── docs/
│   ├── architecture.md      # data flow and design rationale
│   ├── bootstrap.md         # standing the whole stack up on another machine
│   ├── operations.md        # this file
│   └── queries.md           # example PromQL
└── victoriametrics/         # empty; production data is at /var/lib/victoria-metrics
```

Cloning this onto a new host is a documented procedure, not an exercise —
see `docs/bootstrap.md`, including what is deliberately *not* in git (the
two credential sets, the TSDB, the NetBox database).

vmagent's disk buffer is a named Docker volume (`vmagent-buffer`), not a path
in this directory — it is a transient spool, not data to back up. Inspect it
with `docker volume inspect monitoring_vmagent-buffer`.

## Current state: production (cutover complete, 2026-08-12)

`.env` holds production values — `VM_CONTAINER_NAME=victoriametrics`,
`VM_PORT=8428`, `VM_DATA_DIR=/var/lib/victoria-metrics`, pinned
`VM_IMAGE_TAG=v1.149.0`. The container this directory manages *is* the
production VictoriaMetrics instance; there is no separate validation
instance running anymore. `/etc/telegraf/telegraf.conf` and
`/etc/telegraf/telegraf.d/victoriametrics.conf` are kept in sync with the
`telegraf/` files here (verified identical as of the last deploy).

```bash
docker compose up -d          # (re)start VictoriaMetrics + vmagent from this directory's .env
docker compose ps
curl -s http://127.0.0.1:8428/health    # VictoriaMetrics
curl -s http://127.0.0.1:8429/health    # vmagent
systemctl status telegraf
```

## Adding vmagent to the write path (2026-08-18)

Telegraf writes to vmagent on `127.0.0.1:8429` rather than to VictoriaMetrics
on `:8428` — rationale in `docs/architecture.md`.

**Use the script**, which performs every step below with its checks in the
right order and rolls itself back if metrics stop landing:

```bash
docker compose up -d              # start vmagent first
./scripts/cutover-vmagent.sh      # prompts once for sudo
./scripts/cutover-vmagent.sh --rollback
```

The manual steps are kept here for when something needs diagnosing by hand.
They are ordered so nothing breaks partway: vmagent is brought up and proven
before Telegraf is pointed at it.

**1. Baseline, before changing anything.** Record the current metric names so
the cutover can be proven not to have altered them:

```bash
curl -s 'http://127.0.0.1:8428/api/v1/label/__name__/values' \
  | python3 -c "import sys,json; print('\n'.join(json.load(sys.stdin)['data']))" \
  > /tmp/metric-names-before.txt
wc -l /tmp/metric-names-before.txt      # 97 at time of writing
```

**2. Start vmagent.** This does not touch VictoriaMetrics or Telegraf —
nothing is writing to vmagent yet. Run these as separate commands, not
chained with `&&`, so a failure is obvious rather than cascading:

```bash
docker compose up -d
docker compose ps
curl -sS http://127.0.0.1:8429/health
docker compose logs vmagent | tail -30
```

> **If `docker compose` returns "permission denied ... /var/run/docker.sock":**
> check `id` against `getent group docker`. If the group lists you but `id`
> does not show it, the membership was granted after this login session
> started. Run `newgrp docker` for the current shell, or log out and back in
> to fix it for all future sessions. Do not work around it with `sudo docker`
> — that leaves root-owned containers in a project everything else runs
> unprivileged.

**3. Prove the vmagent -> VictoriaMetrics leg** with a synthetic point, before
trusting it with real traffic. Use `-sS`, not `-s`: plain `-s` silently
swallows "connection refused", which makes a vmagent that never started look
like a query returning no data.

```bash
curl -sS -XPOST 'http://127.0.0.1:8429/write' \
  --data-binary 'vmagent_cutover_probe,host=NGT-monitor01 value=1'
sleep 5
curl -sS 'http://127.0.0.1:8428/api/v1/query?query=vmagent_cutover_probe_value'
```

> **Query the `_value` suffix, not the bare measurement name.** InfluxDB line
> protocol carries a measurement and one or more fields, and both vmagent and
> VictoriaMetrics join them as `measurement_field`. Writing
> `vmagent_cutover_probe ... value=1` therefore stores
> `vmagent_cutover_probe_value` — exactly the same rule that turns
> measurement `cpu` / field `usage_idle` into `cpu_usage_idle`. Querying the
> bare `vmagent_cutover_probe` returns an empty result even when the write
> succeeded perfectly, which reads as a failed probe and invites an
> unnecessary rollback.

A non-empty `result` array means line protocol in on 8429 reached storage on
8428. If it is empty, stop — do not proceed to step 4. An empty result with
no error means vmagent is not running or is not reachable on 8429; confirm
with `curl -sS http://127.0.0.1:8429/health` first, and cross-check
vmagent's own counters:

```bash
curl -sS http://127.0.0.1:8429/metrics \
  | grep -E 'vmagent_rows_inserted_total\{type="influx"\}|status_code="2XX"'
```

A rising `influx` row count with `2XX` remote-write requests means the path
is working regardless of what the query returned.

**4. Cut Telegraf over.** Only now:

```bash
sudo cp -r /etc/telegraf /etc/telegraf.bak-$(date +%Y%m%d-%H%M%S)
sudo cp telegraf/telegraf.d/victoriametrics.conf /etc/telegraf/telegraf.d/victoriametrics.conf
sudo systemctl restart telegraf
journalctl -u telegraf -f      # expect clean writes, no "connection refused"
```

**5. Verify.** Metric names unchanged, and data still arriving:

```bash
sleep 60
curl -s 'http://127.0.0.1:8428/api/v1/label/__name__/values' \
  | python3 -c "import sys,json; print('\n'.join(json.load(sys.stdin)['data']))" \
  > /tmp/metric-names-after.txt
diff /tmp/metric-names-before.txt /tmp/metric-names-after.txt && echo "names unchanged"

# freshness: should be within the last few seconds
curl -s 'http://127.0.0.1:8428/api/v1/query?query=time()-timestamp(system_uptime)'
```

The `diff` should show exactly one addition — `vmagent_cutover_probe_value`,
the synthetic probe from step 3. Every real metric name must be unchanged; if
any of the others differ, the ingestion path is not behaving identically and
that needs explaining before the cutover is called done.

The probe series can be left in place (the cutover script reuses that same
fixed name, so re-runs do not accumulate new series), or removed. Note the
delete endpoint requires **POST** — a GET returns
`Only POST method is allowed`:

```bash
curl -sS -XPOST \
  'http://127.0.0.1:8428/api/v1/admin/tsdb/delete_series?match[]=vmagent_cutover_probe_value'
```

**Rollback.** Point Telegraf back at VictoriaMetrics directly; vmagent can be
left running and idle:

```bash
sudo sed -i 's|http://127.0.0.1:8429|http://127.0.0.1:8428|' \
  /etc/telegraf/telegraf.d/victoriametrics.conf
sudo systemctl restart telegraf
```

Then revert `telegraf/telegraf.d/victoriametrics.conf` in this directory to
match, so the repo does not drift from what is deployed.

## Monitoring the buffer

vmagent exposes its own metrics on `:8429/metrics`. The queue depth is the
number that matters — a persistently non-zero, growing value means
VictoriaMetrics is not keeping up or is unreachable:

```bash
curl -s http://127.0.0.1:8429/metrics | grep -Ei 'pending|persistentqueue|dropped'
```

## Redeploying Telegraf config after an edit

Editing `telegraf/telegraf.conf` or `telegraf/telegraf.d/victoriametrics.conf`
in this directory does **not** take effect until copied to `/etc/telegraf/`
and the service is restarted — this requires sudo:

```bash
sudo cp -r /etc/telegraf /etc/telegraf.bak-$(date +%Y%m%d-%H%M%S)
sudo cp telegraf/telegraf.conf /etc/telegraf/telegraf.conf
sudo cp telegraf/telegraf.d/victoriametrics.conf /etc/telegraf/telegraf.d/victoriametrics.conf
sudo systemctl restart telegraf
journalctl -u telegraf -f   # watch for clean writes, no "connection refused"
```

## Redeploying VictoriaMetrics after a config/version change

```bash
docker compose up -d   # picks up .env / docker-compose.yml changes, recreates only if needed
```

Bumping `VM_IMAGE_TAG` in `.env` and re-running the above upgrades the pinned
version deliberately — check VictoriaMetrics release notes first.

## NetBox

`netbox/` is its own Docker Compose project (Postgres, Redis, NetBox app +
worker) — deliberately not merged into the top-level `docker-compose.yml`,
since it has a different lifecycle (its own migrations, its own upgrade
cadence). Manage it from inside that directory:

```bash
cd netbox && docker compose up -d      # or down / ps / logs
```

Web UI: `http://<host>:8000/`, credentials in `netbox/env/netbox.env`.
Populated by the `discovery/` project in this repo (nmap → NetBox import).

`netbox/` is a **git submodule** of upstream netbox-docker, so on a fresh
clone it is an empty directory until `git submodule update --init`. The two
things this host changes about it — the `:8000` port mapping and the
credentials in `env/*.env` — are not inside the submodule; they live in
`netbox-local/` and are applied with `./scripts/netbox-apply-local.sh`. The
env templates there carry `CHANGEME` in place of every secret, so the real
credentials exist only on this host. See `netbox-local/README.md`.

## Version pinning

`VM_IMAGE_TAG` is pinned to `v1.149.0` (the version already running in
production) rather than `latest`, so `docker compose pull` never silently
changes production behavior. Bump it deliberately, not implicitly.

## Storage safety

`/var/lib/victoria-metrics` is the only copy of production time-series data.
Before any migration step that touches it, inspect it first:

```bash
sudo du -sh /var/lib/victoria-metrics
sudo ls -lah /var/lib/victoria-metrics
```
