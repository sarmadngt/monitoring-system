# monitoring

Monitoring and infrastructure tooling for `NGT-monitor01` (AlmaLinux 9.8),
version-controlled in one directory. See `docs/architecture.md` for the
data flow and design rationale, `docs/operations.md` for day-to-day and
cutover procedures, and `docs/queries.md` for example PromQL.

## Metrics: Telegraf → vmagent → VictoriaMetrics

**Live in production** as of 2026-08-12. vmagent inserted into the write path
2026-08-18.

- **Telegraf** runs on the host via systemd (not containerized), collecting
  `cpu, disk, diskio, kernel, mem, processes, swap, system` every 10s and
  writing InfluxDB line protocol to vmagent over `127.0.0.1:8429`.
  Deployed config at `/etc/telegraf/` is kept in sync with `telegraf/` here
  — see `docs/operations.md` for how to redeploy after editing it.
- **vmagent** runs in Docker, buffering the write path to disk and forwarding
  to VictoriaMetrics via Prometheus remote write. It exists so that a
  VictoriaMetrics restart or brief outage produces a gap that backfills,
  rather than metrics dropped from Telegraf's in-memory buffer. Bound to
  `127.0.0.1` only.
- **VictoriaMetrics** runs in Docker (`docker-compose.yml` + `.env` in this
  directory), version-pinned (`v1.149.0`), with persistent storage at
  `/var/lib/victoria-metrics` — outside the container filesystem.
- Prometheus and Grafana are deliberately not part of this stack (see
  `docs/architecture.md`).

## Inventory: NetBox

`netbox/` is a nested checkout of `netbox-community/netbox-docker`
(`v4.6-5.0.2`), its own Docker Compose project (Postgres, Redis, NetBox
app + worker) — kept separate from the top-level `docker-compose.yml`
since it's a different lifecycle. Bring it up/down from inside that
directory: `cd netbox && docker compose up -d`. Web UI on port 8000,
credentials in `netbox/env/netbox.env`.

Populated by the `discovery/` project in this repo (nmap scan → NetBox import),
which talks to NetBox over its API.

`netbox/` is tracked as a **git submodule**, so a fresh clone needs
`git submodule update --init` before it has any content — and its
`env/*.env` secrets and `docker-compose.override.yml` are *not* in this
repo. See `docs/bootstrap.md` for how to restore them.

## Discovery: nmap → NetBox

`discovery/` scans the `172.17.2.0/24` LAN with nmap and upserts each live
host into NetBox as a DCIM Device + IPAM records, plus an SNMP reachability
probe. It has its own `README.md`, its own `.env` (holds a live NetBox API
token — gitignored) and its own Python virtualenv (`venv/`, also
gitignored, rebuilt per machine — see `docs/bootstrap.md`).

## Setting this up on another machine

Everything needed is in this directory. `docs/bootstrap.md` is the
start-to-finish procedure: host packages (Telegraf via the InfluxData
repo, using the signing key kept at `telegraf/influxdata-archive.key`),
the submodule, the `.env` files, and the discovery virtualenv.
