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

Populated by the `~/discovery` project (nmap scan → NetBox import),
which lives as a sibling directory and talks to NetBox over its API.
# monitoring-system
