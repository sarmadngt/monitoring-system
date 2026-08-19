# Architecture

## Data flow

```
Telegraf (host process, systemd)
   |
   |  cpu, disk, diskio, kernel, mem, processes, swap, system
   |  collected every 10s
   v
InfluxDB line protocol, gzip
   |
   v
http://127.0.0.1:8429/write   (outputs.influxdb)
   |
   v
vmagent (Docker container, 127.0.0.1:8429)
   |
   |  parses line protocol, buffers to disk, retries
   v
Prometheus remote write
   |
   v
http://victoriametrics:8428/api/v1/write   (compose-internal network)
   |
   v
VictoriaMetrics (Docker container, :8428)
   |
   +--> HTTP UI      (http://<host>:8428/vmui)
   +--> PromQL API   (http://<host>:8428/api/v1/query...)
```

Telegraf runs directly on the host as a systemd service, not in a container.
VictoriaMetrics and vmagent are both dockerized, in the same Compose project.

## Why vmagent sits in the middle

Added 2026-08-18. Previously Telegraf wrote straight to VictoriaMetrics on
`127.0.0.1:8428`.

Telegraf's only safety net on a failed write is its in-memory buffer
(`metric_buffer_limit = 10000` in `telegraf.conf`). When VictoriaMetrics is
restarting — a version bump, a host reboot, a `docker compose up -d` that
recreates the container — writes fail, that buffer fills, and the oldest
metrics are dropped. The buffer is also lost entirely if Telegraf itself
restarts.

vmagent replaces that with an on-disk queue:

- **Reliability.** Buffered data survives a vmagent container restart, so a
  VictoriaMetrics outage produces a gap that backfills rather than a
  permanent hole in the series.
- **Efficiency.** vmagent batches remote-write requests, so VictoriaMetrics
  sees fewer, larger writes instead of one flush every 10s.
- **Bounded.** `-remoteWrite.maxDiskUsagePerURL` caps the queue (1GiB by
  default here) so a long outage cannot fill the host disk.

It is the same project as VictoriaMetrics, released in lockstep, and speaks
the InfluxDB write endpoint on the ingest side and remote write on the egress
side — so it dropped in without changing Telegraf's output format.

### Metric names are unaffected

vmagent parses InfluxDB line protocol with the same defaults VictoriaMetrics
uses (`measurement` + `_` + `field`), so `cpu` / `usage_idle` still lands as
`cpu_usage_idle`. The 97 metric names present before the cutover are the same
97 after it. Verify with the baseline check in `docs/operations.md` if this
ever needs re-confirming after a version bump.

## Why the compose service name for vmagent -> VictoriaMetrics

vmagent reaches VictoriaMetrics at `http://victoriametrics:8428`, using the
Compose service name over the project's internal network. This is stable
across recreates, unlike a container IP (see below), and avoids a pointless
hairpin out to the published host port and back.

Telegraf, being a host process rather than a container, cannot use that name
— it goes to `127.0.0.1:8429`, the port vmagent publishes on loopback.

## Why 127.0.0.1, not localhost

`localhost` resolves to `::1` (IPv6) before `127.0.0.1` on this host. The
VictoriaMetrics container publishes both `0.0.0.0:8428` and `[::]:8428`, but
a prior outage was traced to `outputs.influxdb` using `localhost` and hitting
a path where the IPv6 leg failed with `connection refused`. Always use
`127.0.0.1` explicitly in the Telegraf output config.

## Why not a Docker container IP

Never hard-code `172.18.0.x` (the VictoriaMetrics container's bridge IP) into
Telegraf's config. Container IPs are reassigned on recreate. Going through
the published host port (`127.0.0.1:8428`) is stable across container
restarts/upgrades.

## Prometheus clarification

Telegraf has `[[outputs.prometheus_client]]` listening on `:9273/metrics`.
This is only an HTTP endpoint exposing Telegraf's own metrics in Prometheus
exposition format — there is no Prometheus server anywhere in this stack.
The time-series database, query engine, and UI are all VictoriaMetrics.

## Explicitly out of scope

- **Prometheus** — not introduced. The `[[outputs.prometheus_client]]`
  endpoint above is not a Prometheus server; VictoriaMetrics is the TSDB,
  query engine, and UI.
- **Grafana** — optional, deliberately deferred past the first rebuild.
- **vmagent scraping** — vmagent is used purely as a write-path relay. It is
  not configured to scrape any targets (`-promscrape.config` unset), even
  though Telegraf exposes `/metrics` on `:9273`. If that endpoint should
  actually be collected rather than merely exposed, that is a separate
  decision from this one.
