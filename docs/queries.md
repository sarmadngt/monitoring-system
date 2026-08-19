# Useful queries

VictoriaMetrics speaks PromQL. UI: `http://<host>:8428/vmui`.
API: `http://<host>:8428/api/v1/query?query=...`.

## Health / sanity checks

```promql
# Is anything reporting for this host?
up{host="NGT-monitor01"}

# Last time any Telegraf metric was written (seconds since epoch)
max(system_uptime)
```

## CPU

```promql
# Per-core, non-idle CPU percentage
100 - cpu_usage_idle{cpu!="cpu-total"}

# Total CPU usage, all cores combined
100 - cpu_usage_idle{cpu="cpu-total"}
```

## Memory

```promql
mem_used_percent
mem_available_percent
```

## Disk

```promql
# Percent used, per mounted filesystem
disk_used_percent

# Disk I/O, bytes/sec (rate over 5m)
rate(diskio_read_bytes[5m])
rate(diskio_write_bytes[5m])
```

## Swap

```promql
swap_used_percent
```

## Process count

```promql
processes_total
processes_running
```

## Command-line examples

```bash
# Instant query
curl -s 'http://127.0.0.1:8428/api/v1/query' \
  --data-urlencode 'query=mem_used_percent' | jq .

# Range query, last hour, 1m step
curl -s 'http://127.0.0.1:8428/api/v1/query_range' \
  --data-urlencode 'query=mem_used_percent' \
  --data-urlencode "start=$(date -d '1 hour ago' +%s)" \
  --data-urlencode "end=$(date +%s)" \
  --data-urlencode 'step=60' | jq .
```
