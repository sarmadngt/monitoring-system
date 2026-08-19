# Bootstrap: standing this stack up on another machine

Everything this monitoring pipeline needs is inside this one directory, so
`git clone` plus the steps below reproduces it. What a clone **cannot**
carry is listed under "What is deliberately not in git" at the bottom —
read that first, because two of those items are required before anything
will start.

Reference host: `NGT-monitor01`, AlmaLinux 9.8, Python 3.9.25.

---

## 0. Clone, including the submodule

`netbox/` is a git submodule (upstream `netbox-community/netbox-docker`,
pinned to the commit matching tag `5.0.2`). A plain `git clone` leaves it
as an empty directory:

```bash
git clone --recurse-submodules https://github.com/sarmadngt/monitoring-system.git monitoring
cd monitoring

# already cloned without --recurse-submodules?
git submodule update --init
```

## 1. Host packages

```bash
# Docker (VictoriaMetrics, vmagent, NetBox all run as containers)
sudo dnf install -y docker-ce docker-compose-plugin
sudo systemctl enable --now docker
sudo usermod -aG docker "$USER"     # log out and back in, or: newgrp docker

# discovery/ needs these
sudo dnf install -y nmap net-snmp-utils
```

`docker compose` must work **without** sudo before you go further — running
the stack as root leaves root-owned containers in a project everything else
runs unprivileged. If `docker compose` says `permission denied ...
docker.sock`, compare `id` against `getent group docker`: if the group
lists you but `id` does not, the membership post-dates this login session.

Optionally give nmap raw-socket capability, so host discovery uses ICMP/ARP
instead of falling back to TCP probes only (see `discovery/README.md`):

```bash
sudo setcap cap_net_raw,cap_net_admin+eip /usr/bin/nmap
```

> On this host that capability is **not** currently set — `scan.sh` still
> works, but may miss hosts that ignore the specific TCP ports it probes.

## 2. Telegraf, from the InfluxData repo

Telegraf runs on the host under systemd, **not** in a container — it
collects host metrics, so containerising it would mean fighting namespaces
to see the host's own CPU, disk and memory.

It is not in AlmaLinux's repos, so the InfluxData repo has to be added, and
that repo's packages are GPG-signed. The signing key is kept in this repo
at `telegraf/influxdata-archive.key` so the install does not depend on
fetching a key over the network at setup time — but **verify the
fingerprint before trusting it**, since a signing key checked into a repo is
only as trustworthy as the repo:

```bash
gpg --show-keys --with-fingerprint telegraf/influxdata-archive.key
# expect: 24C9 75CB A61A 024E E1B6  3178 7C3D 5715 9FC2 F927
#         InfluxData Package Signing Key <support@influxdata.com>
```

Then install the key and the repo:

```bash
sudo mkdir -p /usr/share/influxdata-archive-keyring/keyrings
sudo cp telegraf/influxdata-archive.key \
  /usr/share/influxdata-archive-keyring/keyrings/influxdata-archive.asc

sudo tee /etc/yum.repos.d/influxdata.repo > /dev/null <<'EOF'
[influxdata]
name=InfluxData Repository - Stable
baseurl=https://repos.influxdata.com/stable/$basearch/main
enabled=1
gpgcheck=1
gpgkey=file:///usr/share/influxdata-archive-keyring/keyrings/influxdata-archive.asc
EOF

sudo dnf install -y telegraf     # 1.39.2 on the reference host
```

Deploy this repo's config over the package defaults and start it. The
config in `telegraf/` here is the source of truth; `/etc/telegraf/` is a
copy, and they must be kept in sync by hand (see
`docs/operations.md` → "Redeploying Telegraf config after an edit"):

```bash
sudo cp telegraf/telegraf.conf /etc/telegraf/telegraf.conf
sudo cp telegraf/telegraf.d/victoriametrics.conf /etc/telegraf/telegraf.d/victoriametrics.conf
sudo systemctl enable --now telegraf
```

Telegraf writes to **vmagent on `127.0.0.1:8429`**, so it will log
connection-refused until step 3 is up. That is expected ordering, not a
fault.

## 3. VictoriaMetrics + vmagent

```bash
cp .env.example .env      # then edit — see below
sudo mkdir -p /var/lib/victoria-metrics
docker compose up -d
docker compose ps
curl -sS http://127.0.0.1:8428/health    # VictoriaMetrics -> OK
curl -sS http://127.0.0.1:8429/health    # vmagent         -> OK
```

`.env` in this repo holds the **production** values for the reference host
(`VM_DATA_DIR=/var/lib/victoria-metrics`, `VM_PORT=8428`, pinned
`VM_IMAGE_TAG`). It contains no credentials, which is why it is committed
rather than ignored. `.env.example` documents the parallel-validation
variant as well — use that if you want a second instance alongside a
running one.

On a genuinely new host `/var/lib/victoria-metrics` starts empty, so there
is no history until Telegraf has been running a while. Migrating existing
data is a separate job — do not simply copy the directory out from under a
running VictoriaMetrics.

Confirm the whole write path end to end:

```bash
sleep 60
curl -s 'http://127.0.0.1:8428/api/v1/query?query=time()-timestamp(system_uptime)'
```

A small number (seconds) means Telegraf → vmagent → VictoriaMetrics is
working. See `docs/queries.md` for more.

## 4. NetBox

The submodule is upstream's code, unmodified. This host's two local changes
live in `netbox-local/` and get copied in:

```bash
./scripts/netbox-apply-local.sh
```

On a fresh clone that writes `netbox/env/*.env` from the templates and
**exits non-zero**, because every secret in them is still `CHANGEME`. Fill
them in — `netbox-local/README.md` lists which passwords must match across
files — then:

```bash
cd netbox && docker compose up -d
```

Web UI on `http://<host>:8000/`. The superuser is created on first start
from `SUPERUSER_*` in `env/netbox.env`.

Re-running `netbox-apply-local.sh` later is safe: it refuses to overwrite
env files that already hold real values.

> A new NetBox starts with an **empty database**. Its inventory is not in
> this repo, and step 5 repopulates the discovered hosts from a fresh scan.
> Anything entered into NetBox by hand needs a real Postgres dump to move.

## 5. discovery (nmap → NetBox)

The virtualenv is per-machine and gitignored — build it fresh:

```bash
cd discovery
python3 -m venv venv
venv/bin/pip install -r requirements.txt      # pynetbox 7.8.0

cp .env.example .env
# set NETBOX_TOKEN to SUPERUSER_API_TOKEN from netbox/env/netbox.env,
# and SCAN_TARGET to the subnet this host is actually on
```

`SCAN_TARGET` defaults to `172.17.2.0/24`, the reference host's `ens32`
network. **Check who is on that range before scanning it** — on a
different network this is the one setting that must change.

```bash
./scan.sh                              # -> output/latest.xml
venv/bin/python import_to_netbox.py    # upsert into NetBox
venv/bin/python snmp_check.py          # optional SNMP probe
```

Both are safe to re-run; records are matched by IP and updated in place.

---

## What is deliberately not in git

| Not in the repo | Why | How to restore |
|---|---|---|
| `netbox/env/*.env` real values | live DB password, `SECRET_KEY`, superuser password, API token | fill in the `CHANGEME`s from a password manager (§4) |
| `discovery/.env` | holds a live NetBox API token | copy from `.env.example`, set `NETBOX_TOKEN` (§5) |
| `discovery/venv/` | machine-specific absolute paths | `python3 -m venv venv && venv/bin/pip install -r requirements.txt` |
| `discovery/output/*.xml` | scan results, regenerated | `./scan.sh` |
| VictoriaMetrics TSDB (`/var/lib/victoria-metrics`) | production time-series data, far too large | not restorable from git — a new host starts with no history |
| NetBox Postgres data | inventory database | re-discover with §5, or restore a real `pg_dump` |
| `vmagent-buffer` docker volume | transient write spool by design | recreated automatically |
| `_latex_monitoring_system/` | write-up drafts, not part of the stack | — |

**Back up the two credential sets somewhere real.** Nothing in this repo
can regenerate them, and losing `netbox/env/netbox.env` on a host with a
populated NetBox means losing access to that database's contents.
