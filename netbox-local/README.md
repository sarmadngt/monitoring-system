# netbox-local

The parts of the NetBox deployment that belong to *this* host but cannot
live inside `netbox/`.

`netbox/` is a git submodule pointing at upstream
`netbox-community/netbox-docker`, pinned to the commit this stack was built
against (tag `5.0.2`). A submodule checkout gives you upstream's files
verbatim — so two kinds of local change would otherwise be lost on a fresh
clone:

- **`docker-compose.override.yml`** — publishes the NetBox web UI on host
  port 8000. Upstream `.gitignore`s this filename by design, so it is
  unversioned inside the submodule.
- **`env/*.env`** — upstream ships these files with its own demo values, and
  we overwrite them with real credentials. Editing them in place makes the
  submodule permanently dirty and, worse, would put live secrets in git if
  they were ever committed.

So the local values live here as `*.example` templates with every secret
replaced by `CHANGEME`, and `scripts/netbox-apply-local.sh` copies them into
the submodule.

## Secrets are NOT in this repo

Filling in the `CHANGEME` values is a manual step on each machine — see
`docs/bootstrap.md`. On this host the live values are already in
`netbox/env/*.env`; back them up somewhere real (a password manager) before
rebuilding anything, because nothing in git can restore them.

## Passwords that must match across files

These are the same secret referenced from two sides — set them together or
NetBox will fail to reach its own backing services:

| `env/netbox.env`       | must equal                       |
|------------------------|----------------------------------|
| `DB_PASSWORD`          | `env/postgres.env` `POSTGRES_PASSWORD` |
| `REDIS_PASSWORD`       | `env/redis.env` `REDIS_PASSWORD` |
| `REDIS_CACHE_PASSWORD` | `env/redis-cache.env` `REDIS_PASSWORD` |

`SECRET_KEY` must be at least 50 characters. `SUPERUSER_API_TOKEN` is the
token `discovery/.env` authenticates with (`NETBOX_TOKEN`) — if you
regenerate one, update the other.
