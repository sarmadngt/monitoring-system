"""File-backed persistence for the web UI.

Everything the UI creates — subnets, manually added devices, the results of
the last discovery/probe/OID run — lives as JSON under webui/data/. There is
no database on purpose: this is a single-operator tool on one host, the data
is small, and a JSON file can be read, diffed and fixed with a text editor
when something goes wrong.

Devices are keyed by IP, which is the only identifier guaranteed to exist
before a device has answered anything. A device discovered by a subnet sweep
and the same IP added by hand are the same record; `source` records how it
first arrived so the UI can show that without creating a duplicate.

Writes are atomic (temp file + os.replace) because the UI polls these files
while background jobs write them, and a half-written JSON file read by a
poll would surface as a crash in the browser rather than a retry.
"""
import json
import os
import tempfile
import threading
from datetime import datetime, timezone
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
DEVICES_FILE = DATA_DIR / "devices.json"
SUBNETS_FILE = DATA_DIR / "subnets.json"
RESULTS_DIR = DATA_DIR / "results"

# One lock for all files. Contention is irrelevant at this scale and a single
# lock removes any chance of a deadlock between two files.
_LOCK = threading.RLock()


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _read(path, default):
    if not path.exists():
        return default
    try:
        return json.loads(path.read_text())
    except (json.JSONDecodeError, OSError):
        # A corrupt file must not brick the UI. Keep it for inspection and
        # carry on from the default rather than crashing every request.
        broken = path.with_suffix(path.suffix + f".broken-{now()}")
        try:
            path.rename(broken)
        except OSError:
            pass
        return default


def _write(path, payload):
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".tmp-")
    try:
        with os.fdopen(handle, "w") as fh:
            json.dump(payload, fh, indent=2)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


# --------------------------------------------------------------------------
# Devices
# --------------------------------------------------------------------------

def list_devices():
    with _LOCK:
        return _read(DEVICES_FILE, [])


def get_device(ip):
    return next((d for d in list_devices() if d["ip"] == ip), None)


def upsert_devices(records, source):
    """Insert or merge devices. Returns (added, updated).

    Merging rather than replacing matters: a probe run enriches a device with
    reachability fields, and a later manual edit of its name must not wipe
    those. Only keys actually present in `record` are overwritten.
    """
    with _LOCK:
        devices = _read(DEVICES_FILE, [])
        index = {d["ip"]: d for d in devices}
        added, updated = 0, 0
        for record in records:
            ip = record["ip"]
            if ip in index:
                existing = index[ip]
                for key, value in record.items():
                    if value not in (None, ""):
                        existing[key] = value
                existing["updated_at"] = now()
                updated += 1
            else:
                index[ip] = {
                    "ip": ip,
                    "name": "",
                    "profile": "",
                    "site": "",
                    "role": "",
                    "model": "",
                    "notes": "",
                    "source": source,
                    "enabled": True,
                    "added_at": now(),
                    "updated_at": now(),
                    **{k: v for k, v in record.items() if v not in (None, "")},
                }
                added += 1
        # Sort by IP numerically so 10.10.10.9 precedes 10.10.10.10.
        ordered = sorted(index.values(), key=lambda d: _ip_key(d["ip"]))
        _write(DEVICES_FILE, ordered)
        return added, updated


def _ip_key(ip):
    try:
        return tuple(int(part) for part in ip.split("."))
    except ValueError:
        return (999, 999, 999, 999)


def update_device(ip, patch):
    with _LOCK:
        devices = _read(DEVICES_FILE, [])
        for device in devices:
            if device["ip"] == ip:
                device.update({k: v for k, v in patch.items() if k != "ip"})
                device["updated_at"] = now()
                _write(DEVICES_FILE, devices)
                return device
        return None


def delete_devices(ips):
    """Remove devices and every downstream trace of them.

    A device deleted in one view must not survive in another. Removing only the
    device record leaves its reachability row on page 2 and its OID walk on
    page 3, so the UI contradicts itself about what is being monitored — the
    caller is also expected to regenerate the Telegraf registry, which is the
    layer that actually stops the polling.
    """
    drop = set(ips)
    with _LOCK:
        devices = _read(DEVICES_FILE, [])
        keep = [d for d in devices if d["ip"] not in drop]
        removed = len(devices) - len(keep)
        _write(DEVICES_FILE, keep)

        probe = _read(RESULTS_DIR / "probe.json", None)
        if probe and probe.get("records"):
            remaining = [r for r in probe["records"] if r["ip"] not in drop]
            if len(remaining) != len(probe["records"]):
                probe["records"] = remaining
                _write(RESULTS_DIR / "probe.json", probe)

        # The per-device OID inventory is named by IP, so removing a device is
        # simply removing its file. Inside the lock with the rest, so a
        # deletion is not observable half-applied.
        for ip in drop:
            try:
                path = _oid_file(ip)
            except ValueError:
                continue
            if path.exists():
                path.unlink()

        return removed


# --------------------------------------------------------------------------
# Subnets
# --------------------------------------------------------------------------

def list_subnets():
    with _LOCK:
        return _read(SUBNETS_FILE, [])


def save_subnets(entries):
    with _LOCK:
        _write(SUBNETS_FILE, entries)
        return entries


# --------------------------------------------------------------------------
# Run results (probe / oids), kept as the latest snapshot per kind
# --------------------------------------------------------------------------

def save_result(kind, payload):
    with _LOCK:
        _write(RESULTS_DIR / f"{kind}.json", {"saved_at": now(), **payload})


def load_result(kind):
    with _LOCK:
        return _read(RESULTS_DIR / f"{kind}.json", None)


# --------------------------------------------------------------------------
# Per-device OID inventory
# --------------------------------------------------------------------------
# One file per device, named by IP, holding ONLY what the walk returned: the
# OID, its value, and its SNMP type. Deliberately no interpretation — no MIB
# name, no metric mapping, no "is this collected". Resolution is a separate
# step against the MIBs, and mixing it in here made the file a cache of two
# unrelated things: device output, which changes when the device changes, and
# profile matching, which changes when a profile is edited. That coupling is
# why edits to a profile appeared to do nothing until the device was re-walked.
#
# A file per device rather than one big file: at the 1000-device scale in the
# requirements document a combined file runs to hundreds of MB and has to be
# rewritten in full on every walk. Per-device files keep a walk's cost
# proportional to the one device walked.

OIDS_DIR = DATA_DIR / "oids"


def _oid_file(ip):
    # IPv4 only, already validated upstream; the guard keeps a crafted value
    # from escaping the directory if that ever stops being true.
    if "/" in ip or ".." in ip:
        raise ValueError(f"refusing to use {ip!r} as a filename")
    return OIDS_DIR / f"{ip}.json"


def save_device_oids(ip, groups, entries):
    """Store a walk for one device, replacing only the groups just walked.

    Re-walking a group must replace that group's rows rather than merge into
    them: an OID that has gone away (a removed port, a pulled module) has to
    disappear, and merging by OID would leave it behind forever. Groups that
    were not part of this walk are left exactly as they were.
    """
    with _LOCK:
        existing = _read(_oid_file(ip), None) or {}
        kept = [e for e in existing.get("oids", []) if e.get("group") not in set(groups)]

        # Within a device an OID is unique. Later entries win, so a walk that
        # covers overlapping subtrees stores one row per OID, not duplicates.
        merged = {e["oid"]: e for e in kept}
        for entry in entries:
            merged[entry["oid"]] = entry

        walked = dict(existing.get("walked_groups", {}))
        for group in groups:
            walked[group] = now()

        payload = {
            "ip": ip,
            "updated_at": now(),
            "walked_groups": walked,
            "oid_count": len(merged),
            "oids": sorted(merged.values(), key=lambda e: _oid_key(e["oid"])),
        }
        _write(_oid_file(ip), payload)
        return payload


def _oid_key(oid):
    """Sort OIDs numerically per component, so .9 precedes .10."""
    out = []
    for part in oid.lstrip(".").split("."):
        out.append((0, int(part)) if part.isdigit() else (1, part))
    return out


def load_device_oids(ip):
    with _LOCK:
        return _read(_oid_file(ip), None)


def list_oid_devices():
    """Summary of every stored device walk, without loading the OID bodies.

    The page that lists devices does not need 2000 rows per device to render,
    and reading them all just to count would make the listing slow as the
    inventory grows.
    """
    with _LOCK:
        if not OIDS_DIR.is_dir():
            return []
        out = []
        for path in sorted(OIDS_DIR.glob("*.json")):
            data = _read(path, None)
            if not data:
                continue
            out.append({
                "ip": data.get("ip", path.stem),
                "updated_at": data.get("updated_at"),
                "oid_count": data.get("oid_count", len(data.get("oids", []))),
                "walked_groups": data.get("walked_groups", {}),
            })
        return sorted(out, key=lambda d: _ip_key(d["ip"]))


def delete_device_oids(ips):
    with _LOCK:
        removed = 0
        for ip in ips:
            path = _oid_file(ip)
            if path.exists():
                path.unlink()
                removed += 1
        return removed


# --------------------------------------------------------------------------
# Onboarding state — one file per device, tracking its progress through the
# probe -> walk -> resolve -> config-generate pipeline
# --------------------------------------------------------------------------
# A job (jobs.py) only holds one progress/message for its whole run, which
# cannot answer "where is device X" once a 50-device subnet onboarding job
# has finished and moved on, or after a server restart (jobs are explicitly
# in-memory only). This is durable, per-IP, and outlives the job that wrote it.

ONBOARD_DIR = DATA_DIR / "onboard"


def _onboard_file(ip):
    if "/" in ip or ".." in ip:
        raise ValueError(f"refusing to use {ip!r} as a filename")
    return ONBOARD_DIR / f"{ip}.json"


def save_onboard_state(ip, stage, detail=""):
    """Record the furthest stage this device has reached, with a timestamp.

    Stages: probed, walked, resolved, config_generated, deployed, confirmed,
    or failed:<stage>. Overwrites rather than appends — this is "where is it
    now", not a log; the job's own log already carries the history.
    """
    with _LOCK:
        payload = {"ip": ip, "stage": stage, "detail": detail, "updated_at": now()}
        _write(_onboard_file(ip), payload)
        return payload


def load_onboard_state(ip):
    with _LOCK:
        return _read(_onboard_file(ip), None)


def list_onboard_states():
    with _LOCK:
        if not ONBOARD_DIR.is_dir():
            return []
        out = []
        for path in sorted(ONBOARD_DIR.glob("*.json")):
            data = _read(path, None)
            if data:
                out.append(data)
        return sorted(out, key=lambda d: _ip_key(d["ip"]))


def merge_probe_records(records, summarise):
    """Fold a probe run into the stored reachability picture, keyed by IP.

    Replacing wholesale looks right until you discover a subnet: that run
    probes only the hosts it found, so the Reachability page would drop every
    manually added device and appear to have forgotten them. Merging keeps one
    current row per IP no matter which run last touched it — which is what
    "reachability" means to someone reading the page.
    """
    with _LOCK:
        existing = _read(RESULTS_DIR / "probe.json", None) or {}
        by_ip = {r["ip"]: r for r in existing.get("records", [])}
        for record in records:
            by_ip[record["ip"]] = record
        merged = sorted(by_ip.values(), key=lambda r: _ip_key(r["ip"]))
        payload = {"saved_at": now(), "records": merged, "summary": summarise(merged)}
        _write(RESULTS_DIR / "probe.json", payload)
        return payload
