"""FastAPI application for the monitoring web UI.

Serves the built React frontend and a small JSON API over the tooling in
pipeline/probe/. Bound to 127.0.0.1 by default — it can start SNMP sweeps
and rewrite the Telegraf registry, so it must not be reachable from the
network without a deliberate decision and something in front of it.

Long operations (subnet discovery, probes, OID walks) return a job id and
run on a thread; the UI polls /api/jobs/{id}.
"""
import ipaddress
import urllib.parse
import urllib.request
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from typing import Optional

from pydantic import BaseModel, Field

import jobs
import services
import store

app = FastAPI(title="NGT Monitoring", docs_url="/api/docs")
STATIC = Path(__file__).resolve().parent.parent / "frontend" / "dist"


# --------------------------------------------------------------------------
# Models
# --------------------------------------------------------------------------

class SubnetRequest(BaseModel):
    subnets: list[str] = Field(default_factory=list)
    save: bool = True


class ManualDevices(BaseModel):
    ips: list[str] = Field(default_factory=list)
    name: str = ""
    site: str = ""
    role: str = ""
    model: str = ""
    profile: str = ""


class DevicePatch(BaseModel):
    name: Optional[str] = None
    site: Optional[str] = None
    role: Optional[str] = None
    model: Optional[str] = None
    profile: Optional[str] = None
    notes: Optional[str] = None
    interval: Optional[str] = None
    enabled: Optional[bool] = None


class IpList(BaseModel):
    ips: list[str] = Field(default_factory=list)


class WalkRequest(BaseModel):
    ips: list[str] = Field(default_factory=list)
    groups: list[str] = Field(default_factory=list)


class GenerateRequest(BaseModel):
    verify: bool = False


class OnboardRequest(BaseModel):
    ips: list[str] = Field(default_factory=list)
    subnets: list[str] = Field(default_factory=list)
    deploy: bool = False


def valid_ips(raw):
    """Parse and de-duplicate a list of IPv4 strings, rejecting junk loudly."""
    out, seen = [], set()
    for item in raw:
        text = (item or "").strip()
        if not text:
            continue
        try:
            address = str(ipaddress.IPv4Address(text))
        except ipaddress.AddressValueError:
            raise HTTPException(400, f"{text!r} is not a valid IPv4 address")
        if address not in seen:
            seen.add(address)
            out.append(address)
    if not out:
        raise HTTPException(400, "No valid IP addresses given.")
    return out


# --------------------------------------------------------------------------
# Health / credentials
# --------------------------------------------------------------------------

@app.get("/api/status")
def status():
    try:
        creds, env = services.credentials()
        cred_label, cred_error = creds["label"], None
    except SystemExit as exc:
        cred_label, cred_error = None, str(exc)

    try:
        with urllib.request.urlopen(f"{services.VM_URL}/health", timeout=3) as response:
            vm_ok = response.status == 200
    except Exception:
        vm_ok = False

    devices = store.list_devices()
    return {
        "credentials": cred_label,
        "credentials_error": cred_error,
        "victoriametrics": vm_ok,
        "device_count": len(devices),
        "drift": services.drift(devices),
        "profiles": sorted(k for k in services.load_profiles() if not k.startswith("_")),
        "oid_groups": [
            {"name": name, "oid": oid, "description": description}
            for name, (oid, description) in services.fetch_oids.CURATED_GROUPS.items()
        ] + [{
            "name": services.ENTERPRISE_GROUP,
            "oid": f"{services.ENTERPRISE_ROOT}.<vendor>",
            "description": "the device's own vendor subtree, discovered from its sysObjectID",
        }],
    }


# --------------------------------------------------------------------------
# Subnets + devices
# --------------------------------------------------------------------------

@app.get("/api/subnets")
def get_subnets():
    return store.list_subnets()


@app.put("/api/subnets")
def put_subnets(payload: SubnetRequest):
    try:
        services.expand_subnets(payload.subnets)  # validate before saving
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    return store.save_subnets(payload.subnets)


@app.get("/api/devices")
def get_devices():
    return store.list_devices()


@app.post("/api/devices")
def add_devices(payload: ManualDevices):
    ips = valid_ips(payload.ips)
    records = [{
        "ip": ip,
        # A shared name across several IPs would be misleading, so only apply
        # it when a single device is being added.
        "name": payload.name if len(ips) == 1 else "",
        "site": payload.site, "role": payload.role,
        "model": payload.model, "profile": payload.profile,
    } for ip in ips]
    added, updated = store.upsert_devices(records, source="manual")
    return {"added": added, "updated": updated, "devices": store.list_devices()}


@app.patch("/api/devices/{ip}")
def patch_device(ip: str, payload: DevicePatch):
    patch = {k: v for k, v in payload.model_dump().items() if v is not None}
    device = store.update_device(ip, patch)
    if not device:
        raise HTTPException(404, f"{ip} is not in the device list")
    return device


@app.post("/api/devices/delete")
def remove_devices(payload: IpList):
    """Delete devices and pull them out of every downstream layer, so a
    deleted device can be re-discovered and retested completely from
    scratch — not reappear already marked walked/resolved/configured from
    stale files a previous run left behind.

    Clears: the device record, its probe result, its raw OID walk (all
    store.delete_devices()), its resolved MIB mapping and onboarding state
    (services.forget_resolution()). Then regenerates whichever config
    path(s) the REMAINING devices actually use — fleet-managed devices
    through the MIB/fleet path (pruned, so the deleted device's file is
    removed), profile-assigned devices through the profile path — so the
    polling layer follows the deletion as soon as it is deployed. Deploying
    still needs root and stays a separate step; until then Telegraf keeps
    polling the deleted device under its old, now-stale config.
    """
    ips = payload.ips
    removed = store.delete_devices(ips)
    services.forget_resolution(ips)
    devices = store.list_devices()

    # Fleet path: regenerate scoped to whatever fleet-managed devices remain.
    # If none remain, there is nothing to scope generation to, but any
    # existing fleet-signature file (including the deleted device's own) is
    # now stale and must be cleared directly — gen_fleet_config.py refuses to
    # run at all with an empty resolved-device set (see load_resolved_devices).
    remaining_fleet = [d["ip"] for d in devices if d.get("fleet_managed")]
    fleet_result = None
    if remaining_fleet:
        fleet_result = services.run_fleet_generate_to(
            services.TELEGRAF_D, ips=remaining_fleet, prune=True,
        )
    else:
        for path in services.TELEGRAF_D.glob("*.conf"):
            if services.FLEET_FILENAME_RE.match(path.name):
                path.unlink()

    # Profile path: unchanged behavior — regenerate from whatever devices
    # still pass gated_devices(), or clear the profile-path files if none do.
    rows, _skipped = services.sync_devices_registry(devices)
    profile_result = services.run_generator(verify=False) if rows else None
    if not rows:
        for path in services.TELEGRAF_D.glob("snmp_*.conf"):
            path.unlink()

    return {
        "removed": removed,
        "devices": devices,
        "fleet_generator": fleet_result,
        "profile_generator": profile_result,
        "drift": services.drift(devices),
    }


# --------------------------------------------------------------------------
# Jobs: discovery, probe, OID walk
# --------------------------------------------------------------------------

@app.post("/api/discover")
def discover(payload: SubnetRequest):
    try:
        hosts = services.expand_subnets(payload.subnets)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    if payload.save:
        store.save_subnets(payload.subnets)

    def work(job):
        job.set(0.0, f"expanding {len(payload.subnets)} subnet(s) -> {len(hosts)} address(es)")
        alive = services.nmap_sweep(hosts, job)
        job.set(0.3, f"{len(alive)} host(s) answered — probing SNMP")
        if not alive:
            return {"scanned": len(hosts), "alive": 0, "added": 0, "records": [],
                    "summary": services.summarise([]), "walked": []}
        # Probing occupies 0.3-0.65 of the bar; any device that authenticates
        # is walked immediately after, 0.65-1.0 — one continuous action, not
        # a separate manual "fetch OIDs" step. MIB mapping is still a
        # distinct, deliberate step (POST /api/mib/resolve).
        records, walked = services.probe_and_walk(
            alive, job, probe_base=0.3, probe_span=0.35, walk_base=0.65, walk_span=0.35,
        )
        summary = services.summarise(records)
        job.set(1.0, f"{summary['ok']} of {len(alive)} answered SNMPv3, "
                     f"{len(walked)} device(s) auto-walked")
        return {"scanned": len(hosts), "alive": len(alive),
                "added": len(records), "summary": summary, "records": records,
                "walked": walked}

    label = ", ".join(payload.subnets)
    return jobs.start("discover", f"Discover {label}", work).to_dict()


@app.post("/api/probe")
def probe_devices(payload: IpList):
    ips = payload.ips or [d["ip"] for d in store.list_devices()]
    if not ips:
        raise HTTPException(400, "No devices to probe — add some first.")
    ips = valid_ips(ips)

    def work(job):
        # Probing occupies 0.0-0.5; any device that authenticates over SNMP
        # is walked immediately after, 0.5-1.0 — no separate manual "fetch
        # OIDs" step. MIB mapping stays a distinct step (POST /api/mib/resolve).
        records, walked = services.probe_and_walk(
            ips, job, probe_base=0.0, probe_span=0.5, walk_base=0.5, walk_span=0.5,
        )
        summary = services.summarise(records)
        job.set(1.0, f"{summary['ok']} of {summary['total']} answered SNMPv3, "
                     f"{len(walked)} device(s) auto-walked")
        return {"summary": summary, "records": records, "walked": walked}

    return jobs.start("probe", f"Probe {len(ips)} device(s)", work).to_dict()


@app.get("/api/inventory")
def inventory():
    """Every discovered device: ICMP + SNMP status, and — for the ones that
    authenticated — who/what it is, read off the universal MIB-II system
    group (sysDescr, sysName, sysObjectID, ...) every vendor's agent answers.

    No walk or MIB resolution required for a device to appear here with a
    vendor/category guess; a device that has gone further through the
    pipeline (see /api/onboard) additionally shows its confirmed MIB family,
    which supersedes the guess.
    """
    return {"devices": services.inventory()}


@app.get("/api/probe/latest")
def probe_latest():
    """Last reachability picture, with the summary recomputed from the records.

    The counts are derived here rather than trusted from disk. A stored
    summary is a second copy of the same truth, and it goes stale the moment
    anything edits the records behind it — deleting a device did exactly that,
    leaving a total that counted a row no longer present.
    """
    stored = store.load_result("probe") or {}
    records = stored.get("records", [])
    return {**stored, "records": records, "summary": services.summarise(records)}


@app.post("/api/oids")
def walk_oids(payload: WalkRequest):
    known = [*services.fetch_oids.CURATED_GROUPS, services.ENTERPRISE_GROUP]
    groups = payload.groups or known
    unknown = [g for g in groups if g not in known]
    if unknown:
        raise HTTPException(400, f"Unknown OID group(s): {', '.join(unknown)}")

    ips = payload.ips
    if not ips:
        # Default to whatever the last probe proved reachable, so the button
        # does the sensible thing with no selection.
        latest = store.load_result("probe") or {}
        ips = [r["ip"] for r in latest.get("records", []) if r["snmp_state"] == "OK"]
    if not ips:
        raise HTTPException(400, "No SNMP-reachable devices. Run a probe first.")
    ips = valid_ips(ips)

    def work(job):
        # Persist each device as it finishes rather than at the end, so a walk
        # that fails partway keeps the devices that already completed.
        results = services.walk_devices(
            ips, groups, job,
            on_device=lambda ip, gs, entries: store.save_device_oids(ip, gs, entries),
        )
        total = sum(r["oid_count"] for r in results)
        failed = {r["ip"]: r["errors"] for r in results if r["errors"]}
        job.set(1.0, f"{total} OIDs stored across {len(results)} device(s)")
        return {"devices": results, "total": total, "errors": failed}

    return jobs.start("oids", f"Walk OIDs on {len(ips)} device(s)", work).to_dict()


@app.get("/api/oids")
def oids_index():
    """Which devices have a stored OID inventory, and how big it is."""
    return {"devices": store.list_oid_devices()}


@app.get("/api/oids/{ip}")
def oids_for_device(ip: str):
    """The raw OID inventory for one device. No MIB resolution is applied."""
    data = store.load_device_oids(valid_ips([ip])[0])
    if not data:
        raise HTTPException(404, f"No stored OID walk for {ip}. Run a walk first.")
    return data


@app.get("/api/jobs")
def list_jobs():
    return jobs.listing()


@app.get("/api/jobs/{job_id}")
def get_job(job_id: str):
    job = jobs.get(job_id)
    if not job:
        raise HTTPException(404, "No such job (jobs are lost on server restart)")
    return job.to_dict()


# --------------------------------------------------------------------------
# Telegraf
# --------------------------------------------------------------------------

@app.get("/api/profiles")
def get_profiles():
    profiles = services.load_profiles()
    return [{
        "family": family,
        "description": data.get("description", ""),
        "verified": data.get("verified", False),
        "interval": data.get("interval", ""),
        "scalars": len(data.get("scalars", [])),
        "tables": [
            {"measurement": t.get("measurement", ""), "columns": len(t.get("columns", []))}
            for t in data.get("tables", [])
        ],
        "metrics": (
            [{"field": s["field"], "oid": s.get("oid"), "mib": s.get("mib", ""),
              "unit": s.get("unit", ""), "requirement": s.get("requirement", ""),
              "kind": "scalar"} for s in data.get("scalars", [])]
            + [{"field": c["field"], "oid": c.get("oid"), "mib": c.get("mib", ""),
                "unit": c.get("unit", ""), "requirement": c.get("requirement", ""),
                "kind": t.get("measurement", "table")}
               for t in data.get("tables", []) for c in t.get("columns", [])]
        ),
    } for family, data in sorted(profiles.items())]


@app.get("/api/telegraf")
def get_telegraf():
    return {"configs": services.telegraf_configs()}


@app.post("/api/telegraf/generate")
def generate_telegraf(payload: GenerateRequest):
    devices = store.list_devices()
    rows, skipped = services.sync_devices_registry(devices)
    if not rows:
        detail = "No device passed the eligibility gate, so there is nothing to poll."
        if skipped:
            detail += " " + "; ".join(f"{s['ip']}: {s['reason']}" for s in skipped)
        detail += (
            " A device must be: enabled, have a profile assigned, be confirmed "
            "SNMP-reachable by the last probe, and have a resolved MIB mapping "
            "(walk its OIDs, then run pipeline/mib/mib_match.py)."
        )
        raise HTTPException(400, detail)

    def work(job):
        job.set(0.2, f"registry written: {len(rows)} device(s), {len(skipped)} skipped")
        if payload.verify:
            job.set(0.3, "verifying every OID against every device...")
        result = services.run_generator(verify=payload.verify)
        job.set(0.95, "generator finished" if result["ok"] else "generator failed")
        configs = services.telegraf_configs()
        job.set(1.0, f"{len(configs)} config file(s) generated" if result["ok"]
                else "generation failed — see output")
        return {"generator": result, "rows": rows, "skipped": skipped, "configs": configs}

    return jobs.start("telegraf", "Generate Telegraf config", work).to_dict()


# --------------------------------------------------------------------------
# MIB catalog and resolution
# --------------------------------------------------------------------------
# The step between a raw OID walk (webui/data/oids/<ip>.json) and a device
# being eligible for a generated Telegraf config: matching those OIDs
# against parsed vendor + standard MIBs (pipeline/mib/), which is what
# produces webui/data/resolved/<ip>.json and what gated_devices() checks
# for. Previously this had no API path at all — it had to be run by hand
# (mib_catalog.py, then mib_match.py) from a terminal.

@app.get("/api/mib/catalog")
def mib_catalog():
    """What MIBs are parsed and available to resolve against, right now."""
    return services.mib_catalog_status()


@app.post("/api/mib/catalog/build")
def mib_catalog_build():
    """(Re)parse every vendor + standard MIB file into the catalog.

    Run this once at setup, and again any time a new vendor .mib file is
    added to pipeline/mib/. Devices already resolved against the old
    catalog are not automatically re-resolved — call /api/mib/resolve
    afterwards for any device that should be checked against the rebuild.
    """
    def work(job):
        job.set(0.1, "parsing vendor and standard MIB files...")
        result = services.run_mib_catalog_build()
        status = services.mib_catalog_status()
        job.set(1.0,
                f"{len(status['mibs'])} MIB(s), {status['total_oids']} OIDs catalogued"
                if result["ok"] else "catalog build failed — see output")
        return {"generator": result, "catalog": status}

    return jobs.start("mib_catalog", "Build MIB catalog", work).to_dict()


@app.post("/api/mib/resolve")
def mib_resolve(payload: IpList):
    """Resolve one or more devices' raw OID walks against the MIB catalog.

    Requires each device to already have a stored walk
    (webui/data/oids/<ip>.json — see POST /api/oids). With no ips given,
    every device that has a walk on disk is resolved. This is what a device
    needs before it can pass the Telegraf-eligibility gate — see
    gated_devices() in services.py.
    """
    ips = payload.ips or None
    if ips:
        ips = valid_ips(ips)
        missing = [ip for ip in ips if ip not in services.walked_device_ips()]
        if missing:
            raise HTTPException(
                400,
                f"No stored OID walk for: {', '.join(missing)}. "
                "Walk the device first (POST /api/oids).",
            )

    def work(job):
        job.set(0.2, f"resolving {len(ips) if ips else 'all walked'} device(s) "
                     "against the MIB catalog...")
        result = services.run_mib_match(ips=ips)
        job.set(1.0,
                f"{len(result['resolved_devices'])} device(s) now resolved"
                if result["ok"] else "resolution failed — see output")
        return result

    label = f"Resolve {len(ips)} device(s)" if ips else "Resolve all walked devices"
    return jobs.start("mib_resolve", label, work).to_dict()


# --------------------------------------------------------------------------
# Fleet MIB config — model-grouped Telegraf configs
# --------------------------------------------------------------------------
# Distinct from /api/telegraf above (which polls by manually-assigned
# `profile` in the device registry, one config per profile FAMILY). This
# groups by RESOLVED CAPABILITY SIGNATURE instead — devices that answered
# with the exact same set of MIB objects, discovered from their own walk,
# not typed in by hand. Two units of the same model share one config file
# and one [[inputs.snmp]] block, with every matching IP in that block's
# `agents` list — adding a third identical device is one line, not a new
# file.

@app.get("/api/mib/fleet")
def mib_fleet_status():
    """Grouping report: how many resolved devices, how they group, and the
    configs currently on disk. Read-only — generates nothing."""
    resolved_ips = services.resolved_device_ips()
    report = services.run_fleet_report() if resolved_ips else None
    return {
        "resolved_devices": resolved_ips,
        "report": report,
        "configs": services.fleet_configs(),
    }


@app.post("/api/mib/fleet/generate")
def mib_fleet_generate():
    """Write the grouped per-model configs to pipeline/mib/fleet_configs/."""
    resolved_ips = services.resolved_device_ips()
    if not resolved_ips:
        raise HTTPException(
            400,
            "No device has a resolved MIB mapping yet. Walk a device's OIDs, "
            "then run pipeline/mib/mib_match.py to resolve it against the "
            "MIB catalog before generating fleet configs.",
        )

    def work(job):
        job.set(0.2, f"{len(resolved_ips)} resolved device(s) found — grouping by model...")
        result = services.run_fleet_generate()
        configs = services.fleet_configs()
        total_devices = sum(c["device_count"] for c in configs)
        job.set(1.0,
                f"{len(configs)} config file(s) covering {total_devices} device(s)"
                if result["ok"] else "generation failed — see output")
        return {"generator": result, "configs": configs}

    return jobs.start("mib_fleet", "Generate fleet MIB configs", work).to_dict()


@app.post("/api/telegraf/generate-selected")
def generate_selected(payload: IpList):
    """Generate Telegraf config for exactly the given (resolved) devices,
    written straight to telegraf/telegraf.d/ — the directory Deploy actually
    ships. Devices are grouped by resolved MIB capability signature, same as
    /api/mib/fleet/generate, but scoped to this selection and pruning any
    fleet-signature file for a device no longer selected, so re-generating a
    smaller selection does not leave a stale file polling it forever.

    An empty `ips` list means "every resolved device" — the natural "generate
    for all" action next to "generate for just these".
    """
    resolved_ips = services.resolved_device_ips()
    if not resolved_ips:
        raise HTTPException(
            400,
            "No device has a resolved MIB mapping yet. Fetch OIDs and map "
            "against MIBs first.",
        )
    ips = valid_ips(payload.ips) if payload.ips else None
    if ips:
        missing = [ip for ip in ips if ip not in resolved_ips]
        if missing:
            raise HTTPException(
                400,
                f"Not resolved yet: {', '.join(missing)}. Map against MIBs first.",
            )

    def work(job):
        target_ips = ips or resolved_ips
        label = f"{len(target_ips)} selected device(s)" if ips else f"all {len(resolved_ips)} resolved device(s)"
        job.set(0.2, f"generating config for {label}...")
        result = services.run_fleet_generate_to(services.TELEGRAF_D, ips=ips, prune=True)
        configs = services.telegraf_configs()
        generated_ips = set()
        for cfg in configs:
            generated_ips.update(cfg.get("agents", []))
        # Mark these devices fleet-managed so the drift check and a later
        # delete both know this config path — not the profile path — is what
        # is polling them, and so gated_devices() excludes them from the
        # profile path's own registry (a device must never be generated by
        # both paths at once, or Telegraf polls it twice).
        for ip in generated_ips & set(target_ips):
            store.update_device(ip, {"fleet_managed": True})
        job.set(1.0,
                f"{len(configs)} config file(s) on disk" if result["ok"]
                else "generation failed — see output")
        return {"generator": result, "configs": configs}

    return jobs.start("telegraf_selected", "Generate Telegraf config", work).to_dict()


# --------------------------------------------------------------------------
# Onboarding — probe -> walk -> resolve -> config, as one job
# --------------------------------------------------------------------------
# Composes the manual endpoints above into a single call: give it an IP, a
# list of IPs, or a subnet, and every device that makes it through ends up
# with a generated Telegraf config under telegraf/telegraf.d/ — no profile
# to assign by hand, no walk/resolve/generate buttons to click in order. The
# manual endpoints are untouched and still work for debugging a device stuck
# partway, or for the pre-existing profile-gated /api/telegraf/generate path.
#
# Deploying the result to the live Telegraf service is NOT automatic here —
# see POST /api/deploy below and its docstring for why.

@app.post("/api/onboard")
def onboard(payload: OnboardRequest):
    if not payload.ips and not payload.subnets:
        raise HTTPException(400, "Give at least one ip or subnet.")
    try:
        hosts = services.expand_subnets(payload.subnets) if payload.subnets else []
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    manual_ips = valid_ips(payload.ips) if payload.ips else []

    def work(job):
        alive = manual_ips
        if hosts:
            job.set(0.0, f"sweeping {len(hosts)} address(es)...")
            swept = services.nmap_sweep(hosts, job)
            alive = list(dict.fromkeys(manual_ips + swept))
        if not alive:
            return {"ips": [], "probed_ok": [], "states": []}
        return services.onboard_devices(alive, job, deploy=payload.deploy)

    label = ", ".join(payload.subnets + payload.ips) or "devices"
    return jobs.start("onboard", f"Onboard {label}", work).to_dict()


@app.get("/api/onboard")
def onboard_index():
    """Every device's current onboarding stage — probed/walked/resolved/
    config_generated/deployed/confirmed, or failed:<stage>."""
    return {"devices": store.list_onboard_states()}


@app.get("/api/onboard/{ip}")
def onboard_status(ip: str):
    state = store.load_onboard_state(valid_ips([ip])[0])
    if not state:
        raise HTTPException(404, f"{ip} has not been onboarded.")
    return state


# --------------------------------------------------------------------------
# Deploy — push generated config to the live Telegraf and confirm in VM
# --------------------------------------------------------------------------
# The only stage that needs root. Runs scripts/deploy-snmp-telegraf.sh via a
# locked-down `sudo -n`, permitted for the backend's service user through a
# sudoers rule scoped to exactly this script with no arguments (see
# README.md) — never wildcarded, never allowing --rollback, which
# stays a manual/human action. Blocks ~90s+ while the script itself confirms
# metrics land in VictoriaMetrics before returning, so this always runs as a
# background job, never inline in the request.

@app.post("/api/deploy")
def deploy():
    def work(job):
        job.set(0.05, "deploying (this blocks ~90s while Telegraf confirms metrics land)...")
        result = services.run_deploy(job)
        devices = store.list_devices()
        job.set(1.0, "deployed and confirmed in VictoriaMetrics" if result["ok"]
                else "deploy failed — see output")
        return {"deploy": result, "drift": services.drift(devices)}

    return jobs.start("deploy", "Deploy SNMP config to Telegraf", work).to_dict()


# --------------------------------------------------------------------------
# Metrics (VictoriaMetrics proxy)
# --------------------------------------------------------------------------

def _vm(path, params):
    url = f"{services.VM_URL}{path}?{urllib.parse.urlencode(params)}"
    try:
        with urllib.request.urlopen(url, timeout=20) as response:
            import json
            return json.loads(response.read())
    except Exception as exc:
        raise HTTPException(502, f"VictoriaMetrics query failed: {exc}")


@app.get("/api/metrics/names")
def metric_names():
    """Metric names this stack produced, grouped by measurement.

    Filtered to the SNMP/ping families rather than everything in the database
    — the host's own CPU and disk metrics are not what this UI is about.
    """
    data = _vm("/api/v1/label/__name__/values", {})
    names = [n for n in data.get("data", [])
             if n.startswith(("snmp_", "ping_", "fortigate_", "cisco_", "juniper_",
                              "f5_", "meraki_", "paloalto_"))]
    groups = {}
    for name in sorted(names):
        measurement = name.rsplit("_", 1)[0] if "_" in name else name
        for known in ("snmp_device", "snmp_interface", "snmp_sensor", "fortigate_vpn",
                      "fortigate_ha", "ping"):
            if name.startswith(known + "_") or name == known:
                measurement = known
                break
        groups.setdefault(measurement, []).append(name)
    return {"names": names, "groups": groups}


@app.get("/api/metrics/devices")
def metric_devices():
    """Device labels that belong to SNMP metrics.

    `device` is not ours alone — Telegraf's diskio input tags host block
    devices with it too, so an unfiltered label query returns dm-0, sda1 and
    friends alongside the firewalls. Restricting to a metric only the SNMP
    inputs produce keeps the filter to actual network devices.
    """
    data = _vm("/api/v1/label/device/values", {"match[]": "snmp_device_uptime"})
    in_db = data.get("data", [])

    # Names of devices we still monitor. A device is identified in metrics by
    # its `name` (the `device` tag), falling back to the IP when unnamed.
    current = {(d.get("name") or d["ip"]) for d in store.list_devices()}

    # Anything in the database but no longer in the device list is history, not
    # a live device. Returning the raw label set would put deleted devices back
    # in the filter as if nothing had happened — which is exactly how a removal
    # appears not to have worked.
    return {
        "devices": [d for d in in_db if d in current],
        "historical": [d for d in in_db if d not in current],
    }


@app.get("/api/metrics/query")
def metrics_query(query: str, minutes: int = 60, step: str = "60s"):
    import time
    end = int(time.time())
    start = end - minutes * 60
    data = _vm("/api/v1/query_range",
               {"query": query, "start": start, "end": end, "step": step})
    return data


@app.get("/api/metrics/instant")
def metrics_instant(query: str):
    return _vm("/api/v1/query", {"query": query})


# --------------------------------------------------------------------------
# Static frontend (mounted last so /api/* wins)
# --------------------------------------------------------------------------

if STATIC.exists():
    app.mount("/assets", StaticFiles(directory=str(STATIC / "assets")), name="assets")

    @app.get("/{full_path:path}")
    def spa(full_path: str):
        if full_path.startswith("api/"):
            raise HTTPException(404, "No such API route")
        index = STATIC / "index.html"
        if not index.exists():
            return JSONResponse({"error": "frontend not built"}, status_code=503)
        return FileResponse(index)
else:
    @app.get("/")
    def not_built():
        return JSONResponse(
            {"error": "frontend not built — run: cd webui/frontend && npm install && npm run build"},
            status_code=503,
        )
