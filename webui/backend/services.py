"""The work behind the API, wrapping the CLI tools this repo already has.

Nothing here reimplements probing or config generation. `pipeline/probe/`
holds the verified logic — the SNMPv3 credential handling, the OK/REJECTED/
NO AGENT classification, the OID walks, the Telegraf generator — and this
module imports it. That keeps one implementation of each behaviour, so a fix
made for the CLI reaches the UI and vice versa.

The one thing added here is subnet discovery, which the UI needs and the
targeted probe deliberately doesn't do (it reads a fixed spreadsheet).

TWO DIFFERENT INTEGRATION PATTERNS, DELIBERATELY. `pipeline/probe`'s
functions (ping, snmp_probe, snmpget, ...) are imported directly and called
per-device inside tight loops — probing 60+ devices in parallel as separate
processes would be needless overhead for calls this cheap and this frequent.
`pipeline/mib`'s tools (mib_catalog.py, mib_match.py, gen_fleet_config.py)
are instead run as subprocesses (see MIB_MAPPING_DIR below): they are
CLI-shaped batch jobs — parse a whole directory of MIB files, resolve every
walked device at once, print a human-readable report — that already have a
complete, correct `argparse` interface and write their own output files.
Importing them and re-driving their logic in-process would either duplicate
that CLI surface or require restructuring them around a library API they do
not need for their own command-line use. Subprocess keeps one implementation
of each, exactly like the import path does for pipeline/probe — the two
are the same "don't reimplement it" principle, applied to two different
shapes of existing tool.
"""
import json
import ipaddress
import re
import shutil
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import store

REPO = Path(__file__).resolve().parent.parent.parent
PROBE_DIR = REPO / "pipeline" / "probe"
sys.path.insert(0, str(PROBE_DIR))

import fetch_oids  # noqa: E402
import probe_inventory as probe  # noqa: E402

SNMP_DIR = REPO / "telegraf" / "snmp"
PROFILE_DIR = SNMP_DIR / "profiles"
DEVICES_REGISTRY = SNMP_DIR / "devices.json"
TELEGRAF_D = REPO / "telegraf" / "telegraf.d"

# Matches exactly what gen_fleet_config.py's filename_for() produces: some
# MIB-derived stem, then a bare 10-hex signature. Never matches
# snmp_<profile>.conf (gen_telegraf.py's output), snmp_ping.conf, or
# victoriametrics.conf.
FLEET_FILENAME_RE = re.compile(r"^.+_[0-9a-f]{10}\.conf$")
VM_URL = "http://127.0.0.1:8428"


def credentials():
    """The SNMPv3 profile from pipeline/probe/.env, validated."""
    env = probe.load_env(PROBE_DIR / ".env")
    return probe.build_profile(env), env


def _tuning(env):
    return {
        "snmp_timeout": int(env.get("SNMP_TIMEOUT", 2)),
        "snmp_retries": int(env.get("SNMP_RETRIES", 1)),
        "ping_count": int(env.get("PING_COUNT", 2)),
        "ping_timeout": int(env.get("PING_TIMEOUT", 1)),
        "workers": max(1, int(env.get("WORKERS", 16))),
    }


# --------------------------------------------------------------------------
# Subnet discovery
# --------------------------------------------------------------------------

def expand_subnets(cidrs):
    """CIDR strings -> a de-duplicated, ordered list of host addresses.

    Guards against a fat-finger /8: at 254 hosts per /24 a /16 is 65k probes,
    which is a long wait and a lot of traffic. The limit is a refusal rather
    than a silent truncation, so nobody concludes a network is empty when it
    was merely cut short.
    """
    LIMIT = 4096
    hosts, seen = [], set()
    for raw in cidrs:
        text = (raw or "").strip()
        if not text:
            continue
        try:
            network = ipaddress.ip_network(text, strict=False)
        except ValueError as exc:
            raise ValueError(f"{text!r} is not a valid subnet: {exc}")
        if network.version != 4:
            raise ValueError(f"{text!r}: only IPv4 subnets are supported")
        candidates = list(network.hosts()) or [network.network_address]
        if len(hosts) + len(candidates) > LIMIT:
            raise ValueError(
                f"{text} would push this sweep past {LIMIT} addresses. "
                "Split it into smaller subnets — a sweep that large takes "
                "hours and floods the path."
            )
        for address in candidates:
            key = str(address)
            if key not in seen:
                seen.add(key)
                hosts.append(key)
    if not hosts:
        raise ValueError("No subnets given.")
    return hosts


def nmap_sweep(hosts, job=None):
    """Ping-sweep with nmap where available, falling back to parallel ping.

    nmap -sn is one process for the whole range and much faster than a ping
    per host, but unprivileged nmap cannot send ICMP echo — it falls back to
    TCP probes, which miss hosts that ignore those specific ports. So the
    ping fallback is not merely a backup: when nmap lacks CAP_NET_RAW the
    plain ping path is the more accurate of the two, and is used.
    """
    have_nmap = shutil.which("nmap") is not None
    privileged = False
    if have_nmap:
        caps = subprocess.run(["getcap", shutil.which("nmap")],
                              capture_output=True, text=True)
        privileged = "cap_net_raw" in caps.stdout.lower()

    if have_nmap and privileged:
        if job:
            job.set(message=f"nmap ping sweep across {len(hosts)} address(es)")
        alive = []
        # Chunked so a huge range doesn't build a single enormous argv.
        for start in range(0, len(hosts), 256):
            chunk = hosts[start:start + 256]
            result = subprocess.run(
                ["nmap", "-sn", "-n", "-T4", "--max-retries", "1", *chunk],
                capture_output=True, text=True, timeout=900,
            )
            for line in result.stdout.splitlines():
                if line.startswith("Nmap scan report for "):
                    alive.append(line.rsplit(" ", 1)[-1].strip("()"))
            if job:
                job.set((start + len(chunk)) / len(hosts) * 0.5,
                        f"swept {start + len(chunk)}/{len(hosts)}, {len(alive)} up")
        return alive

    if job:
        job.set(message=(
            f"ICMP sweep across {len(hosts)} address(es)"
            + ("" if have_nmap else " (nmap not installed)")
            + (" — nmap lacks cap_net_raw, using ping for accuracy" if have_nmap else "")
        ))
    alive, done = [], 0
    with ThreadPoolExecutor(max_workers=64) as pool:
        for host, (up, _) in zip(hosts, pool.map(lambda h: probe.ping(h, 1, 1), hosts)):
            done += 1
            if up:
                alive.append(host)
            if job and done % 16 == 0:
                job.set(done / len(hosts) * 0.5, f"swept {done}/{len(hosts)}, {len(alive)} up")
    return alive


def snmp_probe_many(ips, job=None, base=0.0, span=1.0):
    """Full probe of a list of IPs: ping, SNMPv3, then the UDP/161 tiebreak.

    Returns one record per IP in the same shape the CLI report uses, so the
    UI and the text report describe reachability in identical terms.
    """
    creds, env = credentials()
    tune = _tuning(env)
    conf_dir = probe.make_conf_dir(creds)
    records = []
    try:
        total = max(1, len(ips))
        done = 0

        def one(ip):
            alive, ping_detail = probe.ping(ip, tune["ping_count"], tune["ping_timeout"])
            record = {
                "ip": ip,
                "ping_ok": alive,
                "ping_detail": ping_detail,
                "snmp_state": probe.SKIPPED,
                "snmp_detail": "not probed (no ICMP reply)",
                "port161": "",
                "facts": {},
            }
            if not alive:
                # Still ask SNMP: plenty of firewalls and cameras drop ICMP
                # while running an agent. The CLI gates this behind a flag;
                # in the UI it is always on, because a device that answers
                # SNMP but not ping is exactly what the user wants to find.
                pass
            state, detail, facts = probe.snmp_probe(
                ip, creds, conf_dir, tune["snmp_timeout"], tune["snmp_retries"]
            )
            record.update(snmp_state=state, snmp_detail=detail, facts=facts)
            if state == probe.SILENT:
                port = probe.udp161_state(ip, tune["snmp_timeout"])
                record["port161"] = port
                if port == probe.PORT_CLOSED:
                    record["snmp_state"] = probe.NO_AGENT
                    record["snmp_detail"] = (
                        "ICMP port-unreachable: nothing listening on UDP/161, "
                        "and the path to it is clean"
                    )
                elif port == probe.PORT_SILENT:
                    record["snmp_detail"] = (
                        "no reply on UDP/161 either — filtered, SNMP host "
                        "allowlist, or an agent ignoring unknown senders"
                    )
            return record

        with ThreadPoolExecutor(max_workers=tune["workers"]) as pool:
            for record in pool.map(one, ips):
                records.append(record)
                done += 1
                if job:
                    job.set(base + span * done / total,
                            f"probed {done}/{total} — {record['ip']} {record['snmp_state']}")
    finally:
        shutil.rmtree(conf_dir, ignore_errors=True)
    return records


def summarise(records):
    counts = {"total": len(records), "ping_ok": 0, "ok": 0, "rejected": 0,
              "no_agent": 0, "no_answer": 0, "skipped": 0}
    for record in records:
        if record["ping_ok"]:
            counts["ping_ok"] += 1
        counts[{
            probe.OK: "ok", probe.REJECTED: "rejected", probe.NO_AGENT: "no_agent",
            probe.SILENT: "no_answer", probe.SKIPPED: "skipped",
        }[record["snmp_state"]]] += 1
    return counts


def probe_and_walk(ips, job=None, probe_base=0.0, probe_span=0.5, walk_base=0.5, walk_span=0.5):
    """Probe reachability, then automatically walk every device that
    authenticated over SNMP — no separate manual "fetch OIDs" step.

    MIB mapping stays a distinct, deliberate action (mib_match.py / POST
    /api/mib/resolve) — matching walked OIDs against the catalog has a
    different lifetime (it changes when a MIB is added or the catalog is
    rebuilt, not when the device is re-probed), so it is not folded in here.
    Walking, by contrast, is cheap to always do the moment a device proves
    it will actually answer SNMP: there is no reason to make a human ask for
    it separately once authentication has already succeeded.

    Walks every curated group plus "enterprise" (the device's own vendor
    subtree, self-derived from sysObjectID) — the same default the old
    manual "Fetch OIDs" step used, so nothing about what gets captured
    regresses by making this automatic.
    """
    records = snmp_probe_many(ips, job, base=probe_base, span=probe_span)
    store.upsert_devices(
        [{"ip": r["ip"], "name": r["facts"].get("sysName", "")} for r in records],
        source="probe",
    )
    store.merge_probe_records(records, summarise)

    ok_ips = [r["ip"] for r in records if r["snmp_state"] == probe.OK]
    walk_results = []
    if ok_ips:
        if job:
            job.set(walk_base, f"fetching OIDs for {len(ok_ips)} authenticated device(s)...")
        groups = [*fetch_oids.CURATED_GROUPS, ENTERPRISE_GROUP]

        def on_device(ip, gs, entries):
            store.save_device_oids(ip, gs, entries)

        walk_results = walk_devices(
            ok_ips, groups,
            job=_ScaledJob(job, walk_base, walk_span) if job else None,
            on_device=on_device,
        )

    return records, walk_results


class _ScaledJob:
    """Rescales a walk's own 0..1 progress into a sub-range of the parent
    job's bar, so probe-then-walk reads as one continuous progress bar
    instead of jumping backward when the walk stage starts."""

    def __init__(self, job, base, span):
        self._job = job
        self._base = base
        self._span = span

    def set(self, progress=None, message=None):
        scaled = None if progress is None else self._base + self._span * progress
        self._job.set(scaled, message)


def inventory():
    """Every discovered device, ICMP + SNMP status, and — for the ones that
    authenticated — who/what it is, read straight off the universal MIB-II
    system group (sysDescr, sysName, sysObjectID, ...) every agent answers.

    This is the "what have we found" view: no OID walk, no MIB catalog, no
    resolution step required — just the last probe's stored facts plus a
    PEN/sysDescr-based vendor+category guess (identify_device(), above). A
    device that has gone further through the pipeline (walked, resolved) also
    shows its confirmed MIB family here, which supersedes the guess once it
    is known.
    """
    probe_result = store.load_result("probe") or {}
    by_ip = {r["ip"]: r for r in probe_result.get("records", [])}
    resolved_ips = set(resolved_device_ips())

    out = []
    for device in store.list_devices():
        ip = device["ip"]
        record = by_ip.get(ip, {})
        facts = record.get("facts", {})
        sys_name = facts.get("sysName", "")
        sys_descr = facts.get("sysDescr", "")
        sys_object_id = facts.get("sysObjectID", "")

        vendor, category, model_hint = identify_device(sys_object_id, sys_descr)
        family_mib = ""
        if ip in resolved_ips:
            try:
                resolved = json.loads((RESOLVED_DIR / f"{ip}.json").read_text())
                match = resolved.get("match", {})
                family_mib = match.get("family_mib", "")
                # A confirmed catalog match is a stronger signal than the
                # PEN/sysDescr guess above — prefer its family name once known.
                if match.get("sysobjectid_name"):
                    model_hint = match["sysobjectid_name"]
            except (OSError, json.JSONDecodeError):
                pass

        out.append({
            "ip": ip,
            "name": device.get("name") or sys_name or ip,
            "vendor": vendor,
            "category": category,
            "model": model_hint or device.get("model", ""),
            "site": device.get("site", ""),
            "role": device.get("role", ""),
            "ping_ok": record.get("ping_ok", False),
            "snmp_state": record.get("snmp_state", probe.SKIPPED),
            "snmp_detail": record.get("snmp_detail", "not probed yet"),
            "sys_descr": sys_descr,
            "sys_name": sys_name,
            "sys_contact": facts.get("sysContact", ""),
            "sys_location": facts.get("sysLocation", ""),
            "sys_uptime": facts.get("sysUpTime", ""),
            "sys_object_id": sys_object_id,
            "family_mib": family_mib,
            "walked": ip in walked_device_ips(),
            "resolved": ip in resolved_ips,
            "fleet_managed": bool(device.get("fleet_managed")),
            "enabled": device.get("enabled", True),
        })
    return sorted(out, key=lambda d: _inventory_ip_key(d["ip"]))


def _inventory_ip_key(ip):
    try:
        return tuple(int(part) for part in ip.split("."))
    except ValueError:
        return (999, 999, 999, 999)


# --------------------------------------------------------------------------
# OIDs and MIB mapping
# --------------------------------------------------------------------------

def load_profiles():
    """Vendor profiles, as the generator sees them, plus a flat OID index."""
    import json
    profiles = {}
    for path in sorted(PROFILE_DIR.glob("*.json")):
        profiles[path.stem] = json.loads(path.read_text())
    return profiles


ENTERPRISE_GROUP = "enterprise"
ENTERPRISE_ROOT = "1.3.6.1.4.1"
SYSOBJECTID_OID = "1.3.6.1.2.1.1.2.0"

# Hard wall-clock cap per branch during the enterprise-subtree walk — see
# fetch_oids.walk()'s wall_clock_limit param. Deliberately short: every
# branch catalog_branches() plans is meant to be a small, specific object, so
# one taking anywhere near this long means something is wrong with THIS OID
# on THIS device (a huge/unbounded table not yet in SKIP_DISCOVERY_OBJECTS),
# not that it needs more time — measured on real hardware, every legitimate
# branch answers in well under 1s.
ENTERPRISE_BRANCH_WALL_CLOCK_LIMIT = 10


# Vendor enterprise numbers whose MIBs document a subtree of objects SHARED
# across every product in that vendor's line, separate from each product's
# own tree — walked in addition to the narrow product-specific subtree below,
# never instead of it, so a device is not silently cut off from common
# objects it may genuinely implement. Fortinet's FORTINET-CORE-MIB says so
# explicitly ("fnCoreMib ::= { fortinet 100 }", with fnFortiGateMib = 101,
# fnFortiSwitchMib = 106, ... as siblings) — this is documented per-vendor
# knowledge, not a pattern assumed to hold for every vendor automatically.
VENDOR_COMMON_SUBTREE = {
    12356: "100",  # Fortinet: FORTINET-CORE-MIB
}


def enterprise_subtree(ip, creds, conf_dir, timeout, retries):
    """The device's own vendor (and, where the OID structure supports it,
    product-line) subtree(s), derived from its sysObjectID.

    Every agent reports sysObjectID as an OID inside its vendor's private
    tree — a FortiGate answers .1.3.6.1.4.1.12356.101.1.845, a FortiSwitch
    answers .1.3.6.1.4.1.12356.106.1.2484. Taking the first component under
    1.3.6.1.4.1 gives the vendor's enterprise number, so the subtree to walk
    is discovered from the device rather than configured per model — this is
    what makes the vendor half self-configuring: a Cisco or a Juniper added
    tomorrow needs no new entry here.

    The SECOND component, when present, is kept too and becomes the primary
    prefix. One enterprise number covers a vendor's entire product line —
    Fortinet's 12356 alone spans FortiGate, FortiSwitch, FortiAP, and more —
    and catalog_branches() matches by string prefix, so stopping at the bare
    vendor number pulls in every other product's OBJECT-TYPEs too. Walking a
    FortiSwitch against FortiGate's ~350 catalogued branches (on top of its
    own ~20) was measured taking minutes: every one of those wrong branches
    gets its own SNMP round-trip and mostly answers "no such object" rather
    than failing instantly, so 350 extra branches at roughly 100-250ms each
    is 30-90+ seconds of pure waste. Keeping the product-line segment narrows
    the walk to what this device could plausibly implement — with the
    vendor's documented common subtree (VENDOR_COMMON_SUBTREE, above) added
    back in whenever one is known, so genuinely shared objects are not lost
    along with the irrelevant other-product ones.

    Returns (prefixes, label) or (None, reason), where `prefixes` is a list
    ready to pass straight to catalog_branches().
    """
    value, error = probe.snmpget(ip, SYSOBJECTID_OID, creds, conf_dir, timeout, retries)
    if error or not value:
        return None, f"sysObjectID unreadable ({error or 'empty'})"

    key = value.strip().lstrip(".")
    # probe.snmpget does not pass -On, so net-snmp prints whatever symbolic
    # form its loaded MIBs allow — "SNMPv2-SMI::enterprises.12356.101.1.845"
    # rather than the numeric OID. Normalise the known prefixes back to
    # numbers instead of demanding numeric output, because which form comes
    # back depends on which MIBs happen to be installed on the host.
    SYMBOLIC = {
        "SNMPv2-SMI::enterprises.": ENTERPRISE_ROOT + ".",
        "enterprises.": ENTERPRISE_ROOT + ".",
        "iso.3.6.1.4.1.": ENTERPRISE_ROOT + ".",
    }
    for symbol, numeric in SYMBOLIC.items():
        if key.startswith(symbol):
            key = numeric + key[len(symbol):]
            break

    if not key.startswith(ENTERPRISE_ROOT + "."):
        # A few agents report a sysObjectID under mib-2 rather than their own
        # enterprise tree; there is no vendor subtree to derive in that case.
        return None, f"sysObjectID {value} is not under {ENTERPRISE_ROOT}"
    remainder = key[len(ENTERPRISE_ROOT) + 1:].split(".")
    vendor = remainder[0]
    if not vendor.isdigit():
        return None, f"cannot read a vendor number from sysObjectID {value}"

    if len(remainder) > 1 and remainder[1].isdigit():
        product = remainder[1]
        prefixes = [f"{ENTERPRISE_ROOT}.{vendor}.{product}"]
        common = VENDOR_COMMON_SUBTREE.get(int(vendor))
        label = f"enterprise {vendor}.{product}"
        if common and common != product:
            prefixes.append(f"{ENTERPRISE_ROOT}.{vendor}.{common}")
            label += f" (+ common {vendor}.{common})"
        return prefixes, label
    return [f"{ENTERPRISE_ROOT}.{vendor}"], f"enterprise {vendor}"


# --------------------------------------------------------------------------
# Vendor/category identification from the universal sysObjectID
# --------------------------------------------------------------------------
# Every SNMP agent, from any vendor, answers sysObjectID (1.3.6.1.2.1.1.2.0)
# under its own IANA-assigned Private Enterprise Number (PEN), rooted at
# 1.3.6.1.4.1.<PEN>. This table needs no MIB file and no walk — it is a
# handful of well-known PENs (registered at
# https://www.iana.org/assignments/enterprise-numbers) for the vendor
# families this project already ships profiles for, so an inventory listing
# can show "who made this" and "roughly what is it" immediately after the
# reachability probe, before any OID walk or MIB resolution has happened.
#
# A PEN identifies the VENDOR, not the product line — Fortinet's 12356 covers
# FortiGate, FortiSwitch, FortiAP and more. Where a vendor's OID tree splits
# by product under the PEN (Fortinet does: .12356.101.* is FortiGate,
# .12356.106.* is FortiSwitch), an extra path segment narrows the category;
# otherwise sysDescr's own text is the fallback signal.
VENDOR_PENS = {
    9: ("Cisco", "network"),
    12356: ("Fortinet", "security"),
    2636: ("Juniper Networks", "network"),
    25461: ("Palo Alto Networks", "security"),
    29671: ("Meraki", "network"),
    3375: ("F5 Networks", "load_balancer"),
}

# Fortinet's own OID tree distinguishes product line by the segment right
# after the PEN — this is the one vendor in scope today whose PEN alone is
# ambiguous between "firewall" and "switch", so it gets a dedicated table.
FORTINET_PRODUCTS = {
    101: ("FortiGate", "firewall"),
    106: ("FortiSwitch", "switch"),
}


def identify_device(sysobjectid, sysdescr=""):
    """Best-effort (vendor, category, model_hint) from universal OIDs alone.

    No MIB file, no catalog, no walk — just the PEN under sysObjectID (every
    agent answers this) and a few keywords in sysDescr as a fallback. This is
    deliberately coarser than pipeline/mib/mib_match.py's catalog-based
    resolution: it exists to label a device on first discovery, before it has
    been walked or resolved at all.
    """
    vendor, category, model_hint = "", "", ""
    key = (sysobjectid or "").strip().lstrip(".")
    SYMBOLIC = {
        "SNMPv2-SMI::enterprises.": ENTERPRISE_ROOT + ".",
        "enterprises.": ENTERPRISE_ROOT + ".",
        "iso.3.6.1.4.1.": ENTERPRISE_ROOT + ".",
    }
    for symbol, numeric in SYMBOLIC.items():
        if key.startswith(symbol):
            key = numeric + key[len(symbol):]
            break

    if key.startswith(ENTERPRISE_ROOT + "."):
        parts = key[len(ENTERPRISE_ROOT) + 1:].split(".")
        if parts and parts[0].isdigit():
            pen = int(parts[0])
            if pen in VENDOR_PENS:
                vendor, category = VENDOR_PENS[pen]
            if pen == 9 and len(parts) > 1 and parts[1].isdigit():
                model_hint = f"Cisco product tree 9.{parts[1]}"
            if pen == 12356 and len(parts) > 1 and parts[1].isdigit():
                product = int(parts[1])
                if product in FORTINET_PRODUCTS:
                    model_hint, category = FORTINET_PRODUCTS[product]

    if not vendor and sysdescr:
        # Coarse text fallback for a device whose PEN isn't in the table
        # above yet — the description alone can still say what it is.
        text = sysdescr.lower()
        for needle, (guess_vendor, guess_category) in {
            "fortigate": ("Fortinet", "firewall"),
            "fortiswitch": ("Fortinet", "switch"),
            "cisco": ("Cisco", "network"),
            "juniper": ("Juniper Networks", "network"),
            "paloalto": ("Palo Alto Networks", "security"),
            "palo alto": ("Palo Alto Networks", "security"),
            "linux": ("Linux host", "server"),
            "windows": ("Microsoft Windows", "server"),
        }.items():
            if needle in text:
                vendor, category = guess_vendor, guess_category
                break

    return vendor, category, model_hint


MIB_CATALOG = REPO / "pipeline" / "mib" / "output"


# Catalogued objects skipped entirely during discovery, by name: live
# per-session/per-connection tables that can hold thousands of constantly
# changing rows on a busy device. Nobody polls a session table's full
# contents for monitoring (the interesting number is a COUNT, which has its
# own scalar OID — fgSysSesCount, already in the fortigate profile), and
# walking one just to discover it is pure cost: measured on a real FortiGate,
# fgIpSessTable alone did not finish within a 10s per-branch cap while every
# other branch of the same device's tree took under 0.2s. wall_clock_limit
# below is the backstop for anything not yet known and added here.
#
# A MIB table's ENTRY (the SEQUENCE row definition, e.g. fgIpSessEntry under
# fgIpSessTable) is catalogued as its own separate OBJECT-TYPE, so skipping
# just the table's own name is not enough — the entry survives as its own
# walkable branch root and reproduces the exact same hang. Skipping is
# therefore by OID subtree (anything at-or-under a skip-listed object's OID),
# not by a single exact name match.
SKIP_DISCOVERY_OBJECTS = {
    "fgIpSessTable",  # FORTINET-FORTIGATE-MIB: live firewall session table
}


def catalog_branches(prefixes, max_branches=400):
    """Branches under any of `prefixes` that some MIB in the catalog defines.

    Blind-walking a vendor tree does not scale: the FortiGate's 12356 subtree
    is over 19,000 OIDs and does not finish in four minutes, most of it
    per-policy and per-session tables nobody wants to poll. The MIB catalog
    already says which objects exist, so the walk is aimed at those instead of
    discovering them the slow way.

    `prefixes` is a list, not a single string, so a caller can combine a
    device's narrow product-specific subtree with a vendor's separately
    documented shared/common subtree (see enterprise_subtree()) without this
    function needing to know that distinction exists.

    Returns the shallowest OIDs that cover the catalog's definitions — walking
    a parent once is far cheaper than walking each of its children, and one
    GETBULK over a table beats one per column.
    """
    if not MIB_CATALOG.is_dir():
        return []
    if isinstance(prefixes, str):
        prefixes = [prefixes]

    catalog_files = sorted(MIB_CATALOG.glob("*_oids.json"))
    loaded = []
    for path in catalog_files:
        try:
            loaded.append(json.loads(path.read_text()))
        except (json.JSONDecodeError, OSError):
            continue

    # First pass: find the OID(s) of every skip-listed object, wherever in
    # the catalog they live — a table's entry is defined right alongside its
    # table, so this only needs one pass over the same already-loaded data.
    skip_roots = []
    for data in loaded:
        for oid, entry in data.items():
            if entry.get("name") in SKIP_DISCOVERY_OBJECTS:
                skip_roots.append(oid.lstrip("."))

    def is_skipped(key):
        return any(key == root or key.startswith(root + ".") for root in skip_roots)

    defined = set()
    for data in loaded:
        for oid, entry in data.items():
            key = oid.lstrip(".")
            if not any(key.startswith(prefix + ".") for prefix in prefixes):
                continue
            # OBJECT-TYPE only. MODULE-IDENTITY and OBJECT-IDENTITY are
            # structural — FORTINET-FORTIGATE-MIB declares 12356.101 as its
            # module root, and including that makes it the shallowest ancestor
            # of everything, collapsing the whole plan back into the blind
            # 19,000-OID walk this exists to avoid.
            if entry.get("type") != "OBJECT-TYPE":
                continue
            if is_skipped(key):
                continue
            defined.add(key)
    if not defined:
        return []

    # Collapse to shallowest ancestors among the pollable objects: a table's
    # entry row covers its columns, so walking the row once beats one walk per
    # column. Scalars have no OBJECT-TYPE parent and stay as themselves.
    roots = []
    for oid in sorted(defined, key=lambda o: (o.count("."), o)):
        if not any(oid == r or oid.startswith(r + ".") for r in roots):
            roots.append(oid)
    return roots[:max_branches]


def walk_devices(ips, groups, job=None, on_device=None):
    """Walk the chosen subtrees on each IP and return the raw OIDs.

    Raw means raw: OID, value, SNMP type, and which subtree it came from.
    Nothing here decides what an OID *means* — no MIB name, no metric mapping,
    no judgement about whether it is collected. That resolution is a separate
    concern with a different lifetime (it changes when a profile or a MIB
    changes, not when the device does), so folding it in here produced a file
    that silently went stale against edits it had no way to notice.

    `on_device` is called with (ip, groups, entries) as each device finishes,
    so results are persisted per device as they arrive rather than only at the
    end — a walk over many devices is slow, and a failure partway should not
    throw away the devices that already succeeded.
    """
    creds, env = credentials()
    tune = _tuning(env)
    conf_dir = probe.make_conf_dir(creds)
    out = []
    try:
        total = max(1, len(ips) * len(groups))
        done = 0
        for ip in ips:
            entries, errors = [], {}
            for name in groups:
                if name == ENTERPRISE_GROUP:
                    prefixes, label = enterprise_subtree(
                        ip, creds, conf_dir, tune["snmp_timeout"], tune["snmp_retries"]
                    )
                    if not prefixes:
                        errors[name] = label
                        done += 1
                        if job:
                            job.set(done / total, f"{ip}: {name} skipped — {label}")
                        continue
                    # Walk the branches the MIB defines, not the whole tree.
                    branches = catalog_branches(prefixes)
                    if not branches:
                        errors[name] = (
                            f"no MIB in the catalog defines anything under "
                            f"{' or '.join(prefixes)} — add the vendor MIB and run mib_catalog.py"
                        )
                        done += 1
                        if job:
                            job.set(done / total, f"{ip}: {name} skipped — no vendor MIB")
                        continue
                    rows, error = [], None
                    for branch in branches:
                        part, err = fetch_oids.walk(
                            ip, branch, creds, conf_dir,
                            tune["snmp_timeout"], tune["snmp_retries"],
                            # Short hard cap per branch, not the 300s default.
                            # SKIP_DISCOVERY_OBJECTS handles known huge tables
                            # by name; this is the backstop for anything not
                            # yet known about — a single unexpectedly huge or
                            # constantly-changing table must not consume the
                            # whole discovery budget for every branch after
                            # it. Each branch here is meant to be a small,
                            # specific object per catalog_branches()'s own
                            # design — one genuinely taking this long is a
                            # signal something is wrong with that OID for
                            # this device, not something worth waiting out.
                            wall_clock_limit=ENTERPRISE_BRANCH_WALL_CLOCK_LIMIT,
                        )
                        rows += part
                        # "not implemented" is the normal answer for most of a
                        # vendor MIB — a MIB covers a whole product line, and
                        # any one model implements a fraction of it. Only a
                        # transport failure is worth reporting.
                        if err and "not implemented" not in err:
                            error = err
                    if job:
                        job.set(done / total, f"{ip}: {name} — {len(branches)} branches, {len(rows)} OIDs")
                else:
                    base = fetch_oids.CURATED_GROUPS[name][0]
                    rows, error = fetch_oids.walk(
                        ip, base, creds, conf_dir, tune["snmp_timeout"], tune["snmp_retries"]
                    )
                if error:
                    errors[name] = error
                for oid, raw in rows:
                    entries.append({
                        "oid": oid,
                        "value": fetch_oids.strip_type(raw),
                        "type": raw.split(":", 1)[0].strip() if ":" in raw else "",
                        "group": name,
                    })
                done += 1
                if job:
                    job.set(done / total,
                            f"{ip}: {name} — {len(rows)} OIDs" + (f" ({error})" if error else ""))
            if on_device:
                on_device(ip, groups, entries)
            out.append({"ip": ip, "oid_count": len(entries), "errors": errors})
    finally:
        shutil.rmtree(conf_dir, ignore_errors=True)
    return out


# --------------------------------------------------------------------------
# Telegraf
# --------------------------------------------------------------------------

def sync_devices_registry(devices):
    """Write the registry from the UI's device list, as JSON.

    Passes every device through gated_devices() first — reachable + SNMP
    verified in the last probe, has a resolved MIB mapping, has a profile
    and is enabled. A device that fails any check is written to `skipped`
    with the specific reason and never reaches the registry, so it can never
    end up polled by a generated Telegraf config no matter what is typed into
    the registry by hand. This is a hard gate, not a warning: the registry
    drives what Telegraf polls, and only proven-working devices belong in it.

    JSON rather than CSV: this file is a hand-off between the web backend
    and gen_telegraf.py, not something meant to be edited by hand in a
    spreadsheet — a plain array of objects is unambiguous (no quoting rules,
    no "is enabled really the string 'yes'?" parsing) and is what a future
    Postgres-backed registry will serialize as anyway, so the on-disk shape
    does not have to change again when that migration happens.
    """
    eligible, rejected = gated_devices(devices)
    rows, skipped = [], [
        {"ip": r["ip"], "reason": "; ".join(r["reasons"])} for r in rejected
    ]
    for device in eligible:
        rows.append({
            "ip": device["ip"],
            "name": device.get("name") or device["ip"],
            "profile": device["profile"],
            "site": device.get("site", ""),
            "role": device.get("role", ""),
            "model": device.get("model", ""),
            "interval": device.get("interval", ""),
            "enabled": True,
        })
    DEVICES_REGISTRY.parent.mkdir(parents=True, exist_ok=True)
    DEVICES_REGISTRY.write_text(json.dumps(rows, indent=2) + "\n")
    return rows, skipped


def run_generator(verify=False):
    cmd = [sys.executable, str(PROBE_DIR / "gen_telegraf.py")]
    if verify:
        cmd.append("--verify")
    result = subprocess.run(cmd, capture_output=True, text=True,
                            cwd=str(PROBE_DIR), timeout=900)
    return {
        "ok": result.returncode == 0,
        "exit_code": result.returncode,
        "stdout": result.stdout,
        "stderr": result.stderr,
    }


def registry_ips():
    """IPs currently in telegraf/snmp/devices.json (what generation last saw)."""
    if not DEVICES_REGISTRY.exists():
        return []
    try:
        rows = json.loads(DEVICES_REGISTRY.read_text())
    except json.JSONDecodeError:
        return []
    return [
        row["ip"].strip() for row in rows
        if row.get("ip", "").strip() and row.get("enabled", True)
    ]


def deployed_ips():
    """IPs Telegraf is actually polling right now, read from /etc/telegraf.

    This is the layer that matters and the one most likely to be stale: the UI
    can regenerate config all day, but until it is deployed Telegraf keeps
    polling whatever it was last given — which is how a deleted device carries
    on writing fresh metrics and reappears on the telemetry page.
    """
    live = Path("/etc/telegraf/telegraf.d")
    if not live.is_dir():
        return None  # unreadable or absent; say so rather than imply "none"
    found = []
    try:
        for path in sorted(live.glob("snmp_*.conf")):
            for match in re.finditer(r'agents\s*=\s*\[\s*"udp://([^:\]"]+)', path.read_text()):
                found.append(match.group(1))
    except OSError:
        return None
    return sorted(set(found))


def drift(devices):
    """Where the layers disagree about which devices are monitored.

    Three sources of truth exist and they drift independently: the UI's device
    list, the generated registry, and what is deployed under /etc/telegraf.
    Surfacing the difference is the whole point — silent divergence is what
    makes a removed device keep showing up in the graphs.

    A fleet-managed device (auto-onboarded — see onboard_devices()) is
    deliberately absent from telegraf/snmp/devices.json; it is polled by a
    pipeline/mib/gen_fleet_config.py block instead, so it is wanted overall
    but excluded from the profile-registry half of this comparison.
    """
    enabled_devices = [d for d in devices if d.get("enabled", True)]
    wanted = {d["ip"] for d in enabled_devices}  # overall "should be monitored somehow"
    profile_wanted = {d["ip"] for d in enabled_devices
                       if d.get("profile") and not d.get("fleet_managed")}
    registry = set(registry_ips())
    live = deployed_ips()

    out = {
        "registry_stale": sorted(profile_wanted ^ registry),
        "deployed_unknown": None,
        "deploy_readable": live is not None,
    }
    if live is not None:
        # Only report devices being polled that we no longer want at all.
        # Extra generated-but-not-deployed entries are covered by
        # registry_stale for the profile path, and fleet configs are a
        # separate file set this function does not (yet) diff against /etc.
        out["deployed_unknown"] = sorted(set(live) - wanted)
        out["deployed"] = live
    return out


def telegraf_configs():
    """The generated files, plus whether each is live in /etc/telegraf.

    Covers both naming conventions written into telegraf/telegraf.d/:
    snmp_<profile>.conf from gen_telegraf.py (the profile-driven path) and
    <family>_<sig>.conf from gen_fleet_config.py (the auto-onboard/fleet
    path) — a file in only one of the two patterns was invisible here and to
    onboard_devices()'s own generated-IP detection.
    """
    out = []
    paths = set(TELEGRAF_D.glob("snmp_*.conf")) | {
        p for p in TELEGRAF_D.glob("*.conf") if FLEET_FILENAME_RE.match(p.name)
    }
    for path in sorted(paths):
        deployed = Path("/etc/telegraf/telegraf.d") / path.name
        try:
            live = deployed.exists() and deployed.read_text() == path.read_text()
        except OSError:
            live = None  # unreadable (permissions) — say so rather than guess
        content = path.read_text()
        out.append({
            "name": path.name,
            "content": content,
            "bytes": path.stat().st_size,
            "deployed": live,
            "agents": re.findall(r'"udp://([^:"]+):', content),
        })
    return out


# --------------------------------------------------------------------------
# Fleet MIB config — model-grouped Telegraf configs from resolved devices
# --------------------------------------------------------------------------
# pipeline/mib/gen_fleet_config.py groups devices by capability
# signature (same MIB family + identical set of resolved object names) and
# writes ONE Telegraf config per group, with every matching device's address
# in that block's `agents = [...]`. Three identical switches poll from one
# block, not three; a fourth identical switch adds one line to that block's
# agents list, not a new block or a new file.

MIB_MAPPING_DIR = REPO / "pipeline" / "mib"
FLEET_CONFIG_SCRIPT = MIB_MAPPING_DIR / "gen_fleet_config.py"
FLEET_CONFIG_DIR = MIB_MAPPING_DIR / "fleet_configs"
RESOLVED_DIR = Path(__file__).resolve().parent.parent / "data" / "resolved"
WALKED_DIR = Path(__file__).resolve().parent.parent / "data" / "oids"


def resolved_device_ips():
    """IPs with a stored resolved MIB mapping (data/resolved/<ip>.json)."""
    if not RESOLVED_DIR.is_dir():
        return []
    return sorted(p.stem for p in RESOLVED_DIR.glob("*.json"))


def forget_resolution(ips):
    """Remove stored MIB resolutions and onboarding state for these IPs.

    store.delete_devices() already clears the device record, its probe
    result, and its raw OID walk — those three live under store.py's own
    DATA_DIR paths. Resolved mappings (RESOLVED_DIR, above) and onboarding
    state (store.ONBOARD_DIR) are the two per-device files store.py doesn't
    own, so deleting a device to "retest from scratch" needs this alongside
    it — otherwise the device would come back marked resolved/config_generated
    from stale files the moment it is re-added and re-probed, with no walk or
    mapping actually having happened yet in this run.
    """
    for ip in ips:
        for path in (RESOLVED_DIR / f"{ip}.json", store.ONBOARD_DIR / f"{ip}.json"):
            path.unlink(missing_ok=True)


def walked_device_ips():
    """IPs with a stored raw OID walk (data/oids/<ip>.json) — see store.py's
    OIDS_DIR, which owns writing these; this only reads the same location to
    check what mib_match.py has something to resolve."""
    if not WALKED_DIR.is_dir():
        return []
    return sorted(p.stem for p in WALKED_DIR.glob("*.json"))


PROBE_RESULT_PATH = Path(__file__).resolve().parent.parent / "data" / "results" / "probe.json"


def gated_devices(devices):
    """The subset of the registry actually eligible for Telegraf config.

    Three checks, all required, none optional:

      1. REACHABLE + SNMP-VERIFIED — the last probe recorded snmp_state ==
         "OK" for this IP. A device that only ever answered ping, or never
         answered SNMP at all (auth failure, wrong community, dead agent),
         does not pass. This is read from the actual last probe run, not
         assumed from the registry — a device can be "enabled" in the UI
         and still be completely unreachable, which is exactly the bug this
         gate exists to close (a dead Access Point had a stray Cisco IOS-XE
         config deployed against it and errored every cycle).

      2. HAS A RESOLVED MIB MAPPING — data/resolved/<ip>.json exists, which
         only happens after mib_match.py has actually matched this device's
         walked OIDs against a real MIB in the catalog and confirmed the
         match (see README.md). A device with a profile
         "assigned" by hand in the UI but no resolved mapping has not been
         proven to have working OIDs for that profile — it has been asserted
         to, which is not the same thing.

      3. HAS A PROFILE ASSIGNED AND IS ENABLED — the existing, pre-existing
         check: something has to tell the generator which OIDs to poll, and
         a disabled device should not be re-enabled by this gate.

    Returns (eligible, rejected) — rejected carries the specific reason so a
    device that fails silently disappearing from the config is never the
    outcome; it is always visible why.
    """
    probe_data = None
    try:
        if PROBE_RESULT_PATH.exists():
            probe_data = json.loads(PROBE_RESULT_PATH.read_text())
    except (json.JSONDecodeError, OSError):
        probe_data = None

    probe_state = {}
    if probe_data:
        for record in probe_data.get("records", []):
            probe_state[record["ip"]] = record.get("snmp_state", "")

    resolved = set(resolved_device_ips())

    eligible, rejected = [], []
    for device in devices:
        ip = device["ip"]
        reasons = []

        if device.get("fleet_managed"):
            reasons.append(
                "polled via the fleet/MIB-driven config instead — set by "
                "auto-onboarding; see /api/mib/fleet"
            )
        if not device.get("enabled", True):
            reasons.append("disabled in the UI")
        if not device.get("profile"):
            reasons.append("no profile assigned")

        state = probe_state.get(ip)
        if state != "OK":
            reasons.append(
                f"not SNMP-verified reachable (last probe: {state or 'never probed'})"
            )

        if ip not in resolved:
            reasons.append(
                "no resolved MIB mapping — walk its OIDs and run mib_match.py "
                "before it can be trusted to poll correctly"
            )

        if reasons:
            rejected.append({"ip": ip, "reasons": reasons})
        else:
            eligible.append(device)

    return eligible, rejected


MIB_CATALOG_SCRIPT = MIB_MAPPING_DIR / "mib_catalog.py"
MIB_MATCH_SCRIPT = MIB_MAPPING_DIR / "mib_match.py"


def mib_catalog_status():
    """What the MIB catalog currently holds, without rebuilding it."""
    result = subprocess.run(
        [sys.executable, str(MIB_CATALOG_SCRIPT), "--list"],
        capture_output=True, text=True, cwd=str(MIB_MAPPING_DIR), timeout=60,
    )
    mibs = []
    total = 0
    for line in result.stdout.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].isdigit() and parts[0] not in ("MIB", "total"):
            mibs.append({"name": parts[0], "oid_count": int(parts[1])})
        elif len(parts) == 2 and parts[0] == "total":
            total = int(parts[1])
    return {
        "ok": result.returncode == 0,
        "mibs": mibs,
        "total_oids": total,
        "stdout": result.stdout,
        "stderr": result.stderr,
    }


def run_mib_catalog_build():
    """(Re)parse every vendor + standard MIB into output/*_oids.json.

    Run this after adding a new vendor .mib file, or if the standard MIBs on
    this host change (a net-snmp package upgrade, for instance). Devices
    already resolved against the OLD catalog are not automatically
    re-resolved — run run_mib_match afterwards for any device you want
    checked against the rebuilt catalog.
    """
    result = subprocess.run(
        [sys.executable, str(MIB_CATALOG_SCRIPT)],
        capture_output=True, text=True, cwd=str(MIB_MAPPING_DIR), timeout=300,
    )
    return {
        "ok": result.returncode == 0,
        "exit_code": result.returncode,
        "stdout": result.stdout,
        "stderr": result.stderr,
    }


def run_mib_match(ips=None):
    """Resolve one or more devices' raw OID walks against the MIB catalog.

    This is the step that turns webui/data/oids/<ip>.json (raw walk output)
    into webui/data/resolved/<ip>.json (named, typed, MIB-matched) — the
    prerequisite gated_devices() checks for before a device can appear in a
    generated Telegraf config. Without this wired in, resolving a device was
    a manual, undocumented step outside the UI; this is what closes that gap.
    """
    cmd = [sys.executable, str(MIB_MATCH_SCRIPT)]
    for ip in (ips or []):
        cmd += ["--ip", ip]
    result = subprocess.run(
        cmd, capture_output=True, text=True, cwd=str(MIB_MAPPING_DIR), timeout=600,
    )
    return {
        "ok": result.returncode == 0,
        "exit_code": result.returncode,
        "stdout": result.stdout,
        "stderr": result.stderr,
        "resolved_devices": resolved_device_ips(),
    }


def run_fleet_report():
    """Show the model grouping without writing any files (--report)."""
    result = subprocess.run(
        [sys.executable, str(FLEET_CONFIG_SCRIPT), "--report"],
        capture_output=True, text=True, cwd=str(MIB_MAPPING_DIR), timeout=300,
    )
    return {
        "ok": result.returncode == 0,
        "exit_code": result.returncode,
        "stdout": result.stdout,
        "stderr": result.stderr,
    }


def run_fleet_generate():
    """Actually write the grouped configs to pipeline/mib/fleet_configs/."""
    result = subprocess.run(
        [sys.executable, str(FLEET_CONFIG_SCRIPT)],
        capture_output=True, text=True, cwd=str(MIB_MAPPING_DIR), timeout=300,
    )
    return {
        "ok": result.returncode == 0,
        "exit_code": result.returncode,
        "stdout": result.stdout,
        "stderr": result.stderr,
    }


def fleet_configs():
    """The generated per-model config files, with their device groupings."""
    out = []
    if not FLEET_CONFIG_DIR.is_dir():
        return out
    for path in sorted(FLEET_CONFIG_DIR.glob("*.conf")):
        text = path.read_text()
        agents = re.findall(r'"udp://([^:"]+):', text)
        family_match = re.search(r"Model group\s*:\s*(\S+)", text)
        sig_match = re.search(r"signature\s+([0-9a-f]+)\)", text)
        out.append({
            "name": path.name,
            "content": text,
            "bytes": path.stat().st_size,
            "mib_family": family_match.group(1) if family_match else "",
            "signature": sig_match.group(1) if sig_match else "",
            "agents": agents,
            "device_count": len(agents),
        })
    return out


def run_fleet_generate_to(out_dir, ips=None, prune=False):
    """Like run_fleet_generate(), but writing straight to `out_dir`.

    Used by the onboarding chain to write directly into telegraf/telegraf.d/
    — the directory deploy-snmp-telegraf.sh actually ships — instead of
    pipeline/mib/fleet_configs/, which is a separate, review-only location
    with no deploy path of its own.

    `ips`, when given, scopes generation to exactly those devices rather than
    every resolved device on disk — onboarding a new device must not silently
    (re)generate a fleet config for some other, unrelated resolved device that
    was never marked fleet-managed and is still intentionally polled via the
    profile path; doing so created exactly that duplicate-polling overlap the
    first time this was tested.

    `prune=True` passes --prune, removing fleet config files this run did not
    write — needed in telegraf/telegraf.d/ (a live, shared directory) so a
    device whose capability signature changes does not leave its old file
    behind polling forever alongside the new one. Never used against
    pipeline/mib/fleet_configs/, the review-only default output location.
    """
    cmd = [sys.executable, str(FLEET_CONFIG_SCRIPT), "--out-dir", str(out_dir)]
    for ip in (ips or []):
        cmd += ["--ip", ip]
    if prune:
        cmd.append("--prune")
    result = subprocess.run(
        cmd, capture_output=True, text=True, cwd=str(MIB_MAPPING_DIR), timeout=300,
    )
    return {
        "ok": result.returncode == 0,
        "exit_code": result.returncode,
        "stdout": result.stdout,
        "stderr": result.stderr,
    }


# --------------------------------------------------------------------------
# Onboarding — the full probe -> walk -> resolve -> config chain, as one call
# --------------------------------------------------------------------------
# Everything above this point is a stage a human could already trigger one at
# a time. This composes those same functions into a per-device pipeline: give
# it an IP or a subnet, walk away, and every device that makes it through
# ends up with a generated (but not yet deployed) Telegraf config. Deploying
# — touching /etc/telegraf and restarting the live service — is a separate,
# deliberate step (run_deploy, below), not folded into this by design: an
# unreviewed subnet sweep should not be able to restart production polling
# for every already-monitored device as a side effect.

_GENERATE_LOCK = threading.Lock()


def ensure_mib_catalog(job=None):
    """Build the MIB catalog if it doesn't exist yet, otherwise leave it alone.

    Only closes the gap of "catalog never built" — a brand-new vendor whose
    .mib file was never added to pipeline/mib/ still resolves nothing, and
    that failure is surfaced per-device by onboard_devices(), not fixed here.
    """
    status = mib_catalog_status()
    if status["mibs"]:
        return {"ok": True, "skipped": True, "catalog": status}
    if job:
        job.set(message="no MIB catalog found — building it now...")
    result = run_mib_catalog_build()
    return {"ok": result["ok"], "skipped": False, "build": result,
            "catalog": mib_catalog_status()}


def auto_assign_profile(ip, family_mib):
    """Set device.profile from its resolved MIB family, unless already set.

    Never overwrites a profile a human chose deliberately — this only fills
    in the blank so the device shows something meaningful in the UI and
    remains informative for the manual /api/telegraf/generate gate, which
    still reads `profile` even though the auto-onboard flow's actual config
    generation goes through the fleet path, not gated_devices().
    """
    device = store.get_device(ip)
    if device and not device.get("profile"):
        stem = family_mib.lower().replace("fortinet-", "").replace("-mib", "")
        store.update_device(ip, {"profile": stem})


def onboard_devices(ips, job=None, deploy=False):
    """Drive one or more IPs through the full pipeline as one job.

    Stages per device, tracked in store.save_onboard_state(): probed ->
    walked -> resolved -> config_generated -> (deployed -> confirmed, only if
    deploy=True). A device failing one stage does not block the others —
    49 of 50 devices in a subnet onboarding are not held hostage by 1 bad
    device — it is simply marked failed:<stage> with the reason.
    """
    ips = list(dict.fromkeys(ips))  # de-dup, keep order
    total_stages = 4
    stage_span = 1.0 / total_stages

    def progress(stage_index, done, total, message):
        if job:
            job.set(stage_index * stage_span + stage_span * (done / max(1, total)), message)

    # Stage 1: probe (ICMP + SNMPv3 + UDP161 tiebreak).
    if job:
        job.set(0.0, f"probing {len(ips)} device(s)...")
    records = snmp_probe_many(ips, job, base=0.0, span=stage_span)
    store.upsert_devices(
        [{"ip": r["ip"], "name": r["facts"].get("sysName", "")} for r in records],
        source="onboard",
    )
    store.merge_probe_records(records, summarise)

    ok_ips = []
    for r in records:
        if r["snmp_state"] == "OK":
            ok_ips.append(r["ip"])
            store.save_onboard_state(r["ip"], "probed")
        else:
            store.save_onboard_state(r["ip"], "failed:probe", r["snmp_detail"])

    if not ok_ips:
        return {"ips": ips, "probed_ok": [], "states": [store.load_onboard_state(ip) for ip in ips]}

    # Ensure a MIB catalog exists before walking — a brand-new install with
    # no catalog yet would otherwise have every device fail resolution with
    # no clear reason why.
    ensure_mib_catalog(job)

    # Stage 2: OID walk (enterprise subtree, aimed via the MIB catalog).
    walked_ips = []

    def on_walked(ip, groups, entries):
        store.save_device_oids(ip, groups, entries)
        walked_ips.append(ip)
        store.save_onboard_state(ip, "walked")

    walk_results = walk_devices(
        ok_ips, [ENTERPRISE_GROUP], job, on_device=on_walked,
    )
    for r in walk_results:
        if r["ip"] not in walked_ips or r["oid_count"] == 0:
            reason = "; ".join(f"{k}: {v}" for k, v in r["errors"].items()) or "no OIDs walked"
            store.save_onboard_state(r["ip"], "failed:walk", reason)
    walked_ips = [ip for ip in walked_ips
                  if store.load_onboard_state(ip)["stage"] == "walked"]

    if not walked_ips:
        return {"ips": ips, "probed_ok": ok_ips, "walked_ok": [],
                "states": [store.load_onboard_state(ip) for ip in ips]}

    # Stage 3: MIB match/resolve.
    if job:
        job.set(2 * stage_span, f"resolving {len(walked_ips)} device(s) against the MIB catalog...")
    match_result = run_mib_match(ips=walked_ips)
    resolved_now = set(match_result["resolved_devices"]) & set(walked_ips)
    for ip in walked_ips:
        if ip in resolved_now:
            store.save_onboard_state(ip, "resolved")
        else:
            store.save_onboard_state(
                ip, "failed:resolve",
                "no MIB in the catalog covers this device's vendor subtree — "
                "add the vendor's .mib file to pipeline/mib/ and rebuild the catalog",
            )

    if not resolved_now:
        return {"ips": ips, "probed_ok": ok_ips, "walked_ok": walked_ips, "resolved_ok": [],
                "states": [store.load_onboard_state(ip) for ip in ips]}

    for ip in resolved_now:
        resolved = json.loads((RESOLVED_DIR / f"{ip}.json").read_text())
        family_mib = resolved.get("match", {}).get("family_mib", "")
        if family_mib:
            auto_assign_profile(ip, family_mib)

    # Stage 4: generate config, straight into telegraf/telegraf.d/ — the fleet
    # path is used here (not gated_devices()/gen_telegraf.py) specifically
    # because it is the one with the auto-select-everything-resolved fallback,
    # and it derives grouping from the resolved MIB match rather than a
    # human-assigned profile.
    if job:
        job.set(3 * stage_span, f"generating config for {len(resolved_now)} device(s)...")
    already_fleet_managed = {d["ip"] for d in store.list_devices() if d.get("fleet_managed")}
    fleet_scope = sorted(resolved_now | already_fleet_managed)
    with _GENERATE_LOCK:
        # --prune removes fleet config files this run's device set no longer
        # needs (a signature that changed, or a device dropped from scope) —
        # see gen_fleet_config.py's --prune flag. Without it, a device whose
        # capability signature changes leaves its OLD file behind polling
        # forever alongside the new one.
        generate_result = run_fleet_generate_to(TELEGRAF_D, ips=fleet_scope, prune=True)
        configs = telegraf_configs()
        generated_ips = set()
        for cfg in configs:
            generated_ips.update(re.findall(r'"udp://([^:"]+):', cfg["content"]))

        # A device already polled by the old profile-driven path (gen_telegraf.py
        # -> snmp_<profile>.conf) would otherwise end up in TWO config blocks —
        # its old one and the new fleet one — and Telegraf would poll it twice.
        # Onboarding takes over: mark it fleet-managed so gated_devices() drops
        # it from the profile registry, then regenerate that path so its old
        # block is removed. Devices never auto-onboarded are untouched.
        newly_fleet_managed = generated_ips & resolved_now
        if newly_fleet_managed:
            for ip in newly_fleet_managed:
                store.update_device(ip, {"fleet_managed": True})
            sync_devices_registry(store.list_devices())
            run_generator(verify=False)

    for ip in resolved_now:
        if ip in generated_ips:
            store.save_onboard_state(ip, "config_generated")
        else:
            store.save_onboard_state(
                ip, "failed:config",
                "resolved but no object survived selection, or generation failed — "
                "see the fleet generate output",
            )

    result = {
        "ips": ips,
        "probed_ok": ok_ips,
        "walked_ok": walked_ips,
        "resolved_ok": sorted(resolved_now),
        "config_generated": sorted(generated_ips & resolved_now),
        "generator": generate_result,
        "states": [store.load_onboard_state(ip) for ip in ips],
        "drift": drift(store.list_devices()),
    }

    if deploy:
        if job:
            job.set(0.95, "deploying to live Telegraf (this blocks ~90s while it confirms metrics land)...")
        deploy_result = run_deploy(job)
        result["deploy"] = deploy_result
        for ip in result["config_generated"]:
            store.save_onboard_state(
                ip, "confirmed" if deploy_result["ok"] else "failed:deploy",
                "" if deploy_result["ok"] else deploy_result["stderr"] or deploy_result["stdout"],
            )
        result["states"] = [store.load_onboard_state(ip) for ip in ips]

    return result


# --------------------------------------------------------------------------
# Deploy — push generated config to the live Telegraf and confirm in VM
# --------------------------------------------------------------------------
# The one stage that needs root: writing /etc/default/telegraf and
# /etc/telegraf/telegraf.d, then `systemctl restart telegraf`. Gated behind a
# locked-down sudoers rule (see README.md) that allows exactly this
# script, no arguments, for the backend's service user — never invoked
# implicitly by onboarding a subnet, only when deploy=True is explicitly
# requested or /api/deploy is called directly.

DEPLOY_SCRIPT = REPO / "scripts" / "deploy-snmp-telegraf.sh"


def run_deploy(job=None):
    """Invoke the sudo-gated deploy script. Blocks ~90s+ for its own metrics
    confirmation wait — call this from a background job, never a request
    handler directly."""
    try:
        result = subprocess.run(
            ["sudo", "-n", str(DEPLOY_SCRIPT)],
            capture_output=True, text=True, cwd=str(REPO), timeout=180,
        )
    except subprocess.TimeoutExpired as exc:
        return {"ok": False, "exit_code": None,
                "stdout": exc.stdout or "", "stderr": (exc.stderr or "") +
                "\ndeploy script exceeded the 180s timeout"}
    return {
        "ok": result.returncode == 0,
        "exit_code": result.returncode,
        "stdout": result.stdout,
        "stderr": result.stderr,
    }
