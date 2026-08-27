#!/usr/bin/env python3
"""Generate Telegraf configs across the whole device fleet, one file per model.

gen_device_config.py answers "what config does this one device need". This
answers the harder question the user actually has: across every resolved
device, which ones are the *same model*, and how do N identical switches end
up polled by ONE config file instead of N near-duplicate ones.

WHY "SAME MODEL" CANNOT BE A TYPED FIELD
-----------------------------------------
The device registry has a free-text `model` column, but nothing enforces it —
two FortiSwitch 248E-FPOE units could be typed "248E", "FS-248E-FPOE", or left
blank, and the config would never know they match. So sameness is derived from
what was actually measured: the device's resolved MIB mapping.

THE SIGNATURE
--------------
Two devices are "the same model" for config purposes when they match on:

  1. family_mib       — which vendor MIB governs them (from sysObjectID)
  2. capability set   — the exact set of MIB object NAMES they implement

(1) alone is too coarse: FORTINET-FORTIGATE-MIB covers every FortiGate ever
sold, from an 80F to a 3700F, and a 3700F implements chassis/blade objects an
80F does not have at all. (2) alone is too fragile: comparing raw OID lists
would also compare row counts (44 vs 48 ports) and instance indices, which
differ between otherwise-identical units and have nothing to do with what
config they need. Comparing the NAME SET — not the per-row OIDs, not counts —
is what "same capability shape" actually means, and it is exactly what decides
whether one config's field list is valid for both devices.

The signature is a short hash of (family_mib, sorted(capability names)), and
it is deterministic: same capability set -> same signature, every time,
independent of IP, hostname, or the order devices were walked.

GROUPING AND SHARED CONFIG
----------------------------
All devices with the same signature go into ONE [[inputs.snmp]] block, with
their addresses listed together in `agents = [...]`. Telegraf's snmp input
supports exactly this — one block, many agents, each polled independently and
tagged with its own `source`/`agent_host` — so N identical switches genuinely
need N-1 fewer blocks, not N.

The field/table list for a group is the SELECTED objects each member device
resolved, restricted to names every member of the group actually implements
(the intersection). A name only one of three otherwise-identical switches
happens to expose would otherwise be declared for switches that cannot answer
it — harmless in practice (Telegraf just gets no value back for that agent)
but not something this generator should claim as fact.

One file is written per signature: fleet_configs/<mib_family>_<sig8>.conf.
Adding a fourth identical switch means adding one line to `agents`, not a new
block, not a new file.

Usage:
    ./gen_fleet_config.py --select-dir selection/          # all resolved devices
    ./gen_fleet_config.py --ip 172.17.0.1 --ip 172.17.0.2 --select-dir selection/
    ./gen_fleet_config.py --select-dir selection/ --report  # show grouping, write nothing
    ./gen_fleet_config.py --select-dir selection/ --out-dir fleet_configs/
"""
import argparse
import hashlib
import json
import re
import sys
from collections import OrderedDict, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
RESOLVED = HERE.parent.parent / "webui" / "data" / "resolved"  # pipeline/mib -> pipeline -> repo root -> webui/data
CATALOG = HERE / "output"
SELECTION_DIR = HERE / "selection"
DEFAULT_OUT = HERE / "fleet_configs"

TAG_HINTS = {"ifName", "ifAlias", "ifDescr", "ifIndex", "entPhysicalName",
             "entPhysicalDescr", "fgVpnTunEntPhase1Name", "fgVpnTunEntPhase2Name",
             "fgHaStatsSerial", "fgHaStatsHostname", "fgIntfName",
             # sysName: without this, the device's own configured hostname is
             # emitted as a plain [[inputs.snmp.field]], and Telegraf's SNMP
             # input cannot store a string as a numeric field value — it
             # silently coerces it to 0. Tagging it here is per-AGENT, not a
             # single static value shared across the block's several agents
             # (unlike the deliberately-omitted static `device` tag below):
             # Telegraf polls and tags each agent independently, so sysName
             # becomes each series' own real hostname, the same mechanism
             # that already makes ifName/ifAlias work as per-row tags.
             "sysName"}


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------

def load_resolved_devices(ips=None):
    """{ip -> resolved payload} for every device with a stored resolution."""
    if not RESOLVED.is_dir():
        sys.exit(f"No resolved devices in {RESOLVED}. Run mib_match.py first.")
    devices = {}
    paths = sorted(RESOLVED.glob("*.json"))
    if ips:
        wanted = set(ips)
        paths = [p for p in paths if p.stem in wanted]
        missing = wanted - {p.stem for p in paths}
        if missing:
            sys.exit(f"No resolved mapping for: {', '.join(sorted(missing))}. "
                     "Walk + ./mib_match.py first.")
    for path in paths:
        try:
            devices[path.stem] = json.loads(path.read_text())
        except json.JSONDecodeError as exc:
            print(f"  warning: {path.name} is not valid JSON ({exc}) — skipped", file=sys.stderr)
    if not devices:
        sys.exit("No resolved devices found.")
    return devices


def load_catalog_index():
    by_name, by_oid = {}, {}
    for path in sorted(CATALOG.glob("*_oids.json")):
        try:
            data = json.loads(path.read_text())
        except json.JSONDecodeError:
            continue
        for oid, entry in data.items():
            key = oid.lstrip(".")
            by_oid[key] = entry
            name = entry.get("name")
            if name and name not in by_name:
                by_name[name] = (key, entry)
    return by_name, by_oid


def device_capability_names(resolved):
    """The set of MIB object names this device actually answered for.

    This is the raw material of the signature: not OIDs (those carry per-row
    instance indices that differ between identical units with different port
    counts), just which named objects exist on the wire for this device.
    """
    return frozenset(
        entry["name"] for entry in resolved.get("oids", [])
        if entry.get("resolved") and entry.get("name")
    )


def signature_of(family_mib, capability_names):
    """Deterministic short signature for (family, capability set).

    sha1 over the sorted name list, truncated to 10 hex chars — long enough
    that two genuinely different capability sets never collide by accident in
    a fleet of any realistic size, short enough to stay in a filename.
    """
    payload = family_mib + "\n" + "\n".join(sorted(capability_names))
    return hashlib.sha1(payload.encode()).hexdigest()[:10]


# ---------------------------------------------------------------------------
# Selection (reused from gen_device_config.py's approach)
# ---------------------------------------------------------------------------

def read_selection(path):
    names = []
    for line in Path(path).read_text().splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            names.append(line)
    if not names:
        sys.exit(f"{path} lists no object names.")
    return names


def expand_selection(names, by_name, by_oid):
    wanted, unknown = set(), []
    for name in names:
        hit = by_name.get(name)
        if not hit:
            unknown.append(name)
            continue
        oid, entry = hit
        children = [
            child.get("name") for child_oid, child in by_oid.items()
            if child_oid.startswith(oid + ".") and child.get("type") == "OBJECT-TYPE"
            and child.get("name")
        ]
        wanted.update(children or [name])
    return wanted, unknown


def selection_path_for(family_mib):
    """Map a MIB family to its selection file under selection/.

    FORTINET-FORTIGATE-MIB -> selection/fortigate.txt, etc. A family with no
    selection file yet is reported, not silently skipped, since the whole
    point of grouping by family is to know exactly which families remain
    unconfigured.
    """
    stem = family_mib.lower().replace("fortinet-", "").replace("-mib", "")
    candidate = SELECTION_DIR / f"{stem}.txt"
    return candidate if candidate.exists() else None


# ---------------------------------------------------------------------------
# Per-device field/table extraction (same shape as gen_device_config.py)
# ---------------------------------------------------------------------------

def extract(resolved, wanted):
    """This device's resolved OIDs, restricted to `wanted` names.

    Returns {name -> {oid (with instance kept for scalars), is_scalar, rows}}.
    """
    scalars, columns = {}, {}
    for entry in resolved["oids"]:
        name = entry.get("name")
        if not name or name not in wanted or not entry.get("resolved"):
            continue
        index = entry.get("row_index", "")
        column_oid = entry["oid"]
        if index:
            column_oid = column_oid[: -(len(index) + 1)]

        if index == "0":
            scalars.setdefault(name, {
                "name": name, "oid": entry["oid"], "mib": entry.get("mib", ""),
                "description": entry.get("description", ""),
            })
        elif index:
            col = columns.setdefault(name, {
                "name": name, "oid": column_oid, "mib": entry.get("mib", ""),
                "description": entry.get("description", ""), "rows": 0,
            })
            col["rows"] += 1
    return scalars, columns


def table_of(column_oid):
    parts = column_oid.split(".")
    return ".".join(parts[:-2]) if len(parts) > 2 else column_oid


def esc(value):
    return str(value).replace("\\", "\\\\").replace('"', '\\"')


# ---------------------------------------------------------------------------
# Grouping: the actual "N identical devices -> 1 config" mechanism
# ---------------------------------------------------------------------------

def group_devices(devices, by_name, by_oid):
    """{signature -> group info} across every resolved device.

    A group's field list is the INTERSECTION of what its members implement —
    not the union — so the emitted config never claims an object for a device
    that cannot answer it. In practice identical hardware/firmware implements
    an identical set, so the intersection equals the union for a genuinely
    matching group; it only narrows when something is not quite identical,
    which is exactly the case where narrowing is the honest choice.
    """
    groups = defaultdict(lambda: {
        "family_mib": "", "members": [], "capability_sets": [],
    })

    for ip, resolved in devices.items():
        match = resolved.get("match", {})
        family_mib = match.get("family_mib", "") or "UNKNOWN"
        capability_names = device_capability_names(resolved)
        sig = signature_of(family_mib, capability_names)

        group = groups[sig]
        group["family_mib"] = family_mib
        group["members"].append({
            "ip": ip,
            "sysobjectid": match.get("sysobjectid", ""),
            "sysobjectid_name": match.get("sysobjectid_name", ""),
            "resolved_count": match.get("resolved", 0),
        })
        group["capability_sets"].append(capability_names)

    # Resolve selection + intersected capability set once per group.
    for sig, group in groups.items():
        family_mib = group["family_mib"]
        selection_path = selection_path_for(family_mib)
        group["selection_path"] = str(selection_path) if selection_path else None
        common = set.intersection(*[set(s) for s in group["capability_sets"]]) \
            if group["capability_sets"] else set()
        if not selection_path:
            # No human has hand-picked OIDs for this family yet. Rather than
            # generate nothing, default to polling every resolved object
            # common to all members — a selection file, once authored, takes
            # over and narrows/refines this on the next generate.
            group["wanted"] = common
            group["unknown_names"] = []
            group["not_common_to_all"] = set()
            group["auto_selected"] = True
            continue
        names = read_selection(selection_path)
        wanted, unknown = expand_selection(names, by_name, by_oid)
        group["unknown_names"] = unknown
        # Intersection across every member's actual capability set.
        group["wanted"] = wanted & common
        group["not_common_to_all"] = wanted - common
        group["auto_selected"] = False

    return groups


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------

def render_group(sig, group, devices, by_oid, interval, timeout, retries):
    members = group["members"]
    ips = [m["ip"] for m in members]
    wanted = group["wanted"]

    # Build the field/table list from ONE representative member (any member
    # works — they all implement exactly `wanted` by construction) so the OID
    # numbers in the config come from a real device, never invented.
    sample_ip = ips[0]
    scalars, columns = extract(devices[sample_ip], wanted)

    out = []
    add = out.append
    add("# GENERATED FILE — do not edit by hand.")
    add("#")
    add(f"# Model group  : {group['family_mib']}  (signature {sig})")
    add(f"# Devices      : {len(ips)}  ->  " + ", ".join(
        f"{m['ip']}" + (f" ({m['sysobjectid_name']})" if m['sysobjectid_name'] else "")
        for m in members
    ))
    if group.get("auto_selected"):
        add(f"# Selection    : auto-selected — no selection/<family>.txt found for this "
            f"family;")
        add(f"#                polling every resolved object common to all {len(ips)} member(s).")
        add(f"#                Add a selection file to hand-pick fields instead.")
    else:
        add(f"# Selection    : {group['selection_path']}")
    if group.get("not_common_to_all"):
        add(f"# NOTE: {len(group['not_common_to_all'])} selected object(s) implemented by only")
        add(f"#       SOME members and excluded from this shared config:")
        add(f"#       {', '.join(sorted(group['not_common_to_all']))}")
    add("#")
    add("# Built by mib_mapping/gen_fleet_config.py. All devices below were")
    add("# grouped because they resolved to the IDENTICAL set of MIB objects —")
    add("# same model, same firmware capability shape. One config, N agents:")
    add("# adding a device of this exact model means adding one line to")
    add("# `agents`, not a new [[inputs.snmp]] block.")
    add("#")
    add("# Credentials come from Telegraf's environment (${SNMP_V3_USER} etc.).")
    add("")
    add("[[inputs.snmp]]")
    agents_list = ", ".join(f'"udp://{ip}:161"' for ip in ips)
    add(f"  agents = [{agents_list}]")
    add(f'  interval = "{interval}"')
    add(f'  timeout = "{timeout}s"')
    add(f"  retries = {retries}")
    add("  version = 3")
    add('  sec_level = "authPriv"')
    add('  sec_name = "${SNMP_V3_USER}"')
    add('  auth_protocol = "${SNMP_V3_AUTH_PROTO}"')
    add('  auth_password = "${SNMP_V3_AUTH_PASS}"')
    add('  priv_protocol = "${SNMP_V3_PRIV_PROTO}"')
    add('  priv_password = "${SNMP_V3_PRIV_PASS}"')
    add('  name = "snmp_device"')
    add("")
    add("  [inputs.snmp.tags]")
    add(f'    mib_family = "{esc(group["family_mib"])}"')
    add(f'    model_signature = "{sig}"')
    # No per-device `device` tag here on purpose — this block covers several
    # agents, and Telegraf already tags each result with `agent_host`/`source`
    # (the literal IP it polled), which is what actually varies per device.
    # A single static `device` tag would misattribute every agent's data to
    # whichever name was written first.

    for item in sorted(scalars.values(), key=lambda i: i["name"]):
        add("")
        if item["description"]:
            add(f"  # {item['mib']}::{item['name']} — {item['description'].splitlines()[0][:88]}")
        else:
            add(f"  # {item['mib']}::{item['name']}")
        add("  [[inputs.snmp.field]]")
        add(f'    name = "{esc(item["name"])}"')
        add(f'    oid = ".{esc(item["oid"])}"')
        if item["name"] in TAG_HINTS:
            add("    is_tag = true")

    grouped_cols = OrderedDict()
    for item in columns.values():
        grouped_cols.setdefault(table_of(item["oid"]), []).append(item)

    for table_oid, items in grouped_cols.items():
        label = by_oid.get(table_oid, {}).get("name") or f"table_{table_oid.replace('.', '_')}"
        add("")
        add(f"  # {label} — {len(items)} column(s)")
        add("  [[inputs.snmp.table]]")
        add(f'    name = "{esc(label)}"')
        for item in sorted(items, key=lambda i: i["name"]):
            add("    [[inputs.snmp.table.field]]")
            add(f'      name = "{esc(item["name"])}"')
            add(f'      oid = ".{esc(item["oid"])}"')
            if item["name"] in TAG_HINTS:
                add("      is_tag = true")
    add("")
    return "\n".join(out)


def filename_for(sig, family_mib):
    stem = family_mib.lower().replace("-", "_")
    return f"{stem}_{sig}.conf"


# Matches exactly what filename_for() produces: some MIB-derived stem, then a
# bare 10-hex signature. Never matches snmp_<profile>.conf (gen_telegraf.py's
# output), snmp_ping.conf, or victoriametrics.conf — used by --prune to know
# which files in a shared output directory this script is allowed to remove.
FLEET_FILENAME_RE = re.compile(r"^.+_[0-9a-f]{10}\.conf$")


# ---------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(
        description="Group resolved devices by model signature and generate one shared "
                    "Telegraf config per group.")
    ap.add_argument("--ip", action="append", metavar="ADDR",
                    help="limit to this device (repeatable); default is every resolved device")
    ap.add_argument("--out-dir", metavar="DIR", default=str(DEFAULT_OUT),
                    help=f"where to write configs (default: {DEFAULT_OUT})")
    ap.add_argument("--interval", default="60s")
    ap.add_argument("--timeout", type=int, default=5)
    ap.add_argument("--retries", type=int, default=1)
    ap.add_argument("--report", action="store_true",
                    help="show the grouping and selection evidence, write nothing")
    ap.add_argument("--prune", action="store_true",
                    help="remove existing <family>_<sig>.conf files in --out-dir that "
                         "this run did not (re)write — use when a device's resolved "
                         "capability signature can change between runs, so its old "
                         "file does not linger and keep polling alongside the new one")
    args = ap.parse_args()

    devices = load_resolved_devices(args.ip)
    by_name, by_oid = load_catalog_index()
    groups = group_devices(devices, by_name, by_oid)

    print(f"{len(devices)} resolved device(s) -> {len(groups)} model group(s)\n")

    out_dir = Path(args.out_dir)
    written = []
    for sig, group in sorted(groups.items(), key=lambda kv: kv[1]["family_mib"]):
        ips = [m["ip"] for m in group["members"]]
        print(f"[{group['family_mib']}]  signature={sig}")
        print(f"  {len(ips)} device(s): {', '.join(ips)}")
        for m in group["members"]:
            print(f"    {m['ip']:<16} sysObjectID={m['sysobjectid']}  "
                  f"({m['resolved_count']} OIDs resolved)")
        if group.get("auto_selected"):
            print(f"  no selection/<family>.txt for this family — auto-selecting "
                  f"{len(group['wanted'])} object(s) common to all members")
        if group["unknown_names"]:
            print(f"  WARNING: selection names not in any catalogued MIB: "
                  f"{', '.join(group['unknown_names'])}")
        if group.get("not_common_to_all"):
            print(f"  {len(group['not_common_to_all'])} selected object(s) not common to "
                  f"every member — excluded from the shared config: "
                  f"{', '.join(sorted(group['not_common_to_all']))}")
        if not group.get("auto_selected"):
            print(f"  {len(group['wanted'])} object(s) selected and common to all members")
        if not group["wanted"]:
            # Auto-select found nothing in common, or a selection file's names
            # don't intersect this group's capability set — either way, a
            # config with zero fields is syntactically valid but useless and
            # worth refusing rather than deploying quietly.
            print(f"  NOTHING TO POLL for this group — no resolved object survives "
                  f"selection. Skipping.")
            print()
            continue

        if not args.report:
            text = render_group(sig, group, devices, by_oid, args.interval,
                                args.timeout, args.retries)
            out_dir.mkdir(parents=True, exist_ok=True)
            out_path = out_dir / filename_for(sig, group["family_mib"])
            out_path.write_text(text)
            written.append(out_path)
            print(f"  -> {out_path}")
        print()

    if not args.report:
        print(f"Wrote {len(written)} config file(s) covering {len(devices)} device(s) "
              f"in {len(groups)} model group(s).")
        if len(devices) > len(written):
            print(f"({len(devices) - len(written)} device(s) share a file with at least "
                  f"one other device of the same model.)")

        if args.prune:
            # Only ever remove files matching OUR OWN naming convention
            # (filename_for: <family_stem>_<10-hex-sig>.conf) — never touch
            # anything else in out_dir (snmp_ping.conf, victoriametrics.conf,
            # the profile path's snmp_<profile>.conf).
            #
            # A fleet file's name does not carry which IPs it covers, so
            # "stale" is decided from CONTENT: an existing fleet file this run
            # did not (re)write is stale if it mentions any device this run
            # considered (args.ip) — that device's capability signature must
            # have changed, since it is resolved but no longer produced this
            # exact file. With no --ip given, every resolved device was
            # considered, so any of our files not rewritten this run is stale.
            in_scope = set(args.ip) if args.ip else set(devices)
            for path in out_dir.glob("*.conf"):
                if not FLEET_FILENAME_RE.match(path.name) or path in written:
                    continue
                agents = set(re.findall(r'"udp://([^:"]+):', path.read_text()))
                if agents & in_scope:
                    path.unlink()
                    print(f"  pruned stale {path.name} (superseded for "
                          f"{', '.join(sorted(agents & in_scope))})")


if __name__ == "__main__":
    main()
