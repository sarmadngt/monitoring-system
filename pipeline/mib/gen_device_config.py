#!/usr/bin/env python3
"""Generate a per-device Telegraf config from the resolved MIB mapping.

Reads webui/data/resolved/<ip>.json — the join of a device's walk with the MIB
catalog — and emits one [[inputs.snmp]] block for that device.

WHAT IS SELECTED, AND WHY BY NAME
---------------------------------
A resolved device carries everything it implements: 12,439 OIDs on a
FortiGate. Polling all of it would be absurd, so a selection is needed, and it
is written as MIB object *names*:

    selection/fortigate.txt
        fgSysCpuUsage
        fgSysMemUsage
        ifHCInOctets

Names rather than OIDs, because the resolved mapping now makes names
authoritative. A name is stable across models and firmware where the numeric
OID is only stable by convention; it is checkable against the MIB, so a typo
fails loudly instead of silently polling nothing; and it is readable by
someone who has never seen the tree. The OID is looked up per device, from
that device's own resolved data.

A selection may also name a whole table (`fgVpnTunTable`) or an entry
(`fgVpnTunEntry`), in which case every column that device implements is
included.

Scalars become [[inputs.snmp.field]]; anything with a row index becomes an
[[inputs.snmp.table]] grouped by its parent table, so Telegraf walks the
column once and tags each row.

Usage:
    ./gen_device_config.py --ip 172.17.0.1 --select selection/fortigate.txt
    ./gen_device_config.py --ip 172.17.0.1 --select ... --out /path/file.conf
    ./gen_device_config.py --ip 172.17.0.1 --list-names        # what is available
"""
import argparse
import json
import sys
from collections import OrderedDict
from pathlib import Path

HERE = Path(__file__).resolve().parent
RESOLVED = HERE.parent.parent / "webui" / "data" / "resolved"  # pipeline/mib -> pipeline -> repo root -> webui/data
CATALOG = HERE / "output"
DEFAULT_OUT = HERE.parent.parent / "telegraf" / "telegraf.d"

# Columns that identify a row rather than measure it. Tagging by these makes a
# series readable ("port3") instead of an opaque index, and they are the
# conventional index columns across IF-MIB and the vendor tables.
TAG_HINTS = {"ifName", "ifAlias", "ifDescr", "ifIndex", "entPhysicalName",
             "entPhysicalDescr", "fgVpnTunEntPhase1Name", "fgVpnTunEntPhase2Name",
             "fgHaStatsSerial", "fgHaStatsHostname", "fgIntfName"}


def load_resolved(ip):
    path = RESOLVED / f"{ip}.json"
    if not path.exists():
        sys.exit(f"No resolved mapping for {ip} at {path}.\n"
                 "Run an OID walk, then ./mib_match.py")
    return json.loads(path.read_text())


def load_catalog_index():
    """{name -> (oid, entry)} across the whole catalog, for table lookups."""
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
    """Selection names -> the set of object names to poll.

    A name may be a leaf, or a table/entry whose columns are all wanted. The
    expansion is done against the catalog so it does not depend on what any
    one device happens to implement.
    """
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
        # A table or entry node has OBJECT-TYPE children; a leaf has none.
        wanted.update(children or [name])
    return wanted, unknown


def build(resolved, wanted):
    """Split the device's resolved OIDs into scalars and table columns."""
    scalars, columns = OrderedDict(), OrderedDict()
    for entry in resolved["oids"]:
        name = entry.get("name")
        if not name or name not in wanted or not entry.get("resolved"):
            continue
        # A resolved OID is column + row index; strip the index back off to
        # get the column OID Telegraf should be given.
        index = entry.get("row_index", "")
        column_oid = entry["oid"]
        if index:
            column_oid = column_oid[: -(len(index) + 1)]

        if index == "0":
            # Scalars keep their .0 instance suffix. inputs.snmp.field issues a
            # GET, and a GET on the bare object OID returns noSuchInstance —
            # the field then silently collects nothing, which is exactly how
            # this looked before it was tested: tables full, scalars empty.
            scalars.setdefault(name, {
                "name": name, "oid": entry["oid"], "mib": entry.get("mib", ""),
                "syntax": entry.get("syntax", ""),
                "description": entry.get("description", ""),
            })
        elif index:
            column = columns.setdefault(name, {
                "name": name, "oid": column_oid, "mib": entry.get("mib", ""),
                "syntax": entry.get("syntax", ""),
                "description": entry.get("description", ""),
                "rows": 0,
            })
            column["rows"] += 1
    return scalars, columns


def table_of(column_oid):
    """The parent table OID of a column: strip the column and entry levels."""
    parts = column_oid.split(".")
    return ".".join(parts[:-2]) if len(parts) > 2 else column_oid


def esc(value):
    return str(value).replace("\\", "\\\\").replace('"', '\\"')


def render(ip, device_name, resolved, scalars, columns, by_oid, interval, timeout, retries):
    match = resolved.get("match", {})
    out = []
    add = out.append
    add("# GENERATED FILE — do not edit by hand.")
    add("#")
    add(f"# Device      : {ip}" + (f" ({device_name})" if device_name else ""))
    add(f"# sysObjectID : {match.get('sysobjectid', '?')}"
        + (f" = {match.get('sysobjectid_name')}" if match.get("sysobjectid_name") else ""))
    add(f"# MIB family  : {match.get('family_mib', 'unknown')}")
    add(f"# Resolved    : {match.get('resolved', 0)}/{match.get('total_oids', 0)} OIDs"
        f" at {resolved.get('resolved_at', '?')}")
    add("#")
    add("# Built by mib_mapping/gen_device_config.py from the device's own")
    add("# resolved MIB mapping. Every OID below was read off this device and")
    add("# named by the vendor's MIB — not transcribed from documentation.")
    add("#")
    add("# Credentials come from Telegraf's environment (${SNMP_V3_USER} etc.).")
    add("")
    add(f"[[inputs.snmp]]")
    add(f'  agents = ["udp://{ip}:161"]')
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
    add(f'    device = "{esc(device_name or ip)}"')
    add(f'    mib_family = "{esc(match.get("family_mib", ""))}"')

    for item in scalars.values():
        add("")
        if item["description"]:
            add(f"  # {item['mib']}::{item['name']} — {item['description'].splitlines()[0][:88]}")
        else:
            add(f"  # {item['mib']}::{item['name']}")
        add("  [[inputs.snmp.field]]")
        add(f'    name = "{esc(item["name"])}"')
        add(f'    oid = ".{esc(item["oid"])}"')

    # Group columns by their parent table so each becomes one snmp.table.
    grouped = OrderedDict()
    for item in columns.values():
        grouped.setdefault(table_of(item["oid"]), []).append(item)

    for table_oid, items in grouped.items():
        label = by_oid.get(table_oid, {}).get("name") or f"table_{table_oid.replace('.', '_')}"
        rows = max(i["rows"] for i in items)
        add("")
        add(f"  # {label} — {len(items)} column(s), {rows} row(s) on this device")
        add("  [[inputs.snmp.table]]")
        add(f'    name = "{esc(label)}"')
        for item in items:
            add("    [[inputs.snmp.table.field]]")
            add(f'      name = "{esc(item["name"])}"')
            add(f'      oid = ".{esc(item["oid"])}"')
            if item["name"] in TAG_HINTS:
                add("      is_tag = true")
    add("")
    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser(description="Per-device Telegraf config from the resolved MIB mapping.")
    ap.add_argument("--ip", required=True)
    ap.add_argument("--select", metavar="FILE", help="file listing MIB object names to poll")
    ap.add_argument("--name", default="", help="device name for the `device` tag")
    ap.add_argument("--out", metavar="PATH", help="write here (default: telegraf/telegraf.d/snmp_dev_<ip>.conf)")
    ap.add_argument("--interval", default="60s")
    ap.add_argument("--timeout", type=int, default=5)
    ap.add_argument("--retries", type=int, default=1)
    ap.add_argument("--list-names", action="store_true",
                    help="list the MIB object names this device implements, then exit")
    ap.add_argument("--stdout", action="store_true", help="print instead of writing")
    args = ap.parse_args()

    resolved = load_resolved(args.ip)
    by_name, by_oid = load_catalog_index()

    if args.list_names:
        seen = OrderedDict()
        for entry in resolved["oids"]:
            name = entry.get("name")
            if name:
                seen.setdefault(name, [entry.get("mib", ""), 0])
                seen[name][1] += 1
        print(f"{len(seen)} distinct MIB objects implemented by {args.ip}\n")
        print(f"{'OBJECT':<38}{'MIB':<26}{'INSTANCES':>10}")
        for name, (mib, count) in sorted(seen.items()):
            print(f"{name:<38}{mib:<26}{count:>10}")
        return

    if not args.select:
        sys.exit("--select FILE is required (or use --list-names to see what is available)")

    names = read_selection(args.select)
    wanted, unknown = expand_selection(names, by_name, by_oid)
    if unknown:
        sys.exit("Not defined in any catalogued MIB: " + ", ".join(unknown)
                 + "\nCheck the spelling, or add the MIB and run ./mib_catalog.py")

    scalars, columns = build(resolved, wanted)
    if not scalars and not columns:
        sys.exit(f"{args.ip} implements none of the {len(wanted)} selected object(s). "
                 "Run --list-names to see what it does implement.")

    # Anything selected but absent from this device is worth saying out loud:
    # a MIB covers a product line, and a given model implements a subset.
    missing = sorted(wanted - set(scalars) - set(columns))

    text = render(args.ip, args.name, resolved, scalars, columns, by_oid,
                  args.interval, args.timeout, args.retries)
    if args.stdout:
        print(text)
    else:
        out = Path(args.out) if args.out else DEFAULT_OUT / f"snmp_dev_{args.ip}.conf"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text)
        print(f"wrote {out}")

    print(f"  {len(scalars)} scalar(s), {len(columns)} table column(s) "
          f"across {len({table_of(c['oid']) for c in columns.values()})} table(s)")
    if missing:
        print(f"  selected but not implemented by this device ({len(missing)}): "
              + ", ".join(missing[:8]) + (" ..." if len(missing) > 8 else ""))


if __name__ == "__main__":
    main()
