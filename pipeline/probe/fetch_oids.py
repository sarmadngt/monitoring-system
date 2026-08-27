#!/usr/bin/env python3
"""Walk the OID tree on devices that probe_inventory.py proved reachable.

probe_inventory.py answers "can we talk to it". This answers "what can it
tell us" — it walks the MIB groups that matter for monitoring and dumps
every OID and value it finds, so you can see what each device actually
exposes before deciding what to poll on an interval.

Targets come from output/latest.csv, the probe's own results: only rows
marked OK are walked, because they are the only ones known to authenticate.
Nothing is rediscovered here and nothing is written to NetBox. Pass --ip to
walk something by hand instead.

By default it walks a curated set of groups rather than the whole tree —
system identity, both interface tables, IP addresses, host resources and the
physical entity inventory. That covers what a monitoring stack normally
polls, and finishes in seconds. `--full` walks everything under 1.3.6.1
(slow, and on a big chassis it can run to tens of thousands of rows), and
`--oid` walks any subtree you name, repeatable.

Credentials are handled exactly as in probe_inventory.py — the helpers are
imported from it rather than copied, so the .env profile, the validation and
the 0600 SNMPCONFPATH temp dir all behave identically and only exist in one
place. Passphrases never reach a command line.

Output per run:
  output/oids/<ip>.txt        every OID and value, grouped, per device
  output/oids/all_oids.csv    the same data flattened: ip, group, oid, value
  output/oids/interfaces.csv  the interface table, broken out for convenience

Usage:
    ./fetch_oids.py                       # every OK device from the last probe
    ./fetch_oids.py --ip 10.255.1.2       # one device, ignoring the CSV
    ./fetch_oids.py --full                # walk the entire 1.3.6.1 tree
    ./fetch_oids.py --oid 1.3.6.1.2.1.17  # walk one subtree (repeatable)
"""
import argparse
import csv
import os
import re
import shutil
import subprocess
import sys
from collections import OrderedDict
from datetime import datetime
from pathlib import Path

from probe_inventory import (
    HERE,
    OUTPUT_DIR,
    build_profile,
    clean_stderr,
    load_env,
    make_conf_dir,
)

OID_DIR = OUTPUT_DIR / "oids"

# The groups worth having before you decide what to poll. Walked in this
# order; a device that doesn't implement one is recorded as unsupported
# rather than treated as a failure, since coverage varies enormously between
# a switch, a firewall and a camera.
CURATED_GROUPS = OrderedDict([
    ("system", ("1.3.6.1.2.1.1", "identity, uptime, contact, location")),
    ("interfaces", ("1.3.6.1.2.1.2.2.1", "ifTable — per-port status, counters, errors")),
    ("interfaces_x", ("1.3.6.1.2.1.31.1.1.1", "ifXTable — 64-bit counters, ifName, ifAlias, speed")),
    ("ip_addresses", ("1.3.6.1.2.1.4.20", "ipAddrTable — addresses configured on the device")),
    ("host_resources", ("1.3.6.1.2.1.25", "CPU, memory, storage, running software")),
    ("entity", ("1.3.6.1.2.1.47.1.1.1", "physical inventory — model, serial, firmware")),
])

FULL_TREE = ("1.3.6.1", "the entire internet subtree")

# ifTable/ifXTable columns pulled out into interfaces.csv. Numeric, because
# the walk is run with -On and MIB files may not be loadable.
IF_COLUMNS = OrderedDict([
    ("1.3.6.1.2.1.2.2.1.1", "ifIndex"),
    ("1.3.6.1.2.1.31.1.1.1.1", "ifName"),
    ("1.3.6.1.2.1.2.2.1.2", "ifDescr"),
    ("1.3.6.1.2.1.31.1.1.1.18", "ifAlias"),
    ("1.3.6.1.2.1.2.2.1.3", "ifType"),
    ("1.3.6.1.2.1.2.2.1.5", "ifSpeed"),
    ("1.3.6.1.2.1.31.1.1.1.15", "ifHighSpeed"),
    ("1.3.6.1.2.1.2.2.1.6", "ifPhysAddress"),
    ("1.3.6.1.2.1.2.2.1.7", "ifAdminStatus"),
    ("1.3.6.1.2.1.2.2.1.8", "ifOperStatus"),
])

# Values net-snmp returns when a device simply doesn't implement a subtree.
# These are answers, not errors — the agent is up, it just has nothing there.
UNSUPPORTED = ("No Such Object", "No Such Instance", "No more variables")


def walk(ip, oid, profile, conf_dir, timeout, retries, use_bulk=True, wall_clock_limit=300):
    """Walk one subtree. Returns (rows, error) — exactly one is meaningful.

    -On prints numeric OIDs, so this doesn't depend on net-snmp's MIB files
    being installed. That matters because SNMPCONFPATH bypasses the system
    snmp.conf that would normally configure MIB loading, and it means the
    output is stable regardless of which MIBs happen to be on the host.

    GETBULK via snmpbulkwalk is used where available — every v3 agent
    supports it, and it turns a 500-row table from 500 round trips into a
    handful. snmpwalk is the fallback for anything that mishandles bulk.

    `timeout`/`retries` bound a single SNMP request-response; they do NOT
    bound the walk as a whole. snmpbulkwalk keeps issuing successive GETBULK
    requests for as long as each one returns something, so a genuinely huge
    or constantly-changing table (a live firewall session table with
    thousands of rows, found in practice on fgIpSessTable) can run for many
    minutes regardless of how small `timeout` is — the per-request timeout
    was measured NOT saving a caller from this. `wall_clock_limit` is the
    actual backstop: the whole walk is killed once this many seconds have
    passed, no matter how many rows it has or hasn't produced yet. Default
    300s matches the previous hardcoded behavior for any existing caller
    that wants a big table walked in full; a caller doing many small,
    targeted branch walks in a loop (services.py's MIB-guided walk) should
    pass something far shorter, since ANY one branch hanging this long would
    otherwise consume the entire budget for every other branch after it.
    """
    tool = "snmpbulkwalk" if use_bulk else "snmpwalk"
    cmd = [tool, *profile["args"], "-t", str(timeout), "-r", str(retries), "-On", ip, oid]
    env = {**os.environ, "SNMPCONFPATH": str(conf_dir)}
    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True, env=env, timeout=wall_clock_limit
        )
    except subprocess.TimeoutExpired:
        return [], f"walk did not finish within {wall_clock_limit}s"
    except FileNotFoundError:
        return [], f"`{tool}` not found — install net-snmp-utils."

    if result.returncode != 0:
        return [], clean_stderr(result.stderr) or f"{tool} failed with no message"

    rows = []
    for line in result.stdout.splitlines():
        if not line.strip():
            continue
        if " = " in line and line.lstrip().startswith("."):
            key, value = line.split(" = ", 1)
            rows.append([key.strip().lstrip("."), value.strip()])
        elif rows:
            # sysDescr and ifAlias routinely contain newlines; net-snmp
            # prints those as continuation lines with no OID of their own.
            rows[-1][1] += " " + line.strip()

    # An end-of-tree walk closes with "No more variables left in this MIB
    # View" printed as if it were a value row; drop marker rows wherever
    # they appear, then decide whether anything real was left.
    rows = [r for r in rows if not any(r[1].startswith(m) for m in UNSUPPORTED)]
    if not rows:
        return [], "not implemented on this device"
    return [tuple(r) for r in rows], None


def split_index(oid, column_oid):
    """'1.3.6.1.2.1.2.2.1.2.7' under column '...2.2.1.2' -> row index '7'."""
    return oid[len(column_oid) + 1:] if oid.startswith(column_oid + ".") else None


def build_interface_table(rows):
    """Reassemble ifTable/ifXTable columns into one row per interface."""
    table = {}
    for oid, value in rows:
        for column_oid, name in IF_COLUMNS.items():
            index = split_index(oid, column_oid)
            if index is not None:
                table.setdefault(index, {})[name] = strip_type(value)
                break
    # Numeric sort where the index is numeric, so port 2 precedes port 10.
    return OrderedDict(
        sorted(table.items(), key=lambda kv: (not kv[0].isdigit(), int(kv[0]) if kv[0].isdigit() else kv[0]))
    )


# net-snmp prefixes this when an agent returns a value tagged with the wrong
# SNMP type. The value itself is still usable and follows the warning — the
# FortiSwitch 248E returns ifSpeed as Counter32 where the MIB says Gauge32,
# so without this the whole warning string lands in the CSV where a number
# should be.
WRONG_TYPE = re.compile(r"^Wrong Type \([^)]*\):\s*")
TYPE_TAG = re.compile(
    r'^(?:STRING|INTEGER|Gauge32|Counter32|Counter64|Hex-STRING|OID|IpAddress|'
    r'Timeticks|OCTET STRING|BITS|Opaque|Network Address):\s*(.*)$'
)


def strip_type(value):
    """'STRING: "port1"' -> 'port1'. Keeps the raw text if it has no type tag."""
    value = WRONG_TYPE.sub("", value.strip())
    match = TYPE_TAG.match(value)
    if not match:
        return value
    return match.group(1).strip().strip('"')


def load_targets(csv_path):
    """The devices the last probe proved we can authenticate to."""
    if not csv_path.exists():
        sys.exit(
            f"{csv_path} not found — run ./probe_inventory.py first, or pass --ip.\n"
            "This script deliberately walks only what the probe confirmed as OK."
        )
    targets = []
    with csv_path.open(newline="") as handle:
        for row in csv.DictReader(handle):
            if (row.get("snmp_state") or "").strip() == "OK":
                targets.append({
                    "ip": row["ip"],
                    "type": row.get("type", ""),
                    "model": row.get("model", ""),
                    "site": row.get("office", ""),
                    "name": row.get("sysName", ""),
                })
    return targets


def write_device_file(path, target, groups, started, profile):
    lines = []
    add = lines.append
    add("=" * 78)
    add(f"SNMP OID DUMP — {target['ip']}")
    add("=" * 78)
    add(f"Device      : {target.get('name') or '(no sysName)'}")
    add(f"Inventory   : {target.get('type') or '?'} / {target.get('model') or '?'}"
        + (f" / {target['site']}" if target.get("site") else ""))
    add(f"Walked at   : {started:%Y-%m-%d %H:%M:%S %Z}".rstrip())
    add(f"Credentials : {profile['label']}  (passphrases not recorded)")
    total = sum(len(rows) for rows, _ in groups.values() if rows)
    add(f"OIDs found  : {total}")
    add("")
    add("Groups walked:")
    for name, (rows, error) in groups.items():
        status = f"{len(rows)} OIDs" if rows else (error or "empty")
        add(f"  {name:<16} {status}")
    add("")

    for name, (rows, error) in groups.items():
        add("-" * 78)
        description = CURATED_GROUPS.get(name, (None, ""))[1]
        add(f"{name.upper()}" + (f"  —  {description}" if description else ""))
        add("-" * 78)
        if error:
            add(f"  ({error})")
            add("")
            continue
        for oid, value in rows:
            add(f"{oid} = {value}")
        add("")

    path.write_text("\n".join(lines) + "\n")
    return total


def parse_args():
    ap = argparse.ArgumentParser(
        description="Walk the OID tree on devices the probe confirmed as reachable."
    )
    ap.add_argument("--ip", action="append", metavar="ADDR",
                    help="walk this IP instead of reading the probe results (repeatable)")
    ap.add_argument("--full", action="store_true",
                    help="walk the entire 1.3.6.1 tree instead of the curated groups (slow)")
    ap.add_argument("--oid", action="append", metavar="OID",
                    help="walk this subtree instead of the curated groups (repeatable)")
    ap.add_argument("--no-bulk", action="store_true",
                    help="use snmpwalk instead of snmpbulkwalk, for agents that mishandle GETBULK")
    ap.add_argument("--results", metavar="CSV",
                    help="probe results to read (default: output/latest.csv)")
    return ap.parse_args()


def main():
    args = parse_args()
    env = load_env(HERE / ".env")
    profile = build_profile(env)
    timeout = int(env.get("SNMP_TIMEOUT", 2))
    retries = int(env.get("SNMP_RETRIES", 1))

    if args.ip:
        targets = [{"ip": ip, "type": "", "model": "", "site": "", "name": ""} for ip in args.ip]
        source = "--ip on the command line"
    else:
        results_csv = Path(args.results) if args.results else OUTPUT_DIR / "latest.csv"
        targets = load_targets(results_csv)
        source = str(results_csv)

    if not targets:
        sys.exit(
            f"No devices marked OK in {source}.\n"
            "Nothing to walk — fix SNMP on the devices first, then re-run the probe."
        )

    if args.oid:
        groups = OrderedDict((oid, (oid, "requested on the command line")) for oid in args.oid)
    elif args.full:
        groups = OrderedDict([("full_tree", FULL_TREE)])
    else:
        groups = CURATED_GROUPS

    started = datetime.now().astimezone()
    print(f"Targets    : {len(targets)} device(s) from {source}")
    print(f"Credentials: {profile['label']}")
    print(f"Walking    : {', '.join(groups)}")
    print(f"Method     : {'snmpwalk' if args.no_bulk else 'snmpbulkwalk (GETBULK)'}")
    print()

    OID_DIR.mkdir(parents=True, exist_ok=True)
    conf_dir = make_conf_dir(profile)
    all_rows, interfaces, grand_total = [], [], 0
    try:
        for target in targets:
            ip = target["ip"]
            print(f"{ip}")
            walked = OrderedDict()
            for name, (oid, _) in groups.items():
                rows, error = walk(ip, oid, profile, conf_dir, timeout, retries,
                                   use_bulk=not args.no_bulk)
                walked[name] = (rows, error)
                print(f"    {name:<16} {len(rows) if rows else 0:>5} OIDs"
                      + (f"   ({error})" if error else ""))
                for row_oid, value in rows:
                    all_rows.append([ip, name, row_oid, value])

            # sysName is the useful label and may not have been in the CSV
            # (a device can answer sysDescr and leave sysName empty).
            for row_oid, value in walked.get("system", ([], None))[0]:
                if row_oid == "1.3.6.1.2.1.1.5.0":
                    target["name"] = strip_type(value) or target.get("name", "")

            if_rows = list(walked.get("interfaces", ([], None))[0]) + \
                list(walked.get("interfaces_x", ([], None))[0])
            for index, columns in build_interface_table(if_rows).items():
                interfaces.append({"ip": ip, "index": index, **columns})

            path = OID_DIR / f"{ip}.txt"
            grand_total += write_device_file(path, target, walked, started, profile)
            print(f"    -> {path}")
            print()
    finally:
        shutil.rmtree(conf_dir, ignore_errors=True)

    combined = OID_DIR / "all_oids.csv"
    with combined.open("w", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["ip", "group", "oid", "value"])
        writer.writerows(all_rows)

    if_csv = OID_DIR / "interfaces.csv"
    with if_csv.open("w", newline="") as handle:
        writer = csv.DictWriter(
            handle, fieldnames=["ip", "index", *IF_COLUMNS.values()], extrasaction="ignore"
        )
        writer.writeheader()
        writer.writerows(interfaces)

    print(f"OIDs collected : {grand_total} across {len(targets)} device(s)")
    print(f"Per device     : {OID_DIR}/<ip>.txt")
    print(f"Combined       : {combined}")
    print(f"Interfaces     : {if_csv}  ({len(interfaces)} interface(s))")


if __name__ == "__main__":
    main()
