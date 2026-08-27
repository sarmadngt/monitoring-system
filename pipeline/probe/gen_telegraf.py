#!/usr/bin/env python3
"""Generate Telegraf SNMP polling config from the device registry + profiles.

This is the bridge between the probing work in this folder and the running
Telegraf: it turns ../telegraf/snmp/devices.json (a JSON array, one object
per device) and ../telegraf/snmp/profiles/*.json (one file per vendor
family) into [[inputs.snmp]] config under ../telegraf/telegraf.d/, plus one
[[inputs.ping]] covering every device for the reachability requirement.

The design exists for one reason, stated in the requirements doc section 6:
60+ devices now, 1000+ within a year. Config at that scale cannot be
hand-written, so nothing under telegraf.d/snmp_*.conf is ever edited by hand:

  add a device       -> one entry in devices.json, re-run this
  retire a device    -> "enabled": false in devices.json, re-run this
  add a vendor       -> one profiles/<family>.json, re-run this
  change an OID set  -> edit the profile, re-run this

Every device gets the _standard profile (system + full interface table)
merged with its named family profile. Per-device tags (site, role, model)
ride on every measurement, which is why each device gets its own
[[inputs.snmp]] block rather than sharing an agents list — shared blocks
cannot carry per-device tags or per-device intervals.

Credentials are never written into the generated files. The config
references ${SNMP_V3_USER} / ${SNMP_V3_AUTH_PASS} / ${SNMP_V3_PRIV_PASS},
which Telegraf substitutes from its process environment at startup — on this
host that means /etc/default/telegraf (root-owned, 0600), which the systemd
unit reads as EnvironmentFile. See README.md.

--verify probes every OID of every enabled device live before writing
anything (scalars via snmpget, tables via a walk), reusing the exact
credential handling from probe_inventory.py. Profiles marked
"verified": false in their JSON produce a warning either way — their OIDs
came from the requirements doc, not from a live device, and the doc has
already been caught wrong once (it mislabels fgSysVersion as fgSysCpuUsage).

Usage:
    ./gen_telegraf.py                  # regenerate telegraf.d/snmp_*.conf
    ./gen_telegraf.py --verify         # live-check every OID first
    ./gen_telegraf.py --check          # exit 1 if output would change (CI)
"""
import argparse
import json
import shutil
import sys
from collections import OrderedDict
from datetime import datetime
from pathlib import Path

from fetch_oids import walk
from probe_inventory import build_profile, load_env, make_conf_dir, snmpget

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent  # pipeline/probe -> pipeline -> repo root
SNMP_DIR = REPO / "telegraf" / "snmp"
PROFILE_DIR = SNMP_DIR / "profiles"
DEVICES_REGISTRY = SNMP_DIR / "devices.json"
OUT_DIR = REPO / "telegraf" / "telegraf.d"

STANDARD = "_standard"
DEFAULT_INTERVAL = "60s"

HEADER = """\
# GENERATED FILE — do not edit by hand.
#
# Built by pipeline/probe/gen_telegraf.py from:
#   telegraf/snmp/devices.json         (device registry)
#   telegraf/snmp/profiles/{families}
#
# To change anything here, edit those inputs and re-run:
#   cd pipeline/probe && ./gen_telegraf.py
#
# Credentials come from Telegraf's environment (${{SNMP_V3_USER}} etc.),
# expected in /etc/default/telegraf on this host — never from this file.
"""


def esc(value):
    """Escape a value for a TOML basic string."""
    return str(value).replace("\\", "\\\\").replace('"', '\\"')


def load_profiles():
    profiles = {}
    for path in sorted(PROFILE_DIR.glob("*.json")):
        try:
            data = json.loads(path.read_text())
        except json.JSONDecodeError as exc:
            sys.exit(f"{path}: invalid JSON — {exc}")
        family = data.get("family") or path.stem
        if family != path.stem:
            sys.exit(f"{path}: 'family' is {family!r} but the file is named {path.stem!r} — rename one.")
        profiles[family] = data
    if STANDARD not in profiles:
        sys.exit(f"{PROFILE_DIR}/_standard.json is missing — every device depends on it.")
    return profiles


def load_devices(profiles):
    if not DEVICES_REGISTRY.exists():
        sys.exit(f"{DEVICES_REGISTRY} not found.")
    try:
        rows = json.loads(DEVICES_REGISTRY.read_text())
    except json.JSONDecodeError as exc:
        sys.exit(f"{DEVICES_REGISTRY}: invalid JSON — {exc}")
    if not isinstance(rows, list):
        sys.exit(f"{DEVICES_REGISTRY}: expected a JSON array of device objects.")

    devices, seen = [], {}
    for index, row in enumerate(rows):
        entry = f"{DEVICES_REGISTRY} entry {index}"
        ip = str(row.get("ip") or "").strip()
        if not ip:
            continue
        if ip in seen:
            sys.exit(f"{entry}: duplicate ip {ip} (first at entry {seen[ip]}).")
        seen[ip] = index
        family = str(row.get("profile") or "").strip()
        if family == STANDARD:
            sys.exit(f"{entry}: profile '_standard' is merged into every "
                     "device automatically and cannot be assigned directly.")
        if family not in profiles:
            known = ", ".join(sorted(k for k in profiles if k != STANDARD)) or "(none)"
            sys.exit(f"{entry}: unknown profile {family!r}. "
                     f"Profiles available: {known}")
        enabled = bool(row.get("enabled", True))
        devices.append({
            "ip": ip,
            "name": str(row.get("name") or ip).strip(),
            "family": family,
            "site": str(row.get("site") or "").strip(),
            "role": str(row.get("role") or "").strip(),
            "model": str(row.get("model") or "").strip(),
            "interval": str(row.get("interval") or "").strip(),
            "enabled": enabled,
        })
    return devices


def merged_metrics(profiles, family):
    """(scalars, tables) for a family: _standard first, then the vendor set.

    Entries with a null OID are placeholders from the requirements doc —
    named there without a number. They are skipped with a warning rather than
    emitted, so a placeholder can never silently poll nothing.
    """
    scalars, tables, dropped = [], [], []
    for source in (profiles[STANDARD], profiles[family]):
        for scalar in source.get("scalars", []):
            (scalars if scalar.get("oid") else dropped).append(scalar)
        for table in source.get("tables", []):
            columns = [c for c in table.get("columns", []) if c.get("oid")]
            dropped += [c for c in table.get("columns", []) if not c.get("oid")]
            if columns:
                tables.append({**table, "columns": columns})
    return scalars, tables, dropped


def device_block(device, profiles, timeout, retries):
    family = device["family"]
    scalars, tables, _ = merged_metrics(profiles, family)
    interval = device["interval"] or profiles[family].get("interval") or DEFAULT_INTERVAL

    out = []
    add = out.append
    add(f"# {device['name']} — {device['model'] or family} ({device['site'] or 'no site'})")
    add("[[inputs.snmp]]")
    add(f'  agents = ["udp://{device["ip"]}:161"]')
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
    add(f'    device = "{esc(device["name"])}"')
    for tag in ("site", "role", "model"):
        if device[tag]:
            add(f'    {tag} = "{esc(device[tag])}"')
    add(f'    profile = "{esc(family)}"')

    for scalar in scalars:
        add("")
        add(f"  # {scalar.get('mib', scalar['field'])}"
            + (f" — {scalar['requirement']}" if scalar.get("requirement") else ""))
        add("  [[inputs.snmp.field]]")
        add(f'    name = "{esc(scalar["field"])}"')
        add(f'    oid = "{esc(scalar["oid"])}"')
        if scalar.get("tag"):
            add("    is_tag = true")

    for table in tables:
        add("")
        add(f"  # {table.get('description', table['measurement']).splitlines()[0]}")
        add("  [[inputs.snmp.table]]")
        add(f'    name = "{esc(table["measurement"])}"')
        for column in table["columns"]:
            add("    [[inputs.snmp.table.field]]")
            add(f'      name = "{esc(column["field"])}"')
            add(f'      oid = "{esc(column["oid"])}"')
            if column.get("tag"):
                add("      is_tag = true")
    add("")
    return "\n".join(out)


def ping_block(devices):
    urls = ", ".join(f'"{d["ip"]}"' for d in devices)
    return "\n".join([
        "# ICMP reachability for every enabled device in devices.json.",
        "# Requirement: 'Device Uptime & Reachability'; alert rule is critical",
        "# after 3 consecutive failed polls (wired up in the alerting phase).",
        "#",
        '# method = "exec" deliberately, not "native". Native ping opens a raw',
        "# ICMP socket, which needs CAP_NET_RAW on the telegraf binary — without",
        "# it every host reports result_code=2 (fatal error), which reads as",
        '# "device down" and would page on all of them. exec shells out to',
        "# /usr/bin/ping, which works unprivileged here because",
        "# net.ipv4.ping_group_range already spans all groups. To switch to",
        "# native instead: sudo setcap cap_net_raw+ep /usr/bin/telegraf",
        "# (and re-apply it after every telegraf package upgrade).",
        "[[inputs.ping]]",
        f"  urls = [{urls}]",
        '  interval = "60s"',
        '  method = "exec"',
        "  count = 3",
        "  timeout = 2.0",
        "",
    ])


def verify(devices, profiles, env):
    """snmpget every scalar and walk every table, live, before generating."""
    creds = build_profile(env)
    timeout = int(env.get("SNMP_TIMEOUT", 2))
    retries = int(env.get("SNMP_RETRIES", 1))
    conf_dir = make_conf_dir(creds)
    failures = 0
    try:
        for device in devices:
            print(f"  {device['ip']} ({device['name']}, {device['family']})")
            scalars, tables, dropped = merged_metrics(profiles, device["family"])
            for scalar in scalars:
                oid = scalar["oid"].lstrip(".")
                value, error = snmpget(device["ip"], oid, creds, conf_dir, timeout, retries)
                if error or value == "":
                    failures += 1
                    print(f"      MISSING  {scalar['field']:<24} {oid}  ({error or 'no such object'})")
                else:
                    print(f"      ok       {scalar['field']:<24} {value[:44]}")
            for table in tables:
                base = table["columns"][0]["oid"].lstrip(".")
                rows, error = walk(device["ip"], base, creds, conf_dir, timeout, retries)
                if error:
                    failures += 1
                    print(f"      MISSING  {table['measurement']:<24} ({error})")
                else:
                    print(f"      ok       {table['measurement']:<24} {len(rows)} row(s) in first column")
            for item in dropped:
                print(f"      skipped  {item['field']:<24} no OID in profile ({item.get('mib', '?')})")
    finally:
        shutil.rmtree(conf_dir, ignore_errors=True)
    return failures


def main():
    ap = argparse.ArgumentParser(description="Generate telegraf.d/snmp_*.conf from devices.json + profiles.")
    ap.add_argument("--verify", action="store_true",
                    help="live-probe every OID on every enabled device before writing")
    ap.add_argument("--check", action="store_true",
                    help="write nothing; exit 1 if regeneration would change any file")
    args = ap.parse_args()

    env = load_env(HERE / ".env")
    timeout = int(env.get("SNMP_TIMEOUT", 2))
    retries = int(env.get("SNMP_RETRIES", 1))

    profiles = load_profiles()
    devices = load_devices(profiles)
    enabled = [d for d in devices if d["enabled"]]
    if not enabled:
        sys.exit("No enabled devices in devices.json — nothing to generate.")

    for family in sorted({d["family"] for d in enabled}):
        if not profiles[family].get("verified"):
            print(f"WARNING: profile '{family}' is marked unverified — its OIDs come from the "
                  f"requirements doc, not a live device. Run ./gen_telegraf.py --verify.")

    if args.verify:
        print("Verifying every OID live:")
        failures = verify(enabled, profiles, env)
        if failures:
            print(f"\n{failures} OID(s)/table(s) did not answer. Config NOT regenerated — "
                  "fix the profile or the device, or run without --verify to force.")
            sys.exit(1)
        print("All OIDs answered.\n")

    # One file per family, plus the ping file. Group devices by family.
    families = OrderedDict()
    for device in enabled:
        families.setdefault(device["family"], []).append(device)

    stamp = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")
    outputs = {}
    for family, members in families.items():
        header = HEADER.format(families=f"{{_standard,{family}}}.json")
        blocks = [device_block(d, profiles, timeout, retries) for d in members]
        outputs[OUT_DIR / f"snmp_{family}.conf"] = header + "\n" + "\n".join(blocks)
    outputs[OUT_DIR / "snmp_ping.conf"] = (
        HEADER.format(families="*.json") + "\n" + ping_block(enabled)
    )

    # Remove generated files for families that no longer exist, so retiring a
    # profile doesn't leave a stale .conf polling ghosts. Only snmp_*.conf is
    # touched; victoriametrics.conf and anything hand-written is left alone.
    stale = [p for p in OUT_DIR.glob("snmp_*.conf") if p not in outputs]

    changed = [path for path, text in outputs.items()
               if not path.exists() or path.read_text() != text] + stale
    if args.check:
        if changed:
            print("Out of date:", ", ".join(str(p) for p in changed))
            sys.exit(1)
        print("Generated config is up to date.")
        return

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    for path, text in outputs.items():
        path.write_text(text)
        print(f"wrote {path.relative_to(REPO)}")
    for path in stale:
        path.unlink()
        print(f"removed stale {path.relative_to(REPO)}")

    print(f"\n{len(enabled)} device(s), {len(families)} famil(ies), generated {stamp}")
    print("Deploy (see README.md):")
    print("  sudo cp telegraf/telegraf.d/snmp_*.conf /etc/telegraf/telegraf.d/")
    print("  sudo systemctl restart telegraf")


if __name__ == "__main__":
    main()
