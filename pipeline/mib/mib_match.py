#!/usr/bin/env python3
"""Match a device's walked OIDs against the MIB catalog and resolve them.

The intermediate step between two things that are deliberately kept apart:

    webui/data/oids/<ip>.json     raw walk output — what the device returned
    mib_mapping/output/*.json     MIB definitions — what those OIDs mean
                    |
                    v
    webui/data/resolved/<ip>.json  the join: every OID, named and typed

HOW A DEVICE IS MATCHED TO ITS MIBs
-----------------------------------
Not by a hardcoded vendor table, which goes stale and cannot explain itself.
Two independent signals, both derived from the device's own answers:

1. sysObjectID (1.3.6.1.2.1.1.2.0). Every agent reports one, and its value is
   an OID inside the vendor's own tree — a FortiGate answers
   .1.3.6.1.4.1.12356.101.1.845, which sits under FORTINET-FORTIGATE-MIB's
   root. This identifies the product family exactly, and is the signal a human
   would use.

2. Coverage. For each MIB, how many of the device's walked OIDs fall under
   OIDs that MIB defines. This is evidence rather than declaration: it works
   when sysObjectID is missing or unknown, catches a device that answers a MIB
   it never claimed, and — because a real device always needs several MIBs at
   once (IF-MIB *and* the vendor's) — it is what selects the full set rather
   than one winner.

Both are reported per MIB, so a match can be audited instead of trusted. A MIB
is selected when it covers anything at all; sysObjectID marks which is the
device's own family.

RESOLUTION
----------
A walked leaf carries a row index the MIB does not: the MIB defines the column
.1.3.6.1.2.1.31.1.1.1.6, the device answers .1.3.6.1.2.1.31.1.1.1.6.2 for
port 2. So resolution is longest-prefix, and the remainder is kept as the row
index. That is also what tells a scalar (index "0") from a table row.

Usage:
    ./mib_match.py                 # resolve every device with a stored walk
    ./mib_match.py --ip 172.17.0.1 # one device
    ./mib_match.py --report        # show matching evidence, write nothing
"""
import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
CATALOG = HERE / "output"
DATA = HERE.parent.parent / "webui" / "data"  # pipeline/mib -> pipeline -> repo root -> webui/data
WALKS = DATA / "oids"
RESOLVED = DATA / "resolved"

SYSOBJECTID = "1.3.6.1.2.1.1.2.0"


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def load_catalog():
    """{mib name -> {oid -> definition}}, plus a flat prefix index."""
    mibs, index = {}, {}
    for path in sorted(CATALOG.glob("*_oids.json")):
        name = path.stem.replace("_oids", "")
        try:
            data = json.loads(path.read_text())
        except json.JSONDecodeError as exc:
            print(f"  warning: {path.name} is not valid JSON ({exc}) — skipped", file=sys.stderr)
            continue
        mibs[name] = data
        for oid, entry in data.items():
            key = oid.lstrip(".")
            # First MIB to define an OID wins. Collisions are near-impossible
            # between vendors (disjoint enterprise trees) and would indicate a
            # genuine conflict worth knowing about, so it is reported.
            if key in index and index[key][0] != name:
                print(f"  warning: {key} defined by both {index[key][0]} and {name}",
                      file=sys.stderr)
                continue
            index[key] = (name, entry)
    return mibs, index


def resolve(oid, index):
    """Longest-prefix match. Returns (mib, definition, row_index) or None."""
    key = oid.lstrip(".")
    parts = key.split(".")
    # Walk down from the full OID: an exact hit means a bare object, anything
    # shorter means the remainder is the instance/row index.
    for cut in range(len(parts), 0, -1):
        prefix = ".".join(parts[:cut])
        hit = index.get(prefix)
        if hit:
            mib, entry = hit
            return mib, entry, ".".join(parts[cut:])
    return None


def match_device(walk, mibs, index):
    """Work out which MIBs this device speaks, and why."""
    oids = [e["oid"] for e in walk.get("oids", [])]

    # Signal 1 — sysObjectID, resolved against the catalog.
    sysoid = next((e["value"] for e in walk.get("oids", []) if e["oid"] == SYSOBJECTID), "")
    family, family_mib = "", ""
    if sysoid:
        hit = resolve(sysoid, index)
        if hit:
            family_mib, entry, _ = hit
            family = entry.get("name", "")

    # Signal 2 — coverage per MIB.
    covered = {name: 0 for name in mibs}
    unresolved = 0
    for oid in oids:
        hit = resolve(oid, index)
        if hit:
            covered[hit[0]] += 1
        else:
            unresolved += 1

    evidence = sorted(
        ({"mib": name,
          "covers": count,
          "percent": round(count / len(oids) * 100, 1) if oids else 0.0,
          "is_device_family": name == family_mib}
         for name, count in covered.items() if count),
        key=lambda row: -row["covers"],
    )
    return {
        "sysobjectid": sysoid,
        "sysobjectid_name": family,
        "family_mib": family_mib,
        "matched_mibs": [row["mib"] for row in evidence],
        "evidence": evidence,
        "total_oids": len(oids),
        "resolved": len(oids) - unresolved,
        "unresolved": unresolved,
    }


def resolve_device(walk, index):
    """Every walked OID, joined to its MIB definition."""
    out = []
    for entry in walk.get("oids", []):
        hit = resolve(entry["oid"], index)
        row = {
            "oid": entry["oid"],
            "value": entry.get("value", ""),
            "type": entry.get("type", ""),
            "group": entry.get("group", ""),
        }
        if hit:
            mib, definition, row_index = hit
            row.update({
                "name": definition.get("name", ""),
                "mib": mib,
                "syntax": definition.get("syntax", ""),
                "access": definition.get("access", ""),
                "row_index": row_index,
                "description": definition.get("description", ""),
                "resolved": True,
            })
        else:
            row.update({"name": "", "mib": "", "syntax": "", "access": "",
                        "row_index": "", "description": "", "resolved": False})
        out.append(row)
    return out


def main():
    ap = argparse.ArgumentParser(description="Resolve device OID walks against the MIB catalog.")
    ap.add_argument("--ip", action="append", metavar="ADDR",
                    help="resolve only this device (repeatable)")
    ap.add_argument("--report", action="store_true",
                    help="print the matching evidence and write nothing")
    args = ap.parse_args()

    mibs, index = load_catalog()
    if not mibs:
        sys.exit(f"No MIB catalog in {CATALOG}. Run ./mib_catalog.py first.")

    walks = sorted(WALKS.glob("*.json")) if WALKS.is_dir() else []
    if args.ip:
        wanted = set(args.ip)
        walks = [p for p in walks if p.stem in wanted]
        missing = wanted - {p.stem for p in walks}
        if missing:
            sys.exit(f"No stored walk for: {', '.join(sorted(missing))}. Walk the device first.")
    if not walks:
        sys.exit(f"No device walks in {WALKS}. Run an OID walk first.")

    print(f"Catalog: {len(mibs)} MIB(s), {len(index)} OIDs\n")
    for path in walks:
        walk = json.loads(path.read_text())
        ip = walk.get("ip", path.stem)
        match = match_device(walk, mibs, index)

        print(f"{ip}")
        print(f"  sysObjectID  {match['sysobjectid'] or '(not walked)'}"
              + (f"  -> {match['sysobjectid_name']} ({match['family_mib']})"
                 if match["sysobjectid_name"] else "  -> no MIB in the catalog defines it"))
        print(f"  resolved     {match['resolved']}/{match['total_oids']}"
              f"  ({match['unresolved']} unresolved)")
        for row in match["evidence"]:
            mark = " <- device family" if row["is_device_family"] else ""
            print(f"    {row['mib']:<26} {row['covers']:>5} OIDs  {row['percent']:>5}%{mark}")

        if not args.report:
            RESOLVED.mkdir(parents=True, exist_ok=True)
            payload = {
                "ip": ip,
                "resolved_at": now(),
                "walk_updated_at": walk.get("updated_at"),
                "match": match,
                "oids": resolve_device(walk, index),
            }
            out = RESOLVED / f"{ip}.json"
            out.write_text(json.dumps(payload, indent=2))
            print(f"  -> {out.relative_to(HERE.parent.parent)}")
        print()


if __name__ == "__main__":
    main()
