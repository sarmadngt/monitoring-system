#!/usr/bin/env python3
"""Build the MIB catalog: every MIB we hold, parsed to OID -> definition JSON.

Wraps mib_resolver.py rather than reimplementing it. Two sources feed the
catalog:

  * Vendor MIBs in this directory (*.mib) — Fortinet today, more later.
  * Standard MIBs from net-snmp's /usr/share/snmp/mibs.

The standard ones need anchoring. A MIB only states its own tree relative to
roots imported from elsewhere: IF-MIB says `ifMIBObjects ::= { ifMIB 1 }` and
expects the reader to already know `interfaces` and `ifMIBObjects`. Without
those numbers the resolver cannot place the tree and drops nearly everything
(IF-MIB yields 2 OIDs unanchored, 64 anchored). Vendor MIBs need no anchoring
because FORTINET-CORE-MIB defines the `fortinet` root, which mib_resolver.py
already knows.

Output: output/<MIB-NAME>_oids.json, keyed by numeric OID:

    "1.3.6.1.4.1.12356.101.4.1.3": {
        "name": "fgSysCpuUsage", "type": "OBJECT-TYPE",
        "syntax": "Gauge32", "access": "read-only", ...
    }

Usage:
    ./mib_catalog.py              # rebuild the whole catalog
    ./mib_catalog.py --list       # show what is in it, do not rebuild
"""
import argparse
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUTPUT = HERE / "output"
RESOLVER = HERE / "mib_resolver.py"
SYSTEM_MIBS = Path("/usr/share/snmp/mibs")

# Standard MIBs worth having, with the roots they import but do not define.
# Only these need anchoring; vendor MIBs carry their own enterprise root.
STANDARD = {
    "SNMPv2-MIB.txt": ["system=1.3.6.1.2.1.1", "snmp=1.3.6.1.2.1.11"],
    "IF-MIB.txt": ["interfaces=1.3.6.1.2.1.2", "ifMIBObjects=1.3.6.1.2.1.31.1"],
    "IP-MIB.txt": ["ip=1.3.6.1.2.1.4"],
    "HOST-RESOURCES-MIB.txt": ["host=1.3.6.1.2.1.25"],
    "ENTITY-MIB.txt": ["entityMIBObjects=1.3.6.1.2.1.47.1"],
    "ENTITY-SENSOR-MIB.txt": ["entitySensorObjects=1.3.6.1.2.1.99.1"],
    "BGP4-MIB.txt": ["bgp=1.3.6.1.2.1.15"],
}


def run_resolver(paths, anchors=()):
    cmd = [sys.executable, str(RESOLVER), *[str(p) for p in paths], "-d", str(OUTPUT)]
    for anchor in anchors:
        cmd += ["--root", anchor]
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        print(result.stdout + result.stderr, file=sys.stderr)
    return result


def catalog():
    """What the catalog currently holds: {mib name -> (path, oid count)}."""
    out = {}
    for path in sorted(OUTPUT.glob("*_oids.json")):
        try:
            data = json.loads(path.read_text())
        except json.JSONDecodeError:
            continue
        out[path.stem.replace("_oids", "")] = (path, len(data))
    return out


def main():
    ap = argparse.ArgumentParser(description="Build the MIB catalog from vendor and standard MIBs.")
    ap.add_argument("--list", action="store_true", help="show the catalog without rebuilding")
    args = ap.parse_args()

    if not args.list:
        OUTPUT.mkdir(exist_ok=True)

        vendor = sorted(HERE.glob("*.mib"))
        if vendor:
            print(f"Vendor MIBs ({len(vendor)}):")
            # Parsed together in one call: FORTINET-FORTIGATE-MIB imports the
            # `fortinet` root from FORTINET-CORE-MIB, so parsing them apart
            # would leave the FortiGate tree unanchored.
            run_resolver(vendor)

        print("\nStandard MIBs:")
        for name, anchors in STANDARD.items():
            path = SYSTEM_MIBS / name
            if not path.exists():
                print(f"  {name:<26} not installed — skipped")
                continue
            run_resolver([path], anchors)
        print()

    have = catalog()
    if not have:
        sys.exit(f"Catalog is empty. Put vendor .mib files in {HERE} and re-run.")
    print(f"{'MIB':<32}{'OIDs':>7}")
    print("-" * 40)
    for name, (_, count) in sorted(have.items()):
        print(f"{name:<32}{count:>7}")
    print("-" * 40)
    print(f"{'total':<32}{sum(c for _, c in have.values()):>7}")


if __name__ == "__main__":
    main()
