

#!/usr/bin/env python3
"""
mib_to_json.py — Parse one or more .mib files and output a flat OID → metric name
mapping as JSON. Results are saved to disk by default.

Usage:
    python3 mib_to_json.py <file.mib> [more.mib ...] [options]

Options:
    -o, --output FILE      Write JSON to FILE (single combined file for all inputs)
    -d, --output-dir DIR   Directory for the default per-MIB output files
                           (default: ./output)
    --stdout               Print JSON to stdout instead of writing a file
    -a, --all-types        Include structural/tree nodes (OBJECT-IDENTIFIER) in output
                           Default: only OBJECT-TYPE, NOTIFICATION-TYPE, OBJECT-IDENTITY
    --no-description       Omit description field to keep output compact
    --compact              Write compact JSON (default: pretty-printed, 2-space indent)

    With no -o/--stdout, each input MIB is written to
    <output-dir>/<mib-stem>_oids.json

Examples:
    python3 mib_to_json.py files/*.mib
    python3 mib_to_json.py files/FORTINET-FORTIGATE-MIB.mib -o fortigate_oids.json
    python3 mib_to_json.py files/*.mib -o all_fortinet_oids.json

Dependencies:
    None — standard library only (re, json, argparse, sys)

Output format:
    {
        "1.3.6.1.4.1.12356.101.4.1.3": {
            "name": "fgSysCpuUsage",
            "type": "OBJECT-TYPE",
            "syntax": "Gauge32",
            "access": "read-only",
            "status": "current",
            "description": "Current CPU usage (percentage)"
        },
        ...
    }
"""

import re
import json
import sys
import argparse
from pathlib import Path


# ---------------------------------------------------------------------------
# Known standard OID roots — used to anchor the resolution chain.
# Fortinet's enterprise root is 1.3.6.1.4.1.12356.
# Add more here if you parse MIBs from other vendors.
# ---------------------------------------------------------------------------
KNOWN_ROOTS = {
    # Standard SMI tree (SNMPv2-SMI / RFC 1155)
    "iso":                   "1",
    "org":                   "1.3",
    "dod":                   "1.3.6",
    "internet":              "1.3.6.1",
    "directory":             "1.3.6.1.1",
    "mgmt":                  "1.3.6.1.2",
    "mib-2":                 "1.3.6.1.2.1",
    "transmission":          "1.3.6.1.2.1.10",
    "experimental":          "1.3.6.1.3",
    "private":               "1.3.6.1.4",
    "enterprises":           "1.3.6.1.4.1",
    "security":              "1.3.6.1.5",
    "snmpV2":                "1.3.6.1.6",
    "snmpModules":           "1.3.6.1.6.3",

    # Fortinet (FORTINET-CORE-MIB)
    "fortinet":              "1.3.6.1.4.1.12356",

    # Cisco (CISCO-SMI) — MIBs like CISCO-LWAPP-AP-MIB hang off ciscoMgmt
    "cisco":                 "1.3.6.1.4.1.9",
    "ciscoProducts":         "1.3.6.1.4.1.9.1",
    "local":                 "1.3.6.1.4.1.9.2",
    "temporary":             "1.3.6.1.4.1.9.3",
    "ciscoAgentCapability":  "1.3.6.1.4.1.9.7",
    "ciscoConfig":           "1.3.6.1.4.1.9.8",
    "ciscoMgmt":             "1.3.6.1.4.1.9.9",
    "ciscoExperiment":       "1.3.6.1.4.1.9.10",
    "ciscoAdmin":            "1.3.6.1.4.1.9.11",
    "ciscoProxy":            "1.3.6.1.4.1.9.12",
    "ciscoPartnerProducts":  "1.3.6.1.4.1.9.13",
    "ciscoPolicy":           "1.3.6.1.4.1.9.14",
    "ciscoPIB":              "1.3.6.1.4.1.9.15",
    "ciscoPolicyAuto":       "1.3.6.1.4.1.9.16",
    "ciscoDomains":          "1.3.6.1.4.1.9.17",
}


def strip_comments(text):
    """Remove MIB comment lines (-- ...) but preserve structure."""
    # Remove inline and full-line comments, keeping line breaks intact
    return re.sub(r'--[^\n]*', '', text)


def parse_mib(text):
    """
    Parse raw MIB text and return a dict of:
        name -> {parent, node, type, syntax, access, status, description}

    Handles:
      - OBJECT-TYPE   (actual polled metrics)
      - OBJECT-IDENTITY (named OID assignments with status/description)
      - NOTIFICATION-TYPE (SNMP traps)
      - MODULE-IDENTITY  (MIB root identity)
      - bare OBJECT IDENTIFIER ::= { parent N }  (structural tree nodes)
    """
    clean = strip_comments(text)
    nodes = {}

    # ------------------------------------------------------------------
    # 1. OBJECT-TYPE  — the main metrics you actually poll via SNMP
    # ------------------------------------------------------------------
    ot_pattern = re.compile(
        r'(\w+)\s+OBJECT-TYPE\s+(.*?)::=\s*\{\s*(\w+)\s+(\d+)\s*\}',
        re.DOTALL
    )
    for m in ot_pattern.finditer(clean):
        name   = m.group(1)
        body   = m.group(2)
        parent = m.group(3)
        node   = int(m.group(4))

        # SYNTAX — strip range constraints like Gauge32 (0..100) or OCTET STRING (SIZE...)
        syn_m  = re.search(r'SYNTAX\s+(.*?)(?=MAX-ACCESS|STATUS|DESCRIPTION|::=|\Z)', body, re.DOTALL)
        syntax = ''
        if syn_m:
            raw_syn = syn_m.group(1).strip()
            # Take just the base type word (first token), ignore value enums / ranges
            syntax = re.split(r'[\s({]', raw_syn)[0]

        # MAX-ACCESS
        acc_m  = re.search(r'MAX-ACCESS\s+(\S+)', body)
        access = acc_m.group(1) if acc_m else ''

        # STATUS
        sta_m  = re.search(r'\bSTATUS\s+(\S+)', body)
        status = sta_m.group(1) if sta_m else ''

        # DESCRIPTION — first quoted string
        desc_m = re.search(r'DESCRIPTION\s+"(.*?)"', body, re.DOTALL)
        desc   = ' '.join(desc_m.group(1).split()) if desc_m else ''

        nodes[name] = {
            'parent':      parent,
            'node':        node,
            'type':        'OBJECT-TYPE',
            'syntax':      syntax,
            'access':      access,
            'status':      status,
            'description': desc,
        }

    # ------------------------------------------------------------------
    # 2. NOTIFICATION-TYPE  — SNMP traps
    # ------------------------------------------------------------------
    nt_pattern = re.compile(
        r'(\w+)\s+NOTIFICATION-TYPE\s+(.*?)::=\s*\{\s*(\w+)\s+(\d+)\s*\}',
        re.DOTALL
    )
    for m in nt_pattern.finditer(clean):
        name   = m.group(1)
        body   = m.group(2)
        parent = m.group(3)
        node   = int(m.group(4))
        if name in nodes:
            continue
        desc_m = re.search(r'DESCRIPTION\s+"(.*?)"', body, re.DOTALL)
        desc   = ' '.join(desc_m.group(1).split()) if desc_m else ''
        nodes[name] = {
            'parent':      parent,
            'node':        node,
            'type':        'NOTIFICATION-TYPE',
            'syntax':      '',
            'access':      '',
            'status':      '',
            'description': desc,
        }

    # ------------------------------------------------------------------
    # 3. OBJECT-IDENTITY  — named OID with status/description
    # ------------------------------------------------------------------
    oi_pattern = re.compile(
        r'(\w+)\s+OBJECT-IDENTITY\s+(.*?)::=\s*\{\s*(\w+)\s+(\d+)\s*\}',
        re.DOTALL
    )
    for m in oi_pattern.finditer(clean):
        name   = m.group(1)
        body   = m.group(2)
        parent = m.group(3)
        node   = int(m.group(4))
        if name in nodes:
            continue
        desc_m = re.search(r'DESCRIPTION\s+"(.*?)"', body, re.DOTALL)
        desc   = ' '.join(desc_m.group(1).split()) if desc_m else ''
        sta_m  = re.search(r'\bSTATUS\s+(\S+)', body)
        status = sta_m.group(1) if sta_m else ''
        nodes[name] = {
            'parent':      parent,
            'node':        node,
            'type':        'OBJECT-IDENTITY',
            'syntax':      '',
            'access':      '',
            'status':      status,
            'description': desc,
        }

    # ------------------------------------------------------------------
    # 4. MODULE-IDENTITY  — MIB root node
    # ------------------------------------------------------------------
    mi_pattern = re.compile(
        r'(\w+)\s+MODULE-IDENTITY\s+.*?::=\s*\{\s*(\w+)\s+(\d+)\s*\}',
        re.DOTALL
    )
    for m in mi_pattern.finditer(clean):
        name, parent, node = m.group(1), m.group(2), int(m.group(3))
        if name not in nodes:
            nodes[name] = {
                'parent': parent, 'node': node, 'type': 'MODULE-IDENTITY',
                'syntax': '', 'access': '', 'status': '', 'description': '',
            }

    # ------------------------------------------------------------------
    # 5. Bare OBJECT IDENTIFIER  — structural tree nodes (tables, groups, etc.)
    #    Two forms:
    #      name OBJECT IDENTIFIER ::= { parent N }       (single-line)
    #      name OBJECT IDENTIFIER\n    ::= { parent N }  (split across lines)
    # ------------------------------------------------------------------
    bare_pattern = re.compile(
        r'(\w+)\s+OBJECT IDENTIFIER\s*::=\s*\{\s*(\w+)\s+(\d+)\s*\}'
    )
    for m in bare_pattern.finditer(clean):
        name, parent, node = m.group(1), m.group(2), int(m.group(3))
        if name not in nodes:
            nodes[name] = {
                'parent': parent, 'node': node, 'type': 'OBJECT-IDENTIFIER',
                'syntax': '', 'access': '', 'status': '', 'description': '',
            }

    return nodes


def resolve_oids(nodes, extra_roots=None):
    """
    Walk the parent chain for every node and build the full dotted numeric OID.
    Returns a dict: name -> full_oid_string
    Also returns an updated roots cache so it can be passed to subsequent MIB files.
    """
    cache = dict(KNOWN_ROOTS)
    if extra_roots:
        cache.update(extra_roots)

    def resolve(name, seen=None):
        if name in cache:
            return cache[name]
        if seen is None:
            seen = set()
        if name in seen:
            return None  # cycle guard
        if name not in nodes:
            return None  # unknown parent — cross-MIB reference not loaded
        seen.add(name)
        info = nodes[name]
        parent_oid = resolve(info['parent'], seen)
        if parent_oid is None:
            return None
        oid = f"{parent_oid}.{info['node']}"
        cache[name] = oid
        return oid

    for name in nodes:
        resolve(name)

    return cache


def build_output(nodes, name_to_oid, include_structural=False, include_description=True):
    """
    Build the final OID-keyed mapping dict, sorted numerically by OID.
    """
    # Types considered "real metrics" — what you actually poll or receive as traps
    metric_types = {'OBJECT-TYPE', 'NOTIFICATION-TYPE', 'OBJECT-IDENTITY', 'MODULE-IDENTITY'}

    result = {}
    for name, info in nodes.items():
        oid = name_to_oid.get(name)
        if not oid:
            continue  # could not resolve (cross-MIB parent not loaded)

        if not include_structural and info['type'] not in metric_types:
            continue

        entry = {
            'name':   name,
            'type':   info['type'],
            'syntax': info['syntax'],
            'access': info['access'],
            'status': info['status'],
        }
        if include_description:
            entry['description'] = info['description']

        result[oid] = entry

    # Sort numerically by OID segments
    sorted_result = dict(
        sorted(result.items(), key=lambda x: [int(p) for p in x[0].split('.')])
    )
    return sorted_result


def write_json(result, out_path, indent):
    """Write the OID mapping to out_path, creating parent directories as needed."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result, indent=indent, ensure_ascii=False), encoding='utf-8')
    print(f"  Written {len(result)} OIDs to {out_path}", file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(
        description='Parse .mib files and output a flat OID → metric name mapping as JSON.',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__
    )
    parser.add_argument('mib_files', nargs='+', help='Path(s) to the .mib file(s) to parse')
    parser.add_argument(
        '-o', '--output',
        help='Write a single combined JSON file for all inputs'
    )
    parser.add_argument(
        '-d', '--output-dir', default='output',
        help='Directory for the default per-MIB output files (default: ./output)'
    )
    parser.add_argument(
        '--stdout', action='store_true',
        help='Print JSON to stdout instead of writing a file'
    )
    parser.add_argument(
        '-a', '--all-types', action='store_true',
        help='Include structural OBJECT-IDENTIFIER tree nodes in output'
    )
    parser.add_argument(
        '--no-description', action='store_true',
        help='Omit description field to keep output compact'
    )
    parser.add_argument(
        '--compact', action='store_true',
        help='Write compact JSON (default: pretty-printed with 2-space indentation)'
    )
    parser.add_argument(
        '-r', '--root', action='append', default=[], metavar='NAME=OID',
        help='Anchor an OID root defined in a MIB you have not loaded, e.g. '
             '--root ciscoMgmt=1.3.6.1.4.1.9.9 (repeatable)'
    )
    args = parser.parse_args()

    indent = None if args.compact else 2
    include_description = not args.no_description

    # User-supplied roots take precedence over the built-in table
    cli_roots = {}
    for spec in args.root:
        if '=' not in spec:
            print(f"Error: --root expects NAME=OID, got: {spec}", file=sys.stderr)
            sys.exit(1)
        rname, roid = spec.split('=', 1)
        rname, roid = rname.strip(), roid.strip()
        if not re.fullmatch(r'\d+(\.\d+)*', roid):
            print(f"Error: --root OID must be dotted numeric, got: {roid}", file=sys.stderr)
            sys.exit(1)
        cli_roots[rname] = roid

    # Parse every input first, keeping resolved names in a shared cache so a MIB
    # that hangs off a parent defined in another MIB still resolves.
    parsed  = []   # (path, nodes)
    roots   = dict(cli_roots)   # name -> oid, accumulated across files
    for raw in args.mib_files:
        mib_path = Path(raw)
        if not mib_path.exists():
            print(f"Error: file not found: {mib_path}", file=sys.stderr)
            sys.exit(1)

        text = mib_path.read_text(encoding='utf-8', errors='replace')
        print(f"Parsing {mib_path.name} ...", file=sys.stderr)
        nodes = parse_mib(text)
        print(f"  Found {len(nodes)} named nodes", file=sys.stderr)
        parsed.append((mib_path, nodes))
        roots.update(resolve_oids(nodes, extra_roots=cli_roots))

    combined = {}
    failed   = False
    for mib_path, nodes in parsed:
        name_to_oid = resolve_oids(nodes, extra_roots=roots)

        unresolved = [n for n in nodes if n not in name_to_oid]
        if unresolved:
            # The useful diagnostic is not which nodes failed, but which anchor
            # names they ultimately hang off that we have never seen defined.
            missing = sorted({
                nodes[n]['parent'] for n in unresolved
                if nodes[n]['parent'] not in nodes and nodes[n]['parent'] not in name_to_oid
            })
            print(
                f"  {mib_path.name}: {len(unresolved)} of {len(nodes)} nodes could not be "
                f"resolved to a numeric OID.",
                file=sys.stderr
            )
            if missing:
                print(
                    f"    Undefined root(s): {', '.join(missing)}\n"
                    f"    Load the MIB that defines them alongside this one, or anchor "
                    f"them directly, e.g. --root {missing[0]}=1.3.6.1.4.1.<...>",
                    file=sys.stderr
                )

        result = build_output(
            nodes,
            name_to_oid,
            include_structural=args.all_types,
            include_description=include_description,
        )

        if not result:
            print(
                f"  Nothing resolved for {mib_path.name} — no file written.",
                file=sys.stderr
            )
            failed = True
            continue

        if args.output or args.stdout:
            combined.update(result)
        else:
            out_path = Path(args.output_dir) / f"{mib_path.stem}_oids.json"
            write_json(result, out_path, indent)

    if args.stdout:
        print(json.dumps(combined, indent=indent, ensure_ascii=False))
    elif args.output:
        write_json(combined, Path(args.output), indent)

    if failed:
        sys.exit(1)


if __name__ == '__main__':
    main()
