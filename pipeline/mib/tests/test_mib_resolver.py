"""Tests for mib_resolver.py's MIB text parser.

This is the foundation everything else in the pipeline depends on: if
parse_mib() mis-reads a MIB file (wrong OID, wrong type, dropped object),
that error propagates silently all the way to a generated Telegraf config
polling the wrong thing. These tests feed it small, hand-written MIB
fragments — the same syntax shape as the real Fortinet .mib files, just
short enough to read and verify by eye — rather than depending on the real
443KB FORTINET-FORTIGATE-MIB.mib being present or unchanged.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import mib_resolver  # noqa: E402


def test_parses_a_simple_scalar_object_type():
    mib_text = '''
fgSysCpuUsage OBJECT-TYPE
    SYNTAX      Gauge32
    MAX-ACCESS  read-only
    STATUS      current
    DESCRIPTION
        "Current CPU usage (percentage)"
    ::= { fgSystem 3 }
'''
    nodes = mib_resolver.parse_mib(mib_text)

    assert "fgSysCpuUsage" in nodes
    entry = nodes["fgSysCpuUsage"]
    assert entry["type"] == "OBJECT-TYPE"
    assert entry["syntax"] == "Gauge32"
    assert entry["access"] == "read-only"
    assert entry["status"] == "current"
    assert entry["parent"] == "fgSystem"
    assert entry["node"] == 3
    assert "CPU usage" in entry["description"]


def test_strips_syntax_range_constraints_to_base_type():
    # Real MIBs routinely constrain a SYNTAX with a range or size, e.g.
    # "INTEGER (0..100)" — only the base type word is a meaningful "syntax"
    # for deciding how Telegraf should treat the value.
    mib_text = '''
fgSysMemUsage OBJECT-TYPE
    SYNTAX      INTEGER (0..100)
    MAX-ACCESS  read-only
    STATUS      current
    DESCRIPTION "Memory usage percentage"
    ::= { fgSystem 4 }
'''
    nodes = mib_resolver.parse_mib(mib_text)
    assert nodes["fgSysMemUsage"]["syntax"] == "INTEGER"


def test_parses_a_table_entry_hierarchy():
    # A table: the table node, its entry, and one column — mirrors the real
    # shape of e.g. fgVpnTunTable / fgVpnTunEntry / fgVpnTunEntStatus.
    mib_text = '''
fgVpnTunEntStatus OBJECT-TYPE
    SYNTAX      INTEGER { down(1), up(2) }
    MAX-ACCESS  read-only
    STATUS      current
    DESCRIPTION "Tunnel status"
    ::= { fgVpnTunEntry 20 }
'''
    nodes = mib_resolver.parse_mib(mib_text)
    assert nodes["fgVpnTunEntStatus"]["parent"] == "fgVpnTunEntry"
    assert nodes["fgVpnTunEntStatus"]["node"] == 20


def test_resolve_oids_walks_the_parent_chain_to_a_numeric_oid():
    # fgSystem is not itself defined in this fragment — it must be supplied
    # as an extra_root, the same way mib_catalog.py anchors standard MIBs
    # that reference roots (system, interfaces, ...) defined elsewhere.
    mib_text = '''
fgSysCpuUsage OBJECT-TYPE
    SYNTAX      Gauge32
    MAX-ACCESS  read-only
    STATUS      current
    DESCRIPTION "CPU usage"
    ::= { fgSystem 3 }
'''
    nodes = mib_resolver.parse_mib(mib_text)
    resolved = mib_resolver.resolve_oids(nodes, extra_roots={"fgSystem": "1.3.6.1.4.1.12356.101.4"})

    assert resolved["fgSysCpuUsage"] == "1.3.6.1.4.1.12356.101.4.3"


def test_resolve_oids_uses_known_standard_roots_automatically():
    # "enterprises" is a KNOWN_ROOTS entry (1.3.6.1.4.1) — a MIB does not
    # need to redefine the standard SMI tree to be resolvable.
    mib_text = '''
fortinet OBJECT IDENTIFIER ::= { enterprises 12356 }
'''
    nodes = mib_resolver.parse_mib(mib_text)
    resolved = mib_resolver.resolve_oids(nodes)

    assert resolved.get("fortinet") == "1.3.6.1.4.1.12356"


def test_resolve_oids_returns_none_for_a_genuinely_unresolvable_parent():
    # A node whose parent is never defined and is not a known root cannot be
    # resolved — this must fail closed (None), never guess or fall back to
    # a partial/wrong OID.
    mib_text = '''
someOrphan OBJECT-TYPE
    SYNTAX      INTEGER
    MAX-ACCESS  read-only
    STATUS      current
    DESCRIPTION "orphaned node"
    ::= { totallyUnknownParent 1 }
'''
    nodes = mib_resolver.parse_mib(mib_text)
    resolved = mib_resolver.resolve_oids(nodes)

    assert resolved.get("someOrphan") is None


def test_build_output_excludes_structural_nodes_by_default():
    mib_text = '''
fortinet OBJECT IDENTIFIER ::= { enterprises 12356 }

fgSysCpuUsage OBJECT-TYPE
    SYNTAX      Gauge32
    MAX-ACCESS  read-only
    STATUS      current
    DESCRIPTION "CPU usage"
    ::= { fortinet 3 }
'''
    nodes = mib_resolver.parse_mib(mib_text)
    resolved = mib_resolver.resolve_oids(nodes)
    output = mib_resolver.build_output(nodes, resolved, include_structural=False)

    oids = {entry["name"] for entry in output.values()}
    assert "fgSysCpuUsage" in oids
    # "fortinet" is a bare OBJECT IDENTIFIER (structural), not an OBJECT-TYPE
    assert "fortinet" not in oids
