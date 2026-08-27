"""Tests for services.catalog_branches() and services.enterprise_subtree()
— the MIB-guided walk planner.

Blind-walking a vendor's whole enterprise subtree does not scale: a real
FortiGate's 1.3.6.1.4.1.12356 tree is 19,000+ OIDs and did not finish in
four minutes during development. catalog_branches() instead looks at what
the MIB catalog says actually exists and returns the shallowest set of
OIDs that covers it.

Two regressions are guarded against here, both found on real hardware:

1. Including MODULE-IDENTITY nodes in the "defined" set makes a MIB's own
   module root (e.g. FORTINET-FORTIGATE-MIB's 12356.101) the shallowest
   ancestor of literally everything else in that MIB, collapsing the planned
   walk back into the exact blind full-tree walk this function exists to
   avoid. Only OBJECT-TYPE nodes may count.

2. enterprise_subtree() collapsing to the bare vendor enterprise number
   (12356) rather than keeping the product-line segment (12356.106) pulls
   every OTHER product's catalogued branches into the walk too — one vendor
   number covers a whole product line. Measured on a real FortiSwitch: 372
   catalogued branches instead of 27, 350 of them belonging to FortiGate/
   FortiCore and answering "no such object" one SNMP round-trip at a time,
   turning a ~3 second walk into multiple minutes.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import services  # noqa: E402


def write_catalog(tmp_path, monkeypatch, mib_name, entries):
    """entries: {oid: {"type": ..., "name": ...}}"""
    catalog_dir = tmp_path / "output"
    catalog_dir.mkdir(exist_ok=True)
    (catalog_dir / f"{mib_name}_oids.json").write_text(json.dumps(entries))
    monkeypatch.setattr(services, "MIB_CATALOG", catalog_dir)


def test_returns_object_type_leaves_directly(tmp_path, monkeypatch):
    write_catalog(tmp_path, monkeypatch, "TEST-MIB", {
        "1.3.6.1.4.1.99999.1": {"type": "OBJECT-TYPE", "name": "testScalar"},
    })

    branches = services.catalog_branches("1.3.6.1.4.1.99999")

    assert branches == ["1.3.6.1.4.1.99999.1"]


def test_module_identity_root_is_excluded_and_does_not_swallow_the_whole_tree(tmp_path, monkeypatch):
    # This is the exact bug found and fixed during development: a
    # MODULE-IDENTITY at the vendor root must not become "the shallowest
    # ancestor of everything", or the walk plan degrades back into a blind
    # full-subtree walk.
    write_catalog(tmp_path, monkeypatch, "TEST-MIB", {
        "1.3.6.1.4.1.99999.101": {"type": "MODULE-IDENTITY", "name": "testMib"},
        "1.3.6.1.4.1.99999.101.4.1.3": {"type": "OBJECT-TYPE", "name": "testCpuUsage"},
    })

    branches = services.catalog_branches("1.3.6.1.4.1.99999")

    assert branches == ["1.3.6.1.4.1.99999.101.4.1.3"]
    assert "1.3.6.1.4.1.99999.101" not in branches


def test_a_table_column_covers_its_own_rows_not_the_whole_table(tmp_path, monkeypatch):
    # A column OID (the OBJECT-TYPE) is itself the walkable root for every
    # row under it — the row index is an SNMP instance suffix, not a
    # separate catalog entry, so nothing further needs collapsing here.
    write_catalog(tmp_path, monkeypatch, "TEST-MIB", {
        "1.3.6.1.4.1.99999.12.2.2.1.18": {"type": "OBJECT-TYPE", "name": "testTunEntInOctets"},
        "1.3.6.1.4.1.99999.12.2.2.1.19": {"type": "OBJECT-TYPE", "name": "testTunEntOutOctets"},
    })

    branches = services.catalog_branches("1.3.6.1.4.1.99999")

    assert set(branches) == {
        "1.3.6.1.4.1.99999.12.2.2.1.18",
        "1.3.6.1.4.1.99999.12.2.2.1.19",
    }


def test_oids_outside_the_requested_prefix_are_ignored(tmp_path, monkeypatch):
    write_catalog(tmp_path, monkeypatch, "TEST-MIB", {
        "1.3.6.1.4.1.99999.1": {"type": "OBJECT-TYPE", "name": "inScope"},
        "1.3.6.1.4.1.11111.1": {"type": "OBJECT-TYPE", "name": "differentVendor"},
    })

    branches = services.catalog_branches("1.3.6.1.4.1.99999")

    assert branches == ["1.3.6.1.4.1.99999.1"]


def test_no_catalog_directory_returns_empty_rather_than_erroring(tmp_path, monkeypatch):
    monkeypatch.setattr(services, "MIB_CATALOG", tmp_path / "does-not-exist")

    assert services.catalog_branches("1.3.6.1.4.1.99999") == []


def test_max_branches_caps_the_result(tmp_path, monkeypatch):
    entries = {
        f"1.3.6.1.4.1.99999.{i}": {"type": "OBJECT-TYPE", "name": f"obj{i}"}
        for i in range(10)
    }
    write_catalog(tmp_path, monkeypatch, "TEST-MIB", entries)

    branches = services.catalog_branches("1.3.6.1.4.1.99999", max_branches=3)

    assert len(branches) == 3


def test_accepts_a_list_of_prefixes_and_matches_any_of_them(tmp_path, monkeypatch):
    # enterprise_subtree() returns a device's narrow product-specific prefix
    # plus (when the vendor has one) a documented shared/common prefix, as a
    # list — catalog_branches() must match an OID under either, not just the
    # first, or the caller would have to run this twice and merge results.
    write_catalog(tmp_path, monkeypatch, "TEST-MIB", {
        "1.3.6.1.4.1.99999.106.1": {"type": "OBJECT-TYPE", "name": "productSpecific"},
        "1.3.6.1.4.1.99999.100.1": {"type": "OBJECT-TYPE", "name": "vendorCommon"},
        "1.3.6.1.4.1.99999.101.1": {"type": "OBJECT-TYPE", "name": "differentProduct"},
    })

    branches = services.catalog_branches(["1.3.6.1.4.1.99999.106", "1.3.6.1.4.1.99999.100"])

    assert set(branches) == {"1.3.6.1.4.1.99999.106.1", "1.3.6.1.4.1.99999.100.1"}
    assert "1.3.6.1.4.1.99999.101.1" not in branches


def test_single_prefix_string_still_works(tmp_path, monkeypatch):
    # Backward compatible: a bare string behaves exactly as before a list of
    # prefixes was supported, so existing callers (and the tests above) don't
    # need to change.
    write_catalog(tmp_path, monkeypatch, "TEST-MIB", {
        "1.3.6.1.4.1.99999.1": {"type": "OBJECT-TYPE", "name": "testScalar"},
    })

    assert services.catalog_branches("1.3.6.1.4.1.99999") == ["1.3.6.1.4.1.99999.1"]


class FakeSnmpget:
    """Stands in for probe.snmpget(ip, oid, ...) -> (value, error)."""

    def __init__(self, value):
        self.value = value

    def __call__(self, ip, oid, profile, conf_dir, timeout, retries):
        return self.value, None


def test_enterprise_subtree_narrows_to_the_devices_own_product_line(monkeypatch):
    # The exact bug this guards: a FortiSwitch's sysObjectID is under
    # enterprises.12356.106, but a FortiGate is also under enterprises.12356
    # (.101) — collapsing to the bare vendor number pulls every OTHER
    # Fortinet product's catalogued branches into the walk too. Measured on
    # real hardware: ~350 wrong-product branches at ~100-250ms of SNMP
    # round-trip each, turning a few-second walk into minutes.
    monkeypatch.setattr(
        services.probe, "snmpget",
        FakeSnmpget("SNMPv2-SMI::enterprises.12356.106.1.2484"),
    )
    monkeypatch.setattr(services, "VENDOR_COMMON_SUBTREE", {})  # isolate this behavior

    prefixes, label = services.enterprise_subtree("10.0.0.1", {}, "/tmp", 2, 1)

    assert prefixes == ["1.3.6.1.4.1.12356.106"]
    assert "106" in label


def test_enterprise_subtree_adds_the_vendor_common_subtree_when_known(monkeypatch):
    # FORTINET-CORE-MIB (enterprises.12356.100) documents objects shared
    # across Fortinet's whole product line, separate from each product's own
    # tree — narrowing to the product-specific prefix must not silently drop
    # a device's genuinely-implemented common objects along with the
    # irrelevant other-product ones.
    monkeypatch.setattr(
        services.probe, "snmpget",
        FakeSnmpget("SNMPv2-SMI::enterprises.12356.106.1.2484"),
    )
    monkeypatch.setattr(services, "VENDOR_COMMON_SUBTREE", {12356: "100"})

    prefixes, label = services.enterprise_subtree("10.0.0.1", {}, "/tmp", 2, 1)

    assert set(prefixes) == {"1.3.6.1.4.1.12356.106", "1.3.6.1.4.1.12356.100"}
    assert "common" in label


def test_skip_discovery_objects_are_excluded_by_name(tmp_path, monkeypatch):
    # fgIpSessTable (FortiGate's live firewall session table) does not
    # respect snmpbulkwalk's -t/-r flags in practice on a busy device — it
    # was measured hanging well past any reasonable per-branch cap while
    # walking a table with thousands of constantly-changing rows nobody
    # wants discovered this way anyway (the interesting number is a scalar
    # COUNT elsewhere). Skipped by name, not OID, so the exclusion survives
    # a catalog rebuild that might renumber things.
    write_catalog(tmp_path, monkeypatch, "TEST-MIB", {
        "1.3.6.1.4.1.99999.11.2.1": {"type": "OBJECT-TYPE", "name": "fgIpSessTable"},
        "1.3.6.1.4.1.99999.11.2.2": {"type": "OBJECT-TYPE", "name": "someOtherTable"},
    })

    branches = services.catalog_branches("1.3.6.1.4.1.99999")

    assert branches == ["1.3.6.1.4.1.99999.11.2.2"]


def test_skip_discovery_objects_also_excludes_the_tables_own_entry(tmp_path, monkeypatch):
    # The exact bug found and fixed after the first skip-list attempt: a MIB
    # table's ENTRY (the SEQUENCE row definition) is catalogued as its own
    # separate OBJECT-TYPE distinct from the table itself. Skipping only
    # "fgIpSessTable" by exact name left "fgIpSessEntry" un-skipped and it
    # reproduced the identical hang, measured on real hardware. Skipping
    # must cover the whole OID subtree under a skip-listed object, not one
    # exact name.
    write_catalog(tmp_path, monkeypatch, "TEST-MIB", {
        "1.3.6.1.4.1.99999.11.2.1": {"type": "OBJECT-TYPE", "name": "fgIpSessTable"},
        "1.3.6.1.4.1.99999.11.2.1.1": {"type": "OBJECT-TYPE", "name": "fgIpSessEntry"},
        "1.3.6.1.4.1.99999.11.2.1.1.1": {"type": "OBJECT-TYPE", "name": "fgIpSessIndex"},
        "1.3.6.1.4.1.99999.11.2.2": {"type": "OBJECT-TYPE", "name": "someOtherTable"},
    })

    branches = services.catalog_branches("1.3.6.1.4.1.99999")

    assert branches == ["1.3.6.1.4.1.99999.11.2.2"]


def test_enterprise_subtree_falls_back_to_bare_vendor_when_no_product_segment(monkeypatch):
    # Some agents report a sysObjectID with nothing after the vendor number —
    # there is no product line to narrow to, so the bare vendor prefix is the
    # correct (and only) answer, exactly as before this change.
    monkeypatch.setattr(
        services.probe, "snmpget",
        FakeSnmpget("SNMPv2-SMI::enterprises.12356"),
    )

    prefixes, label = services.enterprise_subtree("10.0.0.1", {}, "/tmp", 2, 1)

    assert prefixes == ["1.3.6.1.4.1.12356"]
