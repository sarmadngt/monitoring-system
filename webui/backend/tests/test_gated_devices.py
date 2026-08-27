"""Tests for services.gated_devices() — the Telegraf-eligibility gate.

This is the single most consequential piece of logic in the pipeline: it is
what stands between "someone typed a profile into the UI" and "Telegraf
actually polls this device". A regression here either lets an unreachable,
unverified device back into a generated config (the exact bug this gate was
built to close — a dead Access Point with a stray config erroring every
poll cycle), or wrongly excludes a device that should be polling.

Each test controls its own probe.json and resolved/ fixtures via monkeypatch
rather than touching the real webui/data/, so these run identically on a
clean checkout with no devices ever probed.
"""
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import services  # noqa: E402


def device(ip, enabled=True, profile="fortigate"):
    return {"ip": ip, "enabled": enabled, "profile": profile}


def write_probe(tmp_path, monkeypatch, records):
    probe_path = tmp_path / "probe.json"
    probe_path.write_text(json.dumps({"records": records}))
    monkeypatch.setattr(services, "PROBE_RESULT_PATH", probe_path)


def write_resolved(tmp_path, monkeypatch, ips):
    resolved_dir = tmp_path / "resolved"
    resolved_dir.mkdir()
    for ip in ips:
        (resolved_dir / f"{ip}.json").write_text("{}")
    monkeypatch.setattr(services, "RESOLVED_DIR", resolved_dir)


def test_device_passing_every_check_is_eligible(tmp_path, monkeypatch):
    write_probe(tmp_path, monkeypatch, [{"ip": "10.0.0.1", "snmp_state": "OK"}])
    write_resolved(tmp_path, monkeypatch, ["10.0.0.1"])

    eligible, rejected = services.gated_devices([device("10.0.0.1")])

    assert eligible == [device("10.0.0.1")]
    assert rejected == []


def test_device_never_probed_is_rejected(tmp_path, monkeypatch):
    write_probe(tmp_path, monkeypatch, [])  # no probe records at all
    write_resolved(tmp_path, monkeypatch, [])

    eligible, rejected = services.gated_devices([device("10.0.0.1")])

    assert eligible == []
    assert len(rejected) == 1
    assert rejected[0]["ip"] == "10.0.0.1"
    assert any("never probed" in r for r in rejected[0]["reasons"])


def test_device_that_only_answered_ping_not_snmp_is_rejected(tmp_path, monkeypatch):
    # The exact real-world case this gate exists for: reachable, but SNMP
    # never actually authenticated (auth failure, wrong creds, dead agent).
    write_probe(tmp_path, monkeypatch, [{"ip": "10.0.0.1", "snmp_state": "NO ANSWER"}])
    write_resolved(tmp_path, monkeypatch, [])

    eligible, rejected = services.gated_devices([device("10.0.0.1")])

    assert eligible == []
    reasons = rejected[0]["reasons"]
    assert any("NO ANSWER" in r for r in reasons)


def test_reachable_and_verified_but_never_mib_resolved_is_rejected(tmp_path, monkeypatch):
    # A device can be genuinely SNMP-OK and still fail the gate if nobody
    # ever ran mib_match.py against it — "assigned a profile by hand" is not
    # the same claim as "proven to have working OIDs for that profile".
    write_probe(tmp_path, monkeypatch, [{"ip": "10.0.0.1", "snmp_state": "OK"}])
    write_resolved(tmp_path, monkeypatch, [])  # never resolved

    eligible, rejected = services.gated_devices([device("10.0.0.1")])

    assert eligible == []
    assert any("no resolved MIB mapping" in r for r in rejected[0]["reasons"])


def test_disabled_device_is_rejected_even_if_otherwise_fully_verified(tmp_path, monkeypatch):
    write_probe(tmp_path, monkeypatch, [{"ip": "10.0.0.1", "snmp_state": "OK"}])
    write_resolved(tmp_path, monkeypatch, ["10.0.0.1"])

    eligible, rejected = services.gated_devices([device("10.0.0.1", enabled=False)])

    assert eligible == []
    assert any("disabled" in r for r in rejected[0]["reasons"])


def test_device_with_no_profile_is_rejected_even_if_otherwise_fully_verified(tmp_path, monkeypatch):
    write_probe(tmp_path, monkeypatch, [{"ip": "10.0.0.1", "snmp_state": "OK"}])
    write_resolved(tmp_path, monkeypatch, ["10.0.0.1"])

    eligible, rejected = services.gated_devices([device("10.0.0.1", profile="")])

    assert eligible == []
    assert any("no profile" in r for r in rejected[0]["reasons"])


def test_manually_assigning_a_profile_does_not_bypass_reachability_or_mib_checks(tmp_path, monkeypatch):
    # Regression test for exactly what was verified by hand during
    # development: assigning a profile to a dead device must not be enough
    # to get it into a generated Telegraf config.
    write_probe(tmp_path, monkeypatch, [{"ip": "10.0.0.1", "snmp_state": "NO ANSWER"}])
    write_resolved(tmp_path, monkeypatch, [])

    eligible, rejected = services.gated_devices([device("10.0.0.1", profile="fortigate")])

    assert eligible == []
    reasons = rejected[0]["reasons"]
    assert not any("no profile" in r for r in reasons)  # profile check itself passes
    assert any("not SNMP-verified" in r for r in reasons)
    assert any("no resolved MIB mapping" in r for r in reasons)


def test_mixed_fleet_only_the_fully_verified_devices_pass(tmp_path, monkeypatch):
    write_probe(tmp_path, monkeypatch, [
        {"ip": "10.0.0.1", "snmp_state": "OK"},
        {"ip": "10.0.0.2", "snmp_state": "OK"},
        {"ip": "10.0.0.3", "snmp_state": "NO ANSWER"},
    ])
    write_resolved(tmp_path, monkeypatch, ["10.0.0.1", "10.0.0.2"])  # .3 never resolved

    devices = [device("10.0.0.1"), device("10.0.0.2"), device("10.0.0.3")]
    eligible, rejected = services.gated_devices(devices)

    assert {d["ip"] for d in eligible} == {"10.0.0.1", "10.0.0.2"}
    assert {r["ip"] for r in rejected} == {"10.0.0.3"}


def test_corrupt_probe_file_fails_closed_not_open(tmp_path, monkeypatch):
    # If the probe result file is unreadable, every device must be treated
    # as unverified — never silently treated as passing.
    probe_path = tmp_path / "probe.json"
    probe_path.write_text("{not valid json")
    monkeypatch.setattr(services, "PROBE_RESULT_PATH", probe_path)
    write_resolved(tmp_path, monkeypatch, ["10.0.0.1"])

    eligible, rejected = services.gated_devices([device("10.0.0.1")])

    assert eligible == []
    assert any("never probed" in r for r in rejected[0]["reasons"])
