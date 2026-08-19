#!/usr/bin/env python3
"""Probe every NetBox device's primary IP for SNMPv2c and record the result.

For each device with a primary_ip4 in NetBox:
  1. Try `snmpget sysDescr.0` against each community string in
     SNMP_COMMUNITIES (in order) until one responds.
  2. If one responds, pull the rest of the standard system group
     (sysObjectID, sysUpTime, sysContact, sysName, sysLocation) in a single
     follow-up request.
  3. Write the results onto the Device as custom fields, and tag it
     "snmp-enabled" (removing the tag if a previously-reachable device no
     longer responds).

The community string that worked is never written to NetBox — it stays
local to this script's output, since custom fields are readable by anyone
with NetBox access.

Numeric OIDs are used throughout (not symbolic names like sysDescr.0) so
this doesn't depend on net-snmp's MIB files being installed/loadable.

IMPORTANT: SNMPv1/v2c agents silently drop requests with an unrecognized
community string — there's no "auth failed" response, unlike e.g. a TCP
RST. So a non-response is indistinguishable from "no SNMP agent at all."
This script does NOT claim a negative result means SNMP is absent — it
only records which community strings were tried and got no reply, and
leaves `snmp_reachable` unset (not False) in that case rather than
asserting a fact it can't actually verify.
"""
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

import pynetbox

HERE = Path(__file__).resolve().parent

SYSTEM_OIDS = {
    "snmp_sys_descr": "1.3.6.1.2.1.1.1.0",
    "snmp_sys_object_id": "1.3.6.1.2.1.1.2.0",
    "snmp_sys_uptime": "1.3.6.1.2.1.1.3.0",
    "snmp_sys_contact": "1.3.6.1.2.1.1.4.0",
    "snmp_sys_name": "1.3.6.1.2.1.1.5.0",
    "snmp_sys_location": "1.3.6.1.2.1.1.6.0",
}
SYSDESCR_OID = SYSTEM_OIDS["snmp_sys_descr"]

CUSTOM_FIELDS = [
    {
        "name": "snmp_reachable", "type": "boolean", "label": "SNMP Reachable (confirmed)",
        "description": (
            "True only if a tried community string got a response. Blank "
            "does NOT mean no SNMP agent — wrong credentials look the same "
            "as none. See snmp_communities_tried."
        ),
    },
    {"name": "snmp_sys_descr", "type": "text", "label": "SNMP sysDescr"},
    {"name": "snmp_sys_name", "type": "text", "label": "SNMP sysName"},
    {"name": "snmp_sys_object_id", "type": "text", "label": "SNMP sysObjectID"},
    {"name": "snmp_sys_uptime", "type": "text", "label": "SNMP sysUpTime"},
    {"name": "snmp_sys_contact", "type": "text", "label": "SNMP sysContact"},
    {"name": "snmp_sys_location", "type": "text", "label": "SNMP sysLocation"},
    {"name": "snmp_checked_at", "type": "text", "label": "SNMP Last Checked"},
    {
        "name": "snmp_communities_tried", "type": "text", "label": "SNMP Communities Tried",
        "description": "Community strings attempted this run (not necessarily all strings ever tried).",
    },
]


def load_env():
    env = {}
    for line in (HERE / ".env").read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        env[k.strip()] = v.strip().strip('"').strip("'")
    return env


def snmpget(ip, community, oids, timeout, retries):
    cmd = ["snmpget", "-v2c", "-c", community, "-t", str(timeout), "-r", str(retries), "-Oqv", ip, *oids]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=(timeout * (retries + 1)) + 3)
    except subprocess.TimeoutExpired:
        return None
    if result.returncode != 0:
        return None
    lines = [l.strip() for l in result.stdout.strip().splitlines()]
    if len(lines) != len(oids):
        return None
    return lines


def find_working_community(ip, communities, timeout, retries):
    for community in communities:
        if snmpget(ip, community, [SYSDESCR_OID], timeout, retries) is not None:
            return community
    return None


def ensure_custom_fields(nb):
    for spec in CUSTOM_FIELDS:
        existing = nb.extras.custom_fields.get(name=spec["name"])
        if existing:
            desc = spec.get("description", "")
            if existing.label != spec["label"] or (existing.description or "") != desc:
                existing.label = spec["label"]
                existing.description = desc
                existing.save()
                print(f"  updated custom field: {spec['name']}")
            continue
        nb.extras.custom_fields.create({
            "name": spec["name"],
            "type": spec["type"],
            "label": spec["label"],
            "description": spec.get("description", ""),
            "object_types": ["dcim.device"],
        })
        print(f"  created custom field: {spec['name']}")


def ensure_tag(nb, name, color):
    tag = nb.extras.tags.get(slug=name)
    if tag:
        return tag
    return nb.extras.tags.create({"name": name, "slug": name, "color": color})


def main():
    env = load_env()
    timeout = int(env.get("SNMP_TIMEOUT", "2"))
    retries = int(env.get("SNMP_RETRIES", "1"))
    communities = [c.strip() for c in env.get("SNMP_COMMUNITIES", "public").split(",") if c.strip()]

    nb = pynetbox.api(env["NETBOX_URL"], token=env["NETBOX_TOKEN"])

    print("Ensuring NetBox custom fields exist...")
    ensure_custom_fields(nb)
    snmp_tag = ensure_tag(nb, "snmp-enabled", "4caf50")

    devices = list(nb.dcim.devices.filter(site=env["NETBOX_SITE_SLUG"]))
    print(f"Checking {len(devices)} device(s) for SNMPv2c ({', '.join(communities)}) ...")

    reachable_count = 0
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    tried_str = ", ".join(communities)

    for device in devices:
        if not device.primary_ip4:
            print(f"  {device.name:<15} skipped (no primary IP)")
            continue
        ip = str(device.primary_ip4).split("/")[0]

        community = find_working_community(ip, communities, timeout, retries)
        cf = dict(device.custom_fields)
        tag_slugs = {t.slug if hasattr(t, "slug") else t for t in device.tags}
        cf["snmp_checked_at"] = now
        cf["snmp_communities_tried"] = tried_str

        if community is None:
            # Unconfirmed, NOT a negative claim: wrong community and "no agent"
            # are indistinguishable over the wire. Clear to null rather than
            # writing False, which would assert something we can't verify.
            cf["snmp_reachable"] = None
            device.custom_fields = cf
            if "snmp-enabled" in tag_slugs:
                device.tags = [t for t in device.tags if (t.slug if hasattr(t, "slug") else t) != "snmp-enabled"]
            device.save()
            print(f"  {ip:<15} {device.name:<25} no response (tried: {tried_str}) — SNMP presence unconfirmed")
            continue

        oid_list = list(SYSTEM_OIDS.values())
        values = snmpget(ip, community, oid_list, timeout, retries)
        if values is None:
            # Responded to the single-OID probe but not the follow-up (rare) — record reachable, no detail.
            cf["snmp_reachable"] = True
            device.custom_fields = cf
            device.tags = list(device.tags) + [snmp_tag.id] if "snmp-enabled" not in tag_slugs else device.tags
            device.save()
            print(f"  {ip:<15} {device.name:<25} SNMP up, but system-group fetch failed")
            reachable_count += 1
            continue

        for field_name, value in zip(SYSTEM_OIDS.keys(), values):
            cf[field_name] = value
        cf["snmp_reachable"] = True
        device.custom_fields = cf
        if "snmp-enabled" not in tag_slugs:
            device.tags = list(device.tags) + [snmp_tag.id]
        device.save()
        reachable_count += 1
        sys_descr = cf.get("snmp_sys_descr", "")[:60]
        print(f"  {ip:<15} {device.name:<25} SNMP OK — {sys_descr}")

    unconfirmed = len(devices) - reachable_count
    print(f"\nDone. {reachable_count} of {len(devices)} device(s) confirmed via SNMP (tried: {tried_str}).")
    if unconfirmed:
        print(
            f"{unconfirmed} unconfirmed — this means no response to the tried community "
            f"string(s), NOT a confirmed absence of SNMP. Add more candidates to "
            f"SNMP_COMMUNITIES in .env and re-run to get a fuller picture."
        )
    print(f"View confirmed devices in NetBox filtered by tag: {env['NETBOX_URL']}/dcim/devices/?tag=snmp-enabled")


if __name__ == "__main__":
    main()
