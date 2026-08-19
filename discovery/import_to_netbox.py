#!/usr/bin/env python3
"""Parse nmap XML output and upsert discovered hosts into NetBox.

For each live host found by scan.sh, creates/updates:
  - an IPAM Prefix for the scanned network (once)
  - a DCIM Device (name = IP address, stable across re-scans even if
    reverse DNS flaps)
  - an interface on that device with the discovered IP assigned as
    primary_ip4
  - comments on the device summarizing hostname, MAC, and open ports

Re-running against a fresh scan updates existing records in place rather
than creating duplicates (matched by device name == IP address).
"""
import os
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

import pynetbox

HERE = Path(__file__).resolve().parent


def load_env():
    env = {}
    env_path = HERE / ".env"
    for line in env_path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        env[k.strip()] = v.strip().strip('"').strip("'")
    return env


def parse_nmap_xml(path):
    tree = ET.parse(path)
    root = tree.getroot()
    hosts = []
    for host_el in root.findall("host"):
        status = host_el.find("status")
        if status is None or status.get("state") != "up":
            continue

        addr_ipv4 = None
        mac = None
        mac_vendor = None
        for addr_el in host_el.findall("address"):
            if addr_el.get("addrtype") == "ipv4":
                addr_ipv4 = addr_el.get("addr")
            elif addr_el.get("addrtype") == "mac":
                mac = addr_el.get("addr")
                mac_vendor = addr_el.get("vendor") or None
        if not addr_ipv4:
            continue

        hostname = None
        hostnames_el = host_el.find("hostnames")
        if hostnames_el is not None:
            hn = hostnames_el.find("hostname")
            if hn is not None:
                hostname = hn.get("name")

        ports = []
        ports_el = host_el.find("ports")
        if ports_el is not None:
            for port_el in ports_el.findall("port"):
                state_el = port_el.find("state")
                if state_el is None or state_el.get("state") != "open":
                    continue
                portid = port_el.get("portid")
                proto = port_el.get("protocol")
                service_el = port_el.find("service")
                svc = ""
                if service_el is not None:
                    name = service_el.get("name", "")
                    product = service_el.get("product", "")
                    version = service_el.get("version", "")
                    svc = " ".join(p for p in [name, product, version] if p)
                ports.append(f"{portid}/{proto} {svc}".strip())

        hosts.append({
            "ip": addr_ipv4,
            "mac": mac,
            "mac_vendor": mac_vendor,
            "hostname": hostname,
            "ports": ports,
        })
    return hosts


def get_or_create(endpoint, defaults=None, **filters):
    result = endpoint.get(**filters)
    if result:
        return result, False
    # GET filters like "manufacturer_id" aren't valid POST field names
    # (the write field is "manufacturer"); strip the "_id" suffix for create.
    create_filters = {k[:-3] if k.endswith("_id") else k: v for k, v in filters.items()}
    payload = {**create_filters, **(defaults or {})}
    return endpoint.create(payload), True


def main():
    env = load_env()
    xml_path = sys.argv[1] if len(sys.argv) > 1 else str(HERE / "output" / "latest.xml")
    if not os.path.exists(xml_path):
        print(f"No scan output at {xml_path} — run ./scan.sh first.", file=sys.stderr)
        sys.exit(1)

    hosts = parse_nmap_xml(xml_path)
    print(f"Parsed {len(hosts)} live host(s) from {xml_path}")
    if not hosts:
        return

    nb = pynetbox.api(env["NETBOX_URL"], token=env["NETBOX_TOKEN"])

    tag, _ = get_or_create(
        nb.extras.tags,
        slug="nmap-discovered",
        defaults={"name": "nmap-discovered", "color": "2196f3"},
    )
    manufacturer, _ = get_or_create(
        nb.dcim.manufacturers,
        slug="unknown",
        defaults={"name": "Unknown"},
    )
    device_role, _ = get_or_create(
        nb.dcim.device_roles,
        slug="discovered-host",
        defaults={"name": "Discovered Host", "color": "9e9e9e"},
    )
    device_type, _ = get_or_create(
        nb.dcim.device_types,
        slug="generic-host",
        manufacturer_id=manufacturer.id,
        defaults={"model": "Generic Host"},
    )
    site, _ = get_or_create(
        nb.dcim.sites,
        slug=env["NETBOX_SITE_SLUG"],
        defaults={"name": env["NETBOX_SITE_NAME"], "status": "active"},
    )
    get_or_create(
        nb.ipam.prefixes,
        prefix=env["SCAN_TARGET"],
        defaults={"site_id": site.id, "status": "active", "description": "Discovered via nmap"},
    )

    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    created_count = 0
    updated_count = 0

    for h in hosts:
        device_name = h["ip"]
        device = nb.dcim.devices.get(name=device_name, site_id=site.id)
        if device is None:
            device = nb.dcim.devices.create({
                "name": device_name,
                "device_type": device_type.id,
                "role": device_role.id,
                "site": site.id,
                "status": "active",
                "tags": [tag.id],
            })
            created_count += 1
        else:
            updated_count += 1

        iface = nb.dcim.interfaces.get(device_id=device.id, name="scanned0")
        if iface is None:
            iface = nb.dcim.interfaces.create({
                "device": device.id,
                "name": "scanned0",
                "type": "virtual",
            })

        ip_obj = nb.ipam.ip_addresses.get(address=f"{h['ip']}/32")
        ip_desc = h["hostname"] or ""
        if ip_obj is None:
            ip_obj = nb.ipam.ip_addresses.create({
                "address": f"{h['ip']}/32",
                "status": "active",
                "description": ip_desc,
                "assigned_object_type": "dcim.interface",
                "assigned_object_id": iface.id,
                "tags": [tag.id],
            })
        else:
            ip_obj.description = ip_desc
            ip_obj.assigned_object_type = "dcim.interface"
            ip_obj.assigned_object_id = iface.id
            ip_obj.save()

        if device.primary_ip4 is None or device.primary_ip4.id != ip_obj.id:
            device.primary_ip4 = ip_obj.id

        comment_lines = [f"Last scanned: {now}"]
        if h["hostname"]:
            comment_lines.append(f"Hostname: {h['hostname']}")
        if h["mac"]:
            vendor = f" ({h['mac_vendor']})" if h["mac_vendor"] else ""
            comment_lines.append(f"MAC: {h['mac']}{vendor}")
        if h["ports"]:
            comment_lines.append("Open ports:")
            comment_lines.extend(f"  {p}" for p in h["ports"])
        else:
            comment_lines.append("Open ports: none detected")
        device.comments = "\n".join(comment_lines)
        device.save()

        print(f"  {h['ip']:<15} {'(' + h['hostname'] + ')' if h['hostname'] else '':<30} {len(h['ports'])} open port(s)")

    print(f"\nDone. {created_count} device(s) created, {updated_count} updated.")
    print(f"View them at {env['NETBOX_URL']}/dcim/devices/")


if __name__ == "__main__":
    main()
