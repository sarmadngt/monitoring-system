#!/usr/bin/env python3
"""Probe a known list of device IPs: ICMP first, then SNMPv3, and write a report.

Here the inventory is already known — it comes from a spreadsheet passed
via --inventory, or these same functions are imported directly by
webui/backend/services.py against the web UI's own device list. Either way,
nothing is discovered here and nothing is written to any external inventory
system. The single question this answers is: for each IP we intend to
monitor, does it answer ICMP, and does it answer SNMPv3 with the
credentials we hold?

Three stages, in that order:

  1. ICMP echo to every IP in the spreadsheet.
  2. SNMPv3 get of sysDescr.0 for the hosts that replied. Anything that
     answers gets the rest of the standard system group pulled as well.
  3. A UDP/161 port check on whatever stayed silent in stage 2, to work out
     whether the silence means "no agent" or "something in the way".

Hosts that fail the ping are not probed over SNMP by default, matching the
intended sequence. Plenty of firewalls and cameras drop ICMP while still
running an SNMP agent, so `--snmp-all` probes every IP regardless — worth a
run before concluding a silent host is dead.

WHAT A NON-ANSWER MEANS, and why stage 3 exists. Silence over SNMP is the
most expensive result in this report, because on its own it sends you
auditing firewall rules for a device that simply has no agent running. Stage
3 resolves that wherever the network allows: a host with nothing bound to
UDP/161 answers with an ICMP port-unreachable, and only the destination host
can send one, so receiving it proves both that the path is clean and that no
agent is listening.

So each host lands in one of four buckets, and none of them are overclaimed:

  * OK        — answered and authenticated. This is the list you want.
  * REJECTED  — an agent is definitely there, but our profile is wrong for it.
  * NO AGENT  — conclusive: nothing listening on UDP/161, path proven clean.
                Fix this on the device, not on the network.
  * NO ANSWER — still genuinely unknown: filtered UDP/161, an SNMP host
                allowlist that omits us, or an agent ignoring unknown senders.

Note that REJECTED depends on the agent being willing to say so. Some agents
answer an unknown v3 user with a USM report; others drop it without a word,
which is indistinguishable from having no agent at all. A FortiSwitch on this
network was observed doing exactly that. So NO ANSWER never rules out a
credentials problem, and NO AGENT is the only conclusive form of silence.

Passphrases never touch a command line (argv is readable by any local user
via `ps`). They go to net-snmp through a 0600 snmp.conf in a private temp
dir pointed at by SNMPCONFPATH, removed when the run ends.

Numeric OIDs throughout, not symbolic names like sysDescr.0, so this doesn't
depend on net-snmp's MIB files being installed — which matters here because
SNMPCONFPATH also bypasses the system /etc/snmp/snmp.conf that would
normally configure MIB loading.

Usage:
    ./probe_inventory.py                     # ping, then SNMP the responders
    ./probe_inventory.py --snmp-all          # SNMP every IP, ping or not
    ./probe_inventory.py --inventory x.xlsx  # a different spreadsheet
"""
import argparse
import csv
import ipaddress
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
import zipfile
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUTPUT_DIR = HERE / "output"

# The standard system group. sysDescr is the reachability probe; the rest are
# only fetched from hosts that already answered, so silent hosts cost one
# round trip, not six.
SYSDESCR_OID = "1.3.6.1.2.1.1.1.0"
SYSTEM_OIDS = [
    ("sysDescr", SYSDESCR_OID),
    ("sysObjectID", "1.3.6.1.2.1.1.2.0"),
    ("sysUpTime", "1.3.6.1.2.1.1.3.0"),
    ("sysContact", "1.3.6.1.2.1.1.4.0"),
    ("sysName", "1.3.6.1.2.1.1.5.0"),
    ("sysLocation", "1.3.6.1.2.1.1.6.0"),
]

AUTH_PROTOS = {
    "MD5": "MD5", "SHA": "SHA", "SHA1": "SHA", "SHA-1": "SHA",
    "SHA224": "SHA-224", "SHA-224": "SHA-224",
    "SHA256": "SHA-256", "SHA-256": "SHA-256",
    "SHA384": "SHA-384", "SHA-384": "SHA-384",
    "SHA512": "SHA-512", "SHA-512": "SHA-512",
}
PRIV_PROTOS = {
    "DES": "DES",
    "AES": "AES", "AES128": "AES", "AES-128": "AES",
    "AES192": "AES-192", "AES-192": "AES-192",
    "AES256": "AES-256", "AES-256": "AES-256",
}
LEVELS = {"noauthnopriv": "noAuthNoPriv", "authnopriv": "authNoPriv", "authpriv": "authPriv"}

# Errors only an agent can produce: it received our packet, decoded the v3
# header and answered with a USM report. Distinct from silence.
AGENT_REJECTED = (
    "unknown user name",
    "authentication failure",
    "decryption error",
    "unsupported security level",
    "unknown security",
    "not in time window",
    "unknown engine id",
    "authorizationerror",
)
# net-snmp chatter that isn't an SNMP result; dropped before classifying.
NOISE = re.compile(r"^(MIB search path|Cannot find module|Did not find|No log handling)")

OK, REJECTED, SILENT = "OK", "REJECTED", "NO ANSWER"
NO_AGENT = "NO AGENT"
SKIPPED = "SKIPPED"

# Outcomes of the UDP/161 port check that splits the silent hosts apart.
PORT_CLOSED, PORT_SILENT, PORT_ANSWERED = "closed", "silent", "answered"


# --------------------------------------------------------------------------
# Spreadsheet
# --------------------------------------------------------------------------
# An .xlsx is a zip of XML, so it is read here with the standard library
# rather than pulling in openpyxl/pandas. That keeps this runnable with the
# system python3 on the monitoring host, with no venv and no install step.

XLNS = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"


def _cell_text(cell, shared):
    """Text of one <c> element, resolving shared and inline strings."""
    kind = cell.get("t")
    if kind == "inlineStr":
        node = cell.find(f"{XLNS}is")
        return "".join(t.text or "" for t in node.iter(f"{XLNS}t")) if node is not None else ""
    value = cell.find(f"{XLNS}v")
    if value is None or value.text is None:
        return ""
    if kind == "s":
        index = int(value.text)
        return shared[index] if index < len(shared) else ""
    return value.text


def _column(ref):
    """'C12' -> 'C'. Cell refs are needed because empty cells are omitted."""
    return "".join(ch for ch in ref if ch.isalpha())


def read_sheet(path):
    """Yield each spreadsheet row as a {header: value} dict."""
    with zipfile.ZipFile(path) as book:
        shared = []
        if "xl/sharedStrings.xml" in book.namelist():
            root = ET.fromstring(book.read("xl/sharedStrings.xml"))
            for item in root.findall(f"{XLNS}si"):
                shared.append("".join(t.text or "" for t in item.iter(f"{XLNS}t")))
        # First sheet only. The inventory is a single flat table; if that ever
        # changes this is the line to revisit.
        sheet = ET.fromstring(book.read("xl/worksheets/sheet1.xml"))

    headers = {}
    for row in sheet.iter(f"{XLNS}row"):
        cells = {}
        for cell in row.findall(f"{XLNS}c"):
            text = _cell_text(cell, shared).strip()
            if text:
                cells[_column(cell.get("r", ""))] = text
        if not cells:
            continue
        if not headers:
            headers = cells
            continue
        yield {headers[col]: val for col, val in cells.items() if col in headers}


def find_column(headers, *wanted):
    """Match a header case- and space-insensitively, so 'IP address' works."""
    normalised = {h.lower().replace(" ", "").replace("_", ""): h for h in headers}
    for name in wanted:
        key = name.lower().replace(" ", "").replace("_", "")
        if key in normalised:
            return normalised[key]
    return None


def load_inventory(path):
    """Read the spreadsheet into (targets, skipped).

    Rows without a usable IPv4 address are not silently dropped — they come
    back in `skipped` and are printed in the report, because a device missing
    from the results is otherwise indistinguishable from one that failed.
    """
    rows = list(read_sheet(path))
    if not rows:
        sys.exit(f"No rows found in {path}")

    headers = {h for row in rows for h in row}
    ip_col = find_column(headers, "IP Address", "IP", "Address", "Management IP")
    if not ip_col:
        sys.exit(f"No 'IP Address' column in {path}. Columns found: {', '.join(sorted(headers))}")
    type_col = find_column(headers, "Type", "Device Type", "Role")
    model_col = find_column(headers, "Make & Model", "Make and Model", "Model", "Make")
    site_col = find_column(headers, "Office", "Site", "Location")

    targets, skipped, seen = [], [], {}
    for number, row in enumerate(rows, start=2):
        # Cells in this sheet carry trailing newlines from manual editing.
        raw = (row.get(ip_col) or "").strip()
        record = {
            "row": number,
            "ip": raw,
            "type": (row.get(type_col) or "").strip() if type_col else "",
            "model": (row.get(model_col) or "").strip() if model_col else "",
            "site": (row.get(site_col) or "").strip() if site_col else "",
        }
        label = record["type"] or record["model"] or "(unnamed row)"
        if not raw:
            record["reason"] = "no IP address in the spreadsheet"
            skipped.append(record)
            continue
        try:
            record["ip"] = str(ipaddress.IPv4Address(raw))
        except ipaddress.AddressValueError:
            record["reason"] = f"not a valid IPv4 address: {raw!r}"
            skipped.append(record)
            continue
        if record["ip"] in seen:
            record["reason"] = f"duplicate of row {seen[record['ip']]}"
            skipped.append(record)
            continue
        seen[record["ip"]] = number
        record["label"] = label
        targets.append(record)

    return targets, skipped


# --------------------------------------------------------------------------
# Stage 1: ICMP
# --------------------------------------------------------------------------

def ping(ip, count, timeout):
    """Return (alive, detail). Unprivileged ping is fine — no root needed."""
    cmd = ["ping", "-n", "-q", "-c", str(count), "-W", str(timeout), ip]
    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=(count * timeout) + 5
        )
    except subprocess.TimeoutExpired:
        return False, "ping did not return in time"
    except FileNotFoundError:
        sys.exit("`ping` not found — install iputils.")

    if result.returncode == 0:
        # rtt min/avg/max/mdev = 0.421/0.502/0.583/0.081 ms
        match = re.search(r"=\s*([\d.]+)/([\d.]+)/([\d.]+)", result.stdout)
        return True, f"avg {match.group(2)} ms" if match else "replied"

    text = (result.stdout + result.stderr).lower()
    if "100% packet loss" in text:
        return False, "no ICMP reply"
    reason = " ".join(l.strip() for l in result.stderr.strip().splitlines() if l.strip())
    return False, reason or "ping failed"


# --------------------------------------------------------------------------
# Stage 2: SNMPv3
# --------------------------------------------------------------------------

def load_env(path):
    env = {}
    if not path.exists():
        sys.exit(f"{path} not found. Copy .env.example to .env and fill it in.")
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        env[key.strip()] = value.strip().strip('"').strip("'")
    return env


def build_profile(env):
    """Validate the v3 settings and return the pieces snmpget needs."""
    level = LEVELS.get(env.get("SNMP_V3_LEVEL", "authPriv").strip().lower())
    if not level:
        sys.exit(f"SNMP_V3_LEVEL must be one of: {', '.join(LEVELS.values())}")

    user = env.get("SNMP_V3_USER", "").strip()
    if not user:
        sys.exit("SNMP_V3_USER is required.")

    args = ["-v3", "-l", level, "-u", user]
    conf, described = [], [f"user={user}", f"level={level}"]

    if level in ("authNoPriv", "authPriv"):
        proto = AUTH_PROTOS.get(env.get("SNMP_V3_AUTH_PROTO", "").strip().upper())
        if not proto:
            sys.exit(f"SNMP_V3_AUTH_PROTO must be one of: {', '.join(sorted(set(AUTH_PROTOS.values())))}")
        secret = env.get("SNMP_V3_AUTH_PASS", "")
        if len(secret) < 8:
            sys.exit("SNMP_V3_AUTH_PASS must be at least 8 characters (USM minimum).")
        args += ["-a", proto]
        conf.append(f"defAuthPassphrase {secret}")
        described.append(f"auth={proto}")

    if level == "authPriv":
        proto = PRIV_PROTOS.get(env.get("SNMP_V3_PRIV_PROTO", "").strip().upper())
        if not proto:
            sys.exit(f"SNMP_V3_PRIV_PROTO must be one of: {', '.join(sorted(set(PRIV_PROTOS.values())))}")
        secret = env.get("SNMP_V3_PRIV_PASS", "")
        if len(secret) < 8:
            sys.exit("SNMP_V3_PRIV_PASS must be at least 8 characters (USM minimum).")
        args += ["-x", proto]
        conf.append(f"defPrivPassphrase {secret}")
        described.append(f"priv={proto}")

    return {"user": user, "args": args, "conf": conf, "label": "SNMPv3 " + " ".join(described)}


def make_conf_dir(profile):
    """Private dir holding the passphrases, for SNMPCONFPATH. Caller removes it."""
    path = Path(tempfile.mkdtemp(prefix="pipeline-probe-"))
    path.chmod(0o700)
    conf = path / "snmp.conf"
    conf.write_text("\n".join(profile["conf"]) + "\n")
    conf.chmod(0o600)
    return path


def clean_stderr(text):
    lines = [l.strip() for l in text.strip().splitlines() if l.strip() and not NOISE.match(l.strip())]
    return " ".join(lines)


def snmpget(ip, oid, profile, conf_dir, timeout, retries):
    """Fetch one OID. Returns (value, error) — exactly one of the two is set.

    One OID per call, deliberately: `-Oqv` prints values with no delimiter and
    plenty of real sysDescr values run to several lines, so a multi-OID
    response can't be split back apart reliably.
    """
    cmd = ["snmpget", *profile["args"], "-t", str(timeout), "-r", str(retries), "-Oqv", ip, oid]
    env = {**os.environ, "SNMPCONFPATH": str(conf_dir)}
    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True, env=env,
            timeout=(timeout * (retries + 2)) + 5,
        )
    except subprocess.TimeoutExpired:
        return None, "no answer (snmpget did not return in time)"
    except FileNotFoundError:
        sys.exit("`snmpget` not found — install net-snmp-utils.")
    if result.returncode != 0:
        return None, clean_stderr(result.stderr) or "snmpget failed with no message"

    value = " ".join(l.strip() for l in result.stdout.strip().splitlines()).strip()
    if value.startswith(("No Such Object", "No Such Instance", "No more variables")):
        return "", None
    return value, None


def classify(error):
    """Map an snmpget error into (state, detail) without overclaiming."""
    low = error.lower()
    if any(marker in low for marker in AGENT_REJECTED):
        # Only a live agent can send these, so the host definitely runs SNMP.
        return REJECTED, f"agent answered but rejected our credentials: {error}"
    if "timeout" in low or "no answer" in low:
        return SILENT, "no answer — no agent, filtered UDP/161, or host down"
    return SILENT, f"unclassified error: {error}"


def udp161_state(ip, timeout):
    """Split a silent host into 'nothing listening' vs 'nothing came back'.

    An SNMP non-answer is ambiguous on its own, and that ambiguity is the
    single most expensive thing about this report — it sends you looking at
    firewall rules when the device simply has no agent running. This resolves
    it wherever the network allows.

    If nothing is bound to UDP/161, the host's own IP stack replies with an
    ICMP port-unreachable. Only the destination host sends that, so receiving
    one proves two things at once: the packet arrived (no firewall or routing
    problem anywhere on the path) and no agent is listening. A firewall drop,
    an SNMP host allowlist, or a disabled agent behind a filter all produce
    silence instead — which stays ambiguous, and is reported as such.

    On Linux a *connected* UDP socket surfaces an inbound ICMP port-unreachable
    as ECONNREFUSED on the next operation, which is what `nmap -sU` reads too.
    Doing it this way needs no root, so it runs as part of every probe.

    Caveat: hosts rate-limit ICMP error generation, so a genuinely closed port
    can look silent under heavy scanning. One datagram per host keeps this well
    clear of any sane limit, but it is why 'silent' is never read as proof.
    """
    # An empty ASN.1 SEQUENCE. Enough to draw an ICMP error from a closed
    # port, meaningless to a real agent, and carrying no credentials — this
    # asks "is anyone there", never "will you accept this login".
    probe = b"\x30\x00"
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.connect((ip, 161))
        for attempt in range(2):
            # The ICMP error prompted by one datagram can land after that
            # datagram's recv has already timed out; it is then reported on
            # the next send. Hence two passes before calling it silence.
            sock.send(probe)
            try:
                sock.recv(2048)
                return PORT_ANSWERED
            except socket.timeout:
                continue
        return PORT_SILENT
    except ConnectionRefusedError:
        return PORT_CLOSED
    except OSError as exc:
        return f"error: {exc.strerror or exc}"
    finally:
        sock.close()


def snmp_probe(ip, profile, conf_dir, timeout, retries):
    """sysDescr first; pull the rest of the system group only if it answers."""
    value, error = snmpget(ip, SYSDESCR_OID, profile, conf_dir, timeout, retries)
    if error:
        state, detail = classify(error)
        return state, detail, {}

    facts = {"sysDescr": value}
    for name, oid in SYSTEM_OIDS[1:]:
        got, err = snmpget(ip, oid, profile, conf_dir, timeout, retries)
        if err is None:
            facts[name] = got
    return OK, "authenticated over SNMPv3", facts


# --------------------------------------------------------------------------
# Report
# --------------------------------------------------------------------------

def write_report(path, results, skipped, profile, inventory_path, started, snmp_all):
    ok = [r for r in results if r["snmp_state"] == OK]
    rejected = [r for r in results if r["snmp_state"] == REJECTED]
    no_agent = [r for r in results if r["snmp_state"] == NO_AGENT]
    silent = [r for r in results if r["snmp_state"] == SILENT]
    not_probed = [r for r in results if r["snmp_state"] == SKIPPED]
    pinged = [r for r in results if r["ping_ok"]]

    lines = []
    add = lines.append
    add("=" * 78)
    add("TARGETED INVENTORY PROBE — ICMP then SNMPv3")
    add("=" * 78)
    add(f"Run at      : {started:%Y-%m-%d %H:%M:%S %Z}".rstrip())
    add(f"Inventory   : {inventory_path}")
    add(f"Credentials : {profile['label']}  (passphrases not recorded)")
    add(f"SNMP scope  : {'every IP, ping or not' if snmp_all else 'only IPs that answered ICMP'}")
    add("")
    add(f"IPs in inventory      : {len(results)}")
    add(f"Answered ICMP         : {len(pinged)}")
    add(f"SNMPv3 OK             : {len(ok)}")
    add(f"SNMPv3 REJECTED       : {len(rejected)}")
    add(f"SNMPv3 NO AGENT       : {len(no_agent)}   (conclusive — nothing listening)")
    add(f"SNMPv3 NO ANSWER      : {len(silent)}   (ambiguous)")
    if not_probed:
        add(f"Not probed over SNMP  : {len(not_probed)}   (no ICMP reply; use --snmp-all)")
    if skipped:
        add(f"Rows skipped          : {len(skipped)}   (see the end of this report)")
    add("")
    add("Legend — the last two both look like silence over SNMP, but are not")
    add("the same problem, and the UDP/161 column is what tells them apart.")
    add("")
    add("  OK        answered and authenticated — usable for monitoring.")
    add("  REJECTED  an agent is running, but these credentials are wrong for it.")
    add("  NO AGENT  the host itself sent an ICMP port-unreachable. Nothing is")
    add("            listening on UDP/161 AND the path is clean — so this is a")
    add("            device-side fix (enable SNMP, or the model has no SNMP at")
    add("            all). Do not go looking at firewall rules for these.")
    add("  NO ANSWER nothing came back at all. Still ambiguous: agent disabled")
    add("            behind a filter, UDP/161 blocked in the path, or an SNMP")
    add("            host allowlist that omits this poller. Check the device.")
    add("")
    add("A note on why silence stays ambiguous: agents differ in how they treat")
    add("a request from an unknown v3 user. Some answer with a USM report (that")
    add("is a REJECTED above); others drop it without a word, which is")
    add("indistinguishable from having no agent. So NO ANSWER never rules out a")
    add("credentials problem, and NO AGENT is the only conclusive silence.")
    add("")

    add("-" * 78)
    add("PER-DEVICE RESULTS")
    add("-" * 78)
    add(f"{'IP ADDRESS':<16} {'ICMP':<6} {'SNMPv3':<10} {'UDP/161':<9} {'TYPE':<13} MODEL")
    add("-" * 78)
    for r in results:
        add(
            f"{r['ip']:<16} {('up' if r['ping_ok'] else 'down'):<6} "
            f"{r['snmp_state']:<10} {(r['port161'] or '-'):<9} "
            f"{r['type'][:13]:<13} {r['model'][:22]}"
        )
    add("")

    add("-" * 78)
    add("DETAIL")
    add("-" * 78)
    for r in results:
        add(f"{r['ip']}  ({r['type'] or '?'} / {r['model'] or '?'} / {r['site'] or '?'})")
        add(f"    ICMP    : {'reply — ' if r['ping_ok'] else 'no reply — '}{r['ping_detail']}")
        add(f"    SNMPv3  : {r['snmp_state']} — {r['snmp_detail']}")
        if r["port161"]:
            add(f"    UDP/161 : {r['port161']}")
        for name, _ in SYSTEM_OIDS:
            if r["facts"].get(name):
                add(f"      {name:<12}: {r['facts'][name]}")
        add("")

    if skipped:
        add("-" * 78)
        add("SPREADSHEET ROWS NOT PROBED")
        add("-" * 78)
        for row in skipped:
            what = row["type"] or row["model"] or "(blank row)"
            add(f"  row {row['row']:<3} {what:<20} {row['reason']}")
        add("")

    add("=" * 78)
    add(f"Devices ready for SNMP monitoring: {len(ok)} of {len(results)}")
    if no_agent:
        add(f"Fix on the device, not the network : {len(no_agent)}  ({', '.join(r['ip'] for r in no_agent)})")
    if silent:
        add(f"Still ambiguous, needs a look      : {len(silent)}  ({', '.join(r['ip'] for r in silent)})")
    add("=" * 78)

    path.write_text("\n".join(lines) + "\n")


def write_csv(path, results):
    """Machine-readable twin of the report, for the next step of the pipeline."""
    with path.open("w", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(
            ["ip", "type", "model", "office", "icmp", "icmp_detail",
             "snmp_state", "udp161", "snmp_detail"] + [name for name, _ in SYSTEM_OIDS]
        )
        for r in results:
            writer.writerow(
                [r["ip"], r["type"], r["model"], r["site"],
                 "up" if r["ping_ok"] else "down", r["ping_detail"],
                 r["snmp_state"], r["port161"], r["snmp_detail"]]
                + [r["facts"].get(name, "") for name, _ in SYSTEM_OIDS]
            )


# --------------------------------------------------------------------------

def parse_args():
    ap = argparse.ArgumentParser(
        description="Ping a known list of device IPs, then probe the responders over SNMPv3."
    )
    ap.add_argument("--inventory", metavar="XLSX",
                    help="spreadsheet to read (default: INVENTORY_FILE in .env)")
    ap.add_argument("--snmp-all", action="store_true",
                    help="probe every IP over SNMP, including ones that did not answer ICMP")
    ap.add_argument("--skip-ping", action="store_true",
                    help="skip the ICMP stage entirely and go straight to SNMP")
    ap.add_argument("--output", metavar="PATH",
                    help="write the report here (default: output/snmp_probe_<timestamp>.txt)")
    return ap.parse_args()


def main():
    args = parse_args()
    env = load_env(HERE / ".env")
    profile = build_profile(env)

    inventory_path = Path(args.inventory or env.get("INVENTORY_FILE", ""))
    if not inventory_path.is_absolute():
        inventory_path = (HERE / inventory_path).resolve()
    if not inventory_path.exists():
        sys.exit(f"Inventory file not found: {inventory_path}")

    ping_count = int(env.get("PING_COUNT", 2))
    ping_timeout = int(env.get("PING_TIMEOUT", 1))
    snmp_timeout = int(env.get("SNMP_TIMEOUT", 2))
    snmp_retries = int(env.get("SNMP_RETRIES", 1))
    workers = max(1, int(env.get("WORKERS", 16)))

    targets, skipped = load_inventory(inventory_path)
    started = datetime.now().astimezone()

    print(f"Inventory  : {inventory_path}")
    print(f"Credentials: {profile['label']}")
    print(f"Targets    : {len(targets)} IP(s)" + (f", {len(skipped)} row(s) skipped" if skipped else ""))
    print()

    # Stage 1 — ICMP.
    if args.skip_ping:
        print("Stage 1/3  ICMP ....... skipped (--skip-ping)")
        for t in targets:
            t["ping_ok"], t["ping_detail"] = False, "not tested (--skip-ping)"
    else:
        print(f"Stage 1/3  ICMP echo to {len(targets)} host(s), {workers} at a time")
        with ThreadPoolExecutor(max_workers=workers) as pool:
            outcomes = pool.map(
                lambda t: ping(t["ip"], ping_count, ping_timeout), targets
            )
            for target, (alive, detail) in zip(targets, outcomes):
                target["ping_ok"], target["ping_detail"] = alive, detail
        for t in targets:
            print(f"    {t['ip']:<16} {'up' if t['ping_ok'] else 'down':<5} {t['ping_detail']}")
        print(f"    -> {sum(1 for t in targets if t['ping_ok'])}/{len(targets)} answered ICMP")
    print()

    # Stage 2 — SNMPv3.
    to_probe = targets if (args.snmp_all or args.skip_ping) else [t for t in targets if t["ping_ok"]]
    for t in targets:
        t["snmp_state"], t["snmp_detail"], t["facts"] = SKIPPED, "not probed (no ICMP reply)", {}
        t["port161"] = ""

    if not to_probe:
        print("Stage 2/3  SNMPv3 ..... nothing to probe.")
    else:
        print(f"Stage 2/3  SNMPv3 probe of {len(to_probe)} host(s)")
        conf_dir = make_conf_dir(profile)
        try:
            with ThreadPoolExecutor(max_workers=workers) as pool:
                outcomes = pool.map(
                    lambda t: snmp_probe(t["ip"], profile, conf_dir, snmp_timeout, snmp_retries),
                    to_probe,
                )
                for target, (state, detail, facts) in zip(to_probe, outcomes):
                    target["snmp_state"] = state
                    target["snmp_detail"] = detail
                    target["facts"] = facts
        finally:
            shutil.rmtree(conf_dir, ignore_errors=True)
        for t in to_probe:
            name = t["facts"].get("sysName", "")
            print(f"    {t['ip']:<16} {t['snmp_state']:<10} {name or t['snmp_detail']}")
    print()

    # Stage 3 — resolve the silent hosts. Only they are ambiguous: an OK host
    # obviously has an agent, and a REJECTED one has already proved it has one.
    unresolved = [t for t in targets if t["snmp_state"] == SILENT]
    if unresolved:
        print(f"Stage 3/3  UDP/161 port check on {len(unresolved)} silent host(s)")
        with ThreadPoolExecutor(max_workers=workers) as pool:
            states = pool.map(lambda t: udp161_state(t["ip"], snmp_timeout), unresolved)
            for target, state in zip(unresolved, states):
                target["port161"] = state
                if state == PORT_CLOSED:
                    target["snmp_state"] = NO_AGENT
                    target["snmp_detail"] = (
                        "ICMP port-unreachable from the host: nothing is listening on "
                        "UDP/161, and the path to it is clean"
                    )
                elif state == PORT_SILENT:
                    target["snmp_detail"] = (
                        "no reply on UDP/161 either — filtered, SNMP host allowlist, "
                        "or an agent that ignores unknown senders"
                    )
        for t in unresolved:
            print(f"    {t['ip']:<16} {t['port161']:<9} -> {t['snmp_state']}")
        print()

    OUTPUT_DIR.mkdir(exist_ok=True)
    stamp = started.strftime("%Y%m%d-%H%M%S")
    report = Path(args.output) if args.output else OUTPUT_DIR / f"snmp_probe_{stamp}.txt"
    write_report(report, targets, skipped, profile, inventory_path, started, args.snmp_all)
    csv_path = report.with_suffix(".csv")
    write_csv(csv_path, targets)

    # Stable filenames so the next step doesn't have to guess a timestamp.
    # fetch_oids.py reads latest.csv to find the devices worth walking.
    latest = OUTPUT_DIR / "latest.txt"
    shutil.copyfile(report, latest)
    shutil.copyfile(csv_path, OUTPUT_DIR / "latest.csv")

    ok = sum(1 for t in targets if t["snmp_state"] == OK)
    print(f"SNMPv3 OK: {ok}/{len(targets)}")
    print(f"Report   : {report}")
    print(f"CSV      : {csv_path}")
    print(f"Latest   : {latest}")


if __name__ == "__main__":
    main()
