#!/usr/bin/env python3
"""Prove the device-anchored and fingerprint rules fire, and only where they should.

`suricata -T` says a rule parses. It says nothing about whether the rule matches the
traffic it was written for. This builds a small capture with one packet exchange per
rule, plus control exchanges that must stay silent, replays it through Suricata and
compares the sids that alerted with the sids that were expected to.

Needs scapy and a Suricata binary:

    python tests/replay_test.py --suricata "C:/Program Files/Suricata/suricata.exe"

Every address is from the example groups file. Nothing here is real traffic.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from scapy.all import IP, TCP, UDP, Ether, Raw, wrpcap

ROOT = Path(__file__).resolve().parent.parent
NOWIN = {"creationflags": subprocess.CREATE_NO_WINDOW} if os.name == "nt" else {}

HOME_NET = "[10.10.0.0/16]"
OUTSIDE = "203.0.113.9"          # not in HOME_NET
UNKNOWN = "10.10.30.77"          # in HOME_NET, not in OT_INVENTORY
UNKNOWN_ROUTER = "10.10.30.88"   # the same, playing a cellular gateway
CLIENT = "10.10.20.99"

packets = []
clock = [1_700_000_000.0]
ports = [40000]


def emit(pkt):
    clock[0] += 0.01
    pkt.time = clock[0]
    packets.append(Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / pkt)


def sport():
    ports[0] += 1
    return ports[0]


def syn(src, dst, dport):
    emit(IP(src=src, dst=dst) / TCP(sport=sport(), dport=dport, flags="S", seq=1000))


def synack(src, sport_, dst):
    emit(IP(src=src, dst=dst) / TCP(sport=sport_, dport=sport(), flags="SA", seq=5000, ack=1001))


def session(client, server, dport, turns):
    """A complete TCP session. turns is a list of ("c" or "s", bytes)."""
    sp = sport()
    cseq, sseq = 1000, 5000
    emit(IP(src=client, dst=server) / TCP(sport=sp, dport=dport, flags="S", seq=cseq))
    emit(IP(src=server, dst=client) / TCP(sport=dport, dport=sp, flags="SA", seq=sseq, ack=cseq + 1))
    cseq += 1
    sseq += 1
    emit(IP(src=client, dst=server) / TCP(sport=sp, dport=dport, flags="A", seq=cseq, ack=sseq))
    for who, data in turns:
        if who == "c":
            emit(IP(src=client, dst=server) / TCP(sport=sp, dport=dport, flags="PA", seq=cseq, ack=sseq) / Raw(data))
            cseq += len(data)
            emit(IP(src=server, dst=client) / TCP(sport=dport, dport=sp, flags="A", seq=sseq, ack=cseq))
        else:
            emit(IP(src=server, dst=client) / TCP(sport=dport, dport=sp, flags="PA", seq=sseq, ack=cseq) / Raw(data))
            sseq += len(data)
            emit(IP(src=client, dst=server) / TCP(sport=sp, dport=dport, flags="A", seq=cseq, ack=sseq))
    emit(IP(src=client, dst=server) / TCP(sport=sp, dport=dport, flags="FA", seq=cseq, ack=sseq))
    emit(IP(src=server, dst=client) / TCP(sport=dport, dport=sp, flags="FA", seq=sseq, ack=cseq + 1))
    emit(IP(src=client, dst=server) / TCP(sport=sp, dport=dport, flags="A", seq=cseq + 1, ack=sseq + 1))


def udp(src, dst, dport, data, sport_=None):
    emit(IP(src=src, dst=dst) / UDP(sport=sport_ or sport(), dport=dport) / Raw(data))


def http_reply(server_header, body=b"<html>ok</html>"):
    head = (b"HTTP/1.1 200 OK\r\nServer: " + server_header + b"\r\nContent-Type: text/html\r\n"
            b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n")
    return head + body


GET = b"GET / HTTP/1.1\r\nHost: device\r\nUser-Agent: test\r\n\r\n"
WHO_IS = bytes.fromhex("810b000c0120ffff00ff1008")
# I-Am: object id, max APDU 480, segmentation 0, then the vendor id as the last element.
I_AM_TRIDIUM = bytes.fromhex("810b00180120ffff00ff1000c40200006f2201e091002124")       # vendor 36
I_AM_DISTECH = bytes.fromhex("810b00190120ffff00ff1000c40200006f2201e0910322016c")     # vendor 364
MODBUS_WRITE = bytes.fromhex("00010000000601060001000a")   # FC 6, write single register
MODBUS_WRITE_OK = MODBUS_WRITE
MODBUS_READ = bytes.fromhex("000200000006010300000001")    # FC 3, read holding register
MODBUS_READ_OK = bytes.fromhex("00020000000501030200 0a".replace(" ", ""))
FOX_HELLO = b"fox a 1 -1 fox hello\n{\nfox.version=s:1.0\nid=i:1\n};;\n"

# BVLC function 4, then the originating address and port, then the same NPDU and APDU.
I_AM_FORWARDED_JCI = bytes.fromhex(
    "8104001e" "0a0a3208" "bac0" "0120ffff00ff" "1000c40200006f2201e091002105")  # vendor 5
BBMD = "10.10.30.99"             # in HOME_NET, not in OT_INVENTORY

# NPDU control 0x28: destination and source network fields both present. Global broadcast,
# then source network 5, a one-byte MAC (12) and the hop count, then the same I-Am.
I_AM_ROUTED_SIEMENS = bytes.fromhex(
    "810b001c" "0128ffff00" "0005010c" "ff" "1000c40200006f2201e091002107")       # vendor 7
BAC_ROUTER = "10.10.50.12"       # in OT_INVENTORY: an inventoried BACnet router

# A ReadProperty request and its answer, sent straight to an IP device.
READ_PROPERTY = bytes.fromhex("810a0011" "0104" "0005010c" "0c020000011975")
READ_PROPERTY_ACK = bytes.fromhex("810a0014" "0100" "30010c" "0c0200000119753e21243f")

expected: set[int] = set()
forbidden: set[int] = set()
silent_sources: set[str] = set()
# (sid, source or destination address, why). A control that must stay silent, or an exchange that
# must alert, even when the same sid fires somewhere else in the capture. Each one uses an
# address nothing else uses: a source that has already tripped a "limit" threshold is quiet
# whatever the rule says, so a control sent from it proves nothing.
must_not: list[tuple[int, str, str]] = []
must_fire: list[tuple[int, str, str]] = []


def build(sids: dict[str, int]):
    # --- exposed management
    syn(CLIENT, "10.10.40.31", 23)
    expected.add(1001100)
    syn(OUTSIDE, "10.10.40.32", 23)
    expected.add(1001101)
    must_not.append((1001101, CLIENT, "Telnet from inside the OT address space"))
    syn("10.10.21.3", "10.10.40.50", 23)
    must_not.append((1001100, "10.10.21.3", "Telnet to a device that is not in the group"))
    session(CLIENT, "10.10.40.40", 21, [
        ("s", b"220 ready\r\n"), ("c", b"USER a\r\n"), ("s", b"331 password\r\n"),
        ("c", b"PASS b\r\n"), ("s", b"230 ok\r\n"),
        ("c", b"STOR firmware.bin\r\n"), ("s", b"150 go\r\n"), ("s", b"226 done\r\n"),
        ("c", b"QUIT\r\n"), ("s", b"221 bye\r\n")])
    # The download gets its own control session. With STOR and RETR in one session,
    # Suricata 8.0.7 fires both rules and 8.0.3 (the CI build) fires only the STOR one.
    session(CLIENT, "10.10.40.40", 21, [
        ("s", b"220 ready\r\n"), ("c", b"USER a\r\n"), ("s", b"331 password\r\n"),
        ("c", b"PASS b\r\n"), ("s", b"230 ok\r\n"),
        ("c", b"RETR config.txt\r\n"), ("s", b"150 go\r\n"), ("s", b"226 done\r\n"),
        ("c", b"QUIT\r\n"), ("s", b"221 bye\r\n")])
    expected.update({1001102, 1001103})
    session("10.10.21.4", "10.10.40.40", 21, [
        ("s", b"220 ready\r\n"), ("c", b"USER a\r\n"), ("s", b"331 password\r\n"),
        ("c", b"PASS b\r\n"), ("s", b"230 ok\r\n"),
        ("c", b"LIST STOR-RETR\r\n"), ("s", b"150 go\r\n"), ("s", b"226 done\r\n"),
        ("c", b"QUIT\r\n"), ("s", b"221 bye\r\n")])
    for sid in (1001102, 1001103):
        must_not.append((sid, "10.10.21.4", "a directory listing over FTP"))
    syn(OUTSIDE, "10.10.20.50", 3389)
    expected.add(1001105)
    syn("10.10.21.5", "10.10.20.50", 3389)
    must_not.append((1001105, "10.10.21.5", "Remote Desktop from inside the OT address space"))

    # --- BACnet on the wrong port, and on a right one as the control
    udp(CLIENT, "10.10.50.10", 47819, WHO_IS)
    expected.add(1001106)
    udp("10.10.21.1", "10.10.50.10", 47808, WHO_IS)
    must_not.append((1001106, "10.10.21.1", "BACnet on a port in the list"))
    udp("10.10.21.2", "255.255.255.255", 47819, WHO_IS)
    must_fire.append((1001106, "10.10.21.2", "a sweep sent to the limited broadcast address"))
    # Control: a client that sends from an ordinary high port gets its answer back on that
    # port. The answer is BACnet on a port outside the list, and it is not a probe.
    high = sport()
    udp(CLIENT, "10.10.50.11", 47808, READ_PROPERTY, sport_=high)
    udp("10.10.50.11", CLIENT, high, READ_PROPERTY_ACK, sport_=47808)
    silent_sources.add("10.10.50.11")

    # --- Modbus write to a read-only device; a read to the same device is the control
    session(CLIENT, "10.10.40.40", 502, [("c", MODBUS_WRITE), ("s", MODBUS_WRITE_OK)])
    expected.add(1001107)
    session("10.10.21.6", "10.10.40.41", 502, [("c", MODBUS_READ), ("s", MODBUS_READ_OK)])
    must_not.append((1001107, "10.10.21.6", "a read of a read-only device"))

    # --- a port the device class does not serve
    syn(CLIENT, "10.10.40.31", 8080)
    expected.add(1001108)
    syn(CLIENT, "10.10.50.5", 4444)
    expected.add(1001109)
    syn(CLIENT, "10.10.40.60", 8443)
    expected.add(1001110)
    # Controls: a port each class does serve, each from a client that has not alerted.
    for last, sid, device, port in ((7, 1001108, "10.10.40.31", 502), (8, 1001109, "10.10.50.5", 80),
                                    (9, 1001110, "10.10.40.60", 443)):
        syn(f"10.10.21.{last}", device, port)
        must_not.append((sid, f"10.10.21.{last}", "a port the device class serves"))

    # --- Niagara Fox
    session(CLIENT, "10.10.50.99", 1911, [("c", FOX_HELLO), ("s", b"fox a 0 -1 fox hello\n{\n};;\n")])
    expected.add(1001111)
    session(CLIENT, "10.10.50.60", 1911, [("c", FOX_HELLO), ("s", b"fox a 0 -1 fox hello\n{\n};;\n")])
    expected.add(1001112)
    must_not.append((1001111, "10.10.50.60", "a Fox hello to a known station"))
    session("10.10.21.10", "10.10.50.98", 1911, [("c", b"fox a 2 -1 fox ping\n{\n};;\n")])
    must_not.append((1001111, "10.10.21.10", "a Fox message that is not a hello"))

    # --- devices missing from the inventory
    session(CLIENT, UNKNOWN, 80, [("c", GET), ("s", http_reply(b"Niagara Web Server/4.10.0.154"))])
    expected.update({1001113, sids["http_server:tridium_niagara:Niagara Web Server"]})
    udp(UNKNOWN, "10.10.255.255", 47808, I_AM_TRIDIUM, sport_=47808)
    expected.update({1001114, sids["bacnet_vendor:36"]})
    session(CLIENT, UNKNOWN, 502, [("c", MODBUS_READ), ("s", MODBUS_READ_OK)])
    expected.add(1001115)

    # --- the same signals from an inventoried host: identified, but not reported missing
    session(CLIENT, "10.10.50.60", 80, [("c", GET), ("s", http_reply(b"Allegro-Software-RomPager/4.01"))])
    expected.add(sids["http_server:rompager:Allegro-Software-RomPager"])
    udp("10.10.50.5", "10.10.255.255", 47808, I_AM_DISTECH, sport_=47808)
    expected.add(sids["bacnet_vendor:364"])       # a two-byte vendor id
    must_not.append((1001113, "10.10.50.60", "a banner from an inventoried host"))
    must_not.append((1001114, "10.10.50.5", "an I-Am from an inventoried host"))
    must_not.append((1001115, "10.10.40.41", "a Modbus reply from an inventoried host"))
    session(CLIENT, "10.10.30.78", 80, [("c", GET), ("s", http_reply(b"Apache/2.4"))])
    must_not.append((1001113, "10.10.30.78", "an ordinary web server banner"))
    udp("10.10.30.79", "10.10.50.5", 47808, READ_PROPERTY_ACK, sport_=47808)
    must_not.append((1001114, "10.10.30.79", "a BACnet frame that is not an I-Am"))

    # --- cellular and remote access routers
    synack(UNKNOWN_ROUTER, 9191, CLIENT)
    expected.add(1001116)
    session(CLIENT, UNKNOWN_ROUTER, 80, [("c", GET), ("s", http_reply(
        b"lighttpd", b"<html><title>MOXA OnCell G3150A</title></html>"))])
    expected.add(1001117)
    session(CLIENT, UNKNOWN_ROUTER, 8080, [("c", GET), ("s", http_reply(
        b"lighttpd", b"<html><title>Sierra Wireless AirLink ACEmanager</title></html>"))])
    expected.add(1001118)
    synack("10.10.30.80", 8443, CLIENT)
    must_not.append((1001116, "10.10.30.80", "an answer from another web port"))
    session(CLIENT, "10.10.30.81", 80, [("c", GET), ("s", http_reply(
        b"lighttpd", b"<html><title>Sierra Wireless reseller, MOXA switches</title></html>"))])
    for sid in (1001117, 1001118):
        must_not.append((sid, "10.10.30.81", "a page that names the vendor but not the product"))

    # A vendor id rule must not fire on a different vendor's I-Am.
    forbidden.add(sids["bacnet_vendor:5"])

    # A forwarded I-Am: relayed by a BBMD, so the packet's source is the relay and the
    # device's own address (10.10.50.8) is inside the frame. The Suricata rules cannot
    # read that address and must stay silent, or they would name the relay as the device.
    # Vendor id 5 appears nowhere else in the capture, and the relay is outside the
    # inventory, so a hit on either would show here. The Zeek loader reads the inner
    # address and should log vendor 5 against 10.10.50.8.
    udp(BBMD, "10.10.255.255", 47808, I_AM_FORWARDED_JCI, sport_=47808)
    silent_sources.add(BBMD)

    # A routed I-Am: a device on a serial trunk answers through a BACnet router, so the
    # packet comes from the router's address and names the device's network (5) and MAC
    # (12) in the source fields. The vendor (Siemens, id 7) belongs to the device behind
    # the router, so no vendor rule may pin it on the router. Vendor id 7 appears nowhere
    # else in the capture.
    udp(BAC_ROUTER, "10.10.255.255", 47808, I_AM_ROUTED_SIEMENS, sport_=47808)
    silent_sources.add(BAC_ROUTER)
    forbidden.add(sids["bacnet_vendor:7"])

    # No Suricata rule reads this one. It is here for the Zeek loader, which takes the
    # enterprise number (476) out of the sysObjectID an agent returns.
    from scapy.asn1.asn1 import ASN1_OID
    from scapy.layers.snmp import SNMP, SNMPresponse, SNMPvarbind
    emit(IP(src="10.10.40.60", dst=CLIENT) / UDP(sport=161, dport=sport()) / SNMP(
        community="public", PDU=SNMPresponse(varbindlist=[SNMPvarbind(
            oid=ASN1_OID("1.3.6.1.2.1.1.2.0"), value=ASN1_OID("1.3.6.1.4.1.476.1.42"))])))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--suricata", default=None)
    ap.add_argument("--keep", type=Path, default=None, help="directory to keep the capture and logs in")
    ap.add_argument("--vars", action="store_true",
                    help="render the address groups as suricata.yaml variables (--vars-out) "
                         "instead of writing them into the rules")
    args = ap.parse_args()
    binary = args.suricata or shutil.which("suricata")
    if not binary:
        print("[skip] suricata not found; pass --suricata PATH")
        return 0

    import yaml
    with open(ROOT / "fingerprints" / "sid-map.yaml", "r", encoding="utf-8") as fh:
        sids = yaml.safe_load(fh)
    build(sids)

    work = args.keep or Path(tempfile.mkdtemp(prefix="ot-replay-"))
    work.mkdir(parents=True, exist_ok=True)
    pcap = work / "replay.pcap"
    wrpcap(str(pcap), packets)

    rendered = work / "anchored.rules"
    render = [sys.executable, str(ROOT / "scripts" / "render_rules.py"),
              "--groups", str(ROOT / "groups.example.yaml"),
              "--template", str(ROOT / "rules" / "ot-device-anchored.rules.in"),
              "--out", str(rendered)]
    include = None
    if args.vars:
        # The other way to render: address groups as suricata.yaml variables. An included
        # file replaces the whole vars block, so the test copy carries HOME_NET as well.
        fragment = work / "ot-device-groups.yaml"
        render += ["--vars-out", str(fragment)]
    subprocess.run(render, check=True, **NOWIN)
    if args.vars:
        with open(fragment, "r", encoding="utf-8") as fh:
            names = yaml.safe_load(fh)["vars"]["address-groups"]
        include = work / "test-vars.yaml"
        lines = ["%YAML 1.1", "---", "vars:", "  address-groups:", f'    HOME_NET: "{HOME_NET}"']
        lines += [f'    {name}: "{value}"' for name, value in names.items()]
        lines += ["  port-groups:", "    TEREDO_PORTS: 3544", "    VXLAN_PORTS: 4789",
                  "    GENEVE_PORTS: 6081"]
        include.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    combined = work / "all.rules"
    combined.write_text(
        rendered.read_text(encoding="utf-8")
        + (ROOT / "lookups" / "suricata" / "ot-fingerprints.rules").read_text(encoding="utf-8"),
        encoding="utf-8", newline="\n")

    logs = work / "logs"
    logs.mkdir(exist_ok=True)
    cmd = [binary, "-r", str(pcap), "-S", str(combined), "-l", str(logs), "-k", "none",
           "--set", f"vars.address-groups.HOME_NET={HOME_NET}",
           "--set", "app-layer.protocols.modbus.enabled=yes",
           "--set", "app-layer.protocols.modbus.detection-ports.dp=502"]
    if include:
        cmd += ["--include", str(include)]
    proc = subprocess.run(cmd, capture_output=True, text=True, **NOWIN)
    if proc.returncode != 0:
        print((proc.stdout + proc.stderr)[-3000:])
        print(f"[fail] suricata exited {proc.returncode}")
        return 1

    fired: dict[int, str] = {}
    noisy: list[str] = []
    seen: set[tuple[int, str]] = set()
    with open(logs / "eve.json", "r", encoding="utf-8") as fh:
        for line in fh:
            event = json.loads(line)
            if event.get("event_type") == "alert":
                fired[event["alert"]["signature_id"]] = event["alert"]["signature"]
                for side in ("src_ip", "dest_ip"):
                    seen.add((event["alert"]["signature_id"], event.get(side, "")))
                if event.get("src_ip") in silent_sources:
                    noisy.append(f'{event["src_ip"]} sid {event["alert"]["signature_id"]}')

    missing = sorted(expected - set(fired))
    extra = sorted(set(fired) - expected)
    wrong = sorted(forbidden & set(fired)) + noisy
    wrong += [f"{sid} at {address}: {why}" for sid, address, why in must_not if (sid, address) in seen]
    missing += [f"{sid} at {address}: {why}" for sid, address, why in must_fire if (sid, address) not in seen]
    print(f"[replay] {len(packets)} packets, {len(expected)} sids expected, {len(fired)} fired")
    for sid in sorted(fired):
        print(f"  fired {sid}  {fired[sid]}")
    for sid in missing:
        print(f"  MISSING {sid}")
    for sid in extra:
        print(f"  UNEXPECTED {sid}  {fired[sid]}")
    for item in wrong:
        print(f"  FORBIDDEN {item}  {fired.get(item, 'alert from a source that must stay silent')}")
    if missing or extra or wrong:
        print(f"[fail] capture and logs kept in {work}")
        return 1
    print("[ok] every expected rule fired and nothing else did")
    if not args.keep:
        shutil.rmtree(work, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
