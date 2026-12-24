#!/usr/bin/env python3
"""Prove the 38 client-allowlist rules fire, and stay quiet where they should.

The companion of replay_test.py, for rules/ot-attacks.rules.in. It builds a capture with
one exchange per rule plus control exchanges, renders the template with the example
groups, replays the capture through Suricata and compares what alerted with what was
expected to.

    python tests/replay_attacks_test.py --suricata "C:/Program Files/Suricata/suricata.exe"

Every address is from the example groups file. Nothing here is real traffic.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from scapy.all import IP, TCP, UDP
from scapy.asn1.asn1 import ASN1_OID
from scapy.layers.snmp import SNMP, SNMPget, SNMPvarbind

sys.path.insert(0, str(Path(__file__).resolve().parent))
import replay_test as rt  # noqa: E402  (shared packet helpers)

ROOT = rt.ROOT
HOME_NET = rt.HOME_NET

# Hosts from groups.example.yaml.
CLIENT_RW = "10.10.20.11"        # Modbus client and writer, login client, high-session source
CLIENT_RO = "10.10.20.12"        # Modbus client, not a writer
RESET_OK = "10.10.20.2"          # excluded from the reset rule
MASTER = "10.10.30.5"            # DNP3 master
MANAGER = "10.10.40.20"          # SNMP manager
BAC_CLIENT = "10.10.50.30"       # BACnet client
BAC_CLIENT2 = "10.10.50.31"      # a second one
LOGIN_SERVER = "10.10.20.50"
LOGIN_CLIENT = "10.10.60.5"

# Hosts in HOME_NET that are in no group.
ROGUE = "10.10.70.66"
TARGET = "10.10.70.10"
PLC = "10.10.70.20"
PLC2 = "10.10.70.21"
OUTSTATION = "10.10.70.40"
OUTSTATION2 = "10.10.70.41"
BAS = "10.10.70.30"
KDC = "10.10.70.88"

expected: set[int] = set()
forbidden: list[tuple[int, str, str]] = []     # (sid, address that must not appear, why)


required: list[tuple[int, str, str]] = []      # (sid, address that must appear, why)


def must_not(sid: int, address: str, why: str) -> None:
    forbidden.append((sid, address, why))


def must_fire(sid: int, address: str, why: str) -> None:
    required.append((sid, address, why))


def rst(src, sport_, dst, dport):
    rt.emit(IP(src=src, dst=dst) / TCP(sport=sport_, dport=dport, flags="RA", seq=0, ack=1001))


def http_req(path=b"/", agent=b"Mozilla/5.0", method=b"GET"):
    return method + b" " + path + b" HTTP/1.1\r\nHost: device\r\nUser-Agent: " + agent + b"\r\n\r\n"


def http_resp(status: bytes, headers: bytes = b""):
    return b"HTTP/1.1 " + status + b"\r\n" + headers + b"Content-Length: 2\r\n\r\nok"


def crc_dnp(data: bytes) -> bytes:
    crc = 0
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA6BC if crc & 1 else crc >> 1
    return ((~crc) & 0xFFFF).to_bytes(2, "little")


def dnp3(ctrl: int, user: bytes = b"", dest: int = 1, src: int = 1024) -> bytes:
    """One DNP3 link frame: header and CRC, then user data in 16-byte blocks, each with a CRC."""
    header = bytes([0x05, 0x64, 5 + len(user), ctrl]) + dest.to_bytes(2, "little") + src.to_bytes(2, "little")
    out = header + crc_dnp(header)
    for at in range(0, len(user), 16):
        block = user[at:at + 16]
        out += block + crc_dnp(block)
    return out


def dnp3_request(function: int, objects: bytes = b"") -> bytes:
    # Transport header FIR and FIN, application control FIR and FIN, then the function code.
    return dnp3(0xC4, bytes([0xC0, 0xC0, function]) + objects)


def der(tag: int, content: bytes) -> bytes:
    length = len(content)
    if length < 0x80:
        return bytes([tag, length]) + content
    size = (length.bit_length() + 7) // 8
    return bytes([tag, 0x80 | size]) + length.to_bytes(size, "big") + content


def _integer(n: int) -> bytes:
    return der(0x02, bytes([n]))


def _general(text: bytes) -> bytes:
    return der(0x1B, text)


KRBTGT = der(0x30, der(0xA0, _integer(2)) + der(0xA1, der(0x30, _general(b"krbtgt") + _general(b"EXAMPLE.TEST"))))


def krb_as_req(user: bytes) -> bytes:
    """A minimal AS-REQ (RFC 4120 section 5.4.1) with no pre-authentication data."""
    cname = der(0x30, der(0xA0, _integer(1)) + der(0xA1, der(0x30, _general(user))))
    body = (der(0xA0, der(0x03, bytes.fromhex("0040810010"))) + der(0xA1, cname)
            + der(0xA2, _general(b"EXAMPLE.TEST")) + der(0xA3, KRBTGT)
            + der(0xA5, der(0x18, b"20370913024805Z")) + der(0xA7, der(0x02, bytes.fromhex("12345678")))
            + der(0xA8, der(0x30, _integer(18))))
    return der(0x6A, der(0x30, der(0xA1, _integer(5)) + der(0xA2, _integer(10)) + der(0xA4, der(0x30, body))))


def krb_error(code: int) -> bytes:
    """A minimal KRB-ERROR (RFC 4120 section 5.9.1) carrying one error code."""
    body = (der(0xA0, _integer(5)) + der(0xA1, _integer(30))
            + der(0xA4, der(0x18, b"20231114221320Z")) + der(0xA5, _integer(0))
            + der(0xA6, _integer(code)) + der(0xA9, _general(b"EXAMPLE.TEST")) + der(0xAA, KRBTGT))
    return der(0x7E, der(0x30, body))


def krb_failures(client: str, code: int, times: int = 10) -> None:
    """A client asks the KDC for a ticket and is refused, over and over."""
    for _ in range(times):
        port = rt.sport()
        rt.udp(client, KDC, 88, krb_as_req(b"admin"), sport_=port)
        rt.udp(KDC, client, port, krb_error(code), sport_=88)


def snmp_get(src, dst, community):
    rt.emit(IP(src=src, dst=dst) / UDP(sport=rt.sport(), dport=161) / SNMP(
        version=1, community=community,
        PDU=SNMPget(varbindlist=[SNMPvarbind(oid=ASN1_OID("1.3.6.1.2.1.1.1.0"))])))


def modbus(tid: int, unit: int, pdu: bytes) -> bytes:
    return tid.to_bytes(2, "big") + b"\x00\x00" + (len(pdu) + 1).to_bytes(2, "big") + bytes([unit]) + pdu


def build():
    # ------------------------------------------------------------ reconnaissance
    # 1001001: a scan draws resets. 31 closed ports answer the scanner.
    for port in range(3000, 3031):
        sp = rt.sport()
        rt.emit(IP(src=ROGUE, dst=TARGET) / TCP(sport=sp, dport=port, flags="S", seq=1000))
        rst(TARGET, port, ROGUE, sp)
    expected.add(1001001)
    # Control: the same burst from a host excluded as a resetter.
    for port in range(3000, 3031):
        rst(RESET_OK, port, "10.10.70.67", rt.sport())
    must_not(1001001, "10.10.70.67", "resets from an excluded source")

    rt.syn(ROGUE, TARGET, 102)
    expected.add(1001002)

    # 1001007: 41 connection attempts in under a minute.
    for port in range(2000, 2041):
        rt.syn("10.10.70.68", TARGET, port)
    expected.add(1001007)
    for port in range(2000, 2041):
        rt.syn(CLIENT_RW, "10.10.70.11", port)
    must_not(1001007, CLIENT_RW, "a host excluded as a high-session source")

    rt.udp(ROGUE, TARGET, 47818, b"\x81\x0b\x00\x08\x01\x00\x10\x08")
    expected.add(1001008)
    rt.udp("10.10.71.8", "255.255.255.255", 47818, b"\x81\x0b\x00\x08\x01\x00\x10\x08")
    must_fire(1001008, "10.10.71.8", "a probe sent to the limited broadcast address")

    # Baseline breaks, each with the known client as the control.
    rt.syn(ROGUE, PLC, 502)
    expected.add(1001003)
    rt.syn(CLIENT_RO, PLC2, 502)
    must_not(1001003, CLIENT_RO, "a known Modbus client")
    rt.syn(ROGUE, OUTSTATION, 20000)
    expected.add(1001004)
    must_not(1001004, MASTER, "the known DNP3 master, which opens several sessions below")
    snmp_get(ROGUE, PLC, "public")
    expected.add(1001005)
    snmp_get(MANAGER, PLC2, "public")
    must_not(1001005, MANAGER, "a known SNMP manager")

    # One short of each count. Every address here is used for this and nothing else.
    for port in range(3000, 3029):
        rst(TARGET, port, "10.10.71.11", rt.sport())
    must_not(1001001, "10.10.71.11", "29 resets, one short of the count")
    for port in range(2000, 2039):
        rt.syn("10.10.71.12", TARGET, port)
    must_not(1001007, "10.10.71.12", "39 connection attempts, one short of the count")
    for _ in range(4):
        rt.syn("10.10.71.13", LOGIN_SERVER, 443)
        snmp_get("10.10.71.14", PLC, "private")
    must_not(1001024, "10.10.71.13", "four login sessions, one short of the count")
    must_not(1001025, "10.10.71.14", "four bad communities, one short of the count")

    # 1001006: Who-Is in its three usual shapes, each from its own unknown host.
    rt.udp("10.10.70.61", "10.10.255.255", 47808, bytes.fromhex("810b00080100" "1008"))              # local broadcast
    rt.udp("10.10.70.62", "10.10.255.255", 47808, bytes.fromhex("810b000c0120ffff00ff" "1008"))      # global broadcast
    rt.udp("10.10.70.63", "10.10.255.255", 47808, bytes.fromhex("810b00110120ffff00ff" "1008" "09001a03e7"))  # with a range
    expected.add(1001006)
    for unknown, shape in (("10.10.70.61", "local broadcast"), ("10.10.70.62", "global broadcast"),
                           ("10.10.70.63", "global broadcast with a range")):
        must_fire(1001006, unknown, f"a Who-Is sent as a {shape}")
    rt.udp(BAC_CLIENT, "10.10.255.255", 47808, bytes.fromhex("810b000c0120ffff00ff" "1008"))
    must_not(1001006, BAC_CLIENT, "a known BACnet client")
    # The same two shapes sent to 255.255.255.255, an address that is in no HOME_NET.
    rt.udp("10.10.71.1", "255.255.255.255", 47808, bytes.fromhex("810b00080100" "1008"))
    must_fire(1001006, "10.10.71.1", "a local Who-Is to the limited broadcast address")
    rt.udp("10.10.71.2", "255.255.255.255", 47808, bytes.fromhex("810b000c0120ffff00ff" "1008"))
    must_fire(1001006, "10.10.71.2", "a global Who-Is to the limited broadcast address")
    # Near misses with 10 08 inside the old six-byte window: a ReadProperty routed to
    # network 4104 (0x1008), and a request with invoke id 16 and service 8.
    rt.udp("10.10.71.3", BAS, 47808, bytes.fromhex("810a0016" "012410080105ff" "0005010c" "0c020000011975"))
    must_not(1001006, "10.10.71.3", "a ReadProperty routed to network 4104")
    rt.udp("10.10.71.4", BAS, 47808, bytes.fromhex("810a0011" "0104" "00051008" "0c020000011975"))
    must_not(1001006, "10.10.71.4", "a confirmed request with invoke id 16 and service 8")

    # 1001010: read device identification, to unit 1 so the unit-255 rule stays out of it.
    rt.session(CLIENT_RW, PLC, 502, [("c", modbus(1, 1, bytes.fromhex("2b0e0100")))])
    expected.add(1001010)

    # 1001011: ten exception replies in a row to one client.
    turns = []
    for tid in range(1, 11):
        turns += [("c", modbus(tid, 1, b"\x41")), ("s", modbus(tid, 1, b"\xc1\x01"))]
    rt.session(CLIENT_RO, PLC, 502, turns)
    expected.add(1001011)
    # Control: nine replies, one short of the count. Rev 2 counted a reply once on the packet
    # and again on the stream, so it alerted here. The client is one no other exchange uses,
    # because the count is kept per client.
    rt.session("10.10.70.27", PLC2, 502, turns[:18])
    must_not(1001011, "10.10.70.27", "nine exception replies, one short of the count")

    # ------------------------------------------------------------ credential attacks
    fail = [("c", http_req(b"/login", method=b"POST")), ("s", http_resp(b"401 Unauthorized"))]
    rt.session(ROGUE, LOGIN_SERVER, 80, fail * 5)
    expected.add(1001020)
    rt.session("10.10.71.21", LOGIN_SERVER, 80, fail * 4)
    must_not(1001020, "10.10.71.21", "four failed logins, one short of the count")
    rt.session(ROGUE, LOGIN_SERVER, 80, [("c", http_req(b"/login", method=b"POST")),
                                         ("s", http_resp(b"429 Too Many Requests"))])
    expected.add(1001021)
    success = http_resp(b"302 Found", b"Location: /home\r\nSet-Cookie: bms_session=abc123; HttpOnly\r\n")
    rt.session(ROGUE, LOGIN_SERVER, 80, [("c", http_req(b"/login", method=b"POST")), ("s", success)])
    expected.add(1001022)
    rt.session(LOGIN_CLIENT, LOGIN_SERVER, 80, [("c", http_req(b"/login", method=b"POST")), ("s", success)])
    must_not(1001022, LOGIN_CLIENT, "a host that normally logs in")
    rt.session("10.10.71.22", LOGIN_SERVER, 80, [
        ("c", http_req(b"/login", method=b"POST")), ("s", http_resp(b"302 Found", b"Location: /login\r\n"))])
    must_not(1001022, "10.10.71.22", "a redirect that sets no session cookie")
    rt.session("10.10.71.23", LOGIN_SERVER, 80, [("c", http_req(b"/login")), ("s", http_resp(b"200 OK"))])
    must_not(1001023, "10.10.71.23", "a browser on the login page")
    rt.session("10.10.71.24", LOGIN_SERVER, 80, [
        ("c", http_req(b"/status", agent=b"curl/8.0")), ("s", http_resp(b"200 OK"))])
    must_not(1001023, "10.10.71.24", "a scripting tool on another page")
    rt.session(ROGUE, LOGIN_SERVER, 80, [("c", http_req(b"/login", agent=b"python-requests/2.31.0")),
                                         ("s", http_resp(b"200 OK"))])
    expected.add(1001023)

    # 1001024: five new sessions to a login server on 443 from a host that never logs in.
    for _ in range(5):
        rt.syn("10.10.70.72", LOGIN_SERVER, 443)
    expected.add(1001024)
    for _ in range(5):
        rt.syn(LOGIN_CLIENT, LOGIN_SERVER, 443)
    must_not(1001024, LOGIN_CLIENT, "a known login client")

    # 1001025: five requests with a community no agent answers. The manager sends them,
    # so the unknown-manager rule stays out of it.
    for _ in range(5):
        snmp_get(MANAGER, PLC2, "site-ro")
    must_not(1001025, PLC2, "a community that is in use")
    for _ in range(5):
        snmp_get(MANAGER, PLC, "private")
    expected.add(1001025)

    forbid = [("c", http_req(b"/admin")), ("s", http_resp(b"403 Forbidden"))]
    rt.session("10.10.70.71", LOGIN_SERVER, 80, forbid * 10)
    expected.add(1001071)
    rt.session("10.10.71.71", LOGIN_SERVER, 80, forbid * 9)
    must_not(1001071, "10.10.71.71", "nine 403 responses, one short of the count")

    # Kerberos errors travel from the KDC to the host doing the guessing.
    krb_failures("10.10.70.73", 24)
    expected.add(1001068)
    krb_failures("10.10.70.74", 6)
    expected.add(1001069)
    for sid, address, code in ((1001068, "10.10.71.68", 24), (1001069, "10.10.71.69", 6)):
        krb_failures(address, code, times=9)
        must_not(sid, address, "nine Kerberos errors, one short of the count")
    krb_failures("10.10.70.79", 25)        # pre-auth required: the ordinary first answer
    must_not(1001068, "10.10.70.79", "the ordinary pre-auth required answer")
    must_not(1001069, "10.10.70.79", "the ordinary pre-auth required answer")

    turns = [("s", b"220 ready\r\n")]
    for _ in range(5):
        turns += [("c", b"USER admin\r\n"), ("s", b"331 Please specify the password.\r\n"),
                  ("c", b"PASS guess\r\n"), ("s", b"530 Login incorrect.\r\n")]
    rt.session("10.10.70.75", "10.10.70.90", 21, turns)
    expected.add(1001070)
    # Other servers word the same failure differently; the code is what they share.
    for last, reply in ((76, b"530 User cannot log in.\r\n"), (77, b"530 Login or password incorrect!\r\n"),
                        (78, b"530-User cannot log in.\r\n Error details\r\n530 End\r\n")):
        rt.session(f"10.10.71.{last}", "10.10.70.90", 21, [t if t[1][:3] != b"530" else ("s", reply) for t in turns])
        must_fire(1001070, f"10.10.71.{last}", f"five FTP failures worded {reply[:24]!r}")
    rt.session("10.10.71.79", "10.10.70.90", 21, turns[:17])
    must_not(1001070, "10.10.71.79", "four FTP failures, one short of the count")
    good = [t if t[1][:3] != b"530" else ("s", b"230 User 530 logged in.\r\n") for t in turns]
    rt.session("10.10.71.80", "10.10.70.90", 21, good)
    must_not(1001070, "10.10.71.80", "successful logins whose text contains 530")

    # ------------------------------------------------------------ unauthorised commands
    write = modbus(1, 1, bytes.fromhex("060001000a"))
    rt.session(CLIENT_RO, PLC, 502, [("c", write), ("s", write)])
    expected.add(1001030)
    rt.session(CLIENT_RW, PLC2, 502, [("c", write), ("s", write)])
    must_not(1001030, PLC2, "a write from a known writer")
    rt.session(CLIENT_RW, PLC, 502, [("c", modbus(2, 1, bytes.fromhex("0800001234")))])
    expected.add(1001031)

    rt.session("10.10.71.30", PLC2, 502, [("c", modbus(1, 1, bytes.fromhex("0300000001")))])
    for sid in (1001010, 1001030, 1001031, 1001066):
        must_not(sid, "10.10.71.30", "an ordinary read of one register")
    rt.session("10.10.71.31", PLC2, 502, [("c", modbus(1, 1, bytes.fromhex("2b0e0100")))])
    must_not(1001066, "10.10.71.31", "a device identification request to unit 1")
    rt.session("10.10.71.32", PLC2, 502, [("c", modbus(1, 1, bytes.fromhex("0400000063")))])
    must_not(1001065, "10.10.71.32", "a read of 99 registers, one short of the limit")

    crob = bytes.fromhex("0c0128010000000301e80300000000000000")
    rt.session(MASTER, OUTSTATION, 20000, [("c", dnp3_request(13))])
    expected.add(1001040)
    rt.session("10.10.71.40", "10.10.70.42", 20000, [("c", dnp3_request(1, bytes.fromhex("3c0206")))])
    for sid in (1001040, 1001041, 1001042, 1001043, 1001044, 1001045, 1001046, 1001067):
        must_not(sid, "10.10.71.40", "a DNP3 class 0 read")
    rt.session(MASTER, OUTSTATION, 20000, [("c", dnp3_request(14))])
    expected.add(1001041)
    rt.session(ROGUE, OUTSTATION, 20000, [("c", dnp3_request(5, crob))])
    expected.add(1001042)
    rt.session(MASTER, OUTSTATION2, 20000, [("c", dnp3_request(5, crob))])
    must_not(1001042, OUTSTATION2, "direct operate from a known master")
    rt.session(MASTER, OUTSTATION, 20000, [("c", dnp3_request(21, bytes.fromhex("3c02063c03063c0406")))])
    expected.add(1001043)

    # Select (3), operate (4) and direct operate without acknowledgement (6), from a host that
    # is not a known master, and the same three from the master.
    for sid, function in ((1001044, 3), (1001045, 4), (1001046, 6)):
        rt.session(ROGUE, OUTSTATION, 20000, [("c", dnp3_request(function, crob))])
        expected.add(sid)
        rt.session(MASTER, OUTSTATION2, 20000, [("c", dnp3_request(function, crob))])
        must_not(sid, OUTSTATION2, f"DNP3 function {function} from a known master")

    # BACnet confirmed requests sent straight to an IP device: no routing fields.
    def confirmed(service: int, npdu: bytes = b"\x01\x04") -> bytes:
        apdu = bytes([0x00, 0x05, 0x01, service]) + bytes.fromhex("0c0200000119553e44000000003f")
        frame = npdu + apdu
        return b"\x81\x0a" + (4 + len(frame)).to_bytes(2, "big") + frame

    rt.udp(BAC_CLIENT, BAS, 47808, confirmed(15))
    expected.add(1001050)
    rt.udp(BAC_CLIENT, BAS, 47808, confirmed(17))
    expected.add(1001051)
    rt.udp(BAC_CLIENT, BAS, 47808, confirmed(20))
    expected.add(1001052)
    rt.udp("10.10.71.50", BAS, 47808, confirmed(12))
    for sid in (1001050, 1001051, 1001052):
        must_not(sid, "10.10.71.50", "a ReadProperty sent straight to an IP device")
    # Control: a ReadProperty (service 12) routed to a device behind a router. The
    # destination network and the device's MAC address sit where the rules look for the
    # APDU, so a MAC of 15, 17 or 20 must not read as a command. It comes from the second
    # BACnet client: the first has already tripped 1001050, and that rule alerts once a
    # minute per source, so a control sent from it could never fail.
    for mac, sid, peer in ((15, 1001050, "10.10.70.31"), (17, 1001051, "10.10.70.32"), (20, 1001052, "10.10.70.33")):
        rt.udp(BAC_CLIENT2, peer, 47808, confirmed(12, npdu=bytes([0x01, 0x24, 0x00, 0x01, 0x01, mac, 0xFF])))
        must_not(sid, peer, f"a routed ReadProperty to MAC {mac}")
    # A segmented request carries a sequence number and a window size ahead of the service
    # choice. Segment 15, 17 or 20 of a WritePropertyMultiple (service 16) is not a command
    # these rules cover, and a command sent with the segmented bit set still is one. Every
    # exchange has its own source, because 1001050 alerts once a minute per source.
    def segmented(service: int, sequence: int) -> bytes:
        apdu = bytes([0x08, 0x05, 0x01, sequence, 0x04, service]) + bytes.fromhex("0c0200000119553e44000000003f")
        return b"\x81\x0a" + (6 + len(apdu)).to_bytes(2, "big") + b"\x01\x04" + apdu

    for service, sid in ((15, 1001050), (17, 1001051), (20, 1001052)):
        innocent, attacker = f"10.10.71.{service}", f"10.10.72.{service}"
        rt.udp(innocent, BAS, 47808, segmented(16, service))
        must_not(sid, innocent, f"segment {service} of a WritePropertyMultiple")
        rt.udp(attacker, BAS, 47808, segmented(service, 0))
        must_fire(sid, attacker, f"service {service} sent as a segmented request")

    # ------------------------------------------------------------ recon tool fingerprints
    rt.session(ROGUE, TARGET, 80, [
        ("c", http_req(agent=b"Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)")),
        ("s", http_resp(b"200 OK"))])
    expected.add(1001062)
    rt.session(ROGUE, TARGET, 80, [("c", http_req(b"/nice%20ports%2C/Tri%6Eity.txt%2ebak")),
                                   ("s", http_resp(b"404 Not Found"))])
    expected.add(1001063)
    rt.session(ROGUE, TARGET, 8554, [("c", b"OPTIONS / RTSP/1.0\r\n\r\n")])
    expected.add(1001064)
    rt.session("10.10.70.64", TARGET, 8554, [("c", b"OPTIONS rtsp://camera/stream RTSP/1.0\r\nCSeq: 1\r\n\r\n")])
    must_not(1001064, "10.10.70.64", "an ordinary RTSP client")

    rt.session(CLIENT_RW, PLC, 502, [("c", modbus(3, 1, bytes.fromhex("0400000064")))])
    expected.add(1001065)
    # From the other client, for the same reason as the BACnet control above.
    rt.session(CLIENT_RO, PLC2, 502, [("c", modbus(3, 1, bytes.fromhex("040000000a")))])
    must_not(1001065, PLC2, "a read of ten registers")
    rt.session(CLIENT_RW, PLC, 502, [("c", modbus(4, 255, bytes.fromhex("2b0e0100")))])
    expected.add(1001066)

    # Rev 2 of 1001011, 1001065 and 1001066 no longer depends on one request or reply being
    # the whole TCP segment (dsize). Here each is the first message in a segment that carries
    # a second one behind it, which dsize:9, dsize:12 and dsize:11 could not match.
    rt.session(CLIENT_RO, "10.10.70.22", 502, [
        ("c", modbus(5, 1, bytes.fromhex("0400000064")) + modbus(6, 1, bytes.fromhex("0300000001")))])
    must_fire(1001065, "10.10.70.22", "a register dump pipelined with a second request")
    rt.session(CLIENT_RO, "10.10.70.23", 502, [
        ("c", modbus(7, 255, bytes.fromhex("2b0e0100")) + modbus(8, 1, bytes.fromhex("0300000001")))])
    must_fire(1001066, "10.10.70.23", "a device identification request pipelined with a second request")
    turns = []
    for tid in range(21, 31):
        turns += [("c", modbus(tid, 1, b"\x41")), ("s", modbus(tid, 1, b"\xc1\x01") + modbus(tid + 100, 1, b"\xc1\x01"))]
    rt.session(CLIENT_RW, "10.10.70.25", 502, turns)
    must_fire(1001011, "10.10.70.25", "exception replies two to a segment")
    # A header that is not Modbus (protocol id not zero) is not a register dump.
    bogus = bytearray(modbus(9, 1, bytes.fromhex("0400000064")))
    bogus[2:4] = b"\x12\x34"
    rt.session(CLIENT_RO, "10.10.70.26", 502, [("c", bytes(bogus))])
    must_not(1001065, "10.10.70.26", "a payload whose protocol id is not zero")

    rt.session(MASTER, OUTSTATION2, 20000, [("c", dnp3(0xC9))])
    expected.add(1001067)
    must_not(1001067, OUTSTATION, "ordinary user data frames")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--suricata", default=None)
    ap.add_argument("--keep", type=Path, default=None, help="directory to keep the capture and logs in")
    args = ap.parse_args()
    binary = args.suricata or shutil.which("suricata")
    if not binary:
        print("[skip] suricata not found; pass --suricata PATH")
        return 0

    build()
    work = args.keep or Path(tempfile.mkdtemp(prefix="ot-replay-attacks-"))
    work.mkdir(parents=True, exist_ok=True)
    pcap = work / "replay.pcap"
    rt.wrpcap(str(pcap), rt.packets)

    rendered = work / "attacks.rules"
    subprocess.run([sys.executable, str(ROOT / "scripts" / "render_rules.py"),
                    "--groups", str(ROOT / "groups.example.yaml"), "--out", str(rendered)],
                   check=True, **rt.NOWIN)

    logs = work / "logs"
    logs.mkdir(exist_ok=True)
    cmd = [binary, "-r", str(pcap), "-S", str(rendered), "-l", str(logs), "-k", "none",
           "--set", f"vars.address-groups.HOME_NET={HOME_NET}",
           "--set", "app-layer.protocols.modbus.enabled=yes",
           "--set", "app-layer.protocols.modbus.detection-ports.dp=502",
           "--set", "app-layer.protocols.dnp3.enabled=yes",
           "--set", "app-layer.protocols.dnp3.detection-ports.dp=20000"]
    proc = subprocess.run(cmd, capture_output=True, text=True, **rt.NOWIN)
    if proc.returncode != 0:
        print((proc.stdout + proc.stderr)[-3000:])
        print(f"[fail] suricata exited {proc.returncode}")
        return 1

    fired: dict[int, str] = {}
    seen: list[tuple[int, str, str]] = []
    with open(logs / "eve.json", "r", encoding="utf-8") as fh:
        for line in fh:
            event = json.loads(line)
            if event.get("event_type") == "alert":
                sid = event["alert"]["signature_id"]
                fired[sid] = event["alert"]["signature"]
                seen.append((sid, event.get("src_ip", ""), event.get("dest_ip", "")))

    missing = sorted(expected - set(fired))
    extra = sorted(set(fired) - expected)
    wrong = sorted({f"{sid} at {address}: {why}" for sid, address, why in forbidden
                    for got, src, dst in seen if got == sid and address in (src, dst)})
    unseen = sorted(f"{sid} at {address}: {why}" for sid, address, why in required
                    if not any(got == sid and address in (src, dst) for got, src, dst in seen))
    print(f"[replay] {len(rt.packets)} packets, {len(expected)} sids expected, {len(fired)} fired")
    for sid in sorted(fired):
        print(f"  fired {sid}  {fired[sid]}")
    for sid in missing:
        print(f"  MISSING {sid}")
    for item in unseen:
        print(f"  MISSING {item}")
    for sid in extra:
        print(f"  UNEXPECTED {sid}  {fired[sid]}")
    for item in wrong:
        print(f"  FORBIDDEN {item}")
    if missing or unseen or extra or wrong:
        print(f"[fail] capture and logs kept in {work}")
        return 1
    print("[ok] every expected rule fired and nothing else did")
    if not args.keep:
        shutil.rmtree(work, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
