# OT/ICS Suricata rules

33 Suricata rules for industrial networks: Modbus/TCP, DNP3, BACnet/IP, SNMP and the web
logins on HMI and BMS front ends. Sids 1001000 to 1001999. Written and tuned against a
simulated plant that attacked itself on a schedule, so every rule here has fired on real
traffic and most have a revision history behind them.

They load clean on Suricata 8.0.7 and use nothing newer than Suricata 7 keywords.

## What it detects

Three layers, weakest last.

**Baseline breaks.** A host that is not a known Modbus client opens port 502. A host that is
not a known DNP3 master sends a direct operate. These catch a tool nobody has seen before,
and they are the reason the repo asks for an inventory rather than shipping finished rules.

**Protocol behaviour.** Modbus function 43 device identification, a read of 100 or more
registers, a unit id 255 probe, a burst of Modbus exception replies, DNP3 cold and warm
restart, DNP3 link status discovery, BACnet WriteProperty, DeviceCommunicationControl and
ReinitializeDevice. These describe what the attack does, not what the tool is called.

**Tool fingerprints.** nmap NSE and service probe strings, recon toolkit user agents. Easy
to evade and listed last on purpose. When a scanner changes its strings the behaviour rules
above still catch the same scan.

| Sid | Detection | ATT&CK for ICS |
|---|---|---|
| 1001001 | Burst of TCP resets to one host (port scan) | T0846 |
| 1001002 | Connection to an OT port nothing here serves | T0846 |
| 1001003 | Modbus/TCP from a host that is not a known client | T0846 |
| 1001004 | DNP3 from a host that is not a known master | T0846 |
| 1001005 | SNMP from a host that is not a known manager | T0846 |
| 1001006 | BACnet Who-Is from a host that is not a known client | T0846 |
| 1001007 | 40 new TCP sessions from one host in a minute (sweep) | T0846 |
| 1001008 | UDP probe to the alternate BACnet port 47818 | T0846 |
| 1001010 | Modbus read device identification (FC 43) | T0888 |
| 1001011 | Many Modbus exception replies to one client | T0846 |
| 1001020 | Repeated failed web logins from one host | T1110 |
| 1001021 | Web login lockout triggered | T1110 |
| 1001022 | Successful web login from a host that never logs in | T0812 |
| 1001023 | Login page hit by a scripting tool user agent | T1110 |
| 1001024 | Repeated sessions to login servers from an unknown client | T1110 |
| 1001025 | SNMP community guessing | T1110 |
| 1001030 | Modbus write from a host that is not a known writer | T0855 |
| 1001031 | Modbus diagnostics (FC 8) | T0814 |
| 1001040 | DNP3 cold restart | T0816 |
| 1001041 | DNP3 warm restart | T0816 |
| 1001042 | DNP3 direct operate from an unknown master | T0855 |
| 1001043 | DNP3 disable unsolicited responses | T0815 |
| 1001050 | BACnet WriteProperty | T0836 |
| 1001051 | BACnet DeviceCommunicationControl | T0814 |
| 1001052 | BACnet ReinitializeDevice | T0816 |
| 1001060 | Recon toolkit user agent (nrt-recon) | T0846 |
| 1001061 | Recon toolkit user agent (NRT/1.0) | T0846 |
| 1001062 | nmap scripting engine user agent | T0846 |
| 1001063 | nmap service-probe URL | T0846 |
| 1001064 | nmap SIP or RTSP OPTIONS probe | T0846 |
| 1001065 | Modbus read of 100 or more registers | T0802 |
| 1001066 | Modbus device identification to unit id 255 | T0888 |
| 1001067 | DNP3 data-link status request | T0846 |

## Use it

`rules/ot-attacks.rules.in` is a template. Ten of the rules are scoped to the hosts that
legitimately speak each protocol, so they need your asset inventory before they mean
anything.

```bash
cp groups.example.yaml groups.yaml
# fill groups.yaml in from the inventory
python scripts/render_rules.py --groups groups.yaml --out rules/ot-attacks.rules --test
```

`--test` runs `suricata -T` on the result, with the OT parsers enabled the same way a
sensor would have them, so a broken rule is caught before it reaches a sensor. On Windows
add `--suricata "C:/Program Files/Suricata/suricata.exe"`.

Then merge `suricata/ot-app-layer.yaml` into `suricata.yaml`, point `threshold-file=` at
your own copy of `rules/threshold.config.example`, and reload.

## Before you turn these on

**Fill in every group.** Most are used negated, so an empty group matches every host and
the rule alerts on all traffic. The renderer refuses to run on an empty group.

**Enable the Modbus, DNP3 and SNMP parsers.** Without them, the rules that use those
keywords load without error and never fire. The rule count looks right and nothing
happens. Three rules (1001065, 1001066, 1001067) test bytes directly and work anyway,
which makes them a useful canary for exactly this mistake.

**Expect a flood from the controllers first.** A PLC writing to its own remote IO units
fires the Modbus write rule continuously. Measured on one sensor: about 90 alerts a second,
roughly 6 GB of logs a day. That traffic is invisible on a router that only sees routed
traffic, so it appears the first time the sensor moves to a span port, not on day one.
`rules/threshold.config.example` suppresses the controller zone as a source only, so the
same write from an HMI, an engineering workstation or an attacker still alerts.

**Two rules need editing, not just rendering.** Sid 1001022 matches a `bms_session` cookie;
change it to your application's session cookie or it will never fire. Sid 1001065 alerts on
a read of 100 or more registers, which assumes pollers that read far fewer; raise the count
if yours read more.

**Checksum offload and midstream.** Capturing on a host that is itself a talker gives wrong
checksums and Suricata drops those packets before matching. A span port brought up while
sessions are already running needs `stream.midstream`. Both settings are in
`suricata/ot-app-layer.yaml` with the reasoning.

**HTTPS logins are opaque.** Sid 1001024 counts new sessions from unknown clients because
content matching sees nothing inside TLS. An earlier version used a burst threshold of 30
sessions a minute and missed a brute force that found a weak password in 9 tries.

**Routed BACnet is not covered.** BACnet/IP has no Suricata parser, so sids 1001050 to
1001052 match fixed byte offsets in the APDU. Routed traffic with DNET or SNET set moves
the APDU and those offsets miss it.

## Layout

```
rules/ot-attacks.rules.in        the 33 rules, as a template
rules/threshold.config.example   suppressions, with the reasoning for each
groups.example.yaml              the inventory the template needs
scripts/render_rules.py          substitute groups, then suricata -T
suricata/ot-app-layer.yaml       parser and stream settings the rules depend on
```

<!-- ca-tracked-link -->
[cyberautomations.com](https://cyberautomations.com/?utm_source=github&utm_medium=readme&utm_campaign=ot-ics-suricata-rules)
