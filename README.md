# OT/ICS Suricata rules

35 Suricata rules for industrial networks: Modbus/TCP, DNP3, BACnet/IP, SNMP, Kerberos, FTP
and the web logins on HMI and BMS front ends. Sids 1001000 to 1001999. Written against a
simulated plant that attacked itself on a schedule, so the thresholds come from measured
traffic rather than guesswork. Seven of the 35 carry a revision above 1, each one a false
positive or a miss found on a live sensor; the comment above those rules says what happened.

Verified with `suricata -T` on 8.0.7: 35 rules loaded, 0 failed.

## What it detects

Four layers, weakest last.

**Baseline breaks.** A host that is not a known Modbus client opens port 502. A host that is
not a known DNP3 master sends a direct operate. These catch a tool nobody has seen before,
and they are the reason the repo asks for an inventory rather than shipping finished rules.

**Protocol behaviour.** Modbus function 43 device identification, a read of 100 or more
registers, a unit id 255 probe, a burst of Modbus exception replies, DNP3 cold and warm
restart, DNP3 link status discovery, BACnet WriteProperty, DeviceCommunicationControl and
ReinitializeDevice. These describe what the attack does, not what the tool is called.

**Failed logons.** Repeated HTTP 401 and 403 responses, a web lockout, SNMP community
guessing, Kerberos pre-authentication failures and unknown principals, and FTP login
failures. The Kerberos pair is the strongest of these on a plant with Windows HMIs and
engineering stations, and it needs no configuration: that parser is on by default, unlike
Modbus and DNP3. SSH, RDP and OPC UA failures are deliberately absent, because their
credential exchange happens after encryption begins and there is nothing on the wire to
match; counting sessions, which sid 1001024 does for HTTPS, is all anyone can do there.
Telnet, S7comm and OPC UA have no Suricata 8 parser at all.

**Tool fingerprints.** nmap NSE and service probe strings. Easy to evade and listed last on
purpose. When a scanner changes its strings the behaviour rules above still catch the same
scan. Sids 1001060 and 1001061 used to match an in-house toolkit's two fixed user agents and
were removed once that toolkit started sending a current Chrome user agent drawn at random
per run, which is what any competent tool does. Those sid numbers are left free, not reused.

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
| 1001062 | nmap scripting engine user agent | T0846 |
| 1001063 | nmap service-probe URL | T0846 |
| 1001064 | nmap SIP or RTSP OPTIONS probe | T0846 |
| 1001065 | Modbus read of 100 or more registers | T0802 |
| 1001066 | Modbus device identification to unit id 255 | T0888 |
| 1001067 | DNP3 data-link status request | T0846 |
| 1001068 | Kerberos pre-auth failures against one host | T1110 |
| 1001069 | Kerberos unknown principal, repeated | T1087 |
| 1001070 | Repeated FTP login failures against one host | T1110 |
| 1001071 | Repeated 403 responses to one host | T1110 |

## Use it

`rules/ot-attacks.rules.in` is a template. Eleven of the rules are scoped to the hosts that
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

**Enable the Modbus and DNP3 parsers.** Stock `suricata.yaml` ships both as `enabled: no`.
With them off, the seven rules that use a `modbus:` or `dnp3_func:` keyword do not load at
all: measured on 8.0.7, `suricata -T` reported 26 loaded, 7 failed and exited 1, naming each
rule. That failure is loud, so it is easy to fix. The quiet version of the same mistake is
`detection-ports`: if your Modbus runs on a port other than 502, or DNP3 other than 20000,
every rule loads fine, the parser never builds a transaction for that traffic, and nothing
fires. Three rules (1001065, 1001066, 1001067) test bytes directly with no parser, so a
non-standard port shows up as those three firing while the parser rules stay silent.

**Watch what a broad Modbus write rule does on a span port.** Sid 1001030 is scoped to
hosts outside `MODBUS_WRITERS` and limited to one alert per source per minute, so it cannot
flood. A rule that alerts on every Modbus write, which several public ICS rule sets include,
is a different story: on one lab sensor such a rule produced about 90 alerts a second and
roughly 6 GB of logs a day once the sensor moved from a router to a span port and started
seeing controllers write to their own remote IO. If you run one of those alongside these,
suppress it by source for the controller zone. `rules/threshold.config.example` shows the
form. Do not suppress 1001030 that way: unauthorized writes are the thing it is for.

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
rules/ot-attacks.rules.in        the 35 rules, as a template
rules/threshold.config.example   suppressions, with the reasoning for each
groups.example.yaml              the inventory the template needs
scripts/render_rules.py          substitute groups, then suricata -T
suricata/ot-app-layer.yaml       parser and stream settings the rules depend on
```

## Licence

MIT, see [LICENSE](LICENSE). Copyright CyberAutomations LLC. Use them, change them, ship
them in a product: keep the copyright notice and credit CyberAutomations LLC as the source.

<!-- ca-tracked-link -->
[cyberautomations.com](https://cyberautomations.com/?utm_source=github&utm_medium=readme&utm_campaign=ot-ics-suricata-rules)
