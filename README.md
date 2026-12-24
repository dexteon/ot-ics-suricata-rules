# OT/ICS Suricata rules

38 Suricata rules for industrial networks: Modbus/TCP, DNP3, BACnet/IP, SNMP, Kerberos, FTP
and the web logins on HMI and BMS front ends. Sids 1001000 to 1001999. Written against a
simulated plant that attacked itself on a schedule, so the thresholds come from measured
traffic rather than guesswork. Seventeen of the 38 carry a revision above 1: false positives
and misses found on a live sensor or by replaying crafted packets, and a few reworded
messages. The comments in the template say what changed and why.

Verified with `suricata -T` on 8.0.7: 38 rules loaded, 0 failed. Then replayed:
`tests/replay_attacks_test.py` sends crafted traffic for every rule, and all 38 fire while
the control traffic stays silent.

Needs Suricata 8.0 or later. Sids 1001070, 1001102 and 1001103 use the `ftp.completion_code`
and `ftp.command` keywords, which the 7.0 keyword reference does not list. Nothing here has been
loaded on a 7.x build.

A second template, `rules/ot-device-anchored.rules.in`, adds 18 rules that need a list of
devices instead of a list of clients, and `fingerprints/` holds a device fingerprint catalog
that builds lookups for Splunk, Suricata and Zeek. Both are described under
[Device-anchored rules](#device-anchored-rules) and [Fingerprint lookups](#fingerprint-lookups).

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
S7comm and OPC UA have no Suricata 8 parser at all, and Telnet has no keyword that reads a
login.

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
| 1001022 | Successful web login from a host that never logs in | T0859 |
| 1001023 | Login page hit by a scripting tool user agent | T1110 |
| 1001024 | Repeated sessions to login servers from an unknown client | T1110 |
| 1001025 | SNMP community guessing | T1110 |
| 1001030 | Modbus write from a host that is not a known writer | T0855 |
| 1001031 | Modbus diagnostics (FC 8) | T0814 |
| 1001040 | DNP3 cold restart | T0816 |
| 1001041 | DNP3 warm restart | T0816 |
| 1001042 | DNP3 direct operate from an unknown master | T0855 |
| 1001043 | DNP3 disable unsolicited responses | T0815 |
| 1001044 | DNP3 select from an unknown master | T0855 |
| 1001045 | DNP3 operate from an unknown master | T0855 |
| 1001046 | DNP3 direct operate without acknowledgement from an unknown master | T0855 |
| 1001050 | BACnet WriteProperty | T0836 |
| 1001051 | BACnet DeviceCommunicationControl | T0814 |
| 1001052 | BACnet ReinitializeDevice | T0816 |
| 1001062 | nmap scripting engine user agent | T0846 |
| 1001063 | nmap service-probe URL | T0846 |
| 1001064 | nmap SIP or RTSP OPTIONS probe | T0846 |
| 1001065 | Modbus read of 100 or more registers | T0802 |
| 1001066 | Modbus device identification to unit id 255 | T0888 |
| 1001067 | DNP3 data-link status request | T0846 |
| 1001068 | Kerberos pre-auth failures returned to one host | T1110 |
| 1001069 | Kerberos unknown principal, repeated | T1087 |
| 1001070 | Repeated FTP login failures returned to one host | T1110 |
| 1001071 | Repeated 403 responses to one host | T1110 |

## Use it

`rules/ot-attacks.rules.in` is a template. Fourteen of the rules are scoped to the hosts that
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
With them off, the ten rules that use a `modbus:` or `dnp3_func:` keyword do not load at
all: measured on 8.0.7, `suricata -T` reported 28 loaded, 10 failed and exited 1, naming each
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

**Routed BACnet commands are not covered.** BACnet/IP has no Suricata parser, so sids
1001050 to 1001052 match fixed byte offsets in the APDU. A command sent through a BACnet
router to a device behind it carries network address fields that move the APDU, and those
rules skip any frame that has them. They see commands addressed to an IP device only, which
leaves out most serial-trunk field controllers. Before rev 2 they did not skip such frames
and read the address bytes as a command: a routed read to a device with MAC 15, 17 or 20
alerted as a write, a communication lockout or a restart.

**Who-Is comes in more than one shape.** Sid 1001006 rev 1 matched a Who-Is sent to the
local network and missed the global broadcast, which is the form most tools send. Rev 2
matched both. Rev 3 also sees either one sent to 255.255.255.255, which is in no `HOME_NET`,
and no longer mistakes a read routed to network 4104 (0x1008) for a Who-Is. A Who-Is that
carries a source network, which a BACnet router adds, is still not matched.

**What no rule here looks at.** Each of these is a command a rule on the same protocol does
not cover:

| Protocol | Covered | Not covered |
|---|---|---|
| BACnet/IP | WriteProperty (15), DeviceCommunicationControl (17), ReinitializeDevice (20), sent to an IP device | WritePropertyMultiple (16), and any command routed to a device behind a BACnet router |
| DNP3 over TCP | Select, operate, direct operate and direct operate without acknowledgement (3, 4, 5, 6) from a host that is not a known master, cold and warm restart (13, 14), disable unsolicited (21) | The same functions from a known master that has been compromised, and DNP3 over UDP, which the Suricata parser does not read |
| Modbus | A write with function 5, 6, 15, 16, 22 or 23 from an unknown writer, a read of 100 or more input registers (function 4) | Write file record (function 21), which `modbus: access write` does not count as a write, and a large read of holding registers (function 3) |
| FTP to a device | STOR and RETR | STOU and APPE |

**What has and has not been tested.** Every rule in both templates loads on Suricata 8.0.7
and fires on a crafted capture, with control traffic that must stay silent. Nothing here has
run against traffic from a live network since the second pass on 2026-12-16, so the false
positive rate of the revised rules is unmeasured. Of the 36 generated identification rules,
4 have fired in a replay; the other 32 share their two shapes and differ only in the
constant.

## Device-anchored rules

The 38 rules above ask "is this client allowed to speak this protocol". That needs a list of
clients, and an asset inventory usually cannot supply one: it records what exists, not who
talks to it. `rules/ot-device-anchored.rules.in` asks the other question, "what is this
device, and should anyone be doing this to it". Every group it needs is a list of devices,
which an inventory can fill by filtering on open port or equipment type.

| Sid | Detection | ATT&CK for ICS |
|---|---|---|
| 1001100 | Telnet session opened to an OT device | T0886 |
| 1001101 | Telnet to an OT device from outside the OT address space | T0883 |
| 1001102 | File upload to an OT device over FTP | T0843 |
| 1001103 | File download from an OT device over FTP | T0845 |
| 1001105 | Remote Desktop to an OT host from outside the OT address space | T0886 |
| 1001106 | BACnet/IP frame on a UDP port not used for BACnet here | T0846 |
| 1001107 | Modbus write to a device that is only ever read | T0855 |
| 1001108 | Connection to a DC plant controller on a port that class does not serve | T0846 |
| 1001109 | Connection to a BAS controller on a port that class does not serve | T0846 |
| 1001110 | Connection to a UPS or PDU card on a port that class does not serve | T0846 |
| 1001111 | Niagara Fox hello to a host that is not a known station | T0846 |
| 1001112 | Unencrypted Niagara Fox session to a station | T0886 |
| 1001113 | OT web server banner from a host missing from the inventory | |
| 1001114 | BACnet I-Am from a host missing from the inventory | |
| 1001115 | Modbus/TCP reply from a host missing from the inventory | |
| 1001116 | A host answers on a cellular or remote access router management port | T0822 |
| 1001117 | Moxa OnCell admin page served from inside the OT network | T0822 |
| 1001118 | Sierra Wireless AirLink admin page served from inside the OT network | T0822 |

```bash
python scripts/render_rules.py --groups groups.yaml \
    --template rules/ot-device-anchored.rules.in \
    --out rules/ot-device-anchored.rules --test
```

One `groups.yaml` serves both templates: the renderer takes the groups each template uses
and ignores the rest.

**Large groups go in `suricata.yaml`, not in the rule.** Suricata reads a rule line into an
8 KB buffer and cuts off the rest, so a group of more than a few hundred addresses cannot be
written into a rule. The renderer refuses to write a line that long. Add `--vars-out`:

```bash
python scripts/render_rules.py --groups groups.yaml \
    --template rules/ot-device-anchored.rules.in \
    --out rules/ot-device-anchored.rules \
    --vars-out ot-device-groups.yaml --test --home-net "[10.10.0.0/16]"
```

The address groups are then written to `ot-device-groups.yaml` as address-group variables
and the rules refer to them as `$NAME`. Copy those lines into the `address-groups` block
already in your `suricata.yaml`. Do not load the file with `include:`, because Suricata
replaces the whole `vars` block with an included one and `HOME_NET` goes with it. Tested
with 13,000 addresses in one group: 18 rules loaded in under 10 seconds.

**The port groups are what is commonly open, not what is approved.** Sids 1001108 to
1001110 alert on a port outside a device class's port group. The starting sets in
`lookups/suricata/ot-port-groups.yaml` include 21 and 23 for several classes because
devices of those classes often ship with FTP and Telnet on. Trim each set to your policy.

**A relayed BACnet reply is not attributed.** An I-Am forwarded by a BBMD arrives from the
BBMD's address, not the device's. Sid 1001114 and the generated vendor id rules match
unicast and broadcast frames only, so they never name the relay as the device. The Zeek
script reads the device's own address out of the forwarded frame and logs that.

The same holds for an I-Am passed on by a BACnet router, which speaks for a device on a
trunk behind it. The vendor id rules skip those, so a router is never labelled with the
vendor of a device it fronts; the Zeek script logs them under a separate signal,
`bacnet_vendor_routed`, with the router as the host. Sid 1001114 still fires on one from a
router that is missing from the inventory, because the router itself is the finding.

**Two anchored rules changed after a second replay.** Sid 1001106 alerted on every BACnet
answer sent back to a client that used an ordinary high port; it now matches only the side
that spoke first. Sids 1001100 and 1001112 were priority 1 without saying so, because their
class is priority 1 by default; they now state 2 and 3. The three inventory rules, sids
1001113 to 1001115, state priority 2 for the same reason: on the first day they mostly find
devices the inventory missed. Sid 1001103 (a file download from an OT device over FTP) stays
at priority 1.

**Two rules correct an assumption in the first template.** Sid 1001002 lists 1911 and 4911
as ports nothing serves, and sid 1001008 treats UDP 47818 as a probe. On a site with Niagara
stations or with BACnet networks on ports above 47808, both alert on ordinary traffic. Take
the ports you serve out of 1001002, drop 1001008, and use 1001106 with your real BACnet port
list instead.

**Proven on packets, not just parsed.** `tests/replay_test.py` builds a capture with one
exchange per rule plus controls that must stay silent, replays it through Suricata and
compares the sids that fired with the sids expected: 22 expected, 22 fired, nothing else.
`--vars` runs the same check with the groups rendered as variables. It needs scapy.
`tests/replay_attacks_test.py` does the same for the first template: 38 expected, 38 fired.

## Fingerprint lookups

`fingerprints/ot-device-fingerprints.yaml` describes 42 device families found on building
automation, DC power and cooling networks: the ports they answer on, the Server header or
page text their web interface sends, their BACnet vendor identifier and their SNMP
enterprise number. No entry is tied to an address. A fingerprint says what a signal means;
which host showed it comes from your own traffic.

BACnet vendor identifiers were checked against the ASHRAE assigned list and enterprise
numbers against the IANA registry on 2026-12-15. A value that could not be confirmed is left
out.

```bash
python scripts/build_fingerprint_lookups.py           # rebuild lookups/ from the catalog
python scripts/build_fingerprint_lookups.py --check   # fail if lookups/ is stale
```

| Tool | Files | How they are used |
|---|---|---|
| Splunk | `lookups/splunk/*.csv`, `transforms.conf.example` | Five CSV lookups: by port, by banner (wildcard), by BACnet vendor id, by enterprise number, and the full family table. |
| Suricata | `lookups/suricata/ot-fingerprints.rules`, `ot-port-groups.yaml` | 36 generated identification rules (sids 1001200 up) and one port-group variable per device class. |
| Zeek | `lookups/zeek/*.tsv`, `ot-fingerprints.zeek` | Four Input framework tables and a script that writes `ot_fingerprint.log`. |

**The identification rules are not attack rules.** Each says a device of a known kind is
present. They are priority 4 and fire once per device per day. Run them for a week and
compare the hosts they name against your inventory: every host they find that the inventory
does not list is a finding.

**Suricata gets generated rules, not a dataset.** A Suricata dataset matches a whole buffer
exactly, and a Server header carries a version that changes, so banners are written as
`content` matches. Sids are assigned once in `fingerprints/sid-map.yaml` and never
renumbered, so a suppression written against one keeps working after the catalog grows.

**Zeek reads BACnet from the raw payload.** A stock Zeek has no BACnet analyzer, so the
script takes the vendor id from the end of an I-Am using `udp_contents`. Add your BACnet
ports to `udp_content_ports` in the script if they are not 47808, 47821, 47822, 47825 or
47827. Tested on Zeek 9.0.0 against the replay capture.

**Page-text banners are in Splunk only.** Strings from a page title or body are useful
against web scan or proxy data, and too costly to match on every response on a sensor. The
Suricata and Zeek outputs carry Server header banners only.

## Splunk detection ideas

[ideas/splunk-detection-ideas.csv](ideas/splunk-detection-ideas.csv) lists 71 detection
ideas for an OT estate whose servers report to Splunk. Open it as a spreadsheet. Each row
has the data source, the events and fields to search, the logic in one or two sentences,
the baseline or lookup it needs, an ATT&CK technique where one fits, and a priority.

| Category | Ideas | Examples |
|---|---|---|
| Protocol attribution | 12 | Modbus or BACnet from a process outside the allowlist |
| Logon and account | 9 | interactive or RDP logon on a server that runs as a service |
| Sensor health and coverage | 8 | server gone silent, back under a new agent id, ingest lag |
| Execution on head-end servers | 16 | head-end service spawning a shell, new listening port |
| Staging and exfiltration | 5 | archive then outbound session, removable media |
| Network path and egress | 11 | OT host reaching the internet directly, new egress path |
| Inventory and identity | 8 | port outside the device class, identity drift |
| Correlation | 2 | several ideas firing on one host in a day |

These are ideas, not finished searches, and none of them has been run against live data.

The CrowdStrike FDR event and field names and the ATT&CK ids were checked against public
sources on 2026-12-22 (ATT&CK v20.1). The `name_check` column says what was fixed and what
is still unverified. "Verified" means the name was found in a published source, not that the
search works. Field names are the raw FDR ones. Falcon console Event Search shows some
numeric fields with a `_decimal` suffix (`LogonType_decimal`). Whether the Splunk add-on for
FDR does the same was not confirmed, so check your own index. The public sample events carry
no `ComputerName` on network, logon or volume events: join it on `aid` (the add-on catalogue
names that lookup output `aid_computer_name`). `ImageFileName` is a full path, so match its
last segment. Windows event IDs and Zeek or
Suricata field names were not part of the check.

Sources:

- [MITRE ATT&CK STIX data](https://github.com/mitre-attack/attack-stix-data)
- [Elastic CrowdStrike integration, raw FDR sample events](https://github.com/elastic/integrations/tree/main/packages/crowdstrike/data_stream/fdr/_dev)
- [reach-fdr, FDR event and field catalogue](https://github.com/elegint-dev/reach-fdr)
- [CrowdStrike logscale-community-content](https://github.com/CrowdStrike/logscale-community-content)

## Layout

```
rules/ot-attacks.rules.in              the 38 client-allowlist rules, as a template
rules/ot-device-anchored.rules.in      the 18 device-anchored rules, as a template
rules/threshold.config.example         suppressions, with the reasoning for each
groups.example.yaml                    the inventory both templates need
fingerprints/ot-device-fingerprints.yaml   the fingerprint catalog, the only file to edit
fingerprints/sid-map.yaml              sid assignments for the generated rules
lookups/splunk, suricata, zeek         generated from the catalog
lookups/zeek/ot-fingerprints.zeek      the Zeek loader, written by hand
scripts/render_rules.py                substitute groups, then suricata -T
scripts/build_fingerprint_lookups.py   catalog to lookups
scripts/lint_rules.py                  static checks: sid, rev, msg, classtype, duplicates, addresses, dashes
scripts/check_rule_sync.py             compare sid and rev against another copy of a rule file
ideas/splunk-detection-ideas.csv       71 Splunk detection ideas, one per row
tests/replay_test.py                   replay crafted packets and check which rules fire
tests/replay_attacks_test.py           the same for the 38 client-allowlist rules
tests/test_lint_and_sync.py            unit tests for the lint and the sync check (no Suricata needed)
tests/test_render.py                   unit tests for the renderer (needs PyYAML)
tests/test_build_lookups.py            unit tests for the lookup generator (needs PyYAML)
suricata/ot-app-layer.yaml             parser and stream settings the rules depend on
.github/workflows/ci.yml               lint, unit tests, render, then the replay tests on Suricata 8
```

## Checks

```bash
python scripts/lint_rules.py                              # lint the templates and the generated rules
python -m unittest discover -s tests -p "test_*.py"       # unit tests, no Suricata needed
python scripts/check_rule_sync.py PATH/TO/OTHER/COPY      # exit 1 when sids or revs differ
```

Run `check_rule_sync.py` against any private copy of `rules/ot-attacks.rules.in` after editing
the rules here. It compares sid and rev, and `--allow-extra`, `--ignore SID`,
`--strict-text` and `--strip-msg-prefix` cover copies that differ on purpose. Updating a
copy on disk does not update a running sensor: reload the sensor afterwards.

## Licence

MIT, see [LICENSE](LICENSE). Copyright CyberAutomations LLC. Use them, change them, ship
them in a product: keep the copyright notice and credit CyberAutomations LLC as the source.

<!-- ca-tracked-link -->
[cyberautomations.com](https://cyberautomations.com/?utm_source=github&utm_medium=readme&utm_campaign=ot-ics-suricata-rules)
