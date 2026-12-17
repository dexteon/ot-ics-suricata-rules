##! Identify OT devices from the wire, using the fingerprint tables in this directory.
##!
##! Loads four tables through the Input framework and writes ot_fingerprint.log, one line
##! the first time each host shows each signal in a day:
##!
##!   http_server      a Server response header containing a known banner
##!   bacnet_vendor    the vendor identifier in a BACnet I-Am
##!   bacnet_vendor_routed   the same, from an I-Am a BACnet router passed on: the host
##!                    is the router and the vendor is a device behind it
##!   snmp_enterprise  an enterprise number in an OID an SNMP agent returned
##!   port             a connection answered on a catalog port (off by default)
##!
##! Nothing here is tied to an address. The tables say what a signal means; which host
##! showed it comes from the traffic.
##!
##! Load it with:  zeek -i <iface> /path/to/lookups/zeek/ot-fingerprints.zeek
##! or add an @load line for the same path to local.zeek.
##!
##! The .tsv files are generated from fingerprints/ot-device-fingerprints.yaml by
##! scripts/build_fingerprint_lookups.py. This script is written by hand.

module OTFingerprint;

export {
    redef enum Log::ID += { LOG };

    type Info: record {
        ts:           time   &log;
        host:         addr   &log;
        ## Which kind of evidence: http_server, bacnet_vendor, bacnet_vendor_routed,
        ## snmp_enterprise or port.
        signal:       string &log;
        ## The value seen: the header, the vendor id, the enterprise number, the port.
        value:        string &log;
        vendor:       string &log &optional;
        family:       string &log &optional;
        device_class: string &log &optional;
    };

    ## Where the .tsv tables are. Defaults to the directory this script is in.
    const table_dir = @DIR &redef;

    ## Log a host the first time it answers on a catalog port. Off by default: a port
    ## narrows the field but never identifies a device, and on a busy network this is
    ## most of the log. Turn it on for a first survey, then off again.
    option log_ports = F;

    ## How long before the same host and signal is logged again.
    const relog_after = 1day &redef;

    type PortIdx: record { port_num: count; transport: string; };
    type PortVal: record { families: string &optional; device_classes: string &optional; };
    type BannerIdx: record { banner: string; };
    type BannerVal: record {
        fingerprint_id: string;
        vendor:         string;
        family:         string;
        device_class:   string;
    };
    type VendorIdx: record { vendor_id: count; };
    type VendorVal: record { vendor: string; device_class_hint: string &optional; };
    type EnterpriseIdx: record { enterprise: count; };
    type EnterpriseVal: record { organization: string; device_class_hint: string &optional; };

    global ports:       table[count, string] of PortVal = table();
    global banners:     table[string] of BannerVal = table();
    global bacnet_ids:  table[count] of VendorVal = table();
    global enterprises: table[count] of EnterpriseVal = table();

    ## Raised for every line written to the log, for scripts that want to act on one.
    global log_ot_fingerprint: event(rec: Info);
}

# BACnet/IP has no analyzer in a stock Zeek, so the I-Am is read from the raw payload. Add
# every UDP port your BACnet networks use; 47808 is the standard one.
redef udp_content_ports += { 47808/udp, 47821/udp, 47822/udp, 47825/udp, 47827/udp };

global seen: set[addr, string, string] &create_expire=relog_after;

# The Input framework reads in a thread. When Zeek replays a capture it would otherwise
# start on the packets before the tables are filled and miss the first matches, so packet
# processing is held until all four tables have loaded. That is done for a capture only.
# On a live interface the tables fill within a moment of starting, and a sensor must never
# wait on a file: a missing table would leave it holding packets for good.
global tables_pending: set[string] = set();

# A table file that is not there is reported and skipped, so its signal goes unlabelled
# and nothing waits on it.
function table_present(name: string, path: string): bool
    {
    if ( file_size(path) >= 0.0 )
        {
        add tables_pending[name];
        return T;
        }
    Reporter::warning(fmt("OTFingerprint: %s not found, the %s table stays empty", path, name));
    return F;
    }

event Input::end_of_data(name: string, source: string)
    {
    if ( name !in tables_pending )
        return;
    delete tables_pending[name];
    if ( |tables_pending| == 0 && reading_traces() )
        continue_processing();
    }

function note(host: addr, signal: string, value: string, vendor: string, family: string,
              device_class: string)
    {
    if ( [host, signal, value] in seen )
        return;
    add seen[host, signal, value];

    local rec = Info($ts=network_time(), $host=host, $signal=signal, $value=value);
    if ( vendor != "" )
        rec$vendor = vendor;
    if ( family != "" )
        rec$family = family;
    if ( device_class != "" )
        rec$device_class = device_class;
    Log::write(LOG, rec);
    }

event zeek_init() &priority=5
    {
    Log::create_stream(LOG, [$columns=Info, $ev=log_ot_fingerprint, $path="ot_fingerprint"]);

    local f = table_dir + "/ot_port_fingerprints.tsv";
    if ( table_present("ot_ports", f) )
        Input::add_table([$source=f, $name="ot_ports", $idx=PortIdx, $val=PortVal,
                          $destination=ports]);
    f = table_dir + "/ot_http_server_fingerprints.tsv";
    if ( table_present("ot_banners", f) )
        Input::add_table([$source=f, $name="ot_banners", $idx=BannerIdx, $val=BannerVal,
                          $destination=banners]);
    f = table_dir + "/ot_bacnet_vendor_ids.tsv";
    if ( table_present("ot_bacnet", f) )
        Input::add_table([$source=f, $name="ot_bacnet", $idx=VendorIdx, $val=VendorVal,
                          $destination=bacnet_ids]);
    f = table_dir + "/ot_snmp_enterprise_ids.tsv";
    if ( table_present("ot_enterprises", f) )
        Input::add_table([$source=f, $name="ot_enterprises", $idx=EnterpriseIdx,
                          $val=EnterpriseVal, $destination=enterprises]);

    if ( reading_traces() && |tables_pending| > 0 )
        suspend_processing();
    }

# The banner table is small, so walking it for every Server header is cheap. Keys are
# stored lower case and compared against a lowered header.
event http_header(c: connection, is_orig: bool, original_name: string, name: string,
                  value: string)
    {
    if ( is_orig || name != "SERVER" )
        return;

    local lowered = to_lower(value);
    for ( banner, fp in banners )
        {
        if ( banner in lowered )
            note(c$id$resp_h, "http_server", value, fp$vendor, fp$family, fp$device_class);
        }
    }

# An I-Am is an unconfirmed request (0x10) with service choice 0, followed by the device
# object identifier (tag 0xc4). The vendor identifier is the last element of the packet:
# tag 0x21 and one byte for ids under 256, tag 0x22 and two bytes above that. Reading it
# from the end of the packet means a routed I-Am, which carries extra address bytes before
# the APDU, is decoded the same way.
#
# A routed I-Am is logged under its own signal, bacnet_vendor_routed. It comes from a BACnet
# router on behalf of a device behind it, so the host in that line is the router and the
# vendor is the device's. Logging it as bacnet_vendor would name the router as a device of
# that vendor.
event udp_contents(u: connection, is_orig: bool, contents: string)
    {
    local n = |contents|;
    if ( n < 12 || contents[0] != "\x81" )
        return;

    # Who sent it. A unicast (0x0a) or broadcast (0x0b) frame comes from the device. A
    # forwarded frame (0x04) comes from the BBMD that relayed it, and carries the device's
    # own address in the four bytes after the BVLC header. Anything else is not an I-Am.
    local host = is_orig ? u$id$orig_h : u$id$resp_h;
    local control_at = 5;
    if ( contents[1] == "\x04" )
        {
        if ( n < 22 )
            return;
        host = raw_bytes_to_v4_addr(contents[4:8]);
        control_at = 11;
        }
    else if ( contents[1] != "\x0a" && contents[1] != "\x0b" )
        return;

    # Bit 0x08 of the NPDU control byte says a source network field is present, which only
    # a router adds.
    local signal = "bacnet_vendor";
    if ( ( bytestring_to_count(contents[control_at]) & 0x08 ) != 0 )
        signal = "bacnet_vendor_routed";

    # Zeek refuses a substring search for a string that contains a NUL byte, so the
    # 0x10 0x00 0xc4 marker is found with a pattern and its middle byte checked after.
    local m = match_pattern(contents, /\x10.\xc4/);
    if ( ! m$matched || m$str[1] != "\x00" )
        return;

    local vendor_id: count;
    if ( contents[n - 2] == "\x21" )
        vendor_id = bytestring_to_count(contents[n - 1]);
    else if ( contents[n - 3] == "\x22" )
        vendor_id = bytestring_to_count(contents[n - 2:n]);
    else
        return;

    if ( vendor_id in bacnet_ids )
        {
        local v = bacnet_ids[vendor_id];
        note(host, signal, cat(vendor_id), v$vendor, "",
             v?$device_class_hint ? v$device_class_hint : "");
        }
    else
        note(host, signal, cat(vendor_id), "", "", "");
    }

# An agent's sysObjectID starts 1.3.6.1.4.1.<enterprise>, and so do most of the OIDs it
# returns as values. Either gives the enterprise number away.
function enterprise_of(oid: string): count
    {
    local parts = split_string(oid, /\./);
    if ( |parts| < 7 || parts[0] != "1" || parts[1] != "3" || parts[2] != "6" ||
         parts[3] != "1" || parts[4] != "4" || parts[5] != "1" )
        return 0;
    return to_count(parts[6]);
    }

event snmp_response(c: connection, is_orig: bool, header: SNMP::Header, pdu: SNMP::PDU)
    {
    local host = is_orig ? c$id$orig_h : c$id$resp_h;
    for ( i in pdu$bindings )
        {
        local b = pdu$bindings[i];
        if ( ! b$value?$oid )
            next;
        local pen = enterprise_of(b$value$oid);
        if ( pen == 0 || pen !in enterprises )
            next;
        local e = enterprises[pen];
        note(host, "snmp_enterprise", cat(pen), e$organization, "",
             e?$device_class_hint ? e$device_class_hint : "");
        }
    }

event connection_established(c: connection)
    {
    if ( ! log_ports )
        return;
    local p = port_to_count(c$id$resp_p);
    if ( [p, "tcp"] !in ports )
        return;
    local row = ports[p, "tcp"];
    note(c$id$resp_h, "port", fmt("%d/tcp", p), "", row?$families ? row$families : "",
         row?$device_classes ? row$device_classes : "");
    }
