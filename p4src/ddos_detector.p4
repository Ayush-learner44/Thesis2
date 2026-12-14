#include <core.p4>
#include <v1model.p4>

// ================================================================
// CONSTANTS
// ================================================================

const bit<16> ETHERTYPE_IPV6 = 0x86DD;
const bit<8>  PROTO_TCP      = 6;
const bit<9>  TCP_SYN        = 9w0x002;
const bit<9>  TCP_ACK        = 9w0x010;
// [EXTRA] flags + thresholds for the extra attack detectors
const bit<9>  TCP_FIN        = 9w0x001;
const bit<9>  TCP_RST        = 9w0x004;
const bit<9>  TCP_XMAS       = 9w0x029;     // FIN | PSH | URG all set
const bit<9>  TCP_PSH        = 9w0x008;     // [PSHACK]
// (FIN/RST flood counting lives in ft_edge.p4: only the client's edge sees ALL of a
//  client's SYNs and FINs -- the spray splits them across aggregation switches.)
// [EXTRA-L3] non-TCP volume detectors (fragmentation / UDP flood / ICMP flood / ping sweep)
const bit<8>  PROTO_FRAG     = 44;          // IPv6 Fragment extension header
const bit<8>  PROTO_UDP      = 17;
const bit<8>  PROTO_ICMP6    = 58;
const bit<8>  ICMP6_ECHO_REQ = 128;         // only echo requests count; NDP (133-137) never
const bit<8>  ICMP6_ECHO_REP = 129;         // [UDPREPLY] a server's echo reply
const bit<32> CMS_COLUMNS    = 2048;
// [13-BIT] CMS cell = [ flag:1 | syn:6 | nonconn:6 ]  (was [ flag:1 | count:7 ], 8 bit).
// SYN-count threshold: fire ONE threshold_digest every SYN_THRESHOLD SYNs per flow, then
// reset the SYN field. 6-bit field (0..63): 48 (the chosen value) fits; 64 no longer does
// (sweep 16/32/48/64 is done -- week 33). To test 16 or 32, just change the value.
const bit<6>  SYN_THRESHOLD  = 48;
// [13-BIT] non-connection (UDP / ICMPv6 echo / IPv6 fragment) window, same 6-bit size.
const bit<6>  NC_THRESHOLD   = 48;
// [FINRST] FIN/RST window: 3-bit field (0..7); a digest every FR_THRESHOLD FIN/RST packets.
// The controller decides on "did this flow ever complete a handshake", not on a rate.
const bit<3>  FR_THRESHOLD   = 4;

// ================================================================
// HEADERS
// ================================================================

header ethernet_t {
    bit<48> dstAddr;
    bit<48> srcAddr;
    bit<16> etherType;
}

header ipv6_t {
    bit<4>   version;
    bit<8>   trafficClass;
    bit<20>  flowLabel;
    bit<16>  payloadLen;
    bit<8>   nextHdr;
    bit<8>   hopLimit;
    bit<128> srcAddr;
    bit<128> dstAddr;
}

header tcp_t {
    bit<16> srcPort;
    bit<16> dstPort;
    bit<32> seqNo;
    bit<32> ackNo;
    bit<4>  dataOffset;
    bit<3>  res;
    bit<9>  flags;
    bit<16> window;
    bit<16> checksum;
    bit<16> urgentPtr;
}

// [EXTRA-L3] extra headers (parsed only to read their type; packets are re-emitted unchanged)
header ipv6_frag_t {
    bit<8>  nextHdr;
    bit<8>  reserved;
    bit<13> offset;
    bit<2>  res;
    bit<1>  more;
    bit<32> ident;
}
header udp_t {
    bit<16> srcPort;
    bit<16> dstPort;
    bit<16> len;
    bit<16> checksum;
}
header icmp6_t {
    bit<8>  type;
    bit<8>  code;
    bit<16> checksum;
}

struct headers_t {
    ethernet_t  ethernet;
    ipv6_t      ipv6;
    tcp_t       tcp;
    ipv6_frag_t frag;                       // [EXTRA-L3]
    udp_t       udp;                        // [EXTRA-L3]
    icmp6_t     icmp6;                      // [EXTRA-L3]
}

struct metadata_t {
    bit<3> sidx;                            // [BITMAP] protected-server number 0..7 (row of spoof_bm)
}

// ================================================================
// DIGESTS
// ================================================================

// Sent on the first SYN of a new flow (at least one CMS row is zero before increment)
struct first_seen_digest_t {
    bit<128> src_ip;
    bit<128> dst_ip;
    bit<16>  dst_port;
    bit<8>   protocol;
    bit<48>  timestamp;
}

// Sent every SYN_THRESHOLD SYNs for a flow (cms_min reaches SYN_THRESHOLD, then resets)
struct threshold_digest_t {
    bit<128> src_ip;
    bit<128> dst_ip;
    bit<16>  dst_port;
    bit<8>   protocol;
    bit<32>  cms_min;
    bit<48>  timestamp;
}

// Sent from the ACK branch when c0==0 OR c1==0 (can't decrement)
// Signals that an ACK arrived for a flow whose SYN took a different path —
// evidence of asymmetric routing. No timestamp needed; controller only counts.
struct evidence_digest_t {
    bit<128> src_ip;
    bit<128> dst_ip;
    bit<16>  dst_port;
    bit<8>   protocol;
}

// [EXTRA] NOTE: the controller tells digests apart by MEMBER COUNT
// (3 anomaly, 4 evidence, 5 first_seen, 6 threshold, 7 teardown) -- keep them unique.

// [EXTRA] Illegal TCP flag combo seen (packet is dropped). Once per flow bucket.
struct anomaly_digest_t {
    bit<128> src_ip;
    bit<128> dst_ip;
    bit<9>   flags;
}

// [FINRST] every FR_THRESHOLD FIN/RST packets of a flow (key = same as the SYN key).
struct teardown_digest_t {
    bit<128> src_ip;
    bit<128> dst_ip;
    bit<16>  dst_port;
    bit<8>   protocol;
    bit<32>  count;
    bit<9>   flags;
}

// [EXTRA-L3] non-TCP volume: kind 1 = IPv6 fragment, 2 = UDP, 3 = ICMPv6 echo request.
// Sent for the FIRST packet of a window (count = 1 -> lets the controller see new
// (src, dst) pairs = ping sweep) and every VOL_THRESHOLD packets (count = threshold ->
// controller computes the rate from consecutive timestamps).
// The controller dispatches digests by NAME (from the P4Info), not member count.
struct volume_digest_t {
    bit<128> src_ip;
    bit<128> dst_ip;
    bit<8>   kind;
    bit<32>  count;
    bit<48>  timestamp;
}

// [UDPREPLY] every NC_THRESHOLD UDP / ICMPv6-echo REPLIES a protected server sent to one
// client (counted at the SERVER's pod switch, where the replies go up). The controller
// subtracts them from that client's requests - the UDP counterpart of TCP EVIDENCE.
struct reply_digest_t {
    bit<128> client_ip;
    bit<128> server_ip;
    bit<32>  count;
    bit<48>  timestamp;
}

// ================================================================
// PARSER
// ================================================================

parser MyParser(packet_in packet,
                out headers_t hdr,
                inout metadata_t meta,
                inout standard_metadata_t standard_metadata) {
    state start {
        packet.extract(hdr.ethernet);
        transition select(hdr.ethernet.etherType) {
            ETHERTYPE_IPV6: parse_ipv6;
            default:        accept;
        }
    }
    state parse_ipv6 {
        packet.extract(hdr.ipv6);
        transition select(hdr.ipv6.nextHdr) {
            PROTO_TCP:   parse_tcp;
            PROTO_FRAG:  parse_frag;            // [EXTRA-L3]
            PROTO_UDP:   parse_udp;             // [EXTRA-L3]
            PROTO_ICMP6: parse_icmp6;           // [EXTRA-L3]
            default:     accept;
        }
    }
    state parse_tcp {
        packet.extract(hdr.tcp);
        transition accept;
    }
    // [EXTRA-L3] a fragment is counted as a fragment; its inner header is NOT parsed
    state parse_frag  { packet.extract(hdr.frag);  transition accept; }
    state parse_udp   { packet.extract(hdr.udp);   transition accept; }
    state parse_icmp6 { packet.extract(hdr.icmp6); transition accept; }
}

// ================================================================
// VERIFY CHECKSUM
// ================================================================

control MyVerifyChecksum(inout headers_t hdr, inout metadata_t meta) {
    apply { }
}

// ================================================================
// INGRESS
// ================================================================

control MyIngress(inout headers_t hdr,
                  inout metadata_t meta,
                  inout standard_metadata_t standard_metadata) {

    // Count-Min Sketch: 2 rows x CMS_COLUMNS.
    // [FINRST] each cell = [ flag:1 (15) | syn:6 (14..9) | nonconn:6 (8..3) | finrst:3 (2..0) ]
    //   flag    = "completion already signalled for this bucket" (as before)
    //   syn     = +1 per SYN, -1 per pure ACK, reset at SYN_THRESHOLD (as before)
    //   nonconn = +1 per UDP / ICMPv6 echo request / IPv6 fragment, reset at NC_THRESHOLD
    //   finrst  = +1 per FIN / RST, reset at FR_THRESHOLD                       [FINRST]
    // The counts never mix: each code path changes only its own field.
    register<bit<16>>(CMS_COLUMNS) cms_row0;   // (SRAM, not TCAM)   [FINRST] was bit<13>
    register<bit<16>>(CMS_COLUMNS) cms_row1;
    // [EXTRA] "anomaly already reported" bit per flow bucket (1 digest, not 1 per packet)
    register<bit<1>>(CMS_COLUMNS) anomaly_seen;
    // [BITMAP] spoof bitmap: 8 server rows x 2048 cells x 4 bits = 8 KB.
    //   cell = [ syn:1 | completed:1 | nonconn:1 | inconn:1 ]   (bit 3 .. bit 0)
    //   A packet only SETS its class bit (OR). No digest. The controller reads all
    //   8 detectors every 2 s, ORs them (the spray splits a client's SYN and ACK),
    //   counts per server, and resets. Many cells = many DISTINCT sources = spoofing.
    register<bit<4>>(8 * CMS_COLUMNS) spoof_bm;

    action drop() {
        mark_to_drop(standard_metadata);
    }

    action forward(bit<9> port) {
        standard_metadata.egress_spec = port;
    }

    // Step 1 — block known-attack source IPv6 addresses
    // Controller installs entries with drop action when ML predicts ATTACK
    table dangerous_table {
        key     = { hdr.ipv6.srcAddr: exact; }
        actions = { drop; NoAction; }
        size    = 1024;
        default_action = NoAction();
    }

    // Step 8 — L2 forwarding by destination MAC
    // Controller installs rules at startup for all hosts
    table l2_forward {
        key     = { hdr.ethernet.dstAddr: exact; }
        actions = { forward; drop; NoAction; }
        size    = 128;
        default_action = NoAction();
    }

    // Protected servers (controller installs h17..h24). Detection runs ONLY on packets
    // addressed to one of these -> the servers' own ACKs/SYN-ACKs/responses and any
    // client-to-client traffic never create digests. Attackers can't dodge it: to hit
    // a server they must address it.
    action protect(bit<3> sidx) { meta.sidx = sidx; }    // [BITMAP] was protect() { }
    table protected_servers {
        key     = { hdr.ipv6.dstAddr: exact; }
        actions = { protect; NoAction; }
        size    = 64;
        default_action = NoAction();
    }

    // [UDPREPLY] the SAME 8 server addresses, keyed on SOURCE: "is this packet FROM a server?"
    // (a table can be applied only once per packet, so protected_servers can't be reused).
    // A lookup list, not a counter: the controller fills it at start.
    action from_server() { }
    table server_src {
        key     = { hdr.ipv6.srcAddr: exact; }
        actions = { from_server; NoAction; }
        size    = 64;
        default_action = NoAction();
    }

    apply {

        // Step 1: drop immediately if src IPv6 is in blocklist
        if (hdr.ipv6.isValid()) {
            if (dangerous_table.apply().hit) {
                return;
            }
        }

        // Steps 2-7: detection logic — IPv6 TCP packets only
        // Judge each client->server packet ONCE: only when it arrives UP from an edge
        // switch (agg ports 1..2; ports 3..4 come DOWN from a core = the server-side
        // detector, which used to count every SYN/ACK a second time), and only if it is
        // addressed to a protected server. SYN and ACK are filtered together so no
        // detector ever sees SYNs without their ACKs.
        // [EXTRA-L3] gate no longer requires TCP (a table can only be applied once, so
        // the TCP check moved one level in); the TCP block inside is unchanged.
        if (hdr.ipv6.isValid()
            && standard_metadata.ingress_port <= 2
            && protected_servers.apply().hit) {

            // Steps 3-4: hash the flow key into two CMS row indices -- ONCE, for every packet.
            // [13-BIT] TCP key = (src, dst, tcp dport, 6)  <- identical to before, same cells.
            //          non-connection key = (src, dst, 0, 0): UDP, ICMP and fragments from one
            //          source to one server all add into ONE nonconn count.
            bit<16> kport  = 0;
            bit<8>  kproto = 0;
            if (hdr.tcp.isValid()) { kport = hdr.tcp.dstPort; kproto = hdr.ipv6.nextHdr; }
            bit<32> idx0;
            bit<32> idx1;
            hash(idx0, HashAlgorithm.crc16, (bit<32>)0,
                 { hdr.ipv6.srcAddr, hdr.ipv6.dstAddr, kport, kproto }, CMS_COLUMNS);
            hash(idx1, HashAlgorithm.crc32, (bit<32>)0,
                 { hdr.ipv6.srcAddr, hdr.ipv6.dstAddr, kport, kproto }, CMS_COLUMNS);

            bit<16> cell0; bit<16> cell1;      // [ flag:1 | syn:6 | nonconn:6 | finrst:3 ]
            bit<6>  c0;    bit<6>  c1;         // syn field
            bit<1>  f0;    bit<1>  f1;         // completion-notified flag
            bit<6>  n0;    bit<6>  n1;         // nonconn field (preserved by the TCP code)
            bit<3>  r0;    bit<3>  r1;         // [FINRST] finrst field (preserved by other code)
            bit<4>  bmbit = 0;                 // [BITMAP] class bit this packet sets (0 = none)

          if (hdr.tcp.isValid()) {                                   // [EXTRA-L3]

            // [EXTRA] Step 4b: illegal TCP flag combos -> drop on sight. Real TCP stacks
            // never send these (Null, Xmas, SYN+FIN, SYN+RST), so FP ~ 0. Checked FIRST so
            // they never reach the SYN counter (SYN+FIN would otherwise count as a SYN).
            // [EXTRA-SYNIP] SynonymousIP / LAND flood: source address forged to be the
            // destination itself. No legit packet ever does this -> same drop + report path.
            bit<9> fl = hdr.tcp.flags;
            if (hdr.ipv6.srcAddr == hdr.ipv6.dstAddr                    // [EXTRA-SYNIP]
                || fl == 0
                || (fl & TCP_XMAS) == TCP_XMAS
                || (fl & (TCP_SYN | TCP_FIN)) == (TCP_SYN | TCP_FIN)
                || (fl & (TCP_SYN | TCP_RST)) == (TCP_SYN | TCP_RST)) {
                bit<1> seen;
                anomaly_seen.read(seen, idx0);
                if (seen == 0) {
                    digest<anomaly_digest_t>(1, { hdr.ipv6.srcAddr, hdr.ipv6.dstAddr, fl });
                    anomaly_seen.write(idx0, 1);
                }
                mark_to_drop(standard_metadata);
                return;                        // skip forwarding: packet is gone
            }

            // Step 5a: pure SYN (SYN=1, ACK=0) — increment CMS
            if ((hdr.tcp.flags & TCP_SYN) != 0 &&
                (hdr.tcp.flags & TCP_ACK) == 0) {

                cms_row0.read(cell0, idx0); f0 = cell0[15:15]; c0 = cell0[14:9]; n0 = cell0[8:3]; r0 = cell0[2:0];
                cms_row1.read(cell1, idx1); f1 = cell1[15:15]; c1 = cell1[14:9]; n1 = cell1[8:3]; r1 = cell1[2:0];

                bmbit = 4w0b1000;                                    // [BITMAP] syn
                // FIRST_SEEN: at least one CMS slot is zero → new flow
                if (c0 == 0 || c1 == 0) {
                    digest<first_seen_digest_t>(1, {
                        hdr.ipv6.srcAddr,
                        hdr.ipv6.dstAddr,
                        hdr.tcp.dstPort,
                        hdr.ipv6.nextHdr,
                        standard_metadata.ingress_global_timestamp
                    });
                }

                c0 = c0 + 1;
                c1 = c1 + 1;

                // cms_min = min of the two post-increment counts
                bit<6> cms_min;
                if (c0 < c1) { cms_min = c0; } else { cms_min = c1; }

                // reset-on-threshold: at SYN_THRESHOLD SYNs fire ONE digest and zero the
                // flag + syn fields (nonconn kept). syn never exceeds 48 <= 63 -> no overflow.
                if (cms_min >= SYN_THRESHOLD) {
                    digest<threshold_digest_t>(1, {
                        hdr.ipv6.srcAddr,
                        hdr.ipv6.dstAddr,
                        hdr.tcp.dstPort,
                        hdr.ipv6.nextHdr,
                        (bit<32>)cms_min,
                        standard_metadata.ingress_global_timestamp
                    });
                    cms_row0.write(idx0, 1w0 ++ 6w0 ++ n0 ++ r0);
                    cms_row1.write(idx1, 1w0 ++ 6w0 ++ n1 ++ r1);
                } else {
                    cms_row0.write(idx0, f0 ++ c0 ++ n0 ++ r0);   // preserve flag + nonconn
                    cms_row1.write(idx1, f1 ++ c1 ++ n1 ++ r1);
                }

            // Step 5b: PURE ACK only -- flags exactly ACK (no PSH/FIN/RST/SYN/URG) and
            // zero TCP payload (IPv6 payloadLen == TCP header length = dataOffset*4).
            // So the GET (PSH+ACK), FIN+ACK, RST+ACK and data packets are ignored;
            // only bare ACKs (handshake ACK + the 1-2 bare ACKs after it) count.
            // Same rule as the dataset (thesis_essentials/dataset_gen_2/extract_pureack.py).
            } else if (hdr.tcp.flags == TCP_ACK &&
                       hdr.ipv6.payloadLen == (((bit<16>)hdr.tcp.dataOffset) << 2)) {

                cms_row0.read(cell0, idx0); f0 = cell0[15:15]; c0 = cell0[14:9]; n0 = cell0[8:3]; r0 = cell0[2:0];
                cms_row1.read(cell1, idx1); f1 = cell1[15:15]; c1 = cell1[14:9]; n1 = cell1[8:3]; r1 = cell1[2:0];

                if (c0 == 0 || c1 == 0) {
                    // ASYMMETRIC: ACK at a switch that never saw the SYN. Per-ACK
                    // evidence (controller counts the ack + drops src from spoof set).
                    digest<evidence_digest_t>(1, {
                        hdr.ipv6.srcAddr,
                        hdr.ipv6.dstAddr,
                        hdr.tcp.dstPort,
                        hdr.ipv6.nextHdr
                    });
                } else {
                    // SYMMETRIC: this switch saw the SYN. Fire completion ONCE per flow
                    // via the flag (two-row: fire unless BOTH rows already notified).
                    if (f0 == 0 || f1 == 0) {
                        digest<evidence_digest_t>(1, {
                            hdr.ipv6.srcAddr,
                            hdr.ipv6.dstAddr,
                            hdr.tcp.dstPort,
                            hdr.ipv6.nextHdr
                        });
                        f0 = 1; f1 = 1;
                    }
                }

                bmbit = 4w0b0100;                                    // [BITMAP] completed
                // decrement (floor 0); clear the flag once a bucket empties
                if (c0 > 0) { c0 = c0 - 1; }
                if (c1 > 0) { c1 = c1 - 1; }
                if (c0 == 0) { f0 = 0; }
                if (c1 == 0) { f1 = 0; }
                cms_row0.write(idx0, f0 ++ c0 ++ n0 ++ r0);       // nonconn untouched by ACKs
                cms_row1.write(idx1, f1 ++ c1 ++ n1 ++ r1);

            // [FINRST] Step 5c: packets that only make sense INSIDE a connection:
            // FIN / RST (incl. FIN+ACK, RST+ACK) and [PSHACK] PSH+ACK (data push). Count per
            // flow in the 3-bit field; every FR_THRESHOLD -> teardown_digest. The controller
            // asks one question: did this flow ever complete a handshake? (SYN+FIN / SYN+RST
            // never get here: dropped above as anomalies.) Only the finrst field changes.
            } else if ((hdr.tcp.flags & (TCP_FIN | TCP_RST)) != 0
                       || (hdr.tcp.flags & (TCP_PSH | TCP_ACK)) == (TCP_PSH | TCP_ACK)) {  // [PSHACK]
                cms_row0.read(cell0, idx0); f0 = cell0[15:15]; c0 = cell0[14:9]; n0 = cell0[8:3]; r0 = cell0[2:0];
                cms_row1.read(cell1, idx1); f1 = cell1[15:15]; c1 = cell1[14:9]; n1 = cell1[8:3]; r1 = cell1[2:0];
                if (r0 < 7) { r0 = r0 + 1; }
                if (r1 < 7) { r1 = r1 + 1; }
                bit<3> rmin;
                if (r0 < r1) { rmin = r0; } else { rmin = r1; }
                bmbit = 4w0b0001;                                    // [BITMAP] inconn
                if (rmin >= FR_THRESHOLD) {
                    digest<teardown_digest_t>(1, { hdr.ipv6.srcAddr, hdr.ipv6.dstAddr,
                        hdr.tcp.dstPort, hdr.ipv6.nextHdr, (bit<32>)rmin, hdr.tcp.flags });
                    r0 = 0; r1 = 0;
                }
                cms_row0.write(idx0, f0 ++ c0 ++ n0 ++ r0);
                cms_row1.write(idx1, f1 ++ c1 ++ n1 ++ r1);
            }
          } else {
            // [13-BIT] Step 6: non-connection packets (UDP / ICMPv6 echo request / fragment)
            // count in the SAME cells' nonconn field. kind only labels the digest for the log.
            bit<8> kind = 0;
            if (hdr.frag.isValid())       { kind = 1; }        // ACK/UDP/ICMP fragmentation
            else if (hdr.udp.isValid())   { kind = 2; }        // UDP flood
            else if (hdr.icmp6.isValid() && hdr.icmp6.type == ICMP6_ECHO_REQ) { kind = 3; }
            if (kind != 0) {
                cms_row0.read(cell0, idx0); f0 = cell0[15:15]; c0 = cell0[14:9]; n0 = cell0[8:3]; r0 = cell0[2:0];
                cms_row1.read(cell1, idx1); f1 = cell1[15:15]; c1 = cell1[14:9]; n1 = cell1[8:3]; r1 = cell1[2:0];
                bmbit = 4w0b0010;                                    // [BITMAP] nonconn
                if (n0 == 0 || n1 == 0) {                       // first packet of a window
                    digest<volume_digest_t>(1, { hdr.ipv6.srcAddr, hdr.ipv6.dstAddr, kind,
                        32w1, standard_metadata.ingress_global_timestamp });
                }
                if (n0 < 63) { n0 = n0 + 1; }
                if (n1 < 63) { n1 = n1 + 1; }
                bit<6> nmin;
                if (n0 < n1) { nmin = n0; } else { nmin = n1; }
                if (nmin >= NC_THRESHOLD) {                     // window full -> rate sample
                    digest<volume_digest_t>(1, { hdr.ipv6.srcAddr, hdr.ipv6.dstAddr, kind,
                        (bit<32>)nmin, standard_metadata.ingress_global_timestamp });
                    n0 = 0; n1 = 0;
                }
                cms_row0.write(idx0, f0 ++ c0 ++ n0 ++ r0);           // flag + syn untouched
                cms_row1.write(idx1, f1 ++ c1 ++ n1 ++ r1);
            }
          }
            // [BITMAP] ONE place: set this packet's class bit in the server's spoof row.
            // Row = protected-server number, column = idx0 (reused, no new hash).
            if (bmbit != 0) {
                bit<32> bmi = (((bit<32>)meta.sidx) << 11) + idx0;   // 2048 = 2^11 cells per row
                bit<4>  bmv;
                spoof_bm.read(bmv, bmi);
                spoof_bm.write(bmi, bmv | bmbit);
            }

        // [UDPREPLY] Step 7: a UDP / ICMPv6-echo REPLY from a protected server to a client,
        // arriving up from the server's edge. Counted in the nonconn field of the client's OWN
        // cell (key = client, server, 0, 0 - src/dst swapped), on the server's pod switch,
        // which never counts that client's requests (they arrive there from a core).
        } else if (hdr.ipv6.isValid() && standard_metadata.ingress_port <= 2
                   && (hdr.udp.isValid()
                       || (hdr.icmp6.isValid() && hdr.icmp6.type == ICMP6_ECHO_REP))
                   && server_src.apply().hit) {
            bit<32> q0i; bit<32> q1i;
            hash(q0i, HashAlgorithm.crc16, (bit<32>)0,
                 { hdr.ipv6.dstAddr, hdr.ipv6.srcAddr, 16w0, 8w0 }, CMS_COLUMNS);
            hash(q1i, HashAlgorithm.crc32, (bit<32>)0,
                 { hdr.ipv6.dstAddr, hdr.ipv6.srcAddr, 16w0, 8w0 }, CMS_COLUMNS);
            bit<16> q0; bit<16> q1;
            cms_row0.read(q0, q0i); cms_row1.read(q1, q1i);
            bit<6> m0 = q0[8:3]; bit<6> m1 = q1[8:3];      // nonconn field = replies here
            if (m0 < 63) { m0 = m0 + 1; }
            if (m1 < 63) { m1 = m1 + 1; }
            bit<6> mmin;
            if (m0 < m1) { mmin = m0; } else { mmin = m1; }
            if (mmin >= NC_THRESHOLD) {
                digest<reply_digest_t>(1, { hdr.ipv6.dstAddr, hdr.ipv6.srcAddr, (bit<32>)mmin,
                                            standard_metadata.ingress_global_timestamp });
                m0 = 0; m1 = 0;
            }
            cms_row0.write(q0i, q0[15:9] ++ m0 ++ q0[2:0]);  // flag + syn and finrst untouched
            cms_row1.write(q1i, q1[15:9] ++ m1 ++ q1[2:0]);
        }

        // Step 8: forward all non-dropped packets via L2 table
        l2_forward.apply();
    }
}

// ================================================================
// EGRESS
// ================================================================

control MyEgress(inout headers_t hdr,
                 inout metadata_t meta,
                 inout standard_metadata_t standard_metadata) {
    apply { }
}

// ================================================================
// COMPUTE CHECKSUM
// ================================================================

control MyComputeChecksum(inout headers_t hdr, inout metadata_t meta) {
    apply { }
}

// ================================================================
// DEPARSER
// ================================================================

control MyDeparser(packet_out packet, in headers_t hdr) {
    apply {
        packet.emit(hdr.ethernet);
        packet.emit(hdr.ipv6);
        packet.emit(hdr.frag);                  // [EXTRA-L3] emitted only if valid
        packet.emit(hdr.tcp);
        packet.emit(hdr.udp);                   // [EXTRA-L3]
        packet.emit(hdr.icmp6);                 // [EXTRA-L3]
    }
}

// ================================================================
// SWITCH INSTANTIATION
// ================================================================

V1Switch(
    MyParser(),
    MyVerifyChecksum(),
    MyIngress(),
    MyEgress(),
    MyComputeChecksum(),
    MyDeparser()
) main;
