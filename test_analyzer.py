import ipaddress
import os
import struct
import tempfile
import time
import unittest

from api import FilterError, OtherFrame, Packet, PacketFilter, Session, decode, hexdump
from parser import (TCPHeader, UDPHeader, describeFrame, internetChecksum, parseIPv4, parseTCP, parseTransport,
                    parseUDP, stripLinkHeader)

# ══════════════════════════════════════════════════════════════════════════════════════════════
# test_analyzer.py — automated tests for the parser, the filters and the capture session.
#
# Run with:  python3 test_analyzer.py        (or: python3 -m unittest -v)
# Every test builds its packet bytes by hand with struct, so the expected values are known in advance —
# nothing here needs a network, a capture file or special permissions.
#
# The idea: instead of trusting the parser on whatever traffic happens to be on the network, we ASSEMBLE packets
# ourselves from known values (e.g. "source port 49152, flags PSH+ACK") and check that parsing them gives those
# same values back. Edge cases (options, truncation, padding, fragments, garbage) are tested the same way.
# ══════════════════════════════════════════════════════════════════════════════════════════════


# ── helpers that build packets byte by byte ───
# These do the OPPOSITE of parser.py: they take field values and produce the raw bytes. Because they are written
# independently of the parser, a bug would have to appear identically in both for a test to wrongly pass.

def addr(text):
    # "10.0.0.1" -> the 4 raw bytes b"\x0a\x00\x00\x01"
    return ipaddress.IPv4Address(text).packed


def withChecksum(data, offset):
    # write the correct Internet checksum into the 2 bytes at `offset` (they must be zero in `data`)
    # To CREATE a checksum: sum the data (checksum field = 0), then flip all the bits (0xFFFF - sum).
    c = 0xFFFF - internetChecksum(data)
    return data[:offset] + struct.pack("!H", c) + data[offset + 2:]


def ipv4(proto, l4, src="10.0.0.1", dst="10.0.0.2", ttl=64, ihl=5, options=b"", total=None, flags_frag=0x4000):
    # build an IPv4 packet: a header (with a valid checksum) followed by `l4`, the TCP/UDP bytes.
    # ihl = header length in 4-byte words (5 = 20 bytes); total=None means "compute the real total length".
    total = 4 * ihl + len(l4) if total is None else total
    # the same layout string as parser.parseIPv4, run in the other direction: (4 << 4) | ihl packs version and
    # header length into the first byte; the checksum field starts as 0 and is filled in afterwards
    header = struct.pack("!BBHHHBBH4s4s", (4 << 4) | ihl, 0, total, 0x1234, flags_frag, ttl, proto, 0, addr(src), addr(dst)) + options
    return withChecksum(header, 10) + l4          # the IP checksum lives at byte 10 of the header


def pseudo(src, dst, proto, length):
    # the TCP/UDP "pseudo-header": source IP, destination IP, a zero byte, the protocol number, the segment length
    return addr(src) + addr(dst) + struct.pack("!BBH", 0, proto, length)


def tcp(payload=b"", sport=49152, dport=8080, seq=105482, ack=208713, flags=0x18, window=65535,
        options=b"", src="10.0.0.1", dst="10.0.0.2"):
    # build a TCP segment: 20-byte header (+ options) + payload, with a valid checksum.
    # flags=0x18 is PSH+ACK (0x08 + 0x10), the same values as the assignment's sample output.
    offset_words = 5 + len(options) // 4          # header length in 4-byte words: 5 fixed + options
    seg = struct.pack("!HHLLBBHHH", sport, dport, seq, ack, offset_words << 4, flags, window, 0, 0) + options + payload
    # the checksum covers pseudo-header + segment; we compute over both, write it in, then drop the 12 pseudo bytes
    return withChecksum(pseudo(src, dst, 6, len(seg)) + seg, 12 + 16)[12:]     # checksum sits at byte 16 of the segment


def udp(payload=b"", sport=5353, dport=53, src="10.0.0.1", dst="10.0.0.2", length=None, checksum=True):
    # build a UDP datagram: 8-byte header + payload. length=None -> correct length; pass a wrong one to test bad input.
    # checksum=False leaves the checksum field 0 ("sender did not compute one", legal for UDP over IPv4).
    length = 8 + len(payload) if length is None else length
    seg = struct.pack("!HHHH", sport, dport, length, 0) + payload
    return withChecksum(pseudo(src, dst, 17, len(seg)) + seg, 12 + 6)[12:] if checksum else seg


def ethernet(l3, ethertype=0x0800, pad_to=0):
    # wrap an IP packet in an Ethernet frame: destination MAC + source MAC + EtherType, then the packet.
    # pad_to > 0 appends zero bytes up to that frame size, like real Ethernet padding of very short frames.
    frame = b"\xaa\xbb\xcc\xdd\xee\xff" + b"\x11\x22\x33\x44\x55\x66" + struct.pack("!H", ethertype) + l3
    return frame + b"\x00" * max(0, pad_to - len(frame))


def writePcap(path, frames, linktype=1):
    # a classic .pcap file: 24-byte global header, then (16-byte record header + bytes) per frame
    # Writing our own capture file lets us test the whole path through libpcap with known contents.
    with open(path, "wb") as f:
        # global header: magic number, version 2.4, timezone 0, accuracy 0, max packet size, link type (1 = Ethernet)
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype))
        for i, frame in enumerate(frames):
            # per-packet header: seconds, microseconds (250 ms), saved length, original length — then the bytes
            f.write(struct.pack("<IIII", 1_700_000_000 + i, 250_000, len(frame), len(frame)) + frame)


# ── IPv4 ──────────────────────────────────────

class IPv4Tests(unittest.TestCase):
    def test_all_fields(self):
        # build a packet from known values and check every IPv4 field comes back out unchanged
        h = parseIPv4(ipv4(6, tcp(b"hi"), src="192.168.1.10", dst="192.168.1.20", ttl=64))
        self.assertEqual((h.version, h.header_length, h.ttl, h.protocol, h.protocol_name), (4, 20, 64, 6, "TCP"))
        self.assertEqual((h.src, h.dst), ("192.168.1.10", "192.168.1.20"))
        self.assertEqual(h.total_length, 20 + 20 + 2)       # IP header + TCP header + 2 payload bytes
        self.assertEqual(h.identification, 0x1234)
        self.assertTrue(h.flag_df)                           # our builder sets Don't Fragment by default
        self.assertFalse(h.flag_mf)
        self.assertTrue(h.checksum_ok)

    def test_first_byte_packs_version_and_header_length(self):
        # 0x45 = 0100 0101  ->  version 4, header length 5 words = 20 bytes
        # this is the exact shift-and-mask trick parser.py uses, shown on a real built packet
        data = ipv4(17, udp())
        self.assertEqual(data[0], 0x45)
        self.assertEqual((data[0] >> 4, (data[0] & 0x0F) * 4), (4, 20))

    def test_options_make_header_longer(self):
        # IHL 6 means a 24-byte header: 4 option bytes sit between the fixed header and the TCP header
        h = parseIPv4(ipv4(6, tcp(b"x"), ihl=6, options=b"\x01\x01\x01\x00"))
        self.assertEqual(h.header_length, 24)
        self.assertEqual(h.options, b"\x01\x01\x01\x00")
        self.assertEqual(parseTCP(h).payload, b"x")          # the TCP header starts AFTER the options

    def test_corrupted_header_fails_checksum(self):
        # flipping one header byte without fixing the checksum must be detected
        data = bytearray(ipv4(6, tcp()))
        data[8] = 63                                          # change the TTL, leave the checksum alone
        self.assertFalse(parseIPv4(bytes(data)).checksum_ok)

    def test_known_textbook_checksum(self):
        # a header from a well-known worked example in networking textbooks: it must sum to 0xFFFF
        header = bytes.fromhex("450000730000400040 11b861c0a80001c0a800c7".replace(" ", ""))
        self.assertEqual(internetChecksum(header), 0xFFFF)

    def test_flags_and_fragment_offset(self):
        # the 16 bits after "identification" hold 3 flag bits + a 13-bit offset; check both are separated correctly
        h = parseIPv4(ipv4(17, b"\x00" * 8, flags_frag=0x2000 | 185))   # MF set, offset 185 units
        self.assertTrue(h.flag_mf)
        self.assertFalse(h.flag_df)
        self.assertEqual(h.fragment_offset, 185)

    def test_link_padding_is_not_payload(self):
        # Ethernet pads short frames to 60 bytes; total_length tells us where the IP packet really ends
        frame = ethernet(ipv4(17, udp(b"")), pad_to=60)
        self.assertEqual(len(frame), 60)
        t = parseTransport(parseIPv4(stripLinkHeader(1, frame)))
        self.assertEqual((t.payload_length, t.payload), (0, b""))     # the zero padding bytes must NOT show up as data

    def test_total_length_zero_falls_back_to_captured_size(self):
        # segmentation offload: the OS writes 0 as the length and lets the network card fix it later
        t = parseTransport(parseIPv4(ipv4(6, tcp(b"abc"), total=0)))
        self.assertEqual((t.src_port, t.payload_length, t.payload), (49152, 3, b"abc"))

    def test_rejects_garbage(self):
        # malformed input must give None, never an exception or a bogus header
        self.assertIsNone(parseIPv4(b""))
        self.assertIsNone(parseIPv4(b"\x45" * 10))                         # shorter than 20 bytes
        self.assertIsNone(parseIPv4(b"\x65" + b"\x00" * 30))               # version 6
        self.assertIsNone(parseIPv4(b"\x44" + b"\x00" * 30))               # header length 16 < 20
        self.assertIsNone(parseIPv4(b"\x4f" + b"\x00" * 25))               # header length 60 but only 26 bytes present


# ── TCP ───────────────────────────────────────

class TCPTests(unittest.TestCase):
    def test_all_fields(self):
        # the sample values from the assignment sheet: ports 49152 -> 8080, seq 105482, ack 208713, PSH+ACK
        ip = parseIPv4(ipv4(6, tcp(b"HELLO SERVER")))
        t = parseTCP(ip)
        self.assertEqual((t.src_port, t.dst_port, t.seq, t.ack), (49152, 8080, 105482, 208713))
        self.assertEqual((t.header_length, t.window, t.payload_length), (20, 65535, 12))
        self.assertEqual(t.flag_names, ["PSH", "ACK"])
        self.assertEqual(t.payload, b"HELLO SERVER")
        self.assertTrue(t.checksum_ok)

    def test_each_flag_bit(self):
        # each of the 8 flag bits, set alone, must map to exactly its own name
        for bit, name in [(0x01, "FIN"), (0x02, "SYN"), (0x04, "RST"), (0x08, "PSH"),
                          (0x10, "ACK"), (0x20, "URG"), (0x40, "ECE"), (0x80, "CWR")]:
            t = parseTCP(parseIPv4(ipv4(6, tcp(flags=bit))))
            self.assertEqual(t.flag_names, [name])
        # and combinations: 0x12 = SYN (0x02) + ACK (0x10), the second step of every TCP handshake
        self.assertEqual(parseTCP(parseIPv4(ipv4(6, tcp(flags=0x12)))).flag_names, ["SYN", "ACK"])

    def test_options_extend_header_length(self):
        # 8 option bytes -> header length 28 (a data offset of 7 words), and the payload still starts after them
        t = parseTCP(parseIPv4(ipv4(6, tcp(b"data", options=b"\x01\x01\x01\x01\x01\x01\x01\x00"))))   # 8 option bytes
        self.assertEqual((t.header_length, t.payload, t.payload_length), (28, b"data", 4))
        self.assertEqual(len(t.options), 8)

    def test_no_payload_is_empty_not_garbage(self):
        # the assignment: a packet without application data must show an empty payload, not interpreted garbage
        t = parseTCP(parseIPv4(ipv4(6, tcp(flags=0x10))))
        self.assertEqual((t.payload_length, t.payload), (0, b""))

    def test_truncated_capture_keeps_true_payload_length(self):
        # the capture cut the packet short: only 3 of 10 payload bytes were saved
        full = ipv4(6, tcp(b"0123456789"))
        t = parseTCP(parseIPv4(full[:-7]))
        self.assertEqual(t.payload_length, 10)          # what the headers say was sent
        self.assertEqual(t.payload, b"012")             # what we actually have
        self.assertIsNone(t.checksum_ok)                # cannot verify an incomplete segment

    def test_bad_inputs_return_none(self):
        self.assertIsNone(parseTCP(parseIPv4(ipv4(6, b"\x00" * 10))))      # shorter than a TCP header
        bad_offset = bytearray(tcp())
        bad_offset[12] = 0x40                                              # data offset 4 words = 16 < 20
        self.assertIsNone(parseTCP(parseIPv4(ipv4(6, bytes(bad_offset)))))

    def test_non_first_fragment_has_no_header(self):
        # a later IP fragment carries the middle of a TCP segment, so its first bytes are NOT a TCP header
        self.assertIsNone(parseTCP(parseIPv4(ipv4(6, b"\x00" * 40, flags_frag=185))))


# ── UDP ───────────────────────────────────────

class UDPTests(unittest.TestCase):
    def test_all_fields(self):
        u = parseUDP(parseIPv4(ipv4(17, udp(b"HELLO", sport=5353, dport=53))))
        self.assertEqual((u.src_port, u.dst_port, u.length, u.payload_length), (5353, 53, 13, 5))   # 13 = 8 header + 5 data
        self.assertEqual(u.payload, b"HELLO")
        self.assertTrue(u.checksum_ok)

    def test_empty_payload(self):
        # a datagram with no data: length is exactly the 8-byte header
        u = parseUDP(parseIPv4(ipv4(17, udp())))
        self.assertEqual((u.length, u.payload_length, u.payload), (8, 0, b""))

    def test_zero_checksum_means_not_used(self):
        # UDP over IPv4 may skip the checksum by sending 0; that is "not verified", not "wrong"
        u = parseUDP(parseIPv4(ipv4(17, udp(b"x", checksum=False))))
        self.assertEqual(u.checksum, 0)
        self.assertIsNone(u.checksum_ok)

    def test_length_field_smaller_than_header_is_rejected(self):
        # the UDP length includes the 8 header bytes, so a value below 8 is impossible
        self.assertIsNone(parseUDP(parseIPv4(ipv4(17, udp(b"abc", length=4)))))

    def test_length_field_smaller_than_data_trims_payload(self):
        u = parseUDP(parseIPv4(ipv4(17, udp(b"abcdef", length=10))))       # sender says 2 data bytes, 6 are present
        self.assertEqual(u.payload, b"ab")

    def test_tcp_udp_auto_identification(self):
        # the IP protocol field decides which parser runs: 6 -> TCP, 17 -> UDP, anything else -> not decoded
        self.assertIsInstance(parseTransport(parseIPv4(ipv4(6, tcp()))), TCPHeader)
        self.assertIsInstance(parseTransport(parseIPv4(ipv4(17, udp()))), UDPHeader)
        self.assertIsNone(parseTransport(parseIPv4(ipv4(1, b"\x08\x00\x00\x00\x00\x00\x00\x00"))))   # ICMP: not decoded


# ── LINK LAYER ────────────────────────────────

class LinkLayerTests(unittest.TestCase):
    def setUp(self):
        self.ip = ipv4(17, udp(b"x"))              # a sample IP packet to wrap in different link-layer headers

    def test_ethernet(self):
        self.assertEqual(stripLinkHeader(1, ethernet(self.ip)), self.ip)

    def test_ethernet_non_ipv4_is_skipped(self):
        self.assertIsNone(stripLinkHeader(1, ethernet(b"\x00" * 28, ethertype=0x0806)))   # ARP
        self.assertIsNone(stripLinkHeader(1, ethernet(b"\x60" + b"\x00" * 39, ethertype=0x86DD)))   # IPv6

    def test_vlan_tag_is_skipped(self):
        # a VLAN-tagged frame has 4 extra bytes (0x8100 marker + tag) before the real EtherType
        frame = b"\xaa" * 6 + b"\xbb" * 6 + struct.pack("!HHH", 0x8100, 5, 0x0800) + self.ip
        self.assertEqual(stripLinkHeader(1, frame), self.ip)

    def test_loopback_has_four_byte_header(self):
        self.assertEqual(stripLinkHeader(0, struct.pack("<I", 2) + self.ip), self.ip)

    def test_raw_ip(self):
        self.assertEqual(stripLinkHeader(12, self.ip), self.ip)       # link type 12: no link header at all

    def test_loopback_ipv6_is_skipped(self):
        self.assertIsNone(stripLinkHeader(0, struct.pack("<I", 30) + b"\x60" + b"\x00" * 39))   # version nibble 6, not 4

    def test_short_or_unknown_input(self):
        self.assertIsNone(stripLinkHeader(1, b"\x00" * 5))            # too short to be an Ethernet header
        self.assertIsNone(stripLinkHeader(999, self.ip))              # a link type we do not know
        self.assertIsNone(stripLinkHeader(0, b""))                    # nothing at all

    # ── describeFrame: the label shown on a placeholder row for a frame we do not decode ──
    def test_describe_frame_names_common_protocols(self):
        self.assertEqual(describeFrame(1, ethernet(b"\x00" * 28, ethertype=0x0806)), "ARP")
        self.assertEqual(describeFrame(1, ethernet(b"\x60" + b"\x00" * 39, ethertype=0x86DD)), "IPv6")
        self.assertEqual(describeFrame(1, ethernet(b"\x00" * 20, ethertype=0x88CC)), "LLDP")
        self.assertEqual(describeFrame(1, ethernet(b"\x00" * 20, ethertype=0x1234)), "EtherType 0x1234")   # unknown type

    def test_describe_frame_sees_through_a_vlan_tag(self):
        frame = b"\xaa" * 6 + b"\xbb" * 6 + struct.pack("!HHH", 0x8100, 5, 0x0806) + b"\x00" * 28
        self.assertEqual(describeFrame(1, frame), "ARP")

    def test_describe_frame_on_loopback_and_raw(self):
        self.assertEqual(describeFrame(0, struct.pack("<I", 30) + b"\x60" + b"\x00" * 39), "IPv6")
        self.assertEqual(describeFrame(12, b"\x60" + b"\x00" * 39), "IPv6")
        self.assertEqual(describeFrame(0, struct.pack("<I", 2) + b"\x95" + b"\x00" * 30), "unknown (version 9)")

    def test_describe_frame_malformed_ipv4_and_short_input(self):
        self.assertEqual(describeFrame(1, ethernet(b"\x45" + b"\x00" * 5)), "IPv4 (malformed)")   # claims IPv4, too short to parse
        self.assertEqual(describeFrame(1, b"\x00" * 5), "truncated frame")
        self.assertEqual(describeFrame(0, b""), "empty frame")
        self.assertEqual(describeFrame(999, b"\x00" * 20), "link type 999")


# ── FILTERS ───────────────────────────────────

def packet(proto, l4, src="10.0.0.1", dst="10.0.0.2", number=1):
    # build a complete Packet object (as the Session would) from the pieces above, via the real decode()
    return decode(number, 0.0, ethernet(ipv4(proto, l4, src=src, dst=dst)), 100, 1)


class FilterTests(unittest.TestCase):
    def setUp(self):
        # three sample packets: an HTTPS-style TCP packet, a DNS-style UDP packet, and an ICMP ping (no ports)
        self.web = packet(6, tcp(sport=50000, dport=443, src="192.168.1.5", dst="8.8.8.8"), "192.168.1.5", "8.8.8.8")
        self.dns = packet(17, udp(sport=40000, dport=53, src="192.168.1.5", dst="1.1.1.1"), "192.168.1.5", "1.1.1.1")
        self.ping = packet(1, b"\x08\x00\x00\x00\x00\x00\x00\x00", "10.9.9.9", "192.168.1.5")

    def matches(self, text, p):
        # shortcut: parse a filter expression and test one packet against it
        return PacketFilter.parse(text).matches(p)

    def test_protocol(self):
        self.assertTrue(self.matches("tcp", self.web))
        self.assertFalse(self.matches("tcp", self.dns))
        self.assertTrue(self.matches("UDP", self.dns))              # case-insensitive
        self.assertFalse(self.matches("udp", self.ping))

    def test_ip_source_destination_and_either(self):
        self.assertTrue(self.matches("src 192.168.1.5", self.web))
        self.assertFalse(self.matches("dst 192.168.1.5", self.web))
        self.assertTrue(self.matches("ip 8.8.8.8", self.web))       # either side
        self.assertTrue(self.matches("src-ip 192.168.1.5 and dst-ip 8.8.8.8", self.web))

    def test_subnet(self):
        self.assertTrue(self.matches("ip 192.168.1.0/24", self.web))
        self.assertFalse(self.matches("ip 172.16.0.0/12", self.web))

    def test_ports_source_destination_and_either(self):
        self.assertTrue(self.matches("dport 443", self.web))
        self.assertFalse(self.matches("sport 443", self.web))
        self.assertTrue(self.matches("port 443", self.web))
        self.assertTrue(self.matches("src-port 40000 and dst-port 53", self.dns))

    def test_port_filter_excludes_packets_without_ports(self):
        self.assertFalse(self.matches("port 53", self.ping))        # ICMP has no ports, so it can never match one

    def test_combined(self):
        # every condition must hold at once (logical AND)
        self.assertTrue(self.matches("tcp and dst 8.8.8.8 and dport 443", self.web))
        self.assertFalse(self.matches("tcp and dport 53", self.web))

    def test_empty_filter_matches_everything(self):
        f = PacketFilter.parse("")
        self.assertTrue(f.isEmpty())
        self.assertTrue(all(f.matches(p) for p in (self.web, self.dns, self.ping)))

    def test_placeholder_frames_match_only_the_empty_filter(self):
        # an ARP/IPv6 placeholder has no addresses or ports: "show everything" includes it, any real condition excludes it
        arp = decode(7, 0.0, ethernet(b"\x00" * 28, ethertype=0x0806), 42, 1)
        self.assertIsInstance(arp, OtherFrame)
        self.assertTrue(PacketFilter.parse("").matches(arp))
        for text in ("tcp", "udp", "ip 10.0.0.1", "src 10.0.0.1", "dst 10.0.0.2", "port 53", "sport 1", "dport 1"):
            self.assertFalse(self.matches(text, arp), text)

    def test_bad_filters_raise_clean_errors(self):
        # each mistake must produce a FilterError (a readable message), never a crash or a silent wrong answer
        for text in ("port 70000", "port abc", "port ٣", "ip 999.1.1.1", "ip 10.0.0.0/33", "tcp and udp",
                     "port", "port 1 and port 2", "foo"):
            with self.assertRaises(FilterError, msg=text):
                PacketFilter.parse(text)

    def test_the_word_and_is_just_a_separator(self):
        # "and" is ignored, so a dangling one is harmless and means the same as leaving it out
        self.assertEqual(PacketFilter.parse("tcp and"), PacketFilter.parse("tcp"))
        self.assertEqual(PacketFilter.parse("tcp port 443"), PacketFilter.parse("tcp and port 443"))


# ── DISPLAY HELPERS ───────────────────────────

class DisplayTests(unittest.TestCase):
    def test_hexdump_has_offset_hex_and_text(self):
        # 18 bytes -> two lines: a full 16-byte line at offset 0000 and a 2-byte line at offset 0010 (hex 10 = 16)
        lines = hexdump(b"HELLO SERVER 12345")
        self.assertEqual(len(lines), 2)
        self.assertTrue(lines[0].startswith("0000  48 45 4C 4C 4F 20 53 45 52 56 45 52 20 31 32 33"))
        self.assertTrue(lines[0].endswith("HELLO SERVER 123"))
        self.assertTrue(lines[1].startswith("0010  34 35"))

    def test_hexdump_replaces_unprintable_and_truncates(self):
        self.assertTrue(hexdump(b"\x00\x01A")[0].endswith("..A"))          # control bytes show as dots
        self.assertIn("more bytes", hexdump(bytes(100), limit=16)[-1])     # a cut dump says how much was left out
        self.assertEqual(hexdump(b""), [])                                  # empty data -> no lines at all

    def test_detail_for_packet_without_payload_says_zero(self):
        d = packet(6, tcp(flags=0x10)).detail()
        self.assertEqual(d["payload"]["length"], 0)
        self.assertEqual(d["payload"]["hex_lines"], [])
        self.assertIn(("Payload Length", "0 bytes"), d["transport"]["fields"])

    def test_detail_and_summary_are_json_ready(self):
        # the GUI sends these over HTTP as JSON, so they must contain only plain str / int / list / dict values
        import json
        p = packet(17, udp(b"hi"))
        json.dumps(p.to_dict())                                             # raises if anything is not serializable
        s = p.summary()
        self.assertEqual((s["protocol"], s["src_port"], s["dst_port"]), ("UDP", 5353, 53))
        self.assertTrue(s["analyzed"])                                      # a fully decoded IPv4 packet

    def test_placeholder_summary_and_detail(self):
        # an OtherFrame has the same summary keys as a Packet (so front ends treat both alike) but no addresses/ports
        import json
        f = decode(5, 1_700_000_000.5, ethernet(b"\x00" * 28, ethertype=0x0806), 42, 1)
        self.assertIsInstance(f, OtherFrame)
        s = f.summary()
        self.assertEqual((s["number"], s["protocol"], s["src"], s["dst"], s["src_port"], s["dst_port"], s["length"]),
                         (5, "ARP", None, None, None, None, 42))
        self.assertFalse(s["analyzed"])
        d = f.detail()
        self.assertIsNone(d["ip"])
        self.assertIsNone(d["transport"])
        self.assertIn("not analyzed", d["note"])
        self.assertEqual(d["payload_label"], "Frame bytes")                 # the whole raw frame is shown
        self.assertEqual(d["payload"]["length"], 14 + 28)                   # 14-byte Ethernet header + 28 bytes of ARP
        json.dumps(f.to_dict())                                             # still JSON-ready

    def test_decoded_packet_detail_has_note_none_and_payload_label(self):
        d = packet(6, tcp(b"x")).detail()
        self.assertIsNone(d["note"])
        self.assertEqual(d["payload_label"], "Payload")


# ── END TO END: write a .pcap file, read it back through libpcap ──

class SessionTests(unittest.TestCase):
    def setUp(self):
        # write a small capture file with five frames, two of which are not IPv4, to a temporary path
        handle, self.path = tempfile.mkstemp(suffix=".pcap")
        os.close(handle)
        arp = ethernet(b"\x00" * 28, ethertype=0x0806)
        ipv6 = ethernet(b"\x60" + b"\x00" * 39, ethertype=0x86DD)
        frames = [
            ethernet(ipv4(6, tcp(b"one"))),                      # frame 1: IPv4 TCP
            arp,                                                 # frame 2: not IPv4
            ethernet(ipv4(17, udp(b"two"))),                     # frame 3: IPv4 UDP
            ipv6,                                                # frame 4: not IPv4
            ethernet(ipv4(6, tcp(b"", dport=22, flags=0x02))),   # frame 5: IPv4 TCP SYN, no payload
        ]
        writePcap(self.path, frames)

    def tearDown(self):
        os.remove(self.path)                                     # always clean up the temporary file

    def load(self, **kw):
        # open the file as a Session, start the background thread, and wait until it has read everything
        s = Session.offline(self.path, **kw).start()
        deadline = time.time() + 5
        while s.running and time.time() < deadline:
            time.sleep(0.01)
        return s

    def test_every_frame_gets_a_row_so_numbers_never_skip(self):
        s = self.load()
        self.assertEqual(s.total_frames, 5)
        self.assertEqual(s.count, 3)                                       # three of the five frames are IPv4
        self.assertEqual([p.number for p in s.packets()], [1, 2, 3, 4, 5])      # no gaps: ARP and IPv6 are placeholders
        self.assertIsInstance(s.get(1), Packet)
        self.assertIsInstance(s.get(2), OtherFrame)
        self.assertEqual(s.get(2).protocol, "ARP")
        self.assertEqual(s.get(4).protocol, "IPv6")
        self.assertIsNone(s.get(99))
        self.assertEqual(s.get(3).transport.payload, b"two")

    def test_ipv4_only_mode_drops_the_placeholders(self):
        s = self.load(include_other=False)
        self.assertEqual([p.number for p in s.packets()], [1, 3, 5])      # numbers still skip, as in Wireshark
        self.assertEqual((s.total_frames, s.count), (5, 3))
        self.assertIsNone(s.get(2))

    def test_stats_count_placeholders_under_their_label(self):
        self.assertEqual(self.load().stats(), {"TCP": 2, "UDP": 1, "ARP": 1, "IPv6": 1})

    def test_filter_does_not_change_numbers(self):
        # a filter hides packets but never renumbers them, so "show 5" always means the same packet
        s = self.load()
        self.assertEqual([p.number for p in s.packets(PacketFilter.parse("tcp"))], [1, 5])
        self.assertEqual([p.number for p in s.packets(PacketFilter.parse("udp"))], [3])

    def test_timestamps_and_lengths(self):
        # the pcap file stored time 1,700,000,000 s + 250,000 us; the first packet must come back with that timestamp
        p = self.load().get(1)
        self.assertAlmostEqual(p.timestamp, 1_700_000_000.25, places=3)
        self.assertEqual(p.wire_length, len(ethernet(ipv4(6, tcp(b"one")))))

    def test_limit_counts_matching_packets(self):
        # like tcpdump -c: the limit counts packets that MATCH the filter, so reading stops at the first UDP packet
        s = self.load(limit=1, match=PacketFilter.parse("udp"))
        self.assertEqual(s.get(3).protocol, "UDP")                        # stopped right after the first UDP packet
        self.assertEqual(s.total_frames, 3)

    def test_poll_returns_only_new_packets(self):
        s = self.load()
        new, cursor = s.poll(cursor=0)
        self.assertEqual(len(new), 5)                                     # all five frames, placeholders included
        new, cursor = s.poll(cursor=cursor)                               # asking again from the new cursor: nothing new
        self.assertEqual(new, [])

    def test_unreadable_file_raises(self):
        with self.assertRaises(RuntimeError):
            Session.offline("/nonexistent/file.pcap")


if __name__ == "__main__":
    unittest.main(verbosity=2)
