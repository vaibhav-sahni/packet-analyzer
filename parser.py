import ipaddress
import struct
from dataclasses import dataclass

# ══════════════════════════════════════════════════════════════════════════════════════════════
# parser.py — THE CORE OF THE ASSIGNMENT: turning raw bytes into packet fields, by hand.
#
# A captured packet is nothing but a sequence of bytes, e.g.  45 00 00 34 00 00 40 00 40 06 ...
# Every header is a *fixed layout*: "byte 8 is the TTL, bytes 12-15 are the source address", and so on.
# Parsing means reading those bytes at the right offsets and converting them to numbers and text.
#
# Only two library modules are used here, and neither decodes protocols for us:
#   struct      reads numbers out of a bytes object  (e.g. "give me bytes 2-3 as a 16-bit number")
#   ipaddress   prints 4 raw bytes as "192.168.1.10" (pure formatting)
# Everything else — which byte means what, header lengths, flags, checksums — is written below.
#
# Layers, from the outside in (each one contains the next):
#   [ link header ][ IPv4 header ][ TCP or UDP header ][ payload (the application's data) ]
# ══════════════════════════════════════════════════════════════════════════════════════════════

# maps the IPv4 "protocol" field (one byte) to a readable name. 6 and 17 are the ones the assignment needs;
# ICMP (1) is included only so a ping shows as "ICMP" in the list instead of "other(1)".
PROTOCOL_NAMES = {1: "ICMP", 6: "TCP", 17: "UDP"}


# ── LINK LAYER: find where the IP header starts ──

def stripLinkHeader(linktype, data):
    # libpcap gives us the WHOLE frame exactly as it crossed the interface. In front of the IP header sits a
    # link-layer header whose size depends on the kind of interface (the "linktype" libpcap reports).
    # We don't analyse it; we only need to know how many bytes to skip so we land on the first IP byte.
    #
    # Returns the bytes starting at the IP header, or None if this frame does not carry IPv4
    # (it might be ARP, IPv6, a VLAN control frame, ...). Returning None means "not for us, skip it".
    if linktype in (0, 108):             # loopback (lo0): a 4-byte header holding the address family
        # (0 = BSD/macOS style loopback, 108 = OpenBSD style; both are just 4 bytes we don't need)
        ip = data[4:]
    elif linktype == 1:                  # Ethernet: 6 bytes dst MAC + 6 bytes src MAC + 2 bytes EtherType
        if len(data) < 14:               # too short to even hold an Ethernet header: malformed, skip it
            return None
        # "!H" = one big-endian (network order) 16-bit number. The EtherType sits at bytes 12-13 and says
        # what the Ethernet payload is. struct.unpack always returns a tuple, hence the (ethertype,) unpacking.
        (ethertype,) = struct.unpack("!H", data[12:14])
        offset = 14                      # normal Ethernet header is 14 bytes long
        if ethertype == 0x8100:          # a VLAN tag adds 4 bytes; the real EtherType follows it
            if len(data) < 18:
                return None
            (ethertype,) = struct.unpack("!H", data[16:18])   # the real EtherType is 4 bytes further on
            offset = 18                  # so the IP header is 4 bytes later too
        if ethertype != 0x0800:          # 0x0800 means IPv4 (0x0806 = ARP, 0x86DD = IPv6)
            return None
        ip = data[offset:]
    elif linktype == 113:                # Linux "any" device: 16-byte header, protocol type in the last 2 bytes
        if len(data) < 16 or struct.unpack("!H", data[14:16])[0] != 0x0800:
            return None
        ip = data[16:]
    elif linktype in (12, 101, 228):     # raw: no link header at all
        ip = data
    else:
        return None                      # a link type we don't know how to skip: safest to ignore the frame

    # last sanity check, independent of link type: the first IP byte holds the version in its high nibble
    # (half a byte). We only handle version 4, so anything else (e.g. an IPv6 packet on loopback) is skipped.
    if not ip or (ip[0] >> 4) != 4:      # the high nibble of the first IP byte is the version; we only handle 4
        return None
    return ip


# names for the EtherType values we are most likely to meet but do not decode. The EtherType is the 2-byte field
# in an Ethernet header that says what the frame carries (0x0800 = IPv4, which we DO decode).
ETHERTYPE_NAMES = {0x0806: "ARP", 0x8035: "RARP", 0x86DD: "IPv6", 0x88CC: "LLDP", 0x8847: "MPLS",
                   0x888E: "EAPOL", 0x88E5: "MACsec", 0x8863: "PPPoE", 0x8864: "PPPoE"}


def describeFrame(linktype, data):
    # a short label for a frame that stripLinkHeader rejected, so the packet list can still show a row for it
    # instead of silently skipping it: "ARP", "IPv6", "LLDP", "IPv4 (malformed)", ...
    # We only look far enough to name it; we never try to decode it (the assignment covers IPv4, TCP and UDP).
    if linktype in (0, 108, 12, 101, 228):   # loopback and raw link types: no EtherType, so look at the IP version nibble
        l3 = data[4:] if linktype in (0, 108) else data      # loopback has a 4-byte header to skip first
        if not l3:
            return "empty frame"
        version = l3[0] >> 4                 # the high 4 bits of the first byte say which IP version follows
        return "IPv6" if version == 6 else "IPv4 (malformed)" if version == 4 else f"unknown (version {version})"

    if linktype == 1:                        # Ethernet: the EtherType is in bytes 12-13
        if len(data) < 14:
            return "truncated frame"
        (ethertype,) = struct.unpack("!H", data[12:14])
        if ethertype == 0x8100 and len(data) >= 18:          # VLAN-tagged: the real EtherType follows the 4-byte tag
            (ethertype,) = struct.unpack("!H", data[16:18])
    elif linktype == 113:                    # Linux "any" device: the protocol type is in the last 2 bytes of its header
        if len(data) < 16:
            return "truncated frame"
        (ethertype,) = struct.unpack("!H", data[14:16])
    else:
        return f"link type {linktype}"       # a link type we know nothing about

    if ethertype == 0x0800:                  # claims to be IPv4 but parseIPv4 refused it: damaged or cut short
        return "IPv4 (malformed)"
    return ETHERTYPE_NAMES.get(ethertype, f"EtherType 0x{ethertype:04X}")


# ── IPv4 ──────────────────────────────────────

# a dataclass is just a tidy container: it generates __init__ for us so we can write IPv4Header(version=4, ...)
# and later read h.ttl, h.src, etc. It holds the *decoded* header; the raw bytes are parsed in parseIPv4 below.
@dataclass
class IPv4Header:
    version: int
    header_length: int       # in BYTES (the wire stores it as a count of 4-byte words)
    tos: int                 # "type of service" (priority / congestion bits), rarely interesting
    total_length: int        # length of the whole IP packet: this header + everything after it
    identification: int      # a counter that lets a receiver reassemble fragments of one packet
    flag_df: bool            # "Don't Fragment"
    flag_mf: bool            # "More Fragments follow"
    fragment_offset: int     # in 8-byte units
    ttl: int                 # "time to live": decremented by each router, packet dropped at 0
    protocol: int            # what is inside: 6 = TCP, 17 = UDP, ...
    protocol_name: str
    checksum: int            # the value stored in the packet, as sent
    checksum_ok: bool        # whether we recomputed it and it matched
    src: str
    dst: str
    options: bytes           # extra header bytes, only present when header_length > 20
    payload: bytes           # everything after the IP header (the TCP/UDP header + data)


def internetChecksum(data):
    # The "Internet checksum" is used by IP, TCP and UDP. Method: treat the data as a list of 16-bit numbers,
    # add them all up, fold any overflow past 16 bits back into the low 16 bits, then (for *creating* a checksum)
    # flip all the bits. We don't flip here: instead we use the neat property that if the data *includes* its own
    # checksum field and nothing was corrupted, the folded sum comes out as exactly 0xFFFF.
    if len(data) % 2:
        data += b"\x00"                                  # pad odd length with a zero byte
    # "!{n}H" = n big-endian 16-bit numbers. len(data)//2 is how many 16-bit words there are.
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:                                   # fold carries: keep adding the top bits to the bottom
        # (total & 0xFFFF) is the low 16 bits; (total >> 16) is whatever overflowed above them
        total = (total & 0xFFFF) + (total >> 16)
    return total


def parseIPv4(data):
    # data starts at the first byte of the IP header. Returns an IPv4Header, or None if it is malformed.
    if len(data) < 20:                                   # the fixed part alone is 20 bytes
        return None

    # "!BBHHHBBH4s4s" = network byte order, then 20 bytes laid out as:
    #   B version+IHL | B tos | H total length | H id | H flags+fragment offset
    #   B ttl | B protocol | H checksum | 4s source IP | 4s destination IP
    # Format letters: B = 1 byte, H = 2 bytes, 4s = 4 raw bytes. The "!" means big-endian ("network byte
    # order"): the most significant byte comes first on the wire. 1+1+2+2+2+1+1+2+4+4 = 20 bytes.
    (ver_ihl, tos, total_length, identification, flags_frag,
     ttl, protocol, checksum, src, dst) = struct.unpack("!BBHHHBBH4s4s", data[:20])

    # The very first byte packs TWO 4-bit fields side by side, e.g. 0x45 = 0100 0101:
    #     high nibble 0100 = 4 (version)      low nibble 0101 = 5 (header length in 4-byte words)
    # We separate them with bit operations.
    version = ver_ihl >> 4               # high 4 bits: shift right 4 to drop the low nibble
    ihl = ver_ihl & 0x0F                 # low 4 bits: mask with 00001111 to drop the high nibble
    header_length = ihl * 4              # IHL counts 4-byte words, so 5 -> 20 bytes
    # reject anything that is not a plausible IPv4 header: wrong version, a header shorter than the
    # 20-byte minimum, or one that claims to be longer than the bytes we actually have (truncated capture)
    if version != 4 or header_length < 20 or len(data) < header_length:
        return None

    if total_length == 0:                # TCP segmentation offload: the OS hands the network card one huge packet
        total_length = len(data)         # with length 0 to be split later. Wireshark falls back to the captured size too.

    # The 16 bits after "identification" are: 3 flag bits then a 13-bit fragment offset.
    #     bit 15 (0x8000) reserved | bit 14 (0x4000) Don't Fragment | bit 13 (0x2000) More Fragments
    # AND-ing with a mask keeps only the bit(s) we ask about; a non-zero result means that bit is set.
    flag_df = bool(flags_frag & 0x4000)  # flags are the top 3 bits of this 16-bit field: 0b_R_D_M_
    flag_mf = bool(flags_frag & 0x2000)
    fragment_offset = flags_frag & 0x1FFF  # the low 13 bits

    # total_length says where the IP packet ends; anything after it is link-layer padding, not data
    # (Ethernet pads very short frames up to 60 bytes, so the bytes after total_length must be ignored.)
    return IPv4Header(
        version=version,
        header_length=header_length,
        tos=tos,
        total_length=total_length,
        identification=identification,
        flag_df=flag_df,
        flag_mf=flag_mf,
        fragment_offset=fragment_offset,
        ttl=ttl,
        protocol=protocol,
        protocol_name=PROTOCOL_NAMES.get(protocol, f"other({protocol})"),
        checksum=checksum,
        # recompute over the header bytes only (including the stored checksum): a valid header sums to 0xFFFF
        checksum_ok=internetChecksum(data[:header_length]) == 0xFFFF,
        # str(IPv4Address(4 bytes)) turns b"\xc0\xa8\x01\x0a" into "192.168.1.10"
        src=str(ipaddress.IPv4Address(src)),
        dst=str(ipaddress.IPv4Address(dst)),
        options=data[20:header_length],           # empty when header_length is 20
        payload=data[header_length:total_length],  # what follows the header, up to where the packet ends
    )


# ── TCP / UDP ─────────────────────────────────

# the 8 TCP flags are one bit each in a single byte; listed from the lowest bit to the highest
# (each pair is (bit mask, name); flag_byte & mask is non-zero exactly when that flag is set)
TCP_FLAGS = [(0x01, "FIN"), (0x02, "SYN"), (0x04, "RST"), (0x08, "PSH"),
             (0x10, "ACK"), (0x20, "URG"), (0x40, "ECE"), (0x80, "CWR")]


@dataclass
class TCPHeader:
    src_port: int
    dst_port: int
    seq: int                 # sequence number: position in the byte stream of this segment's first data byte
    ack: int                 # acknowledgment: the next sequence number the sender expects to receive
    header_length: int       # in BYTES (the wire stores a count of 4-byte words, like the IP header)
    flags: int               # the raw flag byte
    flag_names: list         # e.g. ["PSH", "ACK"]
    window: int              # how many more bytes the sender is willing to receive (flow control)
    checksum: int
    checksum_ok: object      # True / False, or None if it cannot be checked (truncated or fragmented packet)
    urgent_pointer: int
    options: bytes           # extra header bytes (timestamps, window scaling, ...), when header_length > 20
    payload: bytes
    payload_length: int


@dataclass
class UDPHeader:
    src_port: int
    dst_port: int
    length: int              # header + data, as written by the sender
    checksum: int
    checksum_ok: object      # None if the sender skipped the checksum (allowed in IPv4: it sends 0)
    payload: bytes
    payload_length: int


def transportChecksumOk(ip, segment, protocol):
    # TCP and UDP checksums also cover a "pseudo-header" made from the IP addresses, so a packet
    # delivered to the wrong host is caught. Valid data + pseudo-header sums to 0xFFFF, like the IP checksum.
    # The pseudo-header is never sent on the wire: both ends rebuild it from the IP header's own fields.
    expected_len = ip.total_length - ip.header_length    # how long the TCP/UDP part should be
    # we can only verify when we hold the complete segment: not for later fragments, not when more
    # fragments follow, and not when the capture was cut short (fewer bytes than the IP header promised)
    if ip.fragment_offset != 0 or ip.flag_mf or len(segment) < expected_len:
        return None                                       # we don't have the whole segment, so we can't check
    # pseudo-header = source IP (4) + destination IP (4) + zero byte + protocol byte + segment length (2)
    pseudo = (ipaddress.IPv4Address(ip.src).packed + ipaddress.IPv4Address(ip.dst).packed
              + struct.pack("!BBH", 0, protocol, expected_len))
    return internetChecksum(pseudo + segment[:expected_len]) == 0xFFFF


def parseTCP(ip):
    # ip is an IPv4Header; its .payload begins with the TCP header. Returns a TCPHeader or None.
    seg = ip.payload
    if ip.fragment_offset != 0 or len(seg) < 20:           # a later fragment has no TCP header at its start
        return None

    # "!HHLLBBHHH" = src port | dst port | sequence (4 bytes) | acknowledgment (4 bytes)
    #                | data offset + reserved bits | flags | window | checksum | urgent pointer
    # Format letters: H = 2 bytes, L = 4 bytes (with "!" it is always exactly 4), B = 1 byte.
    # 2+2+4+4+1+1+2+2+2 = 20 bytes: the fixed part of every TCP header.
    (src_port, dst_port, seq, ack, offset_byte, flag_byte,
     window, checksum, urgent) = struct.unpack("!HHLLBBHHH", seg[:20])

    # like the IP header's first byte, "offset_byte" packs two fields; the high nibble is the header length in
    # 4-byte words (the low nibble is reserved bits we ignore). 5 words = 20 bytes; more means TCP options follow.
    header_length = (offset_byte >> 4) * 4               # high nibble = header length in 4-byte words
    if header_length < 20 or len(seg) < header_length:   # impossible length, or header cut off by the capture
        return None

    return TCPHeader(
        src_port=src_port,
        dst_port=dst_port,
        seq=seq,
        ack=ack,
        header_length=header_length,
        flags=flag_byte,
        # one pass over the table: keep the name of every flag whose bit is set in the flag byte
        flag_names=[name for bit, name in TCP_FLAGS if flag_byte & bit],   # test each bit with a mask
        window=window,
        checksum=checksum,
        checksum_ok=transportChecksumOk(ip, seg, 6),     # 6 = the TCP protocol number, used in the pseudo-header
        urgent_pointer=urgent,
        options=seg[20:header_length],                   # bytes between the fixed header and the data
        payload=seg[header_length:],                     # the application data (may be empty, e.g. a bare ACK)
        # computed from the IP total length, so it is right even if the capture cut the packet short
        payload_length=ip.total_length - ip.header_length - header_length,
    )


def parseUDP(ip):
    # UDP is much simpler than TCP: a fixed 8-byte header, no options, no sequence numbers.
    seg = ip.payload
    if ip.fragment_offset != 0 or len(seg) < 8:           # the UDP header is always exactly 8 bytes
        return None

    # "!HHHH" = four big-endian 16-bit numbers: source port, destination port, length, checksum
    src_port, dst_port, length, checksum = struct.unpack("!HHHH", seg[:8])
    if length < 8:                                        # the length includes the 8 header bytes, so < 8 is nonsense
        return None

    return UDPHeader(
        src_port=src_port,
        dst_port=dst_port,
        length=length,
        checksum=checksum,
        # a checksum of 0 means "the sender did not compute one", which IPv4 allows for UDP
        checksum_ok=None if checksum == 0 else transportChecksumOk(ip, seg, 17),   # 17 = UDP
        payload=seg[8:length],                            # skip the 8-byte header; stop where the UDP length ends
        payload_length=length - 8,
    )


def parseTransport(ip):
    # decide TCP or UDP from the IP header's protocol field (6 = TCP, 17 = UDP) and parse accordingly
    # This is the "automatically identify TCP or UDP" requirement: the IP header itself says what it carries.
    if ip.protocol == 6:
        return parseTCP(ip)
    if ip.protocol == 17:
        return parseUDP(ip)
    return None                                           # ICMP and others: nothing more to decode


# ── DEMO: python3 parser.py --read file.pcap [-n 10] | --iface en0 ──
# A tiny stand-alone viewer that prints one or two lines per IPv4 packet. The real tool is cli.py / gui.py;
# this is handy for checking the parser on its own. It only runs when the file is executed directly,
# not when other modules import parser.py.

if __name__ == "__main__":
    import argparse
    import sys
    from capture import Capture

    ap = argparse.ArgumentParser(description="step 2 demo: decode the IPv4 header of each packet")
    ap.add_argument("--iface")
    ap.add_argument("--read")
    ap.add_argument("-n", type=int, default=10)
    args = ap.parse_args()
    if not (args.iface or args.read):
        ap.error("give --iface <name> or --read <file>")

    # open either a saved file or a live interface; both give packets through the same cap.packets() generator
    with (Capture.offline(args.read) if args.read else Capture.live(args.iface)) as cap:
        shown = 0
        try:
            for ts, raw, wirelen in cap.packets():
                ip = stripLinkHeader(cap.linktype, raw)    # skip the link header to reach the IP header
                h = parseIPv4(ip) if ip else None
                if h is None:                    # ARP, IPv6, malformed... — not our job, skip silently
                    continue
                shown += 1                       # number only the IPv4 packets we keep
                if h.checksum == 0:
                    status = "not computed (offload)"   # loopback/NIC offload leaves it 0 — not an error
                else:
                    status = "ok" if h.checksum_ok else "BAD"
                print(f"#{shown:<4} {h.src} -> {h.dst}  {h.protocol_name}  ttl={h.ttl}  hdr={h.header_length}B  "
                      f"total={h.total_length}B  checksum=0x{h.checksum:04X} {status}")
                t = parseTransport(h)                  # TCPHeader, UDPHeader or None
                if isinstance(t, TCPHeader):
                    print(f"      TCP {t.src_port} -> {t.dst_port}  [{', '.join(t.flag_names)}]  seq={t.seq} ack={t.ack}  "
                          f"win={t.window}  hdr={t.header_length}B  payload={t.payload_length}B  checksum_ok={t.checksum_ok}")
                elif isinstance(t, UDPHeader):
                    print(f"      UDP {t.src_port} -> {t.dst_port}  len={t.length}  payload={t.payload_length}B  checksum_ok={t.checksum_ok}")
                if args.n and shown >= args.n:   # -n counts IPv4 packets; 0 = until Ctrl+C
                    break
        except KeyboardInterrupt:
            pass
