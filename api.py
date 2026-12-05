import datetime
import ipaddress
import threading
from dataclasses import dataclass

from capture import Capture
from parser import (IPv4Header, TCPHeader, UDPHeader,
                    describeFrame, parseIPv4, parseTransport, stripLinkHeader)

# ══════════════════════════════════════════════════════════════════════════════════════════════
# api.py — the analyzer's API: everything between "raw packets" and "something to show a person".
#
# The layers of the project, bottom to top:
#   capture.py   raw bytes from the OS (libpcap)
#   parser.py    bytes -> header fields (our own parsing)
#   api.py       THIS FILE: packets as objects, filtering, a background capture session
#   cli.py       command-line front end   |   gui.py + gui.html: web front end
#
# Design rule: nothing in this file prints or reads input. It only returns data (plain str / int / list / dict).
# That is what lets two completely different front ends (the CLI and the web GUI) share all the logic.
#
# Typical use:
#   session = Session.live("en0")      # or Session.offline("capture.pcap")
#   session.start()                    # capture runs in a background thread
#   new, cursor = session.poll(PacketFilter.parse("tcp and port 443"), cursor)   # what arrived since last time
#   session.get(17).detail()           # everything about one packet, as plain dicts/lists
# ══════════════════════════════════════════════════════════════════════════════════════════════


# ── PACKET ────────────────────────────────────

def hexdump(data, limit=None, width=16):
    # classic hex dump: offset | hex bytes | printable characters. returns a list of text lines.
    # e.g.  "0000  48 45 4C 4C 4F 20 53 45 52 56 45 52 20 31 32 33  HELLO SERVER 123"
    # limit: show at most this many bytes (None or 0 = all); width: bytes per line.
    shown = data if not limit else data[:limit]
    lines = []
    for off in range(0, len(shown), width):        # one line per `width` bytes; `off` is the offset of its first byte
        chunk = shown[off:off + width]
        hexpart = " ".join(f"{b:02X}" for b in chunk)    # each byte as two hex digits, space separated
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)   # non-printable bytes shown as '.'
        # {hexpart:<N} pads the hex column to a fixed width so the text column lines up even on a short last line
        lines.append(f"{off:04X}  {hexpart:<{width * 3 - 1}}  {text}")
    if limit and len(data) > limit:                # tell the reader the dump was cut, and by how much
        lines.append(f"... {len(data) - limit} more bytes not shown")
    return lines


def timeString(timestamp):
    # HH:MM:SS.mmm in the local time zone; [:-3] trims microseconds (6 digits) down to milliseconds (3)
    return datetime.datetime.fromtimestamp(timestamp).strftime("%H:%M:%S.%f")[:-3]


def checksumNote(value, ok):
    # a plain-words verdict for a checksum, shared by IP, TCP and UDP
    # ok is True / False / None (None = we could not verify it, e.g. a truncated packet)
    if ok is None:
        return f"0x{value:04X} (not verified)"
    if ok:
        return f"0x{value:04X} (valid)"
    # a "mismatch" on traffic captured on the machine that SENT it is usually not an error: the OS leaves the
    # checksum to the network hardware ("checksum offload"), so the bytes we capture are not final yet.
    return f"0x{value:04X} (mismatch - often just checksum offload on locally captured packets)"


# a Packet bundles everything we know about one captured IPv4 frame: the decoded headers plus the raw bytes.
@dataclass
class Packet:
    number: int              # position among the IPv4 packets of this session (stays fixed whatever the filter)
    timestamp: float         # seconds since 1970, with microseconds as the fraction
    wire_length: int         # whole frame, including the link-layer header
    captured_length: int     # how many bytes we actually saved (can be less than wire_length if truncated)
    ip: IPv4Header
    transport: object        # TCPHeader, UDPHeader, or None (ICMP etc.)
    raw: bytes               # the frame exactly as captured

    # @property turns a method into an attribute: p.protocol instead of p.protocol(). These are derived values.
    @property
    def protocol(self):
        # the name shown in the Proto column. TCP/UDP come from the parsed transport header; for anything
        # else (ICMP, ...) fall back to the name from the IP header's protocol number.
        if isinstance(self.transport, TCPHeader):
            return "TCP"
        if isinstance(self.transport, UDPHeader):
            return "UDP"
        return self.ip.protocol_name

    @property
    def src_port(self):
        # None when there is no TCP/UDP header (ICMP, fragments, ...): such packets simply have no ports
        return self.transport.src_port if self.transport else None

    @property
    def dst_port(self):
        return self.transport.dst_port if self.transport else None

    @property
    def time_str(self):
        return timeString(self.timestamp)

    def summary(self):
        # one row of the packet list. "analyzed" tells a front end this is a fully decoded IPv4 packet
        # (as opposed to an OtherFrame placeholder, which has no addresses or ports).
        return {"number": self.number, "time": self.time_str, "src": self.ip.src, "dst": self.ip.dst,
                "protocol": self.protocol, "src_port": self.src_port, "dst_port": self.dst_port,
                "length": self.wire_length, "analyzed": True}

    def detail(self, max_payload=None):
        # everything about one packet. fields are lists of (label, value) so the order is kept.
        # (a plain dict would also keep order in modern Python, but a list of pairs is explicit and JSON-friendly)
        ip = self.ip
        # the DF and MF flag bits, turned into words
        if ip.flag_df:
            flags = "Don't Fragment"
        elif ip.flag_mf:
            flags = "More Fragments"
        else:
            flags = "none"

        ip_fields = [
            ("Version", str(ip.version)),
            ("Header Length", f"{ip.header_length} bytes"),
            ("Type of Service", f"0x{ip.tos:02X}"),
            ("Total Length", f"{ip.total_length} bytes"),
            ("Identification", f"0x{ip.identification:04X} ({ip.identification})"),
            ("Flags", flags),
            ("Fragment Offset", str(ip.fragment_offset * 8) + " bytes"),   # the wire value counts 8-byte units
            ("TTL", str(ip.ttl)),
            ("Protocol", f"{ip.protocol_name} ({ip.protocol})"),
            # a checksum of exactly 0 on a locally captured packet means "not filled in yet" (offload), not corruption
            ("Header Checksum", "0x0000 (not computed - offload)" if ip.checksum == 0
                                else checksumNote(ip.checksum, ip.checksum_ok)),
            ("Source IP", ip.src),
            ("Destination IP", ip.dst),
        ]
        if ip.options:                                       # only shown when the header is longer than 20 bytes
            ip_fields.append(("Options", ip.options.hex(" ")))

        t = self.transport
        transport = None                                     # stays None for ICMP etc.: no transport section then
        if isinstance(t, TCPHeader):
            transport = {"name": "TCP", "fields": [
                ("Source Port", str(t.src_port)),
                ("Destination Port", str(t.dst_port)),
                ("Sequence Number", str(t.seq)),
                ("Acknowledgment", str(t.ack)),
                ("Header Length", f"{t.header_length} bytes"),
                ("Flags", f"{', '.join(t.flag_names) or 'none'} (0x{t.flags:02X})"),
                ("Window Size", str(t.window)),
                ("Checksum", checksumNote(t.checksum, t.checksum_ok)),
                ("Urgent Pointer", str(t.urgent_pointer)),
                ("Payload Length", f"{t.payload_length} bytes"),
            ]}
            if t.options:
                # insert just before the last entry ("Payload Length"), keeping options next to the header fields
                transport["fields"].insert(-1, ("Options", t.options.hex(" ")))
        elif isinstance(t, UDPHeader):
            transport = {"name": "UDP", "fields": [
                ("Source Port", str(t.src_port)),
                ("Destination Port", str(t.dst_port)),
                ("Length", f"{t.length} bytes"),
                # for UDP over IPv4 a zero checksum is legal and means "the sender did not compute one"
                ("Checksum", "0x0000 (sender did not compute one)" if t.checksum == 0
                             else checksumNote(t.checksum, t.checksum_ok)),
                ("Payload Length", f"{t.payload_length} bytes"),
            ]}

        # the payload is whatever follows the TCP/UDP header (or the IP header, for protocols we don't decode)
        # a packet with no application data (e.g. a bare TCP ACK) has an empty payload: length 0, no hex lines
        data = t.payload if t else ip.payload
        return {
            "packet": {"number": self.number, "time": self.time_str,
                       "length": self.wire_length, "captured": self.captured_length},
            "note": None,                            # only OtherFrame placeholders carry a note
            "ip": ip_fields,
            "transport": transport,
            "payload_label": "Payload",
            "payload": {"length": len(data),
                        "hex_lines": hexdump(data, max_payload),
                        "text": "".join(chr(b) if 32 <= b < 127 else "." for b in data[:max_payload or None])},
        }

    def to_dict(self, max_payload=None):
        # JSON-ready (all plain str/int/list/dict): handy for a web UI or for saving results
        return {"summary": self.summary(), "detail": self.detail(max_payload), "raw_hex": self.raw.hex()}


# an OtherFrame is the placeholder for a captured frame we do not analyze (ARP, IPv6, LLDP, a malformed IPv4 packet, ...).
# It keeps the frame's number, time, size and raw bytes and a label saying what it is, so the packet list has a row for
# EVERY captured frame and the numbers never skip. It deliberately has no addresses, ports or headers: this tool decodes
# IPv4, TCP and UDP only.
@dataclass
class OtherFrame:
    number: int
    timestamp: float
    wire_length: int
    captured_length: int
    kind: str                # what it is, e.g. "ARP" or "IPv6" (see parser.describeFrame)
    raw: bytes

    @property
    def protocol(self):
        return self.kind                             # the Proto column shows the label

    @property
    def time_str(self):
        return timeString(self.timestamp)

    def summary(self):
        # same keys as Packet.summary(), so a front end can treat both alike; src/dst/ports are None (no such data)
        return {"number": self.number, "time": self.time_str, "src": None, "dst": None,
                "protocol": self.kind, "src_port": None, "dst_port": None,
                "length": self.wire_length, "analyzed": False}

    def detail(self, max_payload=None):
        # same shape as Packet.detail(), but there are no IP/transport sections: just a note and the raw frame bytes
        return {
            "packet": {"number": self.number, "time": self.time_str,
                       "length": self.wire_length, "captured": self.captured_length},
            "note": f"{self.kind} frame - not analyzed (this tool decodes IPv4, TCP and UDP only)",
            "ip": None,
            "transport": None,
            "payload_label": "Frame bytes",
            "payload": {"length": len(self.raw),
                        "hex_lines": hexdump(self.raw, max_payload),
                        "text": "".join(chr(b) if 32 <= b < 127 else "." for b in self.raw[:max_payload or None])},
        }

    def to_dict(self, max_payload=None):
        return {"summary": self.summary(), "detail": self.detail(max_payload), "raw_hex": self.raw.hex()}


def decode(number, timestamp, raw, wire_length, linktype):
    # raw frame -> a Packet if it is a valid IPv4 packet, otherwise an OtherFrame placeholder. Never None: every
    # captured frame becomes something that can be shown, so the packet numbers have no gaps.
    # this is the glue between the layers: skip the link header, parse the IP header, parse TCP/UDP inside it.
    # `number` is the frame number the caller assigned (see Session._run).
    ip_bytes = stripLinkHeader(linktype, raw)
    ip = parseIPv4(ip_bytes) if ip_bytes else None
    if ip is None:
        # not IPv4 (ARP, IPv6, ...) or too damaged to parse: keep a labelled placeholder instead of dropping it
        return OtherFrame(number, timestamp, wire_length, len(raw), describeFrame(linktype, raw), raw)
    return Packet(number, timestamp, wire_length, len(raw), ip, parseTransport(ip), raw)


# ── FILTERS ───────────────────────────────────

class FilterError(ValueError):
    # raised for a filter the user typed wrongly; front ends catch it and show its message
    pass


def _net(text):
    # "10.0.0.5" or a whole subnet like "10.0.0.0/24"
    # ip_network accepts both (a lone address becomes a /32); strict=False tolerates host bits in "10.0.0.5/24"
    try:
        return ipaddress.ip_network(text, strict=False)
    except ValueError:
        raise FilterError(f"bad IPv4 address or subnet: {text!r}")


def _port(text):
    # a port is a 16-bit number: 0..65535. str.isdigit() also accepts digits from other scripts (e.g. Arabic-Indic
    # '٣'), which int() would convert, so we require plain ASCII digits as well.
    if not (text.isascii() and text.isdigit()) or not 0 <= int(text) <= 65535:   # isascii: reject digits like '٣'
        raise FilterError(f"bad port: {text!r} (must be 0-65535)")
    return int(text)


# a filter is a set of optional conditions; a packet must satisfy EVERY condition that is set (logical AND).
# A field left at None means "no condition on this".
@dataclass
class PacketFilter:
    proto: str = None          # "tcp" or "udp"
    ip: object = None          # matches the source OR the destination address
    src: object = None
    dst: object = None
    port: int = None           # matches the source OR the destination port
    sport: int = None
    dport: int = None

    def matches(self, p):
        # does packet p satisfy every condition of this filter?
        if isinstance(p, OtherFrame):
            # a placeholder has no addresses, ports or TCP/UDP header, so it can satisfy no condition: it is shown
            # only when the filter is empty (so "show everything" really shows everything, with nothing hidden)
            return self.isEmpty()
        if self.proto and p.protocol.lower() != self.proto:
            return False
        src, dst = ipaddress.IPv4Address(p.ip.src), ipaddress.IPv4Address(p.ip.dst)
        # `address in network` is true when the address lies inside the (sub)network
        if self.ip and not (src in self.ip or dst in self.ip):
            return False
        if self.src and src not in self.src:
            return False
        if self.dst and dst not in self.dst:
            return False
        # ICMP and other packets have no ports, so any port filter excludes them
        if self.port is not None and self.port not in (p.src_port, p.dst_port):
            return False
        if self.sport is not None and p.src_port != self.sport:
            return False
        if self.dport is not None and p.dst_port != self.dport:
            return False
        return True

    @classmethod
    def parse(cls, text):
        # tiny filter language:  tcp | udp | ip X | src X | dst X | port N | sport N | dport N   joined by "and"
        #   readable aliases: src-ip = src, dst-ip = dst, src-port = sport, dst-port = dport
        #   e.g.  "tcp and port 443"   "udp and src 192.168.1.0/24"   "dst 8.8.8.8 and dport 53"
        # The word "and" is only a separator and is ignored, so "tcp port 443" means the same.
        f = cls()
        aliases = {"src-ip": "src", "srcip": "src", "dst-ip": "dst", "dstip": "dst",
                   "src-port": "sport", "srcport": "sport", "dst-port": "dport", "dstport": "dport"}
        # lower-case the text (so TCP == tcp), split on whitespace, drop the separators, rewrite aliases
        tokens = [aliases.get(t, t) for t in (text or "").lower().split() if t != "and"]
        i = 0
        while i < len(tokens):
            word = tokens[i]
            if word in ("tcp", "udp"):                       # a bare protocol word takes no value
                if f.proto and f.proto != word:
                    raise FilterError("a packet cannot be both tcp and udp")
                f.proto = word
                i += 1
                continue
            if word not in ("ip", "src", "dst", "port", "sport", "dport"):
                raise FilterError(f"unknown filter word {word!r} (try: tcp, udp, ip, src, dst, port, sport, dport)")
            if i + 1 >= len(tokens):                         # these words must be followed by a value
                raise FilterError(f"{word!r} needs a value")
            if getattr(f, word) is not None:                 # the same condition twice is ambiguous: reject it
                raise FilterError(f"{word!r} given twice")
            value = tokens[i + 1]
            # the filter field has the same name as the word, so setattr stores it in the right place;
            # words containing "port" take a port number, the others an address or subnet
            setattr(f, word, _port(value) if "port" in word else _net(value))
            i += 2                                           # consumed both the word and its value
        return f

    def isEmpty(self):
        # True when no condition is set (the filter matches everything)
        return all(getattr(self, k) is None for k in ("proto", "ip", "src", "dst", "port", "sport", "dport"))


# ── SESSION ───────────────────────────────────

class Session:
    # one capture (live or from a file). every captured frame gets a number, exactly like Wireshark's frame
    # numbers, and every frame is kept in order: IPv4 frames as fully decoded Packets, everything else (ARP, IPv6, ...)
    # as OtherFrame placeholders, so the numbering never skips. (include_other=False drops the placeholders again.)
    # a background thread appends; any other thread (CLI loop, GUI timer) reads through poll()/get()/packets().
    #
    # Why a background thread: reading from the network blocks until a packet arrives. Running that loop in its
    # own thread keeps the front end responsive (the CLI can print rows, the GUI can answer requests).
    # Why a lock: two threads touch the same list, so every access happens while holding self._lock.

    def __init__(self, capture, limit=None, match=None, include_other=True):
        self._capture = capture
        self._limit = limit                  # stop after this many packets that pass `match` (None = no limit)
        self._match = match                  # filter used ONLY to decide when the limit is reached; every packet is still stored
        self._include_other = include_other  # keep OtherFrame placeholders for frames we do not analyze?
        self._matched = 0                    # how many stored packets passed `match` so far
        self._frames = 0                     # every frame seen, IPv4 or not — gives the packet numbers
        self._ipv4 = 0                       # how many of those frames were valid IPv4 packets
        self._packets = []                   # the stored frames (Packet or OtherFrame), in capture order
        self._by_number = {}                 # frame number -> Packet / OtherFrame, for show N
        self._lock = threading.Lock()        # guards _packets: the capture thread writes while others read
        self._stop = threading.Event()       # set by stop(); the capture loop checks it regularly
        self._thread = None
        self.error = None                    # set if the capture thread dies with an exception

    @classmethod
    def live(cls, interface, limit=None, match=None, include_other=True):
        return cls(Capture.live(interface), limit, match, include_other)     # raises right away if the interface can't be opened

    @classmethod
    def offline(cls, path, limit=None, match=None, include_other=True):
        return cls(Capture.offline(path), limit, match, include_other)

    def start(self):
        # daemon=True: the thread will not keep the program alive if the main thread exits
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()
        return self                          # returning self allows Session.live("en0").start() in one line

    def _run(self):
        # the capture thread's whole life: read packets until stopped, the limit is hit, or the file ends
        try:
            for ts, raw, wire_len in self._capture.packets(stop=self._stop):
                with self._lock:
                    self._frames += 1                  # number every frame, so numbers line up with Wireshark's
                    pkt = decode(self._frames, ts, raw, wire_len, self._capture.linktype)
                    is_ipv4 = isinstance(pkt, Packet)  # False for an OtherFrame placeholder
                    if is_ipv4:
                        self._ipv4 += 1
                    if is_ipv4 or self._include_other:  # keep every frame, unless placeholders were switched off
                        self._packets.append(pkt)
                        self._by_number[pkt.number] = pkt
                        if self._match is None or self._match.matches(pkt):
                            self._matched += 1
                    full = self._limit is not None and self._matched >= self._limit
                if full:                               # leave the `with` block first, then stop reading
                    break
        except Exception as e:                # surface errors to whoever is polling instead of dying silently
            self.error = e
        finally:
            self._capture.close()             # always release libpcap, whatever ended the loop

    def stop(self):
        self._stop.set()                      # ask the capture loop to finish
        if self._thread:
            self._thread.join(timeout=2)      # wait up to 2 seconds for the thread to exit

    @property
    def running(self):
        return self._thread is not None and self._thread.is_alive()

    @property
    def count(self):
        # how many of the captured frames were valid IPv4 packets (the ones we fully decode)
        with self._lock:
            return self._ipv4

    @property
    def total_frames(self):
        # how many frames the capture contained in all (IPv4 or not)
        with self._lock:
            return self._frames

    def get(self, number):
        # the Packet (or OtherFrame placeholder) with this frame number, or None (out of range, or a placeholder
        # that was not kept because include_other=False)
        with self._lock:
            return self._by_number.get(number)

    def packets(self, flt=None):
        # snapshot of all packets so far that pass the filter
        # copy the list while holding the lock, then filter the copy outside it, so the capture thread is not
        # kept waiting while we run the (slower) filter over thousands of packets
        with self._lock:
            snapshot = list(self._packets)
        return [p for p in snapshot if flt is None or flt.matches(p)]

    def poll(self, flt=None, cursor=0, limit=None):
        # for live views: returns (packets that arrived after `cursor` and pass the filter, new cursor).
        # call again with the new cursor to get only what is new. `limit` caps how many stored packets are
        # examined per call (so a huge file can be fed to a GUI in chunks); the new cursor says where it stopped.
        # The cursor is simply an index into the stored list, so each caller keeps its own position.
        with self._lock:
            chunk = self._packets[cursor:cursor + limit if limit else None]
            cursor += len(chunk)
        return [p for p in chunk if flt is None or flt.matches(p)], cursor

    def stats(self):
        # frame counts per protocol name, e.g. {"TCP": 1704, "UDP": 27, "IPv6": 14}; placeholders count under their label
        counts = {}
        for p in self.packets():
            counts[p.protocol] = counts.get(p.protocol, 0) + 1
        return counts
