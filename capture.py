import ctypes
import ctypes.util
import datetime
import sys

# ══════════════════════════════════════════════════════════════════════════════════════════════
# capture.py — step 1 of the packet analyzer: get RAW PACKET BYTES from the operating system.
#
# Why this file looks different from the rest: packet capture is not something Python's socket module can do
# portably (macOS has no AF_PACKET, and raw AF_INET sockets on macOS never see TCP/UDP packets). The
# assignment sheet explicitly allows "a library to obtain the raw packet bytes", so we use libpcap — the C
# library behind Wireshark and tcpdump — and call it from Python with ctypes (in the standard library).
#
# libpcap's only job here is to hand us (timestamp, bytes). It does NOT decode any header; every field is
# decoded by our own code in parser.py. Think of this file as "the plumbing that fetches packets".
#
# How ctypes works, in one paragraph: it lets Python call functions in a C library. For that we must
#   1. load the library file (loadLibpcap),
#   2. describe each C function's argument and return types (argtypes / restype),
#   3. describe any C struct we exchange as a ctypes.Structure whose fields mirror the C layout exactly.
# Getting (2) or (3) wrong does not raise a nice error — it silently reads garbage or crashes — which is
# why the descriptions below are so explicit.
# ══════════════════════════════════════════════════════════════════════════════════════════════

PCAP_ERRBUF_SIZE = 256   # libpcap writes error text into a buffer this big

# libpcap "data link types": what sits in front of the IP header in each captured frame
# (libpcap reports one number per capture; parser.stripLinkHeader uses it to know how many bytes to skip)
DLT_NAMES = {
    0: "NULL (loopback, 4-byte header)",
    1: "EN10MB (Ethernet, 14-byte header)",
    12: "RAW (starts at IP header)",
    101: "RAW (starts at IP header)",
    108: "LOOP (loopback, 4-byte header)",
    113: "LINUX_SLL (Linux 'any' device, 16-byte header)",
    228: "IPV4 (starts at IPv4 header)",
}


# ── C STRUCTS (must match libpcap's memory layout byte for byte) ──
# libpcap fills in C structs and hands us pointers to them. To read their fields from Python we declare the
# same structs here, with the same field order and sizes, so ctypes knows which bytes mean what.

class Timeval(ctypes.Structure):
    # struct timeval: seconds + microseconds. On macOS tv_usec is a 32-bit int; elsewhere it is a C long.
    # This is the one operating-system-specific detail in the whole project: if the field size were wrong,
    # every field after it (caplen, len) would be read from the wrong offset and the packets would be garbage.
    _fields_ = [
        ("tv_sec", ctypes.c_long),       # whole seconds since 1970 (the Unix epoch)
        ("tv_usec", ctypes.c_int32 if sys.platform == "darwin" else ctypes.c_long),   # extra microseconds
    ]


class PcapPktHdr(ctypes.Structure):
    # struct pcap_pkthdr: libpcap fills this in for every packet it gives us
    _fields_ = [
        ("ts", Timeval),                 # when the packet was captured
        ("caplen", ctypes.c_uint32),     # how many bytes were actually captured (limited by snaplen)
        ("len", ctypes.c_uint32),        # how long the packet was on the wire
    ]


class PcapIf(ctypes.Structure):
    # struct pcap_if describes one network interface. It contains a pointer to the NEXT one (a linked list),
    # which makes the struct refer to itself — Python cannot reference a class inside its own definition,
    # so the class is created empty here and its fields are assigned on the next line.
    pass

PcapIf._fields_ = [                      # struct pcap_if: one node in the linked list of interfaces
    ("next", ctypes.POINTER(PcapIf)),    # pointer to the next interface, or NULL at the end of the list
    ("name", ctypes.c_char_p),           # e.g. "en0"
    ("description", ctypes.c_char_p),    # human-readable text; may be NULL
    ("addresses", ctypes.c_void_p),      # list of addresses; we never read it, so an opaque pointer is enough
    ("flags", ctypes.c_uint32),          # bit flags such as "is loopback" and "is up"
]

PCAP_IF_LOOPBACK = 0x1                   # bit set in PcapIf.flags for loopback interfaces (lo0)
PCAP_IF_UP = 0x2                         # bit set when the interface is up


# ── LOADING THE LIBRARY ───────────────────────

def loadLibpcap():
    # try the usual names for libpcap on each OS; Windows has it as wpcap.dll once Npcap is installed
    # ctypes.util.find_library searches the system's library paths; the explicit paths are fallbacks.
    candidates = [ctypes.util.find_library("pcap"), ctypes.util.find_library("wpcap")]
    if sys.platform == "darwin":
        candidates.append("/usr/lib/libpcap.dylib")
    elif sys.platform == "win32":
        candidates += ["wpcap.dll", r"C:\Windows\System32\Npcap\wpcap.dll"]
    else:
        candidates += ["libpcap.so.0.8", "libpcap.so"]

    # try each candidate until one loads. A for-loop's "else" clause runs only if the loop finished WITHOUT
    # hitting "break", i.e. when no candidate could be loaded.
    for name in candidates:
        if not name:                     # find_library returns None when it finds nothing
            continue
        try:
            lib = ctypes.CDLL(name)      # load the shared library into this process
            break
        except OSError:
            continue
    else:
        raise RuntimeError("libpcap not found. Install it (Linux: libpcap, Windows: Npcap from npcap.com).")

    # tell ctypes each function's argument and return types — without this, 64-bit pointers get truncated
    # (by default ctypes assumes every argument and result is a 32-bit int, which cuts pointers in half)
    c_void_pp = ctypes.POINTER(ctypes.c_void_p)
    # pcap_findalldevs(pcap_if_t **alldevsp, char *errbuf): fills a pointer to the head of the interface list
    lib.pcap_findalldevs.argtypes = [ctypes.POINTER(ctypes.POINTER(PcapIf)), ctypes.c_char_p]
    lib.pcap_findalldevs.restype = ctypes.c_int
    # pcap_freealldevs(pcap_if_t *): hands the list back to libpcap, which owns that memory
    lib.pcap_freealldevs.argtypes = [ctypes.POINTER(PcapIf)]
    lib.pcap_freealldevs.restype = None
    # pcap_open_live(device, snaplen, promisc, timeout_ms, errbuf) -> an opaque handle (pointer), NULL on failure
    lib.pcap_open_live.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_char_p]
    lib.pcap_open_live.restype = ctypes.c_void_p
    # pcap_open_offline(filename, errbuf) -> handle for reading a saved capture file
    lib.pcap_open_offline.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
    lib.pcap_open_offline.restype = ctypes.c_void_p
    # pcap_datalink(handle) -> the link-layer type number (see DLT_NAMES)
    lib.pcap_datalink.argtypes = [ctypes.c_void_p]
    lib.pcap_datalink.restype = ctypes.c_int
    # pcap_next_ex(handle, &header_pointer, &data_pointer) -> status code; on success the two pointers are
    # set to libpcap's internal buffers holding the packet header struct and the packet bytes
    lib.pcap_next_ex.argtypes = [ctypes.c_void_p,
                                 ctypes.POINTER(ctypes.POINTER(PcapPktHdr)),
                                 ctypes.POINTER(ctypes.POINTER(ctypes.c_ubyte))]
    lib.pcap_next_ex.restype = ctypes.c_int
    # pcap_geterr(handle) -> text describing the last error on that handle
    lib.pcap_geterr.argtypes = [ctypes.c_void_p]
    lib.pcap_geterr.restype = ctypes.c_char_p
    # pcap_close(handle): release the capture
    lib.pcap_close.argtypes = [ctypes.c_void_p]
    lib.pcap_close.restype = None
    return lib


# loaded once, when this module is first imported; every function below shares it
_lib = loadLibpcap()


# ── INTERFACES ────────────────────────────────

def listInterfaces():
    # returns [(name, description, is_loopback, is_up), ...] for every capture-capable interface
    errbuf = ctypes.create_string_buffer(PCAP_ERRBUF_SIZE)    # libpcap writes any error message into this buffer
    head = ctypes.POINTER(PcapIf)()                           # a NULL pointer that libpcap will point at the first node
    if _lib.pcap_findalldevs(ctypes.byref(head), errbuf) != 0:    # byref = pass the address of `head` ("a pointer to it")
        raise RuntimeError(errbuf.value.decode(errors="replace"))

    result = []
    node = head
    while node:                                   # walk the linked list until the next pointer is NULL
        # (a NULL ctypes pointer is falsy, so the loop ends at the last node)
        dev = node.contents                       # dereference the pointer: the struct it points to
        result.append((
            dev.name.decode(),                    # bytes -> str
            dev.description.decode() if dev.description else "",
            bool(dev.flags & PCAP_IF_LOOPBACK),   # test one bit of the flags, like the TCP flag byte in parser.py
            bool(dev.flags & PCAP_IF_UP),
        ))
        node = dev.next
    _lib.pcap_freealldevs(head)                   # the list belongs to libpcap, so give it back
    return result


# ── CAPTURE ───────────────────────────────────

class Capture:
    # one open capture source — either a live interface or a saved .pcap/.pcapng file.
    # both give packets through the same packets() method, so nothing downstream cares which it is.

    def __init__(self, handle):
        self.handle = handle                         # libpcap's opaque pointer for this capture
        self.linktype = _lib.pcap_datalink(handle)   # what kind of link-layer header precedes the IP header

    @classmethod
    def live(cls, device, snaplen=65535, promisc=True, timeout_ms=100):
        # snaplen: max bytes kept per packet (65535 = whole packet); timeout_ms: how long a read waits
        # promisc: promiscuous mode = also receive packets addressed to other machines on the same network
        # (on a switched network you mostly still only see your own traffic).
        errbuf = ctypes.create_string_buffer(PCAP_ERRBUF_SIZE)
        handle = _lib.pcap_open_live(device.encode(), snaplen, 1 if promisc else 0, timeout_ms, errbuf)
        if not handle:      # NULL handle = failure; the reason is in errbuf (usually a permissions problem)
            raise RuntimeError(f"cannot open {device}: {errbuf.value.decode(errors='replace')} "
                               "(on Linux run with sudo; on Windows use an Administrator shell)")
        return cls(handle)

    @classmethod
    def offline(cls, path):
        # same libpcap reading code, but the packets come from a saved .pcap/.pcapng file instead of the network
        errbuf = ctypes.create_string_buffer(PCAP_ERRBUF_SIZE)
        handle = _lib.pcap_open_offline(path.encode(), errbuf)
        if not handle:
            raise RuntimeError(f"cannot read {path}: {errbuf.value.decode(errors='replace')}")
        return cls(handle)

    def packets(self, limit=None, stop=None):
        # generator: yields (timestamp, raw_bytes, wire_length) one packet at a time
        # stop: optional threading.Event — checked on every read timeout, so a quiet network can still be interrupted
        count = 0
        # these two are "out parameters": libpcap sets them to point at its own buffers for each packet
        hdr = ctypes.POINTER(PcapPktHdr)()
        data = ctypes.POINTER(ctypes.c_ubyte)()
        while limit is None or count < limit:
            if stop is not None and stop.is_set():       # someone asked us to stop (e.g. the user pressed Stop)
                return
            rc = _lib.pcap_next_ex(self.handle, ctypes.byref(hdr), ctypes.byref(data))
            # pcap_next_ex return codes: 1 = got a packet, 0 = timed out, -2 = end of file, -1 = error
            if rc == 1:                                       # got a packet
                h = hdr.contents                              # the pcap_pkthdr struct for this packet
                raw = ctypes.string_at(data, h.caplen)        # copy the bytes out of libpcap's buffer before the next read
                # libpcap reuses that buffer for the next packet, so we MUST copy now. Timestamp = seconds + microseconds.
                yield h.ts.tv_sec + h.ts.tv_usec / 1_000_000, raw, h.len
                count += 1
            elif rc == 0:                                     # read timed out with no packet: loop again.
                continue                                      # (also lets Ctrl+C work, since we return to Python regularly)
            elif rc == -2:                                    # end of a saved file
                return
            else:                                             # -1: an error
                raise RuntimeError(_lib.pcap_geterr(self.handle).decode(errors="replace"))

    def close(self):
        # safe to call more than once: the handle is cleared after the first close
        if self.handle:
            _lib.pcap_close(self.handle)
            self.handle = None

    # __enter__/__exit__ make `with Capture.live("en0") as cap:` work and guarantee close() runs afterwards
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


# ── DEMO: python3 capture.py [--list | --iface en0 | --read file.pcap] [-n 10] ──
# A tiny stand-alone viewer that prints the raw bytes of each packet, handy for checking the capture layer
# on its own. Only runs when the file is executed directly, not when other modules import it.

if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser(description="step 1 demo: print raw captured packets")
    ap.add_argument("--list", action="store_true", help="list interfaces and exit")
    ap.add_argument("--iface", help="interface to capture on, e.g. en0, eth0, lo0")
    ap.add_argument("--read", help="read packets from a .pcap/.pcapng file instead")
    ap.add_argument("-n", type=int, default=10, help="number of packets to show (0 = keep going until Ctrl+C)")
    args = ap.parse_args()

    if args.list:
        for name, desc, loop, up in listInterfaces():
            print(f"{name:12} {'loopback' if loop else '':9} {'up' if up else 'down':5} {desc}")
        sys.exit(0)

    if args.read:
        cap = Capture.offline(args.read)
    elif args.iface:
        cap = Capture.live(args.iface)
    else:
        ap.error("give --list, --iface <name> or --read <file>")

    with cap:
        print(f"link type {cap.linktype}: {DLT_NAMES.get(cap.linktype, 'unknown')}")
        try:
            for i, (ts, raw, wirelen) in enumerate(cap.packets(limit=args.n or None), 1):   # 0 -> None -> no limit
                when = datetime.datetime.fromtimestamp(ts).strftime("%H:%M:%S.%f")[:-3]
                print(f"#{i:<3} {when}  captured {len(raw)} bytes (on wire {wirelen})  first bytes: {raw[:24].hex(' ')}")
        except KeyboardInterrupt:
            pass
