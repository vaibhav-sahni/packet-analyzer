import argparse
import sys
import time

from api import FilterError, PacketFilter, Session
from capture import listInterfaces

# ══════════════════════════════════════════════════════════════════════════════════════════════
# cli.py — the command-line front end.
#
# It only does two things: read what the user typed (arguments, prompt commands) and print results.
# All packet logic — capturing, decoding, filtering — lives in api.py, which this file calls. That is why a
# second front end (gui.py) could be added without touching any parsing code.
#
# Flow of a normal run:
#   1. parse the command-line options and build ONE filter out of -f and the individual --src-ip/--port/... flags
#   2. start a Session (capture in a background thread)
#   3. every 0.1 s, ask the session for packets that arrived since last time and print them as table rows
#   4. when the capture ends (Ctrl+C, -n reached, end of file) either print one packet's details (--show)
#      or drop into an interactive prompt where you can list / filter / inspect packets
# ══════════════════════════════════════════════════════════════════════════════════════════════

# the summary-table row layout. In a format spec, {x:>5} right-aligns x in 5 columns and {x:<15} left-aligns in 15.
# The columns are exactly what the assignment lists: number, time, source/destination IP, protocol,
# source/destination port, packet length.
ROW = "{number:>5}  {time:<12}  {src:<15}  {dst:<15}  {protocol:<6}  {sport:>5}  {dport:>5}  {length:>6}"
# the column titles use the same layout so they line up with the rows underneath
HEADER = ROW.format(number="No.", time="Time", src="Source", dst="Destination", protocol="Proto",
                    sport="SPort", dport="DPort", length="Length")


def row(p):
    # one packet -> one line of the summary table. The data comes from Packet.summary() (api.py).
    s = p.summary()
    return ROW.format(number=s["number"], time=s["time"],
                      # a placeholder row (ARP, IPv6, ...) has no addresses either: show "-" instead of "None"
                      src="-" if s["src"] is None else s["src"], dst="-" if s["dst"] is None else s["dst"],
                      protocol=s["protocol"],
                      # a packet without TCP/UDP has no ports: show "-" instead of "None"
                      sport="-" if s["src_port"] is None else s["src_port"],
                      dport="-" if s["dst_port"] is None else s["dst_port"], length=s["length"])


def printDetail(p, max_payload):
    # the detailed view of one packet: packet info, IP header, TCP/UDP header, payload.
    # Packet.detail() (api.py) returns the values; this function only decides how they are laid out on screen.
    d = p.detail(max_payload)
    info = d["packet"]
    print(f"\nPacket #{info['number']}")
    print(f"Time: {info['time']}")
    print(f"Packet Length: {info['length']} bytes (captured {info['captured']})")

    def section(title, fields):
        # a titled block of "Label:   value" lines; the label column is padded to 20 characters so values line up
        print(f"\n{title}\n{'-' * 56}")
        for label, value in fields:
            print(f"{label + ':':<20}{value}")

    if d["note"]:                            # a placeholder frame (ARP, IPv6, ...): explain instead of showing headers
        print(f"\n{d['note']}")
    else:
        section("IP Header", d["ip"])
    if d["transport"]:                       # None for protocols without a TCP/UDP header (e.g. ICMP)
        section(f"{d['transport']['name']} Header", d["transport"]["fields"])

    payload = d["payload"]
    # "Payload" for a decoded packet; "Frame bytes" for a placeholder, where the whole raw frame is shown
    print(f"\n{d['payload_label']} ({payload['length']} bytes)\n{'-' * 56}")
    if payload["length"] == 0:               # no application data: say so instead of printing nothing
        print("(empty)")
    else:
        print("\n".join(payload["hex_lines"]))
    print()


# the text shown by the `help` command at the interactive prompt
HELP = """commands:
  list [filter]     show packets (all, or only those matching the filter)
  show <number>     full details of one packet
  filter <expr>     set the filter for later 'list' commands   ('filter off' clears it)
  stats             packet counts per protocol
  help              this text
  quit              leave
filter words: tcp | udp | ip X | src X | dst X | port N | sport N | dport N   (join with 'and'; X may be a subnet like 10.0.0.0/24)
example:  tcp and port 443        udp and dst 8.8.8.8"""


def interactive(session, flt, max_payload):
    # the "analyzer>" prompt shown after a capture finishes. `flt` is the filter that is active at the start;
    # the `filter` command can change it for the rest of the session.
    print(f"\n{session.total_frames} frames captured, {session.count} of them IPv4 (numbers are frame numbers, as in "
          "Wireshark; other frames are listed as dimmed placeholders). Type 'show <number>' to inspect one, or 'help'.")
    while True:
        try:
            line = input("analyzer> ").strip()
        except (EOFError, KeyboardInterrupt):    # Ctrl+D or Ctrl+C: leave the prompt cleanly
            print()
            return
        if not line:                             # an empty line: just prompt again
            continue
        # split "list tcp and port 80" into the command word ("list") and everything after it
        cmd, _, rest = line.partition(" ")
        rest = rest.strip()
        try:
            if cmd in ("quit", "exit", "q"):
                return
            elif cmd == "help":
                print(HELP)
            elif cmd == "stats":
                # most frequent protocol first (sorting by the negated count gives descending order)
                for proto, n in sorted(session.stats().items(), key=lambda kv: -kv[1]):
                    print(f"  {proto:<8}{n}")
            elif cmd == "filter":
                # "filter off" (or nothing) clears the filter; otherwise parse the expression (may raise FilterError)
                flt = PacketFilter() if rest in ("", "off") else PacketFilter.parse(rest)
                print("filter cleared" if flt.isEmpty() else f"filter set; {len(session.packets(flt))} packets match")
            elif cmd == "list":
                # a filter typed after 'list' narrows the active filter further: a packet must pass both
                extra = PacketFilter.parse(rest) if rest else None
                matching = [p for p in session.packets(flt) if extra is None or extra.matches(p)]
                print(HEADER)
                for p in matching:
                    print(row(p))
                print(f"({len(matching)} of {session.total_frames} frames)")
            elif cmd == "show":
                number = int(rest)               # ValueError if the user typed something that is not a number
                p = session.get(number)
                if p is not None:
                    printDetail(p, max_payload)
                # the number was a real frame that we did not keep (only happens with --ipv4-only)
                elif 1 <= number <= session.total_frames:
                    print(f"frame #{number} is not an IPv4 packet (ARP, IPv6, ...) and --ipv4-only hid it")
                else:
                    print(f"no frame #{number} (the capture has frames 1-{session.total_frames})")
            else:
                print(f"unknown command {cmd!r}; type 'help'")
        except FilterError as e:
            print(f"filter error: {e}")
        except ValueError:                       # only `show` can raise this (int() on a non-number)
            print("usage: show <number>")


def main():
    # ── 1. command-line options ──
    ap = argparse.ArgumentParser(description="Mini packet analyzer: capture, decode and inspect IPv4 / TCP / UDP packets.")
    ap.add_argument("--list-interfaces", action="store_true", help="list capture interfaces and exit")
    ap.add_argument("--iface", help="capture live on this interface (e.g. en0, eth0, lo0)")
    ap.add_argument("--read", metavar="FILE", help="analyze a saved .pcap/.pcapng file instead of capturing")
    ap.add_argument("-n", "--count", type=int, default=0, help="stop after this many packets that match the filter (0 = until Ctrl+C / end of file)")
    ap.add_argument("-f", "--filter", default="", help="only show matching packets, e.g. 'tcp and port 443'")
    # the individual filter flags the assignment asks for; they are collected in their own group in --help
    g = ap.add_argument_group("filters (all combine with each other and with -f; a packet must match every one given)")
    g.add_argument("--proto", choices=["tcp", "udp"], help="only TCP or only UDP")
    g.add_argument("--ip", metavar="ADDR", help="source OR destination IP (a subnet like 10.0.0.0/24 works too)")
    g.add_argument("--src-ip", metavar="ADDR", help="source IP only")
    g.add_argument("--dst-ip", metavar="ADDR", help="destination IP only")
    g.add_argument("--port", type=int, metavar="N", help="source OR destination port")
    g.add_argument("--src-port", type=int, metavar="N", help="source port only")
    g.add_argument("--dst-port", type=int, metavar="N", help="destination port only")
    ap.add_argument("--show", type=int, metavar="N", help="after capturing, print details of packet number N (the No. column) and exit")
    ap.add_argument("--details", action="store_true", help="print the full details of every matching packet instead of one table row")
    ap.add_argument("--max-payload", type=int, default=256, help="payload bytes to display (0 = all, default 256)")
    ap.add_argument("--ipv4-only", action="store_true",
                    help="hide the placeholder rows for frames that are not IPv4 (ARP, IPv6, ...); numbers still skip them")
    args = ap.parse_args()

    if args.list_interfaces:                 # a quick helper: print the interfaces and stop
        for name, desc, loop, up in listInterfaces():
            print(f"{name:12} {'loopback' if loop else '':9} {'up' if up else 'down':5} {desc}")
        return
    if not (args.iface or args.read):        # we need a source of packets
        ap.error("give --iface <name> or --read <file> (or --list-interfaces)")

    # ── 2. build the filter and start the capture ──
    try:
        # turn the individual flags into filter words and combine them with -f, so there is one filter path
        # e.g. --src-ip 10.0.0.1 --dst-port 53 becomes the text "src 10.0.0.1 and dport 53", parsed by api.py
        words = [args.filter] + [f"{word} {value}" for word, value in (
            ("ip", args.ip), ("src", args.src_ip), ("dst", args.dst_ip),
            ("port", args.port), ("sport", args.src_port), ("dport", args.dst_port)) if value is not None]
        if args.proto:
            words.append(args.proto)
        flt = PacketFilter.parse(" and ".join(w for w in words if w))
        limit = args.count or None           # -n 0 (the default) means "no limit"
        # the filter is also given to the Session so that -n counts packets that MATCH it (like tcpdump -c)
        # include_other=True (the default) keeps a placeholder row for every frame that is not IPv4, so numbers never skip
        keep = not args.ipv4_only
        session = (Session.offline(args.read, limit, flt, keep) if args.read
                   else Session.live(args.iface, limit, flt, keep))
    except (FilterError, RuntimeError) as e:
        sys.exit(f"error: {e}")              # a bad filter or an unopenable interface/file: print and quit

    session.start()
    quiet = args.show is not None          # --show wants only the one packet's details, not the whole table
    if args.iface:
        print(f"Capturing on {args.iface}... press Ctrl+C to stop.")
    if not quiet and not args.details:
        print(HEADER)

    def emit(p):
        # what to print for each matching packet as it arrives
        if args.details:
            printDetail(p, args.max_payload)
        elif not quiet:
            print(row(p))

    # ── 3. print rows as they arrive; the capture thread keeps filling the session meanwhile ──
    cursor = 0                                 # how far into the session's packet list we have already looked
    try:
        while True:
            new, cursor = session.poll(flt, cursor)      # only the packets after `cursor` that pass the filter
            for p in new:
                emit(p)
            if not session.running:                      # the capture thread has finished
                new, cursor = session.poll(flt, cursor)       # drain anything that arrived just before it stopped
                for p in new:
                    emit(p)
                break
            time.sleep(0.1)                              # wait a moment instead of spinning the CPU
    except KeyboardInterrupt:                  # Ctrl+C: stop capturing but still go on to the prompt / --show
        session.stop()
        print("\n(stopped)")

    if session.error:                          # the capture thread died (e.g. a libpcap error)
        sys.exit(f"capture error: {session.error}")

    # ── 4. after the capture: one packet's details, or the interactive prompt ──
    if args.show is not None:
        p = session.get(args.show)
        if p is None and 1 <= args.show <= session.total_frames:
            sys.exit(f"frame #{args.show} is not an IPv4 packet (ARP, IPv6, ...), so it is not analyzed")
        if p is None:
            sys.exit(f"no frame #{args.show} (the capture has frames 1-{session.total_frames})")
        printDetail(p, args.max_payload)
    elif sys.stdin.isatty():                   # only prompt when a person is typing (not in a pipe or script)
        interactive(session, flt, args.max_payload)


if __name__ == "__main__":
    main()
