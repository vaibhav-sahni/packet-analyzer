# Packet Analyzer

Built for the Computer Networks course at IIIT Delhi, 2026.

![The web GUI showing a UDP packet's headers and payload](figures/gui_udp_detail.png)

A command-line packet analyzer in the spirit of Wireshark. It captures packets (or reads a saved capture), decodes the
**IPv4, TCP and UDP headers with its own code**, and lets you filter the packet list and inspect any single packet.

## Requirements

- Python 3.8+. Only the standard library is used (`ctypes`, `struct`, `ipaddress`, `datetime`, `threading`, `argparse`, `unittest`).
- **libpcap**, which hands us the raw bytes. macOS: built in. Linux: install `libpcap` (usually present). Windows: install [Npcap](https://npcap.com).
- Permission to capture. macOS: your user must be in the `access_bpf` group (the Wireshark installer sets this up) or run with `sudo`.
  Linux: `sudo`. Windows: an Administrator terminal.
- Only capture on networks you own or are authorized to analyze.

## How to run

```bash
python3 cli.py --list-interfaces                         # find the interface (macOS: en0 = Wi-Fi, lo0 = loopback)
python3 cli.py --iface en0                               # live capture; Ctrl+C to stop, then an interactive prompt
python3 cli.py --iface en0 -f "tcp and port 443" -n 20   # only matching packets, stop after 20 matches
python3 cli.py --read sample.pcap                        # try the tool on the small included capture (no capture permission needed)
python3 cli.py --read capture.pcap                       # analyze any saved .pcap / .pcapng file
python3 cli.py --read capture.pcap --show 17             # full details of packet No. 17
python3 cli.py --iface lo0 -f "udp and dst-port 5555" -n 1 --details   # print full details of each match as it arrives
python3 test_analyzer.py                                 # the unit tests (no network or capture permission needed)
python3 test_gui.py                                      # tests for the web GUI's server
python3 gui.py                                           # the web GUI (below)
```

### Web GUI (optional)

```bash
python3 gui.py                          # opens your browser on a local page: pick an interface or type a file path
python3 gui.py --read capture.pcap      # open a saved capture straight away
python3 gui.py --iface en0 --no-browser # start capturing, just print the URL
```

A Wireshark-style page: toolbar (interface + Start/Stop, or a file path + Open), a filter box that uses the same filter
language as the CLI (errors shown in red as you type), the packet list (coloured by TCP/UDP; frames that are not IPv4 show as dimmed italic placeholder rows, and the **IPv4 only** box hides them), and below it the selected
packet's headers and a hex/text payload view. Click a row or use the up/down arrow keys. It is a small local web server
(`gui.py`) plus one HTML page, so it needs no GUI toolkit and runs the same on macOS, Linux and Windows.
Packets are sensitive, so the server listens on `127.0.0.1` only, checks the `Host` header, requires the random token that is
part of the printed URL, and the page inserts network data as plain text (never as HTML).

### Options

| Option | Meaning |
|---|---|
| `--iface NAME` / `--read FILE` | live capture, or a saved capture file |
| `-f "expr"` | filter expression (below) |
| `--proto tcp\|udp`, `--ip A`, `--src-ip A`, `--dst-ip A`, `--port N`, `--src-port N`, `--dst-port N` | the same filters as flags; they combine with each other and with `-f` |
| `-n N` | stop after N packets that **match the filter** (0 = until Ctrl+C or end of file) |
| `--show N` | print the details of packet N and exit |
| `--details` | print full details for every matching packet instead of one table row |
| `--ipv4-only` | hide the placeholder rows for frames that are not IPv4 (the numbers still skip them) |
| `--max-payload N` | payload bytes to display (default 256, 0 = all) |

### Filter expressions

Words: `tcp`, `udp`, `ip X` (source or destination), `src X` / `src-ip X`, `dst X` / `dst-ip X`, `port N` (source or destination),
`sport N` / `src-port N`, `dport N` / `dst-port N`, joined with `and`. `X` can be a subnet such as `10.0.0.0/24`.
Examples: `tcp and port 443`, `udp and src-ip 192.168.1.0/24`, `dst 8.8.8.8 and dport 53`.

### Interactive prompt (after a capture)

`list [filter]` (narrows the active filter further), `show N`, `filter <expr>` / `filter off`, `stats`, `help`, `quit`.

## Output

Summary table: packet number, time, source and destination IP, protocol, source and destination port, packet length.
`show N` prints the IP header, the TCP or UDP header and the payload as a hex dump with a text column. A packet with
no application data shows `Payload (0 bytes) (empty)`.

**Every captured frame gets a row, and packet numbers are frame numbers**, as in Wireshark, so the numbers never skip.
IPv4 frames are fully decoded. Any other frame (ARP, IPv6, LLDP, a damaged IPv4 packet, ...) appears as a dimmed
*placeholder row* with its number, time, length and a label (`ARP`, `IPv6`, ...) but no addresses or ports, because this
tool decodes IPv4, TCP and UDP only. `show N` on a placeholder prints a note and the raw frame bytes. A filter with any
condition (a protocol, address or port) leaves the placeholders out; with no filter they are shown. Busy networks carry a lot
of IPv6, so use `--ipv4-only` (CLI) or the **IPv4 only** box (GUI) to hide the placeholders; the numbers then skip those
frames, exactly as Wireshark's numbers would. The Length column is the whole frame on the wire, including the link-layer header; the IP total length is shown in the detail view.

## How the program is organised

| File | Job |
|---|---|
| `capture.py` | Gets raw frames + timestamps from the OS by calling **libpcap through `ctypes`**. It does no decoding. The same class reads a live interface or a saved file. |
| `parser.py` | **Our own parsing**: link-layer header → IPv4 → TCP / UDP, using `struct`. Also the checksum code. |
| `api.py` | The analyzer API: `Packet` (`summary()`, `detail()`, `to_dict()`), `PacketFilter`, and `Session` (background capture thread + `poll()`). Both front ends are built on these calls. |
| `cli.py` | Command-line front end: argument parsing, the table and the prompt. No packet logic. |
| `gui.py`, `gui.html` | Web front end: a local HTTP server exposing the API as JSON, and the page that draws it. |
| `test_analyzer.py` | 57 unit tests built from hand-assembled packets, including an end-to-end test through a generated `.pcap` file. |
| `test_gui.py` | 18 tests that start the real GUI server and exercise every endpoint, the access checks and the error cases. |
| `sample.pcap` | A small hand-built capture (TCP handshake and HTTP request, DNS over UDP, an ICMP ping, one ARP and one IPv6 frame) for trying the tool without capture permissions. |

## How fields are extracted from the raw bytes

Headers are fixed layouts of bytes. Numbers wider than one byte are **big-endian** ("network byte order": most significant byte
first), which is what the `!` in each `struct` format means. In a format string `B` = 1 byte, `H` = 2 bytes, `L` = 4 bytes, `4s` = 4 raw bytes.

**1. Finding the IP header.** libpcap gives the whole frame. The bytes before the IP header depend on the interface type
(`linktype`): Ethernet has 14 bytes (6 destination MAC, 6 source MAC, 2-byte EtherType; `0x0800` means IPv4), loopback has 4.
`stripLinkHeader` skips them; frames that are not IPv4 are left out.

**2. IPv4**: `struct.unpack("!BBHHHBBH4s4s", first 20 bytes)`

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | version (high 4 bits) + header length (low 4 bits) |
| 1 | 1 | type of service |
| 2 | 2 | total length |
| 4 | 2 | identification |
| 6 | 2 | flags (top 3 bits) + fragment offset (low 13 bits) |
| 8 | 1 | TTL |
| 9 | 1 | protocol (6 = TCP, 17 = UDP) |
| 10 | 2 | header checksum |
| 12 | 4 | source IP |
| 16 | 4 | destination IP |

The first byte holds two fields, so we split it with bit operations: `byte >> 4` shifts the low half away (version);
`byte & 0x0F` masks the high half away (header length). Header length counts **4-byte words**, so `5 × 4 = 20 bytes`;
more than 5 means options follow. The IP packet ends at `total length`; anything after that is link-layer padding, not data.
A total length of 0 (segmentation offload) falls back to the captured size.

**3. TCP**: `struct.unpack("!HHLLBBHHH", first 20 bytes of the IP payload)`: source port, destination port, sequence number,
acknowledgment number, then a byte whose high 4 bits are the header length (again in 4-byte words), a **flag byte**, window,
checksum, urgent pointer. Each flag is one bit of that byte, tested with a mask: FIN `0x01`, SYN `0x02`, RST `0x04`, PSH `0x08`,
ACK `0x10`, URG `0x20`, ECE `0x40`, CWR `0x80`. So `0x18` = PSH + ACK. Payload length =
IP total length − IP header length − TCP header length, which stays correct even when the capture cut the packet short.

**4. UDP**: `struct.unpack("!HHHH", first 8 bytes)`: source port, destination port, length (header + data), checksum.
Payload length = length − 8.

**5. TCP vs UDP** is decided by the IP protocol field (`parseTransport`).

**6. Checksums.** The Internet checksum adds all 16-bit words, folds any overflow back into the low 16 bits, and a valid
header sums to `0xFFFF`. TCP and UDP also include a *pseudo-header* (source IP, destination IP, protocol, length) so a segment
delivered to the wrong host is caught.

## Testing and verification

- `python3 test_analyzer.py`: 57 tests (IPv4 options, TCP flags and options, empty payloads, truncated packets, Ethernet padding,
  fragments, malformed lengths, every filter, placeholder rows and their labels, frame numbering through a generated pcap file).
- Cross-check against Wireshark's `tshark` on a 1,745-frame capture: every IPv4, TCP and UDP field of all 1,731 IPv4 packets
  matched, and the packet numbers are identical to Wireshark's frame numbers. Filter row counts matched too.
- The GUI page was rendered in headless Chrome and checked by eye: opening a file, selecting a packet, a valid and an invalid
  filter, and a live capture on `lo0` with the packet appearing as it was sent.

## Known limitations

- Only **IPv4** (with TCP and UDP) is analyzed. ARP, IPv6 and other frames get a labelled placeholder
  row (no addresses, ports or header fields) and can only be inspected as raw bytes.
  ICMP and other IPv4 protocols are listed with their protocol name and no ports.
- **Checksums on packets your own machine sends often show "mismatch"** (loopback shows an IP checksum of 0). This is checksum
  offload: the OS leaves the checksum to the network hardware, so the captured bytes are not final. It is not a parser error.
- For a truncated capture, "Payload Length" follows the header (what was sent), while the payload shown is only what was captured.
- Tested on **macOS** (live on `lo0`, saved files). The Linux and Windows capture paths use the same libpcap calls but were not run.
  On macOS `tv_usec` in libpcap's timestamp struct is 32-bit, elsewhere it is a C `long`; `capture.py` handles this.
- Filtering happens in Python after capture (not in the kernel), so very busy links decode every packet.

## Use of AI

1. How can a program obtain raw packet data from the network when only `socket`, `struct`, `ipaddress` and similar standard libraries are allowed? Why not a normal socket or `AF_INET`, what is `AF_PACKET`, and is there a platform-independent library that hands over the raw bytes?
2. How are the fields of the IPv4, TCP and UDP headers laid out in the raw bytes, and how do I extract them myself with `struct` and bit operations, including header length, flags, payload length and checksums?
3. How should captured packets be numbered, filtered and displayed so that nothing is silently dropped, and how can the code be structured so that a command-line tool and a GUI share the same logic?
