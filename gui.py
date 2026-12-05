import argparse
import json
import os
import secrets
import sys
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from api import FilterError, Packet, PacketFilter, Session
from capture import listInterfaces

# ══════════════════════════════════════════════════════════════════════════════════════════════
# gui.py — the web GUI's server.
#
# Web GUI: a tiny local web server that serves one HTML page and a JSON API on top of api.py.
# The browser draws the packet list; this process does the capturing and decoding. No GUI toolkit is needed,
# so it works the same on macOS, Linux and Windows.
#
#   python3 gui.py                 # pick an interface or a file in the page
#   python3 gui.py --read x.pcap   # open a saved capture straight away
#
# How the pieces talk:   gui.html (in the browser)  --HTTP/JSON-->  this server  -->  api.Session  -->  capture
# The page asks "give me packets after position N" every half second; the server answers from the Session.
#
# Security: packets are sensitive, so the server listens on 127.0.0.1 only, checks the Host header (blocks DNS-rebinding
# tricks from other websites) and requires a random token, which is part of the URL it prints.
# (DNS rebinding: a hostile website could point its own name at 127.0.0.1 and have YOUR browser talk to this
# server on its behalf. Requiring the right Host header and a secret token defeats that.)
# ══════════════════════════════════════════════════════════════════════════════════════════════

PAGE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "gui.html")   # the HTML file sits next to this one
CHUNK = 5000   # at most this many stored packets are examined per /api/packets call


def makeServer(port=0, host="127.0.0.1"):
    # returns (server, token, app). port=0 lets the OS pick a free port.
    # Building the server in a function (instead of at import time) lets the tests start their own copy.
    token = secrets.token_urlsafe(24)          # unguessable random string; the page's URL carries it
    # `app` is the server's shared state: the current capture session, a label for it, and a lock because the
    # server handles each request in its own thread (ThreadingHTTPServer)
    app = {"session": None, "source": None, "lock": threading.Lock()}

    def status():
        # the small status object the page shows in its footer; also tells it whether a capture is running
        s = app["session"]
        if s is None:
            return {"active": False, "running": False, "source": None, "ipv4": 0, "frames": 0, "error": None}
        return {"active": True, "running": s.running, "source": app["source"], "ipv4": s.count,
                "frames": s.total_frames, "error": str(s.error) if s.error else None}

    # one Handler instance is created per HTTP request; it can see `token`, `app` and `status` because it is
    # defined inside makeServer (a closure)
    class Handler(BaseHTTPRequestHandler):
        server_version = "MiniAnalyzer"

        def log_message(self, *args):          # keep the terminal quiet
            pass

        # ── plumbing ──
        def send(self, code, body, content_type="application/json"):
            # write a complete HTTP response. A dict/list body becomes JSON; bytes are sent as they are.
            data = body if isinstance(body, bytes) else json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")          # never cache: packet data changes constantly
            self.send_header("X-Content-Type-Options", "nosniff")  # stop browsers guessing a different content type
            self.end_headers()
            self.wfile.write(data)

        def fail(self, code, message):
            # errors are JSON too ({"error": "..."}) so the page can show the message
            self.send(code, {"error": message})

        def hostOk(self):
            # only accept requests addressed to our own loopback address
            # (the browser puts the address it typed in the Host header; a rebinding attack would show another name)
            return self.headers.get("Host", "") in (f"127.0.0.1:{self.server.server_port}", f"localhost:{self.server.server_port}")

        def body(self):
            # read and parse the JSON body of a POST request; None means "not valid JSON"
            n = int(self.headers.get("Content-Length") or 0)
            try:
                return json.loads(self.rfile.read(n) or b"{}")
            except ValueError:
                return None

        # ── routes ──
        def do_GET(self):
            # every GET goes through the same gate: right Host header first
            if not self.hostOk():
                return self.fail(403, "bad Host header")
            url = urlparse(self.path)
            q = parse_qs(url.query)            # the ?a=1&b=2 part, as {"a": ["1"], "b": ["2"]}

            if url.path == "/":
                # the page itself: only served when the URL carries the secret token (?t=...)
                if q.get("t", [""])[0] != token:
                    return self.fail(403, "missing or wrong token - open the URL printed by gui.py")
                with open(PAGE, "rb") as f:
                    page = f.read()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(page)))
                self.send_header("Cache-Control", "no-store")
                # Content-Security-Policy: tells the browser this page may only run its own inline script/style and
                # may only talk back to this server — a second layer of defence if packet data ever slipped into the page
                self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; "
                                 "style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'")
                self.end_headers()
                self.wfile.write(page)
                return

            # everything under /api/ additionally needs the token in an X-Token header. compare_digest compares
            # in constant time so an attacker cannot learn the token one character at a time from response speed.
            if not url.path.startswith("/api/") or not secrets.compare_digest(self.headers.get("X-Token", ""), token):
                return self.fail(403, "forbidden")

            if url.path == "/api/interfaces":
                # the list of capture interfaces, for the page's dropdown
                return self.send(200, [{"name": n, "description": d, "loopback": lo, "up": up}
                                       for n, d, lo, up in listInterfaces()])

            if url.path == "/api/status":
                return self.send(200, status())

            if url.path == "/api/packets":
                # the page's polling call: "packets after position `cursor` that match `filter`"
                s = app["session"]
                if s is None:                                  # nothing started yet
                    return self.send(200, {"packets": [], "cursor": 0, "status": status()})
                try:
                    flt = PacketFilter.parse(q.get("filter", [""])[0])
                    cursor = max(0, int(q.get("cursor", ["0"])[0]))
                except (FilterError, ValueError) as e:         # a mistyped filter: 400 with the reason
                    return self.fail(400, str(e))
                packets, cursor = s.poll(flt, cursor, CHUNK)   # CHUNK keeps one response from growing huge
                # "IPv4 only" checkbox: drop the placeholder rows (ARP, IPv6, ...) from the answer. The cursor has
                # already moved past them, so they are not sent again later.
                if q.get("ipv4only", ["0"])[0] == "1":
                    packets = [p for p in packets if isinstance(p, Packet)]
                return self.send(200, {"packets": [p.summary() for p in packets], "cursor": cursor, "status": status()})

            if url.path.startswith("/api/packet/"):
                # details of one packet: /api/packet/<frame number>?max=<payload bytes to show>
                s = app["session"]
                try:
                    number = int(url.path.rsplit("/", 1)[1])
                    max_payload = int(q.get("max", ["1024"])[0])
                except ValueError:
                    return self.fail(400, "bad packet number")
                p = s.get(number) if s else None
                if p is None:
                    total = s.total_frames if s else 0
                    # every frame is kept (placeholders included), so a missing number is simply out of range
                    return self.fail(404, f"no frame #{number} (the capture has frames 1-{total})")
                return self.send(200, p.detail(max_payload))

            self.fail(404, "not found")

        def do_POST(self):
            # POSTs change state (start/stop a capture), so they need both the Host check and the token
            if not self.hostOk() or not secrets.compare_digest(self.headers.get("X-Token", ""), token):
                return self.fail(403, "forbidden")
            url = urlparse(self.path)

            if url.path == "/api/start":
                req = self.body()
                # exactly one source must be given: a live interface OR a file (bool() != bool() is "exactly one")
                if not isinstance(req, dict) or bool(req.get("iface")) == bool(req.get("file")):
                    return self.fail(400, "give exactly one of iface or file")
                with app["lock"]:                              # one start/stop at a time
                    if app["session"]:                         # replace any capture that is already running
                        app["session"].stop()
                        app["session"] = None
                    try:
                        if req.get("iface"):
                            session, source = Session.live(str(req["iface"])), f"live: {req['iface']}"
                        else:
                            session, source = Session.offline(os.path.expanduser(str(req["file"]))), f"file: {req['file']}"
                    except RuntimeError as e:                  # e.g. no permission, or the file does not exist
                        return self.fail(400, str(e))
                    app["session"], app["source"] = session.start(), source
                return self.send(200, status())

            if url.path == "/api/stop":
                with app["lock"]:
                    if app["session"]:
                        app["session"].stop()
                return self.send(200, status())

            self.fail(404, "not found")

    server = ThreadingHTTPServer((host, port), Handler)   # one thread per request, so a slow request cannot block others
    server.daemon_threads = True                           # request threads must not keep the program alive on exit
    return server, token, app


def main():
    ap = argparse.ArgumentParser(description="Mini packet analyzer - web GUI (runs locally, open it in your browser).")
    ap.add_argument("--port", type=int, default=0, help="port to listen on (default: any free port)")
    ap.add_argument("--iface", help="start capturing on this interface straight away")
    ap.add_argument("--read", metavar="FILE", help="open this .pcap/.pcapng file straight away")
    ap.add_argument("--no-browser", action="store_true", help="just print the URL, do not open a browser")
    args = ap.parse_args()

    server, token, app = makeServer(args.port)
    if args.iface or args.read:            # optionally start a capture before the page is even opened
        try:
            app["session"] = (Session.live(args.iface) if args.iface else Session.offline(args.read)).start()
            app["source"] = f"live: {args.iface}" if args.iface else f"file: {args.read}"
        except RuntimeError as e:
            sys.exit(f"error: {e}")

    # the URL carries the token, so only someone who sees this terminal output can open the page
    url = f"http://127.0.0.1:{server.server_port}/?t={token}"
    print(f"Packet analyzer GUI: {url}\n(listening on 127.0.0.1 only; press Ctrl+C to quit)")
    if not args.no_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()                 # handle requests until Ctrl+C
    except KeyboardInterrupt:
        print("\nbye")
    finally:                                   # always clean up: stop the capture and free the port
        if app["session"]:
            app["session"].stop()
        server.server_close()


if __name__ == "__main__":
    main()
