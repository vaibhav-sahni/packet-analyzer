import http.client
import json
import os
import tempfile
import threading
import time
import unittest

import gui
from test_analyzer import ethernet, ipv4, tcp, udp, writePcap

# ══════════════════════════════════════════════════════════════════════════════════════════════
# test_gui.py — tests for the web GUI's server (gui.py).
#
# They start the real HTTP server on a free local port and talk to it like the browser page does.
# Run with:  python3 test_gui.py
#
# What is covered: the access rules (token + Host header), every API endpoint, and the error cases. The
# packet-building helpers are reused from test_analyzer.py. (The HTML page itself is checked by hand / with a
# headless browser, since these tests only exercise the server side.)
# ══════════════════════════════════════════════════════════════════════════════════════════════


class GuiServerTests(unittest.TestCase):
    def setUp(self):
        # before EVERY test: a fresh server on a free port (port=0 -> the OS picks one) running in a background thread
        self.server, self.token, self.app = gui.makeServer(port=0)
        self.port = self.server.server_port
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

        # and a small capture file to open through the API: four frames, one of them ARP
        handle, self.path = tempfile.mkstemp(suffix=".pcap")
        os.close(handle)
        frames = [
            ethernet(ipv4(6, tcp(b"one"))),                              # frame 1: IPv4 TCP
            ethernet(b"\x00" * 28, ethertype=0x0806),                    # frame 2: ARP (not analyzed)
            ethernet(ipv4(17, udp(b"<script>alert(1)</script>"))),       # frame 3: IPv4 UDP, hostile-looking payload
            ethernet(ipv4(6, tcp(b"", dport=22, flags=0x02))),           # frame 4: TCP SYN, no payload
        ]
        writePcap(self.path, frames)

    def tearDown(self):
        # after every test: stop any capture, shut the server down, free the port, delete the temp file
        if self.app["session"]:
            self.app["session"].stop()
        self.server.shutdown()
        self.server.server_close()
        os.remove(self.path)

    def call(self, method, path, body=None, token=True, host=None):
        # one HTTP request to our server; returns (status code, parsed JSON or raw bytes, response object).
        # token=False omits the X-Token header; host=... overrides the Host header (to test the Host check).
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        headers = {"Host": host or f"127.0.0.1:{self.port}", "Content-Type": "application/json"}
        if token:
            headers["X-Token"] = self.token
        conn.request(method, path, json.dumps(body) if body is not None else None, headers)
        res = conn.getresponse()
        raw = res.read()
        conn.close()
        try:
            return res.status, json.loads(raw), res
        except ValueError:                       # the HTML page is not JSON: hand back the raw bytes
            return res.status, raw, res

    def load(self):
        # open the capture file through the API and wait until the session has finished reading it
        status, data, _ = self.call("POST", "/api/start", {"file": self.path})
        self.assertEqual(status, 200, data)
        for _ in range(100):
            if not self.call("GET", "/api/status")[1]["running"]:
                break
            time.sleep(0.02)

    # ── access control ──
    def test_page_needs_the_token(self):
        # without the secret token in the URL the page is refused; with it, the page and its security header are served
        self.assertEqual(self.call("GET", "/", token=False)[0], 403)
        status, body, res = self.call("GET", f"/?t={self.token}", token=False)
        self.assertEqual(status, 200)
        self.assertIn(b"Mini Packet Analyzer", body)
        self.assertIn("default-src 'none'", res.getheader("Content-Security-Policy"))

    def test_api_needs_the_token(self):
        # every API route, GET and POST, must refuse a request that lacks the token
        for method, path in [("GET", "/api/status"), ("GET", "/api/packets"), ("GET", "/api/interfaces"),
                             ("POST", "/api/start"), ("POST", "/api/stop")]:
            self.assertEqual(self.call(method, path, {}, token=False)[0], 403, path)

    def test_wrong_host_header_is_rejected(self):
        # blocks DNS-rebinding: a website on another name pointing at 127.0.0.1 must not be able to read packets
        self.assertEqual(self.call("GET", "/api/status", host="evil.example.com")[0], 403)
        self.assertEqual(self.call("GET", f"/?t={self.token}", token=False, host="evil.example.com")[0], 403)

    # ── features ──
    def test_interfaces(self):
        status, data, _ = self.call("GET", "/api/interfaces")
        self.assertEqual(status, 200)
        self.assertTrue(all({"name", "loopback", "up"} <= set(i) for i in data))     # each entry has the keys the page uses

    def test_idle_status_before_anything_starts(self):
        self.assertFalse(self.call("GET", "/api/status")[1]["active"])
        self.assertEqual(self.call("GET", "/api/packets")[1]["packets"], [])

    def test_open_file_and_list_packets(self):
        self.load()
        status, data, _ = self.call("GET", "/api/packets")
        self.assertEqual(status, 200)
        self.assertEqual([p["number"] for p in data["packets"]], [1, 2, 3, 4])   # every frame, ARP included: no gaps
        self.assertEqual(data["status"]["frames"], 4)
        self.assertEqual(data["status"]["ipv4"], 3)
        self.assertFalse(data["status"]["running"])
        self.assertEqual(data["packets"][0]["protocol"], "TCP")
        self.assertTrue(data["packets"][0]["analyzed"])
        # frame 2 is the ARP frame: a placeholder row with no addresses or ports
        arp = data["packets"][1]
        self.assertEqual((arp["protocol"], arp["src"], arp["dst"], arp["analyzed"]), ("ARP", None, None, False))

    def test_ipv4_only_checkbox_hides_the_placeholders(self):
        # the page's "IPv4 only" box sends ipv4only=1: the ARP placeholder disappears, the numbers keep their gap
        self.load()
        data = self.call("GET", "/api/packets?ipv4only=1")[1]
        self.assertEqual([p["number"] for p in data["packets"]], [1, 3, 4])
        self.assertTrue(all(p["analyzed"] for p in data["packets"]))

    def test_cursor_returns_only_new_packets(self):
        # the page polls with the cursor it got last time; once it has everything, the next answer is empty
        self.load()
        first = self.call("GET", "/api/packets?cursor=0")[1]
        again = self.call("GET", f"/api/packets?cursor={first['cursor']}")[1]
        self.assertEqual(again["packets"], [])

    def test_filters(self):
        self.load()
        def numbers(expr):
            # frame numbers of the packets that match a filter expression (spaces must be URL-encoded as %20)
            return [p["number"] for p in self.call("GET", "/api/packets?filter=" + expr.replace(" ", "%20"))[1]["packets"]]
        self.assertEqual(numbers("udp"), [3])
        self.assertEqual(numbers("tcp and dst-port 22"), [4])
        self.assertEqual(numbers("src-ip 10.0.0.1"), [1, 3, 4])

    def test_bad_filter_is_a_400_with_a_message(self):
        self.load()
        status, data, _ = self.call("GET", "/api/packets?filter=port%2070000")
        self.assertEqual(status, 400)
        self.assertIn("bad port", data["error"])

    def test_packet_detail(self):
        self.load()
        status, d, _ = self.call("GET", "/api/packet/1")
        self.assertEqual(status, 200)
        self.assertEqual(d["transport"]["name"], "TCP")
        self.assertEqual(d["payload"]["length"], 3)
        self.assertIn(["Source IP", "10.0.0.1"], d["ip"])        # tuples become 2-element lists in JSON

    def test_empty_payload_detail(self):
        # a packet without data reports length 0 and no hex lines (the page then shows "(empty)")
        self.load()
        d = self.call("GET", "/api/packet/4")[1]
        self.assertEqual((d["payload"]["length"], d["payload"]["hex_lines"]), (0, []))

    def test_hostile_payload_is_returned_as_plain_data(self):
        # the page inserts it with textContent, so it can never run; the server just passes the bytes through as text
        self.load()
        d = self.call("GET", "/api/packet/3")[1]
        self.assertIn("<script>alert(1)</script>", d["payload"]["text"])

    def test_placeholder_frame_has_a_detail_view(self):
        # frame 2 is ARP: not decoded, but still inspectable: a note plus the raw frame bytes, no IP/transport sections
        self.load()
        status, d, _ = self.call("GET", "/api/packet/2")
        self.assertEqual(status, 200)
        self.assertIsNone(d["ip"])
        self.assertIn("ARP", d["note"])
        self.assertEqual(d["payload_label"], "Frame bytes")
        self.assertEqual(d["payload"]["length"], 14 + 28)

    def test_missing_packets_give_clear_404s(self):
        self.load()
        self.assertIn("no frame #99", self.call("GET", "/api/packet/99")[1]["error"])    # out of range
        self.assertEqual(self.call("GET", "/api/packet/99")[0], 404)
        self.assertEqual(self.call("GET", "/api/packet/abc")[0], 400)                    # not a number

    def test_start_validation(self):
        # /api/start needs exactly one source, and reports why a source could not be opened
        self.assertEqual(self.call("POST", "/api/start", {})[0], 400)
        self.assertEqual(self.call("POST", "/api/start", {"iface": "lo0", "file": self.path})[0], 400)
        status, data, _ = self.call("POST", "/api/start", {"file": "/nonexistent/x.pcap"})
        self.assertEqual(status, 400)
        self.assertIn("cannot read", data["error"])
        self.assertEqual(self.call("POST", "/api/start", {"iface": "no-such-interface0"})[0], 400)

    def test_starting_again_replaces_the_session(self):
        self.load()
        self.load()                                                          # a second start must replace the first cleanly
        self.assertEqual(self.call("GET", "/api/status")[1]["ipv4"], 3)

    def test_stop_when_nothing_is_running(self):
        self.assertEqual(self.call("POST", "/api/stop", {})[0], 200)         # harmless, not an error


if __name__ == "__main__":
    unittest.main(verbosity=2)
