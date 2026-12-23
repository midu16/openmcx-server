#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""The MCData media of the crafted UA (mcv_sip.py, service "mcdata"): one MSRP session per dialog (RFC 4975, RFC 6135,
TS 24.582 clauses 6, 7), run inside the UA's script in the lab's probe container (stdlib only; record, LOCK, STEPS and
ERRORS are the script's).

The end offers "a=setup:actpass" (or the "setup" of the SDP options) and answers an "actpass" or "passive" offer
"active". Once the dialog is established the active end connects to the other's a=path and binds the connection with
an empty SEND. Every received SEND is answered 200 unless the UA's "msrp_status" (an msrp_rules step) says another
status or null (no answer).

SDP options ("sdp" of a request step, "sdp_options" of an answer rule): setup, direction, accept_types, file_selector,
path (null: no a=path line), media (false: no m=message section), extra (lines), raw (the whole SDP), port, ice (true, or
{"password": the one this end uses for its checks, "checks": false to speak MSRP at once}: ICE attributes in the offer and,
when the answer has them too, ICE over TCP under the connection (RFC 6544, IceStream); its outcome is "ice_checks" of the
dialog's remote media).

Specifications: TS 24.582 V19.0.0 (Rel-19), RFC 4975, RFC 6135, RFC 4145, RFC 5547,
RFC 6544, RFC 8445, RFC 5389, RFC 4571.
"""

import binascii
import hashlib
import hmac
import re
import secrets
import socket
import struct
import threading
import time

SIGNALLING = "application/vnd.3gpp.mcdata-signalling"
PAYLOAD = "application/vnd.3gpp.mcdata-payload"
ENC = ("utf-8", "surrogateescape")


class IceStream:
    """One TCP connection under ICE (RFC 6544), this end the controlling one: RFC 4571 frames, the checks and the nomination
    first; then sendall and recv carry the application's octets. seen: what the other end did in the checks."""
    COOKIE = b"\x21\x12\xa4\x42"

    def __init__(self, sock, local, remote, password=None):
        self.sock, self.local, self.remote, self.password = sock, local, remote, password or remote[1]
        self.buffer, self.tie, self.waiting, self.data = b"", secrets.token_bytes(8), {}, b""
        self.seen = dict(completed=False, mapped=None, own=sock.getsockname()[:2], check=None, error=None, closed=False)

    def stun(self, kind, tid, attributes, key):
        body = b"".join(struct.pack(">HH", t, len(v)) + v + b"\0" * (-len(v) % 4) for t, v in attributes)
        head = lambda size: struct.pack(">HH", kind, size) + self.COOKIE + tid  # noqa: E731
        body += struct.pack(">HH", 0x0008, 20) + hmac.new(key.encode(), head(len(body) + 24) + body, hashlib.sha1).digest()
        crc = binascii.crc32(head(len(body) + 8) + body) ^ 0x5354554E
        return head(len(body) + 8) + body + struct.pack(">HHI", 0x8028, 4, crc)

    def out(self, payload):
        self.sock.sendall(struct.pack(">H", len(payload)) + payload)

    def check(self, nominate):
        tid = secrets.token_bytes(12)
        self.waiting[tid] = nominate
        own = [(0x0006, f"{self.remote[0]}:{self.local[0]}".encode()), (0x0024, struct.pack(">I", 1853882367)), (0x802A, self.tie)]
        self.out(self.stun(0x0001, tid, own + ([(0x0025, b"")] if nominate else []), self.password))

    def frame(self):
        while len(self.buffer) < 2 or len(self.buffer) < 2 + struct.unpack(">H", self.buffer[:2])[0]:
            got = self.sock.recv(65536)
            if not got:
                self.seen["closed"] = True
                return None
            self.buffer += got
        size = struct.unpack(">H", self.buffer[:2])[0]
        frame, self.buffer = self.buffer[2:2 + size], self.buffer[2 + size:]
        return frame

    def handle(self, m):
        kind, tid, at, fields, signed = struct.unpack(">H", m[:2])[0], m[8:20], 20, {}, None
        while at + 4 <= len(m):
            t, n = struct.unpack(">HH", m[at:at + 4])
            if t == 0x0008:
                covered = m[:2] + struct.pack(">H", at + 4) + m[4:at]
                signed = lambda key, c=covered, v=m[at + 4:at + 24]: hmac.new(key.encode(), c, hashlib.sha1).digest() == v  # noqa: E731
            fields[t] = m[at + 4:at + 4 + n]
            at += 4 + n + (-n % 4)
        if kind == 0x0001:
            self.seen["check"] = dict(username=fields.get(0x0006, b"").decode(), controlled=0x8029 in fields, priority=0x0024 in fields,
                                      signed=bool(signed and signed(self.local[1])), use_candidate=0x0025 in fields)
            ip, port = self.sock.getpeername()[:2]
            mapped = b"\0\1" + struct.pack(">H", port ^ 0x2112) + bytes(a ^ b for a, b in zip(socket.inet_aton(ip), self.COOKIE))
            self.out(self.stun(0x0101, tid, [(0x0020, mapped)], self.local[1]))
        elif kind == 0x0101 and tid in self.waiting and signed and signed(self.remote[1]):
            value = fields.get(0x0020, b"\0" * 8)
            self.seen["mapped"] = [socket.inet_ntoa(bytes(a ^ b for a, b in zip(value[4:8], self.COOKIE))), struct.unpack(">H", value[2:4])[0] ^ 0x2112]
            if self.waiting.pop(tid):
                self.seen["completed"] = True
            else:
                self.check(True)
        elif kind == 0x0111 and 0x0009 in fields:
            self.seen["error"] = fields[0x0009][2] * 100 + fields[0x0009][3]

    def checks(self):
        """Runs the checks; True once the pair is nominated and the other end's own check was answered."""
        self.sock.settimeout(5)
        try:
            self.check(False)
            while not (self.seen["completed"] and self.seen["check"]):
                m = self.frame()
                if m is None:
                    return False
                self.handle(m)
        except OSError as error:
            self.seen["closed"] = isinstance(error, ConnectionError)
            return False
        return True

    def recv(self, _):
        while True:
            m = self.frame()
            if m is None:
                return b""
            if len(m) >= 20 and m[4:8] == self.COOKIE and m[0] < 64:
                self.handle(m)
            elif m:
                return m

    def sendall(self, data):
        for at in range(0, len(data), 16000):
            self.out(data[at:at + 16000])

    def __getattr__(self, name):
        return getattr(self.sock, name)


class MsrpMedia:
    def __init__(self, ua, port):
        self.ua, self.port = ua, port
        self.ports, self.ssrc = dict(message=port), dict(audio=0, video=0, control=0)
        self.ip, self.setup, self.remote, self.received = ua.ip, "actpass", {}, []
        self.messages, self.partial, self.answers = [], {}, {}
        self.tls = False
        self.conn, self.up, self.closed = None, threading.Event(), None
        self.ice, self.ice_own = None, (secrets.token_hex(4), secrets.token_hex(12))
        self.uri = f"msrp://{ua.ip}:{port}/{secrets.token_hex(8)};tcp"
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("0.0.0.0", port))
        self.listener.listen(4)
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                sock, _ = self.listener.accept()
            except OSError:
                return
            self.attach(sock)

    def attach(self, sock):
        if self.tls:  # RFC 4975 section 14: this end listens for msrps
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain("/config/tls/probe.crt", "/config/tls/probe.key")
            sock = context.wrap_socket(sock, server_side=True)
            record(kind="msrp", ua=self.ua.name, dir="in", method="tls", status=None, port=self.port, version=sock.version())
        self.conn, self.closed = sock, None
        threading.Thread(target=self.read, args=(sock,), daemon=True).start()
        self.up.set()

    def sdp(self, ip, options=None):
        o = options or {}
        if "raw" in o:
            return o["raw"].replace("{{path}}", self.uri).replace("{{msrp_port}}", str(self.port)).replace("{{ip}}", ip)
        offered = self.remote.get("setup")
        self.setup = o.get("setup") or ("actpass" if not offered else "passive" if offered == "active" else "active")
        self.tls = bool(o.get("tls"))
        if self.tls:
            self.uri = self.uri.replace("msrp://", "msrps://")
        types = o.get("accept_types") or f"{SIGNALLING} {PAYLOAD}"
        lines = ["v=0", f"o=- {int(time.time())} 1 IN IP4 {ip}", "s=MCData", f"c=IN IP4 {ip}", "t=0 0"]
        if o.get("media", True):
            lines.append(f"m=message {o.get('port', self.port)} TCP/{'TLS/' if self.tls else ''}MSRP *")
            if self.tls:
                digest = hashlib.sha256(ssl.PEM_cert_to_DER_cert(open("/config/tls/probe.crt").read())).hexdigest().upper()
                lines.append("a=fingerprint:SHA-256 " + ":".join(digest[i:i + 2] for i in range(0, 64, 2)))
            if o.get("path", True):
                lines.append(f"a=path:{o['path'] if isinstance(o.get('path'), str) else self.uri}")
            lines += [f"a=setup:{self.setup}", f"a=accept-types:{types}", f"a={o.get('direction', 'sendrecv')}"]
            if o.get("file_selector"):
                lines.append(f"a=file-selector:{o['file_selector']}")
            self.ice = o.get("ice", self.ice)
            if self.ice:
                lines += [f"a=ice-ufrag:{self.ice_own[0]}", f"a=ice-pwd:{self.ice_own[1]}",
                          f"a=candidate:1 1 TCP 2128609279 {ip} 9 typ host tcptype active",
                          f"a=candidate:2 1 TCP 2124414975 {ip} {self.port} typ host tcptype passive"]
        return "\r\n".join(lines + list(o.get("extra", []))) + "\r\n"

    def established(self):
        """The dialog is up: the active end connects and binds the connection (an empty SEND, RFC 4975 section 5.4)."""
        role = {"active": "passive", "passive": "active"}.get(self.remote.get("setup"), self.setup)
        self.role = "passive" if role == "actpass" else role
        if self.role == "active" and self.remote.get("path") and not self.up.is_set():
            self.connect()

    def connect(self, bind=True):
        host, port = re.match(r"msrps?://([^:/;]+):(\d+)", self.remote["path"]).groups()
        sock, ice = socket.create_connection((host, int(port)), timeout=5), self.remote.get("ice")
        if self.ice and ice and (self.ice is True or self.ice.get("checks", True)):
            sock = IceStream(sock, self.ice_own, (ice["ice-ufrag"][0], ice["ice-pwd"][0]), self.ice is not True and self.ice.get("password"))
            done, self.remote["ice_checks"] = sock.checks(), sock.seen
            if not done:
                sock.close()
                return
        self.attach(sock)
        self.conn.settimeout(None)
        if bind:
            self.send(b"", None, name=None, wait=3)

    def frame(self, tid, first, headers, body, flag):
        head = "\r\n".join([first] + [f"{k}: {v}" for k, v in headers])
        middle = b"\r\n\r\n" + body + b"\r\n" if body or any(k == "Content-Type" for k, _ in headers) else b"\r\n"
        return head.encode(*ENC) + middle + f"-------{tid}{flag}\r\n".encode()

    def send(self, body, content_type, name=None, wait=5, headers=None, chunk=0, message_id=None, report="no",
             total=None, to_path=None, from_path=None):
        """A message in one or more SEND requests (chunk: octets of each); returns (log ids, the last status)."""
        if not self.up.wait(wait or 3):
            raise RuntimeError("no MSRP connection")
        mid = message_id or secrets.token_hex(10)
        size = total if total is not None else len(body)
        ids, status, start = [], None, 0
        while True:
            piece = body[start:start + chunk] if chunk else body
            end = start + len(piece)
            tid = secrets.token_hex(8)
            fields = [("To-Path", to_path or self.remote["path"]), ("From-Path", from_path or self.uri),
                      ("Message-ID", mid), ("Byte-Range", f"{start + 1}-{end}/{size}"), ("Success-Report", report),
                      ("Failure-Report", "yes")] + list((headers or {}).items())
            if content_type:
                fields.append(("Content-Type", content_type))
            flag = "$" if end >= len(body) else "+"
            done = threading.Event()
            self.answers[tid] = [done, None]
            ids.append(record(kind="msrp", ua=self.ua.name, dir="out", step=name, tid=tid, method="SEND", status=None,
                              message_id=mid, headers=dict(fields), hex=piece[:4096].hex(), size=len(piece), flag=flag))
            self.conn.sendall(self.frame(tid, f"MSRP {tid} SEND", fields, piece, flag))
            if wait and done.wait(wait):
                status = self.answers[tid][1]
            start = end
            if start >= len(body) or (status and status != 200):
                return ids, status

    def read(self, sock):
        buffer = b""
        while True:
            try:
                chunk = sock.recv(65536)
            except OSError:
                chunk = b""
            if not chunk:
                self.closed = time.time()
                record(kind="msrp", ua=self.ua.name, dir="in", method="closed", status=None, port=self.port)
                if self.conn is sock:
                    self.up.clear()
                return
            buffer += chunk
            while True:
                first = re.match(rb"\s*MSRP (\S+) ([^\r\n]+)\r\n", buffer)
                if not first:
                    break
                end = re.search(rb"-------" + re.escape(first[1]) + rb"([$+#])\r\n", buffer)
                if not end:
                    break
                raw, buffer = buffer[first.end():end.start()], buffer[end.end():]
                try:
                    self.message(sock, first[1].decode(), first[2].decode(), raw, end[1].decode())
                except Exception as error:
                    ERRORS.append(f"{self.ua.name} msrp: {error}")

    def message(self, sock, tid, what, raw, flag):
        head, blank, body = raw.partition(b"\r\n\r\n")
        body = body[:-2] if blank else b""
        fields = dict((k.strip(), v.strip()) for k, _, v in
                      (line.partition(":") for line in head.decode(*ENC).split("\r\n") if ":" in line))
        status = int(what[:3]) if what[:3].isdigit() else None
        mid = fields.get("Message-ID")
        log = record(kind="msrp", ua=self.ua.name, dir="in", tid=tid, method=None if status else what, status=status,
                     message_id=mid, headers=fields, hex=body[:4096].hex(), size=len(body), flag=flag, port=self.port)
        if status:
            if tid in self.answers:
                self.answers[tid][1] = status
                self.answers[tid][0].set()
            return
        if what != "SEND":
            with LOCK:
                self.messages.append(dict(log=log, method=what, type="", hex="", message_id=mid, t=time.time()))
            return
        code = getattr(self.ua, "msrp_status", 200)
        if code:
            answer = [("To-Path", fields.get("From-Path", "").split(" ")[0]), ("From-Path", fields.get("To-Path", "").split(" ")[0])]  # RFC 4975 section 7.2
            text = {200: "OK", 403: "Forbidden", 413: "Stop", 415: "Unsupported", 481: "No session"}.get(code, "Error")
            sock.sendall(self.frame(tid, f"MSRP {tid} {code} {text}", answer, b"", "$"))
            record(kind="msrp", ua=self.ua.name, dir="out", tid=tid, method=None, status=code, headers=dict(answer),
                   hex="", size=0, flag="$")
        with LOCK:
            joined = self.partial.pop(mid, b"") + body
            if flag == "+":
                self.partial[mid] = joined
            elif flag == "$" and (joined or "Content-Type" in fields):
                self.messages.append(dict(log=log, method="SEND", type=fields.get("Content-Type", ""),
                                          hex=joined.hex(), message_id=mid, t=time.time()))

    def wait(self, timeout, method="SEND", match=None):
        """The next complete message received and not claimed yet, None when none comes."""
        end = time.time() + timeout
        while time.time() < end:
            with LOCK:
                for m in self.messages:
                    if m.get("claimed") or m["method"] != method:
                        continue
                    if match and not re.search(match.encode(*ENC), bytes.fromhex(m["hex"]), re.S):
                        continue
                    m["claimed"] = True
                    return m
            time.sleep(0.03)
        return None
