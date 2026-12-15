#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Crafted xcap-diff subscriptions from a client container, for cm_conformance.py: the script runs in the container
(python3 -c), signs in as the configured user for an access token (xcap_probe.py's sign-in) and sends the SUBSCRIBEs
of its job through the SIP core with the user's digest credentials (TCP, the debug-SIP labs); a step may refresh an
earlier step's dialog with a new resource list (a re-SUBSCRIBE). Its NOTIFYs go to a Contact nobody answers: the
capture at the SIP core shows them.

Specifications: TS 24.484 V19.6.0 (Rel-19) clause 6.3.13.3, RFC 5875, RFC 6665, RFC 3261.
"""

from xcap_probe import PROBE as XCAP

SIGN_IN = XCAP.split("results, tags")[0]

SCRIPT = (
    SIGN_IN
    + r"""
import re, socket, time
sip = cfg["sip"]
core = sip["core_uri"].split(";")[0].replace("sip:", "")
host, _, port = core.partition(":")
sock = socket.create_connection((host, 5060), timeout=10)
buffer = b""
def receive():
    global buffer
    while True:
        while b"\r\n\r\n" not in buffer:
            chunk = sock.recv(65536)
            if not chunk:
                raise RuntimeError("SIP connection closed")
            buffer += chunk
        head, rest = buffer.split(b"\r\n\r\n", 1)
        lines = head.decode().split("\r\n")
        fields = [tuple(x.strip() for x in line.split(":", 1)) for line in lines[1:]]
        length = int(next((v for k, v in fields if k.lower() in ("content-length", "l")), "0"))
        while len(rest) < length:
            rest += sock.recv(65536)
        buffer = rest[length:]
        if lines[0].startswith("SIP/2.0"):
            code = int(lines[0].split()[1])
            if code >= 200:
                return code, fields
        else:  # a request on this connection (a NOTIFY): answered 200 so that the notifier goes on
            heads = [f"{k}: {v}" for k, v in fields if k.lower() in ("via", "from", "to", "call-id", "cseq")]
            sock.sendall(("SIP/2.0 200 OK\r\n" + "\r\n".join(heads) + "\r\nContent-Length: 0\r\n\r\n").encode())
def get(fields, name):
    return next((v for k, v in fields if k.lower() == name), "")
def digest(code, fields, method, uri):
    import hashlib
    name = "www-authenticate" if code == 401 else "proxy-authenticate"
    values = {m[0].lower(): m[1] or m[2] for m in re.findall(r'(\w+)=(?:"([^"]*)"|([^,\s]+))', get(fields, name))}
    algorithm = values.get("algorithm", "MD5").upper()
    h = lambda v: hashlib.new(algorithm.replace("-", "").lower(), v.encode()).hexdigest()
    ha1, ha2 = h(f'{sip["username"]}:{values["realm"]}:{sip["password"]}'), h(f"{method}:{uri}")
    cnonce = secrets.token_hex(8)
    extra = ""
    if "qop" in values:
        answer, extra = h(f'{ha1}:{values["nonce"]}:00000001:{cnonce}:auth:{ha2}'), f', qop=auth, nc=00000001, cnonce="{cnonce}"'
    else:
        answer = h(f'{ha1}:{values["nonce"]}:{ha2}')
    if "opaque" in values:
        extra += f', opaque="{values["opaque"]}"'
    field = "Authorization" if code == 401 else "Proxy-Authorization"
    return f'{field}: Digest username="{sip["username"]}", realm="{values["realm"]}", nonce="{values["nonce"]}", uri="{uri}", response="{answer}", algorithm={algorithm}{extra}'
def info(access, calling=None):
    more = f"<mcptt-calling-user-id type=\"Normal\"><mcpttURI>{calling}</mcpttURI></mcptt-calling-user-id>" if calling else ""
    return ('<?xml version="1.0"?><mcpttinfo xmlns="urn:3gpp:ns:mcpttInfo:1.0"><mcptt-Params>'
            f'<mcptt-access-token type="Normal"><mcpttString>{access}</mcpttString></mcptt-access-token>{more}'
            '</mcptt-Params></mcpttinfo>')
def lists(entries):
    return ('<?xml version="1.0" encoding="UTF-8"?><resource-lists xmlns="urn:ietf:params:xml:ns:resource-lists"><list>'
            + "".join(f'<entry uri="{e}"/>' for e in entries) + "</list></resource-lists>")
import threading
notifies = []
listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
listener.bind(("0.0.0.0", 5070))
listener.listen(8)
def serve(conn):
    pending = b""
    while True:
        try:
            chunk = conn.recv(65536)
        except OSError:
            return
        if not chunk:
            return
        pending += chunk
        while b"\r\n\r\n" in pending:
            head, rest = pending.split(b"\r\n\r\n", 1)
            lines = head.decode(errors="replace").split("\r\n")
            fields = [tuple(x.strip() for x in line.split(":", 1)) for line in lines[1:] if ":" in line]
            length = int(next((v for k, v in fields if k.lower() in ("content-length", "l")), "0"))
            if len(rest) < length:
                break
            pending = rest[length:]
            if not lines[0].startswith("SIP/2.0"):
                notifies.append(dict(call_id=get(fields, "call-id"), state=get(fields, "subscription-state"), time=time.time()))
                heads = [f"{k}: {v}" for k, v in fields if k.lower() in ("via", "from", "to", "call-id", "cseq")]
                conn.sendall(("SIP/2.0 200 OK\r\n" + "\r\n".join(heads) + "\r\nContent-Length: 0\r\n\r\n").encode())
def accept():
    while True:
        conn, _ = listener.accept()
        threading.Thread(target=serve, args=(conn,), daemon=True).start()
threading.Thread(target=accept, daemon=True).start()
dialogs, sequence, results = {}, 0, []
contact_user = "cm-probe-" + secrets.token_hex(6)
for step in job["steps"]:
    sequence += 1
    parts = []
    if step.get("info", True):
        parts.append(("application/vnd.3gpp.mcptt-info+xml", info(token, step.get("calling"))))
    if step.get("entries") is not None:
        parts.append(("application/resource-lists+xml", lists(step["entries"])))
    boundary = "cm-" + secrets.token_hex(8)
    if len(parts) > 1:
        body = "".join(f"--{boundary}\r\nContent-Type: {t}\r\n\r\n{b}\r\n" for t, b in parts) + f"--{boundary}--\r\n"
        kind = f"multipart/mixed; boundary={boundary}"
    elif parts:
        kind, body = parts[0]
    else:
        kind, body = None, ""
    earlier = dialogs.get(step.get("refresh"))
    uri = earlier["target"] if earlier else step["uri"]
    call_id = earlier["call_id"] if earlier else "cm-" + secrets.token_hex(12)
    tag = earlier["tag"] if earlier else secrets.token_hex(6)
    to = earlier["to"] if earlier else f'<{step["uri"]}>'
    headers = [
        f"Via: SIP/2.0/TCP {sip['advertise']}:5060;branch=z9hG4bK{secrets.token_hex(10)};rport",
        f'From: <{step.get("identity", sip["identity"])}>;tag={tag}', f"To: {to}", f"Call-ID: {call_id}",
        f"CSeq: {sequence} SUBSCRIBE", "Max-Forwards: 16", "Event: xcap-diff", "Accept: application/xcap-diff+xml",
        f"Expires: {step.get('expires', 300)}",
        f'Contact: <sip:{contact_user}@{sip["advertise"]}:5070;transport=tcp>;+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mcptt"',
        "P-Preferred-Service: urn:urn-7:3gpp-service.ims.icsi.mcptt",
    ] + [f"{k}: {v}" for k, v in (step.get("headers") or {}).items()]
    if earlier and earlier["routes"]:
        headers.append("Route: " + ", ".join(earlier["routes"]))
    if kind:
        headers.append(f"Content-Type: {kind}")
    def send(extra=None):
        lines = [f"SUBSCRIBE {uri} SIP/2.0"] + headers + ([extra] if extra else [])
        payload = body.encode()
        sock.sendall(("\r\n".join(lines) + f"\r\nContent-Length: {len(payload)}\r\n\r\n").encode() + payload)
        return receive()
    sent = time.time()
    code, fields = send()
    if code in (401, 407):
        sequence += 1
        headers = [h if not h.startswith("CSeq:") else f"CSeq: {sequence} SUBSCRIBE" for h in headers]
        headers = [h if not h.startswith("Via:") else f"Via: SIP/2.0/TCP {sip['advertise']}:5060;branch=z9hG4bK{secrets.token_hex(10)};rport" for h in headers]
        code, fields = send(digest(code, fields, "SUBSCRIBE", uri))
    if code < 300 and not earlier:
        target = re.search(r"<([^>]+)>", get(fields, "contact") or f"<{uri}>")[1]
        routes = [v for k, v in fields if k.lower() == "record-route"][::-1]
        dialogs[step["name"]] = dict(target=target, call_id=call_id, tag=tag, to=get(fields, "to"), routes=routes)
    results.append(dict(name=step["name"], status=code, sent=sent, call_id=call_id, expires=get(fields, "expires"),
                        warning=get(fields, "warning")))
    time.sleep(step.get("wait", 3))
# Read what else comes on the connection for a moment (NOTIFYs on it are answered), then end the subscriptions.
sock.settimeout(1)
end = time.time() + 4
while time.time() < end:
    try:
        receive()
    except Exception:
        pass
print(json.dumps(dict(results=results, notifies=notifies, user=oauth["username"])))
"""
)
