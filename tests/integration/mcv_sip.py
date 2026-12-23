#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""The crafted UA of the active MCVideo and MCPTT server probes (mcv_conformance.py, mcp_conformance.py): a script
that runs in the lab's probe container (python3 -c SCRIPT, stdlib only, the job of steps as JSON on stdin) and prints
one JSON document: every SIP message and media plane control packet (MCVideo transmission control, MCPTT floor
control) it sent and received, with timestamps, and the outcome of each step.

Service: the job's "service" ("mcvideo", the default, or "mcptt"; a UA spec may set its own) selects the ICSI and
feature tag (urn:urn-7:3gpp-service.ims.icsi.mcvideo / +g.3gpp.mcvideo or ...icsi.mcptt / +g.3gpp.mcptt), the
service's info body (application/vnd.3gpp.mcvideo-info+xml <mcvideoinfo>, or application/vnd.3gpp.mcptt-info+xml
<mcpttinfo>, TS 24.379 annex F.1), the PSI and MC service ID of the user's configuration, the presence namespace of the
affiliation (urn:3gpp:ns:mcvideoPresInfo:1.0 / mcpttPresInfo:1.0), the SDP (MCVideo: audio, video and
"m=application <port> udp MCVideo" with mc_transmission_ssrc; MCPTT: audio and "m=application <port> udp MCPTT" with
mc_floor_ssrc, TS 24.380 clause 14) and the codec of the media plane control channel (mcv_tc.py TS 24.581 MCVx,
mcp_fc.py TS 24.380 MCPT/MCPC). Below, "the service's" means that choice; the text names the MCVideo form.

The UAs of a job are probe users of the lab (mcv_lab.py: probe-a, probe-b, probe-c, probe-n), each with its own SIP
connection to the SIP core (TCP 5060 of the debug-SIP lab), its own listening port for the requests the SIP core
brings it (its registered Contact), and its media ports. Before the steps each UA, as the real client does
(openmcx-client mcvideo/service.cpp):
  1. signs in at the IdMS (OIDC authorization code with PKCE) for an access token;
  2. REGISTERs with SIP digest (TS 24.229; the Contact with the MCVideo feature tags);
  3. authorises for the MCVideo service with a PUBLISH of poc-settings to the MCVideo PSI carrying the access token and
     client ID in application/vnd.3gpp.mcvideo-info+xml and its answer mode in application/poc-settings+xml
     (TS 24.281 clause 7.2.2; the server's clause 7.3.3);
  4. affiliates to the groups the job names (PUBLISH presence, TS 24.281 clause 8.2.1.2);
and after them ends what is left: BYE to the confirmed INVITE dialogs, the service log-off (PUBLISH Expires 0 with
SIP-If-Match, clause 7.3.5) and the de-registration (REGISTER Expires 0).

Job (JSON):
  {"service": "mcvideo" | "mcptt" | "mcdata",
   "uas": {"A": {"user": "probe-a", "service": <the job's>, "register": true, "authorize": true, "affiliate": ["sip:operations@mcx.test"],
                 "answer_mode": "automatic", "csk": "<base64 I_MESSAGE>", "direct": "mcvideo-server:5060"}, ...},
  ("direct": the UA's requests go over its own TCP connection to that host and port, without a Route to the SIP core:
   a crafted peer MCVideo function, e.g. "token": false, "register": false, "authorize": false.)
  ("no_487": true, this UA answers a CANCEL 200 but never sends the 487 of the cancelled INVITE.)
  ("ok_after_cancel": true, this UA answers a CANCEL 200 and its INVITE still with the rule's final response (a 200
   (OK) that crosses the CANCEL, RFC 3261 section 9.2: the dialog is established all the same).)
  ("prack_delay": s, the PRACK of a reliable provisional response to this UA's INVITE sent that much later; default
   at once.)
  ("csk", protected lab only, mcv_keys.Csk.upload: the authorisation PUBLISH also carries it as application/mikey, the
   CSK upload of TS 33.180 clause 9.2.1.3; the access token and client ID stay in the clear.)
   "steps": [ {"do": ..., "ua": "A", "name": ...}, ... ], "teardown": true}

Steps ("ua" names the UA, "name" names the step's transaction or dialog for later steps and for the checks):
  request   {"method", "uri" | "dialog", "headers": {name: value or null (omit)}, "omit": [names],
             "parts": [[content type, text], ...] | "body" + "content_type", "sdp": {} (an SDP offer as first part),
             "wait": "final" | "provisional" | "none", "timeout": s, "ack": true, "auth": true, "request_uri": ...}
            Out of dialog: To is the "to" (default the URI), a new Call-ID. In the dialog of an earlier step or of a
            received request ("dialog"): its route set, remote target, tags and next CSeq. INVITE 2xx are ACKed (unless
            "ack": false), non-2xx finals too (RFC 3261 17.1.1.3); a 2xx to INVITE, SUBSCRIBE or REFER makes a dialog.
            "direct": "host:port" sends an out-of-dialog non-INVITE request (and the requests in the dialog it makes)
            straight to that server over a connection of its own, without the SIP core's Route: the UA plays another
            server of the system (a peer the server's configuration names by the probe container's host).
  cancel    {"of": <INVITE step>}  CANCEL of a pending INVITE (same branch).
  ack       {"of": <INVITE step>}  ACK of a 2xx the step left unacknowledged ("ack": false).
  await     {"of": <step>, "timeout"}  wait for the final response of a step sent with "wait": "none"/"provisional".
  expect    {"method", "match": regex, "timeout", "name"}  wait for a received request not claimed yet (its dialog
            gets the name); "absent": true: pass when none arrives (the step's outcome says which).
  rules     {"rules": [rule, ...]}  how the UA answers the requests it receives from now on (first match wins; the
            defaults answer INVITE 200 with an SDP answer and everything else 200). A rule: {"method", "match": regex,
            "count": n, "status": int | null (no answer), "reason", "warning": "<code> <agent> \"text\"",
            "headers": {}, "parts" | "body", "sdp": true, "delay": s, "provisional": [180, {"status": 183,
            "headers": {...}, "parts": [...]}, ...]}.
  tc        {"dialog", "msg": message name (mcv_tc.TYPES; MCPTT: mcp_fc.TYPES, e.g. "Floor Request"), "fields": [[field name or ID, value], ...] (a value
             {"hex": "..."}: those octets as the field's value; {"copy": "<tc_wait step>"}: the same field's octets in the
             message that step received), "ack": false,
             "ssrc": n, "raw_hex": "...", "to": "control" | "video" | "audio"} a transmission control message to the
            server's media plane control port (its SDP of the dialog). The SSRC is by default the server's
            mc_transmission_ssrc (MCPTT: mc_floor_ssrc) of the dialog's SDP, as the real client sends it (the server
            drops others), else this UA's own (an MCPTT offer or answer without mc_floor_ssrc: no multiplexing, TS 24.380
            clause 4.3.3.1).
  tc_wait   {"dialog", "msg", "timeout", "since": "step" | "dialog"}  wait for a received transmission control message.
  rtp       {"dialog", "kind": "video" | "audio", "count", "interval", "ssrc": n | "granted", "payload_hex"}  dummy RTP to the
            server's media port (SSRC: this UA's a=ssrc, or the one the dialog's last Transmission Granted assigned;
            MCPTT: kind "audio", the last Floor Granted's Audio SSRC of Granted Participant; "payload_hex": the
            payload of every packet, by default an H.264 header and random octets).
  http      {"method", "url": "content:/..." | "msgstore:/..." | absolute, "token": true, "headers", "parts" | "body",
             "content_type"}  an HTTPS request of the UA (MCData: content server, message store); {{http:<step>:location}},
             {{json:<step>:a.0.b}} give a header field or JSON member of its response to later steps.
  msrp_send, msrp_wait, msrp_connect, msrp_close, msrp_rules {"status"}  the MSRP session of an MCData dialog
             (mcd_msrp.py; Agent.msrp).
  wait      {"seconds"}
Text placeholders (header values, bodies, URIs): {{token}}, {{client_id}}, {{mcvideo_id}}, {{mcptt_id}}, {{user_id}}
(the MC service ID of the UA's service), {{psi}} (its PSI), {{identity}},
{{ip}}, {{port}}, {{etag}} (the SIP-ETag of its service authorisation PUBLISH, e.g. for a log-off) of the step's UA; {{ua:B:mcvideo_id}} etc. of another UA; {{target:<step>}} the remote target
(Contact URI) of the dialog of a step of any UA (a group call's session identity). In a crafted SDP "fmtp" option
(offer or answer rule "sdp_options"): {{tc_ssrc}}, the dialog's own mc_transmission_ssrc (MCPTT: mc_floor_ssrc); {{xml:<step>:<tag>}} the
text of an element of the final response (or claimed request) of an earlier step.
{{tcf:<tc_wait step>:<field>}}: a field of the media plane control message a tc_wait step received (its "uri"
for a compound value, e.g. the MCPTT Session Identity of an MCPC Connect).

Specifications: TS 24.281 V19.6.0 (Rel-19) clauses 7.2, 8.2, 9.2, 10.2, 22; TS 24.581 V19.2.0 clause 9; TS 24.379
V19.7.0 (Rel-19) clauses 7.2, 9.2, 10.1, 11.1, annex F; TS 24.380 V19.2.0 clauses 8, 14; TS 24.229;
RFC 3261, RFC 3903, RFC 6665, RFC 3515, RFC 3550.
"""

from pathlib import Path

TC_SOURCE = (Path(__file__).resolve().parent / 'mcv_tc.py').read_text()
FC_SOURCE = (Path(__file__).resolve().parent / 'mcp_fc.py').read_text()
MSRP_SOURCE = (Path(__file__).resolve().parent / 'mcd_msrp.py').read_text()

UA = r'''
import base64, hashlib, http.client, json, re, secrets, socket, ssl, struct, sys, threading, time, traceback, types
import urllib.parse

# The media plane control codecs: mcv_tc.py (this script's head) for MCVideo, mcp_fc.py (FC_SOURCE) for MCPTT.
FC = types.ModuleType("mcp_fc")
sys.modules["mcp_fc"] = FC
exec(FC_SOURCE, FC.__dict__)
CODECS = {"mcvideo": types.SimpleNamespace(decode=decode, encode=encode, looks_like=looks_like), "mcptt": FC,
          "mcdata": types.SimpleNamespace(decode=lambda d: [], encode=None, looks_like=lambda d: False)}
# The service settings of a UA (job or UA spec "service"): TS 24.281 / TS 24.379 annex F.1, TS 24.229 ICSI and feature
# tags, the presence namespace of affiliation, the SDP of TS 24.581 / TS 24.380 clause 14.
SERVICES = {
    "mcvideo": dict(icsi="urn:urn-7:3gpp-service.ims.icsi.mcvideo", tag="+g.3gpp.mcvideo",
                    info="application/vnd.3gpp.mcvideo-info+xml", ns="urn:3gpp:ns:mcvideoInfo:1.0", x="mcvideo",
                    pres="urn:3gpp:ns:mcvideoPresInfo:1.0", control="MCVideo", ssrc_key="mc_transmission_ssrc",
                    granted="Transmission Granted", granted_audio="Audio SSRC of the Transmitting User",
                    granted_video="Video SSRC of the Transmitting User"),
    "mcptt": dict(icsi="urn:urn-7:3gpp-service.ims.icsi.mcptt", tag="+g.3gpp.mcptt",
                  info="application/vnd.3gpp.mcptt-info+xml", ns="urn:3gpp:ns:mcpttInfo:1.0", x="mcptt",
                  pres="urn:3gpp:ns:mcpttPresInfo:1.0", control="MCPTT", ssrc_key="mc_floor_ssrc",
                  granted="Floor Granted", granted_audio="Audio SSRC of Granted Participant", granted_video=None),
    # TS 24.282 annex D.1, clause 8.4 (affiliation), TS 24.229; its media is MSRP (mcd_msrp.py), no control channel
    "mcdata": dict(icsi="urn:urn-7:3gpp-service.ims.icsi.mcdata", tag="+g.3gpp.mcdata",
                   info="application/vnd.3gpp.mcdata-info+xml", ns="urn:3gpp:ns:mcdataInfo:1.0", x="mcdata",
                   pres="urn:3gpp:ns:mcdataPresInfo:1.0", control="MCData", ssrc_key="no_ssrc", granted=None,
                   granted_audio=None, granted_video=None),
}

job = json.load(sys.stdin)
LOCK = threading.RLock()
LOG, STEPS, ERRORS = [], {}, []
SEQ = [0]
SCOPE = ("openid 3gpp:mc:ptt_service 3gpp:mc:ptt_config_management_service 3gpp:mc:ptt_group_management_service "
         "3gpp:mc:video_service 3gpp:mc:video_config_management_service 3gpp:mc:video_group_management_service "
         "3gpp:mc:location_management_service")
SCOPE_MCDATA = ("openid 3gpp:mc:ptt_service 3gpp:mc:ptt_config_management_service 3gpp:mc:ptt_group_management_service "
                "3gpp:mc:data_service 3gpp:mc:data_config_management_service 3gpp:mc:data_group_management_service "
                "3gpp:mc:location_management_service")
COMPACT = {"i": "call-id", "f": "from", "t": "to", "v": "via", "m": "contact", "l": "content-length",
           "c": "content-type", "k": "supported", "o": "event", "r": "refer-to", "b": "referred-by", "x": "session-expires"}

def record(**entry):
    with LOCK:
        SEQ[0] += 1
        entry["id"] = SEQ[0]
        entry.setdefault("t", time.time())
        LOG.append(entry)
        return entry["id"]

def parse(raw):
    head, _, body = raw.partition("\r\n\r\n")
    lines = head.split("\r\n")
    fields = []
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            k = k.strip().lower()
            fields.append((COMPACT.get(k, k), v.strip()))
    m = dict(start=lines[0], fields=fields, body=body, raw=raw)
    if lines[0].startswith("SIP/2.0"):
        m["status"] = int(lines[0].split()[1])
        m["method"] = None
    else:
        m["method"], m["uri"] = lines[0].split()[0], lines[0].split()[1]
        m["status"] = None
    m["cseq"] = get(m, "cseq")
    m["call_id"] = get(m, "call-id")
    return m

def get(m, name):
    return next((v for k, v in m["fields"] if k == name), "")

def get_all(m, name):
    return [v for k, v in m["fields"] if k == name]

def tag_of(value):
    found = re.search(r";\s*tag=([^;>\s]+)", value)
    return found[1] if found else ""

def uri_of(value):
    found = re.search(r"<([^>]+)>", value)
    return found[1] if found else value.split(";")[0].strip()

def parts_of(m):
    kind = get(m, "content-type")
    if not kind.lower().startswith("multipart/"):
        return [(kind.split(";")[0].strip().lower(), m["body"])] if m["body"] else []
    boundary = re.search(r'boundary="?([^";]+)', kind)[1]
    out = []
    for chunk in m["body"].split("--" + boundary)[1:]:
        if chunk.startswith("--"):
            break
        head, _, text = chunk.lstrip("\r\n").partition("\r\n\r\n")
        found = re.search(r"(?im)^content-type:\s*([^;\r\n]+)", head)
        out.append(((found[1] if found else "").strip().lower(), text.rstrip("\r\n")))
    return out

def sdp_media(text):
    """The media of an SDP: {"address", "audio": port, "video": port, "control": port, "fmtp": text}."""
    out, kind = {}, None
    for line in text.replace("\r\n", "\n").split("\n"):
        if line.startswith("c=") and "address" not in out:
            out["address"] = line.split()[-1]
        elif line.startswith("m="):
            words = line[2:].split()
            kind = "control" if words[0] == "application" else words[0]
            out[kind] = int(words[1])
        elif line.startswith("c=") and kind:
            out[kind + "_address"] = line.split()[-1]
        elif line.startswith("a=path:"):
            out["path"] = line[7:].strip()
        elif line.startswith("a=setup:"):
            out["setup"] = line[8:].strip()
        elif line.startswith(("a=ice-ufrag:", "a=ice-pwd:", "a=candidate:")) and kind == "message":
            key, _, value = line[2:].partition(":")
            out.setdefault("ice", {}).setdefault(key, []).append(value.strip())
        elif line.startswith("a=fmtp:MCVideo") or line.startswith("a=fmtp:MCPTT"):
            out["fmtp"] = line.split(" ", 1)[1] if " " in line else ""
    return out


class Conn:
    """A TCP connection carrying SIP; every message read goes to handler(message, conn)."""
    def __init__(self, sock, ua, label):
        self.sock, self.ua, self.label, self.buffer = sock, ua, label, b""
        self.wlock = threading.Lock()
        threading.Thread(target=self.read, daemon=True).start()

    def send(self, text, step=None, note=None):
        data = text.encode("utf-8", "surrogateescape")
        with self.wlock:
            self.sock.sendall(data)
        return record(kind="sip", ua=self.ua.name, dir="out", conn=self.label, step=step, text=text, note=note)

    def read(self):
        while True:
            try:
                chunk = self.sock.recv(65536)
            except OSError:
                return
            if not chunk:
                return
            self.buffer += chunk
            while True:
                stripped = self.buffer.lstrip(b"\r\n")
                if stripped != self.buffer:
                    self.buffer = stripped
                end = self.buffer.find(b"\r\n\r\n")
                if end < 0:
                    break
                head = self.buffer[:end].decode("utf-8", "surrogateescape")
                found = re.search(r"(?im)^(?:content-length|l)\s*:\s*(\d+)", head)
                length = int(found[1]) if found else 0
                if len(self.buffer) < end + 4 + length:
                    break
                raw = self.buffer[: end + 4 + length].decode("utf-8", "surrogateescape")
                self.buffer = self.buffer[end + 4 + length :]
                try:
                    m = parse(raw)
                    m["log"] = record(kind="sip", ua=self.ua.name, dir="in", conn=self.label, text=raw)
                    self.ua.on_message(m, self)
                except Exception:
                    ERRORS.append(f"{self.ua.name}: " + traceback.format_exc()[-1500:])


class Media:
    """The media ports of one dialog: audio, video, media plane control (UDP); the received control packets."""
    def __init__(self, ua, port):
        self.ua, self.ports = ua, dict(audio=port, video=port + 2, control=port + 4)
        self.ssrc = dict(audio=secrets.randbits(32), video=secrets.randbits(32), control=secrets.randbits(32))
        self.remote, self.received, self.sockets = {}, [], {}
        for kind, number in self.ports.items():
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(("0.0.0.0", number))
            self.sockets[kind] = s
        for kind in ("control", "video", "audio"):
            threading.Thread(target=self.listen, args=(kind,), daemon=True).start()
        for kind in ("audio", "video"):  # RTCP ports (rtp + 1)
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(("0.0.0.0", self.ports[kind] + 1))
            self.sockets[kind + "_rtcp"] = s
            threading.Thread(target=self.listen, args=(kind + "_rtcp",), daemon=True).start()

    def listen(self, kind):
        s = self.sockets[kind]
        counted = 0
        while True:
            try:
                data, source = s.recvfrom(65536)
            except OSError:
                return
            codec = self.ua.codec
            if kind == "control" or (kind.endswith("_rtcp") and codec.looks_like(data)):
                try:
                    messages = codec.decode(data)
                except Exception:
                    messages = []
                for msg in messages or [None]:
                    entry = dict(kind="tc", ua=self.ua.name, dir="in", port=kind, source=f"{source[0]}:{source[1]}",
                                 hex=data.hex(), t=time.time())
                    if msg is not None:
                        entry.update(msg=msg.name, app=msg.app, subtype=msg.subtype, ssrc=msg.ssrc,
                                     ack_requested=msg.ack_requested, fields=tc_fields(msg))
                    entry["log"] = record(**entry)
                    with LOCK:
                        self.received.append(entry)
            elif counted < 3 or counted % 100 == 0:  # media: a few records only
                record(kind="media", ua=self.ua.name, dir="in", port=kind, source=f"{source[0]}:{source[1]}",
                       size=len(data), count=counted + 1)
            counted += 1 if kind in ("audio", "video") else 0

    def sdp(self, ip, options=None):
        o = options or {}
        if "raw" in o:
            return o["raw"]
        svc = self.ua.svc
        fmtp = o.get("fmtp", f"{svc['ssrc_key']}={self.ssrc['control']};mc_queueing")
        if fmtp is not None:  # {{tc_ssrc}}: this dialog's own mc_transmission_ssrc (mc_floor_ssrc) in a crafted fmtp
            fmtp = fmtp.replace("{{tc_ssrc}}", str(self.ssrc["control"]))
        # MCPTT has no video section (TS 24.379 clause 6.2.1); "video": true adds one anyway (a bad offer)
        omit = list(o.get("omit_media", []))
        if self.ua.service != "mcvideo" and not o.get("video"):
            omit.append("video")
        cname = self.ua.service
        lines = ["v=0", f"o=- {int(time.time())} 1 IN IP4 {ip}", f"s={svc['control']}", f"c=IN IP4 {ip}", "t=0 0"]
        profile = o.get("profile", "RTP/AVP")  # "RTP/SAVP": protected media (protected lab)
        if "audio" not in omit:
            lines += [f"m=audio {self.ports['audio']} {profile} 96", "a=rtpmap:96 AMR-WB/16000/1",
                      "a=fmtp:96 octet-align=0;mode-change-capability=2;max-red=0", "a=ptime:20", "a=maxptime:240",
                      o.get("audio_direction", "a=sendrecv"), f"a=rtcp:{self.ports['audio'] + 1}",
                      f"a=ssrc:{self.ssrc['audio']} cname:{cname}"] + list(o.get("audio_extra", []))
        if "video" not in omit:
            lines += [f"m=video {self.ports['video']} {profile} 97", "a=rtpmap:97 H264/90000",
                      "a=fmtp:97 profile-level-id=42e01f;packetization-mode=1",
                      o.get("video_direction", "a=sendrecv"), f"a=rtcp:{self.ports['video'] + 1}",
                      f"a=ssrc:{self.ssrc['video']} cname:{cname}"]
        if "control" not in omit:
            lines += [f"m=application {self.ports['control']} udp {svc['control']}"]
            if fmtp is not None and (fmtp or self.ua.service == "mcvideo"):
                lines.append(f"a=fmtp:{svc['control']} {fmtp}")
        lines += o.get("extra", [])
        return "\r\n".join(lines) + "\r\n"

    def send_tc(self, step):
        to = step.get("to", "control")
        address = self.remote.get(to + "_address") or self.remote.get("address")
        port = self.remote.get(to)
        if not address or not port:
            raise RuntimeError(f"no remote {to} port in the dialog's SDP")
        if step.get("raw_hex"):
            data = bytes.fromhex(step["raw_hex"])
        else:
            # a value {"hex": "..."} is sent as those octets (e.g. a crafted Track Info field)
            # a value {"copy": "<tc_wait step>"} is the same field's octets in the message that step received (e.g.
            # a crafted controlling function answering with the Track Info of the request it got)
            def value(k, v):
                if isinstance(v, dict) and "hex" in v:
                    return bytes.fromhex(v["hex"])
                if isinstance(v, dict) and "copy" in v:
                    with LOCK:
                        log = (STEPS.get(v["copy"]) or {}).get("tc")
                        got = next((e for e in LOG if e.get("id") == log), None)
                    found = next((m for m in self.ua.codec.decode(bytes.fromhex(got["hex"])) if m.field(k) is not None),
                                 None) if got else None
                    if found is None:
                        raise RuntimeError(f"no {k} in the message of step {v['copy']}")
                    return found.field(k).raw
                return v
            fields = [(k, value(k, v)) for k, v in step.get("fields", [])]
            # The SSRC of a client's transmission control message: the server's "mc_transmission_ssrc" of its SDP
            # (what the real client sends and the server checks), else this UA's own; "ssrc" overrides it. MCPTT: the
            # server's "mc_floor_ssrc" (multiplexing, TS 24.380 clause 4.3.3.1), else this UA's own SSRC.
            found = re.search(self.ua.svc["ssrc_key"] + r"=(\d+)", self.remote.get("fmtp") or "")
            ssrc = step.get("ssrc", int(found[1]) if found else self.ssrc["control"])
            data = self.ua.codec.encode(step["msg"], fields, ssrc=ssrc, ack=step.get("ack", False))
        self.sockets["control"].sendto(data, (address, port))
        entry = dict(kind="tc", ua=self.ua.name, dir="out", port=to, dest=f"{address}:{port}", hex=data.hex(),
                     step=step.get("name"))
        try:
            msg = self.ua.codec.decode(data)[0]
            entry.update(msg=msg.name, app=msg.app, subtype=msg.subtype, ssrc=msg.ssrc, fields=tc_fields(msg))
        except Exception:
            pass
        return record(**entry)

    def send_rtp(self, step):
        kind = step.get("kind", "video")
        address = self.remote.get(kind + "_address") or self.remote.get("address")
        port = self.remote.get(kind)
        pt = 97 if kind == "video" else 96
        seq, stamp = secrets.randbits(16), secrets.randbits(32)
        # "ssrc": a number, or "granted": the SSRC the last Transmission Granted of this dialog assigned (TS 24.581
        # clause 9.2.5, its Audio / Video SSRC of the Transmitting User field); default this UA's own a=ssrc.
        ssrc = step.get("ssrc", self.ssrc[kind])
        if ssrc == "granted":
            svc = self.ua.svc
            field = svc["granted_video"] if kind == "video" else svc["granted_audio"]
            with LOCK:
                grants = [e for e in self.received if e.get("msg") == svc["granted"]]
            values = [f[1] for f in (grants[-1].get("fields") or []) if f[0] == field] if grants else []
            ssrc = values[0] if values else self.ssrc[kind]
        for n in range(step.get("count", 25)):
            # an H.264 IDR NAL unit header; "payload_hex": that payload instead (e.g. a valid AMR-WB frame for MCPTT)
            payload = (bytes.fromhex(step["payload_hex"]) if step.get("payload_hex")
                       else bytes([0x65]) + secrets.token_bytes(step.get("size", 200)))
            header = struct.pack("!BBHII", 0x80, 0x80 | pt if n == step.get("count", 25) - 1 else pt, (seq + n) & 0xFFFF,
                                 (stamp + n * 3000) & 0xFFFFFFFF, ssrc)
            self.sockets[kind].sendto(header + payload, (address, port))
            time.sleep(step.get("interval", 0.04))
        return record(kind="media", ua=self.ua.name, dir="out", port=kind, dest=f"{address}:{port}",
                      count=step.get("count", 25), step=step.get("name"), ssrc=ssrc)


def tc_fields(msg):
    out = []
    for f in msg.fields:
        value = f.value
        out.append([f.name, value if isinstance(value, (int, str, dict, list)) else str(value), f.raw.hex()])
    return out


def signin(cfg, scope=SCOPE):
    context = ssl.create_default_context(cafile=cfg["tls"]["ca_file"])
    def call(method, url, body=None, headers=None):
        u = urllib.parse.urlsplit(url)
        c = http.client.HTTPSConnection(u.hostname, u.port or 443, context=context, timeout=15)
        c.request(method, u.path + ("?" + u.query if u.query else ""), body=body, headers=headers or {})
        r = c.getresponse()
        out = (r.status, {k.lower(): v for k, v in r.getheaders()}, r.read())
        c.close()
        return out
    oauth = cfg["oauth"]
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    query = urllib.parse.urlencode({"response_type": "code", "client_id": oauth["client_id"],
        "redirect_uri": oauth["redirect_uri"], "scope": scope, "state": secrets.token_hex(8),
        "nonce": secrets.token_hex(8), "code_challenge": challenge, "acr_values": "3gpp:acr:password",
        "code_challenge_method": "S256"})
    answer = call("GET", oauth["issuer"] + "/authorize?" + query, headers={"Accept": "application/json"})
    request_id = json.loads(answer[2])["request_id"]
    form = {"Content-Type": "application/x-www-form-urlencoded"}
    location = call("POST", oauth["issuer"] + "/login", urllib.parse.urlencode({"request_id": request_id,
        "username": oauth["username"], "password": oauth["password"]}), form)[1]["location"]
    code = urllib.parse.parse_qs(urllib.parse.urlsplit(location).query)["code"][0]
    return json.loads(call("POST", oauth["issuer"] + "/token", urllib.parse.urlencode({
        "grant_type": "authorization_code", "client_id": oauth["client_id"], "redirect_uri": oauth["redirect_uri"],
        "code": code, "code_verifier": verifier}), form)[2])["access_token"]


DEFAULT_RULES = [dict(method="INVITE", status=200, sdp=True), dict(method="*", status=200)]


class Agent:
    def __init__(self, name, spec, index):
        self.name, self.spec = name, spec
        self.user = spec["user"]
        self.cfg = json.load(open(f"/config/{self.user}.json"))
        sip = self.cfg["sip"]
        self.identity, self.username, self.password = sip["identity"], sip["username"], sip["password"]
        self.domain = self.identity.split("@", 1)[1]
        self.service = spec.get("service") or job.get("service") or "mcvideo"
        self.svc, self.codec = SERVICES[self.service], CODECS[self.service]
        self.mcvideo_id = (self.cfg.get("mcvideo") or {}).get("user_id", "")
        self.mcptt_id = self.cfg["mcptt"]["user_id"]
        self.mcdata_id = (self.cfg.get("mcdata") or {}).get("user_id", "")
        self.client_id = spec.get("client_id") or self.cfg["mcptt"]["client_id"]
        self.user_id = self.cfg[self.service]["user_id"]
        self.psi = self.cfg[self.service]["service_uri"]
        self.ip = socket.gethostbyname(socket.gethostname())
        self.port = 5071 + index
        self.media_base = 20000 + 1000 * index
        self.media_count = 0
        self.token = None
        self.pending = {}            # (call-id, cseq number, method) -> {"responses": [...], "event", "final"}
        self.dialogs = {}            # call-id -> dialog
        self.names = {}              # name -> call-id
        self.incoming = []           # received requests
        self.rules = [dict(r) for r in DEFAULT_RULES]
        self.etag = ""
        self.cseq = secrets.randbelow(10000) + 1
        self.nonce = {}
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("0.0.0.0", self.port))
        listener.listen(16)
        self.listener = listener
        self.directs = {}
        threading.Thread(target=self.accept, daemon=True).start()
        # "direct": "host:port" sends this UA's requests straight to that server instead of through the SIP core (a
        # crafted peer MCVideo function of a variant lab: its requests must come from its own address, without Route)
        self.direct = spec.get("direct")
        host, _, port = (self.direct or "sip-core:5060").partition(":")
        self.core = Conn(socket.create_connection((host, int(port or 5060)), timeout=None), self, "core")

    def direct_conn(self, target):
        """A TCP connection of this UA straight to a server ("host:port"; step key "direct"), opened once."""
        if target not in self.directs:
            host, _, port = target.partition(":")
            self.directs[target] = Conn(socket.create_connection((host, int(port or 5060)), timeout=None), self,
                                        "direct-" + host)
        return self.directs[target]

    def accept(self):
        n = 0
        while True:
            conn, peer = self.listener.accept()
            n += 1
            Conn(conn, self, f"in{n}")

    def contact(self, extra=""):
        icsi = self.svc["icsi"].replace(":", "%3A")
        return f'<sip:{self.user}@{self.ip}:{self.port};transport=tcp>;{self.svc["tag"]};+g.3gpp.icsi-ref="{icsi}"{extra}'


    def media(self):
        port = self.media_base + 10 * self.media_count
        self.media_count += 1
        return MsrpMedia(self, port) if self.service == "mcdata" else Media(self, port)

    def fill(self, text):
        if not isinstance(text, str):
            return text
        values = dict(token=self.token or "", client_id=self.client_id, mcvideo_id=self.mcvideo_id,
                      mcptt_id=self.mcptt_id, mcdata_id=self.mcdata_id, user=self.user, user_id=self.user_id, identity=self.identity, ip=self.ip,
                      port=str(self.port), psi=self.psi, etag=self.etag)
        def other(found):
            agent = AGENTS[found[1]]
            return agent.fill("{{" + found[2] + "}}")
        def target(found):
            # {{target:<step>}}: the remote target (Contact URI) of the dialog a step made, of any UA (e.g. the session
            # identity of a group call, for a re-join or a conference subscription); unchanged when there is none
            for agent in AGENTS.values():
                d = agent.dialogs.get(agent.names.get(found[1], ""))
                if d and d.get("target"):
                    return d["target"]
            # an expect step whose request is not answered yet (a ringing invitation): the Contact URI of that
            # request
            step = STEPS.get(found[1]) or {}
            wanted = step.get("received") or step.get("final")   # final: the Contact of a response (REFER, TS 24.282 24.3.2.2.1)
            entry = next((e for e in LOG if e.get("id") == wanted and e.get("kind") == "sip"), None)
            contact = entry and re.search(r"(?im)^(?:contact|m)\s*:[^<\r\n]*<([^>]+)>", entry["text"])
            return contact[1] if contact else found[0]
        text = re.sub(r"\{\{target:([^}]+)\}\}", target, text)
        def element(found):
            # {{xml:<step>:<tag>}}: the text of the first element <tag> (namespace prefix ignored, child markup
            # dropped) in the final response of an earlier request step, or in the request an expect step claimed
            step = STEPS.get(found[1]) or {}
            wanted = step.get("final") or step.get("received")
            entry = next((e for e in LOG if e.get("id") == wanted and e.get("kind") == "sip"), None)
            tag = re.escape(found[2])
            hit = entry and re.search(rf"<(?:[\w.-]+:)?{tag}\b[^>]*>(.*?)</(?:[\w.-]+:)?{tag}>", entry["text"], re.S)
            return re.sub(r"<[^>]+>", "", hit[1]).strip() if hit else found[0]
        text = re.sub(r"\{\{xml:([^:}]+):([^}]+)\}\}", element, text)
        def tc_field(found):
            # {{tcf:<tc_wait step>:<field name>}}: a field's value in the media plane control message a tc_wait step
            # received (a dict value: its "uri", e.g. the MCPTT Session Identity of a pre-established session's Connect)
            entry = next((e for e in LOG if e.get("id") == (STEPS.get(found[1]) or {}).get("tc")), None)
            for name, value, _ in (entry or {}).get("fields") or []:
                if name == found[2]:
                    return str(value.get("uri", value) if isinstance(value, dict) else value)
            return found[0]
        text = re.sub(r"\{\{tcf:([^:}]+):([^}]+)\}\}", tc_field, text)
        def http_value(found):
            # {{http:<step>:<header>}}: a header field of an http step's response (e.g. location); {{json:<step>:a.0.b}}:
            # a member of its JSON body
            entry = next((e for e in LOG if e.get("id") == (STEPS.get(found[2]) or {}).get("http")), None)
            if entry is None:
                return found[0]
            if found[1] == "http":
                return entry["response_headers"].get(found[3].lower(), found[0])
            try:
                value = json.loads(bytes.fromhex(entry["response_hex"]))
                for key in found[3].split("."):
                    value = value[int(key)] if isinstance(value, list) else value[key]
                return str(value)
            except (KeyError, IndexError, ValueError, TypeError):
                return found[0]
        text = re.sub(r"\{\{(http|json):([^:}]+):([^}]+)\}\}", http_value, text)
        text = re.sub(r"\{\{ua:([^:}]+):([a-z_]+)\}\}", other, text)
        return re.sub(r"\{\{([a-z_]+)\}\}", lambda f: values.get(f[1], f[0]), text)

    # --------------------------------------------------------------------------
    def on_message(self, m, conn):
        if m["status"] is not None:
            number, method = m["cseq"].split()[0], m["cseq"].split()[-1]
            with LOCK:
                p = self.pending.get((m["call_id"], number, method))
            if p is not None:
                p["responses"].append(m)
                if m["status"] >= 200:
                    p["final"] = m
                p["event"].set()
            if method == "INVITE" and 100 < m["status"] < 200 and "100rel" in get(m, "require") and get(m, "rseq"):
                # "prack_delay" (UA spec, seconds): the PRACK sent that much later (RFC 3262 section 4 sets no time),
                # e.g. to see whether a UAS holds its 2xx until the PRACK of a reliable provisional response
                delay = float(self.spec.get("prack_delay") or 0)
                if delay:
                    threading.Timer(delay, self.prack, (m,)).start()
                else:
                    self.prack(m)
            if method == "PRACK" and m["status"] in (401, 407):
                sent = self.pracks.pop((m["call_id"], number), None)
                if sent is not None and not sent[2]:
                    self.prack(sent[0], auth=self.authorization(m, "PRACK", sent[1]))
            return
        self.on_request(m, conn)

    def prack(self, m, auth=None):
        """RFC 3262 section 4: the PRACK of a reliable provisional response to this UA's INVITE or re-INVITE (RAck: its
        RSeq, the INVITE's CSeq), in the (early) dialog the response names; a digest challenge to it is answered once
        (auth: the credentials header)."""
        if not hasattr(self, "pracks"):
            self.pracks = {}
        dialog = self.dialogs.get(m["call_id"])
        if dialog is None:
            return
        dialog["cseq"] += 1
        if dialog.get("pending"):
            routes = [x.strip() for r in get_all(m, "record-route") for x in r.split(",")][::-1]
            target = uri_of(get(m, "contact")) or dialog["target"]
        else:
            routes, target = dialog["routes"], dialog["target"]
        lines = [f"PRACK {target} SIP/2.0",
                 f"Via: SIP/2.0/TCP {self.ip}:{self.port};branch=z9hG4bK{secrets.token_hex(10)};rport",
                 "Max-Forwards: 70"] + [f"Route: {r}" for r in routes]
        lines += [f"From: {get(m, 'from')}", f"To: {get(m, 'to')}", f"Call-ID: {m['call_id']}",
                  f"CSeq: {dialog['cseq']} PRACK", f"RAck: {get(m, 'rseq')} {m['cseq']}"]
        if auth:
            lines.append(f"{auth[0]}: {auth[1]}")
        lines.append("Content-Length: 0")
        self.pracks[(m["call_id"], str(dialog["cseq"]))] = (m, target, auth is not None)
        self.core.send("\r\n".join(lines) + "\r\n\r\n", note="PRACK")

    def respond(self, m, conn, status, reason=None, headers=None, parts=None, body=None, content_type=None,
                local_tag=None):
        reasons = {100: "Trying", 180: "Ringing", 183: "Session Progress", 200: "OK", 202: "Accepted",
                   400: "Bad Request", 403: "Forbidden", 404: "Not Found", 480: "Temporarily Unavailable",
                   481: "Call/Transaction Does Not Exist", 486: "Busy Here", 487: "Request Terminated",
                   488: "Not Acceptable Here", 500: "Server Internal Error", 603: "Decline"}
        lines = [f"SIP/2.0 {status} {reason or reasons.get(status, 'Status')}"]
        lines += [f"Via: {v}" for v in get_all(m, "via")]
        lines.append(f"From: {get(m, 'from')}")
        to = get(m, "to")
        if status > 100 and not tag_of(to):
            to += f";tag={local_tag or secrets.token_hex(6)}"
        lines += [f"To: {to}", f"Call-ID: {m['call_id']}", f"CSeq: {m['cseq']}"]
        if 200 <= status < 300 or (m["method"] == "INVITE" and 100 < status < 200):
            lines += [f"Record-Route: {v}" for v in get_all(m, "record-route")]
            if m["method"] in ("INVITE", "SUBSCRIBE", "REFER", "UPDATE") and "Contact" not in (headers or {}):
                lines.append(f"Contact: {self.contact()}")
        extra = dict(headers or {})
        for k, v in extra.items():
            if v is not None:
                lines.append(f"{k}: {self.fill(v)}")
        kind, text = self.body(parts, body, content_type)
        if kind:
            lines.append(f"Content-Type: {kind}")
        payload = text.encode("utf-8", "surrogateescape")
        conn.send("\r\n".join(lines) + f"\r\nContent-Length: {len(payload)}\r\n\r\n" + text, note=f"answer {m['method']}")
        return to

    def body(self, parts, body, content_type):
        # a body {"hex": "..."}: those octets (the MCData signalling and payload types are not text)
        octets = lambda b: bytes.fromhex(b["hex"]).decode("utf-8", "surrogateescape") if isinstance(b, dict) else b
        if body is not None:
            return content_type, self.fill(octets(body))
        parts = [(t, self.fill(octets(b))) for t, b in (parts or [])]
        if not parts:
            return None, ""
        if len(parts) == 1:
            return parts[0]
        boundary = "mcvp-" + secrets.token_hex(8)
        text = "".join(f"--{boundary}\r\nContent-Type: {t}\r\n\r\n{b}\r\n" for t, b in parts) + f"--{boundary}--\r\n"
        return f"multipart/mixed; boundary={boundary}", text

    def on_request(self, m, conn):
        method = m["method"]
        entry = dict(message=m, conn=conn, claimed=None, answered=None, time=time.time())
        with LOCK:
            self.incoming.append(entry)
        if method == "ACK":
            d = self.dialogs.get(m["call_id"])
            if d:
                d["confirmed"] = True
            return
        if method == "CANCEL":
            self.respond(m, conn, 200)
            if self.spec.get("ok_after_cancel"):
                return
            with LOCK:
                pending = [e for e in self.incoming if e["message"]["method"] == "INVITE"
                           and e["message"]["call_id"] == m["call_id"] and not e.get("final_sent")]
            for e in pending:
                e["final_sent"] = True
                e["cancelled"] = True
                # UA spec "no_487": the CANCEL is answered 200 but the INVITE never gets its 487 (a client that does
                # not end the cancelled INVITE transaction, TS 24.379 clause 11.1.1.4.2 step 8 d))
                if not self.spec.get("no_487"):
                    self.respond(e["message"], e["conn"], 487, local_tag=e.get("tag"))
            return
        rule = None
        with LOCK:
            for r in self.rules:
                if r.get("method", "*") not in ("*", method):
                    continue
                if r.get("match") and not re.search(r["match"], m["raw"], re.S):
                    continue
                if r.get("count") is not None:
                    if r["count"] <= 0:
                        continue
                    r["count"] -= 1
                rule = r
                break
        rule = rule or dict(status=200)
        entry["rule"] = {k: v for k, v in rule.items() if k != "count"}
        threading.Thread(target=self.answer, args=(entry, rule), daemon=True).start()

    def answer(self, entry, rule):
        m, conn = entry["message"], entry["conn"]
        method = m["method"]
        tag = tag_of(get(m, "to")) or secrets.token_hex(6)
        entry["tag"] = tag
        try:
            for code in rule.get("provisional", []):
                # an int, or {"status": 183, "headers": {...}} (e.g. Require: 100rel, RSeq, P-Answer-State)
                if isinstance(code, dict):
                    # "parts": a body of the provisional response (e.g. an mcvideo-info, TS 24.281 6.3.2.2.4.1)
                    self.respond(m, conn, code["status"], headers=code.get("headers"), parts=code.get("parts"),
                                 local_tag=tag)
                else:
                    self.respond(m, conn, code, local_tag=tag)
            if rule.get("delay"):
                time.sleep(rule["delay"])
            status = rule.get("status", 200)
            if status is None or entry.get("final_sent"):
                return
            entry["final_sent"] = True
            headers = dict(rule.get("headers") or {})
            if rule.get("warning"):
                headers["Warning"] = rule["warning"]
            parts, body = rule.get("parts"), rule.get("body")
            existing = self.dialogs.get(m["call_id"])
            offer_sdp = next((b for t, b in parts_of(m) if t == "application/sdp"), "")
            if method == "UPDATE" and 200 <= status < 300 and offer_sdp and rule.get("sdp", True) and body is None:
                # RFC 3311 section 5.2: an UPDATE with an offer (the Resource-Priority correction of TS 24.281 clause
                # 6.3.3.1.7) is answered with this UA's media
                media = (existing or {}).get("media") or self.media()
                media.remote.update(sdp_media(offer_sdp))
                parts = [("application/sdp", media.sdp(self.ip, dict(rule.get("sdp_options") or {})))] + list(parts or [])
            if method == "INVITE" and 200 <= status < 300:
                media = existing["media"] if existing else self.media()
                offer = next((b for t, b in parts_of(m) if t == "application/sdp"), "")
                media.remote.update(sdp_media(offer))
                if rule.get("sdp", True) and body is None:
                    options = dict(rule.get("sdp_options") or {})
                    if "fmtp" not in options and media.remote.get("fmtp") is not None:
                        # the answer keeps the offer's MCVideo fmtp parameters (mc_priority, mc_queueing, ...), with
                        # this UA's own mc_transmission_ssrc (TS 24.581 clause 14)
                        key = self.svc["ssrc_key"]
                        kept = [x for x in media.remote["fmtp"].split(";") if x.strip() and
                                not x.strip().startswith(key)]
                        if self.service == "mcvideo":
                            options["fmtp"] = ";".join([f"{key}={media.ssrc['control']}"] + kept)
                        else:
                            # MCPTT (TS 24.380 clauses 14.3.x): the offer's mc_queueing and mc_priority; an
                            # mc_floor_ssrc only when the offer had one (14.3.8, multiplexing); not the offerer's
                            # mc_implicit_request, mc_granted, mc_ssrc
                            kept = [x for x in kept if x.split("=")[0].strip() not in
                                    ("mc_implicit_request", "mc_granted", "mc_ssrc")]
                            own = [f"{key}={media.ssrc['control']}"] if key in media.remote["fmtp"] else []
                            options["fmtp"] = ";".join(own + kept)
                    elif "fmtp" not in options and self.service != "mcvideo":
                        options["fmtp"] = None  # MCPTT: an offer without fmtp gets an answer without one (14.3.8)
                    parts = [("application/sdp", media.sdp(self.ip, options))] + list(parts or [])
                if existing is None:
                    self.dialogs[m["call_id"]] = dict(
                        call_id=m["call_id"], local_tag=tag, remote_tag=tag_of(get(m, "from")),
                        local_uri=uri_of(get(m, "to")), remote_uri=uri_of(get(m, "from")),
                        target=uri_of(get(m, "contact")), routes=get_all(m, "record-route"), cseq=self.next_cseq(),
                        media=media, kind="INVITE", incoming=True, confirmed=False, ended=False)
            elif method in ("SUBSCRIBE", "REFER") and 200 <= status < 300 and existing is None:
                self.dialogs[m["call_id"]] = dict(
                    call_id=m["call_id"], local_tag=tag, remote_tag=tag_of(get(m, "from")),
                    local_uri=uri_of(get(m, "to")), remote_uri=uri_of(get(m, "from")),
                    target=uri_of(get(m, "contact")), routes=get_all(m, "record-route"), cseq=self.next_cseq(),
                    media=None, kind=method, incoming=True, confirmed=True, ended=False)
            if method == "BYE" and existing:
                existing["ended"] = True
            if method == "PUBLISH" and 200 <= status < 300:
                headers.setdefault("SIP-ETag", secrets.token_hex(6))
                headers.setdefault("Expires", get(m, "expires") or "3600")
            entry["answered"] = status
            self.respond(m, conn, status, rule.get("reason"), headers, parts, body, rule.get("content_type"),
                         local_tag=tag)
            if method == "INVITE" and 200 <= status < 300 and self.service == "mcdata" and rule.get("connect", True):
                media.established()
        except Exception:
            ERRORS.append(f"{self.name} answer: " + traceback.format_exc()[-1500:])

    def next_cseq(self):
        self.cseq += 1
        return self.cseq

    # --------------------------------------------------------------------------
    def authorization(self, response, method, uri):
        name = "www-authenticate" if response["status"] == 401 else "proxy-authenticate"
        challenges = get_all(response, name)
        chosen = next((c for c in challenges if "MD5" in c.upper() and "SHA" not in c.upper()), challenges[0])
        values = {x[0].lower(): x[1] or x[2] for x in re.findall(r'(\w+)=(?:"([^"]*)"|([^,\s]+))', chosen)}
        algorithm = values.get("algorithm", "MD5").upper()
        h = lambda v: hashlib.new(algorithm.replace("-", "").lower(), v.encode()).hexdigest()
        ha1, ha2 = h(f"{self.username}:{values['realm']}:{self.password}"), h(f"{method}:{uri}")
        cnonce = secrets.token_hex(8)
        extra = ""
        if "qop" in values:
            answer = h(f"{ha1}:{values['nonce']}:00000001:{cnonce}:auth:{ha2}")
            extra = f", qop=auth, nc=00000001, cnonce=\"{cnonce}\""
        else:
            answer = h(f"{ha1}:{values['nonce']}:{ha2}")
        if "opaque" in values:
            extra += f", opaque=\"{values['opaque']}\""
        field = "Authorization" if response["status"] == 401 else "Proxy-Authorization"
        return field, (f'Digest username="{self.username}", realm="{values["realm"]}", nonce="{values["nonce"]}", '
                       f'uri="{uri}", response="{answer}", algorithm={algorithm}{extra}')

    def request(self, step):
        method = step["method"].upper()
        name = step.get("name") or f"{method.lower()}-{SEQ[0]}"
        dialog = None
        if step.get("dialog"):
            dialog = self.dialogs.get(self.names.get(step["dialog"], step["dialog"]))
            if dialog is None:
                raise RuntimeError(f"no dialog {step['dialog']}")
        media = None
        if dialog:
            uri = self.fill(step.get("request_uri") or dialog["target"])
            call_id, from_tag = dialog["call_id"], dialog["local_tag"]
            from_ = f"<{dialog['local_uri']}>;tag={from_tag}"
            to = f"<{dialog['remote_uri']}>" + (f";tag={dialog['remote_tag']}" if dialog["remote_tag"] else "")
            dialog["cseq"] += 1
            cseq = dialog["cseq"]
            routes = list(dialog["routes"])
            media = dialog.get("media")
        else:
            uri = self.fill(step.get("request_uri") or step["uri"])
            call_id = step.get("call_id") or "mcvp-" + secrets.token_hex(12)
            from_ = f"<{self.fill(step.get('from', self.identity))}>;tag={secrets.token_hex(6)}"
            to = f"<{self.fill(step.get('to', uri))}>"
            cseq = self.next_cseq()
            routes = [] if self.direct else ["<sip:sip-core:5060;transport=tcp;lr>"]
            if step.get("direct"):
                routes = []  # sent straight to a server, as another server of the system would (no SIP core)
        direct = step.get("direct") or (dialog or {}).get("direct")
        if method == "INVITE" and step.get("sdp") is not None and media is None:
            media = self.media()
        parts = list(step.get("parts") or [])
        if step.get("sdp") is not None:
            parts = [("application/sdp", media.sdp(self.ip, step["sdp"]))] + parts
        kind, text = self.body(parts, step.get("body"), step.get("content_type"))
        base = []
        if method in ("INVITE", "SUBSCRIBE", "REFER", "PUBLISH", "MESSAGE", "UPDATE") and not dialog:
            base.append(("P-Preferred-Service", self.svc["icsi"]))
        if method in ("INVITE", "SUBSCRIBE", "REFER", "PUBLISH", "UPDATE"):
            base.append(("Contact", self.contact()))
        if method == "INVITE":
            # RFC 3262: this UA PRACKs reliable provisional responses (prack)
            base += [("Allow", "INVITE, ACK, BYE, CANCEL, UPDATE, INFO, MESSAGE, NOTIFY, REFER, PRACK"),
                     ("Supported", "100rel, timer"), ("Session-Expires", "90"), ("Min-SE", "90")]
            if not dialog:
                icsi = self.svc["icsi"].replace(":", "%3A")
                base += [("Accept-Contact", f'*;+g.3gpp.icsi-ref="{icsi}";require;explicit'),
                         ("Accept-Contact", f'*;{self.svc["tag"]};require;explicit'),
                         ("Accept", f'application/sdp, multipart/mixed, {self.svc["info"]}')]
        headers = [(k, v) for k, v in base]
        omit = {x.lower() for x in step.get("omit", [])}
        for k, v in (step.get("headers") or {}).items():
            headers = [(a, b) for a, b in headers if a.lower() != k.lower()]
            if v is None:
                omit.add(k.lower())
            elif isinstance(v, list):
                headers += [(k, self.fill(x)) for x in v]
            else:
                headers.append((k, self.fill(v)))
        state = dict(uri=uri, call_id=call_id, from_=from_, to=to, cseq=cseq, routes=routes, method=method,
                     headers=headers, kind=kind, text=text, omit=omit, auth=None, direct=direct)
        result = dict(name=name, ua=self.name, method=method, call_id=call_id, sent=[], responses=[], final=None)
        STEPS[name] = result
        self.names[name] = call_id
        if method == "INVITE" and not dialog:
            self.dialogs.setdefault(call_id, dict(
                call_id=call_id, local_tag=tag_of(from_), remote_tag="", local_uri=uri_of(from_),
                remote_uri=uri_of(to), target=uri, routes=routes, cseq=cseq, media=media, kind="INVITE",
                incoming=False, confirmed=False, ended=False, pending=True))
        result["state"] = state
        self.transmit(state, result, step)
        return result

    def transmit(self, state, result, step):
        branch = "z9hG4bK" + secrets.token_hex(10)
        state["branch"] = branch
        lines = [f"{state['method']} {state['uri']} SIP/2.0",
                 f"Via: SIP/2.0/TCP {self.ip}:{self.port};branch={branch};rport", "Max-Forwards: 70"]
        lines += [f"Route: {r}" for r in state["routes"]]
        lines += [f"From: {state['from_']}", f"To: {state['to']}", f"Call-ID: {state['call_id']}",
                  f"CSeq: {state['cseq']} {state['method']}"]
        lines += [f"{k}: {v}" for k, v in state["headers"]]
        if state["auth"]:
            lines.append(f"{state['auth'][0]}: {state['auth'][1]}")
        if state["kind"]:
            lines.append(f"Content-Type: {state['kind']}")
        lines = [l for l in lines if l.split(":", 1)[0].lower() not in state["omit"]
                 or l.startswith(state["method"] + " ")]
        payload = state["text"].encode("utf-8", "surrogateescape")
        if "content-length" not in state["omit"]:
            lines.append(f"Content-Length: {len(payload)}")
        key = (state["call_id"], str(state["cseq"]), state["method"])
        p = dict(responses=[], final=None, event=threading.Event())
        with LOCK:
            self.pending[key] = p
        result["pending"] = key
        conn = self.direct_conn(state["direct"]) if state.get("direct") else self.core
        result["sent"].append(conn.send("\r\n".join(lines) + "\r\n\r\n" + state["text"], step=result["name"]))
        wait = step.get("wait", "final")
        if wait == "none":
            # the digest challenge of a request sent without waiting is answered here (up to 1 s), so that the
            # request goes on while the next steps run; "await" collects its final response
            if step.get("auth", True) and not state.get("authed"):
                end = time.time() + 1.0
                while p["final"] is None and time.time() < end:
                    p["event"].wait(0.05)
                if p["final"] is not None and p["final"]["status"] in (401, 407):
                    self.await_response(state, result, dict(step, timeout=0.1))
            return
        self.await_response(state, result, step, provisional=wait == "provisional")

    def await_response(self, state, result, step, provisional=False):
        key = result["pending"]
        p = self.pending[key]
        end = time.time() + step.get("timeout", 10)
        while time.time() < end:
            p["event"].wait(max(0.05, end - time.time()))
            p["event"].clear()
            if provisional and p["responses"]:
                break
            if p["final"] is not None:
                break
        result["responses"] = [r["log"] for r in p["responses"]]
        final = p["final"]
        if final is None:
            return
        if final["status"] in (401, 407) and step.get("auth", True) and not state.get("authed"):
            if state["method"] == "INVITE":
                self.ack_failure(state, final)
            state["authed"] = True
            state["auth"] = self.authorization(final, state["method"], state["uri"])
            dialog = self.dialogs.get(state["call_id"])
            if dialog and not dialog.get("pending"):
                dialog["cseq"] += 1
                state["cseq"] = dialog["cseq"]
            else:
                state["cseq"] = self.next_cseq()
                if dialog:
                    dialog["cseq"] = state["cseq"]
            self.transmit(state, result, step)
            return
        result["final"] = final["log"]
        result["status"] = final["status"]
        self.on_final(state, result, step, final)

    def ack_failure(self, state, final):
        lines = [f"ACK {state['uri']} SIP/2.0", f"Via: SIP/2.0/TCP {self.ip}:{self.port};branch={state['branch']};rport",
                 "Max-Forwards: 70"] + [f"Route: {r}" for r in state["routes"]]
        lines += [f"From: {state['from_']}", f"To: {get(final, 'to')}", f"Call-ID: {state['call_id']}",
                  f"CSeq: {state['cseq']} ACK", "Content-Length: 0"]
        self.core.send("\r\n".join(lines) + "\r\n\r\n", note="ACK of a non-2xx final response")

    def on_final(self, state, result, step, final):
        method = state["method"]
        dialog = self.dialogs.get(state["call_id"])
        if method == "INVITE" and final["status"] >= 300:
            self.ack_failure(state, final)
            if dialog and dialog.get("pending"):
                dialog["ended"] = True
            return
        if final["status"] >= 300 or final["status"] < 200:
            return
        if method in ("INVITE", "SUBSCRIBE", "REFER"):
            if dialog is None or dialog.get("pending"):
                routes = [x.strip() for r in get_all(final, "record-route") for x in r.split(",")][::-1]
                d = dialog or {}
                d.update(call_id=state["call_id"], local_tag=tag_of(state["from_"]), remote_tag=tag_of(get(final, "to")),
                         local_uri=uri_of(state["from_"]), remote_uri=uri_of(state["to"]),
                         target=uri_of(get(final, "contact")) or state["uri"], routes=routes,
                         cseq=max(state["cseq"], d.get("cseq", 0)),
                         kind=method, incoming=False, confirmed=method != "INVITE", ended=False, pending=False)
                d.setdefault("media", None)
                if state.get("direct"):
                    d["direct"] = state["direct"]
                self.dialogs[state["call_id"]] = d
                dialog = d
        if method == "INVITE":
            answer = next((b for t, b in parts_of(final) if t == "application/sdp"), "")
            if dialog.get("media") is not None and answer:
                dialog["media"].remote.update(sdp_media(answer))
            if step.get("ack", True):
                self.ack(dialog, state["cseq"])
            if self.service == "mcdata" and dialog.get("media") is not None and answer and step.get("connect", True):
                dialog["media"].established()
        if method == "BYE" and dialog:
            dialog["ended"] = True
        if method == "PUBLISH" and get(final, "sip-etag") and "poc-settings" in str(state["headers"]):
            self.etag = get(final, "sip-etag")

    def ack(self, dialog, cseq):
        lines = [f"ACK {dialog['target']} SIP/2.0",
                 f"Via: SIP/2.0/TCP {self.ip}:{self.port};branch=z9hG4bK{secrets.token_hex(10)};rport",
                 "Max-Forwards: 70"] + [f"Route: {r}" for r in dialog["routes"]]
        lines += [f"From: <{dialog['local_uri']}>;tag={dialog['local_tag']}",
                  f"To: <{dialog['remote_uri']}>;tag={dialog['remote_tag']}", f"Call-ID: {dialog['call_id']}",
                  f"CSeq: {cseq} ACK", "Content-Length: 0"]
        self.core.send("\r\n".join(lines) + "\r\n\r\n", note="ACK")
        dialog["confirmed"] = True

    def cancel(self, step):
        result = STEPS[step["of"]]
        state = result["state"]
        lines = [f"CANCEL {state['uri']} SIP/2.0",
                 f"Via: SIP/2.0/TCP {self.ip}:{self.port};branch={state['branch']};rport", "Max-Forwards: 70"]
        lines += [f"Route: {r}" for r in state["routes"]]
        lines += [f"From: {state['from_']}", f"To: {state['to']}", f"Call-ID: {state['call_id']}",
                  f"CSeq: {state['cseq']} CANCEL"]
        for k, v in (step.get("headers") or {}).items():
            lines.append(f"{k}: {self.fill(v)}")
        lines.append("Content-Length: 0")
        key = (state["call_id"], str(state["cseq"]), "CANCEL")
        p = dict(responses=[], final=None, event=threading.Event())
        self.pending[key] = p
        name = step.get("name") or f"cancel-{step['of']}"
        STEPS[name] = dict(name=name, ua=self.name, method="CANCEL", call_id=state["call_id"], responses=[], final=None)
        self.core.send("\r\n".join(lines) + "\r\n\r\n", step=name)
        p["event"].wait(step.get("timeout", 5))
        STEPS[name]["responses"] = [r["log"] for r in p["responses"]]
        if p["final"]:
            STEPS[name]["final"], STEPS[name]["status"] = p["final"]["log"], p["final"]["status"]

    def expect(self, step):
        end = time.time() + step.get("timeout", 10)
        start = step.get("_start", 0)
        found = None
        while time.time() < end and found is None:
            with LOCK:
                for e in self.incoming:
                    m = e["message"]
                    if e["claimed"] or m["method"] != step["method"].upper():
                        continue
                    if step.get("match") and not re.search(step["match"], m["raw"], re.S):
                        continue
                    found = e
                    e["claimed"] = step.get("name") or True
                    break
            if found is None:
                time.sleep(0.05)
        name = step.get("name") or f"expect-{SEQ[0]}"
        if found is None:
            STEPS[name] = dict(name=name, ua=self.name, method=step["method"].upper(), received=None, answered=None)
            return
        if step.get("name"):
            self.names[step["name"]] = found["message"]["call_id"]
        # the answer is sent by a thread: give it a moment so that the step records it
        for _ in range(100):
            if found.get("answered") is not None or found.get("final_sent") or found.get("rule", {}).get("status", 0) is None:
                break
            time.sleep(0.02)
        STEPS[name] = dict(name=name, ua=self.name, method=found["message"]["method"], received=found["message"]["log"],
                           call_id=found["message"]["call_id"], answered=found.get("answered"))

    def dialog_media(self, step):
        d = self.dialogs.get(self.names.get(step["dialog"], step["dialog"]))
        if d is None or d.get("media") is None:
            raise RuntimeError(f"no media in dialog {step['dialog']}")
        return d, d["media"]

    def tc_wait(self, step, started):
        d, media = self.dialog_media(step)
        end = time.time() + step.get("timeout", 5)
        since = 0 if step.get("since") == "dialog" else started
        name = step.get("name") or f"tc_wait-{SEQ[0]}"
        found = None
        while time.time() < end and found is None:
            with LOCK:
                found = next((e for e in media.received if e["t"] >= since and e.get("msg") == step["msg"]
                              and not e.get("claimed")), None)
                if found:
                    found["claimed"] = name
            if found is None:
                time.sleep(0.02)
        STEPS[name] = dict(name=name, ua=self.name, tc=found["log"] if found else None)

    def http(self, step):
        """An HTTPS request with this UA's access token ("token": false: without) to an endpoint of its configuration
        ("url": "content:/mcdata/files", "msgstore:/nms/v1/..."; or absolute)."""
        name = step.get("name") or f"http-{SEQ[0]}"
        url = self.fill(step["url"].replace("{{mcdata_id}}", urllib.parse.quote(self.mcdata_id, safe="")))
        found = re.match(r"([a-z]+):(/.*|$)", url)
        if found and found[1] in (self.cfg.get("endpoints") or {}):
            url = self.cfg["endpoints"][found[1]] + found[2]
        headers = {"Authorization": "Bearer " + (self.token or "")} if step.get("token", True) else {}
        kind, text = self.body(step.get("parts"), step.get("body"), step.get("content_type"))
        if kind:
            headers["Content-Type"] = kind
        for k, v in (step.get("headers") or {}).items():
            headers.pop(k, None)
            if v is not None:
                headers[k] = self.fill(v)
        u = urllib.parse.urlsplit(url)
        c = http.client.HTTPSConnection(u.hostname, u.port or 443, timeout=step.get("timeout", 15),
                                        context=ssl.create_default_context(cafile=self.cfg["tls"]["ca_file"]))
        started = time.time()
        payload = text.encode("utf-8", "surrogateescape")
        c.request(step.get("method", "GET"), u.path + ("?" + u.query if u.query else ""), body=payload or None, headers=headers)
        r = c.getresponse()
        data = r.read()
        log = record(kind="http", ua=self.name, dir="out", step=name, method=step.get("method", "GET"), url=url,
                     headers={k: ("Bearer ..." if k == "Authorization" else v) for k, v in headers.items()},
                     hex=payload[:20000].hex(), status=r.status, response_headers={k.lower(): v for k, v in r.getheaders()},
                     response_hex=data[:200000].hex(), size=len(data), seconds=time.time() - started)
        c.close()
        STEPS[name] = dict(name=name, ua=self.name, http=log, status=r.status)

    def msrp(self, step):
        """msrp_send {"dialog", "body": text or {"hex"}, "content_type" | "parts", "chunk", "headers", "report",
        "timeout"}; msrp_wait {"dialog", "timeout", "method", "match"}; msrp_connect {"dialog", "bind"}; msrp_close."""
        d, media = self.dialog_media(step)
        name = step.get("name") or f"{step['do']}-{SEQ[0]}"
        if step["do"] == "msrp_send":
            kind, text = self.body(step.get("parts"), step.get("body"), step.get("content_type"))
            keys = ("headers", "chunk", "message_id", "report", "total", "to_path", "from_path")
            ids, status = media.send((text or "").encode("utf-8", "surrogateescape"), kind, name=name,
                                     wait=step.get("timeout", 5), **{k: step[k] for k in keys if k in step})
            STEPS[name] = dict(name=name, ua=self.name, msrp=ids, status=status)
        elif step["do"] == "msrp_wait":
            got = media.wait(step.get("timeout", 5), step.get("method", "SEND"), step.get("match"))
            STEPS[name] = dict(name=name, ua=self.name, message=got)
        elif step["do"] == "msrp_connect":
            media.connect(step.get("bind", True))
        elif media.conn is not None:
            media.conn.shutdown(socket.SHUT_RDWR)
            media.conn.close()

    # --------------------------------------------------------------------------
    def setup(self):
        spec = self.spec
        if spec.get("token", True):
            self.token = signin(self.cfg, SCOPE_MCDATA if self.service == "mcdata" else SCOPE)
        if spec.get("register", True):
            r = self.request(dict(method="REGISTER", name=f"{self.name}:register", uri=f"sip:{self.domain}",
                                  to=self.identity, headers={"Expires": "3600",
                                  "Contact": self.contact(";audio;video;application"), "P-Preferred-Service": None}))
            if r.get("status") != 200:
                raise RuntimeError(f"{self.name}: REGISTER answered {r.get('status')}")
        x, ns = self.svc["x"], self.svc["ns"]
        if spec.get("authorize", True):
            info = (f'<?xml version="1.0"?><{x}info xmlns="{ns}"><{x}-Params>'
                    f'<{x}-access-token type="Normal"><{x}String>{{{{token}}}}</{x}String></{x}-access-token>'
                    f'<{x}-client-id type="Normal"><{x}String>{{{{client_id}}}}</{x}String></{x}-client-id>'
                    f'</{x}-Params></{x}info>')
            settings = ('<?xml version="1.0"?><poc-settings xmlns="urn:oma:params:xml:ns:poc:poc-settings" '
                        'xmlns:mc="urn:3gpp:mcsSettings:1.0"><entity id="{{client_id}}">'
                        + ("" if self.service == "mcdata" else '<am-settings><answer-mode>'
                           + spec.get("answer_mode", "automatic") + '</answer-mode></am-settings>') +
                        '<mc:selected-user-profile-index><mc:user-profile-index>1</mc:user-profile-index>'
                        '</mc:selected-user-profile-index>'
                        + ("" if self.service == "mcdata" else '<mc:multiplex-support>false</mc:multiplex-support>') +
                        '</entity></poc-settings>')
            r = self.request(dict(method="PUBLISH", name=f"{self.name}:authorize", uri=self.psi,
                                  headers={"Event": "poc-settings", "Expires": "4294967295"},
                                  parts=[[self.svc["info"], info],
                                         ["application/poc-settings+xml", settings]]
                                        + ([["application/mikey", spec["csk"]]] if spec.get("csk") else [])))
            if r.get("status") != 200:
                raise RuntimeError(f"{self.name}: service authorisation answered {r.get('status')}")
        groups = spec.get("affiliate") or []
        if groups:
            info = (f'<?xml version="1.0"?><{x}info xmlns="{ns}"><{x}-Params>'
                    f'<{x}-request-uri type="Normal"><{x}URI>{{{{user_id}}}}</{x}URI></{x}-request-uri>'
                    f'<{x}-client-id type="Normal"><{x}String>{{{{client_id}}}}</{x}String></{x}-client-id>'
                    f'</{x}-Params></{x}info>')
            pidf = ('<?xml version="1.0"?><presence xmlns="urn:ietf:params:xml:ns:pidf" '
                    f'xmlns:mc="{self.svc["pres"]}" entity="{{{{user_id}}}}"><tuple id="{{{{client_id}}}}">'
                    '<status>' + "".join(f'<mc:affiliation group="{g}"/>' for g in groups) + '</status></tuple>'
                    f'<mc:p-id>{secrets.token_urlsafe(16)}</mc:p-id></presence>')
            r = self.request(dict(method="PUBLISH", name=f"{self.name}:affiliate", uri=self.psi,
                                  headers={"Event": "presence", "Expires": "4294967295"},
                                  parts=[[self.svc["info"], info], ["application/pidf+xml", pidf]]))
            if r.get("status") != 200:
                raise RuntimeError(f"{self.name}: affiliation answered {r.get('status')}")
            time.sleep(spec.get("affiliate_wait", 1.0))

    def teardown(self):
        for d in list(self.dialogs.values()):
            if d["kind"] == "INVITE" and d.get("confirmed") and not d.get("ended"):
                try:
                    self.request(dict(method="BYE", dialog=d["call_id"], name=f"{self.name}:teardown-bye-{d['call_id'][-6:]}",
                                      timeout=4))
                except Exception:
                    pass
        if self.spec.get("authorize", True) and self.etag:
            self.request(dict(method="PUBLISH", name=f"{self.name}:logoff", uri=self.psi, timeout=5,
                              headers={"Event": "poc-settings", "Expires": "0", "SIP-If-Match": self.etag}))
        if self.spec.get("register", True):
            self.request(dict(method="REGISTER", name=f"{self.name}:unregister", uri=f"sip:{self.domain}",
                              to=self.identity, timeout=5, headers={"Expires": "0", "Contact": self.contact(),
                                                                     "P-Preferred-Service": None}))


AGENTS = {}
outcome = dict(ok=True)
try:
    for index, (name, spec) in enumerate(job["uas"].items()):
        AGENTS[name] = Agent(name, spec, int(spec.get("slot", index)))
    for agent in AGENTS.values():
        agent.setup()
    record(kind="note", text="setup done")
    for step in job["steps"]:
        started = time.time()
        agent = AGENTS[step.get("ua", next(iter(AGENTS)))]
        do = step.get("do", "request")
        try:
            if do == "request":
                agent.request(step)
            elif do == "cancel":
                agent.cancel(step)
            elif do == "ack":
                result = STEPS[step["of"]]
                agent.ack(agent.dialogs[result["call_id"]], result["state"]["cseq"])
            elif do == "await":
                result = STEPS[step["of"]]
                agent.await_response(result["state"], result, step)
            elif do == "expect":
                agent.expect(step)
            elif do == "rules":
                with LOCK:
                    agent.rules = [dict(r) for r in step["rules"]] + [dict(r) for r in DEFAULT_RULES]
            elif do == "tc":
                d, media = agent.dialog_media(step)
                log = media.send_tc(step)
                STEPS[step.get("name") or f"tc-{log}"] = dict(name=step.get("name"), ua=agent.name, tc=log)
            elif do == "tc_wait":
                agent.tc_wait(step, started)
            elif do == "rtp":
                d, media = agent.dialog_media(step)
                media.send_rtp(step)
            elif do == "http":
                agent.http(step)
            elif do.startswith("msrp_") and do != "msrp_rules":
                agent.msrp(step)
            elif do == "msrp_rules":
                agent.msrp_status = step.get("status")
            elif do == "refresh_token":
                agent.token = signin(agent.cfg, SCOPE_MCDATA if agent.service == "mcdata" else SCOPE)
            elif do == "wait":
                time.sleep(step.get("seconds", 1))
            else:
                raise RuntimeError(f"unknown step {do}")
        except Exception:
            ERRORS.append(f"step {step.get('name') or do}: " + traceback.format_exc()[-1500:])
            if step.get("required", True) and do in ("request",) and step.get("stop_on_error"):
                break
        if step.get("pause"):
            time.sleep(step["pause"])
    time.sleep(job.get("settle", 1.0))
except Exception:
    outcome["ok"] = False
    ERRORS.append("setup: " + traceback.format_exc()[-2000:])
if job.get("teardown", True):
    record(kind="note", text="teardown")
    for agent in AGENTS.values():
        try:
            agent.teardown()
        except Exception:
            ERRORS.append(f"teardown {agent.name}: " + traceback.format_exc()[-800:])
    time.sleep(0.5)
steps = {}
for name, s in STEPS.items():
    steps[name] = {k: v for k, v in s.items() if k not in ("state", "pending")}
uas = {n: dict(user=a.user, ip=a.ip, port=a.port, identity=a.identity, mcvideo_id=a.mcvideo_id, mcptt_id=a.mcptt_id,
               mcdata_id=a.mcdata_id, service=a.service, user_id=a.user_id, client_id=a.client_id, dialogs={k: dict(call_id=d["call_id"], media=(d["media"].ports if d.get("media") else None),
               remote=(d["media"].remote if d.get("media") else None), ssrc=(d["media"].ssrc if d.get("media") else None))
               for k, d in a.dialogs.items()}, names=a.names)
       for n, a in AGENTS.items()}
print("MCVP-RESULT " + json.dumps(dict(ok=outcome["ok"] and not ERRORS, errors=ERRORS, log=LOG, steps=steps, uas=uas)))
'''

SCRIPT = TC_SOURCE + '\n' + f'FC_SOURCE = {FC_SOURCE!r}\n' + MSRP_SOURCE + '\n' + UA
