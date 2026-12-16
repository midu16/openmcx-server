#!/usr/bin/env python3
#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""TS 24.484 item by item where the CMS probe (cms_conformance_scenario.py) and the wire checks judge a clause only:
the configuration management client's subscription and XCAP requests, the CMS subscription function (crafted
subscriptions included) and the MCS servers' subscriptions.

usage: cm_conformance.py --compose <compose.json> --project <name> --verdicts <results>/cmx-<yyyymmdd-hhmmss> [--long]

The lab is prepared with prepare-prearranged-test.py --http-proxy-mode forward --debug-sip --log-level debug
--group-management --protected --key-parameters-iei 0x79 --xml-protection --mcdata --mcvideo --private-call --location,
with https_recorder.py in front of the cms and the http-proxy, and started. The probe captures the SIP at the SIP core
(clear TCP), restarts the clients and the MCVideo and MCData servers so that their subscriptions are on the capture,
changes documents, has client-a create one (6.3.2.2), switches client-c to a second user profile, and sends crafted
SUBSCRIBEs from client-c (cm_sip.py). --long then waits until the MCS servers refresh their subscriptions (80 % of
3600 s) for 6.3.13.2.3 p3.
Verdicts: cmx-<run> (servers) and cmxc-<run> (Linux client), beside each other.

Specifications: TS 24.484 V19.6.0 (Rel-19) clauses 6.2, 6.3.1 to 6.3.4, 6.3.13, 7.4, 8.3.1A, 9.3.1A, 10.3.1A and the
x.2.12 clauses; RFC 4825, RFC 5875, RFC 6665, TS 24.482 V19.1.0 annex A.
"""

import argparse
import base64
import json
import re
import subprocess
import sys
import time
import urllib.parse
import xml.etree.ElementTree as ET
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from cm_sip import SCRIPT as SIP_SCRIPT
from idm_conformance import Lab
from verdicts import Verdicts
from verify_private_call import timed_messages
from xcap_probe import xcap

TITLES = {
    "CM.3": "The CMS subscription function: authorization, the documents notified, re-subscription (6.2.4.1, 6.3.13.3)",
    "CM.4": "The MCS servers subscribe to their service configuration documents (6.2.3, 6.3.13.2.3)",
    "CM.5": "The CMS keeps the user profiles to their structure and schema (8.3.2.1, 9.3.2.1, 10.3.2.1, x.3.2.3)",
    "CM.6": "The CMS keeps the UE configuration's IMEI ranges to their structure (8.2.2.1)",
    "CM.7": "The UE initial configuration: generation from the master, IPv6-Required (7.2.1.1, 7.2.2.7)",
    "CM.8": "The location user configuration document of the MC service IDs (7.4.1)",
    "CM.9": "The CMS subscription function with identity hiding: decryption, protected NOTIFYs (6.3.13.3.2.2)",
}
CLIENT_TITLES = {
    "CM.1": "The configuration management client subscribes to its configuration documents (6.3.13.2.2)",
    "CM.2": "The configuration management client creates, retrieves and replaces documents (6.2.2, 6.3.1.1, 6.3.2.2, 6.3.3.2.2, 6.3.4.2, x.3.1A)",
    "CM.5": "The configuration management client reads user profiles with every optional structure (x.3.2.1, x.3.2.3)",
    "CM.7": "The configuration management client takes IPv6-Required of the UE initial configuration (7.2.2.7)",
    "CM.9": "The configuration management client subscribes with identity hiding (6.3.13.2.2 d))",
}
CLIENTS = ("client-a", "client-b", "client-c", "client-d")
MCPTT_ICSI = "urn:urn-7:3gpp-service.ims.icsi.mcptt"
LIST, INFO = "application/resource-lists+xml", "application/vnd.3gpp.mcptt-info+xml"


def req(*paths):
    """The requirement references of a check: TS 24.484 item paths."""
    return "; ".join(f"req 24.484:{p}" for p in paths)


def claims(token):
    """The claims of a JWT, unverified (the recordings' tokens identify their sender)."""
    try:
        return json.loads(base64.urlsafe_b64decode(token.split(".")[1] + "=="))
    except Exception:
        return {}


def parts(message):
    """The body parts of a SIP message: (content type, text)."""
    kind = (message["headers"].get("content-type") or [""])[0]
    if not kind.startswith("multipart/"):
        return (
            [(kind.split(";")[0].strip(), message["body"])] if message["body"] else []
        )
    boundary = re.search(r'boundary="?([^";]+)', kind)[1]
    out = []
    for chunk in message["body"].split("--" + boundary)[1:]:
        if chunk.startswith("--"):
            break
        head, _, text = chunk.lstrip("\r\n").partition("\r\n\r\n")
        found = re.search(r"(?im)^content-type:\s*([^;\r\n]+)", head)
        out.append(((found[1] if found else "").strip(), text.rstrip("\r\n")))
    return out


def entries(text):
    """The "uri" of each <entry> of a resource list."""
    try:
        return [
            e.get("uri")
            for e in ET.fromstring(text.encode()).iter(
                "{urn:ietf:params:xml:ns:resource-lists}entry"
            )
        ]
    except ET.ParseError:
        return []


# TS 24.379 clause 6.6.2.3.4: a URI encrypted in place, sip:<cipher>;iv=<iv>;key-id=<XPK-ID>;alg=128-aes-gcm@<domain>.
ENCRYPTED_URI = re.compile(
    r"sip:[^;\s\"]+;iv=[^;\s\"]+;key-id=([^;\s\"]+);alg=128-aes-gcm@mc1-encryption\.3gppnetwork\.org"
)
DIFF = "application/xcap-diff+xml"


def selected(message):
    """The documents a xcap-diff NOTIFY names in the clear: sel (with identity hiding they are encrypted:
    hidden_selectors)."""
    return [s for s in re.findall(r'<document sel="([^"]+)"', message["body"]) if not ENCRYPTED_URI.fullmatch(s)]


def selectors(message):
    """The "sel" attributes of the <document> and <element> elements of a NOTIFY's xcap-diff body, as on the wire."""
    text = dict(parts(message)).get(DIFF, "")
    return re.findall(r'<(?:\w+:)?(?:document|element)\b[^>]*?\ssel="([^"]+)"', text)


def hidden_selectors(message):
    """The selectors of a NOTIFY encrypted as URIs (TS 24.379 clause 6.6.2.3.4)."""
    return [s for s in selectors(message) if ENCRYPTED_URI.fullmatch(s)]


MIKEY, SIGNED = "application/mikey", "application/vnd.3gpp.mcptt-signed+xml"


def csk_id(text):
    """The CSB-ID of a base64 MIKEY I_MESSAGE (RFC 3830 section 6.1: octets 4 to 7 of the common header), or None."""
    try:
        data = base64.b64decode(text.strip())
        return int.from_bytes(data[4:8], "big") if len(data) >= 8 else None
    except ValueError:
        return None


def key_names(text):
    """The XPK-IDs of the <ds:KeyName> elements of a protected body or a signatures body (TS 24.379 clause
    6.6.2.3.4 step f): the base64 of the 32-bit XPK-ID."""
    out = set()
    # And the "key-id" parameter of a URI encrypted in place (TS 24.379 clause 6.6.2.3.3: an <entry> "uri").
    names = re.findall(r"<(?:[A-Za-z0-9_-]+:)?KeyName>([^<]+)</", text) + re.findall(r";key-id=([^;\"'<>\s]+)", text)
    for name in names:
        try:
            out.add(int.from_bytes(base64.b64decode(name.strip()), "big"))
        except ValueError:
            pass
    return out


def hidden(message):
    """Whether a SUBSCRIBE carries the CSK in an application/mikey body (TS 24.484 clause 6.3.13.2.2 p1 d) 2))."""
    return any(kind == MIKEY for kind, _ in parts(message))


# ------------------------------------------------------------------------------
class Run:
    """One run on the lab."""

    def __init__(self, args):
        self.args = args
        self.lab = Lab(args.compose, args.project)
        self.cli = self.lab.cli
        self.artifacts = self.lab.directory / "artifacts"
        self.pcap = self.artifacts / "cm-sip.pcap"
        run = args.verdicts.name.split("-", 1)[1]
        self.servers = Verdicts(
            args.verdicts.parent / f"cmx-{run}",
            f"cmx-{run}",
            "openmcs-server (CMS, MCS servers)",
        )
        self.client = Verdicts(
            args.verdicts.parent / f"cmxc-{run}",
            f"cmxc-{run}",
            "openmcs-client (Linux)",
            "Client",
        )
        self.marks = {}
        self.config = {
            role: json.loads(
                (self.lab.directory / f"generated/{role}.json").read_text()
            )
            for role in CLIENTS
        }
        # TS 24.484 clause 6.3.13.2.2 p1 d): the lab's clients with identity hiding (--cms-identity-hiding).
        self.hiding = all(
            (self.config[role].get("cms") or {}).get("identity_hiding") for role in CLIENTS
        )

    # ------------------------------------------------------------------------------
    def status(self, role):
        try:
            return json.loads((self.artifacts / role / "status.json").read_text())
        except (FileNotFoundError, json.JSONDecodeError):
            return {}

    def until(self, condition, timeout):
        end = time.time() + timeout
        while time.time() < end:
            if condition():
                return True
            time.sleep(1)
        return False

    def command(self, role, text):
        done = subprocess.run(self.cli + ['exec', '-T', role, 'mcx-client', '--config', f'/config/{role}.json', '--command', text],
                              capture_output=True, text=True, timeout=30)  # fmt: skip
        return (done.stderr or done.stdout).strip() if done.returncode else ""

    def xcap(self, role, jobs):
        return xcap(
            self.cli,
            role,
            [dict(method=m, url=u, body=b, headers=h or {}) for m, u, b, h in jobs],
        )

    # ------------------------------------------------------------------------------
    def capture(self):
        """tcpdump at the SIP core (SIP over TCP 5060), into the lab's artifacts."""
        self.pcap.unlink(missing_ok=True)
        name = f"{self.args.project}-cmcap"
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)
        subprocess.run(['docker', 'run', '-d', '--name', name, '--network', f'container:{self.args.project}-sip-core-1', '--cap-drop', 'ALL',
                        '--cap-add', 'NET_RAW', '--cap-add', 'DAC_OVERRIDE', '-v', f'{self.artifacts}:/out', 'openmcx-dev:0.6', 'tcpdump', '-Z', 'root', '-i', 'eth0', '-U',
                        '-s', '0', '-w', '/out/cm-sip.pcap', 'tcp port 5060'], check=True, capture_output=True)  # fmt: skip
        self.until(lambda: self.pcap.exists(), 30)
        time.sleep(2)

    def stop_capture(self):
        subprocess.run(
            ["docker", "stop", f"{self.args.project}-cmcap"],
            capture_output=True,
            timeout=60,
        )
        subprocess.run(
            ["docker", "rm", "-f", f"{self.args.project}-cmcap"], capture_output=True
        )

    # ------------------------------------------------------------------------------
    def drive(self):
        """The events the checks read: fresh subscriptions, a changed profile, a second profile, a replaced document,
        crafted subscriptions."""
        self.capture()
        self.marks["start"] = time.time()
        self.lab.compose(
            "restart", "mcvideo-server", "mcdata-server", *CLIENTS, timeout=300
        )
        subscribed = lambda: all(
            (self.status(r).get("configuration") or {}).get("subscription_status")
            == 200
            for r in CLIENTS
        )
        time.sleep(10)
        self.until(subscribed, 180)
        time.sleep(10)
        c = self.config["client-c"]
        root = c["endpoints"]["cms"]
        profile = f"{root}/org.3gpp.mcptt.user-profile/users/sip:client-c.mcptt@mcx.test/mcptt-user-profile-1.xml"
        mime = "application/vnd.3gpp.mcptt-user-profile+xml"
        original = self.xcap("client-a", [("GET", profile, None, None)])[0]["body"]
        # A change of client-c's profile (a comment): the NOTIFY, then the client's GET (6.3.13.2.2 p2 2)).
        self.marks["change"] = time.time()
        self.xcap(
            "client-a",
            [
                (
                    "PUT",
                    profile,
                    original.replace(
                        "</mcptt-user-profile>", "<!-- cm -->\n</mcptt-user-profile>", 1
                    ),
                    {"Content-Type": mime},
                )
            ],
        )
        time.sleep(15)
        self.xcap("client-a", [("PUT", profile, original, {"Content-Type": mime})])
        time.sleep(8)
        # A second profile of client-c, selected and left (6.3.13.2.2 p3).
        second = profile.replace("-profile-1.xml", "-profile-2.xml")
        body = original.replace('user-profile-index="1"', 'user-profile-index="2"', 1)
        self.marks["second"] = self.xcap(
            "client-a", [("PUT", second, body, {"Content-Type": mime})]
        )[0]["status"]
        self.marks["switch"] = time.time()
        self.marks["switch_error"] = self.command("client-c", "profile 2")
        time.sleep(8)
        self.marks["back_error"] = self.command("client-c", "profile 1")
        time.sleep(8)
        self.marks["switched"] = time.time()
        self.xcap("client-a", [("DELETE", second, None, None)])
        # An administrator replaces a document with the client (6.3.4.2): an action of client-d's MCVideo profile set
        # to its opposite and back.
        video = f"{root}/org.3gpp.mcvideo.user-profile/users/sip:client-d.mcvideo@mcx.test/mcvideo-user-profile-1.xml"
        text = self.xcap("client-a", [("GET", video, None, None)])[0]["body"]
        found = re.search(r"<([A-Za-z-]+)>(true|false)</\1>", text)
        self.marks["replace"] = time.time()
        if found:
            other = "false" if found[2] == "true" else "true"
            self.marks["replace_error"] = self.command(
                "client-a",
                f"mcvideo-profile-set sip:client-d.mcvideo@mcx.test {found[1]} {other}",
            )
            time.sleep(2)
            self.command(
                "client-a",
                f"mcvideo-profile-set sip:client-d.mcvideo@mcx.test {found[1]} {found[2]}",
            )
            self.marks["replaced_action"] = found[1]
        time.sleep(3)
        # An administrator creates a document with the client (6.3.2.2): client-d's MCPTT user profile 3, made from its
        # profile 1; read back; created a second time (the client's If-None-Match "*" finds it there); deleted.
        created = f"{root}/org.3gpp.mcptt.user-profile/users/sip:client-d.mcptt@mcx.test/mcptt-user-profile-3.xml"
        self.delete(created)  # none left from an earlier run
        answer = lambda: self.status("client-a").get("configuration_created") or {}
        for key in ("created", "created_again"):
            before = answer()
            self.marks.setdefault("create", time.time())
            self.marks[key + "_error"] = self.command(
                "client-a", "profile-create mcptt sip:client-d.mcptt@mcx.test 3"
            )
            self.until(lambda: answer() != before, 20)
            self.marks[key] = answer()
            if key == "created":
                self.marks["created_read"] = self.get(created)
        self.marks["created_deleted"] = self.delete(created)["status"]
        self.marks["created_url"] = created
        # Crafted subscriptions from client-c (cm_sip.py).
        own = lambda s: f"sip:client-c.{s}@mcx.test"
        support = [f'org.3gpp.mcvideo.user-profile/users/{own("mcvideo")}/mcvideo-user-profile-1.xml',
                   f'org.3gpp.mcdata.user-profile/users/{own("mcdata")}/mcdata-user-profile-1.xml',
                   f'org.3gpp.mcs.location-user-config/users/{own("mcptt")}/location-user-config-1.xml']  # fmt: skip
        mcptt_profile = (
            f"org.3gpp.mcptt.user-profile/users/{own('mcptt')}/mcptt-user-profile-1.xml"
        )
        psi = c["mcptt"]["service_uri"]
        steps = [dict(name='support', uri=psi, entries=support, wait=15),
                 dict(name='other', uri=psi, entries=['org.3gpp.mcptt.user-profile/users/sip:bob.mcptt@mcx.test/mcptt-user-profile-1.xml']),
                 dict(name='more', refresh='support', entries=support + [mcptt_profile], wait=8),
                 dict(name='server', uri=f'{psi};auid=org.3gpp.mcptt.service-config', info=False, entries=None)]  # fmt: skip
        job = dict(
            scope="openid 3gpp:mc:ptt_service 3gpp:mc:ptt_config_management_service",
            steps=steps,
        )
        done = subprocess.run(self.cli + ['exec', '-T', 'client-c', 'python3', '-c', SIP_SCRIPT, '/config/client-c.json'],
                              input=json.dumps(job), capture_output=True, text=True, timeout=300)  # fmt: skip
        if done.returncode:
            raise RuntimeError("cm_sip: " + (done.stderr or done.stdout)[-1500:])
        self.crafted = json.loads(done.stdout.strip().splitlines()[-1])
        self.support, self.mcptt_profile = support, mcptt_profile
        # A subscription of client-c to its MCPTT user profile 9, which does not exist; client-a creates it while the
        # subscription runs, then deletes it (RFC 5875, RFC 5874).
        absent = profile.replace("-profile-1.xml", "-profile-9.xml")
        self.delete(absent)  # none left from an earlier run
        job = dict(
            job,
            steps=[
                dict(
                    name="absent",
                    uri=psi,
                    entries=[absent[absent.index("org.3gpp.") :]],
                    wait=32,
                )
            ],
        )
        probe = subprocess.Popen(self.cli + ['exec', '-T', 'client-c', 'python3', '-c', SIP_SCRIPT, '/config/client-c.json'],
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)  # fmt: skip
        probe.stdin.write(json.dumps(job))
        probe.stdin.close()
        time.sleep(14)
        self.marks["absent_created_at"] = time.time()
        body = original.replace('user-profile-index="1"', 'user-profile-index="9"', 1)
        self.marks["absent_created"] = self.put(absent, body, mime)["status"]
        time.sleep(11)
        self.marks["absent_deleted_at"] = time.time()
        self.marks["absent_deleted"] = self.delete(absent)["status"]
        probe.wait(timeout=120)
        out, err = probe.stdout.read(), probe.stderr.read()
        if probe.returncode:
            raise RuntimeError("cm_sip: " + (err or out)[-1500:])
        self.absent = (
            absent[absent.index("org.3gpp.") :],
            json.loads(out.strip().splitlines()[-1])["results"][0],
        )
        time.sleep(5)
        if self.args.long:
            # The MCS servers refresh at 80 % of the 3600 s granted (service_config_client.cpp).
            time.sleep(max(0, self.marks["start"] + 0.8 * 3600 + 90 - time.time()))
        self.stop_capture()
        self.messages = timed_messages(self.pcap)

    # ------------------------------------------------------------------------------
    def notify_events(self):
        """The CMS's configuration_notify events (the MCPTT server's log) by dialog, in log order: the documents each
        NOTIFY names in the clear, which with identity hiding are encrypted on the wire."""
        if getattr(self, "_notified", None) is None:
            done = subprocess.run(self.cli + ["logs", "--no-color", "--no-log-prefix", "mcptt-server"],
                                  capture_output=True, text=True, timeout=120)  # fmt: skip
            self._notified = {}
            for line in done.stdout.splitlines():
                start = line.find('{"')
                try:
                    entry = json.loads(line[start:]) if start >= 0 else {}
                except json.JSONDecodeError:
                    continue
                if entry.get("event") == "configuration_notify" and "dialog" in entry:
                    self._notified.setdefault(entry["dialog"], []).append(entry.get("documents") or [])
        return self._notified

    def named(self, message):
        """The documents a NOTIFY names: its selectors in the clear; for one whose selectors are encrypted (identity
        hiding), those the CMS logged for it (the n-th NOTIFY of the dialog is its n-th event; all of the dialog's when
        the counts differ)."""
        if not hidden_selectors(message):
            return selected(message)
        # Each NOTIFY once (the capture at the SIP core holds it on both legs, the same CSeq), in CSeq order; the
        # capture ends before the CMS's last events, so the n-th NOTIFY is the n-th event while there are as many.
        dialog = sorted({int(m["headers"]["cseq"][0].split()[0]) for m in self.messages if m["request"]
                         and m["method"] == "NOTIFY" and m["call_id"] == message["call_id"]})  # fmt: skip
        events = self.notify_events().get(message["call_id"], [])
        if dialog and len(events) >= len(dialog):
            return list(events[dialog.index(int(message["headers"]["cseq"][0].split()[0]))])
        return sorted({d for e in events for d in e})

    def held(self, user, document, until):
        """Whether the client of user holds the document (relative to the XCAP root) unchanged at time until: its last GET
        of it before then answered 200, and no PUT, PATCH or DELETE of it reached the CMS since."""
        path = lambda e: urllib.parse.unquote(e["path"]).split("?")[0]
        reads = [e for e in self.requests("http-proxy") if e["method"] == "GET" and e["time"] < until
                 and e["claims"].get("mcptt_id", "").startswith(f"sip:{user}.") and path(e).endswith("/" + document)]  # fmt: skip
        if not reads or reads[-1]["status"] != 200:
            return False
        writes = [e for name in ("http-proxy", "cms") for e in self.requests(name) if e["method"] in ("PUT", "PATCH", "DELETE")
                  and reads[-1]["time"] <= e["time"] < until and path(e).endswith("/" + document)]  # fmt: skip
        return not writes

    # ------------------------------------------------------------------------------
    def requests(self, name):
        """The recorded requests at name (cms or http-proxy) with the MC service IDs of their bearer token."""
        out = []
        for e in self.lab.recorded(name):
            token = e["headers"].get("authorization", "")
            e["claims"] = (
                claims(token[7:]) if token.lower().startswith("bearer ") else {}
            )
            out.append(e)
        return out

    def responses(self, request):
        """The final responses to a request in the capture (same Call-ID and CSeq)."""
        cseq = request["headers"]["cseq"][0]
        return [
            m
            for m in self.messages
            if not m["request"]
            and m["call_id"] == request["call_id"]
            and m["headers"]["cseq"][0] == cseq
            and m["status"] >= 200
        ]

    # ------------------------------------------------------------------------------
    def client_subscriptions(self):
        """CM.1: the clients' configuration subscriptions on the wire."""
        check = lambda step, name, ref, ok, want, got, note="": self.client.check(
            "CM.1", step, name, ref, ok, want, got, note
        )
        # With identity hiding the documents and the access token are encrypted on the wire: the checks that read them
        # are made by the identity hiding checks instead (identity_hiding).
        clear = lambda step, name, ref, ok, want, got: check(
            step, name, ref, "unchecked" if self.hiding else ok, want, got,
            "identity hiding: the body is encrypted on the wire (6.3.13.2.2/p1/d)1) checks it)" if self.hiding else "",
        )
        initial, seen = [], set()
        for m in self.messages:
            if not (
                m["request"]
                and m["method"] == "SUBSCRIBE"
                and (m["headers"]["event"] or [""])[0] == "xcap-diff"
            ):
                continue
            body = dict(parts(m))
            # With identity hiding the documents are encrypted: the configuration subscription is the one with the CSK.
            if (
                ("org.3gpp.mcptt." not in body.get(LIST, "") and not (self.hiding and hidden(m)))
                or "cm-" in m["call_id"]
                or "tag=" in m["headers"]["to"][0]
            ):
                continue
            key = (m["call_id"], m["headers"]["cseq"][0])
            if key in seen or m["time"] < self.marks["start"]:
                continue
            seen.add(key)
            initial.append(m)
        by_client = {}
        for m in initial:
            user = re.search(r"sip:([^@>;]+)@", m["headers"]["from"][0])[1]
            by_client.setdefault(user, []).append(m)
        users = sorted(by_client)
        step = "the initial SUBSCRIBEs of the clients after their restart"
        answered = [
            m for m in initial if any(r["status"] == 200 for r in self.responses(m))
        ]
        good = [m for m in initial if (m['headers']['accept'] or [''])[0] == 'application/xcap-diff+xml' and m['headers']['expires']
                and 'icsi-ref' in (m['headers']['contact'] or [''])[0]]  # fmt: skip
        check(
            step,
            "an initial SUBSCRIBE (RFC 6665, RFC 5875: Event xcap-diff, Accept application/xcap-diff+xml, Expires, Contact) from each client, "
            "answered 200",
            req("6.3.13.2.2/p1"),
            len(users) == 4 and len(good) == len(initial) and len(answered) >= 4,
            "4 clients, all well formed, answered 200",
            f"clients {users}; {len(good)}/{len(initial)} well formed; {len(answered)} answered 200",
        )
        lists = [entries(dict(parts(m)).get(LIST, "")) for m in initial]
        clear(
            step,
            "several documents in one subscription through the subscription proxy function",
            req("6.3.13.2.2/p1/b)"),
            bool(lists) and all(len(x) > 1 for x in lists),
            "more than one <entry>",
            [len(x) for x in lists],
        )
        check(
            step,
            "with an application/resource-lists+xml MIME body",
            req("6.3.13.2.2/p1/b)1)"),
            bool(initial) and all(LIST in dict(parts(m)) for m in initial),
            "in every one",
            len(initial),
        )
        relative = lambda u: bool(
            re.match(
                r"^org\.(3gpp|openmobilealliance)\.[A-Za-z0-9.-]+/(users|global)/", u
            )
        )
        bad = [u for x in lists for u in x if not relative(u)] + [
            x for x in lists if len(set(x)) != len(x)
        ]
        fetched = {
            urllib.parse.unquote(e["path"]).split("/xcap-root/", 1)[-1]
            for e in self.requests("http-proxy")
            if e["method"] == "GET"
        }
        unknown = sorted({u for x in lists for u in x} - fetched)
        clear(
            step,
            'one <entry> for each document, its "uri" a relative path reference (RFC 5875) to a document the client reads',
            req("6.3.13.2.2/p1/b)1)#2"),
            bool(lists) and not bad and not unknown,
            "relative paths, no duplicate, the documents read",
            f"bad {bad[:3]}; not read {unknown[:3]}",
        )
        configured = {
            self.config[r]["sip"]["identity"].split("@")[0][4:]: (
                self.config[r].get("cms") or {}
            ).get("subscription_psi", self.config[r]["mcptt"]["service_uri"])
            for r in CLIENTS
        }
        wrong = [(m['target'], configured.get(re.search(r'sip:([^@>;]+)@', m['headers']['from'][0])[1])) for m in initial
                 if m['target'] != configured.get(re.search(r'sip:([^@>;]+)@', m['headers']['from'][0])[1])]  # fmt: skip
        check(
            step,
            "the Request-URI is the configured public service identity for the subscription proxy function",
            req("6.3.13.2.2/p1/b)2)"),
            bool(initial) and not wrong,
            "cms.subscription_psi, or the MCPTT PSI without one",
            wrong[:2] or sorted({m["target"] for m in initial}),
            "which configuration item holds this PSI is not defined (Known limitations): the client takes cms.subscription_psi",
        )
        tokens = {}
        for e in self.requests("http-proxy"):
            if e["claims"].get("mcptt_id"):
                tokens.setdefault(e["claims"]["mcptt_id"], set()).add(
                    e["claims"].get("jti")
                )
        mismatch = []
        for m in initial:
            text = dict(parts(m)).get(INFO, "")
            found = re.search(
                r"<mcptt-access-token[^>]*>\s*<mcpttString>([^<]+)<", text
            )
            got = claims(found[1]) if found else {}
            if not found or got.get("jti") not in tokens.get(
                got.get("mcptt_id"), set()
            ):
                mismatch.append(m["call_id"][:12])
        clear(
            step,
            "an application/vnd.3gpp.mcptt-info+xml MIME body with <mcptt-access-token>: the access token of the client's sign-in "
            "(the one it sends to the HTTP servers)",
            req("6.3.13.2.2/p1/c)"),
            bool(initial) and not mismatch,
            "the same token",
            f"mismatched {mismatch}",
        )
        # The NOTIFY of a change, then the client's GET of the document.
        step = "a change of client-c's user profile"
        notified = [m for m in self.messages if m['request'] and m['method'] == 'NOTIFY' and m['time'] > self.marks['change'] and m['time'] < self.marks['change'] + 15
                    and any('client-c.mcptt' in s and 'user-profile' in s for s in self.named(m))]  # fmt: skip
        ok_answers = [
            r for m in notified for r in self.responses(m) if r["status"] == 200
        ]
        gets = [e for e in self.requests('http-proxy') if e['time'] > self.marks['change'] and e['method'] == 'GET' and 'client-c.mcptt' in e['path']
                and 'user-profile' in e['path'] and e['claims'].get('mcptt_id', '').startswith('sip:client-c.')]  # fmt: skip
        later = bool(notified) and any(e["time"] >= notified[0]["time"] for e in gets)
        check(
            step,
            "the client handles the NOTIFY (RFC 5875): answers it 200 and retrieves the document it names",
            req("6.3.13.2.2/p2/2)"),
            bool(ok_answers) and later,
            "a 200, then a GET",
            f"NOTIFYs {len(notified)}, 200 {len(ok_answers)}, GETs after {len(gets)}",
        )
        # RFC 5875 (RFC 5874 section 4): the NOTIFY names the documents that changed, here client-c's user profile alone;
        # the client reads those, not the other documents of its subscription. Its GETs from that NOTIFY to the next one
        # of the dialog (or to the profile's restore).
        first = notified[0] if notified else None
        named, others, read, unnamed = [], [], [], []
        if first:
            # The next NOTIFY: another CSeq (the capture holds each one on both legs of the SIP core).
            later_notifies = [m["time"] for m in self.messages if m["request"] and m["method"] == "NOTIFY"
                              and m["call_id"] == first["call_id"] and m["time"] > first["time"]
                              and m["headers"]["cseq"][0] != first["headers"]["cseq"][0]]  # fmt: skip
            end = min(later_notifies + [self.marks["change"] + 15])
            named = sorted({urllib.parse.unquote(d) for d in self.named(first)})
            subscribed = (self.status("client-c").get("configuration") or {}).get("subscribed_documents") or []
            others = sorted({urllib.parse.unquote(d) for d in subscribed} - set(named))
            read = sorted({urllib.parse.unquote(e["path"]).split("?")[0].split("/xcap-root/", 1)[-1]
                           for e in self.requests("http-proxy") if e["method"] == "GET" and first["time"] <= e["time"] < end
                           and e["claims"].get("mcptt_id", "").startswith("sip:client-c.") and "//cms:" in e["path"]})  # fmt: skip
            unnamed = [d for d in others if d in read]
        check(
            step,
            "the client handles the NOTIFY by RFC 5875: it retrieves the documents the NOTIFY names and not the other "
            "documents of its subscription",
            req("6.3.13.2.2/p2/2)"),
            bool(named) and bool(others) and all(d in read for d in named) and not unnamed,
            "the named documents read, no other",
            f"named {named}; read {read}; read though not named {unnamed}",
        )
        # The second profile: the modified list.
        step = "client-c selects its second user profile and goes back"
        window = [m for m in self.messages if m['request'] and m['method'] == 'SUBSCRIBE' and self.marks['switch'] <= m['time'] <= self.marks['switched']
                  and 'client-c' in m['headers']['from'][0] and (m['headers']['event'] or [''])[0] == 'xcap-diff' and 'cm-' not in m['call_id']]  # fmt: skip
        # With identity hiding the <entry> URIs are encrypted on the wire: a resource list in the dialog is the new list
        # (6.3.13.2.2/p3/c) checks its protection).
        resub = [
            m
            for m in window
            if "tag=" in m["headers"]["to"][0]
            and ("profile-2" in dict(parts(m)).get(LIST, "") or (self.hiding and LIST in dict(parts(m))))
        ]
        ended = [
            m
            for m in window
            if "tag=" in m["headers"]["to"][0]
            and (m["headers"]["expires"] or [""])[0] == "0"
        ]
        fresh = [
            m
            for m in window
            if "tag=" not in m["headers"]["to"][0]
            and ("profile-2" in dict(parts(m)).get(LIST, "") or (self.hiding and hidden(m)))
        ]
        seen = f"{len(resub)} re-SUBSCRIBE with the new list; {len(ended)} ending (Expires 0), {len(fresh)} new initial SUBSCRIBE"
        if self.marks.get("switch_error") or self.marks.get("second") not in (200, 201):
            check(
                step,
                "the second profile is selected",
                req("6.3.13.2.2/p3"),
                "unchecked",
                "selected",
                f"{self.marks.get('second')}: {self.marks.get('switch_error')}",
            )
            return
        r = resub[0] if resub else None
        check(
            step,
            "a SIP re-SUBSCRIBE (in the dialog) for the modified list of documents",
            req("6.3.13.2.2/p3"),
            bool(resub),
            "re-SUBSCRIBE",
            seen,
        )
        check(
            step,
            "it uses the subscription proxy function",
            req("6.3.13.2.2/p3/b)"),
            bool(r),
            "a list in the re-SUBSCRIBE",
            seen,
        )
        check(
            step,
            "with an application/resource-lists+xml MIME body",
            req("6.3.13.2.2/p3/b)1)"),
            bool(r) and LIST in dict(parts(r)),
            "present",
            seen,
        )
        clear(
            step,
            "one <entry> for each document, a relative path",
            req("6.3.13.2.2/p3/b)1)#2"),
            bool(r) and all(relative(u) for u in entries(dict(parts(r)).get(LIST, ""))),
            "relative paths",
            seen,
        )
        check(
            step,
            "the g.3gpp.icsi-ref media feature tag with the MCPTT ICSI in the Contact",
            req("6.3.13.2.2/p3/d)"),
            bool(r) and "icsi-ref" in (r["headers"]["contact"] or [""])[0],
            "in the Contact",
            seen,
        )

    # ------------------------------------------------------------------------------
    def identity_hiding(self):
        """TS 24.484 clause 6.3.13.2.2 p1 d), p2 1), p3 c) (the client) and clause 6.3.13.3.2.2 p2 a), p2 b), p3, p5 a) (the
        CMS): the configuration subscriptions with identity hiding, on the wire, as case CM.9 of both sides. Only on a lab
        whose clients have it on (--cms-identity-hiding); other labs have no CM.9, so a dashboard keeps the newest run that
        has one."""
        client = lambda step, name, ref, ok, want, got, note="": self.client.check(
            "CM.9", step, name, ref, ok, want, got, note
        )
        server = lambda step, name, ref, ok, want, got, note="": self.servers.check(
            "CM.9", step, name, ref, ok, want, got, note
        )
        step = "the configuration subscriptions with identity hiding (cms.identity_hiding)"
        if not self.hiding:
            return
        initial, seen = [], set()
        for m in self.messages:
            if not (m["request"] and m["method"] == "SUBSCRIBE" and (m["headers"]["event"] or [""])[0] == "xcap-diff"
                    and "tag=" not in m["headers"]["to"][0] and "cm-" not in m["call_id"]
                    and m["time"] >= self.marks["start"]):  # fmt: skip
                continue
            # By dialog: the last initial SUBSCRIBE of each (the first is challenged 407 by the SIP core).
            if m["call_id"] in seen:
                initial = [n for n in initial if n["call_id"] != m["call_id"]]
            seen.add(m["call_id"])
            initial.append(m)
        # The configuration subscriptions: those whose application/mikey carries a CSK (purpose tag 2, TS 33.180 annex
        # G); the GKTP and group document subscriptions of the same clients carry none.
        csks = {m["call_id"]: csk_id(dict(parts(m)).get(MIKEY, "")) for m in initial if hidden(m)}
        hiding = [m for m in initial if hidden(m)]
        users = sorted({re.search(r"sip:([^@>;]+)@", m["headers"]["from"][0])[1] for m in hiding})
        answered = [m for m in hiding if any(r["status"] == 200 for r in self.responses(m))]
        client(step, "identity hiding required: each client's initial configuration SUBSCRIBE carries the CSK",
               req("6.3.13.2.2/p1/d)"), len(users) == len(CLIENTS) and len(answered) >= len(CLIENTS),
               f"{len(CLIENTS)} clients, answered 200", f"clients {users}; {len(answered)}/{len(hiding)} answered 200")  # fmt: skip
        good_csk = [c for c, i in csks.items() if i is not None and i >> 28 == 2]
        client(step, "an application/mikey MIME body with the CSK (a MIKEY-SAKKE I_MESSAGE whose CSB-ID is a CSK-ID)",
               req("6.3.13.2.2/p1/d)2)"), bool(hiding) and len(good_csk) == len(hiding), "every one",
               f"{len(good_csk)}/{len(hiding)}; e.g. {['%08x' % csks[c] for c in good_csk[:2]]}")  # fmt: skip
        # d) 1): the mcptt-info and resource-lists encrypted under that CSK (<EncryptedData>, no clear access token, no
        # clear MC service ID in the documents) and signed (TS 24.379 clauses 6.6.2.3.1 and 6.6.3.3.1).
        bad = []
        for m in hiding:
            body = dict(parts(m))
            info, lists, signatures = body.get(INFO, ""), body.get(LIST, ""), body.get(SIGNED, "")
            user = re.search(r"sip:([^@>;]+)@", m["headers"]["from"][0])[1]
            ok = ("EncryptedData" in info and "<mcpttString>ey" not in info and user.split(".")[0] not in lists
                  and "mc1-encryption" in lists and key_names(info) == {csks[m["call_id"]]}
                  and csks[m["call_id"]] in key_names(signatures) and len(re.findall(r"<(?:\w+:)?Reference\b", signatures)) >= 2)  # fmt: skip
            if not ok:
                bad.append(m["call_id"][:12])
        sample = dict(parts(hiding[0])).get(INFO, "") if hiding else ""
        client(step, "the mcptt-info (<mcptt-access-token> as <EncryptedData>) and the resource-lists (encrypted <entry> "
               "URIs) protected with the CSK of the application/mikey body: encrypted and signed (TS 24.379)",
               req("6.3.13.2.2/p1/d)1)"), bool(hiding) and not bad, "every one",
               f"not protected {bad}; e.g. {re.sub(r'<CipherValue>[^<]{12}[^<]*', '<CipherValue>…', sample)[150:330]}")  # fmt: skip
        # p2 1): the CMS's NOTIFYs under the CSK, answered 200, the documents they name read after them.
        notifies = [m for m in self.messages if m["request"] and m["method"] == "NOTIFY" and m["call_id"] in csks]
        signed_notifies = [m for m in notifies if csks[m["call_id"]] in key_names(dict(parts(m)).get(SIGNED, ""))]
        ok_answers = [m for m in notifies if any(r["status"] == 200 for r in self.responses(m))]
        first = {}
        for m in notifies:
            user = re.search(r"sip:([^@>;]+)@", m["headers"]["to"][0])[1]
            first.setdefault(user, m["time"])
        gets = {u: [e for e in self.requests("http-proxy") if e["method"] == "GET" and e["time"] >= t
                    and e["claims"].get("mcptt_id", "").startswith(f"sip:{u}.") and "//cms:" in e["path"]]
                for u, t in first.items()}  # fmt: skip
        read = sorted(u for u, g in gets.items() if g)
        client(step, "the CMC handles the NOTIFYs under the CSK (TS 24.379 integrity and confidentiality procedures for "
               "MC client): answers them 200 and reads the documents after them",
               req("6.3.13.2.2/p2/1)"), bool(notifies) and len(ok_answers) == len(notifies) and len(read) == len(CLIENTS),
               "every NOTIFY 200, every client reads its documents",
               f"NOTIFYs {len(notifies)} (signed under the CSK {len(signed_notifies)}), 200 {len(ok_answers)}, clients reading after "
               f"the NOTIFY {read}")  # fmt: skip
        # p3 c) and p5 a): re-SUBSCRIBEs in those dialogs that carry an mcptt-info or a resource list.
        resubs = [m for m in self.messages if m["request"] and m["method"] == "SUBSCRIBE" and m["call_id"] in csks
                  and "tag=" in m["headers"]["to"][0] and ({INFO, LIST} & set(dict(parts(m))))]  # fmt: skip
        protected = [m for m in resubs if all(csks[m["call_id"]] in key_names(t) for k, t in parts(m) if k in (INFO, LIST))]
        refreshes = len([m for m in self.messages if m["request"] and m["method"] == "SUBSCRIBE" and m["call_id"] in csks
                         and "tag=" in m["headers"]["to"][0]])  # fmt: skip
        none = f"no re-SUBSCRIBE with an mcptt-info or resource-lists body in this run ({refreshes} without bodies)"
        client(step, "a re-SUBSCRIBE's mcptt-info and resource-lists protected with the CSK of the initial SUBSCRIBE",
               req("6.3.13.2.2/p3/c)"), (len(protected) == len(resubs)) if resubs else "unchecked", "every one",
               f"{len(protected)}/{len(resubs)}", "" if resubs else none + " (unit tests: test_private_states "
               "configuration_identity_hiding)")  # fmt: skip
        # The CMS (the MCPTT server's subscription function).
        subscriber = lambda m: re.search(r"sip:([^@>;]+)@", m["headers"]["from"][0])[1]
        own = [m for m in hiding if any(r["status"] == 200 for r in self.responses(m))
               and any("/users/" in s and f"{subscriber(m)}.mcptt" in s for n in notifies if n["call_id"] == m["call_id"]
                       for s in self.named(n))]  # fmt: skip
        server(step, "<EncryptedData> in the mcptt-info and the CSK in application/mikey: the CMS decrypts the mcptt-info "
               "(it identifies the subscriber from the access token: 200, and the NOTIFY names that user's documents)",
               req("6.3.13.3.2.2/p2/a)"), bool(hiding) and len(own) == len(hiding), "every one",
               f"{len(own)}/{len(hiding)}")  # fmt: skip
        listed = [m for m in own if any("user-profile" in s for n in notifies if n["call_id"] == m["call_id"] for s in self.named(n))
                  and any("service-config" in s for n in notifies if n["call_id"] == m["call_id"] for s in self.named(n))]  # fmt: skip
        server(step, "<EncryptedData> in the resource-lists and the CSK in application/mikey: the CMS decrypts the "
               "resource-lists (the NOTIFY names the documents the encrypted <entry> elements list)",
               req("6.3.13.3.2.2/p2/b)"), bool(hiding) and len(listed) == len(hiding), "every one",
               f"{len(listed)}/{len(hiding)}")  # fmt: skip
        clear = [m["call_id"][:12] for m in notifies if csks[m["call_id"]] not in key_names(dict(parts(m)).get(SIGNED, ""))]
        sample = next((dict(parts(m)).get(SIGNED, "") for m in signed_notifies), "")
        server(step, "every NOTIFY of these subscriptions protected with the CSK received (TS 24.379 procedures for MCPTT "
               "server: the XML bodies signed under it, KeyName the CSK-ID)",
               req("6.3.13.3.2.2/p3"), bool(notifies) and not clear, "every NOTIFY",
               f"{len(notifies) - len(clear)}/{len(notifies)} signed under the subscription's CSK; not {clear[:3]}; "
               f"e.g. KeyName {sorted('%08x' % k for k in key_names(sample))}")  # fmt: skip
        # p3 with TS 24.379 clause 6.6.2.3.4: the selectors of the xcap-diff body (they name the MCPTT ID and the
        # documents) encrypted as URIs under the CSK, none in the clear.
        naming = [m for m in notifies if selectors(m)]
        exposed = []
        for m in naming:
            user = re.search(r"sip:([^@>;]+)@", m["headers"]["to"][0])[1]
            sels, text = selectors(m), dict(parts(m)).get(DIFF, "")
            ids = {k for s in sels if (found := ENCRYPTED_URI.fullmatch(s)) for k in key_names(f";key-id={found[1]}")}
            in_clear = user.split(".")[0] in text or "/users/" in text
            if len(hidden_selectors(m)) != len(sels) or ids != {csks[m["call_id"]]} or in_clear:
                exposed.append(m["call_id"][:12])
        sel = next((hidden_selectors(m)[0] for m in naming if hidden_selectors(m)), "")
        server(step, "the xcap-diff body of every NOTIFY of these subscriptions under the CSK received: each \"sel\" (the "
               "MCPTT ID and the document path) encrypted as a URI (TS 24.379 clause 6.6.2.3.4, KeyName the CSK-ID), no "
               "MC service ID in the clear",
               req("6.3.13.3.2.2/p3"), bool(naming) and not exposed, "every NOTIFY naming documents",
               f"{len(naming) - len(exposed)}/{len(naming)} encrypted; in the clear {exposed[:3]}; e.g. sel=\"{sel[:40]}…{sel[-50:]}\"")  # fmt: skip
        # p2 1) on those NOTIFYs: decrypted (TS 24.379 clause 6.6.2.4.3), answered 200, and the documents the CMS named
        # (its MCPTT user profile and service configuration, in the first NOTIFY of the dialog: the full state) read.
        hidden_notifies = [m for m in naming if hidden_selectors(m)]
        refused = [m["call_id"][:12] for m in hidden_notifies if not any(r["status"] == 200 for r in self.responses(m))]
        fetched, missing = [], []
        for call in csks:
            first_notify = next((m for m in hidden_notifies if m["call_id"] == call), None)
            if first_notify is None:
                continue
            user = re.search(r"sip:([^@>;]+)@", first_notify["headers"]["to"][0])[1]
            wanted = [urllib.parse.unquote(d) for d in self.named(first_notify)
                      if "mcptt.user-profile" in d or "mcptt.service-config" in d]  # fmt: skip
            paths = [urllib.parse.unquote(e["path"]) for e in self.requests("http-proxy") if e["method"] == "GET"
                     and e["time"] >= first_notify["time"] and e["claims"].get("mcptt_id", "").startswith(f"sip:{user}.")]  # fmt: skip
            lacking = [d for d in wanted if not any(p.split("?")[0].endswith("/" + d) for p in paths)]
            # RFC 5874 section 4: a document the client read before the NOTIFY, not written since (no PUT or DELETE at
            # the CMS), is held with the entity tag the NOTIFY names: it need not be read again.
            held = [d for d in lacking if self.held(user, d, first_notify["time"])]
            lacking = [d for d in lacking if d not in held]
            (missing if lacking or not wanted else fetched).append(f"{user}" + (f": {lacking[:2]}" if lacking else "")
                                                                   + (" (held: " + ", ".join(d.split("/")[0] for d in held) + ")" if held else ""))
        client(step, "the CMC decrypts the NOTIFY's encrypted selectors under the CSK (TS 24.379 procedures for MC client) "
               "and handles it by RFC 5875: answers 200 and retrieves the MCPTT user profile and service configuration "
               "the CMS named (RFC 5874: unless it holds the document unchanged)",
               req("6.3.13.2.2/p2/1)", "6.3.13.2.2/p2/2)"),
               bool(hidden_notifies) and not refused and not missing and len(fetched) >= len(CLIENTS),
               "every NOTIFY 200, each client reads the documents named",
               f"NOTIFYs with encrypted selectors {len(hidden_notifies)}, not 200 {refused[:3]}; read {sorted(fetched)}; "
               f"not read {missing[:3]}")  # fmt: skip
        # Those that reached the CMS: not the ones the SIP core challenged (401/407, sent again with credentials).
        reached = [m for m in resubs if any(r["status"] not in (401, 407) for r in self.responses(m))]
        accepted = [m for m in reached if any(r["status"] == 200 for r in self.responses(m))]
        server(step, "a re-SUBSCRIBE's encrypted resource-lists decrypted with the CSK of the initial SUBSCRIBE (200)",
               req("6.3.13.3.2.2/p5/a)"), (len(accepted) == len(reached)) if reached else "unchecked", "every one",
               f"{len(accepted)}/{len(reached)}", "" if reached else none + " (unit test: test_subscription_protection)")  # fmt: skip

    # ------------------------------------------------------------------------------
    def client_requests(self):
        """CM.2: the clients' XCAP requests to the CMS, at the HTTP proxy."""
        check = lambda step, name, ref, ok, want, got, note="": self.client.check(
            "CM.2", step, name, ref, ok, want, got, note
        )
        cms = [
            e
            for e in self.requests("http-proxy")
            if "//cms:" in e["path"] and e["claims"].get("mcptt_id")
        ]
        step = "the clients' requests to the CMS, at the HTTP proxy"
        root = self.config["client-c"]["endpoints"]["cms"]
        secure = [
            e
            for e in cms
            if e["tls"] in ("TLSv1.2", "TLSv1.3") and e["path"].startswith("https://")
        ]
        check(
            step,
            "over TLS through the home HTTP proxy, in absolute-form (TS 24.482 annex A.2.1)",
            req("6.2.2/p1"),
            bool(cms) and len(secure) == len(cms),
            "every request",
            f"{len(secure)}/{len(cms)}",
        )
        gets = [e for e in cms if e["method"] == "GET"]
        auid = lambda e: urllib.parse.unquote(e["path"])[len(root) + 1 :].split("/", 1)[
            0
        ]
        rooted = [
            e
            for e in gets
            if e["path"].startswith(root + "/")
            and re.fullmatch(r"org\.3gpp\.[a-z.-]+", auid(e))
        ]
        check(
            step,
            'retrieval: an HTTP GET whose Request-URI is the CMSXCAPRootURI and the "auid" of the application usage',
            req("6.3.3.2.2/p1", "6.3.3.2.2/p1#2"),
            bool(gets) and len(rooted) == len(gets),
            "every GET",
            f"{len(rooted)}/{len(gets)}; e.g. {sorted({auid(e) for e in gets})[:4]}",
        )
        subscribed = any(
            (self.status(r).get("configuration") or {}).get("subscription_status")
            == 200
            for r in CLIENTS
        )
        check(
            step,
            "document management (OMA XDM 6.1.1: retrieval) and the subscription of clause 6.3.13.2.2",
            req("6.3.1.1/p1"),
            bool(rooted) and subscribed,
            "both",
            f"GETs {len(rooted)}, subscribed {subscribed}",
        )
        for clause, service in (
            ("8.3.1A", "mcptt"),
            ("9.3.1A", "mcvideo"),
            ("10.3.1A", "mcdata"),
        ):
            # A user's own profiles (an administrator's GETs of other users' profiles are not this procedure).
            mine = [
                e
                for e in gets
                if f"org.3gpp.{service}.user-profile/" in e["path"]
                and f"/users/{e['claims'].get(service + '_id')}/"
                in urllib.parse.unquote(e["path"])
            ]
            good = [e for e in mine if urllib.parse.unquote(e['path']) == f'{root}/org.3gpp.{service}.user-profile/users/{e["claims"].get(service + "_id")}/'
                    + re.search(rf'{service}-user-profile-\d+\.xml$', e['path'])[0]] if mine else []  # fmt: skip
            check(
                step,
                f"the {service} user profile: CMSXCAPROOTURI/org.3gpp.{service}.user-profile/users/<own {service} ID>/{service}-user-profile-<index>.xml",
                req(f"{clause}/p1"),
                bool(mine) and len(good) == len(mine),
                "every GET of a profile of its own",
                f"{len(good)}/{len(mine)}",
            )
        location = [e for e in gets if "location-user-config" in e["path"]]
        check(
            step,
            "the location user configuration document: CMSXCAPROOTURI/org.3gpp.mcs.location-user-config/users/sip:<MCSERVICEID>/location-user-config-<INDEX>.xml",
            req("7.4.1.2/p3"),
            bool(location),
            "a GET of it",
            f"{len(location)} GETs",
            "the Linux client does not read the location user configuration document",
        )
        step = "client-a (an administrator) sets an action of client-d's MCVideo user profile"
        puts = [
            e
            for e in cms
            if e["method"] == "PUT"
            and e["time"] >= self.marks.get("replace", 1e12)
            and "mcvideo.user-profile" in e["path"]
        ]
        good = [e for e in puts if e['path'].startswith(root + '/org.3gpp.mcvideo.user-profile/') and e['headers'].get('content-type', '').startswith('application/vnd.3gpp.mcvideo-user-profile+xml')
                and e['body'].lstrip().startswith('<') and e['status'] in (200, 201)]  # fmt: skip
        check(
            step,
            'update: the whole XML document of the application usage in an HTTP PUT (RFC 4825 "Create or Replace a Document"), '
            'its Request-URI the CMSXCAPRootURI and the "auid"',
            req("6.3.4.2/p1", "6.3.4.2/p1#2"),
            bool(puts) and len(good) == len(puts),
            "PUT replaced",
            f"{len(good)}/{len(puts)} ({self.marks.get('replaced_action')}; {self.marks.get('replace_error')})",
        )
        step = "client-a (an administrator) creates client-d's MCPTT user profile 3 (profile-create), then again"
        url = self.marks.get("created_url", "")
        made = [
            e
            for e in cms
            if e["method"] == "PUT"
            and e["time"] >= self.marks.get("create", 1e12)
            and urllib.parse.unquote(e["path"]) == url
        ]
        first, again = (
            self.marks.get("created") or {},
            self.marks.get("created_again") or {},
        )
        mime = "application/vnd.3gpp.mcptt-user-profile+xml"
        body = made[0]["body"] if made else ""
        check(
            step,
            "create: an XML document of the application usage (a user profile, its user-profile-index the new one) in an "
            'HTTP PUT (RFC 4825 "Create or Replace a Document"), answered 201 (Created) and taken as created',
            req("6.3.2.2/p1"),
            bool(made)
            and made[0]["headers"].get("content-type", "").startswith(mime)
            and body.lstrip().startswith("<")
            and 'user-profile-index="3"' in body
            and made[0]["status"] == 201
            and first.get("result") == "created",
            "PUT 201, created",
            f"{len(made)} PUTs; {[(e['status'], e['headers'].get('content-type')) for e in made]}; client {first.get('status')} "
            f"{first.get('result')} {self.marks.get('created_error')}",
        )
        auid = "org.3gpp.mcptt.user-profile"
        check(
            step,
            'the Request-URI of the HTTP PUT: the CMSXCAPRootURI with the "auid" of the application usage',
            req("6.3.2.2/p1#2"),
            bool(made)
            and all(
                urllib.parse.unquote(e["path"]).startswith(f"{root}/{auid}/users/")
                for e in made
            ),
            f"{root}/{auid}/users/sip:client-d.mcptt@mcx.test/mcptt-user-profile-3.xml",
            sorted({urllib.parse.unquote(e["path"]) for e in made}),
        )
        read = self.marks.get("created_read") or {}
        check(
            step,
            "the created document is then readable: a GET of it answers 200 with the document",
            req("6.3.2.2/p1"),
            read.get("status") == 200 and 'user-profile-index="3"' in read.get("body", ""),
            "200",
            f"{read.get('status')}; deleted after: {self.marks.get('created_deleted')}",
        )
        check(
            step,
            'a second creation does not replace the document: If-None-Match "*" (RFC 4825 section 7.11), 412 taken as '
            "the document there already",
            req("6.3.2.2/p1"),
            len(made) == 2
            and made[1]["headers"].get("if-none-match") == "*"
            and made[1]["status"] == 412
            and again.get("result") == "exists",
            "412, exists",
            f"{[(e['status'], e['headers'].get('if-none-match')) for e in made[1:]]}; client {again.get('status')} "
            f"{again.get('result')} {self.marks.get('created_again_error')}",
        )

    # ------------------------------------------------------------------------------
    def subscription_function(self):
        """CM.3: the CMS subscription function (the MCPTT server)."""
        check = lambda step, name, ref, ok, want, got, note="": self.servers.check(
            "CM.3", step, name, ref, ok, want, got, note
        )
        results = {r["name"]: r for r in self.crafted["results"]}
        notifies = lambda call: [
            m
            for m in self.messages
            if m["request"] and m["method"] == "NOTIFY" and m["call_id"] == call
        ]
        step = "client-c subscribes to documents of its own of the other application usages"
        support = results.get("support", {})
        named = {s for m in notifies(support.get("call_id")) for s in selected(m)}
        for clause, document in zip(
            ("9.3.2.12", "10.3.2.12", "7.4.2.12"), self.support
        ):
            check(
                step,
                f"subscription to changes is supported for {document.split('/')[0]}: the document is notified",
                req(f"{clause}/p1"),
                support.get("status") == 200 and document in named,
                "accepted and notified",
                f"{support.get('status')}; notified {sorted(named)}",
            )
        step = "client-c subscribes to another user's user profile only"
        check(
            step,
            "not authorized for any document listed: 403 (Forbidden)",
            req("6.3.13.3.2.2/p2/d)"),
            results.get("other", {}).get("status") == 403,
            403,
            results.get("other", {}).get("status"),
        )
        step = "client-c re-subscribes with its own MCPTT user profile added"
        more = results.get("more", {})
        later = [
            s
            for m in notifies(more.get("call_id"))
            if m["time"] >= more.get("sent", 1e12)
            for s in selected(m)
        ]
        check(
            step,
            "the NOTIFY names the added document by its XCAP URI",
            req("6.3.13.3.2.2/p5/b)"),
            more.get("status") == 200 and self.mcptt_profile in later,
            "the added profile notified",
            f"{more.get('status')}; {later}",
        )
        step = "client-c subscribes to its MCPTT user profile 9, which client-a creates and deletes meanwhile"
        absent, sub = self.absent
        # Each NOTIFY once (the capture at the SIP core has it on both legs).
        dialog = sorted({m["headers"]["cseq"][0]: m for m in sorted(notifies(sub.get("call_id")), key=lambda m: -m["time"])}.values(),
                        key=lambda m: m["time"])  # fmt: skip
        documents = lambda m: re.findall(r"<document\s[^>]*>", m["body"])
        attr = lambda d, a: (re.search(rf'{a}="([^"]*)"', d) or [None, None])[1]
        created, deleted = (
            self.marks["absent_created_at"],
            self.marks["absent_deleted_at"],
        )
        before = [
            attr(d, "sel") for m in dialog if m["time"] < created for d in documents(m)
        ]
        made = [
            d for m in dialog if created <= m["time"] < deleted for d in documents(m)
        ]
        gone = [d for m in dialog if m["time"] >= deleted for d in documents(m)]
        timely = (
            sub.get("status") == 200
            and sub.get("sent", 1e12) < created
            and bool(dialog)
            and dialog[0]["time"] < created
        )
        check(
            step,
            "a document that does not exist is not reported (RFC 5875, RFC 5874): no NOTIFY names it or another document in its place",
            req("6.3.13.3.2.2/p2/e)"),
            timely and not before,
            "200, the initial NOTIFY before the document is created naming no document",
            f"{sub.get('status')}; {len(dialog)} NOTIFYs; before the creation {before}",
        )
        check(
            step,
            'once created, the document is reported by its XCAP URI with a "new-etag" and no "previous-etag" (RFC 5875)',
            req("6.3.13.3.2.2/p2/e)"),
            timely
            and self.marks.get("absent_created") == 201
            and len(made) == 1
            and attr(made[0], "sel") == absent
            and attr(made[0], "new-etag")
            and attr(made[0], "previous-etag") is None,
            f'201; one <document sel="{absent}" new-etag=...>',
            f"{self.marks.get('absent_created')}; {made}",
        )
        check(
            step,
            'once deleted, it is reported with a "previous-etag" and no "new-etag" (RFC 5875, RFC 5874)',
            req("6.3.13.3.2.2/p2/e)"),
            timely
            and self.marks.get("absent_deleted") == 200
            and len(gone) == 1
            and attr(gone[0], "sel") == absent
            and attr(gone[0], "previous-etag")
            == (attr(made[0], "new-etag") if made else "")
            and attr(gone[0], "new-etag") is None,
            "200; the previous-etag of the creation, no new-etag",
            f"{self.marks.get('absent_deleted')}; {gone}",
        )
        step = "the clients' subscriptions"
        clients = [m for m in self.messages if m['request'] and m['method'] == 'NOTIFY' and m['time'] > self.marks['start'] and 'cm-' not in m['call_id']
                   and re.search(r'sip:client-|sip:alice|sip:bob', m['headers']['to'][0]) and self.named(m)]  # fmt: skip
        # With identity hiding the selectors are encrypted on the wire (CM.9 checks it): the ones the CMS logged.
        rooted = [m for m in clients if all(re.match(r'org\.(3gpp|openmobilealliance)\.[A-Za-z0-9.-]+/(users|global)/', s) for s in self.named(m))
                  and 'xcap-root="' in m['body']]  # fmt: skip
        check(
            step,
            'the NOTIFYs name each configuration management document by its XCAP URI (xcap-root and a relative "sel")',
            req("6.3.13.3.2.2/p2/e)"),
            bool(clients) and len(rooted) == len(clients),
            "every NOTIFY",
            f"{len(rooted)}/{len(clients)}",
        )
        step = "the MCS servers' subscriptions and one from client-c with the request of an MCS server"
        servers = [m for m in self.messages if m['request'] and m['method'] == 'SUBSCRIBE' and m['time'] > self.marks['start']
                   and ';auid=' in m['target'] and 'tag=' not in m['headers']['to'][0] and 'cm-' not in m['call_id']]  # fmt: skip
        accepted = [
            m for m in servers if any(r["status"] == 200 for r in self.responses(m))
        ]
        asserted = sorted(
            {
                (m["headers"]["p-asserted-identity"] or m["headers"]["from"])[0]
                .strip("<>")
                .split(">")[0]
                for m in accepted
            }
        )
        refused = results.get("server", {}).get("status")
        check(
            step,
            "the P-Asserted-Identity is the authenticated identity: the listed MCS servers are accepted, a user is refused",
            req("6.3.13.3.2.4/p4/a)"),
            bool(accepted) and refused == 403,
            "servers 200, client-c 403",
            f"accepted {asserted}; client-c {refused}",
        )
        check(
            step,
            "an identity not authorized: 403 (Forbidden)",
            req("6.3.13.3.2.4/p4/b)"),
            refused == 403,
            403,
            refused,
        )
        check(
            step,
            "the CMS is configured with the authorized MCS server list (the PSIs of the MCS servers of its provider)",
            req("6.2.4.1/p2"),
            bool(accepted) and refused == 403,
            "servers accepted, others not",
            f"accepted {asserted}; client-c {refused}",
        )
        served = [
            m for m in accepted if any(selected(n) for n in notifies(m["call_id"]))
        ]
        check(
            step,
            "it acts as notifier (RFC 5875): the servers' subscriptions get xcap-diff NOTIFYs naming their service configuration document",
            req("6.3.13.3.2.4/p4/c)"),
            bool(accepted) and len(served) == len(accepted),
            "each",
            f"{len(served)}/{len(accepted)}",
        )
        step = "the identities the subscription function answers at"
        targets = sorted({m['target'].split(';')[0] for m in self.messages if m['request'] and m['method'] == 'SUBSCRIBE' and (m['headers']['event'] or [''])[0] == 'xcap-diff'
                          and any(r['status'] == 200 for r in self.responses(m)) and 'tag=' not in m['headers']['to'][0]})  # fmt: skip
        check(
            step,
            "its own PSI for the subscription proxy function (the clients' subscriptions to several documents)",
            req("6.3.13.3.1/p2"),
            bool(targets),
            "answered",
            targets,
        )
        check(
            step,
            'its own PSI for accessing documents (the MCS servers\' subscriptions with an "auid")',
            req("6.3.13.3.1/p3"),
            bool(accepted),
            "answered",
            asserted,
        )
        sip_ok = bool(accepted) and all(
            "tag=" in r["headers"]["to"][0] and r["headers"]["expires"]
            for m in accepted
            for r in self.responses(m)
            if r["status"] == 200
        )
        check(
            step,
            "SIP requests and responses as in TS 24.229 (the 200 with a To tag and Expires, the NOTIFYs with Subscription-State)",
            req("6.2.4.1/p4"),
            sip_ok
            and all(
                n["headers"]["subscription-state"]
                for m in accepted
                for n in notifies(m["call_id"])
            ),
            "yes",
            len(accepted),
        )

    # ------------------------------------------------------------------------------
    def put(self, url, body, mime, role="client-a"):
        return self.xcap(role, [("PUT", url, body, {"Content-Type": mime})])[0]

    def get(self, url, role="client-a"):
        return self.xcap(role, [("GET", url, None, None)])[0]

    def delete(self, url, role="client-a"):
        return self.xcap(role, [("DELETE", url, None, None)])[0]

    def documents(self):
        """CM.5 to CM.8: the documents' structure as the CMS enforces it (TS 24.484 x.3.2.1, x.3.2.3, 8.2.2.1), the
        UE initial configuration (7.2) and the location user configuration (7.4.1)."""
        root = self.config["client-c"]["endpoints"]["cms"]
        server = lambda case, step, name, ref, ok, want, got, note="": (
            self.servers.check(case, step, name, ref, ok, want, got, note)
        )
        client = lambda case, step, name, ref, ok, want, got, note="": (
            self.client.check(case, step, name, ref, ok, want, got, note)
        )
        corner = "<Corner><Longitude>100</Longitude><Latitude>200</Latitude></Corner>"
        arc = (
            "<EllipsoidArcArea><Center><Longitude>1</Longitude><Latitude>2</Latitude></Center><Radius>10</Radius>"
            "<OffsetAngle>5</OffsetAngle><IncludedAngle>90</IncludedAngle></EllipsoidArcArea>"
        )
        criteria = (
            "<ListOfLocationCriteria><EnterSpecificArea><PolygonArea>"
            + corner * 3
            + "</PolygonArea></EnterSpecificArea>"
            "<ExitSpecificArea>" + arc + "</ExitSpecificArea></ListOfLocationCriteria>"
            "<ListOfActiveFunctionalAliasCriteria><entry><uri-entry>sip:fa-1@mcx.test</uri-entry></entry></ListOfActiveFunctionalAliasCriteria>"
        )
        motion = "<Speed><MinimumSpeed>0</MinimumSpeed><MaximumSpeed>50</MaximumSpeed></Speed><Heading><MinimumHeading>0</MinimumHeading><MaximumHeading>90</MaximumHeading></Heading>"
        init_doc = (
            self.status("client-c")
            .get("configuration", {})
            .get("subscribed_documents", [])
        )
        init_doc = next((d for d in init_doc if "ue-init-config" in d), "")
        init_xml = (
            re.sub(
                r"^<\?xml[^>]*\?>\s*",
                "",
                self.get(f"{root}/{init_doc}", "client-c")["body"],
            )
            if init_doc
            else ""
        )
        extras = {
            "mcptt": "",
            "mcvideo": (
                "<FunctionalAliasList><entry><uri-entry>sip:fa-1@mcx.test</uri-entry></entry></FunctionalAliasList>"
                "<IncomingPrivateCallList><PrivateCallURI><uri-entry>sip:client-a.mcvideo@mcx.test</uri-entry></PrivateCallURI></IncomingPrivateCallList>"
                "<user-max-simultaneous-authorizations>1</user-max-simultaneous-authorizations>"
                "<MigratablePartnerMCVideoSystemInfo><PartnerMCVideoSystemId>sip:partner@other.test</PartnerMCVideoSystemId>"
                + init_xml
                + "</MigratablePartnerMCVideoSystemInfo>"
            ),
            "mcdata": "<allow-store-group-comm-in-msgstore>true</allow-store-group-comm-in-msgstore>",
        }
        clauses = {"mcptt": "8.3.2", "mcvideo": "9.3.2", "mcdata": "10.3.2"}
        # The items of each rule, by clause (the paragraph numbers differ by service).
        items = {
            "mcptt": dict(
                polygon="p4",
                center="p5/1)",
                radius="p5/2)",
                offset="p5/3)",
                included="p5/4)",
                point="p6",
                longitude="p7",
                latitude="p8",
                speed="p9",
                heading="p10",
            ),
            "mcvideo": dict(
                affiliation="p4/1)",
                affiliation_fa="p4/2)",
                deaffiliation="p5/1)",
                deaffiliation_fa="p5/2)",
                polygon="p6",
                center="p7/1)",
                radius="p7/2)",
                offset="p7/3)",
                included="p7/4)",
                point="p8",
                longitude="p9",
                latitude="p10",
                speed="p11",
                heading="p12",
                fa_list="p2/9)i)",
                incoming="p2/9)i)ii)",
                incoming_uri="p2/9)i)ii)A)",
                max_auth="p2/9)i)iii)",
                partner="p2/9)i)iv)",
                partner_id="p2/9)i)iv)A)",
                partner_access="p2/9)i)iv)B)",
            ),
            "mcdata": dict(
                affiliation="p4/1)",
                affiliation_fa="p4/2)",
                deaffiliation="p5/1)",
                deaffiliation_fa="p5/2)",
                polygon="p6",
                center="p7/1)",
                radius="p7/2)",
                offset="p7/3)",
                included="p7/4)",
                point="p8",
                speed="p9",
                heading="p10",
                cancel_id="p2/8)g)i)A)",
                cancel_kms="p2/8)g)i)B)",
                store_group="p2/9)b)vi)",
            ),
        }
        rich = {}
        for service in ("mcptt", "mcvideo", "mcdata"):
            case, clause, mime = (
                "CM.5",
                clauses[service],
                f"application/vnd.3gpp.{service}-user-profile+xml",
            )
            own = f"sip:client-c.{service}@mcx.test"
            base = self.get(
                f"{root}/org.3gpp.{service}.user-profile/users/{own}/{service}-user-profile-1.xml"
            )["body"]
            block = ('<RulesForAffiliation>' + criteria + '</RulesForAffiliation><RulesForDeaffiliation>' + criteria + '</RulesForDeaffiliation>'
                     + motion + extras[service])  # fmt: skip
            full = base.replace(
                "<anyExt><LocationUserProfileURI>",
                "<anyExt>" + block + "<LocationUserProfileURI>",
                1,
            )
            url = f"{root}/org.3gpp.{service}.user-profile/users/{own}/{service}-user-profile-3.xml"
            full3 = full.replace('user-profile-index="1"', 'user-profile-index="3"', 1)
            step = f"client-a stores a {service.upper()} user profile with every optional structure, then broken ones"
            first = self.put(url, full3, mime)
            back = self.get(url)["body"] if first["status"] in (200, 201) else ""
            kept = all(
                x in back
                for x in (
                    "<PolygonArea>",
                    "<EllipsoidArcArea>",
                    "<Speed>",
                    "<Heading>",
                    "<ListOfActiveFunctionalAliasCriteria>",
                )
            )
            rich[service] = (full, first["status"])
            it = items[service]
            name = lambda key, clause=clause, it=it: req(f"{clause}.1/{it[key]}") if key in it else None
            whole = [req(f'{clause}.3/p1')] + [name(k) for k in ('affiliation', 'affiliation_fa', 'deaffiliation', 'deaffiliation_fa',
                                                                    'fa_list', 'incoming', 'incoming_uri', 'max_auth', 'partner',
                                                                    'cancel_id', 'cancel_kms', 'store_group') if k in it]  # fmt: skip
            server(
                case,
                step,
                "the document with <RulesForAffiliation> and <RulesForDeaffiliation> (a <ListOfLocationCriteria> and a "
                "<ListOfActiveFunctionalAliasCriteria>), <Speed>, <Heading> and the service's own optional elements is accepted and served back",
                "; ".join(whole),
                first["status"] in (200, 201) and kept,
                "201, served with them",
                f"{first['status']} {first['body'][:200]}; kept {kept}",
            )
            broken = {
                "polygon": (
                    "two corners",
                    lambda d: d.replace(
                        "<PolygonArea>" + corner * 3, "<PolygonArea>" + corner * 2, 1
                    ),
                ),
                "polygon16": (
                    "sixteen corners",
                    lambda d: d.replace(
                        "<PolygonArea>" + corner * 3, "<PolygonArea>" + corner * 16, 1
                    ),
                ),
                "center": (
                    "no <Center>",
                    lambda d: d.replace(
                        "<Center><Longitude>1</Longitude><Latitude>2</Latitude></Center>",
                        "",
                        1,
                    ),
                ),
                "radius": (
                    "no <Radius>",
                    lambda d: d.replace("<Radius>10</Radius>", "", 1),
                ),
                "offset": (
                    "no <OffsetAngle>",
                    lambda d: d.replace("<OffsetAngle>5</OffsetAngle>", "", 1),
                ),
                "included": (
                    "no <IncludedAngle>",
                    lambda d: d.replace("<IncludedAngle>90</IncludedAngle>", "", 1),
                ),
                "point": (
                    "a <Corner> without <Latitude>",
                    lambda d: d.replace(
                        corner, "<Corner><Longitude>100</Longitude></Corner>", 1
                    ),
                ),
                "longitude": (
                    "a <Longitude> not a coordinate",
                    lambda d: d.replace(
                        "<Longitude>100</Longitude>", "<Longitude>north</Longitude>", 1
                    ),
                ),
                "latitude": (
                    "a <Latitude> out of range",
                    lambda d: d.replace(
                        "<Latitude>200</Latitude>", "<Latitude>16777216</Latitude>", 1
                    ),
                ),
                "speed": (
                    "a <Speed> without <MaximumSpeed>",
                    lambda d: d.replace("<MaximumSpeed>50</MaximumSpeed>", "", 1),
                ),
                "heading": (
                    "a <Heading> without <MaximumHeading>",
                    lambda d: d.replace("<MaximumHeading>90</MaximumHeading>", "", 1),
                ),
                "incoming_uri": (
                    "a <PrivateCallURI> without <uri-entry>",
                    lambda d: d.replace(
                        "<PrivateCallURI><uri-entry>sip:client-a.mcvideo@mcx.test</uri-entry></PrivateCallURI>",
                        "<PrivateCallURI></PrivateCallURI>",
                        1,
                    ),
                ),
                "incoming": (
                    "an empty <IncomingPrivateCallList>",
                    lambda d: re.sub(
                        r"<IncomingPrivateCallList>.*?</IncomingPrivateCallList>",
                        "<IncomingPrivateCallList></IncomingPrivateCallList>",
                        d,
                        count=1,
                    ),
                ),
                "max_auth": (
                    "a <user-max-simultaneous-authorizations> of 0",
                    lambda d: d.replace(
                        "<user-max-simultaneous-authorizations>1<",
                        "<user-max-simultaneous-authorizations>0<",
                        1,
                    ),
                ),
                "partner_id": (
                    "no <PartnerMCVideoSystemId>",
                    lambda d: d.replace(
                        "<PartnerMCVideoSystemId>sip:partner@other.test</PartnerMCVideoSystemId>",
                        "",
                        1,
                    ),
                ),
                "partner_access": (
                    "no <mcptt-UE-initial-configuration>",
                    lambda d: d.replace(init_xml, "", 1) if init_xml else d,
                ),
                "cancel_kms": (
                    "an <FD-Cancel-List-Entry> without <MCData-ID-KMSURI>",
                    lambda d: re.sub(
                        r"<MCData-ID-KMSURI>.*?</MCData-ID-KMSURI>", "", d, count=1
                    ),
                ),
                "cancel_id": (
                    "an <FD-Cancel-List-Entry> without <MCData-ID>",
                    lambda d: re.sub(
                        r"(<FD-Cancel-List-Entry[^>]*>)<MCData-ID>.*?</MCData-ID>",
                        r"\1",
                        d,
                        count=1,
                    ),
                ),
                "store_group": (
                    "an <allow-store-group-comm-in-msgstore> not a boolean",
                    lambda d: d.replace(
                        "<allow-store-group-comm-in-msgstore>true<",
                        "<allow-store-group-comm-in-msgstore>often<",
                        1,
                    ),
                ),
            }
            for key, (what, spoil) in broken.items():
                ref_key = "polygon" if key == "polygon16" else key
                if ref_key not in it:
                    continue
                bad = spoil(full3)
                if bad == full3 or first["status"] not in (200, 201):
                    server(
                        case,
                        step,
                        f"a document with {what} is refused",
                        name(ref_key),
                        "unchecked",
                        "409",
                        "the document has no such part"
                        if bad == full3
                        else "the complete document was not accepted",
                    )
                    continue
                got = self.put(url, bad, mime)
                server(
                    case,
                    step,
                    f"a document with {what} is refused 409 <schema-validation-error> (RFC 4825 section 8.2.5)",
                    name(ref_key)
                    + (
                        ""
                        if key in ("cancel_id", "cancel_kms", "incoming")
                        else "; " + req(f"{clause}.3/p1")
                    ),
                    got["status"] == 409 and "schema-validation-error" in got["body"],
                    "409 schema-validation-error",
                    f"{got['status']} {got['body'][100:260]}",
                    {
                        "cancel_id": "the schema of clause 10.3.2.3 makes <FD-Cancel-ListEntryType> a choice: either element alone is valid",
                        "cancel_kms": "the schema of clause 10.3.2.3 makes <FD-Cancel-ListEntryType> a choice: either element alone is valid",
                        "incoming": "the schema of clause 9.3.2.3 lets a <PrivateCallListEntryType> be empty (its choice has optional members)",
                    }.get(key, ""),
                )
            self.delete(url)
        # The client reads the rich documents: each becomes client-c's profile 1 for a restart, then is put back.
        step = "client-c starts with the rich user profiles of the three services"
        originals = {}
        for service in ("mcptt", "mcvideo", "mcdata"):
            own = f"sip:client-c.{service}@mcx.test"
            url = f"{root}/org.3gpp.{service}.user-profile/users/{own}/{service}-user-profile-1.xml"
            originals[service] = (url, self.get(url)["body"])
            if rich[service][1] in (200, 201):
                self.put(
                    url,
                    rich[service][0],
                    f"application/vnd.3gpp.{service}-user-profile+xml",
                )
        etags = {
            s: self.get(u)["headers"].get("etag") for s, (u, _) in originals.items()
        }
        self.lab.compose("restart", "client-c", timeout=120)
        loaded = lambda: all(
            (self.status("client-c").get(k) or {}).get("etag") == etags[s]
            for s, k in (("mcvideo", "mcvideo_profile"), ("mcdata", "mcdata_profile"))
        )
        ok = self.until(loaded, 90)
        registered = self.until(
            lambda: (
                (self.status("client-c").get("configuration") or {}).get(
                    "subscription_status"
                )
                == 200
            ),
            60,
        )
        for service in ("mcvideo", "mcdata"):
            it, clause = items[service], clauses[service]
            refs = [req(f"{clause}.3/p1")] + [
                req(f"{clause}.1/{v}") for v in it.values()
            ]
            got = (self.status("client-c").get(f"{service}_profile") or {}).get("etag")
            client(
                "CM.5",
                step,
                f"the client reads the {service.upper()} user profile with the optional structures (its entity tag in use)",
                "; ".join(refs),
                got == etags[service] and registered,
                etags[service],
                f"{got}; subscribed {registered}",
            )
        mcptt_refs = [req("8.3.2.3/p1")] + [
            req(f"8.3.2.1/{v}") for v in items["mcptt"].values()
        ]
        mine = [e for e in self.requests('http-proxy') if e['method'] == 'GET' and 'mcptt.user-profile/users/sip:client-c.mcptt' in urllib.parse.unquote(e['path'])
                and e['claims'].get('mcptt_id', '').startswith('sip:client-c.') and e['status'] == 200 and e['answer_headers'].get('etag') == etags['mcptt']]  # fmt: skip
        client(
            "CM.5",
            step,
            "the client reads the MCPTT user profile with the optional structures (a 200 of that entity tag) and goes on",
            "; ".join(mcptt_refs),
            bool(mine) and registered and ok,
            etags["mcptt"],
            f"{len(mine)} GETs; subscribed {registered}",
        )
        for service, (url, body) in originals.items():
            self.put(url, body, f"application/vnd.3gpp.{service}-user-profile+xml")
        self.lab.compose("restart", "client-c", timeout=120)

        # CM.6: the IMEI range of a UE configuration document (8.2.2.1).
        self.until(
            lambda: (
                (self.status("client-c").get("configuration") or {}).get(
                    "subscription_status"
                )
                == 200
            ),
            90,
        )
        step = "client-a stores a UE configuration document with an <IMEI-range>, then broken ones"
        ue = next(
            (
                d
                for d in self.status("client-c")
                .get("configuration", {})
                .get("subscribed_documents", [])
                if "mcptt.ue-config" in d
            ),
            "",
        )
        ue_xml = self.get(f"{root}/{ue}")["body"] if ue else ""
        ue_url = f"{root}/{ue}" if ue else ""
        ranged = ue_xml.replace(
            "</mcptt-UE-id>",
            "<IMEI-range><TAC>35123456</TAC><SNR-range><Low-SNR>000001</Low-SNR><High-SNR>000099</High-SNR></SNR-range></IMEI-range></mcptt-UE-id>",
            1,
        )
        mime = "application/vnd.3gpp.mcptt-ue-config+xml"
        first = self.put(ue_url, ranged, mime) if ue else {"status": None, "body": ""}
        refs = req("8.2.2.1/p6/1)", "8.2.2.1/p7/1)", "8.2.2.1/p7/2)")
        server(
            "CM.6",
            step,
            "an <IMEI-range> with its <TAC> and an <SNR-range> with <Low-SNR> and <High-SNR> is accepted",
            refs,
            first["status"] in (200, 201),
            "201",
            f"{first['status']} {first['body'][:200]}",
        )
        for ref, what, bad in (
            (
                "8.2.2.1/p6/1)",
                "an <IMEI-range> without <TAC>",
                ranged.replace("<TAC>35123456</TAC>", "", 1),
            ),
            (
                "8.2.2.1/p7/1)",
                "an <SNR-range> without <Low-SNR>",
                ranged.replace("<Low-SNR>000001</Low-SNR>", "", 1),
            ),
            (
                "8.2.2.1/p7/2)",
                "an <SNR-range> without <High-SNR>",
                ranged.replace("<High-SNR>000099</High-SNR>", "", 1),
            ),
        ):
            got = (
                self.put(ue_url, bad, mime)
                if ue and first["status"] in (200, 201)
                else {"status": None, "body": ""}
            )
            server(
                "CM.6",
                step,
                f"{what} is refused 409 <schema-validation-error>",
                req(ref),
                got["status"] == 409 and "schema-validation-error" in got["body"],
                "409 schema-validation-error",
                f"{got['status']} {got['body'][100:260]}",
            )
        if ue:
            self.put(ue_url, ue_xml, mime)

        # CM.7: the UE initial configuration (7.2.1.1 p2, 7.2.2.7 item 17).
        step = "client-c's UE initial configuration document"
        init_url = f"{root}/{init_doc}"
        generated = self.get(init_url, "client-c")["body"]
        details = dict(
            re.findall(r"<(\w+)-Service-Details>(.*?)</\1-Service-Details>", generated)
        )
        initial = lambda: (
            (self.status("client-c").get("ue_initial_configuration") or {}).get(
                "settings"
            )
            or {}
        ).get("ipv6_required")
        self.until(initial, 90)
        seen = initial() or {}
        for ref, service, key in (('7.2.2.7/p17/9)', 'MCPTT', 'mcptt'), ('7.2.2.7/p17/11)', 'MCVideo', 'mcvideo'), ('7.2.2.7/p17/13)', 'MCData', 'mcdata'),
                                  ('7.2.2.7/p17/14b)', 'MCIdM', None)):  # fmt: skip
            value = re.search(
                r"<IPv6-Required>(\w+)</IPv6-Required>", details.get(service, "")
            )
            server(
                "CM.7",
                step,
                f"the <IPv6-Required> of the <{service}-Service-Details> (IPv4 in this lab: false)",
                req(ref),
                bool(value) and value[1] == "false",
                "false",
                value[1] if value else f"no <{service}-Service-Details>",
            )
            if key:
                client(
                    "CM.7",
                    step,
                    f"the client takes the <IPv6-Required> of the <{service}-Service-Details> (false: it reaches the service over IPv4)",
                    req(ref),
                    seen.get(key) is False,
                    False,
                    seen.get(key),
                    'the client has IPv4 only: a "true" is shown, not applied (LIMITATIONS)',
                )
        step = (
            "an administrator provisions a document for client-c's UE, then removes it"
        )
        changed = generated.replace("<T100>1</T100>", "<T100>3</T100>", 1)
        provisioned = self.put(
            init_url, changed, "application/vnd.3gpp.mcptt-ue-init-config+xml"
        )
        specific = self.get(init_url, "client-c")["body"]
        removed = self.delete(init_url)
        again = self.get(init_url, "client-c")["body"]
        server(
            "CM.7",
            step,
            "without a provisioned document the CMS generates the UE's one from the master; a provisioned one is served instead",
            req("7.2.1.1/p2"),
            "<T100>3</T100>" in specific
            and "<T100>1</T100>" in again
            and generated == again,
            "provisioned served, then the generated one again",
            f"PUT {provisioned['status']}, DELETE {removed['status']}, specific {'<T100>3</T100>' in specific}, generated again {generated == again}",
        )

        # CM.8: the location user configuration document (7.4.1).
        step = "client-c's location user configuration document by each of its MC service IDs"
        fetched = {}
        for service in ("mcptt", "mcvideo", "mcdata"):
            got = self.get(
                f"{root}/org.3gpp.mcs.location-user-config/users/sip:client-c.{service}@mcx.test/location-user-config-1.xml",
                "client-c",
            )
            fetched[service] = (got["status"], got["headers"].get("etag"))
        same = len({e for _, e in fetched.values()}) == 1 and all(
            s == 200 for s, _ in fetched.values()
        )
        server(
            "CM.8",
            step,
            "the document can be fetched by any of the MC service IDs of the user's authentication",
            req("7.4.1.1/p6/2)"),
            same,
            "200, one document",
            fetched,
        )
        server(
            "CM.8",
            step,
            "it is stored under the user's directory with the file name of the MC service ID",
            req("7.4.1.2/p2"),
            fetched["mcptt"][0] == 200,
            200,
            fetched["mcptt"][0],
        )
        uris = {}
        for service in ("mcptt", "mcvideo", "mcdata"):
            body = self.get(
                f"{root}/org.3gpp.{service}.user-profile/users/sip:client-c.{service}@mcx.test/{service}-user-profile-1.xml"
            )["body"]
            found = re.search(r"<LocationUserProfileURI>([^<]+)<", body)
            uris[service] = (
                self.get(
                    found[1].replace("https://cms:8443/xcap-root", root), "client-c"
                )["headers"].get("etag")
                if found
                else None
            )
        server(
            "CM.8",
            "the active user profiles of client-c",
            "the profiles of the different MC services refer to the same location user configuration document",
            req("7.4.1.1/p6/1)"),
            len(set(uris.values())) == 1 and None not in uris.values(),
            "one document",
            uris,
        )

    # ------------------------------------------------------------------------------
    def servers_side(self):
        """CM.4: the MCS servers as HTTP clients and their re-subscription."""
        check = lambda step, name, ref, ok, want, got, note="": self.servers.check(
            "CM.4", step, name, ref, ok, want, got, note
        )
        step = "the MCS servers' HTTP requests to the CMS"
        addresses = self.lab.addresses()
        direct = [
            e
            for e in self.lab.recorded("cms")
            if addresses.get(e["client"], "").endswith("-server")
            and e["time"] > self.marks["start"]
        ]
        via = [
            e
            for e in self.lab.recorded("http-proxy")
            if addresses.get(e["client"], "").endswith("-server")
            and e["headers"].get("host", "").split(":")[0] == "cms"
            and e["time"] > self.marks["start"]
        ]
        named = [e for e in via if e["headers"].get("x-3gpp-asserted-identity", "").startswith('"sip:')]
        check(
            step,
            "as the HTTP client in a network entity of TS 24.482 annex A.2.1.3: through the home HTTP proxy, with X-3GPP-Asserted-Identity",
            req("6.2.3/p1"),
            not direct and bool(via) and len(named) == len(via),
            "through the proxy, each with X-3GPP-Asserted-Identity",
            f"{len(direct)} sent directly by {sorted({addresses.get(e['client']) for e in direct})}; "
            f"{len(via)} through the proxy, {len(named)} of them with X-3GPP-Asserted-Identity",
        )
        step = "the MCS servers refresh their subscriptions (re-SUBSCRIBE)"
        resubs = [m for m in self.messages if m['request'] and m['method'] == 'SUBSCRIBE' and 'tag=' in m['headers']['to'][0] and (m['headers']['event'] or [''])[0] == 'xcap-diff'
                  and re.search(r'sip:(mcvideo|mcdata)@', (m['headers']['p-asserted-identity'] or m['headers']['from'])[0])]  # fmt: skip
        # Only the dialogs of the service configuration subscriptions: the MCS servers also refresh their group document
        # subscription (TS 24.481 6.3.13.2.2), which is not judged here.
        config_dialogs = {m['call_id'] for m in self.messages if m['request'] and m['method'] == 'SUBSCRIBE'
                          and 'tag=' not in m['headers']['to'][0] and re.search(r';auid=org\.3gpp\.mc[a-z]+\.service-config', m['target'])}  # fmt: skip
        resubs = [m for m in resubs if m['call_id'] in config_dialogs]
        if not self.args.long:
            for ref in (
                "6.3.13.2.3/p3",
                "6.3.13.2.3/p3/a)1)",
                "6.3.13.2.3/p3/a)2)",
                "6.3.13.2.3/p3/b)",
            ):
                check(
                    step,
                    "the re-SUBSCRIBE",
                    req(ref),
                    "unchecked",
                    "a re-SUBSCRIBE",
                    "run without --long",
                    "the servers refresh after 48 min",
                )
            return
        psi = self.config["client-c"]["mcptt"]["service_uri"]
        check(
            step,
            "a SIP re-SUBSCRIBE for the service configuration document (RFC 5875)",
            req("6.3.13.2.3/p3"),
            bool(resubs),
            "one per server",
            len(resubs),
        )
        check(
            step,
            "its Request-URI: the base URI is the public service identity of the CMS",
            req("6.3.13.2.3/p3/a)1)"),
            bool(resubs) and all(m["target"].split(";")[0] == psi for m in resubs),
            psi,
            sorted({m["target"] for m in resubs}),
        )
        check(
            step,
            'with the "auid" of an MCS service configuration document',
            req("6.3.13.2.3/p3/a)2)"),
            bool(resubs)
            and all(
                re.search(r";auid=org\.3gpp\.mc[a-z]+\.service-config", m["target"])
                for m in resubs
            ),
            ";auid=...service-config",
            sorted({m["target"] for m in resubs}),
        )
        check(step, 'the g.3gpp.icsi-ref media feature tag with the MCPTT ICSI in the Contact', req('6.3.13.2.3/p3/b)'),
              bool(resubs) and all('icsi-ref' in (m['headers']['contact'] or [''])[0] and 'icsi.mcptt' in urllib.parse.unquote((m['headers']['contact'] or [''])[0]) for m in resubs),
              'in the Contact', sorted({(m['headers']['contact'] or ['none'])[0][:60] for m in resubs}))  # fmt: skip


# ------------------------------------------------------------------------------
def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--compose", required=True)
    parser.add_argument("--project", required=True)
    parser.add_argument("--verdicts", type=Path, required=True)
    parser.add_argument("--long", action="store_true")
    parser.add_argument(
        "--parts",
        default="all",
        help='all, or "documents" (CM.5 to CM.8 only, without the SIP drive)',
    )
    args = parser.parse_args()
    run = Run(args)
    parts = [run.documents]
    if args.parts == "all":
        run.drive()
        parts = [
            run.client_subscriptions,
            run.identity_hiding,
            run.client_requests,
            run.subscription_function,
            run.servers_side,
            run.documents,
        ]
    broken = None
    for part in parts:
        try:
            part()
        except Exception as error:  # the other parts still run
            broken = f"{part.__name__}: {type(error).__name__}: {error}"
            print("BROKEN", broken[:1500], flush=True)
    totals = {
        run.servers.directory.name: run.servers.write(TITLES),
        run.client.directory.name: run.client.write(CLIENT_TITLES),
    }
    print(json.dumps(dict(totals=totals, broken=broken)))
    return 1 if broken else 0


if __name__ == "__main__":
    raise SystemExit(main())
