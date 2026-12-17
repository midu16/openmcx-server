#!/usr/bin/env python3
#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""TS 24.481 item by item where the GMS probe (gms_conformance_scenario.py) judges a clause only: the group
management client's subscriptions and XCAP requests, the GMS subscription proxy function (crafted subscriptions from a
client and from an MCS server), the MCS servers and the GMS as HTTP clients, document rules of clauses 7.2.2 and 7.2.8
and the GMK and GKTP document of clauses 7.7.2, 7.7.8 and 7.7.11.

usage: gm_conformance.py --compose <compose.json> --project <name> --verdicts <results>/gmx-<yyyymmdd-hhmmss>

The lab is the one of cm_conformance.py with --regroup added: prepare-prearranged-test.py --http-proxy-mode forward
--debug-sip --log-level debug --group-management --protected --key-parameters-iei 0x79 --xml-protection --mcdata
--mcvideo --private-call --location --regroup, with https_recorder.py in front of the cms and the http-proxy. The probe
captures the SIP at the SIP core, sets client-b's GKTP subscriptions to 60 s (so that their refresh is on the capture),
restarts the clients and the MCData and MCVideo servers (whose group document subscriptions, each a dialog whose list
grows as the server reads its groups, are then on the capture), has client-a create, change and delete a group and
form and tear down a temporary group, client-b subscribe to the group, re-subscribe and end the subscription, and sends crafted SUBSCRIBEs
from client-c (cm_sip.py) and from the MCData server's container (gm_sip.py).
Verdicts: gmx-<run> (servers) and gmxc-<run> (Linux client), beside each other.

Identity hiding of the group document and GKTP subscriptions (6.3.13.2.1 p2 d), p3 1), p5 b); 6.3.13.3.2.2 p2 a),
b), p3, p5 a)) is judged on a lab made with --gms-identity-hiding as well: the clients then protect those subscriptions
under a CSK of each and log the CSKs (MCX_CSK_KEYLOGFILE, lab only), with which the probe, as a test system, reads the
protected bodies it captures (TS 24.379 clause 6.6.2.3 with TS 33.180 annex F.1.4), so that the other checks read the
documents, group IDs and tokens as without identity hiding; the identity hiding checks read the bodies as on the wire.
On a lab without it those items are left unchecked.

Specifications: TS 24.481 V19.3.0 (Rel-19) clauses 6.2, 6.3.2 to 6.3.15, 7.2, 7.3.4, 7.7; RFC 4825, RFC 5875,
RFC 6665, TS 24.482 V19.1.0 annex A.
"""

import argparse
import base64
import hashlib
import hmac
import json
import re
import subprocess
import sys
import time
import types
import urllib.parse
import xml.etree.ElementTree as ET
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cm_conformance as cm  # noqa: E402
import gms_conformance_scenario as gms  # noqa: E402
from cm_conformance import (  # noqa: E402
    DIFF,
    ENCRYPTED_URI,
    INFO,
    LIST,
    MIKEY,
    SIGNED,
    claims,
    csk_id,
    entries,
    key_names,
    parts,
    selected,
    selectors,
)
from cm_sip import SCRIPT as CLIENT_SIP  # noqa: E402
from gm_sip import SERVER_SCRIPT  # noqa: E402
from verdicts import Verdicts  # noqa: E402
from verify_private_call import timed_messages  # noqa: E402

TITLES = {
    "GM.1": "The GMS subscription proxy function: a GMC's subscriptions (6.3.13.3.1, 6.3.13.3.2.2, 6.2.5.1)",
    "GM.2": "The GMS subscription proxy function: an MCS server's subscriptions (6.3.13.3.2.3, 6.3.13.2.2)",
    "GM.3": "The GMS and the MCS servers as HTTP server and clients (6.2.4, 6.2.5.1)",
    "GM.4": "The rules of a group document the GMS keeps or the MCS servers apply (7.2.2, 7.2.8)",
    "GM.5": "The GMK of a group document and the GKTP document (7.7.2, 7.7.8, 7.7.11)",
}
CLIENT_TITLES = {
    "GMC.1": "The GMC subscribes to group documents and GKTPs, handles their NOTIFYs and re-subscribes (6.3.13.2.1)",
    "GMC.2": "The GMC's XCAP requests: create, change, retrieve and delete groups, temporary groups (6.2.3, 6.3.x.2, 7.3.4)",
}
GROUPS, GKTP = "org.openmobilealliance.groups/", "org.3gpp.MCPTT-GKTP/"
ICSI = "urn:urn-7:3gpp-service.ims.icsi."
GROUP_MIME, GMOP_MIME = (
    "application/vnd.oma.poc.groups+xml",
    "application/vnd.3gpp.GMOP+xml",
)
NO_HIDING = ("the lab's clients do not hide their identity in these subscriptions (a lab made with "
             "--gms-identity-hiding judges them)")  # fmt: skip
# TS 24.379 clause 6.6.2.3.4: a URI encrypted in place, its parts (cipher || tag, IV, XPK-ID).
URI_PARTS = re.compile(
    r"sip:([^;\s\"]+);iv=([^;\s\"]+);key-id=([^;\s\"]+);alg=128-aes-gcm@mc1-encryption\.3gppnetwork\.org"
)
ENCRYPTED_DATA = re.compile(r"<(?:\w+:)?EncryptedData\b.*?</(?:\w+:)?EncryptedData>", re.DOTALL)
P5 = ("6.3.13.2.2/p5", "6.3.13.2.2/p5/a)", "6.3.13.2.2/p5/a)1)", "6.3.13.2.2/p5/a)1)A)", "6.3.13.2.2/p5/a)1)B)",
      "6.3.13.2.2/p5/b)")  # fmt: skip
SCOPE = "openid 3gpp:mc:ptt_service 3gpp:mc:ptt_group_management_service 3gpp:mc:ptt_config_management_service"


def req(*paths):
    """The requirement references of a check: TS 24.481 item paths."""
    return "; ".join(f"req 24.481:{p}" for p in paths)


def confidentiality_key(csk, xpk_id, user):
    """TS 33.180 annex F.1.4: the signalling confidentiality key of an XPK (FC 0x51, P0 the MC service user ID, P1 the
    XPK-ID; the 128 least significant bits of the KDF output for a 128-bit XPK), as the clients and servers derive it."""
    p0 = user.encode()
    data = b"\x51" + p0 + len(p0).to_bytes(2, "big") + xpk_id.to_bytes(4, "big") + b"\x00\x04"
    return hmac.new(csk, data, hashlib.sha256).digest()[-len(csk):]


def open_protected(text, keys):
    """A body with its encrypted URIs and <EncryptedData> contents (TS 24.379 clauses 6.6.2.3.3 and 6.6.2.3.4) opened
    under the keys (XPK-ID: AES-GCM key) known; what no key opens is left as it is."""
    from xml.sax.saxutils import escape

    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    def name(b64):
        try:
            return int.from_bytes(base64.b64decode(b64), "big")
        except ValueError:
            return None

    def uri(found):
        key = keys.get(name(found[3]))
        try:
            plain = AESGCM(key).decrypt(base64.b64decode(found[2]), base64.b64decode(found[1]), None)
            return escape(plain.decode(), {'"': "&quot;"})
        except Exception:  # noqa: BLE001 - unknown key or not authentic: as on the wire
            return found[0]

    def element(found):
        block = found[0]
        named = re.search(r"<(?:\w+:)?KeyName>([^<]+)<", block)
        value = re.search(r"<(?:\w+:)?CipherValue>([^<]+)<", block)
        key = keys.get(name(named[1])) if named else None
        try:
            data = base64.b64decode(value[1])
            return "\x00OPENED\x00" + AESGCM(key).decrypt(data[:12], data[12:], None).decode()
        except Exception:  # noqa: BLE001
            return block

    text = URI_PARTS.sub(uri, text)
    text = ENCRYPTED_DATA.sub(element, text)
    # The element whose content was opened is of type "Normal" again (clause 6.6.2.4.2).
    text = re.sub(r'type="Encrypted"([^<>]*>)\x00OPENED\x00', r'type="Normal"\1', text)
    return text.replace("\x00OPENED\x00", "")


def segment(group):
    """A group ID in an XCAP path segment, as the clients and servers write it (':' and '@' kept)."""
    return urllib.parse.quote(group, safe=":@")


def document_of(group):
    """The relative path of the group document of a group ID (7.2.10.2)."""
    return GROUPS + "global/byGroupID/" + segment(group)


# ------------------------------------------------------------------------------
class Run(cm.Run):
    """One run on the lab."""

    def __init__(self, args):
        args.long = False
        super().__init__(args)
        run = args.verdicts.name.split("-", 1)[1]
        self.servers = Verdicts(
            args.verdicts.parent / f"gmx-{run}",
            f"gmx-{run}",
            "openmcs-server (GMS, MCS servers)",
        )
        self.client = Verdicts(
            args.verdicts.parent / f"gmxc-{run}",
            f"gmxc-{run}",
            "openmcs-client (Linux)",
            "Client",
        )
        # The GMS probe's helpers (documents, XCAP requests, the MCPTT server's reading): its verdicts are not written.
        self.gms = gms.Run(types.SimpleNamespace(compose=Path(args.compose), artifacts=self.artifacts, project=args.project,
                                                 verdicts=Path("/nonexistent/gms-helper"), dut=""))  # fmt: skip
        self.me = self.gms.me
        self.domain = self.gms.domain
        self.site = self.gms.site
        stamp = int(time.time()) % 100000
        self.name = f"gmx-{stamp}"
        self.group = f"sip:{self.name}@{self.domain}"
        self.temporary = f"sip:{self.name}-t@{self.domain}"
        self.root = self.config["client-a"]["endpoints"]["gms"].rstrip("/")
        self.psi = self.config["client-c"]["mcptt"]["service_uri"]
        # TS 24.481 clause 6.3.13.2.1 p2 d): the lab's clients with identity hiding (--gms-identity-hiding).
        self.gm_hiding = all((self.config[r].get("gms") or {}).get("identity_hiding") for r in cm.CLIENTS)

    # ------------------------------------------------------------------------------
    def member_groups(self, role):
        """The site's groups the role's user is a member of, and those it is not."""
        mine = [
            g["id"]
            for g in self.site["groups"]
            if self.me[role] in (g.get("members") or [])
        ]
        other = [
            g["id"]
            for g in self.site["groups"]
            if self.me[role] not in (g.get("members") or [])
        ]
        return mine, other

    # ------------------------------------------------------------------------------
    def drive(self):
        """The events the checks read."""
        generated = self.lab.directory / "generated/client-b.json"
        config = json.loads(generated.read_text())
        config.setdefault("subscriptions", {})["group_keys_expires_s"] = 60
        generated.write_text(json.dumps(config, indent=1))
        self.capture()
        self.marks["start"] = time.time()
        self.lab.compose(
            "restart", "mcdata-server", "mcvideo-server", *cm.CLIENTS, timeout=300
        )
        subscribed = lambda: all(
            (self.status(r).get("configuration") or {}).get("subscription_status")
            == 200
            for r in cm.CLIENTS
        )
        time.sleep(10)
        self.until(subscribed, 180)
        time.sleep(15)
        a, b, c = (self.me[r] for r in ("client-a", "client-b", "client-c"))
        mark = lambda key: self.marks.__setitem__(key, time.time())
        mark("create")
        self.marks["create_error"] = self.command(
            "client-a", f"group-create {self.name} {self.group} {a} {b}"
        )
        time.sleep(3)
        mark("subscribe")
        self.marks["subscribe_error"] = self.command(
            "client-b", f"group-subscribe {self.group}"
        )
        time.sleep(6)
        mark("member_add")
        self.marks["member_add_error"] = self.command(
            "client-a", f"group-member add {self.group} {c}"
        )
        time.sleep(10)
        mark("member_remove")
        self.marks["member_remove_error"] = self.command(
            "client-a", f"group-member remove {self.group} {c}"
        )
        time.sleep(6)
        other = next(g for g in self.member_groups("client-b")[0] if g != self.group)
        self.resubscribed = [self.group, other]
        mark("resubscribe")
        self.marks["resubscribe_error"] = self.command(
            "client-b", f"group-resubscribe {self.group} {other}"
        )
        time.sleep(6)
        mark("unsubscribe")
        self.command("client-b", "group-unsubscribe")
        time.sleep(4)
        mark("delete")
        self.marks["delete_error"] = self.command(
            "client-a", f"group-delete {self.name}"
        )
        time.sleep(3)
        mark("temporary")
        both = f"{self.gms.north},{self.gms.south}"
        self.marks["temporary_error"] = self.command(
            "client-a", f"temporary-create {self.name}-t {self.temporary} {both}"
        )
        time.sleep(3)
        self.marks["temporary_status"] = (
            self.status("client-a").get("xcap_last") or {}
        ).get("status")
        mark("teardown")
        self.marks["teardown_error"] = self.command(
            "client-a", f"temporary-delete {self.name}-t"
        )
        time.sleep(3)
        self.gms.send(
            [
                ("DELETE", self.gms.by_id(self.temporary)),
                ("DELETE", self.gms.by_id(self.group)),
            ]
        )
        # Crafted subscriptions: client-c (a GMC) and the MCData server (an MCS server).
        mine, other = self.member_groups("client-c")
        self.c_groups, self.c_other = mine[:2], other[0]
        psi = (self.config["client-c"].get("gms") or {}).get(
            "subscription_psi", self.psi
        )
        steps = [dict(name="member", uri=psi, entries=[document_of(mine[0])], wait=6),
                 dict(name="other", uri=psi, entries=[document_of(other[0])]),
                 dict(name="mixed", uri=psi, entries=[document_of(mine[0]), document_of(other[0])], wait=6),
                 dict(name="more", refresh="member", entries=[document_of(g) for g in mine[:2]], wait=6),
                 dict(name="none", refresh="member", entries=[document_of(other[0])])]  # fmt: skip
        self.crafted = self.sip("client-c", CLIENT_SIP, dict(scope=SCOPE, steps=steps))
        self.absent = f"sip:none-{self.name}@{self.domain}"
        service = {"P-Asserted-Service": ICSI + "mcptt"}
        steps = [dict(name="srv", uri=psi, entries=[document_of(mine[0])], info=False, headers=service, wait=6),
                 dict(name="srv-more", refresh="srv", entries=[document_of(mine[0]), document_of(other[0])], info=False, wait=6),
                 dict(name="srv-none", refresh="srv", entries=[document_of(self.absent)], info=False)]  # fmt: skip
        self.server_crafted = self.sip(
            "mcdata-server",
            SERVER_SCRIPT,
            dict(steps=steps),
            "/config/mcdata-server.json",
        )
        # The GKTP refresh of client-b (60 s, refreshed at nine tenths).
        time.sleep(max(0, self.marks["start"] + 120 - time.time()))
        self.stop_capture()
        self.messages = timed_messages(self.pcap)
        self.open_hidden()

    # ------------------------------------------------------------------------------
    def open_hidden(self):
        """With identity hiding: each captured message keeps its body as on the wire ("wire") and is read with the
        content the clients' CSKs protect opened (their key logs, MCX_CSK_KEYLOGFILE: "CSK <MC service ID> <CSK-ID> <hex
        CSK> <hex RAND>"), as a test system holding the keys reads it."""
        for m in self.messages:
            m["wire"] = m["body"]
        if not self.gm_hiding:
            return
        self.keylog = {}
        for role in cm.CLIENTS:
            done = subprocess.run(self.cli + ["exec", "-T", role, "cat", "/tmp/csk.keylog"], capture_output=True,
                                  text=True, timeout=60, check=False)  # fmt: skip
            for line in done.stdout.splitlines():
                fields = line.split()
                if len(fields) == 5 and fields[0] == "CSK":
                    xpk_id, csk = int(fields[2]), bytes.fromhex(fields[3])
                    self.keylog[xpk_id] = confidentiality_key(csk, xpk_id, fields[1])
        for m in self.messages:
            if m["body"] and ("mc1-encryption" in m["body"] or "EncryptedData" in m["body"]):
                m["body"] = open_protected(m["body"], self.keylog)

    # ------------------------------------------------------------------------------
    def sip(self, role, script, job, config=None):
        """The results of a crafted SIP job run in the role's container."""
        done = subprocess.run(self.cli + ["exec", "-T", role, "python3", "-c", script, config or f"/config/{role}.json"],
                              input=json.dumps(job), capture_output=True, text=True, timeout=300)  # fmt: skip
        if done.returncode:
            raise RuntimeError(
                f"crafted SIP from {role}: " + (done.stderr or done.stdout)[-1500:]
            )
        return json.loads(done.stdout.strip().splitlines()[-1])

    # ------------------------------------------------------------------------------
    def subscribes(self, kind, initial=True):
        """The clients' SUBSCRIBEs (xcap-diff) whose resource list names the kind (GROUPS or GKTP): initial ones (no
        To tag) or those in a dialog."""
        out, seen = [], set()
        for m in self.messages:
            if not (
                m["request"]
                and m["method"] == "SUBSCRIBE"
                and (m["headers"]["event"] or [""])[0] == "xcap-diff"
            ):
                continue
            if (
                m["time"] < self.marks["start"]
                or "cm-" in m["call_id"]
                or ("tag=" in m["headers"]["to"][0]) == initial
            ):
                continue
            if not re.search(
                r"sip:(client-|alice|bob)", m["headers"]["from"][0]
            ) or kind not in dict(parts(m)).get(LIST, ""):
                continue
            # The MCPTT subscriptions (the MCVideo client sends its GKTP subscription to the MCVideo server, TS 24.281
            # clause 4.7.1), each once: not the one a 401 or 407 challenged.
            if "mcvideo" in m["target"] or {r["status"] for r in self.responses(m)} & {
                401,
                407,
            }:
                continue
            key = (m["call_id"], m["headers"]["cseq"][0])
            if key not in seen:
                seen.add(key)
                out.append(m)
        return out

    def notifies(self, call_id, after=0.0):
        return [
            m
            for m in self.messages
            if m["request"]
            and m["method"] == "NOTIFY"
            and m["call_id"] == call_id
            and m["time"] >= after
        ]

    def user_of(self, m):
        return re.search(r"sip:([^@>;]+)@", m["headers"]["from"][0])[1]

    # ------------------------------------------------------------------------------
    def client_subscriptions(self):
        """GMC.1: the clients' group document and GKTP subscriptions on the wire."""
        check = lambda step, name, ref, ok, want, got, note="": self.client.check(
            "GMC.1", step, name, ref, ok, want, got, note
        )
        groups, keys = self.subscribes(GROUPS), self.subscribes(GKTP)
        step = "the initial SUBSCRIBEs of the clients (group documents at authorisation and group-subscribe; GKTPs)"
        both = groups + keys
        answered = [
            m for m in both if any(r["status"] >= 200 for r in self.responses(m))
        ]
        refused = sorted(
            {
                (m["call_id"][:8], r["status"])
                for m in both
                for r in self.responses(m)
                if r["status"] >= 300
            }
        )
        good = [m for m in both if (m["headers"]["accept"] or [""])[0] == "application/xcap-diff+xml" and m["headers"]["expires"]
                and "icsi-ref" in (m["headers"]["contact"] or [""])[0]]  # fmt: skip
        check(step, "an initial SIP SUBSCRIBE (TS 24.229, RFC 5875: Event xcap-diff, Accept application/xcap-diff+xml, Expires, "
              "Contact with the ICSI), each answered", req("6.3.13.2.1/p2"),
              bool(groups) and bool(keys) and len(good) == len(both) and len(answered) == len(both),
              "both kinds, all well formed and answered", f"{len(groups)} group, {len(keys)} GKTP; {len(good)} well formed, {len(answered)} answered; refused {refused[:6]}",
              "the GMS refuses (403) the GKTP subscription of a group without media protection")  # fmt: skip
        lists = {id(m): entries(dict(parts(m)).get(LIST, "")) for m in both}
        check(step, "an application/resource-lists+xml MIME body with one <entry> for each document or element",
              req("6.3.13.2.1/p2/a)"), bool(both) and all(lists[id(m)] and len(set(lists[id(m)])) == len(lists[id(m)]) for m in both),
              "in each, no duplicate", [len(lists[id(m)]) for m in both][:10])  # fmt: skip
        relative = lambda u: (
            bool(u)
            and not re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:", u)
            and not u.startswith("/")
        )
        group_uris = [u for m in groups for u in lists[id(m)]]
        key_uris = [u for m in keys for u in lists[id(m)]]
        check(
            step,
            'group documents: each "uri" is a relative path reference',
            req("6.3.13.2.1/p2/a)1)"),
            bool(group_uris) and all(relative(u) for u in group_uris),
            "relative",
            group_uris[:3],
        )
        # 1)A): resolved against the configured XCAP root, each names a document the GMS serves to that user.
        site = {document_of(g["id"]) for g in self.site["groups"]}
        probe = sorted(
            {(self.user_of(m), u) for m in groups for u in lists[id(m)] if u in site}
        )[:6]
        role = {
            self.config[r]["sip"]["identity"].split("@")[0][4:]: r for r in cm.CLIENTS
        }
        served = []
        for user, uri in probe:
            reply = self.gms.send(
                [("GET", self.root + "/" + uri)], role.get(user, "client-a")
            )[0]
            served.append((user, uri, reply["status"]))
        check(step, "group documents: the base URI is the XCAP root URI configured in the GMC (the GMS serves each at "
              "<configured root>/<uri>)", req("6.3.13.2.1/p2/a)1)A)"), bool(served) and all(s == 200 for *_, s in served),
              "200 for each", served)  # fmt: skip
        shape = re.compile(
            r"^org\.openmobilealliance\.groups/global/byGroupID/([^/]+)$"
        )
        check(step, "group documents: each identifies a group document addressed by the group ID (7.2.10.2)",
              req("6.3.13.2.1/p2/a)1)B)"), bool(group_uris) and all(shape.match(u) and urllib.parse.unquote(shape.match(u)[1]).startswith("sip:") for u in group_uris),
              "org.openmobilealliance.groups/global/byGroupID/<group ID>", group_uris[:3])  # fmt: skip
        check(
            step,
            'GKTPs: each "uri" is a relative path reference',
            req("6.3.13.2.1/p2/a)2)"),
            bool(key_uris) and all(relative(u) for u in key_uris),
            "relative",
            key_uris[:2],
        )
        check(step, "GKTPs: the base URI is the XCAP root URI configured in the GMC (the GMS's NOTIFYs bear that xcap-root)",
              req("6.3.13.2.1/p2/a)2)A)"), bool(key_uris) and all(relative(u) for u in key_uris) and self.key_roots(keys),
              "relative, notified under the configured root", self.key_roots(keys, text=True))  # fmt: skip
        gktp = re.compile(r"^org\.3gpp\.MCPTT-GKTP/global/byGroupID/([^/]+)/~~/(.*)$")
        check(step, "GKTPs: the document selector identifies the MCS GKTP document of the group ID (7.7.10)",
              req("6.3.13.2.1/p2/a)2)B)"), bool(key_uris) and all(gktp.match(u) and urllib.parse.unquote(gktp.match(u)[1]).startswith("sip:") for u in key_uris),
              "org.3gpp.MCPTT-GKTP/global/byGroupID/<group ID>/~~/...", key_uris[:2])  # fmt: skip
        node = re.compile(
            r"^group/list-service/([A-Za-z0-9]+):GKTPs\?xmlns\(\1=urn:3gpp:ns:mcpttGKTP:1\.0\)$"
        )
        check(step, "GKTPs: the node selector identifies the <GKTPs> element", req("6.3.13.2.1/p2/a)2)C)"),
              bool(key_uris) and all(gktp.match(u) and node.match(urllib.parse.unquote(gktp.match(u)[2])) for u in key_uris),
              "group/list-service/<p>:GKTPs?xmlns(<p>=urn:3gpp:ns:mcpttGKTP:1.0)", key_uris[:2])  # fmt: skip
        configured = {
            self.config[r]["sip"]["identity"].split("@")[0][4:]: (
                self.config[r].get("gms") or {}
            ).get("subscription_psi")
            for r in cm.CLIENTS
        }
        wrong = [
            (m["target"], configured.get(self.user_of(m)))
            for m in both
            if m["target"].split(";")[0] != configured.get(self.user_of(m))
        ]
        check(step, "the Request-URI is the configured public service identity of the GMS subscription proxy function (gms.subscription_psi)",
              req("6.3.13.2.1/p2/b)"), bool(both) and not wrong, "gms.subscription_psi", wrong[:2] or sorted({m["target"] for m in both}))  # fmt: skip
        tokens = {}
        for e in self.requests("http-proxy"):
            if e["claims"].get("mcptt_id"):
                tokens.setdefault(e["claims"]["mcptt_id"], set()).add(
                    e["claims"].get("jti")
                )
        mismatch = []
        for m in both:
            found = re.search(
                r"<mcptt-access-token[^>]*>\s*<mcpttString>([^<]+)<",
                dict(parts(m)).get(INFO, ""),
            )
            got = claims(found[1]) if found else {}
            if not found or got.get("jti") not in tokens.get(
                got.get("mcptt_id"), set()
            ):
                mismatch.append(m["call_id"][:12])
        check(step, "an application/vnd.3gpp.mcptt-info+xml MIME body with <mcptt-access-token>: the access token of the "
              "client's sign-in (the one it sends to the HTTP servers)", req("6.3.13.2.1/p2/c)"), bool(both) and not mismatch,
              "the same token", f"mismatched {mismatch[:4]} of {len(both)}")  # fmt: skip
        # A change of a subscribed group document: the NOTIFY, its 200, and client-b's GET.
        step = "client-b subscribes to the new group, which client-a changes"
        own = [m for m in groups if m["time"] >= self.marks["subscribe"] and "bob" in m["headers"]["from"][0]
               and segment(self.group) in dict(parts(m)).get(LIST, "")]  # fmt: skip
        dialog = own[0]["call_id"] if own else None
        changed = (
            [
                n
                for n in self.notifies(dialog, self.marks["member_add"])
                if any(segment(self.group) in s for s in selected(n))
            ]
            if dialog
            else []
        )
        answered = [r for n in changed for r in self.responses(n) if r["status"] == 200]
        gets = [e for e in self.requests("http-proxy") if e["method"] == "GET" and e["time"] >= self.marks["member_add"]
                and e["claims"].get("mcptt_id") == self.me["client-b"] and segment(self.group) in urllib.parse.unquote(e["path"])]  # fmt: skip
        after = bool(changed) and [e for e in gets if e["time"] >= changed[0]["time"]]
        check(step, "the GMC handles the NOTIFY by RFC 5875: answers it 200 and fetches the document it names",
              req("6.3.13.2.1/p3/2)"), bool(answered) and bool(after), "a 200, then a GET",
              f"group-subscribe {self.marks.get('subscribe_error') or 'ok'}; NOTIFYs {len(changed)}, 200 {len(answered)}, GETs after {len(after or [])}")  # fmt: skip
        self.notified_get = after[0] if after else None
        # The re-SUBSCRIBE with a modified list.
        step = "client-b re-subscribes with a modified list of group documents"
        resub = [m for m in self.subscribes(GROUPS, initial=False) if m["time"] >= self.marks["resubscribe"] and m["time"] < self.marks["unsubscribe"]
                 and "bob" in m["headers"]["from"][0]]  # fmt: skip
        r = resub[0] if resub else None
        uris = entries(dict(parts(r)).get(LIST, "")) if r else []
        want = sorted(document_of(g) for g in self.resubscribed)
        got = f"{self.marks.get('resubscribe_error') or 'ok'}; {len(resub)} re-SUBSCRIBE; {uris}"
        check(
            step,
            "a SIP re-SUBSCRIBE in the dialog, answered 200",
            req("6.3.13.2.1/p5"),
            bool(r) and any(x["status"] == 200 for x in self.responses(r)),
            "re-SUBSCRIBE, 200",
            got,
        )
        check(step, "with an application/resource-lists+xml body, one <entry> for each document of the modified list",
              req("6.3.13.2.1/p5/a)"), bool(r) and sorted(urllib.parse.unquote(u) for u in uris) == sorted(urllib.parse.unquote(u) for u in want), want, got)  # fmt: skip
        check(
            step,
            'each "uri" a relative path reference',
            req("6.3.13.2.1/p5/a)1)"),
            bool(uris) and all(relative(u) for u in uris),
            "relative",
            got,
        )
        check(step, "its base URI the configured XCAP root (the same form as the initial SUBSCRIBE's, which the GMS serves there)",
              req("6.3.13.2.1/p5/a)1)A)"), bool(uris) and all(relative(u) for u in uris) and bool(served) and all(s == 200 for *_, s in served), "relative to the root", got)  # fmt: skip
        check(
            step,
            "each identifies a group document addressed by the group ID",
            req("6.3.13.2.1/p5/a)1)B)"),
            bool(uris) and all(shape.match(u) for u in uris),
            "org.openmobilealliance.groups/global/byGroupID/<group ID>",
            got,
        )
        check(step, "the g.3gpp.icsi-ref media feature tag with the MCPTT ICSI in the Contact", req("6.3.13.2.1/p5/c)"),
              bool(r) and "icsi-ref" in (r["headers"]["contact"] or [""])[0] and "icsi.mcptt" in urllib.parse.unquote((r["headers"]["contact"] or [""])[0]),
              "in the Contact", (r["headers"]["contact"] or ["none"])[0][:100] if r else "no re-SUBSCRIBE")  # fmt: skip
        # The GKTP subscription refreshed in its dialog (client-b's GKTP subscriptions last 60 s here).
        step = "client-b refreshes its GKTP subscription in the dialog (re-SUBSCRIBE with the resource list)"
        krefresh = [
            m
            for m in self.subscribes(GKTP, initial=False)
            if "bob" in m["headers"]["from"][0]
        ]
        kuris = [u for m in krefresh for u in entries(dict(parts(m)).get(LIST, ""))]
        note = "a refresh carries the same list; the rules of the list are those of a modified list"
        got = f"{len(krefresh)} re-SUBSCRIBE; {kuris[:2]}"
        check(
            step,
            'each "uri" a relative path reference',
            req("6.3.13.2.1/p5/a)2)"),
            bool(kuris) and all(relative(u) for u in kuris),
            "relative",
            got,
            note,
        )
        check(
            step,
            "its base URI the configured XCAP root",
            req("6.3.13.2.1/p5/a)2)A)"),
            bool(kuris)
            and all(relative(u) for u in kuris)
            and self.key_roots(krefresh),
            "relative, notified under the configured root",
            got,
            note,
        )
        check(
            step,
            "the document selector of the MCS GKTP document of the group ID",
            req("6.3.13.2.1/p5/a)2)B)"),
            bool(kuris) and all(gktp.match(u) for u in kuris),
            "org.3gpp.MCPTT-GKTP/global/byGroupID/<group ID>",
            got,
            note,
        )
        check(step, "the node selector of the <GKTPs> element", req("6.3.13.2.1/p5/a)2)C)"),
              bool(kuris) and all(gktp.match(u) and node.match(urllib.parse.unquote(gktp.match(u)[2])) for u in kuris), "<GKTPs>", got, note)  # fmt: skip

    def identity_hiding(self):
        """TS 24.481 clause 6.3.13.2.1 p2 d), d) 1), d) 2), p3 1), p5 b) (the GMC, GMC.1) and clause 6.3.13.3.2.2 p2 a),
        p2 b), p3, p5 a) (the GMS subscription proxy function, GM.1): the clients' group document and GKTP subscriptions
        with identity hiding, on the wire. Unchecked on a lab whose clients do not hide their identity."""
        client = lambda step, name, ref, ok, want, got, note="": self.client.check(
            "GMC.1", step, name, ref, ok, want, got, note
        )
        server = lambda step, name, ref, ok, want, got, note="": self.servers.check(
            "GM.1", step, name, ref, ok, want, got, note
        )
        step = "the group document and GKTP subscriptions with identity hiding (gms.identity_hiding)"
        if not self.gm_hiding:
            for ref in ("6.3.13.2.1/p2/d)", "6.3.13.2.1/p2/d)1)", "6.3.13.2.1/p2/d)2)", "6.3.13.2.1/p3/1)",
                        "6.3.13.2.1/p5/b)"):  # fmt: skip
                client(step, "identity hiding of the subscription", req(ref), "unchecked", "protected bodies and the CSK",
                       "no identity hiding", NO_HIDING)  # fmt: skip
            for ref in ("6.3.13.3.2.2/p2/a)", "6.3.13.3.2.2/p2/b)", "6.3.13.3.2.2/p3", "6.3.13.3.2.2/p5/a)"):
                server(step, "a subscription with identity hiding", req(ref), "unchecked", "decrypted, NOTIFYs protected",
                       "no GMC hides its identity here", NO_HIDING)  # fmt: skip
            return
        wire = lambda m: dict(parts({**m, "body": m.get("wire", m["body"])}))
        user = lambda m, header="from": re.search(r"sip:([^@>;]+)@", m["headers"][header][0])[1]
        groups, keys = self.subscribes(GROUPS), self.subscribes(GKTP)
        both = groups + keys
        hiding = [m for m in both if MIKEY in wire(m)]
        csks = {m["call_id"]: csk_id(wire(m)[MIKEY]) for m in hiding}
        users = sorted({user(m) for m in hiding})
        clients = sorted({user(m) for m in both})
        answered = [m for m in hiding if any(r["status"] >= 200 for r in self.responses(m))]
        client(step, "identity hiding required: every initial group document and GKTP SUBSCRIBE of the clients carries "
               "the protection of d) 1) and d) 2), each answered", req("6.3.13.2.1/p2/d)"),
               bool(groups) and bool(keys) and len(hiding) == len(both) and len(users) == len(cm.CLIENTS) and len(answered) == len(hiding),
               f"all, from the {len(cm.CLIENTS)} clients", f"{len(hiding)}/{len(both)} ({len(groups)} group, {len(keys)} GKTP) "
               f"from {users} of {clients}; {len(answered)} answered")  # fmt: skip
        good = [c for c, i in csks.items() if i is not None and i >> 28 == 2]
        client(step, "an application/mikey MIME body with the CSK: a MIKEY-SAKKE I_MESSAGE whose CSB-ID is a CSK-ID (TS "
               "33.180 annex G), one of its own for each subscription", req("6.3.13.2.1/p2/d)2)"),
               bool(hiding) and len(good) == len(hiding) and len(set(csks.values())) == len(csks), "every one, distinct",
               f"{len(good)}/{len(hiding)} CSK-IDs, {len(set(csks.values()))} distinct; e.g. {[f'{csks[c]:08x}' for c in good[:2]]}")  # fmt: skip
        bad, opened = [], []
        for m in hiding:
            body, csk = wire(m), csks[m["call_id"]]
            info, lists, signatures = body.get(INFO, ""), body.get(LIST, ""), body.get(SIGNED, "")
            uris = entries(lists)
            ok = ("EncryptedData" in info and "<mcpttString>ey" not in info and bool(uris)
                  and all(ENCRYPTED_URI.fullmatch(u or "") for u in uris) and key_names(info) == {csk}
                  and key_names(lists) == {csk} and csk in key_names(signatures)
                  and len(re.findall(r"<(?:\w+:)?Reference\b", signatures)) >= 2)  # fmt: skip
            (opened if ok and dict(parts(m)).get(LIST, "").count(GROUPS) + dict(parts(m)).get(LIST, "").count(GKTP) == len(uris) else bad).append(m["call_id"][:12])  # fmt: skip
        sample = wire(hiding[0]).get(LIST, "") if hiding else ""
        client(step, "the TS 24.379 confidentiality and integrity protection for MCPTT client on the mcptt-info (the access "
               "token as <EncryptedData>) and the resource-lists (each <entry> \"uri\" encrypted as a URI) under the CSK of "
               "the application/mikey body, the XML bodies signed under it (the probe opens them with the client's CSK)",
               req("6.3.13.2.1/p2/d)1)"), bool(hiding) and not bad, "every one",
               f"{len(opened)}/{len(hiding)}; not protected or not opened {bad[:4]}; e.g. "
               f"{re.sub(r'sip:[^;]{10}[^;]*;', 'sip:…;', sample)[sample.find('<entry'):][:150]}")  # fmt: skip
        # p3 1) and the GMS's p3: the NOTIFYs of those subscriptions.
        notifies = [m for m in self.messages if m["request"] and m["method"] == "NOTIFY" and m["call_id"] in csks]
        once, seen = [], set()
        for m in notifies:
            k = (m["call_id"], m["headers"]["cseq"][0])
            if k not in seen:
                seen.add(k)
                once.append(m)
        notifies = once
        wire_sels = lambda m: re.findall(r'<(?:\w+:)?(?:document|element)\b[^>]*?\ssel="([^"]+)"', wire(m).get(DIFF, ""))
        naming = [m for m in notifies if wire_sels(m)]
        exposed = []
        for m in naming:
            sels, text = wire_sels(m), wire(m).get(DIFF, "")
            ids = {k for x in sels if ENCRYPTED_URI.fullmatch(x) for k in key_names(f";key-id={ENCRYPTED_URI.fullmatch(x)[1]}")}
            clear = [g["id"] for g in self.site["groups"] if segment(g["id"]) in text or g["id"] in text]
            if not all(ENCRYPTED_URI.fullmatch(x) for x in sels) or ids != {csks[m["call_id"]]} or clear or user(m, "to") in text:
                exposed.append(m["call_id"][:12])
        # A NOTIFY without a body (the final one, "terminated;reason=noresource" for a group without a GKTP) has nothing
        # to protect.
        bodied = [m for m in notifies if wire(m)]
        unsigned = [m["call_id"][:12] for m in bodied if csks[m["call_id"]] not in key_names(wire(m).get(SIGNED, ""))]
        refused = [m["call_id"][:12] for m in notifies if not any(r["status"] == 200 for r in self.responses(m))]
        got = self.notified_get
        bob_dialog = next((m["call_id"] for m in groups if m["time"] >= self.marks["subscribe"] and "bob" in m["headers"]["from"][0]), None)  # fmt: skip
        client(step, "the GMC performs the TS 24.379 procedures for MCPTT client on the NOTIFYs (signatures verified, the "
               "xcap-diff \"sel\" decrypted under the CSK) and handles them by RFC 5875: every one answered 200, and the "
               "group document a NOTIFY names (encrypted on the wire) retrieved after it", req("6.3.13.2.1/p3/1)"),
               bool(naming) and not refused and bool(got) and bob_dialog in csks,
               "200 to each, the named document read",
               f"NOTIFYs {len(notifies)} (naming {len(naming)}), not 200 {refused[:3]}; client-b's group-subscribe hidden "
               f"{bob_dialog in csks}, then GET {got['status'] if got else 'none'}")  # fmt: skip
        # p5 b): re-SUBSCRIBEs of those dialogs with a resource list (client-b's modified list, the GKTP refreshes).
        resubs = [m for m in self.subscribes(GROUPS, initial=False) + self.subscribes(GKTP, initial=False)
                  if m["call_id"] in csks and LIST in wire(m)]  # fmt: skip
        unprotected = [m["call_id"][:12] for m in resubs
                       if key_names(wire(m)[LIST]) != {csks[m["call_id"]]} or csks[m["call_id"]] not in key_names(wire(m).get(SIGNED, ""))
                       or not all(ENCRYPTED_URI.fullmatch(u or "") for u in entries(wire(m)[LIST]))]  # fmt: skip
        kinds = f"{len([m for m in resubs if GROUPS in dict(parts(m))[LIST]])} group, {len([m for m in resubs if GKTP in dict(parts(m))[LIST]])} GKTP"
        client(step, "a re-SUBSCRIBE's resource-lists protected (TS 24.379 procedures for MCPTT client) with the CSK of the "
               "initial SUBSCRIBE of its dialog", req("6.3.13.2.1/p5/b)"),
               bool(resubs) and not unprotected and any(GROUPS in dict(parts(m))[LIST] for m in resubs),
               "every one, client-b's modified list among them", f"{len(resubs) - len(unprotected)}/{len(resubs)} ({kinds}); not {unprotected[:3]}")  # fmt: skip
        # The GMS subscription proxy function.
        accepted = [m for m in hiding if any(r["status"] == 200 for r in self.responses(m))]
        warned = [m["call_id"][:12] for m in hiding for r in self.responses(m)
                  if r["status"] == 403 and re.search(r"\b(139|140)\b", " ".join(r["headers"].get("warning") or []))]  # fmt: skip
        served = [m for m in accepted if any(n["call_id"] == m["call_id"] for n in notifies)]
        server(step, "<EncryptedData> in the mcptt-info and the CSK in application/mikey: the GMS decrypts the mcptt-info "
               "(the access token authorises the subscriber: 200 and a NOTIFY; no 403 with warning 139 or 140)",
               req("6.3.13.3.2.2/p2/a)"), bool(accepted) and len(served) == len(accepted) and not warned,
               "200 and notified, none refused for protection",
               f"{len(accepted)}/{len(hiding)} 200 (the others: GKTPs of groups without media protection), {len(served)} notified; "
               f"refused for protection {warned[:3]}")  # fmt: skip
        listed, unlisted, empty = [], [], []
        for m in accepted:
            asked = {urllib.parse.unquote(u).split("/~~/")[0] for u in entries(dict(parts(m)).get(LIST, ""))}
            first = next((n for n in notifies if n["call_id"] == m["call_id"] and selectors(n)), None)
            names = {urllib.parse.unquote(x).split("/~~/")[0] for x in selectors(first)} if first else set()
            # A subscription ended at once by a NOTIFY without a body ("noresource": the GMS holds no GKTP of the group
            # it read from the list) names nothing to compare.
            if not first and all(not wire(n) for n in notifies if n["call_id"] == m["call_id"]):
                empty.append(m["call_id"][:12])
                continue
            (listed if names and names <= asked and not any(ENCRYPTED_URI.fullmatch(x) for x in names) else unlisted).append(m["call_id"][:12])
        server(step, "<EncryptedData> in the resource-lists and the CSK in application/mikey: the GMS decrypts the "
               "resource-lists (the first NOTIFY names, under the CSK, documents of the encrypted <entry> elements)",
               req("6.3.13.3.2.2/p2/b)"), bool(listed) and not unlisted, "every accepted one that is notified with a body",
               f"{len(listed)}/{len(accepted) - len(empty)} ({len(empty)} ended at once without a body); not {unlisted[:3]}")  # fmt: skip
        sample = next((wire_sels(m)[0] for m in naming), "")
        server(step, "every NOTIFY of these subscriptions under the CSK received (TS 24.379 procedures for MCPTT server): "
               "signed under it, each xcap-diff \"sel\" encrypted as a URI (TS 24.379 clause 6.6.2.3.4, key-id the "
               "CSK-ID), no group ID or MC service ID in the clear", req("6.3.13.3.2.2/p3"),
               bool(naming) and not unsigned and not exposed, "every NOTIFY",
               f"{len(bodied) - len(unsigned)}/{len(bodied)} with a body signed ({len(notifies) - len(bodied)} without); "
               f"{len(naming) - len(exposed)}/{len(naming)} with the "
               f"selectors encrypted; exposed {exposed[:3]}; e.g. sel=\"{sample[:30]}…{sample[-45:]}\"")  # fmt: skip
        reached = [m for m in resubs if any(r["status"] not in (401, 407) for r in self.responses(m))]
        ok = [m for m in reached if any(r["status"] == 200 for r in self.responses(m))]
        modified = [m for m in reached if GROUPS in dict(parts(m))[LIST] and m["time"] >= self.marks["resubscribe"]]
        later = {urllib.parse.unquote(x) for m in modified for n in self.notifies(m["call_id"], m["time"]) for x in selectors(n)}
        want = {urllib.parse.unquote(document_of(g)) for g in self.resubscribed}
        server(step, "a re-SUBSCRIBE's encrypted resource-lists decrypted with the CSK of the initial SUBSCRIBE: 200, and the "
               "NOTIFY after client-b's modified list names its documents", req("6.3.13.3.2.2/p5/a)"),
               bool(reached) and len(ok) == len(reached) and bool(modified) and want <= later,
               "every one 200, the new list notified", f"{len(ok)}/{len(reached)} 200; notified after the modified list "
               f"{sorted(later)[:3]}")  # fmt: skip

    # ------------------------------------------------------------------------------
    def key_roots(self, subs, text=False):
        """Whether the NOTIFYs of these subscriptions bear the configured XCAP root (or its text)."""
        roots = set()
        for m in subs:
            for n in self.notifies(m["call_id"]):
                found = re.search(r'xcap-root="([^"]+)"', n["body"])
                if found:
                    roots.add(found[1].rstrip("/"))
        return sorted(roots) if text else (roots == {self.root})

    # ------------------------------------------------------------------------------
    def client_requests(self):
        """GMC.2: client-a's XCAP requests through the HTTP proxy (the recording in front of it)."""
        check = lambda step, name, ref, ok, want, got, note="": self.client.check(
            "GMC.2", step, name, ref, ok, want, got, note
        )
        mine = [e for e in self.requests("http-proxy") if e["time"] >= self.marks["create"] and e["claims"].get("mcptt_id") == self.me["client-a"]
                and "/org.openmobilealliance.groups/" in urllib.parse.unquote(e["path"])]  # fmt: skip
        tree = f"/org.openmobilealliance.groups/users/{self.me['client-a']}/"
        find = lambda method, start, end, test: next((e for e in mine if e["method"] == method and self.marks[start] <= e["time"] < self.marks[end]
                                                     and test(urllib.parse.unquote(e["path"]))), None)  # fmt: skip
        show = lambda e: (
            f"{e['method']} {urllib.parse.unquote(e['url'])[-90:]} -> {e['status']}"
            if e
            else "not sent"
        )
        # The configured group creation XUI: the <group-creation-XUI> of the UE initial configuration the client read.
        xui = None
        for e in self.requests("cms") + self.requests("http-proxy"):
            found = re.search(rb"<(?:\w+:)?group-creation-XUI>([^<]+)<", e["answer"])
            if found:
                xui = found[1].decode().strip()
        step = "client-a creates a group (group-create)"
        made = find(
            "PUT", "create", "subscribe", lambda p: p.endswith(tree + self.name)
        )
        root = None
        try:
            root = ET.fromstring(made["body"]) if made else None
        except ET.ParseError:
            pass
        poc = "{urn:oma:xml:poc:list-service}"
        good = (
            bool(made)
            and made["headers"].get("content-type", "").startswith(GROUP_MIME)
            and root is not None
            and root.tag == poc + "group"
            and (
                root.find(poc + "list-service") is not None
                and root.find(poc + "list-service").get("uri") == self.group
            )
            and made["status"] in (200, 201)
        )
        check(step, "an XML document of the application usage of 7.2.1 sent by RFC 4825 \"Create or Replace a Document\" (HTTP PUT, "
              f"{GROUP_MIME}) in the user's tree", req("6.3.2.2.2/p1"), good, "PUT, the group document, 201", show(made),
              self.marks.get("create_error", ""))  # fmt: skip
        used = (
            re.search(r"/users/([^/]+)/", urllib.parse.unquote(made["url"]))
            if made
            else None
        )
        check(step, "the XUI of the users tree is the configured group creation XUI", req("6.3.2.2.2/p1", "6.3.2.2.1/p1"),
              bool(used) and bool(xui) and used[1] == xui, f"<group-creation-XUI> {xui}", used[1] if used else show(made),
              "TS 24.484 clause 7.2.2.7 item 6 makes <group-creation-XUI> the GMS XCAP root URI, which is no XUI")  # fmt: skip
        step = "client-a adds and removes a member (group-member add, remove)"
        entry = lambda p: "/~~/group/list-service/list/entry[" in p and self.group in p
        added = find("PUT", "member_add", "member_remove", entry)
        removed = find("DELETE", "member_remove", "resubscribe", entry)
        check(step, "the element is created by RFC 4825 \"Create or Replace an Element\": HTTP PUT application/xcap-el+xml at its node",
              req("6.3.6.2.2/p1"), bool(added) and added["headers"].get("content-type", "").startswith("application/xcap-el+xml")
              and added["status"] in (200, 201), "PUT, 200 or 201", show(added))  # fmt: skip
        check(
            step,
            'the element is deleted by RFC 4825 "Delete an Element": HTTP DELETE at its node',
            req("6.3.7.2.2/p1"),
            bool(removed) and removed["status"] == 200,
            "DELETE, 200",
            show(removed),
        )
        check(step, "the GMC addresses an existing group document by its group ID (6.2.2.2: global/byGroupID, the configured "
              "XCAP root)", req("6.2.3/p2"), bool(added) and bool(removed) and all(f"/global/byGroupID/{self.group}/" in urllib.parse.unquote(e["path"]) for e in (added, removed)),
              "byGroupID", f"{show(added)}; {show(removed)}")  # fmt: skip
        step = "client-b retrieves the group document a NOTIFY names"
        got = self.notified_get
        check(
            step,
            'by RFC 4825 "Fetch a Document": HTTP GET of the document, answered 200',
            req("6.3.3.2.2/p1"),
            bool(got) and got["status"] == 200 and "/~~/" not in got["path"],
            "GET 200",
            show(got),
        )
        step = "client-a deletes the group (group-delete)"
        gone = find(
            "DELETE", "delete", "temporary", lambda p: p.endswith(tree + self.name)
        )
        check(
            step,
            'by RFC 4825 "Delete a Document": HTTP DELETE of the document, answered 200',
            req("6.3.5.2.2/p1"),
            bool(gone) and gone["status"] == 200,
            "DELETE 200",
            show(gone),
        )
        step = "client-a forms a temporary group (temporary-create)"
        post = find(
            "POST",
            "temporary",
            "teardown",
            lambda p: p.endswith(tree + self.name + "-t"),
        )
        check(step, "an HTTP POST (RFC 9110) through the HTTP proxy over TLS (6.2.3)", req("6.3.14.2/p1"),
              bool(post) and post["status"] in (200, 201) and post["headers"].get("content-type", "").startswith(GMOP_MIME), "POST of a GMOP document, 2xx", show(post))  # fmt: skip
        used = (
            re.search(r"/users/([^/]+)/", urllib.parse.unquote(post["url"]))
            if post
            else None
        )
        check(step, "the Request-URI in the users tree of the configured group creation XUI", req("6.3.14.2/p1/a)1)"),
              bool(used) and bool(xui) and used[1] == xui, f"<group-creation-XUI> {xui}", used[1] if used else show(post),
              "TS 24.484 clause 7.2.2.7 item 6 makes <group-creation-XUI> the GMS XCAP root URI, which is no XUI")  # fmt: skip
        check(step, "the document selector identifies the temporary group to be created", req("6.3.14.2/p1/a)2)"),
              bool(post) and urllib.parse.unquote(post["url"]).endswith("/" + self.name + "-t"), f"users/<XUI>/{self.name}-t", show(post))  # fmt: skip
        body = None
        try:
            body = ET.fromstring(post["body"]) if post else None
        except ET.ParseError:
            pass
        gmop = "{urn:3gpp:ns:mcpttGMOP:1.0}"
        check(step, "the GMOP document conforms to the XML schema of 7.3.3 (the GMS validates it with that schema, with the "
              "imported ones, before it answers 2xx: temporary_groups.go)", req("7.3.4.1/p1"), bool(post) and post["status"] // 100 == 2,
              "2xx", show(post))  # fmt: skip
        check(step, "its <document> includes a <request>", req("7.3.4.1/p3/a)"),
              body is not None and body.tag == gmop + "document" and body.find(gmop + "request") is not None, "<document><request>",
              body.tag if body is not None else show(post))  # fmt: skip
        creation = (
            body.find(f"{gmop}request/{gmop}group-regroup-creation")
            if body is not None
            else None
        )
        check(step, "<group-regroup-creation> includes a <group> (7.2.4) with the temporary group", req("7.3.4.3/p2/a)"),
              creation is not None and creation.find(poc + "group") is not None and creation.find(f"{poc}group/{poc}list-service").get("uri") == self.temporary,
              f"<group><list-service uri={self.temporary}>", show(post))  # fmt: skip
        check(step, "on the 2xx the GMC takes the formation as successful (the command succeeds)", req("6.3.14.2/p2"),
              bool(post) and post["status"] // 100 == 2 and not self.marks.get("temporary_error") and str(self.marks.get("temporary_status", "")).startswith("2"),
              "2xx, no error", f"{show(post)}; {self.marks.get('temporary_error') or 'no error'}")  # fmt: skip
        step = "client-a tears the temporary group down (temporary-delete)"
        down = find(
            "DELETE",
            "teardown",
            "teardown_end" if "teardown_end" in self.marks else "teardown",
            lambda p: False,
        ) or next(
            (
                e
                for e in mine
                if e["method"] == "DELETE"
                and e["time"] >= self.marks["teardown"]
                and urllib.parse.unquote(e["path"]).endswith(tree + self.name + "-t")
            ),
            None,
        )
        check(
            step,
            "an HTTP DELETE of the group document of the temporary group (RFC 4825)",
            req("6.3.15.2/p1"),
            bool(down) and down["status"] == 200,
            "DELETE 200",
            show(down),
        )
        step = "every request of client-a to the GMS"
        clear = [
            e
            for e in mine
            if not str(e.get("tls", "")).startswith("TLS")
            or not e["headers"].get("authorization", "").lower().startswith("bearer ")
        ]
        check(step, "over TLS, as the HTTP client in the UE of TS 24.482 annex A (a bearer access token)", req("6.2.3/p1"),
              bool(mine) and not clear, "TLS and a bearer token", f"{len(mine)} requests, {len(clear)} otherwise")  # fmt: skip

    # ------------------------------------------------------------------------------
    def subscription_function(self):
        """GM.1 and GM.2: the GMS subscription proxy function, from crafted subscriptions."""
        results = {r["name"]: r for r in self.crafted["results"]}
        named = lambda call, after=0.0: {
            urllib.parse.unquote(s)
            for n in self.notifies(call, after)
            for s in selected(n)
        }
        check = lambda step, name, ref, ok, want, got, note="": self.servers.check(
            "GM.1", step, name, ref, ok, want, got, note
        )
        member = results.get("member", {})
        mine, other = self.c_groups, self.c_other
        step = "client-c subscribes to a group document of its own group"
        seen = named(member.get("call_id"))
        check(step, "the GMS answers at its configured PSI of the subscription proxy function, and notifies the document",
              req("6.3.13.3.1/p2"), member.get("status") == 200 and urllib.parse.unquote(document_of(mine[0])) in seen, "200, notified", f"{member.get('status')}; {sorted(seen)}")  # fmt: skip
        ok = [n for n in self.notifies(member.get("call_id"))]
        sip_ok = (
            member.get("status") == 200
            and bool(member.get("expires"))
            and bool(ok)
            and all(n["headers"]["subscription-state"] for n in ok)
        )
        check(step, "SIP requests and responses as in TS 24.229 (the 200 with Expires, the NOTIFYs with Subscription-State)",
              req("6.2.5.1/p6"), sip_ok, "yes", f"{member.get('status')} Expires {member.get('expires')}; {len(ok)} NOTIFYs")  # fmt: skip
        step = "client-c subscribes to a group it is not a member of"
        check(
            step,
            "not authorized for any resource listed: 403 (Forbidden)",
            req("6.3.13.3.2.2/p2/d)"),
            results.get("other", {}).get("status") == 403,
            403,
            results.get("other", {}).get("status"),
        )
        mixed = results.get("mixed", {})
        seen = named(mixed.get("call_id"))
        check(step, "a list with its own group and the other one: accepted, the other group left out (403 only when none may be followed)",
              req("6.3.13.3.2.2/p2/d)"), mixed.get("status") == 200 and urllib.parse.unquote(document_of(other)) not in seen and urllib.parse.unquote(document_of(mine[0])) in seen,
              "200, only its own notified", f"{mixed.get('status')}; {sorted(seen)}")  # fmt: skip
        # GM.2: an MCS server's subscriptions (crafted from the MCData server's container) and the MCData server's own.
        check = lambda step, name, ref, ok, want, got, note="": self.servers.check(
            "GM.2", step, name, ref, ok, want, got, note
        )
        results = {r["name"]: r for r in self.server_crafted["results"]}
        srv, more, none = (results.get(k, {}) for k in ("srv", "srv-more", "srv-none"))
        step = "the MCData server's identity subscribes to a group document, then to another group in the dialog"
        seen = named(srv.get("call_id"))
        check(step, "an identity of the authorized MCS server list (6.2.5.1) is accepted at the PSI for accessing documents",
              req("6.2.5.1/p5", "6.2.5.1/p3"), srv.get("status") == 200 and urllib.parse.unquote(document_of(mine[0])) in seen,
              "200, notified", f"{srv.get('status')}; {sorted(seen)}")  # fmt: skip
        later = named(more.get("call_id"), more.get("sent", 1e12))
        check(step, "the re-SUBSCRIBE is authorized for the P-Asserted-Identity (an MCS server, which may follow a group that "
              "client-c may not)", req("6.3.13.3.2.3/p4/a)"), more.get("status") == 200 and urllib.parse.unquote(document_of(other)) in later,
              "200, the added group notified", f"{more.get('status')}; {sorted(later)}")  # fmt: skip
        check(step, "it acts as notifier (RFC 5875): the NOTIFY after the re-SUBSCRIBE has the full list", req("6.3.13.3.2.3/p4/c)"),
              more.get("status") == 200 and {urllib.parse.unquote(document_of(g)) for g in (mine[0], other)} <= later,
              "both documents", sorted(later))  # fmt: skip
        check(
            step,
            "a re-SUBSCRIBE naming only a group that does not exist: 403 (Forbidden)",
            req("6.3.13.3.2.3/p4/b)"),
            none.get("status") == 403,
            403,
            none.get("status"),
        )
        for role, name in (("mcdata-server", "MCData"), ("mcvideo-server", "MCVideo")):
            self.own_subscriptions(check, role, name)

    # ------------------------------------------------------------------------------
    def own_subscriptions(self, check, role, name):
        """GM.2: an MCS server's own group document subscription (6.3.13.2.2): one dialog at the PSI of the
        subscription proxy function, whose list it changes by a re-SUBSCRIBE in that dialog (p5) when a group it
        follows is added or removed."""
        step = f"the {name} server's own subscription to group documents"
        config = json.loads((self.lab.directory / f"generated/{role}.json").read_text())
        section = config.get(name.lower()) or {}
        identity, psi = (
            section.get("service_uri", ""),
            section.get("group_subscription_uri", ""),
        )
        xcap_root = config["common"]["gms"].rstrip("/") + "/xcap-root/"
        if not identity or not psi:
            for ref in P5:
                check(step, "a re-SUBSCRIBE with a modified list of group documents", req(ref), "unchecked",
                      "a re-SUBSCRIBE", "no group document subscription configured", f"{role} not in the lab")  # fmt: skip
            return
        own = [m for m in self.messages if m["request"] and m["method"] == "SUBSCRIBE" and (m["headers"]["event"] or [""])[0] == "xcap-diff"
               and m["time"] >= self.marks["start"] and "cm-" not in m["call_id"]
               and identity in (m["headers"]["p-asserted-identity"] or m["headers"]["from"])[0]
               and (GROUPS in dict(parts(m)).get(LIST, "") or "tag=" in m["headers"]["to"][0])]  # fmt: skip
        # Each request once (the capture at the SIP core has it on both legs).
        own = list(
            {(m["call_id"], m["headers"]["cseq"][0]): m for m in reversed(own)}.values()
        )[::-1]
        listed = lambda m: entries(dict(parts(m)).get(LIST, ""))
        initial = [m for m in own if "tag=" not in m["headers"]["to"][0]]
        dialogs = {m["call_id"] for m in initial}
        modified, last = [], {}
        for m in own:
            key = m["call_id"]
            if (
                "tag=" in m["headers"]["to"][0]
                and key in last
                and listed(m)
                and set(listed(m)) != set(last[key])
            ):
                modified.append(m)
            if listed(m):
                last[key] = listed(m)
        answered = [
            m for m in modified if any(r["status"] == 200 for r in self.responses(m))
        ]
        got = (f"{len(initial)} initial SUBSCRIBEs to {psi} ({len(dialogs)} dialogs), {len(own) - len(initial)} in a dialog, "
               f"{len(modified)} with a modified list ({len(answered)} answered 200)")  # fmt: skip
        if not modified:
            # Without a change of the server's groups on the wire nothing is judged; a list changed by a new initial
            # SUBSCRIBE (one dialog per group) is the gap.
            verdict = "fail" if len(dialogs) > 1 else "unchecked"
            for ref in P5:
                check(step, "a re-SUBSCRIBE in the dialog with the modified list of group documents", req(ref), verdict,
                      "a re-SUBSCRIBE in the subscription's dialog", got, "" if verdict == "fail" else "the server's groups did not change")  # fmt: skip
            return
        check(step, "the server's groups changed: a re-SUBSCRIBE in the existing dialog with the modified list, accepted by "
              "the subscription proxy function, and no further initial SUBSCRIBE", req("6.3.13.2.2/p5"),
              bool(answered) and len(dialogs) == 1, "one dialog, its list modified in it", got)  # fmt: skip
        bodies = [(m, dict(parts(m)).get(LIST, "")) for m in modified]
        lists = [listed(m) for m in modified]
        check(step, "an application/resource-lists+xml MIME body with one <entry> per document", req("6.3.13.2.2/p5/a)"),
              all(b and e and len(e) == len(set(e)) for (_, b), e in zip(bodies, lists)),
              "one entry per document", [sorted(e) for e in lists][:4])  # fmt: skip
        refs = [e for e in lists for e in e]
        relative = lambda u: (
            not urllib.parse.urlsplit(u).scheme
            and not urllib.parse.urlsplit(u).netloc
            and not u.startswith("/")
        )
        check(step, "each \"uri\" a relative path reference", req("6.3.13.2.2/p5/a)1)"), all(relative(u) for u in refs),
              "no scheme, no authority, no leading /", sorted(set(refs))[:6])  # fmt: skip
        resolved = sorted({urllib.parse.urljoin(xcap_root, u) for u in refs})
        check(step, "the base URI the XCAP root URI configured in the server: each reference resolves under it to a document "
              "of the groups AUID", req("6.3.13.2.2/p5/a)1)A)"), all(u.startswith(GROUPS) for u in refs)
              and all(r.startswith(xcap_root + GROUPS) for r in resolved), f"under {xcap_root}{GROUPS}", resolved[:4])  # fmt: skip
        by_id = GROUPS + "global/byGroupID/"
        groups = sorted(
            {urllib.parse.unquote(u[len(by_id) :]) for u in refs if u.startswith(by_id)}
        )
        check(step, "each a group document addressed by its group ID (7.2.10.2)", req("6.3.13.2.2/p5/a)1)B)"),
              all(u.startswith(by_id) and re.fullmatch(r"sip:[^/@]+@[^/]+", urllib.parse.unquote(u[len(by_id):])) for u in refs),
              f"{by_id}<group ID>", groups[:6])  # fmt: skip
        contacts = [(m["headers"]["contact"] or [""])[0] for m in modified]
        icsi = ICSI + "mcptt"
        check(step, "the g.3gpp.icsi-ref media feature tag with the MCPTT ICSI in the Contact", req("6.3.13.2.2/p5/b)"),
              bool(contacts) and all("g.3gpp.icsi-ref" in c and (icsi in urllib.parse.unquote(c)) for c in contacts),
              f'+g.3gpp.icsi-ref="{icsi}"', contacts[:2])  # fmt: skip

    # ------------------------------------------------------------------------------
    def http(self):
        """GM.3: the GMS as HTTP server, the GMS and the MCS servers as HTTP clients in a network entity."""
        check = lambda step, name, ref, ok, want, got, note="": self.servers.check(
            "GM.3", step, name, ref, ok, want, got, note
        )
        step = (
            "requests of a user to the GMS (TS 24.482 annex A.2.3 for the HTTP server)"
        )
        shared = self.gms.by_id(self.member_groups("client-c")[0][0])
        answers = {}
        for label, token in (
            ("no access token", False),
            ("an invalid token", "a.b.c"),
            ("its access token", True),
        ):
            answers[label] = gms.xcap(
                self.cli, "client-c", [dict(method="GET", url=shared, token=token)]
            )[0]["status"]
        check(step, "the GMS handles them as the HTTP server of annex A: 403 without a token, 401 for an invalid one, 200 with "
              "the user's", req("6.2.5.1/p1"), answers == {"no access token": 403, "an invalid token": 401, "its access token": 200},
              "403, 401, 200", answers)  # fmt: skip
        step = "requests of the MC service servers' identities (the internal interface the MCPTT server's credentials reach)"
        path = (
            "/xcap-root/org.openmobilealliance.groups/global/byGroupID/"
            + urllib.parse.quote(self.gms.north, safe="")
        )
        psis = [self.psi, self.site["mcvideo_service"]["service_uri"] if isinstance(self.site.get("mcvideo_service"), dict) else None,
                self.site["mcdata_service"]["service_uri"] if isinstance(self.site.get("mcdata_service"), dict) else None]  # fmt: skip
        got = {
            psi: self.gms.internal(path, identity=psi)[0]["status"]
            for psi in psis
            if psi
        }
        got["sip:mcptt@other.example"] = self.gms.internal(
            path, identity="sip:mcptt@other.example"
        )[0]["status"]
        check(step, "the GMS is configured with the authorized MCS server list: its MCS servers' PSIs read the document, another "
              "identity does not", req("6.2.5.1/p5"), len(got) >= 2 and all(v == 200 for k, v in got.items() if "other.example" not in k)
              and got["sip:mcptt@other.example"] == 403, "200 for the list, 403 otherwise", got)  # fmt: skip
        step = "HTTP requests of the network entities for group documents (the recording of the HTTP proxy)"
        addresses = self.lab.addresses()
        trusted = [e for e in self.lab.recorded("http-proxy") if e["time"] >= self.marks["start"] and addresses.get(e["client"], "").endswith("-server")
                   and "/org.openmobilealliance.groups/" in urllib.parse.unquote(e["path"])]  # fmt: skip
        direct = [
            e
            for e in self.lab.recorded("cms")
            if addresses.get(e["client"], "").endswith("-server")
            and "groups" in e["path"]
        ]
        named = lambda e: e["headers"].get("x-3gpp-asserted-identity", "").strip('"')
        by = {}
        for e in trusted:
            by.setdefault(addresses.get(e["client"]), []).append(e)
        summary = {k: sorted({(named(e), e["port"]) for e in v}) for k, v in by.items()}
        mcs = {
            k: v
            for k, v in by.items()
            if k in ("mcvideo-server", "mcdata-server", "mcptt-server")
        }
        check(step, "the MCS servers send them as the HTTP client in a network entity (annex A.2.1.3): through the proxy's "
              "listener for trusted entities, with X-3GPP-Asserted-Identity of their PSI", req("6.2.4/p1"),
              bool(mcs) and not direct and all(named(e).startswith("sip:") and e["port"] == 9443 for v in mcs.values() for e in v),
              "port 9443, X-3GPP-Asserted-Identity", summary)  # fmt: skip
        shape = re.compile(
            r"/xcap-root/org\.openmobilealliance\.groups/global/byGroupID/[^/]+$"
        )
        paths = sorted(
            {urllib.parse.urlsplit(e["path"]).path for v in mcs.values() for e in v}
        )
        check(step, "the Request-URI is the XCAP URI of the group document addressed by the group ID (6.2.2.2)", req("6.2.4/p2"),
              bool(paths) and all(shape.search(p) for p in paths), "<root>/org.openmobilealliance.groups/global/byGroupID/<group ID>", paths[:4])  # fmt: skip
        front = by.get("mcptt-server", [])
        check(step, "the GMS's SIP front (the subscription proxy function, in the MCPTT server) reads the documents it notifies "
              "as the HTTP client in a network entity", req("6.2.5.1/p2"),
              bool(front) and all(named(e) == self.psi and e["port"] == 9443 for e in front), f"port 9443, {self.psi}",
              summary.get("mcptt-server", "no request"))  # fmt: skip

    # ------------------------------------------------------------------------------
    def documents(self):
        """GM.4 and GM.5: group documents with the elements of clauses 7.2.2 and 7.2.8, at client-a's tree."""
        check = lambda step, name, ref, ok, want, got, note="": self.servers.check(
            "GM.4", step, name, ref, ok, want, got, note
        )
        url = self.gms.tree + self.name + "-doc"
        uri = self.group.replace("@", "-doc@")
        doc = lambda extra="", **more: self.gms.document(uri, extra=extra, **more)
        put = lambda body: self.gms.send([("PUT", url, GROUP_MIME, body)])[0]
        step = 'encodings (7.2.4.2): a list without <encoding>, an <encoding> without "name", a good one'
        voice = '<gi:preferred-voice-encodings><gi:encoding name="AMR-WB"/></gi:preferred-voice-encodings>'
        for ref, element in (("7.2.2/p29/a)", "preferred-voice-encodings"), ("7.2.2/p30/a)", "mcvideo-preferred-audio-encodings"),
                             ("7.2.2/p31/a)", "mcvideo-preferred-video-encodings")):  # fmt: skip
            empty = put(doc(f"<gi:{element}></gi:{element}>"))
            good = put(
                doc(
                    f'<gi:{element}><gi:encoding name="{"H264" if "video" in element else "AMR-WB"}"/></gi:{element}>'
                )
            )
            check(step, f"<{element}> includes one or more <encoding>: one without is refused, one with is kept", req(ref),
                  empty["status"] == 409 and good["status"] in (200, 201), "409, then 200 or 201", f"{empty['status']} {empty['body'][:80]}; {good['status']}")  # fmt: skip
        nameless = put(
            doc(
                "<gi:preferred-voice-encodings><gi:encoding/></gi:preferred-voice-encodings>"
            )
        )
        good = put(doc(voice))
        check(
            step,
            '<encoding> includes a "name" attribute: one without is refused',
            req("7.2.2/p32/a)"),
            nameless["status"] == 409 and good["status"] in (200, 201),
            "409, then 200",
            f"{nameless['status']}; {good['status']}",
        )
        step = "MCVideo and MCData <service> elements"
        served = []
        for group in self.site["groups"]:
            reply = self.gms.send(
                [("GET", self.gms.by_id(group["id"]))],
                next(
                    (
                        r
                        for r in ("client-c", "client-b", "client-a")
                        if self.me[r] in group["members"]
                    ),
                    "client-a",
                ),
            )[0]
            served += (
                re.findall(r'<(?:\w+:)?service [^>]*enabler="([^"]+)"', reply["body"])
                if reply["status"] == 200
                else []
            )
        video_services = f'<oxe:service enabler="{ICSI}mcvideo"/>'
        made = put(
            doc().replace(
                "</oxe:supported-services>",
                video_services + "</oxe:supported-services>",
            )
        )
        back = self.gms.send([("GET", url)])[0]
        video = [s for s in served if "mcvideo" in s]
        check(step, "the MCVideo <service> has the \"enabler\" attribute with the MCVideo ICSI: in the documents the GMS serves and "
              "in one stored", req("7.2.2/p21/a)"), bool(video) and all(s == ICSI + "mcvideo" for s in video) and made["status"] in (200, 201)
              and f'enabler="{ICSI}mcvideo"' in back["body"], ICSI + "mcvideo", f"served {sorted(set(video))}; stored {made['status']}")  # fmt: skip
        data = [s for s in served if ".mcdata" in s]
        for item, kind in (("1)", "sds"), ("2)", "fd"), ("3)", "es")):
            service = f'<oxe:service enabler="{ICSI}mcdata.{kind}"/>'
            made = put(
                doc().replace(
                    "</oxe:supported-services>", service + "</oxe:supported-services>"
                )
            )
            back = self.gms.send([("GET", url)])[0]
            check(step, f"an MCData <service> with the {kind.upper()} ICSI as \"enabler\" is stored and served; the served MCData "
                  "services have one of the three", req(f"7.2.2/p22/a){item}"), made["status"] in (200, 201) and f"mcdata.{kind}\"" in back["body"]
                  and all(s.rsplit(".", 1)[-1] in ("sds", "fd", "es") for s in data), f"{ICSI}mcdata.{kind}", f"{made['status']}; served {sorted(set(data))}")  # fmt: skip
        step = 'an element the GMS does not know, with must-understand "true"'
        made = put(
            doc('<x:new xmlns:x="urn:example:new" must-understand="true">1</x:new>')
        )
        seen = self.gms.server_group(uri) if made["status"] in (200, 201) else {}
        check(step, "the group document is ignored (the MCPTT server reading it takes nothing from it)", req("7.2.8/p6"),
              made["status"] in (200, 201) and not seen, "ignored", f"PUT {made['status']}; the MCPTT server read {json.dumps(seen)[:160]}")  # fmt: skip
        step = "an element the GMS does not know in the <conditions> of a rule"
        rule = ('<cp:ruleset><cp:rule id="members"><cp:conditions><is-list-member/><x:unknown xmlns:x="urn:example:new"/></cp:conditions>'
                '<cp:actions><gi:on-network-allow-getting-member-list>true</gi:on-network-allow-getting-member-list></cp:actions></cp:rule></cp:ruleset>')  # fmt: skip
        body = doc(rule=False).replace("</list>", "</list>" + rule, 1)
        made = put(body)
        member = self.gms.send([("GET", self.gms.by_id(uri))], "client-b")[0]
        check(step, "the element is evaluated as not known (RFC 4745: the rule does not apply): a member does not get the others",
              req("7.2.8/p10"), made["status"] in (200, 201) and member["status"] == 200 and self.me["client-a"] not in member["body"],
              "client-b reads no other member", f"PUT {made['status']}; GET {member['status']}, client-a listed: {self.me['client-a'] in member['body']}")  # fmt: skip
        step = "<mcdata-enhanced-status-operational-values>"
        status = lambda i, short=True: (f"<gi:status><gi:id>{i}</gi:id>" + ("<gi:shortText><gi:langType>en</gi:langType><gi:langText>s</gi:langText></gi:shortText>" if short else "")
                                        + "<gi:description><gi:langType>en</gi:langType><gi:langText>d</gi:langText></gi:description></gi:status>")  # fmt: skip
        values = lambda *items: (
            "<gi:mcdata-enhanced-status-operational-values>"
            + "".join(items)
            + "</gi:mcdata-enhanced-status-operational-values>"
        )
        twice, beyond, short, good = (
            put(doc(values(*x)))
            for x in (
                (status(1), status(1)),
                (status(70000),),
                (status(2, False),),
                (status(1), status(2)),
            )
        )
        check(
            step,
            "each <status> has a <shortText> and a <description>: one without <shortText> is refused",
            req("7.2.8/p113#2"),
            short["status"] == 409 and good["status"] in (200, 201),
            "409, then 200",
            f"{short['status']}; {good['status']}",
        )
        # GM.5: the GMK (internal interface of the GMS, as the MC service servers ask it for a member).
        check = lambda step, name, ref, ok, want, got, note="": self.servers.check(
            "GM.5", step, name, ref, ok, want, got, note
        )
        step = "the GMK of a group according to <protect-media> and <protect-floor-control-signalling>"
        ask = lambda: self.gms.internal(f"/internal/gktp?group_id={urllib.parse.quote(uri)}&user_id={urllib.parse.quote(self.me['client-b'])}",
                                        identity=self.psi)[0]["status"]  # fmt: skip
        plain = doc().replace("<gi:protect-media>false</gi:protect-media>", "")
        cases = [("no protection element", plain, 200), ("<protect-media> \"true\"", plain.replace("</list-service>", "<gi:protect-media>true</gi:protect-media></list-service>"), 200),
                 ("both \"false\"", doc("<gi:protect-floor-control-signalling>false</gi:protect-floor-control-signalling>"), 409)]  # fmt: skip
        got = {}
        for label, body, _ in cases:
            made = put(body)
            got[label] = (made["status"], ask())
        want = {label: status for label, _, status in cases}
        if self.site.get("security"):
            check(
                step,
                "the GMS generates a GMK for a group with protected media, none for one without",
                req("7.7.11/p1/d)"),
                all(
                    got[k][0] in (200, 201) and got[k][1] == v for k, v in want.items()
                ),
                want,
                got,
            )
        else:
            check(
                step,
                "the GMK of a group",
                req("7.7.11/p1/d)"),
                "unchecked",
                want,
                got,
                "the lab has no KMS",
            )
        self.gms.send([("DELETE", url)])

    # ------------------------------------------------------------------------------
    def gmk_documents(self):
        """GM.5: the GMK made with its group document (7.7.11 a) to c)), and the regrouped GMK in the GKTP document of a
        constituent group (7.7.2, 7.7.8). The GKTP document as the MCPTT server gets it from the GMS for a member."""
        check = lambda step, name, ref, ok, want, got, note="": self.servers.check(
            "GM.5", step, name, ref, ok, want, got, note
        )
        if not self.site.get("security"):
            check(
                "the GMK of a group",
                "the GKTP document of a group",
                req("7.7.11/p1/c)"),
                "unchecked",
                "",
                "",
                "the lab has no KMS",
            )
            return
        gktp_ns = "{urn:3gpp:ns:mcpttGKTP:1.0}"

        def gktp(group, role="client-b"):
            """The GMS's answer to the internal GKTP request for the role's user: (status, answer, <GKTPs> or None)."""
            reply = self.gms.internal(f"/internal/gktp?group_id={urllib.parse.quote(group)}&user_id={urllib.parse.quote(self.me[role])}",
                                      identity=self.psi)[0]  # fmt: skip
            answer = json.loads(reply["body"]) if reply["status"] == 200 else {}
            root = ET.fromstring(answer["document"]) if answer.get("document") else None
            list_service = (
                root.find("{urn:oma:xml:poc:list-service}list-service")
                if root is not None
                else None
            )
            gktps = (
                list_service.find(gktp_ns + "GKTPs")
                if list_service is not None
                else None
            )
            answer["uri"] = (
                list_service.get("uri") if list_service is not None else None
            )
            return reply["status"], answer, gktps

        def generated(group):
            """The GMK-IDs of the group the GMS logged as it made or kept its GMK at a document change (group_key_epoch)."""
            log = subprocess.run(
                self.gms.cli + ["logs", "--no-log-prefix", "gms"],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            ).stdout
            ids = []
            for line in log.splitlines():
                if '"event":"group_key_epoch"' in line:
                    event = json.loads(line[line.index("{") :])
                    if event.get("group") == group:
                        ids.append(event.get("key_id"))
            return ids

        # 7.7.11 a) to c): a protected group created by an XCAP PUT has its GMK before anyone asks for it.
        step = "a group document with protected media is created (XCAP PUT); then the MCPTT server asks for its GKTP document"
        uri = self.group.replace("@", "-gmk@")
        url = self.gms.tree + self.name + "-gmk"
        body = self.gms.document(uri).replace(
            "<gi:protect-media>false</gi:protect-media>", ""
        )
        made = self.gms.send([("PUT", url, GROUP_MIME, body)])[0]
        time.sleep(1)
        at_creation = generated(uri)
        status, answer, gktps = gktp(uri)
        check(step, "the GMS creates the GKTP document (the GMK) when the group document is created, not at the first request",
              req("7.7.11/p1/c)"), made["status"] in (200, 201) and len(at_creation) == 1 and status == 200 and answer.get("key_id") == at_creation[0],
              "the GMK generated at the PUT is the one served", f"PUT {made['status']}; generated at creation {at_creation}; served {status} {answer.get('key_id')}")  # fmt: skip
        check(step, "the GKTP document is associated with the group document defining the group ID (its <list-service> \"uri\")",
              req("7.7.11/p1/a)"), status == 200 and answer.get("uri") == uri, uri, answer.get("uri"))  # fmt: skip
        configured = {g: gktp(g)[0] for g in (self.gms.north,)}
        check(step, "a GKTP document exists for each group document with protected media: the one created and a configured one",
              req("7.7.11/p1/b)"), status == 200 and all(v == 200 for v in configured.values()) and gktps is not None,
              "200 for each", dict(configured, **{uri: status}))  # fmt: skip
        self.gms.send([("DELETE", url)])

        # 7.7.2, 7.7.8: the regrouped GMK, while north is a constituent group of a temporary group with protected media.
        step = "client-a forms a temporary group (protected media) from north and south; the GKTP document of north for client-b"
        temporary = self.temporary.replace("-t@", "-k@")
        _, before, _ = gktp(self.gms.north)
        ids = "".join(
            f"<gi:constituent-MCPTT-group-ID>{g}</gi:constituent-MCPTT-group-ID>"
            for g in (self.gms.north, self.gms.south)
        )
        extra = f"<gi:on-network-temporary><gi:constituent-MCPTT-group-IDs>{ids}</gi:constituent-MCPTT-group-IDs></gi:on-network-temporary>"
        group = (
            self.gms.document(temporary, entries="", extra=extra, rule=False)
            .split("?>", 1)[1]
            .replace("<list></list>", "")
        )
        group = group.replace("<gi:protect-media>false</gi:protect-media>", "")
        gmop = f'<document xmlns="urn:3gpp:ns:mcpttGMOP:1.0"><request><group-regroup-creation>{group}</group-regroup-creation></request></document>'
        turl = self.gms.tree + self.name + "-k"
        formed = self.gms.send([("POST", turl, GMOP_MIME, gmop)])[0]
        time.sleep(1)
        status, during, gktps = gktp(self.gms.north)
        _, own_temporary, _ = gktp(temporary)
        gmks = gktps.findall(gktp_ns + "GMK-GKTPs") if gktps is not None else []
        mkfcs = gktps.findall(gktp_ns + "MKFC-GKTPs") if gktps is not None else []
        regrouped = (
            gmks[0].findall(gktp_ns + "on-network-regrouped-GKTPs")
            if len(gmks) == 1
            else []
        )
        own = gmks[0].findall(gktp_ns + "GKTP") if len(gmks) == 1 else []
        ok = formed["status"] in (200, 201) and status == 200
        got = f"formed {formed['status']}; GKTP {status}; GMK-GKTPs {len(gmks)}, own GKTPs {len(own)}, regrouped {[r.get('temporary-MCPTT-group-ID') for r in regrouped]}"
        check(step, "<GMK-GKTPs> includes the <GKTP> of the group's own GMK", req("7.7.2/p6/a)"),
              ok and len(own) == 1 and own[0].get("id") == str(during.get("key_id")), "one <GKTP>, the group's GMK-ID", got)  # fmt: skip
        inner = regrouped[0].findall(gktp_ns + "GKTP") if len(regrouped) == 1 else []
        check(step, "<GMK-GKTPs> includes an <on-network-regrouped-GKTPs> for the temporary group (\"temporary-MCPTT-group-ID\"), "
              "whose <GKTP> carries the temporary group's GMK (TS 33.180 7.3.3.2)", req("7.7.2/p6/b)", "7.7.2/p10/a)", "7.7.2/p10/b)"),
              ok and len(regrouped) == 1 and regrouped[0].get("temporary-MCPTT-group-ID") == temporary and len(inner) == 1
              and inner[0].get("id") == str(own_temporary.get("key_id")),
              f"one, for {temporary}, the GMK-ID {own_temporary.get('key_id')}", got + f"; inner ids {[g.get('id') for g in inner]}")  # fmt: skip
        check(step, "the change of the GKTP document is seen by the MCPTT server's poll (a new document identifier)", "TS 24.481 7.7.2; RFC 5875",
              ok and before.get("document_id") not in (None, during.get("document_id")), "a new identifier", (before.get("document_id"), during.get("document_id")))  # fmt: skip
        note = ("the GMS distributes no MKFC: TS 33.180 annex H.1 (\"MCPTT Servers shall not support MKFC distribution\"; the MuSiK "
                "protects multicast floor control, clause 9.4.3); the coding of <MKFC-GKTPs> is checked by the unit tests "
                "(test_key_documents, service_info_schema; the Linux and Android clients read and open it)")  # fmt: skip
        check(
            step,
            "<GKTPs> includes zero or one <MKFC-GKTPs>",
            req("7.7.2/p5/b)"),
            ok and len(mkfcs) <= 1,
            "0 or 1",
            len(mkfcs),
            note,
        )
        for item, what in (("a)", "<GKTP>"), ("b)", "<on-network-regrouped-GKTPs>")):
            inside = [
                m.findall(
                    gktp_ns + ("GKTP" if item == "a)" else "on-network-regrouped-GKTPs")
                )
                for m in mkfcs
            ]
            check(step, f"<MKFC-GKTPs> includes zero or more {what}", req(f"7.7.2/p8/{item}"), ok and len(mkfcs) <= 1,
                  "no <MKFC-GKTPs>, or one with its children", f"{len(mkfcs)} <MKFC-GKTPs>, {[len(i) for i in inside]}", note)  # fmt: skip
        down = self.gms.send([("DELETE", turl)])[0]
        time.sleep(1)
        status, _, gktps = gktp(self.gms.north)
        gone = gktps is not None and not list(
            gktps.iter(gktp_ns + "on-network-regrouped-GKTPs")
        )
        check("the temporary group is torn down; the GKTP document of north for client-b",
              "<on-network-regrouped-GKTPs> is gone with the regroup", req("7.7.2/p6/b)"),
              down["status"] == 200 and status == 200 and gone, "no regrouped GKTPs", f"DELETE {down['status']}; GKTP {status}; regrouped gone {gone}")  # fmt: skip


# ------------------------------------------------------------------------------
def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--compose", required=True)
    parser.add_argument("--project", required=True)
    parser.add_argument("--verdicts", type=Path, required=True)
    args = parser.parse_args()
    run = Run(args)
    broken = None
    try:
        run.drive()
        parts_ = [
            run.client_subscriptions,
            run.client_requests,
            run.subscription_function,
            run.identity_hiding,
            run.http,
            run.documents,
            run.gmk_documents,
        ]
    except Exception as error:  # noqa: BLE001
        run.stop_capture()
        broken, parts_ = (
            f"drive: {type(error).__name__}: {error}",
            [run.http, run.documents, run.gmk_documents],
        )
        print("BROKEN", broken[:1500], flush=True)
    for part in parts_:
        try:
            part()
        except Exception as error:  # noqa: BLE001 - the other parts still run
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
