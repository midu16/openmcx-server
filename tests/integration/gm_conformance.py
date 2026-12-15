#!/usr/bin/env python3
#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""TS 24.481 item by item where the GMS probe (gms_conformance_scenario.py) judges a clause only: the group
management client's subscriptions and XCAP requests, the GMS subscription proxy function (crafted subscriptions from a
client and from an MCS server), the MCS servers and the GMS as HTTP clients, document rules of clauses 7.2.2 and 7.2.8
and the GMK of clause 7.7.11.

usage: gm_conformance.py --compose <compose.json> --project <name> --verdicts <results>/gmx-<yyyymmdd-hhmmss>

The lab is the one of cm_conformance.py with --regroup added: prepare-prearranged-test.py --http-proxy-mode forward
--debug-sip --log-level debug --group-management --protected --key-parameters-iei 0x79 --xml-protection --mcdata
--mcvideo --private-call --location --regroup, with https_recorder.py in front of the cms and the http-proxy. The probe
captures the SIP at the SIP core, sets client-b's GKTP subscriptions to 60 s (so that their refresh is on the capture),
restarts the clients and the MCData server, has client-a create, change and delete a group and form and tear down a
temporary group, client-b subscribe to the group, re-subscribe and end the subscription, and sends crafted SUBSCRIBEs
from client-c (cm_sip.py) and from the MCData server's container (gm_sip.py).
Verdicts: gmx-<run> (servers) and gmxc-<run> (Linux client), beside each other.

Identity hiding of group document and GKTP subscriptions (6.3.13.2.1 d), 6.3.13.3.2.2 a), b), p3, p5 a)) is being
changed on another branch (the xcap-diff "sel" of the NOTIFYs encrypted): those items are left unchecked here.

Specifications: TS 24.481 V19.3.0 (Rel-19) clauses 6.2, 6.3.2 to 6.3.15, 7.2, 7.3.4, 7.7; RFC 4825, RFC 5875,
RFC 6665, TS 24.482 V19.1.0 annex A.
"""

import argparse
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
from cm_conformance import INFO, LIST, claims, entries, parts, selected  # noqa: E402
from cm_sip import SCRIPT as CLIENT_SIP  # noqa: E402
from gm_sip import SERVER_SCRIPT  # noqa: E402
from verdicts import Verdicts  # noqa: E402
from verify_private_call import timed_messages  # noqa: E402

TITLES = {
    "GM.1": "The GMS subscription proxy function: a GMC's subscriptions (6.3.13.3.1, 6.3.13.3.2.2, 6.2.5.1)",
    "GM.2": "The GMS subscription proxy function: an MCS server's subscriptions (6.3.13.3.2.3, 6.3.13.2.2)",
    "GM.3": "The GMS and the MCS servers as HTTP server and clients (6.2.4, 6.2.5.1)",
    "GM.4": "The rules of a group document the GMS keeps or the MCS servers apply (7.2.2, 7.2.8)",
    "GM.5": "The GMK of a group document (7.7.11)",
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
PENDING = ("identity hiding of group document and GKTP subscriptions is being changed on another branch "
           "(pending fix in progress): not judged here")  # fmt: skip
SCOPE = "openid 3gpp:mc:ptt_service 3gpp:mc:ptt_group_management_service 3gpp:mc:ptt_config_management_service"


def req(*paths):
    """The requirement references of a check: TS 24.481 item paths."""
    return "; ".join(f"req 24.481:{p}" for p in paths)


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
        self.lab.compose("restart", "mcdata-server", *cm.CLIENTS, timeout=300)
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
        for ref in (
            "6.3.13.2.1/p2/d)",
            "6.3.13.2.1/p2/d)1)",
            "6.3.13.2.1/p2/d)2)",
            "6.3.13.2.1/p3/1)",
            "6.3.13.2.1/p5/b)",
        ):
            hidden = [
                m for m in both if any(k == "application/mikey" for k, _ in parts(m))
            ]
            check(
                step,
                "identity hiding of the subscription",
                req(ref),
                "unchecked",
                "protected bodies and the CSK",
                f"{len(hidden)} with an application/mikey body",
                PENDING,
            )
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
        for ref in (
            "6.3.13.3.2.2/p2/a)",
            "6.3.13.3.2.2/p2/b)",
            "6.3.13.3.2.2/p3",
            "6.3.13.3.2.2/p5/a)",
        ):
            check(
                "identity hiding",
                "a subscription with identity hiding",
                req(ref),
                "unchecked",
                "decrypted, NOTIFYs protected",
                "no GMC hides its identity here",
                PENDING,
            )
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
        step = "the MCData server's own subscriptions"
        own = [m for m in self.messages if m["request"] and m["method"] == "SUBSCRIBE" and (m["headers"]["event"] or [""])[0] == "xcap-diff"
               and "cm-" not in m["call_id"] and re.search(r"sip:mcdata@", (m["headers"]["p-asserted-identity"] or m["headers"]["from"])[0])
               and GROUPS in dict(parts(m)).get(LIST, "")]  # fmt: skip
        resubs = [m for m in own if "tag=" in m["headers"]["to"][0]]
        for ref in (
            "6.3.13.2.2/p5",
            "6.3.13.2.2/p5/a)",
            "6.3.13.2.2/p5/a)1)",
            "6.3.13.2.2/p5/a)1)A)",
            "6.3.13.2.2/p5/a)1)B)",
            "6.3.13.2.2/p5/b)",
        ):
            check(step, "a re-SUBSCRIBE with a modified list of group documents", req(ref), "unchecked" if not resubs else "pass" if all(
                "icsi-ref" in (m["headers"]["contact"] or [""])[0] for m in resubs) else "fail", "a re-SUBSCRIBE",
                f"{len(own)} SUBSCRIBEs for group documents, {len(resubs)} in a dialog",
                "the MCS servers subscribe to one group document each and refresh by a new initial SUBSCRIBE: no list is modified")  # fmt: skip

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
            run.http,
            run.documents,
        ]
    except Exception as error:  # noqa: BLE001
        run.stop_capture()
        broken, parts_ = (
            f"drive: {type(error).__name__}: {error}",
            [run.http, run.documents],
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
