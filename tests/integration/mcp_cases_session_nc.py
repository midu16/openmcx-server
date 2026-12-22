#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Active MCPTT server probe, family session, the variant labs' cases (imported by mcp_cases_session.py):

- MP.session.200-249 the non-controlling MCPTT function of a constituent group of a temporary group (TS 24.379 clauses
  6.3.2.1.10, 6.3.4, 6.3.5.4; the session.csv rows of route nc). Lab: lab-mcpp.sh --temporary-merge (lab-mcpp-nc,
  project mcppn): mcptt-server controls north (alice, bob, probe-a) and the temporary groups and is the participating
  function of every user; mcptt-south controls south (client-c, client-d, probe-b, probe-c, probe-n; call policy
  with the <on-network-required> member client-c, TNG1 8 s, "proceed"). A temporary group of north and south is formed
  by client-a (XCAP temporary-create, as temporary_group_merge_scenario.py does). The SIP between the two servers does
  not pass the SIP core: it is read from the capture at mcptt-south (t.sip_capture('mcptt-south')).
- MP.session.250-299 the split lab (lab-mcpp.sh --split: lab-mcpp-split, project mcpps): mcptt-server controls,
  mcptt-part-1 serves probe-a, probe-n, alice, client-c; mcptt-part-2 serves probe-b, probe-c, bob, client-d (whose
  profile forwards a private call on no answer after 3 s to alice).

Ports of the MCVideo cases MV.nc.1, MV.nc.8, MV.ncs.1-3, MV.ncg.12 (mcv_cases_nc.py, mcv_cases_ncs.py,
mcv_cases_ncg.py), the SIP part (the floor control of TS 24.380 clause 6.5 is the floor family's). Each case records
one 'na' check without rows on another lab (needs_lab).

Specifications: TS 24.379 V19.7.0 (Rel-19), TS 24.380 V19.2.0 (Rel-19).
"""

import json
import re
import threading
import time

from mcp_cases_session import R, field_group, needs_lab
from mcp_cases_session_pre import part_command
from mcv_probe import MCPTT_INFO, SDP, S, case, header, headers, mc_warnings, part, sdp_fmtp, sdp_media, warnings, \
    xml_all, xml_root

SOUTH = 'mcptt-server', 'mcptt-south'
NORTH_SERVER, SOUTH_SERVER = SOUTH
PSI = 'sip:mcptt@mcx.test'
ICSI = 'urn:urn-7:3gpp-service.ims.icsi.mcptt'
ICSI_TAG = 'urn%3Aurn-7%3A3gpp-service.ims.icsi.mcptt'
ICSI_AC = f'*;+g.3gpp.icsi-ref="{ICSI_TAG}";require;explicit'
PTT_AC = '*;+g.3gpp.mcptt;require;explicit'
FLOOR_MIME = 'application/vnd.3gpp.mcptt-floor-request+xml'
FLOOR_PACKAGE = 'g.3gpp.mcptt-floor-request'
CONFERENCE = 'application/conference-info+xml'


# ------------------------------------------------------------------------------
# The two-server lab
def gid(t, name):
    return f'sip:operations-{name}@{t.lab.domain}'


def status(t, service):
    try:
        return json.loads((t.lab.directory / 'artifacts' / service / 'status.json').read_text())
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


def until(predicate, timeout=30.0):
    end = time.time() + timeout
    while time.time() < end:
        if predicate():
            return True
        time.sleep(0.2)
    return False


def xcap(t, text):
    """An XCAP command of client-a (temporary-create / temporary-delete) and its answer (status.json xcap_last)."""
    before = (status(t, 'client-a').get('xcap_last') or {}).get('seq', 0)
    error = t.client('client-a', text)
    if error:
        raise RuntimeError(f'client-a {text}: {error}')
    found = {}
    until(lambda: found.update((status(t, 'client-a').get('xcap_last') or {})) or found.get('seq', 0) > before, 30)
    return found


def formed(t, tgi):
    held = (status(t, NORTH_SERVER).get('regroups') or {}).get(tgi) or {}
    south = (status(t, SOUTH_SERVER).get('regroups') or {}).get(tgi) or {}
    return bool(held.get('controlling') and held.get('temporary') and south.get('temporary')
                and not south.get('controlling')
                and (status(t, SOUTH_SERVER).get('regrouped_groups') or {}).get(gid(t, 'south')) == tgi)


def call_on(t, service, group):
    value = status(t, service).get('sessions') or []
    calls = list(value.values()) if isinstance(value, dict) else value
    return next((c for c in calls if isinstance(c, dict) and c.get('group_id') == group), {})


def quiet_south(t, timeout=90):
    """Wait until a call of south left by an earlier case has ended and no group is regrouped."""
    until(lambda: not call_on(t, SOUTH_SERVER, gid(t, 'south'))
          and not (status(t, SOUTH_SERVER).get('regrouped_groups') or {}), timeout)


class Temporary:
    """A temporary group of north and south for the case (formed by client-a, torn down at the end)."""

    def __init__(self, t, name='temp-new'):
        self.t, self.name, self.tgi = t, name, gid(t, name)

    def __enter__(self):
        if formed(self.t, self.tgi):  # left by an earlier case
            self.__exit__()
        answer = xcap(self.t, f'temporary-create {self.name} {self.tgi} {gid(self.t, "north")},{gid(self.t, "south")}')
        if answer.get('status') != 200 or not until(lambda: formed(self.t, self.tgi), 30):
            raise RuntimeError(f'temporary group {self.tgi} not formed: {answer}')
        return self.tgi

    def __exit__(self, *exc):
        try:
            xcap(self.t, f'temporary-delete {self.name}')
            until(lambda: not (status(self.t, SOUTH_SERVER).get('regrouped_groups') or {}), 30)
        except Exception as error:  # the next case forms its own
            print(f'  temporary-delete {self.name}: {error}', flush=True)


def assoc(group):
    """<associated-group-id> of a client's INVITE to a temporary group (the constituent group it calls from)."""
    return f'<associated-group-id>{group}</associated-group-id>'


def affiliation(t, name, ua, groups):
    """An affiliation PUBLISH of the UA (TS 24.379 clause 9.2.1.2) for the groups, as the crafted UA's own."""
    pidf = ('<?xml version="1.0"?><presence xmlns="urn:ietf:params:xml:ns:pidf" '
            'xmlns:mc="urn:3gpp:ns:mcpttPresInfo:1.0" entity="{{mcptt_id}}"><tuple id="{{client_id}}"><status>'
            + ''.join(f'<mc:affiliation group="{g}"/>' for g in groups)
            + f'</status></tuple><mc:p-id>{name}-{int(time.time() * 1000)}</mc:p-id></presence>')
    return S.publish(name, 'presence', [[MCPTT_INFO, S.info(None, '{{mcptt_id}}')], ['application/pidf+xml', pidf]],
                     ua=ua)


def south_affiliation(t, south=('B', 'C'), groups=None):
    """The affiliation of the south probes to south as the real client makes it: a subscription to its own
    affiliation status, then the PUBLISH; mcptt-server, their participating function, passes it to mcptt-south."""
    steps = []
    for n in south:
        steps += [S.subscribe(f'{n.lower()}-own', 'presence', PSI, ua=n),
                  affiliation(t, f'{n.lower()}-aff', n, groups or [gid(t, 'south')])]
    return steps + [S.wait(1.5)]


USERS = {'A': 'probe-a', 'B': 'probe-b', 'C': 'probe-c', 'N': 'probe-n'}


def info_elements(m):
    """{local name: text} of the mcptt-info body of a message (first occurrence of each element)."""
    root = xml_root(part(m, MCPTT_INFO)) if m else None
    out = {}
    if root is not None:
        for e in root.iter():
            name = e.tag.rsplit('}', 1)[-1]
            if name not in ('mcpttinfo', 'mcptt-Params', 'mcpttURI', 'mcpttString', 'mcpttBoolean', 'anyExt'):
                out.setdefault(name, ''.join(e.itertext()).strip())
    return out


def xml_elements(text):
    root = xml_root(text) if text else None
    out = {}
    if root is not None:
        for e in root.iter():
            out.setdefault(e.tag.rsplit('}', 1)[-1], ''.join(e.itertext()).strip())
    return out


def part_headers(m, content_type):
    """The MIME part headers (lower-case names) of a body part of a multipart message."""
    body = (m or {}).get('body') or ''
    for chunk in re.split(r'\r?\n--[^\r\n]+', '\n' + body):
        head, _, _ = chunk.partition('\r\n\r\n') if '\r\n\r\n' in chunk else chunk.partition('\n\n')
        if content_type.lower() in head.lower():
            return {k.strip().lower(): v.strip() for k, v in
                    (line.split(':', 1) for line in head.strip().splitlines() if ':' in line)}
    return {}


def tokens(m, name):
    return [x.strip() for x in ','.join(headers(m, name) if m else []).split(',') if x.strip()]


def contact_tags(m):
    c = header(m, 'contact') if m else ''
    return c, '+g.3gpp.mcptt' in c, f'+g.3gpp.icsi-ref="{ICSI_TAG}"' in c


def code(m):
    try:
        return int(m['line'].split()[1]) if m and not m['request'] else None
    except (IndexError, ValueError):
        return None


def connection(m):
    found = re.search(r'(?m)^c=IN IP4 (\S+)', part(m, SDP) if m else '')
    return found[1] if found else None


def media_of(m, kind):
    found = [x for x in sdp_media(part(m, SDP)) if x['media'] == kind] if m else []
    return found[0] if found else None


def fmtp(m):
    return sdp_fmtp(part(m, SDP), 'MCPTT') if m else {}


def uri_of(m):
    return m['line'].split()[1] if m and m['request'] else None


class View:
    """The SIP at a server of a variant lab since the case began (its requests to and from the other servers)."""

    def __init__(self, t, server=SOUTH_SERVER):
        self.t, self.server = t, server
        self.sip = t.sip_capture(server)
        self.ip = t.probe.extra_media[server][1] if server in t.probe.extra_media else None

    def requests(self, method, sent_by=None):
        return [m for m in self.sip if m['request'] and m['line'].split()[0] == method
                and (sent_by is None or sent_by in ' '.join(headers(m, 'via')))]

    def responses(self, request):
        if request is None:
            return []
        return [m for m in self.sip if not m['request'] and header(m, 'call-id') == header(request, 'call-id')
                and header(m, 'cseq') == header(request, 'cseq')]

    def response(self, request, status=200):
        return next((m for m in self.responses(request) if code(m) == status), None)

    def link_invite(self, tgi):
        """The controlling function's INVITE to mcptt-south for south (the temporary group in the body), the last."""
        found = [m for m in self.requests('INVITE', NORTH_SERVER) if tgi in m['body']
                 and info_elements(m).get('mcptt-calling-group-id') == tgi]
        return found[-1] if found else None

    def invite_to(self, user_id, sent_by=SOUTH_SERVER):
        """The INVITE from `sent_by` naming the user in <mcptt-request-uri> (or the Request-URI), the last one."""
        found = [m for m in self.requests('INVITE', sent_by)
                 if user_id in m['line'] or info_elements(m).get('mcptt-request-uri') == user_id]
        return found[-1] if found else None


# ------------------------------------------------------------------------------
@case('MP.session.200', 'A call on a temporary group reaches south through its non-controlling function: the INVITE '
                        'and SDP offer of the non-controlling function, its 183 and 200 (OK) with the SDP answer, '
                        'its conference NOTIFY (TS 24.379 clauses 6.3.4.1.1, 6.3.4.1.2, 6.3.4.2, 6.3.4.3)')
def _(t):
    if not needs_lab(t, 'nc'):
        return
    quiet_south(t)
    warn_b = '399 probe-b "nc answer of probe-b"'
    # The real clients of south answer by hand meanwhile: the non-controlling function answers the controlling function
    # when the <on-network-required> member client-c answered or TNG1 (8 s, "proceed") expired, so that probe-b's
    # answer (with its Warning) is in by then (TS 24.379 clause 10.1.1.5.2.2).
    manual = [t.client(role, 'answer-mode manual') for role in ('client-c', 'client-d')]
    time.sleep(1)
    try:
        tgi, r, v = _call_200(t, warn_b)
    finally:
        for role in ('client-c', 'client-d'):
            t.client(role, 'answer-mode auto')
    south, north = gid(t, 'south'), gid(t, 'north')
    a_id, b_id = t.lab.mcptt_id('probe-a'), t.lab.mcptt_id('probe-b')
    _judge_200(t, tgi, r, v, warn_b, south, north, a_id, b_id, manual)


def _call_200(t, warn_b):
    with Temporary(t) as tgi:
        south_sub = [[MCPTT_INFO, S.info(None, gid(t, 'south'))]]
        r = t.run(uas={'A': dict(user='probe-a', affiliate=[gid(t, 'north'), tgi]), 'B': 'probe-b', 'C': 'probe-c'},
                  steps=[
            S.rules('B', dict(method='INVITE', status=200, warning=warn_b)),
            S.rules('C', dict(method='INVITE', status=200, provisional=[180], delay=1)),
        ] + south_affiliation(t) + [
            S.group_call('call', tgi, info_extra=assoc(gid(t, 'north')),
                         sdp={'fmtp': 'mc_floor_ssrc={{tc_ssrc}};mc_queueing;mc_implicit_request'}),
            S.expect('b-inv', 'INVITE', ua='B', timeout=12),
            S.expect('c-inv', 'INVITE', ua='C', timeout=12),
            S.wait(10),
            S.subscribe('b-sub', 'conference', '{{target:b-inv}}', ua='B', parts=south_sub,
                        accept=CONFERENCE, headers={'Accept-Contact': [ICSI_AC, PTT_AC]}),
            S.wait(3),
            S.bye('bye', 'call'),
            S.wait(1.5),
        ], timeout=300)
        v = View(t)
    return tgi, r, v


def _judge_200(t, tgi, r, v, warn_b, south, north, a_id, b_id, manual):
    link = v.link_invite(tgi)
    p183, link_ok = v.response(link, 183), v.response(link, 200)
    inv, inv_ok = v.invite_to(b_id), v.response(v.invite_to(b_id))
    got = info_elements(inv)
    setup = f'call {r.status("call")}; INVITE to south {bool(link)}; INVITE to probe-b {bool(inv)}'

    step = 'mcptt-south, the non-controlling function of south, invites probe-b (TS 24.379 clause 6.3.4.1.2)'
    t.check(step, 'the controlling function\'s INVITE for south is answered 200 (OK) and south\'s members are invited',
            R('6.3.5.2/p3/4)a)'), link_ok is not None and inv is not None,
            '200 (OK) from mcptt-south; an INVITE to probe-b', setup,
            'the non-controlling function exits the group document checks (clause 6.3.5.2 step 4a)) and goes on')
    t.check(step, 'the INVITE is a SIP INVITE request (TS 24.229) the participating function accepts',
            R('6.3.4.1.2/p2'), inv is not None and inv_ok is not None, 'INVITE answered 200 (OK)', setup)
    contact = header(inv, 'contact') if inv else ''
    session = re.search(r'<([^>]+)>', contact)
    link_session = re.search(r'<([^>]+)>', header(link, 'contact') if link else '')
    t.check(step, 'Contact: a new MCPTT session identity with g.3gpp.mcptt, g.3gpp.icsi-ref (MCPTT ICSI) and isfocus',
            R('6.3.4.1.2/p3/1)'), bool(session) and bool(link_session) and session[1] != link_session[1]
            and '+g.3gpp.mcptt' in contact and 'isfocus' in contact and ICSI_TAG in contact,
            'a URI other than the controlling function\'s session identity, with the three feature tags',
            f'{contact} (controlling function\'s {link_session[1] if link_session else None})')
    accepts = headers(inv, 'accept-contact') if inv else []
    t.check(step, 'Accept-Contact with g.3gpp.mcptt, require, explicit', R('6.3.4.1.2/p3/2)'),
            any('+g.3gpp.mcptt' in a and 'require' in a and 'explicit' in a and 'icsi-ref' not in a for a in accepts),
            PTT_AC, accepts)
    t.check(step, 'the MCPTT ICSI in the P-Asserted-Service header field (RFC 6050)', R('6.3.4.1.2/p3/3)'),
            header(inv, 'p-asserted-service') == ICSI, ICSI, header(inv, 'p-asserted-service') if inv else None)
    t.check(step, 'Accept-Contact with g.3gpp.icsi-ref = the MCPTT ICSI, require, explicit', R('6.3.4.1.2/p3/4)'),
            any(f'icsi-ref="{ICSI_TAG}"' in a and 'require' in a and 'explicit' in a for a in accepts), ICSI_AC,
            accepts)
    t.check(step, 'Request-URI: the public service identity of probe-b\'s terminating participating function '
            '(mcptt-server)', R('6.3.4.1.2/p3/5)'), uri_of(inv) is not None and uri_of(inv).split(';')[0] == PSI,
            PSI, uri_of(inv), 'both MCPTT servers of the lab have the PSI sip:mcptt@mcx.test')
    received = info_elements(link)
    kept = {k: x for k, x in received.items() if k not in ('mcptt-request-uri', 'mcptt-calling-group-id',
                                                           'associated-group-id')}
    t.check(step, 'the mcptt-info of the controlling function\'s INVITE is copied', R('6.3.4.1.2/p3/6)'),
            bool(kept) and all(got.get(k) == x for k, x in kept.items()),
            f'every element of the received body kept: {kept}', got)
    t.check(step, '<mcptt-calling-group-id> is the temporary group (TGI)', R('6.3.4.1.2/p3/6a)'),
            got.get('mcptt-calling-group-id') == tgi, tgi, got.get('mcptt-calling-group-id'))
    t.check(step, '<associated-group-id> is the constituent group south', R('6.3.4.1.2/p3/6b)'),
            got.get('associated-group-id') == south, south, got.get('associated-group-id'))
    t.check(step, '<mcptt-request-uri> is the MCPTT ID of probe-b', R('6.3.4.1.2/p3/7)'),
            got.get('mcptt-request-uri') == b_id, b_id, got.get('mcptt-request-uri'))
    pai = header(inv, 'p-asserted-identity') if inv else ''
    t.check(step, 'P-Asserted-Identity: the public service identity of the non-controlling function',
            R('6.3.4.1.2/p3/8)'), pai.strip('<>') == PSI, PSI, pai)
    se = header(inv, 'session-expires') if inv else ''
    t.check(step, 'Session-Expires without the refresher parameter', R('6.3.4.1.2/p3/10)'),
            bool(se) and 'refresher' not in se, 'Session-Expires: <delta> (no refresher)', se or 'none')
    t.check(step, 'Supported includes "timer"', R('6.3.4.1.2/p3/11)'), 'timer' in tokens(inv, 'supported'),
            'Supported: timer', tokens(inv, 'supported'))
    mode_in, mode_out = header(link, 'answer-mode') if link else '', header(inv, 'answer-mode') if inv else ''
    t.check(step, 'an Answer-Mode of the received INVITE is included unmodified', R('6.3.4.1.2/p3/13)'),
            (mode_in == mode_out) if mode_in else 'unchecked', f'Answer-Mode as received ({mode_in or "none"})',
            mode_out or 'none', '' if mode_in else 'the controlling function\'s INVITE to mcptt-south has no Answer-Mode '
            '(TS 24.379 clause 10.1.1.4.1.2 names none): nothing to pass on')
    b_got = r.received('b-inv')
    t.check('mcptt-server, the terminating participating function of probe-b, invites it',
            'an initial SIP INVITE request to probe-b (TS 24.229)', R('6.3.2.2.3/p1'),
            b_got is not None and r.status('call') == 200, 'INVITE at probe-b', bool(b_got))

    step = 'the SDP offer of mcptt-south to probe-b, from the controlling function\'s offer (TS 24.379 clause 6.3.4.1.1)'
    count = lambda m, kind: len([x for x in sdp_media(part(m, SDP)) if x['media'] == kind]) if m else 0  # noqa: E731
    t.check(step, 'only one SDP media-level section for MCPTT speech, as in the received offer', R('6.3.4.1.1/p1/1)'),
            count(inv, 'audio') == 1 and count(link, 'audio') == 1, '1 (received 1)',
            f'{count(inv, "audio")} (received {count(link, "audio")})')
    t.check(step, 'one media-level section for the media plane control channel, as in the received offer',
            R('6.3.4.1.1/p1/2)'), count(inv, 'application') == 1 and count(link, 'application') == 1, '1 (received 1)',
            f'{count(inv, "application")} (received {count(link, "application")})')
    for item, kind in (('p2/1)', 'audio'), ('p2/3)', 'application')):
        mine, theirs = media_of(inv, kind), media_of(link, kind)
        t.check(step, f'the {kind} address and port are mcptt-south\'s', R('6.3.4.1.1/' + item),
                connection(inv) == v.ip and mine is not None and connection(link) != v.ip,
                f'c= {v.ip} (received {connection(link)}:{theirs and theirs["port"]})',
                f'{connection(inv)}:{mine and mine["port"]}')
    theirs, mine = (media_of(link, 'audio') or {}).get('attributes', []), (media_of(inv, 'audio') or {}).get(
        'attributes', [])
    missing = [x for x in theirs if not x.startswith(('rtcp:', 'ssrc:')) and x not in mine]
    t.check(step, 'every media-level attribute of the received offer (speech)', R('6.3.4.1.1/p2/2)'),
            bool(theirs) and not missing, f'{theirs} (a=rtcp and a=ssrc of its own)', f'{mine}; missing {missing}')
    fin, fout = fmtp(link), fmtp(inv)
    t.check(step, 'mc_floor_ssrc replaced by the RTCP SSRC mcptt-south selected', R('6.3.4.1.1/p2/4)'),
            bool(fout.get('mc_floor_ssrc')) and fout.get('mc_floor_ssrc') != fin.get('mc_floor_ssrc'),
            f'a value other than the received {fin.get("mc_floor_ssrc")}', fout.get('mc_floor_ssrc'),
            '' if fin.get('mc_floor_ssrc') else 'the received offer has no mc_floor_ssrc')
    t.check(step, 'the other fmtp attributes of TS 24.380 clause 14 (mc_queueing as offered)', R('6.3.4.1.1/p2/5)'),
            'mc_queueing' in fout and ('mc_queueing' in fin), 'mc_queueing', f'sent {fout}, received {fin}')

    step = 'mcptt-south answers the controlling function (TS 24.379 clauses 6.3.4.2.1, 6.3.4.2.2)'
    c, has_ptt, has_icsi = contact_tags(p183)
    t.check(step, 'a SIP 183 (Session Progress) response is sent (the first 18x of a client: probe-c\'s 180)',
            R('6.3.4.2.2.1/p1/1)'), p183 is not None, '183 to the INVITE from mcptt-server',
            [code(m) for m in v.responses(link)])
    t.check(step, 'the 183 Contact with the g.3gpp.mcptt media feature tag', R('6.3.4.2.2.1/p1/2)a)'),
            p183 is not None and has_ptt, '+g.3gpp.mcptt', c)
    t.check(step, 'the 183 Contact with g.3gpp.icsi-ref the MCPTT ICSI', R('6.3.4.2.2.1/p1/2)b)'),
            p183 is not None and has_icsi, f'+g.3gpp.icsi-ref="{ICSI_TAG}"', c)
    t.check(step, 'the 183 P-Asserted-Identity: the PSI of the non-controlling function', R('6.3.4.2.2.1/p1/3)'),
            p183 is not None and header(p183, 'p-asserted-identity').strip('<>') == PSI, PSI,
            header(p183, 'p-asserted-identity') if p183 else None)
    t.check(step, 'the 183 Supported with the option tag "tdialog"', R('6.3.4.2.2.1/p1/4)'),
            p183 is not None and 'tdialog' in tokens(p183, 'supported'), 'tdialog', tokens(p183, 'supported'))
    ok = link_ok
    t.check(step, 'a SIP 200 (OK) response is sent', R('6.3.4.2.2.2/p1/1)'), ok is not None, '200', bool(ok))
    se = header(ok, 'session-expires') if ok else ''
    t.check(step, 'the 200 (OK) has Session-Expires (session supervised)', R('6.3.4.2.2.2/p1/2)'), bool(se),
            'Session-Expires: <delta>', se or 'none')
    t.check(step, 'its refresher parameter is "uac"', R('6.3.4.2.2.2/p1/2)#2'),
            bool(re.search(r'refresher\s*=\s*uac', se)), 'refresher=uac', se or 'none')
    t.check(step, 'Require with the option tag "timer"', R('6.3.4.2.2.2/p1/3)'), 'timer' in tokens(ok, 'require'),
            'Require: timer', tokens(ok, 'require'))
    t.check(step, 'P-Asserted-Identity: the PSI of the non-controlling function', R('6.3.4.2.2.2/p1/4)'),
            ok is not None and header(ok, 'p-asserted-identity').strip('<>') == PSI, PSI,
            header(ok, 'p-asserted-identity') if ok else None)
    c, has_ptt, has_icsi = contact_tags(ok)
    t.check(step, 'Contact with the g.3gpp.mcptt media feature tag', R('6.3.4.2.2.2/p1/5)a)'), has_ptt,
            '+g.3gpp.mcptt', c)
    t.check(step, 'Contact with g.3gpp.icsi-ref the MCPTT ICSI', R('6.3.4.2.2.2/p1/5)b)'), has_icsi,
            f'+g.3gpp.icsi-ref="{ICSI_TAG}"', c)
    got_w = warnings(ok) if ok else []
    b_ok = v.response(inv)
    t.check(step, 'the Warning header field of probe-b\'s answer (to the INVITE of clause 6.3.4.1.2) is included',
            R('6.3.4.2.2.2/p1/6)', '6.3.3.2.3.2/p1/7)'), ok is not None and any('nc answer of probe-b' in str(w)
                                                                             for w in got_w),
            warn_b, f'{got_w}; probe-b\'s 200 at mcptt-south: {warnings(b_ok) if b_ok else "none"} '
            f'({"before" if b_ok and ok and b_ok["time"] <= ok["time"] else "after"} the link 200); '
            f'answer-mode manual of client-c/-d: {manual}',
            'clause 6.3.3.2.3.2 step 7 (the 200 (OK) of the function that answers the INVITE towards the group)')
    t.check(step, 'Supported with the option tag "tdialog"', R('6.3.4.2.2.2/p1/7)'), 'tdialog' in tokens(ok, 'supported'),
            'tdialog', tokens(ok, 'supported'))
    oi = info_elements(ok)
    t.check(step, 'mcptt-info with <mcptt-called-party-id> south and <floor-state>', R('6.3.4.2.2.2/p1/8)'),
            oi.get('mcptt-called-party-id') == south and bool(oi.get('floor-state')), f'{south}; floor-idle',
            {k: oi.get(k) for k in ('mcptt-called-party-id', 'floor-state')})
    for item, kind in (('p1/1)a)', 'audio'), ('p1/2)a)', 'application')):
        mine, theirs = media_of(ok, kind), media_of(link, kind)
        t.check(step, f'SDP answer: the {kind} address and port are mcptt-south\'s', R('6.3.4.2.1/' + item),
                connection(ok) == v.ip and mine is not None and connection(link) != v.ip,
                f'c= {v.ip} (offer {connection(link)}:{theirs and theirs["port"]})',
                f'{connection(ok)}:{mine and mine["port"]}')
    fans = fmtp(ok)
    t.check(step, 'SDP answer: mc_floor_ssrc the RTCP SSRC mcptt-south selected', R('6.3.4.2.1/p1/2)b)'),
            bool(fans.get('mc_floor_ssrc')) and fans.get('mc_floor_ssrc') != fin.get('mc_floor_ssrc'),
            f'a value other than the offer\'s {fin.get("mc_floor_ssrc")}', fans)
    t.check(step, 'SDP answer: the other fmtp attributes of TS 24.380 clause 14 (mc_queueing)', R('6.3.4.2.1/p1/2)c)'),
            'mc_queueing' in fans, 'mc_queueing', fans)

    step = 'probe-a, a member of north, starts the temporary group session (mcptt-server)'
    t.check(step, 'authorised by the controlling function (<mcptt-request-uri> a temporary group): 200 (OK)',
            R('6.3.5.4/p3/1)'), r.status('call') == 200, 200, r.status('call'))

    step = 'probe-b subscribes to the conference event package of its session (TS 24.379 clause 6.3.4.3)'
    notes = [m for m in v.requests('NOTIFY', SOUTH_SERVER) if info_elements(m).get('mcptt-request-uri') == b_id
             and xml_all(part(m, CONFERENCE), 'user')]
    n = notes[-1] if notes else None
    ni = info_elements(n)
    conf = part(n, CONFERENCE) if n else ''
    users = [u.get('entity') for u in xml_all(conf, 'user')]
    t.check(step, 'mcptt-south sends a NOTIFY for it (TS 24.229, with the clarifications of clause 6.3.3.4)',
            R('6.3.4.3/p1', '6.3.3.4/p1'), n is not None, 'a NOTIFY',
            f'SUBSCRIBE {r.status("b-sub")}; {len(notes)} NOTIFY with users')
    t.check(step, 'P-Asserted-Identity: the PSI of the non-controlling function', R('6.3.4.3/p2/1)'),
            n is not None and header(n, 'p-asserted-identity').strip('<>') == PSI, PSI,
            header(n, 'p-asserted-identity') if n else None)
    t.check(step, 'Event: conference', R('6.3.4.3/p2/2)'), n is not None and header(n, 'event') == 'conference',
            'conference', header(n, 'event') if n else None)
    t.check(step, 'Expires: 3600 (the default)', R('6.3.4.3/p2/3)'), n is not None and header(n, 'expires') == '3600',
            '3600', header(n, 'expires') if n else None)
    t.check(step, 'the MCPTT ICSI in P-Preferred-Service', R('6.3.4.3/p2/4)'),
            n is not None and header(n, 'p-preferred-service') == ICSI, ICSI,
            header(n, 'p-preferred-service') if n else None)
    t.check(step, '<mcptt-calling-group-id> the constituent group south', R('6.3.4.3/p2/5)a)'),
            ni.get('mcptt-calling-group-id') == south, south, ni.get('mcptt-calling-group-id'))
    t.check(step, '<mcptt-request-uri> the targeted user probe-b', R('6.3.4.3/p2/5)b)'),
            ni.get('mcptt-request-uri') == b_id, b_id, ni.get('mcptt-request-uri'))
    t.check(step, 'an application/conference-info+xml body', R('6.3.4.3/p3'), bool(conf), 'conference-info',
            'present' if conf else 'none')
    t.check(step, 'the controlling function is not a <user>', R('6.3.4.3/p3/1)'),
            bool(users) and not any(u in (tgi, north, link_session[1] if link_session else '')
                                    or (u or '').startswith('sip:mcptt@') for u in users),
            'no user for mcptt-server or the temporary group', users)
    merged = next((u for u in ([x.get('entity') for x in xml_all(part(m, CONFERENCE), 'user')] for m in notes)
                   if a_id in u and b_id in u), users)
    sub_up = [m for m in v.requests('SUBSCRIBE', SOUTH_SERVER) if header(m, 'event') == 'conference']
    t.check(step, 'the NOTIFY includes the conference status the controlling function notified (probe-a of north) and '
            'its own participants', R('6.3.4.3/p3/2)'), a_id in merged and b_id in merged,
            f'{a_id} and {b_id} among the users',
            f'{merged}; mcptt-south SUBSCRIBEs to the controlling function: {len(sub_up)}')
    to_ctrl = [m for m in v.requests('NOTIFY', SOUTH_SERVER) if info_elements(m).get('mcptt-request-uri') == tgi]
    t.check(step, 'a NOTIFY to the controlling function names the temporary group in <mcptt-request-uri>',
            R('6.3.4.3/p2/5)c)'), True if to_ctrl else 'unchecked', tgi,
            [info_elements(m).get('mcptt-request-uri') for m in to_ctrl],
            '' if to_ctrl else 'the controlling function does not subscribe to the conference event package of '
            'mcptt-south\'s session (no NOTIFY towards it to judge)')
    from_ctrl = [m for m in v.requests('NOTIFY', NORTH_SERVER) if header(m, 'event').startswith('conference')
                 and (link is None or header(m, 'call-id') != header(link, 'call-id'))]
    t.check('mcptt-south subscribes to the conference state of the temporary group session (clause 10.1.3.5.3)',
            'the controlling function\'s NOTIFY to the non-controlling function: <mcptt-request-uri> the constituent '
            'group south', R('6.3.3.4/p2/5)c)'),
            bool(from_ctrl) and all(info_elements(m).get('mcptt-request-uri') == south for m in from_ctrl), south,
            [info_elements(m).get('mcptt-request-uri') for m in from_ctrl],
            f'{len(sub_up)} SUBSCRIBE(s) of mcptt-south; {len(from_ctrl)} NOTIFY(s) from mcptt-server')


# ------------------------------------------------------------------------------
@case('MP.session.201', 'A member of south calls the temporary group: the participating function\'s INVITE to the '
                        'non-controlling function of south, that function\'s INVITE to the controlling function and '
                        'its authorisation of the caller (TS 24.379 clauses 6.3.2.1.10, 6.3.4.1.4, 6.3.5.4)')
def _(t):
    if not needs_lab(t, 'nc'):
        return
    quiet_south(t)
    south, north = gid(t, 'south'), gid(t, 'north')
    alias = 'sip:patrol-car-12.alias@mcx.test'
    extra = (assoc(south) + '<anyExt>' + S.uri('functional-alias-URI', alias) + '</anyExt>')
    nowhere = f'sip:operations-nowhere@{t.lab.domain}'
    reject = '*;+g.3gpp.mcdata'
    with Temporary(t) as tgi:
        r = t.run(uas={'A': dict(user='probe-a', affiliate=[north, tgi]), 'B': 'probe-b', 'C': 'probe-c'},
                  steps=south_affiliation(t, ('B', 'C'), [south, tgi]) + [
            S.group_call('bcall', tgi, ua='B', info_extra=extra, headers={'Reject-Contact': reject}),
            S.wait(3),
            S.bye('b-bye', 'bcall', ua='B'),
            S.wait(2),
            S.group_call('bad', tgi, ua='B', info_extra=assoc(nowhere)),
            S.bye('bad-bye', 'bad', ua='B'),
            S.wait(1),
            # probe-a, not a member of south, names south as the group it calls from
            S.group_call('acall', tgi, info_extra=assoc(south)),
            S.bye('a-bye', 'acall'),
            S.wait(1),
        ], timeout=300)
        v = View(t)
    b_id, a_id = t.lab.mcptt_id('probe-b'), t.lab.mcptt_id('probe-a')
    sent = r.sent('bcall')
    by = lambda who, sender: next((m for m in v.requests('INVITE', sender)  # noqa: E731
                                   if info_elements(m).get('mcptt-calling-user-id') == who
                                   and info_elements(m).get('mcptt-request-uri') == tgi), None)
    into, out = by(b_id, NORTH_SERVER), by(b_id, SOUTH_SERVER)

    step = 'mcptt-server (participating function of probe-b) sends the INVITE to mcptt-south (TS 24.379 6.3.2.1.10)'
    t.check(step, 'a SIP INVITE request (TS 24.229) reaches the non-controlling function of south',
            R('6.3.2.1.10/p2'), into is not None and r.status('bcall') == 200, 'INVITE at mcptt-south; 200 to probe-b',
            f'{bool(into)}; {r.status("bcall")}')
    t.check(step, 'the non-controlling function is the one of <associated-group-id> south (the group\'s server)',
            R('6.3.2.1.10/p3/1)'), into is not None, 'INVITE at mcptt-south (controller of south)',
            'at mcptt-south' if into else 'not seen')
    t.check(step, 'Request-URI: the public service identity of that function', R('6.3.2.1.10/p3/2)'),
            uri_of(into) is not None and uri_of(into).split(';')[0] == PSI, PSI, uri_of(into),
            'both MCPTT servers of the lab have the PSI sip:mcptt@mcx.test; the route goes to mcptt-south')
    acs, rcs = (headers(into, 'accept-contact') if into else []), (headers(into, 'reject-contact') if into else [])
    t.check(step, 'the Accept-Contact and Reject-Contact header fields of probe-b\'s INVITE are included',
            R('6.3.2.1.10/p3/3)'), any('+g.3gpp.mcptt' in a and 'icsi-ref' not in a for a in acs)
            and any('icsi-ref' in a for a in acs) and any('g.3gpp.mcdata' in x for x in rcs),
            f'{ICSI_AC}, {PTT_AC}; Reject-Contact {reject}', f'{acs}; {rcs}')
    se = header(into, 'session-expires') if into else ''
    t.check(step, 'Session-Expires: if a refresher is included, "uac"', R('6.3.2.1.10/p3/4)'),
            bool(se) and ('refresher' not in se or re.search(r'refresher\s*=\s*uac', se) is not None),
            '<delta>[;refresher=uac]', se or 'none')
    t.check(step, 'Supported with "timer"', R('6.3.2.1.10/p3/5)'), 'timer' in tokens(into, 'supported'), 'timer',
            tokens(into, 'supported'))
    t.check(step, 'P-Asserted-Identity: the PSI of the participating function', R('6.3.2.1.10/p3/6)'),
            into is not None and header(into, 'p-asserted-identity').strip('<>') == PSI, PSI,
            header(into, 'p-asserted-identity') if into else None)
    c, has_ptt, has_icsi = contact_tags(into)
    t.check(step, 'Contact with g.3gpp.mcptt', R('6.3.2.1.10/p3/7)'), has_ptt, '+g.3gpp.mcptt', c)
    t.check(step, 'Contact with g.3gpp.icsi-ref the MCPTT ICSI', R('6.3.2.1.10/p3/8)'), has_icsi,
            f'+g.3gpp.icsi-ref="{ICSI_TAG}"', c)
    t.check(step, 'P-Asserted-Service: the MCPTT ICSI', R('6.3.2.1.10/p3/9)'),
            into is not None and header(into, 'p-asserted-service') == ICSI, ICSI,
            header(into, 'p-asserted-service') if into else None)
    sent_info, got = info_elements(sent), info_elements(into)
    kept = {k: x for k, x in sent_info.items() if k not in ('mcptt-calling-user-id',)}
    missing = {k: (x, got.get(k)) for k, x in kept.items() if got.get(k) != x}
    t.check(step, 'the mcptt-info of probe-b\'s INVITE is copied', R('6.3.2.1.10/p3/10)'),
            bool(sent_info) and into is not None and not missing, f'every element of {sorted(kept)}',
            f'differing {missing}')
    t.check(step, 'a resource list of a REFER: no REFER was sent (an INVITE)', R('6.3.2.1.10/p3/11)'), 'unchecked',
            'a resource list copied from a REFER', 'INVITE', 'the step applies to a call set up by SIP REFER (a '
            'pre-established session): not this lab')
    t.check(step, '<mcptt-calling-user-id> probe-b\'s MCPTT ID', R('6.3.2.1.10/p3/12)'),
            got.get('mcptt-calling-user-id') == b_id, b_id, got.get('mcptt-calling-user-id'))
    calls = [m for m in v.requests('INVITE', SOUTH_SERVER) if info_elements(m).get('mcptt-calling-user-id') == b_id]
    t.check('mcptt-south authorises probe-b, a member of south (TS 24.379 clause 6.3.5.4)',
            'the call goes on through mcptt-south to the controlling function', R('6.3.5.4/p2'),
            into is not None and out is not None and r.status('bcall') == 200, '200 (OK), the INVITE onwards',
            f'{r.status("bcall")}; INVITE onwards {bool(out)}')

    step = 'mcptt-south (non-controlling function of south) sends the INVITE to the controlling function (6.3.4.1.4)'
    t.check(step, 'a SIP INVITE request (TS 24.229) to the controlling function of the temporary group',
            R('6.3.4.1.4/p2'), out is not None, 'INVITE from mcptt-south', bool(out))
    c, has_ptt, has_icsi = contact_tags(out)
    t.check(step, 'Contact with g.3gpp.mcptt, g.3gpp.icsi-ref the MCPTT ICSI and isfocus', R('6.3.4.1.4/p3/1)'),
            has_ptt and has_icsi and 'isfocus' in c, 'the three media feature tags', c)
    t.check(step, 'the MCPTT ICSI in the P-Asserted-Service header field', R('6.3.4.1.4/p3/2)'),
            out is not None and header(out, 'p-asserted-service') == ICSI, ICSI,
            header(out, 'p-asserted-service') if out else None)
    t.check(step, 'Request-URI: the PSI of the controlling function of the temporary group', R('6.3.4.1.4/p3/3)'),
            uri_of(out) is not None and uri_of(out).split(';')[0] == PSI, PSI, uri_of(out))
    oi = info_elements(out)
    t.check(step, '<session-type> prearranged', R('6.3.4.1.4/p3/4)a)'), oi.get('session-type') == 'prearranged',
            'prearranged', oi.get('session-type'))
    t.check(step, '<mcptt-request-uri> the TGI', R('6.3.4.1.4/p3/4)b)'), oi.get('mcptt-request-uri') == tgi, tgi,
            oi.get('mcptt-request-uri'))
    t.check(step, '<mcptt-calling-group-id> the constituent group of <associated-group-id> (south)',
            R('6.3.4.1.4/p3/4)c)'), oi.get('mcptt-calling-group-id') == south, south, oi.get('mcptt-calling-group-id'))
    t.check(step, '<mcptt-calling-user-id> probe-b', R('6.3.4.1.4/p3/4)d)'), oi.get('mcptt-calling-user-id') == b_id,
            b_id, oi.get('mcptt-calling-user-id'))
    t.check(step, '<functional-alias-URI> the functional alias of the received INVITE', R('6.3.4.1.4/p3/4)e)'),
            got.get('functional-alias-URI') == alias and oi.get('functional-alias-URI') == alias,
            f'{alias} (received from the participating function: {got.get("functional-alias-URI")})',
            oi.get('functional-alias-URI'),
            'probe-b has not activated the alias' if oi.get('functional-alias-URI') != alias else '')
    t.check(step, '<required> true: the group document of south has an <on-network-required> member (client-c)',
            R('6.3.4.1.4/p3/4)f)'), oi.get('required') == 'true', 'true', oi.get('required'))
    t.check(step, 'P-Asserted-Identity: the PSI of the non-controlling function', R('6.3.4.1.4/p3/5)'),
            out is not None and header(out, 'p-asserted-identity').strip('<>') == PSI, PSI,
            header(out, 'p-asserted-identity') if out else None)
    se = header(out, 'session-expires') if out else ''
    t.check(step, 'Session-Expires without the refresher parameter', R('6.3.4.1.4/p3/6)'),
            bool(se) and 'refresher' not in se, '<delta>', se or 'none')
    t.check(step, 'Supported: timer', R('6.3.4.1.4/p3/7)'), 'timer' in tokens(out, 'supported'), 'timer',
            tokens(out, 'supported'))

    bad = r.final('bad')
    into_bad = [m for m in v.requests('INVITE') if info_elements(m).get('associated-group-id') == nowhere]
    t.check('probe-b calls the temporary group with an <associated-group-id> no MCPTT function is known for',
            'the participating function, unable to identify the non-controlling function, answers 404 with warning '
            '142', R('6.3.2.1.10/p3/1)#2'), r.status('bad') == 404 and any(
                c_ == 142 for c_, _ in (mc_warnings(bad) if bad else [])), '404, warning 142',
            f'{r.status("bad")} {warnings(bad) if bad else ""}; INVITE at mcptt-south {len(into_bad)}')
    seen_a = [m for m in v.requests('INVITE') if info_elements(m).get('mcptt-calling-user-id') == a_id
              and info_elements(m).get('mcptt-request-uri') == tgi and info_elements(m).get('associated-group-id')
              == south]
    t.check('probe-a, not a member of south, calls the temporary group with <associated-group-id> south',
            'the non-controlling function of south does not authorise it', R('6.3.5.4/p2#2'),
            bool(seen_a) and r.status('acall') == 403, '403 from mcptt-south',
            f'{r.status("acall")} {mc_warnings(r.final("acall")) if r.final("acall") else ""}; '
            f'{len(seen_a)} INVITE at mcptt-south')


# ------------------------------------------------------------------------------
class Regroup(threading.Thread):
    """client-a forms the temporary group while a call of south is in progress (once probe-b holds the floor) and
    tears it down `hold` seconds after mcptt-south joined that call to the temporary group session."""

    def __init__(self, t, name, hold, owner):
        super().__init__(daemon=True)
        self.t, self.name, self.tgi, self.hold, self.owner = t, name, gid(t, name), hold, owner
        self.formed = self.merged = self.split = None
        self.error = ''

    def run(self):
        t, south = self.t, gid(self.t, 'south')
        try:
            if not until(lambda: call_on(t, SOUTH_SERVER, south).get('floor_owner') == self.owner, 40):
                self.error = f'probe-b never held the floor in the call of south: {call_on(t, SOUTH_SERVER, south)}'
                return
            answer = xcap(t, f'temporary-create {self.name} {self.tgi} {gid(t, "north")},{south}')
            if answer.get('status') != 200 or not until(lambda: formed(t, self.tgi), 30):
                self.error = f'not formed: {answer}'
                return
            self.formed = time.time()
            if not until(lambda: (call_on(t, SOUTH_SERVER, south).get('non_controlling') or {}).get('merged') is True,
                         60):
                self.error = 'the call of south was not joined'
                return
            self.merged = time.time()
            time.sleep(self.hold)
            xcap(t, f'temporary-delete {self.name}')
            self.split = time.time()
            until(lambda: not (status(t, SOUTH_SERVER).get('regrouped_groups') or {}), 30)
        except Exception as error:  # reported by the case
            self.error = f'{type(error).__name__}: {error}'


@case('MP.session.202', 'A call of south joined to a temporary group session while probe-b holds the floor: the SIP '
                        'INFO with the current speaker to the controlling function (TS 24.379 clause 6.3.4.1.3)')
def _(t):
    if not needs_lab(t, 'nc'):
        return
    name = 'temp-merge'
    tgi, south, north = gid(t, name), gid(t, 'south'), gid(t, 'north')
    quiet_south(t)
    if formed(t, tgi):
        xcap(t, f'temporary-delete {name}')
    b_id = t.lab.mcptt_id('probe-b')
    rg = Regroup(t, name, 6, b_id)
    rg.start()
    b_rtp = lambda n: S.rtp('bcall', ua='B', kind='audio', count=50, interval=0.02, ssrc='granted', name=n)  # noqa
    steps = south_affiliation(t, ('B', 'C')) + [
        S.group_call('bcall', south, ua='B'),
        S.expect('c-inv', 'INVITE', ua='C', timeout=10),
        S.wait(1),
        S.floor('b-req', 'bcall', 'Floor Request', [('Floor Priority', 5)], ua='B'),
        S.floor_wait('b-granted', 'bcall', 'Floor Granted', ua='B', timeout=4),
    ] + [b_rtp(f'b-pre-{k}') for k in range(4)] + [
        affiliation(t, 'a-aff', 'A', [north, tgi]), S.wait(1),
        S.group_call('call', tgi, info_extra=assoc(north)),
    ] + [b_rtp(f'b-merge-{k}') for k in range(3)] + [
        S.floor('b-rel', 'bcall', 'Floor Release', ua='B'),
        S.wait(2),
        S.bye('a-bye', 'call'),
        S.bye('b-bye', 'bcall', ua='B'),
    ]
    try:
        r = t.run(uas={'A': dict(user='probe-a', affiliate=[north]), 'B': 'probe-b', 'C': 'probe-c'}, steps=steps,
                  timeout=400)
    finally:
        rg.join(60)
        if formed(t, tgi):
            xcap(t, f'temporary-delete {name}')
    v = View(t)
    link = v.link_invite(tgi)
    link_ok = v.response(link)
    t.check('setup', 'the call of south (probe-b holding the floor) is joined to the temporary group session',
            'TS 24.379 10.1.1.5.2.3', link_ok is not None and not rg.error and r.tc_of('b-granted') is not None,
            'Floor Granted to probe-b, then 200 (OK) on the link',
            f'granted {r.tc_of("b-granted") is not None}; link {bool(link)} {bool(link_ok)}; {rg.error}')
    info = next((m for m in v.requests('INFO', SOUTH_SERVER) if link
                 and header(m, 'call-id') == header(link, 'call-id')), None)
    step = 'mcptt-south reports the current speaker in a SIP INFO request (TS 24.379 clause 6.3.4.1.3)'
    t.check(step, 'a SIP INFO request (TS 24.229, RFC 6086) in the dialog of the controlling function\'s INVITE',
            R('6.3.4.1.3/p2'), info is not None, 'INFO', info['line'][:60] if info else 'none')
    t.check(step, 'Info-Package: g.3gpp.mcptt-floor-request', R('6.3.4.1.3/p3/1)'),
            info is not None and header(info, 'info-package') == FLOOR_PACKAGE, FLOOR_PACKAGE,
            header(info, 'info-package') if info else None)
    ii = info_elements(info)
    t.check(step, 'mcptt-info with <mcptt-request-uri> the TGI and <mcptt-calling-group-id> south',
            R('6.3.4.1.3/p3/2)'), ii.get('mcptt-request-uri') == tgi and ii.get('mcptt-calling-group-id') == south,
            f'{tgi}, {south}', {k: ii.get(k) for k in ('mcptt-request-uri', 'mcptt-calling-group-id')})
    body = part(info, FLOOR_MIME) if info else ''
    ph = part_headers(info, FLOOR_MIME)
    t.check(step, f'a {FLOOR_MIME} body with Content-Disposition "Info-Package"', R('6.3.4.1.3/p3/3)'),
            bool(body) and 'info-package' in ph.get('content-disposition', '').lower(),
            'Content-Disposition: Info-Package', ph or ('no such part' if info else 'no INFO'))
    x = xml_elements(body)
    t.check(step, '<floor-type> "general" or "dual"', R('6.3.4.1.3/p3/3)a)'), x.get('floor-type') in ('general', 'dual'),
            'general', x.get('floor-type'))
    rtp_ssrc = next((e.get('ssrc') for e in r.log if e.get('kind') == 'media' and e.get('dir') == 'out'
                     and str(e.get('step', '')).startswith('b-pre')), None) if hasattr(r, 'log') else None
    t.check(step, '<ssrc> the SSRC of probe-b, which has the permission', R('6.3.4.1.3/p3/3)b)'),
            bool(x.get('ssrc')) and str(x.get('ssrc')).isdigit() and rtp_ssrc is not None and int(x['ssrc']) == rtp_ssrc,
            f'probe-b\'s speech SSRC {rtp_ssrc}', x.get('ssrc'))
    granted = {f[0]: f[1] for f in ((r.tc_of('b-granted') or {}).get('fields') or [])}
    t.check(step, '<floor-priority> the actual floor priority', R('6.3.4.1.3/p3/3)c)'),
            x.get('floor-priority') not in (None, '') and str(x.get('floor-priority')) == str(
                granted.get('Floor Priority')), f'the priority of the Floor Granted ({granted.get("Floor Priority")})',
            x.get('floor-priority'))
    t.check(step, '<user-id> probe-b', R('6.3.4.1.3/p3/3)d)'), x.get('user-id') == b_id, b_id, x.get('user-id'))
    t.check(step, '<queueing-capability> in <track-info>', R('6.3.4.1.3/p3/3)e)'),
            'track-info' in x and x.get('queueing-capability') in ('0', '1', 'true', 'false'), '0 or 1',
            x.get('queueing-capability'))
    t.check(step, '<participant-type> in <track-info>', R('6.3.4.1.3/p3/3)f)'), 'participant-type' in x, 'present',
            x.get('participant-type'))
    refs = [''.join(e.itertext()).strip() for e in xml_all(body, 'floor-participant-reference')]
    t.check(step, 'one or more <floor-participant-reference> in <track-info>', R('6.3.4.1.3/p3/3)g)'),
            len(refs) >= 1 and all(x_.isdigit() for x_ in refs), 'the temporary identifier of probe-b', refs)
    t.check(step, '<floor-indicator> (if available)', R('6.3.4.1.3/p3/3)h)'),
            True if 'floor-indicator' in x else 'unchecked', 'present (normal call)', x.get('floor-indicator'),
            '' if 'floor-indicator' in x else '"if available": absent')
    loc = part(info, 'application/vnd.3gpp.mcptt-location-info+xml') if info else ''
    t.check(step, 'a location-info <Report> when the function has new location information of the client',
            R('6.3.4.1.3/p3/4)*1'), True if loc else 'unchecked', 'location-info', 'present' if loc else 'none',
            '' if loc else 'mcptt-south holds no location of probe-b (its location reports go to its participating '
            'function, mcptt-server): condition 4)a) not met')


# ------------------------------------------------------------------------------
# The split lab
def part_psi(t, service):
    return json.loads((t.lab.directory / 'generated' / f'{service}.json').read_text())['mcptt']['service_uri']


@case('MP.session.250', 'Split lab: the terminating participating function in manual commencement forwards the client\'s '
                        '183 to the controlling function; copies the XML bodies in the clear (TS 24.379 clauses '
                        '6.3.2.2.6.2, 6.6.2.5)')
def _(t):
    if not needs_lab(t, 'split'):
        return
    g = field_group(t)
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[g]),
                   'B': dict(user='probe-b', affiliate=[g], answer_mode='manual'),
                   'C': dict(user='probe-c', affiliate=[g])}, steps=[
        S.rules('B', dict(method='INVITE', status=200, provisional=[183], delay=2)),
        S.group_call('call', g),
        S.expect('b-inv', 'INVITE', ua='B', timeout=8),
        S.wait(3),
        S.bye('bye', 'call'),
        S.wait(1),
    ])
    v = View(t, 'mcptt-part-2')
    b_id, a_id = t.lab.mcptt_id('probe-b'), t.lab.mcptt_id('probe-a')
    b_inv = r.received('b-inv')
    # mcptt-part-2's INVITE to probe-b and the INVITE it got from the controlling function (same session).
    up = next((m for m in v.requests('INVITE', 'mcptt-server') if info_elements(m).get('mcptt-request-uri') == b_id),
              None)
    early = [m for m in v.responses(up) if code(m) == 183]
    m = early[0] if early else None
    step = 'probe-b (manual answer) answers its group call INVITE with a 183, then 200 (OK)'
    t.check(step, 'mcptt-part-2 generates a SIP 183 (Session Progress) towards the controlling function',
            R('6.3.2.2.6.2/p3/1)'), m is not None, '183 to the INVITE from mcptt-server',
            f'INVITE from mcptt-server {bool(up)}; responses {[code(x) for x in v.responses(up)]}; '
            f'Answer-Mode to probe-b {header(b_inv, "answer-mode") if b_inv else None}')
    t.check(step, 'the 183 P-Asserted-Identity: the PSI of the participating function', R('6.3.2.2.6.2/p3/2)'),
            m is not None and header(m, 'p-asserted-identity').strip('<>') == part_psi(t, 'mcptt-part-2'),
            part_psi(t, 'mcptt-part-2'), header(m, 'p-asserted-identity') if m else None)
    t.check(step, 'the 183 is forwarded to (and received by) the controlling function', R('6.3.2.2.6.2/p3/4)'),
            m is not None, 'a 183 seen on the leg to mcptt-server', bool(m))
    got, sent = info_elements(up), info_elements(r.sent('call'))
    t.check('the INVITE from the controlling function to mcptt-part-2 (no XML protection: confidentiality disabled)',
            'the copied mcptt-info content is the plain (decrypted) content in the same body',
            R('6.6.2.5/p2/2)c)'), up is not None and got.get('mcptt-calling-user-id') == a_id
            and '<EncryptedData' not in (up.get('body') or ''), f'<mcptt-calling-user-id> {a_id} in the clear',
            got.get('mcptt-calling-user-id'),
            'the lab has no XML protection: the clear content is copied as received (nothing to decrypt)')


@case('MP.session.251', 'Split lab: a private call to client-d (forwarding on no answer, 3 s) not answered: the '
                        'terminating participating function\'s call forwarding MESSAGE to the controlling function '
                        '(TS 24.379 clause 6.3.2.5)')
def _(t):
    if not needs_lab(t, 'split'):
        return
    d = t.lab.mcptt_id('client-d')
    manual = t.client('client-d', 'answer-mode manual')  # client-d rings and does not answer
    time.sleep(1)
    try:
        r = t.run(uas={'A': 'probe-a'}, steps=[
            S.private_call('call', d, automatic=False, timeout=15),
            S.wait(2),
        ], timeout=120)
    finally:
        t.client('client-d', 'answer-mode auto')
    v = View(t, 'mcptt-part-2')
    invites = [m for m in v.requests('INVITE', 'mcptt-server') if info_elements(m).get('mcptt-request-uri') == d
               or d in m['line']]
    msgs = [m for m in v.requests('MESSAGE', 'mcptt-part-2') if 'forward-private-call-request' in (m.get('body') or '')]
    msg = msgs[0] if msgs else None
    # where the forwarding MESSAGE came from instead (the controlling function, seen at mcptt-part-1, the caller's)
    elsewhere = [f'{" ".join(headers(m, "via"))[:60]} -> {uri_of(m)}' for m in View(t, 'mcptt-part-1').requests('MESSAGE')
                 if 'forward-private-call-request' in (m.get('body') or '')]
    t.check('setup', 'the call reaches mcptt-part-2 and is refused after TNP1 (480, warning 175)',
            'TS 24.379 6.3.2.5', r.status('call') == 480 and any(c_ == 175 for c_, _ in mc_warnings(r.final('call'))),
            '480 with warning 175', f'{r.status("call")} {mc_warnings(r.final("call")) if r.final("call") else ""}; '
            f'INVITE at mcptt-part-2 {len(invites)}; answer-mode manual at client-d: {manual or "ok"}')
    t.check('TNP1 expired at mcptt-part-2', 'a SIP MESSAGE (clause 6.3.2.6) to trigger the call forwarding, its '
            'mcptt-info naming the forwarding', R('6.3.2.5/p4/4)'),
            msg is not None and bool(part(msg, MCPTT_INFO)), 'MESSAGE with mcptt-info from mcptt-part-2',
            (msg and xml_elements(part(msg, MCPTT_INFO))) or f'none from mcptt-part-2; forwarding MESSAGE seen at '
            f'mcptt-part-1: {elsewhere}')
    t.check('TNP1 expired at mcptt-part-2', 'the MESSAGE is sent (and received by the controlling function)',
            R('6.3.2.5/p4/5)'), msg is not None and bool(v.responses(msg)), 'MESSAGE and its answer',
            f'{len(msgs)} MESSAGE; answers {[code(x) for x in v.responses(msg)] if msg else None}')
    t.check('TNP1 expired at mcptt-part-2', 'the 2xx to the MESSAGE completes the transaction (TS 24.229)',
            R('6.3.2.5/p5'), msg is not None and any(200 <= (code(x) or 0) < 300 for x in v.responses(msg)),
            '2xx', [code(x) for x in v.responses(msg)] if msg else None)
    t_inv = invites[0]['time'] if invites else None
    gap = (msg['time'] - t_inv) if msg is not None and t_inv is not None else None
    t.check('the call to client-d (<call-forwarding-no-answer-timeout> 3 s) at mcptt-part-2',
            'TNP1 started when the INVITE to client-d was handled: the forwarding MESSAGE about 3 s after it',
            R('11.1.1.3.2/p3/11)'), gap is not None and 2.5 <= gap <= 4.5, '3 s (2.5 to 4.5)',
            None if gap is None else round(gap, 2))


@case('MP.session.252', 'Split lab: the ad hoc group redirection notice of a participant leaving due to migration: '
                        'the controlling function\'s MESSAGE to a user of another server (TS 24.379 clause 6.3.3.1.26)')
def _(t):
    if not needs_lab(t, 'split'):
        return
    b, c = t.lab.mcptt_id('probe-b'), t.lab.mcptt_id('probe-c')
    # mcptt-part-2 passes probe-c's BYE on without its Reason (how the controlling function learns of a migration is
    # not specified, TS 24.379 clause 17.4.3.2 step 2): the operator names the migrating user at mcptt-server.
    migrating = part_command(t, 'mcptt-server', f'adhoc-migrating {c}')
    r = t.run(uas={'A': 'probe-a', 'B': 'probe-b', 'C': 'probe-c'}, steps=[
        S.adhoc_call('call', [b, c]),
        S.expect('b-inv', 'INVITE', ua='B', timeout=8),
        S.expect('c-inv', 'INVITE', ua='C', timeout=8),
        S.wait(1.5),
        S.bye('c-leave', 'c-inv', ua='C', headers={'Reason': 'SIP;cause=200;text="User migration"'}),
        S.expect('b-msg', 'MESSAGE', ua='B', timeout=5),
        S.wait(1),
        S.bye('bye', 'call'),
    ])
    v = View(t, 'mcptt-part-2')
    sent = [m for m in v.requests('MESSAGE', 'mcptt-server') if 'primary-mcptt-id' in (m.get('body') or '')
            or 'partner-mcptt-id' in (m.get('body') or '')]
    to_b = next((m for m in sent if info_elements(m).get('mcptt-request-uri') == b), None)
    t.check('setup', 'probe-c leaves the ad hoc group call with Reason "User migration"; probe-b gets the redirection '
            'MESSAGE', 'TS 24.379 17.4.3.2', r.status('call') == 200 and r.received('b-msg') is not None,
            'call 200, MESSAGE at probe-b', f'{r.status("call")}; MESSAGE {r.received("b-msg") is not None}; '
            f'at mcptt-part-2 {len(sent)}; operator adhoc-migrating: {migrating or "ok"}')
    t.check('the controlling function\'s MESSAGE to probe-b (served by mcptt-part-2)',
            'Request-URI: the PSI of the terminating participating function of probe-b', R('6.3.3.1.26/p3/4)'),
            to_b is not None and uri_of(to_b).split(';')[0] == part_psi(t, 'mcptt-part-2'),
            part_psi(t, 'mcptt-part-2'), uri_of(to_b) if to_b else [uri_of(m) for m in sent])
    # the other items of 6.3.3.1.26 p3, on the same MESSAGE as it passes mcptt-part-2
    step = 'the controlling function\'s redirection MESSAGE to probe-b'
    t.check(step, 'a SIP MESSAGE request (TS 24.229, RFC 3428)', R('6.3.3.1.26/p3/1)'),
            to_b is not None and to_b.get('method') == 'MESSAGE', 'MESSAGE', to_b.get('method') if to_b else None)
    accepts = headers(to_b, 'accept-contact') if to_b else []
    t.check(step, 'Accept-Contact with g.3gpp.mcptt, require, explicit', R('6.3.3.1.26/p3/2)'),
            any('+g.3gpp.mcptt' in a and 'require' in a and 'explicit' in a and 'icsi-ref' not in a for a in accepts),
            PTT_AC, accepts)
    t.check(step, 'Accept-Contact with g.3gpp.icsi-ref = the MCPTT ICSI, require, explicit', R('6.3.3.1.26/p3/3)'),
            any(f'icsi-ref="{ICSI_TAG}"' in a and 'require' in a and 'explicit' in a for a in accepts), ICSI_AC,
            accepts)
    got = info_elements(to_b)
    group = info_elements(r.received('b-inv')).get('mcptt-calling-group-id')
    t.check(step, '<mcptt-request-uri>: the MCPTT ID of probe-b', R('6.3.3.1.26/p3/5)a)'),
            got.get('mcptt-request-uri') == b, b, got.get('mcptt-request-uri'))
    t.check(step, '<mcptt-calling-group-id>: the ad hoc group identity (that of probe-b\'s INVITE)',
            R('6.3.3.1.26/p3/5)b)'), bool(group) and got.get('mcptt-calling-group-id') == group, group,
            got.get('mcptt-calling-group-id'))
    t.check(step, '<anyExt>: <forwarding-reason> "migrated", <partner-mcptt-id>, <primary-mcptt-id>',
            R('6.3.3.1.26/p3/5)c)'), got.get('forwarding-reason') == 'migrated' and bool(got.get('partner-mcptt-id'))
            and bool(got.get('primary-mcptt-id')), 'migrated, both MCPTT IDs',
            {k: got.get(k) for k in ('forwarding-reason', 'partner-mcptt-id', 'primary-mcptt-id')})
    pai = header(to_b, 'p-asserted-identity').strip('<>') if to_b else None
    t.check(step, 'P-Asserted-Identity: the PSI of the controlling function (mcptt-server)', R('6.3.3.1.26/p3/6)'),
            pai == part_psi(t, 'mcptt-server'), part_psi(t, 'mcptt-server'), pai)


# ------------------------------------------------------------------------------
@case('MP.session.203', 'TNG3 of a merged call (lab with --south-policy \'{"maximum_duration_ms": 12000}\'): the call '
                        'of south outlives its 12 s while joined to the temporary group session, and is released 12 s '
                        'after the split (TS 24.379 clause 6.3.3.5.1)', slow=True)
def _(t):
    if not needs_lab(t, 'nc'):
        return
    south_doc = next((g for g in json.loads((t.lab.directory / 'generated/site.json').read_text())['groups']
                      if g['id'] == gid(t, 'south')), {})
    if (south_doc.get('call_policy') or {}).get('maximum_duration_ms') != 12000:
        t.check('lab', 'south\'s <on-network-maximum-duration> 12 s (--south-policy)', '', 'na', 12000,
                (south_doc.get('call_policy') or {}).get('maximum_duration_ms'), 'not this lab')
        return
    name = 'temp-merge'  # the temporary group the lab's servers know mcptt-server controls
    tgi, south, north = gid(t, name), gid(t, 'south'), gid(t, 'north')
    quiet_south(t)
    if formed(t, tgi):
        xcap(t, f'temporary-delete {name}')
    rg = Regroup(t, name, 16, t.lab.mcptt_id('probe-b'))
    rg.start()
    steps = south_affiliation(t, ('B', 'C')) + [
        S.group_call('bcall', south, ua='B'),
        S.expect('c-inv', 'INVITE', ua='C', timeout=10),
        S.wait(1),
        S.floor('b-req', 'bcall', 'Floor Request', [('Floor Priority', 5)], ua='B'),
        S.floor_wait('b-granted', 'bcall', 'Floor Granted', ua='B', timeout=4),
        S.wait(1),
        S.floor('b-rel', 'bcall', 'Floor Release', ua='B'),
        affiliation(t, 'a-aff', 'A', [north, tgi]), S.wait(1),
        S.group_call('call', tgi, info_extra=assoc(north)),
        S.expect('b-bye', 'BYE', ua='B', timeout=75),
        S.wait(0.5),
    ]
    try:
        r = t.run(uas={'A': dict(user='probe-a', affiliate=[north]), 'B': 'probe-b', 'C': 'probe-c'}, steps=steps,
                  timeout=400)
    finally:
        rg.join(90)
        if formed(t, tgi):
            xcap(t, f'temporary-delete {name}')
    start = (r.final('bcall') or {}).get('time')
    bye = r.received('b-bye')
    end = bye['time'] if bye else None
    rel = lambda x: round(x - start, 1) if x and start else None  # noqa: E731
    times = f'from the call of south: merged {rel(rg.merged)} s, split {rel(rg.split)} s, BYE {rel(end)} s'
    t.check('setup', 'the call of south joined to the temporary group session, then split (temporary group deleted)',
            'TS 24.379 10.1.1.5.2.3', rg.merged is not None and rg.split is not None and not rg.error,
            'merged, split', f'{times}; {rg.error}')
    t.check('the call of south while it is part of the temporary group session', 'not released at its 12 s: TNG3 of '
            'the group call stopped on the merge', R('6.3.3.5.1/p5'),
            bool(rg.merged and rg.split and start and rg.merged - start < 12 and rg.split - start > 14
                 and (end is None or end >= rg.split)), 'no BYE before the split', times,
            'the half of the paragraph seen here: the controlling function hosting the temporary group call starts '
            'its own TNG3 (that group\'s duration, 1 h by default) and is not judged')
    t.check('the call of south after the split', 'released about 12 s after the split: TNG3 started again for the '
            'independent group call', R('6.3.3.5.1/p6'),
            bool(end and rg.split and 10 <= end - rg.split <= 15), '12 s after the split',
            round(end - rg.split, 1) if end and rg.split else times)


@case('MP.session.253', 'Split lab: a re-INVITE of a private call for a callee that logged off meanwhile: the '
                        'terminating participating function finds no binding and answers 404 (TS 24.379 clause '
                        '11.1.1.3.3)')
def _(t):
    if not needs_lab(t, 'split'):
        return
    from mcp_cases_calls import RP_EMERGENCY, logoff, reinvite
    b = t.lab.mcptt_id('probe-b')
    r = t.run(uas={'A': 'probe-a', 'B': 'probe-b'}, steps=[
        S.private_call('call', b),
        S.expect('b-inv', 'INVITE', ua='B', timeout=6),
        S.wait(1),
        logoff('b-off', ua='B'),
        S.expect('a-bye', 'BYE', ua='A', timeout=3),
        S.wait(1),
        reinvite('upgrade', 'call', emergency=True, rp=RP_EMERGENCY),
        S.expect('b-reinv', 'INVITE', ua='B', timeout=3, absent=True),
        S.wait(0.5),
        S.bye('bye', 'call'),
    ])
    t.check('setup', 'probe-a\'s private call to probe-b (served by mcptt-part-2) set up; probe-b logs off',
            'TS 24.379 11.1.1.3.2', r.status('call') == 200 and r.status('b-off') == 200, '200; log-off 200',
            f'{r.status("call")}; log-off {r.status("b-off")}')
    if r.received('a-bye') is not None:
        t.check('probe-a\'s emergency upgrade re-INVITE after probe-b logged off',
                'mcptt-part-2 finds no binding of probe-b\'s MCPTT ID: 404 (Not Found)', R('11.1.1.3.3/p2/3)'),
                'unchecked', '404', f'{r.status("upgrade")}',
                'the log-off releases the call (BYE to probe-a): no re-INVITE of the call finds the binding gone')
        return
    t.check('probe-a\'s emergency upgrade re-INVITE after probe-b logged off',
            'mcptt-part-2 finds no binding of probe-b\'s MCPTT ID: 404 (Not Found), nothing sent to probe-b',
            R('11.1.1.3.3/p2/3)'), r.status('upgrade') == 404 and r.received('b-reinv') is None, '404',
            f'{r.status("upgrade")}; re-INVITE at probe-b {r.received("b-reinv") is not None}')
