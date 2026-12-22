#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Active MCVideo server probe, family nc: the non-controlling MCVideo function of a constituent group of a temporary
group (TS 24.281 clauses 6.3.4.1, 6.3.4.3, 9.2.1.5; TS 24.581 clause 6.5) and the controlling function towards it,
judged from crafted UAs and the inter-server traffic. Needs the two-server lab:

    mcv_lab.py prepare <lab> --project mcvpn --mcvideo-temporary-merge

mcvideo-server controls north (alice, bob, probe-a) and the temporary groups; mcvideo-south controls south (client-c,
client-d, probe-b, probe-c, probe-n). A temporary group of north and south is formed by alice (XCAP temporary-create,
as mcvideo_temporary_group_merge_scenario.py does); probe-a calls it at mcvideo-server, which invites south through
mcvideo-south (TS 24.281 clause 9.2.1.4.1.2); mcvideo-south, the non-controlling function of south, invites probe-b and
probe-c (clause 6.3.4.1.2, through mcvideo-server's participating function) and relays their transmission control
(TS 24.581 clause 6.5) to the transmission control server at mcvideo-server. The capture covers the SIP core and the
UDP of both MCVideo servers (t.tc_capture('mcvideo-south')).

Specifications: TS 24.281 V19.6.0 (Rel-19), TS 24.581 V19.2.0 (Rel-19).
"""

import json
import re
import struct
import threading
import time

from mcv_probe import (SDP, S, VIDEO_INFO, case, header, headers, part, pcap_udp, ref, sdp_fmtp, sdp_media, tc_field,
                       warnings, xml_all, xml_root)

T = '24.581@19.2.0:'
V = '24.281@19.6.0:'
SOUTH_SERVER = 'mcvideo-south'


def R(*items):
    return ref(*(T + i for i in items))


def RV(*items):
    return ref(*(V + i for i in items))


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
    before = (status(t, 'client-a').get('xcap_last') or {}).get('seq', 0)
    error = t.client('client-a', text)
    if error:
        raise RuntimeError(f'client-a {text}: {error}')
    found = {}
    until(lambda: found.update((status(t, 'client-a').get('xcap_last') or {})) or found.get('seq', 0) > before, 30)
    return found


def formed(t, tgi):
    held = (status(t, 'mcvideo-server').get('regroups') or {}).get(tgi) or {}
    south = (status(t, SOUTH_SERVER).get('regroups') or {}).get(tgi) or {}
    return bool(held.get('controlling') and held.get('temporary') and south.get('temporary')
                and not south.get('controlling')
                and (status(t, SOUTH_SERVER).get('regrouped_groups') or {}).get(gid(t, 'south')) == tgi)


class Temporary:
    """A temporary group of north and south for the case (formed by alice, torn down at the end)."""

    def __init__(self, t, name):
        self.t, self.name, self.tgi = t, name, gid(t, name)

    def __enter__(self):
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


def assoc(t):
    """<associated-group-id> north: the constituent group probe-a calls the temporary group from (TS 24.281 clause
    9.2.1.2.1.1 step 14 d) i))."""
    return f'<associated-group-id>{gid(t, "north")}</associated-group-id>'


USERS = {'A': 'probe-a', 'B': 'probe-b', 'C': 'probe-c', 'N': 'probe-n'}
DLG = {'A': 'call', 'B': 'b-inv', 'C': 'c-inv', 'N': 'n-inv'}


def uas(t, tgi, south=('B', 'C')):
    """probe-a affiliated to north and the temporary group (mcvideo-server); the south probes sign in unaffiliated
    and affiliate to south in their first steps (south_affiliation)."""
    users = {'A': dict(user='probe-a', affiliate=[gid(t, 'north'), tgi])}
    for n in south:
        users[n] = dict(user=USERS[n])
    return users


def south_affiliation(t, south=('B', 'C')):
    """The affiliation of the south probes to south as the real client makes it: a subscription to its own
    affiliation status, then the PUBLISH (TS 24.281 clauses 8.2.1.2 and 8.2.1.3). mcvideo-server, their participating
    function, passes an affiliation to the controlling function of south (mcvideo-south, TS 24.281 clause
    8.2.2.2.6)."""
    steps = []
    for n in south:
        info = S.info(None, '{{mcvideo_id}}')
        pidf = ('<?xml version="1.0"?><presence xmlns="urn:ietf:params:xml:ns:pidf" '
                'xmlns:mc="urn:3gpp:ns:mcvideoPresInfo:1.0" entity="{{mcvideo_id}}"><tuple id="{{client_id}}">'
                f'<status><mc:affiliation group="{gid(t, "south")}"/></status></tuple>'
                f'<mc:p-id>nc-{n}-{int(time.time() * 1000)}</mc:p-id></presence>')
        steps += [S.subscribe(f'{n.lower()}-own', 'presence', 'sip:mcvideo@mcx.test', ua=n),
                  S.publish(f'{n.lower()}-aff', 'presence', [[VIDEO_INFO, info], ['application/pidf+xml', pidf]], ua=n)]
    return steps + [S.wait(1.5)]


ICSI_AC = '*;+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mcvideo";require;explicit'
VIDEO_AC = '*;+g.3gpp.mcvideo;require;explicit'
IMPLICIT = 'mc_transmission_ssrc={{tc_ssrc}};mc_queueing;mc_implicit_request'
# A crafted Track Info field (TS 24.581 clause 9.2.3.13) a client puts in its own request, as a client behind a
# further non-controlling function would have it: Queueing Capability 1, Participant Type "PROB", reference 42. The
# non-controlling function appends its own reference (clause 6.5.4.2), so the answers come back with two references
# and it must remove only the last (the "more than one <Participant Reference>" items).
CRAFTED = (bytes([1, 4]) + b'PROB' + struct.pack('>I', 42)).hex()


def track_refs(raw):
    """The <Participant Reference> values of a Track Info field value (bytes): [int]."""
    if raw is None or len(raw) < 2:
        return None
    start = 2 + (raw[1] + 3) // 4 * 4
    return [struct.unpack('>I', raw[k:k + 4])[0] for k in range(start, len(raw) - 3, 4)]


class View:
    """The traffic at mcvideo-south since the case began: its SIP (to and from mcvideo-server, which is also the
    participating function of the probes) and its UDP (transmission control and media)."""

    def __init__(self, t):
        self.t = t
        self.sip = t.sip_capture(SOUTH_SERVER)
        self.tc = t.tc_capture(SOUTH_SERVER)
        path, self.ip = t.probe.extra_media[SOUTH_SERVER]
        self.server_ip = t.probe.server_ip
        self.udp = [p for p in pcap_udp(path) if p[0] >= t.started - 0.5]

    # SIP
    def requests(self, method):
        return [m for m in self.sip if m['request'] and m['line'].split()[0] == method]

    def link_invite(self, tgi=None):
        """The controlling function's INVITE to mcvideo-south for south (Recv-Info, the constituent group in
        <mcvideo-request-uri>), the last one."""
        found = [m for m in self.requests('INVITE') if 'mcvideo-server' in header(m, 'via')
                 and (tgi is None or tgi in m['body'])]
        return found[-1] if found else None

    def invite_to(self, mcvideo_id):
        """mcvideo-south's INVITE to a member of south (through its participating function), the last one."""
        # Addressed to the participating function's PSI (TS 24.281 6.3.4.1.2 step 5), the member in
        # <mcvideo-request-uri> (step 7).
        found = [m for m in self.requests('INVITE') if 'mcvideo-south' in header(m, 'via')
                 and (mcvideo_id in m['line'] or info_elements(m).get('mcvideo-request-uri') == mcvideo_id)]
        return found[-1] if found else None

    def response(self, request, status=200):
        if request is None:
            return None
        found = [m for m in self.sip if not m['request'] and header(m, 'call-id') == header(request, 'call-id')
                 and header(m, 'cseq') == header(request, 'cseq') and m['line'].split()[1] == str(status)]
        return found[0] if found else None

    @staticmethod
    def port(m, media):
        found = [x for x in sdp_media(part(m, SDP)) if x['media'] == media] if m else []
        return found[0]['port'] if found else None

    def link_port(self, tgi=None):
        """The controlling function's transmission control port of the link (its SDP offer)."""
        return self.port(self.link_invite(tgi), 'application')

    def client_port(self, mcvideo_id, media='application'):
        """The port of a member's leg at its participating function (the SDP answer to mcvideo-south's INVITE)."""
        return self.port(self.response(self.invite_to(mcvideo_id)), media)

    # Transmission control at mcvideo-south: entries {time, direction, peer, msg}
    def sent_to(self, port, msg=None, after=0.0, before=float('inf')):
        return [e for e in self.tc if e['direction'] == 'from server' and e['peer'] == f'{self.server_ip}:{port}'
                and (msg is None or e['msg'].name == msg) and after <= e['time'] <= before]

    def received_from(self, port, msg=None, after=0.0, before=float('inf')):
        return [e for e in self.tc if e['direction'] == 'to server' and e['peer'] == f'{self.server_ip}:{port}'
                and (msg is None or e['msg'].name == msg) and after <= e['time'] <= before]

    def rtp(self, src_ip, dst_ip, dport=None, sport=None, after=0.0, before=float('inf')):
        """RTP packets (not RTCP) in the capture at mcvideo-south: [(time, ssrc)]."""
        out = []
        for stamp, src, sp, dst, dp, payload in self.udp:
            if src != src_ip or dst != dst_ip or (dport and dp != dport) or (sport and sp != sport):
                continue
            if not after <= stamp <= before or len(payload) < 12 or payload[0] >> 6 != 2 or 200 <= payload[1] <= 204:
                continue
            out.append((stamp, struct.unpack('>I', payload[8:12])[0]))
        return out


def fields_of(entry):
    """{field name: value} of a capture entry's message."""
    return {f.name: f.value for f in entry['msg'].fields} if entry else {}


def refs_of(entry):
    f = entry['msg'].field('Track Info') if entry else None
    return track_refs(f.raw) if f else None


def dump_tc(t, view):
    """The transmission control at mcvideo-south, one line per message, beside the verdict (tc-south.txt)."""
    names = {view.link_port(): 'link'}
    for n, u in USERS.items():
        port = view.client_port(t.lab.mcvideo_id(u))
        if port:
            names[port] = u
    lines = []
    for e in view.tc:
        port = int(e['peer'].rsplit(':', 1)[1])
        who = names.get(port, e['peer'])
        m = e['msg']
        lines.append(f"{e['time']:.3f} {'->' if e['direction'] == 'from server' else '<-'} {who:8} {m.name}"
                     f"{' [ack]' if m.ack_requested else ''} " + ' '.join(
                         f"{f.name}={track_refs(f.raw) if f.name == 'Track Info' else f.value}" for f in m.fields))
    directory = t.probe.out_dir / t.case.id
    directory.mkdir(parents=True, exist_ok=True)
    (directory / 'tc-south.txt').write_text('\n'.join(lines) + '\n')


def ua_tc(r, ua, msg, after=0.0):
    return [e for e in r.tc(ua=ua, msg=msg) if e['t'] >= after]



def tc(name, ua, msg, fields=(), **kw):
    return S.tc(name, DLG[ua], msg, fields, ua=ua, **kw)


def tcw(name, ua, msg, timeout=4, **kw):
    return S.tc_wait(name, DLG[ua], msg, ua=ua, timeout=timeout, **kw)


def rtp(name, ua, count=25, ssrc='granted', **kw):
    if ssrc is not None:
        kw['ssrc'] = ssrc
    return S.rtp(DLG[ua], ua=ua, count=count, name=name, **kw)


def call_steps(t, tgi, south=('B', 'C'), **kw):
    """probe-a calls the temporary group; mcvideo-south invites the south probes (auto answer)."""
    steps = south_affiliation(t, south) + [S.group_call('call', tgi, info_extra=assoc(t), **kw)]
    for n in south:
        steps.append(S.expect(DLG[n], 'INVITE', ua=n, timeout=10))
    return steps + [S.wait(1)]


def psi(t, service):
    return json.loads((t.lab.directory / 'generated' / f'{service}.json').read_text())['mcvideo']['service_uri']


def at(r, step):
    e = r.tc_of(step)
    return e['t'] if e else None


def sent_rtp(r, name):
    """(first, last) send time of an rtp step and its SSRC."""
    for e in r.log:
        if e.get('kind') == 'media' and e.get('dir') == 'out' and e.get('step') == name:
            count = e.get('count', 25)
            return e['t'] - count * 0.042, e['t'], e.get('ssrc')
    return None, None, None


def media_attrs(m, media):
    found = [x for x in sdp_media(part(m, SDP)) if x['media'] == media] if m else []
    return found[0]['attributes'] if found else None


def connection(m):
    found = re.search(r'(?m)^c=IN IP4 (\S+)', part(m, SDP) if m else '')
    return found[1] if found else None


def info_elements(m):
    """{local name: text} of the mcvideo-info body of a message (first occurrence of each element)."""
    root = xml_root(part(m, VIDEO_INFO)) if m else None
    out = {}
    if root is not None:
        for e in root.iter():
            name = e.tag.rsplit('}', 1)[-1]
            if name not in ('mcvideoinfo', 'mcvideo-Params', 'mcvideoURI', 'mcvideoString', 'mcvideoBoolean'):
                out.setdefault(name, ''.join(e.itertext()).strip())
    return out


# ------------------------------------------------------------------------------
@case('MV.nc.1', 'A call on a temporary group reaches south through its non-controlling function: the INVITE and SDP '
                 'offer of the non-controlling function, its answer, its conference NOTIFY, the initial Transmission '
                 'Idle of each client')
def _(t):
    with Temporary(t, 'temp-new') as tgi:
        sub_info = [[VIDEO_INFO, S.info(None, gid(t, 'south'))]]
        r = t.run(uas=uas(t, tgi), steps=call_steps(t, tgi, sdp={'fmtp': IMPLICIT}) + [
            S.subscribe('b-sub', 'conference', '{{target:b-inv}}', ua='B', parts=sub_info,
                        accept='application/conference-info+xml', headers={'Accept-Contact': [ICSI_AC, VIDEO_AC]}),
            # probe-c names the temporary group, the group of the session its INVITE named (as the real client).
            S.subscribe('c-sub', 'conference', '{{target:c-inv}}', ua='C', parts=[[VIDEO_INFO, S.info(None, tgi)]],
                        accept='application/conference-info+xml', headers={'Accept-Contact': [ICSI_AC, VIDEO_AC]}),
            S.wait(3),
        ])
        v = View(t)
        dump_tc(t, v)
    south, north, b_id, c_id = gid(t, 'south'), gid(t, 'north'), t.lab.mcvideo_id('probe-b'), t.lab.mcvideo_id('probe-c')
    south_psi, part_psi = psi(t, SOUTH_SERVER), psi(t, 'mcvideo-server')
    link, link_ok = v.link_invite(tgi), v.response(v.link_invite(tgi))
    inv, inv_ok = v.invite_to(b_id), v.response(v.invite_to(b_id))
    got = info_elements(inv)
    step = 'mcvideo-south invites probe-b (TS 24.281 clause 6.3.4.1.2)'
    t.check(step, 'the controlling function\'s INVITE for south is answered 200 (OK) and south\'s members are invited',
            RV('6.3.5.2/p3/4)a)'), link_ok is not None and inv is not None,
            '200 (OK) to the INVITE from mcvideo-server; an INVITE to probe-b',
            f'answer {bool(link_ok)}, INVITE to probe-b {bool(inv)}',
            'the non-controlling function goes on with the call after the group document (no regroup refusal of '
            'the constituent group, clause 6.3.5.2 step 4b)')
    t.check(step, 'the INVITE is a SIP INVITE request accepted by the participating function', RV('6.3.4.1.2/p2'),
            inv is not None and inv_ok is not None, 'INVITE answered 200 (OK)', f'{bool(inv)} {bool(inv_ok)}')
    contact = header(inv, 'contact') if inv else ''
    session = re.search(r'<([^>]+)>', contact)
    link_session = re.search(r'<([^>]+)>', header(link, 'contact') if link else '')
    t.check(step, 'Contact: a new session identity with g.3gpp.mcvideo, g.3gpp.icsi-ref (MCVideo ICSI) and isfocus',
            RV('6.3.4.1.2/p3/1)'), bool(session) and bool(link_session) and session[1] != link_session[1]
            and '+g.3gpp.mcvideo' in contact and 'isfocus' in contact
            and 'urn%3Aurn-7%3A3gpp-service.ims.icsi.mcvideo' in contact,
            'a URI other than the controlling function\'s session identity, with the three feature tags', contact)
    accepts = headers(inv, 'accept-contact') if inv else []
    t.check(step, 'Accept-Contact with g.3gpp.mcvideo, require, explicit', RV('6.3.4.1.2/p3/2)'),
            any('+g.3gpp.mcvideo' in a and 'require' in a and 'explicit' in a and 'icsi-ref' not in a for a in accepts),
            VIDEO_AC, accepts)
    t.check(step, 'the MCVideo ICSI in the P-Asserted-Service header field (RFC 6050)', RV('6.3.4.1.2/p3/3)'),
            header(inv, 'p-asserted-service') == 'urn:urn-7:3gpp-service.ims.icsi.mcvideo' if inv else False,
            'P-Asserted-Service: urn:urn-7:3gpp-service.ims.icsi.mcvideo',
            header(inv, 'p-asserted-service') if inv else None,
            'RFC 6050 names the header field P-Asserted-Service (the clause says P-Asserted-Service-Id)')
    t.check(step, 'Accept-Contact with g.3gpp.icsi-ref = the MCVideo ICSI, require, explicit', RV('6.3.4.1.2/p3/4)'),
            any('icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mcvideo"' in a and 'require' in a and 'explicit' in a
                for a in accepts), ICSI_AC, accepts)
    uri = inv['line'].split()[1] if inv else None
    t.check(step, 'Request-URI: the public service identity of probe-b\'s terminating participating function',
            RV('6.3.4.1.2/p3/5)'), uri == part_psi, part_psi, uri,
            'the MCVideo ID of the invited user is sent with a Route to the participating server '
            '(src/server/server.hpp user_request_uri: "MCVideo still addresses the user\'s MC service ID to the peer")')
    received = info_elements(link)
    kept = {k: v_ for k, v_ in received.items() if k not in ('mcvideo-request-uri', 'mcvideo-calling-group-id',
                                                             'associated-group-id')}
    t.check(step, 'the mcvideo-info of the controlling function\'s INVITE is copied', RV('6.3.4.1.2/p3/6)'),
            bool(kept) and all(got.get(k) == v_ for k, v_ in kept.items()),
            f'every element of the received body kept: {kept}', got)
    t.check(step, '<mcvideo-calling-group-id> is the temporary group (TGI)', RV('6.3.4.1.2/p3/6a)'),
            got.get('mcvideo-calling-group-id') == tgi, tgi, got.get('mcvideo-calling-group-id'))
    t.check(step, '<associated-group-id> is the constituent group south', RV('6.3.4.1.2/p3/6b)'),
            got.get('associated-group-id') == south, south, got.get('associated-group-id'))
    t.check(step, '<mcvideo-request-uri> is the MCVideo ID of probe-b', RV('6.3.4.1.2/p3/7)'),
            got.get('mcvideo-request-uri') == b_id, b_id, got.get('mcvideo-request-uri'))
    pai = header(inv, 'p-asserted-identity') if inv else ''
    t.check(step, 'P-Asserted-Identity: the public service identity of the non-controlling function',
            RV('6.3.4.1.2/p3/8)'), pai.strip('<>') == south_psi, south_psi, pai,
            'both MCVideo servers of the lab have the PSI sip:mcvideo@mcx.test (mcvideo-south.json service_uri)')
    se = header(inv, 'session-expires') if inv else ''
    t.check(step, 'Session-Expires without the refresher parameter', RV('6.3.4.1.2/p3/10)'),
            bool(se) and 'refresher' not in se, 'Session-Expires: <delta> (no refresher)', se or 'none')
    t.check(step, 'Supported includes "timer"', RV('6.3.4.1.2/p3/11)'),
            'timer' in [x.strip() for x in ','.join(headers(inv, 'supported') if inv else []).split(',')],
            'Supported: timer', headers(inv, 'supported') if inv else None)

    step = 'the SDP offer of mcvideo-south to probe-b, from the controlling function\'s offer (TS 24.281 clause 6.3.4.1.1)'
    out_media = sdp_media(part(inv, SDP)) if inv else []
    in_media = sdp_media(part(link, SDP)) if link else []
    count = lambda media, kind: len([x for x in media if x['media'] == kind])
    for item, kind in (('p1/1)', 'video'), ('p1/2)', 'audio'), ('p1/3)', 'application')):
        t.check(step, f'one {kind} media-level section, as in the received offer', RV('6.3.4.1.1/' + item),
                count(out_media, kind) == 1 and count(in_media, kind) == 1, '1 (received 1)',
                f'{count(out_media, kind)} (received {count(in_media, kind)})')
    south_ip = v.ip
    for item, kind in (('p2/1)', 'audio'), ('p2/3)', 'video'), ('p2/5)', 'application')):
        mine, theirs = v.port(inv, kind), v.port(link, kind)
        t.check(step, f'the {kind} address and port are mcvideo-south\'s', RV('6.3.4.1.1/' + item),
                connection(inv) == south_ip and mine is not None and connection(link) != south_ip,
                f'c= {south_ip} (received {connection(link)}:{theirs})', f'{connection(inv)}:{mine}')
    for item, kind in (('p2/2)', 'audio'), ('p2/4)', 'video')):
        theirs, mine = media_attrs(link, kind) or [], media_attrs(inv, kind) or []
        # a=rtcp carries the port of steps 1 and 3; every other attribute as received.
        missing = [a for a in theirs if not a.startswith('rtcp:') and a not in mine]
        t.check(step, f'every {kind} media-level attribute of the received offer', RV('6.3.4.1.1/' + item),
                bool(theirs) and not missing, f'{theirs} (a=rtcp with the new port)',
                f'{mine}; missing {missing}',
                'an a=ssrc of the received offer replaced by the server\'s own counts as missing' if any(
                    a.startswith('ssrc:') for a in missing) else '')
    fin, fout = sdp_fmtp(part(link, SDP)) if link else {}, sdp_fmtp(part(inv, SDP)) if inv else {}
    t.check(step, 'mc_transmission_ssrc replaced by the RTCP SSRC mcvideo-south selected', RV('6.3.4.1.1/p2/6)'),
            bool(fout.get('mc_transmission_ssrc')) and fout.get('mc_transmission_ssrc') != fin.get('mc_transmission_ssrc'),
            f'a value other than the received {fin.get("mc_transmission_ssrc")}', fout.get('mc_transmission_ssrc'))
    t.check(step, 'the other fmtp attributes of TS 24.581 (mc_queueing, mc_priority as negotiated)',
            RV('6.3.4.1.1/p2/7)'), 'mc_queueing' in fout and 'mc_priority' in fout, 'mc_queueing;mc_priority=<n>',
            fout)
    t.check(step, 'mc_queueing in mcvideo-south\'s SDP offer, as in the controlling function\'s offer',
            R('14.2.2/p3'), 'mc_queueing' in fin and 'mc_queueing' in fout, 'mc_queueing in both',
            f'received {fin}, sent {fout}')
    fans = sdp_fmtp(part(link_ok, SDP)) if link_ok else {}
    t.check('mcvideo-south answers the controlling function', 'mc_queueing in the SDP answer, as in the offer',
            R('14.3.2/p3'), 'mc_queueing' in fin and 'mc_queueing' in fans, 'mc_queueing', fans)

    step = 'probe-a starts the temporary group session with an implicit transmission request (mcvideo-server)'
    ok = r.final('call')
    fa = sdp_fmtp(part(ok, SDP)) if ok else {}
    t.check(step, 'probe-a, a member of north (not of the temporary group\'s own list), is authorised by the '
            'controlling function: 200 (OK)', RV('6.3.5.4/p3/1)'), r.status('call') == 200, 200, r.status('call'))
    t.check(step, 'the 200 (OK) of a temporary group session does not grant the implicit request (no mc_granted)',
            R('14.3.4/p1/2.'), r.status('call') == 200 and 'mc_granted' not in fa, 'no mc_granted', fa)

    step = 'probe-b subscribes to the conference event package of its session (TS 24.281 clause 6.3.4.3)'
    notes = [m for m in v.requests('NOTIFY') if 'mcvideo-south' in header(m, 'via')
             and info_elements(m).get('mcvideo-request-uri') == b_id
             and xml_all(part(m, 'application/conference-info+xml'), 'user')]
    n = notes[-1] if notes else None
    ni = info_elements(n)
    conf = part(n, 'application/conference-info+xml') if n else ''
    users = [u.get('entity') for u in xml_all(conf, 'user')]
    t.check(step, 'mcvideo-south sends a NOTIFY for it', RV('6.3.4.3/p1'), n is not None, 'a NOTIFY',
            f'{len(notes)} NOTIFY')
    t.check(step, 'P-Asserted-Identity: the PSI of the non-controlling function', RV('6.3.4.3/p2/1)'),
            header(n, 'p-asserted-identity').strip('<>') == south_psi if n else False, south_psi,
            header(n, 'p-asserted-identity') if n else None)
    t.check(step, 'Event: conference', RV('6.3.4.3/p2/2)'), header(n, 'event') == 'conference' if n else False,
            'conference', header(n, 'event') if n else None)
    t.check(step, 'Expires: 3600 (the default)', RV('6.3.4.3/p2/3)'), header(n, 'expires') == '3600' if n else False,
            '3600', header(n, 'expires') if n else None)
    t.check(step, 'the MCVideo ICSI in P-Preferred-Service', RV('6.3.4.3/p2/4)'),
            header(n, 'p-preferred-service') == 'urn:urn-7:3gpp-service.ims.icsi.mcvideo' if n else False,
            'urn:urn-7:3gpp-service.ims.icsi.mcvideo', header(n, 'p-preferred-service') if n else None)
    t.check(step, '<mcvideo-calling-group-id> the constituent group south', RV('6.3.4.3/p2/5)a)'),
            ni.get('mcvideo-calling-group-id') == south, south, ni.get('mcvideo-calling-group-id'))
    t.check(step, '<mcvideo-request-uri> the targeted user probe-b', RV('6.3.4.3/p2/5)b)'),
            ni.get('mcvideo-request-uri') == b_id, b_id, ni.get('mcvideo-request-uri'))
    t.check(step, 'an application/conference-info+xml body', RV('6.3.4.3/p3'), bool(conf), 'conference-info',
            'present' if conf else 'none')
    t.check(step, 'the controlling function is not a <user>', RV('6.3.4.3/p3/1)'),
            bool(users) and not any(u in (tgi, part_psi, north, link_session[1] if link_session else '')
                                    or (u or '').startswith('sip:mcvideo@') for u in users), 'no user for mcvideo-server or the temporary group', users)
    sub_up = [m for m in v.requests('SUBSCRIBE') if 'mcvideo-south' in header(m, 'via')
              and header(m, 'event') == 'conference']
    a_id = t.lab.mcvideo_id('probe-a')
    # Any NOTIFY while probe-a is in the call: the last ones, as the session is released, rightly lack probe-a.
    merged = next((u for u in ([x.get('entity') for x in xml_all(part(m, 'application/conference-info+xml'), 'user')]
                               for m in notes) if a_id in u and b_id in u), users)
    t.check(step, 'the NOTIFY includes what the controlling function notified (its participants, e.g. probe-a of '
            'north) besides south\'s own', RV('6.3.4.3/p3/2)'), a_id in merged and b_id in merged,
            f'{a_id} and {b_id} among the users', f'{merged}; mcvideo-south SUBSCRIBEs to the controlling '
            f'function: {len(sub_up)}',
            'TS 24.281 clause 9.2.3.5.3: on the first subscription of a client the non-controlling function '
            'subscribes to the controlling function\'s conference event package; none is sent')
    t.check(step, 'a client naming the temporary group (the group of its session, TS 24.281 clause 9.2.3.2 step 8, '
            'its INVITE\'s <mcvideo-calling-group-id> of clause 6.3.4.1.2 step 6a)) is subscribed too: 200 (OK), '
            'not 404', RV('9.2.3.5.1/p2/2)'), r.status('c-sub') == 200, 200,
            f'{r.status("c-sub")} {warnings(r.final("c-sub")) if r.final("c-sub") else ""}',
            'clause 9.2.3.5.1 step 1 a) names the constituent group; the client knows the session as the temporary '
            'group\'s. The session identity resolves (clause 9.2.3.3 step 2: 404 only when it does not); '
            'src/server/sip_dispatch.cpp conference_session takes either group')
    to_ctrl = [m for m in v.requests('NOTIFY') if 'mcvideo-south' in header(m, 'via')
               and info_elements(m).get('mcvideo-request-uri') == tgi]
    if to_ctrl:
        t.check(step, 'a NOTIFY to the controlling function names the temporary group in <mcvideo-request-uri>',
                RV('6.3.4.3/p2/5)c)'), True, tgi, tgi)

    step = 'the first Transmission Idle of the controlling function reaches each client (TS 24.581 clause 6.5.4.8)'
    lport = v.link_port(tgi)
    idles_in = v.received_from(lport, 'Transmission Idle')
    ports = {u: v.client_port(t.lab.mcvideo_id(u)) for u in ('probe-b', 'probe-c')}
    per = {u: v.sent_to(p, 'Transmission Idle') for u, p in ports.items()}
    t.check(step, 'a Transmission Idle without Track Info from the controlling function goes to every client of '
            'south in the call, one per client and per received Idle (an instance per client)',
            R('6.5.2.2/p1/2.e.', '6.5.5.1/p12'), bool(idles_in) and all(len(x) == len(idles_in) for x in per.values())
            and not any(refs_of(e) for e in idles_in),
            f'{len(idles_in)} each to probe-b and probe-c', {u: len(x) for u, x in per.items()})
    t.check(step, 'the Transmission Idle to the clients asks for no acknowledgement', R('6.5.4.8/p1/2.a.'),
            bool(per['probe-b']) and not any(e['msg'].ack_requested for x in per.values() for e in x),
            'first bit of the subtype 0', [e['msg'].ack_requested for x in per.values() for e in x])
    rec = fields_of(idles_in[0]) if idles_in else {}
    t.check(step, 'the received fields are included', R('6.5.4.8/p1/2.a.i.'),
            bool(per['probe-b']) and all(set(rec) <= set(fields_of(e)) for x in per.values() for e in x),
            f'fields {sorted(rec)}', [sorted(fields_of(e)) for e in per['probe-b']])
    seqs = {u: [fields_of(e).get('Message Sequence Number') for e in x] for u, x in per.items()}
    t.check(step, 'the Message Sequence Number is the client\'s local value increased by 1 each time',
            R('6.5.4.8/p1/2.a.ii.'), all(s and all(b_ == a_ + 1 for a_, b_ in zip(s, s[1:])) and s[0] >= 1
                                         for s in seqs.values()), 'n, n+1, ...', seqs)
    b_idle = ua_tc(r, 'B', 'Transmission Idle')
    t.check(step, 'probe-b (no permission) is sent the Transmission Idle', R('6.5.5.3.2/p1/1.'),
            bool(b_idle) and bool(per['probe-b']), 'Transmission Idle at probe-b', f'{len(b_idle)} at probe-b')


def ports_of(t, v, tgi):
    """The ports at mcvideo-server that mcvideo-south talks to: the link (control, video) and each probe's leg."""
    out = dict(link=v.link_port(tgi), link_video=v.port(v.link_invite(tgi), 'video'))
    for n, u in USERS.items():
        uid = t.lab.mcvideo_id(u)
        out[n] = v.client_port(uid)
        out[n + '_video'] = v.client_port(uid, 'video')
    return out


def others(v, tgi, exclude):
    """The client ports (control) of every leg mcvideo-south invited for the call, but those excluded."""
    ports = []
    for m in v.requests('INVITE'):
        if 'mcvideo-south' in header(m, 'via') and tgi in m['body']:
            p = v.port(v.response(m), 'application')
            if p and p not in exclude:
                ports.append(p)
    return ports


def seq_ok(v, port, entry):
    """The entry's Message Sequence Number is the one sent to that client before it (Idle or MTN) plus 1."""
    before = [e for e in v.sent_to(port) if e['time'] < entry['time'] and e['msg'].name in (
        'Transmission Idle', 'Media Transmission Notification')]
    mine = fields_of(entry).get('Message Sequence Number')
    prev = fields_of(before[-1]).get('Message Sequence Number') if before else None
    return prev is not None and mine == prev + 1, f'{prev} -> {mine}'


def first(entries):
    return entries[0] if entries else None


# ------------------------------------------------------------------------------
@case('MV.nc.2', 'Transmission through the non-controlling function: a client granted, the others notified, its '
                 'video to the controlling function, idle again; a transmission of north notified and its video '
                 'relayed; a queued request')
def _(t):
    with Temporary(t, 'temp-new') as tgi:
        r = t.run(uas=uas(t, tgi), steps=call_steps(t, tgi) + [
            tc('b-req', 'B', 'Transmission Request', [('Transmission Priority', 1)]),
            tcw('b-granted', 'B', 'Transmission Granted'),
            rtp('b-rtp', 'B', 25),
            tc('b-rel', 'B', 'Transmission Release', ack=True),
            tcw('b-idle', 'B', 'Transmission Idle'),
            S.wait(0.5),
            S.tc('a-req', 'call', 'Transmission Request', [('Transmission Priority', 1)]),
            S.tc_wait('a-granted', 'call', 'Transmission Granted', timeout=4),
            S.rtp('call', count=25, ssrc='granted', name='a-rtp'),
            tc('b-req2', 'B', 'Transmission Request', [('Transmission Priority', 1)]),
            tcw('b-qpi', 'B', 'Queue Position Info', timeout=1),
            S.rtp('call', count=25, ssrc='granted', name='a-rtp2'),
            S.tc('a-rel', 'call', 'Transmission Release'),
            tcw('b-granted2', 'B', 'Transmission Granted'),
            tc('b-rel2', 'B', 'Transmission Release'),
            S.wait(1.5),
        ])
        v = View(t)
        dump_tc(t, v)
    P = ports_of(t, v, tgi)
    b_id = t.lab.mcvideo_id('probe-b')
    rest = others(v, tgi, (P['B'],))

    step = 'probe-b asks for the transmission and is granted by the controlling function'
    b_req_t = (r.tc(ua='B', direction='out', msg='Transmission Request') or [{}])[0].get('t', 0)
    g_in = first(v.received_from(P['link'], 'Transmission Granted', after=b_req_t - 0.2))
    g_out = first(v.sent_to(P['B'], 'Transmission Granted', after=b_req_t - 0.2))
    t.check(step, 'the Transmission Granted goes to probe-b, the client its Track Info names', R('6.5.4.6/p1/1.'),
            g_in is not None and g_out is not None and refs_of(g_in) == [refs_of(first(v.sent_to(
                P['link'], 'Transmission Request', after=b_req_t - 0.2)))[-1]] and not any(
                v.sent_to(p, 'Transmission Granted', after=b_req_t - 0.2) for p in rest),
            'to probe-b\'s leg only', f'from link {fields_of(g_in)}; to probe-b {fields_of(g_out)}')
    exp = {k: x for k, x in fields_of(g_in).items() if k != 'Track Info'}
    t.check(step, 'with the fields as received, but the Track Info', R('6.5.4.6/p1/1.a.'),
            g_out is not None and fields_of(g_out) == exp, exp, fields_of(g_out))
    t.check(step, 'the Track Info of one <Participant Reference> is removed', R('6.5.4.6/p1/1.a.i.'),
            g_in is not None and refs_of(g_in) is not None and len(refs_of(g_in)) == 1 and g_out is not None
            and refs_of(g_out) is None, 'no Track Info', refs_of(g_out))
    t.check(step, 'probe-b (no permission) is sent the Transmission Granted', R('6.5.5.3.5/p1/1.'),
            r.tc_of('b-granted') is not None, 'Transmission Granted at probe-b', bool(r.tc_of('b-granted')))
    mtns = {p: first(v.sent_to(p, 'Media Transmission Notification', after=b_req_t - 0.2,
                               before=(g_in or {}).get('time', 0) + 0.5)) for p in rest}
    t.check(step, 'a Media Transmission Notification to every other client, none to probe-b', R('6.5.4.6/p1/2.'),
            bool(rest) and all(mtns.values()) and not v.sent_to(P['B'], 'Media Transmission Notification',
                                                                 after=b_req_t - 0.2, before=(g_in or {}).get('time', 0) + 0.5),
            f'{len(rest)} clients', sum(1 for x in mtns.values() if x))
    mc = mtns.get(P['C'])
    fc = fields_of(mc)
    t.check(step, 'User Id of the Transmitting User: probe-b', R('6.5.4.6/p1/2.i.'),
            fc.get('User Id of the Transmitting User') == b_id, b_id, fc.get('User Id of the Transmitting User'))
    gi = fields_of(g_in)
    t.check(step, 'the audio and video SSRCs of the grant', R('6.5.4.6/p1/2.ii.'),
            mc is not None and fc.get('Audio SSRC of the Transmitting User') == gi.get('Audio SSRC of the Transmitting User')
            and fc.get('Video SSRC of the Transmitting User') == gi.get('Video SSRC of the Transmitting User')
            and gi.get('Video SSRC of the Transmitting User') is not None,
            {k: gi.get(k) for k in ('Audio SSRC of the Transmitting User', 'Video SSRC of the Transmitting User')},
            {k: fc.get(k) for k in ('Audio SSRC of the Transmitting User', 'Video SSRC of the Transmitting User')})
    ok, text = seq_ok(v, P['C'], mc) if mc else (False, 'none')
    t.check(step, 'Message Sequence Number: probe-c\'s local value plus 1', R('6.5.4.6/p1/2.iii.'), ok, '+1', text)
    t.check(step, 'no acknowledgement asked', R('6.5.4.6/p1/2.vi.'), mc is not None and not mc['msg'].ack_requested,
            'first bit 0', mc['msg'].ack_requested if mc else None)
    t.check(step, 'probe-c (no permission) is sent the Media Transmission Notification', R('6.5.5.3.3/p1/1.'),
            bool(ua_tc(r, 'C', 'Media Transmission Notification', b_req_t)) and mc is not None, 'at probe-c',
            len(ua_tc(r, 'C', 'Media Transmission Notification', b_req_t)))
    start, end, ssrc = sent_rtp(r, 'b-rtp')
    up = v.rtp(v.ip, v.server_ip, dport=P['link_video'], after=(start or 0) - 0.2, before=(end or 0) + 0.5)
    t.check(step, 'probe-b\'s video (permitted) goes on to the controlling function', R('6.5.5.4.2/p1/1.'),
            start is not None and len(up) >= 20 and all(s == ssrc for _, s in up), f'25 packets, SSRC {ssrc}',
            f'{len(up)} packets {sorted({s for _, s in up})}')

    step = 'probe-b releases; the controlling function says idle'
    rel_t = (r.tc(ua='B', direction='out', msg='Transmission Release') or [{}])[0].get('t', 0)
    idle_in = first(v.received_from(P['link'], 'Transmission Idle', after=rel_t - 0.2))
    b_idle = first(v.sent_to(P['B'], 'Transmission Idle', after=rel_t - 0.2))
    t.check(step, 'probe-b (permitted until then) is sent the Transmission Idle', R('6.5.5.4.5/p1/1.'),
            idle_in is not None and b_idle is not None and r.tc_of('b-idle') is not None, 'Transmission Idle at probe-b',
            f'from link {bool(idle_in)}, to probe-b {bool(b_idle)}')

    step = 'probe-a (north) transmits: a Media Transmission Notification without Track Info and its video'
    a_t = at(r, 'a-granted') or 0
    mtn_in = first(v.received_from(P['link'], 'Media Transmission Notification', after=a_t - 1))
    mtn_out = {p: first(v.sent_to(p, 'Media Transmission Notification', after=a_t - 1, before=a_t + 1))
               for p in rest + [P['B']]}
    t.check(step, 'the notification to every client asks for no acknowledgement', R('6.5.4.9/p1/2.a.'),
            mtn_in is not None and refs_of(mtn_in) is None and all(mtn_out.values())
            and not any(e['msg'].ack_requested for e in mtn_out.values()), 'first bit 0 to each',
            {p: (e['msg'].ack_requested if e else None) for p, e in mtn_out.items()})
    t.check(step, 'it is sent to the transmission participant interfaces (every client)', R('6.5.4.9/p1/2.b.'),
            mtn_in is not None and all(mtn_out.values()), f'{len(mtn_out)} clients',
            sum(1 for e in mtn_out.values() if e))
    a0, a1, a_ssrc = sent_rtp(r, 'a-rtp')
    down = v.rtp(v.server_ip, v.ip, sport=None, dport=None, after=(a0 or 0) - 0.2, before=(a1 or 0) + 0.5)
    to_b = v.rtp(v.ip, v.server_ip, dport=P['B_video'], after=(a0 or 0) - 0.2, before=(a1 or 0) + 0.5)
    to_c = v.rtp(v.ip, v.server_ip, dport=P['C_video'], after=(a0 or 0) - 0.2, before=(a1 or 0) + 0.5)
    t.check(step, 'the video of the controlling function goes to every client of south in the call',
            R('6.5.4.12/p1/1.'), len(to_b) >= 20 and len(to_c) >= 20, '25 packets each to probe-b and probe-c',
            f'received {len(down)}; to probe-b {len(to_b)}, to probe-c {len(to_c)}')
    b_req2_t = (r.tc(ua='B', direction='out', msg='Transmission Request') or [{}, {}])[-1].get('t', 0)
    quiet = v.sent_to(P['B'], after=a_t + 0.2, before=b_req2_t)
    t.check(step, 'probe-b (no permission) is sent that video', R('6.5.5.3.9/p1/1.'), len(to_b) >= 20,
            '25 packets', len(to_b))
    t.check(step, 'probe-b stays without permission: nothing but the notification is sent to it meanwhile',
            R('6.5.5.3.9/p1/2.'), len(to_b) >= 20 and not quiet, 'no transmission control to probe-b while the video '
            'comes (until its own request)', [e['msg'].name for e in quiet])
    step = 'probe-b asks while probe-a transmits: queued'
    q_t = (r.tc(ua='B', direction='out', msg='Transmission Request') or [{}, {}])[-1].get('t', 0)
    qi = first(v.received_from(P['link'], 'Queue Position Info', after=q_t - 0.2))
    qo = first(v.sent_to(P['B'], 'Queue Position Info', after=q_t - 0.2))
    t.check(step, 'the Queue Position Info of one <Participant Reference> loses its Track Info',
            R('6.5.4.11/p1/2.a.'), qi is not None and len(refs_of(qi) or []) == 1 and qo is not None
            and refs_of(qo) is None, 'no Track Info', f'received {refs_of(qi)}, sent {refs_of(qo) if qo else "none"}')
    t.check(step, 'it is forwarded to probe-b', R('6.5.4.11/p1/3.'),
            qo is not None and {k: x for k, x in fields_of(qi).items() if k != 'Track Info'} == fields_of(qo),
            fields_of(qi), fields_of(qo))
    t.check(step, 'probe-b (no permission) is sent the Queue Position Info', R('6.5.5.3.7/p1/1.'),
            r.tc_of('b-qpi') is not None, 'at probe-b', bool(r.tc_of('b-qpi')))


def chunks(name, ua, seconds, between=()):
    """Video of a permitted UA for about `seconds` in 2-second chunks; `between` steps go after the first chunks
    (one per gap), so that the transmission is not idle meanwhile (the controlling function ends a grant whose video
    stops for 4 s)."""
    out, between = [], list(between)
    for k in range(int(seconds // 2)):
        out.append(rtp(f'{name}-{k}', ua, 50))
        if between:
            out.append(between.pop(0))
    return out


# ------------------------------------------------------------------------------
@case('MV.nc.3', 'Answers of the controlling function through the non-controlling function: the last <Participant '
                 'Reference> is removed (a Track Info of the client kept), Transmission Rejected, Transmission '
                 'Revoked at the end of the talk time, Queue Position Info')
def _(t):
    crafted = ('Track Info', {'hex': CRAFTED})
    with Temporary(t, 'temp-new') as tgi:
        r = t.run(uas=uas(t, tgi), steps=call_steps(t, tgi) + [
            # probe-b with a Track Info of its own: granted, then revoked after the 15 s talk time.
            tc('b-req', 'B', 'Transmission Request', [('Transmission Priority', 1), crafted]),
            tcw('b-granted', 'B', 'Transmission Granted'),
        ] + chunks('b-rtp', 'B', 18, [
            tc('c-req-x', 'C', 'Transmission Request', [('Transmission Priority', 1), crafted]),
            tc('c-req', 'C', 'Transmission Request', [('Transmission Priority', 1)]),
        ]) + [
            tcw('b-revoked', 'B', 'Transmission Revoked', timeout=3, since='dialog'),
            tc('b-rel', 'B', 'Transmission Release'),
            S.wait(1),
            # probe-c without: granted, then revoked.
            tc('c-req2', 'C', 'Transmission Request', [('Transmission Priority', 1)]),
            tcw('c-granted', 'C', 'Transmission Granted'),
        ] + chunks('c-rtp', 'C', 18) + [
            tcw('c-revoked', 'C', 'Transmission Revoked', timeout=3, since='dialog'),
            tc('c-rel', 'C', 'Transmission Release'),
            S.wait(1),
            # probe-a transmits; probe-b queued with its own Track Info.
            S.tc('a-req', 'call', 'Transmission Request', [('Transmission Priority', 1)]),
            S.tc_wait('a-granted', 'call', 'Transmission Granted', timeout=4),
            S.rtp('call', count=25, ssrc='granted', name='a-rtp'),
            tc('b-req2', 'B', 'Transmission Request', [('Transmission Priority', 1), crafted]),
            tcw('b-qpi', 'B', 'Queue Position Info', timeout=1),
            S.rtp('call', count=25, ssrc='granted', name='a-rtp2'),
            S.tc('a-rel', 'call', 'Transmission Release'),
            S.wait(1),
            tc('b-rel2', 'B', 'Transmission Release'),
            S.wait(1),
        ], timeout=400)
        v = View(t)
        dump_tc(t, v)
    P = ports_of(t, v, tgi)
    sent = lambda ua, msg, k=0: ([e for e in r.tc(ua=ua, direction='out', msg=msg)] + [{}] * 3)[k].get('t', 0)
    pair = lambda port, msg, after: (first(v.received_from(P['link'], msg, after=after - 0.2)),
                                     first(v.sent_to(port, msg, after=after - 0.2)))

    step = 'probe-b asks with a Track Info of its own: two <Participant Reference> values at the controlling function'
    g_in, g_out = pair(P['B'], 'Transmission Granted', sent('B', 'Transmission Request'))
    t.check(step, 'the Transmission Granted loses only the last <Participant Reference> (probe-b\'s own Track Info '
            'kept)', R('6.5.4.6/p1/1.a.ii.'), g_in is not None and refs_of(g_in) is not None and len(refs_of(g_in)) == 2
            and g_out is not None and refs_of(g_out) == refs_of(g_in)[:-1] == [42],
            '[42, <south>] -> [42]', f'{refs_of(g_in)} -> {refs_of(g_out) if g_out else "none"}')
    v_in, v_out = pair(P['B'], 'Transmission Revoked', sent('B', 'Transmission Request'))
    t.check(step, 'at the end of the talk time the Transmission Revoked loses only the last <Participant Reference>',
            R('6.5.4.10/p1/2.b.'), v_in is not None and len(refs_of(v_in) or []) == 2 and v_out is not None
            and refs_of(v_out) == [42], '[42, <south>] -> [42]',
            f'{refs_of(v_in) if v_in else "no revoke"} -> {refs_of(v_out) if v_out else "none"}')
    t.check(step, 'the Transmission Revoked is forwarded to probe-b', R('6.5.4.10/p1/3.'),
            v_out is not None and {k: x for k, x in fields_of(v_in).items() if k != 'Track Info'}
            == {k: x for k, x in fields_of(v_out).items() if k != 'Track Info'}, fields_of(v_in), fields_of(v_out))
    t.check(step, 'probe-b (permitted) is sent the Transmission Revoked', R('6.5.5.4.7/p1/1.'),
            v_out is not None and r.tc_of('b-revoked') is not None, 'at probe-b', bool(r.tc_of('b-revoked')))
    j_in, j_out = pair(P['C'], 'Transmission Rejected', sent('C', 'Transmission Request', 0))
    t.check(step, 'probe-c asks meanwhile with a Track Info of its own: the Transmission Rejected loses only the last '
            '<Participant Reference>', R('6.5.4.7/p1/2.b.'), j_in is not None and len(refs_of(j_in) or []) == 2
            and j_out is not None and refs_of(j_out) == [42], '[42, <south>] -> [42]',
            f'{refs_of(j_in) if j_in else "none"} -> {refs_of(j_out) if j_out else "none"}')
    j2_in, j2_out = pair(P['C'], 'Transmission Rejected', sent('C', 'Transmission Request', 1))
    t.check(step, 'probe-c asks again without: the Transmission Rejected of one <Participant Reference> loses its '
            'Track Info', R('6.5.4.7/p1/2.a.'), j2_in is not None and len(refs_of(j2_in) or []) == 1
            and j2_out is not None and refs_of(j2_out) is None, 'no Track Info',
            f'{refs_of(j2_in) if j2_in else "none"} -> {refs_of(j2_out) if j2_out else "none"}')
    t.check(step, 'the Transmission Rejected is forwarded to probe-c', R('6.5.4.7/p1/3.'),
            j2_out is not None and fields_of(j2_out).get('Reject Cause') == fields_of(j2_in).get('Reject Cause'),
            fields_of(j2_in).get('Reject Cause'), fields_of(j2_out).get('Reject Cause'))
    rej_c = ua_tc(r, 'C', 'Transmission Rejected')
    t.check(step, 'probe-c (no permission) is sent the Transmission Rejected', R('6.5.5.3.6/p1/1.'),
            len(rej_c) >= 2, 'two at probe-c', len(rej_c))

    step = 'probe-c asks without a Track Info of its own: granted, revoked at the end of the talk time'
    g2_in, g2_out = pair(P['C'], 'Transmission Granted', sent('C', 'Transmission Request', 2))
    t.check(step, 'the Transmission Granted of one <Participant Reference> loses its Track Info', R('6.5.4.6/p1/1.a.i.'),
            g2_in is not None and len(refs_of(g2_in) or []) == 1 and g2_out is not None and refs_of(g2_out) is None,
            'no Track Info', f'{refs_of(g2_in) if g2_in else "none"} -> {refs_of(g2_out) if g2_out else "none"}')
    v2_in, v2_out = pair(P['C'], 'Transmission Revoked', sent('C', 'Transmission Request', 2))
    t.check(step, 'the Transmission Revoked of one <Participant Reference> loses its Track Info',
            R('6.5.4.10/p1/2.a.'), v2_in is not None and len(refs_of(v2_in) or []) == 1 and v2_out is not None
            and refs_of(v2_out) is None, 'no Track Info',
            f'{refs_of(v2_in) if v2_in else "no revoke"} -> {refs_of(v2_out) if v2_out else "none"}')

    step = 'probe-b queued with a Track Info of its own while probe-a transmits'
    q_in, q_out = pair(P['B'], 'Queue Position Info', sent('B', 'Transmission Request', 1))
    t.check(step, 'the Queue Position Info loses only the last <Participant Reference>', R('6.5.4.11/p1/2.b.'),
            q_in is not None and len(refs_of(q_in) or []) == 2 and q_out is not None and refs_of(q_out) == [42],
            '[42, <south>] -> [42]', f'{refs_of(q_in) if q_in else "none"} -> {refs_of(q_out) if q_out else "none"}')


# ------------------------------------------------------------------------------
@case('MV.nc.4', 'The transmission participant interface: video without permission revoked, the expected and '
                 'unexpected Transmission Release, a message without a procedure, a client leaving, the session '
                 'released')
def _(t):
    with Temporary(t, 'temp-new') as tgi:
        r = t.run(uas=uas(t, tgi), steps=call_steps(t, tgi) + [
            rtp('c-rtp', 'C', 25, ssrc=None),
            tcw('c-revoked', 'C', 'Transmission Revoked', timeout=2, since='dialog'),
            tc('c-rel', 'C', 'Transmission Release', ack=True),
            tcw('c-ack', 'C', 'Transmission Control Ack', timeout=2),
            S.wait(0.5),
            tc('c-rel2', 'C', 'Transmission Release', ack=True),
            tcw('c-ack2', 'C', 'Transmission Control Ack', timeout=2),
            S.wait(0.5),
            tc('c-rmr', 'C', 'Receive Media Request'),
            S.wait(1),
            tc('b-req', 'B', 'Transmission Request', [('Transmission Priority', 1)]),
            tcw('b-granted', 'B', 'Transmission Granted'),
            rtp('b-rtp', 'B', 25),
            S.bye('b-bye', 'b-inv', ua='B'),
            rtp('b-rtp-after', 'B', 25),
            S.wait(2),
        ])
        ended = time.time()
    # The temporary group is torn down (Temporary.__exit__): the session ends at mcvideo-south too.
    until(lambda: not [s_ for s_ in (status(t, SOUTH_SERVER).get('sessions') or [])
                       if (s_ if isinstance(s_, dict) else {}).get('group_id') == gid(t, 'south')], 15)
    time.sleep(2)
    v = View(t)
    dump_tc(t, v)
    P = ports_of(t, v, tgi)
    step = 'probe-c (no permission) sends video'
    c0, c1, c_ssrc = sent_rtp(r, 'c-rtp')
    rv = first(v.sent_to(P['C'], 'Transmission Revoked', after=(c0 or 0) - 0.2))
    t.check(step, 'a Transmission Revoked is sent to probe-c', R('6.5.5.3.9/p2/1.'),
            rv is not None and r.tc_of('c-revoked') is not None, 'Transmission Revoked at probe-c',
            f'sent {bool(rv)}, at probe-c {bool(r.tc_of("c-revoked"))}')
    t.check(step, 'with Reject Cause #3 (no permission to send a Media Burst)', R('6.5.5.3.9/p2/1.a.'),
            (fields_of(rv).get('Reject Cause') or {}).get('cause') == 3, 3, fields_of(rv).get('Reject Cause'))
    leaked = [x for x in v.udp if x[0] >= (c0 or 0) - 0.2 and x[0] <= (c1 or 0) + 0.5 and x[1] == v.ip
              and len(x[5]) >= 12 and x[5][0] >> 6 == 2 and not 200 <= x[5][1] <= 204
              and struct.unpack('>I', x[5][8:12])[0] == c_ssrc]
    t.check(step, 'that video goes nowhere (to no client, not to the controlling function)', R('6.5.5.1/p14/2.'),
            c0 is not None and not leaked, 'no RTP of probe-c\'s SSRC from mcvideo-south', f'{len(leaked)} packets',
            'clause 6.5.5.3.9 gives video of a client without permission no forwarding')
    step = 'probe-c releases twice, asking for acknowledgements'
    r1, r2 = (r.tc(ua='C', direction='out', msg='Transmission Release') + [{}, {}])[:2]
    up1 = v.sent_to(P['link'], 'Transmission Release', after=r1.get('t', 0) - 0.1, before=r2.get('t', 1e12) - 0.05)
    up2 = first(v.sent_to(P['link'], 'Transmission Release', after=r2.get('t', 0) - 0.1))
    ack1 = first(v.sent_to(P['C'], 'Transmission Control Ack', after=r1.get('t', 0) - 0.1, before=r2.get('t', 1e12) - 0.05))
    ack2 = first(v.sent_to(P['C'], 'Transmission Control Ack', after=r2.get('t', 0) - 0.1))
    t.check(step, 'the expected release (after the revoke): a Transmission Ack to probe-c', R('6.5.5.3.10/p1/2.a.i.'),
            ack1 is not None and fields_of(ack1).get('Message Type') == 2, 'Transmission Ack, Message Type 2',
            fields_of(ack1) if ack1 else 'none')
    t.check(step, 'the expectation is removed: that release goes no further, the next one is an unexpected release',
            R('6.5.5.3.10/p1/2.b.'), ack1 is not None and not up1 and up2 is not None,
            'first not forwarded, second forwarded', f'first forwarded {len(up1)}, second forwarded {bool(up2)}')
    t.check(step, 'the unexpected release asking for an acknowledgement: a Transmission Ack to probe-c, forwarded '
            'without asking for one (local policy i)', R('6.5.5.3.10/p1/1.a.i.'),
            ack2 is not None and up2 is not None and not up2['msg'].ack_requested,
            'Ack to probe-c; upstream release with the first bit 0',
            f'ack {bool(ack2)}, upstream {bool(up2)} ack bit {up2["msg"].ack_requested if up2 else None}')
    m_t = (r.tc(ua='C', direction='out', msg='Receive Media Request') or [{}])[0].get('t', 0)
    after_rmr = [e for e in v.tc if m_t - 0.05 <= e['time'] <= m_t + 0.9 and e['direction'] == 'from server'
                 and e['peer'].endswith(f':{P["link"]}') or (m_t - 0.05 <= e['time'] <= m_t + 0.9
                                                              and e['peer'].endswith(f':{P["C"]}')
                                                              and e['direction'] == 'from server')]
    t.check(step, 'a Receive Media Request (no procedure in the participant interface) is discarded',
            R('6.5.5.1/p14/1.'), bool(m_t) and not after_rmr, 'nothing to the controlling function or probe-c',
            [e['msg'].name for e in after_rmr])

    step = 'probe-b, permitted and sending video, leaves the call (BYE)'
    bye = [m for m in v.requests('BYE') if 'mcvideo-server' in header(m, 'via')
           and header(m, 'call-id') == header(v.invite_to(t.lab.mcvideo_id('probe-b')), 'call-id')]
    bt = bye[0]['time'] if bye else None
    tc_after = v.sent_to(P['B'], after=(bt or 1e12) + 0.05)
    rtp_after = v.rtp(v.ip, v.server_ip, dport=P['B_video'], after=(bt or 1e12) + 0.05)
    t.check(step, 'no transmission control to probe-b after its BYE', R('6.5.5.5.3/p1/1.'), bt is not None and not tc_after,
            'none', [e['msg'].name for e in tc_after] if bt else 'no BYE seen')
    t.check(step, 'no video to probe-b after its BYE', R('6.5.5.5.3/p1/2.'), bt is not None and not rtp_after,
            'none', len(rtp_after))
    up = v.sent_to(P['link'], after=(bt or 1e12) - 0.05, before=(bt or 0) + 2)
    t.check(step, 'the transmission control server interface learns that probe-b is gone: its transmission ends at '
            'the controlling function', R('6.5.5.5.3/p1/5.'), bt is not None and any(
                e['msg'].name in ('Transmission Release', 'Transmission End Request') for e in up),
            'a Transmission Release (or End Request) for probe-b on the link', [e['msg'].name for e in up])
    t.check(step, 'the resources of probe-b are released: nothing more to its ports', R('6.5.5.6.2/p1/1.'),
            bt is not None and not tc_after and not rtp_after, 'no packet to probe-b\'s ports after the BYE',
            f'{len(tc_after)} control, {len(rtp_after)} RTP')

    step = 'the temporary group is torn down: the controlling function ends the session at mcvideo-south'
    link = v.link_invite(tgi)
    lbye = [m for m in v.requests('BYE') if header(m, 'call-id') == header(link, 'call-id')] if link else []
    lt = lbye[0]['time'] if lbye else None
    to_clients = [e for e in v.tc if lt and e['time'] > lt + 0.05 and e['direction'] == 'from server'
                  and not e['peer'].endswith(f':{P["link"]}')]
    from_link = [e for e in v.tc if lt and e['time'] > lt + 0.05 and e['direction'] == 'to server'
                 and e['peer'].endswith(f':{P["link"]}')]
    media_after = [x for x in v.udp if lt and x[0] > lt + 0.05 and x[1] == v.ip and len(x[5]) >= 12
                   and x[5][0] >> 6 == 2 and not 200 <= x[5][1] <= 204]
    t.check(step, 'after the BYE of the link no transmission control goes to the clients', R('6.5.4.14/p1/1.', '6.5.4.14/p1/3.'),
            lt is not None and not to_clients, 'none', [e['msg'].name for e in to_clients] if lt else 'no BYE on the link',
            f'{len(from_link)} messages came from the controlling function after it')
    t.check(step, 'no video is distributed to the clients after it', R('6.5.4.14/p1/2.'), lt is not None and not media_after,
            'no RTP from mcvideo-south', len(media_after))
    t.check(step, 'the session\'s resources are released: the call of south ends and nothing more is sent',
            R('6.5.4.15/p1/1.', '6.5.5.2.1/p1'), lt is not None and not to_clients and not media_after
            and not [s_ for s_ in (status(t, SOUTH_SERVER).get('sessions') or [])
                     if (s_ if isinstance(s_, dict) else {}).get('group_id') == gid(t, 'south')],
            'no call of south left, no packet', f'{len(to_clients)} control, {len(media_after)} RTP')


def call_on(t, service, group):
    value = status(t, service).get('sessions') or []
    calls = list(value.values()) if isinstance(value, dict) else value
    return next((c for c in calls if isinstance(c, dict) and c.get('group_id') == group), {})


def aff_publish(name, ua, groups, pid):
    """An affiliation PUBLISH of the UA (TS 24.281 clause 8.2.1.2) for the groups, in a step."""
    info = S.info(None, '{{mcvideo_id}}')
    pidf = ('<?xml version="1.0"?><presence xmlns="urn:ietf:params:xml:ns:pidf" '
            'xmlns:mc="urn:3gpp:ns:mcvideoPresInfo:1.0" entity="{{mcvideo_id}}"><tuple id="{{client_id}}"><status>'
            + ''.join(f'<mc:affiliation group="{g}"/>' for g in groups)
            + f'</status></tuple><mc:p-id>{pid}</mc:p-id></presence>')
    return S.publish(name, 'presence', [[VIDEO_INFO, info], ['application/pidf+xml', pidf]], ua=ua)


def quiet_south(t, timeout=150):
    """Wait until the call of south left by an earlier case has ended (its hang time) and no group is regrouped."""
    until(lambda: not call_on(t, SOUTH_SERVER, gid(t, 'south')) and not (status(t, SOUTH_SERVER).get('regrouped_groups')
                                                                       or {}), timeout)


class Regroup(threading.Thread):
    """Alice forms the temporary group of north and south while a call of south is in progress (once probe-b holds
    its transmission), and tears it down `hold` seconds after mcvideo-south joined that call to the temporary group
    session (TS 24.281 clauses 9.2.1.5.2.3 and 9.2.1.5.2.4)."""

    def __init__(self, t, name, hold, owner):
        super().__init__(daemon=True)
        self.t, self.name, self.tgi, self.hold, self.owner = t, name, gid(t, name), hold, owner
        self.formed = self.merged = self.split = None
        self.error = ''

    def run(self):
        t, south = self.t, gid(self.t, 'south')
        try:
            if not until(lambda: call_on(t, SOUTH_SERVER, south).get('floor_owner') == self.owner, 40):
                self.error = 'probe-b never held the transmission in the call of south'
                return
            answer = xcap(t, f'temporary-create {self.name} {self.tgi} {gid(t, "north")},{south}')
            if answer.get('status') != 200 or not until(lambda: formed(t, self.tgi), 30):
                self.error = f'not formed: {answer}'
                return
            self.formed = time.time()
            if not until(lambda: (call_on(t, SOUTH_SERVER, south).get('non_controlling') or {}).get('merged') is True, 60):
                self.error = 'the call of south was not joined'
                return
            self.merged = time.time()
            time.sleep(self.hold)
            xcap(t, f'temporary-delete {self.name}')
            self.split = time.time()
            until(lambda: not (status(t, SOUTH_SERVER).get('regrouped_groups') or {}), 30)
        except Exception as error:  # reported by the case
            self.error = f'{type(error).__name__}: {error}'


def merge_steps(t, tgi, between_merge, after_split, hold_rtp=True):
    """probe-b calls south (mcvideo-south as its controlling function) and takes the transmission; the temporary group
    is formed meanwhile (Regroup); probe-a affiliates to it and calls it: the call of south is joined to the session.
    `between_merge` runs once joined, `after_split` once it is split again."""
    b = lambda name, msg, fields=(), **kw: S.tc(name, 'bcall', msg, fields, ua='B', **kw)
    b_rtp = lambda name: S.rtp('bcall', ua='B', count=50, ssrc='granted', name=name)
    steps = south_affiliation(t) + [
        S.group_call('bcall', gid(t, 'south'), ua='B'),
        S.expect('c-inv', 'INVITE', ua='C', timeout=10),
        S.wait(1),
        b('b-req', 'Transmission Request', [('Transmission Priority', 1)]),
        S.tc_wait('b-granted', 'bcall', 'Transmission Granted', ua='B', timeout=4),
    ]
    steps += [b_rtp(f'b-pre-{k}') for k in range(4)]
    steps += [aff_publish('a-aff', 'A', [gid(t, 'north'), tgi], f'nc-a-{int(time.time())}'), S.wait(1),
              S.group_call('call', tgi, info_extra=assoc(t)), b_rtp('b-merge-0')]
    steps += between_merge
    return steps, after_split


@case('MV.nc.5', 'A call of south joined to a temporary group session and split again while a client of south holds '
                 'the transmission: the switch to the transmission control server interface and back')
def _(t):
    name = 'temp-merge'
    tgi = gid(t, name)
    quiet_south(t)
    rg = Regroup(t, name, 9, t.lab.mcvideo_id('probe-b'))
    rg.start()
    b_rtp = lambda n: S.rtp('bcall', ua='B', count=50, ssrc='granted', name=n)
    steps, _ = merge_steps(t, tgi, [], [])
    steps += [
        b_rtp('b-merge-1'),
        tc('c-req', 'C', 'Transmission Request', [('Transmission Priority', 1)]),
        b_rtp('b-merge-2'), b_rtp('b-merge-3'), b_rtp('b-merge-4'), b_rtp('b-merge-5'), b_rtp('b-merge-6'),
        b_rtp('b-split-0'),
        tc('c-req2', 'C', 'Transmission Request', [('Transmission Priority', 1)]),
        b_rtp('b-split-1'),
        S.tc('b-rel', 'bcall', 'Transmission Release', ua='B'),
        S.wait(1.5),
        S.bye('b-bye', 'bcall', ua='B'),
    ]
    try:
        r = t.run(uas={'A': dict(user='probe-a', affiliate=[gid(t, 'north')]), 'B': dict(user='probe-b'),
                       'C': dict(user='probe-c')}, steps=steps, timeout=400)
    finally:
        rg.join(40)
        if formed(t, tgi):
            xcap(t, f'temporary-delete {name}')
    v = View(t)
    dump_merge(t, v, tgi)
    merge_split_checks(t, r, v, rg, tgi, permitted=True)


def merge_ports(t, v, tgi):
    """Ports at mcvideo-server in a joined call: the link, probe-b's own call of south (it called south: the INVITE
    from its participating function), probe-c's leg (invited by mcvideo-south)."""
    b_id = t.lab.mcvideo_id('probe-b')
    calls = [m for m in v.requests('INVITE') if 'mcvideo-server' in header(m, 'via')
             and info_elements(m).get('mcvideo-calling-user-id') == b_id]
    return dict(link=v.link_port(tgi), B=v.port(calls[-1], 'application') if calls else None,
                B_video=v.port(calls[-1], 'video') if calls else None,
                C=v.client_port(t.lab.mcvideo_id('probe-c')), C_video=v.client_port(t.lab.mcvideo_id('probe-c'), 'video'))


def dump_merge(t, v, tgi):
    P = merge_ports(t, v, tgi)
    names = {P['link']: 'link', P['B']: 'probe-b', P['C']: 'probe-c'}
    lines = []
    for e in v.tc:
        who = names.get(int(e['peer'].rsplit(':', 1)[1]), e['peer'])
        m = e['msg']
        lines.append(f"{e['time']:.3f} {'->' if e['direction'] == 'from server' else '<-'} {who:8} {m.name}"
                     f"{' [ack]' if m.ack_requested else ''} " + ' '.join(
                         f"{f.name}={track_refs(f.raw) if f.name == 'Track Info' else f.value}" for f in m.fields))
    for m in v.sip:
        if m['request'] and m['line'].split()[0] in ('INVITE', 'BYE', 'INFO'):
            lines.append(f"{m['time']:.3f} SIP {m['line'][:90]} via {header(m, 'via')[:40]}")
    lines.sort()
    directory = t.probe.out_dir / t.case.id
    directory.mkdir(parents=True, exist_ok=True)
    (directory / 'tc-south.txt').write_text('\n'.join(lines) + '\n')


def merge_split_checks(t, r, v, rg, tgi, permitted):
    P = merge_ports(t, v, tgi)
    c_id = t.lab.mcvideo_id('probe-c')
    link = v.link_invite(tgi)
    link_ok = v.response(link)
    lbye = [m for m in v.requests('BYE') if link and header(m, 'call-id') == header(link, 'call-id')]
    merged_at = link_ok['time'] if link_ok else None
    split_at = lbye[0]['time'] if lbye else None
    t.check('setup', 'the call of south is joined to the temporary group session and split again',
            'TS 24.281 9.2.1.5.2.3; TS 24.281 9.2.1.5.2.4', merged_at is not None and split_at is not None
            and not rg.error, 'joined (200 OK on the link), then BYE on the link',
            f'joined {merged_at}, split {split_at}, {rg.error}')
    if merged_at is None or split_at is None:
        return
    c_reqs = r.tc(ua='C', direction='out', msg='Transmission Request')
    c1 = next((e for e in c_reqs if merged_at < e['t'] < split_at), None)
    c2 = next((e for e in c_reqs if e['t'] > split_at), None)
    step = 'joined: mcvideo-south acts as the transmission control server interface'
    up = first([e for e in v.sent_to(P['link'], 'Transmission Request', after=(c1 or {}).get('t', 1e12) - 0.1)
                if fields_of(e).get('User ID') == c_id])
    answer = first([e for e in v.sent_to(P['C'], after=(c1 or {}).get('t', 1e12) - 0.05,
                                          before=(c1 or {}).get('t', 0) + 1.5)
                    if e['msg'].name in ('Transmission Rejected', 'Transmission Granted', 'Queue Position Info')])
    t.check(step, 'probe-c\'s Transmission Request goes to the controlling function with a Track Info (the general '
            'transmission control of the call of south is released, the server interface acts)',
            R('6.5.2.3.2/p1/2.', '6.5.2.3.3/p1/1.'), c1 is not None and up is not None and refs_of(up) is not None,
            'upstream request with Track Info and probe-c\'s User ID',
            f'{fields_of(up) if up else "none upstream"}')
    t.check(step, 'the controlling function\'s answer reaches probe-c through its transmission participant interface',
            R('6.5.2.3.2/p1/3.e.'), up is not None and answer is not None and refs_of(answer) is None,
            'the answer at probe-c, Track Info removed', f'{answer["msg"].name if answer else "none"}')
    step = 'split: mcvideo-south controls the call of south again'
    up2 = [e for e in v.sent_to(P['link'], after=split_at)]
    answer2 = first([e for e in v.sent_to(P['C'], after=(c2 or {}).get('t', 1e12) - 0.05,
                                           before=(c2 or {}).get('t', 0) + 1.5)
                     if e['msg'].name in ('Transmission Rejected', 'Transmission Granted', 'Queue Position Info')])
    t.check(step, 'probe-c\'s request after the split is answered by mcvideo-south itself (a new general transmission '
            'control and a basic transmission control instance for probe-c)',
            R('6.5.4.16/p1/1.', '6.5.5.3.11/p1/1.', '6.5.5.3.11/p1/2.', '6.5.5.3.11/p1/3.'),
            c2 is not None and answer2 is not None and not up2, 'an answer from mcvideo-south, nothing on the link',
            f'{answer2["msg"].name if answer2 else "no answer"}; {len(up2)} on the link')
    at_split_c = [e['msg'].name for e in v.sent_to(P['C'], after=split_at - 0.1, before=split_at + 1)]
    at_split_b = [e['msg'].name for e in v.sent_to(P['B'], after=split_at - 0.1, before=split_at + 1)]
    if permitted:
        t.check(step, 'probe-b held the transmission (G: Transmit Taken): probe-c enters \'U: not permitted and '
                'Transmit Taken\': no Transmission Idle, its request is not granted', R('6.5.5.3.11/p1/5.'),
                'Transmission Idle' not in at_split_c and answer2 is not None
                and answer2['msg'].name != 'Transmission Granted',
                'no Idle to probe-c; its request queued or rejected',
                f'at the split to probe-c {at_split_c}; its request: {answer2["msg"].name if answer2 else "none"}',
                'src/server/non_controlling.cpp link_gone: a new arbitrator in Transmit Idle, a Transmission Idle '
                'to every client')
        b_rtp_after = [n for n in ('b-split-0', 'b-split-1')]
        s0, _, _ = sent_rtp(r, b_rtp_after[0])
        _, s1, _ = sent_rtp(r, b_rtp_after[-1])
        fwd = v.rtp(v.ip, v.server_ip, dport=P['C_video'], after=(s0 or 1e12), before=(s1 or 0) + 0.3)
        revoked = [e for e in v.sent_to(P['B'], 'Transmission Revoked', after=split_at - 0.1)]
        t.check(step, 'probe-b, permitted, stays permitted (\'U: permitted\'): no Idle or Revoked, its video still '
                'goes to probe-c', R('6.5.5.4.8/p1/4.'), 'Transmission Idle' not in at_split_b and not revoked
                and len(fwd) >= 40, 'no Idle, no Revoked; its video at probe-c',
                f'to probe-b at the split {at_split_b}, revoked {len(revoked)}, video to probe-c {len(fwd)} packets',
                'src/server/non_controlling.cpp link_gone: the new arbitrator starts in Transmit Idle')
        to_b = [e['msg'].name for e in v.sent_to(P['B'], after=split_at - 0.1)]
        t.check(step, 'probe-b\'s transmission control after the split is mcvideo-south\'s own (a basic transmission '
                'control instance in place of its participant interface): it answers probe-b itself, nothing goes '
                'on the link', R('6.5.5.4.8/p1/1.', '6.5.5.4.8/p1/2.', '6.5.5.4.8/p1/3.'), bool(to_b) and not up2,
                'messages to probe-b from mcvideo-south after the split, none on the link',
                f'to probe-b {to_b}; on the link {len(up2)}')
    else:
        t.check(step, 'nobody held the transmission (G: Transmit Idle): probe-c enters \'U: not permitted and '
                'Transmit Idle\': its request is granted', R('6.5.5.3.11/p1/4.'),
                answer2 is not None and answer2['msg'].name == 'Transmission Granted', 'Transmission Granted',
                answer2['msg'].name if answer2 else 'none')


@case('MV.nc.6', 'A call of south joined to a temporary group session and split again while nobody transmits: the '
                 'clients of south enter \'U: not permitted and Transmit Idle\'')
def _(t):
    name = 'temp-merge'
    tgi = gid(t, name)
    quiet_south(t)
    rg = Regroup(t, name, 7, t.lab.mcvideo_id('probe-b'))
    rg.start()
    steps, _ = merge_steps(t, tgi, [], [])
    steps += [
        S.tc('b-rel', 'bcall', 'Transmission Release', ua='B'),
        S.wait(3),
        tc('c-req', 'C', 'Transmission Request', [('Transmission Priority', 1)]),
        S.wait(1),
        tc('c-rel', 'C', 'Transmission Release'),
        S.wait(8),
        tc('c-req2', 'C', 'Transmission Request', [('Transmission Priority', 1)]),
        tcw('c-granted', 'C', 'Transmission Granted', timeout=3),
        tc('c-rel2', 'C', 'Transmission Release'),
        S.wait(1),
        S.bye('b-bye', 'bcall', ua='B'),
    ]
    try:
        r = t.run(uas={'A': dict(user='probe-a', affiliate=[gid(t, 'north')]), 'B': dict(user='probe-b'),
                       'C': dict(user='probe-c')}, steps=steps, timeout=400)
    finally:
        rg.join(40)
        if formed(t, tgi):
            xcap(t, f'temporary-delete {name}')
    v = View(t)
    dump_merge(t, v, tgi)
    merge_split_checks(t, r, v, rg, tgi, permitted=False)


# ------------------------------------------------------------------------------
@case('MV.nc.7', 'Group dynamic data of south from its owning server (mcvideo-south) for a client served by '
                 'mcvideo-server: the group information entry lists the affiliated users and their clients')
def _(t):
    from mcv_cases_mgmt import FILTER, gdd_filter, notifies
    south = gid(t, 'south')
    quiet_south(t, 30)
    r = t.run(uas={'B': dict(user='probe-b'), 'C': dict(user='probe-c')}, steps=[
        S.subscribe('c-own', 'presence', 'sip:mcvideo@mcx.test', ua='C'),
        S.subscribe('gdd', 'presence', 'sip:mcvideo@mcx.test', ua='C', expires='4294967295',
                    parts=[[VIDEO_INFO, S.info(None, south)], [FILTER, gdd_filter()]]),
        S.wait(1.5),
    ] + south_affiliation(t, ('B',)) + [
        S.wait(2),
        S.request('unsub', 'SUBSCRIBE', dialog='gdd', ua='C', headers={'Event': 'presence', 'Expires': '0'}),
        S.wait(0.5),
    ])
    v = View(t)
    b_id = r.ua('B').get('mcvideo_id')
    b_client = r.ua('B').get('client_id')
    at_south = [m for m in v.requests('SUBSCRIBE') if FILTER in (m.get('body') or '') or 'simple-filter' in
                (m.get('body') or '')]
    seen = notifies(r, 'C', 'gdd')
    pub = (r.final('b-aff') or {}).get('time', 0)
    later = [m for m in seen if m['time'] >= pub and b_id in (m.get('body') or '')]
    body = later[-1]['body'] if later else ''
    pidf = part(later[-1], 'application/pidf+xml') if later else ''
    pidf = pidf or body
    from_south = [m for m in v.requests('NOTIFY') if 'mcvideo-south' in header(m, 'via') and b_id in (m.get('body') or '')
                  and f'entity="{south}"' in (m.get('body') or '')]
    step = 'probe-c (served by mcvideo-server) subscribes to the dynamic data of south; probe-b affiliates to south'
    t.check(step, 'the subscription reaches the server owning south (mcvideo-south), is accepted, and mcvideo-south '
            'notifies the change', 'TS 24.281 8.2.2.2.16; TS 24.281 8.2.2.3.9',
            r.status('gdd') == 200 and bool(at_south) and bool(from_south),
            '200, SUBSCRIBE seen at mcvideo-south, its NOTIFY naming probe-b',
            f'{r.status("gdd")}, {len(at_south)} SUBSCRIBE at mcvideo-south, {len(from_south)} NOTIFY from it')
    t.check(step, 'mcvideo-south keeps a group information entry for south: the NOTIFY after the change lists '
            'probe-b as an affiliated user of south', RV('8.2.2.3.2/p1', '8.2.2.3.2/p2/1)', '8.2.2.3.2/p2/3)',
                                                      '8.2.2.3.2/p3/1)', '8.2.2.3.10/p1/1)a)', '8.2.2.3.10/p1/1)b)'),
            bool(later) and south in pidf, f'a NOTIFY for {south} naming {b_id}',
            f'{len(seen)} NOTIFY, {len(later)} naming probe-b')
    t.check(step, 'the user entry holds probe-b\'s client and an expiration time (the "expires" attribute)',
            RV('8.2.2.3.2/p3/2)', '8.2.2.3.2/p3/3)', '8.2.2.3.2/p4/1)'),
            bool(later) and (b_client or '') in pidf and re.search(r'expires="[^"]+"', pidf) is not None,
            f'client {b_client} and expires=', pidf[:600] if later else 'no NOTIFY')


# ------------------------------------------------------------------------------
@case('MV.nc.8', 'A call on the temporary group from a constituent group of another server: its non-controlling '
                 'function authorises a member of south and refuses a non-member')
def _(t):
    quiet_south(t, 60)
    south = gid(t, 'south')
    assoc_south = f'<associated-group-id>{south}</associated-group-id>'
    with Temporary(t, 'temp-new') as tgi:
        r = t.run(uas={'A': dict(user='probe-a', affiliate=[gid(t, 'north'), tgi]), 'B': dict(user='probe-b')}, steps=[
            S.subscribe('b-own', 'presence', 'sip:mcvideo@mcx.test', ua='B'),
            aff_publish('b-aff', 'B', [south, tgi], f'nc8-b-{int(time.time())}'),
            S.wait(1.5),
            S.group_call('bcall', tgi, ua='B', info_extra=assoc_south),
            S.wait(2),
            # probe-b subscribes to the conference event package of its session at mcvideo-south.
            S.subscribe('b-sub', 'conference', '{{target:bcall}}', ua='B', parts=[[VIDEO_INFO, S.info(None, tgi)]],
                        accept='application/conference-info+xml', headers={'Accept-Contact': [ICSI_AC, VIDEO_AC]}),
            S.wait(3),
            S.bye('b-bye', 'bcall', ua='B', optional=True),
            S.wait(2),
            S.group_call('acall', tgi, info_extra=assoc_south),
            S.wait(2),
        ])
        v = View(t)
    b_id = t.lab.mcvideo_id('probe-b')
    a_id = t.lab.mcvideo_id('probe-a')
    seen = lambda who: [m for m in v.requests('INVITE') if info_elements(m).get('mcvideo-calling-user-id') == who
                        and info_elements(m).get('mcvideo-request-uri') == tgi]
    t.check('probe-b, a member of south, calls the temporary group with <associated-group-id> south',
            'the call goes through mcvideo-south, the non-controlling function of south, which authorises it',
            RV('6.3.5.4/p2'), bool(seen(b_id)) and r.status('bcall') == 200, '200 (OK), INVITE seen at mcvideo-south',
            f'{r.status("bcall")} {r.reason("bcall") if hasattr(r, "reason") else ""}; '
            f'{len(seen(b_id))} INVITE at mcvideo-south',
            'TS 24.281 9.2.1.5.5 (the constituent\'s non-controlling function) is done for MCPTT only: '
            'src/server/non_controlling.cpp constituent_function')
    step = ('probe-b subscribes to the conference event package of the call mcvideo-south placed on the temporary group '
            '(TS 24.281 clause 9.2.3.5.3)')
    link = next((m for m in v.requests('INVITE') if 'mcvideo-south' in header(m, 'via')
                 and info_elements(m).get('mcvideo-calling-user-id') == b_id), None)
    link_ok = v.response(link)
    focus = re.search(r'<([^>]+)>', header(link_ok, 'contact') if link_ok else '')
    up = [m for m in v.requests('SUBSCRIBE') if 'mcvideo-south' in header(m, 'via')
          and header(m, 'event') == 'conference' and info_elements(m).get('mcvideo-request-uri') == tgi]
    t.check(step, 'probe-b\'s SUBSCRIBE is accepted', RV('9.2.3.5.1/p2/2)'), r.status('b-sub') == 200, 200,
            r.status('b-sub'))
    t.check(step, 'on the first subscription of a client mcvideo-south subscribes to the controlling function at the '
            'session identity of the controlling function\'s 200 (OK)', RV('9.2.3.5.3/p1/1)', '9.2.3.5.3/p1/2)'),
            bool(up) and bool(focus) and up[0]['line'].split()[1] == focus[1],
            f'SUBSCRIBE {focus[1] if focus else "<session identity>"}',
            f'{len(up)} SUBSCRIBE: {[m["line"].split()[1] for m in up]}',
            'a call the non-controlling function placed itself (clause 9.2.1.5.5): the session identity is the Contact '
            'of the 200 (OK) to its INVITE (src/server/non_controlling.cpp link_confirmed)')
    t.check(step, '<mcvideo-request-uri> the temporary group, <mcvideo-calling-group-id> the constituent group',
            RV('9.2.3.5.3/p1/7)a)', '9.2.3.5.3/p1/7)b)'),
            bool(up) and info_elements(up[0]).get('mcvideo-calling-group-id') == south,
            f'{tgi}, {south}', info_elements(up[0]) if up else None)
    t.check(step, 'the controlling function accepts it', RV('9.2.3.4.1/p2/2)'),
            bool(up) and v.response(up[0]) is not None, '200 (OK)', bool(up) and v.response(up[0]) is not None)
    t.check('probe-a, not a member of south, calls the temporary group with <associated-group-id> south',
            'mcvideo-south, the non-controlling function of south, does not authorise it', RV('6.3.5.4/p2#2'),
            bool(seen(a_id)) and r.status('acall') == 403, '403 from mcvideo-south',
            f'{r.status("acall")}; {len(seen(a_id))} INVITE at mcvideo-south')


# ------------------------------------------------------------------------------
# 'P: Releasing' (TS 24.581 clause 6.5.5.5.3 step 6): mcvideo-south enters it and removes the interface (session
# release step 2) in one handling of the BYE (user decision 2026-12-17: verified by probe). The evidence is what the
# state means: after the BYE nothing more goes to the client (control, video) and nothing it sends is taken, while
# the session goes on for the others.
@case('MV.nc.9', "'P: Releasing' at the non-controlling function: a client of south that left gets no transmission "
                 'control and no video any more and its requests go nowhere, while the session goes on')
def _(t):
    with Temporary(t, 'temp-new') as tgi:
        r = t.run(uas=uas(t, tgi), steps=call_steps(t, tgi) + [
            tc('b-req', 'B', 'Transmission Request', [('Transmission Priority', 1)]),
            tcw('b-granted', 'B', 'Transmission Granted'),
            rtp('b-rtp', 'B', 25),
            tc('b-rel', 'B', 'Transmission Release'),
            tcw('b-idle', 'B', 'Transmission Idle'),
            S.wait(0.5),
            S.bye('b-bye', 'b-inv', ua='B'),
            S.wait(1),
            tc('b-req2', 'B', 'Transmission Request', [('Transmission Priority', 1)]),
            S.wait(1.5),
            S.tc('a-req', 'call', 'Transmission Request', [('Transmission Priority', 1)]),
            S.tc_wait('a-granted', 'call', 'Transmission Granted', timeout=4),
            S.rtp('call', count=25, ssrc='granted', name='a-rtp'),
            S.tc('a-rel', 'call', 'Transmission Release'),
            S.wait(1.5),
        ])
        v = View(t)
        dump_tc(t, v)
    P = ports_of(t, v, tgi)
    t.check('probe-b asks and is granted through mcvideo-south, then releases', 'plumbing: its interface works',
            'TS 24.581 6.5.5.3.5', r.tc_of('b-granted') is not None and r.tc_of('b-idle') is not None,
            'Transmission Granted, Transmission Idle', (bool(r.tc_of('b-granted')), bool(r.tc_of('b-idle'))))

    step = "probe-b leaves (BYE to mcvideo-south); then sends a Transmission Request; probe-a (north) transmits"
    bye = [m for m in v.requests('BYE') if 'mcvideo-server' in header(m, 'via')
           and header(m, 'call-id') == header(v.invite_to(t.lab.mcvideo_id('probe-b')), 'call-id')]
    bt = bye[0]['time'] if bye else None
    b_req2 = (r.tc(ua='B', direction='out', msg='Transmission Request') or [{}, {}])[-1].get('t')
    a_t = (r.tc(ua='A', direction='out', msg='Transmission Request') or [{}])[-1].get('t') or 1e12
    up = v.sent_to(P['link'], 'Transmission Request', after=(b_req2 or 1e12) - 0.05, before=a_t - 0.05)
    at_b = [e.get('msg') for e in r.tc(ua='B') if bt and e['t'] > bt + 0.05]
    tc_b = v.sent_to(P['B'], after=(bt or 1e12) + 0.05)
    a0, a1, _ = sent_rtp(r, 'a-rtp')
    rtp_b = v.rtp(v.ip, v.server_ip, dport=P['B_video'], after=(bt or 1e12) + 0.05)
    rtp_c = v.rtp(v.ip, v.server_ip, dport=P['C_video'], after=(a0 or 1e12) - 0.2, before=(a1 or 0) + 0.5)
    tc_c = v.sent_to(P['C'], after=a_t - 0.2)
    t.check(step, "probe-b's transmission participant interface is in 'P: Releasing': no transmission control and no "
            "video to probe-b after its BYE, its Transmission Request goes nowhere and is not answered; probe-c still "
            "gets the notification and probe-a's video", R('6.5.5.5.3/p1/6.'),
            bt is not None and b_req2 is not None and not up and not at_b and not tc_b and not rtp_b
            and len(rtp_c) >= 20 and bool(tc_c),
            'probe-b: nothing; probe-c: transmission control and about 25 RTP packets',
            f'BYE {"seen" if bt else "not seen"}; probe-b request upstream {len(up)}, at probe-b {at_b}, control to '
            f'probe-b {[e["msg"].name for e in tc_b]}, RTP to probe-b {len(rtp_b)}; probe-c control '
            f'{[e["msg"].name for e in tc_c]}, RTP {len(rtp_c)}',
            'the interface is removed at once (session release step 2 in the same BYE handling); the state shows only '
            'in what mcvideo-south no longer does')
