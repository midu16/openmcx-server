#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Active MCPTT server probe, family floor, route nc (imported by mcp_cases_floor.py): the floor control of the
non-controlling MCPTT function of a constituent group of a temporary group (TS 24.380 clause 6.5) and of the
controlling function towards it, judged from crafted UAs and the floor control at mcptt-south. Lab: lab-mcpp.sh
--temporary-merge (lab-mcpp-nc, project mcppn): mcptt-server controls north (alice, bob, probe-a) and the temporary
groups and is the participating function of every user; mcptt-south controls south (client-c, client-d, probe-b,
probe-c, probe-n). A temporary group of north and south is formed by client-a (XCAP temporary-create, as
temporary_group_merge_scenario.py does); probe-a calls it at mcptt-server, which invites south through mcptt-south
(TS 24.379 clause 10.1.1.4.1.2); mcptt-south invites probe-b and probe-c and relays their floor control (TS 24.380
clause 6.5) to the floor control server at mcptt-server. The floor control and media at mcptt-south are read from
its own capture (t.floor_capture('mcptt-south'), Probe.extra_media), its SIP from t.sip_capture('mcptt-south').

Ports of the MCVideo cases MV.nc.1-6 and MV.nc.9 (mcv_cases_nc.py) to MCPTT: MP.floor.101-107. Each records one 'na'
check on another lab (on_lab).

Specifications: TS 24.380 V19.2.0 (Rel-19), TS 24.379 V19.7.0 (Rel-19).
"""

import json
import re
import struct
import threading
import time

from mcp_cases_floor import AMR_WB, R, at, cause, fmtp, got, names, on_lab, sent_rtp
from mcv_probe import MCPTT_INFO, SDP, S, case, header, part, pcap_udp, sdp_media, tc_field, xml_root

NORTH_SERVER, SOUTH_SERVER = 'mcptt-server', 'mcptt-south'
PSI = 'sip:mcptt@mcx.test'
FLOOR_MIME = 'application/vnd.3gpp.mcptt-floor-request+xml'
USERS = {'A': 'probe-a', 'B': 'probe-b', 'C': 'probe-c', 'N': 'probe-n'}
DLG = {'A': 'call', 'B': 'b-inv', 'C': 'c-inv', 'N': 'n-inv'}
QUEUE = 'mc_floor_ssrc={{tc_ssrc}};mc_queueing'
IMPLICIT = 'mc_floor_ssrc={{tc_ssrc}};mc_queueing;mc_implicit_request'
# A crafted Track Info field (TS 24.380 clause 8.2.3.13) a client puts in its own request, as a client behind a further
# non-controlling function would have it: Queueing Capability 1, Participant Type "PROB", reference 42. The
# non-controlling function appends its own reference (clause 6.5.4.2), so the answers come back with two references
# and it must remove only the last one (the "more than one <Participant Reference>" items).
CRAFTED = (bytes([1, 4]) + b'PROB' + struct.pack('>I', 42)).hex()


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


def quiet_south(t, timeout=120):
    """Wait until a call of south left by an earlier case has ended and no group is regrouped."""
    until(lambda: not call_on(t, SOUTH_SERVER, gid(t, 'south'))
          and not (status(t, SOUTH_SERVER).get('regrouped_groups') or {}), timeout)


class Temporary:
    """A temporary group of north and south for the case (formed by client-a, torn down at the end)."""

    def __init__(self, t, name='temp-new'):
        self.t, self.name, self.tgi = t, name, gid(t, name)

    def __enter__(self):
        quiet_south(self.t)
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


def assoc(t):
    """<associated-group-id> north: the constituent group probe-a calls the temporary group from."""
    return f'<associated-group-id>{gid(t, "north")}</associated-group-id>'


def affiliation(name, ua, groups):
    """An affiliation PUBLISH of the UA (TS 24.379 clause 9.2.1.2) for the groups."""
    pidf = ('<?xml version="1.0"?><presence xmlns="urn:ietf:params:xml:ns:pidf" '
            'xmlns:mc="urn:3gpp:ns:mcpttPresInfo:1.0" entity="{{mcptt_id}}"><tuple id="{{client_id}}"><status>'
            + ''.join(f'<mc:affiliation group="{g}"/>' for g in groups)
            + f'</status></tuple><mc:p-id>{name}-{int(time.time() * 1000)}</mc:p-id></presence>')
    return S.publish(name, 'presence', [[MCPTT_INFO, S.info(None, '{{mcptt_id}}')], ['application/pidf+xml', pidf]],
                     ua=ua)


def south_affiliation(t, south=('B', 'C')):
    """The affiliation of the south probes to south as the real client makes it: a subscription to its own
    affiliation status, then the PUBLISH; mcptt-server, their participating function, passes it to mcptt-south."""
    steps = []
    for n in south:
        steps += [S.subscribe(f'{n.lower()}-own', 'presence', PSI, ua=n),
                  affiliation(f'{n.lower()}-aff', n, [gid(t, 'south')])]
    return steps + [S.wait(1.5)]


def uas(t, tgi=None, south=('B', 'C')):
    users = {'A': dict(user='probe-a', affiliate=[gid(t, 'north')] + ([tgi] if tgi else []))}
    for n in south:
        users[n] = dict(user=USERS[n])
    import mcv_keys
    if mcv_keys.lab_kms(t.lab) is not None:
        # the protected lab: each client's CSK (XPK) for its participating function (the floor control and the
        # protected XML of its calls)
        for ua in users.values():
            ua['csk'] = mcv_keys.csk_for(t.lab, ua['user']).upload
    return users


UA_SRTCP = False  # mcv_sip.py has no SRTCP: MP.floor.109


def call_steps(t, tgi, south=('B', 'C'), fmtp_a=QUEUE, profile=None):
    """probe-a calls the temporary group; mcptt-south invites the south probes (auto answer). [profile]: the media
    profile of the offer and the answers (RTP/SAVP for protected media)."""
    sdp = {'fmtp': fmtp_a, **({'profile': profile} if profile else {})}
    rules = [S.rules(n, dict(method='INVITE', status=200, sdp=True, sdp_options={'profile': profile}))
             for n in south] if profile else []
    steps = south_affiliation(t, south) + rules + [S.group_call('call', tgi, info_extra=assoc(t), sdp=sdp)]
    for n in south:
        steps.append(S.expect(DLG[n], 'INVITE', ua=n, timeout=12))
    return steps + [S.wait(2)]


def fl(name, ua, msg, fields=(), dialog=None, **kw):
    return S.floor(name, dialog or DLG[ua], msg, fields, ua=ua, **kw)


def fw(name, ua, msg, timeout=4, dialog=None, **kw):
    return S.floor_wait(name, dialog or DLG[ua], msg, ua=ua, timeout=timeout, **kw)


def req(name, ua, priority=5, extra=(), dialog=None, **kw):
    return fl(name, ua, 'Floor Request', [('Floor Priority', priority)] + list(extra), dialog=dialog, **kw)


def rtp(name, ua, count=25, ssrc='granted', dialog=None, interval=0.02, **kw):
    if ssrc is not None:
        kw['ssrc'] = ssrc
    kw.setdefault('payload_hex', AMR_WB)  # a valid AMR-WB frame: the server drops malformed audio
    return S.rtp(dialog or DLG[ua], ua=ua, kind='audio', count=count, interval=interval, name=name, **kw)


def first(entries):
    return entries[0] if entries else None


def track_refs(raw):
    """The <Participant Reference> values of a Track Info field value (bytes): [int]."""
    if raw is None or len(raw) < 2:
        return None
    start = 2 + (raw[1] + 3) // 4 * 4
    return [struct.unpack('>I', raw[k:k + 4])[0] for k in range(start, len(raw) - 3, 4)]


def ua_refs(entry):
    """The Track Info references of a crafted UA's floor entry (None without a Track Info field)."""
    for f in (entry or {}).get('fields', []):
        if f[0] == 'Track Info':
            return track_refs(bytes.fromhex(f[2]))
    return None


def ua_fields(entry):
    return {f[0]: f[1] for f in (entry or {}).get('fields', [])}


def fields_of(entry):
    """{field name: value} of a capture entry's message."""
    return {f.name: f.value for f in entry['msg'].fields} if entry else {}


def refs_of(entry):
    f = entry['msg'].field('Track Info') if entry else None
    return track_refs(f.raw) if f else None


def info_elements(m):
    root = xml_root(part(m, MCPTT_INFO)) if m else None
    out = {}
    if root is not None:
        for e in root.iter():
            name = e.tag.rsplit('}', 1)[-1]
            if name not in ('mcpttinfo', 'mcptt-Params', 'mcpttURI', 'mcpttString', 'mcpttBoolean', 'anyExt'):
                out.setdefault(name, ''.join(e.itertext()).strip())
    return out


def code(m):
    try:
        return int(m['line'].split()[1]) if m and not m['request'] else None
    except (IndexError, ValueError):
        return None


class View:
    """The traffic at mcptt-south since the case began: its SIP (to and from mcptt-server, which is also the
    participating function of the probes) and its UDP (floor control and media)."""

    def __init__(self, t):
        self.t = t
        self.sip = t.sip_capture(SOUTH_SERVER)
        self.tc = t.floor_capture(SOUTH_SERVER)
        path, self.ip = t.probe.extra_media[SOUTH_SERVER]
        self.server_ip = t.probe.server_ip
        self.udp = [p for p in pcap_udp(path) if p[0] >= t.started - 0.5]

    def requests(self, method, sent_by=None):
        return [m for m in self.sip if m['request'] and m['line'].split()[0] == method
                and (sent_by is None or sent_by in header(m, 'via'))]

    def response(self, request, status=200):
        if request is None:
            return None
        found = [m for m in self.sip if not m['request'] and header(m, 'call-id') == header(request, 'call-id')
                 and header(m, 'cseq') == header(request, 'cseq') and code(m) == status]
        return found[0] if found else None

    def link_invite(self, tgi):
        """The controlling function's INVITE to mcptt-south for south (the temporary group in the body), the last."""
        found = [m for m in self.requests('INVITE', NORTH_SERVER) if tgi in m['body']
                 and info_elements(m).get('mcptt-calling-group-id') == tgi]
        return found[-1] if found else None

    def invite_to(self, user_id):
        """mcptt-south's INVITE to a member of south (through its participating function), the last one."""
        found = [m for m in self.requests('INVITE', SOUTH_SERVER)
                 if user_id in m['line'] or info_elements(m).get('mcptt-request-uri') == user_id]
        return found[-1] if found else None

    def call_from(self, user_id):
        """The INVITE of a south client's own call of south (from its participating function), the last one."""
        found = [m for m in self.requests('INVITE', NORTH_SERVER)
                 if info_elements(m).get('mcptt-calling-user-id') == user_id]
        return found[-1] if found else None

    @staticmethod
    def port(m, media):
        found = [x for x in sdp_media(part(m, SDP)) if x['media'] == media] if m else []
        return found[0]['port'] if found else None

    def client_port(self, user_id, media='application'):
        """The port of a member's leg at its participating function (the SDP answer to mcptt-south's INVITE)."""
        return self.port(self.response(self.invite_to(user_id)), media)

    def sent_to(self, port, msg=None, after=0.0, before=float('inf')):
        return [e for e in self.tc if e['direction'] == 'from server' and e['peer'] == f'{self.server_ip}:{port}'
                and (msg is None or e['msg'].name == msg) and after <= e['time'] <= before]

    def received_from(self, port, msg=None, after=0.0, before=float('inf')):
        return [e for e in self.tc if e['direction'] == 'to server' and e['peer'] == f'{self.server_ip}:{port}'
                and (msg is None or e['msg'].name == msg) and after <= e['time'] <= before]

    def rtp(self, src_ip, dst_ip, dport=None, after=0.0, before=float('inf')):
        """RTP packets (not RTCP) in the capture at mcptt-south: [(time, ssrc)]."""
        out = []
        for stamp, src, _, dst, dp, payload in self.udp:
            if src != src_ip or dst != dst_ip or (dport and dp != dport):
                continue
            if not after <= stamp <= before or len(payload) < 12 or payload[0] >> 6 != 2 or 200 <= payload[1] <= 204:
                continue
            out.append((stamp, struct.unpack('>I', payload[8:12])[0]))
        return out


def ports(t, v, tgi, b_call=False):
    """Ports at mcptt-server: the link (floor control, audio), and each south probe's leg (invited by mcptt-south, or
    its own call of south)."""
    link = v.link_invite(tgi)
    out = dict(link=v.port(link, 'application'), link_audio=v.port(link, 'audio'))
    for n in ('B', 'C'):
        uid = t.lab.mcptt_id(USERS[n])
        m = v.call_from(uid) if (b_call and n == 'B') else v.response(v.invite_to(uid))
        out[n], out[n + '_audio'] = v.port(m, 'application'), v.port(m, 'audio')
    return out


def dump(t, v, P):
    """The floor control and SIP at mcptt-south, one line per message, beside the verdict (fc-south.txt)."""
    who = {P.get('link'): 'link', P.get('B'): 'probe-b', P.get('C'): 'probe-c'}
    lines = []
    for e in v.tc:
        port = int(e['peer'].rsplit(':', 1)[1])
        m = e['msg']
        lines.append(f"{e['time']:.3f} {'->' if e['direction'] == 'from server' else '<-'} {who.get(port, e['peer']):8} "
                     f"{m.name}{' [ack]' if m.ack_requested else ''} " + ' '.join(
                         f"{f.name}={track_refs(f.raw) if f.name == 'Track Info' else f.value}" for f in m.fields))
    for m in v.sip:
        if m['request'] and m['line'].split()[0] in ('INVITE', 'BYE', 'INFO', 'ACK'):
            lines.append(f"{m['time']:.3f} SIP {m['line'][:90]} via {header(m, 'via')[:40]}")
    lines.sort()
    directory = t.probe.out_dir / t.case.id
    directory.mkdir(parents=True, exist_ok=True)
    (directory / 'fc-south.txt').write_text('\n'.join(lines) + '\n')


def rtp_at(t, r, ua, dialog, start, end):
    """The RTP packets mcptt-server sent to a UA's audio port of a dialog in [start, end] (capture at mcptt-server)."""
    u = r.ua(ua)
    key = (u.get('names') or {}).get(dialog, dialog)
    port = (((u.get('dialogs') or {}).get(key) or {}).get('media') or {}).get('audio')
    out = []
    for stamp, src, _, dst, dport, payload in pcap_udp(t.probe.media_pcap):
        if src != t.probe.server_ip or dst != u.get('ip') or dport != port or not start <= stamp <= end:
            continue
        if len(payload) >= 12 and payload[0] >> 6 == 2 and not 200 <= payload[1] <= 204:
            out.append(stamp)
    return out


def out_at(r, ua, msg, after=0.0):
    """The time of the UA's first sent floor message of a name after a time."""
    e = first([e for e in r.tc(ua=ua, direction='out', msg=msg) if e['t'] >= after])
    return e['t'] if e else None


def seq_ok(entries):
    """The Message Sequence Numbers of a client's Floor Idle / Floor Taken messages go up by one."""
    values = [tc_field(e, 'Message Sequence Number') for e in entries]
    values = [x for x in values if isinstance(x, int)]
    return len(values) >= 2 and all(b == (a + 1) % 65536 for a, b in zip(values, values[1:])), values


# ------------------------------------------------------------------------------
@case('MP.floor.101', 'A call on a temporary group reaches south through its non-controlling function: the fmtp '
                      'attributes of its offer and answer, no mc_granted for the implicit request, the Floor Taken '
                      'and Floor Idle of the controlling function relayed to each client without acknowledgement '
                      'and with the local Message Sequence Number')
def _(t):
    if not on_lab(t, 'nc'):
        return
    with Temporary(t) as tgi:
        r = t.run(uas=uas(t, tgi), steps=call_steps(t, tgi, fmtp_a=IMPLICIT) + [
            fw('a-granted', 'A', 'Floor Granted', timeout=6),
            rtp('a-rtp', 'A', 50),
            S.wait(1),
            fl('a-rel', 'A', 'Floor Release'),
            S.wait(2),
            fl('a-req2', 'A', 'Floor Request', [('Floor Priority', 5)]),
            fw('a-granted2', 'A', 'Floor Granted', timeout=4),
            S.wait(1),
            fl('a-rel2', 'A', 'Floor Release'),
            S.wait(2),
            S.bye('bye', 'call'),
            S.wait(1.5),
        ], timeout=300)
        v = View(t)
    P = ports(t, v, tgi)
    dump(t, v, P)
    b_id, c_id = t.lab.mcptt_id('probe-b'), t.lab.mcptt_id('probe-c')
    link = v.link_invite(tgi)
    link_ok = v.response(link)
    inv_b, inv_c = v.invite_to(b_id), v.invite_to(c_id)
    setup = (f'call {r.status("call")}; INVITE to south {bool(link)} answered {bool(link_ok)}; INVITE to probe-b '
             f'{bool(inv_b)}, probe-c {bool(inv_c)}')
    step = 'the SDP of the non-controlling function (mcptt-south)'
    t.check(step, 'the controlling function offers mc_queueing on the link and the non-controlling function offers '
            'it to each client it invites', R('14.2.2/p3'),
            'mc_queueing' in fmtp(link) and all('mc_queueing' in fmtp(m) for m in (inv_b, inv_c)),
            'mc_queueing in the link offer and in both offers to the clients',
            f'link {fmtp(link)}; to probe-b {fmtp(inv_b)}; to probe-c {fmtp(inv_c)}; {setup}')
    t.check(step, 'the non-controlling function answers mc_queueing on the link', R('14.3.2/p3'),
            'mc_queueing' in fmtp(link) and 'mc_queueing' in fmtp(link_ok), 'mc_queueing in the 200 (OK) of the link',
            f'{fmtp(link_ok)}')
    pri = [fmtp(m).get('mc_priority') for m in (inv_b, inv_c)]
    t.check(step, 'the non-controlling function puts mc_priority (the <user-priority> of the invited member) in its '
            'offer to each client', R('14.2.3/p2'), all(isinstance(p, str) and p.isdigit() for p in pri),
            'mc_priority=<n> in both offers', f'probe-b {pri[0]}, probe-c {pri[1]}',
            'the value is the member\'s <user-priority> of operations-south (default when the document has none)')
    final = r.final('call')
    t.check('the controlling function answers probe-a', 'the implicit floor request of a temporary group session is '
            'not granted in the SDP answer (no mc_granted); the floor is granted with a Floor Granted',
            R('14.3.4/p1/2.'), final is not None and 'mc_granted' not in fmtp(final) and r.tc_of('a-granted') is not None,
            'no mc_granted; Floor Granted to probe-a', f'fmtp {fmtp(final)}; Floor Granted {bool(r.tc_of("a-granted"))}')

    step = 'the controlling function\'s Floor Taken and Floor Idle on the link, relayed to every client'
    link_in = [e for e in v.received_from(P['link']) if e['msg'].name in ('Floor Taken', 'Floor Idle')]
    taken_up = first([e for e in link_in if e['msg'].name == 'Floor Taken'])
    idle_up = first([e for e in link_in if e['msg'].name == 'Floor Idle'])
    link_ok_t = link_ok['time'] if link_ok else 1e12
    t.check(step, 'the link in \'U: not permitted and initiating\' gets the Floor Taken of probe-a\'s grant once mcptt-'
            'south answered (S: Floor Taken forwarded; the link enters \'U: not permitted and Floor Taken\', from '
            'which the later Floor Idle reaches it)', R('6.3.5.10.3/p1/1.', '6.3.5.10.3/p1/3.', '24.379@19.7.0:10.1.1.4.1.2/p4/1)',
                                                        '24.379@19.7.0:10.1.1.5.2.2/p1/13)', '24.379@19.7.0:10.1.1.5.2.2/p5/3)'),
            taken_up is not None and taken_up['time'] >= link_ok_t - 0.05 and idle_up is not None,
            'Floor Taken on the link after its 200 (OK), then Floor Idle',
            f'Taken {taken_up and round(taken_up["time"] - link_ok_t, 2)} s after the 200, Idle {bool(idle_up)}')
    t.check(step, 'the Floor Idle the controlling function sends on the link carries a Track Info field',
            R('8.2.8/p19'), idle_up is not None and refs_of(idle_up) is not None, 'Track Info in the Floor Idle',
            f'{fields_of(idle_up) if idle_up else "no Floor Idle on the link"}',
            'TS 24.380 clause 6.5.4.8 NOTE 1 has a Floor Idle to all clients without a Track Info field, which the '
            'controlling function sends here (src/mcptt/floor_control.cpp send_floor_notice)')
    for n in ('B', 'C'):
        mine = [e for e in r.tc(ua=n) if e.get('msg') in ('Floor Taken', 'Floor Idle')]
        taken = first([e for e in mine if e['msg'] == 'Floor Taken'])
        idle = first([e for e in mine if e['msg'] == 'Floor Idle'])
        user = USERS[n]
        t.check(step, f'{user} gets a floor state as soon as it joined (its floor participant interface, the '
                'session\'s Message Sequence Number, the actions of clause 6.5.4/6.5.5)',
                R('6.5.2.2/p1/1.', '6.5.2.2/p1/2.', '6.5.2.2/p1/3.', '6.5.2.2/p2'), bool(mine),
                'a Floor Taken or Floor Idle at the client', names(mine)[:4])
        t.check(step, f'Floor Taken (no Track Info on the link) to {user}: acknowledgement bit 0, the received fields, '
                'the local Message Sequence Number', R('6.5.4.9/p1/2.', '6.5.4.9/p1/2.-1', '6.5.4.9/p1/2.-3',
                                                         '6.5.5.3.3/p1/1.', '6.5.5.3.3/p1/3.'),
                taken is not None and taken_up is not None and refs_of(taken_up) is None and not taken.get('ack_requested')
                and all(k in ua_fields(taken) for k in fields_of(taken_up) if k != 'Message Sequence Number'),
                'Floor Taken without ack bit, with every field of the link\'s Floor Taken',
                f'at {user}: {ua_fields(taken)} ack {taken.get("ack_requested") if taken else None}; on the link: '
                f'{fields_of(taken_up)}')
        t.check(step, f'Floor Idle (no Track Info on the link) to {user}: acknowledgement bit 0, the received fields',
                R('6.5.4.8/p1/2.', '6.5.4.8/p1/2.-1', '6.5.5.3.2/p1/1.', '6.5.5.3.2/p1/3.'),
                idle is not None and idle_up is not None and refs_of(idle_up) is None and not idle.get('ack_requested')
                and all(k in ua_fields(idle) for k in fields_of(idle_up) if k != 'Message Sequence Number'),
                'Floor Idle without ack bit, with every field of the link\'s Floor Idle',
                f'at {user}: {ua_fields(idle)} ack {idle.get("ack_requested") if idle else None}; on the link: '
                f'{fields_of(idle_up)}')
        ok, seqs = seq_ok(mine)
        t.check(step, f'the Message Sequence Number of each Floor Taken / Floor Idle to {user} is the local value '
                'increased by 1', R('6.5.4.8/p1/2.-2', '6.5.4.9/p1/2.-2', '6.5.4.9/p1/2.-4'), ok,
                'consecutive values', f'{names(mine)} {seqs}')
    acked = [e for e in link_in if e['msg'].ack_requested]
    acks = [e for e in v.sent_to(P['link'], 'Floor Ack')]
    if acked:
        good = all(any(fields_of(a).get('Source') == 3 and fields_of(a).get('Message Type') in (2, 5) for a in acks)
                   for _ in acked)
        t.check(step, 'a Floor Idle / Floor Taken on the link that asks for an acknowledgement is acknowledged by '
                'mcptt-south with Source 3 and the Message Type', R('6.5.4.8/p1/2.*2', '6.5.4.8/p1/2.*2#2',
                                                                    '6.5.4.9/p1/2.*2', '6.5.4.9/p1/2.*2#2'),
                good, 'Floor Ack Source 3, Message Type 2 / 5', [fields_of(a) for a in acks])
    else:
        t.check(step, 'the Floor Ack of mcptt-south for a Floor Idle / Floor Taken on the link that asks for one',
                R('6.5.4.8/p1/2.*2', '6.5.4.8/p1/2.*2#2', '6.5.4.9/p1/2.*2', '6.5.4.9/p1/2.*2#2'), 'unchecked',
                'a Floor Idle / Floor Taken with the acknowledgement bit on the link',
                f'{len(link_in)} on the link, none asks for an acknowledgement',
                'the controlling function asks none on a link (src/mcptt/floor_control.cpp send_floor_notice)')


# ------------------------------------------------------------------------------
@case('MP.floor.102', 'Floor control through the non-controlling function: a client of south granted and the others '
                      'told, its media up to the controlling function, its release; a north speaker\'s media down to '
                      'south; a queued request, its position and its cancel')
def _(t):
    if not on_lab(t, 'nc'):
        return
    with Temporary(t) as tgi:
        r = t.run(uas=uas(t, tgi), steps=call_steps(t, tgi) + [
            S.wait(1),
            req('b-req', 'B', 5),
            fw('b-granted', 'B', 'Floor Granted'),
            fl('b-ack', 'B', 'Floor Ack', [('Source', 0), ('Message Type', 1)]),
            rtp('b-rtp', 'B', 50),
            S.wait(0.5),
            fl('b-rel', 'B', 'Floor Release'),
            fw('b-idle', 'B', 'Floor Idle'),
            S.wait(1),
            req('a-req', 'A', 5),
            fw('a-granted', 'A', 'Floor Granted'),
            rtp('a-rtp', 'A', 50),
            req('b-req2', 'B', 5),
            fw('b-qpi', 'B', 'Floor Queue Position Info', timeout=3),
            fl('b-qpr', 'B', 'Floor Queue Position Request'),
            fw('b-qpi2', 'B', 'Floor Queue Position Info', timeout=3),
            fl('b-cancel', 'B', 'Floor Release'),
            S.wait(1),
            fl('a-rel', 'A', 'Floor Release'),
            S.wait(2.5),
            S.bye('bye', 'call'),
            S.wait(1.5),
        ], timeout=300)
        v = View(t)
    P = ports(t, v, tgi)
    dump(t, v, P)
    b_id, c_id = t.lab.mcptt_id('probe-b'), t.lab.mcptt_id('probe-c')
    b_req = out_at(r, 'B', 'Floor Request')
    step = 'probe-b asks for the floor: its Floor Request goes to the controlling function'
    up = first(v.sent_to(P['link'], 'Floor Request', after=(b_req or 1e12) - 0.05))
    ref_b = (refs_of(up) or [None])[-1]
    t.check(step, 'the Floor Request goes up on the link with probe-b\'s fields, a Track Info with its temporary '
            'identifier and its User ID', R('6.5.4.2/p1/1.', '6.5.4.2/p1/1.#2', '6.5.5.3.4/p1/1.', '6.5.5.3.4/p1/2.'),
            up is not None and fields_of(up).get('Floor Priority') is not None and refs_of(up) is not None
            and len(refs_of(up)) == 1 and fields_of(up).get('User ID') == b_id,
            f'Floor Priority, Track Info [ref], User ID {b_id}', fields_of(up) if up else 'none on the link')
    g_link = first(v.received_from(P['link'], 'Floor Granted', after=(b_req or 1e12) - 0.05))
    granted = r.tc_of('b-granted')
    t.check('the controlling function grants it', 'the Floor Granted on the link names probe-b\'s reference; probe-b '
            'gets it without the Track Info field', R('6.5.4.6/p1/1.', '6.5.5.3.5/p1/1.'),
            g_link is not None and refs_of(g_link) == [ref_b] and granted is not None and ua_refs(granted) is None,
            'link: Track Info [ref of probe-b]; probe-b: no Track Info',
            f'link {refs_of(g_link) if g_link else None}; at probe-b {ua_fields(granted) if granted else None}')
    gt = at(r, 'b-granted') or 1e12
    c_taken = first(got(r, 'C', gt - 0.5, gt + 2, 'Floor Taken'))
    t.check('the controlling function grants it', 'probe-c (another participant interface) gets a Floor Taken naming '
            'probe-b', R('6.5.4.6/p1/2.'), c_taken is not None
            and str(tc_field(c_taken, "Granted Party's Identity") or '').startswith(b_id),
            f"Floor Taken with Granted Party's Identity {b_id}", ua_fields(c_taken) if c_taken else 'none')
    ack_needed = bool(granted and granted.get('ack_requested'))
    b_ack = out_at(r, 'B', 'Floor Ack')
    ack_up = first(v.sent_to(P['link'], 'Floor Ack', after=(b_ack or 1e12) - 0.05, before=(b_ack or 0) + 1))
    if ack_needed:
        t.check('probe-b acknowledges the Floor Granted', 'the expected Floor Ack goes up with probe-b\'s Track Info',
                R('6.5.4.5/p1/1.', '6.5.4.5/p1/1.#2', '6.5.5.5.2/p1/1.', '6.5.5.5.2/p1/2.', '6.5.5.4.4/p1/2.'),
                ack_up is not None and (refs_of(ack_up) or [None])[-1] == ref_b, 'Floor Ack on the link, Track Info',
                fields_of(ack_up) if ack_up else 'none on the link')
    else:
        t.check('probe-b acknowledges the Floor Granted', 'a Floor Ack the participant interface does not expect '
                '(the Floor Granted asked none) does not go up', R('6.5.5.5.2/p1/1.', '6.5.5.5.2/p1/2.'),
                ack_up is None, 'nothing on the link', fields_of(ack_up) if ack_up else 'nothing on the link')
    s0, s1 = sent_rtp(r, 'b-rtp')
    up_rtp = v.rtp(v.ip, v.server_ip, dport=P['link_audio'], after=(s0 or 1e12) - 0.1, before=(s1 or 0) + 0.5)
    at_a = rtp_at(t, r, 'A', 'call', (s0 or 1e12) - 0.1, (s1 or 0) + 0.8)
    at_c = rtp_at(t, r, 'C', 'c-inv', (s0 or 1e12) - 0.1, (s1 or 0) + 0.8)
    t.check('probe-b talks', 'its media goes up to the controlling function (and on to probe-a), the participant '
            'interface stays in \'P: has permission\' (no Revoke)', R('6.5.4.13/p1/1.', '6.5.5.4.2/p1/1.',
                                                                      '6.5.5.4.2/p1/2.'),
            len(up_rtp) >= 40 and len(at_a) >= 40 and not got(r, 'B', s0 or 0, (s1 or 0) + 0.5, 'Floor Revoke'),
            'about 50 RTP packets on the link and at probe-a', f'link {len(up_rtp)}, probe-a {len(at_a)}, probe-c '
            f'{len(at_c)}')
    b_rel = out_at(r, 'B', 'Floor Release')
    rel_up = first(v.sent_to(P['link'], 'Floor Release', after=(b_rel or 1e12) - 0.05, before=(b_rel or 0) + 1))
    t.check('probe-b releases', 'the Floor Release goes up with probe-b\'s fields and Track Info',
            R('6.5.4.3/p1/1.', '6.5.4.3/p1/1.#2', '6.5.5.4.3/p1/1.', '6.5.5.4.3/p1/3.'),
            rel_up is not None and refs_of(rel_up) == [ref_b], 'Floor Release, Track Info [ref of probe-b]',
            fields_of(rel_up) if rel_up else 'none on the link')
    t.check('probe-b releases', 'the Floor Idle reaches probe-b (\'P: has permission\') and probe-c',
            R('6.5.5.4.5/p1/1.', '6.5.5.3.2/p1/1.'), r.tc_of('b-idle') is not None
            and bool(got(r, 'C', b_rel or 1e12, (b_rel or 0) + 2, 'Floor Idle')), 'Floor Idle at both',
            f'probe-b {bool(r.tc_of("b-idle"))}, probe-c {names(got(r, "C", b_rel or 1e12, (b_rel or 0) + 2))}')

    a_g = at(r, 'a-granted') or 1e12
    later = [e for e in v.received_from(P['link'], after=(b_rel or 1e12) + 0.05)
             if e['msg'].name in ('Floor Idle', 'Floor Taken')]
    t.check('probe-b releases', 'the controlling function keeps no Track Info of probe-b once the floor is idle: its '
            'Floor Idle and the later Floor Taken of probe-a on the link carry none',
            R('6.3.4.3.2/p1/1.', '6.3.5.3.2/p1/1.', '6.3.5.4.2/p1/1.'),
            any(e['msg'].name == 'Floor Idle' for e in later) and any(e['msg'].name == 'Floor Taken' for e in later)
            and all(refs_of(e) is None for e in later), 'Floor Idle and Floor Taken without Track Info',
            [(e['msg'].name, refs_of(e)) for e in later][:6])
    step = 'probe-a (north) talks'
    for n in ('B', 'C'):
        tk = first(got(r, n, a_g - 0.5, a_g + 2, 'Floor Taken'))
        t.check(step, f'{USERS[n]} gets a Floor Taken without acknowledgement bit', R('6.5.4.9/p1/2.', '6.5.5.3.3/p1/1.'),
                tk is not None and not tk.get('ack_requested'), 'Floor Taken, no ack bit',
                f'{ua_fields(tk) if tk else None} ack {tk.get("ack_requested") if tk else None}')
    a0, a1 = sent_rtp(r, 'a-rtp')
    down_b = rtp_at(t, r, 'B', 'b-inv', (a0 or 1e12) - 0.1, (a1 or 0) + 0.8)
    down_c = rtp_at(t, r, 'C', 'c-inv', (a0 or 1e12) - 0.1, (a1 or 0) + 0.8)
    t.check(step, 'its media reaches probe-b and probe-c through mcptt-south (\'P: has no permission\')',
            R('6.5.5.3.9/p1/1.', '6.5.5.3.9/p1/2.'), len(down_b) >= 40 and len(down_c) >= 40, 'about 50 RTP packets each',
            f'probe-b {len(down_b)}, probe-c {len(down_c)}')
    b_req2 = out_at(r, 'B', 'Floor Request', after=a_g)
    qpi_link = first(v.received_from(P['link'], 'Floor Queue Position Info', after=(b_req2 or 1e12) - 0.05))
    qpi = r.tc_of('b-qpi')
    t.check('probe-b asks while probe-a talks (queued)', 'the controlling function\'s Floor Queue Position Info '
            '(Track Info with probe-b\'s reference) reaches probe-b without the Track Info field',
            R('6.5.4.11/p1/1.', '6.5.4.11/p1/2.', '6.5.4.11/p1/3.', '6.5.5.3.7/p1/1.', '6.5.5.3.7/p1/3.'),
            qpi_link is not None and (refs_of(qpi_link) or [None])[-1] == ref_b and qpi is not None
            and ua_refs(qpi) is None, 'link: Track Info [ref]; probe-b: Queue Position Info, no Track Info',
            f'link {refs_of(qpi_link) if qpi_link else None}; probe-b {ua_fields(qpi) if qpi else None}')
    q_at = out_at(r, 'B', 'Floor Queue Position Request')
    qpr_up = first(v.sent_to(P['link'], 'Floor Queue Position Request', after=(q_at or 1e12) - 0.05))
    t.check('probe-b asks for its position', 'the Floor Queue Position Request goes up with probe-b\'s Track Info, '
            'the answer comes back', R('6.5.4.4/p1/1.', '6.5.4.4/p1/1.#2', '6.5.5.3.8/p1/1.', '6.5.5.3.8/p1/2.'),
            qpr_up is not None and refs_of(qpr_up) == [ref_b] and r.tc_of('b-qpi2') is not None,
            'Queue Position Request with Track Info [ref]; a Queue Position Info at probe-b',
            f'{fields_of(qpr_up) if qpr_up else "none on the link"}; answer {bool(r.tc_of("b-qpi2"))}')
    c_at = out_at(r, 'B', 'Floor Release', after=q_at or 1e12)
    cancel_up = first(v.sent_to(P['link'], 'Floor Release', after=(c_at or 1e12) - 0.05))
    a_rel = out_at(r, 'A', 'Floor Release') or 1e12
    b_after = names(got(r, 'B', a_rel, a_rel + 2.5))
    t.check('probe-b cancels its queued request', 'the Floor Release goes up with probe-b\'s Track Info; its request '
            'leaves the queues: when probe-a releases, the floor goes idle (no Floor Granted to probe-b)',
            R('6.5.4.3/p1/1.', '6.5.4.3/p1/1.#2', '6.5.4.3/p1/2.', '6.5.5.3.10/p1/1.', '6.5.5.3.10/p1/3.'),
            cancel_up is not None and refs_of(cancel_up) == [ref_b] and 'Floor Granted' not in b_after
            and 'Floor Idle' in b_after, 'Floor Release with Track Info; Floor Idle, no Floor Granted at probe-b',
            f'{fields_of(cancel_up) if cancel_up else "none on the link"}; probe-b after the release {b_after}')
    t.check('the participant interfaces', 'one participant interface per client: probe-b and probe-c are told apart '
            '(probe-c told Floor Taken while probe-b is granted)', R('6.5.5.1/p13'),
            granted is not None and c_taken is not None, 'probe-b granted, probe-c Floor Taken',
            f'probe-b {bool(granted)}, probe-c {bool(c_taken)}')


# ------------------------------------------------------------------------------
@case('MP.floor.103', 'Answers of the controlling function through the non-controlling function with a Track Info '
                      'of two references (a crafted one from the client): the last <Participant Reference> is removed '
                      'from the Floor Granted, Floor Revoke, Floor Queue Position Info and Floor Deny')
def _(t):
    if not on_lab(t, 'nc'):
        return
    crafted = [('Track Info', {'hex': CRAFTED})]
    with Temporary(t) as tgi:
        r = t.run(uas=uas(t, tgi), steps=call_steps(t, tgi) + [
            S.wait(1),
            req('b-req', 'B', 5, crafted),
            fw('b-granted', 'B', 'Floor Granted'),
            fl('b-ack', 'B', 'Floor Ack', [('Source', 0), ('Message Type', 1)]),
            rtp('b-rtp', 'B', 1560),  # 31 s of media: past T2 (30 s), with no gap for T1
            S.wait(1),
            fl('b-rel', 'B', 'Floor Release', crafted),
            fw('b-idle', 'B', 'Floor Idle'),
            S.wait(1),
            req('a-req', 'A', 5),
            fw('a-granted', 'A', 'Floor Granted'),
            req('b-req2', 'B', 5, crafted),
            fw('b-qpi', 'B', 'Floor Queue Position Info', timeout=3),
            fl('b-qpr', 'B', 'Floor Queue Position Request', crafted),
            fw('b-qpi2', 'B', 'Floor Queue Position Info', timeout=3),
            req('c-req', 'C', 5, crafted),
            S.wait(2),
            fl('b-cancel', 'B', 'Floor Release', crafted),
            fl('c-cancel', 'C', 'Floor Release', crafted),
            S.wait(1),
            fl('a-rel', 'A', 'Floor Release'),
            S.wait(2),
            S.bye('bye', 'call'),
            S.wait(1.5),
        ], timeout=300)
        v = View(t)
    P = ports(t, v, tgi)
    dump(t, v, P)
    b_req = out_at(r, 'B', 'Floor Request')
    up = first(v.sent_to(P['link'], 'Floor Request', after=(b_req or 1e12) - 0.05))
    refs = refs_of(up) or []
    ref_b = refs[-1] if refs else None
    step = 'probe-b\'s Floor Request carries a Track Info [42]'
    t.check(step, 'mcptt-south appends its temporary identifier at the end of the Track Info field',
            R('6.5.4.2/p1/1.#2'), len(refs) == 2 and refs[0] == 42, 'Track Info [42, <ref of probe-b>]', refs)

    def judged(label, rows, entry_ua, link_name, after):
        link = first(v.received_from(P['link'], link_name, after=(after or 1e12) - 0.05))
        t.check(step, f'{label}: the link\'s message has both references, probe-b gets it with only [42]', R(*rows),
                link is not None and refs_of(link) == [42, ref_b] and entry_ua is not None and ua_refs(entry_ua) == [42],
                'link [42, ref]; probe-b [42]',
                f'link {refs_of(link) if link else None}; probe-b {ua_refs(entry_ua) if entry_ua else "nothing"}')

    judged('Floor Granted', ('6.5.4.6/p1/1.', '6.3.5.4.4/p5/3.'), r.tc_of('b-granted'), 'Floor Granted', b_req)
    gt = at(r, 'b-granted') or 1e12
    revoke = first([e for e in r.tc(ua='B', msg='Floor Revoke') if e['t'] > gt])
    if revoke is not None:
        judged('Floor Revoke (talk time T2)', ('6.5.4.10/p1/1.', '6.5.4.10/p1/2.', '6.5.4.10/p1/3.', '6.5.5.4.7/p1/1.',
                                               '6.5.5.4.7/p1/3.'), revoke, 'Floor Revoke', at(r, 'b-granted'))
    else:
        t.check(step, 'Floor Revoke (talk time T2 30 s): the last reference removed',
                R('6.5.4.10/p1/1.', '6.5.4.10/p1/2.', '6.5.4.10/p1/3.', '6.5.5.4.7/p1/1.', '6.5.5.4.7/p1/3.'),
                False, 'a Floor Revoke at probe-b after 30 s of talk time', 'none in 32 s of media')
    b_rel = out_at(r, 'B', 'Floor Release')
    rel_up = first(v.sent_to(P['link'], 'Floor Release', after=(b_rel or 1e12) - 0.05))
    t.check(step, 'probe-b\'s Floor Release with Track Info [42]: mcptt-south appends its identifier; the controlling '
            'function takes it (the topmost reference and the SSRC identify the participant): Floor Idle',
            R('6.5.4.3/p1/1.#2', '6.3.5.4.5/p2/2.', '6.3.5.3.7/p1/3.'), rel_up is not None
            and refs_of(rel_up) == [42, ref_b] and r.tc_of('b-idle') is not None,
            'Floor Release [42, ref]; Floor Idle', f'{refs_of(rel_up) if rel_up else None}; idle '
                                                   f'{bool(r.tc_of("b-idle"))}')
    b_req2 = out_at(r, 'B', 'Floor Request', after=at(r, 'a-granted') or 1e12)
    judged('Floor Queue Position Info', ('6.5.4.11/p1/1.', '6.5.4.11/p1/2.', '6.5.4.11/p1/3.'), r.tc_of('b-qpi'),
           'Floor Queue Position Info', b_req2)
    q_at = out_at(r, 'B', 'Floor Queue Position Request')
    qpr_up = first(v.sent_to(P['link'], 'Floor Queue Position Request', after=(q_at or 1e12) - 0.05))
    t.check(step, 'probe-b\'s Floor Queue Position Request with Track Info [42]: mcptt-south appends its identifier',
            R('6.5.4.4/p1/1.#2'), qpr_up is not None and refs_of(qpr_up) == [42, ref_b], '[42, ref]',
            refs_of(qpr_up) if qpr_up else None)
    c_req = out_at(r, 'C', 'Floor Request')
    c_up = first(v.sent_to(P['link'], 'Floor Request', after=(c_req or 1e12) - 0.05))
    ref_c = (refs_of(c_up) or [None])[-1]
    c_ans = [e for e in v.received_from(P['link'], after=(c_req or 1e12) - 0.05)
             if (refs_of(e) or [None])[-1] == ref_c and e['msg'].name != 'Floor Ack']
    at_c = [e for e in got(r, 'C', c_req or 1e12, (c_req or 0) + 2)
            if e['msg'] in ('Floor Deny', 'Floor Queue Position Info', 'Floor Granted')]
    deny = first([e for e in at_c if e['msg'] == 'Floor Deny'])
    if deny is not None:
        link_deny = first([e for e in c_ans if e['msg'].name == 'Floor Deny'])
        t.check(step, 'Floor Deny of probe-c\'s request (one floor participant per constituent group): the last '
                'reference removed', R('6.5.4.7/p1/1.', '6.5.4.7/p1/2.', '6.5.4.7/p1/3.', '6.5.4.7/p1/4.',
                                       '6.5.5.3.6/p1/1.', '6.5.5.3.6/p1/3.'),
                link_deny is not None and refs_of(link_deny) == [42, ref_c] and ua_refs(deny) == [42],
                'link [42, ref]; probe-c [42]', f'link {refs_of(link_deny) if link_deny else None}; probe-c '
                                                f'{ua_refs(deny)}')
    else:
        t.check(step, 'Floor Deny through the non-controlling function', R('6.5.4.7/p1/1.', '6.5.4.7/p1/2.',
                '6.5.4.7/p1/3.', '6.5.4.7/p1/4.', '6.5.5.3.6/p1/1.', '6.5.5.3.6/p1/3.'), 'unchecked',
                'a Floor Deny of a request of south', f'probe-c\'s request while probe-b is queued: '
                f'{[e.get("msg") for e in at_c]} at probe-c; link answers {[e["msg"].name for e in c_ans]}',
                'the controlling function queues every request of the constituent group\'s one floor participant')


# ------------------------------------------------------------------------------
@case('MP.floor.104', 'The floor participant interface: media without permission revoked with cause #3, the expected '
                      'and an unexpected Floor Release, a message without procedure discarded; a client that left '
                      '(\'P: Releasing\') gets nothing more and its requests go nowhere')
def _(t):
    if not on_lab(t, 'nc'):
        return
    with Temporary(t) as tgi:
        r = t.run(uas=uas(t, tgi), steps=call_steps(t, tgi) + [
            S.wait(1),
            rtp('b-bad', 'B', 15, ssrc=None),
            S.wait(1.5),
            fl('b-rel', 'B', 'Floor Release', ack=True),
            S.wait(1),
            fl('b-rel2', 'B', 'Floor Release', ack=True),
            S.wait(1),
            fl('b-junk', 'B', 'Floor Taken', [('Message Sequence Number', 9)]),
            S.wait(1),
            req('b-req', 'B', 5),
            fw('b-granted', 'B', 'Floor Granted'),
            fl('b-rel3', 'B', 'Floor Release'),
            fw('b-idle', 'B', 'Floor Idle'),
            S.wait(0.5),
            S.bye('b-bye', 'b-inv', ua='B'),
            S.wait(1),
            req('b-req2', 'B', 5),
            S.wait(1.5),
            req('a-req', 'A', 5),
            fw('a-granted', 'A', 'Floor Granted'),
            rtp('a-rtp', 'A', 40),
            fl('a-rel', 'A', 'Floor Release'),
            S.wait(1.5),
            S.bye('bye', 'call'),
            S.wait(1.5),
        ], timeout=300)
        v = View(t)
    P = ports(t, v, tgi)
    dump(t, v, P)
    s0, s1 = sent_rtp(r, 'b-bad')
    rev = first([e for e in r.tc(ua='B', msg='Floor Revoke') if e['t'] >= (s0 or 1e12) - 0.1])
    up_rtp = v.rtp(v.ip, v.server_ip, dport=P['link_audio'], after=(s0 or 1e12) - 0.1, before=(s1 or 0) + 0.5)
    step = 'probe-b sends media without permission'
    t.check(step, 'mcptt-south sends probe-b a Floor Revoke with cause #3 and forwards none of the media',
            R('6.5.5.3.9/p2/1.', '6.5.5.3.9/p2/1.#2', '6.5.5.3.9/p2/3.'),
            rev is not None and cause(rev) == 3 and not up_rtp, 'Floor Revoke #3; no RTP on the link',
            f'revoke {ua_fields(rev) if rev else None}; {len(up_rtp)} RTP on the link')
    r1 = out_at(r, 'B', 'Floor Release')
    r2 = out_at(r, 'B', 'Floor Release', after=(r1 or 1e12) + 0.1)
    ack1 = first(got(r, 'B', r1 or 1e12, (r1 or 0) + 0.9, 'Floor Ack'))
    up1 = v.sent_to(P['link'], 'Floor Release', after=(r1 or 1e12) - 0.05, before=(r1 or 0) + 0.9)
    t.check(step, 'the expected Floor Release (asking an acknowledgement) is acknowledged to probe-b and not passed '
            'on; probe-b stays in \'P: has no permission\'', R('6.5.5.3.10/p1/2.', '6.5.5.3.10/p1/3.'),
            ack1 is not None and not up1, 'Floor Ack at probe-b, nothing on the link',
            f'ack {ua_fields(ack1) if ack1 else None}; {len(up1)} on the link')
    ack2 = first(got(r, 'B', r2 or 1e12, (r2 or 0) + 0.9, 'Floor Ack'))
    up2 = first(v.sent_to(P['link'], 'Floor Release', after=(r2 or 1e12) - 0.05, before=(r2 or 0) + 0.9))
    t.check('probe-b releases once more (not expected)', 'acknowledged to probe-b (local policy) and forwarded to the '
            'controlling function without asking an acknowledgement', R('6.5.5.3.10/p1/1.', '6.5.5.3.10/p1/3.'),
            ack2 is not None and up2 is not None and not up2['msg'].ack_requested,
            'Floor Ack at probe-b; Floor Release on the link, ack bit 0',
            f'ack {bool(ack2)}; link {fields_of(up2) if up2 else None} ack {up2["msg"].ack_requested if up2 else None}')
    j = out_at(r, 'B', 'Floor Taken')
    junk_up = v.sent_to(P['link'], after=(j or 1e12) - 0.05, before=(j or 0) + 0.9)
    junk_back = [e for e in got(r, 'B', j or 1e12, (j or 0) + 0.9) if e.get('msg') != 'Floor Idle']
    t.check('probe-b sends a Floor Taken (no procedure in the participant interface)', 'discarded: nothing on the '
            'link, nothing back (but the periodic Floor Idle); the state is kept (its next Floor Request is passed on and granted)',
            R('6.5.5.1/p15/1.', '6.5.5.1/p15/3.'), j is not None and not junk_up and not junk_back
            and r.tc_of('b-granted') is not None, 'nothing; then Floor Granted',
            f'link {[e["msg"].name for e in junk_up]}, back {names(junk_back)}; granted {bool(r.tc_of("b-granted"))}')

    step = 'probe-b leaves (BYE); then sends a Floor Request; probe-a (north) talks'
    inv_b = v.invite_to(t.lab.mcptt_id('probe-b'))
    bye = [m for m in v.requests('BYE', NORTH_SERVER) if inv_b and header(m, 'call-id') == header(inv_b, 'call-id')]
    bt = bye[0]['time'] if bye else None
    b_req2 = out_at(r, 'B', 'Floor Request', after=(bt or 1e12))
    a_t = out_at(r, 'A', 'Floor Request') or 1e12
    up = v.sent_to(P['link'], 'Floor Request', after=(b_req2 or 1e12) - 0.05, before=a_t - 0.05)
    to_b = v.sent_to(P['B'], after=(bt or 1e12) + 0.05)
    a0, a1 = sent_rtp(r, 'a-rtp')
    rtp_b = v.rtp(v.ip, v.server_ip, dport=P['B_audio'], after=(bt or 1e12) + 0.05)
    rtp_c = v.rtp(v.ip, v.server_ip, dport=P['C_audio'], after=(a0 or 1e12) - 0.2, before=(a1 or 0) + 0.5)
    tc_c = v.sent_to(P['C'], after=a_t - 0.2)
    t.check(step, 'probe-b\'s participant interface releases (\'P: Releasing\', then \'Start-stop\'): no floor control '
            'and no media to probe-b after its BYE, its Floor Request goes nowhere; probe-c still gets the floor '
            'state and probe-a\'s media',
            R('6.5.5.5.3/p1/1.', '6.5.5.5.3/p1/2.', '6.5.5.5.3/p1/3.', '6.5.5.5.3/p1/4.', '6.5.5.6.2/p1/1.',
              '6.5.5.2.1/p1'),
            bt is not None and b_req2 is not None and not up and not to_b and not rtp_b and len(rtp_c) >= 30
            and bool(tc_c), 'probe-b: nothing; probe-c: floor control and about 40 RTP packets',
            f'BYE {"seen" if bt else "not seen"}; probe-b request upstream {len(up)}, control to probe-b '
            f'{[e["msg"].name for e in to_b]}, RTP to probe-b {len(rtp_b)}; probe-c control '
            f'{[e["msg"].name for e in tc_c]}, RTP {len(rtp_c)}',
            'the interface is removed at once (session release step 2 in the same BYE handling); the state shows '
            'only in what mcptt-south no longer does')


# ------------------------------------------------------------------------------
# A call of south joined to a temporary group session and split again (TS 24.379 clauses 10.1.1.5.2.3, 10.1.1.5.2.4)
class Regroup(threading.Thread):
    """client-a forms the temporary group of north and south while a call of south is in progress (once probe-b holds
    the floor, or at once when owner is None), and tears it down `hold` seconds after mcptt-south joined that call to
    the temporary group session."""

    def __init__(self, t, name, hold, owner):
        super().__init__(daemon=True)
        self.t, self.name, self.tgi, self.hold, self.owner = t, name, gid(t, name), hold, owner
        self.formed = self.merged = self.split = None
        self.error = ''

    def run(self):
        t, south = self.t, gid(self.t, 'south')
        try:
            if not until(lambda: call_on(t, SOUTH_SERVER, south) and (
                    self.owner is None or call_on(t, SOUTH_SERVER, south).get('floor_owner') == self.owner), 40):
                self.error = 'no call of south (with probe-b holding the floor)'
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


def merge_steps(t, tgi, take=True, fmtp_a=QUEUE, queued=False):
    """probe-b calls south (mcptt-south as its controlling function) and takes the floor (take); the temporary group
    is formed meanwhile (Regroup); probe-a affiliates to it and calls it: the call of south is joined to the session."""
    steps = south_affiliation(t) + [
        S.group_call('bcall', gid(t, 'south'), ua='B', sdp={'fmtp': QUEUE}),
        S.expect('c-inv', 'INVITE', ua='C', timeout=10),
        S.wait(1),
    ]
    if take:
        steps += [req('b-req', 'B', 5, dialog='bcall'), fw('b-granted', 'B', 'Floor Granted', dialog='bcall'),
                  fl('b-ack', 'B', 'Floor Ack', [('Source', 0), ('Message Type', 1)], dialog='bcall'),
                  fw('c-taken', 'C', 'Floor Taken', timeout=2),
                  fl('c-ack', 'C', 'Floor Ack', [('Source', 0), ('Message Type', 2)])]
        if queued:  # probe-c's request waits in the active floor request queue of mcptt-south (clause 6.3.4.4.6)
            steps += [req('c-q', 'C', 5), fw('c-qpi', 'C', 'Floor Queue Position Info', timeout=3)]
    # the talker keeps sending media meanwhile (T1, end of RTP media, is 4 s)
    steps += [rtp('b-pre', 'B', 300, dialog='bcall') if take else S.wait(6), affiliation('a-aff', 'A', [gid(t, 'north'), tgi]), S.wait(1),
              S.group_call('call', tgi, info_extra=assoc(t), sdp={'fmtp': fmtp_a})]
    return steps


def merge_run(t, name, steps, rg):
    try:
        return t.run(uas={'A': dict(user='probe-a', affiliate=[gid(t, 'north')]), 'B': dict(user='probe-b'),
                          'C': dict(user='probe-c')}, steps=steps, timeout=400)
    finally:
        rg.join(60)
        if formed(t, gid(t, name)):
            xcap(t, f'temporary-delete {name}')


def merge_view(t, tgi):
    v = View(t)
    P = ports(t, v, tgi, b_call=True)
    dump(t, v, P)
    link = v.link_invite(tgi)
    link_ok = v.response(link)
    lbye = [m for m in v.requests('BYE') if link and header(m, 'call-id') == header(link, 'call-id')]
    return v, P, link, link_ok, (link_ok['time'] if link_ok else None), (lbye[0]['time'] if lbye else None)


@case('MP.floor.105', 'A call of south joined to a temporary group session and split again while a client of south '
                      'holds the floor: the switch to the floor control server interface and back')
def _(t):
    if not on_lab(t, 'nc'):
        return
    name = 'temp-merge'
    tgi = gid(t, name)
    quiet_south(t)
    b_id, c_id = t.lab.mcptt_id('probe-b'), t.lab.mcptt_id('probe-c')
    rg = Regroup(t, name, 7, b_id)
    rg.start()
    b_rtp = lambda n, count=100: rtp(n, 'B', count, dialog='bcall')
    steps = merge_steps(t, tgi) + [
        b_rtp('b-merge-1'),
        req('c-req', 'C', 5),
        b_rtp('b-merge-2', 450),
        b_rtp('b-split-0'),
        req('c-req2', 'C', 5),
        b_rtp('b-split-1'),
        fl('b-rel', 'B', 'Floor Release', dialog='bcall'),
        S.wait(1.5),
        S.bye('b-bye', 'bcall', ua='B'),
    ]
    r = merge_run(t, name, steps, rg)
    v, P, link, link_ok, merged_at, split_at = merge_view(t, tgi)
    t.check('setup', 'the call of south is joined to the temporary group session and split again',
            'TS 24.379 10.1.1.5.2.3; TS 24.379 10.1.1.5.2.4', merged_at is not None and split_at is not None
            and not rg.error, 'joined (200 OK on the link), then BYE on the link',
            f'joined {merged_at}, split {split_at}, {rg.error}; probe-b granted {bool(r.tc_of("b-granted"))}')
    if merged_at is None or split_at is None:
        return
    step = 'joined while probe-b talks (G: Floor Taken at mcptt-south)'
    info = [m for m in v.requests('INFO', SOUTH_SERVER) if m['time'] >= merged_at - 0.5 and FLOOR_MIME in m['body']]
    t.check(step, 'the current speaker is given to the signalling plane: a SIP INFO with probe-b in its floor request '
            'body goes to the controlling function (and the 200 (OK) says floor-taken)',
            R('6.5.2.3.2/p1/1.', '6.3.4.6.3/p1/1.', '24.379@19.7.0:10.1.1.5.2.3/p1/8)'), bool(info) and b_id in info[0]['body']
            and 'floor-taken' in (link_ok or {}).get('body', ''), 'SIP INFO naming probe-b; <floor-state> floor-taken',
            f'{len(info)} INFO; floor-taken in the 200: {"floor-taken" in (link_ok or {}).get("body", "")}')
    g_link = first(v.received_from(P['link'], 'Floor Granted', after=merged_at - 0.5))
    a_taken = first([e for e in r.tc(ua='A', msg='Floor Taken') if e['t'] >= merged_at - 0.5])
    t.check(step, 'the controlling function (in \'G: Initialising\' until south answered) grants the cached floor '
            'request of probe-b to the link (S: Floor Granted forwarded, the link enters \'U: permitted\'); probe-a '
            'is told Floor Taken', R('6.3.4.8.4/p1/1.', '6.3.5.10.6/p1/1.', '6.3.5.10.6/p1/3.', '24.379@19.7.0:10.1.1.4.1.2/p6/2)'),
            g_link is not None and a_taken is not None, 'Floor Granted on the link; Floor Taken at probe-a',
            f'link Granted {fields_of(g_link) if g_link else None}; probe-a Taken {bool(a_taken)}')
    m0, _ = sent_rtp(r, 'b-merge-1')
    _, m1 = sent_rtp(r, 'b-merge-2')
    up = v.rtp(v.ip, v.server_ip, dport=P['link_audio'], after=(m0 or 1e12) - 0.1, before=(m1 or 0) + 0.5)
    at_a = rtp_at(t, r, 'A', 'call', (m0 or 1e12) - 0.1, (m1 or 0) + 0.8)
    t.check(step, 'probe-b, permitted, enters \'P: has permission\': its media goes on, up to the controlling '
            'function and probe-a', R('6.3.5.8.3/p1/2.', '6.3.5.8.3/p1/5.', '6.5.2.3.3/p1/1.', '6.5.2.3.3/p1/4.',
                                      '6.5.5.4.2/p1/1.'),
            len(up) >= 80 and len(at_a) >= 80, 'about 100 RTP packets on the link and at probe-a',
            f'link {len(up)}, probe-a {len(at_a)}')
    c1 = out_at(r, 'C', 'Floor Request', after=merged_at)
    c_up = first([e for e in v.sent_to(P['link'], 'Floor Request', after=(c1 or 1e12) - 0.1, before=split_at)
                  if fields_of(e).get('User ID') == c_id])
    c_ans = first([e for e in got(r, 'C', c1 or 1e12, (c1 or 0) + 1.5)
                   if e['msg'] in ('Floor Deny', 'Floor Granted', 'Floor Queue Position Info')])
    t.check(step, 'probe-c (not permitted) enters \'P: has no permission\': its Floor Request goes to the controlling '
            'function with a Track Info (the general floor control of the call of south is released, the server '
            'interface acts with a temporary identifier per client) and the answer comes back without it',
            R('6.3.5.8.3/p1/4.', '6.5.2.3.2/p1/2.', '6.5.2.3.2/p1/3.', '6.5.2.3.3/p2', '24.379@19.7.0:10.1.1.5.2.3/p2/2)'),
            c1 is not None and c_up is not None and refs_of(c_up) is not None and c_ans is not None
            and ua_refs(c_ans) is None, 'upstream request with Track Info; an answer at probe-c without it',
            f'{fields_of(c_up) if c_up else "none upstream"}; answer {c_ans.get("msg") if c_ans else None}')
    step = 'split: mcptt-south controls the call of south again'
    c2 = out_at(r, 'C', 'Floor Request', after=split_at)
    up2 = v.sent_to(P['link'], after=split_at + 0.05)
    ans2 = first([e for e in got(r, 'C', c2 or 1e12, (c2 or 0) + 1.5)
                  if e['msg'] in ('Floor Deny', 'Floor Granted', 'Floor Queue Position Info')])
    t.check(step, 'probe-c\'s request after the split is answered by mcptt-south itself (a new general floor control '
            'and a basic floor control instance for probe-c)', R('6.5.4.16/p1/1.', '6.5.5.3.11/p1/1.',
                                                                 '6.5.5.3.11/p1/2.', '24.379@19.7.0:10.1.1.5.2.4/p1/1)'),
            c2 is not None and ans2 is not None and not up2, 'an answer from mcptt-south, nothing on the link',
            f'{ans2.get("msg") if ans2 else "no answer"}; {len(up2)} on the link')
    s0, _ = sent_rtp(r, 'b-split-0')
    _, s1 = sent_rtp(r, 'b-split-1')
    fwd = rtp_at(t, r, 'C', 'c-inv', (s0 or 1e12) - 0.1, (s1 or 0) + 0.8)
    at_b = [e['msg'] for e in got(r, 'B', split_at - 0.1, split_at + 1.5)]
    to_b = [e['msg'].name for e in v.sent_to(P['B'], after=split_at - 0.1)]
    t.check(step, 'probe-b, permitted, gets a basic floor control instance of its own: its media still reaches '
            'probe-c, its Floor Release is answered by mcptt-south, nothing goes on the link',
            R('6.5.5.4.8/p1/1.', '6.5.5.4.8/p1/2.'), len(fwd) >= 80 and 'Floor Revoke' not in at_b
            and bool(to_b) and not up2, 'media at probe-c, no Revoke; messages to probe-b from mcptt-south',
            f'RTP at probe-c {len(fwd)}; at probe-b at the split {at_b}; to probe-b {to_b}; link {len(up2)}')



@case('MP.floor.108', 'A call of south joined while probe-b talks and probe-c\'s request is queued at mcptt-south: '
                      'the active floor request queue moves up to the controlling function (TS 24.380 clause '
                      '6.5.2.3.3 steps 2 and 3)')
def _(t):
    if not on_lab(t, 'nc'):
        return
    name = 'temp-merge'
    tgi = gid(t, name)
    quiet_south(t)
    c_id = t.lab.mcptt_id('probe-c')
    rg = Regroup(t, name, 5, t.lab.mcptt_id('probe-b'))
    rg.start()
    steps = merge_steps(t, tgi, queued=True) + [
        rtp('b-merge', 'B', 200, dialog='bcall'),
        fl('b-rel', 'B', 'Floor Release', dialog='bcall'),
        S.wait(1.5),
        S.bye('b-bye', 'bcall', ua='B'),
    ]
    r = merge_run(t, name, steps, rg)
    v, P, link, link_ok, merged_at, split_at = merge_view(t, tgi)
    t.check('setup', 'probe-c queued at mcptt-south (Floor Queue Position Info), then the call of south joined',
            'TS 24.379 10.1.1.5.2.3', r.tc_of('c-qpi') is not None and merged_at is not None and not rg.error,
            'queued, joined', f'queued {r.tc_of("c-qpi") is not None}; joined {merged_at}; {rg.error}')
    if merged_at is None:
        return
    c_sent = [e['t'] for e in r.tc(ua='C', direction='out', msg='Floor Request') if e['t'] >= merged_at - 0.5]
    up = first([e for e in v.sent_to(P['link'], 'Floor Request', after=merged_at - 0.5, before=split_at or 1e12)
                if fields_of(e).get('User ID') == c_id])
    step = 'joined with probe-c\'s request in the active floor request queue of the call of south'
    t.check(step, 'the queued request goes up to the controlling function as a Floor Request (probe-c sent none '
            'since): its fields, a Track Info with probe-c\'s temporary identifier, its User ID; the active queue '
            'becomes the passive one', 'req 24.380:6.5.2.3.3/p1/3.; req 24.380:6.5.2.3.3/note1; '
            'req 24.380:6.5.2.3.3/note1#2', up is not None and not c_sent and refs_of(up) is not None,
            'a Floor Request for probe-c on the link, with a Track Info',
            f'{fields_of(up) if up else "none on the link"}; probe-c sent {len(c_sent)} after the join')

@case('MP.floor.106', 'A call of south joined to a temporary group session and split again while nobody talks: the '
                      'clients of south get the controlling function\'s floor state and their own again after the split')
def _(t):
    if not on_lab(t, 'nc'):
        return
    name = 'temp-merge'
    tgi = gid(t, name)
    quiet_south(t)
    c_id = t.lab.mcptt_id('probe-c')
    rg = Regroup(t, name, 8, None)
    rg.start()
    steps = merge_steps(t, tgi, take=False) + [
        S.wait(2),
        req('c-req', 'C', 5),
        fw('c-granted', 'C', 'Floor Granted'),
        fl('c-rel', 'C', 'Floor Release'),
        S.wait(9),
        req('c-req2', 'C', 5),
        fw('c-granted2', 'C', 'Floor Granted', timeout=3),
        fl('c-rel2', 'C', 'Floor Release'),
        S.wait(1),
        S.bye('b-bye', 'bcall', ua='B'),
    ]
    r = merge_run(t, name, steps, rg)
    v, P, link, link_ok, merged_at, split_at = merge_view(t, tgi)
    t.check('setup', 'the call of south is joined to the temporary group session and split again',
            'TS 24.379 10.1.1.5.2.3; TS 24.379 10.1.1.5.2.4', merged_at is not None and split_at is not None
            and not rg.error, 'joined, then split', f'joined {merged_at}, split {split_at}, {rg.error}')
    if merged_at is None or split_at is None:
        return
    step = 'joined while nobody talks'
    idle_link = first(v.received_from(P['link'], 'Floor Idle', after=merged_at - 0.5))
    t.check(step, 'the link in \'U: not permitted and initiating\' gets the Floor Idle of the controlling function',
            R('6.3.5.10.4/p1/1.'), idle_link is not None, 'Floor Idle on the link after its 200 (OK)',
            fields_of(idle_link) if idle_link else 'none')
    c1 = out_at(r, 'C', 'Floor Request')
    c_up = first([e for e in v.sent_to(P['link'], 'Floor Request', after=(c1 or 1e12) - 0.1)
                  if fields_of(e).get('User ID') == c_id])
    t.check(step, 'probe-c (\'U: not permitted and Floor Idle\') enters \'P: has no permission\': its request goes '
            'up with a Track Info and is granted through the link', R('6.3.5.8.3/p1/4.', '6.5.2.3.3/p1/1.', '6.5.2.3.3/p2'),
            c_up is not None and refs_of(c_up) is not None and r.tc_of('c-granted') is not None,
            'upstream Floor Request with Track Info; Floor Granted', f'{fields_of(c_up) if c_up else None}; granted '
                                                                    f'{bool(r.tc_of("c-granted"))}')
    step = 'split: mcptt-south controls the call of south again (G: Floor Idle)'
    up2 = v.sent_to(P['link'], after=split_at + 0.05)
    t.check(step, 'probe-c\'s request after the split is granted by mcptt-south itself, nothing on the link',
            R('6.5.4.16/p1/1.', '6.5.5.3.11/p1/1.', '6.5.5.3.11/p1/2.'),
            r.tc_of('c-granted2') is not None and not up2, 'Floor Granted; nothing on the link',
            f'granted {bool(r.tc_of("c-granted2"))}; link {len(up2)}')


@case('MP.floor.107', 'A call of south joined while probe-b talks, probe-a calling with an implicit floor request: '
                      'the controlling function in \'G: Initialising\' picks the highest priority among the cached '
                      'floor request of south and the implicit request, and revokes the loser with cause #4 and its '
                      'Track Info')
def _(t):
    if not on_lab(t, 'nc'):
        return
    name = 'temp-merge'
    tgi = gid(t, name)
    quiet_south(t)
    b_id = t.lab.mcptt_id('probe-b')
    rg = Regroup(t, name, 4, b_id)
    rg.start()
    steps = merge_steps(t, tgi, fmtp_a=IMPLICIT) + [
        rtp('b-more', 'B', 150, dialog='bcall'),
        fl('b-rel', 'B', 'Floor Release', dialog='bcall'),
        S.wait(5),
        S.bye('b-bye', 'bcall', ua='B'),
    ]
    r = merge_run(t, name, steps, rg)
    v, P, link, link_ok, merged_at, split_at = merge_view(t, tgi)
    t.check('setup', 'the call of south is joined to the temporary group session', 'TS 24.379 10.1.1.5.2.3',
            merged_at is not None and not rg.error, 'joined', f'joined {merged_at}, {rg.error}')
    if merged_at is None:
        return
    a_granted = first([e for e in r.tc(ua='A', msg='Floor Granted') if e['t'] >= merged_at - 1])
    a_taken = first([e for e in r.tc(ua='A', msg='Floor Taken') if e['t'] >= merged_at - 1])
    revoke = first(v.received_from(P['link'], 'Floor Revoke', after=merged_at - 0.5))
    g_link = first(v.received_from(P['link'], 'Floor Granted', after=merged_at - 0.5))
    step = 'all final responses received: the floor goes to one of probe-a (implicit) and probe-b (cached)'
    t.check(step, 'one of them is granted, the other told: Floor Granted to probe-a and Floor Revoke to the link, or '
            'Floor Granted to the link and Floor Taken to probe-a', R('6.3.4.8.4/p1/1.'),
            (a_granted is not None and revoke is not None) or (g_link is not None and a_taken is not None),
            'one winner', f'probe-a granted {bool(a_granted)}, taken {bool(a_taken)}; link revoke {bool(revoke)}, '
                          f'granted {bool(g_link)}')
    if revoke is not None:
        b_rev = first([e for e in r.tc(ua='B', msg='Floor Revoke') if e['t'] >= merged_at - 0.5])
        t.check(step, 'the Floor Revoke of the link has cause #4 and the Track Info of the cached request (probe-b\'s '
                'reference); probe-b gets it', R('6.3.4.8.4/p1/1.#2'),
                (fields_of(revoke).get('Reject Cause') or {}).get('cause') == 4 and refs_of(revoke) is not None and b_rev is not None,
                'Reject Cause 4, Track Info; Floor Revoke at probe-b',
                f'{fields_of(revoke)}; at probe-b {ua_fields(b_rev) if b_rev else None}')
    else:
        t.check(step, 'the Floor Revoke with cause #4 and the cached Track Info', R('6.3.4.8.4/p1/1.#2'), 'unchecked',
                'probe-a wins (a revoke of the link)', 'probe-b (south) kept the floor: no revoke',
                'which request wins depends on the priorities of the lab\'s group documents')


# ------------------------------------------------------------------------------
def spk_keys(t):
    """The SRTCP session key and salt of the SPK mcptt-server and mcptt-south share on the protected lab (generated
    configuration, prepare-prearranged-test.py --protected: TS 33.180 clause 9.4.5, CS-ID 6), with the SPK-ID; None on
    another lab."""
    import key_holder as kh
    cfg = json.loads((t.lab.directory / 'generated/mcptt-server.json').read_text())
    spk = ((cfg.get('mcptt') or {}).get('servers') or {}).get(SOUTH_SERVER, {}).get('spk')
    if not spk:
        return None, None
    return kh.session(bytes.fromhex(spk['key']), spk['id'], 6, bytes.fromhex(spk['rand']), True), spk['id']


@case('MP.floor.109', 'Protected two-server lab (--temporary-merge --protected): the floor control between '
                      'mcptt-server (controlling and participating function) and mcptt-south (non-controlling '
                      'function) is SRTCP under the SPK (TS 24.380 clauses 13.3.2, 13.3.4, 13.3.5)')
def _(t):
    if not on_lab(t, 'nc'):
        return
    import key_holder as kh
    import mcp_fc
    keys, spk_id = spk_keys(t)
    if not keys:
        t.check('lab', 'the case needs the protected two-server lab (an SPK between mcptt-server and mcptt-south)',
                '', 'na', 'spk in mcptt-server.json', 'absent')
        return
    if not UA_SRTCP:
        # with protected floor control every leg is RTP/SAVP: the clients' floor control is SRTCP under their CSKs,
        # which the crafted UA (mcv_sip.py, in the probe container without the cryptography module) cannot seal
        t.check('lab', 'the probe UA seals and opens SRTCP under its CSK (the clients\' legs of a protected call)', '',
                'unchecked', 'SRTCP in the crafted UA', 'not available (no cryptography module in the probe image)')
        return
    with Temporary(t) as tgi:
        r = t.run(uas=uas(t, tgi), steps=call_steps(t, tgi, profile='RTP/SAVP') + [
            S.wait(1),
            req('b-req', 'B', 5),
            fw('b-granted', 'B', 'Floor Granted'),
            rtp('b-rtp', 'B', 25),
            fl('b-rel', 'B', 'Floor Release'),
            fw('b-idle', 'B', 'Floor Idle'),
            S.wait(1),
            req('a-req', 'A', 5),
            fw('a-granted', 'A', 'Floor Granted'),
            fw('c-taken', 'C', 'Floor Taken', timeout=4, since='step'),
            rtp('a-rtp', 'A', 25),
            fl('a-rel', 'A', 'Floor Release'),
            S.wait(1.5),
            S.bye('bye', 'call'),
            S.wait(1.5),
        ], timeout=300)
        v = View(t)
    P = ports(t, v, tgi)
    link = v.link_invite(tgi)
    south_link = v.port(v.response(link), 'application')
    south_legs = {n: v.port(v.invite_to(t.lab.mcptt_id(USERS[n])), 'application') for n in ('B', 'C')}

    def rtcp(src, dst, dport):
        return [p for _, s_, _, d_, dp, p in v.udp
                if s_ == src and d_ == dst and dp == dport and len(p) >= 8 and p[0] >> 6 == 2 and 200 <= p[1] <= 204]

    def opened(packets):
        """[(msg name or None, MKI ok)] of the packets opened under the SPK."""
        out = []
        for p in packets:
            plain = kh.open_srtcp(p, keys) if len(p) >= 32 else None
            name = None
            if plain is not None:
                try:
                    name = mcp_fc.decode(p[:8] + plain)[0].name
                except Exception:  # noqa: BLE001
                    name = '?'
            out.append((name, int.from_bytes(p[-4:], 'big') == spk_id))
        return out

    def judge(found):
        return bool(found) and all(n is not None and mki for n, mki in found)

    down_link = opened(rtcp(v.server_ip, v.ip, south_link))
    up_link = opened(rtcp(v.ip, v.server_ip, P['link']))
    down_legs = [x for n in 'BC' for x in opened(rtcp(v.server_ip, v.ip, south_legs[n]))]
    up_legs = [x for n in 'BC' for x in opened(rtcp(v.ip, v.server_ip, P[n]))]
    names_of = lambda found: sorted({n for n, _ in found if n})  # noqa: E731
    t.check('setup', 'plumbing: probe-b (south) granted and released through mcptt-south; probe-a (north) granted, '
            'probe-c told Floor Taken', 'TS 24.380 6.5',
            all(r.tc_of(s) is not None for s in ('b-granted', 'b-idle', 'a-granted', 'c-taken')),
            'Floor Granted, Floor Idle at probe-b; Floor Granted at probe-a; Floor Taken at probe-c',
            {s: r.tc_of(s) is not None for s in ('b-granted', 'b-idle', 'a-granted', 'c-taken')})
    t.check('the floor control on the link from the controlling function (mcptt-server) to the non-controlling '
            'function (mcptt-south)', 'every packet SRTCP: opens under the SPK, MKI the SPK-ID',
            R('13.3.4/p1/3.A)i)'), judge(down_link), 'all open, SPK-ID', (len(down_link), names_of(down_link)))
    t.check('the floor control on the link from mcptt-south to the controlling function',
            'every packet SRTCP under the SPK (encrypted by the non-controlling function)', R('13.3.5/p1/3.A)'),
            judge(up_link), 'all open, SPK-ID', (len(up_link), names_of(up_link)))
    t.check('probe-b\'s Floor Request and Release, up the link under the SPK', 'decrypted by the controlling function: '
            'probe-b granted, then Floor Idle', R('13.3.4/p1/3.A)ii)'),
            judge(up_link) and r.tc_of('b-granted') is not None and r.tc_of('b-idle') is not None,
            'Floor Granted and Floor Idle at probe-b', names_of(up_link))
    t.check('the controlling function\'s Floor Granted (probe-a) and Floor Taken, down the link under the SPK',
            'decrypted by the non-controlling function: probe-c told Floor Taken', R('13.3.5/p1/3.B)'),
            judge(down_link) and r.tc_of('c-taken') is not None, 'Floor Taken at probe-c', names_of(down_link))
    t.check('the floor control from mcptt-south to the participating function (mcptt-server) of probe-b and probe-c',
            'every packet SRTCP under the SPK', R('13.3.5/p1/2.A)'), judge(up_legs), 'all open, SPK-ID',
            (len(up_legs), names_of(up_legs)))
    t.check('the floor control from the participating function to mcptt-south (the clients\' requests)',
            'every packet SRTCP under the SPK', R('13.3.2/p1/5.A)'), judge(down_legs), 'all open, SPK-ID',
            (len(down_legs), names_of(down_legs)))
    t.check('the messages of mcptt-south for probe-b and probe-c, under the SPK', 'decrypted by the participating '
            'function: the clients get them in the clear (Floor Granted, Floor Idle, Floor Taken)',
            R('13.3.2/p1/5.B)'), judge(up_legs) and all(r.tc_of(s) is not None for s in ('b-granted', 'c-taken')),
            'plain floor messages at the clients', names_of(up_legs))
    t.check('probe-b\'s Floor Request through its participating function, under the SPK', 'decrypted by the '
            'non-controlling function: it goes up the link (and probe-b is granted)', R('13.3.5/p1/2.B)'),
            judge(down_legs) and judge(up_link) and r.tc_of('b-granted') is not None, 'probe-b granted',
            names_of(down_legs))
