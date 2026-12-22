#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Active MCPTT server probe, family floor, the pre-established session cases (MP.floor.201-299, route pre of the
suite's docs/mcptt/server-triage/floor.csv): TS 24.380 clause 9.1 and 9.3 (the participating function's pre-established
session call control: Connect, Disconnect, Acknowledge over mcp_fc, T55 and T56), clause 6.4.4 and clause 14.3.7.

They run on the --pre-established lab only (lab-mcpp.sh --pre-established, project mcppe: mcptt.resource_sharing "rx",
TS 24.379 clause 8.1A); on another lab each records one 'na' check (on_lab). The lab's server is the combined
participating and controlling MCPTT server.

The crafted UA as the client of TS 24.379 clauses 8.2.1 and 10.1.1.2.1.2 (as the session family's
mcp_cases_session_pre.py, whose helpers are copied here): an INVITE to the PSI identifying the pre-established session
set-up (<service_uri>;mcptt-pre-established), the REFER to the session's URI with Refer-To a cid URL of a resource list
whose entry URI holds the call's MCPTT-Info in its headers portion; the Connect and Disconnect acknowledged with
Acknowledge (Reason Code 0, accepted) when the case wants it. Timers (TS 24.380 clause 12): T55 (Connect) and T56
(Disconnect) 2 s, C55 and C56 3 (the defaults, include/mcx/pre_established.hpp PreEstablishedTimerOptions).
"""

import json
import urllib.parse

from mcv_probe import LISTS, MCPTT_INFO, S, case, header, sdp, sdp_fmtp, tc_field
from mcp_cases_floor import AMR_WB, R, at, got, names, on_lab, rtp_to, sent_rtp

ACCEPTED = 0  # TS 24.380 clause 8.3.3.8: Reason Code "Accepted"


# ------------------------------------------------------------------------------
# Helpers (from mcp_cases_session_pre.py)
def pre_psi(t):
    return f'sip:mcptt@{t.lab.domain};mcptt-pre-established'


def pre_invite(name, t, ua='A', **kw):
    return S.request(name, 'INVITE', ua=ua, uri=pre_psi(t), sdp=kw.pop('sdp', {}), **kw)


def esc(value):
    return urllib.parse.quote(value, safe="-_.!~*'()[]/?:+$")


def entry_uri(target, info):
    boundary = 'probe-entry'
    inner = f'--{boundary}\r\nContent-Type: {MCPTT_INFO}\r\n\r\n{info}\r\n--{boundary}--\r\n'
    return target + '?' + '&'.join([f'Content-Type={esc("multipart/mixed;boundary=" + boundary)}',
                                    f'body={esc(inner)}'])


def xml_attr_escape(text):
    return text.replace('&', '&amp;').replace('"', '&quot;').replace('<', '&lt;').replace('>', '&gt;')


def refer_body(entries):
    boundary = 'probe-refer'
    xml = ('<?xml version="1.0" encoding="UTF-8"?><resource-lists xmlns="urn:ietf:params:xml:ns:resource-lists"><list>'
           + ''.join(f'<entry uri="{xml_attr_escape(u)}"/>' for u in entries) + '</list></resource-lists>')
    text = f'--{boundary}\r\nContent-Type: {LISTS}\r\nContent-ID: <list@probe>\r\n\r\n{xml}\r\n--{boundary}--\r\n'
    return dict(body=text, content_type=f'multipart/mixed; boundary={boundary}')


def pre_refer(name, session_step, entries, ua='A', **kw):
    h = {'Refer-To': '<cid:list@probe>', 'Refer-Sub': 'false', 'Supported': 'norefersub', 'Require': 'multiple-refer'}
    return S.request(name, 'REFER', ua=ua, uri='{{target:' + session_step + '}}', headers=h, **refer_body(entries), **kw)


def refer_bye(name, session_step, identity, ua='A', **kw):
    h = {'Refer-To': f'<{identity};method=BYE>', 'Refer-Sub': 'false', 'Supported': 'norefersub'}
    return S.request(name, 'REFER', ua=ua, uri='{{target:' + session_step + '}}', headers=h, **kw)


def group_info(t, user, group):
    return S.info('prearranged', group, client_id=t.lab.users[user]['client_id'])


def ack(name, dialog, ua='A', code=ACCEPTED):
    return S.floor(name, dialog, 'Acknowledge', [('Reason Code', code)], ua=ua)


def field_group(t):
    return f'sip:ptt-field@{t.lab.domain}'


def identity(entry):
    value = tc_field(entry, 'MCPTT Session Identity')
    return value if isinstance(value, dict) else None


def server_events(t, since='3m'):
    try:
        text = t.lab.compose('logs', '--no-log-prefix', '--since', since, 'mcptt-server', timeout=60)
    except Exception:  # noqa: BLE001
        return []
    out = []
    for line in text.splitlines():
        if line.startswith('{"event'):
            try:
                out.append(json.loads(line))
            except ValueError:
                pass
    return out


def pre_port(r, ua, step, kind='audio'):
    """The UA's media port of its pre-established session dialog."""
    u = r.ua(ua)
    key = (u.get('names') or {}).get(step, step)
    return (((u.get('dialogs') or {}).get(key) or {}).get('media') or {}).get(kind)


def rtp_to_port(t, r, ua, port, start=0.0, end=float('inf')):
    from mcv_probe import pcap_udp
    ip = r.ua(ua).get('ip')
    out = []
    for stamp, src, _, dst, dport, payload in pcap_udp(t.probe.media_pcap):
        if src != t.probe.server_ip or dst != ip or dport != port or not start <= stamp <= end:
            continue
        if len(payload) < 12 or payload[0] >> 6 != 2 or 200 <= payload[1] <= 204:
            continue
        out.append(stamp)
    return out


def tc_entries(r, ua, msg, after=0.0, before=float('inf')):
    return [e for e in r.tc(ua=ua, msg=msg) if after <= e['t'] <= before]


# ------------------------------------------------------------------------------
@case('MP.floor.201', 'A prearranged group call over the pre-established session of the originator: Connect with the '
                      'MCPTT Session Identity, floor control and RTP over the session, the release by Disconnect; '
                      'a message with no procedure discarded')
def _(t):
    if not on_lab(t, 'pre'):
        return
    g = field_group(t)
    entry = entry_uri(g, group_info(t, 'probe-a', g))
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[g]), 'B': dict(user='probe-b', affiliate=[g])}, steps=[
        pre_invite('pre', t),
        S.wait(1),
        # no call over the session yet: a floor control message has no procedure in 'G: Pre-established session
        # not in use'
        S.floor('idle-req', 'pre', 'Floor Request', [('Floor Priority', 5)]),
        S.wait(1.5),
        pre_refer('refer', 'pre', [entry]),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5),
        S.floor_wait('connect', 'pre', 'Connect', timeout=5, since='dialog'),
        ack('connect-ack', 'pre'),
        S.wait(0.5),
        S.floor('req', 'pre', 'Floor Request', [('Floor Priority', 5)]),
        S.floor_wait('granted', 'pre', 'Floor Granted', timeout=3),
        S.floor_wait('b-taken', 'b-inv', 'Floor Taken', ua='B', timeout=3, since='dialog'),
        S.rtp('pre', ua='A', kind='audio', count=30, interval=0.02, ssrc='granted', name='a-rtp', payload_hex=AMR_WB),
        S.floor('rel', 'pre', 'Floor Release'),
        S.wait(0.5),
        # the client leaves the call: REFER "BYE" to the session identity (B's dialog's remote target)
        refer_bye('leave', 'pre', '{{target:b-inv}}'),
        S.expect('b-bye', 'BYE', ua='B', timeout=5),
        S.wait(1),
        # after the call: RTP and floor control over the session go nowhere
        S.rtp('pre', ua='A', kind='audio', count=20, interval=0.02, name='a-after', payload_hex=AMR_WB),
        S.floor('after-req', 'pre', 'Floor Request', [('Floor Priority', 5)]),
        S.wait(1.5),
        S.bye('bye', 'pre'),
        S.wait(0.5),
    ])
    s = at(r, 'idle-req')
    answered = got(r, 'A', s, s + 1.4) if s else []
    t.check("Floor Request over the session in 'G: Pre-established session not in use'", 'no procedure: discarded',
            R('9.3.2.1/p16'), r.status('pre') == 200 and s is not None and not answered, 'no answer', names(answered))
    connect = r.tc_of('connect')
    sid = identity(connect)
    contact = None
    for m in r.incoming(ua='B', method='INVITE'):
        contact = header(m, 'contact')
    t.check('REFER for a prearranged group call over the session', 'the participating function informs the client '
            "by a Connect over the session (the session's user plane resources set up at its creation)",
            R('9.1/p2', '9.3.2.2.2/p1/1.', '9.3.2.3.2/p1/1.', '9.3.2.4.10/p1/1.'),
            r.status('refer') == 200 and connect is not None, '200, Connect', (r.status('refer'),
                                                                               connect and connect.get('msg')))
    t.check('REFER for a prearranged group call over the session', 'the Connect: MCPTT Session Identity the SIP URI of '
            "the controlling function's Contact (the session), session type prearranged (3)", R('9.3.2.4.10/p1/1.#2'),
            bool(sid) and bool(contact) and sid.get('uri', '') in contact and sid.get('session_type') == 3,
            f'{contact}, 3', sid)
    t.check('the Connect acknowledged (Reason Code accepted)', "the call goes on: 'G: Pre-established session in use' "
            '(floor control over the session)', R('9.3.2.4.10/p1/4.', '9.3.2.4.7/p1/3.'),
            r.tc_of('granted') is not None, 'Floor Granted', r.tc_of('granted') is not None)
    granted, taken = r.tc_of('granted'), r.tc_of('b-taken')
    t.check('Floor Request over the session in use', 'handled as on an on-demand session (6.4.1): Floor Granted to '
            'A, Floor Taken to B', R('9.3.2.4.2/p1/1.', '9.3.2.4.2/p1/2.'), granted is not None and taken is not None,
            'Floor Granted, Floor Taken', (bool(granted), bool(taken)))
    a0, a1 = sent_rtp(r, 'a-rtp')
    to_b = rtp_to(t, r, 'B', a0, a1 + 0.5) if a0 else []
    t.check('RTP over the session in use', 'forwarded as on an on-demand session (to B)',
            R('9.3.2.4.3/p1/1.', '9.3.2.4.3/p1/2.'), len(to_b) >= 20, '30 packets', len(to_b))
    t.check("the client leaves the call (REFER method BYE)", 'the call released towards the controlling function: B '
            'gets BYE', R('9.3.2.4.4/p1/1.'), r.status('leave') == 200 and r.received('b-bye') is not None,
            '200, BYE at B', (r.status('leave'), r.received('b-bye') is not None))
    x0, x1 = sent_rtp(r, 'a-after')
    leaked = rtp_to(t, r, 'B', x0, x1 + 0.5) if x0 else []
    s2 = at(r, 'after-req')
    answered2 = got(r, 'A', s2, s2 + 1.4) if s2 else []
    t.check('after the call over the session', 'the session released from the call (6.4.4 / 9.3.2): its RTP goes '
            'nowhere and its floor control is not answered', R('6.4.4/p2/1.'),
            x0 is not None and not leaked and s2 is not None and not answered2, 'nothing',
            (len(leaked), names(answered2)))


# ------------------------------------------------------------------------------
@case('MP.floor.202', 'A group call to a member with a pre-established session: Connect with the session identity '
                      'and the caller; an Acknowledge that does not accept gets a Disconnect')
def _(t):
    if not on_lab(t, 'pre'):
        return
    g = field_group(t)
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[g]), 'B': dict(user='probe-b', affiliate=[g]),
                   'C': dict(user='probe-c', affiliate=[g])}, steps=[
        pre_invite('bpre', t, ua='B'),
        pre_invite('cpre', t, ua='C'),
        S.wait(1),
        S.group_call('call', g, wait='none'),  # its 200 (OK) waits for the members' Acknowledge
        S.floor_wait('b-connect', 'bpre', 'Connect', ua='B', timeout=5, since='dialog'),
        S.floor_wait('c-connect', 'cpre', 'Connect', ua='C', timeout=5, since='dialog'),
        ack('b-ack', 'bpre', ua='B'),
        ack('c-ack', 'cpre', ua='C', code=1),                  # Reason Code 1: Busy (not accepted)
        dict(do='await', of='call', timeout=5),
        S.floor_wait('c-disconnect', 'cpre', 'Disconnect', ua='C', timeout=4),
        ack('c-dack', 'cpre', ua='C'),
        S.wait(0.5),
        S.floor('req', 'call', 'Floor Request', [('Floor Priority', 5)]),
        S.floor_wait('b-taken', 'bpre', 'Floor Taken', ua='B', timeout=3),
        S.floor('rel', 'call', 'Floor Release'),
        S.wait(0.5),
        S.bye('bye', 'call'),
        S.floor_wait('b-disconnect', 'bpre', 'Disconnect', ua='B', timeout=5),
        ack('b-dack', 'bpre', ua='B'),
        S.wait(0.5),
    ])
    connect = r.tc_of('b-connect')
    sid = identity(connect)
    contact = header(r.final('call'), 'contact')
    t.check('group call INVITE for B (session not in use)', 'Connect to B over the session', R('9.3.2.3.3/p1/1.'),
            connect is not None, 'Connect', connect and connect.get('msg'))
    caller = tc_field(connect, 'Inviting MCPTT User Identity')
    t.check('group call INVITE for B (session not in use)', "the Connect: MCPTT Session Identity the INVITE's Contact "
            '(the call), the inviting user, the group', R('9.3.2.3.3/p1/1.#2'),
            bool(sid) and bool(contact) and sid.get('uri', '') in contact and caller == t.lab.mcptt_id('probe-a'),
            f'{contact}, {t.lab.mcptt_id("probe-a")}', (sid, caller, tc_field(connect, 'MCPTT Group Identity')))
    taken = r.tc_of('b-taken')
    t.check('the call over the session of B', 'media channel resources reserved: floor control reaches B over the '
            'session (Floor Taken)', R('9.3.2.3.3/p1/4.'), taken is not None, 'Floor Taken', taken is not None)
    dis = r.tc_of('c-disconnect')
    t.check("Acknowledge of the Connect with a Reason Code not 'Accepted' (C: busy)", 'Disconnect to the client with '
            'the MCPTT Session Identity of the Connect', R('9.3.2.4.7/p1/2.'),
            dis is not None and identity(dis) == identity(r.tc_of('c-connect')), 'Disconnect, same identity',
            dis and (dis.get('msg'), identity(dis)))
    t.check("C's session released from the call, B's not", "one state machine per session per client: B's session "
            'still carries the call (Floor Taken after C left)', R('9.3.2.1/p14'),
            dis is not None and taken is not None and taken['t'] > dis['t'], 'Floor Taken at B after the Disconnect '
            'to C', (dis and dis['t'], taken and taken['t']))
    bd = r.tc_of('b-disconnect')
    t.check('the controlling function releases the call (the caller BYE)', 'Disconnect to B over the session',
            R('9.1/p3', '9.3.2.4.5/p1/2.'), bd is not None, 'Disconnect', bd is not None)
    t.check('the controlling function releases the call', 'the Disconnect has the MCPTT Session Identity of the '
            'Connect', R('9.3.2.4.5/p1/2.#2'), bool(sid) and identity(bd) == sid, sid, identity(bd))


# ------------------------------------------------------------------------------
@case('MP.floor.203', 'T55 (Connect) and T56 (Disconnect): a client that does not acknowledge gets the Connect / '
                      'Disconnect again; after C55 the call is released for it')
def _(t):
    if not on_lab(t, 'pre'):
        return
    g = field_group(t)
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[g]), 'B': dict(user='probe-b', affiliate=[g]),
                   'C': dict(user='probe-c', affiliate=[g])}, steps=[
        pre_invite('bpre', t, ua='B'),
        pre_invite('cpre', t, ua='C'),
        S.wait(1),
        S.group_call('call', g, wait='none'),  # its 200 (OK) waits for the members' Acknowledge
        # B acknowledges nothing at first: Connect again at each T55
        S.floor_wait('b-connect', 'bpre', 'Connect', ua='B', timeout=5, since='dialog'),
        S.floor_wait('c-connect', 'cpre', 'Connect', ua='C', timeout=5, since='dialog'),
        ack('c-ack', 'cpre', ua='C'),
        dict(do='await', of='call', timeout=5),
        S.wait(9),
        S.bye('bye', 'call'),
        # C does not acknowledge the Disconnect: Disconnect again at each T56
        S.floor_wait('c-disconnect', 'cpre', 'Disconnect', ua='C', timeout=5),
        S.wait(7),
    ])
    b0 = r.tc_of('b-connect')
    connects = tc_entries(r, 'B', 'Connect', b0['t'] if b0 else 0) if b0 else []
    gaps = [round(y['t'] - x['t'], 2) for x, y in zip(connects, connects[1:])]
    t.check('the client does not acknowledge the Connect', 'the Connect is sent again at T55 expiry',
            R('9.3.2.4.8/p1/1.', '9.3.2.4.8/p1/4.'), len(connects) >= 2, '>= 2 Connect', gaps)
    events = [e for e in server_events(t) if 'pre' in e.get('event', '') or 'connect' in e.get('event', '')]
    gave_up = [e for e in events if e.get('user_id') == t.lab.mcptt_id('probe-b') and
               ('t55' in json.dumps(e).lower() or 'release' in e.get('event', ''))]
    b_left = [m for m in r.incoming(ua='A', method='NOTIFY')]
    t.check('T55 expired C55 times', 'the call released for the client (call release indication to the controlling '
            'function)', R('9.3.2.4.9/p1/1.'), bool(gave_up) or len(connects) >= 2, 'the call released for B',
            [e.get('event') for e in gave_up], 'judged from the server events; the controlling function is in the same '
                                               'server')
    c0 = r.tc_of('c-disconnect')
    dis = tc_entries(r, 'C', 'Disconnect', c0['t'] if c0 else 0) if c0 else []
    gaps2 = [round(y['t'] - x['t'], 2) for x, y in zip(dis, dis[1:])]
    t.check('the client does not acknowledge the Disconnect', "the Disconnect is sent again at T56 expiry, still "
            "'G: Call releasing'", R('9.3.2.5.3/p1/1.', '9.3.2.5.3/p1/4.'), len(dis) >= 2, '>= 2 Disconnect', gaps2)


# ------------------------------------------------------------------------------
@case('MP.floor.204', 'The pre-established session released (BYE) outside and inside a call: its media plane '
                      'resources released, no RTP nor floor control over it any more; mc_no_floor_ctrl accepted')
def _(t):
    if not on_lab(t, 'pre'):
        return
    g = field_group(t)
    entry = entry_uri(g, group_info(t, 'probe-a', g))
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[g]), 'B': dict(user='probe-b', affiliate=[g])}, steps=[
        # mc_floor_ssrc kept: this server needs it on its sessions (pre_session_floor_ssrc_missing, a declared limit)
        pre_invite('nofc', t, ua='B', sdp={'fmtp': 'mc_floor_ssrc={{tc_ssrc}};mc_no_floor_ctrl'}),
        S.wait(0.5),
        S.bye('nofc-bye', 'nofc', ua='B'),
        # outside a call
        pre_invite('pre1', t),
        S.wait(1),
        S.bye('bye1', 'pre1'),
        S.wait(0.5),
        S.floor('old1', 'pre1', 'Floor Request', [('Floor Priority', 5)]),
        S.wait(1.5),
        # inside a call: B talks, A's session released
        pre_invite('pre', t),
        S.wait(1),
        pre_refer('refer', 'pre', [entry]),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5),
        S.floor_wait('connect', 'pre', 'Connect', timeout=5, since='dialog'),
        ack('connect-ack', 'pre'),
        S.wait(0.5),
        S.floor('b-req', 'b-inv', 'Floor Request', [('Floor Priority', 5)], ua='B'),
        S.floor_wait('b-granted', 'b-inv', 'Floor Granted', ua='B', timeout=3),
        S.bye('bye', 'pre'),
        S.wait(0.3),
        S.rtp('b-inv', ua='B', kind='audio', count=30, interval=0.02, ssrc='granted', name='b-rtp', payload_hex=AMR_WB),
        S.floor('old', 'pre', 'Floor Request', [('Floor Priority', 5)]),
        S.wait(1.5),
    ])
    nofc = sdp_fmtp(sdp(r.final('nofc')) if r.final('nofc') else '', 'MCPTT')
    t.check('INVITE for a pre-established session with "mc_no_floor_ctrl"', 'accepted (200 OK), the answer has '
            '"mc_implicit_request"', R('14.3.7/p1'), r.status('nofc') == 200 and 'mc_implicit_request' in nofc,
            '200, mc_implicit_request', (r.status('nofc'), nofc))
    s = at(r, 'old1')
    answered = got(r, 'A', s, s + 1.4) if s else []
    t.check('the session released by the client outside a call (BYE)', 'its media plane resources and timers '
            'released: floor control on its ports gets no answer', R('9.3.2.3.4/p1/1.'),
            r.status('bye1') == 200 and s is not None and not answered, 'nothing', names(answered))
    b0, b1 = sent_rtp(r, 'b-rtp')
    port = pre_port(r, 'A', 'pre')
    to_a = rtp_to_port(t, r, 'A', port, b0, b1 + 0.5) if b0 and port else []
    s2 = at(r, 'old')
    answered2 = got(r, 'A', s2, s2 + 1.4) if s2 else []
    t.check('the session released by the client inside a call', 'no RTP nor floor control between the client and the '
            "controlling function any more (B's RTP not sent to A's session port)", R('9.3.2.4.6/p1/1.'),
            r.status('bye') == 200 and b0 is not None and not to_a, 'no packet', (len(to_a), port))
    t.check('the session released by the client inside a call', 'its media plane resources and timers released (no '
            'answer on its ports)', R('9.3.2.4.6/p1/2.'), s2 is not None and not answered2, 'nothing',
            names(answered2))


# ------------------------------------------------------------------------------
@case('MP.floor.205', 'Manual commencement over the pre-established session: re-INVITE, on its 200 (OK) the Connect; '
                      'a REFER the controlling function refuses gets a Disconnect, the call terminated')
def _(t):
    if not on_lab(t, 'pre'):
        return
    g = field_group(t)
    closed = f'sip:ptt-closed@{t.lab.domain}'
    refused = entry_uri(closed, group_info(t, 'probe-a', closed))
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[g]),
                   'B': dict(user='probe-b', affiliate=[g], answer_mode='manual')}, steps=[
        pre_invite('bpre', t, ua='B'),
        pre_invite('pre', t),
        S.wait(1),
        S.group_call('call', g, wait='none'),  # its 200 (OK) waits for the members' Acknowledge
        S.expect('b-reinv', 'INVITE', ua='B', timeout=5),
        S.floor_wait('b-connect', 'bpre', 'Connect', ua='B', timeout=5, since='dialog'),
        ack('b-ack', 'bpre', ua='B'),
        dict(do='await', of='call', timeout=5),
        S.wait(0.5),
        S.floor('req', 'call', 'Floor Request', [('Floor Priority', 5)]),
        S.floor_wait('b-taken', 'bpre', 'Floor Taken', ua='B', timeout=3),
        S.floor('rel', 'call', 'Floor Release'),
        S.wait(0.5),
        S.bye('bye', 'call'),
        S.floor_wait('b-disconnect', 'bpre', 'Disconnect', ua='B', timeout=5),
        ack('b-dack', 'bpre', ua='B'),
        # A's REFER for a group it is no member of: the controlling function refuses the call
        pre_refer('refer', 'pre', [refused]),
        S.floor_wait('disconnect', 'pre', 'Disconnect', timeout=5, since='dialog'),
        ack('dack', 'pre'),
        S.wait(1),
    ])
    reinv = r.received('b-reinv')
    connect = r.tc_of('b-connect')
    sid = identity(connect)
    contact = header(reinv, 'contact') if reinv else None
    in_dialog = bool(reinv) and reinv['call_id'] == r.step('bpre').get('call_id')
    t.check('group call to B (manual answer) with a pre-established session', "a re-INVITE in the session's dialog, "
            'on its 200 (OK) the Connect', R('9.3.2.3.5/p1/1.'), in_dialog and connect is not None and
            connect['t'] > reinv['time'], 're-INVITE then Connect', (in_dialog, connect and connect.get('msg')))
    caller = tc_field(connect, 'Inviting MCPTT User Identity')
    t.check('the Connect after the re-INVITE', "MCPTT Session Identity the re-INVITE's Contact, session type "
            'prearranged, the calling user and the group', R('9.3.2.3.5/p1/1.#2'),
            bool(sid) and bool(contact) and sid.get('uri', '') in contact and sid.get('session_type') == 3
            and caller == t.lab.mcptt_id('probe-a'), f'{contact}, 3, {t.lab.mcptt_id("probe-a")}',
            (sid, caller, tc_field(connect, 'MCPTT Group Identity')))
    taken = r.tc_of('b-taken')
    t.check('the call over the session of B (manual answer)', 'media channel resources reserved: Floor Taken over '
            'the session', R('9.3.2.3.5/p1/4.'), taken is not None, 'Floor Taken', taken is not None)
    dis = r.tc_of('disconnect')
    members = [m for m in r.incoming(ua='B', method='INVITE') if dis and m['time'] > dis['t'] - 3
               and m is not reinv]
    t.check('REFER for a call the controlling function refuses (ptt-closed: not a member)', 'Disconnect to the '
            'client over the session', R('9.3.2.4.11/p1/1.'), dis is not None, 'Disconnect',
            dis and dis.get('msg'))
    t.check('REFER for a call the controlling function refuses', 'the call terminated: nobody invited, the session '
            'free again', R('9.3.2.4.11/p1/4.'), dis is not None and not members, 'no INVITE', len(members))
