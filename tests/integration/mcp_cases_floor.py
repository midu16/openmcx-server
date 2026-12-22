#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Active MCPTT server probe, family floor (docs/mcptt/server-triage/floor.csv of the suite, routes probe, nc and
pre): TS 24.380 floor control at the controlling MCPTT function, crafted with mcp_fc.py (MCPT over the media plane
control channel of the call). Edited by the floor family only; API in mcv_probe.py and MCP_PROBE.md.

The calls are group calls between the probe users on ptt-field (no real client affiliated) or ptt-floor (the same
with probe-a a dispatcher, <participant-type>, and probe-n receive-only, <on-network-recvonly>: mcv_lab.py
PTT_GROUPS), and chat calls on ptt-chat. What the server forwards is read from the UDP capture at the MCPTT server
(RTP from mcptt-server to each probe's audio port). The lab's floor timers are the defaults of the MCPTT service
configuration (src/server/parts/service_config_client.cpp floor_arbitrator_options): T1 4 s, T3 3 s, T8 1 s, T20 1 s,
C20 3, T2 30 s (<transmit-time>), queue depth 2; T4 is the call's inactivity timer (ptt-chat 20 s).

The base lab of these cases (lab-mcpp-floor, project mcpp) is the lab-mcpp.sh base lab prepared from this worktree
(the ptt-floor group) with mcptt.implicit_grant_in_answer true in generated/mcptt-server.json (TS 24.380 clause 14.3.4
"may": MP.floor.15). Cases MP.floor.1xx run on the two-server lab (lab-mcpp.sh --temporary-merge) and MP.floor.2xx on
the pre-established lab (--pre-established); each records 'na' on another lab (LAB).

Specifications: TS 24.380 V19.2.0 (Rel-19), TS 24.379 V19.7.0 (Rel-19).
"""

import json
import struct
import time

from mcv_probe import S, case, pcap_udp, ref, sdp, sdp_fmtp, tc_field

F = '24.380@19.2.0:'
DLG = {'A': 'call', 'B': 'b-inv', 'C': 'c-inv', 'N': 'n-inv'}
USERS = {'A': 'probe-a', 'B': 'probe-b', 'C': 'probe-c', 'N': 'probe-n'}
QUEUE = 'mc_floor_ssrc={{tc_ssrc}};mc_queueing'
NO_QUEUE = 'mc_floor_ssrc={{tc_ssrc}}'
IMPLICIT = 'mc_floor_ssrc={{tc_ssrc}};mc_queueing;mc_implicit_request'
# One AMR-WB speech frame, bandwidth-efficient (RFC 4867 section 4.3: CMR 15, F 0, FT 2 (12.65 kbit/s), Q 1, 253 speech
# bits): the payload of the probes' RTP (the server refuses malformed speech, src/server/media.cpp audio_packet).
AMR_WB = 'f17ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe'


def R(*items):
    """The dashboard ref of TS 24.380 rows given as 'clause/item' paths (an item with its own '<spec>@<version>:'
    prefix, e.g. a TS 24.379 row, passes unchanged)."""
    return ref(*(i if '@' in i else F + i for i in items))


def group(t, name='ptt-floor'):
    return f'sip:{name}@{t.lab.domain}'


def members(t, names='ABC', grp='ptt-floor', **extra):
    """The crafted UAs of a call on a group, each affiliated to it."""
    return {n: dict(user=USERS[n], affiliate=[group(t, grp)], **extra.get(n, {})) for n in names}


def setup(t, invited='BC', grp='ptt-floor', ua='A', **kw):
    """ua calls the group; the others take the server's INVITE (auto answer, 200)."""
    steps = [S.group_call(DLG[ua], group(t, grp), ua=ua, **kw)]
    for n in invited:
        steps.append(S.expect(DLG[n], 'INVITE', ua=n, timeout=6))
    steps.append(S.wait(0.5))
    return steps


def fl(name, ua, msg, fields=(), **kw):
    return S.floor(name, DLG[ua], msg, fields, ua=ua, **kw)


def fw(name, ua, msg, timeout=3, **kw):
    return S.floor_wait(name, DLG[ua], msg, ua=ua, timeout=timeout, **kw)


def req(name, ua, priority=5, **kw):
    return fl(name, ua, 'Floor Request', [('Floor Priority', priority)], **kw)


def ack(name, ua, subtype):
    """The Floor Ack of a server message the UA was asked to acknowledge (the crafted UA does not by itself)."""
    return fl(name, ua, 'Floor Ack', [('Source', 0), ('Message Type', subtype)])


def rtp(name, ua, count=25, ssrc='granted', interval=0.02, **kw):
    """Audio RTP from a UA (count packets every interval s), with the SSRC its last Floor Granted assigned (its own
    a=ssrc when it was granted nothing: ssrc=None)."""
    if ssrc is not None:
        kw['ssrc'] = ssrc
    kw.setdefault('payload_hex', AMR_WB)
    return S.rtp(DLG[ua], ua=ua, kind='audio', count=count, interval=interval, name=name, **kw)


# ------------------------------------------------------------------------------
# Reading the outcome
def at(r, step):
    """The time of a floor / floor_wait step's packet (None when it did not come)."""
    e = r.tc_of(step)
    return e['t'] if e else None


def sent_rtp(r, name):
    """(first, last) send time of an rtp step (the UA records the step when its last packet is out)."""
    for e in r.log:
        if e.get('kind') == 'media' and e.get('dir') == 'out' and e.get('step') == name:
            step = next((s for s in r.job['steps'] if s.get('name') == name), {})
            return e['t'] - step.get('count', 25) * (step.get('interval', 0.02) + 0.0005), e['t']
    return None, None


def audio_port(r, ua):
    u = r.ua(ua)
    key = (u.get('names') or {}).get(DLG[ua], DLG[ua])
    media = ((u.get('dialogs') or {}).get(key) or {}).get('media') or {}
    return media.get('audio')


def rtp_to(t, r, ua, start=0.0, end=float('inf')):
    """The times of the RTP packets the MCPTT server sent to a UA's audio port in [start, end] (capture at the
    server)."""
    port, ip = audio_port(r, ua), r.ua(ua).get('ip')
    out = []
    for stamp, src, _, dst, dport, payload in pcap_udp(t.probe.media_pcap):
        if src != t.probe.server_ip or dst != ip or dport != port or not start <= stamp <= end:
            continue
        if len(payload) < 12 or payload[0] >> 6 != 2 or 200 <= payload[1] <= 204:
            continue
        out.append(stamp)
    return out


def got(r, ua, start, end=float('inf'), msg=None):
    """The floor control entries a UA received in [start, end] (of one message name when given)."""
    return [e for e in r.tc(ua=ua) if start <= e['t'] <= end and (msg is None or e.get('msg') == msg)]


def names(entries):
    return [e.get('msg') for e in entries]


def cause(entry):
    value = tc_field(entry, 'Reject Cause')
    return value.get('cause') if isinstance(value, dict) else None


def bit(entry, name):
    """Is a bit of the Floor Indicator of a message set ('broadcast', 'queueing', ... of mcp_fc.INDICATOR_BIT)?"""
    import mcp_fc
    ind = tc_field(entry, 'Floor Indicator') if entry else None
    return isinstance(ind, str) and ind[mcp_fc.INDICATOR_BIT[name]] == '1'


def qinfo(entry):
    value = tc_field(entry, 'Queue Info')
    return value if isinstance(value, dict) else None


def purpose(entry):
    return tc_field(entry, 'Queued Floor Requests Purpose')


def result(entry):
    """The Queued Floor Requests Result value (field 23, clause 8.2.3.25)."""
    return tc_field(entry, 'Response State')


def fmtp(m):
    """The MCPTT fmtp parameters of a SIP message's SDP: {name: value or True}."""
    if isinstance(m, list):  # the responses a UA sent (Run.answer): the last one
        m = m[-1] if m else None
    return sdp_fmtp(sdp(m) if m else '', 'MCPTT')


def mcptt_id(t, ua):
    return t.lab.mcptt_id(USERS[ua])


def lab_kind(t):
    """'nc' (two servers, --temporary-merge: mcptt-south), 'dual' (mcv_lab.py dual-floor: mcptt.dual_floor set), 'pre'
    (--pre-established: mcptt.resource_sharing set, TS 24.379 clause 8.1A) or 'base'."""
    import json
    if (t.lab.directory / 'generated/mcptt-south.json').exists():
        return 'nc'
    cfg = json.loads((t.lab.directory / 'generated/mcptt-server.json').read_text())
    if (cfg.get('mcptt') or {}).get('dual_floor'):
        return 'dual'
    if (cfg.get('mcptt') or {}).get('resource_sharing') not in (None, 'none'):
        return 'pre'
    return 'base'


def on_lab(t, kind):
    """Whether the case runs on its lab; otherwise one 'na' check."""
    found = lab_kind(t)
    if found != kind:
        t.check('lab', f'the case needs the {kind} lab', '', 'na', kind, found)
        return False
    return True


# ------------------------------------------------------------------------------
@case('MP.floor.1', "Only one participant in a chat call: its implicit request at the initiation and its Floor "
                    "Request are granted (P35 option B); its implicit request of an emergency upgrade is denied "
                    "with cause #3")
def _(t):
    if not on_lab(t, 'base'):
        return
    import mcp_ext as X
    chat = group(t, 'ptt-chat')
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[chat])}, steps=[
        S.group_call('call', chat, session_type='chat', sdp={'fmtp': IMPLICIT}),
        S.floor_wait('implicit', 'call', 'Floor Granted', timeout=4, since='dialog'),
        S.floor('rel1', 'call', 'Floor Release'), S.wait(0.5),
        S.floor('req', 'call', 'Floor Request', [('Floor Priority', 5)]),
        S.floor_wait('granted', 'call', 'Floor Granted', timeout=3),
        S.floor('rel2', 'call', 'Floor Release'), S.wait(0.5),
        # TS 24.379 clause 6.4 p3: the upgrade is an implicit floor request with "mc_implicit_request" in its offer
        X.reinvite('emerg', 'call', session_type='chat', group=chat, rp=X.RP['emergency'], emergency=True,
                   alert=False, sdp={'fmtp': IMPLICIT}),
        S.floor_wait('upgrade-deny', 'call', 'Floor Deny', timeout=4),
        S.wait(0.5),
        S.bye('bye', 'call'),
    ])
    t.check('chat call joined alone', 'answered 200 (OK)', 'TS 24.379 10.1.2.3.1.1', r.status('call') == 200, 200,
            r.status('call'))
    # docs/3GPP_CORRECTION_CANDIDATES.md P35 (option B, user 2026-12-21): the lone chat creator's implicit request and
    # its Floor Request are granted, as TS 37.579-2 6.1.2.7/9/11-13 and P.14.3 expect, not denied per TS 24.380
    # clause 6.3.4.3.3 item 1 a.
    t.check('implicit floor request of the chat creator, alone', 'Floor Granted (P35 option B)',
            'TS 24.380 6.3.4.3.3 (P35 option B)', r.tc_of('implicit') is not None, 'Floor Granted',
            r.tc_of('implicit') is not None)
    t.check('Floor Request of the only participant', 'Floor Granted (P35 option B)',
            'TS 24.380 6.3.4.3.3 (P35 option B)', r.tc_of('granted') is not None, 'Floor Granted',
            r.tc_of('granted') is not None)
    deny = r.tc_of('upgrade-deny')
    step = 'the only participant upgrades the chat call to an emergency call (an implicit floor request)'
    t.check(step, 'the implicit request is rejected', R('6.3.4.3.6/p1/1.'),
            r.status('emerg') == 200 and deny is not None, 're-INVITE 200, Floor Deny',
            f"{r.status('emerg')} {deny and deny.get('msg')}")
    t.check(step, 'Floor Deny sent to the participant', R('6.3.4.3.6/p1/2.', '6.3.5.3.6/p1/1.'), deny is not None,
            'Floor Deny', deny and deny.get('msg'))
    t.check(step, 'the Floor Deny has cause #3 (Only one participant)', R('6.3.4.3.6/p1/2.#2'), cause(deny) == 3, 3,
            cause(deny))


# ------------------------------------------------------------------------------
@case('MP.floor.2', 'Receive-only member (<on-network-recvonly>): no mc_priority in its answer; its Floor Request '
                    'denied with cause #5 in G: Floor Idle and in G: Floor Taken')
def _(t):
    if not on_lab(t, 'base'):
        return
    steps = [S.group_call('n-inv', group(t), ua='N', sdp={'fmtp': 'mc_floor_ssrc={{tc_ssrc}};mc_queueing;mc_priority=5'}),
             S.expect('call', 'INVITE', ua='A', timeout=6),
             S.expect('b-inv', 'INVITE', ua='B', timeout=6),
             S.wait(0.5),
             req('n-idle', 'N'), fw('n-idle-deny', 'N', 'Floor Deny'),
             req('b-req', 'B'), fw('b-granted', 'B', 'Floor Granted'),
             rtp('b-rtp', 'B', count=10),
             req('n-taken', 'N'), fw('n-taken-deny', 'N', 'Floor Deny'),
             fl('b-rel', 'B', 'Floor Release'), S.wait(0.5),
             S.bye('bye', 'n-inv', ua='N')]
    r = t.run(uas=members(t, 'NAB'), steps=steps)
    answer = fmtp(r.final('n-inv'))
    t.check('receive-only member originates with mc_priority', "the 200 (OK) has no \"mc_priority\"",
            R('14.3.3/p1/1.'), r.status('n-inv') == 200 and 'mc_priority' not in answer, 'no mc_priority',
            f'{r.status("n-inv")} {answer}')
    idle = r.tc_of('n-idle-deny')
    t.check('Floor Request of a receive-only member in G: Floor Idle', 'rejected: Floor Deny',
            R('6.3.4.3.3/p1/1.', '6.3.4.3.3/p1/2.', '6.3.5.3.6/p1/1.'), idle is not None, 'Floor Deny',
            idle and idle.get('msg'))
    t.check('Floor Request of a receive-only member in G: Floor Idle', 'the Floor Deny has cause #5 (Receive only)',
            R('6.3.4.3.3/p1/2.#2'), cause(idle) == 5, 5, cause(idle))
    taken = r.tc_of('n-taken-deny')
    t.check('Floor Request of a receive-only member in G: Floor Taken', 'rejected: Floor Deny',
            R('6.3.5.4.4/p5/2.'), taken is not None and r.tc_of('b-granted') is not None, 'Floor Deny',
            taken and taken.get('msg'))
    t.check('Floor Request of a receive-only member in G: Floor Taken', 'the Floor Deny has cause #5 (Receive only)',
            R('6.3.5.4.4/p5/2.#2'), cause(taken) == 5, 5, cause(taken))


# ------------------------------------------------------------------------------
@case('MP.floor.3', 'Broadcast group call: a Floor Request of a member that is not the initiator is denied with cause '
                    '#5, in G: Floor Idle and while the initiator talks (Floor Indicator broadcast)')
def _(t):
    if not on_lab(t, 'base'):
        return
    broadcast = '<broadcast-ind>true</broadcast-ind>'  # a plain boolean (TS 24.379 annex F.1)
    steps = [S.group_call('call', group(t), info_extra=broadcast)] + [
        S.expect('b-inv', 'INVITE', ua='B', timeout=6), S.expect('c-inv', 'INVITE', ua='C', timeout=6), S.wait(0.5),
        req('b-idle', 'B'), fw('b-idle-deny', 'B', 'Floor Deny'),
        req('a-req', 'A'), fw('a-granted', 'A', 'Floor Granted'),
        rtp('a-rtp', 'A', count=10),
        req('b-taken', 'B'), fw('b-taken-deny', 'B', 'Floor Deny'),
        fl('a-rel', 'A', 'Floor Release'), S.wait(0.5),
        S.bye('bye', 'call')]
    r = t.run(uas=members(t, 'ABC'), steps=steps)
    t.check('broadcast group call', 'set up (200 OK)', 'TS 24.379 10.1.1.3.1.1', r.status('call') == 200, 200,
            r.status('call'))
    idle = r.tc_of('b-idle-deny')
    t.check('Floor Request of a non-initiator in G: Floor Idle', 'Floor Deny', R('6.3.5.3.4/p1/2.'),
            idle is not None, 'Floor Deny', idle and idle.get('msg'))
    t.check('Floor Request of a non-initiator in G: Floor Idle', 'the Floor Deny has cause #5 (Receive only)',
            R('6.3.5.3.4/p1/2.#2'), cause(idle) == 5, 5, cause(idle))
    taken = r.tc_of('b-taken-deny')
    t.check('Floor Request of a non-initiator while the initiator talks', 'Floor Deny', R('6.3.5.4.4/p4/1.'),
            taken is not None and r.tc_of('a-granted') is not None, 'Floor Deny', taken and taken.get('msg'))
    t.check('Floor Request of a non-initiator while the initiator talks',
            'the Floor Deny has cause #5 and the Floor Indicator broadcast bit', R('6.3.5.4.4/p4/1.#2'),
            cause(taken) == 5 and bit(taken, 'broadcast'), '#5, B bit', (cause(taken), tc_field(taken, 'Floor Indicator')))


# ------------------------------------------------------------------------------
@case('MP.floor.4', "Media forwarding: the talker's RTP reaches every other participant; RTP of another participant "
                    "is not forwarded and revoked (#3, again at each T8); its Floor Release (ack bit) gets a Floor Ack "
                    "and Floor Taken / Floor Idle; the talker's RTP after its Floor Release is not forwarded")
def _(t):
    if not on_lab(t, 'base'):
        return
    steps = setup(t) + [
        req('a-req', 'A'), fw('a-granted', 'A', 'Floor Granted'), ack('a-ack', 'A', 1),
        rtp('a-rtp', 'A', count=40),
        S.wait(0.3),                                              # A's last packets forwarded before B starts
        rtp('b-rtp', 'B', count=80, ssrc=None),                  # 1.6 s of media without permission (T1 of probe-a 4 s)
        S.wait(0.3),
        fl('b-rel', 'B', 'Floor Release', ack=True),
        fw('b-ack', 'B', 'Floor Ack'), fw('b-taken', 'B', 'Floor Taken'),
        S.wait(0.3),
        fl('a-rel', 'A', 'Floor Release'),
        fw('a-idle', 'A', 'Floor Idle'),
        rtp('a-after', 'A', count=40),                           # 0.8 s after its release
        fw('a-revoke', 'A', 'Floor Revoke', timeout=2, since='step'),
        fl('a-rel2', 'A', 'Floor Release', ack=True),
        fw('a-ack2', 'A', 'Floor Ack'), fw('a-idle2', 'A', 'Floor Idle'),
        S.wait(0.3),
        S.bye('bye', 'call')]
    r = t.run(uas=members(t), steps=steps)
    a0, a1 = sent_rtp(r, 'a-rtp')
    got_b, got_c = (rtp_to(t, r, u, a0, a1 + 0.5) for u in 'BC') if a0 else ([], [])
    t.check("the talker's RTP", 'forwarded to every other participant (probe-b, probe-c)',
            R('6.3.4.4.5/p1/4.', '6.3.5.5.6/p1/1.'), len(got_b) >= 30 and len(got_c) >= 30, '40 packets each',
            (len(got_b), len(got_c)))
    b0, b1 = sent_rtp(r, 'b-rtp')
    leaked = (rtp_to(t, r, 'A', b0, b1 + 0.3) + rtp_to(t, r, 'C', b0, b1 + 0.3)) if b0 else []
    t.check('RTP of a participant without permission (floor taken by probe-a)', 'not forwarded to the others',
            R('6.3.5.4.6/p1/1.', '6.3.5.7.2/p2/1.'), b0 is not None and not leaked, 'no packet at probe-a, probe-c',
            f'{len(leaked)} packets')
    revokes = got(r, 'B', b0 or 0, (b1 or 0) + 0.3, 'Floor Revoke') if b0 else []
    t.check('RTP of a participant without permission (floor taken by probe-a)', 'Floor Revoke to it',
            R('6.3.5.4.6/p1/2.', '6.3.5.7.2/p1/2.'), bool(revokes), 'Floor Revoke', names(revokes))
    t.check('RTP of a participant without permission (floor taken by probe-a)', 'the Floor Revoke has cause #3',
            R('6.3.5.4.6/p1/2.#2'), bool(revokes) and cause(revokes[0]) == 3, 3, revokes and cause(revokes[0]))
    gaps = [round(b['t'] - a['t'], 2) for a, b in zip(revokes, revokes[1:])]
    t.check('media without permission goes on (1.6 s)', 'Floor Revoke sent again at each T8 (1 s)',
            R('6.3.5.7.3/p1/1.', '6.3.5.7.3/p1/3.'), len(revokes) >= 2 and all(0.7 <= g <= 1.6 for g in gaps),
            '>= 2 Floor Revoke about 1 s apart', gaps)
    t.check('media without permission goes on (1.6 s)', 'the repeated Floor Revoke has cause #3 and the same '
            'Floor Indicator', R('6.3.5.7.3/p1/1.#2'),
            len(revokes) >= 2 and all(cause(x) == 3 and tc_field(x, 'Floor Indicator') ==
                                      tc_field(revokes[0], 'Floor Indicator') for x in revokes),
            'cause #3, same indicator', [(cause(x), tc_field(x, 'Floor Indicator')) for x in revokes])
    back = r.tc_of('b-ack')
    t.check("Floor Release (ack bit) in 'U: not permitted but sends media'", 'Floor Ack', R('6.3.5.7.4/p1/1.'),
            back is not None, 'Floor Ack', back and back.get('msg'))
    t.check("Floor Release (ack bit) in 'U: not permitted but sends media'", 'the Floor Ack: Message Type 4, Source 2',
            R('6.3.5.7.4/p1/1.#2'), tc_field(back, 'Message Type') == 4 and tc_field(back, 'Source') == 2,
            '4, 2', back and (tc_field(back, 'Message Type'), tc_field(back, 'Source')))
    taken = r.tc_of('b-taken')
    t.check("that Floor Release in G: Floor Taken", 'Floor Taken to the participant', R('6.3.5.7.4/p1/3.'),
            taken is not None, 'Floor Taken', taken and taken.get('msg'))
    t.check("that Floor Release in G: Floor Taken", "the Floor Taken: Granted Party's Identity probe-a, a Message "
            "Sequence Number, Permission to Request the floor", R('6.3.5.7.4/p1/3.#2'),
            tc_field(taken, "Granted Party's Identity") == mcptt_id(t, 'A')
            and isinstance(tc_field(taken, 'Message Sequence Number'), int)
            and tc_field(taken, 'Permission to Request the Floor') is not None,
            mcptt_id(t, 'A'), taken and (tc_field(taken, "Granted Party's Identity"),
                                         tc_field(taken, 'Message Sequence Number'),
                                         tc_field(taken, 'Permission to Request the Floor')))
    x0, x1 = sent_rtp(r, 'a-after')
    after = (rtp_to(t, r, 'B', x0, x1 + 0.3) + rtp_to(t, r, 'C', x0, x1 + 0.3)) if x0 else []
    t.check("the talker's RTP after its Floor Release", 'not forwarded', R('6.3.4.4.6/p1/1.'),
            x0 is not None and not after, 'no packet at probe-b, probe-c', f'{len(after)} packets')
    revoke = r.tc_of('a-revoke')
    t.check("RTP after its Floor Release, floor idle ('U: not permitted and Floor Idle')", 'Floor Revoke #3',
            R('6.3.5.3.8/p1/2.'), revoke is not None and cause(revoke) == 3, 'Floor Revoke #3',
            revoke and (revoke.get('msg'), cause(revoke)))
    ack2, idle2 = r.tc_of('a-ack2'), r.tc_of('a-idle2')
    t.check("Floor Release (ack bit) in 'U: not permitted but sends media', G: Floor Idle", 'Floor Ack and Floor Idle',
            R('6.3.5.7.4/p1/2.'), ack2 is not None and idle2 is not None, 'Floor Ack, Floor Idle',
            (ack2 and ack2.get('msg'), idle2 and idle2.get('msg')))
    released = at(r, 'a-rel2')
    before = [tc_field(e, 'Message Sequence Number') for e in r.tc(ua='A') if released and e['t'] < released
              and e.get('msg') in ('Floor Idle', 'Floor Taken')]
    first = next((e for e in r.tc(ua='A', msg='Floor Idle') if released and e['t'] >= released), None)
    msn = [max([n for n in before if isinstance(n, int)], default=None), tc_field(first, 'Message Sequence Number')]
    t.check("Floor Release (ack bit) in 'U: not permitted but sends media', G: Floor Idle",
            'the Floor Idle has the Message Sequence Number increased by 1 (from the last Floor Idle / Taken sent)',
            R('6.3.5.7.4/p1/2.#2'), all(isinstance(n, int) for n in msn) and msn[1] == msn[0] + 1, 'previous + 1', msn,
            'the T7 repeats of Floor Idle each take the next number')


# ------------------------------------------------------------------------------
@case('MP.floor.5', "Floor Idle: RTP of a participant never granted is not forwarded and revoked (#3); a floor control "
                    "message with no procedure in the state is discarded, the state unchanged")
def _(t):
    if not on_lab(t, 'base'):
        return
    steps = setup(t) + [
        rtp('b-rtp', 'B', count=40, ssrc=None),
        fw('b-revoke', 'B', 'Floor Revoke', timeout=1.5, since='step'),
        S.wait(1.5),
        fl('c-ack', 'C', 'Floor Ack', [('Source', 0), ('Message Type', 4)]),     # a Floor Ack nobody asked for
        S.wait(1.5),
        fl('c-qpr', 'C', 'Floor Queue Position Request'),                       # no procedure in Floor Idle
        S.wait(1.5),
        req('c-req', 'C'), fw('c-granted', 'C', 'Floor Granted'),
        fl('c-rel', 'C', 'Floor Release'), S.wait(0.5),
        S.bye('bye', 'call')]
    r = t.run(uas=members(t), steps=steps)
    b0, b1 = sent_rtp(r, 'b-rtp')
    leaked = (rtp_to(t, r, 'A', b0, b1 + 0.3) + rtp_to(t, r, 'C', b0, b1 + 0.3)) if b0 else []
    t.check("RTP in 'U: not permitted and Floor Idle' (never granted)", 'not forwarded to the others',
            R('6.3.5.3.8/p1/1.', '6.3.4.1/p16/2.', '6.3.5.1/p29/2.'), b0 is not None and not leaked,
            'no packet at probe-a, probe-c', f'{len(leaked)} packets')
    revoke = r.tc_of('b-revoke')
    t.check("RTP in 'U: not permitted and Floor Idle' (never granted)", 'Floor Revoke to the participant',
            R('6.3.5.3.8/p1/2.'), revoke is not None, 'Floor Revoke', revoke and revoke.get('msg'),
            'src/server/media.cpp:245 unpermitted_media: no Floor Revoke while the floor is idle unless the '
            'participant released the floor itself')
    t.check("RTP in 'U: not permitted and Floor Idle' (never granted)", 'the Floor Revoke has cause #3',
            R('6.3.5.3.8/p1/2.#2'), cause(revoke) == 3, 3, cause(revoke))
    # Floor Idle is repeated at each T7 (1 s, C7 10) in G: Floor Idle: not an answer
    s = at(r, 'c-ack')
    answered = [e for e in got(r, 'C', s, s + 1.4) if e.get('msg') != 'Floor Idle'] if s else []
    t.check('a Floor Ack nobody asked for (Message Type 4) in G: Floor Idle', 'discarded: no answer',
            R('6.3.4.1/p16/1.', '6.3.5.1/p29/1.'), s is not None and not answered, 'nothing but the T7 Floor Idle',
            names(answered))
    s = at(r, 'c-qpr')
    answered = [e for e in got(r, 'C', s, s + 1.4) if e.get('msg') != 'Floor Idle'] if s else []
    t.check("a Floor Queue Position Request in 'U: not permitted and Floor Idle' (no procedure in clause 6.3.5.3)",
            'discarded: no answer', R('6.3.5.1/p29/1.'), s is not None and not answered,
            'nothing but the T7 Floor Idle', names(answered),
            'src/mcptt/floor_control.cpp:196 answers a Floor Queue Position Request in every state')
    granted = r.tc_of('c-granted')
    t.check('the next Floor Request', 'granted as in G: Floor Idle: the state was kept',
            R('6.3.4.1/p16/3.', '6.3.5.1/p29/3.'), granted is not None, 'Floor Granted', granted and granted.get('msg'))


# ------------------------------------------------------------------------------
@case('MP.floor.6', 'T1 (End of RTP media): a talker that stops its RTP loses the floor (Floor Idle); its later RTP '
                    'is not forwarded')
def _(t):
    if not on_lab(t, 'base'):
        return
    steps = setup(t, 'B') + [
        req('a-req', 'A'), fw('a-granted', 'A', 'Floor Granted'), ack('a-ack', 'A', 1),
        rtp('a-rtp', 'A', count=25),
        fw('b-idle', 'B', 'Floor Idle', timeout=7),
        rtp('a-late', 'A', count=40),
        S.wait(0.5),
        S.bye('bye', 'call')]
    r = t.run(uas=members(t, 'AB'), steps=steps)
    _, last = sent_rtp(r, 'a-rtp')
    idle = at(r, 'b-idle')
    delay = round(idle - last, 2) if idle and last else None
    t.check('talker stops sending RTP', 'at T1 (4 s) expiry Floor Idle (single-talker group: no multi-talker floor '
            'control)', R('6.3.4.4.3/p1/4.'),
            delay is not None and 3.3 <= delay <= 5.5, '~4 s', delay)
    x0, x1 = sent_rtp(r, 'a-late')
    late = rtp_to(t, r, 'B', x0, x1 + 0.3) if x0 else []
    t.check('the former talker sends RTP again', 'not distributed to the others', R('6.3.4.4.3/p1/3.'),
            x0 is not None and idle is not None and not late, 'no packet at probe-b', f'{len(late)} packets')


# ------------------------------------------------------------------------------
@case('MP.floor.7', 'T20 / C20 (Floor Granted): a queued request granted without RTP following: the Floor Granted '
                    'repeated at most C20 times, the floor still taken')
def _(t):
    if not on_lab(t, 'base'):
        return
    steps = setup(t) + [
        req('a-req', 'A'), fw('a-granted', 'A', 'Floor Granted'), ack('a-ack', 'A', 1),
        rtp('a-rtp', 'A', count=10),
        req('b-req', 'B', priority=5), fw('b-queued', 'B', 'Floor Queue Position Info'),
        fl('a-rel', 'A', 'Floor Release'),
        # probe-b acknowledges each Floor Granted (no Floor Ack retransmission) and sends no RTP
        fw('b-granted', 'B', 'Floor Granted'), ack('b-ack1', 'B', 1),
        fw('b-granted2', 'B', 'Floor Granted', timeout=1.6), ack('b-ack2', 'B', 1),
        fw('b-granted3', 'B', 'Floor Granted', timeout=1.6), ack('b-ack3', 'B', 1),
        S.wait(0.8),
        req('c-req', 'C', priority=5), fw('c-answer', 'C', 'Floor Queue Position Info', timeout=0.5),
        S.wait(2.0),
        S.bye('bye', 'call')]
    r = t.run(uas=members(t), steps=steps)
    g0 = at(r, 'b-granted')
    grants = got(r, 'B', g0, g0 + 3.6, 'Floor Granted') if g0 else []
    gaps = [round(b['t'] - a['t'], 2) for a, b in zip(grants, grants[1:])]
    t.check('queued request granted, no RTP from the new talker', 'the Floor Granted is sent again at each T20 (1 s), '
            'C20 (3) times in all', 'TS 24.380 6.3.4.4.9',
            len(grants) == 3 and all(0.7 <= g <= 1.5 for g in gaps), '3 Floor Granted ~1 s apart', gaps,
            'each acknowledged by probe-b (no Floor Ack retransmission); T1 (4 s from the grant) ends it later')
    c = r.tc_of('c-answer')
    t.check('after C20 Floor Granted', "the floor control server stays in 'G: Floor Taken' (a new request is "
            'queued)', R('6.3.4.4.10/p1/1.'),
            c is not None and len(grants) <= 3, 'Floor Queue Position Info to probe-c', c and c.get('msg'))


# ------------------------------------------------------------------------------
@case('MP.floor.8', 'Queue: Floor Priority capped by the negotiated mc_priority / cap; queue full (#7); the optional '
                    'queued-user fields of Floor Granted and Floor Queue Position Info')
def _(t):
    if not on_lab(t, 'base'):
        return
    g = 'ptt-field'
    prio = 'mc_floor_ssrc={{tc_ssrc}};mc_queueing;mc_priority=99'
    steps = [S.group_call('call', group(t, g), sdp={'fmtp': prio})] + [
        S.expect(DLG[n], 'INVITE', ua=n, timeout=6) for n in 'BCN'] + [
        S.wait(0.5),
        req('c-req', 'C', priority=1), fw('c-granted', 'C', 'Floor Granted'), ack('c-ack', 'C', 1),
        rtp('c-rtp', 'C', count=10),
        req('b-req', 'B', priority=99), fw('b-queued', 'B', 'Floor Queue Position Info'),
        req('n-req', 'N', priority=5), fw('n-queued', 'N', 'Floor Queue Position Info'),
        req('a-req', 'A', priority=10), fw('a-full', 'A', 'Floor Deny'),
        fl('c-rel', 'C', 'Floor Release'),
        fw('b-granted', 'B', 'Floor Granted'),
        S.wait(0.5),
        S.bye('bye', 'call')]
    r = t.run(uas=members(t, 'ABCN', grp=g), steps=steps)
    offered = fmtp(r.received('b-inv'))
    negotiated = offered.get('mc_priority')
    queued = r.tc_of('b-queued')
    info = qinfo(queued)
    expected = min(99, int(negotiated) if str(negotiated).isdigit() else 99, 50)
    t.check('Floor Request with Floor Priority 99 above what probe-b may request', 'queued at the effective priority: '
            'the lower of 99, the negotiated mc_priority and the cap 50 (Queue Info priority)', R('6.3.5.4.4/p5/1.'),
            info is not None and info.get('priority') == expected, expected, info,
            f'mc_priority of the offer to probe-b: {negotiated}')
    deny = r.tc_of('a-full')
    t.check('queueing request when the queue (depth 2) is full', 'Floor Deny', R('6.3.5.4.4/p5/9.'),
            deny is not None and r.tc_of('n-queued') is not None, 'Floor Deny', deny and deny.get('msg'))
    t.check('queueing request when the queue (depth 2) is full', 'the Floor Deny has cause #7 (Queue full)',
            R('6.3.5.4.4/p5/9.#2'), cause(deny) == 7, 7, cause(deny))
    entries = [e for e in (r.tc_of('b-granted'), queued, r.tc_of('n-queued')) if e]
    fields = sorted({f[0] for e in entries for f in e.get('fields', [])})
    optional = [f for f in fields if f in ('Queue Size', 'Queued User ID', 'SSRC of queued floor participant')]
    t.check('Floor Granted and Floor Queue Position Info with others queued', 'the optional queued-user fields '
            '(Queue Size, SSRC of queued floor participant, Queued User ID) are not sent: nothing to keep together '
            'or to code', R('8.2.5/p8', '8.2.12/p21'), 'na', 'none', fields,
            'the server never sends them (send_floor_notice, src/mcptt/floor_control.cpp:423-460)')


# ------------------------------------------------------------------------------
@case('MP.floor.9', 'Pre-emptive Floor Request without queueing denied with cause #1, both while another pre-emptive '
                    'request is queued and while the talker has the pre-emptive priority')
def _(t):
    if not on_lab(t, 'base'):
        return
    # ptt-floor: probe-a (cap 90) and probe-b (cap 80) are floor pre-emptive from 75; probe-b answers without
    # mc_queueing (no queueing negotiated).
    # probe-b answers without "mc_queueing", with the offer's mc_priority (80, its cap; another value is refused:
    # "floor priority answer differs from offer")
    steps = [S.rules('B', dict(method='INVITE', sdp_options={'fmtp': 'mc_floor_ssrc={{tc_ssrc}};mc_priority=80'})),
             S.group_call('call', group(t), sdp={'fmtp': 'mc_floor_ssrc={{tc_ssrc}};mc_queueing;mc_priority=99'})] + [
        S.expect(DLG[n], 'INVITE', ua=n, timeout=6) for n in 'BC'] + [
        S.wait(0.5),
        # part 1: probe-c talks; probe-a pre-emptive revokes it (#4) and is queued
        req('c-req', 'C', priority=10), fw('c-granted', 'C', 'Floor Granted'), ack('c-ack', 'C', 1),
        rtp('c-rtp', 'C', count=10),
        req('a-req', 'A', priority=90), fw('c-revoke', 'C', 'Floor Revoke'),
        req('b-req', 'B', priority=80), fw('b-deny', 'B', 'Floor Deny'),
        fl('c-rel', 'C', 'Floor Release'), fw('a-granted', 'A', 'Floor Granted', timeout=4), ack('a-ack', 'A', 1),
        rtp('a-rtp', 'A', count=10),
        # part 2: the talker probe-a has the pre-emptive priority
        req('b-req2', 'B', priority=80), fw('b-deny2', 'B', 'Floor Deny'),
        fl('a-rel', 'A', 'Floor Release'), S.wait(0.5),
        S.bye('bye', 'call')]
    r = t.run(uas=members(t), steps=steps)
    b_fmtp = fmtp(r.answer(r.received('b-inv'))) if r.received('b-inv') else {}
    revoke = r.tc_of('c-revoke')
    t.check('pre-emptive Floor Request of probe-a while probe-c talks', 'probe-c revoked (#4), probe-a queued',
            'TS 24.380 6.3.4.4.7', revoke is not None and cause(revoke) == 4, '#4', revoke and cause(revoke))
    deny = r.tc_of('b-deny')
    t.check('pre-emptive Floor Request without queueing while another pre-emptive request is queued', 'Floor Deny',
            R('6.3.5.4.4/p5/6.'), deny is not None and 'mc_queueing' not in b_fmtp, 'Floor Deny',
            deny and deny.get('msg'), f'probe-b answer fmtp {b_fmtp}')
    t.check('pre-emptive Floor Request without queueing while another pre-emptive request is queued',
            'the Floor Deny has cause #1 (Another MCPTT client has permission)', R('6.3.5.4.4/p5/6.#2'),
            cause(deny) == 1, 1, cause(deny))
    deny2 = r.tc_of('b-deny2')
    t.check('pre-emptive Floor Request without queueing while the talker has the pre-emptive priority',
            'Floor Deny with cause #1', R('6.3.5.4.4/p5/6.', '6.3.5.4.4/p5/6.#2'),
            deny2 is not None and cause(deny2) == 1 and r.tc_of('a-granted') is not None, '#1',
            deny2 and cause(deny2))


# ------------------------------------------------------------------------------
def cancel(name, ua, users=None):
    """A Queued Floor Requests Cancel Request (purpose 0), of the users listed or of all (clause 8.2.15)."""
    fields = [('Queued Floor Requests Purpose', 0)]
    if users:
        fields.append(('List of Queued Users', users))
    return fl(name, ua, 'Queued Floor Requests', fields)


@case('MP.floor.10', 'Queued Floor Requests (Cancel Request): a dispatcher empties the queue (result 2 when empty, '
                     'the listed users or all removed, Cancel Notification, new positions); others are not authorised '
                     '(result 1)')
def _(t):
    if not on_lab(t, 'base'):
        return
    b = mcptt_id(t, 'B')
    steps = setup(t) + [
        req('c-req', 'C', priority=5), fw('c-granted', 'C', 'Floor Granted'), ack('c-ack', 'C', 1),
        rtp('c-rtp', 'C', count=10),
        # the dispatcher probe-a in 'U: not permitted and Floor Taken', queue empty
        cancel('a-empty', 'A'), fw('a-empty-res', 'A', 'Queued Floor Requests'),
        # probe-b queued, then probe-a itself (behind it); probe-a cancels probe-b's request
        req('b-req', 'B', priority=5), fw('b-queued', 'B', 'Floor Queue Position Info'),
        req('a-req', 'A', priority=5), fw('a-queued', 'A', 'Floor Queue Position Info'),
        cancel('a-list', 'A', [b]),
        fw('b-note', 'B', 'Queued Floor Requests'), fw('a-list-res', 'A', 'Queued Floor Requests'),
        fw('a-moved', 'A', 'Floor Queue Position Info'),
        rtp('c-keep', 'C', count=10),                          # T1 (4 s) of the talker
        # not authorised: probe-b in 'U: not permitted and Floor Taken', probe-c in 'U: permitted'
        cancel('b-cancel', 'B'), fw('b-res', 'B', 'Queued Floor Requests'),
        cancel('c-cancel', 'C'), fw('c-res', 'C', 'Queued Floor Requests'),
        rtp('c-keep2', 'C', count=10),
        # probe-b queued again; probe-a cancels all
        req('b-req2', 'B', priority=5), fw('b-queued2', 'B', 'Floor Queue Position Info'),
        cancel('a-all', 'A'), fw('b-note2', 'B', 'Queued Floor Requests'), fw('a-all-res', 'A', 'Queued Floor Requests'),
        fl('c-rel', 'C', 'Floor Release'), fw('a-idle', 'A', 'Floor Idle'),
        # the dispatcher talks: probe-b queued, probe-a (in 'U: permitted') cancels
        req('a-req2', 'A', priority=5), fw('a-granted', 'A', 'Floor Granted'), ack('a-ack', 'A', 1),
        rtp('a-rtp', 'A', count=10),
        req('b-req3', 'B', priority=5), fw('b-queued3', 'B', 'Floor Queue Position Info'),
        cancel('a-talker', 'A'), fw('b-note3', 'B', 'Queued Floor Requests'),
        fw('a-talker-res', 'A', 'Queued Floor Requests'),
        fl('a-rel', 'A', 'Floor Release'), S.wait(0.5),
        S.bye('bye', 'call')]
    r = t.run(uas=members(t), steps=steps)
    e = r.tc_of('a-empty-res')
    t.check("Cancel Request of the dispatcher in 'U: not permitted and Floor Taken'", 'forwarded to the arbitration: '
            'answered with a Queued Floor Requests', R('6.3.5.4.12/p1/1.', '6.3.4.4.13/p1/1.', '6.3.5.4.13/p1/1.'),
            e is not None, 'Queued Floor Requests', e and e.get('msg'))
    t.check('Cancel Request on an empty queue', 'Cancel Result (purpose 1), result 2 (queue already empty)',
            R('6.3.4.4.13/p1/1.#2'), purpose(e) == 1 and result(e) == 2, '1, 2', e and (purpose(e), result(e)))
    note, res = r.tc_of('b-note'), r.tc_of('a-list-res')
    t.check('Cancel Request listing probe-b (probe-b and probe-a queued)', "probe-b's request removed: Cancel "
            'Notification (purpose 2) to probe-b', R('6.3.4.4.13/p1/2.', '6.3.4.4.13/p1/2.#2', '6.3.5.4.13/p2/1.'),
            purpose(note) == 2, 'purpose 2', note and purpose(note))
    t.check('Cancel Request listing probe-b (probe-b and probe-a queued)', 'Cancel Result (purpose 1) result 0 to the '
            'dispatcher', R('6.3.4.4.13/p1/2.#3'), purpose(res) == 1 and result(res) == 0, '1, 0',
            res and (purpose(res), result(res)))
    moved = r.tc_of('a-moved')
    t.check('Cancel Request listing probe-b (probe-b and probe-a queued)', 'the remaining queued probe-a gets Floor '
            'Queue Position Info with its new position 1', R('6.3.4.4.13/p1/2.#4'),
            (qinfo(moved) or {}).get('position') == 1, 1, qinfo(moved),
            f"before: {qinfo(r.tc_of('a-queued'))}")
    for step, who, refs in (('b-res', "probe-b ('U: not permitted and Floor Taken')", ('6.3.5.4.12/p1/2.',
                                                                                          '6.3.5.4.12/p1/2.#2')),
                            ('c-res', "probe-c, the talker ('U: permitted')", ('6.3.5.5.11/p1/2.',
                                                                               '6.3.5.5.11/p1/2.#2'))):
        x = r.tc_of(step)
        t.check(f'Cancel Request of a user not authorised: {who}', 'Cancel Result (purpose 1), result 1 (not '
                'authorised)', R(*refs), purpose(x) == 1 and result(x) == 1, '1, 1', x and (purpose(x), result(x)))
    note2, res2 = r.tc_of('b-note2'), r.tc_of('a-all-res')
    t.check('Cancel Request without a list', 'all queued requests removed: Cancel Notification to probe-b, Cancel '
            'Result 0', R('6.3.4.4.13/p1/2.#2'), purpose(note2) == 2 and purpose(res2) == 1 and result(res2) == 0,
            '2; 1, 0', (note2 and purpose(note2), res2 and (purpose(res2), result(res2))))
    note3, res3 = r.tc_of('b-note3'), r.tc_of('a-talker-res')
    t.check("Cancel Request of the dispatcher in 'U: permitted'", 'forwarded to the arbitration: Cancel Notification '
            'to probe-b, the Cancel Result to the dispatcher', R('6.3.5.5.11/p1/1.', '6.3.5.5.12/p1/1.'),
            purpose(note3) == 2 and purpose(res3) == 1 and result(res3) == 0, '2; 1, 0',
            (note3 and purpose(note3), res3 and (purpose(res3), result(res3))))


# ------------------------------------------------------------------------------
@case('MP.floor.11', "'G: pending Floor Revoke' after a Floor Revoke Request of the dispatcher: Floor Revoke #7, the "
                     "talker's RTP still forwarded, Floor Revoke at each T8; at T3 the queued request granted or the "
                     "floor idle; a Floor Release ends the forwarding")
def _(t):
    if not on_lab(t, 'base'):
        return
    revoke_c = [('Floor Revoke Request User ID', mcptt_id(t, 'C'))]
    revoke_b = [('Floor Revoke Request User ID', mcptt_id(t, 'B'))]
    steps = setup(t) + [
        # part 1: probe-c talks, probe-b queued; the dispatcher probe-a asks for a revoke; probe-c ignores it
        req('c-req', 'C', priority=5), fw('c-granted', 'C', 'Floor Granted'), ack('c-ack', 'C', 1),
        rtp('c-rtp', 'C', count=10),
        req('b-req', 'B', priority=5), fw('b-queued', 'B', 'Floor Queue Position Info'),
        fl('a-rr', 'A', 'Floor Revoke Request', revoke_c), fw('c-revoke', 'C', 'Floor Revoke'),
        rtp('c-pending', 'C', count=60),                       # 1.2 s of media in 'G: pending Floor Revoke'
        fw('b-granted', 'B', 'Floor Granted', timeout=4), ack('b-ack', 'B', 1),
        rtp('b-rtp', 'B', count=10),
        # part 2: probe-b talks, nobody queued; revoke asked; probe-b ignores it
        fl('a-rr2', 'A', 'Floor Revoke Request', revoke_b), fw('b-revoke', 'B', 'Floor Revoke'),
        fw('a-idle', 'A', 'Floor Idle', timeout=4.5),
        # part 3: probe-c talks; revoke asked; probe-c releases at once
        req('c-req2', 'C', priority=5), fw('c-granted2', 'C', 'Floor Granted'), ack('c-ack2', 'C', 1),
        rtp('c-rtp2', 'C', count=10),
        fl('a-rr3', 'A', 'Floor Revoke Request', revoke_c), fw('c-revoke3', 'C', 'Floor Revoke'),
        fl('c-rel', 'C', 'Floor Release'), fw('a-idle3', 'A', 'Floor Idle'),
        rtp('c-after', 'C', count=30),
        S.wait(0.5),
        S.bye('bye', 'call')]
    r = t.run(uas=members(t), steps=steps)
    rv = r.tc_of('c-revoke')
    t.check("Floor Revoke Request of the authorised dispatcher in 'U: not permitted and Floor Taken'", 'forwarded to '
            'the arbitration: the talker gets a Floor Revoke', R('6.3.5.4.15/p1/1.'), rv is not None, 'Floor Revoke',
            rv and (rv.get('msg'), cause(rv)), 'cause #7 sent (6.3.4.4.16 p1 3 names #8: spec-defect candidate)')
    p0, p1 = sent_rtp(r, 'c-pending')
    fwd = (rtp_to(t, r, 'A', p0, p1 + 0.3), rtp_to(t, r, 'B', p0, p1 + 0.3)) if p0 else ([], [])
    t.check("the revoked talker's RTP in 'G: pending Floor Revoke'", 'still forwarded to the others',
            R('6.3.4.5.3/p1/2.', '6.3.5.6.4/p1/1.'), all(len(x) >= 40 for x in fwd), '60 packets each',
            [len(x) for x in fwd])
    t0 = at(r, 'c-revoke')
    again = got(r, 'C', t0, t0 + 2.9, 'Floor Revoke') if t0 else []
    gaps = [round(b['t'] - a['t'], 2) for a, b in zip(again, again[1:])]
    t.check('the talker does not release', 'Floor Revoke sent again at each T8 (1 s)', R('6.3.5.6.3/p1/1.'),
            len(again) >= 2 and all(0.7 <= g <= 1.6 for g in gaps), '>= 2, ~1 s apart', gaps)
    t.check('the talker does not release', 'the repeated Floor Revoke has the same Reject Cause and Floor Indicator',
            R('6.3.5.6.3/p1/1.#2'), len(again) >= 2 and all((cause(x), tc_field(x, 'Floor Indicator')) ==
                                                            (cause(again[0]), tc_field(again[0], 'Floor Indicator'))
                                                            for x in again), 'the same', [(cause(x), tc_field(
                x, 'Floor Indicator')) for x in again])
    g = at(r, 'b-granted')
    t.check('T3 (Stop talking grace, 3 s) expires with a queued request', 'the queued request (probe-b) is granted',
            R('6.3.4.5.5/p1/4.'), g is not None and t0 is not None and 2.5 <= g - t0 <= 4.0, '~3 s after the revoke',
            round(g - t0, 2) if g and t0 else None)
    t1, idle = at(r, 'b-revoke'), at(r, 'a-idle')
    t.check('T3 expires with an empty queue', "the floor becomes idle: Floor Idle ('G: Floor Idle')",
            R('6.3.4.5.5/p1/1.', '6.3.4.5.5/p1/5.'), t1 is not None and idle is not None and 2.5 <= idle - t1 <= 4.0,
            '~3 s after the revoke', round(idle - t1, 2) if t1 and idle else None)
    x0, x1 = sent_rtp(r, 'c-after')
    after = (rtp_to(t, r, 'A', x0, x1 + 0.3) + rtp_to(t, r, 'B', x0, x1 + 0.3)) if x0 else []
    t.check("Floor Release in 'G: pending Floor Revoke'", 'the RTP of the former talker is no longer forwarded',
            R('6.3.4.5.4/p1/1.'), x0 is not None and r.tc_of('a-idle3') is not None and not after, 'no packet',
            f'{len(after)} packets')


# ------------------------------------------------------------------------------
@case('MP.floor.12', 'T2 (Stop talking): a talker past the transmit time limit (30 s) gets Floor Revoke cause #2',
      slow=True)
def _(t):
    if not on_lab(t, 'base'):
        return
    steps = setup(t, 'B') + [
        req('a-req', 'A'), fw('a-granted', 'A', 'Floor Granted'), ack('a-ack', 'A', 1),
        rtp('a-rtp', 'A', count=1600),                             # 32 s
        fl('a-rel', 'A', 'Floor Release'), S.wait(0.5),
        S.bye('bye', 'call')]
    r = t.run(uas=members(t, 'AB'), steps=steps, timeout=120)
    a0, _ = sent_rtp(r, 'a-rtp')
    revokes = got(r, 'A', a0 or 0, msg='Floor Revoke') if a0 else []
    first = revokes[0] if revokes else None
    delay = round(first['t'] - a0, 1) if first else None
    t.check('talker past T2', 'Floor Revoke with cause #2 (Media burst too long) at T2 (30 s from the first RTP)',
            R('6.3.4.4.4/p1/2.'), first is not None and cause(first) == 2 and 28 <= delay <= 33, '#2 at ~30 s',
            (cause(first), delay) if first else None)


# ------------------------------------------------------------------------------
@case('MP.floor.13', 'T4 (Inactivity): a chat call with no talk for the inactivity time (20 s) is released (BYE to '
                     'the participants)', slow=True)
def _(t):
    if not on_lab(t, 'base'):
        return
    chat = group(t, 'ptt-chat')
    r = t.run(uas={n: dict(user=USERS[n], affiliate=[chat]) for n in 'AB'}, steps=[
        S.group_call('call', chat, session_type='chat'),
        S.group_call('b-inv', chat, ua='B', session_type='chat'),
        S.expect('a-bye', 'BYE', ua='A', timeout=30),
        S.expect('b-bye', 'BYE', ua='B', timeout=5),
    ], timeout=120)
    joined = r.final('b-inv')
    byes = [r.received('a-bye'), r.received('b-bye')]
    delay = round(byes[0]['time'] - joined['time'], 1) if byes[0] and joined else None
    t.check('chat call without media for T4', 'the call is released: BYE to both participants',
            R('6.3.4.3.5/p1/1.'), all(byes) and delay is not None and 17 <= delay <= 26, 'BYE at ~20 s',
            ([bool(x) for x in byes], delay))


# ------------------------------------------------------------------------------
@case('MP.floor.14', 'Release: a participant that left gets no RTP and its floor control and RTP on the old ports '
                     'are ignored; after the call release the floor control and RTP on its ports go nowhere')
def _(t):
    if not on_lab(t, 'base'):
        return
    steps = setup(t) + [
        req('c-req', 'C'), fw('c-granted', 'C', 'Floor Granted'), ack('c-ack', 'C', 1),
        rtp('c-rtp', 'C', count=10),
        S.bye('b-bye', 'b-inv', ua='B'),
        rtp('c-rtp2', 'C', count=40),
        req('b-old', 'B'), S.wait(1.0),
        rtp('b-old-rtp', 'B', count=30, ssrc=None),
        fl('c-rel', 'C', 'Floor Release'), fw('a-idle', 'A', 'Floor Idle'),
        S.bye('bye', 'call'),
        S.expect('c-bye', 'BYE', ua='C', timeout=5),
        S.wait(0.5),
        req('c-old', 'C'), S.wait(1.0),
        rtp('c-old-rtp', 'C', count=30, ssrc=None),
        S.wait(0.5)]
    r = t.run(uas=members(t), steps=steps)
    left = r.final('b-bye')
    x0, x1 = sent_rtp(r, 'c-rtp2')
    to_b = rtp_to(t, r, 'B', x0, x1 + 0.3) if x0 else []
    to_a = rtp_to(t, r, 'A', x0, x1 + 0.3) if x0 else []
    t.check('probe-b left (BYE) while probe-c talks', 'no RTP to its audio port any more; the others still get it',
            R('6.3.5.8.2/p1/2.'), r.status('b-bye') == 200 and x0 is not None and not to_b and len(to_a) >= 30,
            'none to probe-b, 40 to probe-a', (len(to_b), len(to_a)))
    s = at(r, 'b-old')
    answers = got(r, 'B', s, s + 1.0) if s else []
    t.check('Floor Request of the participant that left, on its old ports', 'ignored (no answer)',
            R('6.3.5.8.2/p1/3.', '6.3.5.2.1/p1', '6.3.5.9.2/p1/1.'), s is not None and not answers, 'nothing',
            names(answers))
    y0, y1 = sent_rtp(r, 'b-old-rtp')
    leaked = (rtp_to(t, r, 'A', y0, y1 + 0.3) + rtp_to(t, r, 'C', y0, y1 + 0.3)) if y0 else []
    t.check('RTP of the participant that left, on its old ports', 'not forwarded', R('6.3.5.8.2/p1/4.'),
            y0 is not None and not leaked, 'no packet', f'{len(leaked)} packets')
    ended = r.received('c-bye')
    s2 = at(r, 'c-old')
    answers2 = got(r, 'C', s2, s2 + 1.0) if s2 else []
    t.check('after the call release (initiator BYE)', 'a Floor Request on the released call\'s ports gets no answer '
            "(resources released, 'Start-stop')",
            R('6.3.4.2.1/p1', '6.3.4.7.2/p1/1.', '6.3.4.7.2/p1/2.', '6.4.4/p2/2.'),
            ended is not None and s2 is not None and not answers2, 'nothing', names(answers2))
    z0, z1 = sent_rtp(r, 'c-old-rtp')
    later = rtp_to(t, r, 'A', ended['time'] if ended else 0) + rtp_to(t, r, 'C', ended['time'] if ended else 0)
    t.check('after the call release (initiator BYE)', 'the server sends no RTP to the clients any more',
            R('6.3.4.6.2/p2/1.', '6.4.4/p1/2.'), ended is not None and z0 is not None and not later, 'no packet',
            f'{len(later)} packets')


# ------------------------------------------------------------------------------
@case('MP.floor.15', 'Implicit floor request granted in the 200 (OK) (mcptt.implicit_grant_in_answer): the answer '
                     'has "mc_granted"')
def _(t):
    if not on_lab(t, 'base'):
        return
    granted = 'mc_floor_ssrc={{tc_ssrc}};mc_queueing;mc_implicit_request;mc_granted'
    steps = [S.group_call('call', group(t, 'ptt-field'), sdp={'fmtp': granted}),
             S.expect('b-inv', 'INVITE', ua='B', timeout=6),
             fw('b-taken', 'B', 'Floor Taken', timeout=3, since='dialog'),
             S.wait(1.0),
             fl('a-rel', 'A', 'Floor Release'), S.wait(0.5),
             S.bye('bye', 'call')]
    r = t.run(uas=members(t, 'AB', grp='ptt-field'), steps=steps)
    answer = fmtp(r.final('call'))
    grants = [e for e in r.tc(ua='A') if e.get('msg') == 'Floor Granted']
    t.check('initial INVITE with mc_implicit_request and mc_granted, floor free', 'the 200 (OK) grants the floor: '
            '"mc_granted" in the SDP answer', R('14.3.4/p2'), r.status('call') == 200 and 'mc_granted' in answer,
            'mc_granted', answer, f'{len(grants)} Floor Granted message(s); Floor Taken at probe-b: '
                                  f'{r.tc_of("b-taken") is not None}')


# ------------------------------------------------------------------------------
@case('MP.floor.16', 'Floor Request without queueing and without mc_priority, or not pre-emptive without queueing: '
                     'Floor Deny #1; the talker\'s own Floor Request: Floor Granted again; a Floor Release (ack asked) '
                     'in Floor Idle: Floor Ack and Floor Idle')
def _(t):
    if not on_lab(t, 'base'):
        return
    # probe-c originates the call offering neither mc_queueing nor mc_priority, so the server's answer has neither (an
    # answer of the server's own offer that drops its mc_priority makes the server release the leg: src/server/
    # server.cpp "floor priority answer differs from offer"); probe-b answers with mc_priority 80 (its cap, the
    # offer's value) and no mc_queueing
    steps = [S.rules('B', dict(method='INVITE', sdp_options={'fmtp': 'mc_floor_ssrc={{tc_ssrc}};mc_priority=80'}))] + \
        setup(t, invited='AB', ua='C', sdp={'fmtp': NO_QUEUE}) + [
        req('a-req', 'A', priority=5), fw('a-granted', 'A', 'Floor Granted'), ack('a-ack', 'A', 1),
        rtp('a-rtp', 'A', count=10),
        req('c-req', 'C', priority=5), fw('c-deny', 'C', 'Floor Deny'),
        req('b-req', 'B', priority=10), fw('b-deny', 'B', 'Floor Deny'),
        req('a-again', 'A', priority=5), fw('a-granted2', 'A', 'Floor Granted'), ack('a-ack2', 'A', 1),
        fl('a-rel', 'A', 'Floor Release'), fw('b-idle', 'B', 'Floor Idle'), S.wait(0.5),
        fl('b-rel', 'B', 'Floor Release', ack=True), fw('b-ack', 'B', 'Floor Ack'), S.wait(0.3),
        S.wait(0.5),
        S.bye('bye', 'c-inv', ua='C')]
    r = t.run(uas=members(t), steps=steps)
    b_fmtp = fmtp(r.answer(r.received('b-inv'))) if r.received('b-inv') else {}
    c_fmtp = fmtp(r.final('c-inv'))
    t.check('probe-a talks', 'plumbing: Floor Granted', 'TS 24.380 6.3.4.3.3', r.tc_of('a-granted') is not None,
            'Floor Granted', r.tc_of('a-granted') and r.tc_of('a-granted').get('msg'))
    deny = r.tc_of('c-deny')
    step = 'Floor Request of probe-c (no queueing, no mc_priority negotiated) while probe-a talks'
    t.check(step, 'Floor Deny', R('6.3.5.4.4/p3/1.'), deny is not None and 'mc_queueing' not in c_fmtp
            and 'mc_priority' not in c_fmtp, 'Floor Deny', deny and deny.get('msg'), f'the 200 (OK) to probe-c: {c_fmtp}')
    t.check(step, 'the Floor Deny has cause #1 (Another MCPTT client has permission)', R('6.3.5.4.4/p3/1.#2'),
            cause(deny) == 1, 1, cause(deny))
    deny = r.tc_of('b-deny')
    step = 'Floor Request of probe-b (mc_priority 80, no queueing) with the non-pre-emptive priority 10'
    t.check(step, 'Floor Deny', R('6.3.5.4.4/p5/7.'), deny is not None and 'mc_queueing' not in b_fmtp,
            'Floor Deny', deny and deny.get('msg'), f'probe-b answer fmtp {b_fmtp}')
    t.check(step, 'the Floor Deny has cause #1 (Another MCPTT client has permission)', R('6.3.5.4.4/p5/7.#2'),
            cause(deny) == 1, 1, cause(deny))
    again = r.tc_of('a-granted2')
    step = 'probe-a, the talker, sends a Floor Request again'
    t.check(step, 'forwarded to the arbitration: a Floor Granted to probe-a', R('6.3.5.5.7/p1/1.', '6.3.4.4.8/p1/1.'),
            again is not None, 'Floor Granted', again and again.get('msg'))
    duration, prio = tc_field(again, 'Duration') if again else None, tc_field(again, 'Floor Priority') if again else None
    t.check(step, 'the Floor Granted carries the running T2 in Duration (at most 30 s) and the granted priority',
            R('6.3.4.4.8/p1/1.#2'), isinstance(duration, int) and 0 < duration <= 30 and prio is not None,
            'Duration <= 30, Floor Priority', f'Duration {duration}, Floor Priority {prio}')
    fa = r.tc_of('b-ack')
    released = at(r, 'b-rel')
    idle = next(iter(got(r, 'B', released, msg='Floor Idle')), None) if released else None
    step = "probe-b (not permitted) sends a Floor Release with the ack bit while the floor is idle"
    t.check(step, 'a Floor Ack', R('6.3.5.3.7/p1/1.'), fa is not None, 'Floor Ack', fa and fa.get('msg'))
    t.check(step, 'the Floor Ack has Message Type 4 (Floor Release) and Source 2 (controlling function)',
            R('6.3.5.3.7/p1/1.#2'), fa is not None and tc_field(fa, 'Message Type') == 4 and tc_field(fa, 'Source') == 2,
            'Message Type 4, Source 2', fa and (tc_field(fa, 'Message Type'), tc_field(fa, 'Source')))
    t.check(step, 'a Floor Idle to probe-b', R('6.3.5.3.7/p1/2.'), idle is not None, 'Floor Idle',
            idle and idle.get('msg'))
    before = next(iter(got(r, 'B', at(r, 'a-rel') or 0, msg='Floor Idle')), None)
    now = idle
    n0 = tc_field(before, 'Message Sequence Number') if before else None
    n1 = tc_field(now, 'Message Sequence Number') if now else None
    t.check(step, 'the Floor Idle has the Message Sequence Number increased by 1', R('6.3.5.3.7/p1/2.#2'),
            isinstance(n0, int) and n1 == (n0 + 1) % 65536, f'{n0} + 1', n1)


# ------------------------------------------------------------------------------
@case('MP.floor.17', 'Implicit floor request of an upgrade to an emergency group call while another talks: Floor Revoke '
                     '#4, the requester queued first with Floor Queue Position Info; the talker leaving the call: '
                     'Floor Idle')
def _(t):
    if not on_lab(t, 'base'):
        return
    import mcp_ext as X
    field = group(t)
    steps = setup(t) + [
        req('c-req', 'C', priority=5), fw('c-granted', 'C', 'Floor Granted'), ack('c-ack', 'C', 1),
        rtp('c-rtp', 'C', count=10),
        req('b-req', 'B', priority=5), fw('b-queued', 'B', 'Floor Queue Position Info'),
        # TS 24.379 clause 6.4 p3: the upgrade is an implicit floor request with "mc_implicit_request" in its offer
        X.reinvite('a-emerg', 'call', group=field, rp=X.RP['emergency'], emergency=True, alert=False,
                   sdp={'fmtp': IMPLICIT}),
        fw('c-revoke', 'C', 'Floor Revoke', timeout=4), fw('a-queued', 'A', 'Floor Queue Position Info', timeout=4),
        fl('c-rel', 'C', 'Floor Release'), fw('a-granted', 'A', 'Floor Granted', timeout=4), ack('a-ack', 'A', 1),
        rtp('a-rtp', 'A', count=10),
        S.bye('a-leaves', 'call'), S.wait(1.5),
        S.bye('bye', 'b-inv', ua='B'), S.wait(0.3)]
    r = t.run(uas=members(t), steps=steps)
    t.check('probe-c talks, probe-b queued', 'plumbing: Floor Granted, Floor Queue Position Info',
            'TS 24.380 6.3.4.4.6', r.tc_of('c-granted') is not None and r.tc_of('b-queued') is not None,
            'both', (r.tc_of('c-granted') is not None, r.tc_of('b-queued') is not None))
    revoke, queued = r.tc_of('c-revoke'), r.tc_of('a-queued')
    step = "probe-a upgrades the call to an emergency group call (an implicit floor request) while probe-c talks"
    t.check(step, 'the implicit request reaches the arbitration: probe-c gets a Floor Revoke',
            R('6.3.5.4.8/p1/1.'), r.status('a-emerg') == 200 and revoke is not None, 're-INVITE 200, Floor Revoke',
            f"{r.status('a-emerg')} {revoke and revoke.get('msg')}")
    t.check(step, 'the Floor Revoke has cause #4 (Media Burst pre-empted)', R('6.3.4.4.12/p1/3.'),
            cause(revoke) == 4, 4, cause(revoke))
    info = qinfo(queued)
    t.check(step, 'probe-a gets a Floor Queue Position Info (queueing negotiated)', R('6.3.4.4.12/p1/6.'),
            queued is not None, 'Floor Queue Position Info', queued and queued.get('msg'))
    t.check(step, 'probe-a is in front of the queued probe-b: position 1', R('6.3.4.4.12/p1/5.'),
            (info or {}).get('position') == 1, 1, info)
    t.check(step, 'the Queue Info has the position and the floor priority; the Floor Indicator has the emergency bit',
            R('6.3.4.4.12/p1/6.#2'), info is not None and 'priority' in info and bit(queued, 'emergency'),
            'Queue Info, emergency bit', f'{info} emergency {bit(queued, "emergency")}')
    t.check('probe-c releases', 'probe-a is granted before probe-b', 'TS 24.380 6.3.4.5.4',
            r.tc_of('a-granted') is not None, 'Floor Granted', r.tc_of('a-granted') is not None)
    left = (r.sent('a-leaves') or {}).get('time')
    after = [e for e in got(r, 'B', left) if e.get('msg') in ('Floor Idle', 'Floor Granted')] if left else []
    t.check('probe-a, the talker, leaves the call (BYE)', "the arbitration learns it and enters 'G: Floor Idle': "
            'probe-b, still queued, is granted (or gets Floor Idle)', R('6.3.5.8.2/p1/5.', '6.3.4.4.11/p1/1.'),
            bool(after), 'Floor Granted or Floor Idle to probe-b', names(after[:2]))


# The cases of the two-server lab (MP.floor.1xx, route nc) and of the pre-established lab (MP.floor.2xx, route pre)
# live in their own modules.
import mcp_cases_floor_pre  # noqa: F401,E402
try:
    import mcp_cases_floor_nc  # noqa: F401,E402
except ModuleNotFoundError as error:  # not written yet
    if error.name != 'mcp_cases_floor_nc':
        raise
# The multi-talker cases (MP.floor.mt*, lab extra mcv_lab.py multi-talker).
import mcp_cases_floor_mt  # noqa: F401,E402


# ------------------------------------------------------------------------------
def dual(entry):
    return bit(entry, 'dual-floor')


@case('MP.floor.19', 'Audio cut-in floor control (ptt-cutin): each Floor Request while another talks revokes the '
                     'talker (cause #4) and is granted at once (T3 zero), whatever the priorities; never queued')
def _(t):
    if not on_lab(t, 'base'):
        return
    g = 'ptt-cutin'
    steps = setup(t, grp=g) + [
        # probe-a (cap 90, pre-emptive) talks; probe-c (cap 10) cuts in; then probe-b (80, with queueing) cuts in
        req('a-req', 'A', priority=90), fw('a-granted', 'A', 'Floor Granted'), ack('a-ack', 'A', 1),
        rtp('a-rtp', 'A', count=10),
        req('c-req', 'C', priority=10), fw('a-revoke', 'A', 'Floor Revoke', timeout=2, since='step'),
        fw('c-granted', 'C', 'Floor Granted', timeout=2, since='dialog'), ack('c-ack', 'C', 1),
        fw('a-taken', 'A', 'Floor Taken', timeout=2),
        rtp('c-rtp', 'C', count=10),
        req('b-req', 'B', priority=80), fw('c-revoke', 'C', 'Floor Revoke', timeout=2, since='step'),
        fw('b-granted', 'B', 'Floor Granted', timeout=2, since='dialog'), ack('b-ack', 'B', 1),
        S.wait(0.3),
        fl('b-rel', 'B', 'Floor Release'), fw('a-idle', 'A', 'Floor Idle', timeout=2),
        S.wait(0.3),
        S.bye('bye', 'call')]
    r = members(t, grp=g)
    r = t.run(uas=r, steps=steps)
    revoke, granted = r.tc_of('a-revoke'), r.tc_of('c-granted')
    t.check('probe-c (priority 10) asks for the floor while probe-a (90, pre-emptive) talks',
            'Floor Revoke to probe-a, cause #4, not according to priority', R('6.3.5.4.4/p1/1.'),
            revoke is not None and cause(revoke) == 4, 'Floor Revoke #4', revoke and (revoke.get('msg'), cause(revoke)))
    t.check('the cut-in request', 'Floor Granted to probe-c at once: T3 counts as zero', R('6.3.4.5.1/p2'),
            granted is not None and revoke is not None and granted['t'] - revoke['t'] < 1.0, 'within 1 s',
            round(granted['t'] - revoke['t'], 2) if granted and revoke else None)
    t.check('the revoked talker probe-a', "Floor Taken naming probe-c: it is in 'U: not permitted and Floor Taken'",
            R('6.3.5.4.4/p1/2.'), r.tc_of('a-taken') is not None, 'Floor Taken', bool(r.tc_of('a-taken')))
    b_pos = got(r, 'B', at(r, 'b-req') or 0, at(r, 'b-granted') or float('inf'), 'Floor Queue Position Info')
    t.check('probe-b (with queueing) asks while probe-c talks', 'Floor Revoke to probe-c and Floor Granted to probe-b, '
            'no queueing', R('6.3.5.4.4/p1/1.'),
            r.tc_of('c-revoke') is not None and r.tc_of('b-granted') is not None and not b_pos,
            'Floor Revoke, Floor Granted, no Queue Position Info',
            (bool(r.tc_of('c-revoke')), bool(r.tc_of('b-granted')), names(b_pos)))
    t.check('probe-b releases', 'Floor Idle: nobody was queued', 'TS 24.380 6.3.4.4.6', r.tc_of('a-idle') is not None,
            'Floor Idle', bool(r.tc_of('a-idle')))


@case('MP.floor.18', "Dual floor control (lab dual: mcv_lab.py dual-floor): a pre-emptive Floor Request while another "
                     "talks overrides without revoke; both talkers' media is forwarded; the overriding participant's "
                     "Floor Request, Floor Release and T11, and the overridden one's release handing it the floor")
def _(t):
    if not on_lab(t, 'dual'):
        return
    # probe-a offers mc_priority 99 (its cap 90, pre-emptive from 75), as in MP.floor.9
    steps = setup(t, sdp={'fmtp': 'mc_floor_ssrc={{tc_ssrc}};mc_queueing;mc_priority=99'}) + [
        # part 1: probe-c talks; probe-a (pre-emptive, 90) overrides it without revoke
        req('c-req', 'C', priority=10), fw('c-granted', 'C', 'Floor Granted'), ack('c-ack', 'C', 1),
        rtp('c-rtp', 'C', count=10),
        req('a-req', 'A', priority=90), fw('a-granted', 'A', 'Floor Granted'), ack('a-ack', 'A', 1),
        S.wait(0.4),
        rtp('a-rtp', 'A', count=15), rtp('c-rtp2', 'C', count=15),
        # the overriding participant asks again: Floor Granted with what is left of T12
        req('a-req2', 'A', priority=90), fw('a-granted2', 'A', 'Floor Granted'), ack('a-ack2', 'A', 1),
        # the overriding participant releases
        fl('a-rel', 'A', 'Floor Release'), fw('a-taken', 'A', 'Floor Taken'),
        S.wait(0.3), rtp('a-late', 'A', count=10), S.wait(0.3),
        # part 2: probe-a overrides again and sends nothing: T11 (as T1, 4 s) ends the dual floor
        rtp('c-keep', 'C', count=10),
        req('a-req3', 'A', priority=90), fw('a-granted3', 'A', 'Floor Granted'), ack('a-ack3', 'A', 1),
        rtp('c-keep2', 'C', count=150, interval=0.04),     # probe-c keeps its floor (T1) while T11 of probe-a runs
        # part 3: probe-a overrides once more and talks; probe-c releases: probe-a keeps talking with the floor
        req('a-req4', 'A', priority=90), fw('a-granted4', 'A', 'Floor Granted'), ack('a-ack4', 'A', 1),
        rtp('a-rtp4', 'A', count=10),
        fl('c-rel', 'C', 'Floor Release'), fw('c-taken4', 'C', 'Floor Taken'),
        S.wait(0.2), rtp('a-rtp5', 'A', count=15),
        fl('a-rel5', 'A', 'Floor Release'), fw('b-idle5', 'B', 'Floor Idle'),
        S.wait(0.5),
        S.bye('bye', 'call')]
    r = t.run(uas=members(t), steps=steps)
    def first(ua, msg, start, end):
        found = got(r, ua, at(r, start) or float('inf'), (at(r, end) or float('inf')) if end else float('inf'), msg)
        return found[0] if found else None

    granted = r.tc_of('a-granted')
    c_taken, b_taken = first('C', 'Floor Taken', 'a-req', 'a-req2'), first('B', 'Floor Taken', 'a-req', 'a-req2')
    revokes = got(r, 'C', at(r, 'a-req') or 0, at(r, 'a-rel') or float('inf'), 'Floor Revoke')
    t.check('pre-emptive Floor Request of probe-a while probe-c talks, dual floor allowed', 'no Floor Revoke to '
            'probe-c: Floor Granted to probe-a', R('6.3.4.4.7/p1/3.', '6.3.6.2.2/p1/1.'),
            granted is not None and not revokes, 'Floor Granted, no revoke', (granted and granted.get('msg'),
                                                                             names(revokes)))
    t.check('Floor Granted to the overriding participant', 'with the G-bit (dual floor)', R('6.3.6.3.2/p1/1.', '6.3.5.4.9/p1/3.'),
            dual(granted), 'G', granted and tc_field(granted, 'Floor Indicator'))
    t.check('Floor Granted to the overriding participant', 'with a Duration (T12) and the granted priority',
            R('6.3.6.3.2/p1/1.#2'),
            tc_field(granted, 'Duration') is not None and tc_field(granted, 'Floor Priority') == 90,
            'Duration, priority 90', granted and (tc_field(granted, 'Duration'), tc_field(granted, 'Floor Priority')))
    t.check('the overridden participant probe-c', 'Floor Taken with the G-bit, no revoke', R(
        '6.3.6.3.2/p1/3.', '6.3.5.5.9/p1/1.'), c_taken is not None and dual(c_taken), 'Floor Taken G',
        c_taken and (c_taken.get('msg'), tc_field(c_taken, 'Floor Indicator')))
    t.check('a listener of both, probe-b', 'Floor Taken with the G-bit', R('6.3.6.3.2/p1/3.', '6.3.5.4.10/p1/1.'),
            b_taken is not None and dual(b_taken), 'Floor Taken G',
            b_taken and (b_taken.get('msg'), tc_field(b_taken, 'Floor Indicator')))
    a0, a1 = sent_rtp(r, 'a-rtp')
    c0, c1 = sent_rtp(r, 'c-rtp2')
    to_b_a = rtp_to(t, r, 'B', (a0 or 0) - 0.05, (a1 or 0) + 0.2)
    to_c_a = rtp_to(t, r, 'C', (a0 or 0) - 0.05, (a1 or 0) + 0.2)
    t.check("the overriding participant's RTP media", 'forwarded to the listeners and the overridden participant',
            R('6.3.6.3.5/p1/3.', '6.3.5.5.8/p1/1.'), len(to_b_a) >= 10 and len(to_c_a) >= 10, '>= 10 each',
            (len(to_b_a), len(to_c_a)))
    to_a_c = rtp_to(t, r, 'A', (c0 or 0) - 0.05, (c1 or 0) + 0.2)
    to_b_c = rtp_to(t, r, 'B', (c0 or 0) - 0.05, (c1 or 0) + 0.2)
    t.check("the overridden participant's RTP media", 'still forwarded, also to the overriding participant',
            R('6.3.5.5.8/p1/2.', '6.3.5.5.9/p1/3.'), len(to_a_c) >= 10 and len(to_b_c) >= 10, '>= 10 each',
            (len(to_a_c), len(to_b_c)))
    g2 = r.tc_of('a-granted2')
    t.check("Floor Request of the overriding participant in 'D: Floor Taken'", 'Floor Granted with the G-bit',
            R('6.3.6.3.7/p1/1.', '6.3.5.5.7/p1/2.'), g2 is not None and dual(g2), 'Floor Granted G',
            g2 and tc_field(g2, 'Floor Indicator'))
    c_idle, b_idle = first('C', 'Floor Idle', 'a-rel', 'a-req3'), first('B', 'Floor Idle', 'a-rel', 'a-req3')
    a_taken = r.tc_of('a-taken')
    t.check('Floor Release of the overriding participant', 'Floor Idle with the G-bit to the overridden participant '
            'and the listeners', R('6.3.6.3.6/p1/6.', '6.3.5.5.3/p1/2.', '6.3.5.5.4/p1/1.'),
            dual(c_idle) and dual(b_idle), 'Floor Idle G to C and B', (names([x for x in (c_idle, b_idle) if x])))
    t.check('Floor Release of the overriding participant', 'Floor Taken naming the permitted participant to it',
            R('6.3.6.3.6/p1/7.'), a_taken is not None, 'Floor Taken', a_taken and a_taken.get('msg'))
    l0, l1 = sent_rtp(r, 'a-late')
    late = rtp_to(t, r, 'B', (l0 or 0) - 0.05, (l1 or 0) + 0.1)
    t.check("RTP of the former overriding participant after its release", 'not forwarded',
            R('6.3.6.3.6/p1/1.'), l0 is not None and not late, 0, len(late))
    c_idle2, a_taken2 = first('C', 'Floor Idle', 'a-req3', 'a-req4'), first('A', 'Floor Taken', 'a-req3', 'a-req4')
    g3 = r.tc_of('a-granted3')
    t.check('the overriding participant sends no media for T11', 'the dual floor ends: Floor Idle with the G-bit to '
            'the overridden participant, Floor Taken to the overriding one', R('6.3.6.3.3/p1/4.', '6.3.6.3.3/p1/5.'),
            g3 is not None and dual(c_idle2) and a_taken2 is not None, 'Floor Idle G, Floor Taken',
            (c_idle2 and c_idle2.get('msg'), a_taken2 and a_taken2.get('msg')),
            f"after {round(c_idle2['t'] - g3['t'], 2) if c_idle2 and g3 else None} s")
    c_taken4, b_idle4 = r.tc_of('c-taken4'), first('B', 'Floor Idle', 'c-rel', 'a-rel5')
    t.check('the overridden participant releases during the dual floor', 'Floor Taken naming the overriding '
            'participant to it, Floor Idle to the listener of both', R('6.3.4.3.2/p2/2.', '6.3.4.3.2/p2/3.',
                                                                         '6.3.5.5.3/p1/3.'),
            c_taken4 is not None and b_idle4 is not None, 'Floor Taken, Floor Idle',
            (c_taken4 and c_taken4.get('msg'), b_idle4 and b_idle4.get('msg')))
    f0, f1 = sent_rtp(r, 'a-rtp5')
    kept = rtp_to(t, r, 'B', (f0 or 0) - 0.05, (f1 or 0) + 0.2)
    t.check('the overriding participant after the general floor ended', 'keeps talking with the floor (its media '
            'forwarded, its Floor Release ends it with Floor Idle)', R('6.3.4.3.2/p2/4.', '6.3.6.3.9/p1/3.'),
            len(kept) >= 10 and r.tc_of('b-idle5') is not None, '>= 10, Floor Idle',
            (len(kept), r.tc_of('b-idle5') is not None))


# ------------------------------------------------------------------------------
@case('MP.floor.40', 'Over the lab with T1 2 s and T3 8 s (mcv_lab.py short-t1): T1 of the revoked talker expires in '
                     '\'G: pending Floor Revoke\' before T3: the floor is ended at T1 and given to the pre-emptive '
                     'requester (TS 24.380 clause 6.3.4.5.6)')
def _(t):
    if not on_lab(t, 'base'):
        return
    site = json.loads((t.lab.directory / 'generated/site.json').read_text())
    timers = site.get('service_config', {}).get('mcptt', {}).get('fc_timers_counters', {})
    if timers.get('t1') != 2000 or timers.get('t3') != 8000:
        t.check('lab', 'the case needs the short-t1 lab (T1 2 s, T3 8 s)', '', 'na', 'T1 2000, T3 8000', timers)
        return
    steps = setup(t, sdp={'fmtp': 'mc_floor_ssrc={{tc_ssrc}};mc_queueing;mc_priority=99'}) + [
        req('c-req', 'C', priority=10), fw('c-granted', 'C', 'Floor Granted'), ack('c-ack', 'C', 1),
        rtp('c-rtp', 'C', count=10),
        # probe-a's pre-emptive request revokes probe-c (#4: T1 stopped, clause 6.3.4.4.7 step 3 a); probe-c's
        # media in 'G: pending Floor Revoke' restarts T1 (clause 6.3.4.5.3); then it stops, with no Floor Release
        req('a-req', 'A', priority=90), fw('c-revoke', 'C', 'Floor Revoke'),
        rtp('c-rtp2', 'C', count=10),
        fw('a-granted', 'A', 'Floor Granted', timeout=9), ack('a-ack', 'A', 1),
        S.wait(0.3),
        fl('a-rel', 'A', 'Floor Release'), S.wait(0.5),
        S.bye('bye', 'call')]
    r = t.run(uas=members(t), steps=steps)
    revoke, granted = r.tc_of('c-revoke'), r.tc_of('a-granted')
    t.check('probe-a\'s pre-emptive Floor Request while probe-c talks', 'plumbing: probe-c revoked (#4)',
            'TS 24.380 6.3.4.4.7', revoke is not None and cause(revoke) == 4, '#4', revoke and cause(revoke))
    c0, c1 = sent_rtp(r, 'c-rtp2')
    gap = round(float(granted['t']) - c1, 2) if granted and c1 else None
    step = 'probe-c (revoked) sends media for a moment, then no more and no Floor Release'
    t.check(step, 'T1 (2 s) from its last RTP packet ends its floor: T3 (8 s) stopped, the floor given to the queued '
            'pre-emptive request of probe-a about 2 s after probe-c\'s media', R('6.3.4.5.6/p1/1.', '6.3.4.5.3/p1/1.'),
            gap is not None and 1.5 <= gap <= 4.5, '2 s (1.5 to 4.5), not 8 s', gap)
