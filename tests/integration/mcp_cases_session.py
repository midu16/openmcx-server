#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Active MCPTT server probe, family session (docs/mcptt/server-triage/session.csv of the suite): TS 24.379 clauses
5 to 8. The first cases (MP.session.1-4) are the framework's smoke cases: they prove the path end to end (crafted UA
with service mcptt, mcptt-info bodies, the MCPTT SDP, TS 24.380 floor control over mcp_fc, verdicts); the session
family agent adds its cases after them. API in mcv_probe.py and MCP_PROBE.md.

The probe users (mcv_lab.py --service mcptt): probe-a, probe-b, probe-c hold every MCPTT right; probe-n holds none.
ptt-field (probes only) has nobody affiliated at the start: a case affiliates the UAs it calls.
"""

import json

from mcv_probe import MCPTT_INFO, S, case, header, mc_warnings, part, ref, sdp, sdp_fmtp, sdp_media, tc_field, \
    xml_text

V = '24.379@19.7.0:'
F = '24.380@19.2.0:'


def R(*items):
    """The dashboard ref of TS 24.379 rows given as 'clause/item' paths."""
    return ref(*[V + i for i in items])


def FR(*items):
    """The dashboard ref of TS 24.380 rows given as 'clause/item' paths."""
    return ref(*[F + i for i in items])


def field_group(t):
    return f'sip:ptt-field@{t.lab.domain}'


def lab_variant(t):
    """The lab variant the case runs on: 'nc' (--temporary-merge: mcptt-south), 'split' (mcptt-part-1/-2), 'pre'
    (--pre-established: mcptt.resource_sharing set), 'prot' (--protected) or 'base'."""
    services = json.loads(t.lab.compose_file.read_text()).get('services', {})
    if 'mcptt-south' in services:
        return 'nc'
    if 'mcptt-part-1' in services:
        return 'split'
    server = json.loads((t.lab.directory / 'generated/mcptt-server.json').read_text())
    if server.get('mcptt', {}).get('resource_sharing'):
        return 'pre'
    if server.get('security'):
        return 'prot'
    return 'base'


def needs_lab(t, variant):
    """False (and one 'na' check without rows) when the case's lab variant is not the running one: the variant cases
    (pre, nc, split) run only on their own lab (lab-mcpp.sh --pre-established / --temporary-merge / --split)."""
    running = lab_variant(t)
    if running == variant:
        return True
    t.check('lab', f'the case runs on the {variant} lab variant', '', 'na', variant, running,
            'not this lab: run the case on its variant (MCP_PROBE.md, lab-mcpp.sh)')
    return False


# ------------------------------------------------------------------------------
@case('MP.session.1', 'A SIP MESSAGE that is none of the MESSAGE requests of clause 6.3.1.3 is refused (403)')
def _(t):
    # A MESSAGE to the MCPTT PSI with a plain text body and no MCPTT information: none of the kinds listed.
    r = t.run(uas={'A': 'probe-a'}, steps=[
        S.message('odd', [['text/plain', 'not an MCPTT request']]),
    ])
    status = r.status('odd')
    t.check('MESSAGE of no known kind', 'answered 403 (Forbidden)', R('6.3.1.3/p2', '6.3.1.3/p3'), status == 403, 403,
            f'{status} {mc_warnings(r.final("odd"))}')


# ------------------------------------------------------------------------------
@case('MP.session.2', 'Requests of a user without the rights are refused: private call (403, warning 107), '
                      'emergency group call (403)')
def _(t):
    g = field_group(t)
    b = t.lab.mcptt_id('probe-b')
    emergency = S.flag('emergency-ind', True) + S.flag('alert-ind', False)
    r = t.run(uas={'N': dict(user='probe-n', affiliate=[g]), 'B': dict(user='probe-b', affiliate=[g])}, steps=[
        S.private_call('n-private', b, ua='N'),
        S.invite('n-emergency', S.info('prearranged', g, extra=emergency), ua='N',
                 headers={'Resource-Priority': t.lab.resource_priority('emergency') or 'mcpttp.15'}),
    ])
    status, warned = r.status('n-private'), mc_warnings(r.final('n-private'))
    t.check('private call INVITE of a user without <allow-private-call>', 'refused with 403 and warning 107',
            R('11.1.1.3.1.1/p1/10)'), status == 403 and any(code == 107 for code, _ in warned),
            '403, 107 user not authorised to make private calls', f'{status} {warned}')
    rang = [m for m in r.incoming(ua='B', method='INVITE')]
    t.check('private call INVITE of a user without <allow-private-call>', 'the called user is not invited',
            R('11.1.1.3.1.1/p1/10)'), not rang, 'no INVITE at probe-b', f'{len(rang)} INVITE(s)')
    status, warned = r.status('n-emergency'), mc_warnings(r.final('n-emergency'))
    t.check('emergency group call INVITE of a user not authorised for it', 'refused with 403 (Forbidden)',
            R('6.3.2.1.8.1/p2'), status == 403, '403', f'{status} {warned}')


# ------------------------------------------------------------------------------
@case('MP.session.3', 'A prearranged group call is set up to the affiliated members and released by the originator')
def _(t):
    g = field_group(t)
    a = t.lab.mcptt_id('probe-a')
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[g]), 'B': dict(user='probe-b', affiliate=[g]),
                   'C': dict(user='probe-c', affiliate=[g])}, steps=[
        S.group_call('call', g),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5),
        S.expect('c-inv', 'INVITE', ua='C', timeout=5),
        S.wait(1),
        S.bye('bye', 'call'),
        S.expect('b-bye', 'BYE', ua='B', timeout=5),
        S.expect('c-bye', 'BYE', ua='C', timeout=5),
    ])
    final = r.final('call')
    status = r.status('call')
    answer = sdp(final)
    media = sdp_media(answer)
    kinds = [(m['media'], m['proto'], m['formats']) for m in media]
    t.check('group call INVITE', 'answered 200 (OK)', R('10.1.1.3.1.1/p5/8)'), status == 200, 200, status)
    t.check('group call INVITE', 'the 200 (OK) has an SDP answer with the speech and the MCPTT floor control channel',
            R('10.1.1.3.1.1/p5/3)'),
            any(k[0] == 'audio' for k in kinds) and any(k[0] == 'application' and k[2] == ['MCPTT'] for k in kinds),
            'm=audio, m=application <port> udp MCPTT', kinds)
    invites = [r.received('b-inv'), r.received('c-inv')]
    t.check('INVITE to the affiliated members', 'probe-b and probe-c are invited', R('10.1.1.4.1.1/p2/1)'),
            all(invites), 'both invited', [bool(m) for m in invites])
    groups = [xml_text(part(m, MCPTT_INFO), 'mcptt-calling-group-id') for m in invites if m]
    t.check('INVITE to the affiliated members', '<mcptt-calling-group-id> is the group', R('10.1.1.4.1.1/p2/4)b)'),
            bool(groups) and all(x == g for x in groups), g, groups)
    callers = [xml_text(part(m, MCPTT_INFO), 'mcptt-calling-user-id') for m in invites if m]
    t.check('INVITE to the affiliated members', '<mcptt-calling-user-id> is the originator', 'TS 24.379 6.3.3.1.2',
            bool(callers) and all(x == a for x in callers), a, callers)
    fmtps = [sdp_fmtp(sdp(m), 'MCPTT') for m in invites if m]
    t.check('INVITE to the affiliated members', 'the offer has the MCPTT floor control channel with mc_queueing',
            R('10.1.1.4.1.1/p2/5)'), bool(fmtps) and all('mc_queueing' in f for f in fmtps),
            'a=fmtp:MCPTT ... mc_queueing', fmtps)
    t.check('BYE of the originator', 'answered 200 (OK)', R('10.1.1.4.3/p1'), r.status('bye') == 200, 200,
            r.status('bye'))
    byes = [r.received('b-bye'), r.received('c-bye')]
    t.check('BYE of the originator', 'the call is released: BYE to the other members (end when the initiator leaves)',
            'TS 24.379 6.3.3.2.4', all(byes), 'BYE at probe-b and probe-c', [bool(m) for m in byes])


# ------------------------------------------------------------------------------
@case('MP.session.4', 'Floor control over the crafted MCPTT media plane: request granted, taken, released to idle')
def _(t):
    g = field_group(t)
    a = t.lab.mcptt_id('probe-a')
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[g]), 'B': dict(user='probe-b', affiliate=[g])}, steps=[
        S.group_call('call', g),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5),
        S.wait(1),
        S.floor('req', 'call', 'Floor Request', [('Floor Priority', 5)]),
        S.floor_wait('granted', 'call', 'Floor Granted', timeout=3),
        S.floor_wait('b-taken', 'b-inv', 'Floor Taken', ua='B', timeout=3, since='dialog'),
        S.rtp('call', kind='audio', count=10, interval=0.02, ssrc='granted'),
        S.floor('rel', 'call', 'Floor Release'),
        S.floor_wait('a-idle', 'call', 'Floor Idle', timeout=3),
        S.floor_wait('b-idle', 'b-inv', 'Floor Idle', ua='B', timeout=3),
        S.bye('bye', 'call'),
    ])
    granted, taken = r.tc_of('granted'), r.tc_of('b-taken')
    t.check('Floor Request in G: Floor Idle', 'Floor Granted to the requester', FR('6.3.4.4.2/p1/1.'),
            granted is not None, 'Floor Granted', granted and granted.get('msg'))
    duration = tc_field(granted, 'Duration')
    t.check('Floor Request in G: Floor Idle', 'the Floor Granted has the T2 (Stop talking) value in Duration',
            FR('6.3.4.4.2/p1/1.#2'), isinstance(duration, int) and duration > 0, 'Duration > 0', duration)
    t.check('Floor Request in G: Floor Idle', 'Floor Taken to the other participant', FR('6.3.4.4.2/p1/3.'),
            taken is not None, 'Floor Taken at probe-b', taken and taken.get('msg'))
    party = tc_field(taken, "Granted Party's Identity")
    t.check('Floor Request in G: Floor Idle', "the Floor Taken names the granted user (Granted Party's Identity)",
            FR('6.3.4.4.2/p1/3.#2'), party == a, a, party)
    idles = [r.tc_of('a-idle'), r.tc_of('b-idle')]
    t.check('Floor Release in G: Floor Taken', 'Floor Idle to all participants', FR('6.3.4.3.2/p1/2.'),
            all(idles), 'Floor Idle at probe-a and probe-b', [bool(x) for x in idles])
    numbers = [tc_field(x, 'Message Sequence Number') for x in idles if x]
    t.check('Floor Release in G: Floor Taken', 'the Floor Idle has a Message Sequence Number',
            FR('6.3.4.3.2/p1/2.#2'), bool(numbers) and all(isinstance(n, int) for n in numbers),
            'Message Sequence Number', numbers)
    seen = [e['msg'].name for e in t.floor_capture() if e['direction'] == 'from server']
    t.check('capture at the MCPTT server', 'the floor control of the case is in the server-side capture (mcp_fc)',
            'TS 24.380 8.2', 'Floor Granted' in seen and 'Floor Idle' in seen, 'Floor Granted, Floor Idle',
            sorted(set(seen)))


# ------------------------------------------------------------------------------
# The session family's further case modules (own files of this family): the variant labs' cases.
import mcp_cases_session_probe  # noqa: E402,F401  MP.session.5-99: the base lab (ports of MV.session.*, refusals)
for _module in ('mcp_cases_session_pre', 'mcp_cases_session_nc', 'mcp_cases_session_prot'):  # 100-199 pre, 200-299 nc/split, 300- prot
    try:
        __import__(_module)
    except ModuleNotFoundError as _error:
        if _error.name != _module:
            raise
