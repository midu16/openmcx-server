#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Active MCVideo server probe, family peerctl: the participating MCVideo function facing a scripted controlling
function that sends what this system's own controlling function never sends (a Warning in a 180 (Ringing) or in the
2xx to an ad hoc re-INVITE, a P-Answer-State in the 200 (OK) to an ad hoc INVITE, an mcvideo-info body in a
provisional response, 100rel in its INVITE), and the non-controlling function facing a reliable 183 (Session
Progress) of a member's participating function.

Each case runs on one lab variant of mcv_lab.py (LABS below); run the cases of one lab at a time:

  pctl  prepare --split --peer-controller: the split lab (mcvideo-part-1 serves probe-a, mcvideo-part-2 probe-b and
        probe-c) with mcvideo-part-2's controlling function the crafted UA C (slot PCTL_SLOT, SIP 5086, PSI
        sip:mcvideo-pctl@<domain>): probe-b's private and ad hoc calls go from mcvideo-part-2 to C.
  xs    prepare --cross-server (mcv_cases_xs.py's lab): X (probe-ctl, slot 19, sends straight to mcvideo-server) is
        the controlling function of video-remote and of a temporary group taking in video-ext, and the participating
        function of probe-y; mcvideo-server is probe-a's participating function and the non-controlling function of
        video-ext.

Specifications: TS 24.281 V19.6.0 (Rel-19), RFC 3262.
"""

import time

from mcv_cases_xs import peer_ua, x_invite, xpsi, y_affiliation
from mcv_lab import PCTL_SLOT
from mcv_probe import LISTS, VIDEO_INFO, S, case, header, part, warnings
import mcv_ext as X

R = X.R
D = 'mcx.test'
LABS = {'pctl': [], 'xs': []}
REL = {'Require': '100rel'}
C = dict(user='probe-n', slot=PCTL_SLOT, token=False, register=False, authorize=False,
         direct='mcvideo-part-2:5060')


def lab_case(lab, case_id, title, slow=False):
    LABS[lab].append(case_id)
    return case(case_id, title, slow)


def mid(t, user):
    return t.lab.mcvideo_id(user)


def marker_info(mark):
    """An mcvideo-info body of the controlling function, marked so that its copy can be recognised."""
    return S.info(None, None, client_id=None, extra=f'<anyExt><probe-marker>{mark}</probe-marker></anyExt>')


def responses_at(r, ua, call_id, cseq_method='INVITE', direction='in'):
    return [m for m in r.messages if m['ua'] == ua and m['dir'] == direction and not m['request']
            and m['call_id'] == call_id and m['cseq_method'] == cseq_method]


# ==============================================================================
# Lab "pctl": mcvideo-part-2 (probe-b's participating function) controlled by the crafted UA C.

@lab_case('pctl', 'MV.peerctl.1', 'Private call controlled by a scripted controlling function: its 180 (Ringing) '
                                  'with a Warning and an mcvideo-info body copied to the calling client')
def _(t):
    c = mid(t, 'probe-c')
    ringing = {'status': 180, 'headers': {'Warning': '399 mcvideo-pctl "peerctl1 ringing"'},
               'parts': [[VIDEO_INFO, marker_info('peerctl1')]]}
    r = t.run(uas={'B': X.U('probe-b'), 'C': C}, steps=[
        S.rules('C', dict(method='INVITE', match=X.INITIAL, count=1, provisional=[ringing], delay=1)),
        S.private_call('private', c, ua='B', automatic=False, timeout=10),
        S.expect('c-inv', 'INVITE', ua='C', timeout=5, match=X.INITIAL),
        S.wait(0.5),
        S.bye('private-bye', 'private', ua='B'),
        S.wait(1),
    ])
    inv = r.received('c-inv')
    b180 = [m for m in r.responses('private') if m['status'] == 180]
    t.check('probe-b\'s private call INVITE at mcvideo-part-2 (participating function, controller C)',
            'mcvideo-part-2 sends the INVITE on to its controlling function C', 'TS 24.281 10.2.2.3.1.1',
            inv is not None and r.status('private') == 200, 'INVITE at C; 200 (OK) at probe-b',
            f'INVITE at C {inv is not None}; probe-b final {r.status("private")}; responses '
            f'{[m["status"] for m in r.responses("private")]}')
    got = [w for m in b180 for w in warnings(m)]
    t.check('C answers 180 (Ringing) with Warning: 399 mcvideo-pctl "peerctl1 ringing"',
            'mcvideo-part-2\'s 180 (Ringing) to probe-b carries the Warning header field received from C',
            R('10.2.2.3.1.1/p2/3)'), any('peerctl1 ringing' in w[2] for w in got),
            '399 mcvideo-pctl "peerctl1 ringing"', f'{len(b180)} 180 at probe-b; warnings {got}')
    bodies = [part(m, VIDEO_INFO) or '' for m in b180]
    t.check('C answers 180 (Ringing) with an application/vnd.3gpp.mcvideo-info+xml body (<anyExt> peerctl1)',
            'mcvideo-part-2\'s 180 (Ringing) to probe-b carries a copy of the mcvideo-info body',
            R('6.3.2.1.4.1/p1/4)'), any('peerctl1' in b for b in bodies), 'mcvideo-info with peerctl1',
            f'{len(b180)} 180 at probe-b; mcvideo-info {[b[-200:] for b in bodies]}; content types '
            f'{[header(m, "content-type") for m in b180]}')


@lab_case('pctl', 'MV.peerctl.2', 'Ad hoc group call controlled by a scripted controlling function: P-Answer-State of '
                                  'its 200 (OK) and the Warning of its 200 (OK) to a re-INVITE copied to the client')
def _(t):
    a, c = mid(t, 'probe-a'), mid(t, 'probe-c')
    r = t.run(uas={'B': X.U('probe-b'), 'C': C}, steps=[
        S.rules('C', dict(method='INVITE', match=X.INITIAL, count=1, headers={'P-Answer-State': 'Unconfirmed'}),
                dict(method='INVITE', match=X.REINVITE, count=1,
                     headers={'Warning': '399 mcvideo-pctl "peerctl2 modified"'})),
        S.adhoc_call('adhoc', [c], ua='B'),
        S.expect('c-inv', 'INVITE', ua='C', timeout=5, match=X.INITIAL),
        S.wait(0.5),
        # TS 24.281 clause 22.2.5.1: a participants modify re-INVITE (mcvideo-info, the new list of participants)
        S.reinvite('modify', 'adhoc', ua='B', parts=[[VIDEO_INFO, S.info('adhoc')], [LISTS, S.lists([c, a])]]),
        S.expect('c-reinv', 'INVITE', ua='C', timeout=5, match=X.REINVITE),
        S.wait(0.5),
        S.bye('adhoc-bye', 'adhoc', ua='B'),
        S.wait(1),
    ])
    inv, reinv = r.received('c-inv'), r.received('c-reinv')
    final = r.final('adhoc')
    t.check('probe-b\'s ad hoc group call INVITE at mcvideo-part-2 (participating function, controller C)',
            'mcvideo-part-2 sends the INVITE on to C; 200 (OK) to probe-b', 'TS 24.281 22.3.2.1.1',
            inv is not None and r.status('adhoc') == 200, 'INVITE at C; 200 (OK)',
            f'INVITE at C {inv is not None}; probe-b final {r.status("adhoc")}')
    t.check('C answers the ad hoc INVITE 200 (OK) with P-Answer-State: Unconfirmed',
            'mcvideo-part-2\'s 200 (OK) to probe-b carries P-Answer-State: Unconfirmed', R('22.3.2.1.1/p3/6)'),
            final is not None and header(final, 'P-Answer-State').strip().lower() == 'unconfirmed', 'Unconfirmed',
            f'{header(final, "P-Answer-State")!r}' if final else 'no final response')
    rfinal = r.final('modify')
    got = warnings(rfinal) if rfinal else []
    t.check('probe-b re-INVITEs the ad hoc call; C answers 200 (OK) with Warning: 399 mcvideo-pctl '
            '"peerctl2 modified"', 'mcvideo-part-2\'s 200 (OK) to probe-b\'s re-INVITE carries the Warning header '
            'field received from C', R('22.3.5.1.1/p2/3)'),
            reinv is not None and r.status('modify') == 200 and any('peerctl2 modified' in w[2] for w in got),
            '200 with 399 mcvideo-pctl "peerctl2 modified"',
            f're-INVITE at C {reinv is not None}; probe-b re-INVITE {r.status("modify")}; warnings {got}')


# ==============================================================================
# Lab "xs": X, the controlling function of video-remote, offers 100rel; mcvideo-server is probe-a's participating
# function (automatic commencement) and the non-controlling function of video-ext in X's temporary group.

def auto_run(t, name, x_spec, a_rule, hold=0.5):
    """X invites probe-a (automatic commencement, Answer-Mode Auto) to a video-remote call with Require: 100rel; X
    ends the call `hold` seconds after the final response (after a delayed PRACK)."""
    a = mid(t, 'probe-a')
    return t.run(uas={'A': 'probe-a', 'X': x_spec}, steps=[
        S.rules('A', a_rule),
        x_invite(t, name, a, headers=REL, timeout=15),
        S.wait(hold),
        S.bye(f'{name}-bye', name, ua='X'),
        S.wait(0.5),
    ])


def reliable_trace(r, name):
    """X's view of its INVITE: the reliable 183, the PRACK, its 200, the INVITE's 200; probe-a's 200 sent."""
    call = r.step(name).get('call_id')
    resp = responses_at(r, 'X', call)
    progress = next((m for m in resp if m['status'] == 183), None)
    reliable = progress is not None and '100rel' in header(progress, 'Require') and bool(header(progress, 'RSeq'))
    prack = next((m for m in r.messages if m['ua'] == 'X' and m['dir'] == 'out' and m['request']
                  and m['method'] == 'PRACK' and m['call_id'] == call), None)
    prack_ok = next((m for m in responses_at(r, 'X', call, 'PRACK') if m['status'] == 200), None)
    ok = next((m for m in resp if m['status'] == 200), None)
    a_ok = next((m for m in r.messages if m['ua'] == 'A' and m['dir'] == 'out' and not m['request']
                 and m['status'] == 200 and m['cseq_method'] == 'INVITE'), None)
    times = {k: round(v['time'] - r.sent(name)['time'], 2) if v and r.sent(name) else None
             for k, v in (('183', progress), ('PRACK', prack), ('200 PRACK', prack_ok), ('200 INVITE', ok),
                          ('A 200', a_ok))}
    return progress, reliable, prack, prack_ok, ok, a_ok, times


@lab_case('xs', 'MV.peerctl.3', 'Automatic commencement with a controlling function requiring 100rel: the reliable '
                                '183 (Session Progress), the 200 (OK) to its PRACK, the 200 (OK) to the INVITE only '
                                'after the PRACK was answered')
def _(t):
    # a) the client answers after the PRACK: X PRACKs at once, probe-a answers 2 s after the INVITE
    ra = auto_run(t, 'early', peer_ua('X'), dict(method='INVITE', match=X.INITIAL, count=1, delay=2))
    p_a, rel_a, prack_a, pok_a, ok_a, aok_a, times_a = reliable_trace(ra, 'early')
    # b) the client answers before the PRACK: X sends its PRACK 3 s after the 183, probe-a answers at once
    rb = auto_run(t, 'late', dict(peer_ua('X'), prack_delay=3), dict(method='INVITE', match=X.INITIAL, count=1),
                  hold=4)
    p_b, rel_b, prack_b, pok_b, ok_b, aok_b, times_b = reliable_trace(rb, 'late')
    t.check('X invites probe-a (automatic commencement) with Require: 100rel', 'mcvideo-server answers with a '
            'reliable 183 (Session Progress) (Require: 100rel, RSeq) before inviting probe-a',
            'TS 24.281 6.3.2.2.5.2 p1; RFC 3262 section 3', rel_a and rel_b, '183 with Require: 100rel and RSeq',
            f'a) 183 {header(p_a, "Require")!r} RSeq {header(p_a, "RSeq")!r}; b) 183 {header(p_b, "Require")!r} '
            f'RSeq {header(p_b, "RSeq")!r}' if p_a and p_b else f'183 a) {p_a is not None} b) {p_b is not None}; '
            f'final a) {ra.status("early")} b) {rb.status("late")}')
    t.check('X PRACKs the reliable 183 (Session Progress)', 'mcvideo-server answers the PRACK 200 (OK)',
            R('6.3.2.2.5.2/p2'), rel_a and pok_a is not None and rel_b and pok_b is not None, '200 (OK) to the PRACK',
            f'a) PRACK sent {prack_a is not None}, answered {[m["status"] for m in responses_at(ra, "X", ra.step("early").get("call_id"), "PRACK")]}; '
            f'b) PRACK sent {prack_b is not None}, answered {[m["status"] for m in responses_at(rb, "X", rb.step("late").get("call_id"), "PRACK")]}')
    # 2)a): the PRACK answered before probe-a's 200: the 200 (OK) to X follows probe-a's at once (within 1 s)
    ok2a = (rel_a and pok_a is not None and ok_a is not None and aok_a is not None and pok_a['time'] < aok_a['time']
            and pok_a['time'] <= ok_a['time'] and ok_a['time'] - aok_a['time'] < 1.0)
    t.check('the PRACK answered before probe-a answers 200 (OK) (probe-a answers 2 s late)',
            'mcvideo-server sends its 200 (OK) to X at once on probe-a\'s 200 (OK)', R('6.3.2.2.5.2/p3/2)a)'),
            ok2a, '200 (PRACK) < probe-a 200 <= 200 (INVITE) within 1 s', f'seconds after the INVITE: {times_a}')
    # 2)b): probe-a's 200 before the PRACK: the 200 (OK) to X waits for the PRACK and comes after its 200 (OK)
    ok2b = (rel_b and prack_b is not None and pok_b is not None and ok_b is not None and aok_b is not None
            and aok_b['time'] < prack_b['time'] and pok_b['time'] <= ok_b['time'] and ok_b['time'] >= prack_b['time'])
    t.check('probe-a answers 200 (OK) before X\'s PRACK (sent 3 s after the 183)',
            'mcvideo-server answers the PRACK 200 (OK) first, then sends its 200 (OK) to the INVITE',
            R('6.3.2.2.5.2/p3/2)b)'), ok2b, 'probe-a 200 < PRACK < 200 (PRACK) <= 200 (INVITE)',
            f'seconds after the INVITE: {times_b}',
            '' if ok2b else 'the 200 (OK) is passed on before the PRACK: the SIP layer holds a 2xx while a reliable '
            'provisional answer awaits its PRACK (src/sip/dialogs.cpp answer_invite, Dialog::held_answers, '
            'send_held_answers); relay_answer (src/server/split_relay.cpp) passes the client\'s 200 (OK) on')
    # c) only Supported: 100rel (X's INVITE offers reliability without requiring it): which 183 the server sends
    rc = t.run(uas={'A': 'probe-a', 'X': peer_ua('X')}, steps=[
        x_invite(t, 'offered', mid(t, 'probe-a'), timeout=15), S.wait(0.5), S.bye('offered-bye', 'offered', ua='X'),
        S.wait(0.5)])
    p_c = next((m for m in responses_at(rc, 'X', rc.step('offered').get('call_id')) if m['status'] == 183), None)
    t.check('X invites probe-a (automatic commencement) with Supported: 100rel only', 'remark: the 183 (Session '
            'Progress) the server then sends', 'TS 24.281 6.3.2.2.5.2 p1; RFC 3262 section 3', 'remark',
            'reliable or not (the UAS chooses)', f'final {rc.status("offered")}; 183 Require '
            f'{header(p_c, "Require")!r} RSeq {header(p_c, "RSeq")!r}' if p_c else f'no 183; final {rc.status("offered")}',
            'with Supported: 100rel only the 183 is sent unreliably (clause 6.3.2.2.5.2 p3 1)); the reliable 183 of '
            'runs a) and b) needs Require: 100rel')


@lab_case('xs', 'MV.peerctl.4', 'Non-controlling function (mcvideo-server for video-ext in X\'s temporary group): '
                                'a reliable 183 (Session Progress) of a member\'s participating function is PRACKed')
def _(t):
    from mcv_cases_misc import nc_setup, xs_uas
    stamp = int(time.time())
    ext = X.G(t, 'video-ext')
    tgi, setup, teardown = nc_setup(t, stamp)
    progress = {'status': 183, 'headers': {'Require': '100rel', 'RSeq': '1', 'P-Answer-State': 'Unconfirmed'}}
    r = t.run(uas=xs_uas(t), steps=[
        y_affiliation(t, 'y-aff', ext),
        S.rules('X', dict(method='INVITE', match=r'(?s)(?=.*probe-y\.mcvideo)(?=.*\n(?:To|t):(?![^\r\n]*;tag=))',
                          count=1, provisional=[progress], delay=2)),
    ] + setup + [
        S.expect('y-inv', 'INVITE', ua='X', timeout=6, match=r'probe-y\.mcvideo'),
        S.expect('y-prack', 'PRACK', ua='X', timeout=4),
        S.wait(0.5),
    ] + teardown() + [y_affiliation(t, 'y-deaff', ext, affiliate=False)], timeout=120)
    inv = r.received('y-inv')
    prack = r.received('y-prack')
    sent183 = [m for m in r.messages if m['ua'] == 'X' and m['dir'] == 'out' and not m['request']
               and inv is not None and m['call_id'] == inv['call_id'] and m['status'] == 183]
    rack = header(prack, 'RAck') if prack else ''
    t.check('X (probe-y\'s participating function) answers the non-controlling function\'s INVITE for probe-y with a '
            '183 (Session Progress) with Require: 100rel, RSeq 1',
            'mcvideo-server sends a PRACK (RAck "1 <CSeq> INVITE") towards probe-y', R('9.2.1.5.1/p3/1)'),
            inv is not None and bool(sent183) and prack is not None and prack['call_id'] == inv['call_id']
            and rack.split()[:1] == ['1'] and rack.split()[-1:] == ['INVITE'], 'PRACK with RAck 1 <CSeq> INVITE',
            f'temporary group {tgi}; affiliation {r.status("y-aff")}; nc {r.status("nc")}; INVITE for probe-y at X '
            f'{inv is not None} (Supported {header(inv, "Supported")!r}); 183 sent {len(sent183)}; PRACK '
            f'{prack is not None} RAck {rack!r}',
            f'the non-controlling function\'s INVITE offers no 100rel (Supported: {header(inv, "Supported")}); X sends '
            'Require: 100rel all the same, to see the PRACK of the step'
            if inv is not None and '100rel' not in header(inv, 'Supported') else '')
