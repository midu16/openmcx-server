#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Active MCVideo server probe, family emp (wave 6, rows6/q1.csv): TS 24.281 clause 9.2.1.4 (prearranged group call,
controlling function) and 9.2.2.4.1.1 (chat) items the client-suite captures never reach: the conference NOTIFY when
an invited member's 200 (OK) comes in after a subscription exists (9.2.1.4.1.1), when the originator is answered only
after another participant subscribed (the <on-network-minimum-number-to-start> path of 9.2.1.4.2), when a member joins
an ongoing chat session (9.2.2.4.1.1 step 25), and the notification MESSAGEs to the group's affiliated members for an
emergency indication while the group is in emergency (9.2.1.4.7 step 6) iii)), an imminent peril upgrade, a second
imminent peril indication and its cancellation (9.2.1.4.8).

Lab: the clear probe lab with the extra users and groups (mcv_lab.py prepare + ext, as lab-mcvp-ext): video-field
(nobody affiliated at start), video-chat (chat), video-min (<on-network-minimum-number-to-start> 2). Each case leaves
the priority state of its group as it found it. A member "not in the call" is an affiliated member who refused its
INVITE (486).
"""

from mcv_cases_group import RP, call, flag, group, reinvite
from mcv_probe import CONFERENCE, S, VIDEO_INFO, case, part, parts, ref
import mcv_ext as X

V = '24.281@19.6.0:'


def R(*items):
    return ref(*(V + i for i in items))


def oks_sent(r, ua):
    """The times of the 200 (OK) responses to INVITE requests the UA sent."""
    return [m['time'] for m in r.messages if m['ua'] == ua and m['dir'] == 'out' and not m['request']
            and m['status'] == 200 and m.get('cseq_method') == 'INVITE']


def conference_notifies(r, ua, after=None):
    return [m for m in r.incoming(ua=ua, method='NOTIFY', after=after) if CONFERENCE in [k for k, _ in parts(m)]]


def names(m, user):
    """Whether a conference NOTIFY lists the user (only active participants are listed)."""
    return user in (dict(parts(m)).get(CONFERENCE) or '')


def priority_messages(r, ua, tag, after, before):
    """The MESSAGEs the UA received in [after, before) whose mcvideo-info has the element <tag> (any value)."""
    return [m for m in r.incoming(ua=ua, method='MESSAGE', after=after)
            if m['time'] < before and part(m, VIDEO_INFO) and flag(m, tag) is not None]


def answered(r, m):
    return any(a['status'] == 200 for a in r.answer(m))


def show(ms):
    return [f"{m['method']} {round(m['time'], 2)}" for m in ms]


SUB = dict(accept='application/conference-info+xml', headers={'Accept-Contact': [X.ICSI_AC, X.VIDEO_AC]})


# ------------------------------------------------------------------------------
@case('MV.emp.1', 'An invited member\'s late 200 (OK): the conference subscribers get a NOTIFY')
def _(t):
    field = group(t, 'video-field')
    c = t.lab.mcvideo_id('probe-c')
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[field]), 'B': dict(user='probe-b', affiliate=[field]),
                   'C': dict(user='probe-c', affiliate=[field])}, steps=[
        S.rules('C', dict(method='INVITE', match=X.INITIAL, provisional=[180], delay=4.0, status=200)),
        S.group_call('call', field),
        S.wait(0.5),
        S.subscribe('sub', 'conference', '{{target:call}}', parts=[[VIDEO_INFO, S.info(None, field)]], **SUB),
        S.wait(5),
        S.bye('a-end', 'call'),
        S.wait(1),
    ])
    c_ok = oks_sent(r, 'C')
    t.check('A calls; B answers at once, C 4 s later; A subscribes in between', 'the call is set up (200) and A\'s '
            'subscription accepted (200) before C\'s 200 (OK)', 'TS 24.281 9.2.3.3',
            r.status('call') == 200 and r.status('sub') == 200 and bool(c_ok)
            and (r.final('sub') or {}).get('time', 1e12) < c_ok[0], 'call 200, SUBSCRIBE 200, then C\'s 200',
            (r.status('call'), r.status('sub'), c_ok))
    before = [m for m in conference_notifies(r, 'A') if c_ok and m['time'] < c_ok[0] and names(m, c)]
    after = [m for m in conference_notifies(r, 'A', after=c_ok[0] if c_ok else 1e12) if names(m, c)]
    t.check('C (invited member) answers 200 (OK)', 'A, the subscriber, gets a conference NOTIFY naming C after C\'s '
            '200 (OK) (none named C before)', R('9.2.1.4.1.1/p4/2)'), bool(after) and not before,
            'NOTIFY with C after its 200', f'{len(after)} after, {len(before)} before; all to A: '
            f'{show(conference_notifies(r, "A"))}')


# ------------------------------------------------------------------------------
@case('MV.emp.2', 'Minimum number to start 2: once the originator\'s 200 (OK) is sent, the participant subscribed '
                  'meanwhile gets a NOTIFY that it joined')
def _(t):
    mn = X.G(t, 'video-min')
    a = t.lab.mcvideo_id('probe-a')
    r = t.run(uas={'A': X.U('probe-a', affiliate=[mn]), 'B': X.U('probe-b', affiliate=[mn]),
                   'C': X.U('probe-c', affiliate=[mn])}, steps=[
        S.rules('C', dict(method='INVITE', match=X.INITIAL, provisional=[180], delay=4.0, status=200)),
        S.group_call('call', mn, wait='none'),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5),
        S.wait(0.5),
        S.subscribe('sub', 'conference', '{{target:b-inv}}', ua='B', parts=[[VIDEO_INFO, S.info(None, mn)]], **SUB),
        dict(do='await', ua='A', of='call', timeout=10),
        S.wait(1.5),
        S.bye('a-end', 'call'),
        S.wait(1),
    ])
    final = r.final('call')
    sub = r.final('sub')
    ok = bool(final and final['status'] == 200 and sub and sub['status'] == 200 and sub['time'] < final['time'])
    t.check('A calls video-min; B answers at once and subscribes; C answers 4 s later', 'B\'s subscription is '
            'accepted (200) before A is answered 200 (OK) (on C\'s 200, the second one)', 'TS 24.281 9.2.3.3',
            ok, 'SUBSCRIBE 200 before the call\'s 200', (r.status('sub'), sub and sub['time'],
                                                          r.status('call'), final and final['time']))
    sent_at = final['time'] if final else 1e12
    before = [m for m in conference_notifies(r, 'B') if m['time'] < sent_at - 0.05 and names(m, a)]
    after = [m for m in conference_notifies(r, 'B', after=sent_at - 0.05) if names(m, a)]
    t.check('A (the inviting user) is answered 200 (OK)', 'B, the subscriber, is notified that A joined: a '
            'conference NOTIFY naming A after A\'s 200 (OK) (none named A before)', R('9.2.1.4.2/p8/8)'),
            bool(after) and not before, 'NOTIFY with A after the 200', f'{len(after)} after, {len(before)} before; '
            f'all to B: {show(conference_notifies(r, "B"))}')
    t.check('A (the inviting user) is answered 200 (OK)', 'the NOTIFY is sent to the subscriber B and answered',
            R('9.2.1.4.2/p8/9)'), bool(after) and answered(r, after[0]), 'NOTIFY to B, answered 200',
            after and [a_['status'] for a_ in r.answer(after[0])])


# ------------------------------------------------------------------------------
@case('MV.emp.3', 'A member joins an ongoing chat session with a subscriber: the subscribers get a NOTIFY')
def _(t):
    chat = group(t, 'video-chat')
    c = t.lab.mcvideo_id('probe-c')
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[chat]), 'B': dict(user='probe-b', affiliate=[chat]),
                   'C': dict(user='probe-c', affiliate=[chat])}, steps=[
        S.group_call('chat-a', chat, session_type='chat'),
        S.group_call('chat-b', chat, ua='B', session_type='chat'),
        S.wait(0.5),
        S.subscribe('sub', 'conference', '{{target:chat-a}}', parts=[[VIDEO_INFO, S.info(None, chat)]], **SUB),
        S.wait(1),
        S.group_call('chat-c', chat, ua='C', session_type='chat'),
        S.wait(1.5),
        S.bye('c-end', 'chat-c', ua='C'),
        S.bye('b-end', 'chat-b', ua='B'),
        S.bye('a-end', 'chat-a'),
        S.wait(0.5),
    ])
    t.check('A and B join the chat session; A subscribes', 'joins 200, SUBSCRIBE 200', 'TS 24.281 9.2.3.3',
            (r.status('chat-a'), r.status('chat-b'), r.status('sub')) == (200, 200, 200), (200, 200, 200),
            (r.status('chat-a'), r.status('chat-b'), r.status('sub')))
    joined = r.final('chat-c')
    at = (r.sent('chat-c') or {}).get('time', 1e12)
    before = [m for m in conference_notifies(r, 'A') if m['time'] < at and names(m, c)]
    after = [m for m in conference_notifies(r, 'A', after=at) if names(m, c)]
    t.check('C joins the ongoing chat session', 'A, the subscriber, gets a conference NOTIFY naming C (none named C '
            'before)', R('9.2.2.4.1.1/p2/25)'), r.status('chat-c') == 200 and bool(after) and not before,
            'join 200, NOTIFY with C', f'join {joined and joined["status"]}; {len(after)} after, {len(before)} '
            f'before; all to A: {show(conference_notifies(r, "A"))}')


# ------------------------------------------------------------------------------
@case('MV.emp.4', 'A second emergency indication while the group is in emergency: a notification MESSAGE to each '
                  'other affiliated member')
def _(t):
    field = group(t, 'video-field')
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[field]), 'B': dict(user='probe-b', affiliate=[field]),
                   'C': dict(user='probe-c', affiliate=[field])}, steps=[
        S.rules('C', dict(method='INVITE', match=X.INITIAL, status=486)),
        S.group_call('call', field),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5),
        S.wait(1),
        reinvite('a-em', 'call', field, rp=RP['emergency'], emergency_ind='true', alert_ind='false'),
        S.wait(1.5),
        reinvite('b-em', 'b-inv', field, ua='B', rp=RP['emergency'], emergency_ind='true', alert_ind='false'),
        S.wait(2),
        reinvite('a-cancel', 'call', field, rp=RP['normal'], emergency_ind='false', alert_ind='false'),
        S.wait(1.5),
        S.bye('a-end', 'call'),
        S.wait(1),
    ])
    t.check('A, B in the call, C affiliated but refused (486); A upgrades to emergency', 'call 200, re-INVITE 200',
            'TS 24.281 9.2.1.4.7', (r.status('call'), r.status('a-em')) == (200, 200), (200, 200),
            (r.status('call'), r.status('a-em')))
    t.check('B indicates emergency while the group is in emergency', 'the re-INVITE is accepted (200)',
            'TS 24.281 9.2.1.4.7', r.status('b-em') == 200, 200, r.status('b-em'))
    at = (r.sent('b-em') or {}).get('time', 1e12)
    end = (r.sent('a-cancel') or {}).get('time', 1e12)
    to_c = priority_messages(r, 'C', 'emergency-ind', at, end)
    to_a = priority_messages(r, 'A', 'emergency-ind', at, end)
    values = [flag(m, 'emergency-ind') for m in to_c + to_a]
    t.check('B indicates emergency while the group is in emergency', 'each other affiliated member (C, not in the '
            'call, and A) gets a notification MESSAGE with <emergency-ind> "true"', R('9.2.1.4.7/p2/6)iii)A)'),
            bool(to_c) and bool(to_a) and all(v == 'true' for v in values), 'MESSAGE emergency-ind true to C and A',
            f'C {show(to_c)}, A {show(to_a)}, values {values}; all MESSAGEs to C after: {show(r.incoming(ua="C", method="MESSAGE", after=at))}')
    t.check('B indicates emergency while the group is in emergency', 'the notification MESSAGEs are sent (received '
            'by C and A, answered 200)', R('9.2.1.4.7/p2/6)iii)B)'),
            bool(to_c) and bool(to_a) and answered(r, to_c[0]) and answered(r, to_a[0]), 'delivered, 200',
            (len(to_c), len(to_a)))
    t.check('A cancels the emergency (clean-up)', '200', 'TS 24.281 9.2.1.4.7', r.status('a-cancel') == 200, 200,
            r.status('a-cancel'))


# ------------------------------------------------------------------------------
@case('MV.emp.5', 'Imminent peril upgrade, a second indication and its cancel: notification MESSAGEs to the '
                  'affiliated members')
def _(t):
    field = group(t, 'video-field')
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[field]), 'B': dict(user='probe-b', affiliate=[field]),
                   'C': dict(user='probe-c', affiliate=[field])}, steps=[
        S.rules('C', dict(method='INVITE', match=X.INITIAL, status=486)),
        S.group_call('call', field),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5),
        S.wait(1),
        reinvite('a-imm', 'call', field, rp=RP['imminent'], imminentperil_ind='true'),
        S.wait(2),
        reinvite('b-imm', 'b-inv', field, ua='B', rp=RP['imminent'], imminentperil_ind='true'),
        S.wait(2),
        reinvite('a-cancel', 'call', field, rp=RP['normal'], imminentperil_ind='false'),
        S.wait(2),
        reinvite('b-cancel', 'b-inv', field, ua='B', rp=RP['normal'], imminentperil_ind='false'),
        S.wait(1),
        S.bye('a-end', 'call'),
        S.wait(1),
    ])
    t.check('A, B in the call, C affiliated but refused (486); A upgrades to imminent peril', 'call 200, re-INVITE '
            '200', 'TS 24.281 9.2.1.4.8', (r.status('call'), r.status('a-imm')) == (200, 200), (200, 200),
            (r.status('call'), r.status('a-imm')))
    t1, t2, t3 = ((r.sent(s) or {}).get('time', 1e12) for s in ('a-imm', 'b-imm', 'a-cancel'))
    up_c = priority_messages(r, 'C', 'imminentperil-ind', t1, t2)
    t.check('A upgrades to imminent peril (group not in imminent peril)', 'C (affiliated, not in the call) gets a '
            'notification MESSAGE of the imminent peril indication', R('9.2.1.4.8/p3/1)b)iv)'),
            bool(up_c), 'MESSAGE to C', f'{show(up_c)}; all MESSAGEs to C: {show(r.incoming(ua="C", method="MESSAGE", after=t1))}')
    t.check('A upgrades to imminent peril (group not in imminent peril)', 'the MESSAGE has <imminentperil-ind> "true"',
            R('9.2.1.4.8/p3/1)b)iv)A)'), bool(up_c) and all(flag(m, 'imminentperil-ind') == 'true' for m in up_c),
            'true', [flag(m, 'imminentperil-ind') for m in up_c])
    t.check('A upgrades to imminent peril (group not in imminent peril)', 'the notification MESSAGE is sent (received '
            'by C, answered 200)', R('9.2.1.4.8/p3/1)b)iv)B)'), bool(up_c) and answered(r, up_c[0]), 'delivered, 200',
            len(up_c))
    t.check('B indicates imminent peril while the group is in imminent peril', 'the re-INVITE is accepted (200)',
            'TS 24.281 9.2.1.4.8', r.status('b-imm') == 200, 200, r.status('b-imm'))
    new_c = priority_messages(r, 'C', 'imminentperil-ind', t2, t3)
    new_a = priority_messages(r, 'A', 'imminentperil-ind', t2, t3)
    got = new_c + new_a
    a_reinv = [m for m in r.incoming(ua='A', method='INVITE', after=t2) if m['time'] < t3]
    t.check('B indicates imminent peril while the group is in imminent peril', 'each other affiliated member (C, not '
            'in the call, and A, in it) gets a notification MESSAGE', R('9.2.1.4.8/p3/1)a)i)'),
            bool(new_c) and bool(new_a), 'MESSAGE to C and to A',
            f'C {show(new_c)}, A {show(new_a)} (A got {len(a_reinv)} re-INVITE(s) meanwhile)',
            'A, a participant, is an "other affiliated member" too (1)b)iv) alone says "not participating"; the '
            'emergency counterpart 9.2.1.4.7 6)iii)A) sends A the MESSAGE, MV.emp.4)')
    t.check('B indicates imminent peril while the group is in imminent peril', 'the MESSAGEs generated have '
            '<imminentperil-ind> "true"', R('9.2.1.4.8/p3/1)a)i)A)'),
            bool(got) and all(flag(m, 'imminentperil-ind') == 'true' for m in got), 'true',
            [flag(m, 'imminentperil-ind') for m in got], 'a member left without a MESSAGE fails 1)a)i)')
    t.check('B indicates imminent peril while the group is in imminent peril', 'the MESSAGEs generated are sent '
            '(received, answered 200)', R('9.2.1.4.8/p3/1)a)i)B)'), bool(got) and all(answered(r, m) for m in got),
            'delivered, 200', (len(new_c), len(new_a)), 'a member left without a MESSAGE fails 1)a)i)')
    t.check('A cancels imminent peril', 'the re-INVITE is accepted (200)', 'TS 24.281 9.2.1.4.8',
            r.status('a-cancel') == 200, 200, r.status('a-cancel'))
    t4 = (r.sent('b-cancel') or {}).get('time', 1e12)
    off_c = priority_messages(r, 'C', 'imminentperil-ind', t3, t4)
    t.check('A cancels imminent peril', 'C (affiliated, not in the call) gets a notification MESSAGE of the '
            'cancellation', R('9.2.1.4.8/p3/3)d)i)'), bool(off_c), 'MESSAGE to C',
            f'{show(off_c)}; all MESSAGEs to C: {show(r.incoming(ua="C", method="MESSAGE", after=t3))}')
    t.check('A cancels imminent peril', 'the MESSAGE has <imminentperil-ind> "false"', R('9.2.1.4.8/p3/3)d)ii)'),
            bool(off_c) and all(flag(m, 'imminentperil-ind') == 'false' for m in off_c), 'false',
            [flag(m, 'imminentperil-ind') for m in off_c])
    t.check('A cancels imminent peril', 'the MESSAGE is sent (received by C, answered 200)', R('9.2.1.4.8/p3/3)d)iii)'),
            bool(off_c) and answered(r, off_c[0]), 'delivered, 200', len(off_c))
