#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Active MCVideo server probe, family emc: emergency and imminent peril in chat group calls at the controlling
function (TS 24.281 clauses 9.2.2.4.1.1 steps 13) and 14), 9.2.2.4.1.2 steps 4) and 6), 9.2.2.4.1.3 steps 2) and 4)):
the notification MESSAGEs (clause 6.3.3.1.11) of a new emergency or imminent peril indication by a user joining or
re-INVITEing while the group is in that state, the INVITEs of an upgrade to the affiliated members not in the call,
and the cancellation MESSAGEs to them. Edited by the emc family only; API in mcv_probe.py and MCV_PROBE.md.

Plain clear lab (the extra users and groups of mcv_lab.py are part of every prepared lab). Group video-extchat (chat;
its members are the probe users and the extra users only, so no real client is affiliated). UAs: probe-a (A) and
probe-b (B) join the chat call, probe-c (C) is affiliated and refuses every initial INVITE (486), so it stays an
"affiliated but not joined" member, probe-l (D, every right) refuses the
INVITEs of the upgrade as well and joins later with a priority indication. Every case
leaves the group's priority state as it found it (cancels what it raised).
"""

import mcv_ext as X
from mcv_probe import S, case

RP = dict(emergency=X.RP_EMERGENCY, imminent='mcpttp.10', normal='mcpttp.0')
REFUSE_INVITES = dict(method='INVITE', status=486, match=X.INITIAL)


def uas(t):
    chat = X.G(t, 'video-extchat')
    return chat, {'A': X.U('probe-a', affiliate=[chat]), 'B': X.U('probe-b', affiliate=[chat]),
                  'C': X.U('probe-c', affiliate=[chat]), 'D': X.U('probe-l', affiliate=[chat])}


def chat_join(name, chat, ua, **ind):
    rp = RP['emergency'] if ind.get('emergency') else RP['imminent'] if ind.get('imminent') else None
    return X.call(name, chat, ua=ua, session_type='chat', rp=rp, **ind)


def chat_reinvite(name, dialog, chat, ua, rp, **ind):
    return X.reinvite(name, dialog, ua=ua, session_type='chat', group=chat, rp=rp, **ind)


def window(r, step, until=None):
    """The time span from a step's request to the next step's request (or the end)."""
    start = (r.sent(step) or {}).get('time')
    end = (r.sent(until) or {}).get('time') if until else None
    return start, end


def messages_to(r, ua, chat, span):
    """The SIP MESSAGEs a UA received in a time span whose mcvideo-info names the chat group."""
    start, end = span
    if start is None:
        return []
    return [m for m in r.incoming(ua=ua, method='MESSAGE', after=start)
            if (end is None or m['time'] < end) and chat in (X.info_of(m) or '')]


def answered(r, m):
    return any(a['status'] == 200 for a in r.answer(m))


def invites_to(r, ua, span):
    """The initial INVITEs (To without a tag) a UA received in a time span."""
    start, end = span
    if start is None:
        return []
    return [m for m in r.incoming(ua=ua, method='INVITE', after=start)
            if (end is None or m['time'] < end) and ';tag=' not in (m['headers'].get('to') or [''])[0]]


def summary(found):
    return {ua: [(X.ind(m, 'emergency-ind'), X.ind(m, 'imminentperil-ind'), X.ind(m, 'alert-ind')) for m in ms]
            for ua, ms in found.items()}


def notification_checks(t, r, step, chat, span, others, tag, value, refs_sent, ref_value, what):
    """The MESSAGE notifications of clause 6.3.3.1.11 to every other affiliated member: one check that each got one
    (and answered it), one that its <tag> is `value`."""
    found = {ua: messages_to(r, ua, chat, span) for ua in others}
    got = {ua: ms for ua, ms in found.items() if ms}
    instead = {ua: [f"re-INVITE {tag} {X.ind(m, tag)}" for m in r.incoming(ua=ua, method='INVITE', after=span[0] or 0)
                    if (span[1] is None or m['time'] < span[1])] for ua in others if ua not in got}
    t.check(step, f'every other affiliated member ({", ".join(others)}) gets a SIP MESSAGE notification of {what} '
            '(and answers it)', refs_sent, set(got) == set(others) and all(answered(r, ms[0]) for ms in got.values()),
            f'MESSAGE to {", ".join(others)}',
            dict(messages={ua: len(ms) for ua, ms in found.items()}, without_message_got=instead),
            'C is affiliated and not joined; the others are joined participants')
    # The content item judges the MESSAGEs the server sent (whether every member got one is the check above).
    t.check(step, f'the notification MESSAGEs have <{tag}> "{value}"', ref_value,
            bool(got) and all(all(X.ind(m, tag) == value for m in ms) for ms in got.values()),
            f'{tag} {value} in every notification MESSAGE sent', summary(found),
            'judges the MESSAGEs sent; members without one are the check above')
    return found


# ------------------------------------------------------------------------------
@case('MV.emc.1', 'Chat group call in emergency: upgrade INVITEs the members not in the call; a new emergency '
                  'indication (join, re-INVITE) is notified by MESSAGE to the other affiliated members; the cancel '
                  'by MESSAGE to the members not in the call')
def _(t):
    chat, users = uas(t)
    r = t.run(uas=users, steps=[
        S.rules('C', REFUSE_INVITES),
        S.rules('D', REFUSE_INVITES),
        S.group_call('a-chat', chat, ua='A', session_type='chat'),
        S.group_call('b-chat', chat, ua='B', session_type='chat'),
        S.wait(1),
        chat_reinvite('a-up', 'a-chat', chat, 'A', RP['emergency'], emergency=True),
        S.wait(2),
        chat_join('d-em', chat, 'D', emergency=True),
        S.wait(2),
        chat_reinvite('b-em', 'b-chat', chat, 'B', RP['emergency'], emergency=True),
        S.wait(2),
        chat_reinvite('a-cancel', 'a-chat', chat, 'A', RP['normal'], emergency=False),
        S.wait(2),
    ])
    t.check('setup', 'plumbing: A and B join the chat call video-extchat (200)', 'TS 24.281 9.2.2.4.1.1',
            r.status('a-chat') == 200 and r.status('b-chat') == 200, '200, 200',
            [r.status('a-chat'), r.status('b-chat')])

    step = 'A upgrades the chat call to emergency by re-INVITE (group not in emergency); C affiliated, not joined'
    t.check(step, 'plumbing: the upgrade is accepted (200)', 'TS 24.281 9.2.2.4.1.2', r.status('a-up') == 200, 200,
            r.status('a-up'))
    invites = invites_to(r, 'C', window(r, 'a-up', 'd-em'))
    t.check(step, 'the affiliated but not joined member C gets an INVITE for the emergency group call with '
            '<emergency-ind> "true"', X.R('9.2.2.4.1.2/p2/4)c)vi)A)'),
            any(X.ind(m, 'emergency-ind') == 'true' for m in invites), 'INVITE to C, emergency-ind true',
            [(m['line'][:60], X.ind(m, 'emergency-ind')) for m in invites])

    step = 'D joins the chat call with an emergency indication while the group is in emergency'
    t.check(step, 'plumbing: the join is accepted (200)', 'TS 24.281 9.2.2.4.1.1', r.status('d-em') == 200, 200,
            r.status('d-em'))
    notification_checks(t, r, step, chat, window(r, 'd-em', 'b-em'), ['A', 'B', 'C'], 'emergency-ind', 'true',
                        X.R('9.2.2.4.1.1/p2/13)b)i)', '9.2.2.4.1.1/p2/13)b)i)C)'), X.R('9.2.2.4.1.1/p2/13)b)i)A)'),
                        "D's emergency indication")

    step = 'B (joined) re-INVITEs with an emergency indication while the group is in emergency'
    t.check(step, 'plumbing: the re-INVITE is accepted (200)', 'TS 24.281 9.2.2.4.1.2', r.status('b-em') == 200, 200,
            r.status('b-em'))
    notification_checks(t, r, step, chat, window(r, 'b-em', 'a-cancel'), ['A', 'C', 'D'], 'emergency-ind', 'true',
                        X.R('9.2.2.4.1.2/p2/4)b)iii)', '9.2.2.4.1.2/p2/4)b)iii)C)'),
                        X.R('9.2.2.4.1.2/p2/4)b)iii)A)'), "B's emergency indication")

    step = 'A cancels the emergency by re-INVITE (<emergency-ind> "false")'
    t.check(step, 'plumbing: the cancellation is accepted (200)', 'TS 24.281 9.2.2.4.1.2',
            r.status('a-cancel') == 200, 200, r.status('a-cancel'))
    found = messages_to(r, 'C', chat, window(r, 'a-cancel'))
    t.check(step, 'the affiliated but not joined member C gets a MESSAGE notification of the cancellation '
            '(<emergency-ind> "false")', X.R('9.2.2.4.1.2/p2/6)f)i)'),
            any(X.ind(m, 'emergency-ind') == 'false' and answered(r, m) for m in found), 'MESSAGE, emergency-ind false',
            summary({'C': found}))


# ------------------------------------------------------------------------------
@case('MV.emc.2', 'Chat group call in imminent peril: upgrade INVITEs the members not in the call; a new imminent '
                  'peril indication (join, re-INVITE) is notified by MESSAGE to the other affiliated members; the '
                  'cancel by MESSAGE to the members not in the call')
def _(t):
    chat, users = uas(t)
    r = t.run(uas=users, steps=[
        S.rules('C', REFUSE_INVITES),
        S.rules('D', REFUSE_INVITES),
        S.group_call('a-chat', chat, ua='A', session_type='chat'),
        S.group_call('b-chat', chat, ua='B', session_type='chat'),
        S.wait(1),
        chat_reinvite('a-up', 'a-chat', chat, 'A', RP['imminent'], imminent=True),
        S.wait(2),
        chat_join('d-imm', chat, 'D', imminent=True),
        S.wait(2),
        chat_reinvite('b-imm', 'b-chat', chat, 'B', RP['imminent'], imminent=True),
        S.wait(2),
        chat_reinvite('a-cancel', 'a-chat', chat, 'A', RP['normal'], imminent=False),
        S.wait(2),
    ])
    t.check('setup', 'plumbing: A and B join the chat call video-extchat (200)', 'TS 24.281 9.2.2.4.1.1',
            r.status('a-chat') == 200 and r.status('b-chat') == 200, '200, 200',
            [r.status('a-chat'), r.status('b-chat')])

    step = 'A upgrades the chat call to imminent peril by re-INVITE (group not in imminent peril); C not joined'
    t.check(step, 'plumbing: the upgrade is accepted (200)', 'TS 24.281 9.2.2.4.1.3', r.status('a-up') == 200, 200,
            r.status('a-up'))
    invites = invites_to(r, 'C', window(r, 'a-up', 'd-imm'))
    t.check(step, 'the affiliated but not joined member C gets an INVITE for the imminent peril group call with '
            '<imminentperil-ind> "true"', X.R('9.2.2.4.1.3/p2/2)c)iii)A)'),
            any(X.ind(m, 'imminentperil-ind') == 'true' for m in invites), 'INVITE to C, imminentperil-ind true',
            [(m['line'][:60], X.ind(m, 'imminentperil-ind')) for m in invites])

    step = 'D joins the chat call with an imminent peril indication while the group is in imminent peril'
    t.check(step, 'plumbing: the join is accepted (200)', 'TS 24.281 9.2.2.4.1.1', r.status('d-imm') == 200, 200,
            r.status('d-imm'))
    notification_checks(t, r, step, chat, window(r, 'd-imm', 'b-imm'), ['A', 'B', 'C'], 'imminentperil-ind', 'true',
                        X.R('9.2.2.4.1.1/p2/14)b)i)', '9.2.2.4.1.1/p2/14)b)i)B)'),
                        X.R('9.2.2.4.1.1/p2/14)b)i)A)'), "D's imminent peril indication")

    step = 'B (joined) re-INVITEs with an imminent peril indication while the group is in imminent peril'
    t.check(step, 'plumbing: the re-INVITE is accepted (200)', 'TS 24.281 9.2.2.4.1.3', r.status('b-imm') == 200,
            200, r.status('b-imm'))
    notification_checks(t, r, step, chat, window(r, 'b-imm', 'a-cancel'), ['A', 'C', 'D'], 'imminentperil-ind',
                        'true', X.R('9.2.2.4.1.3/p2/2)b)i)', '9.2.2.4.1.3/p2/2)b)i)B)'),
                        X.R('9.2.2.4.1.3/p2/2)b)i)A)'), "B's imminent peril indication")

    step = 'A cancels the imminent peril by re-INVITE (<imminentperil-ind> "false")'
    t.check(step, 'plumbing: the cancellation is accepted (200)', 'TS 24.281 9.2.2.4.1.3',
            r.status('a-cancel') == 200, 200, r.status('a-cancel'))
    found = messages_to(r, 'C', chat, window(r, 'a-cancel'))
    t.check(step, 'the affiliated but not joined member C gets a MESSAGE notification of the cancellation',
            X.R('9.2.2.4.1.3/p2/4)e)i)'), bool(found), 'MESSAGE to C', summary({'C': found}))
    t.check(step, 'the cancellation MESSAGE has <imminentperil-ind> "false"', X.R('9.2.2.4.1.3/p2/4)e)ii)'),
            bool(found) and all(X.ind(m, 'imminentperil-ind') == 'false' for m in found), 'imminentperil-ind false',
            summary({'C': found}))
    t.check(step, 'the cancellation MESSAGE is sent to C and answered (200)', X.R('9.2.2.4.1.3/p2/4)e)iii)'),
            bool(found) and all(answered(r, m) for m in found), 'MESSAGE answered 200',
            [[a['status'] for a in r.answer(m)] for m in found])
