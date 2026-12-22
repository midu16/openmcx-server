#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Active MCPTT server probe, family chat (docs/mcptt/server-triage/chat.csv of the suite): TS 24.379 clause 10.1.2
(chat group calls) as participating and controlling function at once. The MCVideo cases MV.group.9, MV.emc.1-2 and
the chat parts of MV.group.3, 5, 13, 14, 16, 19, 20, 24 and MV.misc.9 ported to MCPTT; API in mcv_probe.py and
MCP_PROBE.md.

Lab: the MCPTT probe lab with the extra users and groups of mcv_lab.py GRP_EXT_USERS / GRP_EXT_GROUPS (mcp_ext.py;
`mcv_lab.py ext-group <lab> --service mcptt` after the lab is prepared): ptt-extchat (chat, no participant limit, long
inactivity time), ptt-maxchat (chat, at most 2 participants). Without them a case records one `na` check.
Every case leaves the priority states of its groups as it found them (cancels what it raised).
"""

import json
import re
import secrets
import urllib.parse

import mcp_ext as X
from mcv_probe import CONFERENCE, LISTS, MCPTT_INFO, MCPTT_LOCATION_INFO, S, case, header, headers, mc_warnings, part, \
    parts, sdp, tc_field

R, RP = X.R, X.RP
CH = dict(session_type='chat')
REFUSE_INVITES = dict(method='INVITE', status=486, match=X.INITIAL)
SUB = dict(accept='application/conference-info+xml', headers=X.AC)


def needs_ext(t):
    if 'probe-l' in t.lab.users and X.G(t, 'ptt-extchat') in t.lab.groups:
        return True
    t.check('lab', 'the extra MCPTT probe users and groups (mcv_lab.py ext-group) are on the lab', 'TS 24.379 10.1.2',
            'na', 'ptt-ext lab', 'not prepared', 'run on a lab prepared with mcv_lab.py ext-group --service mcptt')
    return False


def group(t, name):
    return f'sip:{name}@{t.lab.domain}'


def refusal(t, r, step, title, refs, status, code=None, note=''):
    return X.refusal(t, r, step, title, R(*refs), status, code, note)


def flag(m, tag):
    return X.ind(m, tag)


def chat_join(name, chat, ua, **ind):
    rp = RP['emergency'] if ind.get('emergency') else RP['imminent'] if ind.get('imminent') else None
    return X.call(name, chat, ua=ua, session_type='chat', rp=rp, **ind)


def chat_reinvite(name, dialog, chat, ua, rp, **ind):
    return X.reinvite(name, dialog, ua=ua, session_type='chat', group=chat, rp=rp, **ind)


# ------------------------------------------------------------------------------
@case('MP.chat.1',
      'Chat INVITE refusals: Accept-Contact, isfocus, preconfigured, regrouped, unknown group, no binding, '
                   'not eligible; a re-INVITE without the speech codec (488)')
def _(t):
    chat = group(t, 'ptt-chat')
    preconf, regrouped = group(t, 'operations-chat-preconfigured'), group(t, 'operations-chat-regrouped')
    closed = group(t, 'ptt-closed')
    focus_contact = ('<sip:probe-a@{{ip}}:{{port}};transport=tcp>;+g.3gpp.mcptt;'
                     '+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mcptt";isfocus')
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[chat, preconf, regrouped]),
                   'B': dict(user='probe-b', affiliate=[chat]), 'U': dict(user='probe-c', authorize=False)}, steps=[
        S.group_call('no-ptt-tag', chat, session_type='chat', headers={'Accept-Contact': [X.ICSI_AC]}),
        S.group_call('no-icsi', chat, session_type='chat', headers={'Accept-Contact': [X.PTT_AC]}),
        S.group_call('isfocus', chat, session_type='chat', headers={'Contact': focus_contact}),
        S.wait(0.3),
        S.group_call('preconf', preconf, session_type='chat'),
        S.group_call('regrouped', regrouped, session_type='chat'),
        S.group_call('unknown', group(t, 'no-such-chat'), session_type='chat'),
        S.group_call('closed', closed, session_type='chat'),
        S.group_call('unbound', chat, ua='U', session_type='chat'),
        S.group_call('a-chat', chat, session_type='chat'),
        S.group_call('b-chat', chat, ua='B', session_type='chat'),
        S.wait(0.5),
        X.reinvite('re-bad', 'b-chat', ua='B', session_type='chat', group=chat, rp=RP['emergency'], emergency=True,
                   sdp={'omit_media': ['audio']}),
        S.wait(0.3),
    ])
    server_command(t, f'priority-reset {chat}')
    refusal(t, r, 'no-ptt-tag', 'chat INVITE without g.3gpp.mcptt in Accept-Contact', ('10.1.2.4.1.1/p2/2)a)',), 403)
    refusal(t, r, 'no-icsi', 'chat INVITE without the MCPTT ICSI in Accept-Contact', ('10.1.2.4.1.1/p2/2)b)',), 403)
    refusal(t, r, 'isfocus', 'chat INVITE whose Contact carries the isfocus media feature tag',
            ('10.1.2.4.1.1/p2/2)c)',), 403)
    refusal(t, r, 'preconf', 'chat INVITE for a group of preconfigured use only', ('10.1.2.4.1.1/p2/4)b)',), 403, 167)
    refusal(t, r, 'regrouped', 'chat INVITE for a regrouped group', ('10.1.2.4.1.1/p2/4)c)i)',), 403, 148)
    refusal(t, r, 'unknown', 'chat INVITE for a group identity that does not exist', ('10.1.2.4.1.1/p2/5)b)i)',), 404,
            163)
    status, warned = r.status('unknown'), mc_warnings(r.final('unknown'))
    t.check('chat INVITE for a group identity that does not exist',
            'the participating function, unable to identify the '
            'controlling function, refuses with 404 and warning 142', R('10.1.2.3.1.1/p3/1)#2'),
            True if status == 404 and any(c == 142 for c, _ in warned) else
            ('remark' if status == 404 and any(c == 163 for c, _ in warned) else False), '404, 142',
            f'{status} {warned}', 'a combined server is the controlling function of every group it knows; for an '
            'unknown group its controlling function answers (404/163): a remark, the 142 of a participating-only '
            'server is a split-lab stimulus')
    status, warned = r.status('closed'), mc_warnings(r.final('closed'))
    t.check('chat INVITE by a user who is no member of ptt-closed (not affiliated, not eligible for implicit '
            'affiliation)', 'refused with 403 and warning 120', R('10.1.2.4.1.1/p2/6)*1'),
            True if status == 403 and any(c == 120 for c, _ in warned) else
            ('remark' if status == 403 and any(c == 116 for c, _ in warned) else False), '403 120',
            f'{status} {warned}', 'the group document check of clause 6.3.5.2 (step 4) refuses a non-member first '
            '(403/116); 120 is for a member not eligible (a group controlled elsewhere)')
    refusal(t, r, 'unbound', 'chat INVITE of a public user identity without service authorisation (no MCPTT ID '
            'binding)', ('10.1.2.3.1.1/p2/2a)',), 404, 141)
    t.check('A and B join ptt-chat', 'plumbing: 200, 200', 'TS 24.379 10.1.2.4.1.1',
            r.status('a-chat') == 200 and r.status('b-chat') == 200, '200, 200', [r.status('a-chat'),
                                                                                  r.status('b-chat')])
    refusal(t, r, 're-bad', 'emergency re-INVITE in a chat call whose offer has no speech (no MCPTT speech codec)',
            ('10.1.2.3.1.2/p2/2)',), 488)


# ------------------------------------------------------------------------------
@case('MP.chat.2',
      'Chat group calls in emergency and imminent peril: refusals, implicit affiliation, Resource-Priority '
                   'correction, unauthorised re-INVITEs, 149 with INFO, alert notifications')
def _(t):
    if not needs_ext(t):
        return
    chat, field = X.G(t, 'ptt-extchat'), group(t, 'ptt-field')
    ch = CH
    r = t.run(uas={'A': X.U('probe-a', affiliate=[chat]), 'B': X.U('probe-b', affiliate=[chat]),
                   'N': X.U('probe-n', affiliate=[chat]), 'C': X.U('probe-c', affiliate=[field])}, steps=[
        S.rules('B', dict(method='INVITE', status=486, match=r'^INVITE (?!sip:mcptt)')),
        X.call('n-emerg', chat, ua='N', rp=RP['emergency'], emergency=True, alert=False, **ch),
        X.call('n-imm', chat, ua='N', rp=RP['imminent'], imminent=True, **ch),
        X.call('combo', chat, rp=RP['emergency'], emergency=True, alert=False, imminent=True, **ch),
        X.call('rp-emerg', chat, rp=RP['emergency'], **ch),
        S.bye('rp-emerg-end', 'rp-emerg'),
        X.call('rp-imm', chat, rp=RP['imminent'], **ch),
        S.bye('rp-imm-end', 'rp-imm'),
        S.wait(0.5),
        # C, not affiliated to the chat group, joins: implicit affiliation
        S.group_call('c-chat', chat, ua='C', session_type='chat'),
        S.group_call('n-chat', chat, ua='N', session_type='chat'),
        S.wait(0.5),
        # A joins with an emergency call and an alert, without Resource-Priority
        X.call('a-chat', chat, location=True, emergency=True, alert=True, **ch),
        S.wait(1.5),
        chat_reinvite('re-combo', 'a-chat', chat, 'A', None, emergency=True, alert=False, imminent=True),
        chat_reinvite('n-cancel', 'n-chat', chat, 'N', None, emergency=False),
        chat_reinvite('n-emerg-re', 'n-chat', chat, 'N', RP['emergency'], emergency=True, alert=False),
        chat_reinvite('n-imm-re', 'n-chat', chat, 'N', RP['emergency'], imminent=True),
        chat_reinvite('c-imm', 'c-chat', chat, 'C', RP['emergency'], imminent=True),
        S.expect('c-info', 'INFO', ua='C', timeout=4),
        S.bye('c-leaves', 'c-chat', ua='C'),
        S.wait(0.5),
        X.call('c-imm-join', chat, ua='C', rp=RP['emergency'], imminent=True, **ch),
        S.expect('c-info-join', 'INFO', ua='C', timeout=4),
        S.wait(0.5),
        X.call('b-em-join', chat, ua='B', rp=RP['emergency'], location=True, emergency=True, alert=True, **ch),
        S.wait(1.5),
        S.bye('b-leaves', 'b-em-join', ua='B'),
        S.wait(0.5),
        chat_reinvite('c-em-re', 'c-imm-join', chat, 'C', None, emergency=True, alert=True),
        S.wait(1.5),
        chat_reinvite('a-cancel', 'a-chat', chat, 'A', RP['emergency'], emergency=False, alert=False),
        S.wait(1.5),
        chat_reinvite('rp-emerg-re', 'a-chat', chat, 'A', RP['emergency'], emergency=False),
        chat_reinvite('rp-imm-re', 'a-chat', chat, 'A', RP['imminent'], emergency=False),
        chat_reinvite('a-imm', 'a-chat', chat, 'A', None, imminent=True),
        S.wait(1.5),
        chat_reinvite('n-imm-cancel', 'n-chat', chat, 'N', RP['normal'], imminent=False),
        chat_reinvite('a-imm-cancel', 'a-chat', chat, 'A', RP['imminent'], imminent=False),
        S.wait(1.5),
        S.bye('c-leaves-2', 'c-imm-join', ua='C'),
        S.wait(0.5),
        X.call('c-imm-join2', chat, ua='C', imminent=True, **ch),
        S.wait(1.5),
        chat_reinvite('c-imm-cancel', 'c-imm-join2', chat, 'C', RP['normal'], imminent=False),
        S.wait(0.5),
    ], timeout=400)
    m = r.final('n-emerg')
    refusal(t, r, 'n-emerg', 'N (no emergency right) joins the chat group with an emergency call',
            ('10.1.2.4.1.1/p2/7)a)', '10.1.2.4.1.1/p2/7)b)'), 403)
    t.check('N (no emergency right) joins the chat group with an emergency call', 'the 403 of clause 6.3.3.1.14: '
            '<emergency-ind> and <alert-ind> "false"', R('10.1.2.4.1.1/p2/7)a)'),
            flag(m, 'emergency-ind') == 'false' and flag(m, 'alert-ind') == 'false', 'false, false', X.inds(m))
    m = r.final('n-imm')
    refusal(t, r, 'n-imm', 'N (no imminent peril right) joins with imminent peril',
            ('10.1.2.4.1.1/p2/8)', '10.1.2.4.1.1/p2/8)b)'), 403)
    t.check('N (no imminent peril right) joins with imminent peril', 'the 403 carries <imminentperil-ind> "false"',
            R('10.1.2.4.1.1/p2/8)a)'), flag(m, 'imminentperil-ind') == 'false', 'false', X.inds(m))
    refusal(t, r, 'combo', 'chat INVITE with an invalid combination of indications', ('10.1.2.4.1.1/p2/3)',), 403, 150)
    refusal(t, r, 'rp-emerg', 'chat INVITE with the emergency Resource-Priority but no emergency indication',
            ('10.1.2.4.1.1/p2/9)a)',), 403)
    refusal(t, r, 'rp-imm', 'chat INVITE with the imminent peril Resource-Priority but no imminent peril indication',
            ('10.1.2.4.1.1/p2/9)b)',), 403)
    t.check('C (not affiliated to ptt-extchat) joins the chat group', 'C is implicitly affiliated and joins: 200',
            R('10.1.2.3.1.1/p2/6)', '10.1.2.4.1.1/p2/13)'),
            r.status('c-chat') == 200, 200, f'{r.status("c-chat")} {mc_warnings(r.final("c-chat"))}')
    seen = X.correction(r, 'A', X.sent_time(r, 'a-chat'), X.sent_time(r, 're-combo') or None)
    t.check('A joins with an emergency call without Resource-Priority', 'the controlling function validates the '
            'Resource-Priority and starts the correction of clause 6.3.3.1.8 (reliable 183, then UPDATE)',
            R('10.1.2.4.1.1/p2/14)a)', '10.1.2.4.1.1/p2/14)a)i)'), bool(seen), '183 Require 100rel / UPDATE',
            f'{seen}; final {r.status("a-chat")}')
    updated = any(s_.startswith('UPDATE') and RP['emergency'] in s_ for s_ in seen)
    t.check('A joins with an emergency call without Resource-Priority', f'an UPDATE with Resource-Priority '
            f'{RP["emergency"]} reaches A; after its 200 (OK) the call proceeds',
            R('10.1.2.4.1.1/p2/14)a)ii)', '10.1.2.4.1.1/p2/14)a)iii)'),
            (updated and r.status('a-chat') == 200) if updated or not seen else 'unchecked',
            f'UPDATE RP={RP["emergency"]}, 200', f'{seen}; final {r.status("a-chat")}',
            'unchecked when only the reliable 183 came: the crafted UA sends no PRACK' if seen and not updated else '')
    m = r.final('n-cancel')
    refusal(t, r, 'n-cancel', 'N cancels the chat group emergency (not authorised)',
            ('10.1.2.4.1.2/p2/5)a)', '10.1.2.4.1.2/p2/5)d)'), 403)
    t.check('N cancels the chat group emergency (not authorised)', 'the 403 carries <emergency-ind> "true"',
            R('10.1.2.4.1.2/p2/5)b)'), flag(m, 'emergency-ind') == 'true', 'true', X.inds(m))
    m = r.final('n-emerg-re')
    refusal(t, r, 'n-emerg-re', 'N raises an emergency in the chat call (not authorised)',
            ('10.1.2.4.1.2/p2/3)a)', '10.1.2.4.1.2/p2/3)b)'), 403)
    t.check('N raises an emergency in the chat call (not authorised)', 'the 403 of clause 6.3.3.1.14: <emergency-ind> '
            'and <alert-ind> "false"', R('10.1.2.4.1.2/p2/3)a)'),
            flag(m, 'emergency-ind') == 'false' and flag(m, 'alert-ind') == 'false', 'false, false', X.inds(m))
    m = r.final('n-imm-re')
    refusal(t, r, 'n-imm-re', 'N re-INVITE with imminent peril in the chat call (not authorised)',
            ('10.1.2.4.1.3/p2/1)', '10.1.2.4.1.3/p2/1)b)'), 403)
    t.check('N re-INVITE with imminent peril in the chat call (not authorised)', 'the 403 carries <imminentperil-ind> '
            '"false"', R('10.1.2.4.1.3/p2/1)a)'), flag(m, 'imminentperil-ind') == 'false', 'false', X.inds(m))
    m = r.final('c-imm')
    t.check('C re-INVITE with imminent peril while the chat group is in emergency', '200 with warning 149',
            R('10.1.2.4.1.2/p2+2/13)'), r.status('c-imm') == 200 and 149 in X.codes(m), '200, 149',
            f'{r.status("c-imm")} {mc_warnings(m)}')
    info = r.received('c-info')
    t.check('C re-INVITE with imminent peril while the chat group is in emergency', 'after the ACK an INFO with '
            '<imminentperil-ind> "false", <emergency-ind> "true"', R('10.1.2.4.1.2/p3'),
            info is not None and flag(info, 'imminentperil-ind') == 'false' and flag(info, 'emergency-ind') == 'true',
            'INFO', X.inds(info))
    m = r.final('c-imm-join')
    t.check('C joins with imminent peril while the chat group is in emergency', '200 with warning 149',
            R('10.1.2.4.1.1/p2/23)'), r.status('c-imm-join') == 200 and 149 in X.codes(m), '200, 149',
            f'{r.status("c-imm-join")} {mc_warnings(m)}')
    info = r.received('c-info-join')
    t.check('C joins with imminent peril while the chat group is in emergency', 'after the ACK an INFO with '
            '<imminentperil-ind> "false", <emergency-ind> "true"', R('10.1.2.4.1.1/p3'),
            info is not None and flag(info, 'imminentperil-ind') == 'false' and flag(info, 'emergency-ind') == 'true',
            'INFO', X.inds(info))

    def alert_messages(ua, after, value='true'):
        return [m for m in r.incoming(ua=ua, method='MESSAGE', after=after)
                if flag(m, 'alert-ind') == value and flag(m, 'emergency-ind') == value]
    after = X.sent_time(r, 'b-em-join')
    got = [m for m in alert_messages('A', after) + alert_messages('C', after) if part(m, MCPTT_LOCATION_INFO)]
    t.check('B joins with a new emergency and an authorised alert (group already in emergency)', 'the other affiliated '
            'members get a MESSAGE with <emergency-ind>, <alert-ind> "true" and the location-info',
            R('10.1.2.4.1.1/p2/14)b)i)B)'), r.status('b-em-join') == 200 and bool(got), 'MESSAGE with location to A/C',
            f'join {r.status("b-em-join")}; {len(got)} MESSAGE(s) with alert and location')
    after = X.sent_time(r, 'c-em-re')
    got = [m for m in alert_messages('B', after) + alert_messages('A', after) if part(m, MCPTT_LOCATION_INFO)]
    t.check('C re-INVITE with a new emergency and an authorised alert (group already in emergency)', 'the other '
            'affiliated members get a MESSAGE with <alert-ind> "true" and the location-info',
            R('10.1.2.4.1.2/p2/4)b)iii)B)'), r.status('c-em-re') == 200 and bool(got), 'MESSAGE with location to B/A',
            f're-INVITE {r.status("c-em-re")}; {len(got)} MESSAGE(s)')
    refusal(t, r, 're-combo', 'chat re-INVITE with an invalid combination of indications', ('10.1.2.4.1.2/p2/2)',),
            403, 150)
    seen = X.correction(r, 'C', X.sent_time(r, 'c-em-re'), X.sent_time(r, 'a-cancel') or None)
    t.check('C re-INVITE with an emergency without Resource-Priority', 'the Resource-Priority is validated and '
            f'corrected (reliable 183 / UPDATE with {RP["emergency"]})', R('10.1.2.4.1.2/p2/4)a)',
                                                                        '10.1.2.4.1.2/p2/4)a)i)'),
            bool(seen), 'UPDATE', f'{seen}; final {r.status("c-em-re")}')
    seen = X.correction(r, 'A', X.sent_time(r, 'a-cancel'), X.sent_time(r, 'rp-emerg-re') or None)
    t.check('A cancels emergency and alert with the emergency Resource-Priority', 'the Resource-Priority is corrected '
            'to the normal value (reliable 183 / UPDATE); after the 200 (OK) to the UPDATE the request proceeds (200)',
            R('10.1.2.4.1.2/p2/6)a)', '10.1.2.4.1.2/p2/6)a)i)', '10.1.2.4.1.2/p2/6)a)ii)', '10.1.2.4.1.2/p2/4)a)ii)'),
            bool(seen) and r.status('a-cancel') == 200, 'UPDATE, 200', f'{seen}; final {r.status("a-cancel")}')
    after = X.sent_time(r, 'a-cancel')
    got = [m for m in r.incoming(ua='B', method='MESSAGE', after=after)
           if flag(m, 'emergency-ind') == 'false' and flag(m, 'alert-ind') == 'false']
    t.check('A cancels emergency and alert', 'B (affiliated, not joined) gets a MESSAGE with <emergency-ind> and '
            '<alert-ind> "false"', R('10.1.2.4.1.2/p2/6)f)iii)'), r.status('a-cancel') == 200 and bool(got),
            '200, MESSAGE to B', f'{r.status("a-cancel")}; '
            f'{[X.inds(m) for m in r.incoming(ua="B", method="MESSAGE", after=after)]}')
    refusal(t, r, 'rp-emerg-re', 'chat re-INVITE with the emergency Resource-Priority, no emergency request, group '
            'not in emergency', ('10.1.2.4.1.2/p2+2/4)',), 403)
    refusal(t, r, 'rp-imm-re', 'chat re-INVITE with the imminent peril Resource-Priority, no imminent peril request, '
            'group not in imminent peril', ('10.1.2.4.1.2/p2+2/4)b)',), 403)
    seen = X.correction(r, 'A', X.sent_time(r, 'a-imm'), X.sent_time(r, 'n-imm-cancel') or None)
    t.check('A re-INVITE with imminent peril without Resource-Priority', 'Resource-Priority validated and corrected '
            '(reliable 183 / UPDATE with the imminent peril value), then the request proceeds',
            R('10.1.2.4.1.3/p2/2)a)', '10.1.2.4.1.3/p2/2)a)i)', '10.1.2.4.1.3/p2/2)a)ii)', '10.1.2.4.1.3/p2/2)a)iii)'),
            bool(seen) and r.status('a-imm') == 200, f'UPDATE RP={RP["imminent"]}, 200',
            f'{seen}; final {r.status("a-imm")}')
    t.check('A re-INVITE with an imminent peril indication in the chat call', 'handled by clause 10.1.2.4.1.3: '
            'accepted (200)', R('10.1.2.4.1.2/p2+2/8)'), r.status('a-imm') == 200, 200,
            f'{r.status("a-imm")} {mc_warnings(r.final("a-imm"))}')
    m = r.final('n-imm-cancel')
    refusal(t, r, 'n-imm-cancel', 'N cancels the chat group imminent peril (not authorised)',
            ('10.1.2.4.1.3/p2/3)a)', '10.1.2.4.1.3/p2/3)b)ii)'), 403)
    seen = X.correction(r, 'A', X.sent_time(r, 'a-imm-cancel'), X.sent_time(r, 'c-leaves-2') or None)
    t.check('A cancels imminent peril with the imminent peril Resource-Priority', 'Resource-Priority corrected to the '
            'normal value (reliable 183 / UPDATE), then the request proceeds',
            R('10.1.2.4.1.3/p2/4)a)', '10.1.2.4.1.3/p2/4)a)i)', '10.1.2.4.1.3/p2/4)a)ii)'),
            bool(seen) and r.status('a-imm-cancel') == 200, 'UPDATE, 200',
            f'{seen}; final {r.status("a-imm-cancel")}')
    seen = X.correction(r, 'C', X.sent_time(r, 'c-imm-join2'), X.sent_time(r, 'c-imm-cancel') or None)
    t.check('C joins with imminent peril without Resource-Priority', 'Resource-Priority validated and corrected '
            '(reliable 183 / UPDATE with the imminent peril value), then the join proceeds',
            R('10.1.2.4.1.1/p2/15)a)', '10.1.2.4.1.1/p2/15)a)i)', '10.1.2.4.1.1/p2/15)a)ii)',
              '10.1.2.4.1.1/p2/15)a)iii)'), bool(seen) and r.status('c-imm-join2') == 200,
            f'UPDATE RP={RP["imminent"]}, 200', f'{seen}; final {r.status("c-imm-join2")}')


# ------------------------------------------------------------------------------
def window(r, step, until=None):
    start = (r.sent(step) or {}).get('time')
    end = (r.sent(until) or {}).get('time') if until else None
    return start, end


def messages_to(r, ua, chat, span):
    start, end = span
    if start is None:
        return []
    return [m for m in r.incoming(ua=ua, method='MESSAGE', after=start)
            if (end is None or m['time'] < end) and chat in (X.info_of(m) or '')]


def answered(r, m):
    return any(a['status'] == 200 for a in r.answer(m))


def invites_to(r, ua, span):
    start, end = span
    if start is None:
        return []
    return [m for m in r.incoming(ua=ua, method='INVITE', after=start)
            if (end is None or m['time'] < end) and ';tag=' not in (m['headers'].get('to') or [''])[0]]


def summary(found):
    return {ua: [(X.ind(m, 'emergency-ind'), X.ind(m, 'imminentperil-ind'), X.ind(m, 'alert-ind')) for m in ms]
            for ua, ms in found.items()}


def notification_checks(t, r, step, chat, span, others, tag, value, refs_sent, ref_value, what):
    found = {ua: messages_to(r, ua, chat, span) for ua in others}
    got = {ua: ms for ua, ms in found.items() if ms}
    t.check(step, f'every other affiliated member ({", ".join(others)}) gets a SIP MESSAGE notification of {what} '
            '(and answers it)', refs_sent, set(got) == set(others) and all(answered(r, ms[0]) for ms in got.values()),
            f'MESSAGE to {", ".join(others)}', {ua: len(ms) for ua, ms in found.items()},
            'C is affiliated and not joined; the others are joined participants')
    t.check(step, f'the notification MESSAGEs have <{tag}> "{value}"', ref_value,
            bool(got) and all(all(X.ind(m, tag) == value for m in ms) for ms in got.values()),
            f'{tag} {value} in every notification MESSAGE sent', summary(found))


def emc_uas(t):
    chat = X.G(t, 'ptt-extchat')
    return chat, {'A': X.U('probe-a', affiliate=[chat]), 'B': X.U('probe-b', affiliate=[chat]),
                  'C': X.U('probe-c', affiliate=[chat]), 'D': X.U('probe-l', affiliate=[chat])}


@case('MP.chat.3', 'Chat group call in emergency: upgrade INVITEs the members not in the call; a new emergency '
                   'indication (join, re-INVITE) is notified by MESSAGE to the other affiliated members; the cancel by '
                   'MESSAGE to the members not in the call')
def _(t):
    if not needs_ext(t):
        return
    chat, users = emc_uas(t)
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
    t.check('setup', 'plumbing: A and B join the chat call ptt-extchat (200)', 'TS 24.379 10.1.2.4.1.1',
            r.status('a-chat') == 200 and r.status('b-chat') == 200, '200, 200',
            [r.status('a-chat'), r.status('b-chat')])
    step = 'A upgrades the chat call to emergency by re-INVITE (group not in emergency); C affiliated, not joined'
    t.check(step, 'plumbing: the upgrade is accepted (200)', 'TS 24.379 10.1.2.4.1.2', r.status('a-up') == 200, 200,
            r.status('a-up'))
    invites = invites_to(r, 'C', window(r, 'a-up', 'd-em'))
    t.check(step, 'the affiliated but not joined member C gets an INVITE for the emergency group call with '
            '<emergency-ind> "true"', R('10.1.2.4.1.2/p2/4)c)vi)A)'),
            any(X.ind(m, 'emergency-ind') == 'true' for m in invites), 'INVITE to C, emergency-ind true',
            [(m['line'][:60], X.ind(m, 'emergency-ind')) for m in invites])
    step = 'D joins the chat call with an emergency indication while the group is in emergency'
    t.check(step, 'plumbing: the join is accepted (200)', 'TS 24.379 10.1.2.4.1.1', r.status('d-em') == 200, 200,
            r.status('d-em'))
    notification_checks(t, r, step, chat, window(r, 'd-em', 'b-em'), ['A', 'B', 'C'], 'emergency-ind', 'true',
                        R('10.1.2.4.1.1/p2/14)b)i)', '10.1.2.4.1.1/p2/14)b)i)C)'), R('10.1.2.4.1.1/p2/14)b)i)A)'),
                        "D's emergency indication")
    step = 'B (joined) re-INVITEs with an emergency indication while the group is in emergency'
    t.check(step, 'plumbing: the re-INVITE is accepted (200)', 'TS 24.379 10.1.2.4.1.2', r.status('b-em') == 200, 200,
            r.status('b-em'))
    notification_checks(t, r, step, chat, window(r, 'b-em', 'a-cancel'), ['A', 'C', 'D'], 'emergency-ind', 'true',
                        R('10.1.2.4.1.2/p2/4)b)iii)', '10.1.2.4.1.2/p2/4)b)iii)C)'),
                        R('10.1.2.4.1.2/p2/4)b)iii)A)'), "B's emergency indication")
    step = 'A cancels the emergency by re-INVITE (<emergency-ind> "false")'
    t.check(step, 'plumbing: the cancellation is accepted (200)', 'TS 24.379 10.1.2.4.1.2',
            r.status('a-cancel') == 200, 200, r.status('a-cancel'))
    found = messages_to(r, 'C', chat, window(r, 'a-cancel'))
    t.check(step, 'the affiliated but not joined member C gets a MESSAGE notification of the cancellation '
            '(<emergency-ind> "false")', R('10.1.2.4.1.2/p2/6)f)i)'),
            any(X.ind(m, 'emergency-ind') == 'false' and answered(r, m) for m in found),
            'MESSAGE, emergency-ind false', summary({'C': found}))


@case('MP.chat.4', 'Chat group call in imminent peril: upgrade INVITEs the members not in the call; a new imminent '
                   'peril indication (join, re-INVITE) is notified by MESSAGE to the other affiliated members; the '
                   'cancel by MESSAGE to the members not in the call')
def _(t):
    if not needs_ext(t):
        return
    chat, users = emc_uas(t)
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
    t.check('setup', 'plumbing: A and B join the chat call ptt-extchat (200)', 'TS 24.379 10.1.2.4.1.1',
            r.status('a-chat') == 200 and r.status('b-chat') == 200, '200, 200',
            [r.status('a-chat'), r.status('b-chat')])
    step = 'A upgrades the chat call to imminent peril by re-INVITE (group not in imminent peril); C not joined'
    t.check(step, 'plumbing: the upgrade is accepted (200)', 'TS 24.379 10.1.2.4.1.3', r.status('a-up') == 200, 200,
            r.status('a-up'))
    invites = invites_to(r, 'C', window(r, 'a-up', 'd-imm'))
    t.check(step, 'the affiliated but not joined member C gets an INVITE for the imminent peril group call with '
            '<imminentperil-ind> "true"', R('10.1.2.4.1.3/p2/2)c)iii)A)'),
            any(X.ind(m, 'imminentperil-ind') == 'true' for m in invites), 'INVITE to C, imminentperil-ind true',
            [(m['line'][:60], X.ind(m, 'imminentperil-ind')) for m in invites])
    step = 'D joins the chat call with an imminent peril indication while the group is in imminent peril'
    t.check(step, 'plumbing: the join is accepted (200)', 'TS 24.379 10.1.2.4.1.1', r.status('d-imm') == 200, 200,
            r.status('d-imm'))
    notification_checks(t, r, step, chat, window(r, 'd-imm', 'b-imm'), ['A', 'B', 'C'], 'imminentperil-ind', 'true',
                        R('10.1.2.4.1.1/p2/15)b)i)', '10.1.2.4.1.1/p2/15)b)i)B)'),
                        R('10.1.2.4.1.1/p2/15)b)i)A)'), "D's imminent peril indication")
    step = 'B (joined) re-INVITEs with an imminent peril indication while the group is in imminent peril'
    t.check(step, 'plumbing: the re-INVITE is accepted (200)', 'TS 24.379 10.1.2.4.1.3', r.status('b-imm') == 200,
            200, r.status('b-imm'))
    notification_checks(t, r, step, chat, window(r, 'b-imm', 'a-cancel'), ['A', 'C', 'D'], 'imminentperil-ind',
                        'true', R('10.1.2.4.1.3/p2/2)b)i)', '10.1.2.4.1.3/p2/2)b)i)B)'),
                        R('10.1.2.4.1.3/p2/2)b)i)A)'), "B's imminent peril indication")
    step = 'A cancels the imminent peril by re-INVITE (<imminentperil-ind> "false")'
    t.check(step, 'plumbing: the cancellation is accepted (200)', 'TS 24.379 10.1.2.4.1.3',
            r.status('a-cancel') == 200, 200, r.status('a-cancel'))
    found = messages_to(r, 'C', chat, window(r, 'a-cancel'))
    t.check(step, 'the affiliated but not joined member C gets a MESSAGE notification of the cancellation',
            R('10.1.2.4.1.3/p2/4)e)i)'), bool(found), 'MESSAGE to C', summary({'C': found}))
    t.check(step, 'the cancellation MESSAGE has <imminentperil-ind> "false"', R('10.1.2.4.1.3/p2/4)e)ii)'),
            bool(found) and all(X.ind(m, 'imminentperil-ind') == 'false' for m in found), 'imminentperil-ind false',
            summary({'C': found}))
    t.check(step, 'the cancellation MESSAGE is sent to C and answered (200)', R('10.1.2.4.1.3/p2/4)e)iii)'),
            bool(found) and all(answered(r, m) for m in found), 'MESSAGE answered 200',
            [[a['status'] for a in r.answer(m)] for m in found])


# ------------------------------------------------------------------------------
@case('MP.chat.5', 'Chat joins refused by the participating function: N6 (486, 103), N2 implicit affiliation (486, '
                   '102), local policy (403, 108); participant limit (486, 122)')
def _(t):
    if not needs_ext(t):
        return
    ext, ext2, ext3 = X.G(t, 'ptt-ext'), X.G(t, 'ptt-ext2'), X.G(t, 'ptt-ext3')
    chat, mxchat = X.G(t, 'ptt-extchat'), X.G(t, 'ptt-maxchat')
    r = t.run(uas={'L': X.U('probe-l', affiliate=[ext, ext2, chat]), 'B': X.U('probe-b', affiliate=[ext, mxchat]),
                   'V': X.U('probe-v', affiliate=[chat])}, steps=[
        S.group_call('first', ext, ua='L'),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5),
        S.wait(0.5),
        S.group_call('n6', chat, ua='L', session_type='chat'),
        S.bye('end', 'first', ua='L'),
        S.wait(1),
        X.affiliation('L', [ext, ext2, ext3], 'l-aff3'),
        S.wait(0.5),
        S.group_call('n2', mxchat, ua='L', session_type='chat'),
        S.group_call('policy', chat, ua='V', session_type='chat'),
        S.wait(0.5),
    ])
    t.check('probe-l (N6 1) in a group call on ptt-ext', 'plumbing: the first call is set up (200)',
            'TS 24.379 10.1.1.3.1.1', r.status('first') == 200, 200, X.show(r.final('first')))
    refusal(t, r, 'n6', 'probe-l (N6 1, in a call) joins the chat group ptt-extchat',
            ('10.1.2.3.1.1/p2/5)', '10.1.2.3.1.1/p2/5)#2'), 486, 103)
    refusal(t, r, 'n2', 'probe-l (3 affiliations, N2 3) joins the chat group ptt-maxchat (implicit affiliation)',
            ('10.1.2.3.1.1/p2/7)',), 486, 102, f'affiliation PUBLISH {r.status("l-aff3")}')
    refusal(t, r, 'policy', 'probe-v joins the chat group (local policy: no chat group calls)',
            ('10.1.2.3.1.1/p2/3)',), 403, 108)

    r2 = t.run(uas={'A': X.U('probe-a', affiliate=[mxchat]), 'B': X.U('probe-b', affiliate=[mxchat]),
                    'C': X.U('probe-c', affiliate=[mxchat])}, steps=[
        S.group_call('chat-a', mxchat, session_type='chat'),
        S.group_call('chat-b', mxchat, ua='B', session_type='chat'),
        S.group_call('chat-c', mxchat, ua='C', session_type='chat'),
        S.wait(0.5),
    ])
    t.check('chat group ptt-maxchat (at most 2 participants): A and B join', 'plumbing: 200, 200',
            'TS 24.379 10.1.2.4.1.1', r2.status('chat-a') == 200 and r2.status('chat-b') == 200, '200, 200',
            [r2.status('chat-a'), r2.status('chat-b')])
    refusal(t, r2, 'chat-c', 'C joins the chat call at its limit', ('10.1.2.4.1.1/p2/12)b)',), 486, 122)


# ------------------------------------------------------------------------------
@case('MP.chat.6', 'Unauthorised alerts in a chat call: probe-e (no alert right) 149; probe-x (no cancellation rights) '
                   '149 and 403 with the alert kept')
def _(t):
    if not needs_ext(t):
        return
    chat = X.G(t, 'ptt-extchat')
    x = t.lab.mcptt_id('probe-x')
    r = t.run(uas={'E': X.U('probe-e', affiliate=[chat]), 'B': X.U('probe-b', affiliate=[chat]),
                   'X': X.U('probe-x', affiliate=[chat]), 'A': X.U('probe-a', affiliate=[chat])}, steps=[
        # the emergency joins invite the affiliated members not in the call (clause 10.1.2.4.1.2): X and A refuse
        S.rules('X', REFUSE_INVITES), S.rules('A', REFUSE_INVITES),
        S.group_call('b-chat', chat, ua='B', session_type='chat'),
        X.call('e-chat', chat, ua='E', session_type='chat', emergency=True, alert=True, rp=RP['emergency'],
               location=True),
        S.wait(1),
        chat_reinvite('e-re-alert', 'e-chat', chat, 'E', RP['emergency'], emergency=True, alert=True),
        S.wait(1),
        chat_reinvite('e-cancel', 'e-chat', chat, 'E', RP['normal'], emergency=False),
        S.wait(1),
        S.bye('e-bye', 'e-chat', ua='E'),
        S.wait(0.5),
        X.call('x-chat', chat, ua='X', session_type='chat', emergency=True, alert=True, rp=RP['emergency'],
               location=True),
        S.wait(1),
        chat_reinvite('x-alert-off', 'x-chat', chat, 'X', RP['emergency'], emergency=True, alert=False),
        S.wait(1),
        chat_reinvite('x-both-off', 'x-chat', chat, 'X', None, emergency=False, alert=False),
        S.wait(0.5),
        X.alert_message('a-cancel', chat, ua='A', alert=False, emergency=False, originated_by=x, location=False),
        S.wait(1),
        X.reinvite('b-cancel', 'b-chat', ua='B', session_type='chat', group=chat, rp=RP['normal'], emergency=False),
        S.wait(0.5),
    ])
    final = r.final('e-chat')
    t.check('probe-e (no alert right) joins ptt-extchat in emergency with <alert-ind> true', 'the 200 (OK) has warning '
            '149', R('10.1.2.4.1.1/p2/22)'), r.status('e-chat') == 200 and 149 in X.codes(final), '200 with 149',
            X.show(final))
    final = r.final('e-re-alert')
    t.check('probe-e re-INVITEs the chat call with <alert-ind> true', 'the 200 (OK) has warning 149',
            R('10.1.2.4.1.2/p2+2/11)'), r.status('e-re-alert') == 200 and 149 in X.codes(final), '200 with 149',
            X.show(final))
    t.check('probe-x joins in emergency with an alert', 'plumbing: accepted (200)', 'TS 24.379 10.1.2.4.1.1',
            r.status('x-chat') == 200, 200, X.show(r.final('x-chat')))
    final = r.final('x-alert-off')
    t.check('chat: probe-x re-INVITEs with <alert-ind> false (no alert cancellation right), emergency kept',
            'the 200 (OK) has warning 149', R('10.1.2.4.1.2/p2+2/12)'),
            r.status('x-alert-off') == 200 and 149 in X.codes(final), '200 with 149', X.show(final))
    final = r.final('x-both-off')
    t.check('chat: probe-x re-INVITEs with <emergency-ind> false and <alert-ind> false', 'refused 403 with '
            '<alert-ind> true', R('10.1.2.4.1.2/p2/5)c)'),
            r.status('x-both-off') == 403 and X.ind(final, 'alert-ind') == 'true', '403, alert-ind true',
            f'{X.show(final)} {X.inds(final)}')
    t.check('clean-up', 'plumbing: probe-a cancels probe-x\'s alert; the emergency is cancelled', 'TS 24.379 12.1.3.2',
            r.status('a-cancel') == 200, 200, [r.status('a-cancel'), r.status('b-cancel'), r.status('e-cancel')])


# ------------------------------------------------------------------------------
def aff_subscribe(name, ua='A'):
    info = S.info(None, '{{mcptt_id}}')
    return S.subscribe(name, 'presence', 'sip:mcptt@mcx.test', parts=[[MCPTT_INFO, info]], ua=ua,
                       accept='application/pidf+xml', headers=X.AC)


@case('MP.chat.7', 'Chat call: implicit affiliation completed on a join, undone after a refused join; a de-affiliating '
                   'participant removed; the conference NOTIFY of a join')
def _(t):
    if not needs_ext(t):
        return
    chat, mxchat = X.G(t, 'ptt-extchat'), X.G(t, 'ptt-maxchat')
    b = t.lab.mcptt_id('probe-b')
    r = t.run(uas={'A': X.U('probe-a'), 'B': X.U('probe-b', affiliate=[mxchat, chat]),
                   'C': X.U('probe-c', affiliate=[mxchat, chat])}, steps=[
        aff_subscribe('aff'),
        S.wait(1),
        # ptt-maxchat (at most 2): B and C join, then A (not affiliated: implicit affiliation) is refused 486/122
        S.group_call('b-max', mxchat, ua='B', session_type='chat'),
        S.group_call('c-max', mxchat, ua='C', session_type='chat'),
        S.group_call('a-max', mxchat, session_type='chat'),
        S.wait(1.5),
        S.bye('b-max-bye', 'b-max', ua='B'), S.bye('c-max-bye', 'c-max', ua='C'),
        S.wait(1),
        # ptt-extchat: A (not affiliated) joins: implicit affiliation, completed
        S.group_call('a-chat', chat, session_type='chat'),
        S.wait(1.5),
        S.subscribe('a-conf', 'conference', '{{target:a-chat}}', parts=[[MCPTT_INFO, S.info(None, chat)]], **SUB),
        S.wait(0.5),
        S.group_call('b-chat', chat, ua='B', session_type='chat'),
        S.wait(1),
        X.affiliation('B', [mxchat], 'b-deaff'),
        S.wait(2),
    ])
    seen = [m for m in r.incoming(ua='A', method='NOTIFY') if m['call_id'] == r.step('aff').get('call_id')]
    after_refused = [m for m in seen if m['time'] > X.sent_time(r, 'a-max') and m['time'] < X.sent_time(r, 'a-chat')]
    last = (after_refused or seen)[-1]['body'] if seen else ''
    t.check('A (not affiliated to ptt-maxchat) joins it at its limit: refused (implicit affiliation invoked)',
            'afterwards A is not affiliated to ptt-maxchat (the implicit affiliation undone, clause 9.2.2.2.14)',
            R('10.1.2.3.1.1/p6/4)'), (r.status('a-max') or 0) >= 400 and bool(seen) and mxchat not in last,
            f'join refused; no {mxchat} in A\'s affiliation NOTIFY',
            f'{r.status("a-max")} {X.show(r.final("a-max"))}; NOTIFY {len(seen)}; last {last[-200:]}')
    after = [m for m in seen if m['time'] > X.sent_time(r, 'a-chat')]
    t.check('A (not affiliated to ptt-extchat) joins it',
            'the join is accepted and the implicit affiliation completed: '
            'A\'s affiliation NOTIFY lists ptt-extchat', R('10.1.2.3.1.1/p5/7)'),
            r.status('a-chat') == 200 and any(chat in m['body'] for m in after), f'NOTIFY listing {chat}',
            f'{r.status("a-chat")}; {len(after)} NOTIFY after the join, listing it: '
            f'{[chat in m["body"] for m in after]}')
    notes = [m for m in r.incoming(ua='A', method='NOTIFY', after=X.sent_time(r, 'b-chat'))
             if CONFERENCE in [k for k, _ in parts(m)] and b in m['body']]
    t.check('B joins the ongoing chat call; A subscribed to its conference state',
            'A gets a conference NOTIFY naming B',
            R('10.1.2.4.1.1/p2/26)'), r.status('a-conf') == 200 and r.status('b-chat') == 200 and bool(notes),
            f'NOTIFY with {b}', f'SUBSCRIBE {r.status("a-conf")}, join {r.status("b-chat")}, {len(notes)} NOTIFY')
    call_id = r.step('b-chat').get('call_id')
    byes = [m for m in r.incoming(ua='B', method='BYE') if m['call_id'] == call_id]
    t.check('B de-affiliates from ptt-extchat during its chat call', 'B is removed from the chat call with a BYE',
            R('10.1.2.4.3.3/p1'), r.status('b-chat') == 200 and bool(byes), 'BYE in the dialog of the chat call',
            (r.status('b-deaff'), len(byes)))


# ==============================================================================
# Lab "split" (lab-mcpp.sh --split): the participating functions mcptt-part-1 (probe-a, probe-n) and mcptt-part-2
# (probe-b, probe-c), the controlling function mcptt-server. Run with --case on that lab.
PART1, PART2 = 'mcptt-part-1', 'mcptt-part-2'


def top_via(m):
    return (headers(m, 'via') or [''])[0]


def upstream(cap, part_name, after, before=None, cseq='INVITE', status=None):
    """The responses of the controlling function to the requests a participating function sent (its Via on top)."""
    return [m for m in cap if not m['request'] and part_name in top_via(m) and m['time'] >= after
            and (before is None or m['time'] < before) and cseq in header(m, 'cseq')
            and (status is None or m['status'] == status)]


@case('MP.chat.101', 'Split lab: the participating functions forward the controlling function\'s responses to chat '
                     'INVITEs and re-INVITEs with their Warning header fields and mcptt-info body')
def _(t):
    services = json.loads(t.lab.compose_file.read_text()).get('services', {})
    if PART1 not in services:
        t.check('lab', 'the split lab (mcptt-part-1, mcptt-part-2)', 'TS 24.379 10.1.2.3.1.1', 'na', 'split lab',
                'not split', 'run with --case on the split lab (lab-mcpp.sh --split)')
        return
    chat = group(t, 'ptt-chat')
    tag = secrets.token_hex(4)
    r = t.run(uas={'A': 'probe-a', 'B': 'probe-b', 'C': 'probe-c', 'N': 'probe-n'}, steps=[
        S.wait(2), *[X.affiliation(ua, [chat], f'split-{ua}-{tag}') for ua in 'ABCN'], S.wait(1.5),
        X.call('n-emerg', chat, ua='N', rp=RP['emergency'], emergency=True, alert=False, session_type='chat'),
        S.wait(0.5),
        S.group_call('a-chat', chat, session_type='chat'),
        S.group_call('b-chat', chat, ua='B', session_type='chat'),
        S.group_call('n-chat', chat, ua='N', session_type='chat'),
        S.wait(0.5),
        chat_reinvite('a-emerg', 'a-chat', chat, 'A', RP['emergency'], emergency=True, alert=False),
        S.wait(1),
        chat_reinvite('b-imm', 'b-chat', chat, 'B', RP['emergency'], imminent=True),
        S.wait(1),
        chat_reinvite('n-cancel', 'n-chat', chat, 'N', None, emergency=False),
        S.wait(0.5),
        chat_reinvite('a-cancel', 'a-chat', chat, 'A', RP['normal'], emergency=False),
        S.wait(1),
    ])
    p1, p2 = t.sip_capture(PART1), t.sip_capture(PART2)
    final = r.final('n-emerg')
    ups = upstream(p1, PART1, X.sent_time(r, 'n-emerg'), X.sent_time(r, 'a-chat'))
    errs = [m for m in ups if m['status'] >= 300]
    t.check('N (no emergency right, on mcptt-part-1) joins ptt-chat with an emergency: the controlling function\'s '
            'error response', 'mcptt-part-1 generates a response with the received Warning header fields and forwards '
            'it to N', R('10.1.2.3.1.1/p6/1)', '10.1.2.3.1.1/p6/2)', '10.1.2.3.1.1/p6/3)'),
            (r.status('n-emerg') == errs[0]['status'] and X.codes(final) == X.codes(errs[0])) if errs else 'na',
            'the same status and warnings at N', f'controlling {[X.show(m) for m in ups]}; at N {X.show(final)}',
            '' if errs else 'no error response from the controlling function (part-1 refused itself)')
    t.check('A, B, N join ptt-chat', 'plumbing: 200', 'TS 24.379 10.1.2.3.1.1',
            all(r.status(s) == 200 for s in ('a-chat', 'b-chat', 'n-chat')), '200 x3',
            [r.status(s) for s in ('a-chat', 'b-chat', 'n-chat')])
    final = r.final('b-imm')
    ups = upstream(p2, PART2, X.sent_time(r, 'b-imm'), X.sent_time(r, 'n-cancel'), status=200)
    up_codes = [c for m in ups for c in X.codes(m)]
    t.check('B (on mcptt-part-2) re-INVITE with imminent peril while ptt-chat is in emergency: the controlling '
            'function\'s 200 (OK) has warning 149', 'mcptt-part-2\'s 200 (OK) to B carries the Warning header fields '
            'received', R('10.1.2.3.1.2/p3/4)'), 149 in up_codes and 149 in X.codes(final), 'warning 149 at B',
            f'controlling {up_codes}; at B {X.show(final)}')
    final = r.final('n-cancel')
    ups = upstream(p1, PART1, X.sent_time(r, 'n-cancel'), X.sent_time(r, 'a-cancel'), status=403)
    t.check('N (no emergency cancel right) cancels the chat emergency by re-INVITE: the controlling function\'s 403',
            'mcptt-part-1 generates a 403, copies the mcptt-info body and the Warning header fields, forwards it to N',
            R('10.1.2.3.1.2/p4/1)', '10.1.2.3.1.2/p4/2)', '10.1.2.3.1.2/p4/3)', '10.1.2.3.1.2/p4/4)'),
            bool(ups) and r.status('n-cancel') == 403 and X.codes(final) == X.codes(ups[0])
            and bool(X.info_of(final)) == bool(X.info_of(ups[0])), '403 with the same warnings and body',
            f'controlling {[(X.show(m), X.inds(m)) for m in ups]}; at N {X.show(final)} {X.inds(final)}')
    t.check('clean-up', 'plumbing: A cancels the emergency (200)',
            'TS 24.379 10.1.2.4.1.2', r.status('a-cancel') == 200,
            200, r.status('a-cancel'))


# ==============================================================================
# Lab "pre" (lab-mcpp.sh --pre-established, with mcv_lab.py ext-group): calls over a pre-established session (TS 24.379
# clause 8; the crafted UA as the client of clauses 8.2.1 and 10.1.1.2.1.2). Run with --case on that lab.
ACCEPTED = 0  # TS 24.380 clause 8.3.3.8: Reason Code "Accepted"


def on_pre(t):
    server = json.loads((t.lab.directory / 'generated/mcptt-server.json').read_text())
    services = json.loads(t.lab.compose_file.read_text()).get('services', {})
    if server.get('mcptt', {}).get('resource_sharing') and 'mcptt-part-1' not in services:
        return True
    t.check('lab', 'the pre-established lab (lab-mcpp.sh --pre-established)', 'TS 24.379 8.2.2', 'na', 'pre lab',
            'another lab', 'run with --case on the pre-established lab')
    return False


def pre_invite(name, t, ua='A', **kw):
    """The client's INVITE establishing a pre-established session (TS 24.379 clause 8.2.1): an SDP offer only, to
    <service_uri>;mcptt-pre-established."""
    return S.request(name, 'INVITE', ua=ua, uri=f'sip:mcptt@{t.lab.domain};mcptt-pre-established',
                     sdp=kw.pop('sdp', {}), **kw)


def esc(value):
    return urllib.parse.quote(value, safe="-_.!~*'()[]/?:+$")


def entry_uri(target, info):
    """A resource list entry URI with the call's MCPTT-Info in its headers portion (TS 24.379 clause 10.1.1.2.1.2)."""
    boundary = 'probe-entry'
    inner = f'--{boundary}\r\nContent-Type: {MCPTT_INFO}\r\n\r\n{info}\r\n--{boundary}--\r\n'
    return target + '?' + f'Content-Type={esc("multipart/mixed;boundary=" + boundary)}&body={esc(inner)}'


def pre_refer(name, session_step, entries, ua='A', extra_parts=(), headers=None, **kw):
    """A "SIP REFER request for a pre-established session" to the session's URI: Refer-To a cid URL of a resource
    list, Refer-Sub "false", Supported "norefersub"."""
    boundary = 'probe-refer'
    xml = ('<?xml version="1.0" encoding="UTF-8"?><resource-lists xmlns="urn:ietf:params:xml:ns:resource-lists"><list>'
           + ''.join('<entry uri="{}"/>'.format(u.replace('&', '&amp;').replace('"', '&quot;').replace('<', '&lt;')
                                                .replace('>', '&gt;')) for u in entries) + '</list></resource-lists>')
    text = f'--{boundary}\r\nContent-Type: {LISTS}\r\nContent-ID: <list@probe>\r\n\r\n{xml}\r\n'
    for kind, body in extra_parts:
        text += f'--{boundary}\r\nContent-Type: {kind}\r\n\r\n{body}\r\n'
    text += f'--{boundary}--\r\n'
    h = {'Refer-To': '<cid:list@probe>', 'Refer-Sub': 'false', 'Supported': 'norefersub', 'Require': 'multiple-refer'}
    h.update(headers or {})
    return S.request(name, 'REFER', ua=ua, uri='{{target:' + session_step + '}}', headers=h, body=text,
                     content_type=f'multipart/mixed; boundary={boundary}', **kw)


def refer_uri(name, session_step, uri, ua='A', headers=None, **kw):
    """A REFER to the session whose Refer-To is a URI (the REFER "BYE" with method=BYE; a rejoin with the MCPTT-Info in
    the URI's headers portion)."""
    h = {'Refer-To': f'<{uri}>', 'Refer-Sub': 'false', 'Supported': 'norefersub'}
    h.update(headers or {})
    return S.request(name, 'REFER', ua=ua, uri='{{target:' + session_step + '}}', headers=h, **kw)


def pre_info(t, user, group, session_type='prearranged', extra=''):
    return S.info(session_type, group, client_id=t.lab.users[user]['client_id'], extra=extra)


def connect_ack(name, dialog, ua='A'):
    return S.floor(name, dialog, 'Acknowledge', [('Reason Code', ACCEPTED)], ua=ua)


def server_command(t, command):
    """An operator command to the MCPTT server (openmcx-mcptt-server --command), e.g. priority-reset <group>."""
    try:
        t.lab.compose('exec', '-T', 'mcptt-server', 'openmcx-mcptt-server', '--config', '/config/mcptt-server.json',
                      '--disable-tls', '--command', command, timeout=30)
        return ''
    except Exception as error:
        print(f'  server command {command!r} failed: {error}', flush=True)
        return str(error)


def disconnects(r, ua, after=0.0):
    return [e for e in r.tc(ua=ua, msg='Disconnect') if e['t'] >= after]


@case('MP.chat.110', 'Chat group call over a pre-established session: REFER 200 with Refer-Sub "false", refusals (141, '
                     '142), implicit affiliation completed / undone, the controlling re-INVITE in the session, the '
                     'client\'s re-INVITE in the session, REFER "BYE", the controlling BYE as a Disconnect')
def _(t):
    if not on_pre(t) or not needs_ext(t):
        return
    chat, mxchat = X.G(t, 'ptt-extchat'), X.G(t, 'ptt-maxchat')
    unknown = group(t, 'no-such-chat')
    a = t.lab.mcptt_id('probe-a')
    entry = entry_uri(chat, pre_info(t, 'probe-a', chat, 'chat'))
    r = t.run(uas={'A': X.U('probe-a', affiliate=[chat]), 'B': X.U('probe-b', affiliate=[chat, mxchat]),
                   'D': X.U('probe-n'), 'L': X.U('probe-l', affiliate=[mxchat]),
                   'C': X.U('probe-c', authorize=False)}, steps=[
        aff_subscribe('d-aff', ua='D'),
        S.group_call('b-chat', chat, ua='B', session_type='chat'),
        S.group_call('b-max', mxchat, ua='B', session_type='chat'),
        S.group_call('l-max', mxchat, ua='L', session_type='chat'),
        pre_invite('a-pre', t), pre_invite('d-pre', t, ua='D'),
        S.wait(1),
        pre_refer('a-unknown', 'a-pre', [entry_uri(unknown, pre_info(t, 'probe-a', unknown, 'chat'))]),
        S.wait(0.5),
        pre_refer('refer', 'a-pre', [entry]),
        S.floor_wait('connect', 'a-pre', 'Connect', timeout=5, since='dialog'),
        connect_ack('connect-ack', 'a-pre'),
        S.wait(0.5),
        pre_refer('c-refer', 'a-pre', [entry], ua='C'),
        # D (not affiliated) joins ptt-maxchat (full): refused after the 200, implicit affiliation undone
        pre_refer('d-max', 'd-pre', [entry_uri(mxchat, pre_info(t, 'probe-n', mxchat, 'chat'))], ua='D'),
        S.floor_wait('d-max-disc', 'd-pre', 'Disconnect', ua='D', timeout=4, since='dialog'),
        S.wait(1.5),
        # D (not affiliated) joins ptt-extchat: implicit affiliation, completed on the 2xx
        pre_refer('d-chat', 'd-pre', [entry_uri(chat, pre_info(t, 'probe-n', chat, 'chat'))], ua='D'),
        S.floor_wait('d-connect', 'd-pre', 'Connect', ua='D', timeout=5),
        connect_ack('d-connect-ack', 'd-pre', ua='D'),
        S.wait(1.5),
        # B upgrades the chat call to emergency: the controlling re-INVITE reaches A in the session's dialog
        X.reinvite('b-em', 'b-chat', ua='B', session_type='chat', group=chat, rp=RP['emergency'], emergency=True),
        S.expect('a-reinv', 'INVITE', ua='A', timeout=5, match=r'(?mi)^Resource-Priority:'),
        S.wait(1),
        # A cancels it by a re-INVITE in its session's dialog
        X.reinvite('a-cancel', 'a-pre', session_type='chat', group=chat, rp=RP['normal'], emergency=False),
        S.wait(1),
        refer_uri('leave', 'a-pre', '{{tcf:connect:MCPTT Session Identity}};method=BYE'),
        S.wait(1),
        pre_refer('refer2', 'a-pre', [entry]),
        S.floor_wait('connect2', 'a-pre', 'Connect', timeout=5),
        connect_ack('connect2-ack', 'a-pre'),
        S.wait(0.5),
        X.affiliation('A', [], 'a-deaff'),
        S.floor_wait('a-disc', 'a-pre', 'Disconnect', timeout=5),
        S.wait(0.5),
    ])
    server_command(t, f'priority-reset {chat}')
    final = r.final('refer')
    pre_call = r.step('a-pre').get('call_id')
    connect = r.tc_of('connect')
    step = 'A (affiliated) joins ptt-extchat with a REFER for a pre-established session (Refer-Sub "false", ' \
           'Supported "norefersub")'
    t.check(step, 'a final 200 (OK) to the REFER sent to A', R('10.1.2.3.2.1/p2/11)', '10.1.2.3.2.1/p3/2)',
                                                              '10.1.2.3.2.1/p4/1)'),
            r.status('refer') == 200, 200, X.show(final))
    t.check(step, 'no implicit subscription: the 200 has Refer-Sub "false", no NOTIFY to A',
            R('10.1.2.3.2.1/p2/12)'), r.status('refer') == 200 and header(final, 'refer-sub').strip().lower() == 'false'
            and not [m for m in r.incoming(ua='A', method='NOTIFY') if m['call_id'] == pre_call],
            'Refer-Sub: false, no NOTIFY', header(final, 'refer-sub'))
    b_notes = [m for m in r.incoming(ua='B', method='NOTIFY') if a in m['body']]
    t.check(step, 'the call goes to the controlling function of the resource list entry\'s group with A as the calling '
            'user: A joins B\'s chat call (Connect over the session)', R('10.1.2.3.2.1/p2/2)', '10.1.2.3.2.1/p2/5)',
                                                                       '10.1.2.3.2.1/p3/1)', '10.1.2.3.2.1/p3/5)'),
            connect is not None and bool(tc_field(connect, 'MCPTT Session Identity')), 'Connect with the session',
            connect and connect.get('fields'), f'NOTIFY naming A at B: {len(b_notes)}; combined server: the INVITE to '
            'the controlling function is internal')
    refusal(t, r, 'c-refer', 'chat REFER for a pre-established session from probe-c (no binding)',
            ('10.1.2.3.2.1/p2/3)',), 404, 141)
    refusal(t, r, 'a-unknown', 'chat REFER for a group identity that does not exist (no controlling function)',
            ('10.1.2.3.2.1/p3/1)#2',), 404, 142)
    notes = [m for m in r.incoming(ua='D', method='NOTIFY') if m['call_id'] == r.step('d-aff').get('call_id')]

    def listed(grp, after, before=None):
        found = [m for m in notes if m['time'] >= after and (before is None or m['time'] < before)]
        return (grp in found[-1]['body']) if found else None
    later = [m for m in notes if m['time'] >= X.sent_time(r, 'd-max')]
    d_max_after = (not any(mxchat in m['body'] for m in later)) if later else None
    t.check('D (not affiliated) joins the full ptt-maxchat over its session (refused: Disconnect after the REFER\'s '
            '200)',
            'the implicit affiliation undone (9.2.2.2.14): no later affiliation NOTIFY of D (the one of its next '
            'implicit affiliation included) lists ptt-maxchat',
            R('10.1.2.3.2.1/p7/1)'), r.tc_of('d-max-disc') is not None and d_max_after is True,
            'Disconnect; ptt-maxchat not listed', (X.show(r.final('d-max')), r.tc_of('d-max-disc') is not None,
                                                   d_max_after, len(notes)))
    d_chat = listed(chat, X.sent_time(r, 'd-chat'), X.sent_time(r, 'b-em'))
    t.check('D (not affiliated) joins ptt-extchat over its session', 'implicit affiliation performed and completed on '
            'the 2xx: D\'s affiliation NOTIFY lists ptt-extchat', R('10.1.2.3.2.1/p2/9)', '10.1.2.3.2.1/p5/2)'),
            r.tc_of('d-connect') is not None and d_chat is True, 'Connect; ptt-extchat listed',
            (X.show(r.final('d-chat')), r.tc_of('d-connect') is not None, d_chat))
    m = r.received('a-reinv')
    step = 'B upgrades the chat call to emergency: the controlling function\'s re-INVITE for A, who is in the call ' \
           'over ' \
           'its pre-established session'
    t.check(step, 'a re-INVITE to A within the dialog of the pre-established session', R('10.1.2.3.2.2/p1/1)',
                                                                                     '10.1.2.3.2.2/p1/4)'),
            m is not None and m['call_id'] == pre_call, 're-INVITE in the session dialog', X.show(m),
            f'B\'s re-INVITE {r.status("b-em")}')
    t.check(step, 'its Resource-Priority as in the received re-INVITE (the emergency value)', R('10.1.2.3.2.2/p1/2)'),
            m is not None and header(m, 'resource-priority') == RP['emergency'], RP['emergency'],
            m and header(m, 'resource-priority'))
    t.check(step, 'its SDP offer (clause 6.3.2.1.1.2)', R('10.1.2.3.2.2/p1/3)'), bool(sdp(m)), 'SDP offer',
            sdp(m)[:120] if m else None)
    t.check(step, 'A\'s 200 (OK) answered on to the controlling function: B\'s re-INVITE completes (200)',
            R('10.1.2.3.2.2/p2/1)', '10.1.2.3.2.2/p2/2)', '10.1.2.3.2.2/p2/3)'),
            m is not None and r.status('b-em') == 200, '200 to B', r.status('b-em'),
            'combined server: the participating function\'s 200 to the controlling function is internal; its effect is '
            'seen')
    pre_sdp, ans = sdp(r.final('a-pre')), sdp(r.final('a-cancel'))

    def caddr(text):
        found = re.search(r'(?m)^c=IN IP4 (\S+)', text or '')
        return found[1] if found else None
    t.check('A cancels the emergency by a re-INVITE within its pre-established session', 'the 200 (OK) in the session '
            'has an SDP answer based on the session\'s negotiated SDP (its address)', R('10.1.2.3.1.2/p3/3)'),
            r.status('a-cancel') == 200 and bool(ans) and caddr(ans) == caddr(pre_sdp), 'the session\'s address',
            (X.show(r.final('a-cancel')), caddr(ans), caddr(pre_sdp)))
    t.check('A\'s REFER "BYE" of the chat call over the session', 'handled as clause 6.3.2.1.7: 200 (OK)',
            R('10.1.2.3.3.2/p1'), r.status('leave') == 200, 200, X.show(r.final('leave')))
    byes = [x for x in r.incoming(ua='A', method='BYE') if x['call_id'] == pre_call]
    t.check('A de-affiliates during its chat call over the session: the controlling function\'s BYE for A',
            'clause 6.3.2.2.8.2: a Disconnect over the session, the session kept (no BYE of its dialog)',
            R('10.1.2.3.4.2/p1'), r.tc_of('a-disc') is not None and not byes, 'Disconnect, no BYE',
            (r.tc_of('a-disc') is not None, len(byes), r.status('refer2')))
