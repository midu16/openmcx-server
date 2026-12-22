#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Active MCPTT server probe, family group (docs/mcptt/server-triage/group.csv of the suite): TS 24.379 clauses
10.1.1 (prearranged group calls), 10.1.3 (conference event package), 10.1.4 (remote change of the selected group),
10.1.5 (remotely initiated group calls) and 10.1.6 (in-progress imminent peril state cancel), as participating and
controlling function at once. The MCVideo cases MV.group.* (mcv_cases_group.py) ported to MCPTT; API in mcv_probe.py
and MCP_PROBE.md.

The server is the participating and the controlling function at once: a client-facing answer is credited to the
items of both functions that the stimulus reaches. TS 24.379 numbers the controlling function's INVITE steps of
clause 10.1.1.4.2 one higher than TS 24.281 clause 9.2.1.4.2: step 14) is a new call (no session), 15) a join.

Lab: the MCPTT probe lab with the extra users and groups of mcv_lab.py GRP_EXT_USERS / GRP_EXT_GROUPS (mcp_ext.py;
`mcv_lab.py ext-group <lab> --service mcptt` after the lab is prepared). The cases MP.group.101-... need the variant
labs (LABS): run them with --case on that lab; on another lab they record one `na` check.
Every case leaves the priority states of its groups as it found them (cancels what it raised).
"""

import json
import secrets
import urllib.parse

import mcp_ext as X
from mcv_probe import CONFERENCE, LISTS, MCPTT_INFO, S, case, header, headers, mc_warnings, part, parts, sdp, tc_field

R, RP = X.R, X.RP
LABS = {'split': [], 'pre': []}


def lab_case(lab, case_id, title, slow=False):
    LABS[lab].append(case_id)
    return case(case_id, title, slow)


def lab_kind(t):
    """The variant of the running lab: 'split' (mcptt-part-1), 'pre' (pre-established sessions allowed), 'nc'
    (mcptt-south) or 'base'."""
    services = json.loads(t.lab.compose_file.read_text()).get('services', {})
    if 'mcptt-part-1' in services:
        return 'split'
    if 'mcptt-south' in services:
        return 'nc'
    server = json.loads((t.lab.directory / 'generated/mcptt-server.json').read_text())
    if 'pre' in t.lab.directory.name or server.get('mcptt', {}).get('pre_established'):
        return 'pre'
    return 'base'


def needs_ext(t):
    """The extra users and groups of mcp_ext.py are on the lab; else one na check."""
    if 'probe-l' in t.lab.users and X.G(t, 'ptt-ext') in t.lab.groups:
        return True
    t.check('lab', 'the extra MCPTT probe users and groups (mcv_lab.py ext-group) are on the lab', 'TS 24.379 10.1.1',
            'na', 'ptt-ext lab', 'not prepared', 'run on a lab prepared with mcv_lab.py ext-group --service mcptt')
    return False


def group(t, name):
    return f'sip:{name}@{t.lab.domain}'


def refusal(t, r, step, title, refs, status, code=None, note=''):
    return X.refusal(t, r, step, title, R(*refs), status, code, note)


def flag(m, tag):
    return X.ind(m, tag)


SUB = dict(accept='application/conference-info+xml', headers=X.AC)


# ------------------------------------------------------------------------------
@case('MP.group.1', 'A group call INVITE for a group identity that does not exist: 404 with warning 163; an unbound '
                    'identity: 404 with warning 141')
def _(t):
    target = group(t, 'no-such-group')
    r = t.run(uas={'A': 'probe-a', 'C': dict(user='probe-c', authorize=False)}, steps=[
        S.group_call('inv', target),
        S.group_call('unbound', group(t, 'ptt-field'), ua='C'),
    ])
    status, warned = r.status('inv'), mc_warnings(r.final('inv'))
    t.check('INVITE for an unknown group', 'refused with 404 (Not Found) and warning 163',
            R('10.1.1.4.2/p2/6)b)i)'), status == 404 and any(c == 163 for c, _ in warned),
            '404, 163 the group identity indicated in the request does not exist', f'{status} {warned}')
    t.check('INVITE for an unknown group', 'the participating function, unable to identify the controlling function '
            'of the group, refuses with 404 and warning 142', R('10.1.1.3.1.1/p3/1)#2'),
            True if status == 404 and any(c == 142 for c, _ in warned) else
            ('remark' if status == 404 and any(c == 163 for c, _ in warned) else False), '404, 142',
            f'{status} {warned}', 'a combined server is the controlling function of every group it knows; for an '
            'unknown group its controlling function answers (404/163): a remark, the 142 of a participating-only '
            'server is a split-lab stimulus')
    refusal(t, r, 'unbound', 'group call INVITE of a public user identity without service authorisation (no MCPTT ID '
            'binding)', ('10.1.1.3.1.1/p2/2a)',), 404, 141)


# ------------------------------------------------------------------------------
@case('MP.group.2', 'A group call INVITE without the MCPTT feature tags in Accept-Contact is refused (403); a group '
                    'of preconfigured use only (403, 167)')
def _(t):
    target = group(t, 'ptt-field')
    preconf = group(t, 'operations-ric-preconf')
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[target, preconf])}, steps=[
        S.group_call('preconf', preconf),
        S.group_call('no-ptt-tag', target, headers={'Accept-Contact': [X.ICSI_AC]}),
        S.group_call('no-icsi', target, headers={'Accept-Contact': [X.PTT_AC]}),
    ])
    for name, item in (('no-ptt-tag', '3)a)'), ('no-icsi', '3)b)')):
        status = r.status(name)
        t.check(f'INVITE {name}', 'refused with 403 (Forbidden)', R(f'10.1.1.4.2/p2/{item}'), status == 403, 403,
                f'{status} {mc_warnings(r.final(name))}')
    refusal(t, r, 'preconf', 'prearranged call INVITE for a group of preconfigured use only (operations-ric-preconf)',
            ('10.1.1.4.2/p2/5)a1)',), 403, 167)


# ------------------------------------------------------------------------------
@case('MP.group.3', 'A re-INVITE whose offer drops the MCPTT speech codec is refused with 488')
def _(t):
    field = group(t, 'ptt-field')
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[field]), 'B': dict(user='probe-b', affiliate=[field])},
              steps=[
        S.group_call('call', field),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5),
        S.wait(0.5),
        X.reinvite('re-bad', 'call', group=field, rp=RP['emergency'], emergency=True, sdp={'omit_media': ['audio']}),
        S.wait(0.3),
    ])
    server_command(t, f'priority-reset {field}')
    t.check('prearranged call A, B', 'plumbing: the call is set up (200)', 'TS 24.379 10.1.1.4.2',
            r.status('call') == 200, 200, r.status('call'))
    refusal(t, r, 're-bad', 'emergency re-INVITE of a participant whose offer has no speech (no MCPTT speech codec)',
            ('10.1.1.3.1.3/p2/2)',), 488)


# ------------------------------------------------------------------------------
@case('MP.group.4', 'Joining and re-joining a prearranged call: 123, members invited, conference NOTIFY, refusals')
def _(t):
    field = group(t, 'ptt-field')
    bogus = f'sip:mcptt@{t.lab.domain};mcptt-session=no-such-session'
    sub_info = [[MCPTT_INFO, S.info(None, field)]]
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[field]), 'B': dict(user='probe-b', affiliate=[field]),
                   'C': dict(user='probe-c', affiliate=[field]), 'N': 'probe-n'}, steps=[
        S.group_call('n-new', field, ua='N'),
        S.group_call('call', field),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5),
        S.expect('c-inv', 'INVITE', ua='C', timeout=5),
        S.expect('n-inv', 'INVITE', ua='N', timeout=1.5, absent=True),
        S.wait(0.5),
        S.subscribe('sub-bogus', 'conference', bogus, parts=sub_info, **SUB),
        S.subscribe('sub', 'conference', '{{target:call}}', parts=sub_info, **SUB),
        S.wait(1),
        S.bye('c-leaves', 'c-inv', ua='C'),
        S.wait(1),
        S.group_call('c-join', field, ua='C'),
        S.wait(1.5),
        S.group_call('n-join', field, ua='N'),
        S.invite('n-rejoin', S.info('prearranged', field), ua='N', uri='{{target:call}}'),
        S.wait(1),
        S.bye('b-leaves', 'b-inv', ua='B'),
        S.wait(0.5),
        S.invite('rejoin-no-ptt-tag', S.info('prearranged', field), ua='B', uri='{{target:call}}',
                 headers={'Accept-Contact': [X.ICSI_AC]}),
        S.invite('rejoin-no-icsi', S.info('prearranged', field), ua='B', uri='{{target:call}}',
                 headers={'Accept-Contact': [X.PTT_AC]}),
        S.invite('rejoin-unknown', S.info('prearranged', field), ua='B', uri=bogus),
        S.invite('rejoin', S.info('prearranged', field), ua='B', uri='{{target:call}}'),
        S.wait(1),
    ])
    a, b, c, n = (t.lab.mcptt_id(x) for x in ('probe-a', 'probe-b', 'probe-c', 'probe-n'))
    refusal(t, r, 'n-new', 'new call by a user not affiliated to the group', ('10.1.1.4.2/p2/14)a)*1',), 403, 120)
    t.check('prearranged call by A', 'plumbing: the call is set up (200)', 'TS 24.379 10.1.1.4.2',
            r.status('call') == 200, 200, r.status('call'))
    invited = [x for x in ('b-inv', 'c-inv') if r.received(x)]
    stray = r.received('n-inv')
    t.check('prearranged call by A', 'the members to invite are the affiliated members (B, C), not the unaffiliated '
            'member N', R('10.1.1.4.2/p2/14)g)i)'), len(invited) == 2 and stray is None,
            'INVITE to B and C, none to N', f'invited {invited}, N {"invited" if stray else "not invited"}')
    refusal(t, r, 'sub-bogus', 'SUBSCRIBE to the conference event package of an unknown session identity',
            ('10.1.3.3/p2/2)',), 404, 137)
    t.check('SUBSCRIBE to the conference event package of the call', 'the session identity is resolved: 200 (OK)',
            R('10.1.3.3/p2/1)'), r.status('sub') == 200 and r.status('sub-bogus') == 404, '200 (and 404 for an '
            'unknown one)', (r.status('sub'), r.status('sub-bogus')))
    join = r.final('c-join')
    t.check('C joins the ongoing call (INVITE to the group)', 'a 200 (OK) response is sent to C',
            R('10.1.1.4.2/p2/15)n)'), r.status('c-join') == 200, 200, r.status('c-join'))
    answer = sdp(join)
    t.check('C joins the ongoing call (INVITE to the group)', 'the 200 (OK) carries an SDP answer (speech and the '
            'MCPTT floor control channel)', R('10.1.1.4.2/p2/15)i)'), 'm=audio' in answer and 'm=application' in answer,
            'SDP answer', answer.replace('\r\n', ' ')[:200])
    t.check('C joins the ongoing call (INVITE to the group)', 'the 200 (OK) has warning 123 MCPTT session already '
            'exists', R('10.1.1.4.2/p2/15)j)'), 123 in X.codes(join), 123, mc_warnings(join))
    after = join['time'] - 0.2 if join else 0
    notes = [m for m in r.incoming(ua='A', method='NOTIFY', after=after)
             if CONFERENCE in [k for k, _ in parts(m)] and c in m['body']]
    t.check('C joins the ongoing call (INVITE to the group)', 'the subscriber A gets a conference NOTIFY naming the '
            'joined user C (the subscription was cached)', R('10.1.1.4.2/p2/15)o)', '10.1.1.4.2/p2/15)p)',
                                                               '10.1.3.4.1/p2/3)'), bool(notes),
            f'NOTIFY with {c}', f'{len(notes)} NOTIFY naming C; all NOTIFY after the join: '
            f'{len(r.incoming(ua="A", method="NOTIFY", after=after))}')
    refusal(t, r, 'n-join', 'N (not affiliated) calls the group of the ongoing call', ('10.1.1.4.2/p2/15)a)*1',),
            403, 120)
    n_after = (r.sent('n-join') or {}).get('time', 0)
    n_notes = [m for m in r.incoming(ua='A', method='NOTIFY', after=n_after) if n in m['body']]
    n_invs = [m for ua in ('A', 'B') for m in r.incoming(ua=ua, method='INVITE', after=n_after)
              if n in (m['body'] or '')]
    t.check('N (not affiliated) calls the group of the ongoing call',
            'after the refusal nothing follows: no conference '
            'NOTIFY naming N, no (re-)INVITE about N to the participants', R('10.1.1.4.2/p2/15)r)'),
            r.status('n-join') == 403 and not n_notes and not n_invs, 'no NOTIFY / INVITE naming N',
            f'{len(n_notes)} NOTIFY, {len(n_invs)} INVITE naming N')
    refusal(t, r, 'n-rejoin', 'N (not affiliated) re-joins by the session identity', ('10.1.1.4.5.1/p1/8)',), 403, 120)
    refusal(t, r, 'rejoin-no-ptt-tag', 're-join without g.3gpp.mcptt in Accept-Contact', ('10.1.1.4.5.1/p1/4)a)',), 403)
    refusal(t, r, 'rejoin-no-icsi', 're-join without the MCPTT ICSI in Accept-Contact', ('10.1.1.4.5.1/p1/4)b)',), 403)
    refusal(t, r, 'rejoin-unknown', 're-join to a session identity that does not exist', ('10.1.1.4.5.1/p1/2)',), 404)
    rejoin = r.final('rejoin')
    t.check('B re-joins by the session identity', 'the initial INVITE is taken (6.3.3.2.2) and a 200 (OK) is sent to B',
            R('10.1.1.4.5.1/p1/7)', '10.1.1.4.5.1/p1/14)'), r.status('rejoin') == 200, 200,
            f'{r.status("rejoin")} {mc_warnings(rejoin)}')
    after = rejoin['time'] - 0.2 if rejoin else 0
    notes = [m for m in r.incoming(ua='A', method='NOTIFY', after=after)
             if CONFERENCE in [k for k, _ in parts(m)] and b in m['body']]
    t.check('B re-joins by the session identity', 'the subscriber A gets a conference NOTIFY naming B',
            R('10.1.1.4.5.1/p1/15)', '10.1.1.4.5.1/p1/16)'), r.status('rejoin') == 200 and bool(notes),
            f'NOTIFY with {b}', f'{len(notes)} NOTIFY naming B after the re-join')
    t.check('SUBSCRIBE by A', 'plumbing: A is the subscriber', 'TS 24.379 10.1.3.4.1', a is not None, a, a)


# ------------------------------------------------------------------------------
@case('MP.group.5', 'Late entry of a member who affiliates during a call; removal of one who de-affiliates')
def _(t):
    field = group(t, 'ptt-field')
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[field]), 'B': dict(user='probe-b', affiliate=[field]),
                   'C': 'probe-c'}, steps=[
        S.group_call('call', field),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5),
        S.wait(0.5),
        X.affiliation('C', [field], 'c-aff'),
        S.expect('c-late', 'INVITE', ua='C', timeout=6),
        S.wait(0.5),
        X.affiliation('B', [], 'b-deaff'),
        S.expect('b-bye', 'BYE', ua='B', timeout=6),
        S.wait(0.5),
    ])
    t.check('prearranged call A, B', 'plumbing: set up (200)', 'TS 24.379 10.1.1.4.2', r.status('call') == 200, 200,
            r.status('call'))
    t.check('C affiliates to the group during the call', 'the controlling function invites C to the ongoing call',
            R('10.1.1.4.6/p1'), r.received('c-late') is not None and r.status('c-aff') == 200,
            'PUBLISH 200, INVITE to C', (r.status('c-aff'), r.received('c-late') and r.received('c-late')['line']))
    bye = r.received('b-bye')
    t.check('B de-affiliates from the group during the call', 'B is removed from the call with a BYE',
            R('10.1.1.4.4.3/p1'), bye is not None and bye['call_id'] == (r.received('b-inv') or {}).get('call_id'),
            'BYE in the dialog of the call', bye and bye['line'])


# ------------------------------------------------------------------------------
@case('MP.group.6', 'Prearranged call in emergency: emergency join, unauthorised re-INVITEs, imminent peril while '
                    'in emergency (149, INFO), implicit affiliation')
def _(t):
    field = group(t, 'ptt-field')
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[field]), 'B': dict(user='probe-b', affiliate=[field]),
                   'N': dict(user='probe-n', affiliate=[field]), 'C': 'probe-c'}, steps=[
        S.group_call('call', field),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5),
        S.expect('n-inv', 'INVITE', ua='N', timeout=5),
        S.wait(0.5),
        X.call('c-emerg', field, ua='C', rp=RP['emergency'], emergency=True, alert=False),
        S.expect('a-reinv', 'INVITE', ua='A', timeout=4, match='emergency-ind'),
        S.expect('b-reinv', 'INVITE', ua='B', timeout=4, match='emergency-ind'),
        S.wait(0.5),
        X.reinvite('n-cancel', 'n-inv', ua='N', group=field, emergency=False),
        X.reinvite('n-cancel-alert', 'n-inv', ua='N', group=field, emergency=False, alert=False, location=False),
        X.reinvite('n-emerg', 'n-inv', ua='N', group=field, rp=RP['emergency'], emergency=True, alert=False),
        X.reinvite('a-imm', 'call', group=field, rp=RP['emergency'], imminent=True),
        S.expect('a-info', 'INFO', ua='A', timeout=4),
        S.bye('c-leaves', 'c-emerg', ua='C'),
        S.wait(0.5),
        X.call('c-rejoin', field, ua='C', rp=RP['emergency']),
        S.bye('b-leaves', 'b-inv', ua='B'),
        S.wait(0.5),
        X.call('b-imm', field, ua='B', rp=RP['emergency'], imminent=True),
        S.expect('b-info', 'INFO', ua='B', timeout=4),
        X.reinvite('a-cancel', 'call', group=field, rp=RP['normal'], emergency=False),
        S.wait(0.5),
    ])
    t.check('prearranged call A, B, N', 'plumbing: set up (200)', 'TS 24.379 10.1.1.4.2', r.status('call') == 200,
            200, r.status('call'))
    re_a, re_b = r.received('a-reinv'), r.received('b-reinv')
    t.check('C (not affiliated) joins with an emergency call request', 'the controlling function generates and sends '
            're-INVITEs with <emergency-ind> "true" to the other participants', R('10.1.1.4.2/p2/15)f)iii)C)',
                                                                                '10.1.1.4.2/p2/15)f)iii)D)'),
            all(m is not None and flag(m, 'emergency-ind') == 'true' for m in (re_a, re_b)),
            're-INVITE to A and B, emergency-ind true', [X.inds(m) for m in (re_a, re_b)],
            f'join {r.status("c-emerg")} {mc_warnings(r.final("c-emerg"))}')
    m = r.final('n-cancel')
    t.check('N cancels the group emergency (not authorised)', 'refused with 403 (Forbidden)',
            R('10.1.1.4.7/p2/7)a)', '10.1.1.4.7/p2/7)d)'), r.status('n-cancel') == 403, 403,
            f'{r.status("n-cancel")} {mc_warnings(m)}')
    t.check('N cancels the group emergency (not authorised)', 'the 403 carries mcptt-info with <emergency-ind> "true"',
            R('10.1.1.4.7/p2/7)b)'), flag(m, 'emergency-ind') == 'true', 'true', X.inds(m))
    m = r.final('n-cancel-alert')
    t.check('N cancels the group emergency and an alert (not authorised)', 'refused with 403 (Forbidden)',
            R('10.1.1.4.7/p2/7a)a)', '10.1.1.4.7/p2/7a)d)'), r.status('n-cancel-alert') == 403, 403,
            f'{r.status("n-cancel-alert")} {mc_warnings(m)}')
    t.check('N cancels the group emergency and an alert (not authorised)', 'the 403 carries mcptt-info with '
            '<emergency-ind> "true"', R('10.1.1.4.7/p2/7a)b)'), flag(m, 'emergency-ind') == 'true', 'true',
            X.inds(m))
    m = r.final('n-emerg')
    t.check('N raises an emergency (not authorised)', 'refused with 403 (Forbidden) of clause 6.3.3.1.14',
            R('10.1.1.4.7/p2/3)a)', '10.1.1.4.7/p2/3)b)'), r.status('n-emerg') == 403, 403,
            f'{r.status("n-emerg")} {mc_warnings(m)} {X.inds(m)}')
    t.check('403 to N passed on by its participating function', 'the 403 reaches the client with its Warning and its '
            'mcptt-info body', R('10.1.1.3.1.3/p4/1)', '10.1.1.3.1.3/p4/2)', '10.1.1.3.1.3/p4/3)',
                                 '10.1.1.3.1.3/p4/4)'),
            r.status('n-emerg') == 403 and bool(X.info_of(m)) and bool(mc_warnings(m)),
            '403 with Warning and mcptt-info', f'{r.status("n-emerg")} {mc_warnings(m)} {X.inds(m)}')
    m = r.final('a-imm')
    t.check('A re-INVITE with imminent peril while the group is in emergency', '200 (OK) with warning 149 SIP INFO '
            'request pending', R('10.1.1.4.7/p3/7)'), r.status('a-imm') == 200 and 149 in X.codes(m), '200, 149',
            f'{r.status("a-imm")} {mc_warnings(m)}')
    info = r.received('a-info')
    t.check('A re-INVITE with imminent peril while the group is in emergency', 'after the ACK an INFO with '
            '<imminentperil-ind> "false" and <emergency-ind> "true"', R('10.1.1.4.7/p4'),
            info is not None and flag(info, 'imminentperil-ind') == 'false' and flag(info, 'emergency-ind') == 'true',
            'INFO imminentperil false, emergency true', X.inds(info))
    m = r.final('c-rejoin')
    t.check('C, implicitly affiliated by its emergency call, calls the group again without priority', 'accepted (the '
            'implicit affiliation was completed): 200, not 403/120', R('10.1.1.3.1.1/p5/7)'),
            r.status('c-rejoin') == 200, 200, f'{r.status("c-rejoin")} {mc_warnings(m)}')
    m = r.final('b-imm')
    t.check('B joins with imminent peril while the group is in emergency', '200 (OK) with warnings 123 and 149',
            R('10.1.1.4.2/p2/15)l)'), r.status('b-imm') == 200 and 149 in X.codes(m) and 123 in X.codes(m),
            '200, 123, 149', f'{r.status("b-imm")} {mc_warnings(m)}')
    info = r.received('b-info')
    t.check('B joins with imminent peril while the group is in emergency', 'after the ACK an INFO with '
            '<imminentperil-ind> "false" and <emergency-ind> "true"', R('10.1.1.4.2/p2/15)q)'),
            info is not None and flag(info, 'imminentperil-ind') == 'false' and flag(info, 'emergency-ind') == 'true',
            'INFO', X.inds(info))
    t.check('A cancels the emergency (clean-up)', 'plumbing: 200', 'TS 24.379 10.1.1.4.7',
            r.status('a-cancel') == 200, 200, r.status('a-cancel'))


# ------------------------------------------------------------------------------
@case('MP.group.7', 'Prearranged call priority refusals: unauthorised, invalid combinations, Resource-Priority; '
                    'imminent peril re-INVITE')
def _(t):
    field = group(t, 'ptt-field')
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[field]), 'B': dict(user='probe-b', affiliate=[field]),
                   'N': dict(user='probe-n', affiliate=[field])}, steps=[
        X.call('n-emerg', field, ua='N', rp=RP['emergency'], emergency=True, alert=False),
        X.call('n-imm', field, ua='N', rp=RP['imminent'], imminent=True),
        X.call('combo', field, rp=RP['emergency'], emergency=True, alert=False, imminent=True),
        X.call('rp-imm', field, rp=RP['imminent']),
        S.group_call('call', field),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5),
        S.expect('n-inv', 'INVITE', ua='N', timeout=5),
        S.wait(0.5),
        X.reinvite('re-combo', 'call', group=field, emergency=True, alert=False, imminent=True, location=False),
        X.reinvite('re-rp-emerg', 'call', group=field, rp=RP['emergency'], emergency=False),
        X.reinvite('re-rp-imm', 'call', group=field, rp=RP['imminent'], emergency=False),
        X.reinvite('n-imm-re', 'n-inv', ua='N', group=field, rp=RP['imminent'], imminent=True),
        X.reinvite('a-imm', 'call', group=field, rp=RP['imminent'], imminent=True),
        S.expect('b-imm-reinv', 'INVITE', ua='B', timeout=4, match='imminentperil-ind'),
        S.wait(0.5),
        X.reinvite('n-imm-cancel', 'n-inv', ua='N', group=field, rp=RP['normal'], imminent=False),
        X.reinvite('a-imm-cancel', 'call', group=field, rp=RP['normal'], imminent=False),
        S.wait(1),
        S.bye('b-leaves', 'b-inv', ua='B'),
        S.wait(0.5),
        X.call('b-imm-join', field, ua='B', rp=RP['imminent'], imminent=True),
        S.expect('a-imm-reinv', 'INVITE', ua='A', timeout=4, match='imminentperil-ind'),
        S.wait(0.5),
        X.reinvite('b-imm-cancel', 'b-imm-join', ua='B', group=field, rp=RP['normal'], imminent=False),
        S.wait(0.5),
        S.bye('a-end', 'call'),
        S.bye('b-end', 'b-imm-join', ua='B'),
        S.wait(1.5),
        X.call('rp-emerg', field, rp=RP['emergency']),
        S.wait(0.5),
    ])
    m = r.final('n-emerg')
    refusal(t, r, 'n-emerg', 'N (no emergency right) initiates an emergency group call',
            ('10.1.1.4.2/p2/10)a)', '10.1.1.4.2/p2/10)b)'), 403)
    t.check('N (no emergency right) initiates an emergency group call', 'the 403 of clause 6.3.3.1.14: <emergency-ind> '
            'and <alert-ind> "false"', R('10.1.1.4.2/p2/10)a)'),
            flag(m, 'emergency-ind') == 'false' and flag(m, 'alert-ind') == 'false', 'false, false', X.inds(m))
    m = r.final('n-imm')
    refusal(t, r, 'n-imm', 'N (no imminent peril right) initiates an imminent peril group call',
            ('10.1.1.4.2/p2/11)', '10.1.1.4.2/p2/11)b)'), 403)
    t.check('N (no imminent peril right) initiates an imminent peril group call', 'the 403 carries mcptt-info with '
            '<imminentperil-ind> "false"', R('10.1.1.4.2/p2/11)a)'), flag(m, 'imminentperil-ind') == 'false', 'false',
            X.inds(m))
    refusal(t, r, 'combo', 'INVITE with <emergency-ind> and <imminentperil-ind> both "true" (invalid combination)',
            ('10.1.1.4.2/p2/4)',), 403, 150)
    refusal(t, r, 'rp-emerg', 'INVITE with the emergency Resource-Priority but no emergency indication (group not in '
            'emergency)', ('10.1.1.4.2/p2/12)a)',), 403)
    refusal(t, r, 'rp-imm', 'INVITE with the imminent peril Resource-Priority but no imminent peril indication '
            '(group not in imminent peril)', ('10.1.1.4.2/p2/12)b)',), 403)
    t.check('prearranged call A, B, N', 'plumbing: set up (200)', 'TS 24.379 10.1.1.4.2', r.status('call') == 200,
            200, r.status('call'))
    refusal(t, r, 're-combo', 're-INVITE with an invalid combination of indications', ('10.1.1.4.7/p2/2)',), 403, 150)
    refusal(t, r, 're-rp-emerg', 're-INVITE with the emergency Resource-Priority, no emergency indication, group not '
            'in emergency', ('10.1.1.4.7/p2/5)a)',), 403)
    refusal(t, r, 're-rp-imm', 're-INVITE with the imminent peril Resource-Priority, no imminent peril indication, '
            'group not in imminent peril', ('10.1.1.4.7/p2/5)b)',), 403)
    m = r.final('n-imm-re')
    refusal(t, r, 'n-imm-re', 'N (no imminent peril right) re-INVITE with imminent peril',
            ('10.1.1.4.7/p2/4)', '10.1.1.4.7/p2/4)b)'), 403)
    t.check('N (no imminent peril right) re-INVITE with imminent peril', 'the 403 carries <imminentperil-ind> "false"',
            R('10.1.1.4.7/p2/4)a)'), flag(m, 'imminentperil-ind') == 'false', 'false', X.inds(m))
    re_b = r.received('b-imm-reinv')
    t.check('A re-INVITE with imminent peril (group not in emergency)', '200, and the other participants get a '
            're-INVITE with <imminentperil-ind> "true" (clause 10.1.1.4.8)', R('10.1.1.4.7/p2/9)'),
            r.status('a-imm') == 200 and re_b is not None and flag(re_b, 'imminentperil-ind') == 'true',
            '200, re-INVITE to B imminentperil true', (r.status('a-imm'), X.inds(re_b)))
    refusal(t, r, 'n-imm-cancel', 'N (no right) cancels the imminent peril state',
            ('10.1.1.4.8/p3/2)a)', '10.1.1.4.8/p3/2)c)'), 403)
    after = (r.sent('n-imm-cancel') or {}).get('time', 0)
    until = (r.sent('a-imm-cancel') or {}).get('time')
    changed = [m for ua in ('A', 'B') for m in r.incoming(ua=ua, after=after)
               if m['method'] in ('INVITE', 'MESSAGE') and (until is None or m['time'] < until)]
    t.check('N (no right) cancels the imminent peril state', 'the refusal changes nothing else: no re-INVITE or '
            'notification to the participants', R('10.1.1.4.8/p3/2)d)'),
            r.status('n-imm-cancel') == 403 and not changed, 'nothing to A, B', [m['line'][:60] for m in changed])
    t.check('A cancels imminent peril (clean-up)', 'plumbing: 200', 'TS 24.379 10.1.1.4.8',
            r.status('a-imm-cancel') == 200, 200, r.status('a-imm-cancel'))
    re_a = r.received('a-imm-reinv')
    t.check('B joins the ongoing call with imminent peril (group not in imminent peril)', 'the controlling function '
            'generates and sends re-INVITEs with <imminentperil-ind> "true" to the other participants',
            R('10.1.1.4.2/p2/15)g)ii)B)', '10.1.1.4.2/p2/15)g)ii)C)'),
            r.status('b-imm-join') == 200 and re_a is not None and flag(re_a, 'imminentperil-ind') == 'true',
            '200, re-INVITE to A', (r.status('b-imm-join'), mc_warnings(r.final('b-imm-join')), X.inds(re_a)))


# ------------------------------------------------------------------------------
@case('MP.group.8', 'Emergency call with an emergency alert while the group is in imminent peril: the members\' '
                    'INVITE carries the alert, the location and <imminentperil-ind> "false"; Resource-Priority '
                    'correction of an emergency call')
def _(t):
    field = group(t, 'ptt-field')
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[field]), 'B': dict(user='probe-b', affiliate=[field])}, steps=[
        X.call('imm-call', field, rp=RP['imminent'], imminent=True),
        S.expect('b-imm', 'INVITE', ua='B', timeout=5),
        S.wait(0.5),
        S.bye('a-leaves', 'imm-call'),
        S.wait(1.5),
        X.call('em-call', field, rp=RP['emergency'], location=True, emergency=True, alert=True),
        S.expect('b-em', 'INVITE', ua='B', timeout=5, match='emergency-ind'),
        S.wait(0.5),
        S.bye('a-leaves-2', 'em-call'),
        S.wait(1.5),
        X.call('imm-new', field, rp=RP['emergency'], imminent=True),
        S.expect('a-info', 'INFO', ua='A', timeout=4),
        S.wait(0.5),
        X.reinvite('cancel', 'imm-new', group=field, rp=RP['normal'], emergency=False, alert=False, location=False),
        X.reinvite('imm-cancel', 'imm-new', group=field, rp=RP['normal'], imminent=False),
        S.wait(0.5),
        S.bye('a-leaves-3', 'imm-new'),
        S.wait(1),
    ])
    server_command(t, f'priority-reset {field}')
    t.check('imminent peril call A, B (puts the group in imminent peril)', 'plumbing: set up (200)',
            'TS 24.379 10.1.1.4.2', r.status('imm-call') == 200, 200, r.status('imm-call'))
    m = r.received('b-em')
    t.check('A emergency call with an authorised alert', 'plumbing: the call is set up (200)', 'TS 24.379 10.1.1.4.2',
            r.status('em-call') == 200, 200, f'{r.status("em-call")} {mc_warnings(r.final("em-call"))}')
    t.check('INVITE to member B', '<emergency-ind> "true", <alert-ind> "true" and the originator\'s location-info',
            R('10.1.1.4.1.1/p2/6)b)ii)'), m is not None and flag(m, 'emergency-ind') == 'true' and
            flag(m, 'alert-ind') == 'true' and bool(part(m, X.MCPTT_LOCATION_INFO)),
            'emergency true, alert true, location-info part', (X.inds(m), [k for k, _ in parts(m)]) if m else None)
    t.check('INVITE to member B', 'the group is still in imminent peril: <imminentperil-ind> "false"',
            R('10.1.1.4.1.1/p2/6)c)'), m is not None and flag(m, 'imminentperil-ind') == 'false', 'false', X.inds(m))
    m = r.final('imm-new')
    t.check('A starts a new call with imminent peril while the group is in emergency (no call)', '200 (OK) with '
            'warning 149', R('10.1.1.4.2/p8/5)'), r.status('imm-new') == 200 and 149 in X.codes(m), '200, 149',
            f'{r.status("imm-new")} {mc_warnings(m)}')
    info = r.received('a-info')
    t.check('A starts a new call with imminent peril while the group is in emergency (no call)', 'after the ACK an '
            'INFO with <imminentperil-ind> "false" and <emergency-ind> "true"', R('10.1.1.4.2/p15'),
            info is not None and flag(info, 'imminentperil-ind') == 'false' and flag(info, 'emergency-ind') == 'true',
            'INFO', X.inds(info))
    t.check('clean-up', 'plumbing: emergency and imminent peril cancelled', 'TS 24.379 10.1.1.4.7',
            r.status('cancel') == 200, 200, (r.status('cancel'), r.status('imm-cancel')))


# ------------------------------------------------------------------------------
@case('MP.group.9', 'Member answers: reliable 183 Unconfirmed (PRACK), refusal relayed, manual commencement')
def _(t):
    field = group(t, 'ptt-field')
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[field]), 'B': dict(user='probe-b', affiliate=[field])}, steps=[
        S.rules('B', dict(method='INVITE', provisional=[X.UNCONFIRMED], delay=4, status=200)),
        S.group_call('call', field, timeout=12),
        S.expect('b-inv', 'INVITE', ua='B', timeout=2),
        S.expect('b-prack', 'PRACK', ua='B', timeout=4),
        S.wait(1),
    ])
    prack = r.received('b-prack')
    t.check('B answers the invitation with a reliable 183 P-Answer-State Unconfirmed', 'the controlling function sends '
            'a PRACK', R('10.1.1.4.1.1/p3/1)'), prack is not None, 'PRACK to B', prack and prack['line'])

    r2 = t.run(uas={'A': dict(user='probe-a', affiliate=[field]), 'B': dict(user='probe-b', affiliate=[field])},
               steps=[
        S.rules('B', dict(method='INVITE', status=486, warning='399 probe-b "busy for the probe"')),
        S.group_call('call', field),
        S.expect('b-inv', 'INVITE', ua='B', timeout=2),
    ])
    t.check('the only invited member refuses with 486 (no TNG1)', 'A gets a final error response (no 200)',
            R('10.1.1.4.2/p12/1)'), r2.received('b-inv') is not None and (r2.status('call') or 0) >= 300,
            '4xx-6xx', f'{r2.status("call")} {mc_warnings(r2.final("call"))}')

    r3 = t.run(uas={'A': dict(user='probe-a', affiliate=[field]),
                    'B': dict(user='probe-b', affiliate=[field], answer_mode='manual')}, steps=[
        S.rules('B', dict(method='INVITE', provisional=[180], delay=1, status=200)),
        S.group_call('call', field),
        S.expect('b-inv', 'INVITE', ua='B', timeout=3),
        S.wait(0.5),
    ])
    m = r3.received('b-inv')
    t.check('B published Answer-Mode Indication manual-answer', 'its INVITE has Answer-Mode "Manual" (manual '
            'commencement, clause 6.3.2.2.6.1)', R('10.1.1.3.2/p3/8)'), m is not None and
            header(m, 'Answer-Mode').strip().lower().startswith('manual'), 'Answer-Mode: Manual',
            m and header(m, 'Answer-Mode'))


# ------------------------------------------------------------------------------
def selection(name, ua, target_group, to, kind='request', headers=None, outcome=True):
    ext = (f'<anyExt><{kind}-type>group-selection-change-{kind}</{kind}-type>'
           + ('<selected-group-change-outcome>success</selected-group-change-outcome>'
              if kind == 'response' and outcome else '') + '</anyExt>')
    return S.message(name, [[MCPTT_INFO, S.info(None, target_group, extra=ext)],
                            ['application/resource-lists+xml', S.lists([to])]], ua=ua, headers=headers or X.AC)


@case('MP.group.10', 'Remote change of the selected group: 155, 167, 141, ICSI, eligibility, <affiliation-required>, '
                     'error forwarded')
def _(t):
    field, preconf, closed = group(t, 'ptt-field'), group(t, 'operations-ric-preconf'), group(t, 'ptt-closed')
    a, b, c = (t.lab.mcptt_id(x) for x in ('probe-a', 'probe-b', 'probe-c'))
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[field]), 'B': dict(user='probe-b'),
                   'N': 'probe-n', 'U': dict(user='probe-c', authorize=False)}, steps=[
        selection('n-req', 'N', field, b),
        selection('unbound', 'U', field, b),
        selection('closed', 'A', closed, b),
        selection('field', 'A', field, b),
        S.expect('b-msg', 'MESSAGE', ua='B', timeout=4, match='group-selection-change-request'),
        S.wait(0.3),
        selection('resp-preconf', 'B', preconf, a, kind='response'),
        selection('resp-no-icsi', 'B', field, a, kind='response', headers={'Accept-Contact': [X.PTT_AC]}),
        S.rules('A', dict(method='MESSAGE', status=486, match='group-selection-change-response')),
        selection('resp-refused', 'B', field, a, kind='response'),
        S.wait(0.5),
    ])
    refusal(t, r, 'n-req', 'N (no <RemoteGroupSelectionURIList>) asks to change B\'s selected group',
            ('10.1.4.3.1/p1/3)a)+2i)',), 403, 155)
    refusal(t, r, 'unbound', 'a group selection change request from a public user identity without service '
            'authorisation (no MCPTT ID binding)', ('10.1.4.3.1/p1/2a)',), 404, 141)
    refusal(t, r, 'closed', 'A asks to change B\'s selected group to ptt-closed (B no member: not eligible)',
            ('10.1.4.4/p2/3)a)i)', '10.1.4.4/p2/3)a)ii)'), 403, 120)
    m = r.received('b-msg')
    t.check('A (B in its <RemoteGroupSelectionURIList>) asks to change B\'s selected group to ptt-field', 'the request '
            'reaches B with <mcptt-calling-user-id> A (the MCPTT ID from the P-Asserted-Identity)',
            R('10.1.4.3.1/p1/2)'), m is not None and X.ind(m, 'mcptt-calling-user-id') == a, a,
            m and X.ind(m, 'mcptt-calling-user-id'))
    t.check('A asks to change B\'s selected group to ptt-field (a member, not affiliated)', 'the request reaches B '
            'with <affiliation-required> true', R('10.1.4.4/p2/8)a)'),
            m is not None and X.ind(m, 'affiliation-required') == 'true', '<affiliation-required> true',
            f'{r.status("field")}; {X.show(m)}; affiliation-required {m and X.ind(m, "affiliation-required")}')
    refusal(t, r, 'resp-preconf', 'group selection change response naming a group of preconfigured use only',
            ('10.1.4.4/p2/2A)',), 403, 167)
    refusal(t, r, 'resp-no-icsi', 'group selection change MESSAGE without the MCPTT ICSI in Accept-Contact',
            ('10.1.4.4/p2/2)',), 403)
    relayed = [m for m in r.incoming(ua='A', method='MESSAGE') if 'group-selection-change-response' in m['body']]
    t.check('A refuses the relayed group selection change response with 486', 'the error response is forwarded to the '
            'sender B (terminating participating function to the controlling function, which forwards it)',
            R('10.1.4.4/p4', '10.1.4.3.2/p3'), bool(relayed) and r.status('resp-refused') == 486, '486 to B',
            f'relayed {len(relayed)}, B got {r.status("resp-refused")}')

    r2 = t.run(uas={'A': dict(user='probe-a')}, steps=[selection('unbound-target', 'A', field, c)])
    refusal(t, r2, 'unbound-target', 'A asks to change the selected group of probe-c (in its list, not logged on: no '
            'binding of its MCPTT ID)', ('10.1.4.3.2/p1/3)',), 404, None,
            'combined participating functions: the terminating participating function finds no binding')


# ------------------------------------------------------------------------------
def remote_init(name, ua, target_group, to, kind='request', headers=None):
    ext = f'<anyExt><{kind}-type>remotely-initiated-group-call-{kind}</{kind}-type></anyExt>'
    return S.message(name, [[MCPTT_INFO, S.info(None, target_group, extra=ext)],
                            ['application/resource-lists+xml', S.lists([to])]], ua=ua, headers=headers or X.AC)


@case('MP.group.11', 'Remotely initiated group call request: authorisation, binding, ICSI, preconfigured group, '
                     'affiliation of the remote user, relayed request and error')
def _(t):
    field, preconf = group(t, 'ptt-field'), group(t, 'operations-ric-preconf')
    a, b, c = (t.lab.mcptt_id(x) for x in ('probe-a', 'probe-b', 'probe-c'))
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[field]), 'B': dict(user='probe-b', affiliate=[field, preconf]),
                   'N': dict(user='probe-n', affiliate=[field]), 'U': dict(user='probe-c', authorize=False)}, steps=[
        remote_init('n-req', 'N', field, b),
        remote_init('unbound', 'U', field, b),
        remote_init('no-icsi', 'A', field, b, headers={'Accept-Contact': [X.PTT_AC]}),
        remote_init('preconf', 'A', preconf, b),
        S.rules('B', dict(method='MESSAGE', status=486, match='remotely-initiated-group-call-request')),
        remote_init('refused', 'A', field, b),
        S.expect('b-msg', 'MESSAGE', ua='B', timeout=4, match='remotely-initiated-group-call-request'),
        S.wait(0.5),
    ])
    refusal(t, r, 'n-req', 'N (no <allow-request-remote-init-group-call>) asks B to start a group call',
            ('10.1.5.3.1/p2/3)a)',), 403)
    refusal(t, r, 'unbound', 'a remotely initiated group call request from a public user identity without service '
            'authorisation (no MCPTT ID binding)', ('10.1.5.3.1/p2/2a)',), 404, 141)
    refusal(t, r, 'no-icsi', 'remotely initiated group call request without the MCPTT ICSI in Accept-Contact',
            ('10.1.5.4/p2/2)',), 403)
    refusal(t, r, 'preconf', 'remotely initiated group call request for a group of preconfigured use only',
            ('10.1.5.4/p2/2A)',), 403, 167)
    m = r.received('b-msg')
    t.check('A asks B (affiliated) to start a group call on ptt-field', 'the request reaches B with '
            '<mcptt-calling-user-id> A (the MCPTT ID from the P-Asserted-Identity)', R('10.1.5.3.1/p2/2)'),
            m is not None and X.ind(m, 'mcptt-calling-user-id') == a, a, m and X.ind(m, 'mcptt-calling-user-id'))
    t.check('B refuses the relayed remotely initiated group call request with 486', 'the error response is forwarded '
            'to the requester A', R('10.1.5.4/p4', '10.1.5.3.2/p3'), m is not None and r.status('refused') == 486,
            '486 to A', f'relayed {m is not None}, A got {r.status("refused")} {mc_warnings(r.final("refused"))}')

    r2 = t.run(uas={'A': dict(user='probe-a', affiliate=[field]), 'B': dict(user='probe-b')}, steps=[
        remote_init('not-affiliated', 'A', field, b),
        remote_init('unbound-target', 'A', field, c),
    ])
    refusal(t, r2, 'not-affiliated', 'A asks B (logged on, not affiliated to ptt-field) to start a group call',
            ('10.1.5.4/p2/3)+2a)',), 403, 120)
    refusal(t, r2, 'unbound-target', 'A asks probe-c (not logged on: no binding of its MCPTT ID) to start a group call',
            ('10.1.5.3.2/p1/3)',), 404, None, 'combined participating functions: the terminating participating '
            'function finds no binding')


# ------------------------------------------------------------------------------
@case('MP.group.12', 'In-progress imminent peril state cancel MESSAGE: 141, not affiliated, ICSI, not authorised')
def _(t):
    field = group(t, 'ptt-field')

    def cancel(name, ua, headers=None):
        return S.message(name, [[MCPTT_INFO, S.info(None, field, extra=X.flag('imminentperil-ind', False))]], ua=ua,
                         headers=headers or X.AC)
    r = t.run(uas={'A': 'probe-a', 'N': dict(user='probe-n', affiliate=[field]),
                   'C': dict(user='probe-c', authorize=False)}, steps=[
        cancel('unbound', 'C'),
        cancel('not-affiliated', 'A'),
        cancel('no-icsi', 'N', headers={'Accept-Contact': [X.PTT_AC]}),
        cancel('unauthorised', 'N'),
    ])
    refusal(t, r, 'unbound', 'cancel from a user without service authorisation (no binding)',
            ('10.1.6.3.1.1/p1/3)',), 404, 141)
    refusal(t, r, 'not-affiliated', 'cancel from a user not affiliated to the group', ('10.1.6.3.1.1/p1/4)',), 403)
    refusal(t, r, 'no-icsi', 'cancel without the MCPTT ICSI in Accept-Contact', ('10.1.6.4.1.1/p1/2)',), 403)
    refusal(t, r, 'unauthorised', 'cancel from a user without <allow-cancel-imminent-peril> (N)',
            ('10.1.6.4.1.1/p1/3)',), 403)


# ==============================================================================
# The ext cases: the extra users and groups of mcv_lab.py GRP_EXT_USERS / GRP_EXT_GROUPS (mcp_ext.py).

# ------------------------------------------------------------------------------
@case('MP.group.13', 'N6: a user at <MaxSimultaneousCallsN6> 1 is refused another group call with 486 and warning 103')
def _(t):
    if not needs_ext(t):
        return
    ext, ext2 = X.G(t, 'ptt-ext'), X.G(t, 'ptt-ext2')
    r = t.run(uas={'L': X.U('probe-l', affiliate=[ext, ext2]), 'B': X.U('probe-b', affiliate=[ext, ext2])}, steps=[
        S.group_call('first', ext, ua='L'),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5),
        S.wait(0.5),
        S.group_call('second', ext2, ua='L'),
        S.wait(0.5),
        S.bye('end', 'first', ua='L'),
        S.wait(1),
        S.group_call('after', ext2, ua='L'),
        S.expect('b-inv2', 'INVITE', ua='B', timeout=5),
        S.wait(0.5),
    ])
    t.check('probe-l (N6 1) in a group call on ptt-ext', 'plumbing: the first call is set up (200)',
            'TS 24.379 10.1.1.3.1.1', r.status('first') == 200, 200, X.show(r.final('first')))
    refusal(t, r, 'second', 'probe-l (N6 1, in a call) calls ptt-ext2', ('10.1.1.3.1.1/p2/5)', '10.1.1.3.1.1/p2/5)#2'),
            486, 103)
    t.check('probe-l left its call', 'a new group call is accepted again (the limit counts the calls in progress)',
            R('10.1.1.3.1.1/p2/5)'), r.status('after') == 200, 200, X.show(r.final('after')))


# ------------------------------------------------------------------------------
@case('MP.group.14', 'N2: an implicit affiliation beyond <MaxAffiliationsN2> 3 by an imminent peril group call is '
                     'refused with 486 and warning 102')
def _(t):
    if not needs_ext(t):
        return
    ext, ext2, ext3, mx = (X.G(t, g) for g in ('ptt-ext', 'ptt-ext2', 'ptt-ext3', 'ptt-max'))
    r = t.run(uas={'L': X.U('probe-l', affiliate=[ext, ext2, ext3]), 'B': X.U('probe-b', affiliate=[mx])}, steps=[
        X.call('imm', mx, ua='L', imminent=True, rp=RP['imminent']),
        S.wait(1),
        X.reinvite('imm-cancel', 'imm', ua='L', group=mx, rp=RP['normal'], imminent=False),
        S.bye('imm-end', 'imm', ua='L'),
        S.wait(1),
        X.call('em', mx, ua='L', emergency=True, rp=RP['emergency']),
        S.wait(1),
        X.reinvite('em-cancel', 'em', ua='L', group=mx, rp=RP['normal'], emergency=False),
        S.bye('em-end', 'em', ua='L'),
        S.wait(0.5),
    ])
    server_command(t, f'priority-reset {mx}')
    status = r.status('imm')
    for step, what in (('imm', 'an imminent peril'), ('em', 'an emergency')):
        status = r.status(step)
        t.check(f'probe-l (3 affiliations, N2 3) makes {what} group call on ptt-max (implicit affiliation)',
                'refused with 486 and warning 102, or (NOTE, local policy) accepted beyond N2',
                R('10.1.1.3.1.1/p2/7)'),
                True if status == 486 and 102 in X.codes(r.final(step)) else ('remark' if status == 200 else False),
                '486 with warning 102 (or 200: the local policy exception)', X.show(r.final(step)),
                'the participating function may allow an authorised emergency or imminent peril call beyond N2 by '
                'local policy (src/server/affiliation.cpp); a 200 is a remark')


# ------------------------------------------------------------------------------
@case('MP.group.15', 'Acknowledged group call (TNG1, required member probe-b): 200 after the required member, abandon '
                     'on its refusal or on TNG1 expiry (480, 112); 122 with too many participants')
def _(t):
    if not needs_ext(t):
        return
    ack = X.G(t, 'ptt-ack')
    a = t.lab.mcptt_id('probe-a')
    uas = {'A': X.U('probe-a', affiliate=[ack]), 'B': X.U('probe-b', affiliate=[ack]),
           'C': X.U('probe-c', affiliate=[ack])}
    r = t.run(uas=uas, steps=[
        S.rules('B', dict(method='INVITE', match=X.INITIAL, provisional=[180], delay=2.0, status=200)),
        S.group_call('call', ack, wait='none'),
        S.expect('c-inv', 'INVITE', ua='C', timeout=4),
        S.wait(0.3),
        S.subscribe('c-sub', 'conference', '{{target:c-inv}}', ua='C', parts=[[MCPTT_INFO, S.info(None, ack)]], **SUB),
        S.expect('b-inv', 'INVITE', ua='B', timeout=4),
        dict(do='await', ua='A', of='call', timeout=8),
        S.wait(1.5),
    ])
    final = r.final('call')
    b_ok, c_ok = X.oks(r, 'B'), X.oks(r, 'C')
    step = 'the required member B answers 2 s after C (TNG1 3 s running)'
    after_b = bool(final and b_ok and final['status'] == 200 and final['time'] >= b_ok[0])
    t.check(step, 'A\'s 200 (OK) is generated and sent only after the required member\'s 200 (OK), not on C\'s',
            R('10.1.1.4.2/p6/2)', '10.1.1.4.2/p6/6)'), after_b, '200 after B\'s 200',
            f'A {r.status("call")} at {final and final["time"]}; B 200 at {b_ok}; C 200 at {c_ok}')
    t.check(step, 'the 200 (OK) carries an SDP answer to A\'s offer', R('10.1.1.4.2/p6/4)'),
            after_b and 'm=audio' in sdp(final) and 'm=application' in sdp(final), 'SDP answer',
            sdp(final).replace('\r\n', ' ')[:160] if final else None)
    notes = [m for m in r.incoming(ua='C', method='NOTIFY', after=final['time'] - 0.2 if final else 0)
             if CONFERENCE in [k for k, _ in parts(m)] and a in m['body']]
    t.check(step, 'C (joined, subscribed to the conference state before A was answered) gets a NOTIFY naming A',
            R('10.1.1.4.2/p6/7)', '10.1.1.4.2/p6/8)'), r.status('c-sub') == 200 and bool(notes),
            'SUBSCRIBE 200, then a NOTIFY with A', f'SUBSCRIBE {r.status("c-sub")}, {len(notes)} NOTIFY naming A')

    r2 = t.run(uas=uas, steps=[
        S.rules('B', dict(method='INVITE', match=X.INITIAL, delay=0.5, status=486,
                          warning='399 probe-b "busy for the probe"')),
        S.group_call('call', ack, timeout=8),
        S.expect('c-inv', 'INVITE', ua='C', timeout=4),
        S.expect('c-bye', 'BYE', ua='C', timeout=4),
        S.wait(0.5),
    ])
    refusal(t, r2, 'call', 'the required member B refuses with 486 while TNG1 runs (action: abandon)',
            ('10.1.1.4.2/p10',), 486, 112,
            'TS 24.379 clause 6.3.3.3: the required member\'s final response (486) is forwarded with warning 112')

    r3 = t.run(uas=uas, steps=[
        S.rules('B', dict(method='INVITE', match=X.INITIAL, provisional=[180], status=None)),
        S.group_call('call', ack, timeout=10),
        S.expect('b-inv', 'INVITE', ua='B', timeout=4),
        S.expect('b-cancel', 'CANCEL', ua='B', timeout=4),
        S.wait(0.5),
    ])
    sent, final = r3.sent('call'), r3.final('call')
    elapsed = final['time'] - sent['time'] if final and sent else None
    refusal(t, r3, 'call', 'the required member B never answers: TNG1 (3 s) expires (action: abandon)',
            ('10.1.1.4.2/p9',), 480, 112, f'answered {elapsed:.1f} s after the INVITE (TNG1 3 s)' if elapsed else '')

    ackmax = X.G(t, 'ptt-ackmax')
    r4 = t.run(uas={'A': X.U('probe-a', affiliate=[ackmax]), 'B': X.U('probe-b', affiliate=[ackmax]),
                    'C': X.U('probe-c', affiliate=[ackmax])}, steps=[
        S.rules('B', dict(method='INVITE', match=X.INITIAL, provisional=[180], delay=1.0, status=200)),
        S.group_call('call', ackmax, timeout=8),
        S.expect('c-inv', 'INVITE', ua='C', timeout=1.5, match=X.INITIAL),
        S.wait(0.5),
    ])
    final = r4.final('call')
    t.check('ptt-ackmax (required member probe-b, at most 2 participants; A, B, C affiliated): B acknowledges',
            'A\'s 200 (OK) after B\'s has warning 122 (C not invited)', R('10.1.1.4.2/p6/3)'),
            r4.status('call') == 200 and r4.received('c-inv') is None and 122 in X.codes(final), '200 with 122',
            f'{X.show(final)}; C invited {r4.received("c-inv") is not None}')


# ------------------------------------------------------------------------------
@case('MP.group.16', 'Group with <on-network-max-participant-count> 2: only 2 participants, 122 in the 200 (OK), joins '
                     'and re-joins beyond it refused (486, 122)')
def _(t):
    if not needs_ext(t):
        return
    mx = X.G(t, 'ptt-max')
    uas = {'A': X.U('probe-a', affiliate=[mx]), 'B': X.U('probe-b', affiliate=[mx]),
           'C': X.U('probe-c', affiliate=[mx])}
    r = t.run(uas=uas, steps=[
        S.group_call('call', mx),
        S.expect('b-inv', 'INVITE', ua='B', timeout=3, match=X.INITIAL),
        S.expect('c-inv', 'INVITE', ua='C', timeout=1.5, match=X.INITIAL),
        S.wait(0.5),
        S.group_call('c-join', mx, ua='C'),
        S.group_call('b-join', mx, ua='B'),
        S.invite('c-rejoin', S.info('prearranged', mx), ua='C', uri='{{target:call}}'),
        S.invite('b-rejoin', S.info('prearranged', mx), ua='B', uri='{{target:call}}'),
        S.wait(0.5),
    ])
    invited = [n for n in ('b-inv', 'c-inv') if r.received(n)]
    final = r.final('call')
    t.check('A calls ptt-max (3 affiliated members, at most 2 participants)', 'plumbing: one of B and C is invited',
            'TS 24.379 6.3.5.5', r.status('call') == 200 and len(invited) == 1, 'one invitation', invited)
    t.check('A calls ptt-max (3 affiliated members, at most 2 participants)', 'A\'s 200 (OK) has warning 122 (not all '
            'members invited)', R('10.1.1.4.2/p8/2)'), 122 in X.codes(final), '122', X.show(final))
    other = 'c' if invited == ['b-inv'] else 'b'
    refusal(t, r, f'{other}-join', f'{other.upper()} (not invited) joins the call at its limit',
            ('10.1.1.4.2/p2/15)d)ii)',), 486, 122)
    refusal(t, r, f'{other}-rejoin', f'{other.upper()} re-joins by the session identity at the limit',
            ('10.1.1.4.5.1/p1/10)b)',), 486, 122)


# ------------------------------------------------------------------------------
@case('MP.group.17',
      'Group call policy (6.3.5.3, 6.3.5.4): initiation by probe-a only, joining by probe-a and probe-c, '
                     'conference state for probe-a only')
def _(t):
    if not needs_ext(t):
        return
    pol = X.G(t, 'ptt-policy')
    uas = {'A': X.U('probe-a', affiliate=[pol]), 'B': X.U('probe-b', affiliate=[pol]),
           'C': X.U('probe-c', affiliate=[pol])}
    sub_info = [[MCPTT_INFO, S.info(None, pol)]]
    r = t.run(uas=uas, steps=[
        S.group_call('b-new', pol, ua='B'),
        S.group_call('call', pol),
        S.expect('c-inv', 'INVITE', ua='C', timeout=4, match=X.INITIAL),
        S.expect('b-inv', 'INVITE', ua='B', timeout=1.5, match=X.INITIAL),
        S.wait(0.5),
        S.group_call('b-join', pol, ua='B'),
        S.invite('b-rejoin', S.info('prearranged', pol), ua='B', uri='{{target:call}}'),
        S.subscribe('c-sub', 'conference', '{{target:call}}', ua='C', parts=sub_info, **SUB),
        S.subscribe('a-sub', 'conference', '{{target:call}}', parts=sub_info, **SUB),
        S.wait(0.5),
    ])
    refusal(t, r, 'b-new', 'B (a member, not allowed to initiate) calls ptt-policy', ('10.1.1.4.2/p2/14)b)',), 403, 119)
    t.check('A (allowed to initiate) calls ptt-policy', 'plumbing: the call is set up; C is invited, B is not',
            'TS 24.379 6.3.5.3', r.status('call') == 200 and r.received('c-inv') is not None,
            '200; C invited', [r.status('call'), r.received('c-inv') is not None, r.received('b-inv') is not None])
    refusal(t, r, 'b-join', 'B (a member, not allowed to join) joins the ongoing call', ('10.1.1.4.2/p2/15)b)',), 403,
            121)
    refusal(t, r, 'b-rejoin', 'B re-joins by the session identity', ('10.1.1.4.5.1/p1/6)',), 403, 121)
    refusal(t, r, 'c-sub', 'C (participant, not allowed the conference state) subscribes to the conference events',
            ('10.1.3.4.1/p2/1)', '10.1.3.4.1/p2/1)a)'), 403, 138)
    sub_call = (r.step('c-sub') or {}).get('call_id')
    c_notes = [m for m in r.incoming(ua='C', method='NOTIFY') if sub_call and m.get('call_id') == sub_call]
    t.check('after the refusal of C\'s subscription', 'nothing more: no NOTIFY in that dialog', R('10.1.3.4.1/p2/1)b)'),
            r.status('c-sub') == 403 and not c_notes, 'no NOTIFY', f'{r.status("c-sub")}; {len(c_notes)} NOTIFY')
    t.check('A (allowed the conference state) subscribes', 'accepted (200)', R('10.1.3.4.1/p2/1)'),
            r.status('a-sub') == 200, 200, X.show(r.final('a-sub')))


# ------------------------------------------------------------------------------
@case('MP.group.18', 'Disabled group (115) and regrouped group (148): group calls refused, nothing further')
def _(t):
    if not needs_ext(t):
        return
    dis, reg = X.G(t, 'ptt-disabled'), X.G(t, 'ptt-regrouped')
    r = t.run(uas={'A': X.U('probe-a'), 'B': X.U('probe-b')}, steps=[
        X.affiliation('A', [dis, reg], 'a-aff'), X.affiliation('B', [dis, reg], 'b-aff'), S.wait(1),
        S.group_call('dis', dis),
        S.group_call('reg', reg),
        S.wait(1),
        X.affiliation('A', [], 'a-deaff'), X.affiliation('B', [], 'b-deaff'),
    ])
    note = f'affiliation PUBLISH answered {r.status("a-aff")}'
    t.check('A calls ptt-disabled (<on-network-disabled>)', 'refused with 403 and warning 115', 'TS 24.379 6.3.5.2',
            r.status('dis') == 403 and 115 in X.codes(r.final('dis')), '403 115', X.show(r.final('dis')), note)
    refusal(t, r, 'reg', 'A calls ptt-regrouped (regrouped)', ('10.1.1.4.2/p2/5)b)ii)',), 403, 148, note)
    after = (r.sent('reg') or {}).get('time', 0)
    b_inv = [m for m in r.incoming(ua='B', method='INVITE', after=after)]
    t.check('A calls ptt-regrouped (regrouped)', 'processing stops: B (affiliated) is not invited',
            R('10.1.1.4.2/p2/5)b)i)', '10.1.1.4.2/p2/5)b)iv)'), r.status('reg') == 403 and not b_inv,
            'no INVITE to B', f'{len(b_inv)} INVITE at B')


# ------------------------------------------------------------------------------
@case('MP.group.19', 'Emergency group calls of probe-e (emergency right, no alert right) with an alert: granted '
                     'without the alert, 149 and the SIP INFO (prearranged, join, re-INVITE)')
def _(t):
    if not needs_ext(t):
        return
    ext = X.G(t, 'ptt-ext')
    uas = {'E': X.U('probe-e', affiliate=[ext]), 'B': X.U('probe-b', affiliate=[ext]),
           'C': X.U('probe-c', affiliate=[ext])}
    r = t.run(uas=uas, steps=[
        X.call('em', ext, ua='E', emergency=True, alert=True, rp=RP['emergency'], location=True),
        S.expect('e-info', 'INFO', ua='E', timeout=4),
        S.wait(1),
        X.reinvite('re-alert', 'em', ua='E', group=ext, emergency=True, alert=True, rp=RP['emergency']),
        S.expect('e-info2', 'INFO', ua='E', timeout=4),
        S.wait(0.5),
        S.bye('e-leaves', 'em', ua='E'),
        S.wait(1),
        X.call('e-join', ext, ua='E', emergency=True, alert=True, rp=RP['emergency'], location=True),
        S.wait(1),
        X.reinvite('cancel', 'e-join', ua='E', group=ext, rp=RP['normal'], emergency=False),
        S.wait(0.5),
    ])
    final = r.final('em')
    t.check('probe-e (no alert right) calls ptt-ext in emergency with <alert-ind> true', 'the call is accepted with '
            'warning 149 SIP INFO request pending', R('10.1.1.4.2/p8/4)'),
            r.status('em') == 200 and 149 in X.codes(final), '200 with 149', X.show(final))
    final = r.final('re-alert')
    t.check('probe-e re-INVITEs the emergency call with <alert-ind> true (unauthorised alert)', 'the 200 (OK) has '
            'warning 149', R('10.1.1.4.7/p3/5)'), r.status('re-alert') == 200 and 149 in X.codes(final), '200 with 149',
            X.show(final))
    final = r.final('e-join')
    t.check('probe-e joins the ongoing emergency call again with <alert-ind> true', 'the 200 (OK) has warning 149',
            R('10.1.1.4.2/p2/15)k)'), r.status('e-join') == 200 and 149 in X.codes(final), '200 with 149',
            X.show(final), 'the clause words the INVITE of step 15 as a "re-INVITE"; it is the joining INVITE')
    t.check('probe-e cancels its emergency call', 'plumbing: accepted (the group leaves the emergency state)',
            'TS 24.379 10.1.1.4.7', r.status('cancel') == 200, 200, r.status('cancel'))


# ------------------------------------------------------------------------------
@case('MP.group.20', 'Unauthorised emergency alert cancellation by probe-x (alert right, no alert or emergency '
                     'cancellation right): 403 with the alert kept, or 149')
def _(t):
    if not needs_ext(t):
        return
    ext = X.G(t, 'ptt-ext2')
    x = t.lab.mcptt_id('probe-x')
    uas = {'X': X.U('probe-x', affiliate=[ext]), 'B': X.U('probe-b', affiliate=[ext]),
           'A': X.U('probe-a', affiliate=[ext])}
    r = t.run(uas=uas, steps=[
        X.call('em', ext, ua='X', emergency=True, alert=True, rp=RP['emergency'], location=True),
        S.wait(1),
        X.reinvite('alert-off', 'em', ua='X', group=ext, emergency=True, alert=False, rp=RP['emergency']),
        S.expect('x-info', 'INFO', ua='X', timeout=4),
        S.wait(0.5),
        X.reinvite('both-off', 'em', ua='X', group=ext, emergency=False, alert=False),
        X.reinvite('em-off', 'em', ua='X', group=ext, emergency=False),
        S.wait(0.5),
        X.alert_message('a-cancel', ext, ua='A', alert=False, emergency=False, originated_by=x, location=False),
        S.wait(1),
    ])
    t.check('probe-x calls ptt-ext2 in emergency with an alert', 'plumbing: accepted (200, alert authorised)',
            'TS 24.379 10.1.1.4.2', r.status('em') == 200 and 149 not in X.codes(r.final('em')), '200 without 149',
            X.show(r.final('em')))
    final = r.final('alert-off')
    t.check('probe-x re-INVITEs with <alert-ind> false (no alert cancellation right), emergency kept',
            'the 200 (OK) has warning 149', R('10.1.1.4.7/p3/6)'),
            r.status('alert-off') == 200 and 149 in X.codes(final), '200 with 149', X.show(final))
    final = r.final('both-off')
    t.check('probe-x re-INVITEs with <emergency-ind> false and <alert-ind> false (neither cancellation right)',
            'refused 403 with <alert-ind> true (its alert stays outstanding)', R('10.1.1.4.7/p2/7a)c)'),
            r.status('both-off') == 403 and X.ind(final, 'alert-ind') == 'true', '403, alert-ind true',
            f'{X.show(final)} {X.inds(final)}')
    final = r.final('em-off')
    t.check('probe-x re-INVITEs with <emergency-ind> false (no emergency cancellation right), its alert outstanding',
            'refused 403 with <alert-ind> true', R('10.1.1.4.7/p2/7)c)'),
            r.status('em-off') == 403 and X.ind(final, 'alert-ind') == 'true', '403, alert-ind true',
            f'{X.show(final)} {X.inds(final)}', 'step 7) c) applies when the request carries <alert-ind> "false"; '
            'without it the alert indication of the 403 is judged as for 7a) c)')
    t.check('probe-a cancels probe-x\'s alert and the emergency state', 'plumbing: accepted (200)',
            'TS 24.379 12.1.3.2', r.status('a-cancel') == 200, 200, r.status('a-cancel'))


# ------------------------------------------------------------------------------
@case('MP.group.21', 'Group with <on-network-minimum-number-to-start> 2: the originator is answered on the second '
                     'member\'s 200 (OK) (counter of 200 responses)')
def _(t):
    if not needs_ext(t):
        return
    mn = X.G(t, 'ptt-min')
    r = t.run(uas={'A': X.U('probe-a', affiliate=[mn]), 'B': X.U('probe-b', affiliate=[mn]),
                   'C': X.U('probe-c', affiliate=[mn])}, steps=[
        S.rules('C', dict(method='INVITE', match=X.INITIAL, provisional=[180], delay=2.0, status=200)),
        S.group_call('call', mn, timeout=8),
        S.wait(0.5),
    ])
    final = r.final('call')
    oks = {ua: X.oks(r, ua) for ua in ('B', 'C')}
    ok = bool(final and final['status'] == 200 and oks['B'] and oks['C'] and final['time'] >= oks['C'][0]
              and oks['C'][0] - oks['B'][0] > 1)
    t.check('B answers at once, C 2 s later', 'A\'s 200 (OK) comes after C\'s 200 (OK), the second one (the counter '
            'initialised to zero and incremented by each 200 (OK) reaches the minimum then)',
            R('10.1.1.4.2/p2/8)', '10.1.1.4.1.1/p4/3)'), ok, '200 after the second member\'s 200',
            f'A {r.status("call")} at {final and final["time"]}; B 200 {oks["B"]}; C 200 {oks["C"]}')


# ------------------------------------------------------------------------------
@case('MP.group.22', 'Minimum number of affiliated members and an affiliation-required member not affiliated: the call '
                     'is refused 480 with warning 112')
def _(t):
    if not needs_ext(t):
        return
    minaff, reqaff = X.G(t, 'ptt-minaff'), X.G(t, 'ptt-reqaff')
    r = t.run(uas={'A': X.U('probe-a', affiliate=[minaff, reqaff]), 'B': X.U('probe-b', affiliate=[minaff, reqaff])},
              steps=[
        S.group_call('minaff', minaff),
        S.group_call('reqaff', reqaff),
        S.wait(0.5),
    ])
    refusal(t, r, 'minaff', 'A calls ptt-minaff (2 affiliated members, <on-network-minimum-number-of-affiliated-'
            'members> 3)', ('10.1.1.4.2/p2/14)g)i)*1', '10.1.1.4.2/p2/14)g)i)A)'), 480, 112)
    refusal(t, r, 'reqaff', 'A calls ptt-reqaff (its <on-network-affiliation-to-group-required> member probe-c not '
            'affiliated)', ('10.1.1.4.2/p2/14)g)i)*1', '10.1.1.4.2/p2/14)g)i)B)'), 480, 112)



# ------------------------------------------------------------------------------
def aff_subscribe(name, ua='A'):
    """A subscription to the user's own affiliation status (TS 24.379 clause 9.2.1.3)."""
    return S.subscribe(name, 'presence', S_PSI, parts=[[MCPTT_INFO, S.info(None, '{{mcptt_id}}')]], ua=ua,
                       accept='application/pidf+xml', headers=X.AC)


S_PSI = 'sip:mcptt@mcx.test'


@case('MP.group.23', 'Implicit affiliation undone after a refused group call (an emergency call by a member not '
                     'allowed to initiate calls on ptt-policy)')
def _(t):
    if not needs_ext(t):
        return
    pol = X.G(t, 'ptt-policy')
    r = t.run(uas={'B': X.U('probe-b')}, steps=[
        aff_subscribe('aff', ua='B'),
        S.wait(1),
        X.call('em', pol, ua='B', rp=RP['emergency'], emergency=True),
        S.wait(1.5),
    ])
    server_command(t, f'priority-reset {pol}')
    seen = [m for m in r.incoming(ua='B', method='NOTIFY') if m['call_id'] == r.step('aff').get('call_id')]
    last = seen[-1]['body'] if seen else ''
    t.check('probe-b (not affiliated to ptt-policy, a member not allowed to initiate) makes an emergency call on it '
            '(implicit affiliation): refused', 'afterwards probe-b is not affiliated to ptt-policy (the implicit '
            'affiliation undone, clause 9.2.2.2.14)', R('10.1.1.3.1.1/p6/4)'),
            (r.status('em') or 0) >= 400 and bool(seen) and pol not in last,
            f'refused; no {pol} in the last affiliation NOTIFY',
            f'{X.show(r.final("em"))}; NOTIFY {len(seen)}, listing it: {[pol in m["body"] for m in seen]}')


# ==============================================================================
# Lab "split" (lab-mcpp.sh --split): the participating functions mcptt-part-1 (probe-a, probe-n) and mcptt-part-2
# (probe-b, probe-c), the controlling function mcptt-server. Run with --case on that lab.
PART1, PART2 = 'mcptt-part-1', 'mcptt-part-2'
IMPLICIT = {'fmtp': 'mc_floor_ssrc={{tc_ssrc}};mc_queueing;mc_implicit_request'}  # TS 24.379 clause 6.4


def top_via(m):
    return (headers(m, 'via') or [''])[0]


def upstream(cap, part_name, after, before=None, cseq='INVITE', status=None):
    """The responses of the controlling function to the requests a participating function sent (its Via on top), in
    a time window."""
    return [m for m in cap if not m['request'] and part_name in top_via(m) and m['time'] >= after
            and (before is None or m['time'] < before) and cseq in header(m, 'cseq')
            and (status is None or m['status'] == status)]


def split_aff(groups_of):
    """Each UA affiliates again so the participating function publishes the affiliations to the controlling function
    (TS 24.379 clause 9.2.2.2.6); a new p-id each time."""
    tag = secrets.token_hex(4)
    return [S.wait(2)] + [X.affiliation(ua, groups, f'split-{ua}-{tag}') for ua, groups in groups_of.items()] + [
        S.wait(1.5)]


def on_split(t):
    if lab_kind(t) == 'split':
        return True
    t.check('lab', 'the split lab (mcptt-part-1, mcptt-part-2)', 'TS 24.379 10.1.1.3.1.1', 'na', 'split lab',
            lab_kind(t), 'run with --case on the split lab (lab-mcpp.sh --split)')
    return False


@lab_case('split', 'MP.group.101', 'Split lab: the participating functions copy the controlling function\'s Warning '
                                   'and P-Answer-State into the 200 (OK); 403 to a re-INVITE and errors to the '
                                   'imminent peril cancel and remote call request MESSAGEs forwarded')
def _(t):
    if not on_split(t):
        return
    field = group(t, 'ptt-field')
    b = t.lab.mcptt_id('probe-b')
    cancel = [[MCPTT_INFO, S.info(None, field, extra=X.flag('imminentperil-ind', False))]]
    r = t.run(uas={'A': 'probe-a', 'B': 'probe-b', 'C': 'probe-c', 'N': 'probe-n'}, steps=[
        *split_aff({'A': [field], 'B': [field], 'C': [field], 'N': [field]}),
        # B answers with a reliable 183 P-Answer-State "Unconfirmed": the controlling function's 200 (OK) may carry
        # the answer state
        S.rules('B', dict(method='INVITE', match=X.INITIAL, count=1, provisional=[X.UNCONFIRMED], delay=1,
                          status=200)),
        S.group_call('call', field),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5),
        S.expect('c-inv', 'INVITE', ua='C', timeout=5),
        S.expect('n-inv', 'INVITE', ua='N', timeout=5),
        S.wait(0.5),
        S.bye('c-leaves', 'c-inv', ua='C'),
        S.wait(1),
        S.group_call('c-join', field, ua='C'),
        S.wait(0.5),
        X.reinvite('a-emerg', 'call', group=field, rp=RP['emergency'], emergency=True, alert=False),
        S.wait(1),
        X.reinvite('c-imm', 'c-join', ua='C', group=field, rp=RP['emergency'], imminent=True),
        S.wait(1),
        # after the re-INVITE, the media plane of C's call still goes through mcptt-part-2 (TS 24.380)
        S.floor('c-req', 'c-join', 'Floor Request', ua='C'),
        S.wait(1.5),
        S.floor('c-rel', 'c-join', 'Floor Release', ua='C'),
        S.wait(0.5),
        X.reinvite('n-cancel', 'n-inv', ua='N', group=field, emergency=False),
        S.wait(0.5),
        # after the refused re-INVITE (403), the media plane of N's call still goes through mcptt-part-1 (TS 24.380)
        S.floor('n-req', 'n-inv', 'Floor Request', ua='N'),
        S.wait(1.5),
        S.floor('n-rel', 'n-inv', 'Floor Release', ua='N'),
        S.wait(0.5),
        X.message('n-peril-cancel', cancel, ua='N'),
        S.wait(0.5),
        S.rules('B', dict(method='MESSAGE', status=486, match='remotely-initiated-group-call-request')),
        remote_init('remote', 'A', field, b),
        S.wait(1),
        X.reinvite('a-cancel', 'call', group=field, rp=RP['normal'], emergency=False),
        S.wait(1),
        S.bye('end', 'call'),
        S.wait(1.5),
        X.call('imm', field, rp=RP['imminent'], imminent=True),
        S.wait(1),
        S.bye('imm-end', 'imm'),
        S.wait(1),
        S.rules('B', dict(method='MESSAGE', status=486, match='imminentperil-ind')),
        X.message('imm-cancel', cancel),
        S.expect('b-cancel', 'MESSAGE', ua='B', timeout=4, match='imminentperil-ind'),
        S.wait(1.5),
        # Answer-Mode / Priv-Answer-Mode and a location-info body in A's INVITE; then no body (A's last report known)
        S.rules('B', dict(method='MESSAGE', status=200)),
        S.message('a-report', [[X.MCPTT_LOCATION_INFO, X.LOCATION]]),
        S.wait(0.5),
        S.group_call('loc-call', field, headers={'Answer-Mode': 'Auto', 'Priv-Answer-Mode': 'Auto'},
                     extra_parts=[[X.MCPTT_LOCATION_INFO, X.LOCATION]], sdp=IMPLICIT),
        S.wait(1), S.bye('loc-end', 'loc-call'), S.wait(1.5),
        S.group_call('noloc-call', field, sdp=IMPLICIT),
        S.wait(1), S.bye('noloc-end', 'noloc-call'), S.wait(1),
        # a chat group call with an implicit floor request, no location body (TS 24.379 10.1.2.3.1.1 step 8)
        S.group_call('chat-noloc', group(t, 'ptt-chat'), session_type='chat', sdp=IMPLICIT),
        S.wait(1), S.bye('chat-noloc-end', 'chat-noloc'), S.wait(1),
    ])
    p1, p2 = t.sip_capture(PART1), t.sip_capture(PART2)
    t.check('A calls ptt-field (A on mcptt-part-1; B, C on mcptt-part-2)', 'plumbing: the call is set up (200)',
            'TS 24.379 10.1.1.3.1.1', r.status('call') == 200, 200, X.show(r.final('call')))
    final = r.final('call')
    ups = upstream(p1, PART1, X.sent_time(r, 'call'), X.sent_time(r, 'c-leaves'), status=200)
    state = [header(m, 'p-answer-state') for m in ups if header(m, 'p-answer-state')]
    t.check('the controlling function\'s 200 (OK) to the group call INVITE of mcptt-part-1', 'if it carries '
            'P-Answer-State, mcptt-part-1\'s 200 (OK) to A carries the answer state', R('10.1.1.3.1.1/p5/6A)'),
            (header(final, 'p-answer-state') == state[0]) if state else 'na', f'P-Answer-State {state}',
            header(final, 'p-answer-state'), '' if state else 'the controlling function\'s 200 (OK) has no '
            'P-Answer-State: the condition of the step is not met')
    join = r.final('c-join')
    ups = upstream(p2, PART2, X.sent_time(r, 'c-join'), X.sent_time(r, 'a-emerg'), status=200)
    up_codes = [c for m in ups for c in X.codes(m)]
    t.check('C (on mcptt-part-2) joins the ongoing call: the controlling function\'s 200 (OK) has warning 123',
            'mcptt-part-2\'s 200 (OK) to C carries the Warning header fields received', R('10.1.1.3.1.1/p5/4)'),
            123 in up_codes and 123 in X.codes(join), 'warning 123 at C', f'controlling {up_codes}; at C '
            f'{X.codes(join)}')
    final = r.final('c-imm')
    ups = upstream(p2, PART2, X.sent_time(r, 'c-imm'), X.sent_time(r, 'n-cancel'), status=200)
    up_codes = [c for m in ups for c in X.codes(m)]
    t.check('C re-INVITE with imminent peril while the group is in emergency: the controlling function\'s 200 (OK) '
            'has warning 149', 'mcptt-part-2\'s 200 (OK) to C carries the Warning header fields received',
            R('10.1.1.3.1.3/p3/3)'), 149 in up_codes and 149 in X.codes(final), 'warning 149 at C',
            f'controlling {up_codes}; at C {X.show(final)}')
    t_req = (r.tc_of('c-req') or {}).get('t', 0)
    answers = [e['msg'] for e in r.tc(ua='C') if e.get('dir') == 'in' and t_req and t_req <= e['t'] <= t_req + 1.5
               and e['msg'] in ('Floor Granted', 'Floor Deny', 'Floor Queue Position Info', 'Floor Taken')]
    t.check('C\'s Floor Request in its call after its imminent peril re-INVITE (answered 200 by mcptt-part-2)',
            'the participating function interacts with the media plane: the floor control server\'s answer reaches C '
            'through mcptt-part-2', R('10.1.1.3.1.3/p3/6)', '10.1.1.3.6/p3/3)'),
            r.status('c-imm') == 200 and bool(answers), 'a floor answer', answers, f'c-imm {r.status("c-imm")}')
    n_req = (r.tc_of('n-req') or {}).get('t', 0)
    n_answers = [e['msg'] for e in r.tc(ua='N') if e.get('dir') == 'in' and n_req and n_req <= e['t'] <= n_req + 1.5
                 and e['msg'] in ('Floor Granted', 'Floor Deny', 'Floor Queue Position Info', 'Floor Taken')]
    t.check('N\'s Floor Request in its call after its emergency cancellation re-INVITE was refused (403 from the '
            'controlling function)', 'the participating function interacts with the media plane: the floor control '
            'server\'s answer reaches N through mcptt-part-1', R('10.1.1.3.1.3/p4/5)'),
            r.status('n-cancel') == 403 and bool(n_answers), 'a floor answer', n_answers,
            f'n-cancel {r.status("n-cancel")}')
    final = r.final('n-cancel')
    ups = upstream(p1, PART1, X.sent_time(r, 'n-cancel'), X.sent_time(r, 'n-peril-cancel'), status=403)
    t.check('N (no emergency cancel right) cancels the emergency by re-INVITE: the controlling function answers 403',
            'mcptt-part-1 forwards a 403 with the received Warning and mcptt-info body to N',
            R('10.1.1.3.1.3/p4/1)', '10.1.1.3.1.3/p4/2)', '10.1.1.3.1.3/p4/3)', '10.1.1.3.1.3/p4/4)'),
            bool(ups) and r.status('n-cancel') == 403 and X.codes(final) == X.codes(ups[0])
            and bool(X.info_of(final)) == bool(X.info_of(ups[0])),
            '403 with the same warnings and body', f'controlling {[X.show(m) for m in ups]}; at N {X.show(final)} '
            f'{X.inds(final)}')
    final = r.final('n-peril-cancel')
    ups = upstream(p1, PART1, X.sent_time(r, 'n-peril-cancel'), X.sent_time(r, 'remote'), cseq='MESSAGE')
    errs = [m for m in ups if m['status'] >= 400]
    t.check('N cancels the imminent peril state by MESSAGE (no right): an error response of the controlling function',
            'mcptt-part-1 forwards the error response to N', R('10.1.6.3.1.1/p3'),
            (r.status('n-peril-cancel') == errs[0]['status']) if errs else 'na', 'the same error at N',
            f'controlling {[X.show(m) for m in ups]}; at N {X.show(final)}',
            '' if errs else 'the controlling function answered no error (or part-1 refused itself)')
    final = r.final('remote')
    ups = upstream(p1, PART1, X.sent_time(r, 'remote'), X.sent_time(r, 'a-cancel'), cseq='MESSAGE')
    errs = [m for m in ups if m['status'] >= 400]
    t.check('A asks B to start a group call; B refuses with 486: the controlling function\'s error response',
            'mcptt-part-1 forwards the error response to A', R('10.1.5.3.1/p4'),
            bool(errs) and r.status('remote') == errs[0]['status'], '486 at A',
            f'controlling {[X.show(m) for m in ups]}; at A {X.show(final)}')
    t.check('clean-up', 'plumbing: A cancels the emergency (200)', 'TS 24.379 10.1.1.4.7', r.status('a-cancel') == 200,
            200, r.status('a-cancel'))
    invs = [m for m in p1 if m['request'] and m['method'] == 'INVITE' and PART1 in top_via(m)
            and ';tag=' not in header(m, 'to')]

    def first_after(step):
        found = [m for m in invs if m['time'] >= X.sent_time(r, step)]
        return found[0] if found else None
    loc, noloc = first_after('loc-call'), first_after('noloc-call')
    for field_name, item in (('answer-mode', '10.1.1.3.1.1/p3/4)a)'), ('priv-answer-mode', '10.1.1.3.1.1/p3/4)b)')):
        t.check('A\'s group call INVITE with Answer-Mode and Priv-Answer-Mode "Auto"', f'mcptt-part-1\'s INVITE to the '
                f'controlling function has no {field_name.title()} header field', R(item),
                loc is not None and not header(loc, field_name), f'no {field_name}', loc and header(loc, field_name))
    # The condition of step 9): the implicit floor request and the user profile's permission to send the location
    # with it, which the client cannot see: mcptt-part-1's talking_location events say whether it was allowed.
    try:
        logs = t.lab.compose('logs', '--no-log-prefix', '--since', '3m', PART1, timeout=60)
    except Exception:
        logs = ''
    talking = [e for e in (X.json_line(x) for x in logs.splitlines() if '"event":"talking_location"' in x)
               if e.get('user_id') == t.lab.mcptt_id('probe-a') and e.get('implicit')]
    allowed = any(e.get('allowed') for e in talking)
    why = '' if allowed else ('the condition of step 9) is not met: the user profile does not allow the location '
                              f'with the implicit floor request (mcptt-part-1 talking_location: {talking[-1:]})')
    t.check('A\'s group call INVITE with an implicit floor request and a location-info <Report>',
            'mcptt-part-1\'s INVITE to the controlling function carries the location-info body',
            R('10.1.1.3.1.1/p3/9)*1'),
            (loc is not None and '<Report' in part(loc, X.MCPTT_LOCATION_INFO)) if allowed else 'na',
            'location-info with <Report>', loc and part(loc, X.MCPTT_LOCATION_INFO)[:200], why)
    t.check('A\'s group call INVITE with an implicit floor request, no location body (A reported its location '
            'before)', 'mcptt-part-1\'s INVITE to the controlling function carries a location-info <Report>',
            R('10.1.1.3.1.1/p3/9)*4'),
            (noloc is not None and '<Report' in part(noloc, X.MCPTT_LOCATION_INFO)) if allowed else 'na',
            'location-info with <Report>',
            noloc and (header(noloc, 'content-type'), part(noloc, X.MCPTT_LOCATION_INFO)[:200]), why)
    chat = first_after('chat-noloc')
    t.check('A\'s chat group call INVITE with an implicit floor request, no location body (A reported its location '
            'before)', 'mcptt-part-1\'s INVITE to the controlling function carries a location-info <Report>',
            R('10.1.2.3.1.1/p3/8)*4'),
            (chat is not None and '<Report' in part(chat, X.MCPTT_LOCATION_INFO)) if allowed else 'na',
            'location-info with <Report>',
            chat and (header(chat, 'content-type'), part(chat, X.MCPTT_LOCATION_INFO)[:200]),
            why or f'chat call {r.status("chat-noloc")}')
    msgs = [m for m in p2 if m['request'] and m['method'] == 'MESSAGE' and 'mcptt-server' in top_via(m)
            and 'imminentperil-ind' in m['body'] and m['time'] >= X.sent_time(r, 'imm-cancel')]
    got = [m['status'] for m in p2 if msgs and not m['request'] and m['call_id'] == msgs[0]['call_id']
           and m['status'] >= 400]
    t.check('B refuses (486) the imminent peril state cancel notification MESSAGE', 'mcptt-part-2 forwards the 486 to '
            'the controlling function', R('10.1.6.3.2.1/p3'), bool(msgs) and 486 in got, '486 toward the controlling '
            'function', f'imminent call {r.status("imm")}, cancel {r.status("imm-cancel")}, MESSAGE at B '
            f'{r.received("b-cancel") is not None}; part-2 responses {got}')


# ==============================================================================
# Lab "pre" (lab-mcpp.sh --pre-established, with mcv_lab.py ext-group): calls over a pre-established session (TS 24.379
# clause 8; the crafted UA as the client of clauses 8.2.1 and 10.1.1.2.1.2). Run with --case on that lab.
ACCEPTED = 0  # TS 24.380 clause 8.3.3.8: Reason Code "Accepted"


def on_pre(t):
    if lab_kind(t) == 'pre':
        return True
    t.check('lab', 'the pre-established lab (lab-mcpp.sh --pre-established)', 'TS 24.379 8.2.2', 'na', 'pre lab',
            lab_kind(t), 'run with --case on the pre-established lab')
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


@lab_case('pre', 'MP.group.110', 'Prearranged group call over a pre-established session: REFER answered 200 with '
                                 'Refer-Sub "false", the call set up to the group, Connect; REFER "BYE"; rejoin by the '
                                 'session identity; the controlling function\'s BYE as a Disconnect')
def _(t):
    if not on_pre(t):
        return
    field = group(t, 'ptt-field')
    a = t.lab.mcptt_id('probe-a')
    entry = entry_uri(field, pre_info(t, 'probe-a', field))
    r = t.run(uas={'A': X.U('probe-a', affiliate=[field]), 'B': X.U('probe-b', affiliate=[field]),
                   'C': X.U('probe-c', affiliate=[field])}, steps=[
        S.group_call('b-call', field, ua='B'),
        S.expect('c-inv', 'INVITE', ua='C', timeout=5),
        S.expect('a-inv', 'INVITE', ua='A', timeout=5),
        S.wait(0.5),
        S.bye('a-out', 'a-inv'),
        S.wait(0.5),
        pre_invite('pre', t),
        S.wait(1),
        pre_refer('refer', 'pre', [entry]),
        S.floor_wait('connect', 'pre', 'Connect', timeout=5, since='dialog'),
        connect_ack('connect-ack', 'pre'),
        S.wait(1),
        refer_uri('leave', 'pre', '{{tcf:connect:MCPTT Session Identity}};method=BYE'),
        S.wait(1),
        refer_uri('rejoin', 'pre', entry_uri('{{tcf:connect:MCPTT Session Identity}}',
                                             pre_info(t, 'probe-a', field))),
        S.floor_wait('connect2', 'pre', 'Connect', timeout=5),
        connect_ack('connect2-ack', 'pre'),
        S.wait(1),
        S.bye('b-ends', 'b-call', ua='B'),
        S.floor_wait('disconnect', 'pre', 'Disconnect', timeout=5),
        S.wait(1),
        S.bye('pre-bye', 'pre'),
        S.wait(0.5),
    ])
    final = r.final('refer')
    pre_call = r.step('pre').get('call_id')
    t.check('B calls ptt-field; A has a pre-established session', 'plumbing: B\'s call (200) and A\'s session (200)',
            'TS 24.379 8.2.2', r.status('b-call') == 200 and r.status('pre') == 200, '200, 200',
            [r.status('b-call'), r.status('pre')])
    step = 'A\'s REFER for a pre-established session naming ptt-field (B\'s call ongoing)'
    t.check(step, 'a final 200 (OK) to the REFER sent to A', R('10.1.1.3.1.2/p2/13)', '10.1.1.3.1.2/p2/14)'),
            r.status('refer') == 200, 200, X.show(final))
    t.check(step, 'Refer-Sub "false" and Supported "norefersub": no implicit subscription (no NOTIFY, 200 with '
            'Refer-Sub "false")', R('10.1.1.3.1.2/p2/6)'),
            r.status('refer') == 200 and header(final, 'refer-sub').strip().lower() == 'false'
            and not r.incoming(ua='A', method='NOTIFY'), 'Refer-Sub: false, no NOTIFY',
            (header(final, 'refer-sub'), len(r.incoming(ua='A', method='NOTIFY'))))
    connect = r.tc_of('connect')
    identity = tc_field(connect, 'MCPTT Session Identity') if connect else None
    t.check(step, 'the INVITE built from the REFER (clause 6.3.2.1.4) reaches the controlling function of the group of '
            'the resource list entry (<mcptt-request-uri> the group): A joins B\'s call, the Connect over the session '
            'names the call\'s session', R('10.1.1.3.1.2/p2/9)', '10.1.1.3.1.2/p2/10)', '10.1.1.3.1.2/p2/15)',
                                          '10.1.1.3.1.2/p2/16)', '10.1.1.3.1.2/p2/17)', '10.1.1.3.1.2/p2/19)'),
            connect is not None and bool(identity), 'Connect with the MCPTT Session Identity',
            connect and connect.get('fields'), 'combined server: the INVITE to the controlling function is internal; '
            'its effect (A joined to the group\'s call) is seen')
    notes = [m for m in r.incoming(ua='B', method='NOTIFY') if a in m['body']]
    c_info = [m for ua in ('B', 'C') for m in r.incoming(ua=ua, method='INVITE') if a in (X.info_of(m) or '')]
    t.check(step, 'the calling user is the MCPTT ID of the REFER\'s P-Asserted-Identity (A)', R('10.1.1.3.1.2/p2/2)'),
            connect is not None and r.status('refer') == 200, 'A joined as A',
            f'Connect fields {connect and connect.get("fields")}; NOTIFY / INVITE naming A: {len(notes)}/{len(c_info)}',
            'the Connect over A\'s own session and the 200 to A\'s REFER: the server bound the REFER to A')
    extra = [m for m in r.messages if m['ua'] == 'A' and m['dir'] == 'in' and not m['request']
             and m['call_id'] == pre_call and 'REFER' not in (m.get('cseq_method') or '') and m['status'] < 200
             and m['time'] > X.sent_time(r, 'refer')]
    t.check(step, 'the controlling function\'s responses to the INVITE built from the REFER are discarded, not '
            'forwarded (A gets only the REFER\'s 200 and the Connect)', R('10.1.1.3.1.2/p3/1)'),
            r.status('refer') == 200 and not extra, 'no other response in the session\'s dialog',
            [m['line'][:60] for m in extra])
    t.check(step, 'on the 2xx the participating function interacts with the media plane: the Connect over the session',
            R('10.1.1.3.1.2/p5/1)'), connect is not None, 'Connect', connect is not None)
    leave = r.final('leave')
    t.check('A\'s REFER "BYE" (method BYE in Refer-To) of the call over the session', 'handled as clause 6.3.2.1.7: '
            'accepted, 200 (OK) with Refer-Sub "false"', R('10.1.1.3.3.2/p1'),
            r.status('leave') == 200 and header(leave, 'refer-sub').strip().lower() == 'false', '200, Refer-Sub false',
            X.show(leave))
    connect2 = r.tc_of('connect2')
    t.check('A re-joins with a REFER whose Refer-To is the MCPTT session identity with the MCPTT-Info (session-type '
            'prearranged) in its headers portion', 'handled as clause 10.1.1.3.1.2 with the session identity as the '
            'Request-URI: 200 (OK) and a Connect for the same session', R('10.1.1.3.5.2/p1'),
            r.status('rejoin') == 200 and connect2 is not None
            and tc_field(connect2, 'MCPTT Session Identity') == identity, '200, Connect same session',
            (X.show(r.final('rejoin')), connect2 and connect2.get('fields')))
    disc = r.tc_of('disconnect')
    byes = [m for m in r.incoming(ua='A', method='BYE') if m['call_id'] == pre_call]
    t.check('B (the initiator) ends the call: the controlling function\'s BYE for A, who has a pre-established session',
            'clause 6.3.2.2.8.2: a Disconnect over the session, the session kept (no BYE of its dialog)',
            R('10.1.1.3.4.2/p1'), disc is not None and not byes, 'Disconnect, no BYE',
            (disc is not None, len(byes)))


@lab_case('pre', 'MP.group.111', 'REFER for a pre-established session refused: no binding (404, 141), local policy '
                                 '(403, 109), N6 (486, 103), unauthorised emergency (403), no controlling function '
                                 '(404, 142); implicit affiliation of an emergency REFER completed')
def _(t):
    if not on_pre(t) or not needs_ext(t):
        return
    field, ext, ext2, ext3 = group(t, 'ptt-field'), X.G(t, 'ptt-ext'), X.G(t, 'ptt-ext2'), X.G(t, 'ptt-ext3')
    em = X.flags(emergency=True, alert=False)
    unknown = group(t, 'no-such-group')
    r = t.run(uas={'A': X.U('probe-a', affiliate=[field]), 'B': X.U('probe-b', affiliate=[field, ext, ext2, ext3]),
                   'N': X.U('probe-n', affiliate=[field]), 'V': X.U('probe-v', affiliate=[field]),
                   'L': X.U('probe-l', affiliate=[ext, ext2]), 'C': X.U('probe-c', authorize=False)}, steps=[
        pre_invite('a-pre', t, ua='A'), pre_invite('n-pre', t, ua='N'), pre_invite('v-pre', t, ua='V'),
        pre_invite('l-pre', t, ua='L'),
        S.wait(1),
        pre_refer('c-refer', 'a-pre', [entry_uri(field, pre_info(t, 'probe-a', field))], ua='C'),
        pre_refer('v-refer', 'v-pre', [entry_uri(field, pre_info(t, 'probe-v', field))], ua='V'),
        S.floor_wait('v-disc', 'v-pre', 'Disconnect', ua='V', timeout=3, since='dialog'),
        pre_refer('n-refer', 'n-pre', [entry_uri(field, pre_info(t, 'probe-n', field, extra=em))], ua='N',
                  headers={'Resource-Priority': RP['emergency']}),
        S.floor_wait('n-disc', 'n-pre', 'Disconnect', ua='N', timeout=3, since='dialog'),
        pre_refer('a-unknown', 'a-pre', [entry_uri(unknown, pre_info(t, 'probe-a', unknown))]),
        S.wait(0.5),
        S.group_call('l-first', ext, ua='L'),
        S.wait(1),
        pre_refer('l-refer', 'l-pre', [entry_uri(ext2, pre_info(t, 'probe-l', ext2))], ua='L'),
        S.floor_wait('l-disc', 'l-pre', 'Disconnect', ua='L', timeout=3, since='dialog'),
        S.bye('l-first-end', 'l-first', ua='L'),
        S.wait(1),
        # A (not affiliated to ptt-ext3) calls it in emergency over its session: implicit affiliation
        pre_refer('a-em', 'a-pre', [entry_uri(ext3, pre_info(t, 'probe-a', ext3, extra=em))],
                  headers={'Resource-Priority': RP['emergency']}),
        S.floor_wait('a-connect', 'a-pre', 'Connect', timeout=5, since='dialog'),
        connect_ack('a-connect-ack', 'a-pre'),
        S.expect('a-reinv', 'INVITE', ua='A', timeout=4, match=r'(?mi)^Resource-Priority:'),
        S.wait(1),
        refer_uri('a-leave', 'a-pre', '{{tcf:a-connect:MCPTT Session Identity}};method=BYE'),
        S.wait(1.5),
        S.group_call('a-normal', ext3, ua='A'),
        S.wait(1),
    ])
    server_command(t, f'priority-reset {ext3}')
    server_command(t, f'priority-reset {field}')
    refusal(t, r, 'c-refer', 'REFER for a pre-established session from probe-c (no service authorisation: no binding)',
            ('10.1.1.3.1.2/p2/3)',), 404, 141)

    def refused_or_disconnected(step, disc, title, refs, status, code):
        got, warned = r.status(step), X.codes(r.final(step))
        d = r.tc_of(disc)
        ok = got == status and (code is None or code in warned)
        t.check(title, f'the REFER is refused with {status}' + (f' and warning {code}' if code else ''), R(*refs),
                ok, f'{status} {code or ""}', f'{X.show(r.final(step))}; Disconnect after it: {d is not None}',
                '' if ok else 'the REFER answered 200 at once (src/server/pre_session.cpp:719); the refusal of the '
                'INVITE built from it reaches the client as a Disconnect')
    refused_or_disconnected('v-refer', 'v-disc', 'probe-v (local policy: no prearranged group calls) REFERs a group '
                            'call over its session', ('10.1.1.3.1.2/p2/4)',), 403, 109)
    refused_or_disconnected('n-refer', 'n-disc', 'probe-n (no emergency right) REFERs an emergency group call over its '
                            'session', ('10.1.1.3.1.2/p2/7)', '10.1.1.3.1.2/p2/8)*1'), 403, None)
    refused_or_disconnected('l-refer', 'l-disc', 'probe-l (N6 1, in a group call) REFERs a group call on ptt-ext2 over '
                            'its session', ('10.1.1.3.1.2/p2/5)', '10.1.1.3.1.2/p2/5)#2'), 486, 103)
    status, warned = r.status('a-unknown'), X.codes(r.final('a-unknown'))
    t.check('A REFERs a group call for a group identity that does not exist', 'refused with 404 and warning 142 (no '
            'controlling function determined)', R('10.1.1.3.1.2/p2/10)#2'), status == 404 and 142 in warned,
            '404 142', X.show(r.final('a-unknown')))
    t.check('A (not affiliated to ptt-ext3) REFERs an emergency group call on it', 'plumbing: accepted, Connect over '
            'the session', 'TS 24.379 10.1.1.3.1.2', r.status('a-em') == 200 and r.tc_of('a-connect') is not None,
            '200, Connect', (X.show(r.final('a-em')), r.tc_of('a-connect') is not None))
    t.check('A (not affiliated to ptt-ext3) REFERs an emergency group call on it', 'implicit affiliation performed '
            '(9.2.2.2.12) and completed on the 2xx (9.2.2.2.13): A\'s later normal group call on ptt-ext3 is '
            'accepted, not refused 403/120', R('10.1.1.3.1.2/p2/11)', '10.1.1.3.1.2/p5/2)'),
            r.tc_of('a-connect') is not None and r.status('a-normal') == 200, '200', X.show(r.final('a-normal')))
    m = r.received('a-reinv')
    pre_call = r.step('a-pre').get('call_id')
    t.check('A\'s emergency call over the session set up (2xx from the controlling function)', 'a re-INVITE to A in '
            'the session\'s dialog for the priority call (clause 6.3.2.1.8.5), sent', R('10.1.1.3.1.2/p5/3)a)',
                                                                                    '10.1.1.3.1.2/p5/3)b)'),
            m is not None and m['call_id'] == pre_call, 're-INVITE in the session dialog', X.show(m))



@lab_case('pre', 'MP.group.112', 'Chat group call REFER for a pre-established session refused by the participating '
                                 'function itself: local policy (403, 108), N6 (486, 103), unauthorised emergency '
                                 '(403), N2 at implicit affiliation (486, 102) (lab with mcv_lab.py ptt-ext)')
def _(t):
    # MP-CHT-1: TS 24.379 clause 10.1.2.3.2.1 steps 4), 6), 7), 8) and 10) refuse the REFER itself (no 200 (OK) and
    # a later Disconnect).
    if not on_pre(t) or not needs_ext(t):
        return
    ext, ext2, ext3 = X.G(t, 'ptt-ext'), X.G(t, 'ptt-ext2'), X.G(t, 'ptt-ext3')
    chat, mxchat = X.G(t, 'ptt-extchat'), X.G(t, 'ptt-maxchat')
    em = X.flags(emergency=True, alert=False)
    # (lab with mcv_lab.py ptt-ext ext-group: probe-v's local policy, probe-l's N6 1 and N2 3, ptt-maxchat)
    r = t.run(uas={'V': X.U('probe-v', affiliate=[chat]), 'L': X.U('probe-l', affiliate=[ext, ext2, chat]),
                   'N': X.U('probe-n', affiliate=[chat]), 'B': X.U('probe-b', affiliate=[ext])}, steps=[
        pre_invite('v-pre', t, ua='V'), pre_invite('l-pre', t, ua='L'), pre_invite('n-pre', t, ua='N'),
        S.wait(1),
        pre_refer('v-chat', 'v-pre', [entry_uri(chat, pre_info(t, 'probe-v', chat, 'chat'))], ua='V'),
        S.wait(0.5),
        pre_refer('n-em', 'n-pre', [entry_uri(chat, pre_info(t, 'probe-n', chat, 'chat', extra=em))], ua='N',
                  headers={'Resource-Priority': RP['emergency']}),
        S.wait(0.5),
        S.group_call('l-first', ext, ua='L'),
        S.wait(1),
        pre_refer('l-n6', 'l-pre', [entry_uri(chat, pre_info(t, 'probe-l', chat, 'chat'))], ua='L'),
        S.wait(0.5),
        S.bye('l-first-end', 'l-first', ua='L'),
        S.wait(1),
        X.affiliation('L', [ext, ext2, ext3], 'l-aff3'),
        S.wait(0.5),
        pre_refer('l-n2', 'l-pre', [entry_uri(mxchat, pre_info(t, 'probe-l', mxchat, 'chat'))], ua='L'),
        S.wait(1),
    ])
    server_command(t, f'priority-reset {chat}')
    for who in ('v-pre', 'l-pre', 'n-pre'):
        t.check(f'probe-{who[0]} sets up a pre-established session', 'plumbing: answered 200 (OK)', 'TS 24.379 8.2.2',
                r.status(who) == 200, 200, X.show(r.final(who)))
    t.check('probe-l (N6 1) in a group call on ptt-ext', 'plumbing: the first call is set up (200)',
            'TS 24.379 10.1.1.3.1.1', r.status('l-first') == 200, 200, X.show(r.final('l-first')))
    refusal(t, r, 'v-chat', 'probe-v (local policy: no chat group calls) REFERs a chat call over its session',
            ('10.1.2.3.2.1/p2/4)',), 403, 108)
    refusal(t, r, 'n-em', 'probe-n (no emergency right) REFERs an emergency chat call over its session',
            ('10.1.2.3.2.1/p2/7)', '10.1.2.3.2.1/p2/8)*1'), 403)
    refusal(t, r, 'l-n6', 'probe-l (N6 1, in a call) REFERs a chat call on ptt-extchat over its session',
            ('10.1.2.3.2.1/p2/6)', '10.1.2.3.2.1/p2/6)#2'), 486, 103)
    refusal(t, r, 'l-n2', 'probe-l (3 affiliations, N2 3) REFERs a chat call on ptt-maxchat (implicit affiliation)',
            ('10.1.2.3.2.1/p2/10)',), 486, 102, f'affiliation PUBLISH {r.status("l-aff3")}')



@lab_case('pre', 'MP.group.113', 'Pre-established lab: group calls REFERred on a remotely initiated group call request '
                                 'by a member not affiliated to the group: the implicit affiliation cancelled when '
                                 'the call ends by the client\'s REFER "BYE" and by the controlling function\'s BYE')
def _(t):
    # MP-GRP-1 over a pre-established session (TS 24.379 clauses 10.1.1.3.3.2 and 10.1.1.3.4.2).
    if not on_pre(t):
        return
    field = group(t, 'ptt-field')
    remote = pre_info(t, 'probe-c', field, extra=REMOTE_IND)
    r = t.run(uas={'A': X.U('probe-a', affiliate=[field]), 'C': 'probe-c'}, steps=[
        aff_subscribe('aff', ua='C'),
        pre_invite('c-pre', t, ua='C'),
        S.wait(1),
        pre_refer('remote', 'c-pre', [entry_uri(field, remote)], ua='C'),
        S.floor_wait('connect', 'c-pre', 'Connect', ua='C', timeout=6, since='dialog'),
        connect_ack('connect-ack', 'c-pre', ua='C'),
        S.expect('a-inv', 'INVITE', ua='A', timeout=5),
        S.wait(1.5),
        refer_uri('c-leave', 'c-pre', '{{tcf:connect:MCPTT Session Identity}};method=BYE', ua='C'),
        S.wait(2),
        pre_refer('remote2', 'c-pre', [entry_uri(field, remote)], ua='C'),
        S.floor_wait('connect2', 'c-pre', 'Connect', ua='C', timeout=6),
        connect_ack('connect2-ack', 'c-pre', ua='C'),
        S.expect('a-inv2', 'INVITE', ua='A', timeout=5),
        S.wait(1.5),
        # A leaves: one participant is left, the controlling function releases the call (Disconnect to C)
        S.bye('a-bye', 'a-inv2', ua='A'),
        S.floor_wait('c-disc', 'c-pre', 'Disconnect', ua='C', timeout=6),
        S.wait(2),
    ])
    seen = [m for m in r.incoming(ua='C', method='NOTIFY') if m['call_id'] == r.step('aff').get('call_id')]

    def listed(after, before):
        return [field in m['body'] for m in seen if after <= m['time'] < before]
    t1, t_leave = X.sent_time(r, 'remote'), X.sent_time(r, 'c-leave')
    t2, t_rel = X.sent_time(r, 'remote2'), X.sent_time(r, 'a-bye')
    during, after = listed(t1, t_leave), listed(t_leave, t2)
    step = 'probe-c (not affiliated to ptt-field) REFERs a group call on it over its session (remotely initiated)'
    t.check(step, 'plumbing: REFER 200, Connect, A invited, ptt-field in probe-c\'s affiliation NOTIFY',
            'TS 24.379 10.1.1.3.1.2', r.status('remote') == 200 and r.tc_of('connect') is not None
            and r.received('a-inv') is not None and any(during), '200, Connect, INVITE, listed',
            (X.show(r.final('remote')), r.tc_of('connect') is not None, r.received('a-inv') is not None, during))
    t.check('probe-c ends that call with a REFER "BYE"', 'the implicit affiliation cancelled: the next affiliation '
            'NOTIFY no longer lists ptt-field', R('10.1.1.3.3.2/p2'),
            any(during) and bool(after) and after[-1] is False, 'ptt-field not listed', after,
            f'REFER BYE {r.status("c-leave")}')
    rel = listed(t_rel, 1e18)
    t.check('the controlling function releases probe-c\'s second call (A left), probe-c is told by Disconnect',
            'the implicit affiliation cancelled: the next affiliation NOTIFY no longer lists ptt-field',
            R('10.1.1.3.4.2/p2'), r.tc_of('c-disc') is not None and bool(rel) and rel[-1] is False,
            'Disconnect, ptt-field not listed', (r.tc_of('c-disc') is not None, rel))


@lab_case('pre', 'MP.group.114', 'Pre-established lab (mcv_lab.py ptt-ext ext-group): a prearranged group call '
                                 'REFER on a remotely initiated group call request at N2 (486 with warning 102), and '
                                 'one refused by the controlling function: the implicit affiliation cancelled '
                                 '(TS 24.379 clause 10.1.1.3.1.2 steps 12) and p7 1))')
def _(t):
    if not on_pre(t) or not needs_ext(t):
        return
    import mcp_cases_session  # noqa: F401  the session modules in their import order (mcp_cases_session_nc needs _pre)
    from mcp_cases_session_pre import server_events
    ext, ext2, ext3 = X.G(t, 'ptt-ext'), X.G(t, 'ptt-ext2'), X.G(t, 'ptt-ext3')
    mx, minaff = X.G(t, 'ptt-max'), X.G(t, 'ptt-minaff')
    r = t.run(uas={'L': X.U('probe-l', affiliate=[ext, ext2, ext3]), 'B': 'probe-b'}, steps=[
        aff_subscribe('aff', ua='B'),
        pre_invite('l-pre', t, ua='L'), pre_invite('b-pre', t, ua='B'),
        S.wait(1),
        # probe-l holds N2 (3) affiliations: the implicit affiliation to ptt-max fails
        pre_refer('l-n2', 'l-pre', [entry_uri(mx, pre_info(t, 'probe-l', mx, extra=REMOTE_IND))], ua='L'),
        S.wait(1.5),
        # ptt-minaff needs 3 affiliated members: the controlling function refuses probe-b's call
        pre_refer('b-ref', 'b-pre', [entry_uri(minaff, pre_info(t, 'probe-b', minaff, extra=REMOTE_IND))], ua='B'),
        S.floor_wait('b-disc', 'b-pre', 'Disconnect', ua='B', timeout=6, since='dialog'),
        S.wait(2),
    ])
    final = r.final('l-n2')
    t.check('probe-l (N2 3, affiliated to three groups) REFERs a remotely initiated call on ptt-max over its session',
            'refused 486 (Busy Here) with warning 102 (the implicit affiliation not successful: N2)',
            R('10.1.1.3.1.2/p2/12)'), r.status('l-n2') == 486 and any(c == 102 for c, _ in mc_warnings(final)),
            '486 with 102', X.show(final))
    seen = [m for m in r.incoming(ua='B', method='NOTIFY') if m['call_id'] == r.step('aff').get('call_id')]
    t_ref = X.sent_time(r, 'b-ref')
    after = [minaff in m['body'] for m in seen if m['time'] >= t_ref]
    events = server_events(t)
    cancelled = [e for e in events if e.get('event') == 'implicit_affiliation_cancelled'
                 and e.get('group_id') == minaff and 'probe-b' in e.get('user_id', '')]
    step = 'probe-b (not affiliated to ptt-minaff) REFERs a remotely initiated call on it, refused by the controlling ' \
           'function'
    t.check(step, 'the REFER answered; the refusal told by the media plane (a Disconnect in the session, TS 24.380)',
            R('10.1.1.3.1.2/p7/2)'),
            r.status('b-ref') == 200 and r.tc_of('b-disc') is not None, '200, Disconnect',
            (X.show(r.final('b-ref')), r.tc_of('b-disc') is not None))
    t.check(step, 'the implicit affiliation cancelled (clause 9.2.2.2.14): ptt-minaff not listed in probe-b\'s last '
            'affiliation NOTIFY, the server\'s implicit_affiliation_cancelled', R('10.1.1.3.1.2/p7/1)'),
            bool(cancelled) and not (after and after[-1]), 'cancelled, not listed',
            (len(cancelled), after))


@case('MP.group.24', 'Emergency and imminent peril notification MESSAGEs of a prearranged call to the affiliated '
                     'members (a member not in the call; the other affiliated members on a new indication): '
                     'TS 24.379 clauses 10.1.1.4.7 step 6, 10.1.1.4.8')
def _(t):
    field = group(t, 'ptt-field')
    a, b = t.lab.mcptt_id('probe-a'), t.lab.mcptt_id('probe-b')
    initial = r'(?mi)^(?:To|t):(?![^\r\n]*;tag=)'
    uas = {'A': dict(user='probe-a', affiliate=[field]), 'B': dict(user='probe-b', affiliate=[field]),
           'N': dict(user='probe-n', affiliate=[field])}

    def notices(r, ua, after, tag):
        return [m for m in r.incoming(ua=ua, method='MESSAGE', after=after) if flag(m, tag) is not None]

    def at(r, name):
        m = r.sent(name)
        return m['time'] if m else 0

    # emergency: N (affiliated) refuses the call, so it is an affiliated member not participating
    r = t.run(uas=uas, steps=[
        S.rules('N', dict(method='INVITE', match=initial, status=486, count=1)),
        S.group_call('call', field),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5),
        S.wait(1),
        X.reinvite('a-emerg', 'call', group=field, rp=RP['emergency'], emergency=True, alert=True),
        S.expect('b-reinv', 'INVITE', ua='B', timeout=4, match='emergency-ind'),
        S.wait(1.5),
        X.reinvite('b-emerg', 'b-inv', ua='B', group=field, rp=RP['emergency'], emergency=True, alert=True),
        S.wait(1.5),
        X.reinvite('a-cancel', 'call', group=field, rp=RP['normal'], emergency=False, alert=False),
        S.wait(1),
        S.bye('bye', 'call'),
        S.wait(0.5),
    ])
    t.check('prearranged call A, B; N affiliated refuses its INVITE (486)', 'plumbing: set up (200), A upgrades it '
            'to an emergency group call (200)', 'TS 24.379 10.1.1.4.7', r.status('call') == 200
            and r.status('a-emerg') == 200, '200, 200', f"{r.status('call')} {r.status('a-emerg')}")
    up = notices(r, 'N', at(r, 'a-emerg'), 'emergency-ind')
    up = [m for m in up if at(r, 'b-emerg') == 0 or m['time'] < at(r, 'b-emerg')]
    m = up[0] if up else None
    step = 'A upgrades the call to an emergency group call: the notice to N (affiliated, not in the call)'
    t.check(step, 'a SIP MESSAGE notification (clause 6.3.3.1.11), answered', R('10.1.1.4.7/p2/6)d)v)A)'),
            m is not None, 'MESSAGE at N', X.show(m))
    t.check(step, '<mcptt-calling-user-id> is A', R('10.1.1.4.7/p2/6)d)v)B)'), flag(m, 'mcptt-calling-user-id') == a,
            a, flag(m, 'mcptt-calling-user-id'))
    t.check(step, '<emergency-ind> "true"', R('10.1.1.4.7/p2/6)d)v)C)'), flag(m, 'emergency-ind') == 'true', 'true',
            X.inds(m))
    t.check(step, 'an authorised alert: <alert-ind> "true"', R('10.1.1.4.7/p2/6)d)v)D)'), flag(m, 'alert-ind') == 'true',
            'true', X.inds(m))
    after_b = at(r, 'b-emerg')
    got = {ua: notices(r, ua, after_b, 'emergency-ind') for ua in ('A', 'N')}
    got = {ua: [m for m in ms if at(r, 'a-cancel') == 0 or m['time'] < at(r, 'a-cancel')] for ua, ms in got.items()}
    step = 'B, while the group is in emergency, indicates a new emergency: the notices to the other affiliated members'
    t.check(step, 'a SIP MESSAGE notification (clause 6.3.3.1.11) to A and to N', R('10.1.1.4.7/p2/6)c)i)A)'),
            all(got[ua] for ua in ('A', 'N')), 'MESSAGE at A and N', {ua: len(ms) for ua, ms in got.items()},
            f"B's re-INVITE {r.status('b-emerg')}")
    ms = [ms[0] for ms in got.values() if ms]
    t.check(step, '<emergency-ind> "true"', R('10.1.1.4.7/p2/6)c)i)B)'),
            bool(ms) and all(flag(m, 'emergency-ind') == 'true' for m in ms), 'true', [X.inds(m) for m in ms])
    t.check(step, '<mcptt-calling-user-id> is B', R('10.1.1.4.7/p2/6)c)i)C)'),
            bool(ms) and all(flag(m, 'mcptt-calling-user-id') == b for m in ms), b,
            [flag(m, 'mcptt-calling-user-id') for m in ms])
    t.check(step, 'an authorised alert: <alert-ind> "true"', R('10.1.1.4.7/p2/6)c)i)D)'),
            bool(ms) and all(flag(m, 'alert-ind') == 'true' for m in ms), 'true', [X.inds(m) for m in ms])

    # imminent peril, the same way
    r = t.run(uas=uas, steps=[
        S.rules('N', dict(method='INVITE', match=initial, status=486, count=1)),
        S.group_call('call', field),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5),
        S.wait(1),
        X.reinvite('a-imm', 'call', group=field, rp=RP['imminent'], imminent=True),
        S.wait(1.5),
        X.reinvite('b-imm', 'b-inv', ua='B', group=field, rp=RP['imminent'], imminent=True),
        S.wait(1.5),
        X.reinvite('a-imm-cancel', 'call', group=field, rp=RP['normal'], imminent=False),
        S.wait(1.5),
        S.bye('bye', 'call'),
        S.wait(0.5),
    ])
    t.check('prearranged call A, B; N affiliated refuses its INVITE (486)', 'plumbing: set up (200), A upgrades it '
            'to an imminent peril group call (200)', 'TS 24.379 10.1.1.4.8', r.status('call') == 200
            and r.status('a-imm') == 200, '200, 200', f"{r.status('call')} {r.status('a-imm')}")
    until_b = at(r, 'b-imm') or float('inf')
    m = next((m for m in notices(r, 'N', at(r, 'a-imm'), 'imminentperil-ind') if m['time'] < until_b), None)
    step = 'A upgrades the call to imminent peril: the notice to N (affiliated, not in the call)'
    t.check(step, 'a SIP MESSAGE notification (clause 6.3.3.1.11), sent', R('10.1.1.4.8/p3/1)b)iv)',
                                                                            '10.1.1.4.8/p3/1)b)iv)B)'),
            m is not None, 'MESSAGE at N', X.show(m))
    t.check(step, '<imminentperil-ind> "true"', R('10.1.1.4.8/p3/1)b)iv)A)'), flag(m, 'imminentperil-ind') == 'true',
            'true', X.inds(m))
    until_c = at(r, 'a-imm-cancel') or float('inf')
    got = {ua: [m for m in notices(r, ua, at(r, 'b-imm'), 'imminentperil-ind') if m['time'] < until_c]
           for ua in ('A', 'N')}
    step = 'B, while the group is in imminent peril, indicates imminent peril: the notices to the other affiliated members'
    t.check(step, 'a SIP MESSAGE notification to A and to N, sent', R('10.1.1.4.8/p3/1)a)i)', '10.1.1.4.8/p3/1)a)i)B)'),
            all(got[ua] for ua in ('A', 'N')), 'MESSAGE at A and N', {ua: len(ms) for ua, ms in got.items()},
            f"B's re-INVITE {r.status('b-imm')}")
    ms = [ms[0] for ms in got.values() if ms]
    t.check(step, '<imminentperil-ind> "true"', R('10.1.1.4.8/p3/1)a)i)A)'),
            bool(ms) and all(flag(m, 'imminentperil-ind') == 'true' for m in ms), 'true', [X.inds(m) for m in ms])
    m = next(iter(notices(r, 'N', at(r, 'a-imm-cancel'), 'imminentperil-ind')), None)
    step = 'A cancels the imminent peril call: the notice to N (affiliated, not in the call)'
    t.check(step, 'a SIP MESSAGE notification (clause 6.3.3.1.11), sent', R('10.1.1.4.8/p3/3)d)i)',
                                                                            '10.1.1.4.8/p3/3)d)iii)'),
            m is not None, 'MESSAGE at N', X.show(m), f"cancel {r.status('a-imm-cancel')}")
    t.check(step, '<imminentperil-ind> "false"', R('10.1.1.4.8/p3/3)d)ii)'), flag(m, 'imminentperil-ind') == 'false',
            'false', X.inds(m))


# The nc lab cases (the non-controlling function, lab-mcpp.sh --temporary-merge)
import mcp_cases_group_nc  # noqa: E402,F401  (the nc lab cases MP.group.200-)


# ------------------------------------------------------------------------------
REMOTE_IND = '<anyExt>' + S.flag('remotely-initiated-call-request-ind', True) + '</anyExt>'


@case('MP.group.25', 'Split lab: group calls placed on a remotely initiated group call request (TS 24.379 clause '
                     '10.1.5, <remotely-initiated-call-request-ind> "true") by a member not affiliated to the group: '
                     'implicit affiliation at the participating and controlling functions, cancelled when the call '
                     'ends (the client\'s BYE; the call released by the controlling function)')
def _(t):
    field = group(t, 'ptt-field')
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[field]), 'C': 'probe-c'}, steps=[
        aff_subscribe('aff', ua='C'),
        S.wait(1),
        S.group_call('remote', field, ua='C', info_extra=REMOTE_IND),
        S.expect('a-inv', 'INVITE', ua='A', timeout=5),
        S.wait(1.5),
        S.bye('c-bye', 'remote', ua='C'),
        S.wait(1.5),
        S.group_call('remote2', field, ua='C', info_extra=REMOTE_IND),
        S.expect('a-inv2', 'INVITE', ua='A', timeout=5),
        S.wait(1.5),
        # A leaves: one participant is left, the controlling function releases the call (BYE to C)
        S.bye('a-bye', 'a-inv2', ua='A'),
        S.expect('c-bye2', 'BYE', ua='C', timeout=6),
        S.wait(1.5),
    ])
    seen = [m for m in r.incoming(ua='C', method='NOTIFY') if m['call_id'] == r.step('aff').get('call_id')]

    def listed(after, before):
        found = [m for m in seen if after <= m['time'] < before]
        return [field in m['body'] for m in found]
    t1, t_bye = X.sent_time(r, 'remote'), X.sent_time(r, 'c-bye')
    t2, t_rel = X.sent_time(r, 'remote2'), X.sent_time(r, 'a-bye')
    during, after = listed(t1, t_bye), listed(t_bye, t2)
    step = 'probe-c (a member, not affiliated to ptt-field) calls it on a remotely initiated group call request'
    t.check(step, 'accepted (implicit affiliation at the participating and the controlling function, not 403/120): '
            '200 (OK), the affiliated member A invited', R('10.1.1.3.1.1/p2/6)', '10.1.1.4.2/p2/14)c)',
                                                           '10.1.1.4.2/p2/15)e)'),
            r.status('remote') == 200 and r.received('a-inv') is not None, '200, INVITE at A',
            (X.show(r.final('remote')), r.received('a-inv') is not None))
    t.check(step, 'probe-c\'s affiliation NOTIFY lists ptt-field during the call', R('10.1.1.3.1.1/p2/6)'),
            r.status('remote') == 200 and any(during), 'ptt-field listed', during)
    t.check('probe-c ends that call (BYE)', 'the implicit affiliation cancelled: the next affiliation NOTIFY no longer '
            'lists ptt-field', R('10.1.1.3.3.1/p2', '10.1.1.4.3/p2'),
            r.status('c-bye') == 200 and any(during) and bool(after) and after[-1] is False,
            'ptt-field not listed', after)
    rel = listed(t_rel, 1e18)
    t.check('the controlling function releases probe-c\'s second remotely requested call (A left: one participant)',
            'the implicit affiliation cancelled: the next affiliation NOTIFY no longer lists ptt-field',
            R('10.1.1.3.4.1/p2', '10.1.1.4.4.2/p2'), r.received('c-bye2') is not None and bool(rel) and rel[-1] is False,
            'BYE at C, ptt-field not listed', (r.received('c-bye2') is not None, rel))


@case('MP.group.26', 'A call placed on a remotely initiated group call request by a member not affiliated to the '
                     'group (ptt-maxprio: two participants at most, <user-priority> probe-a 3, probe-b 2, probe-c 1): '
                     'the controlling function removes the initiator to admit a higher priority user, and cancels '
                     'its implicit affiliation (TS 24.379 clause 10.1.1.4.4.3)')
def _(t):
    # MP-GRP-1, the removal by the controlling function (local policy: group_call.cpp preempt_lower_priority_participant)
    grp, field = group(t, 'ptt-maxprio'), group(t, 'ptt-field')
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[grp]), 'B': dict(user='probe-b', affiliate=[grp]),
                   'C': dict(user='probe-c', affiliate=[field])}, steps=[
        aff_subscribe('aff', ua='C'),
        # probe-b refuses the call's invitation: probe-c and probe-a fill the two places
        S.rules('B', dict(method='INVITE', status=486, count=1)),
        S.wait(1),
        S.group_call('remote', grp, ua='C', info_extra=REMOTE_IND),
        S.expect('a-inv', 'INVITE', ua='A', timeout=5),
        S.wait(1.5),
        S.group_call('b-join', grp, ua='B'),
        S.expect('c-bye', 'BYE', ua='C', timeout=5),
        S.wait(2),
        S.bye('b-bye', 'b-join', ua='B'),
        S.wait(1),
    ])
    seen = [m for m in r.incoming(ua='C', method='NOTIFY') if m['call_id'] == r.step('aff').get('call_id')]
    t1, t_join = X.sent_time(r, 'remote'), X.sent_time(r, 'b-join')
    during = [grp in m['body'] for m in seen if t1 <= m['time'] < t_join]
    bye = r.received('c-bye')
    # the first NOTIFY after the removal (the last ones are the end of the run: the subscription ends)
    after = [m for m in seen if bye and m['time'] >= bye['time']][:1]
    step = 'probe-c (rank 1, not affiliated to ptt-maxprio) calls it on a remotely initiated group call request'
    t.check(step, 'plumbing: 200, probe-a invited, ptt-maxprio in probe-c\'s affiliation NOTIFY (implicit '
            'affiliation)', 'TS 24.379 10.1.1.3.1.1', r.status('remote') == 200 and r.received('a-inv') is not None
            and any(during), '200, INVITE at A, listed',
            (X.show(r.final('remote')), r.received('a-inv') is not None, during))
    step = 'probe-b (rank 2) joins the full call'
    t.check(step, 'admitted (200), the lowest priority participant probe-c removed with a BYE', R('10.1.1.4.4.3/p1'),
            r.status('b-join') == 200 and r.received('c-bye') is not None, '200, BYE at C',
            (X.show(r.final('b-join')), r.received('c-bye') is not None))
    t.check(step, 'probe-c\'s implicit affiliation cancelled: its next affiliation NOTIFY lists ptt-field but no '
            'longer ptt-maxprio', R('10.1.1.4.4.3/p3'),
            bye is not None and bool(after) and grp not in after[0]['body']
            and field in after[0]['body'], 'ptt-field only', [(grp in m['body'], field in m['body']) for m in after])


@case('MP.group.27', 'Conference state NOTIFYs while a prearranged group call is set up: probe-b subscribes while '
                     'its invitation rings, then answers; the inviting user\'s joining and a later member\'s 200 (OK) '
                     'are notified (TS 24.379 clauses 10.1.1.4.2 p8 8) and 9), 10.1.1.4.1.1 p4 2))')
def _(t):
    field = group(t, 'ptt-field')
    a, c = t.lab.mcptt_id('probe-a'), t.lab.mcptt_id('probe-c')
    sub_info = [[MCPTT_INFO, S.info(None, field)]]
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[field]), 'B': dict(user='probe-b', affiliate=[field]),
                   'C': dict(user='probe-c', affiliate=[field])}, steps=[
        # the first answer within the server's group call setup time (3 s: else 408 to probe-a)
        S.rules('B', dict(method='INVITE', match=X.INITIAL, count=1, delay=1.5, status=200)),
        S.rules('C', dict(method='INVITE', match=X.INITIAL, count=1, delay=4, status=200)),
        S.group_call('call', field, wait='none'),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5),
        S.subscribe('b-sub', 'conference', '{{target:b-inv}}', ua='B', parts=sub_info, **SUB),
        dict(do='await', name='call-wait', ua='A', of='call', timeout=8),
        S.wait(5),
        S.bye('bye', 'call'),
        S.wait(1),
    ])
    sub_call = r.step('b-sub').get('call_id')
    notes = [m for m in r.incoming(ua='B', method='NOTIFY') if sub_call and m.get('call_id') == sub_call]
    t_b = next((m['time'] for m in r.messages if m['ua'] == 'B' and m['dir'] == 'out' and not m.get('request')
                and m.get('status') == 200 and m.get('cseq_method', 'INVITE') == 'INVITE'), None)
    t_c = next((m['time'] for m in r.messages if m['ua'] == 'C' and m['dir'] == 'out' and not m.get('request')
                and m.get('status') == 200 and m.get('cseq_method', 'INVITE') == 'INVITE'), None)
    step = 'probe-b subscribes to the call\'s conference state while its invitation rings, then answers 200 (OK)'
    t.check(step, 'plumbing: the subscription accepted (200), probe-a\'s call answered 200', R('10.1.3.4.1/p2/1)'),
            r.status('b-sub') == 200 and r.status('call') == 200, '200, 200',
            (r.status('b-sub'), X.show(r.final('call'))))
    joined = [m for m in notes if t_b and m['time'] >= t_b and a in m['body']]
    t.check(step, 'a NOTIFY to the subscriber naming probe-a, the inviting user that joined the call',
            R('10.1.1.4.2/p8/8)', '10.1.1.4.2/p8/9)'), bool(joined), 'NOTIFY with probe-a',
            f'{len(notes)} NOTIFY; probe-b answered at {t_b}')
    later = [m for m in notes if t_c and m['time'] >= t_c and c in m['body']]
    t.check('probe-c answers its invitation later', 'a NOTIFY to the subscriber naming probe-c (the 200 (OK) of an '
            'invited member)', R('10.1.1.4.1.1/p4/2)'), bool(later), 'NOTIFY with probe-c',
            f'{len(notes)} NOTIFY; probe-c answered at {t_c}')
