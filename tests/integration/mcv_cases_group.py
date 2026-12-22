#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Active MCVideo server probe, family group (rows2/probe-group.csv): TS 24.281 clause 9 (prearranged and chat group
calls, re-INVITE, imminent peril, conference event subscription, group selection) as participating and controlling
function. Edited by the group family only; API in mcv_probe.py and MCV_PROBE.md.

The server is the participating and the controlling function at once: a client-facing answer is credited to the
items of both functions that the stimulus reaches (e.g. 488 for an offer without MCVideo codecs: 9.2.1.3.1.1 and
9.2.1.4.2). TS 24.281 V19.6.0 cites its own clauses 6.3.3.1.x with the TS 24.379 numbering (one higher: "6.3.3.1.14"
for the 403 of clause 6.3.3.1.13, "6.3.3.1.17" for the validation of 6.3.3.1.16, "6.3.3.1.18" for the INFO of
6.3.3.1.17, "6.3.3.1.8" for the UPDATE of 6.3.3.1.7, "6.3.3.1.13.x" for the authorisations of 6.3.3.1.12.x): the
checks follow the clauses meant.

Users (MCV_PROBE.md): probe-a, -b, -c have every MCVideo right; probe-n has none (it may not raise or cancel an
emergency or imminent peril). video-field: nobody affiliated at start; video-chat: chat group; video-regroup:
preconfigured use only; video-closed: probes are not members. Every case leaves the priority states of its groups as
it found them (cancels what it raised).
"""

from mcv_probe import (CONFERENCE, LOCATION_INFO, PIDF, S, VIDEO_INFO, case, header, mc_warnings, part, parts, ref,
                       sdp, xml_text)

V = '24.281@19.6.0:'
ICSI_AC = '*;+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mcvideo";require;explicit'
VIDEO_AC = '*;+g.3gpp.mcvideo;require;explicit'
RP = dict(emergency='mcpttp.15', imminent='mcpttp.10', normal='mcpttp.0')
# An Emergency location report (TS 24.281 clause 6.2.8.3: an emergency alert carries one).
LOCATION = ('<?xml version="1.0"?><location-info xmlns="urn:3gpp:ns:mcvideoLocationInfo:1.0">'
            '<Report ReportType="Emergency"><CurrentLocation><CurrentCoordinate><longitude type="Normal">'
            '<threebytes>2</threebytes></longitude><latitude type="Normal"><threebytes>1</threebytes></latitude>'
            '</CurrentCoordinate></CurrentLocation></Report></location-info>')
# An SDP offer whose video offers no codec the server knows (TS 24.281 clause 6.3.3.2.1: H.264).
BAD_CODEC = ('v=0\r\no=- 1 1 IN IP4 {{ip}}\r\ns=MCVideo\r\nc=IN IP4 {{ip}}\r\nt=0 0\r\n'
             'm=video 29900 RTP/AVP 98\r\na=rtpmap:98 FOO/90000\r\na=sendrecv\r\n'
             'm=application 29904 udp MCVideo\r\na=fmtp:MCVideo mc_queueing\r\n')


def R(*items):
    return ref(*(V + i for i in items))


def group(t, name):
    return f'sip:{name}@{t.lab.domain}'


def vinfo(target, session_type='prearranged', extra='', **flags):
    """mcvideo-info of a group call request: flags emergency_ind / alert_ind / imminentperil_ind = 'true'|'false'."""
    return S.info(session_type, target, extra=extra,
                  **{k: f'<mcvideoBoolean>{v}</mcvideoBoolean>' for k, v in flags.items()})


def call(name, target, ua='A', session_type='prearranged', rp=None, location=False, uri=None, **flags):
    """A group call INVITE (to the PSI, or to a session identity with uri=) with priority indications."""
    kw = dict(headers={'Resource-Priority': rp}) if rp else {}
    if uri:
        kw['uri'] = uri
    extra = [[LOCATION_INFO, LOCATION]] if location else []
    return S.invite(name, vinfo(target, session_type, **flags), ua=ua, extra_parts=extra, **kw)


def reinvite(name, dialog, target, ua='A', session_type='prearranged', rp=None, location=False, **flags):
    ps = [[VIDEO_INFO, vinfo(target, session_type, **flags)]]
    if location:
        ps.append([LOCATION_INFO, LOCATION])
    # The server refuses a group call re-INVITE without the MCVideo Accept-Contact with a bare 403
    # (group_media_acceptable); the crafted UA leaves it out in a dialog, so it is given here.
    headers = {'Accept-Contact': [ICSI_AC, VIDEO_AC]}
    if rp:
        headers['Resource-Priority'] = rp
    return S.reinvite(name, dialog, ua=ua, parts=ps, headers=headers)


def affiliation(ua, groups, name):
    """An affiliation PUBLISH (TS 24.281 clause 8.2.1.2) during the steps, as the crafted UA's own setup sends it;
    an empty list de-affiliates from every group."""
    info = ('<?xml version="1.0"?><mcvideoinfo xmlns="urn:3gpp:ns:mcvideoInfo:1.0"><mcvideo-Params>'
            '<mcvideo-request-uri type="Normal"><mcvideoURI>{{mcvideo_id}}</mcvideoURI></mcvideo-request-uri>'
            '<mcvideo-client-id type="Normal"><mcvideoString>{{client_id}}</mcvideoString></mcvideo-client-id>'
            '</mcvideo-Params></mcvideoinfo>')
    pidf = ('<?xml version="1.0"?><presence xmlns="urn:ietf:params:xml:ns:pidf" '
            'xmlns:mc="urn:3gpp:ns:mcvideoPresInfo:1.0" entity="{{mcvideo_id}}"><tuple id="{{client_id}}">'
            '<status>' + ''.join(f'<mc:affiliation group="{g}"/>' for g in groups) + '</status></tuple>'
            f'<mc:p-id>{name}</mc:p-id></presence>')
    return S.publish(name, 'presence', [[VIDEO_INFO, info], [PIDF, pidf]], ua=ua)


def flag(m, tag):
    """The value of a flag element of a message's mcvideo-info ('true', 'false', None when absent)."""
    return xml_text(part(m, VIDEO_INFO), tag)


def flags(m):
    return {t: flag(m, t) for t in ('emergency-ind', 'alert-ind', 'imminentperil-ind')}


def codes(m):
    return [c for c, _ in mc_warnings(m)]


def refusal(t, r, step, title, refs, status, code=None, note=''):
    """One check: the step's final response is `status` (with MC warning `code` when given)."""
    got, warned = r.status(step), mc_warnings(r.final(step))
    ok = got == status and (code is None or any(c == code for c, _ in warned))
    expected = f'{status}' + (f' with warning {code}' if code else '')
    t.check(title, f'refused with {expected}', R(*refs), ok, expected, f'{got} {warned}', note)
    return ok


def correction(r, ua, after):
    """The Resource-Priority correction of TS 24.281 clause 6.3.3.1.7 the UA got after a time: a reliable 183 (Require
    100rel) to its INVITE or an UPDATE request."""
    seen = []
    for m in r.messages:
        if m['ua'] != ua or m['dir'] != 'in' or m['time'] < after:
            continue
        if m['request'] and m['method'] == 'UPDATE':
            seen.append(f"UPDATE RP={header(m, 'Resource-Priority')}")
        if not m['request'] and m['status'] == 183 and '100rel' in header(m, 'Require'):
            seen.append('183 Require: 100rel')
    return seen


def sent_time(r, step):
    m = r.sent(step)
    return m['time'] if m else 0


# ------------------------------------------------------------------------------
@case('MV.group.1', 'A group call INVITE for a group identity that does not exist: 404 with warning 163')
def _(t):
    target = group(t, 'no-such-group')
    r = t.run(uas={'A': 'probe-a'}, steps=[S.group_call('inv', target)])
    status, warned = r.status('inv'), mc_warnings(r.final('inv'))
    t.check('INVITE for an unknown group', 'refused with 404 (Not Found) and warning 163', ref(V + '9.2.1.4.2/p2/6)b)'),
            status == 404 and any(code == 163 for code, _ in warned), '404, 163 the group identity indicated in the '
            'request does not exist', f'{status} {warned}',
            'the participating function checks the affiliation first (9.2.1.3.1.1 p2 6)): an unknown group cannot '
            'be implicitly affiliated, the request goes on to the controlling function, which owns the 404/163')


@case('MV.group.2', 'A group call INVITE without the MCVideo feature tags in Accept-Contact is refused (403)')
def _(t):
    target = group(t, 'video-field')
    regroup = group(t, 'video-regroup')
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[target, regroup])}, steps=[
        S.group_call('preconf', regroup),
        S.group_call('no-video-tag', target, headers={'Accept-Contact': [ICSI_AC]}),
        S.group_call('no-icsi', target, headers={'Accept-Contact': [VIDEO_AC]}),
    ])
    for name, item in (('no-video-tag', '3)a)'), ('no-icsi', '3)b)')):
        status = r.status(name)
        t.check(f'INVITE {name}', 'refused with 403 (Forbidden)', ref(V + f'9.2.1.4.2/p2/{item}'), status == 403, 403,
                f'{status} {mc_warnings(r.final(name))}')
    refusal(t, r, 'preconf', 'prearranged call INVITE for a group of preconfigured use only (video-regroup)',
            ('9.2.1.4.2/p2/5)b)',), 403, 167)


# ------------------------------------------------------------------------------
@case('MV.group.3', 'Offers without an MCVideo codec are refused with 488: prearranged, chat, re-INVITE, re-join')
def _(t):
    field, chat = group(t, 'video-field'), group(t, 'video-chat')
    bad = {'raw': BAD_CODEC}
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[field, chat]), 'B': dict(user='probe-b', affiliate=[field]),
                   'C': dict(user='probe-c', affiliate=[field])}, steps=[
        S.group_call('pre-bad', field, sdp=bad),
        S.group_call('chat-bad', chat, session_type='chat', sdp=bad),
        S.group_call('call', field),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5),
        S.expect('c-inv', 'INVITE', ua='C', timeout=5),
        S.wait(0.5),
        S.reinvite('re-bad', 'call', sdp={'omit_media': ['video']}),
        S.group_call('chat', chat, session_type='chat'),
        S.wait(0.3),
        S.reinvite('chat-re-bad', 'chat', sdp={'omit_media': ['video']}),
        S.bye('b-leaves', 'b-inv', ua='B'),
        S.wait(0.5),
        S.invite('rejoin-bad', vinfo(field), ua='B', uri='{{target:call}}', sdp=bad),
    ])
    refusal(t, r, 'pre-bad', 'prearranged INVITE whose video offers no MCVideo codec',
            ('9.2.1.3.1.1/p2/4)', '9.2.1.4.2/p2/2)'), 488)
    refusal(t, r, 'chat-bad', 'chat INVITE whose video offers no MCVideo codec',
            ('9.2.2.3.1.1/p2/4)', '9.2.2.4.1.1/p2/9)'), 488)
    t.check('prearranged call A, B, C', 'the call is set up (200)', 'TS 24.281 9.2.1.4.2', r.status('call') == 200,
            200, r.status('call'))
    refusal(t, r, 're-bad', 're-INVITE of a participant whose offer drops the video', ('9.2.1.3.1.3/p2/2)',), 488)
    refusal(t, r, 'chat-re-bad', 're-INVITE in a chat call whose offer drops the video', ('9.2.2.3.1.2/p2/2)',), 488,
            note='' if r.status('chat') == 200 else f'chat join answered {r.status("chat")}')
    refusal(t, r, 'rejoin-bad', 're-join INVITE to the session identity offering no MCVideo codec',
            ('9.2.1.4.5.1/p1/3)',), 488)


# ------------------------------------------------------------------------------
@case('MV.group.4', 'Joining and re-joining a prearranged call: 123, members invited, conference NOTIFY, refusals')
def _(t):
    field = group(t, 'video-field')
    bogus = f'sip:mcvideo@{t.lab.domain};mcptt-session=no-such-session'
    sub_info = [[VIDEO_INFO, S.info(None, field)]]
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[field]), 'B': dict(user='probe-b', affiliate=[field]),
                   'C': dict(user='probe-c', affiliate=[field]), 'N': 'probe-n'}, steps=[
        S.group_call('n-new', field, ua='N'),
        S.group_call('call', field),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5),
        S.expect('c-inv', 'INVITE', ua='C', timeout=5),
        S.expect('n-inv', 'INVITE', ua='N', timeout=1.5, absent=True),
        S.wait(0.5),
        S.subscribe('sub-bogus', 'conference', bogus, parts=sub_info, accept='application/conference-info+xml',
                    headers={'Accept-Contact': [ICSI_AC, VIDEO_AC]}),
        S.subscribe('sub', 'conference', '{{target:call}}', parts=sub_info, accept='application/conference-info+xml',
                    headers={'Accept-Contact': [ICSI_AC, VIDEO_AC]}),
        S.wait(1),
        S.bye('c-leaves', 'c-inv', ua='C'),
        S.wait(1),
        S.group_call('c-join', field, ua='C'),
        S.wait(1.5),
        S.group_call('n-join', field, ua='N'),
        S.invite('n-rejoin', vinfo(field), ua='N', uri='{{target:call}}'),
        S.bye('b-leaves', 'b-inv', ua='B'),
        S.wait(0.5),
        S.invite('rejoin-no-video-tag', vinfo(field), ua='B', uri='{{target:call}}',
                 headers={'Accept-Contact': [ICSI_AC]}),
        S.invite('rejoin-no-icsi', vinfo(field), ua='B', uri='{{target:call}}', headers={'Accept-Contact': [VIDEO_AC]}),
        S.invite('rejoin-unknown', vinfo(field), ua='B', uri=bogus),
        S.invite('rejoin', vinfo(field), ua='B', uri='{{target:call}}'),
        S.wait(0.5),
    ])
    a, c = t.lab.mcvideo_id('probe-a'), t.lab.mcvideo_id('probe-c')
    refusal(t, r, 'n-new', 'new call by a user not affiliated to the group', ('9.2.1.4.2/p2/13)*2',), 403, 120)
    t.check('prearranged call by A', 'the call is set up (200)', 'TS 24.281 9.2.1.4.2', r.status('call') == 200, 200,
            r.status('call'))
    invited = [n for n in ('b-inv', 'c-inv') if r.received(n)]
    stray = r.received('n-inv')
    t.check('prearranged call by A', 'the affiliated members (B, C) are invited, the unaffiliated member N is not',
            R('9.2.1.4.2/p2/13)g)i)'), len(invited) == 2 and stray is None, 'INVITE to B and C, none to N',
            f'invited {invited}, N {"invited" if stray else "not invited"}')
    # Conference event package
    refusal(t, r, 'sub-bogus', 'SUBSCRIBE to the conference event package of an unknown session identity',
            ('9.2.3.3/p2/2)',), 404, 137)
    t.check('SUBSCRIBE to the conference event package of the call', 'the session identity is resolved: 200 (OK)',
            R('9.2.3.3/p2/1)'), r.status('sub') == 200 and r.status('sub-bogus') == 404, '200 (and 404 for an '
            'unknown one)', (r.status('sub'), r.status('sub-bogus')))
    # C joins the ongoing call by the group identity
    join = r.final('c-join')
    t.check('C joins the ongoing call (INVITE to the group)', 'a 200 (OK) response', R('9.2.1.4.2/p2/14)h)',
            '9.2.1.4.2/p2/14)n)'), r.status('c-join') == 200, 200, r.status('c-join'))
    answer = sdp(join)
    t.check('C joins the ongoing call (INVITE to the group)', 'the 200 (OK) carries an SDP answer (video and media '
            'transmission control)', R('9.2.1.4.2/p2/14)i)'), 'm=video' in answer and 'm=application' in answer,
            'SDP answer', answer.replace('\r\n', ' ')[:200])
    t.check('C joins the ongoing call (INVITE to the group)', 'the 200 (OK) has warning 123 MCVideo session already '
            'exists', R('9.2.1.4.2/p2/14)j)'), 123 in codes(join), 123, mc_warnings(join))
    after = join['time'] - 0.2 if join else 0
    notes = [m for m in r.incoming(ua='A', method='NOTIFY', after=after)
             if CONFERENCE in [k for k, _ in parts(m)] and c in m['body']]
    t.check('C joins the ongoing call (INVITE to the group)', 'the subscriber A gets a conference NOTIFY naming the '
            'joined user C', R('9.2.1.4.2/p2/14)o)', '9.2.1.4.2/p2/14)p)', '9.2.3.4.1/p2/3)'), bool(notes),
            f'NOTIFY with {c}', f'{len(notes)} NOTIFY; all after the join: '
            f'{len(r.incoming(ua="A", method="NOTIFY", after=after))}', 'the subscription was cached: the NOTIFY of '
            'a later participant change reaches the subscriber')
    refusal(t, r, 'n-join', 'N (not affiliated) calls the group of the ongoing call', ('9.2.1.4.2/p2/14)a)*1',),
            403, 120)
    refusal(t, r, 'n-rejoin', 'N (not affiliated) re-joins by the session identity', ('9.2.1.4.5.1/p1/8)',), 403,
            120)
    refusal(t, r, 'rejoin-no-video-tag', 're-join without g.3gpp.mcvideo in Accept-Contact', ('9.2.1.4.5.1/p1/4)a)',),
            403)
    refusal(t, r, 'rejoin-no-icsi', 're-join without the MCVideo ICSI in Accept-Contact', ('9.2.1.4.5.1/p1/4)b)',),
            403)
    refusal(t, r, 'rejoin-unknown', 're-join to a session identity that does not exist', ('9.2.1.4.5.1/p1/2)',),
            404)
    t.check('B re-joins by the session identity', 'the re-join is answered 200', 'TS 24.281 9.2.1.4.5.1',
            r.status('rejoin') == 200, 200, r.status('rejoin'))
    t.check('SUBSCRIBE by A', 'plumbing: A is the subscriber', 'TS 24.281 9.2.3.4.1', a is not None, a, a)


# ------------------------------------------------------------------------------
@case('MV.group.5', 'Late entry of a member who affiliates during a call; removal of one who de-affiliates')
def _(t):
    field, chat = group(t, 'video-field'), group(t, 'video-chat')
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[field, chat]), 'B': dict(user='probe-b', affiliate=[field]),
                   'C': 'probe-c'}, steps=[
        S.group_call('call', field),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5),
        S.wait(0.5),
        affiliation('C', [field, chat], 'c-aff'),
        S.expect('c-late', 'INVITE', ua='C', timeout=6),
        S.wait(0.5),
        affiliation('B', [], 'b-deaff'),
        S.expect('b-bye', 'BYE', ua='B', timeout=6),
        S.group_call('chat-a', chat, session_type='chat'),
        S.group_call('chat-c', chat, ua='C', session_type='chat'),
        S.wait(0.5),
        affiliation('C', [field], 'c-deaff-chat'),
        S.wait(3),
    ])
    t.check('prearranged call A, B', 'set up (200)', 'TS 24.281 9.2.1.4.2', r.status('call') == 200, 200,
            r.status('call'))
    t.check('C affiliates to the group during the call', 'the controlling function invites C to the ongoing call',
            R('9.2.1.4.6/p1'), r.received('c-late') is not None and r.status('c-aff') == 200,
            'PUBLISH 200, INVITE to C', (r.status('c-aff'), r.received('c-late') and r.received('c-late')['line']))
    bye = r.received('b-bye')
    t.check('B de-affiliates from the group during the call', 'B is removed from the call with a BYE',
            R('9.2.1.4.4.3/p1'), bye is not None and bye['call_id'] == (r.received('b-inv') or {}).get('call_id'),
            'BYE in the dialog of the call', bye and bye['line'])
    chat_call = r.step('chat-c').get('call_id')
    byes = [m for m in r.incoming(ua='C', method='BYE') if m['call_id'] == chat_call]
    t.check('C de-affiliates from the chat group during its chat call', 'C is removed from the chat call with a BYE',
            R('9.2.2.4.3.3/p1'), r.status('chat-c') == 200 and bool(byes), 'chat join 200, BYE in its dialog',
            (r.status('chat-a'), r.status('chat-c'), len(byes)))


# ------------------------------------------------------------------------------
@case('MV.group.6', 'Prearranged call in emergency: emergency join, unauthorised re-INVITEs, imminent peril while '
      'in emergency (149, INFO), implicit affiliation')
def _(t):
    field = group(t, 'video-field')
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[field]), 'B': dict(user='probe-b', affiliate=[field]),
                   'N': dict(user='probe-n', affiliate=[field]), 'C': 'probe-c'}, steps=[
        S.group_call('call', field),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5),
        S.expect('n-inv', 'INVITE', ua='N', timeout=5),
        S.wait(0.5),
        call('c-emerg', field, ua='C', rp=RP['emergency'], emergency_ind='true', alert_ind='false'),
        S.expect('a-reinv', 'INVITE', ua='A', timeout=4, match='emergency-ind'),
        S.expect('b-reinv', 'INVITE', ua='B', timeout=4, match='emergency-ind'),
        S.wait(0.5),
        reinvite('n-cancel', 'n-inv', field, ua='N', emergency_ind='false'),
        reinvite('n-emerg', 'n-inv', field, ua='N', rp=RP['emergency'], emergency_ind='true', alert_ind='false'),
        reinvite('a-imm', 'call', field, rp=RP['emergency'], imminentperil_ind='true'),
        S.expect('a-info', 'INFO', ua='A', timeout=4),
        S.bye('c-leaves', 'c-emerg', ua='C'),
        S.wait(0.5),
        call('c-rejoin', field, ua='C', rp=RP['emergency']),
        S.bye('b-leaves', 'b-inv', ua='B'),
        S.wait(0.5),
        call('b-imm', field, ua='B', rp=RP['emergency'], imminentperil_ind='true'),
        S.expect('b-info', 'INFO', ua='B', timeout=4),
        reinvite('a-cancel', 'call', field, rp=RP['normal'], emergency_ind='false'),
        S.wait(0.5),
    ])
    t.check('prearranged call A, B, N', 'set up (200)', 'TS 24.281 9.2.1.4.2', r.status('call') == 200, 200,
            r.status('call'))
    emerg = r.final('c-emerg')
    t.check('C (not affiliated) joins with an emergency call request', 'C is implicitly affiliated and joins: 200 '
            'with warning 123', R('9.2.1.3.1.1/p2/6)', '9.2.1.4.2/p2/14)e)'),
            r.status('c-emerg') == 200 and 123 in codes(emerg), '200, 123', f'{r.status("c-emerg")} '
            f'{mc_warnings(emerg)}')
    re_a, re_b = r.received('a-reinv'), r.received('b-reinv')
    t.check('C (not affiliated) joins with an emergency call request', 'the other participants get re-INVITEs with '
            '<emergency-ind> "true"', R('9.2.1.4.2/p2/14)f)iii)C)'),
            all(m is not None and flag(m, 'emergency-ind') == 'true' for m in (re_a, re_b)),
            're-INVITE to A and B, emergency-ind true', [flags(m) if m else None for m in (re_a, re_b)])
    # N (no emergency rights) in the call
    m = r.final('n-cancel')
    t.check('N cancels the group emergency (not authorised)', 'refused with 403 (Forbidden)',
            R('9.2.1.4.7/p2/7)a)', '9.2.1.4.7/p2/7)d)'), r.status('n-cancel') == 403, 403,
            f'{r.status("n-cancel")} {mc_warnings(m)}')
    t.check('N cancels the group emergency (not authorised)', 'the 403 carries mcvideo-info with <emergency-ind> '
            '"true"', R('9.2.1.4.7/p2/7)b)'), flag(m, 'emergency-ind') == 'true', 'true', flags(m))
    m = r.final('n-emerg')
    t.check('N raises an emergency (not authorised)', 'refused with 403 (Forbidden)',
            R('9.2.1.4.7/p2/3)a)', '9.2.1.4.7/p2/3)b)'), r.status('n-emerg') == 403, 403,
            f'{r.status("n-emerg")} {mc_warnings(m)}')
    t.check('N raises an emergency (not authorised)', 'the 403 is that of clause 6.3.3.1.13: <emergency-ind> and '
            '<alert-ind> "false"', R('9.2.1.4.7/p2/3)a)'),
            flag(m, 'emergency-ind') == 'false' and flag(m, 'alert-ind') == 'false', 'false, false', flags(m))
    t.check('403 to N passed on by its participating function', 'the 403 reaches the client with its Warning and its '
            'mcvideo-info body', R('9.2.1.3.1.3/p4/1)', '9.2.1.3.1.3/p4/2)', '9.2.1.3.1.3/p4/3)', '9.2.1.3.1.3/p4/4)'),
            r.status('n-emerg') == 403 and bool(part(m, VIDEO_INFO)) and bool(mc_warnings(m)),
            '403 with Warning and mcvideo-info', f'{r.status("n-emerg")} {mc_warnings(m)} {flags(m)}')
    # A asks for imminent peril while the group is in emergency
    m = r.final('a-imm')
    t.check('A re-INVITE with imminent peril while the group is in emergency', '200 (OK) with warning 149 SIP INFO '
            'request pending', R('9.2.1.4.7/p3/7)'), r.status('a-imm') == 200 and 149 in codes(m), '200, 149',
            f'{r.status("a-imm")} {mc_warnings(m)}')
    info = r.received('a-info')
    t.check('A re-INVITE with imminent peril while the group is in emergency', 'after the ACK an INFO with '
            '<imminentperil-ind> "false" and <emergency-ind> "true"', R('9.2.1.4.7/p4'),
            info is not None and flag(info, 'imminentperil-ind') == 'false' and flag(info, 'emergency-ind') == 'true',
            'INFO imminentperil false, emergency true', flags(info) if info else None)
    m = r.final('c-rejoin')
    t.check('C, implicitly affiliated before, calls the group again without priority', 'accepted (the implicit '
            'affiliation was completed): 200, not 403/120', R('9.2.1.3.1.1/p4/7)'),
            r.status('c-rejoin') == 200, 200, f'{r.status("c-rejoin")} {mc_warnings(m)}')
    m = r.final('b-imm')
    t.check('B joins with imminent peril while the group is in emergency', '200 (OK) with warnings 123 and 149',
            R('9.2.1.4.2/p2/14)l)'), r.status('b-imm') == 200 and 149 in codes(m) and 123 in codes(m),
            '200, 123, 149', f'{r.status("b-imm")} {mc_warnings(m)}')
    info = r.received('b-info')
    t.check('B joins with imminent peril while the group is in emergency', 'after the ACK an INFO with '
            '<imminentperil-ind> "false" and <emergency-ind> "true"', R('9.2.1.4.2/p2/14)q)'),
            info is not None and flag(info, 'imminentperil-ind') == 'false' and flag(info, 'emergency-ind') == 'true',
            'INFO', flags(info) if info else None)
    t.check('A cancels the emergency (clean-up)', '200', 'TS 24.281 9.2.1.4.7', r.status('a-cancel') == 200, 200,
            r.status('a-cancel'))


# ------------------------------------------------------------------------------
@case('MV.group.7', 'Prearranged call priority refusals: unauthorised, invalid combinations, Resource-Priority; '
      'imminent peril re-INVITE')
def _(t):
    field = group(t, 'video-field')
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[field]), 'B': dict(user='probe-b', affiliate=[field]),
                   'N': dict(user='probe-n', affiliate=[field])}, steps=[
        call('n-emerg', field, ua='N', rp=RP['emergency'], emergency_ind='true', alert_ind='false'),
        call('n-imm', field, ua='N', rp=RP['imminent'], imminentperil_ind='true'),
        call('combo', field, rp=RP['emergency'], emergency_ind='true', alert_ind='false', imminentperil_ind='true'),
        call('rp-imm', field, rp=RP['imminent']),
        S.group_call('call', field),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5),
        S.expect('n-inv', 'INVITE', ua='N', timeout=5),
        S.wait(0.5),
        reinvite('re-combo', 'call', field, emergency_ind='true', alert_ind='false', imminentperil_ind='true'),
        reinvite('re-rp-emerg', 'call', field, rp=RP['emergency'], emergency_ind='false'),
        reinvite('re-rp-imm', 'call', field, rp=RP['imminent'], emergency_ind='false'),
        reinvite('n-imm-re', 'n-inv', field, ua='N', rp=RP['imminent'], imminentperil_ind='true'),
        reinvite('a-imm', 'call', field, rp=RP['imminent'], imminentperil_ind='true'),
        S.expect('b-imm-reinv', 'INVITE', ua='B', timeout=4, match='imminentperil-ind'),
        S.wait(0.5),
        reinvite('n-imm-cancel', 'n-inv', field, ua='N', rp=RP['normal'], imminentperil_ind='false'),
        reinvite('a-imm-cancel', 'call', field, rp=RP['normal'], imminentperil_ind='false'),
        S.wait(1),
        S.bye('b-leaves', 'b-inv', ua='B'),
        S.wait(0.5),
        call('b-imm-join', field, ua='B', rp=RP['imminent'], imminentperil_ind='true'),
        S.expect('a-imm-reinv', 'INVITE', ua='A', timeout=4, match='imminentperil-ind'),
        S.wait(0.5),
        reinvite('b-imm-cancel', 'b-imm-join', field, ua='B', rp=RP['normal'], imminentperil_ind='false'),
        S.wait(0.5),
        S.bye('a-end', 'call'),
        S.bye('b-end', 'b-imm-join', ua='B'),
        S.wait(1.5),
        # last: the server sets up a call for it (12)a) deviation); nothing follows that it could disturb
        call('rp-emerg', field, rp=RP['emergency']),
        S.wait(0.5),
    ])
    m = r.final('n-emerg')
    refusal(t, r, 'n-emerg', 'N (no emergency right) initiates an emergency group call',
            ('9.2.1.4.2/p2/10)a)', '9.2.1.4.2/p2/10)b)'), 403)
    t.check('N (no emergency right) initiates an emergency group call', 'the 403 of clause 6.3.3.1.13: <emergency-ind> '
            'and <alert-ind> "false"', R('9.2.1.4.2/p2/10)a)'),
            flag(m, 'emergency-ind') == 'false' and flag(m, 'alert-ind') == 'false', 'false, false', flags(m))
    m = r.final('n-imm')
    refusal(t, r, 'n-imm', 'N (no imminent peril right) initiates an imminent peril group call',
            ('9.2.1.4.2/p2/11)', '9.2.1.4.2/p2/11)b)'), 403)
    t.check('N (no imminent peril right) initiates an imminent peril group call', 'the 403 carries mcvideo-info with '
            '<imminentperil-ind> "false"', R('9.2.1.4.2/p2/11)a)'), flag(m, 'imminentperil-ind') == 'false', 'false',
            flags(m))
    refusal(t, r, 'combo', 'INVITE with <emergency-ind> and <imminentperil-ind> both "true" (invalid combination)',
            ('9.2.1.4.2/p2/4)',), 403, 150)
    refusal(t, r, 'rp-emerg', 'INVITE with the emergency Resource-Priority but no emergency indication (group not in '
            'emergency)', ('9.2.1.4.2/p2/12)a)',), 403)
    refusal(t, r, 'rp-imm', 'INVITE with the imminent peril Resource-Priority but no imminent peril indication '
            '(group not in imminent peril)', ('9.2.1.4.2/p2/12)b)',), 403)
    t.check('prearranged call A, B, N', 'set up (200)', 'TS 24.281 9.2.1.4.2', r.status('call') == 200, 200,
            r.status('call'))
    refusal(t, r, 're-combo', 're-INVITE with an invalid combination of indications', ('9.2.1.4.7/p2/2)',), 403, 150)
    refusal(t, r, 're-rp-emerg', 're-INVITE with the emergency Resource-Priority, no emergency indication, group not in '
            'emergency', ('9.2.1.4.7/p2/5)a)',), 403)
    refusal(t, r, 're-rp-imm', 're-INVITE with the imminent peril Resource-Priority, no imminent peril indication, '
            'group not in imminent peril', ('9.2.1.4.7/p2/5)b)',), 403)
    m = r.final('n-imm-re')
    refusal(t, r, 'n-imm-re', 'N (no imminent peril right) re-INVITE with imminent peril',
            ('9.2.1.4.7/p2/4)', '9.2.1.4.7/p2/4)b)'), 403)
    t.check('N (no imminent peril right) re-INVITE with imminent peril', 'the 403 carries <imminentperil-ind> "false"',
            R('9.2.1.4.7/p2/4)a)'), flag(m, 'imminentperil-ind') == 'false', 'false', flags(m))
    re_b = r.received('b-imm-reinv')
    t.check('A re-INVITE with imminent peril (group not in emergency)', '200, and the other participants get a '
            're-INVITE with <imminentperil-ind> "true" (clause 9.2.1.4.8)', R('9.2.1.4.7/p2/9)'),
            r.status('a-imm') == 200 and re_b is not None and flag(re_b, 'imminentperil-ind') == 'true',
            '200, re-INVITE to B imminentperil true', (r.status('a-imm'), flags(re_b) if re_b else None))
    m = r.final('n-imm-cancel')
    refusal(t, r, 'n-imm-cancel', 'N (no right) cancels the imminent peril state', ('9.2.1.4.8/p3/2)a)',
                                                                                    '9.2.1.4.8/p3/2)c)'), 403)
    value = flag(m, 'imminentperil-ind')
    t.check('N (no right) cancels the imminent peril state', 'the 403 carries mcvideo-info with <imminentperil-ind> '
            '"false"', R('9.2.1.4.8/p3/2)b)'), True if value == 'false' else ('remark' if value == 'true' else False),
            'false', flags(m), 'spec-defect candidate: the state stays "true" after an unauthorised cancellation; for '
            'the emergency case (9.2.1.4.7 7) b)) the 403 carries the state ("true"). A "true" here is a remark')
    t.check('A cancels imminent peril (clean-up)', '200', 'TS 24.281 9.2.1.4.8', r.status('a-imm-cancel') == 200, 200,
            r.status('a-imm-cancel'))
    re_a = r.received('a-imm-reinv')
    t.check('B joins the ongoing call with imminent peril (group not in imminent peril)', '200 with 123, and the '
            'other participants get a re-INVITE with <imminentperil-ind> "true"', R('9.2.1.4.2/p2/14)g)ii)B)'),
            r.status('b-imm-join') == 200 and re_a is not None and flag(re_a, 'imminentperil-ind') == 'true',
            '200, re-INVITE to A', (r.status('b-imm-join'), mc_warnings(r.final('b-imm-join')),
                                    flags(re_a) if re_a else None))


# ------------------------------------------------------------------------------
@case('MV.group.8', 'Emergency call with an emergency alert while the group is in imminent peril: the members\' '
      'INVITE carries the alert, the location and <imminentperil-ind> "false"')
def _(t):
    field = group(t, 'video-field')
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[field]), 'B': dict(user='probe-b', affiliate=[field])}, steps=[
        call('imm-call', field, rp=RP['imminent'], imminentperil_ind='true'),
        S.expect('b-imm', 'INVITE', ua='B', timeout=5),
        S.wait(0.5),
        S.bye('a-leaves', 'imm-call'),
        S.wait(1.5),
        call('em-call', field, rp=RP['emergency'], location=True, emergency_ind='true', alert_ind='true'),
        S.expect('b-em', 'INVITE', ua='B', timeout=5, match='emergency-ind'),
        S.wait(0.5),
        S.bye('a-leaves-2', 'em-call'),
        S.wait(1.5),
        call('imm-new', field, rp=RP['emergency'], imminentperil_ind='true'),
        S.expect('a-info', 'INFO', ua='A', timeout=4),
        S.wait(0.5),
        reinvite('cancel', 'imm-new', field, rp=RP['normal'], emergency_ind='false', alert_ind='false'),
        reinvite('imm-cancel', 'imm-new', field, rp=RP['normal'], imminentperil_ind='false'),
        S.wait(0.5),
    ])
    t.check('imminent peril call A, B (puts the group in imminent peril)', 'set up (200)', 'TS 24.281 9.2.1.4.2',
            r.status('imm-call') == 200, 200, r.status('imm-call'))
    m = r.received('b-em')
    t.check('A emergency call with an authorised alert', 'the call is set up (200)', 'TS 24.281 9.2.1.4.2',
            r.status('em-call') == 200, 200, f'{r.status("em-call")} {mc_warnings(r.final("em-call"))}')
    t.check('INVITE to member B', '<emergency-ind> "true", <alert-ind> "true" and the originator\'s location-info',
            R('9.2.1.4.1.1/p2/6)b)ii)'), m is not None and flag(m, 'emergency-ind') == 'true' and
            flag(m, 'alert-ind') == 'true' and bool(part(m, LOCATION_INFO)),
            'emergency true, alert true, location-info part', (flags(m), [k for k, _ in parts(m)]) if m else None)
    t.check('INVITE to member B', 'the group is still in imminent peril: <imminentperil-ind> "false"',
            R('9.2.1.4.1.1/p2/6)c)'), m is not None and flag(m, 'imminentperil-ind') == 'false', 'false',
            flags(m) if m else None, 'the group entered imminent peril with the first call; no cancellation was sent '
            'before the emergency call')
    m = r.final('imm-new')
    t.check('A starts a new call with imminent peril while the group is in emergency (no call)', '200 (OK) with '
            'warning 149', R('9.2.1.4.2/p8/5)'), r.status('imm-new') == 200 and 149 in codes(m), '200, 149',
            f'{r.status("imm-new")} {mc_warnings(m)}')
    info = r.received('a-info')
    t.check('A starts a new call with imminent peril while the group is in emergency (no call)', 'after the ACK an '
            'INFO with <imminentperil-ind> "false" and <emergency-ind> "true"', R('9.2.1.4.2/p13'),
            info is not None and flag(info, 'imminentperil-ind') == 'false' and flag(info, 'emergency-ind') == 'true',
            'INFO', flags(info) if info else None)
    t.check('clean-up', 'emergency and imminent peril cancelled', 'TS 24.281 9.2.1.4.7',
            r.status('cancel') == 200, 200, (r.status('cancel'), r.status('imm-cancel')))


# ------------------------------------------------------------------------------
@case('MV.group.9', 'Chat group calls: refusals, implicit affiliation, Resource-Priority correction, unauthorised '
      're-INVITEs, 149 with INFO, alert notifications')
def _(t):
    chat, field = group(t, 'video-chat'), group(t, 'video-field')
    regroup, closed = group(t, 'video-regroup'), group(t, 'video-closed')
    focus_contact = ('<sip:probe-a@{{ip}}:{{port}};transport=tcp>;+g.3gpp.mcvideo;'
                     '+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mcvideo";isfocus')
    ch = dict(session_type='chat')
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[chat, regroup]), 'B': dict(user='probe-b', affiliate=[chat]),
                   'N': dict(user='probe-n', affiliate=[chat]), 'C': dict(user='probe-c', affiliate=[field])}, steps=[
        S.rules('B', dict(method='INVITE', status=486, match=r'^INVITE (?!sip:mcvideo)')),
        S.group_call('no-video-tag', chat, session_type='chat', headers={'Accept-Contact': [ICSI_AC]}),
        S.group_call('no-icsi', chat, session_type='chat', headers={'Accept-Contact': [VIDEO_AC]}),
        S.group_call('isfocus', chat, session_type='chat', headers={'Contact': focus_contact}),
        S.bye('isfocus-end', 'isfocus'),
        S.wait(0.5),
        S.group_call('preconf', regroup, session_type='chat'),
        S.group_call('closed', closed, session_type='chat'),
        call('n-emerg', chat, ua='N', rp=RP['emergency'], emergency_ind='true', alert_ind='false', **ch),
        call('n-imm', chat, ua='N', rp=RP['imminent'], imminentperil_ind='true', **ch),
        call('combo', chat, rp=RP['emergency'], emergency_ind='true', alert_ind='false', imminentperil_ind='true', **ch),
        call('rp-emerg', chat, rp=RP['emergency'], **ch),
        S.bye('rp-emerg-end', 'rp-emerg'),
        call('rp-imm', chat, rp=RP['imminent'], **ch),
        S.bye('rp-imm-end', 'rp-imm'),
        S.wait(0.5),
        # C, not affiliated to the chat group, joins: implicit affiliation
        S.group_call('c-chat', chat, ua='C', session_type='chat'),
        S.group_call('n-chat', chat, ua='N', session_type='chat'),
        S.wait(0.5),
        # A joins with an emergency call and an alert, without Resource-Priority
        call('a-chat', chat, location=True, emergency_ind='true', alert_ind='true', **ch),
        S.wait(1.5),
        reinvite('re-combo', 'a-chat', chat, emergency_ind='true', alert_ind='false', imminentperil_ind='true', **ch),
        reinvite('n-cancel', 'n-chat', chat, ua='N', emergency_ind='false', **ch),
        reinvite('n-emerg-re', 'n-chat', chat, ua='N', rp=RP['emergency'], emergency_ind='true', alert_ind='false', **ch),
        reinvite('n-imm-re', 'n-chat', chat, ua='N', rp=RP['emergency'], imminentperil_ind='true', **ch),
        reinvite('c-imm', 'c-chat', chat, ua='C', rp=RP['emergency'], imminentperil_ind='true', **ch),
        S.expect('c-info', 'INFO', ua='C', timeout=4),
        S.bye('c-leaves', 'c-chat', ua='C'),
        S.wait(0.5),
        call('c-imm-join', chat, ua='C', rp=RP['emergency'], imminentperil_ind='true', **ch),
        S.expect('c-info-join', 'INFO', ua='C', timeout=4),
        S.wait(0.5),
        call('b-em-join', chat, ua='B', rp=RP['emergency'], location=True, emergency_ind='true', alert_ind='true', **ch),
        S.wait(1.5),
        S.bye('b-leaves', 'b-em-join', ua='B'),
        S.wait(0.5),
        reinvite('c-em-re', 'c-imm-join', chat, ua='C', location=True, emergency_ind='true',
                 alert_ind='true', **ch),
        S.wait(1.5),
        reinvite('a-cancel', 'a-chat', chat, rp=RP['emergency'], emergency_ind='false', alert_ind='false', **ch),
        S.wait(1.5),
        reinvite('rp-emerg-re', 'a-chat', chat, rp=RP['emergency'], emergency_ind='false', **ch),
        reinvite('rp-imm-re', 'a-chat', chat, rp=RP['imminent'], emergency_ind='false', **ch),
        reinvite('a-imm', 'a-chat', chat, imminentperil_ind='true', **ch),
        S.wait(1.5),
        reinvite('n-imm-cancel', 'n-chat', chat, ua='N', rp=RP['normal'], imminentperil_ind='false', **ch),
        reinvite('a-imm-cancel', 'a-chat', chat, rp=RP['imminent'], imminentperil_ind='false', **ch),
        S.wait(1.5),
        S.bye('c-leaves-2', 'c-imm-join', ua='C'),
        S.wait(0.5),
        call('c-imm-join2', chat, ua='C', imminentperil_ind='true', **ch),
        S.wait(1.5),
        reinvite('c-imm-cancel', 'c-imm-join2', chat, ua='C', rp=RP['normal'], imminentperil_ind='false', **ch),
        S.wait(0.5),
    ], timeout=400)
    refusal(t, r, 'no-video-tag', 'chat INVITE without g.3gpp.mcvideo in Accept-Contact', ('9.2.2.4.1.1/p2/2)a)',), 403)
    refusal(t, r, 'no-icsi', 'chat INVITE without the MCVideo ICSI in Accept-Contact', ('9.2.2.4.1.1/p2/2)b)',), 403)
    refusal(t, r, 'isfocus', 'chat INVITE whose Contact carries the isfocus media feature tag',
            ('9.2.2.4.1.1/p2/2)c)',), 403)
    refusal(t, r, 'preconf', 'chat INVITE for a group of preconfigured use only (video-regroup)',
            ('9.2.2.4.1.1/p2/2A)',), 403, 167, 'step 2A comes before the initial processing of 6.3.5.2 (step 4)')
    # Step 4 (clause 6.3.5.2 p3 5)b)) refuses a non-member before the affiliation check of step 5: 116. The 120 of
    # step 5 b) (a member not eligible: a group controlled elsewhere) is MV.xs.14 on the cross-server lab.
    refusal(t, r, 'closed', 'chat INVITE by a user not a member of video-closed', ('9.2.2.4.1.1/p2/4)',), 403, 116)
    m = r.final('n-emerg')
    refusal(t, r, 'n-emerg', 'N (no emergency right) joins the chat group with an emergency call',
            ('9.2.2.4.1.1/p2/6)a)', '9.2.2.4.1.1/p2/6)b)'), 403)
    t.check('N (no emergency right) joins the chat group with an emergency call', 'the 403 of clause 6.3.3.1.13: '
            '<emergency-ind> and <alert-ind> "false"', R('9.2.2.4.1.1/p2/6)a)'),
            flag(m, 'emergency-ind') == 'false' and flag(m, 'alert-ind') == 'false', 'false, false', flags(m))
    m = r.final('n-imm')
    refusal(t, r, 'n-imm', 'N (no imminent peril right) joins with imminent peril',
            ('9.2.2.4.1.1/p2/7)', '9.2.2.4.1.1/p2/7)b)'), 403)
    t.check('N (no imminent peril right) joins with imminent peril', 'the 403 carries <imminentperil-ind> "false"',
            R('9.2.2.4.1.1/p2/7)a)'), flag(m, 'imminentperil-ind') == 'false', 'false', flags(m))
    m = r.final('n-emerg-re')
    t.check('403 to N\'s re-INVITE passed on by its participating function', 'the 403 reaches the client with its '
            'mcvideo-info body and Warning', R('9.2.2.3.1.2/p4/1)', '9.2.2.3.1.2/p4/2)', '9.2.2.3.1.2/p4/3)',
                                               '9.2.2.3.1.2/p4/4)'),
            r.status('n-emerg-re') == 403 and bool(part(m, VIDEO_INFO)) and bool(mc_warnings(m)),
            '403 with Warning and mcvideo-info', f'{r.status("n-emerg-re")} {mc_warnings(m)} {flags(m)}')
    refusal(t, r, 'combo', 'chat INVITE with an invalid combination of indications', ('9.2.2.4.1.1/p2/3)',), 403, 150)
    refusal(t, r, 'rp-emerg', 'chat INVITE with the emergency Resource-Priority but no emergency indication',
            ('9.2.2.4.1.1/p2/8)a)',), 403)
    refusal(t, r, 'rp-imm', 'chat INVITE with the imminent peril Resource-Priority but no imminent peril indication',
            ('9.2.2.4.1.1/p2/8)b)',), 403)
    t.check('C (not affiliated to video-chat) joins the chat group', 'C is implicitly affiliated and joins: 200',
            R('9.2.2.3.1.1/p2/6)', '9.2.2.3.1.1/p4/6)', '9.2.2.4.1.1/p2/5)a)', '9.2.2.4.1.1/p2/12)'),
            r.status('c-chat') == 200, 200, f'{r.status("c-chat")} {mc_warnings(r.final("c-chat"))}')
    # Resource-Priority correction of an emergency join without Resource-Priority
    seen = correction(r, 'A', sent_time(r, 'a-chat'))
    t.check('A joins with an emergency call without Resource-Priority', 'the controlling function starts the '
            'Resource-Priority correction (reliable 183, then UPDATE with the emergency value)',
            R('9.2.2.4.1.1/p2/13)a)', '9.2.2.4.1.1/p2/13)a)i)'), bool(seen), '183 Require 100rel / UPDATE',
            f'{seen}; final {r.status("a-chat")}')
    updated = any(s_.startswith('UPDATE') and RP['emergency'] in s_ for s_ in seen)
    t.check('A joins with an emergency call without Resource-Priority', 'an UPDATE with Resource-Priority '
            f'{RP["emergency"]} reaches A, the call proceeds', R('9.2.2.4.1.1/p2/13)a)ii)', '9.2.2.4.1.1/p2/13)a)iii)'),
            True if updated else ('unchecked' if seen else False), f'UPDATE RP={RP["emergency"]}', seen,
            'unchecked when only the reliable 183 came: the crafted UA sends no PRACK' if seen and not updated else '')
    m = r.final('n-cancel')
    refusal(t, r, 'n-cancel', 'N cancels the chat group emergency (not authorised)',
            ('9.2.2.4.1.2/p2/5)a)', '9.2.2.4.1.2/p2/5)d)'), 403)
    t.check('N cancels the chat group emergency (not authorised)', 'the 403 carries <emergency-ind> "true"',
            R('9.2.2.4.1.2/p2/5)b)'), flag(m, 'emergency-ind') == 'true', 'true', flags(m))
    m = r.final('n-emerg-re')
    refusal(t, r, 'n-emerg-re', 'N raises an emergency in the chat call (not authorised)',
            ('9.2.2.4.1.2/p2/3)a)', '9.2.2.4.1.2/p2/3)b)'), 403)
    t.check('N raises an emergency in the chat call (not authorised)', 'the 403 of clause 6.3.3.1.13: <emergency-ind> '
            'and <alert-ind> "false"', R('9.2.2.4.1.2/p2/3)a)'),
            flag(m, 'emergency-ind') == 'false' and flag(m, 'alert-ind') == 'false', 'false, false', flags(m))
    m = r.final('n-imm-re')
    refusal(t, r, 'n-imm-re', 'N re-INVITE with imminent peril in the chat call (not authorised)',
            ('9.2.2.4.1.3/p2/1)', '9.2.2.4.1.3/p2/1)b)'), 403)
    t.check('N re-INVITE with imminent peril in the chat call (not authorised)', 'the 403 carries <imminentperil-ind> '
            '"false"', R('9.2.2.4.1.3/p2/1)a)'), flag(m, 'imminentperil-ind') == 'false', 'false', flags(m))
    m = r.final('c-imm')
    t.check('C re-INVITE with imminent peril while the chat group is in emergency', '200 with warning 149',
            R('9.2.2.4.1.2/p2+2/13)'), r.status('c-imm') == 200 and 149 in codes(m), '200, 149',
            f'{r.status("c-imm")} {mc_warnings(m)}')
    info = r.received('c-info')
    t.check('C re-INVITE with imminent peril while the chat group is in emergency', 'after the ACK an INFO with '
            '<imminentperil-ind> "false", <emergency-ind> "true"', R('9.2.2.4.1.2/p3'),
            info is not None and flag(info, 'imminentperil-ind') == 'false' and flag(info, 'emergency-ind') == 'true',
            'INFO', flags(info) if info else None)
    m = r.final('c-imm-join')
    t.check('C joins with imminent peril while the chat group is in emergency', '200 with warning 149',
            R('9.2.2.4.1.1/p2/22)'), r.status('c-imm-join') == 200 and 149 in codes(m), '200, 149',
            f'{r.status("c-imm-join")} {mc_warnings(m)}')
    info = r.received('c-info-join')
    t.check('C joins with imminent peril while the chat group is in emergency', 'after the ACK an INFO with '
            '<imminentperil-ind> "false", <emergency-ind> "true"', R('9.2.2.4.1.1/p3'),
            info is not None and flag(info, 'imminentperil-ind') == 'false' and flag(info, 'emergency-ind') == 'true',
            'INFO', flags(info) if info else None)

    def alert_messages(ua, after, value='true'):
        return [m for m in r.incoming(ua=ua, method='MESSAGE', after=after)
                if flag(m, 'alert-ind') == value and flag(m, 'emergency-ind') == value]
    after = sent_time(r, 'b-em-join')
    got = [m for m in alert_messages('A', after) + alert_messages('C', after) if part(m, LOCATION_INFO)]
    t.check('B joins with a new emergency and an authorised alert (group already in emergency)', 'the other affiliated '
            'members get a MESSAGE with <emergency-ind>, <alert-ind> "true" and the location-info',
            R('9.2.2.4.1.1/p2/13)b)i)B)'), r.status('b-em-join') == 200 and bool(got), 'MESSAGE with location to A/C',
            f'join {r.status("b-em-join")}; {len(got)} MESSAGE(s) with alert and location')
    after = sent_time(r, 'c-em-re')
    got = [m for m in alert_messages('B', after) + alert_messages('A', after) if part(m, LOCATION_INFO)]
    t.check('C re-INVITE with a new emergency and an authorised alert (group already in emergency)', 'the other '
            'affiliated members get a MESSAGE with <alert-ind> "true" and the location-info',
            R('9.2.2.4.1.2/p2/4)b)iii)B)'), r.status('c-em-re') == 200 and bool(got), 'MESSAGE with location to B/A',
            f're-INVITE {r.status("c-em-re")}; {len(got)} MESSAGE(s)')
    refusal(t, r, 're-combo', 'chat re-INVITE with an invalid combination of indications', ('9.2.2.4.1.2/p2/2)',),
            403, 150)
    seen = correction(r, 'C', sent_time(r, 'c-em-re'))
    t.check('C re-INVITE with an emergency without Resource-Priority', 'Resource-Priority correction (reliable 183 / '
            f'UPDATE with {RP["emergency"]})', R('9.2.2.4.1.2/p2/4)a)', '9.2.2.4.1.2/p2/4)a)i)', '9.2.2.4.1.2/p2/4)a)ii)'),
            bool(seen), 'UPDATE', f'{seen}; final {r.status("c-em-re")}')
    seen = correction(r, 'A', sent_time(r, 'a-cancel'))
    t.check('A cancels emergency and alert with the emergency Resource-Priority', 'Resource-Priority correction to '
            'the normal value (reliable 183 / UPDATE)', R('9.2.2.4.1.2/p2/6)a)', '9.2.2.4.1.2/p2/6)a)i)',
                                                         '9.2.2.4.1.2/p2/6)a)ii)'), bool(seen), 'UPDATE', seen)
    after = sent_time(r, 'a-cancel')
    got = [m for m in r.incoming(ua='B', method='MESSAGE', after=after)
           if flag(m, 'emergency-ind') == 'false' and flag(m, 'alert-ind') == 'false']
    t.check('A cancels emergency and alert', 'B (affiliated, not joined) gets a MESSAGE with <emergency-ind> and '
            '<alert-ind> "false"', R('9.2.2.4.1.2/p2/6)f)iii)'), r.status('a-cancel') == 200 and bool(got),
            '200, MESSAGE to B', f'{r.status("a-cancel")}; '
            f'{[flags(m) for m in r.incoming(ua="B", method="MESSAGE", after=after)]}')
    refusal(t, r, 'rp-emerg-re', 'chat re-INVITE with the emergency Resource-Priority, no emergency request, group '
            'not in emergency', ('9.2.2.4.1.2/p2+2/4)',), 403)
    refusal(t, r, 'rp-imm-re', 'chat re-INVITE with the imminent peril Resource-Priority, no imminent peril request, '
            'group not in imminent peril', ('9.2.2.4.1.2/p2+2/4)b)',), 403)
    seen = correction(r, 'A', sent_time(r, 'a-imm'))
    t.check('A re-INVITE with imminent peril without Resource-Priority', 'Resource-Priority correction (reliable '
            '183 / UPDATE with the imminent peril value)', R('9.2.2.4.1.3/p2/2)a)', '9.2.2.4.1.3/p2/2)a)i)',
                                                            '9.2.2.4.1.3/p2/2)a)ii)', '9.2.2.4.1.3/p2/2)a)iii)'),
            bool(seen), f'UPDATE RP={RP["imminent"]}', f'{seen}; final {r.status("a-imm")}')
    m = r.final('n-imm-cancel')
    refusal(t, r, 'n-imm-cancel', 'N cancels the chat group imminent peril (not authorised)',
            ('9.2.2.4.1.3/p2/3)a)', '9.2.2.4.1.3/p2/3)b)ii)'), 403)
    value = flag(m, 'imminentperil-ind')
    t.check('N cancels the chat group imminent peril (not authorised)', 'the 403 carries <imminentperil-ind> '
            '"false"', R('9.2.2.4.1.3/p2/3)b)i)'), True if value == 'false' else ('remark' if value == 'true' else False),
            'false', flags(m), 'spec-defect candidate, as in MV.group.7: the state stays "true"; "true" is a remark')
    seen = correction(r, 'A', sent_time(r, 'a-imm-cancel'))
    t.check('A cancels imminent peril with the imminent peril Resource-Priority', 'Resource-Priority correction to '
            'the normal value (reliable 183 / UPDATE)', R('9.2.2.4.1.3/p2/4)a)', '9.2.2.4.1.3/p2/4)a)i)',
                                                         '9.2.2.4.1.3/p2/4)a)ii)'), bool(seen), 'UPDATE',
            f'{seen}; final {r.status("a-imm-cancel")}')
    seen = correction(r, 'C', sent_time(r, 'c-imm-join2'))
    t.check('C joins with imminent peril without Resource-Priority', 'Resource-Priority correction (reliable 183 / '
            'UPDATE with the imminent peril value)', R('9.2.2.4.1.1/p2/14)a)', '9.2.2.4.1.1/p2/14)a)i)',
                                                       '9.2.2.4.1.1/p2/14)a)ii)', '9.2.2.4.1.1/p2/14)a)iii)'),
            bool(seen), f'UPDATE RP={RP["imminent"]}', f'{seen}; final {r.status("c-imm-join2")}')


# ------------------------------------------------------------------------------
@case('MV.group.10', 'Member answers: reliable 183 Unconfirmed (PRACK), refusal relayed, manual commencement')
def _(t):
    field = group(t, 'video-field')
    unconfirmed = {'status': 183, 'headers': {'Require': '100rel', 'RSeq': '1', 'P-Answer-State': 'Unconfirmed'}}
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[field]), 'B': dict(user='probe-b', affiliate=[field])}, steps=[
        S.rules('B', dict(method='INVITE', provisional=[unconfirmed], delay=4, status=200)),
        S.group_call('call', field, timeout=12),
        S.expect('b-inv', 'INVITE', ua='B', timeout=2),
        S.expect('b-prack', 'PRACK', ua='B', timeout=4),
        S.wait(1),
    ])
    prack = r.received('b-prack')
    t.check('B answers the invitation with a reliable 183 P-Answer-State Unconfirmed', 'the controlling function sends '
            'a PRACK', R('9.2.1.4.1.1/p3/1)'), prack is not None, 'PRACK to B', prack and prack['line'])
    final = r.final('call')
    b_ok = [m for m in r.messages if m['ua'] == 'B' and m['dir'] == 'out' and not m['request'] and m['status'] == 200
            and m['cseq_method'] == 'INVITE']
    early = final is not None and final['status'] == 200 and (not b_ok or final['time'] < b_ok[0]['time'])
    state = header(final, 'P-Answer-State')
    t.check('B answers Unconfirmed (no TNG1)', 'A gets its 200 (OK) before B\'s 200, with P-Answer-State "Unconfirmed" '
            'and an SDP answer', R('9.2.1.4.2/p3/1)', '9.2.1.4.2/p3/3)', '9.2.1.4.2/p3/4)', '9.2.1.4.2/p3/8)'),
            True if early and state == 'Unconfirmed' and 'm=video' in sdp(final) else
            ('remark' if r.status('call') == 200 and b_ok else False),
            '200 before B answers, P-Answer-State Unconfirmed', f'{r.status("call")} at '
            f'{final["time"] if final else None}, B 200 at {b_ok[0]["time"] if b_ok else None}, P-Answer-State '
            f'{state!r}', 'the paragraph applies when local policy indicates support for media buffering; a server '
            'that waits for the member\'s 200 (no media buffering) is a remark')

    r2 = t.run(uas={'A': dict(user='probe-a', affiliate=[field]), 'B': dict(user='probe-b', affiliate=[field])}, steps=[
        S.rules('B', dict(method='INVITE', status=486, warning='399 probe-b "busy for the probe"')),
        S.group_call('call', field),
        S.expect('b-inv', 'INVITE', ua='B', timeout=2),
    ])
    t.check('the only invited member refuses with 486 (no TNG1)', 'A gets a final error response (no 200)',
            R('9.2.1.4.2/p12/1)'), r2.received('b-inv') is not None and (r2.status('call') or 0) >= 300,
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
            'commencement, 6.3.2.2.6.2 step 5)', R('9.2.1.3.2/p2/8)'), m is not None and
            header(m, 'Answer-Mode').strip().lower().startswith('manual'), 'Answer-Mode: Manual',
            m and header(m, 'Answer-Mode'))


# ------------------------------------------------------------------------------
@case('MV.group.11', 'Remote change of the selected group: 155, 167, ICSI, error forwarded')
def _(t):
    field, regroup = group(t, 'video-field'), group(t, 'video-regroup')
    ac = {'Accept-Contact': [ICSI_AC, VIDEO_AC]}

    def selection(name, ua, target_group, to, kind='request', headers=None, outcome=True):
        ext = (f'<anyExt><{kind}-type>group-selection-change-{kind}</{kind}-type>'
               + ('<selected-group-change-outcome>success</selected-group-change-outcome>'
                  if kind == 'response' and outcome else '') + '</anyExt>')
        return S.message(name, [[VIDEO_INFO, S.info(None, target_group, extra=ext)],
                                ['application/resource-lists+xml', S.lists([to])]], ua=ua, headers=headers or ac)
    b, a, c = (t.lab.mcvideo_id(x) for x in ('probe-b', 'probe-a', 'probe-c'))
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[field]), 'B': dict(user='probe-b', affiliate=[field])}, steps=[
        selection('req', 'A', field, b),
        selection('req-unreg', 'A', field, c),
        selection('resp-preconf', 'B', regroup, a, kind='response'),
        selection('resp-no-icsi', 'B', field, a, kind='response', headers={'Accept-Contact': [VIDEO_AC]}),
        S.rules('A', dict(method='MESSAGE', status=486, match='group-selection-change-response')),
        selection('resp-refused', 'B', field, a, kind='response'),
        S.wait(0.5),
    ])
    refusal(t, r, 'req', 'A (no <RemoteGroupSelectionURIList>) asks to change B\'s selected group',
            ('9.2.4.3.1/p1/3)a)+2i)',), 403, 155)
    refusal(t, r, 'req-unreg', 'A (no <RemoteGroupSelectionURIList>) asks to change the selected group of C, not '
            'logged on', ('9.2.4.3.1/p1/3)a)+2i)',), 403, 155,
            'the originating participating function authorises the requester before anything is sent to the target')
    refusal(t, r, 'resp-preconf', 'group selection change response naming a group of preconfigured use only',
            ('9.2.4.4/p2/2A)',), 403, 167)
    refusal(t, r, 'resp-no-icsi', 'group selection change MESSAGE without the MCVideo ICSI in Accept-Contact',
            ('9.2.4.4/p2/2)',), 403)
    relayed = [m for m in r.incoming(ua='A', method='MESSAGE') if 'group-selection-change-response' in m['body']]
    t.check('A refuses the relayed group selection change response with 486', 'the error response is forwarded to the '
            'sender B', R('9.2.4.4/p4'), bool(relayed) and r.status('resp-refused') == 486, '486 to B',
            f'relayed {len(relayed)}, B got {r.status("resp-refused")}')


# ------------------------------------------------------------------------------
@case('MV.group.12', 'In-progress imminent peril state cancel MESSAGE: 141, not affiliated, ICSI, not authorised')
def _(t):
    field = group(t, 'video-field')
    ac = {'Accept-Contact': [ICSI_AC, VIDEO_AC]}

    def cancel(name, ua, headers=None):
        return S.message(name, [[VIDEO_INFO, vinfo(field, None, imminentperil_ind='false')]], ua=ua,
                         headers=headers or ac)
    r = t.run(uas={'A': 'probe-a', 'N': dict(user='probe-n', affiliate=[field]),
                   'C': dict(user='probe-c', authorize=False)}, steps=[
        cancel('unbound', 'C'),
        cancel('not-affiliated', 'A'),
        cancel('no-icsi', 'N', headers={'Accept-Contact': [VIDEO_AC]}),
        cancel('unauthorised', 'N'),
    ])
    refusal(t, r, 'unbound', 'cancel from a user without service authorisation (no binding)',
            ('9.2.5.3.1.1/p1/3)',), 404, 141)
    refusal(t, r, 'not-affiliated', 'cancel from a user not affiliated to the group', ('9.2.5.3.1.1/p1/4)',), 403)
    refusal(t, r, 'no-icsi', 'cancel without the MCVideo ICSI in Accept-Contact', ('9.2.5.4.1.1/p1/2)',), 403)
    refusal(t, r, 'unauthorised', 'cancel from a user without <allow-cancel-imminent-peril> (N)',
            ('9.2.5.4.1.1/p1/3)',), 403)


# ==============================================================================
# The "ext" cases (MV_PROBE.md, mcv_ext.py): extra probe users and groups of mcv_lab.py EXT_USERS / EXT_GROUPS.
import mcv_ext as X  # noqa: E402


# ------------------------------------------------------------------------------
@case('MV.group.13', 'N6: a user at <MaxSimultaneousCallsN6> 1 is refused another group call with 486 and warning 103 '
                     '(prearranged, chat, ad hoc)')
def _(t):
    ext, ext2, chat = X.G(t, 'video-ext'), X.G(t, 'video-ext2'), X.G(t, 'video-extchat')
    b = t.lab.mcvideo_id('probe-b')
    r = t.run(uas={'L': X.U('probe-l', affiliate=[ext, ext2]), 'B': X.U('probe-b', affiliate=[ext, ext2])}, steps=[
        S.group_call('first', ext, ua='L'),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5),
        S.wait(0.5),
        S.group_call('second', ext2, ua='L'),
        S.group_call('chat', chat, ua='L', session_type='chat'),
        S.adhoc_call('adhoc', [b], ua='L'),
        S.wait(0.5),
        S.bye('end', 'first', ua='L'),
        S.wait(1),
        S.group_call('after', ext2, ua='L'),
        S.expect('b-inv2', 'INVITE', ua='B', timeout=5),
        S.wait(0.5),
    ])
    step = 'probe-l (N6 1) in a group call on video-ext'
    t.check(step, 'plumbing: the first call is set up (200)', 'TS 24.281 9.2.1.3.1.1', r.status('first') == 200, 200,
            X.show(r.final('first')))
    X.refusal(t, r, 'second', 'probe-l (N6 1, in a call) calls video-ext2', X.R('9.2.1.3.1.1/p2/5)',
                                                                             '9.2.1.3.1.1/p2/5)#2'), 486, 103)
    X.refusal(t, r, 'chat', 'probe-l (N6 1, in a call) joins the chat group video-extchat',
              X.R('9.2.2.3.1.1/p2/5)', '9.2.2.3.1.1/p2/5)#2'), 486, 103)
    X.refusal(t, r, 'adhoc', 'probe-l (N6 1, in a call) starts an ad hoc group call',
              X.R('22.3.2.1.1/p2/6)', '22.3.2.1.1/p2/6)#2'), 486, 103,
              'TS 24.281 clause 22.3.2.1.1 step 6 counts the ad hoc group call like any group call')
    t.check('probe-l left its call', 'a new group call is accepted again (the limit counts the calls in progress)',
            X.R('9.2.1.3.1.1/p2/5)'), r.status('after') == 200, 200, X.show(r.final('after')))


# ------------------------------------------------------------------------------
@case('MV.group.14', 'N2: an implicit affiliation beyond <MaxAffiliationsN2> 3 is refused with 486 and warning 102')
def _(t):
    ext, ext2, ext3 = X.G(t, 'video-ext'), X.G(t, 'video-ext2'), X.G(t, 'video-ext3')
    chat, noperil, recv = X.G(t, 'video-extchat'), X.G(t, 'video-noperil'), X.G(t, 'video-recv')
    r = t.run(uas={'L': X.U('probe-l', affiliate=[ext, ext2, ext3]), 'B': X.U('probe-b', affiliate=[recv, noperil])},
              steps=[
        S.group_call('chat', chat, ua='L', session_type='chat'),
        X.alert_message('alert', noperil, ua='L'),
        S.wait(0.5),
        X.alert_message('alert-cancel', noperil, ua='L', alert=False, location=False),
        X.call('em', recv, ua='L', emergency=True, rp=X.RP_EMERGENCY),
        S.wait(1),
        X.reinvite('em-cancel', 'em', ua='L', group=recv, emergency=False),
        S.wait(0.5),
        S.bye('em-bye', 'em', ua='L'),
        S.wait(0.5),
    ])
    X.refusal(t, r, 'chat', 'probe-l (3 affiliations, N2 3) joins the chat group video-extchat (implicit affiliation)',
              X.R('9.2.2.3.1.1/p2/7)', '8.2.2.2.12/p2/9)', '8.2.2.2.12/p2/10)'), 486, 102,
              'the candidate list (3 + 1 groups) exceeds N2: reduced or discarded, the implicit affiliation fails')
    X.refusal(t, r, 'alert', 'probe-l (3 affiliations, N2 3) sends an emergency alert on video-noperil (implicit '
              'affiliation)', X.R('11.2.2.1/p1/4)'), 486, 102)
    status = r.status('em')
    t.check('probe-l (3 affiliations, N2 3) makes an emergency group call on video-recv (implicit affiliation)',
            'refused with 486 and warning 102, or (NOTE 5, local policy) accepted beyond N2',
            X.R('9.2.1.3.1.1/p2/7)'),
            True if status == 486 and 102 in X.codes(r.final('em')) else ('remark' if status == 200 else False),
            '486 with warning 102 (or 200: NOTE 5 exception)', X.show(r.final('em')),
            'NOTE 5 lets the participating function allow an authorised emergency call beyond N2 by local policy; '
            'the server does (src/server/affiliation.cpp:27-38): a 200 is a remark, the 486 is not reachable with an '
            'authorised priority call')


# ------------------------------------------------------------------------------
@case('MV.group.15', 'Acknowledged group call (TNG1, required member probe-b): 200 after the required member, abandon '
                     'on its refusal or on TNG1 expiry (480, 112)')
def _(t):
    ack = X.G(t, 'video-ack')
    a = t.lab.mcvideo_id('probe-a')
    uas = {'A': X.U('probe-a', affiliate=[ack]), 'B': X.U('probe-b', affiliate=[ack]),
           'C': X.U('probe-c', affiliate=[ack])}
    r = t.run(uas=uas, steps=[
        S.rules('B', dict(method='INVITE', match=X.INITIAL, provisional=[180], delay=2.0, status=200)),
        S.group_call('call', ack, wait='none'),
        S.expect('c-inv', 'INVITE', ua='C', timeout=4),
        S.wait(0.3),
        S.subscribe('c-sub', 'conference', '{{target:c-inv}}', ua='C', parts=[[VIDEO_INFO, S.info(None, ack)]],
                    accept='application/conference-info+xml', headers=X.AC),
        S.expect('b-inv', 'INVITE', ua='B', timeout=4),
        dict(do='await', ua='A', of='call', timeout=8),
        S.wait(1.5),
    ])
    final = r.final('call')
    b_ok = [m for m in r.messages if m['ua'] == 'B' and m['dir'] == 'out' and not m['request'] and m['status'] == 200
            and m['cseq_method'] == 'INVITE']
    c_ok = [m for m in r.messages if m['ua'] == 'C' and m['dir'] == 'out' and not m['request'] and m['status'] == 200
            and m['cseq_method'] == 'INVITE']
    step = 'the required member B answers 2 s after C (TNG1 3 s running)'
    after_b = bool(final and b_ok and final['status'] == 200 and final['time'] >= b_ok[0]['time'])
    t.check(step, 'A\'s 200 (OK) is sent only after the required member\'s 200 (OK), not on C\'s',
            X.R('9.2.1.4.2/p6/2)', '9.2.1.4.2/p6/6)'), after_b, '200 after B\'s 200',
            f'A {r.status("call")} at {final and final["time"]:.3f}; B 200 at {b_ok and b_ok[0]["time"]}; '
            f'C 200 at {c_ok and c_ok[0]["time"]}' if final else None)
    t.check(step, 'the 200 (OK) carries an SDP answer to A\'s offer', X.R('9.2.1.4.2/p6/4)'),
            after_b and 'm=video' in sdp(final) and 'm=application' in sdp(final), 'SDP answer',
            sdp(final).replace('\r\n', ' ')[:160] if final else None)
    notes = [m for m in r.incoming(ua='C', method='NOTIFY', after=final['time'] - 0.2 if final else 0)
             if CONFERENCE in [k for k, _ in parts(m)] and a in m['body']]
    t.check(step, 'C (joined, subscribed to the conference state before A was answered) gets a NOTIFY naming A',
            X.R('9.2.1.4.2/p6/7)', '9.2.1.4.2/p6/8)'), r.status('c-sub') == 200 and bool(notes),
            'SUBSCRIBE 200, then a NOTIFY with A', f'SUBSCRIBE {r.status("c-sub")}, {len(notes)} NOTIFY naming A')

    r2 = t.run(uas=uas, steps=[
        S.rules('B', dict(method='INVITE', match=X.INITIAL, delay=0.5, status=486,
                          warning='399 probe-b "busy for the probe"')),
        S.group_call('call', ack, timeout=8),
        S.expect('c-inv', 'INVITE', ua='C', timeout=4),
        S.expect('c-bye', 'BYE', ua='C', timeout=4),
        S.wait(0.5),
    ])
    step = 'the required member B refuses with 486 while TNG1 runs (action: abandon)'
    X.refusal(t, r2, 'call', step, X.R('9.2.1.4.2/p10'), 486, 112,
              'TS 24.281 clause 6.3.3.3: the required member\'s final response (486) is forwarded with warning 112')
    t.check(step, 'C, already joined, is released (BYE)', 'TS 24.281 6.3.3.3', r2.received('c-bye') is not None,
            'BYE at C', r2.received('c-bye') and r2.received('c-bye')['line'])

    r3 = t.run(uas=uas, steps=[
        S.rules('B', dict(method='INVITE', match=X.INITIAL, provisional=[180], status=None)),
        S.group_call('call', ack, timeout=10),
        S.expect('b-inv', 'INVITE', ua='B', timeout=4),
        S.expect('b-cancel', 'CANCEL', ua='B', timeout=4),
        S.wait(0.5),
    ])
    step = 'the required member B never answers: TNG1 (3 s) expires (action: abandon)'
    sent = r3.sent('call')
    final = r3.final('call')
    elapsed = final['time'] - sent['time'] if final and sent else None
    X.refusal(t, r3, 'call', step, X.R('9.2.1.4.2/p9'), 480, 112,
              f'answered {elapsed:.1f} s after the INVITE (TNG1 3 s)' if elapsed else '')
    t.check(step, 'the pending invitation of B is cancelled (CANCEL)', 'TS 24.281 6.3.3.3',
            r3.received('b-cancel') is not None, 'CANCEL at B', r3.received('b-cancel') is not None)

    ackmax = X.G(t, 'video-ackmax')
    r4 = t.run(uas={'A': X.U('probe-a', affiliate=[ackmax]), 'B': X.U('probe-b', affiliate=[ackmax]),
                    'C': X.U('probe-c', affiliate=[ackmax])}, steps=[
        S.rules('B', dict(method='INVITE', match=X.INITIAL, provisional=[180], delay=1.0, status=200)),
        S.group_call('call', ackmax, timeout=8),
        S.expect('c-inv', 'INVITE', ua='C', timeout=1.5, match=X.INITIAL),
        S.wait(0.5),
    ])
    final = r4.final('call')
    t.check('video-ackmax (required member probe-b, at most 2 participants; A, B, C affiliated): B acknowledges',
            'A\'s 200 (OK) after B\'s has warning 122 (C not invited)', X.R('9.2.1.4.2/p6/3)'),
            r4.status('call') == 200 and r4.received('c-inv') is None and 122 in X.codes(final), '200 with 122',
            f'{X.show(final)}; C invited {r4.received("c-inv") is not None}')


# ------------------------------------------------------------------------------
@case('MV.group.16', 'Group with <on-network-max-participant-count> 2: only 2 participants, 122 in the 200 (OK), joins '
                     'and re-joins beyond it refused (486, 122); chat group alike')
def _(t):
    mx, mxchat = X.G(t, 'video-max'), X.G(t, 'video-maxchat')
    uas = {'A': X.U('probe-a', affiliate=[mx, mxchat]), 'B': X.U('probe-b', affiliate=[mx, mxchat]),
           'C': X.U('probe-c', affiliate=[mx, mxchat])}
    r = t.run(uas=uas, steps=[
        S.group_call('call', mx),
        S.expect('b-inv', 'INVITE', ua='B', timeout=3, match=X.INITIAL),
        S.expect('c-inv', 'INVITE', ua='C', timeout=1.5, match=X.INITIAL),
        S.wait(0.5),
        S.group_call('c-join', mx, ua='C'),
        S.invite('c-rejoin', S.info('prearranged', mx), ua='C', uri='{{target:call}}'),
        S.wait(0.5),
        S.bye('end', 'call'),
        S.wait(1),
        S.group_call('chat-a', mxchat, session_type='chat'),
        S.group_call('chat-b', mxchat, ua='B', session_type='chat'),
        S.group_call('chat-c', mxchat, ua='C', session_type='chat'),
        S.wait(0.5),
    ])
    invited = [n for n in ('b-inv', 'c-inv') if r.received(n)]
    final = r.final('call')
    step = 'A calls video-max (3 affiliated members, at most 2 participants)'
    t.check(step, 'only <on-network-max-participant-count> participants: one of B and C is invited',
            X.R('6.3.5.5/p4'), r.status('call') == 200 and len(invited) == 1, 'one invitation', invited)
    t.check(step, 'A\'s 200 (OK) has warning 122 (not all members invited)', X.R('9.2.1.4.2/p8/2)'),
            122 in X.codes(final), '122', X.show(final))
    if invited == ['b-inv']:
        X.refusal(t, r, 'c-join', 'C (not invited) joins the call at its limit', X.R('9.2.1.4.2/p2/14)d)ii)'), 486,
                  122)
        X.refusal(t, r, 'c-rejoin', 'C re-joins by the session identity at the limit', X.R('9.2.1.4.5.1/p1/10)b)'),
                  486, 122)
    else:
        for name, row in (('c-join', '9.2.1.4.2/p2/14)d)ii)'), ('c-rejoin', '9.2.1.4.5.1/p1/10)b)')):
            t.check('a member not invited joins the call at its limit', 'refused with 486 and warning 122', X.R(row),
                    'unchecked', '486 122', invited, 'the server did not invite B first: C\'s join is no join of an '
                    'uninvited member')
    step = 'chat group video-maxchat (at most 2 participants): A, B, then C join'
    t.check(step, 'plumbing: A and B join', 'TS 24.281 9.2.2.4.1.1', r.status('chat-a') == 200 and
            r.status('chat-b') == 200, '200, 200', [r.status('chat-a'), r.status('chat-b')])
    X.refusal(t, r, 'chat-c', 'C joins the chat call at its limit', X.R('9.2.2.4.1.1/p2/11)b)'), 486, 122)

    unconfirmed = {'status': 183, 'headers': {'Require': '100rel', 'RSeq': '1', 'P-Answer-State': 'Unconfirmed'}}
    r2 = t.run(uas=uas, steps=[
        S.rules('B', dict(method='INVITE', match=X.INITIAL, provisional=[unconfirmed], delay=3, status=200)),
        S.rules('C', dict(method='INVITE', match=X.INITIAL, provisional=[unconfirmed], delay=3, status=200)),
        S.group_call('call', mx, timeout=10),
        S.wait(3),
    ])
    final = r2.final('call')
    state = header(final, 'P-Answer-State')
    t.check('the invited member answers a reliable 183 Unconfirmed (no TNG1)', 'A\'s 200 (OK) (P-Answer-State '
            'Unconfirmed) has warning 122', X.R('9.2.1.4.2/p3/2)'),
            True if state == 'Unconfirmed' and 122 in X.codes(final) else
            ('remark' if r2.status('call') == 200 and state != 'Unconfirmed' else False), '200 Unconfirmed with 122',
            f'{X.show(final)} P-Answer-State {state!r}', 'without media buffering the paragraph does not apply '
            '(a 200 without P-Answer-State is a remark)')


# ------------------------------------------------------------------------------
@case('MV.group.17', 'Group call policy (6.3.5.3, 6.3.5.4): initiation by probe-a only, joining by probe-a and probe-c '
                     '(<identity> rules), conference state for probe-a only')
def _(t):
    pol = X.G(t, 'video-policy')
    uas = {'A': X.U('probe-a', affiliate=[pol]), 'B': X.U('probe-b', affiliate=[pol]),
           'C': X.U('probe-c', affiliate=[pol])}
    sub_info = [[VIDEO_INFO, S.info(None, pol)]]
    r = t.run(uas=uas, steps=[
        S.group_call('b-new', pol, ua='B'),
        S.group_call('call', pol),
        S.expect('c-inv', 'INVITE', ua='C', timeout=4, match=X.INITIAL),
        S.expect('b-inv', 'INVITE', ua='B', timeout=1.5, match=X.INITIAL),
        S.wait(0.5),
        S.group_call('b-join', pol, ua='B'),
        S.invite('b-rejoin', S.info('prearranged', pol), ua='B', uri='{{target:call}}'),
        S.subscribe('c-sub', 'conference', '{{target:call}}', ua='C', parts=sub_info,
                    accept='application/conference-info+xml', headers=X.AC),
        S.subscribe('a-sub', 'conference', '{{target:call}}', parts=sub_info,
                    accept='application/conference-info+xml', headers=X.AC),
        S.wait(0.5),
    ])
    X.refusal(t, r, 'b-new', 'B (a member, not allowed to initiate) calls video-policy',
              X.R('9.2.1.4.2/p2/13)b)', '6.3.5.4/p4#2'), 403, 119)
    t.check('A (allowed to initiate) calls video-policy', 'the call is set up; C (<identity> rule with <join-handling>) '
            'is invited and joins, B (no rule) is not invited', X.R('6.3.5.3/p1/2)b)'),
            r.status('call') == 200 and r.received('c-inv') is not None and r.received('b-inv') is None,
            '200; C invited, B not', [r.status('call'), r.received('c-inv') is not None, r.received('b-inv') is not None])
    X.refusal(t, r, 'b-join', 'B (a member, not allowed to join) joins the ongoing call',
              X.R('9.2.1.4.2/p2/14)b)', '6.3.5.3/p2'), 403, 121)
    X.refusal(t, r, 'b-rejoin', 'B re-joins by the session identity', X.R('9.2.1.4.5.1/p1/6)'), 403, 121)
    X.refusal(t, r, 'c-sub', 'C (participant, not allowed the conference state) subscribes to the conference events',
              X.R('9.2.3.4.1/p2/1)', '9.2.3.4.1/p2/1)a)'), 403, 138)
    t.check('A (allowed the conference state) subscribes', 'accepted (200)', X.R('9.2.3.4.1/p2/1)'),
            r.status('a-sub') == 200, 200, X.show(r.final('a-sub')))


# ------------------------------------------------------------------------------
@case('MV.group.18', 'Disabled group (115) and regrouped group (148): group calls refused')
def _(t):
    dis, reg = X.G(t, 'video-disabled'), X.G(t, 'video-regrouped')
    uas = {'A': X.U('probe-a'), 'B': X.U('probe-b')}
    r = t.run(uas=uas, steps=[
        X.affiliation('A', [dis, reg], 'a-aff'), X.affiliation('B', [dis, reg], 'b-aff'), S.wait(1),
        S.group_call('dis', dis),
        S.group_call('reg', reg),
        S.wait(0.5),
        X.affiliation('A', [], 'a-deaff'), X.affiliation('B', [], 'b-deaff'),
    ])
    note = f'affiliation PUBLISH answered {r.status("a-aff")}'
    X.refusal(t, r, 'dis', 'A calls video-disabled (<on-network-disabled>)', X.R('6.3.5.2/p3/5)a)'), 403, 115, note)
    X.refusal(t, r, 'reg', 'A calls video-regrouped (regrouped)',
              X.R('6.3.5.2/p3/6)a)', '9.2.1.4.2/p2/5)c)i)', '9.2.1.4.2/p2/5)c)ii)'), 403, 148, note)


# ------------------------------------------------------------------------------
@case('MV.group.19', 'Emergency group calls of probe-e (emergency right, no alert right) with an alert: granted '
                     'without the alert, 149 and the SIP INFO (prearranged, join, re-INVITE, chat)')
def _(t):
    ext, ext2, chat = X.G(t, 'video-ext'), X.G(t, 'video-ext2'), X.G(t, 'video-extchat')
    uas = {'E': X.U('probe-e', affiliate=[ext, chat]), 'B': X.U('probe-b', affiliate=[ext, chat]),
           'C': X.U('probe-c', affiliate=[ext, chat])}
    r = t.run(uas=uas, steps=[
        X.call('em', ext, ua='E', emergency=True, alert=True, rp=X.RP_EMERGENCY, location=True),
        S.expect('e-info', 'INFO', ua='E', timeout=4),
        S.wait(1),
        X.reinvite('re-alert', 'em', ua='E', group=ext, emergency=True, alert=True, rp=X.RP_EMERGENCY),
        S.expect('e-info2', 'INFO', ua='E', timeout=4),
        S.wait(0.5),
        S.bye('e-leaves', 'em', ua='E'),
        S.wait(1),
        X.call('e-join', ext, ua='E', emergency=True, alert=True, rp=X.RP_EMERGENCY, location=True),
        S.wait(1),
        X.reinvite('cancel', 'e-join', ua='E', group=ext, emergency=False),
        S.wait(0.5),
        S.bye('e-bye', 'e-join', ua='E'),
        S.wait(0.5),
        S.group_call('b-chat', chat, ua='B', session_type='chat'),
        X.call('e-chat', chat, ua='E', session_type='chat', emergency=True, alert=True, rp=X.RP_EMERGENCY,
               location=True),
        S.wait(1),
        X.reinvite('chat-re-alert', 'e-chat', ua='E', session_type='chat', group=chat, emergency=True, alert=True,
                   rp=X.RP_EMERGENCY),
        S.wait(1),
        X.reinvite('chat-cancel', 'e-chat', ua='E', session_type='chat', group=chat, emergency=False),
        S.wait(0.5),
    ])
    final = r.final('em')
    step = 'probe-e (no alert right) calls video-ext in emergency with <alert-ind> true'
    t.check(step, 'the call is accepted with warning 149 SIP INFO request pending', X.R('9.2.1.4.2/p8/4)'),
            r.status('em') == 200 and 149 in X.codes(final), '200 with 149', X.show(final))
    info = r.received('e-info')
    t.check(step, 'the SIP INFO that follows the ACK has <emergency-ind> true and <alert-ind> false',
            X.R('6.3.3.1.17/p2/3)a)'), info is not None and X.ind(info, 'emergency-ind') == 'true'
            and X.ind(info, 'alert-ind') == 'false', 'emergency-ind true, alert-ind false',
            info and (X.ind(info, 'emergency-ind'), X.ind(info, 'alert-ind')))
    final = r.final('re-alert')
    t.check('probe-e re-INVITEs the emergency call with <alert-ind> true (unauthorised alert)', 'the 200 (OK) has '
            'warning 149', X.R('9.2.1.4.7/p3/5)'), r.status('re-alert') == 200 and 149 in X.codes(final),
            '200 with 149', X.show(final))
    final = r.final('e-join')
    t.check('probe-e joins the ongoing emergency call again with <alert-ind> true', 'the 200 (OK) has warnings 123 '
            'and 149', X.R('9.2.1.4.2/p2/14)k)'), r.status('e-join') == 200 and 149 in X.codes(final), '200 with 149',
            X.show(final), 'the clause words the INVITE of step 14 as a "re-INVITE"; it is the joining INVITE')
    final = r.final('e-chat')
    t.check('probe-e joins the chat group video-extchat in emergency with <alert-ind> true', 'the 200 (OK) has warning '
            '149', X.R('9.2.2.4.1.1/p2/21)'), r.status('e-chat') == 200 and 149 in X.codes(final), '200 with 149',
            X.show(final))
    final = r.final('chat-re-alert')
    t.check('probe-e re-INVITEs the chat call with <alert-ind> true', 'the 200 (OK) has warning 149',
            X.R('9.2.2.4.1.2/p2+2/11)'), r.status('chat-re-alert') == 200 and 149 in X.codes(final), '200 with 149',
            X.show(final))
    t.check('probe-e cancels its emergency calls', 'plumbing: accepted (the groups leave the emergency state)',
            'TS 24.281 9.2.1.4.7', r.status('cancel') == 200 and r.status('chat-cancel') == 200, '200, 200',
            [r.status('cancel'), r.status('chat-cancel')])


# ------------------------------------------------------------------------------
@case('MV.group.20', 'Unauthorised emergency alert cancellation by probe-x (alert right, no alert or emergency '
                     'cancellation right): 403 with the alert kept, or 149 (prearranged and chat)')
def _(t):
    ext, chat = X.G(t, 'video-ext2'), X.G(t, 'video-extchat')
    x = t.lab.mcvideo_id('probe-x')
    uas = {'X': X.U('probe-x', affiliate=[ext, chat]), 'B': X.U('probe-b', affiliate=[ext, chat]),
           'A': X.U('probe-a', affiliate=[ext, chat])}
    r = t.run(uas=uas, steps=[
        X.call('em', ext, ua='X', emergency=True, alert=True, rp=X.RP_EMERGENCY, location=True),
        S.wait(1),
        X.reinvite('alert-off', 'em', ua='X', group=ext, emergency=True, alert=False, rp=X.RP_EMERGENCY),
        S.expect('x-info', 'INFO', ua='X', timeout=4),
        S.wait(0.5),
        X.reinvite('both-off', 'em', ua='X', group=ext, emergency=False, alert=False),
        S.wait(0.5),
        X.alert_message('a-cancel', ext, ua='A', alert=False, emergency=False, originated_by=x, location=False),
        S.wait(1),
        S.bye('x-bye', 'em', ua='X'),
        S.wait(0.5),
        S.group_call('b-chat', chat, ua='B', session_type='chat'),
        X.call('x-chat', chat, ua='X', session_type='chat', emergency=True, alert=True, rp=X.RP_EMERGENCY,
               location=True),
        S.wait(1),
        X.reinvite('chat-alert-off', 'x-chat', ua='X', session_type='chat', group=chat, emergency=True, alert=False,
                   rp=X.RP_EMERGENCY),
        S.wait(1),
        X.reinvite('chat-both-off', 'x-chat', ua='X', session_type='chat', group=chat, emergency=False, alert=False),
        S.wait(0.5),
        X.alert_message('a-chat-cancel', chat, ua='A', alert=False, emergency=False, originated_by=x, location=False),
        S.wait(1),
    ])
    t.check('probe-x calls video-ext2 in emergency with an alert', 'plumbing: accepted (200, alert authorised)',
            'TS 24.281 9.2.1.4.2', r.status('em') == 200 and 149 not in X.codes(r.final('em')), '200 without 149',
            X.show(r.final('em')))
    final = r.final('alert-off')
    t.check('probe-x re-INVITEs with <alert-ind> false (no alert cancellation right), emergency kept',
            'the 200 (OK) has warning 149', X.R('9.2.1.4.7/p3/6)'),
            r.status('alert-off') == 200 and 149 in X.codes(final), '200 with 149', X.show(final))
    info = r.received('x-info')
    t.check('probe-x re-INVITEs with <alert-ind> false (no alert cancellation right), emergency kept',
            'the SIP INFO that follows has <alert-ind> true', X.R('6.3.3.1.17/p2/3)b)'),
            info is not None and X.ind(info, 'alert-ind') == 'true', 'alert-ind true',
            info and X.ind(info, 'alert-ind'))
    final = r.final('both-off')
    t.check('probe-x re-INVITEs with <emergency-ind> false and <alert-ind> false (neither cancellation right)',
            'refused 403 with <alert-ind> true (its alert stays outstanding)', X.R('9.2.1.4.7/p2/7)c)'),
            r.status('both-off') == 403 and X.ind(final, 'alert-ind') == 'true', '403, alert-ind true',
            f'{X.show(final)} alert-ind {X.ind(final, "alert-ind")}')
    t.check('probe-a cancels probe-x\'s alert and the emergency state', 'plumbing: accepted (200)',
            'TS 24.281 11.2.3.2', r.status('a-cancel') == 200 and r.status('a-chat-cancel') == 200, '200, 200',
            [r.status('a-cancel'), r.status('a-chat-cancel')])
    final = r.final('chat-alert-off')
    t.check('chat: probe-x re-INVITEs with <alert-ind> false, emergency kept', 'the 200 (OK) has warning 149',
            X.R('9.2.2.4.1.2/p2+2/12)'), r.status('chat-alert-off') == 200 and 149 in X.codes(final), '200 with 149',
            X.show(final))
    final = r.final('chat-both-off')
    t.check('chat: probe-x re-INVITEs with <emergency-ind> false and <alert-ind> false', 'refused 403 with <alert-ind> '
            'true', X.R('9.2.2.4.1.2/p2/5)c)'), r.status('chat-both-off') == 403 and X.ind(final, 'alert-ind') == 'true',
            '403, alert-ind true', f'{X.show(final)} alert-ind {X.ind(final, "alert-ind")}')


# ------------------------------------------------------------------------------
@case('MV.group.21', 'Remote group selection change by probe-e (<RemoteGroupSelectionURIList> probe-b, probe-c): '
                     'eligibility of the target, <affiliation-required>, 404 for a listed target without a binding')
def _(t):
    ext2, closed = X.G(t, 'video-ext2'), X.G(t, 'video-closed')
    b, c = t.lab.mcvideo_id('probe-b'), t.lab.mcvideo_id('probe-c')

    def selection(name, group_id, target=None):
        ext = '<anyExt><request-type>group-selection-change-request</request-type></anyExt>'
        return S.message(name, [[VIDEO_INFO, S.info(None, group_id, extra=ext)],
                                ['application/resource-lists+xml', S.lists([target or b])]], ua='E', headers=X.AC)
    r = t.run(uas={'E': X.U('probe-e'), 'B': X.U('probe-b')}, steps=[
        selection('closed', closed),
        selection('ext2', ext2),
        S.expect('b-msg', 'MESSAGE', ua='B', timeout=4, match='group-selection-change-request'),
        S.wait(0.5),
        # probe-c (in probe-e's list, a member of video-ext2) is not logged on in this run: no binding
        selection('unbound', ext2, c),
        S.wait(0.5),
    ])
    X.refusal(t, r, 'closed', 'probe-e asks to change probe-b\'s selected group to video-closed (probe-b no member: '
              'not eligible)', X.R('9.2.4.4/p2/3)a)i)', '9.2.4.4/p2/3)a)ii)'), 403, 120)
    X.refusal(t, r, 'unbound', 'probe-e (authorised: probe-c in its <RemoteGroupSelectionURIList>) asks to change the '
              'selected group of probe-c (a member of video-ext2, not logged on: no binding of its MCVideo ID)',
              X.R('9.2.4.3.2/p1/3)'), 404, None,
              'combined participating functions: the terminating participating function finds no binding')
    m = r.received('b-msg')
    t.check('probe-e asks to change probe-b\'s selected group to video-ext2 (a member, not affiliated)',
            'the request reaches probe-b with <affiliation-required> true', X.R('9.2.4.4/p2/8)a)'),
            m is not None and X.ind(m, 'affiliation-required') == 'true', '<affiliation-required> true',
            f'{r.status("ext2")}; MESSAGE {X.show(m)}, affiliation-required {m and X.ind(m, "affiliation-required")}')


# ------------------------------------------------------------------------------
@case('MV.group.22', 'Group with <on-network-minimum-number-to-start> 2: the originator is answered on the second '
                     'member\'s 200 (OK) (counter of 200 responses)')
def _(t):
    mn = X.G(t, 'video-min')
    r = t.run(uas={'A': X.U('probe-a', affiliate=[mn]), 'B': X.U('probe-b', affiliate=[mn]),
                   'C': X.U('probe-c', affiliate=[mn])}, steps=[
        S.rules('C', dict(method='INVITE', match=X.INITIAL, provisional=[180], delay=2.0, status=200)),
        S.group_call('call', mn, timeout=8),
        S.wait(0.5),
    ])
    final = r.final('call')
    oks = {ua: [m['time'] for m in r.messages if m['ua'] == ua and m['dir'] == 'out' and not m['request']
                and m['status'] == 200 and m['cseq_method'] == 'INVITE'] for ua in ('B', 'C')}
    ok = bool(final and final['status'] == 200 and oks['B'] and oks['C'] and final['time'] >= oks['C'][0]
              and oks['C'][0] - oks['B'][0] > 1)
    t.check('B answers at once, C 2 s later', 'A\'s 200 (OK) comes after C\'s 200 (OK), the second one (the counter '
            'initialised to zero and incremented by each 200 (OK) reaches the minimum then)',
            X.R('9.2.1.4.2/p2/8)', '9.2.1.4.1.1/p4/3)'), ok, '200 after the second member\'s 200',
            f'A {r.status("call")} at {final and final["time"]}; B 200 {oks["B"]}; C 200 {oks["C"]}')


# ------------------------------------------------------------------------------
@case('MV.group.23', 'Unconfirmed-183 path (reliable 183 P-Answer-State Unconfirmed): 149 for an unauthorised alert '
                     '(probe-e) and for an imminent peril request while the group is in the emergency state')
def _(t):
    ext2, ext3 = X.G(t, 'video-ext2'), X.G(t, 'video-ext3')
    unconfirmed = {'status': 183, 'headers': {'Require': '100rel', 'RSeq': '1', 'P-Answer-State': 'Unconfirmed'}}
    slow = dict(method='INVITE', match=X.INITIAL, provisional=[unconfirmed], delay=3, status=200)
    uas = {'A': X.U('probe-a', affiliate=[ext3]), 'E': X.U('probe-e', affiliate=[ext2]),
           'B': X.U('probe-b', affiliate=[ext2, ext3])}
    r = t.run(uas=uas, steps=[
        S.rules('B', slow),
        X.call('e-em', ext2, ua='E', emergency=True, alert=True, rp=X.RP_EMERGENCY, location=True, timeout=10),
        S.wait(3.5),
        X.reinvite('e-cancel', 'e-em', ua='E', group=ext2, emergency=False),
        S.wait(0.5), S.bye('e-bye', 'e-em', ua='E'), S.wait(1),
        S.rules('B', dict(method='INVITE', match=X.INITIAL, status=200)),
        X.call('a-em', ext3, emergency=True, rp=X.RP_EMERGENCY),
        S.wait(1), S.bye('a-leaves', 'a-em'), S.wait(1.5),
        S.rules('B', slow),
        X.call('a-ip', ext3, imminent=True, rp='mcpttp.10', timeout=10),
        S.wait(3.5),
        X.reinvite('a-cancel', 'a-ip', group=ext3, emergency=False, imminent=False),
        S.wait(0.5), S.bye('a-bye', 'a-ip'),
    ])
    final = r.final('e-em')
    state = header(final, 'P-Answer-State')
    t.check('probe-e (no alert right) calls video-ext2 in emergency with an alert; B answers Unconfirmed',
            'A\'s 200 (OK) (P-Answer-State Unconfirmed) has warning 149', X.R('9.2.1.4.2/p3/5)'),
            True if state == 'Unconfirmed' and 149 in X.codes(final) else
            ('remark' if r.status('e-em') == 200 and state != 'Unconfirmed' and 149 in X.codes(final) else False),
            '200 Unconfirmed with 149', f'{X.show(final)} P-Answer-State {state!r}',
            'a 200 with 149 after the invitee\'s 200 (the confirmed path) is a remark')
    final = r.final('a-ip')
    state = header(final, 'P-Answer-State')
    t.check('video-ext3 left in the emergency state by probe-a\'s ended emergency call; probe-a calls it in imminent '
            'peril, B answers Unconfirmed', 'the 200 (OK) (P-Answer-State Unconfirmed) has warning 149',
            X.R('9.2.1.4.2/p3/6)'), True if state == 'Unconfirmed' and 149 in X.codes(final) else
            ('remark' if r.status('a-ip') == 200 and state != 'Unconfirmed' and 149 in X.codes(final) else False),
            '200 Unconfirmed with 149', f'{X.show(final)} P-Answer-State {state!r}; emergency call '
            f'{r.status("a-em")}, emergency-ind in the 200 {X.ind(final, "emergency-ind")}')


# ------------------------------------------------------------------------------
@case('MV.group.24', 'Local policy of the participating function (mcvideo.local_policy): probe-v may make no '
                     'prearranged (109) nor chat (108) group calls')
def _(t):
    ext, chat = X.G(t, 'video-ext'), X.G(t, 'video-maxchat')
    r = t.run(uas={'V': X.U('probe-v')}, steps=[
        S.group_call('prearranged', ext, ua='V'),
        S.group_call('chat', chat, ua='V', session_type='chat'),
    ])
    X.refusal(t, r, 'prearranged', 'probe-v calls video-ext (local policy: no prearranged group calls)',
              X.R('9.2.1.3.1.1/p2/3)'), 403, 109)
    X.refusal(t, r, 'chat', 'probe-v joins the chat group video-maxchat (local policy: no chat group calls)',
              X.R('9.2.2.3.1.1/p2/3)'), 403, 108)


# ------------------------------------------------------------------------------
@case('MV.group.25', 'A conference SUBSCRIBE for no ongoing group session: 404 with warning 137 (no call on the '
                     'group; the identity of a call released)')
def _(t):
    field = group(t, 'video-field')
    sub_info = [[VIDEO_INFO, S.info(None, field)]]
    sub = dict(parts=sub_info, accept='application/conference-info+xml', headers={'Accept-Contact': [ICSI_AC, VIDEO_AC]})
    unknown = f'sip:mcvideo@{t.lab.domain};mcptt-session=no-such-session'
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[field]), 'B': dict(user='probe-b', affiliate=[field])}, steps=[
        S.subscribe('sub-idle', 'conference', unknown, **sub),
        S.group_call('call', field),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5),
        S.wait(0.5),
        S.subscribe('sub-live', 'conference', '{{target:call}}', **sub),
        S.wait(0.5),
        S.bye('a-bye', 'call'),
        S.expect('b-bye', 'BYE', ua='B', timeout=5),
        S.wait(1),
        S.subscribe('sub-gone', 'conference', '{{target:call}}', **sub),
    ])
    text = 'the indicated group call does not exist'

    def judged(step):
        warned = mc_warnings(r.final(step))
        return r.status(step), warned, r.status(step) == 404 and any(
            c == 137 and text in (x or '') for c, x in warned)

    status, warned, ok = judged('sub-idle')
    t.check('A subscribes to the conference event package while the group video-field has no call',
            'refused with 404 and warning 137 "the indicated group call does not exist"', R('9.2.3.3/p2/2)'), ok,
            '404, 137 the indicated group call does not exist', f'{status} {warned}',
            'TS 24.281 writes "does not exists"; the server sends table 4.4.2-2\'s text')
    t.check('A calls video-field; B is invited; A subscribes to the conference state of the call',
            'plumbing: the live session identity is resolved (200)', 'TS 24.281 9.2.3.3',
            r.status('call') == 200 and r.received('b-inv') is not None and r.status('sub-live') == 200, 200,
            (r.status('call'), r.status('sub-live')))
    status, warned, ok = judged('sub-gone')
    t.check('A leaves, the call is released (BYE to B); A subscribes to the conference state of that session identity',
            'refused with 404 and warning 137 "the indicated group call does not exist"', R('9.2.3.3/p2/2)'),
            ok and r.received('b-bye') is not None, '404, 137 the indicated group call does not exist',
            f'BYE to B {r.received("b-bye") is not None}; {status} {warned}')
