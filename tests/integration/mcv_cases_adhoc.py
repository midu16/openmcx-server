#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Active MCVideo server probe, family adhoc (rows2/probe-adhoc.csv, probe-extra-adhoc.csv): TS 24.281 clause 22 (ad
hoc group calls). The ad hoc group emergency alerts of clause 12.1A are in the calls family (MV.calls.9). Edited by
the adhoc family only; API in mcv_probe.py and MCV_PROBE.md.
"""

from mcv_probe import LISTS, S, VIDEO_INFO, case, header, mc_warnings, part, ref, warnings, xml_text

V = '24.281@19.6.0:'
DOMAIN = 'mcx.test'
VF = f'sip:video-field@{DOMAIN}'
ICSI_AC = '*;+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mcvideo";require;explicit'
TAG_AC = '*;+g.3gpp.mcvideo;require;explicit'
MESSAGE_HEADERS = {'Accept-Contact': [ICSI_AC, TAG_AC]}
LOCATION_MIME = 'application/vnd.3gpp.mcvideo-location-info+xml'
LOCATION = ('<?xml version="1.0"?><location-info xmlns="urn:3gpp:ns:mcvideoLocationInfo:1.0">'
            '<Report ReportType="Emergency"><CurrentLocation><CurrentCoordinate><longitude type="Normal">'
            '<threebytes>2</threebytes></longitude><latitude type="Normal"><threebytes>1</threebytes></latitude>'
            '</CurrentCoordinate></CurrentLocation></Report></location-info>')


def R(*items):
    return ref(*(V + i for i in items))


def boolean(name, value):
    return f'<{name} type="Normal"><mcvideoBoolean>{value}</mcvideoBoolean></{name}>'


def flag(m, tag):
    return xml_text(part(m, VIDEO_INFO), tag)


def status_check(t, step, name, refs, r, sname, status, code=None, note=''):
    got, final = r.status(sname), r.final(sname)
    ok = got == status and (code is None or any(c == code for c, _ in mc_warnings(final)))
    t.check(step, name, refs, ok, f'{status}' + (f', warning {code}' if code else ''),
            f'{got} {mc_warnings(final)}', note)
    return ok


def modify(name, dialog, entries, ua='A', **kw):
    """A participant modification re-INVITE (TS 24.281 clause 22.2.5.1.1): the session's mcvideo-info, a resource
    list of entries with the "method" URI parameter (INVITE to add, BYE to remove)."""
    lists = ('<?xml version="1.0" encoding="UTF-8"?><resource-lists xmlns="urn:ietf:params:xml:ns:resource-lists">'
             '<list>' + ''.join(f'<entry uri="{u};method={m}"/>' for u, m in entries) + '</list></resource-lists>')
    return S.reinvite(name, dialog, ua=ua, parts=[[VIDEO_INFO, S.info('adhoc')], [LISTS, lists]], **kw)


def rejoin(name, ua, uri='{{target:call}}', **kw):
    """A rejoin of the ad hoc group call by its MCVideo session identity (TS 24.281 clause 22.2.4.1)."""
    return S.invite(name, S.info('adhoc'), ua=ua, uri=uri, **kw)


@case('MV.adhoc.1', 'Ad hoc group call to crafted invitees: set up; an unauthorised originator refused (185)')
def _(t):
    b, c = t.lab.mcvideo_id('probe-b'), t.lab.mcvideo_id('probe-c')
    r = t.run(uas={'A': 'probe-a', 'B': 'probe-b', 'C': 'probe-c', 'N': 'probe-n'}, steps=[
        S.adhoc_call('call', [b, c]),
        S.expect('b-invite', 'INVITE', ua='B', timeout=5),
        S.expect('c-invite', 'INVITE', ua='C', timeout=5),
        S.wait(1),
        S.bye('bye', 'call'),
        S.adhoc_call('unauthorised', [b], ua='N'),
    ])
    invited = [r.received(n) for n in ('b-invite', 'c-invite')]
    t.check('ad hoc call A -> B, C', 'both crafted invitees get an INVITE with session type adhoc',
            'TS 24.281 22.4.2.1.1', all(m is not None and xml_text(part(m, VIDEO_INFO), 'session-type') == 'adhoc'
                                        for m in invited),
            'INVITE, <session-type>adhoc', [m and xml_text(part(m, VIDEO_INFO), 'session-type') for m in invited])
    t.check('ad hoc call A -> B, C', 'the originator gets 200 (OK)', 'TS 24.281 22.4.2.2', r.status('call') == 200,
            200, r.status('call'))
    status, warned = r.status('unauthorised'), mc_warnings(r.final('unauthorised'))
    t.check('ad hoc call by probe-n (no <allow-adhoc-group-call>)', 'refused with 403 and warning 185',
            R('22.4.2.2/p2/4)', '22.3.2.1.1/p2/9)'), status == 403 and any(code == 185 for code, _ in warned),
            '403, 185 user is not authorised to initiate the adhoc group call', f'{status} {warned}')


@case('MV.adhoc.2', 'Ad hoc group call setup refusals: binding, media, Accept-Contact, priority, participants')
def _(t):
    b, c = t.lab.mcvideo_id('probe-b'), t.lab.mcvideo_id('probe-c')
    many = [f'sip:probe-x{i}.mcvideo@{DOMAIN}' for i in range(8)] + [b]
    ext = lambda inner: f'<anyExt>{inner}</anyExt>'
    r = t.run(uas={'A': 'probe-a', 'B': 'probe-b', 'C': {'user': 'probe-c', 'authorize': False}, 'N': 'probe-n'},
              steps=[
        S.adhoc_call('unknown', [b], ua='C'),
        S.adhoc_call('no-video', [b], sdp={'omit_media': ['video']}),
        S.adhoc_call('no-tag', [b], headers={'Accept-Contact': ICSI_AC}),
        S.adhoc_call('no-icsi', [b], headers={'Accept-Contact': TAG_AC}),
        S.adhoc_call('n-emergency', [b], ua='N', info_extra=ext('<adhoc-emergency-ind>true</adhoc-emergency-ind>')),
        S.adhoc_call('n-imminent', [b], ua='N', info_extra=boolean('imminentperil-ind', 'true')),
        S.adhoc_call('rp-emergency', [b], headers={'Resource-Priority': 'mcpttp.15'}),
        S.adhoc_call('rp-imminent', [b], headers={'Resource-Priority': 'mcpttp.10'}),
        S.adhoc_call('list-and-criteria', [b], info_extra=ext(
            f'<call-participants-criteria>affiliated:{VF}</call-participants-criteria>')),
        S.invite('alert-group-unknown', S.info('adhoc', f'sip:adhoc-none@{DOMAIN}', extra=ext(
            '<adhoc-grp-emg-alert-grp-ind>true</adhoc-grp-emg-alert-grp-ind>'))),
        S.adhoc_call('too-many', many),
        S.adhoc_call('invitee-unauthorised', [c]),
        S.expect('b-none', 'INVITE', ua='B', timeout=1.5, absent=True),
    ])
    step = 'ad hoc group call refusals'
    status_check(t, step, 'probe-c without service authorisation: 404 with warning 141', R('22.3.2.1.1/p2/3)'), r,
                 'unknown', 404, 141)
    status_check(t, step, 'an offer without the video media: 488', R('22.3.2.1.1/p2/5)', '22.4.2.2/p2/2)'), r,
                 'no-video', 488)
    status_check(t, step, 'Accept-Contact without the g.3gpp.mcvideo media feature tag: 403', R('22.4.2.2/p2/3)a)'),
                 r, 'no-tag', 403)
    status_check(t, step, 'Accept-Contact without the MCVideo ICSI: 403', R('22.4.2.2/p2/3)b)'), r, 'no-icsi', 403)
    final = r.final('n-emergency')
    status_check(t, step, 'probe-n\'s emergency ad hoc group call (unauthorised, validated per clause 6.3.3.1.22): '
                 '403', R('22.4.2.2/p2/3A)', '22.4.2.2/p2/3B)b)'), r, 'n-emergency', 403)
    t.check(step, 'the 403 carries <adhoc-emergency-ind> false', R('22.4.2.2/p2/3B)a)'),
            flag(final, 'adhoc-emergency-ind') == 'false', 'false', flag(final, 'adhoc-emergency-ind'))
    final = r.final('n-imminent')
    status_check(t, step, 'probe-n\'s imminent peril ad hoc group call (unauthorised): 403',
                 R('22.4.2.2/p2/3C)', '22.4.2.2/p2/3C)b)'), r, 'n-imminent', 403)
    t.check(step, 'the 403 carries <imminentperil-ind> false', R('22.4.2.2/p2/3C)a)'),
            flag(final, 'imminentperil-ind') == 'false', 'false', flag(final, 'imminentperil-ind'))
    status_check(t, step, 'Resource-Priority of an emergency call without an emergency indication: 403',
                 R('22.4.2.2/p2/3D)a)'), r, 'rp-emergency', 403)
    status_check(t, step, 'Resource-Priority of an imminent peril call without an imminent peril indication: 403',
                 R('22.4.2.2/p2/3D)b)'), r, 'rp-imminent', 403)
    status_check(t, step, 'a resource list and <call-participants-criteria> together: 403 with warning 187',
                 R('22.4.2.2/p2/7)'), r, 'list-and-criteria', 403, 187)
    status_check(t, step, '<adhoc-grp-emg-alert-grp-ind> true for an ad hoc group that does not exist: 403 with '
                 'warning 187', R('22.4.2.2/p2/7A)'), r, 'alert-group-unknown', 403, 187)
    status_check(t, step, 'nine invitees (more than <max-no-participants>): 403 with warning 189',
                 R('22.4.2.2/p2/6)#2'), r, 'too-many', 403, 189)
    final = r.final('invitee-unauthorised')
    got = r.status('invitee-unauthorised')
    t.check(step, 'the only invitee, probe-c, is registered without service authorisation (no Answer-Mode '
            'Indication): the invitation fails with 480 and warning 146', R('22.3.2.1.2/p2/3)'),
            got == 480 and any(code == 146 for code, _ in mc_warnings(final)), '480, 146',
            f'{got} {mc_warnings(final)}', 'the controlling and the terminating participating functions are one '
            'server: the 480 is seen as the originator\'s final response when it is the only invitee')
    t.check(step, 'none of the refused requests invited probe-b', 'TS 24.281 22.4.2.2',
            r.received('b-none') is None, 'no INVITE at probe-b', r.received('b-none') and r.received('b-none')['line'])


@case('MV.adhoc.3', 'Ad hoc group call: participant modification, rejoin by session identity, release')
def _(t):
    b, c, n = (t.lab.mcvideo_id(x) for x in ('probe-b', 'probe-c', 'probe-n'))
    many = [(f'sip:probe-x{i}.mcvideo@{DOMAIN}', 'INVITE') for i in range(8)]
    r = t.run(uas={'A': 'probe-a', 'B': 'probe-b', 'C': 'probe-c', 'N': 'probe-n'}, steps=[
        S.adhoc_call('call', [b, n]),
        S.expect('b-invite', 'INVITE', ua='B', timeout=5),
        S.expect('n-invite', 'INVITE', ua='N', timeout=5),
        S.wait(1.5),
        modify('n-modify', 'n-invite', [(c, 'INVITE')], ua='N'),
        modify('no-video', 'call', [(c, 'INVITE')], sdp={'omit_media': ['video']}),
        modify('too-many', 'call', many),
        modify('add-c', 'call', [(c, 'INVITE')]),
        S.expect('c-invite', 'INVITE', ua='C', timeout=5),
        S.wait(1),
        modify('remove-c', 'call', [(c, 'BYE')]),
        S.expect('c-bye', 'BYE', ua='C', timeout=5),
        S.wait(0.5),
        rejoin('c-rejoin', 'C'),
        rejoin('unknown-session', 'N', uri='{{target:call}}x'),
        S.bye('b-leaves', 'b-invite', ua='B'),
        S.wait(0.5),
        rejoin('b-no-video', 'B', sdp={'omit_media': ['video']}),
        rejoin('b-no-tag', 'B', headers={'Accept-Contact': ICSI_AC}),
        rejoin('b-no-icsi', 'B', headers={'Accept-Contact': TAG_AC}),
        rejoin('b-rejoin', 'B'),
        S.wait(1),
        S.bye('b-leaves-again', 'b-rejoin', ua='B'),
        S.bye('n-leaves', 'n-invite', ua='N'),
        S.bye('a-leaves', 'call'),
        S.wait(2),
        rejoin('after-release', 'B'),
    ])
    step = 'ad hoc group call probe-a -> probe-b, probe-n'
    t.check(step, 'the call is set up (200)', 'TS 24.281 22.4.2.2', r.status('call') == 200, 200, r.status('call'))
    final = r.final('n-modify')
    status_check(t, step, 'probe-n (no <allow-adhoc-group-call-modify>) adds probe-c: 403 with warning 190',
                 R('22.4.5.1.1/p2/3)'), r, 'n-modify', 403, 190)
    t.check(step, 'the 403 reaches the client with the Warning of the controlling function',
            R('22.3.5.1.1/p3/1)', '22.3.5.1.1/p3/2)', '22.3.5.1.1/p3/3)', '22.3.5.1.1/p3/4)'),
            r.status('n-modify') == 403 and bool(warnings(final)), '403 with its Warning',
            f'{r.status("n-modify")} {warnings(final)}')
    status_check(t, step, 'modification re-INVITE without the video media: 488',
                 R('22.4.5.1.1/p2/2)', '22.3.5.1.1/p1/4)'), r, 'no-video', 488)
    status_check(t, step, 'eight users added to the call of three: 403 with warning 189',
                 R('22.4.5.1.1/p2/4)a)i)', '22.4.5.1.1/p2/4)a)i)#2'), r, 'too-many', 403, 189)
    invite = r.received('c-invite')
    t.check(step, 'probe-c added (entry with method=INVITE): 200 and probe-c invited',
            R('22.4.5.1.1/p2/4)a)ii)', '22.4.5.1.1/p2/4)a)ii)A)'), r.status('add-c') == 200 and invite is not None,
            '200, INVITE at probe-c', f'{r.status("add-c")} {invite and invite["line"]}')
    bye = r.received('c-bye')
    t.check(step, 'probe-c removed (entry with method=BYE): 200 and probe-c sent a BYE',
            R('22.4.5.1.1/p2/4)a)ii)B)', '22.4.5.1.1/p2/4)a)iv)'), r.status('remove-c') == 200 and bye is not None,
            '200, BYE at probe-c', f'{r.status("remove-c")} {bye and bye["line"]}')
    status_check(t, step, 'removed probe-c rejoins (its affiliation to the ad hoc group removed): 403 with warning 120',
                 R('22.4.4.1.1/p1/8)', '22.4.5.1.1/p2/4)v)'), r, 'c-rejoin', 403, 120)
    status_check(t, step, 'a rejoin of an MCVideo session identity that does not exist: 404', R('22.4.4.1.1/p1/2)'),
                 r, 'unknown-session', 404)
    status_check(t, step, 'rejoin without the video media: 488', R('22.4.4.1.1/p1/3)'), r, 'b-no-video', 488)
    status_check(t, step, 'rejoin with Accept-Contact without the g.3gpp.mcvideo media feature tag: 403',
                 R('22.4.4.1.1/p1/4)a)'), r, 'b-no-tag', 403)
    status_check(t, step, 'rejoin with Accept-Contact without the MCVideo ICSI: 403', R('22.4.4.1.1/p1/4)b)'), r,
                 'b-no-icsi', 403)
    status_check(t, step, 'invited probe-b, having left, rejoins (implicitly affiliated to the ad hoc group): 200',
                 R('22.4.2.2/p2/16)'), r, 'b-rejoin', 200)
    status_check(t, step, 'after the last participant left, the ad hoc group is deleted: its session identity is '
                 'unknown (404)', R('22.4.3.1.1.1/p2', '22.4.3.2/p2'), r, 'after-release', 404)


@case('MV.adhoc.4', 'Ad hoc group call following an ad hoc group emergency alert: the alert\'s participants '
                    'invited; a later call on the group joins it (123)')
def _(t):
    criteria = f'affiliated:{VF}'
    info = S.info(None, extra=(f'<anyExt><call-participants-criteria>{criteria}</call-participants-criteria>'
                               '<adhoc-alert-ind>true</adhoc-alert-ind></anyExt>'))
    group = '{{xml:alert:mcvideo-calling-group-id}}'
    on_group = S.info('adhoc', group, extra='<anyExt><adhoc-grp-emg-alert-grp-ind>true</adhoc-grp-emg-alert-grp-ind>'
                                            '</anyExt>')
    cancel = S.info(None, group, extra='<anyExt><adhoc-alert-ind>false</adhoc-alert-ind></anyExt>')
    r = t.run(uas={'A': {'user': 'probe-a', 'affiliate': [VF]}, 'B': {'user': 'probe-b', 'affiliate': [VF]},
                   'C': {'user': 'probe-c', 'affiliate': [VF]}}, steps=[
        S.message('alert', [[VIDEO_INFO, info], [LOCATION_MIME, LOCATION]], headers=MESSAGE_HEADERS),
        S.wait(1),
        S.rules('C', dict(method='INVITE', match='adhoc', status=486, count=1)),
        S.invite('call', on_group),
        S.expect('b-invite', 'INVITE', ua='B', timeout=5, match='adhoc'),
        S.expect('c-invite', 'INVITE', ua='C', timeout=5, match='adhoc'),
        S.wait(1.5),
        S.invite('c-joins', on_group, ua='C'),
        S.wait(1),
        modify('remove-c', 'call', [('{{ua:C:mcvideo_id}}', 'BYE')]),
        S.expect('c-bye', 'BYE', ua='C', timeout=5),
        S.expect('c-alert-out', 'MESSAGE', ua='C', timeout=5, match='adhoc-alert-ind>false'),
        S.bye('bye', 'call'),
        S.message('cancel', [[VIDEO_INFO, cancel]], headers=MESSAGE_HEADERS),
    ])
    step = 'ad hoc group call on the group of an emergency alert'
    t.check(step, 'the alert is accepted (200)', 'TS 24.281 12.1A.3.1', r.status('alert') == 200, 200,
            r.status('alert'))
    invited = [r.received(x) for x in ('b-invite', 'c-invite')]
    t.check(step, 'the alert\'s participants (probe-b, probe-c) are invited', R('22.4.2.2/p2/12)c)'),
            r.status('call') == 200 and all(invited), '200, INVITE at probe-b and probe-c',
            f'{r.status("call")} {[m and m["line"] for m in invited]}')
    final = r.final('c-joins')
    t.check(step, 'probe-c\'s call on the ongoing ad hoc group: 200 (OK) with an SDP answer and warning 123',
            R('22.4.7.1.1/p2/1)', '22.4.7.1.1/p2/2)', '22.4.7.1.1/p2/3)', '22.4.7.1.1/p2/4)', '22.4.7.1.1/p2/5)',
              '22.4.7.1.1/p2/7)'),
            r.status('c-joins') == 200 and 'm=video' in part(final, 'application/sdp') and
            any(code == 123 for code, _ in mc_warnings(final)), '200, SDP answer, 123',
            f'{r.status("c-joins")} {mc_warnings(final)}')
    out = r.received('c-alert-out')
    t.check(step, 'the initiator removes probe-c (method=BYE): probe-c gets a BYE and, no longer a participant of '
            'the alert\'s group, the MESSAGE with <adhoc-alert-ind> false (clause 12.1A.3.3)',
            R('22.4.5.1.1/p2/4)a)A)', '22.4.5.1.1/p2/4)a)A)I)', '22.4.5.1.1/p2/4)a)A)II)'),
            r.status('remove-c') == 200 and r.received('c-bye') is not None and out is not None,
            '200, BYE and MESSAGE at probe-c', f'{r.status("remove-c")} {bool(r.received("c-bye"))} '
            f'{out and out["line"]}')


@case('MV.adhoc.6', 'Ad hoc group call by participant criteria: a participant no longer meeting them cannot rejoin '
                    '(188)')
def _(t):
    criteria = f'affiliated:{VF}'
    pidf_none = ('<?xml version="1.0"?><presence xmlns="urn:ietf:params:xml:ns:pidf" '
                 'xmlns:mc="urn:3gpp:ns:mcvideoPresInfo:1.0" entity="{{mcvideo_id}}"><tuple id="{{client_id}}">'
                 '<status></status></tuple><mc:p-id>probe-leave</mc:p-id></presence>')
    r = t.run(uas={'A': {'user': 'probe-a', 'affiliate': [VF]}, 'B': {'user': 'probe-b', 'affiliate': [VF]},
                   'C': {'user': 'probe-c', 'affiliate': [VF]}}, steps=[
        S.invite('call', S.info('adhoc', extra=f'<anyExt><call-participants-criteria>{criteria}'
                                               '</call-participants-criteria></anyExt>')),
        S.expect('b-invite', 'INVITE', ua='B', timeout=5),
        S.expect('c-invite', 'INVITE', ua='C', timeout=5),
        S.wait(1),
        S.bye('c-leaves', 'c-invite', ua='C'),
        S.publish('c-deaffiliates', 'presence', [[VIDEO_INFO, S.info(None, '{{mcvideo_id}}')],
                                                  ['application/pidf+xml', pidf_none]], ua='C'),
        S.wait(1),
        rejoin('c-rejoin', 'C'),
        S.bye('bye', 'call'),
    ])
    step = 'ad hoc group call on the users affiliated to video-field'
    t.check(step, 'the call is set up and probe-c invited', 'TS 24.281 22.4.2.2',
            r.status('call') == 200 and r.received('c-invite') is not None, '200, INVITE at probe-c',
            f'{r.status("call")} {bool(r.received("c-invite"))}')
    status_check(t, step, 'probe-c, de-affiliated from video-field, rejoins: 403 with warning 188',
                 R('22.4.4.1.1/p1/7)'), r, 'c-rejoin', 403, 188)


@case('MV.adhoc.5', 'Ad hoc group call: released by the server when its maximum duration (TNG3) runs out',
      slow=True)
def _(t):
    b = t.lab.mcvideo_id('probe-b')
    r = t.run(uas={'A': 'probe-a', 'B': 'probe-b'}, steps=[
        S.adhoc_call('call', [b]),
        S.expect('b-invite', 'INVITE', ua='B', timeout=5),
        S.expect('a-bye', 'BYE', ua='A', timeout=75),
        S.expect('b-bye', 'BYE', ua='B', timeout=5),
    ], timeout=200)
    byes = [r.received(x) for x in ('a-bye', 'b-bye')]
    took = byes[0]['time'] - r.final('call')['time'] if byes[0] and r.final('call') else None
    t.check('ad hoc group call left running', 'both participants get a BYE when TNG3 (60 s in this lab) expires',
            R('22.4.2.2/p2/13)#2'), r.status('call') == 200 and all(byes) and took is not None and 50 <= took <= 75,
            'BYE to both after about 60 s', f'{[m and m["line"] for m in byes]} after {took and round(took, 1)} s')


# ==============================================================================
# The "ext" cases (MV_PROBE.md, mcv_ext.py): extra probe users and groups of mcv_lab.py EXT_USERS / EXT_GROUPS.
import mcv_ext as X  # noqa: E402
from mcv_probe import CONFERENCE, parts  # noqa: E402


@case('MV.adhoc.7', 'Ad hoc group call: an invitee without ad hoc participation right (188), a reliable 183 answered '
                    'with PRACK, the conference subscribers told of a joiner')
def _(t):
    b, c, m = (t.lab.mcvideo_id(n) for n in ('probe-b', 'probe-c', 'probe-m'))
    reliable = {'status': 183, 'headers': {'Require': '100rel', 'RSeq': '1'}}
    r = t.run(uas={'A': X.U('probe-a'), 'B': X.U('probe-b'), 'C': X.U('probe-c'), 'M': X.U('probe-m')}, steps=[
        S.rules('B', dict(method='INVITE', match=X.INITIAL, provisional=[reliable], delay=1.0, status=200)),
        S.rules('C', dict(method='INVITE', match=X.INITIAL, status=486, count=1)),
        S.adhoc_call('call', [b, c, m]),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5, match=X.INITIAL),
        S.expect('b-prack', 'PRACK', ua='B', timeout=3),
        S.expect('m-inv', 'INVITE', ua='M', timeout=2, match=X.INITIAL),
        S.wait(1.5),
        S.subscribe('b-sub', 'conference', '{{target:b-inv}}', ua='B', accept='application/conference-info+xml',
                    parts=[[VIDEO_INFO, S.info(None, '{{xml:b-inv:mcvideo-calling-group-id}}')]], headers=X.AC),
        S.wait(1),
        S.invite('c-join', S.info('adhoc'), ua='C', uri='{{target:call}}'),
        S.wait(1.5),
        S.bye('bye', 'call'),
    ])
    refused = [x for x in t.sip_capture() if not x.get('request') and x.get('status') == 403
               and '188' in str((x.get('headers') or {}).get('warning', x.get('headers')))]
    step = 'probe-a calls probe-b, probe-c and probe-m (no <allow-adhoc-group-call-participation>) ad hoc'
    t.check(step, 'the INVITE for probe-m is refused 403 with warning 188 by its participating function: probe-m '
            'gets no INVITE', X.R('22.3.2.1.2/p2/6)'), r.received('m-inv') is None and r.received('b-inv') is not None,
            'no INVITE at probe-m (B invited)',
            f'INVITE at M {r.received("m-inv") is not None}; at B {r.received("b-inv") is not None}; '
            f'{len(refused)} 403 with 188 in the SIP core capture',
            'the participating and controlling functions are one server: the 403 (188) between them is internal '
            'and not in the SIP core capture; what the interface shows is that probe-m is not invited')
    t.check(step, 'probe-b\'s reliable 183 (Require 100rel) is acknowledged with a PRACK', X.R('22.4.2.1.1/p3/1)'),
            r.received('b-prack') is not None, 'PRACK at probe-b', X.show(r.received('b-prack')))
    since = (r.final('c-join') or {}).get('time', 0) - 0.2
    sub_call = r.step('b-sub').get('call_id')
    notes = [x for x in r.incoming(ua='B', method='NOTIFY', after=since) if x['call_id'] == sub_call and c in x['body']]
    t.check('probe-c (refused the invitation) joins the ongoing ad hoc group call; probe-b is subscribed to its '
            'conference state', 'probe-b gets a NOTIFY naming probe-c', X.R('22.4.7.1.1/p2/8)', '22.4.7.1.1/p2/9)'),
            r.status('b-sub') == 200 and r.status('c-join') == 200 and bool(notes), 'SUBSCRIBE 200, join 200, NOTIFY',
            f'SUBSCRIBE {r.status("b-sub")}, join {r.status("c-join")}, {len(notes)} NOTIFY naming probe-c')


# ------------------------------------------------------------------------------
@case('MV.adhoc.101', 'Ad hoc group call with end-to-end security: the preconfigured group whose security material '
      'keys the call is determined (protected lab)')
def _(t):
    import mcv_keys
    if mcv_keys.lab_kms(t.lab) is None:
        t.check('lab', 'a protected lab (--protected --xml-protection)', 'TS 24.281 6.6.2', 'na',
                'confidentiality protection on', 'off', 'run on lab-mcvp-prot (MCVP_PROJECT=mcvpp)')
        return
    ca, cb = mcv_keys.csk_for(t.lab, 'probe-a'), mcv_keys.csk_for(t.lab, 'probe-b')
    b = t.lab.mcvideo_id('probe-b')
    server = __import__('json').loads((t.lab.directory / 'generated/mcvideo-server.json').read_text())
    groups = server['mcvideo'].get('adhoc_call', {}).get('security_groups', [])
    e2e = '<anyExt><end-to-end-security>true</end-to-end-security></anyExt>'
    r = t.run(uas={'A': dict(user='probe-a', csk=ca.upload), 'B': dict(user='probe-b', csk=cb.upload)}, steps=[
        S.rules('B', dict(method='INVITE', status=200, sdp=True, sdp_options={'profile': 'RTP/SAVP'})),
        S.adhoc_call('call', [b], info_extra=e2e, sdp={'profile': 'RTP/SAVP'}),
        S.expect('b-inv', 'INVITE', ua='B', timeout=8),
        S.wait(1),
        S.bye('bye', 'call'),
    ])
    final = r.final('call')
    clear, found = ca.open_xml(part(final, VIDEO_INFO) or '') if final else ('', [])
    chosen = xml_text(clear, 'preconfigured-group-id') if clear else None
    t.check('ad hoc group call INVITE with <end-to-end-security> "true" and protected media (RTP/SAVP)',
            'the preconfigured group is determined: the 200 (OK) names it in <preconfigured-group-id>, a group of the '
            'configured ad hoc security groups whose member the initiator is', R('22.4.2.2/p2/11)'),
            r.status('call') == 200 and chosen in groups, f'200 with <preconfigured-group-id> one of {groups}',
            f'{r.status("call")} {chosen!r} (encrypted parts {found})',
            'mcvideo.adhoc_call.security_groups of the lab; probe-a and probe-b are members of adhoc-security')
