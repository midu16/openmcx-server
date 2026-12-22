#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Active MCVideo server probe, family mix (wave 6, bucket q3): server rows whose replay evidence was too coarse
(their rule never fired in the client-suite captures, or they borrowed a neighbour's): the SIP INFO after the ACK of a
private call 200 (OK) with warning 149, an upgrade refusal forwarded, the <originated-by> of an alert cancellation
notice, the ambient viewing BYE to the viewing user after the viewed-to user's 200 (OK), the subscription to the users
of a functional alias, the ad hoc call's location copy and the removal of a participant no longer meeting the
criteria, and TS 24.581 transmission and reception control: the implicit request at call establishment, the Media
Transmission Notification to a joining participant, Receive Media Response (Rejected) in 'U: not permitted to
receive', the Active SSRC List (manual and automatic reception) and the media stopped at a call release.
Edited by the mix family only; API in mcv_probe.py and MCV_PROBE.md.

Lab: the clear lab with the extra probe users and groups (mcv_lab.py prepare, then mcv_lab.py ext): probe-e, the
group video-tng3 (TNG3 8 s). The lab-only transmission control commands of src/mcvideo/lab_commands.cpp
(tc-reject-receive) stand for the reception control arbitration logic's decision to reject (TS 24.581 clause 6.3.7.3.4
step 2: the decision is the server's).

Specifications: TS 24.281 V19.6.0 (Rel-19), TS 24.581 V19.2.0 (Rel-19).
"""

import time

from mcv_cases_calls import ambient_call
from mcv_cases_mgmt import CONTROL, PATROL, fa_entries, fa_pidf, info as minfo, notifies, req_type
from mcv_cases_tc import (DLG, GR_IDLE, IMPLICIT, NOT_PERMITTED, PERMITTED, QUEUE, Cue, cause, group, members,
                          mcvideo_id, reception_events, result, rtp, rtp_to, sent_rtp, setup, since, states, tc,
                          tc_wait)
from mcv_probe import LISTS, PIDF, S, VIDEO_INFO, case, header, part, parts, tc_field, xml_attr, xml_text
import mcv_ext as X

R, R5 = X.R, X.R5
D = 'mcx.test'
VF = f'sip:video-field@{D}'


def ack_of(r, step, ua):
    """The ACK a UA sent for the final response of an INVITE step (same Call-ID and CSeq number)."""
    sent = r.sent(step)
    if not sent:
        return None
    number = sent['cseq'].split()[0]
    return next((m for m in r.messages if m['ua'] == ua and m['dir'] == 'out' and m['request']
                 and m['method'] == 'ACK' and m['call_id'] == sent['call_id'] and m['cseq'].split()[0] == number), None)


def info_after(r, step, ua):
    """The first SIP INFO a UA received in the dialog of an INVITE step (None when none)."""
    sent = r.sent(step)
    if not sent:
        return None
    return next((m for m in r.incoming(ua=ua, method='INFO') if m['call_id'] == sent['call_id']), None)


def info_check(t, r, step, ua, title, refs):
    """One check: after the ACK of the step's 200 (OK) with warning 149, a SIP INFO in its dialog."""
    final, ack, inf = r.final(step), ack_of(r, step, ua), info_after(r, step, ua)
    warned = r.status(step) == 200 and 149 in X.codes(final)
    t.check(title, 'the 200 (OK) has warning 149 SIP INFO request pending', 'TS 24.281 6.3.3.1.17',
            warned, '200 with 149', X.show(final), 'plumbing: the situation of the item')
    package = header(inf, 'Info-Package') if inf else ''
    ok = (warned and ack is not None and inf is not None and inf['time'] >= ack['time']
          and 'g.3gpp.mcvideo-info' in package and X.ind(inf, 'emergency-ind') == 'true'
          and X.ind(inf, 'alert-ind') == 'false')
    t.check(title, 'after the ACK the controlling function sends the SIP INFO of clause 6.3.3.1.17 (the clause the '
            'item calls 6.3.3.1.18): Info-Package g.3gpp.mcvideo-info, <emergency-ind> true, <alert-ind> false',
            refs, ok, 'INFO after the ACK, emergency true, alert false',
            f"ACK {ack and round(ack['time'], 3)} INFO {inf and round(inf['time'], 3)} package {package!r} "
            f"emergency {inf and X.ind(inf, 'emergency-ind')} alert {inf and X.ind(inf, 'alert-ind')}",
            'TS 24.281 V19.6.0 cites its clauses 6.3.3.1.x with the TS 24.379 numbering: "6.3.3.1.18" is the INFO of '
            'clause 6.3.3.1.17')


# ------------------------------------------------------------------------------
@case('MV.mix.1', 'Private calls: the SIP INFO after the ACK of a 200 (OK) with warning 149 (initial INVITE and '
                  'upgrade); a refusal of the upgrade by the callee forwarded to the caller')
def _(t):
    b = t.lab.mcvideo_id('probe-b')
    em_alert = X.flags(emergency=True, alert=True)
    r = t.run(uas={'E': X.U('probe-e'), 'B': X.U('probe-b')}, steps=[
        # probe-e has the emergency private call right but no alert right: the alert is unauthorised (149).
        S.private_call('em', b, ua='E', info_extra=em_alert, headers={'Resource-Priority': X.RP_EMERGENCY},
                       extra_parts=[[X.LOCATION_INFO, X.LOCATION]]),
        S.wait(2),
        S.bye('em-bye', 'em', ua='E'),
        S.wait(1),
        S.private_call('call', b, ua='E'),
        S.wait(0.5),
        X.reinvite('upgrade', 'call', ua='E', session_type='private', emergency=True, alert=True, rp=X.RP_EMERGENCY),
        S.wait(2),
        X.reinvite('downgrade', 'call', ua='E', session_type='private', emergency=False),
        S.wait(0.5),
        S.bye('bye', 'call', ua='E'),
    ])
    info_check(t, r, 'em', 'E', 'probe-e (no alert right) makes an emergency private call to probe-b with '
               '<alert-ind> true', R('10.2.2.4.2/p7'))
    info_check(t, r, 'upgrade', 'E', 'probe-e (no alert right) upgrades its private call to emergency with '
               '<alert-ind> true', R('10.2.2.4.3/p4'))

    # 10.2.2.4.3 p5: probe-b refuses the upgrade re-INVITE with a 403 without SDP, with a Warning and an
    # mcvideo-info body of its own; the controlling function forwards that response to probe-a.
    marker = '<anyExt><mix-marker>probe-b-refusal</mix-marker></anyExt>'
    refusal_info = S.info(None, None, client_id=None, extra=marker)
    r2 = t.run(uas={'A': X.U('probe-a'), 'B': X.U('probe-b')}, steps=[
        S.private_call('call', b),
        S.expect('b-inv', 'INVITE', ua='B', timeout=4, match=X.INITIAL),
        S.wait(0.5),
        S.rules('B', dict(method='INVITE', match=X.REINVITE, status=403, count=1,
                          warning='399 probe-b "mix1 upgrade refused"', parts=[[VIDEO_INFO, refusal_info]])),
        X.reinvite('upgrade', 'call', session_type='private', emergency=True, rp=X.RP_EMERGENCY),
        S.wait(0.5),
        S.bye('bye', 'call'),
    ])
    final = r2.final('upgrade')
    reached = [m for m in r2.incoming(ua='B', method='INVITE') if m['call_id'] == (r2.received('b-inv') or {}).get(
        'call_id')][1:]
    got_info = part(final, VIDEO_INFO) or ''
    warning = header(final, 'Warning')
    step = 'probe-a upgrades its private call to emergency; probe-b refuses the re-INVITE (403, no SDP)'
    t.check(step, 'plumbing: the re-INVITE reaches probe-b', 'TS 24.281 10.2.2.4.3', bool(reached),
            're-INVITE at probe-b', len(reached))
    t.check(step, 'the 403 is forwarded to probe-a with probe-b\'s Warning and its mcvideo-info body',
            R('10.2.2.4.3/p5'), r2.status('upgrade') == 403 and 'mix1 upgrade refused' in warning
            and 'probe-b-refusal' in got_info, '403, probe-b\'s Warning and body',
            f'{r2.status("upgrade")} Warning {warning!r} body marker {"probe-b-refusal" in got_info} '
            f'parts {[k for k, _ in parts(final)] if final else None}')


# ------------------------------------------------------------------------------
@case('MV.mix.2', 'Emergency alert cancellation without (or with an unauthorised) emergency cancellation: the '
                  'notice to the affiliated members not in a call copies <originated-by>')
def _(t):
    a = t.lab.mcvideo_id('probe-a')
    r = t.run(uas={'A': X.U('probe-a', affiliate=[VF]), 'B': X.U('probe-b', affiliate=[VF]),
                   'C': X.U('probe-c', affiliate=[VF])}, steps=[
        X.alert_message('alert', VF),
        S.wait(1),
        X.alert_message('cancel', VF, ua='B', alert=False, originated_by=a, location=False),
        S.expect('c-note', 'MESSAGE', ua='C', timeout=4, match=r'alert-ind[^<]*<mcvideoBoolean>false'),
        S.wait(1),
    ])
    step = 'probe-a alerts on video-field (no call); probe-b cancels it with <originated-by> probe-a, no <emergency-ind>'
    t.check(step, 'plumbing: the alert and the cancellation are answered 200', 'TS 24.281 11.2.3.2',
            r.status('alert') == 200 and r.status('cancel') == 200, '200, 200',
            [X.show(r.final('alert')), X.show(r.final('cancel'))])
    note = r.received('c-note')
    got = X.ind(note, 'originated-by') if note else None
    t.check(step, 'the affiliated, not joined probe-c gets the cancellation notice with <originated-by> probe-a '
            '(copied from the request)', R('11.2.3.2/p1/2)c)iii)'), note is not None and got == a, a,
            got if note else 'no MESSAGE at probe-c')

    # The same with <emergency-ind> false from probe-y (alert cancellation right, no emergency cancellation right:
    # an unauthorised emergency call cancellation, so branch c) applies too).
    g = X.G(t, 'video-ext3')
    r2 = t.run(uas={'A': X.U('probe-a', affiliate=[g]), 'Y': X.U('probe-y', affiliate=[g]),
                    'C': X.U('probe-c', affiliate=[g])}, steps=[
        X.alert_message('alert', g),
        S.wait(1),
        X.alert_message('cancel', g, ua='Y', alert=False, emergency=False, originated_by=a, location=False),
        S.expect('c-note', 'MESSAGE', ua='C', timeout=4, match=r'alert-ind[^<]*<mcvideoBoolean>false'),
        S.wait(1),
    ])
    step = ('probe-a alerts on video-ext3; probe-y (no emergency cancellation right) cancels it with <emergency-ind> '
            'false and <originated-by> probe-a')
    t.check(step, 'plumbing: the alert and the cancellation are answered 200', 'TS 24.281 11.2.3.2',
            r2.status('alert') == 200 and r2.status('cancel') == 200, '200, 200',
            [X.show(r2.final('alert')), X.show(r2.final('cancel'))])
    note = r2.received('c-note')
    got = X.ind(note, 'originated-by') if note else None
    t.check(step, 'probe-c\'s notice carries <originated-by> probe-a', R('11.2.3.2/p1/2)c)iii)'),
            note is not None and got == a, a, got if note else 'no MESSAGE at probe-c')


# ------------------------------------------------------------------------------
@case('MV.mix.3', 'Ambient viewing call released by the server: the BYE to the viewing user only after the viewed-to '
                  'user\'s 200 (OK) to its BYE')
def _(t):
    b = t.lab.mcvideo_id('probe-b')
    r = t.run(uas={'A': X.U('probe-a'), 'B': X.U('probe-b'), 'C': X.U('probe-c')}, steps=[
        # probe-b answers the BYE of the ambient viewing call 2 s late.
        S.rules('B', dict(method='BYE', status=200, delay=2, count=1)),
        ambient_call('view', b),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5),
        S.wait(1.5),
        S.private_call('c-calls-b', b, ua='C', timeout=10),
        S.expect('a-bye', 'BYE', ua='A', timeout=8),
        S.wait(1),
        S.bye('end-c', 'c-calls-b', ua='C'),
    ])
    inv = r.received('b-inv')
    b_bye = next((m for m in r.incoming(ua='B', method='BYE') if inv and m['call_id'] == inv['call_id']), None)
    b_ok = next((m for m in r.answer(b_bye) if m['status'] == 200), None) if b_bye else None
    a_bye = r.received('a-bye')
    step = 'probe-a views probe-b; probe-c calls probe-b (call request for the viewed-to client); probe-b answers ' \
           'the BYE 2 s late'
    t.check(step, 'plumbing: the ambient viewing call is set up and probe-b gets the BYE first', 'TS 24.281 15.4.3',
            r.status('view') == 200 and b_bye is not None, '200, BYE at probe-b',
            f'{r.status("view")} {b_bye and b_bye["line"]}')
    reason = X.ind(a_bye, 'release-reason') if a_bye else None
    t.check(step, 'the BYE in the viewing user\'s dialog comes after probe-b\'s 200 (OK) to its BYE',
            R('15.4.3/p4/4)'), a_bye is not None and b_ok is not None and a_bye['time'] >= b_ok['time']
            and a_bye['call_id'] == (r.sent('view') or {}).get('call_id'),
            'BYE at probe-a, in the ambient viewing dialog, after the 200',
            f"BYE at probe-b {b_bye and round(b_bye['time'], 3)}, its 200 at {b_ok and round(b_ok['time'], 3)}, BYE at probe-a {a_bye and round(a_bye['time'], 3)} "
            f"(reason {reason})")


# ------------------------------------------------------------------------------
@case('MV.mix.4', 'Subscription to the users of a functional alias (fa-user-status-determination): 200, NOTIFYs '
                  'about the alias named in <mcvideo-request-uri> with the per-functional alias PIDF')
def _(t):
    a = t.lab.mcvideo_id('probe-a')
    fa = lambda name, aliases, pid, expires='4294967295': S.publish(
        name, 'presence', [[VIDEO_INFO, minfo('{{mcvideo_id}}')], [PIDF, fa_pidf('{{mcvideo_id}}', '{{client_id}}',
                                                                                  aliases, pid)]],
        expires=expires)
    r = t.run(uas={'A': X.U('probe-a'), 'C': X.U('probe-c')}, steps=[
        S.subscribe('c-users', 'presence', f'sip:mcvideo@{D}', ua='C', expires='4294967295', parts=[[VIDEO_INFO, minfo(
            PATROL, ext=req_type('fa-user-status-determination'))]]),
        S.wait(1),
        fa('control', [CONTROL], 'mix4-control'),
        S.wait(1.5),
        fa('both', [CONTROL, PATROL], 'mix4-both'),
        S.wait(1.5),
        fa('off', [], 'mix4-off', expires='0'),
        S.wait(1),
        S.request('c-unsub', 'SUBSCRIBE', ua='C', dialog='c-users', headers={'Event': 'presence', 'Expires': '0'}),
    ])
    final = r.final('c-users')
    step = 'probe-c (allowed) subscribes to the users of patrol-car-12-camera (Expires 4294967295)'
    t.check(step, 'the server owning the alias answers 200 (OK)', R('20.2.2.3.4/p2/6)'), r.status('c-users') == 200,
            200, X.show(final))
    seen = notifies(r, 'C', 'c-users')
    t_control, t_both = (r.sent('control') or {}).get('time', 0), (r.sent('both') or {}).get('time', 1e18)
    listed = lambda m: a in [x for x, s, _ in fa_entries(m) if s in (None, 'activated')]
    early = [m for m in seen if t_control <= m['time'] < t_both and listed(m)]
    late = [m for m in seen if m['time'] >= t_both and listed(m)]
    entities = {xml_attr(m.get('body', ''), 'presence', 'entity') for m in seen if m.get('body')}
    t.check(step, 'the subscription is about the alias of <mcvideo-request-uri>: probe-a activating control-room '
            'does not list it, activating patrol-car-12-camera does; the NOTIFY PIDF entity is that alias',
            R('20.2.2.2.10/p2/2)'), r.status('control') == 200 and not early and bool(late) and entities == {PATROL},
            f'no listing after control-room, listed after patrol-car-12-camera, entity {PATROL}',
            f'control-room {r.status("control")}: {len(early)} listing; both {r.status("both")}: {len(late)} listing; '
            f'entities {sorted(e or "" for e in entities)}')
    in_dialog = [m for m in seen if m['time'] >= (final or {}).get('time', 0)]
    t.check(step, 'the subscriber gets the 200 (OK) and, during the subscription, NOTIFY requests in its dialog',
            R('20.2.2.2.10/p3'), r.status('c-users') == 200 and len(in_dialog) >= 2,
            '200 and NOTIFYs in the dialog', f'{r.status("c-users")}; {len(in_dialog)} NOTIFY',
            'the serving and the owning server are one server in this lab: the forwarding is internal, the subscriber '
            'sees what the item asks for')
    kinds = [[k for k, _ in parts(m)] or [header(m, 'Content-Type')] for m in seen]
    pidf_ok = bool(late) and all(PIDF in (header(m, 'Content-Type') or '') or PIDF in [k for k, _ in parts(m)]
                                 for m in late) and bool(fa_entries(late[0]))
    t.check(step, 'the NOTIFY carries an application/pidf+xml body with the per-functional alias information (the '
            '<functionalAlias> entries of the alias\' users)', R('20.2.2.3.5/p1/4)'), pidf_ok,
            'application/pidf+xml with functionalAlias entries', f'{kinds[-3:]}; entries '
            f'{fa_entries(late[0]) if late else None}')


# ------------------------------------------------------------------------------
@case('MV.mix.5', 'Ad hoc group calls: the originator\'s location-info copied into the INVITEs; a participant no longer '
                  'meeting the criteria released by BYE (its media stopped)')
def _(t):
    b, c = t.lab.mcvideo_id('probe-b'), t.lab.mcvideo_id('probe-c')
    r = t.run(uas={'A': X.U('probe-a'), 'B': X.U('probe-b'), 'C': X.U('probe-c')}, steps=[
        S.adhoc_call('call', [b, c], extra_parts=[[X.LOCATION_INFO, X.LOCATION]]),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5),
        S.expect('c-inv', 'INVITE', ua='C', timeout=5),
        S.wait(1),
        S.bye('bye', 'call'),
    ])
    got = {n: part(r.received(n), X.LOCATION_INFO) for n in ('b-inv', 'c-inv')}
    ok = all(g and '<threebytes>2</threebytes>' in g and '<threebytes>1</threebytes>' in g
             and 'ReportType="Emergency"' in g for g in got.values())
    t.check('ad hoc call probe-a -> probe-b, probe-c with an application/vnd.3gpp.mcvideo-location-info+xml body',
            'the INVITEs to probe-b and probe-c carry the originator\'s location-info body', R('22.4.2.1.1/p2/8)'),
            r.status('call') == 200 and ok, 'the same location report at both',
            f"call {r.status('call')}; " + str({n: (g[:160] if g else None) for n, g in got.items()}) + "; parts "
            + str({n: [k for k, _ in parts(r.received(n))] for n in got if r.received(n)}),
            'src/server/adhoc.cpp:535 invite_adhoc_member: the INVITE carries service_parts(info) only (mcvideo-info '
            'and resource list), the location-info of the initiator\'s INVITE is not kept in the session')

    criteria = f'affiliated:{VF}'
    pidf_none = ('<?xml version="1.0"?><presence xmlns="urn:ietf:params:xml:ns:pidf" '
                 'xmlns:mc="urn:3gpp:ns:mcvideoPresInfo:1.0" entity="{{mcvideo_id}}"><tuple id="{{client_id}}">'
                 '<status></status></tuple><mc:p-id>mix5-leave</mc:p-id></presence>')
    r2 = t.run(uas={'A': X.U('probe-a', affiliate=[VF]), 'B': X.U('probe-b', affiliate=[VF]),
                    'C': X.U('probe-c', affiliate=[VF])}, steps=[
        S.invite('call', S.info('adhoc', extra=f'<anyExt><call-participants-criteria>{criteria}'
                                               '</call-participants-criteria></anyExt>'), sdp={'fmtp': QUEUE}),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5),
        S.expect('c-inv', 'INVITE', ua='C', timeout=5),
        S.wait(0.5),
        S.tc('req', 'call', 'Transmission Request', [('Transmission Priority', 1)]),
        S.tc_wait('granted', 'call', 'Transmission Granted'),
        S.tc('c-rmr', 'c-inv', 'Receive Media Request', ua='C'),
        S.tc_wait('c-rmr-ok', 'c-inv', 'Receive Media Response', ua='C'),
        S.rtp('call', count=25, name='rtp-before', ssrc='granted'),
        S.publish('c-deaffiliates', 'presence', [[VIDEO_INFO, S.info(None, '{{mcvideo_id}}')], [PIDF, pidf_none]],
                  ua='C'),
        S.rtp('call', count=150, name='rtp-during', ssrc='granted'),
        S.wait(0.5),
        S.bye('bye', 'call'),
    ])
    inv = r2.received('c-inv')
    c_bye = next((m for m in r2.incoming(ua='C', method='BYE') if inv and m['call_id'] == inv['call_id']), None)
    pub = r2.final('c-deaffiliates')
    step = ('ad hoc call on the users affiliated to video-field (A transmits, C receives); probe-c de-affiliates '
            'without leaving')
    t.check(step, 'plumbing: the call is set up, A granted, C receives A\'s video',
            'TS 24.281 22.4.2.1.1', r2.status('call') == 200 and r2.tc_of('granted') is not None
            and result(r2.tc_of('c-rmr-ok')) == 1, '200, granted, Result 1',
            (r2.status('call'), r2.tc_of('granted') is not None, result(r2.tc_of('c-rmr-ok'))))
    vssrc = tc_field(r2.tc_of('granted'), 'Video SSRC of the Transmitting User')
    s, e, _ = sent_rtp(r2, 'rtp-during')
    after = rtp_to(t, r2, 'C', c_bye['time'], (e or 0) + 0.5, vssrc) if c_bye else []
    before = rtp_to(t, r2, 'C', 0, c_bye['time'] if c_bye else 1e18, vssrc)
    t.check(step, 'no longer meeting the criteria, probe-c is removed: the controlling function sends it a BYE, and '
            'A\'s video no longer reaches it (the media plane released for it)', R('22.4.3.1.2.1/p1'),
            c_bye is not None and pub is not None and c_bye['time'] > pub['time'] and len(before) >= 10 and not after,
            'BYE at probe-c after its de-affiliation; video before, none after',
            f"de-affiliation {r2.status('c-deaffiliates')}; BYE "
            f"{'+%.1f s' % (c_bye['time'] - pub['time']) if c_bye and pub else 'none'}; packets before {len(before)}, "
            f"after {len(after)}", 'the server re-evaluates the criteria every 2 s (server.cpp revalidate_adhoc)')


# ------------------------------------------------------------------------------
@case('MV.mix.6', 'Implicit Transmission request at call establishment granted as a Transmission Media Request; a '
                  'participant joining while another transmits gets the Media Transmission Notification')
def _(t):
    a = mcvideo_id(t, 'A')
    log = Cue(t, [])  # its event window starts now
    r = t.run(uas=members(t), steps=[S.rules('C', dict(method='INVITE', status=480, count=1))]
              + setup(t, 'B', sdp={'fmtp': IMPLICIT}) + [
        tc_wait('granted', 'A', 'Transmission Granted', since='dialog'),
        tc_wait('b-mtn', 'B', 'Media Transmission Notification', since='dialog'),
        rtp('a-rtp', 'A', count=10),
        S.group_call('join', group(t), ua='C', sdp={'fmtp': QUEUE}),
        S.wait(1.5),
        tc('a-end', 'A', 'Transmission End Request'),
        tc_wait('a-end-ok', 'A', 'Transmission End Response'),
        S.wait(0.5),
    ])
    answer = r.final('call')
    fmtp = (answer or {}).get('body') or ''
    granted = r.tc_of('granted')
    audio = tc_field(granted, 'Audio SSRC of the Transmitting User')
    video = tc_field(granted, 'Video SSRC of the Transmitting User')
    step = 'A calls video-field with mc_implicit_request (no mc_granted negotiated)'
    mtn = r.tc_of('b-mtn')
    t.check(step, 'the implicit request is taken as a Transmission Media Request in \'G: Transmit Idle\' and granted '
            '(clause 6.3.4.3.3 step 3): A gets Transmission Granted with an audio and a video SSRC, B the Media '
            'Transmission Notification naming A', R5('6.3.4.2.2/p2/3.a.i.'),
            r.status('call') == 200 and 'mc_granted' not in fmtp and granted is not None and audio is not None
            and video is not None and mtn is not None and tc_field(mtn, 'User Id of the Transmitting User') == a,
            'no mc_granted in the answer; Granted with SSRCs; MTN to B naming A',
            f"mc_granted in answer {'mc_granted' in fmtp}; granted {granted is not None} ssrcs {audio} {video}; "
            f"MTN {mtn and tc_field(mtn, 'User Id of the Transmitting User')}")
    join = r.final('join')
    got = next(iter(since(r, 'C', join, 1.5, 'Media Transmission Notification')), None)
    time.sleep(1.0)
    events = log.events()
    c = mcvideo_id(t, 'C')
    c_states = [e for e in events if e.get('event') == 'reception_state' and e.get('user_id') == c]
    c_live = [e for e in c_states if e.get('state') not in ('Start-stop', 'Releasing')]
    t.check('C (declined the call\'s INVITE) joins the call while A transmits', 'C enters \'U: not permitted to '
            'receive\' and is sent the Media Transmission Notification of A\'s transmission (A\'s identity and video '
            'SSRC)', 'req 24.581:6.3.7.2.2/p1/2.+2ii.',  # the exact name: a citation cannot write the list "+2"
            r.status('join') == 200 and got is not None and tc_field(got, 'User Id of the Transmitting User') == a
            and tc_field(got, 'Video SSRC of the Transmitting User') == video
            and bool(c_live) and c_live[0].get('state') == NOT_PERMITTED,
            'MTN naming A with its video SSRC; U: not permitted to receive',
            f"{r.status('join')}; MTN {got and (tc_field(got, 'User Id of the Transmitting User'), tc_field(got, 'Video SSRC of the Transmitting User'))}; "
            f"C states {[e.get('state') for e in c_states]}")


# ------------------------------------------------------------------------------
@case('MV.mix.7', "Receive Media Request in 'U: not permitted to receive' ('Gr: Reception Idle') rejected by the "
                  'reception control logic: Receive Media Response (Rejected), Result 0, cause #0 or #1')
def _(t):
    a, b, c = (mcvideo_id(t, x) for x in 'ABC')
    log = Cue(t, [])
    log.command(f'tc-reject-receive {b} 0')
    log.command(f'tc-reject-receive {c} 1')
    try:
        r = t.run(uas=members(t), steps=setup(t) + [
            tc('req', 'A', 'Transmission Request', [('Transmission Priority', 1)]),
            tc_wait('granted', 'A', 'Transmission Granted'),
            tc('b-rmr', 'B', 'Receive Media Request'),
            tc_wait('b-no', 'B', 'Receive Media Response'),
            tc('c-rmr', 'C', 'Receive Media Request'),
            tc_wait('c-no', 'C', 'Receive Media Response'),
            rtp('a-rtp', 'A', count=20),
            tc('end', 'A', 'Transmission End Request'),
            tc_wait('end-ok', 'A', 'Transmission End Response'),
            S.wait(0.5),
        ])
        time.sleep(1.0)
        events = reception_events(log.events(), {a, b, c}, a)
    finally:
        done = log.finish()
    general = states(events)
    accepted = [e for e in general if e.get('state') != GR_IDLE and e.get('state') not in ('Start-stop', 'Releasing')]
    bn, cn = r.tc_of('b-no'), r.tc_of('c-no')
    perm = [e for u in (b, c) for e in states(events, u) if e.get('state') == PERMITTED]
    s, e, _ = sent_rtp(r, 'a-rtp')
    leaked = rtp_to(t, r, 'B', s or 0, (e or 0) + 0.3) + rtp_to(t, r, 'C', s or 0, (e or 0) + 0.3)
    step = ("A transmits; nobody receives ('Gr: Reception Idle'); B and C, not permitted to receive, ask to receive "
            'and the reception control logic refuses (lab tc-reject-receive)')
    t.check(step, 'a Receive Media Response (Rejected) is sent to each', R5('6.3.6.3.6/p1/1.a.', '6.3.7.3.4/p1/2.'),
            bn is not None and cn is not None and result(bn) == 0 and result(cn) == 0,
            'Receive Media Response with Result 0 to B and C', (result(bn), result(cn), done))
    t.check(step, 'its Result field is 0 (Receive media rejected)', R5('6.3.6.3.6/p1/1.a.ii.'),
            result(bn) == 0 and result(cn) == 0, '0, 0', (result(bn), result(cn)))
    t.check(step, 'B\'s rejection carries Reject Cause #0 (Insufficient downlink bandwidth)', R5('6.3.7.3.4/p1/2.b.i.'),
            bn is not None and cause(bn) == 0, 0, cause(bn) if bn else None)
    t.check(step, 'C\'s rejection carries Reject Cause #1 (No permission to receive)', R5('6.3.7.3.4/p1/2.b.ii.'),
            cn is not None and cause(cn) == 1, 1, cause(cn) if cn else None)
    t.check(step, "after the rejections nobody receives: 'Gr: Reception Idle' and 'U: not permitted to receive' "
            "kept, A's video goes to nobody", 'TS 24.581 6.3.6.3.6',
            not accepted and not perm and s is not None and not leaked,
            'no state change, no packet', ([x.get('state') for x in general], len(perm), len(leaked)))


# ------------------------------------------------------------------------------
@case('MV.mix.8', 'Active SSRC List: the media sent to a participant is the streams in its list (manual reception: '
                  'after its Receive Media Request; automatic reception in an emergency call: from the notification)')
def _(t):
    a, b, c = (mcvideo_id(t, x) for x in 'ABC')
    log = Cue(t, [])
    r = t.run(uas=members(t), steps=setup(t) + [
        tc('req', 'A', 'Transmission Request', [('Transmission Priority', 1)]),
        tc_wait('granted', 'A', 'Transmission Granted'),
        rtp('rtp-0', 'A', count=20),
        tc('b-rmr', 'B', 'Receive Media Request'),
        tc_wait('b-rmr-ok', 'B', 'Receive Media Response'),
        rtp('rtp-1', 'A'),
        tc('end', 'A', 'Transmission End Request'),
        tc_wait('end-ok', 'A', 'Transmission End Response'),
        S.wait(0.5),
    ])
    time.sleep(1.0)
    events = reception_events(log.events(), {a, b, c}, a)
    vssrc = tc_field(r.tc_of('granted'), 'Video SSRC of the Transmitting User')
    b_perm = next((e for e in states(events, b) if e.get('state') == PERMITTED), None)
    c_perm = [e for e in states(events, c) if e.get('state') == PERMITTED]
    s0, e0, _ = sent_rtp(r, 'rtp-0')
    e0 = min((e0 or 0) + 0.3, (r.tc_of('b-rmr') or {}).get('t', 0)) if e0 else 0
    s1, e1, _ = sent_rtp(r, 'rtp-1')
    to_b0 = rtp_to(t, r, 'B', s0 or 0, e0)
    to_b1 = rtp_to(t, r, 'B', s1 or 0, (e1 or 0) + 0.3)
    to_c1 = rtp_to(t, r, 'C', s1 or 0, (e1 or 0) + 0.3)
    step = 'normal call (manual reception): A transmits; B asks to receive, C does not'
    t.check(step, "B's Active SSRC List holds A's video SSRC once granted, and B gets exactly that stream (none "
            "before); C's list stays empty and C gets nothing", R5('6.3.7.1/p16'),
            b_perm is not None and vssrc in (b_perm.get('active_ssrcs') or []) and not to_b0 and len(to_b1) >= 20
            and {x[1] for x in to_b1} == {vssrc} and not c_perm and not to_c1,
            f'B list [{vssrc}, ...]; B 0 then ~25 packets of {vssrc}; C none',
            f"B list {b_perm and b_perm.get('active_ssrcs')}; B before {len(to_b0)} after {len(to_b1)} "
            f"SSRCs {sorted({x[1] for x in to_b1})}; C permitted {len(c_perm)}, packets {len(to_c1)}")

    g = group(t)
    log2 = Cue(t, [])
    r2 = t.run(uas=members(t), steps=[
        X.call('call', g, emergency=True, rp=X.RP_EMERGENCY, sdp={'fmtp': QUEUE}),
        S.expect(DLG['B'], 'INVITE', ua='B', timeout=6),
        S.expect(DLG['C'], 'INVITE', ua='C', timeout=6),
        S.wait(0.5),
        tc('req', 'A', 'Transmission Request', [('Transmission Priority', 1)]),
        tc_wait('granted', 'A', 'Transmission Granted'),
        tc_wait('b-mtn', 'B', 'Media Transmission Notification', since='dialog'),
        rtp('rtp', 'A'),
        tc('end', 'A', 'Transmission End Request'),
        tc_wait('end-ok', 'A', 'Transmission End Response'),
        X.reinvite('cancel', 'call', group=g, emergency=False),
        S.wait(0.5),
    ])
    time.sleep(1.0)
    events = reception_events(log2.events(), {a, b, c}, a)
    vssrc = tc_field(r2.tc_of('granted'), 'Video SSRC of the Transmitting User')
    mtn = r2.tc_of('b-mtn')
    mode = tc_field(mtn, 'Reception Mode') if mtn else None
    lists = {u: next((e.get('active_ssrcs') for e in states(events, u) if e.get('state') == PERMITTED), None)
             for u in (b, c)}
    s, e, _ = sent_rtp(r2, 'rtp')
    to = {n: rtp_to(t, r2, n, s or 0, (e or 0) + 0.3) for n in 'BC'}
    step = 'emergency call (automatic reception): A transmits; B and C ask nothing'
    t.check(step, "the Media Transmission Notification gives automatic reception; A's video SSRC is put in B's and "
            "C's Active SSRC Lists and both get exactly that stream", R5('6.3.7.1/p16'),
            r2.status('call') == 200 and mode == 0 and all(vssrc in (lst or []) for lst in lists.values())
            and all(len(x) >= 20 and {p[1] for p in x} == {vssrc} for x in to.values()),
            f'Reception Mode automatic; lists with {vssrc}; ~25 packets each',
            f"call {r2.status('call')}; mode {mode!r}; lists {lists}; packets "
            f"{ {n: (len(x), sorted({p[1] for p in x})) for n, x in to.items()} }")
    t.check(step, 'plumbing: the emergency state is cancelled again', 'TS 24.281 9.2.1.4.7',
            r2.status('cancel') == 200, 200, X.show(r2.final('cancel')))


# ------------------------------------------------------------------------------
@case('MV.mix.9', 'Call release (TNG3 on video-tng3, 8 s) while a participant transmits: the media distributor '
                  'stops sending media to the clients')
def _(t):
    a, b, c = (mcvideo_id(t, x) for x in 'ABC')
    g = 'video-tng3'
    # B answers the server's BYE 1.5 s late: the media of the released call must not reach it meanwhile.
    r = t.run(uas=members(t, grp=g), steps=[S.rules('B', dict(method='BYE', status=200, delay=1.5, count=1))]
              + setup(t, grp=g) + [
        tc('req', 'A', 'Transmission Request', [('Transmission Priority', 1)]),
        tc_wait('granted', 'A', 'Transmission Granted'),
        tc('b-rmr', 'B', 'Receive Media Request'),
        tc_wait('b-rmr-ok', 'B', 'Receive Media Response'),
        tc('c-rmr', 'C', 'Receive Media Request'),
        tc_wait('c-rmr-ok', 'C', 'Receive Media Response'),
        rtp('rtp', 'A', count=300),  # 12 s: the call is released by TNG3 meanwhile
        S.wait(0.5),
    ], timeout=200)
    vssrc = tc_field(r.tc_of('granted'), 'Video SSRC of the Transmitting User')
    byes = {n: next((m for m in r.incoming(ua=n, method='BYE')
                     if m['call_id'] == (r.received(DLG[n]) or {}).get('call_id')), None) for n in 'BC'}
    received = min((m['time'] for m in byes.values() if m), default=None)
    # The BYE as the SIP core saw it come from the server (the first capture of either BYE): closer to its sending.
    ids = {m['call_id'] for m in byes.values() if m}
    at_core = min((m['time'] for m in t.sip_capture() if m.get('request') and m.get('method') == 'BYE'
                   and m.get('call_id') in ids), default=None)
    first = min(x for x in (received, at_core) if x is not None) if received or at_core else None
    s, e, _ = sent_rtp(r, 'rtp')
    before = {n: rtp_to(t, r, n, s or 0, first or 0, vssrc) for n in 'BC'}
    after = {n: rtp_to(t, r, n, first or 1e18, (e or 0) + 0.5) for n in 'BC'}
    step = 'A transmits on video-tng3, B and C receive; the group call timer TNG3 (8 s) releases the call'
    t.check(step, 'plumbing: B and C receive A\'s video before the release, the server sends them a BYE',
            'TS 24.281 6.3.3.5.1', all(byes.values()) and all(len(x) >= 20 for x in before.values()),
            'BYEs; video before', ({n: bool(m) for n, m in byes.items()}, {n: len(x) for n, x in before.items()}))
    t.check(step, 'from the release on (the first BYE seen at the SIP core or received), no RTP media is sent to any '
            'client',
            R5('6.3.4.6.2/p2/1.', '6.3.6.5.2/p2/1.'), first is not None and e is not None and e > first + 1
            and not any(after.values()), 'no packet after the first BYE (A sends on for about 3 s)',
            f"first BYE at +{(first or 0) - (s or 0):.2f} s of the burst (at the SIP core "
            f"{'%+.3f' % (at_core - first) if at_core else 'none'} s, received {'%+.3f' % (received - first) if received else 'none'} s), "
            f"burst {(e or 0) - (s or 0):.1f} s; "
            f"after: { {n: [round(p[0] - first, 3) for p in x][:5] + ([len(x)] if x else []) for n, x in after.items()} }",
            'the boundary is the first capture of the server\'s BYE (at the SIP core, else at the client). On a failure: '
            'src/server/server.cpp:485 sends the BYEs without stopping the media first; the reception machines enter '
            '\'Releasing\' only once the session has no legs (src/mcvideo/reception.cpp:109-119), so a leg is still '
            'forwarded media until its 200 (OK) to the BYE')


# ------------------------------------------------------------------------------
@case('MV.mix.10', 'Ambient viewing call released by the viewing user\'s BYE: its 200 (OK) only after the BYE to the '
                   'viewed-to user and that user\'s 200 (OK)')
def _(t):
    b = t.lab.mcvideo_id('probe-b')
    r = t.run(uas={'A': X.U('probe-a'), 'B': X.U('probe-b')}, steps=[
        # probe-b answers the BYE of the ambient viewing call 2 s late.
        S.rules('B', dict(method='BYE', status=200, delay=2, count=1)),
        ambient_call('view', b),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5),
        S.wait(1.5),
        S.bye('a-bye', 'view', timeout=8),
        S.wait(0.5),
    ])
    inv = r.received('b-inv')
    b_bye = next((m for m in r.incoming(ua='B', method='BYE') if inv and m['call_id'] == inv['call_id']), None)
    b_ok = next((m for m in r.answer(b_bye) if m['status'] == 200), None) if b_bye else None
    a_sent, a_ok = r.sent('a-bye'), r.final('a-bye')
    step = 'probe-a views probe-b and hangs up (BYE); probe-b answers the BYE passed on 2 s late'
    t.check(step, 'plumbing: the ambient viewing call is set up and the BYE reaches probe-b', 'TS 24.281 15.4.4',
            r.status('view') == 200 and b_bye is not None and a_sent is not None and b_bye['time'] >= a_sent['time'],
            '200, BYE at probe-b after probe-a\'s', f'{r.status("view")} {b_bye and b_bye["line"]}')
    t.check(step, 'the 200 (OK) to probe-a\'s BYE comes after probe-b\'s 200 (OK) to the BYE sent to it',
            R('15.4.4/p2/2)'), a_ok is not None and a_ok['status'] == 200 and b_ok is not None
            and a_ok['time'] >= b_ok['time'], '200 at probe-a after probe-b\'s 200',
            f"BYE sent by probe-a {a_sent and round(a_sent['time'], 3)}, BYE at probe-b "
            f"{b_bye and round(b_bye['time'], 3)}, its 200 {b_ok and round(b_ok['time'], 3)}, 200 at probe-a "
            f"{a_ok and (a_ok['status'], round(a_ok['time'], 3))}")
