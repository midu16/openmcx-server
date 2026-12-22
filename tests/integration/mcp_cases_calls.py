#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Active MCPTT server probe, family calls (docs/mcptt/server-triage/calls.csv of the suite): TS 24.379 clause 11
(private calls, first-to-answer calls, private call call-back, remotely initiated private calls, transfer, forwarding,
ambient listening). Edited by the calls family only; API in mcv_probe.py and MCP_PROBE.md. Ports of the MCVideo calls
cases (mcv_cases_calls.py MV.calls.<n>, mcv_cases_mix.py, mcv_cases_misc.py) where a twin exists.

The users: probe-a, probe-b, probe-c every MCPTT right, probe-n none (not callable); the extra users of mcv_lab.py
PTT_EXT_USERS (`mcv_lab.py ptt-ext <lab> --service mcptt`, the calls lab lab-mcpp-calls, project mcppc), not members
of any group:
  probe-m (slot 4)  manual commencement only, <PrivateCall> list probe-a and probe-b; no first-to-answer, force auto
                    answer, emergency, alert, call-back, remote init, transfer, manual forwarding or ambient right
  probe-o (slot 5)  automatic commencement only, <PrivateCall> list probe-a and probe-b, first-to-answer, remote
                    ambient listening, emergency and alert without either cancellation, transfer to probe-a only
  probe-e (slot 6)  every private call right but the emergency alert ones
  probe-v (slot 7)  no private call right; ambient listening
The lab's other users: client-c (carol, a real client) accepts private calls from alice only; offline (never
registered) forwards on no answer to alice; relay (never registered) forwards immediately to client-c. The private
call timer of the calls lab is 20 s (PTT_EXT_TIMERS). Functional aliases: duty-officer may call patrol-car-12 only,
patrol-car-12 may be called from duty-officer only, incident-commander has no call restriction.

Cases of a variant lab (LABS: 'pre' lab-mcpp-pre, 'split' lab-mcpp-split) record one 'na' check elsewhere; run each
lab's cases with --case.

Specifications: TS 24.379 V19.7.0 (Rel-19), TS 24.380 V19.2.0 (Rel-19), RFC 3262, RFC 3515.
"""

import json
import re
import time

from mcv_lab import PTT_EXT_SLOTS
from mcv_probe import (LISTS, MCPTT_INFO, MCPTT_LOCATION_INFO, S, case, header, headers, mc_warnings, part, ref,
                       sdp, warnings, xml_text)

V = '24.379@19.7.0:'
SLOTS = {'probe-a': 0, 'probe-b': 1, 'probe-c': 2, 'probe-n': 3, **PTT_EXT_SLOTS}
ICSI_AC = '*;+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mcptt";require;explicit'
TAG_AC = '*;+g.3gpp.mcptt;require;explicit'
AC = {'Accept-Contact': [ICSI_AC, TAG_AC]}
RP_EMERGENCY = 'mcpttp.15'
INITIAL = r'(?mi)^(?:To|t):(?![^\r\n]*;tag=)'  # an initial INVITE: its To has no tag
REINVITE = r'(?si)(?=.*\n(?:To|t):[^\r\n]*;tag=)'  # a request in a dialog: its To has a tag
LABS = {'pre': [], 'split': []}
LOCATION = ('<?xml version="1.0"?><location-info xmlns="urn:3gpp:ns:mcpttLocationInfo:1.0">'
            '<Report ReportType="Emergency"><CurrentLocation><CurrentCoordinate><longitude type="Normal">'
            '<threebytes>2</threebytes></longitude><latitude type="Normal"><threebytes>1</threebytes></latitude>'
            '</CurrentCoordinate></CurrentLocation></Report></location-info>')


def R(*items):
    """The dashboard ref of TS 24.379 rows given as 'clause/item' paths."""
    return ref(*[V + i for i in items])


def U(user, **kw):
    """A UA spec with the user's own slot (SIP and media ports of mcv_sip.py)."""
    return dict(user=user, slot=SLOTS[user], **kw)


def mid(t, who):
    return t.lab.mcptt_id(who)


def lab_kind(t):
    """'pre', 'split' or 'base': the variant of the lab the run is on (split: the lab has the participating server
    mcptt-part-1; pre: prepared with --pre-established, mcptt.resource_sharing set, whatever the lab's directory)."""
    if (t.lab.directory / 'generated/mcptt-part-1.json').exists():
        return 'split'
    server = json.loads((t.lab.directory / 'generated/mcptt-server.json').read_text())
    return 'pre' if server.get('mcptt', {}).get('resource_sharing') else 'base'


def lab_case(lab, case_id, title, slow=False):
    LABS[lab].append(case_id)
    return case(case_id, title, slow)


def only_on(t, lab):
    """True when the run is on the case's lab; else one 'na' check."""
    if lab_kind(t) == lab:
        return True
    t.check('lab', f'the case runs on the {lab} lab only', '', 'na', lab, lab_kind(t))
    return False


def needs_ext(t):
    if 'probe-m' in t.lab.users:
        return True
    t.check('lab', 'the case needs the extra users of mcv_lab.py PTT_EXT_USERS (ptt-ext)', '', 'unchecked',
            'probe-m, probe-o, probe-e, probe-v', 'not in this lab')
    return False


def flag(tag, value):
    return S.flag(tag, value in (True, 'true'))


def flags(emergency=None, alert=None):
    out = ''
    if emergency is not None:
        out += flag('emergency-ind', emergency)
    if alert is not None:
        out += flag('alert-ind', alert)
    return out


def info_of(m):
    return part(m, MCPTT_INFO)


def ind(m, tag):
    return xml_text(info_of(m), tag) if m else None


def codes(m):
    return [c for c, _ in mc_warnings(m)]


def show(m):
    if not m:
        return None
    return f"{m['line'][:80]} | {[w for w in warnings(m)]}"


def refusal(t, r, step, title, refs, status, code=None, note='', any_warning=False):
    """One check: the step's final response is `status` (with MC warning `code`, or any MC warning)."""
    got, warned = r.status(step), mc_warnings(r.final(step))
    ok = got == status and (code is None or any(c == code for c, _ in warned)) and (not any_warning or bool(warned))
    expected = f'{status}' + (f' with warning {code}' if code else ' with a warning' if any_warning else '')
    t.check(title, f'refused with {expected}', refs, ok, expected, f'{got} {warned}', note)
    return ok


def other_psi(t, kind='private'):
    return f'sip:mcptt@{t.lab.domain};mcptt-session=probe-none-{kind}'


def anyext(*elements):
    return '<anyExt>' + ''.join(elements) + '</anyExt>'


def reinvite(name, dialog, ua='A', session_type='private', rp=None, sdp_=None, **indications):
    """A re-INVITE of a private call with the mcptt-info of its priority change."""
    headers = dict(AC)
    if rp:
        headers['Resource-Priority'] = rp
    if indications.get('emergency') is True:
        indications.setdefault('alert', False)
    info = S.info(session_type, extra=flags(**indications))
    parts = [[MCPTT_INFO, info]] + ([[MCPTT_LOCATION_INFO, LOCATION]] if indications.get('alert') is True else [])
    return S.reinvite(name, dialog, ua=ua, parts=parts, headers=headers, sdp=sdp_)


def emergency_call(name, target, ua='A', alert=False, session_type='private', lists=None, **kw):
    """An emergency private (or first-to-answer) call INVITE: <emergency-ind> true, <alert-ind>, the emergency
    Resource-Priority, a location report with an alert."""
    headers = dict(kw.pop('headers', {}) or {})
    headers.setdefault('Answer-Mode', 'Auto' if session_type == 'private' else 'Manual')
    headers.setdefault('Resource-Priority', RP_EMERGENCY)
    parts = [[MCPTT_LOCATION_INFO, LOCATION]] if alert else []
    return S.invite(name, S.info(session_type, extra=flags(emergency=True, alert=alert)),
                    lists=[target] if lists is None else lists, ua=ua, headers=headers, extra_parts=parts, **kw)


def fta_call(name, targets, ua='A', extra='', **kw):
    headers = dict(kw.pop('headers', {}) or {})
    headers.setdefault('Answer-Mode', 'Manual')
    return S.invite(name, S.info('first-to-answer', extra=extra), lists=list(targets), ua=ua, headers=headers, **kw)


def ambient_call(name, target, ua='A', kind='remote-init', lists=None, sdp_=None, **kw):
    """An ambient listening call INVITE (TS 24.379 clause 11.1.6.2.1.1): <session-type> ambient-listening,
    <ambient-listening-type>, the listened-to user in a resource list, Priv-Answer-Mode Auto, speech received only."""
    offer = dict(audio_direction='a=recvonly' if kind == 'remote-init' else 'a=sendonly')
    offer.update(sdp_ or {})
    info = S.info('ambient-listening', extra=anyext(f'<ambient-listening-type>{kind}</ambient-listening-type>'))
    headers = dict(kw.pop('headers', {}) or {})
    headers.setdefault('Priv-Answer-Mode', 'Auto')
    return S.invite(name, info, lists=[target] if lists is None else lists, ua=ua, sdp=offer, headers=headers, **kw)


def service_message(name, request_type, targets, ua='A', extra='', accept_contact=True, called=None, **kw):
    """A private call service MESSAGE (call-back, remote init, transfer, forwarding: TS 24.379 clauses 11.1.5.2 to
    11.1.9.2) to the MCPTT PSI: <request-type> in <anyExt>, the target(s) in a resource list (None: none), the
    MCPTT ICSI in Accept-Contact (accept_contact False: without)."""
    params = (S.uri('mcptt-called-party-id', called) if called else '') + anyext(
        f'<request-type>{request_type}</request-type>', extra)
    parts = [[MCPTT_INFO, S.info(None, None, extra=params)]]
    if targets is not None:
        parts.append([LISTS, S.lists(targets)])
    headers = dict(kw.pop('headers', {}) or {})
    headers.update(AC if accept_contact else {'Accept-Contact': None})
    return S.message(name, parts, ua=ua, headers=headers, **kw)


def logoff(name, ua='A'):
    """The service log-off (TS 24.379 clause 7.2.1: PUBLISH poc-settings Expires 0 with SIP-If-Match)."""
    return S.publish(name, 'poc-settings', [], ua=ua, expires='0', headers={'SIP-If-Match': '{{etag}}'})


def contact_target(t, step, title, refs, r, invite, bye):
    """The controlling function's next request in the dialog goes to the Contact the UA gave in its last answer."""
    answered = r.answer(invite) if invite else []
    contact = header(answered[-1], 'contact') if answered else ''
    t.check(step, title, refs, bye is not None and bool(contact) and bye['uri'] in contact, contact,
            bye and bye['uri'])


SERVICE_TYPES = (('call-back', 'private-call-call-back-request', '11.1.5'),
                 ('remote-init', 'remotely-initiated-private-call-request', '11.1.7'),
                 ('transfer', 'transfer-private-call-request', '11.1.8'),
                 ('forward', 'forward-private-call-request', '11.1.9'))


# ==============================================================================
# The base lab (lab-mcpp-calls).

@case('MP.calls.1', 'Private and first-to-answer call INVITEs without a resource list, or a private call with two '
                    'entries: 403 with warning 145')
def _(t):
    b, c = mid(t, 'probe-b'), mid(t, 'probe-c')
    r = t.run(uas={'A': 'probe-a', 'B': 'probe-b', 'C': 'probe-c'}, steps=[
        S.invite('no-list', S.info('private'), headers={'Answer-Mode': 'Auto'}),
        S.invite('two', S.info('private'), lists=[b, c], headers={'Answer-Mode': 'Auto'}),
        S.invite('fta-no-list', S.info('first-to-answer'), headers={'Answer-Mode': 'Manual'}),
        S.expect('none', 'INVITE', ua='B', timeout=1.5, absent=True),
    ])
    refusal(t, r, 'no-list', 'private call INVITE without a resource list',
            R('11.1.1.3.1.1/p1/8)', '11.1.1.4.2/p3/3)'), 403, 145)
    refusal(t, r, 'fta-no-list', 'first-to-answer call INVITE without a resource list', R('11.1.1.4.2/p3/3)'), 403, 145)
    refusal(t, r, 'two', 'private call INVITE listing two users', R('11.1.1.3.1.1/p1/9)', '11.1.1.4.2/p3/4)'), 403, 145)
    t.check('private call INVITE listing two users', 'nobody is invited', R('11.1.1.3.1.1/p1/9)'),
            r.received('none') is None, 'no INVITE at probe-b', r.received('none') and r.received('none')['line'])


@case('MP.calls.2', 'Private call: refusals of the caller, the callee and the request; a call set up, re-INVITE '
                    'without speech refused, released')
def _(t):
    b, n = mid(t, 'probe-b'), mid(t, 'probe-n')
    r = t.run(uas={'A': 'probe-a', 'B': 'probe-b', 'C': {'user': 'probe-c', 'authorize': False}, 'N': 'probe-n'},
              steps=[
        S.private_call('not-allowed', b, ua='N'),
        S.private_call('not-callable', n),
        S.private_call('unknown-caller', b, ua='C'),
        S.private_call('calling-id', b, info_extra=S.uri('mcptt-calling-user-id', n)),
        S.private_call('no-speech', b, sdp={'omit_media': ['audio']}),
        S.private_call('rp-emergency', b, headers={'Answer-Mode': 'Auto', 'Resource-Priority': RP_EMERGENCY}),
        S.private_call('other-psi', b, uri=other_psi(t)),
        fta_call('fta-other-psi', [b], uri=other_psi(t, 'fta')),
        S.expect('b-none', 'INVITE', ua='B', timeout=1.5, absent=True),
        S.private_call('call', b),
        S.expect('b-invite', 'INVITE', ua='B', timeout=5),
        S.wait(1.5),
        S.reinvite('reinvite-no-speech', 'call', sdp={'omit_media': ['audio']}),
        S.bye('bye', 'call'),
        S.expect('b-bye', 'BYE', ua='B', timeout=5),
    ])
    step = 'private call refusals'
    refusal(t, r, 'not-allowed', 'probe-n (no <allow-private-call>) calls probe-b', R('11.1.1.3.1.1/p1/10)'), 403, 107)
    refusal(t, r, 'not-callable', 'a call to probe-n (not callable in private calls)', R('11.1.1.3.2/p3/8)'), 403, 127)
    refusal(t, r, 'unknown-caller', 'a call by probe-c without service authorisation (no binding)',
            R('11.1.1.3.1.1/p1/4)'), 404, 141)
    refusal(t, r, 'calling-id', '<mcptt-calling-user-id> naming another user', R('11.1.1.4.2/p3/1)b)'), 403,
            any_warning=True)
    refusal(t, r, 'no-speech', 'an SDP offer without the speech media (m=audio)',
            R('11.1.1.3.1.1/p1/14)', '11.1.1.4.2/p3/5)'), 488)
    refusal(t, r, 'rp-emergency', 'the emergency Resource-Priority without an emergency indication',
            R('11.1.1.3.1.1/p1/1)', '11.1.1.4.2/p3/8)a)', '11.1.1.4.2/p3/8)b)'), 403,
            note='"may reject": clause 11.1.1.4.2 step 8 makes it 403')
    refusal(t, r, 'other-psi', 'a private call INVITE to a PSI not allocated for private calls (clause 6.3.7.1)',
            R('11.1.1.4.2/p3/1)a)'), 404)
    refusal(t, r, 'fta-other-psi', 'a first-to-answer call INVITE to a PSI not allocated for it (clause 6.3.7.1)',
            R('11.1.1.4.2/p3/2)'), 404)
    t.check(step, 'none of the refused requests went on: probe-b got no INVITE', R('11.1.1.3.1.1/p1/1)'),
            r.received('b-none') is None, 'no INVITE at probe-b', r.received('b-none') and r.received('b-none')['line'])
    step = 'private call probe-a -> probe-b'
    t.check(step, 'plumbing: set up (200)', 'TS 24.379 11.1.1.4.2', r.status('call') == 200, 200, show(r.final('call')))
    got = r.status('reinvite-no-speech')
    t.check(step, 'a re-INVITE without MCPTT-Info and without the speech media', 'TS 24.379 11.1.1.3.1.3',
            'pass' if got == 488 else 'remark', 488, got, 'not the re-INVITE of clause 11.1.1.3.1.3 (no MCPTT-Info: '
            'a session refresh); the clause\'s step 4 is judged in MP.calls.3 with MCPTT-Info')
    contact_target(t, step, 'the controlling function cached the callee\'s Contact: its BYE goes to that Contact',
                   R('11.1.1.4.1/p4/1)'), r, r.received('b-invite'), r.received('b-bye'))


@case('MP.calls.3', 'Emergency private call: upgrade and cancellation re-INVITEs relayed, their refusals and '
                    'Warnings forwarded; a callee\'s Warning in its 200 (OK) reaches the caller')
def _(t):
    b = mid(t, 'probe-b')
    reject_info = S.info(None, extra=flag('emergency-ind', True), client_id='')
    r = t.run(uas={'A': 'probe-a', 'B': 'probe-b'}, steps=[
        emergency_call('call', b),
        S.expect('b-invite', 'INVITE', ua='B', timeout=5),
        S.wait(1),
        reinvite('cancel-no-speech', 'call', emergency=False, sdp_={'omit_media': ['audio']}),
        S.rules('B', dict(method='INVITE', match=REINVITE, status=486, count=1,
                          warning='399 probe-b "probe refuses the re-INVITE"', parts=[[MCPTT_INFO, reject_info]])),
        reinvite('cancel-refused', 'call', emergency=False),
        S.expect('b-cancel-refused', 'INVITE', ua='B', timeout=3),
        S.wait(0.5),
        reinvite('cancel', 'call', emergency=False),
        S.expect('b-cancel', 'INVITE', ua='B', timeout=3),
        S.wait(0.5),
        reinvite('upgrade-no-speech', 'call', emergency=True, rp=RP_EMERGENCY, sdp_={'omit_media': ['audio']}),
        S.rules('B', dict(method='INVITE', match=REINVITE, status=480, count=1,
                          warning='399 probe-b "probe refuses the upgrade"')),
        reinvite('upgrade-refused', 'call', emergency=True, rp=RP_EMERGENCY),
        S.expect('b-upgrade-refused', 'INVITE', ua='B', timeout=3),
        S.wait(0.5),
        S.rules('B', dict(method='INVITE', match=REINVITE, status=403, count=1,
                          warning='399 probe-b "probe forbids the upgrade"')),
        reinvite('upgrade-403', 'call', emergency=True, rp=RP_EMERGENCY),
        S.expect('b-upgrade-403', 'INVITE', ua='B', timeout=3),
        S.wait(0.5),
        S.rules('B', dict(method='INVITE', match=REINVITE, status=200, sdp=True, count=1,
                          warning='399 probe-b "probe warns on the upgrade"')),
        reinvite('upgrade', 'call', emergency=True, rp=RP_EMERGENCY),
        S.expect('b-upgrade', 'INVITE', ua='B', timeout=3),
        S.wait(0.5),
        # cancelled before the BYE: a BYE alone keeps the in-progress emergency private call state of probe-a and
        # probe-b (annex G.9), which would make the later private calls of the family emergency calls
        reinvite('cancel-end', 'call', emergency=False),
        S.wait(0.5),
        S.bye('bye', 'call'),
        S.expect('b-bye', 'BYE', ua='B', timeout=5),
    ])
    step = 'emergency private call probe-a -> probe-b'
    t.check(step, 'plumbing: the emergency private call is set up (200)', 'TS 24.379 11.1.1.4.2',
            r.status('call') == 200, 200, show(r.final('call')))
    refusal(t, r, 'cancel-no-speech', 'cancellation re-INVITE without the speech media',
            R('11.1.1.4.4/p2/1)', '11.1.1.3.1.3/p2/4)'), 488)
    final = r.final('cancel-refused')
    t.check(step, 'probe-b\'s 486 to the cancellation re-INVITE (no SDP) reaches the caller with its Warning',
            R('11.1.1.4.4/p5'), r.received('b-cancel-refused') is not None and r.status('cancel-refused') == 486
            and any('probe refuses' in w[2] for w in warnings(final)), '486 with the probe-b warning', show(final))
    refusal(t, r, 'upgrade-no-speech', 'upgrade re-INVITE without the speech media',
            R('11.1.1.4.3/p2/1)', '11.1.1.3.1.3/p2/4)'), 488)
    final = r.final('upgrade-refused')
    t.check(step, 'probe-b\'s 480 to the upgrade re-INVITE (no SDP) reaches the caller with its Warning',
            R('11.1.1.3.1.3/p4'), r.received('b-upgrade-refused') is not None and r.status('upgrade-refused') == 480
            and any('probe refuses' in w[2] for w in warnings(final)), '480 with the probe-b warning', show(final))
    final = r.final('upgrade-403')
    t.check(step, 'probe-b\'s 403 to the upgrade re-INVITE (no SDP) reaches the caller', R('11.1.1.4.3/p5'),
            r.received('b-upgrade-403') is not None and r.status('upgrade-403') == 403
            and any('probe forbids' in w[2] for w in warnings(final)), '403 with the probe-b warning', show(final))
    final = r.final('upgrade')
    t.check(step, 'probe-b\'s 200 (OK) to the upgrade re-INVITE with a Warning: the caller\'s 200 (OK) carries it',
            R('11.1.1.3.1.3/p3/4)'), r.status('upgrade') == 200
            and any('probe warns' in w[2] for w in warnings(final)), '200 with the probe-b warning', show(final))
    contact_target(t, step, 'after the 200 (OK) of the re-INVITEs probe-b\'s Contact is the target of the next request '
                   '(the BYE)', R('11.1.1.4.5/p3/1)', '11.1.1.4.6/p3/1)'), r, r.received('b-upgrade'),
                   r.received('b-bye'))

    r = t.run(uas={'A': 'probe-a', 'B': 'probe-b'}, steps=[
        S.rules('B', dict(method='INVITE', match=INITIAL, status=200, sdp=True, count=1,
                          warning='399 probe-b "probe warns on the call"')),
        S.private_call('warned', b),
        S.expect('b-invite', 'INVITE', ua='B', timeout=5),
        S.wait(0.5),
        S.bye('bye', 'warned'),
        S.rules('B', dict(method='INVITE', match=INITIAL, status=200, sdp=True, count=1,
                          warning='399 probe-b "probe warns on the ambient call"')),
        ambient_call('ambient', b),
        S.expect('b-ambient', 'INVITE', ua='B', timeout=5),
        S.wait(0.5),
        S.bye('ambient-bye', 'ambient'),
    ])
    final = r.final('warned')
    t.check('probe-b answers probe-a\'s private call 200 (OK) with a Warning', 'the caller\'s 200 (OK) carries it',
            R('11.1.1.3.1.1/p3/3)'), r.status('warned') == 200
            and any('probe warns on the call' in w[2] for w in warnings(final)), '200 with the probe-b warning',
            show(final))
    final = r.final('ambient')
    t.check('probe-b answers probe-a\'s ambient listening call 200 (OK) with a Warning',
            'the caller\'s 200 (OK) carries it', R('11.1.6.3.1.1/p2/3)'), r.status('ambient') == 200
            and any('probe warns on the ambient' in w[2] for w in warnings(final)), '200 with the probe-b warning',
            show(final))


@case('MP.calls.4', 'Private and first-to-answer calls of probe-m and probe-o (partial profiles): 125, 126, 143, 144, '
                    '153, 156, unauthorised emergency upgrade; a first-to-answer call invites the listed users only')
def _(t):
    if not needs_ext(t):
        return
    a, b, c = mid(t, 'probe-a'), mid(t, 'probe-b'), mid(t, 'probe-c')
    r = t.run(uas={'M': U('probe-m'), 'O': U('probe-o'), 'B': U('probe-b'), 'C': U('probe-c'), 'A': U('probe-a')},
              steps=[
        S.private_call('not-permitted', mid(t, 'probe-m'), ua='A'),
        S.private_call('m-auto', b, ua='M'),
        S.private_call('o-manual', b, ua='O', automatic=False),
        S.private_call('m-force', b, ua='M', automatic=False, headers={'Answer-Mode': 'Manual',
                                                                       'Priv-Answer-Mode': 'Auto'}),
        fta_call('m-fta', [b], ua='M'),
        S.private_call('m-outside', c, ua='M', automatic=False),
        fta_call('o-fta-outside', [c], ua='O'),
        S.expect('none', 'INVITE', ua='B', timeout=1, absent=True),
        S.expect('c-none', 'INVITE', ua='C', timeout=0.5, absent=True),
        S.rules('B', dict(method='INVITE', match=INITIAL, provisional=[180], delay=1, status=200)),
        fta_call('o-fta', [b, c], ua='O', timeout=8),
        S.expect('b-fta', 'INVITE', ua='B', timeout=3, match=INITIAL),
        S.expect('c-fta', 'INVITE', ua='C', timeout=1.5, absent=True),
        S.wait(0.5),
        S.bye('o-fta-bye', 'o-fta', ua='O'),
        S.wait(1),
        S.private_call('m-call', b, ua='M', automatic=False),
        S.wait(0.5),
        reinvite('m-upgrade', 'm-call', ua='M', emergency=True, rp=RP_EMERGENCY),
        S.wait(0.5),
        S.bye('m-bye', 'm-call', ua='M'),
        S.wait(0.5),
        emergency_call('m-emergency', b, ua='M', headers={'Answer-Mode': 'Manual'}),
        S.wait(0.5),
    ])
    refusal(t, r, 'not-permitted', 'a call by probe-a to probe-m, whose profile accepts private calls from probe-b '
            'only', R('11.1.1.3.2/p3/9)+2a)'), 403, 159)
    refusal(t, r, 'm-auto', 'probe-m (no <allow-automatic-commencement>) calls with Answer-Mode Auto',
            R('11.1.1.3.1.1/p1/11)a)'), 403, 125)
    refusal(t, r, 'o-manual', 'probe-o (no <allow-manual-commencement>) calls with Answer-Mode Manual',
            R('11.1.1.3.1.1/p1/11)b)'), 403, 126)
    refusal(t, r, 'm-force', 'probe-m (no <allow-force-auto-answer>) calls with Priv-Answer-Mode Auto',
            R('11.1.1.3.1.1/p1/18)b)'), 403, 143)
    refusal(t, r, 'm-fta', 'probe-m (no <allow-request-first-to-answer-call>) makes a first-to-answer call',
            R('11.1.1.3.1.1/p1/11A)+2a)'), 403, 156)
    refusal(t, r, 'm-outside', 'probe-m calls probe-c, not in its <PrivateCall> list',
            R('11.1.1.3.1.1/p1/11)e)+2i)+2A)'), 403, 144)
    refusal(t, r, 'o-fta-outside', 'probe-o makes a first-to-answer call listing only probe-c (outside its '
            '<PrivateCall> list)', R('11.1.1.3.1.1/p1/12)i)'), 403, 153)
    t.check('the refusals', 'nobody was invited', R('11.1.1.3.1.1/p1/11)e)+2i)+2A)'),
            r.received('none') is None and r.received('c-none') is None, 'no INVITE at probe-b nor probe-c',
            [bool(r.received('none')), bool(r.received('c-none'))])
    step = 'probe-o makes a first-to-answer call listing probe-b (in its list) and probe-c (outside)'
    t.check(step, 'only probe-b is invited; the call is set up', R('11.1.1.3.1.1/p1/15)a)'),
            r.received('b-fta') is not None and r.received('c-fta') is None and r.status('o-fta') == 200,
            'INVITE at probe-b only, 200', f"B {r.received('b-fta') is not None} C {r.received('c-fta') is not None} "
            f"{show(r.final('o-fta'))}")
    t.check('probe-m calls probe-b with manual commencement', 'plumbing: set up (200)', 'TS 24.379 11.1.1.4.2',
            r.status('m-call') == 200, 200, show(r.final('m-call')))
    refusal(t, r, 'm-upgrade', 'probe-m (no <allow-emergency-private-call>) upgrades its private call to emergency',
            R('11.1.1.4.3/p2/3)a)', '11.1.1.4.3/p2/3)b)'), 403)
    refusal(t, r, 'm-emergency', 'probe-m (no <allow-emergency-private-call>) makes an emergency private call to '
            'probe-b', R('11.1.1.4.2/p3/7)a)', '11.1.1.4.2/p3/7)b)'), 403)
    _ = a


@case('MP.calls.5', 'Private calls with functional aliases: 171, 172; a called alias nobody activated: 145 for a '
                    'private and a first-to-answer call')
def _(t):
    d = t.lab.domain
    duty, patrol, commander = (f'sip:{x}.alias@{d}' for x in ('duty-officer', 'patrol-car-12', 'incident-commander'))

    def fa_call(name, calling, called, fta=False):
        extra = anyext((S.uri('functional-alias-URI', calling) if calling else '') +
                       '<call-to-functional-alias-ind>true</call-to-functional-alias-ind>')
        if fta:
            return fta_call(name, [called], extra=extra)
        return S.private_call(name, called, info_extra=extra)
    r = t.run(uas={'A': 'probe-a'}, steps=[
        fa_call('171', duty, commander),
        fa_call('172', commander, patrol),
        fa_call('nobody', None, commander),
        fa_call('fta-nobody', None, commander, fta=True),
    ])
    refusal(t, r, '171', 'a call from duty-officer (may call patrol-car-12 only) to incident-commander',
            R('11.1.1.3.1.1/p1/13)+2a)'), 403, 171)
    refusal(t, r, '172', 'a call from incident-commander to patrol-car-12 (may be called from duty-officer only)',
            R('11.1.1.3.2/p3/10)+2a)'), 403, 172)
    note = 'no probe user activated an alias; a real client (alice) may have: then the 300 follows'
    refusal(t, r, 'nobody', 'a private call to incident-commander, which nobody (else) activated',
            R('11.1.1.4.2/p3/8a)b)'), 403, 145, note)
    refusal(t, r, 'fta-nobody', 'a first-to-answer call to incident-commander, which nobody (else) activated',
            R('11.1.1.4.2/p3/12)b)'), 403, 145, note)


@case('MP.calls.6', 'Call forwarding: forwarding on no answer of an unregistered user (480, 175, the forwarding '
                    'MESSAGE), the forwarding lists exceeded (174); transfer and forwarding indications without a '
                    'cached request (170, 173)')
def _(t):
    offline, relay = mid(t, 'offline'), mid(t, 'relay')
    b = mid(t, 'probe-b')
    entry = '<entry><uri-entry>{}</uri-entry></entry>'
    other = anyext('<forwarding-other-list>' + entry.format(mid(t, 'probe-c')) + '</forwarding-other-list>')
    immediate = anyext('<forwarding-immediate-list>' + entry.format(mid(t, 'probe-c')) +
                       '</forwarding-immediate-list>')
    r = t.run(uas={'A': 'probe-a', 'B': 'probe-b'}, steps=[
        S.private_call('transfer-ind', b, info_extra=anyext('<call-transfer-ind>true</call-transfer-ind>')),
        S.private_call('forwarding-ind', b, info_extra=anyext('<call-forwarding-ind>true</call-forwarding-ind>')),
        S.private_call('other-list', offline, info_extra=other),
        S.private_call('immediate-list', relay, info_extra=immediate),
        S.expect('b-none', 'INVITE', ua='B', timeout=1, absent=True),
        S.private_call('forwarded', offline),
        S.expect('forward-message', 'MESSAGE', ua='A', timeout=4, match='forward-private-call-request'),
    ])
    refusal(t, r, 'transfer-ind', 'a private call with <call-transfer-ind> "true" and no transfer request cached',
            R('11.1.1.3.1.1/p1/11)c)'), 403, 170)
    refusal(t, r, 'forwarding-ind', 'a private call with <call-forwarding-ind> "true" and no forwarding request cached',
            R('11.1.1.3.1.1/p1/11)d)'), 403, 173)
    refusal(t, r, 'other-list', 'a call to "offline" (forwarding on no answer, unregistered) whose '
            '<forwarding-other-list> has an entry', R('11.1.1.3.2/p3/6)a)'), 403, 174)
    refusal(t, r, 'immediate-list', 'a call to "relay" (immediate forwarding) whose <forwarding-immediate-list> holds '
            '<max-immediate-forwardings> (1) entries', R('11.1.1.3.2/p3/4)+2a)#2'), 403, 174)
    step = 'a call to "offline" (unregistered, forwarding on no answer to alice)'
    refusal(t, r, 'forwarded', step, R('11.1.1.3.2/p3/6)b)'), 480, 175)
    m = r.received('forward-message')
    t.check(step, 'the caller gets the forwarding SIP MESSAGE', R('11.1.1.3.2/p3/6)d)'), m is not None,
            'MESSAGE with <request-type> forward-private-call-request', m and m['line'])
    t.check(step, 'its <forwarding-reason> is "no-answer"', R('11.1.1.3.2/p3/6)c)i)'),
            ind(m, 'forwarding-reason') == 'no-answer', 'no-answer', ind(m, 'forwarding-reason'))
    answered = r.answer(m) if m else []
    t.check(step, 'the MESSAGE is answered 2xx and the forwarding ends there (no other request to the caller)',
            R('11.1.1.3.2/p3/6)e)'), bool(answered) and 200 <= answered[-1]['status'] < 300, '2xx',
            answered and answered[-1]['status'], 'the UA answers 200; the server has nothing further to send')


@case('MP.calls.7', 'Private call service MESSAGEs (call-back, remote init, transfer, forwarding): refusals of an '
                    'unauthorised user (141), missing rights (151, 152, 158, 170, 173), no MCPTT ICSI, no or two '
                    'targets (145), an alias nobody else activated (145)')
def _(t):
    if not needs_ext(t):
        return
    a, b, c = mid(t, 'probe-a'), mid(t, 'probe-b'), mid(t, 'probe-c')
    commander = f'sip:incident-commander.alias@{t.lab.domain}'
    steps = []
    for short, kind, _ in SERVICE_TYPES:
        steps += [service_message(f'{short}-unauthorised', kind, [b], ua='C', called=b),
                  service_message(f'{short}-no-ac', kind, [b], accept_contact=False, called=b),
                  service_message(f'{short}-no-list', kind, None, called=b),
                  service_message(f'{short}-two', kind, [b, c], called=b)]
    steps += [
        service_message('m-call-back', 'private-call-call-back-request', [b], ua='M'),
        service_message('m-call-back-cancel', 'private-call-call-back-cancel-request', [b], ua='M'),
        service_message('m-remote-init', 'remotely-initiated-private-call-request', [b], ua='M', called=a),
        service_message('m-transfer', 'transfer-private-call-request', [b], ua='M', called=a),
        service_message('m-forward', 'forward-private-call-request', [b], ua='M',
                        extra=f'<forwarding-target-orig-id>{a}</forwarding-target-orig-id>'),
        S.private_call('o-call', a, ua='O'),
        S.wait(0.5),
        service_message('o-transfer', 'transfer-private-call-request', [a], ua='O', called=c),
        S.bye('o-bye', 'o-call', ua='O'),
        S.private_call('a-call', b),
        S.wait(0.5),
        service_message('a-transfer-alias', 'transfer-private-call-request', [b], called=commander,
                        extra='<call-to-functional-alias-ind>true</call-to-functional-alias-ind>'),
        S.bye('a-bye', 'a-call'),
        S.wait(0.5),
        S.rules('B', dict(method='INVITE', match=INITIAL, provisional=[180], status=None, count=1)),
        S.private_call('ringing', b, automatic=False, wait='provisional', timeout=4),
        S.expect('b-ringing', 'INVITE', ua='B', timeout=3, match=INITIAL),
        service_message('b-forward-alias', 'forward-private-call-request', [a], ua='B',
                        extra=f'<forwarding-target-orig-id>{commander}</forwarding-target-orig-id>'
                              '<call-to-functional-alias-ind>true</call-to-functional-alias-ind>'),
        S.cancel('ringing'),
        S.wait(0.5),
    ]
    r = t.run(uas={'A': U('probe-a'), 'B': U('probe-b'), 'C': U('probe-c', authorize=False), 'M': U('probe-m'),
                   'O': U('probe-o')}, steps=steps)
    for short, kind, clause in SERVICE_TYPES:
        originating = {'11.1.5': '11.1.5.3.1/p1/2a)', '11.1.7': '11.1.7.3.1/p1/2a)', '11.1.8': '11.1.8.3.1/p1/3)',
                       '11.1.9': '11.1.9.3.1/p1/3)'}[clause]
        refusal(t, r, f'{short}-unauthorised', f'a {kind} MESSAGE from probe-c without service authorisation',
                R(originating), 404, 141)
        refusal(t, r, f'{short}-no-ac', f'a {kind} MESSAGE without the MCPTT ICSI in Accept-Contact',
                R(f'{clause}.4/p2/2)' if clause != '11.1.5' else '11.1.5.4/p2/2)'), 403)
        ok_none = r.status(f'{short}-no-list') == 403 and 145 in codes(r.final(f'{short}-no-list'))
        ok_two = r.status(f'{short}-two') == 403 and 145 in codes(r.final(f'{short}-two'))
        t.check(f'a {kind} MESSAGE without a resource list, or with two entries', 'refused with 403 and warning 145',
                R(f'{clause}.4/p2/3)'), ok_none and ok_two, '403/145 twice',
                [(r.status(s), mc_warnings(r.final(s))) for s in (f'{short}-no-list', f'{short}-two')])
    refusal(t, r, 'm-call-back', 'probe-m (no <allow-request-private-call-call-back>) requests a call-back',
            R('11.1.5.3.1/p1/3)'), 403, 151)
    refusal(t, r, 'm-call-back-cancel', 'probe-m (no <allow-cancel-private-call-call-back>) cancels a call-back',
            R('11.1.5.3.1/p1/4)'), 403, 152)
    refusal(t, r, 'm-remote-init', 'probe-m (no <allow-request-remote-init-private-call>) requests a remotely '
            'initiated private call', R('11.1.7.3.1/p1/3)+2a)'), 403, 158)
    refusal(t, r, 'm-transfer', 'probe-m (no <allow-call-transfer>) requests a transfer',
            R('11.1.8.3.1/p1/4)+2a)'), 403, 170)
    refusal(t, r, 'm-forward', 'probe-m (no <allow-call-forward-manual-input>) requests a manual forwarding',
            R('11.1.9.3.1/p1/4)+2a)'), 403, 173)
    t.check('probe-o calls probe-a', 'plumbing: set up (200)', 'TS 24.379 11.1.1.4.2', r.status('o-call') == 200, 200,
            show(r.final('o-call')))
    refusal(t, r, 'o-transfer', 'probe-o (transfer to probe-a only, not to any user) transfers its call with probe-a '
            'to probe-c', R('11.1.8.3.1/p1/5)+2a)'), 403, 170)
    note = 'no probe user activated incident-commander; a real client (alice) may have'
    refusal(t, r, 'a-transfer-alias', 'probe-a transfers its call with probe-b to incident-commander, which nobody '
            'else activated', R('11.1.8.4/p2/8)a)', '11.1.8.4/p2/8)c)i)'), 403, 145, note)
    t.check('probe-a calls probe-b, who lets it ring', 'plumbing: probe-b is invited', 'TS 24.379 11.1.1.4.1',
            r.received('b-ringing') is not None, 'INVITE at probe-b', r.received('b-ringing') is not None)
    refusal(t, r, 'b-forward-alias', 'probe-b forwards the ringing call to incident-commander, which nobody else '
            'activated', R('11.1.9.4/p2/8)b)i)', '11.1.9.4/p2/8)b)iii)A)'), 403, 145, note)


@case('MP.calls.8', 'Ambient listening call: refusals; release reasons when the listened-to user calls or is called; '
                    'the cached Contact')
def _(t):
    if not needs_ext(t):
        return
    b, c, n = mid(t, 'probe-b'), mid(t, 'probe-c'), mid(t, 'probe-n')
    r = t.run(uas={'A': U('probe-a'), 'B': U('probe-b'), 'C': U('probe-c', authorize=False), 'N': U('probe-n'),
                   'V': U('probe-v'), 'O': U('probe-o')}, steps=[
        ambient_call('not-authorised', b, ua='N'),
        ambient_call('no-private', b, ua='V'),
        ambient_call('unknown-caller', b, ua='C'),
        ambient_call('no-list', b, lists=[]),
        ambient_call('two', b, lists=[b, c]),
        ambient_call('not-callable', n),
        ambient_call('outside', c, ua='O'),
        ambient_call('no-speech', b, sdp_={'omit_media': ['audio']}),
        S.invite('calling-id', S.info('ambient-listening', extra=S.uri('mcptt-calling-user-id', c) + anyext(
            '<ambient-listening-type>remote-init</ambient-listening-type>')), lists=[b],
            sdp=dict(audio_direction='a=recvonly'), headers={'Priv-Answer-Mode': 'Auto'}),
        ambient_call('other-psi', b, uri=other_psi(t, 'ambient')),
        S.rules('B', dict(method='INVITE', match=INITIAL, status=486, count=1,
                          warning='399 probe-b "probe refuses the ambient call"')),
        ambient_call('callee-refuses', b),
    ])
    step = 'ambient listening refusals'
    refusal(t, r, 'not-authorised', 'probe-n (no ambient listening right) listens to probe-b',
            R('11.1.6.3.1.1/p1/4)*1'), 403, 154)
    refusal(t, r, 'not-authorised', 'probe-n, a caller the controlling function does not authorise',
            R('11.1.6.4.2/p1/3)'), 403, any_warning=True)
    refusal(t, r, 'no-private', 'probe-v (ambient listening, no <allow-private-call>) listens to probe-b',
            R('11.1.6.3.1.1/p1/7)'), 403, 107)
    refusal(t, r, 'unknown-caller', 'probe-c without service authorisation', R('11.1.6.3.1.1/p1/3)'), 404, 141)
    ok = all(r.status(s) == 403 and 145 in codes(r.final(s)) for s in ('no-list', 'two'))
    t.check(step, 'an empty resource list, or two entries: 403 with warning 145', R('11.1.6.3.1.1/p1/6)'), ok,
            '403/145 twice', [(r.status(s), mc_warnings(r.final(s))) for s in ('no-list', 'two')])
    refusal(t, r, 'not-callable', 'a call to probe-n (not callable)', R('11.1.6.3.2.1/p1/5)'), 403, 127)
    refusal(t, r, 'outside', 'probe-o listens to probe-c, outside its <PrivateCall> list', R('11.1.6.3.1.1/p1/8)+2a)'),
            403, 144)
    refusal(t, r, 'no-speech', 'an offer without the speech media', R('11.1.6.3.1.1/p1/9)', '11.1.6.4.2/p1/4)'), 488)
    refusal(t, r, 'calling-id', '<mcptt-calling-user-id> naming another user', R('11.1.6.4.2/p1/2)'), 403)
    refusal(t, r, 'other-psi', 'an INVITE to a PSI not allocated for ambient listening', R('11.1.6.4.2/p1/1)'), 404)
    got = r.status('callee-refuses')
    t.check(step, 'the listened-to user refuses (486): the ambient listening INVITE is rejected', R('11.1.6.4.2/p4'),
            got is not None and got >= 400, 'a 4xx-6xx final response', show(r.final('callee-refuses')))

    r = t.run(uas={'A': 'probe-a', 'C': {'user': 'probe-c', 'register': False, 'authorize': False}}, steps=[
        ambient_call('no-binding', c),
    ])
    refusal(t, r, 'no-binding', 'a call to probe-c, not registered (no binding)', R('11.1.6.3.2.1/p1/4)'), 404)

    # The release reasons (TS 24.379 clause 11.1.6.4.3 step 3).
    r = t.run(uas={'A': 'probe-a', 'B': 'probe-b', 'C': 'probe-c'}, steps=[
        ambient_call('listen-1', b),
        S.expect('b-1', 'INVITE', ua='B', timeout=5),
        S.wait(1.5),
        S.private_call('c-calls-b', b, ua='C', timeout=8),
        S.expect('b-bye-1', 'BYE', ua='B', timeout=6),
        S.expect('bye-1', 'BYE', ua='A', timeout=6),
        S.wait(2),
        S.bye('end-c', 'c-calls-b', ua='C'),
        S.wait(1),
        ambient_call('listen-2', b),
        S.expect('b-2', 'INVITE', ua='B', timeout=5),
        S.wait(1.5),
        S.private_call('b-calls-c', c, ua='B', timeout=8),
        S.expect('bye-2', 'BYE', ua='A', timeout=6),
        S.wait(2),
        S.bye('end-b', 'b-calls-c', ua='B'),
    ], settle=0.5)
    step = 'ambient listening release'
    t.check(step, 'plumbing: the ambient listening calls were set up (200)', 'TS 24.379 11.1.6.4.2',
            all(r.status(s) == 200 for s in ('listen-1', 'listen-2')), '200, 200',
            [r.status(s) for s in ('listen-1', 'listen-2')])
    for name, reason, item in (('bye-1', 'call-request-for-listened-to-client', '11.1.6.4.3/p4/3)c)'),
                               ('bye-2', 'call-request-initiated-by-listened-to-client', '11.1.6.4.3/p4/3)d)')):
        bye = r.received(name)
        got = ind(bye, 'release-reason')
        t.check(step, f'the listening user gets a BYE with <release-reason> "{reason}"', R(item),
                bye is not None and got == reason, reason, got if bye else 'no BYE')
    invite, b_bye = r.received('b-1'), r.received('b-bye-1')
    contact_target(t, step, 'the controlling function cached the listened-to user\'s Contact: its BYE goes there',
                   R('11.1.6.4.1/p3/1)'), r, invite, b_bye)


@case('MP.calls.9', 'Emergency calls of probe-e (no alert right) with an alert: 200 (OK) with warning 149 and the '
                    'SIP INFO after the ACK (first-to-answer, upgrade); the emergency state kept')
def _(t):
    if not needs_ext(t):
        return
    b, c = mid(t, 'probe-b'), mid(t, 'probe-c')
    r = t.run(uas={'E': U('probe-e'), 'B': U('probe-b'), 'C': U('probe-c')}, steps=[
        S.rules('C', dict(method='INVITE', match=INITIAL, provisional=[180], delay=2, status=200)),
        emergency_call('fta', None, ua='E', alert=True, session_type='first-to-answer', lists=[b, c]),
        S.expect('b-inv', 'INVITE', ua='B', timeout=4, match=INITIAL),
        S.expect('e-info', 'INFO', ua='E', timeout=4),
        S.wait(1),
        reinvite('fta-cancel', 'fta', ua='E', session_type='first-to-answer', emergency=False),
        S.wait(0.5), S.bye('fta-bye', 'fta', ua='E'), S.wait(1),
        S.private_call('call', b, ua='E'),
        S.wait(0.5),
        reinvite('upgrade', 'call', ua='E', emergency=True, alert=True, rp=RP_EMERGENCY),
        S.expect('e-info-2', 'INFO', ua='E', timeout=4),
        S.wait(0.5),
        reinvite('downgrade', 'call', ua='E', emergency=False),
        S.wait(0.5), S.bye('bye', 'call', ua='E'),
    ])

    def info_after_ack(step, info_step):
        sent, info = r.sent(step), r.received(info_step)
        ack = next((m for m in r.messages if sent and m['ua'] == 'E' and m['dir'] == 'out' and m['request']
                    and m['method'] == 'ACK' and m['call_id'] == sent['call_id']
                    and m['cseq'].split()[0] == sent['cseq'].split()[0]), None)
        return ack, info
    final = r.final('fta')
    step = 'probe-e calls probe-b and probe-c first-to-answer in emergency with an alert (no alert right)'
    t.check(step, 'probe-b answers first: the 200 (OK) has warning 149', R('11.1.1.4.2/p6/3)', '11.1.1.4.2/p7/4)'),
            r.status('fta') == 200 and 149 in codes(final), '200 with 149', show(final))
    ack, info = info_after_ack('fta', 'e-info')
    t.check(step, 'the SIP INFO of clause 6.3.3.1.18 follows the ACK of that 200 (OK)', R('11.1.1.4.2/p8'),
            info is not None and ack is not None and info['time'] >= ack['time'], 'INFO after the ACK',
            f"ACK {ack and round(ack['time'], 3)} INFO {info and round(info['time'], 3)}")
    t.check(step, 'the emergency private call state is kept: probe-e\'s cancellation re-INVITE is accepted',
            R('11.1.1.4.2/p7/3)a)', '11.1.1.4.2/p7/3)b)'), r.status('fta-cancel') == 200, 200,
            show(r.final('fta-cancel')), 'the cache has no other effect at the interface')
    final = r.final('upgrade')
    step = 'probe-e upgrades a private call to emergency with <alert-ind> true'
    t.check(step, 'the 200 (OK) has warning 149', R('11.1.1.4.3/p3/3)'), r.status('upgrade') == 200 and
            149 in codes(final), '200 with 149', show(final))
    ack, info = info_after_ack('upgrade', 'e-info-2')
    t.check(step, 'the SIP INFO of clause 6.3.3.1.18 follows the ACK of that 200 (OK)', R('11.1.1.4.3/p4'),
            info is not None and ack is not None and info['time'] >= ack['time'], 'INFO after the ACK',
            f"ACK {ack and round(ack['time'], 3)} INFO {info and round(info['time'], 3)}")


@case('MP.calls.10', 'Emergency private call cancellations without the rights: probe-o (no emergency or alert '
                     'cancellation) refused 403 with the indications; probe-e (no alert cancellation) relayed with '
                     '<alert-ind> true')
def _(t):
    if not needs_ext(t):
        return
    a, b = mid(t, 'probe-a'), mid(t, 'probe-b')
    r = t.run(uas={'O': U('probe-o'), 'E': U('probe-e'), 'A': U('probe-a'), 'B': U('probe-b')}, steps=[
        emergency_call('o-em', a, ua='O', alert=True),
        S.wait(0.5),
        reinvite('o-cancel', 'o-em', ua='O', emergency=False, alert=False),
        S.wait(0.5), S.bye('o-bye', 'o-em', ua='O'), S.wait(1),
        emergency_call('e-em', b, ua='E'),
        S.expect('b-inv', 'INVITE', ua='B', timeout=4, match=INITIAL),
        S.wait(0.5),
        reinvite('e-cancel', 'e-em', ua='E', emergency=False, alert=False),
        S.expect('b-re', 'INVITE', ua='B', timeout=4, match=REINVITE),
        S.wait(0.5), S.bye('e-bye', 'e-em', ua='E'),
    ])
    t.check('probe-o makes an emergency private call with an alert', 'plumbing: accepted (200)',
            'TS 24.379 11.1.1.4.2', r.status('o-em') == 200, 200, show(r.final('o-em')))
    final = r.final('o-cancel')
    step = 'probe-o (no emergency nor alert cancellation right) cancels with <alert-ind> false'
    t.check(step, 'refused with 403', R('11.1.1.4.4/p2/3)a)', '11.1.1.4.4/p2/3)d)'), r.status('o-cancel') == 403,
            403, show(final))
    t.check(step, 'the 403 carries <emergency-ind> true', R('11.1.1.4.4/p2/3)b)'), ind(final, 'emergency-ind') == 'true',
            'true', ind(final, 'emergency-ind'))
    t.check(step, 'the 403 carries <alert-ind> true', R('11.1.1.4.4/p2/3)c)'), ind(final, 'alert-ind') == 'true',
            'true', ind(final, 'alert-ind'))
    m = r.received('b-re')
    t.check('probe-e (emergency cancellation right, no alert cancellation right) cancels its emergency private call '
            'with <alert-ind> false', 'the re-INVITE to probe-b has <alert-ind> true', R('11.1.1.4.6/p2/3)c)'),
            True if m is not None and ind(m, 'alert-ind') == 'true' else
            ('remark' if m is not None and ind(m, 'alert-ind') == 'false' else False), 'alert-ind true',
            f'{r.status("e-cancel")}; re-INVITE {m is not None} alert-ind {ind(m, "alert-ind")}',
            'probe-e has no alert right, so its call carried no alert: the literal text still asks for "true"; '
            '"false" is a remark (as MV.calls.13)')


@case('MP.calls.11', 'Private call timer (20 s in the calls lab): a private call and an ambient listening call '
                     'released on expiry (release reason "private-call-expiry")', slow=True)
def _(t):
    if not needs_ext(t):
        return
    b = mid(t, 'probe-b')
    uas = {'A': 'probe-a', 'B': 'probe-b'}
    r = t.run(uas=uas, steps=[S.private_call('call', b), S.expect('bye', 'BYE', ua='A', timeout=26),
                              S.expect('b-bye-call', 'BYE', ua='B', timeout=3)])
    final, bye = r.final('call'), r.received('bye')
    after = round(bye['time'] - final['time'], 1) if final and bye else None
    t.check('a private call probe-a to probe-b left open', 'released by the server about 20 s after its setup (the '
            'configured maximum private call duration)', R('11.1.1.4.1/p2/10)', '11.1.1.4.1/p5'),
            after is not None and 18 <= after <= 23, '20 s', after)
    t.check('the private call reaches its maximum duration (clause 6.3.8.2 2))', 'the session is released with SIP '
            'BYE requests (clause 6.3.3.1.5) to the calling and the called side, through the participating functions',
            R('11.1.4.4/p1', '11.1.4.3.1/p1'), bye is not None and r.received('b-bye-call') is not None,
            'BYE at probe-a and probe-b', [bye is not None, r.received('b-bye-call') is not None])
    r = t.run(uas=uas, steps=[ambient_call('listen', b), S.expect('bye', 'BYE', ua='A', timeout=26),
                              S.expect('b-bye', 'BYE', ua='B', timeout=3)])
    final, bye = r.final('listen'), r.received('bye')
    after = round(bye['time'] - final['time'], 1) if final and bye else None
    step = 'an ambient listening call (probe-a listens to probe-b) left open'
    t.check(step, 'released by the server about 20 s after its setup', R('11.1.6.4.1/p2/9)', '11.1.6.4.1/p4'),
            r.status('listen') == 200 and after is not None and 18 <= after <= 23, '20 s', after)
    reason = ind(bye, 'release-reason')
    t.check(step, 'the BYE to the listening user carries <release-reason> "private-call-expiry"',
            R('11.1.6.4.3/p4/3)b)'), reason == 'private-call-expiry', 'private-call-expiry', reason,
            'clause 11.1.6.4.1 p4 says "private-call-timer-expiry" for the same release; the schema value of annex '
            'F.1.2 and clause 11.1.6.4.3 is "private-call-expiry"')


@case('MP.calls.12', 'The controlling function PRACKs a reliable 183 (Session Progress) "Unconfirmed" of the callee and '
                     'answers the caller before the callee does')
def _(t):
    b = mid(t, 'probe-b')
    unconfirmed = {'status': 183, 'headers': {'Require': '100rel', 'RSeq': '1', 'P-Answer-State': 'Unconfirmed'}}
    runs = {}
    for kind in ('private', 'ambient'):
        runs[kind] = t.run(uas={'A': 'probe-a', 'B': 'probe-b'}, steps=[
            S.rules('B', dict(method='INVITE', match=INITIAL, provisional=[unconfirmed], delay=4, status=200,
                              count=1)),
            (S.private_call('call', b, timeout=12) if kind == 'private' else ambient_call('call', b, timeout=12)),
            S.expect('b-inv', 'INVITE', ua='B', timeout=2),
            S.expect('b-prack', 'PRACK', ua='B', timeout=4),
            S.wait(1),
            S.bye('bye', 'call'),
        ])
    for kind, r in runs.items():
        title = f'probe-b answers the {kind} call with a reliable 183 P-Answer-State "Unconfirmed"'
        prack = r.received('b-prack')
        final = r.final('call')
        b_ok = [m for m in r.messages if m['ua'] == 'B' and m['dir'] == 'out' and not m['request'] and
                m['status'] == 200 and m['cseq_method'] == 'INVITE']
        early = final is not None and final['status'] == 200 and (not b_ok or final['time'] < b_ok[0]['time'])
        state = header(final, 'P-Answer-State')
        caps = header(final, 'Feature-Caps')
        if kind == 'private':
            t.check(title, 'the controlling function sends a PRACK', R('11.1.1.4.1/p3/1)'), prack is not None,
                    'PRACK to probe-b', prack and prack['line'])
            items = {1: '11.1.1.4.2/p5/1)', 2: '11.1.1.4.2/p5/2)', 3: '11.1.1.4.2/p5/3)', 6: '11.1.1.4.2/p5/6)'}
        else:
            items = {1: '11.1.6.4.2/p2/1)', 2: '11.1.6.4.2/p2/2)', 3: '11.1.6.4.2/p2/3)', 6: '11.1.6.4.2/p2/6)'}
        buffering = ('the paragraph applies when the controlling function supports media buffering; a server that '
                     'waits for the callee\'s 200 (OK) (no media buffering) does not meet the condition: remark')

        def judged(ok):
            return True if ok else ('remark' if not early and r.status('call') == 200 else False)
        t.check(title, 'a 200 (OK) to probe-a generated before probe-b answered, sent towards probe-a',
                R(items[1], items[6]), judged(early), '200 before probe-b\'s 200',
                f'{r.status("call")} at {final and round(final["time"], 2)}, B 200 at '
                f'{b_ok and round(b_ok[0]["time"], 2)}', buffering)
        t.check(title, 'it has an SDP answer to the offer', R(items[2]), judged(early and 'm=audio' in sdp(final)),
                'm=audio', show(final), buffering)
        t.check(title, 'it has P-Answer-State "Unconfirmed"', R(items[3]), judged(state == 'Unconfirmed'),
                'Unconfirmed', state, buffering)
        if kind == 'ambient':
            t.check(title, 'it has the g.3gpp.mcptt.ambient-listening-call-release feature-capability indicator',
                    R('11.1.6.4.2/p2/4)'), judged('ambient-listening-call-release' in caps), 'Feature-Caps', caps,
                    buffering)


@case('MP.calls.13', 'First-to-answer call: an invitee not selected that answers the CANCEL but never the INVITE '
                     'gets a BYE with <release-reason> "not selected for call"')
def _(t):
    b, c = mid(t, 'probe-b'), mid(t, 'probe-c')
    r = t.run(uas={'A': 'probe-a', 'B': 'probe-b', 'C': dict(user='probe-c', no_487=True)}, steps=[
        S.rules('B', dict(method='INVITE', match=INITIAL, provisional=[180], delay=1, status=200, count=1)),
        S.rules('C', dict(method='INVITE', match=INITIAL, provisional=[180], status=None, count=1)),
        fta_call('fta', [b, c], timeout=8),
        S.expect('c-inv', 'INVITE', ua='C', timeout=3, match=INITIAL),
        S.expect('c-cancel', 'CANCEL', ua='C', timeout=5),
        S.expect('c-bye', 'BYE', ua='C', timeout=40),
        S.bye('bye', 'fta'),
    ], timeout=120)
    t.check('probe-b answers first', 'plumbing: the call is set up (200) and probe-c cancelled', 'TS 24.379 11.1.1.4.2',
            r.status('fta') == 200 and r.received('c-cancel') is not None, '200; CANCEL at probe-c',
            f"{r.status('fta')} cancel {r.received('c-cancel') is not None}")
    bye = r.received('c-bye')
    t.check('probe-c answers the CANCEL 200 but never its INVITE (no 487)', 'after a time of the implementation the '
            'server sends a BYE with <release-reason> "not selected for call"', R('11.1.1.4.2/p7/8)d)'),
            bye is not None and ind(bye, 'release-reason') == 'not selected for call', 'BYE, not selected for call',
            f"{bye and bye['line']} {ind(bye, 'release-reason')}"
            + (f" after {round(bye['time'] - r.received('c-cancel')['time'], 1)} s" if bye and r.received('c-cancel')
               else ''), 'waited 40 s after the CANCEL')


@case('MP.calls.14', 'Emergency first-to-answer call ended by the caller with <release-reason> "authentication of the '
                     'MIKEY-SAKE I_MESSAGE failed": the call released and the emergency state cleared')
def _(t):
    b, c = mid(t, 'probe-b'), mid(t, 'probe-c')
    reason = S.info(None, client_id='', extra=anyext(
        '<release-reason>authentication of the MIKEY-SAKE I_MESSAGE failed</release-reason>'))
    r = t.run(uas={'A': 'probe-a', 'B': 'probe-b', 'C': 'probe-c'}, steps=[
        S.rules('B', dict(method='INVITE', match=INITIAL, provisional=[180], delay=1, status=200, count=1)),
        S.rules('C', dict(method='INVITE', match=INITIAL, provisional=[180], status=None, count=1)),
        emergency_call('fta', None, session_type='first-to-answer', lists=[b, c], timeout=8),
        S.expect('b-inv', 'INVITE', ua='B', timeout=3, match=INITIAL),
        S.wait(1),
        S.bye('bye', 'fta', parts=[[MCPTT_INFO, reason]]),
        S.expect('b-bye', 'BYE', ua='B', timeout=4),
        S.wait(1),
        S.private_call('again', b),
        S.expect('b-again', 'INVITE', ua='B', timeout=4, match=INITIAL),
        S.wait(0.5),
        reinvite('cancel-after', 'again', emergency=False),
        S.wait(0.5),
        S.bye('again-bye', 'again'),
    ])
    t.check('probe-a\'s emergency first-to-answer call to probe-b and probe-c', 'plumbing: set up (200)',
            'TS 24.379 11.1.1.4.2', r.status('fta') == 200, 200, show(r.final('fta')))
    t.check('probe-a ends it with BYE <release-reason> "authentication of the MIKEY-SAKE I_MESSAGE failed"',
            'the BYE is answered 200 and probe-b released (clause 11.1.3.3.1)', R('11.1.1.4.2/p10/2)'),
            r.status('bye') == 200 and r.received('b-bye') is not None, '200; BYE at probe-b',
            f"{r.status('bye')} {r.received('b-bye') is not None}")
    m = r.received('b-again')
    cancel = r.final('cancel-after')
    t.check('a new (normal) private call probe-a -> probe-b afterwards',
            'it is no emergency call: the INVITE has no <emergency-ind> true and a cancellation re-INVITE finds no '
            'emergency state (no emergency re-INVITE to probe-b)', R('11.1.1.4.2/p10/1)a)', '11.1.1.4.2/p10/1)b)'),
            m is not None and ind(m, 'emergency-ind') != 'true' and r.status('again') == 200,
            'normal INVITE', f"emergency-ind {ind(m, 'emergency-ind')}; cancel {show(cancel)}")


@case('MP.calls.15', 'A re-INVITE of a private call after the requester\'s service authorisation ended: 404 with '
                     'warning 141')
def _(t):
    b = mid(t, 'probe-b')
    r = t.run(uas={'A': 'probe-a', 'B': 'probe-b'}, steps=[
        S.private_call('call', b),
        S.wait(1),
        logoff('logoff'),
        S.wait(0.5),
        reinvite('reinvite', 'call', emergency=True, rp=RP_EMERGENCY),
        S.wait(0.5),
    ])
    t.check('probe-a calls probe-b, then logs off (PUBLISH Expires 0)', 'plumbing: the call set up, the log-off '
            'answered 200', 'TS 24.379 7.3', r.status('call') == 200 and r.status('logoff') == 200, '200, 200',
            f"{r.status('call')} {r.status('logoff')}")
    got, warned = r.status('reinvite'), mc_warnings(r.final('reinvite'))
    t.check('probe-a\'s re-INVITE in the call after its log-off', 'refused with 404 with warning 141',
            R('11.1.1.3.1.3/p2/3a)'), True if got == 404 and any(c == 141 for c, _ in warned) else
            ('unchecked' if got == 481 else False), '404 with warning 141', f'{got} {warned}',
            'a 481: the log-off released the call (clause 7.3), so no re-INVITE in its dialog can reach step 3a')


@case('MP.calls.16', 'Private call transfer relayed to the other party (its SIP MESSAGE, 200 (OK) to the requester '
                     'after the target\'s 2xx); the target\'s error response to a transfer, call-back and remote init '
                     'MESSAGE reaches the requester (TS 24.379 clauses 11.1.8, 11.1.5, 11.1.7)')
def _(t):
    a, b, c = mid(t, 'probe-a'), mid(t, 'probe-b'), mid(t, 'probe-c')
    r = t.run(uas={'A': 'probe-a', 'B': 'probe-b'}, steps=[
        S.private_call('call', b),
        S.expect('b-call', 'INVITE', ua='B', timeout=5, match=INITIAL),
        S.wait(1),
        service_message('transfer', 'transfer-private-call-request', [b], called=c),
        S.expect('b-transfer', 'MESSAGE', ua='B', timeout=5, match='transfer-private-call-request'),
        S.wait(1),
        S.rules('B', dict(method='MESSAGE', match='transfer-private-call-request', status=486, count=1),
                dict(method='MESSAGE', match='private-call-call-back-request', status=486, count=1),
                dict(method='MESSAGE', match='remotely-initiated-private-call-request', status=486, count=1)),
        service_message('transfer-refused', 'transfer-private-call-request', [b], called=c),
        S.wait(1.5),
        S.bye('bye', 'call'),
        S.wait(1),
        service_message('call-back', 'private-call-call-back-request', [b]),
        S.wait(1.5),
        service_message('remote-init', 'remotely-initiated-private-call-request', [b], called=c),
        S.wait(1.5),
    ])
    t.check('probe-a calls probe-b', 'plumbing: set up (200)', 'TS 24.379 11.1.1.4.2', r.status('call') == 200, 200,
            show(r.final('call')))
    m = r.received('b-transfer')
    step = 'probe-a transfers its call with probe-b to probe-c: the MESSAGE at probe-b'
    t.check(step, 'the authorised transfer request is relayed to the listed user (probe-b) in a SIP MESSAGE',
            R('11.1.8.4/p2/4)', '11.1.8.4/p2/13)', '11.1.8.3.2/p2/2)', '11.1.8.3.2/p2/4)', '11.1.8.3.2/p2/7)'),
            m is not None, 'MESSAGE at probe-b', m and m['line'])
    acs = ' '.join(headers(m, 'accept-contact')).replace(' ', '') if m else ''
    t.check(step, 'Accept-Contact with g.3gpp.mcptt, require and explicit', R('11.1.8.4/p2/5)'),
            '+g.3gpp.mcptt;require;explicit' in acs, TAG_AC, acs)
    t.check(step, 'Accept-Contact with g.3gpp.icsi-ref the MCPTT ICSI, require and explicit', R('11.1.8.4/p2/6)'),
            'icsi.mcptt";require;explicit' in acs, ICSI_AC, acs)
    t.check(step, 'the received MCPTT-Info carried (request type, called party probe-c)', R('11.1.8.4/p2/7)'),
            ind(m, 'request-type') == 'transfer-private-call-request' and ind(m, 'mcptt-called-party-id') == c,
            f'transfer-private-call-request, {c}', f"{ind(m, 'request-type')} {ind(m, 'mcptt-called-party-id')}")
    t.check(step, '<mcptt-request-uri> is the listed user probe-b', R('11.1.8.4/p2/9)'),
            ind(m, 'mcptt-request-uri') == b, b, ind(m, 'mcptt-request-uri'))
    t.check(step, '<mcptt-calling-user-id> is the requester probe-a', R('11.1.8.3.1/p1/2)', '11.1.8.3.1/p1/10)'),
            ind(m, 'mcptt-calling-user-id') == a, a, ind(m, 'mcptt-calling-user-id'))
    pas = header(m, 'P-Asserted-Service') if m else ''
    t.check(step, 'P-Asserted-Service is the MCPTT ICSI', R('11.1.8.4/p2/11)', '11.1.8.3.2/p2/6)'),
            pas == 'urn:urn-7:3gpp-service.ims.icsi.mcptt', 'urn:urn-7:3gpp-service.ims.icsi.mcptt', pas)
    pai = header(m, 'P-Asserted-Identity').strip('<>') if m else ''
    t.check(step, 'P-Asserted-Identity is the server\'s public service identity', R('11.1.8.4/p2/12)'),
            pai == f'sip:mcptt@{t.lab.domain}', f'sip:mcptt@{t.lab.domain}', pai)
    t.check('probe-b answers the transfer MESSAGE 200 (OK)', 'probe-a\'s MESSAGE is answered 200 (OK)',
            R('11.1.8.4/p3', '11.1.8.3.1/p2'), r.status('transfer') == 200, 200, show(r.final('transfer')))
    for step_, refs, title in (
            ('transfer-refused', R('11.1.8.4/p4', '11.1.8.3.1/p3'), 'a transfer MESSAGE'),
            ('call-back', R('11.1.5.4/p4', '11.1.5.3.1/p3'), 'a call-back MESSAGE'),
            ('remote-init', R('11.1.7.4/p4', '11.1.7.3.1/p3'), 'a remotely initiated private call MESSAGE')):
        t.check(f'probe-b answers {title} 486 (Busy Here)', 'the 486 reaches probe-a', refs,
                r.status(step_) == 486, 486, show(r.final(step_)))


# ==============================================================================
# The split lab (lab-mcpp-split, project mcpps): mcptt-part-1 serves probe-a and probe-n, mcptt-part-2 probe-b and
# probe-c; mcptt-server controls. The SIP between the servers is captured at the participating servers
# (t.sip_capture(PART1 / PART2), TCP 5060).
PART1, PART2, CTRL = 'mcptt-part-1', 'mcptt-part-2', 'mcptt-server'


def top_via(m):
    return (headers(m, 'via') or [''])[0]


def request_uri(m):
    """The Request-URI of a captured request (its request line)."""
    return (m or {}).get('line', '').split(' ')[1] if len((m or {}).get('line', '').split(' ')) > 1 else ''


def by_server(cap, server, method=None, request=True):
    """Requests a server sent (its Via on top), or (request False) the responses to requests it sent."""
    return [m for m in cap if server in top_via(m) and m['request'] == request
            and (method is None or (m['method'] if request else header(m, 'cseq').split()[-1]) == method)]


def responses_to(cap, request):
    """The responses to a captured request (same Call-ID, CSeq and top Via branch)."""
    if not request:
        return []
    return [m for m in cap if not m['request'] and m['call_id'] == request['call_id']
            and header(m, 'cseq') == header(request, 'cseq') and branch(m) == branch(request)]


def branch(m):
    """The branch parameter of the top Via."""
    found = re.search(r';branch=([^;,\s]+)', top_via(m))
    return found.group(1) if found else ''


@lab_case('split', 'MP.calls.20', 'Split lab: the callee\'s 180 Warning and the controlling function\'s 200 (OK) '
                                  '"Unconfirmed" (P-Answer-State) through the participating functions; private and '
                                  'ambient listening calls; location with an implicit floor request')
def _(t):
    if not only_on(t, 'split'):
        return
    b = mid(t, 'probe-b')
    unconfirmed = {'status': 183, 'headers': {'Require': '100rel', 'RSeq': '1', 'P-Answer-State': 'Unconfirmed'}}
    ringing = {'status': 180, 'headers': {'Warning': '399 probe-b "calls20 ringing"'}}
    implicit = {'fmtp': 'mc_floor_ssrc={{tc_ssrc}};mc_queueing;mc_implicit_request'}
    chat = f'sip:ptt-chat@{t.lab.domain}'
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[chat]), 'B': 'probe-b'}, steps=[
        S.rules('B', dict(method='INVITE', match=INITIAL, count=1, provisional=[ringing], delay=1, status=200)),
        S.private_call('ring', b, automatic=False, timeout=10),
        S.expect('b-ring', 'INVITE', ua='B', timeout=5, match=INITIAL),
        S.wait(0.5), S.bye('ring-bye', 'ring'), S.wait(1),
        S.rules('B', dict(method='INVITE', match=INITIAL, count=1, provisional=[unconfirmed], delay=4, status=200)),
        S.private_call('private', b, timeout=12),
        S.expect('b-private', 'INVITE', ua='B', timeout=5, match=INITIAL),
        S.wait(4.5), S.bye('private-bye', 'private'), S.wait(1),
        S.rules('B', dict(method='INVITE', match=INITIAL, count=1, provisional=[unconfirmed], delay=4, status=200)),
        ambient_call('ambient', b, timeout=12, sdp_=implicit, extra_parts=[[MCPTT_LOCATION_INFO, LOCATION]]),
        S.expect('b-ambient', 'INVITE', ua='B', timeout=5, match=INITIAL),
        S.wait(4.5), S.bye('ambient-bye', 'ambient'), S.wait(1),
        # probe-a's location report: mcptt-part-1 has its location available for the implicit requests below
        S.message('a-report', [[MCPTT_LOCATION_INFO, LOCATION.replace('"Emergency"', '"NonEmergency"')]]),
        S.wait(0.5),
        S.private_call('implicit', b, sdp=implicit),
        S.wait(1), S.bye('implicit-bye', 'implicit'), S.wait(1),
        S.group_call('chat', chat, session_type='chat', sdp=implicit),
        S.wait(1), S.bye('chat-bye', 'chat'), S.wait(1),
    ])
    p1 = t.sip_capture(PART1)
    site = json.loads((t.lab.directory / 'generated/site.json').read_text())
    talking = any(u['username'] == 'probe-a' and u.get('location_when_talking') for u in site['users'])
    a180 = [m for m in r.responses('ring') if m['status'] == 180]
    ring_up = [m for m in by_server(p1, PART1, 'INVITE') if m['time'] >= (r.sent('ring') or {}).get('time', 0) - 0.5]
    w180 = [w for m in responses_to(p1, ring_up[0] if ring_up else None) if m['status'] == 180 for w in warnings(m)]
    t.check('probe-b answers the private call with a 180 (Ringing) carrying a Warning',
            'mcptt-part-1\'s 180 to probe-a carries the Warning received from the controlling function',
            R('11.1.1.3.1.1/p2/3)'),
            any('calls20 ringing' in w[2] for m in a180 for w in warnings(m)) if w180 else ('na' if ring_up else
                                                                                           'unchecked'),
            'Warning copied', f'controlling 180 warnings {w180}; at A {[warnings(m) for m in a180]}',
            '' if w180 else 'the controlling function\'s 180 to mcptt-part-1 carries no Warning: the condition of the '
            'step is not met')
    for name, kind, items in (('private', 'private call', ('11.1.1.3.1.1/p3/5A)', '11.1.1.4.2/p5/1)',
                                                           '11.1.1.4.2/p5/2)', '11.1.1.4.2/p5/3)', '11.1.1.4.2/p5/6)')),
                              ('ambient', 'ambient listening call', ('11.1.6.3.1.1/p2/6)', '11.1.6.4.2/p2/1)',
                                                                     '11.1.6.4.2/p2/2)', '11.1.6.4.2/p2/3)',
                                                                     '11.1.6.4.2/p2/6)'))):
        call_id = r.step(name).get('call_id')
        up = [m for m in by_server(p1, PART1, 'INVITE') if ind(m, 'session-type') in ('private', 'ambient-listening')
              and m['time'] >= (r.sent(name) or {}).get('time', 0) - 0.5]
        up = up[0] if up else None
        ctrl200 = [m for m in responses_to(p1, up) if m['status'] == 200]
        ctrl200 = ctrl200[0] if ctrl200 else None
        b_ok = [m for m in r.messages if m['ua'] == 'B' and m['dir'] == 'out' and not m['request'] and
                m['status'] == 200 and header(m, 'cseq').endswith('INVITE') and m['time'] >= (up or {}).get('time', 0)]
        title = f'probe-b answers the {kind} with a reliable 183 "Unconfirmed", its 200 4 s later'
        early = ctrl200 is not None and (not b_ok or ctrl200['time'] < b_ok[0]['time'])
        buffering = ('the paragraph applies when the controlling function supports media buffering; a server that '
                     'waits for the callee\'s 200 (OK) (no media buffering) does not meet the condition: remark')

        def judged(ok):
            return True if ok else ('remark' if ctrl200 is not None and not early else False)
        t.check(title, 'the controlling function\'s 200 (OK) to mcptt-part-1 comes before probe-b answered',
                R(items[1], items[4]), judged(early), '200 before probe-b\'s 200',
                f"ctrl 200 {ctrl200 and round(ctrl200['time'], 2)}; B 200 {b_ok and round(b_ok[0]['time'], 2)}; "
                f"call {call_id is not None}", buffering)
        t.check(title, 'it has an SDP answer', R(items[2]), judged(early and 'm=audio' in sdp(ctrl200)),
                'm=audio', ctrl200 and ctrl200['line'], buffering)
        t.check(title, 'it has P-Answer-State "Unconfirmed"', R(items[3]),
                judged(early and header(ctrl200, 'P-Answer-State') == 'Unconfirmed'), 'Unconfirmed',
                header(ctrl200, 'P-Answer-State'), buffering)
        if name == 'ambient':
            caps = header(ctrl200, 'Feature-Caps')
            t.check(title, 'it has the g.3gpp.mcptt.ambient-listening-call-release feature-capability indicator',
                    R('11.1.6.4.2/p2/4)'), judged(early and 'ambient-listening-call-release' in caps), 'Feature-Caps',
                    caps, buffering)
            t.check('probe-a\'s ambient listening INVITE with an implicit floor request and a location report',
                    'mcptt-part-1\'s INVITE to the controlling function has the location body copied',
                    R('11.1.6.3.1.1/p1/15)*1'), True if up is not None and 'location-info' in
                    (part(up, MCPTT_LOCATION_INFO) or '') else ('na' if up is not None and not talking else False),
                    'location-info copied', (up and part(up, MCPTT_LOCATION_INFO) or '')[:120] +
                    f' (probe-a <allow-location-info-when-talking> {talking})',
                    '' if talking else 'probe-a\'s profile has no <allow-location-info-when-talking> "true" in this '
                    'lab: the location is withheld (the "then" branch of step 15 is not reached)')
        final = r.final(name)
        received = header(ctrl200, 'P-Answer-State')
        t.check(title, 'mcptt-part-1\'s 200 (OK) to probe-a carries the P-Answer-State it received',
                R(items[0]), (header(final, 'P-Answer-State') == received) if received else
                ('na' if ctrl200 is not None else 'unchecked'), received, header(final, 'P-Answer-State'),
                '' if received else 'the controlling function\'s 200 (OK) has no P-Answer-State: the condition of the '
                'step is not met')
    up = [m for m in by_server(p1, PART1, 'INVITE') if 'mc_implicit_request' in sdp(m)
          and ind(m, 'session-type') == 'private']
    loc = part(up[-1], MCPTT_LOCATION_INFO) if up else None
    t.check('probe-a\'s private call with an implicit floor request and no location body, after its location report',
            'mcptt-part-1 adds a location body of its own with a <Report> in <location-info>',
            R('11.1.1.3.1.1/p1/21)*4'), ('<Report' in loc) if loc else ('na' if up and not talking else False),
            '<Report>', (loc or '')[:160] if up else 'no INVITE from mcptt-part-1 found',
            '' if talking else 'probe-a\'s profile has no <allow-location-info-when-talking> "true" (mcv_lab.py '
            'talking-location): the condition is not met')
    up = [m for m in by_server(p1, PART1, 'INVITE') if ind(m, 'session-type') == 'chat']
    loc = part(up[-1], MCPTT_LOCATION_INFO) if up else None
    t.check('probe-a\'s chat group call with an implicit floor request and no location body, after its location report',
            'mcptt-part-1 adds a location body of its own with a <Report> in <location-info>',
            R('10.1.2.3.1.1/p3/8)*4'), ('<Report' in loc) if loc else ('na' if up and not talking else False),
            '<Report>', (loc or '')[:160] if up else f'no chat INVITE from mcptt-part-1 ({r.status("chat")})',
            '' if talking else 'probe-a\'s profile has no <allow-location-info-when-talking> "true"')


@lab_case('split', 'MP.calls.21', 'Split lab: probe-b\'s refusal of the controlling function\'s re-INVITE and of a '
                                  'call-back and remote init MESSAGE forwarded by mcptt-part-2; the transfer MESSAGE '
                                  'from mcptt-part-1 to the controlling function and on to mcptt-part-2')
def _(t):
    if not only_on(t, 'split'):
        return
    a, b, c = mid(t, 'probe-a'), mid(t, 'probe-b'), mid(t, 'probe-c')
    r = t.run(uas={'A': 'probe-a', 'B': 'probe-b'}, steps=[
        S.private_call('call', b),
        S.expect('b-call', 'INVITE', ua='B', timeout=5, match=INITIAL),
        S.wait(1),
        S.rules('B', dict(method='INVITE', match=REINVITE, status=480, count=1,
                          warning='399 probe-b "calls21 refuses"')),
        reinvite('upgrade', 'call', emergency=True, rp=RP_EMERGENCY),
        S.wait(1),
        service_message('transfer', 'transfer-private-call-request', [b], called=c),
        S.expect('b-transfer', 'MESSAGE', ua='B', timeout=5, match='transfer-private-call-request'),
        S.wait(1),
        S.bye('bye', 'call'),
        S.wait(1),
        S.rules('B', dict(method='MESSAGE', match='private-call-call-back-request', status=486, count=1),
                dict(method='MESSAGE', match='remotely-initiated-private-call-request', status=486, count=1)),
        service_message('call-back', 'private-call-call-back-request', [b]),
        S.wait(1.5),
        service_message('remote-init', 'remotely-initiated-private-call-request', [b], called=c),
        S.wait(1.5),
    ])
    p1, p2 = t.sip_capture(PART1), t.sip_capture(PART2)
    t.check('probe-a calls probe-b', 'plumbing: set up (200)', 'TS 24.379 11.1.1.4.2', r.status('call') == 200, 200,
            show(r.final('call')))
    reinv = [m for m in by_server(p2, CTRL, 'INVITE') if m['time'] >= (r.sent('upgrade') or {}).get('time', 0) - 0.2]
    resp = [m for m in responses_to(p2, reinv[0] if reinv else None) if m['status'] >= 300]
    t.check('probe-b refuses the emergency upgrade re-INVITE (480, no SDP)', 'mcptt-part-2 forwards the 480 to the '
            'controlling function', R('11.1.1.3.3/p4'),
            bool(resp) and resp[0]['status'] == 480 and any('calls21' in w[2] for w in warnings(resp[0])),
            '480 with the probe-b warning', [(m['status'], warnings(m)) for m in resp] or (r.status('upgrade'),
                                                                                         len(reinv)))
    up = [m for m in by_server(p1, PART1, 'MESSAGE') if 'transfer-private-call-request' in (info_of(m) or '')]
    up = up[0] if up else None
    step = 'probe-a\'s private call transfer MESSAGE (target probe-c) at mcptt-part-1'
    t.check(step, 'a MESSAGE is generated to the controlling function', R('11.1.8.3.1/p1/7)'), up is not None,
            'MESSAGE from mcptt-part-1', up and up['line'])
    t.check(step, 'its Request-URI is the PSI of the controlling function', R('11.1.8.3.1/p1/8)'),
            request_uri(up).startswith(f'sip:mcptt@{t.lab.domain}'), f'sip:mcptt@{t.lab.domain}', request_uri(up))
    sent = r.sent('transfer')
    t.check(step, 'the MCPTT-Info of the received MESSAGE copied', R('11.1.8.3.1/p1/9)'),
            up is not None and ind(up, 'request-type') == 'transfer-private-call-request'
            and ind(up, 'mcptt-called-party-id') == c, 'request-type and called party kept',
            f"{ind(up, 'request-type')} {ind(up, 'mcptt-called-party-id')}")
    t.check(step, 'the resource-lists of the received MESSAGE copied', R('11.1.8.3.1/p1/11)'),
            up is not None and b in (part(up, LISTS) or ''), b, up and part(up, LISTS))
    pai = header(up, 'P-Asserted-Identity') if up else ''
    t.check(step, 'P-Asserted-Identity is the PSI of the participating function', R('11.1.8.3.1/p1/12)'),
            'sip:mcptt@' in pai, 'the PSI', pai)
    acs = ' '.join(up['headers'].get('accept-contact', [])) if up else ''
    t.check(step, 'Accept-Contact with g.3gpp.mcptt, require and explicit', R('11.1.8.3.1/p1/13)'),
            '+g.3gpp.mcptt;require;explicit' in acs.replace(' ', ''), '*;+g.3gpp.mcptt;require;explicit', acs)
    t.check(step, 'Accept-Contact with g.3gpp.icsi-ref the MCPTT ICSI, require and explicit', R('11.1.8.3.1/p1/14)'),
            'icsi.mcptt";require;explicit' in acs.replace(' ', ''), ICSI_AC, acs)
    pas = header(up, 'P-Asserted-Service') if up else ''
    t.check(step, 'P-Asserted-Service is the MCPTT ICSI', R('11.1.8.3.1/p1/15)'),
            pas == 'urn:urn-7:3gpp-service.ims.icsi.mcptt', 'urn:urn-7:3gpp-service.ims.icsi.mcptt', pas)
    down = [m for m in by_server(p2, CTRL, 'MESSAGE') if 'transfer-private-call-request' in (info_of(m) or '')]
    t.check('the controlling function\'s transfer MESSAGE to probe-b', 'its Request-URI is the PSI of probe-b\'s '
            'terminating participating function (it reaches mcptt-part-2)', R('11.1.8.4/p2/10)'),
            bool(down) and request_uri(down[0]).startswith(f'sip:mcptt@{t.lab.domain}'), 'the PSI, at mcptt-part-2',
            [request_uri(m) for m in down])
    for name, kind, item in (('call-back', 'private-call-call-back-request', '11.1.5.3.2/p3'),
                             ('remote-init', 'remotely-initiated-private-call-request', '11.1.7.3.2/p3')):
        req = [m for m in by_server(p2, CTRL, 'MESSAGE') if kind in (info_of(m) or '')]
        resp = responses_to(p2, req[0] if req else None)
        t.check(f'probe-b refuses the {kind} MESSAGE (486)', 'mcptt-part-2 forwards the 486 to the controlling '
                'function', R(item), any(m['status'] == 486 for m in resp), '486',
                f"{[m['status'] for m in resp]}; at probe-a {r.status(name)}")
    _ = (a, sent)


# ==============================================================================
# The pre-established lab (lab-mcpp-pre, project mcppe): the crafted UA sets up a pre-established session (TS 24.379
# clause 8.2.1: an INVITE with the SDP only to <PSI>;mcptt-pre-established) and starts calls over it with a "SIP REFER
# request for a pre-established session" (clauses 11.1.1.2.1.1 / 11.1.6.2.1.2): Refer-To a cid URL naming a
# resource-lists body whose entries carry the MCPTT-Info in the hname "body" of their URIs.

def pre_session(name, ua='A'):
    return S.request(name, 'INVITE', ua=ua, uri=f'sip:mcptt@mcx.test;mcptt-pre-established', sdp={}, parts=[])


def pre_refer(name, dialog, entries, ua='A', uri_headers=None, info_extra='', refer_to='<cid:calls-list@probe>'):
    """A REFER in the pre-established session's dialog: entries [(target, session type[, ambient type])]; uri_headers
    (Answer-Mode, Priv-Answer-Mode) go in the headers portion of each entry's SIP URI, info_extra in its MCPTT-Info;
    refer_to another cid URL names no body of the REFER."""
    import urllib.parse
    uris = []
    for entry in entries:
        target, kind = entry[0], entry[1]
        extra = anyext(f'<ambient-listening-type>{entry[2]}</ambient-listening-type>') if len(entry) > 2 else ''
        info = S.info(kind, extra=extra + info_extra)
        head = ''.join(f'{k}={urllib.parse.quote(v, safe="")}&' for k, v in (uri_headers or {}).items())
        uri = (f'{target}?{head}Content-Type={urllib.parse.quote(MCPTT_INFO, safe="")}'
               f'&body={urllib.parse.quote(info, safe="")}')
        # The UA fills in its client id (the template is left unquoted for it).
        uri = uri.replace(urllib.parse.quote('{{client_id}}', safe=''), '{{client_id}}')
        uris.append(uri.replace('&', '&amp;'))
    lists = ('<?xml version="1.0" encoding="UTF-8"?><resource-lists xmlns="urn:ietf:params:xml:ns:resource-lists">'
             '<list>' + ''.join(f'<entry uri="{u}"/>' for u in uris) + '</list></resource-lists>')
    boundary = 'probe-calls-refer'
    body = (f'--{boundary}\r\nContent-Type: {LISTS}\r\nContent-ID: <calls-list@probe>\r\n\r\n{lists}\r\n'
            f'--{boundary}--\r\n')
    return S.request(name, 'REFER', ua=ua, dialog=dialog, body=body,
                     content_type=f'multipart/mixed;boundary={boundary}',
                     headers={'Refer-To': refer_to, 'Refer-Sub': 'false', 'Supported': 'norefersub',
                              'Accept-Contact': [ICSI_AC, TAG_AC]})



@case('MP.calls.33', 'The in-progress emergency private call state outlives the call: probe-a\'s next private call to '
                     'probe-b, without an emergency request, still has the emergency Resource-Priority until '
                     'probe-a cancels the emergency (TS 24.379 clause 11.1.1.4.1 step 7) b), annex G.9)')
def _(t):
    # MP-CAL-7: the state was kept in the call's session only, so a later call got the normal Resource-Priority.
    b = mid(t, 'probe-b')
    rp_em = t.lab.resource_priority('emergency') or RP_EMERGENCY
    r = t.run(uas={'A': U('probe-a'), 'B': U('probe-b')}, steps=[
        emergency_call('em', b),
        S.expect('b-em', 'INVITE', ua='B', timeout=5, match=INITIAL),
        S.wait(1), S.bye('em-bye', 'em'), S.wait(1),
        S.private_call('later', b),
        S.expect('b-later', 'INVITE', ua='B', timeout=5, match=INITIAL),
        S.wait(1),
        reinvite('cancel', 'later', emergency=False),
        S.wait(0.5), S.bye('later-bye', 'later'), S.wait(1),
        S.private_call('after', b),
        S.expect('b-after', 'INVITE', ua='B', timeout=5, match=INITIAL),
        S.wait(0.5), S.bye('after-bye', 'after'), S.wait(0.5),
    ])
    t.check('probe-a\'s emergency private call to probe-b, released without cancelling the emergency',
            'plumbing: set up (200), probe-b invited with the emergency Resource-Priority', 'TS 24.379 11.1.1.4.1',
            r.status('em') == 200 and header(r.received('b-em'), 'resource-priority') == rp_em, f'200, {rp_em}',
            (show(r.final('em')), header(r.received('b-em'), 'resource-priority')))
    m = r.received('b-later')
    t.check('probe-a\'s next private call to probe-b (no emergency request, in-progress emergency private call state)',
            'the INVITE to probe-b has the Resource-Priority of an emergency private call', R('11.1.1.4.1/p2/7)b)'),
            m is not None and header(m, 'resource-priority') == rp_em, rp_em, m and header(m, 'resource-priority'),
            f'call {show(r.final("later"))}')
    m = r.received('b-after')
    t.check('after probe-a cancelled the emergency', 'control: the next private call has no emergency '
            'Resource-Priority', 'TS 24.379 11.1.1.4.1', m is not None and header(m, 'resource-priority') != rp_em,
            f'not {rp_em}', m and header(m, 'resource-priority'), f'cancel {show(r.final("cancel"))}')



@case('MP.calls.34', 'Private call transfer to a functional alias activated by probe-c: the MESSAGE to the other party '
                     'names probe-c in <mcptt-called-party-id> and has <call-to-functional-alias-ind> "false" '
                     '(TS 24.379 clause 11.1.8.4 step 8))')
def _(t):
    # MP-CAL-1: the outgoing MESSAGE kept <call-to-functional-alias-ind> "true".
    from mcp_cases_emadhoc import fa_publish
    b, c = mid(t, 'probe-b'), mid(t, 'probe-c')
    commander = f'sip:incident-commander.alias@{t.lab.domain}'
    r = t.run(uas={'A': U('probe-a'), 'B': U('probe-b'), 'C': U('probe-c')}, steps=[
        fa_publish('c-on', 'C', [commander], 'calls34-c'),
        S.wait(1),
        S.private_call('call', b),
        S.expect('b-call', 'INVITE', ua='B', timeout=5, match=INITIAL),
        S.wait(1),
        service_message('transfer', 'transfer-private-call-request', [b], called=commander,
                        extra='<call-to-functional-alias-ind>true</call-to-functional-alias-ind>'),
        S.expect('b-transfer', 'MESSAGE', ua='B', timeout=5, match='transfer-private-call-request'),
        S.wait(1),
        S.bye('bye', 'call'),
        fa_publish('c-off', 'C', [], 'calls34-c'),
        S.wait(0.5),
    ])
    t.check('probe-c activates incident-commander, probe-a calls probe-b', 'plumbing: PUBLISH 200, call 200',
            'TS 24.379 9A.2.2.2', r.status('c-on') == 200 and r.status('call') == 200, '200, 200',
            (r.status('c-on'), show(r.final('call'))))
    m = r.received('b-transfer')
    info = part(m, MCPTT_INFO) if m else None
    step = 'probe-a transfers its call with probe-b to incident-commander (<call-to-functional-alias-ind> "true")'
    t.check(step, 'the MESSAGE to probe-b names the user who activated the alias in <mcptt-called-party-id>',
            R('11.1.8.4/p2/8)b)', '11.1.8.4/p2/8)d)'), bool(info) and c in (xml_text(info, 'mcptt-called-party-id') or ''),
            c, info and xml_text(info, 'mcptt-called-party-id'), f'transfer {show(r.final("transfer"))}')
    t.check(step, 'the MESSAGE to probe-b has <call-to-functional-alias-ind> "false"', R('11.1.8.4/p2/8)e)'),
            bool(info) and xml_text(info, 'call-to-functional-alias-ind') == 'false', 'false',
            info and xml_text(info, 'call-to-functional-alias-ind'))


@case('MP.calls.35', 'Private call forwarding to a functional alias (TS 24.379 clause 11.1.9.4 step 8) b)): one user, '
                     'then two users activated it; the target\'s error response forwarded (clauses 11.1.9.4 p4, '
                     '11.1.9.3.1 p3); a transfer to an alias two users activated (clause 11.1.8.4 step 8) c))')
def _(t):
    if not needs_ext(t):  # probe-e, the second user of patrol-car-12 (mcv_lab.py PTT_EXT_ALIAS_USERS)
        return
    from mcp_cases_emadhoc import fa_publish
    a, b, c, n = mid(t, 'probe-a'), mid(t, 'probe-b'), mid(t, 'probe-c'), mid(t, 'probe-e')
    commander = f'sip:incident-commander.alias@{t.lab.domain}'
    patrol = f'sip:patrol-car-12.alias@{t.lab.domain}'  # two simultaneous activations (incident-commander: one)
    fa_ind = '<call-to-functional-alias-ind>true</call-to-functional-alias-ind>'

    def forward(name, alias=commander):
        return service_message(name, 'forward-private-call-request', [a], ua='B',
                               extra=f'<forwarding-target-orig-id>{alias}</forwarding-target-orig-id>' + fa_ind)

    def ringing(name):
        return [S.rules('B', dict(method='INVITE', match=INITIAL, provisional=[180], status=None, count=1)),
                S.private_call(name, b, automatic=False, wait='provisional', timeout=4),
                S.expect(f'b-{name}', 'INVITE', ua='B', timeout=3, match=INITIAL)]
    r = t.run(uas={'A': U('probe-a'), 'B': U('probe-b'), 'C': U('probe-c'), 'N': U('probe-e')}, steps=[
        fa_publish('c-on', 'C', [commander], 'calls35-c'),
        S.wait(1),
        *ringing('ring1'),
        forward('fwd1'),
        S.expect('a-fwd1', 'MESSAGE', ua='A', timeout=5, match='forward-private-call-request'),
        S.cancel('ring1'),
        S.wait(1),
        fa_publish('c-patrol', 'C', [commander, patrol], 'calls35-c'),
        fa_publish('n-on', 'N', [patrol], 'calls35-n'),
        S.wait(1),
        *ringing('ring2'),
        forward('fwd2', patrol),
        S.expect('a-fwd2', 'MESSAGE', ua='A', timeout=5, match='forward-private-call-request'),
        S.cancel('ring2'),
        S.wait(1),
        # probe-a refuses the forwarding MESSAGE: its error response goes back to probe-b
        S.rules('A', dict(method='MESSAGE', status=486, count=1, match='forward-private-call-request')),
        *ringing('ring3'),
        forward('fwd3'),
        S.cancel('ring3'),
        S.wait(1),
        # a transfer to the alias both activated
        S.private_call('call', b),
        S.expect('b-call', 'INVITE', ua='B', timeout=5, match=INITIAL),
        S.wait(1),
        service_message('transfer', 'transfer-private-call-request', [b], called=patrol, extra=fa_ind),
        S.expect('b-transfer', 'MESSAGE', ua='B', timeout=5, match='transfer-private-call-request'),
        S.wait(1),
        S.bye('bye', 'call'),
        fa_publish('c-off', 'C', [], 'calls35-c'),
        fa_publish('n-off', 'N', [], 'calls35-n'),
        S.wait(0.5),
    ])

    def info_of(name):
        m = r.received(name)
        return part(m, MCPTT_INFO) if m else None
    t.check('probe-c activates incident-commander; probe-a calls probe-b, who lets it ring',
            'plumbing: PUBLISH 200, probe-b invited', 'TS 24.379 9A.2.2.2',
            r.status('c-on') == 200 and r.received('b-ring1') is not None, '200, INVITE',
            (r.status('c-on'), r.received('b-ring1') is not None))
    info = info_of('a-fwd1')
    step = 'probe-b forwards the ringing call to incident-commander (<call-to-functional-alias-ind> "true"), ' \
           'activated by probe-c alone'
    t.check(step, 'the MESSAGE to probe-a has probe-c, the one user that activated the alias, in '
            '<forwarding-target-id>', R('11.1.9.4/p2/8)b)', '11.1.9.4/p2/8)b)ii)', '11.1.9.4/p2/8)b)iv)'),
            bool(info) and c in (xml_text(info, 'forwarding-target-id') or ''), c,
            info and xml_text(info, 'forwarding-target-id'), f'forward {show(r.final("fwd1"))}')
    t.check(step, '<call-to-functional-alias-ind> "false" and <forwarding-target-is-functional-alias> "true"',
            R('11.1.9.4/p2/8)b)v)', '11.1.9.4/p2/8)b)vi)'),
            bool(info) and xml_text(info, 'call-to-functional-alias-ind') == 'false'
            and xml_text(info, 'forwarding-target-is-functional-alias') == 'true', 'false, true',
            info and (xml_text(info, 'call-to-functional-alias-ind'),
                      xml_text(info, 'forwarding-target-is-functional-alias')))
    info = info_of('a-fwd2')
    target = info and xml_text(info, 'forwarding-target-id')
    t.check('probe-b forwards a ringing call to patrol-car-12, activated by probe-c and probe-e',
            'one of them selected by local policy, named in <forwarding-target-id>',
            R('11.1.9.4/p2/8)b)iii)', '11.1.9.4/p2/8)b)iii)B)'),
            r.status('n-on') == 200 and r.status('c-patrol') == 200 and bool(target) and (c in target or n in target), f'{c} or {n}', target,
            f'forward {show(r.final("fwd2"))}; activations C {r.status("c-patrol")} N {r.status("n-on")}')
    t.check('probe-a refuses the forwarding MESSAGE with 486 (Busy Here)',
            'the error response forwarded to probe-b (the requester) by the controlling and the originating '
            'participating function', R('11.1.9.4/p4', '11.1.9.3.1/p3'), r.status('fwd3') == 486, 486,
            show(r.final('fwd3')))
    info = info_of('b-transfer')
    called = info and xml_text(info, 'mcptt-called-party-id')
    t.check('probe-a transfers its call with probe-b to patrol-car-12, activated by probe-c and probe-e',
            'the users that activated the alias identified, one selected by local policy as the new target (the '
            'MESSAGE to probe-b names it in <mcptt-called-party-id>)', R('11.1.8.4/p2/8)', '11.1.8.4/p2/8)c)',
                                                                     '11.1.8.4/p2/8)c)ii)'),
            bool(called) and (c in called or n in called), f'{c} or {n}', called,
            f'transfer {show(r.final("transfer"))}')


@case('MP.calls.36', 'First-to-answer call: an invitee whose 200 (OK) crosses the CANCEL (it answers the INVITE after '
                     'probe-b was selected): the dialog established since is released by a BYE with <release-reason> '
                     '(TS 24.379 clause 11.1.1.4.2 p7 8) a))')
def _(t):
    b, c = mid(t, 'probe-b'), mid(t, 'probe-c')
    r = t.run(uas={'A': 'probe-a', 'B': 'probe-b', 'C': dict(user='probe-c', ok_after_cancel=True)}, steps=[
        S.rules('B', dict(method='INVITE', match=INITIAL, provisional=[180], delay=1, status=200, count=1)),
        S.rules('C', dict(method='INVITE', match=INITIAL, provisional=[180], delay=3, status=200, count=1)),
        fta_call('fta', [b, c], timeout=8),
        S.expect('c-inv', 'INVITE', ua='C', timeout=3, match=INITIAL),
        S.expect('c-cancel', 'CANCEL', ua='C', timeout=5),
        S.expect('c-bye', 'BYE', ua='C', timeout=8),
        S.wait(0.5),
        S.bye('bye', 'fta'),
    ], timeout=60)
    t.check('probe-b answers first', 'plumbing: the call is set up (200), probe-c cancelled', 'TS 24.379 11.1.1.4.2',
            r.status('fta') == 200 and r.received('c-cancel') is not None, '200; CANCEL at probe-c',
            f"{r.status('fta')} cancel {r.received('c-cancel') is not None}")
    bye = r.received('c-bye')
    t.check('probe-c\'s 200 (OK) to its INVITE comes after the CANCEL (the dialog is established)',
            'the server releases that dialog: a BYE with an mcptt-info <release-reason> "not selected for call"',
            R('11.1.1.4.2/p7/8)a)'), bye is not None and ind(bye, 'release-reason') == 'not selected for call',
            'BYE, not selected for call', f"{bye and bye['line']} {ind(bye, 'release-reason')}")


@case('MP.calls.37', 'Emergency private call with an alert cancelled by probe-q (no emergency alert cancellation '
                     'right): the 200 (OK) to its re-INVITE has warning 149, the SIP INFO follows the ACK (TS 24.379 '
                     'clause 11.1.1.4.4 p3 3), p4)')
def _(t):
    if not needs_ext(t):
        return
    b = mid(t, 'probe-b')
    r = t.run(uas={'Q': U('probe-q'), 'B': U('probe-b')}, steps=[
        emergency_call('q-em', b, ua='Q', alert=True),
        S.expect('b-inv', 'INVITE', ua='B', timeout=4, match=INITIAL),
        S.wait(1),
        reinvite('q-cancel', 'q-em', ua='Q', emergency=False, alert=False),
        S.expect('q-info', 'INFO', ua='Q', timeout=4),
        S.wait(0.5),
        S.bye('q-bye', 'q-em', ua='Q'),
    ])
    t.check('probe-q makes an emergency private call with an alert', 'plumbing: set up (200)', 'TS 24.379 11.1.1.4.2',
            r.status('q-em') == 200, 200, show(r.final('q-em')))
    final = r.final('q-cancel')
    step = 'probe-q (emergency cancellation right, no alert cancellation right) cancels with <alert-ind> false'
    t.check(step, 'accepted: the 200 (OK) has warning 149', R('11.1.1.4.4/p3/3)'),
            r.status('q-cancel') == 200 and 149 in codes(final), '200 with 149', show(final))
    sent, info = r.sent('q-cancel'), r.received('q-info')
    ack = next((m for m in r.messages if sent and m['ua'] == 'Q' and m['dir'] == 'out' and m['request']
                and m['method'] == 'ACK' and m['call_id'] == sent['call_id']
                and m['cseq'].split()[0] == sent['cseq'].split()[0]), None)
    t.check(step, 'the SIP INFO of clause 6.3.3.1.18 follows the ACK of that 200 (OK)', R('11.1.1.4.4/p4'),
            info is not None and ack is not None and info['time'] >= ack['time'], 'INFO after the ACK',
            f"ACK {ack and round(ack['time'], 3)} INFO {info and round(info['time'], 3)}")


@lab_case('pre', 'MP.calls.30', 'Pre-established lab: refusals of the REFER of a private, first-to-answer or ambient '
                                'listening call over the session: two entries (145), the wrong session type (145), '
                                'the requester\'s service authorisation ended (141)')
def _(t):
    if not only_on(t, 'pre'):
        return
    b, c = mid(t, 'probe-b'), mid(t, 'probe-c')
    r = t.run(uas={'A': 'probe-a', 'B': 'probe-b', 'C': 'probe-c'}, steps=[
        pre_session('pre'),
        S.wait(1),
        pre_refer('two-private', 'pre', [(b, 'private'), (c, 'private')]),
        S.wait(0.5),
        pre_refer('two-ambient', 'pre', [(b, 'ambient-listening', 'remote-init'), (c, 'ambient-listening',
                                                                                     'remote-init')]),
        S.wait(0.5),
        pre_refer('wrong-type', 'pre', [(b, 'prearranged')]),
        S.wait(1.5),
        logoff('logoff'),
        S.wait(0.5),
        pre_refer('after-logoff', 'pre', [(b, 'private')]),
        S.wait(0.5),
        pre_refer('ambient-after-logoff', 'pre', [(b, 'ambient-listening', 'remote-init')]),
        S.wait(0.5),
    ])
    t.check('probe-a sets up a pre-established session', 'plumbing: answered 200 (OK)', 'TS 24.379 8.2.2',
            r.status('pre') == 200, 200, show(r.final('pre')))
    refusal(t, r, 'two-private', 'a REFER for a private call listing two users (session type private)',
            R('11.1.1.3.1.2/p2/5)a)'), 403, 145)
    refusal(t, r, 'two-ambient', 'a REFER for an ambient listening call listing two users',
            R('11.1.6.3.1.4/p2/5)'), 403, 145)
    refusal(t, r, 'wrong-type', 'a REFER listing one user with <session-type> "prearranged" (neither private nor '
            'ambient-listening)', R('11.1.1.3.1.2/p2/6)a)', '11.1.6.3.1.4/p2/6)'), 403, 145)
    t.check('probe-a logs off', 'plumbing: the log-off answered 200', 'TS 24.379 7.3', r.status('logoff') == 200, 200,
            r.status('logoff'))
    for name, title, item in (
            ('after-logoff', 'a REFER for a private call after the requester\'s service authorisation ended',
             '11.1.1.3.1.2/p2/3)'),
            ('ambient-after-logoff', 'a REFER for an ambient listening call after the requester\'s service '
             'authorisation ended', '11.1.6.3.1.4/p2/3)')):
        got, warned = r.status(name), mc_warnings(r.final(name))
        t.check(title, 'refused with 404 with warning 141', R(item),
                True if got == 404 and any(c == 141 for c, _ in warned) else ('unchecked' if got == 481 else False),
                '404 with warning 141', f'{got} {warned}',
                'a 481: the log-off released the pre-established session (clause 7.3), so no REFER in its dialog '
                'can reach step 3')
_ = time



@lab_case('pre', 'MP.calls.31', 'Pre-established lab: the participating function\'s own checks refuse the REFER of a '
                                'private call over the session itself (107, 125, 126, 143, 170, 173, 144, 156), '
                                'not the call after the REFER\'s 200 (OK) (lab with mcv_lab.py ptt-ext)')
def _(t):
    if not only_on(t, 'pre') or not needs_ext(t):
        return
    b, c = mid(t, 'probe-b'), mid(t, 'probe-c')
    r = t.run(uas={'A': U('probe-a'), 'N': U('probe-n'), 'M': U('probe-m'), 'O': U('probe-o'), 'B': U('probe-b'),
                   'C': U('probe-c')}, steps=[
        pre_session('a-pre', ua='A'), pre_session('n-pre', ua='N'), pre_session('m-pre', ua='M'),
        pre_session('o-pre', ua='O'),
        S.wait(1),
        pre_refer('n-private', 'n-pre', [(b, 'private')], ua='N'),
        S.wait(0.5),
        pre_refer('m-auto', 'm-pre', [(b, 'private')], ua='M', uri_headers={'Answer-Mode': 'Auto'}),
        S.wait(0.5),
        pre_refer('o-manual', 'o-pre', [(b, 'private')], ua='O', uri_headers={'Answer-Mode': 'Manual'}),
        S.wait(0.5),
        pre_refer('m-force', 'm-pre', [(b, 'private')], ua='M',
                  uri_headers={'Answer-Mode': 'Manual', 'Priv-Answer-Mode': 'Auto'}),
        S.wait(0.5),
        pre_refer('a-transfer', 'a-pre', [(b, 'private')], ua='A',
                  info_extra=anyext('<call-transfer-ind>true</call-transfer-ind>')),
        S.wait(0.5),
        pre_refer('a-forwarding', 'a-pre', [(b, 'private')], ua='A',
                  info_extra=anyext('<call-forwarding-ind>true</call-forwarding-ind>')),
        S.wait(0.5),
        pre_refer('m-outside', 'm-pre', [(c, 'private')], ua='M', uri_headers={'Answer-Mode': 'Manual'}),
        S.wait(0.5),
        pre_refer('m-fta', 'm-pre', [(b, 'first-to-answer')], ua='M'),
        S.expect('b-none', 'INVITE', ua='B', timeout=1, absent=True),
        S.expect('c-none', 'INVITE', ua='C', timeout=0.5, absent=True),
    ])
    for who in ('a-pre', 'n-pre', 'm-pre', 'o-pre'):
        t.check(f'{who[0]} sets up a pre-established session', 'plumbing: answered 200 (OK)', 'TS 24.379 8.2.2',
                r.status(who) == 200, 200, show(r.final(who)))
    refusal(t, r, 'n-private', 'probe-n (no <allow-private-call>) REFERs a private call',
            R('11.1.1.3.1.2/p2/9)'), 403, 107)
    refusal(t, r, 'm-auto', 'probe-m (no <allow-automatic-commencement>) REFERs with Answer-Mode Auto in the URI',
            R('11.1.1.3.1.2/p2/10)a)'), 403, 125)
    refusal(t, r, 'o-manual', 'probe-o (no <allow-manual-commencement>) REFERs with Answer-Mode Manual in the URI',
            R('11.1.1.3.1.2/p2/10)b)'), 403, 126)
    refusal(t, r, 'm-force', 'probe-m (no <allow-force-auto-answer>) REFERs with Priv-Answer-Mode Auto in the URI',
            R('11.1.1.3.1.2/p2/10)c)'), 403, 143)
    refusal(t, r, 'a-transfer', 'a REFER with <call-transfer-ind> "true" and no transfer request cached',
            R('11.1.1.3.1.2/p2/10)d)'), 403, 170)
    refusal(t, r, 'a-forwarding', 'a REFER with <call-forwarding-ind> "true" and no forwarding request cached',
            R('11.1.1.3.1.2/p2/10)e)'), 403, 173)
    refusal(t, r, 'm-outside', 'probe-m REFERs a call to probe-c, not in its <PrivateCall> list',
            R('11.1.1.3.1.2/p2/10)f)+2i)+2A)'), 403, 144)
    refusal(t, r, 'm-fta', 'probe-m (no <allow-request-first-to-answer-call>) REFERs a first-to-answer call',
            R('11.1.1.3.1.2/p2/10A)+2a)'), 403, 156)
    t.check('the refusals', 'nobody was invited', R('11.1.1.3.1.2/p2/9)'),
            r.received('b-none') is None and r.received('c-none') is None, 'no INVITE at probe-b nor probe-c',
            [bool(r.received('b-none')), bool(r.received('c-none'))])

@lab_case('pre', 'MP.calls.38', 'Pre-established lab: a first-to-answer call over probe-a\'s session answered by '
                                'probe-b with a=key-mgmt: the key re-INVITE in the session (TS 24.379 clauses '
                                '6.3.2.1.8.6 p2 2) b), 6.3.2.1.8.7)')
def _(t):
    if not only_on(t, 'pre'):
        return
    # a=key-mgmt goes with protected media only (RTP/SAVP): the --pre-established --protected lab
    if not json.loads((t.lab.directory / 'generated/mcptt-server.json').read_text()).get('security'):
        t.check('lab', 'the case needs the protected pre-established lab (--pre-established --protected)', '', 'na',
                'security in mcptt-server.json', 'absent')
        return
    import base64
    import secrets as random_bytes
    b, c = mid(t, 'probe-b'), mid(t, 'probe-c')
    mikey = base64.b64encode(b'\x01\x1a' + random_bytes.token_bytes(40)).decode()
    import mcv_keys
    # the CSKs: a protected private call needs the caller's for floor control (private_call.cpp,
    # protected_private_refusal), the invitees theirs for the call's floor control
    ca, cb, cc = (mcv_keys.csk_for(t.lab, u) for u in ('probe-a', 'probe-b', 'probe-c'))
    r = t.run(uas={'A': dict(user='probe-a', csk=ca.upload), 'B': dict(user='probe-b', csk=cb.upload),
                   'C': dict(user='probe-c', no_487=False, csk=cc.upload)}, steps=[
        S.request('a-pre', 'INVITE', ua='A', uri='sip:mcptt@mcx.test;mcptt-pre-established',
                  sdp={'profile': 'RTP/SAVP'}, parts=[]),
        S.wait(1),
        S.rules('B', dict(method='INVITE', match=INITIAL, count=1, provisional=[180], delay=0.5,
                          sdp_options={'profile': 'RTP/SAVP', 'audio_extra': [f'a=key-mgmt:mikey {mikey}']})),
        S.rules('C', dict(method='INVITE', match=INITIAL, count=1, provisional=[180], status=None,
                          sdp_options={'profile': 'RTP/SAVP'})),
        pre_refer('fta', 'a-pre', [(b, 'first-to-answer'), (c, 'first-to-answer')], ua='A'),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5, match=INITIAL),
        S.expect('a-key', 'INVITE', ua='A', timeout=6, match=REINVITE),
        S.wait(1.5),
    ])
    t.check('probe-a sets up a pre-established session', 'plumbing: answered 200 (OK)', 'TS 24.379 8.2.2',
            r.status('a-pre') == 200, 200, show(r.final('a-pre')))
    m = r.received('a-key')
    offer = sdp(m) if m else ''
    first = sdp(r.sent('a-pre')) if r.sent('a-pre') else ''
    answer = sdp(r.final('a-pre')) if r.final('a-pre') else ''
    step = 'probe-b answers the first-to-answer call with an SDP answer carrying a=key-mgmt'
    t.check(step, 'the participating function sends a re-INVITE in probe-a\'s pre-established session dialog',
            R('6.3.2.1.8.6/p2/2)b)', '6.3.2.1.8.7/p2/1)'), m is not None
            and m.get('call_id') == (r.final('a-pre') or {}).get('call_id'), 're-INVITE in the session',
            m and m['line'][:80])
    ports = lambda text: re.findall(r'(?m)^m=(\w+) (\d+)', text or '')  # noqa: E731
    t.check(step, 'its SDP offer is based on the session\'s negotiated SDP (the same media lines as the session\'s '
            '200 (OK))', R('6.3.2.1.8.7/p2/2)a)'), bool(offer) and ports(offer) == ports(answer),
            ports(answer), ports(offer), f'the session offer of probe-a {ports(first)}')
    t.check(step, 'its SDP offer carries the a=key-mgmt attribute and value of the answer',
            R('6.3.2.1.8.7/p2/2)b)'), f'a=key-mgmt:mikey {mikey}' in offer, 'the same a=key-mgmt',
            re.findall(r'(?m)^a=key-mgmt:.*$', offer))


@lab_case('pre', 'MP.calls.32', 'Pre-established lab: the REFER itself refused for a first-to-answer call outside the '
                                '<PrivateCall> list (153), a call between functional aliases not allowed (171), and '
                                'an ambient listening call: no resource list (145), no ambient listening right (154), '
                                'no private call right (107), outside the <PrivateCall> list (144) (lab with mcv_lab.py '
                                'ptt-ext)')
def _(t):
    # MP-CAL-5: the participating function's checks of the INVITE built from the REFER refuse the REFER itself; no
    # 200 (OK) and Disconnect (pre_session.cpp, pre_session_refer_answered).
    if not only_on(t, 'pre') or not needs_ext(t):
        return
    b, c, d = mid(t, 'probe-b'), mid(t, 'probe-c'), t.lab.domain
    duty, commander = f'sip:duty-officer.alias@{d}', f'sip:incident-commander.alias@{d}'
    alias = anyext(S.uri('functional-alias-URI', duty) + '<call-to-functional-alias-ind>true</call-to-functional-alias-ind>')
    r = t.run(uas={'A': U('probe-a'), 'M': U('probe-m'), 'O': U('probe-o'), 'V': U('probe-v'), 'B': U('probe-b'),
                   'C': U('probe-c')}, steps=[
        pre_session('a-pre', ua='A'), pre_session('m-pre', ua='M'), pre_session('o-pre', ua='O'),
        pre_session('v-pre', ua='V'),
        S.wait(1),
        pre_refer('o-fta-outside', 'o-pre', [(c, 'first-to-answer')], ua='O'),
        S.wait(0.5),
        pre_refer('a-alias', 'a-pre', [(commander, 'private')], ua='A', info_extra=alias),
        S.wait(0.5),
        pre_refer('a-no-list', 'a-pre', [(b, 'ambient-listening', 'remote-init')], ua='A',
                  refer_to='<cid:missing@probe>'),
        S.wait(0.5),
        pre_refer('m-ambient', 'm-pre', [(b, 'ambient-listening', 'remote-init')], ua='M'),
        S.wait(0.5),
        pre_refer('v-ambient', 'v-pre', [(b, 'ambient-listening', 'remote-init')], ua='V'),
        S.wait(0.5),
        pre_refer('o-ambient-outside', 'o-pre', [(c, 'ambient-listening', 'remote-init')], ua='O'),
        S.expect('b-none', 'INVITE', ua='B', timeout=1, absent=True),
        S.expect('c-none', 'INVITE', ua='C', timeout=0.5, absent=True),
    ])
    for who in ('a-pre', 'm-pre', 'o-pre', 'v-pre'):
        t.check(f'{who[0]} sets up a pre-established session', 'plumbing: answered 200 (OK)', 'TS 24.379 8.2.2',
                r.status(who) == 200, 200, show(r.final(who)))
    refusal(t, r, 'o-fta-outside', 'probe-o REFERs a first-to-answer call to probe-c, not in its <PrivateCall> list',
            R('11.1.1.3.1.2/p2/11)+2a)'), 403, 153)
    refusal(t, r, 'a-alias', 'probe-a REFERs a call from duty-officer (may call patrol-car-12 only) to '
            'incident-commander', R('11.1.1.3.1.2/p2/12)+2a)'), 403, 171)
    refusal(t, r, 'a-no-list', 'a REFER for an ambient listening call whose Refer-To cid URL names no body',
            R('11.1.6.3.1.4/p2/4)'), 403, 145)
    refusal(t, r, 'm-ambient', 'probe-m (no <allow-request-remote-initiated-ambient-listening>) REFERs a remotely '
            'initiated ambient listening call', R('11.1.6.3.1.4/p2/7)*1'), 403, 154)
    refusal(t, r, 'v-ambient', 'probe-v (ambient listening, no <allow-private-call>) REFERs an ambient listening call',
            R('11.1.6.3.1.4/p2/10)'), 403, 107)
    refusal(t, r, 'o-ambient-outside', 'probe-o REFERs an ambient listening call to probe-c, not in its '
            '<PrivateCall> list', R('11.1.6.3.1.4/p2/11)+2a)'), 403, 144)
    t.check('the refusals', 'nobody was invited', R('11.1.6.3.1.4/p2/10)'),
            r.received('b-none') is None and r.received('c-none') is None, 'no INVITE at probe-b nor probe-c',
            [bool(r.received('b-none')), bool(r.received('c-none'))])


@lab_case('split', 'MP.calls.22', 'Split lab: a re-INVITE of probe-a with its activated functional alias '
                                  '(TS 24.379 clause 11.1.1.3.1.3 step 6a): the alias goes on to the controlling '
                                  'function (lab with mcv_lab.py ext-emadhoc)')
def _(t):
    if not only_on(t, 'split'):
        return
    from mcp_cases_emadhoc import fa_publish
    duty = f'sip:duty-officer.alias@{t.lab.domain}'
    if not any(u.get('username') == 'probe-a' for u in json.loads(
            (t.lab.directory / 'generated/site.json').read_text())['users']):
        return
    b = mid(t, 'probe-b')
    alias = f'<anyExt>{S.uri("functional-alias-URI", duty)}</anyExt>'
    rp = t.lab.resource_priority('emergency') or 'mcpttp.15'
    begun = time.time()
    r = t.run(uas={'A': 'probe-a', 'B': 'probe-b'}, steps=[
        fa_publish('a-on', 'A', [duty], 'calls22-a'),
        S.wait(1),
        S.private_call('call', b, info_extra=alias),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5, match=INITIAL),
        S.wait(1),
        S.reinvite('up', 'call', parts=[[MCPTT_INFO, S.info('private', extra=S.flag('emergency-ind', True) + alias)]],
                   headers={'Resource-Priority': rp}),
        S.wait(1),
        S.bye('bye', 'call'),
        S.wait(0.5),
        fa_publish('a-off', 'A', [], 'calls22-a-off', expires='0'),
    ])
    p1 = t.sip_capture(PART1)
    ups = [m for m in by_server(p1, PART1, 'INVITE') if m['time'] >= begun and ';tag=' in header(m, 'to')
           and ind(m, 'emergency-ind') == 'true']
    up = ups[0] if ups else None
    fa = ind(up, 'functional-alias-URI') if up else None
    t.check('probe-a (duty-officer activated) upgrades its private call with a re-INVITE naming the alias',
            'mcptt-part-1\'s re-INVITE to the controlling function: the activated alias in <functional-alias-URI>',
            R('11.1.1.3.1.3/p2/6a)', '11.1.1.3.1.3/p2/6a)#2'), up is not None and duty in (fa or ''), duty, fa,
            f'activation {r.status("a-on")}, call {r.status("call")}, up {r.status("up")}, {len(ups)} re-INVITE(s)')


@lab_case('split', 'MP.calls.23', 'Split lab (mcv_lab.py ptt-ext): calls on group regroups of ptt-field and ptt-chat '
                                  '(regroups of ptt-preconf) through mcptt-part-1: the regrouped group refused with 148 '
                                  'and the notifying MESSAGE copied to mcptt-part-1; the regroup without a calling group '
                                  'refused; with one, set up from the stored regroup')
def _(t):
    if not only_on(t, 'split'):
        return
    from mcp_cases_mgmt import regroup_msg, regroup_xml, REGROUP
    d = t.lab.domain
    field, chat, preconf = f'sip:ptt-field@{d}', f'sip:ptt-chat@{d}', f'sip:ptt-preconf@{d}'
    rg1, rg2 = f'sip:calls23-rg1@{d}', f'sip:calls23-rg2@{d}'
    assoc = lambda g: S.uri('associated-group-id', g)  # noqa: E731
    r = t.run(uas={'A': {'user': 'probe-a', 'affiliate': [field, chat]},
                   'B': {'user': 'probe-b', 'affiliate': [field, chat]}}, steps=[
        regroup_msg('rg1', regroup_xml('create', rg1, preconf, groups=[field])),
        regroup_msg('rg2', regroup_xml('create', rg2, preconf, groups=[chat])),
        S.wait(2),
        S.group_call('on-field', field, timeout=6),
        S.wait(1),
        S.group_call('on-chat', chat, session_type='chat', timeout=6),
        S.wait(1),
        S.group_call('rg1-bare', rg1, timeout=6),
        S.group_call('rg2-bare', rg2, session_type='chat', timeout=6),
        S.wait(1),
        S.group_call('rg1-call', rg1, info_extra=assoc(field), timeout=8),
        S.wait(1), S.bye('rg1-bye', 'rg1-call'), S.wait(1),
        regroup_msg('rg1-off', regroup_xml('remove', rg1)),
        regroup_msg('rg2-off', regroup_xml('remove', rg2)),
        S.wait(1),
    ])
    t.check('setup', 'both regroups created', 'TS 24.379 16.2.3.1', r.status('rg1') == 200 and r.status('rg2') == 200,
            200, f'{r.status("rg1")} {r.status("rg2")}', 'clean-up: removed ' + f'{r.status("rg1-off")} '
            f'{r.status("rg2-off")}')
    p1 = t.sip_capture(PART1)
    msgs = [m for m in by_server(p1, CTRL, 'MESSAGE') if REGROUP in (m.get('body') or '')
            or 'mcpttregroup' in (m.get('body') or '')]
    for step, mark, group, items in (
            ('on-field', None, field, ('10.1.1.4.2/p2/5)b)iii)',)),
            ('on-chat', None, chat, ('10.1.2.4.1.1/p2/4)c)ii)',))):
        since = (r.sent(step) or {}).get('time', 0)
        copies = [m for m in msgs if m['time'] >= since - 0.2 and group in m.get('body', '')]
        t.check(f'probe-a calls {group.split(":")[1].split("@")[0]}, regrouped into a regroup of ptt-preconf',
                'refused with 403 warning 148; a copy of the regroup notification MESSAGE to mcptt-part-1',
                R(*items), r.status(step) == 403 and 148 in codes(r.final(step)) and bool(copies),
                '403 148; MESSAGE', f'{r.status(step)} {codes(r.final(step))}; {len(copies)} MESSAGE(s)',
                f'{len(msgs)} regroup MESSAGE(s) from the controlling function at mcptt-part-1 in all')
    for step, items in (('rg1-bare', ('10.1.1.4.2/p2/6a)',)), ('rg2-bare', ('10.1.2.4.1.1/p2/5a)',))):
        fwd = [m for m in by_server(p1, PART1, 'INVITE') if m['time'] >= (r.sent(step) or {}).get('time', 0) - 0.2
               and (rg1 if step == 'rg1-bare' else rg2) in (request_uri(m), ind(m, 'mcptt-request-uri'))]
        refused = [x for x in responses_to(p1, fwd[0])] if fwd else []
        final = [x for x in refused if int(x['line'].split()[1]) >= 200]
        t.check(f'probe-a calls the regroup {step[:3]} without <associated-group-id>',
                'mcptt-part-1 forwards it without <mcptt-calling-group-id>; the controlling function returns 403',
                R(*items), bool(final) and final[0]['line'].split()[1] == '403'
                and not ind(fwd[0], 'mcptt-calling-group-id'),
                '403 (Forbidden) from the controlling function', final[0]['line'] if final else None,
                f'at probe-a {r.status(step)}; forwarded {len(fwd)}' +
                (f', calling group {ind(fwd[0], "mcptt-calling-group-id")}' if fwd else ''))
    t.check('probe-a calls the regroup rg1 from its constituent ptt-field', 'set up: the stored regroup retrieved',
            R('10.1.1.4.2/p2/6)a)'), r.status('rg1-call') == 200, 200, f'{r.status("rg1-call")} {codes(r.final("rg1-call"))}')


# ------------------------------------------------------------------------------
@case('MP.calls.17', 'A private call and the private call service MESSAGEs (call-back, remote init, transfer, '
                     'forwarding) for probe-c, not logged on in this run: 404 (Not Found)')
def _(t):
    c = mid(t, 'probe-c')
    steps = [S.private_call('call', c, timeout=6), S.wait(0.5)]
    for short, kind, _ in SERVICE_TYPES:
        extra = f'<forwarding-target-orig-id>{mid(t, "probe-b")}</forwarding-target-orig-id>' \
            if short == 'forward' else ''
        steps += [service_message(short, kind, [c], called=mid(t, 'probe-b'), extra=extra), S.wait(0.3)]
    # probe-c is not among the run's UAs: no binding of its MCPTT ID (no forwarding in its profile)
    r = t.run(uas={'A': 'probe-a'}, steps=steps)
    refusal(t, r, 'call', 'probe-a calls probe-c (not logged on: no binding of its MCPTT ID)', R('11.1.1.3.2/p3/7)'),
            404)
    for short, kind, clause in SERVICE_TYPES:
        row = {'11.1.5': '11.1.5.3.2/p1/3)', '11.1.7': '11.1.7.3.2/p1/3)', '11.1.8': '11.1.8.3.2/p2/3)',
               '11.1.9': '11.1.9.3.2/p2/3)'}[clause]
        refusal(t, r, short, f'probe-a\'s {kind} MESSAGE for probe-c (no binding)', R(row), 404)
