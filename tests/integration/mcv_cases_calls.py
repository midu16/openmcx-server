#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Active MCVideo server probe, family calls (rows2/probe-calls.csv, probe-extra-calls.csv): TS 24.281 clauses 10 to
15 (private calls, emergency private calls and alerts, ad hoc group emergency alerts, ambient viewing, video push and
pull). Edited by the calls family only; API in mcv_probe.py and MCV_PROBE.md.

The lab's users (mcv_lab.py, lab-provision.py) give the stimuli: probe-a/b/c have every right, probe-n none; the
real clients have partial profiles: alice (client-a) a <PrivateCall> target list (bob, client-c) without alert rights,
client-c (carol) no manual commencement, no emergency and no alert rights and an incoming-call list (alice only).
"""

import threading
import time

from mcv_probe import (LISTS, PIDF, PSI, S, VIDEO_INFO, case, header, headers, mc_warnings, part, parts, ref,
                       xml_all, xml_text)

V = '24.281@19.6.0:'
DOMAIN = 'mcx.test'
VF = f'sip:video-field@{DOMAIN}'
REGROUP = f'sip:video-regroup@{DOMAIN}'
CLOSED = f'sip:video-closed@{DOMAIN}'
LOCATION_MIME = 'application/vnd.3gpp.mcvideo-location-info+xml'
ICSI_AC = '*;+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mcvideo";require;explicit'
TAG_AC = '*;+g.3gpp.mcvideo;require;explicit'
MESSAGE_HEADERS = {'Accept-Contact': [ICSI_AC, TAG_AC]}
RP_EMERGENCY = 'mcpttp.15'
LOCATION = ('<?xml version="1.0"?><location-info xmlns="urn:3gpp:ns:mcvideoLocationInfo:1.0">'
            '<Report ReportType="Emergency"><CurrentLocation><CurrentCoordinate><longitude type="Normal">'
            '<threebytes>2</threebytes></longitude><latitude type="Normal"><threebytes>1</threebytes></latitude>'
            '</CurrentCoordinate></CurrentLocation></Report></location-info>')


def R(*items):
    """The ref of rows given by their clause path ('10.2.2.4.2/p3/2)')."""
    return ref(*(V + i for i in items))


def boolean(name, value):
    """A <mcvideo-Params> boolean element (TS 24.281 annex F.1: wrapped in <mcvideoBoolean>)."""
    return f'<{name} type="Normal"><mcvideoBoolean>{value}</mcvideoBoolean></{name}>'


def uri_element(name, value):
    return f'<{name} type="Normal"><mcvideoURI>{value}</mcvideoURI></{name}>'


def warned(m, code):
    return any(c == code for c, _ in mc_warnings(m))


def mc_warning_present(m):
    return bool(mc_warnings(m))


def info_of(m):
    return part(m, VIDEO_INFO)


def flag(m, tag):
    """The text of an element of the mcvideo-info of a message (None when absent)."""
    return xml_text(info_of(m), tag)


def status_check(t, step, name, refs, r, sname, status, code=None, note='', any_warning=False):
    """One check: the final response of a step has that status (and the MC warning code, or any MC warning)."""
    got, final = r.status(sname), r.final(sname)
    ok = got == status and (code is None or warned(final, code)) and (not any_warning or mc_warning_present(final))
    expected = f'{status}' + (f', warning {code}' if code else ', a 399 warning' if any_warning else '')
    t.check(step, name, refs, ok, expected, f'{got} {mc_warnings(final)}', note)
    return ok


def alert_message(name, group, ua='A', alert='true', extra='', location=True, headers=None, **kw):
    """A group emergency alert MESSAGE (TS 24.281 clause 11.2.1.1) or its cancellation (alert 'false', clause
    11.2.1.2): <mcvideo-request-uri> the group, <alert-ind>, the client ID, extra elements, an Emergency location."""
    info = S.info(None, group, extra=boolean('alert-ind', alert) + extra)
    body = [[VIDEO_INFO, info]] + ([[LOCATION_MIME, LOCATION]] if location else [])
    return S.message(name, body, ua=ua, headers=MESSAGE_HEADERS if headers is None else headers, **kw)


def ambient_call(name, target, ua='A', kind='remote-init', lists=None, sdp=None, **kw):
    """An ambient viewing call INVITE (TS 24.281 clause 15.2.1.1): session type ambient-viewing,
    <ambient-viewing-type>, the viewed-to user in a resource list, Priv-Answer-Mode Auto, video received only."""
    direction = 'a=recvonly' if kind == 'remote-init' else 'a=sendonly'
    offer = dict(video_direction=direction, audio_direction=direction)
    offer.update(sdp or {})
    info = S.info('ambient-viewing', extra=f'<anyExt><ambient-viewing-type>{kind}</ambient-viewing-type></anyExt>')
    headers_ = dict(kw.pop('headers', {}) or {})
    headers_.setdefault('Priv-Answer-Mode', 'Auto')
    return S.invite(name, info, lists=[target] if lists is None else lists, ua=ua, sdp=offer, headers=headers_, **kw)


def in_background(t, **kw):
    """t.run in a thread (for real-client commands interleaved with the crafted UAs); join() returns the Run."""
    out = {}
    thread = threading.Thread(target=lambda: out.__setitem__('run', t.run(**kw)), daemon=True)
    thread.start()

    def join():
        thread.join(timeout=400)
        return out.get('run')
    return join


def client(t, role, command, wait=2.5):
    error = t.client(role, command)
    time.sleep(wait)
    if command == 'mcvideo-hangup':
        # the other party too, so that the next call finds it free
        for other in ('client-a', 'client-b', 'client-c'):
            if other != role:
                t.client(other, 'mcvideo-hangup')
        time.sleep(1)
    return error


# ------------------------------------------------------------------------------
# Real clients seen at the SIP core
def captured(t, since):
    return [m for m in t.sip_capture() if m['time'] >= since - 0.2]


def requests_of(messages, method, who, contains=''):
    """The requests of a method whose From names who (a user name), and whose body contains a text, one per
    transaction (the SIP core relays each: the first copy); a transaction the SIP core challenged (401/407) is
    skipped: its retry with credentials is the request."""
    out, seen = [], set()
    for m in messages:
        if m['request'] and m['method'] == method and who in header(m, 'from') and contains in m['body']:
            key = (m['call_id'], header(m, 'cseq'))
            if key not in seen:
                seen.add(key)
                final = final_of(messages, m)
                if final is None or final['status'] not in (401, 407):
                    out.append(m)
    return out


def requests_to(messages, method, who, contains=''):
    out, seen = [], set()
    for m in messages:
        if m['request'] and m['method'] == method and who in header(m, 'to') and contains in m['body']:
            key = (m['call_id'], header(m, 'cseq'))
            if key not in seen:
                seen.add(key)
                out.append(m)
    return out


def final_of(messages, request):
    cseq = header(request, 'cseq')
    finals = [m for m in messages if not m['request'] and m['call_id'] == request['call_id'] and
              header(m, 'cseq') == cseq and m['status'] >= 200]
    return finals[-1] if finals else None


def capture_status(t, step, name, refs, messages, request, status, code=None, any_warning=False, note=''):
    final = final_of(messages, request) if request else None
    got = final['status'] if final else None
    ok = got == status and (code is None or warned(final, code)) and (not any_warning or mc_warning_present(final))
    t.check(step, name, refs, ok if request else 'unchecked',
            f'{status}' + (f', warning {code}' if code else ''), f'{got} {mc_warnings(final)}' if request else
            'the real client sent no such request', note)
    return final


# ------------------------------------------------------------------------------
@case('MV.calls.1', 'Private call INVITEs without a callee, or with two: 403 with warning 145')
def _(t):
    b, c = t.lab.mcvideo_id('probe-b'), t.lab.mcvideo_id('probe-c')
    r = t.run(uas={'A': 'probe-a', 'B': 'probe-b'}, steps=[
        S.invite('no-list', S.info('private'), headers={'Answer-Mode': 'Auto'}),
        S.invite('two', S.info('private'), lists=[b, c], headers={'Answer-Mode': 'Auto'}),
    ])
    for name, items in (('no-list', ('10.2.2.3.1.1/p1/8)', '10.2.2.4.2/p3/2)')),
                        ('two', ('10.2.2.3.1.1/p1/9)', '10.2.2.4.2/p3/3)'))):
        status, warned_ = r.status(name), mc_warnings(r.final(name))
        t.check(f'private call INVITE {name}', 'refused with 403 (Forbidden) and warning 145', R(*items),
                status == 403 and any(code == 145 for code, _ in warned_),
                '403, 145 unable to determine called party', f'{status} {warned_}')


@case('MV.calls.2', 'A private call to a crafted callee that refuses it: the caller gets the refusal')
def _(t):
    b = t.lab.mcvideo_id('probe-b')
    r = t.run(uas={'A': 'probe-a', 'B': 'probe-b'}, steps=[
        S.rules('B', dict(method='INVITE', status=486, warning='399 probe-b "busy for the probe"')),
        S.private_call('call', b),
        S.expect('b-invite', 'INVITE', ua='B', timeout=3),
    ])
    received = r.received('b-invite')
    status = r.status('call')
    t.check('private call refused by the callee', 'the callee was invited (the INVITE reached the crafted UA)',
            'TS 24.281 10.2.2.4.1', received is not None, 'INVITE at probe-b', received and received['line'])
    t.check('private call refused by the callee', 'the caller gets a final error response (no 200)',
            'TS 24.281 10.2.2.4.2', status is not None and status >= 400, '4xx-6xx', status,
            'plumbing case: the response code relayed is local policy; the family cites the items it judges')


@case('MV.calls.3', 'Private call: refusals of the caller, the callee and the request; a call set up and ended')
def _(t):
    b, n, c = (t.lab.mcvideo_id(x) for x in ('probe-b', 'probe-n', 'probe-c'))
    carol = t.lab.mcvideo_id('client-c')
    calling_b = uri_element('mcvideo-calling-user-id', b)
    r = t.run(uas={'A': 'probe-a', 'B': 'probe-b', 'C': {'user': 'probe-c', 'authorize': False}, 'N': 'probe-n'},
              steps=[
        S.private_call('not-allowed', b, ua='N'),
        S.private_call('not-callable', n),
        S.private_call('not-permitted', carol),
        S.private_call('callee-unauthorised', c),
        S.private_call('unknown-caller', b, ua='C'),
        S.private_call('calling-id', b, info_extra=calling_b),
        S.private_call('no-video', b, sdp={'omit_media': ['video']}),
        S.private_call('rp-emergency', b, headers={'Answer-Mode': 'Auto', 'Resource-Priority': RP_EMERGENCY}),
        S.private_call('other-psi', b, uri=f'sip:mcvideo@{DOMAIN};mcvideo-session=probe-none'),
        S.expect('b-none', 'INVITE', ua='B', timeout=1.5, absent=True),
        S.private_call('call', b),
        S.expect('b-invite', 'INVITE', ua='B', timeout=5),
        S.wait(1.5),
        S.reinvite('reinvite-no-video', 'call', sdp={'omit_media': ['video']}),
        S.bye('bye', 'call'),
        S.expect('b-bye', 'BYE', ua='B', timeout=5),
    ])
    step = 'private call refusals'
    status_check(t, step, 'probe-n (no <allow-private-call>) calls: 403 with warning 107',
                 R('10.2.2.3.1.1/p1/10)'), r, 'not-allowed', 403, 107)
    status_check(t, step, 'a call to probe-n (not callable in private call): 403 with warning 127',
                 R('10.2.2.3.2/p2/6)'), r, 'not-callable', 403, 127)
    status_check(t, step, 'a call to client-c, whose profile accepts calls from alice only: 403 with warning 159',
                 R('10.2.2.3.2/p2/6A)+2i)'), r, 'not-permitted', 403, 159)
    status_check(t, step, 'a call to probe-c, registered but without service authorisation (no Answer-Mode '
                 'Indication received): 480 with warning 146', R('10.2.2.3.2/p2/3)'), r, 'callee-unauthorised', 480, 146)
    status_check(t, step, 'a call by probe-c without service authorisation (no binding): 404 with warning 141',
                 R('10.2.2.3.1.1/p1/4)'), r, 'unknown-caller', 404, 141)
    status_check(t, step, '<mcvideo-calling-user-id> naming another user: 403 with a warning (clause 4.4)',
                 R('10.2.2.4.2/p3/1)b)'), r, 'calling-id', 403, any_warning=True)
    status_check(t, step, 'an SDP offer without the video media: 488', R('10.2.2.3.1.1/p1/12)', '10.2.2.4.2/p3/4)'),
                 r, 'no-video', 488)
    status_check(t, step, 'Resource-Priority of an emergency call without an emergency indication: rejected (403)',
                 R('10.2.2.3.1.1/p1/1)'), r, 'rp-emergency', 403,
                 note='"may reject": the server rejects it (TS 24.281 clause 10.2.2.4.2 step 7 makes it 403)')
    status_check(t, step, 'an INVITE to a public service identity not allocated for private calls: 404 (clause '
                 '6.3.7.1)', R('10.2.2.4.2/p3/1)a)'), r, 'other-psi', 404)
    t.check(step, 'none of the refused requests went on: probe-b got no INVITE', R(
        '10.2.2.3.1.1/p1/1)'), r.received('b-none') is None, 'no INVITE at probe-b',
        r.received('b-none') and r.received('b-none')['line'])
    step = 'private call probe-a -> probe-b'
    invite, final = r.received('b-invite'), r.final('call')
    t.check(step, 'the call is handled as a private call: the callee gets an INVITE with <session-type> private',
            R('10.2.2.3.1.1/p1/5)a)'), invite is not None and flag(invite, 'session-type') == 'private',
            'INVITE at probe-b, private', invite and flag(invite, 'session-type'))
    accepted_psi = r.status('call') == 200
    t.check(step, 'an INVITE to the allocated PSI is accepted (200)', R('10.2.2.4.2/p3/1)a)'), accepted_psi, 200,
            r.status('call'))
    answer = part(final, 'application/sdp')
    t.check(step, 'the caller gets 200 (OK) with an SDP answer carrying the video media', R(
        '10.2.2.4.2/p5/1)', '10.2.2.4.2/p5/2)', '10.2.2.4.2/p5/5)'), r.status('call') == 200 and 'm=video' in answer,
            '200 with m=video', f'{r.status("call")} {"m=video" in answer}')
    contact = header(final, 'contact')
    t.check(step, 'the 200 (OK) Contact is an MCVideo session identity of its own (not the PSI) with isfocus',
            R('10.2.2.4.2/p3/10)'), 'isfocus' in contact and f'<{PSI}>' not in contact,
            'Contact <session identity>;isfocus', contact)
    tc_in = [e for e in r.tc(ua='A') if final and e['t'] >= final['time']]
    t.check(step, 'the media plane is engaged: transmission control messages reach the caller after the 200 (OK)',
            R('10.2.2.4.2/p5/4)'), bool(tc_in), 'a TS 24.581 message', [e.get('msg') for e in tc_in][:4])
    b_answer = r.answer(invite)[-1] if invite and r.answer(invite) else None
    b_contact = header(b_answer, 'contact')
    bye = r.received('b-bye')
    t.check(step, 'the controlling function cached the callee\'s Contact: its BYE is sent to that Contact',
            R('10.2.2.4.1/p3/1)'), bye is not None and b_contact and bye['uri'] in b_contact,
            b_contact, bye and bye['uri'])
    status_check(t, step, 're-INVITE without the video media: 488', R('10.2.2.3.1.3/p2/4)'), r,
                 'reinvite-no-video', 488)


@case('MV.calls.4', 'Emergency private call: upgrade and cancellation re-INVITEs relayed, their failures forwarded')
def _(t):
    b = t.lab.mcvideo_id('probe-b')
    emergency = boolean('emergency-ind', 'true')
    cancel = boolean('emergency-ind', 'false')
    reject_info = S.info(None, extra=boolean('emergency-ind', 'true'), client_id='')

    def reinvite(name, extra, **kw):
        return S.reinvite(name, 'call', parts=[[VIDEO_INFO, S.info('private', extra=extra)]],
                          **kw)
    r = t.run(uas={'A': 'probe-a', 'B': 'probe-b'}, steps=[
        S.private_call('call', b, info_extra=emergency, headers={'Answer-Mode': 'Auto',
                                                                 'Resource-Priority': RP_EMERGENCY}),
        S.expect('b-invite', 'INVITE', ua='B', timeout=5),
        S.wait(1),
        reinvite('cancel-no-video', cancel, sdp={'omit_media': ['video']}),
        S.rules('B', dict(method='INVITE', status=486, warning='399 probe-b "probe refuses the re-INVITE"',
                          parts=[[VIDEO_INFO, reject_info]], count=1)),
        reinvite('cancel-refused', cancel),
        S.expect('b-cancel-refused', 'INVITE', ua='B', timeout=3),
        S.wait(0.5),
        reinvite('cancel', cancel),
        S.expect('b-cancel', 'INVITE', ua='B', timeout=3),
        S.wait(0.5),
        reinvite('upgrade-no-video', emergency, sdp={'omit_media': ['video']}),
        S.rules('B', dict(method='INVITE', status=480, warning='399 probe-b "probe refuses the upgrade"', count=1)),
        reinvite('upgrade-refused', emergency),
        S.expect('b-upgrade-refused', 'INVITE', ua='B', timeout=3),
        S.wait(0.5),
        reinvite('upgrade', emergency),
        S.expect('b-upgrade', 'INVITE', ua='B', timeout=3),
        S.wait(0.5),
        S.bye('bye', 'call'),
        S.expect('b-bye', 'BYE', ua='B', timeout=5),
    ])
    step = 'emergency private call probe-a -> probe-b'
    t.check(step, 'the emergency private call is set up (200)', 'TS 24.281 10.2.2.4.2', r.status('call') == 200, 200,
            r.status('call'))
    status_check(t, step, 'cancellation re-INVITE without the video media: 488', R('10.2.2.4.4/p2/1)'), r,
                 'cancel-no-video', 488)
    refused, final = r.received('b-cancel-refused'), r.final('cancel-refused')
    t.check(step, 'the callee\'s 486 to the cancellation re-INVITE (no SDP) is forwarded to the caller with its '
            'Warning and mcvideo-info body', R('10.2.2.4.4/p5'),
            refused is not None and r.status('cancel-refused') == 486 and
            any('probe refuses' in w[2] for w in _warnings(final)) and bool(info_of(final)),
            '486 with the probe-b warning and the mcvideo-info', f'{r.status("cancel-refused")} {_warnings(final)} '
            f'info={bool(info_of(final))}')
    sent = r.received('b-cancel')
    t.check(step, 'the cancellation re-INVITE to the callee copies the mcvideo-info: <emergency-ind> false',
            R('10.2.2.4.6/p2/2)'), sent is not None and flag(sent, 'emergency-ind') == 'false',
            '<emergency-ind> false', sent and flag(sent, 'emergency-ind'))
    status_check(t, step, 'upgrade re-INVITE without the video media: 488', R('10.2.2.4.3/p2/1)'), r,
                 'upgrade-no-video', 488)
    final = r.final('upgrade-refused')
    t.check(step, 'the callee\'s 480 to the upgrade re-INVITE (no SDP) is forwarded to the caller with its Warning',
            R('10.2.2.3.1.3/p4'), r.received('b-upgrade-refused') is not None and r.status('upgrade-refused') == 480
            and any('probe refuses' in w[2] for w in _warnings(final)), '480 with the probe-b warning',
            f'{r.status("upgrade-refused")} {_warnings(final)}')
    sent = r.received('b-upgrade')
    t.check(step, 'the upgrade re-INVITE to the callee copies the mcvideo-info: <emergency-ind> true',
            R('10.2.2.4.5/p2/2)'), sent is not None and flag(sent, 'emergency-ind') == 'true',
            '<emergency-ind> true', sent and flag(sent, 'emergency-ind'))
    upgrade_answer = r.answer(sent)[-1] if sent and r.answer(sent) else None
    bye = r.received('b-bye')
    contact = header(upgrade_answer, 'contact')
    t.check(step, 'after the 200 (OK) of the re-INVITEs the callee\'s Contact is the target of the next request '
            '(the BYE)', R('10.2.2.4.5/p3/1)', '10.2.2.4.6/p3/1)'), bye is not None and contact and bye['uri'] in contact,
            contact, bye and bye['uri'])


def _warnings(m):
    from mcv_probe import warnings
    return warnings(m)


@case('MV.calls.5', 'Private and ambient calls of real clients with partial profiles: 144, 126, emergency and '
                    'alert refusals, warning 149')
def _(t):
    probe_b, bob, carol = t.lab.mcvideo_id('probe-b'), t.lab.mcvideo_id('client-b'), t.lab.mcvideo_id('client-c')
    since = time.time()
    errors = {}
    for role in ('client-a', 'client-b', 'client-c'):
        t.client(role, 'mcvideo-hangup')
    errors['alice-144'] = client(t, 'client-a', f'mcvideo-private {probe_b} auto')
    client(t, 'client-a', 'mcvideo-hangup', 1)
    errors['carol-126'] = client(t, 'client-c', f'mcvideo-private {bob} manual')
    client(t, 'client-c', 'mcvideo-hangup', 1)
    errors['alice-ambient'] = client(t, 'client-a', f'mcvideo-ambient {probe_b} remote')
    client(t, 'client-a', 'mcvideo-hangup', 1)
    errors['carol-emergency'] = client(t, 'client-c', f'mcvideo-private {bob} auto emergency')
    client(t, 'client-c', 'mcvideo-hangup', 1)
    errors['carol-call'] = client(t, 'client-c', f'mcvideo-private {bob} auto', 3)
    errors['carol-upgrade'] = client(t, 'client-c', 'mcvideo-emergency on')
    client(t, 'client-c', 'mcvideo-hangup', 2)
    # alice's alert calls go to client-c (it accepts calls from alice only, with automatic commencement)
    errors['alice-alert'] = client(t, 'client-a', f'mcvideo-private {carol} auto emergency alert', 3.5)
    errors['alice-alert-off'] = client(t, 'client-a', 'mcvideo-emergency off alert')
    client(t, 'client-a', 'mcvideo-hangup', 2)
    errors['alice-call'] = client(t, 'client-a', f'mcvideo-private {carol} auto', 3.5)
    errors['alice-upgrade-alert'] = client(t, 'client-a', 'mcvideo-emergency on alert')
    client(t, 'client-a', 'mcvideo-hangup', 2)
    time.sleep(1)
    messages = captured(t, since)
    note = '; '.join(f'{k}: {v}' for k, v in errors.items() if v)

    def invites(who, contains, n=0):
        found = requests_of(messages, 'INVITE', who, contains)
        return found[n] if len(found) > n else None
    step = 'real clients'
    capture_status(t, step, 'alice (<PrivateCall> list: bob, client-c) calls probe-b: 403 with warning 144',
                   R('10.2.2.3.1.1/p1/11)i)'), messages, invites('alice', probe_b), 403, 144, note=note)
    capture_status(t, step, 'client-c (no <allow-manual-commencement>) calls bob with Answer-Mode Manual: 403 '
                   'with warning 126', R('10.2.2.3.1.1/p1/11)b)'), messages,
                   next((m for m in requests_of(messages, 'INVITE', 'client-c', bob)
                         if header(m, 'answer-mode').lower().startswith('manual')), None), 403, 126, note=note)
    capture_status(t, step, 'alice ambient viewing call to probe-b (not in her <PrivateCall> list): 403 with '
                   'warning 144', R('15.3.1.1/p1/8)+2a)'), messages, invites('alice', 'ambient-viewing'), 403, 144,
                   note=note)
    request = next((m for m in requests_of(messages, 'INVITE', 'client-c', 'emergency-ind')
                    if not header(m, 'to').count('tag=')), None)
    final = capture_status(t, step, 'client-c (no emergency private call right) emergency private call: 403',
                           R('10.2.2.4.2/p3/6)a)', '10.2.2.4.2/p3/6)b)'), messages, request, 403, note=note)
    t.check(step, 'the 403 carries the mcvideo-info with <emergency-ind> false (clause 6.3.3.1.13)',
            R('10.2.2.4.2/p3/6)a)'), 'unchecked' if final is None else flag(final, 'emergency-ind') == 'false',
            '<emergency-ind> false', final and flag(final, 'emergency-ind'))
    request = next((m for m in requests_of(messages, 'INVITE', 'client-c', 'emergency-ind')
                    if 'tag=' in header(m, 'to')), None)
    final = capture_status(t, step, 'client-c upgrades its private call to emergency (unauthorised): re-INVITE '
                           'refused 403', R('10.2.2.4.3/p2/3)a)', '10.2.2.4.3/p2/3)b)'), messages, request, 403,
                           note=note)
    t.check(step, 'the 403 to the upgrade carries <emergency-ind> false (clause 6.3.3.1.13)', R('10.2.2.4.3/p2/3)a)'),
            'unchecked' if final is None else flag(final, 'emergency-ind') == 'false', '<emergency-ind> false',
            final and flag(final, 'emergency-ind'))
    # the real client may gate the alert itself (it knows its profile): only a request with <alert-ind> true is
    # the stimulus
    request = next((m for m in requests_of(messages, 'INVITE', 'alice', 'alert-ind')
                    if 'tag=' not in header(m, 'to') and flag(m, 'alert-ind') == 'true'), None)
    final = capture_status(t, step, 'alice (no alert right) emergency private call with an alert: 200 with warning '
                           '149', R('10.2.2.4.2/p5/3)'), messages, request, 200, 149, note=note)
    reinvites = [m for m in requests_to(messages, 'INVITE', 'client-c', 'alert-ind') if 'tag=' in header(m, 'to')
                 and flag(m, 'emergency-ind') == 'false']
    # the stimulus: alice's cancellation re-INVITE with <alert-ind> false (she has no alert cancellation right)
    cancel = next((m for m in requests_of(messages, 'INVITE', 'alice', 'emergency-ind') if 'tag=' in header(m, 'to')
                   and flag(m, 'emergency-ind') == 'false' and flag(m, 'alert-ind') == 'false'), None)
    t.check(step, 'alice\'s cancellation with an unauthorised alert cancellation: the re-INVITE to client-c carries '
            '<alert-ind> true', R('10.2.2.4.6/p2/3)c)'), 'unchecked' if not reinvites or cancel is None else
            flag(reinvites[0], 'alert-ind') == 'true', '<alert-ind> true', [flag(m, 'alert-ind') for m in reinvites],
            note)
    request = next((m for m in requests_of(messages, 'INVITE', 'alice', 'alert-ind')
                    if 'tag=' in header(m, 'to') and flag(m, 'emergency-ind') == 'true' and
                    flag(m, 'alert-ind') == 'true'), None)
    capture_status(t, step, 'alice upgrades to emergency with an (unauthorised) alert: 200 with warning 149',
                   R('10.2.2.4.3/p3/3)'), messages, request, 200, 149, note=note)


@case('MV.calls.6', 'Ambient viewing call: refusals; release reasons when the viewed-to user calls or is called, '
                    'or by the administrator')
def _(t):
    b, c, n = (t.lab.mcvideo_id(x) for x in ('probe-b', 'probe-c', 'probe-n'))
    r = t.run(uas={'A': 'probe-a', 'B': 'probe-b', 'C': {'user': 'probe-c', 'authorize': False}, 'N': 'probe-n'},
              steps=[
        ambient_call('not-authorised', b, ua='N'),
        ambient_call('unknown-caller', b, ua='C'),
        ambient_call('no-list', b, lists=[]),
        ambient_call('two', b, lists=[b, c]),
        ambient_call('not-callable', n),
        ambient_call('no-video', b, sdp={'omit_media': ['video']}),
        S.invite(
            'calling-id', S.info('ambient-viewing', extra=uri_element('mcvideo-calling-user-id', c) +
                                 '<anyExt><ambient-viewing-type>remote-init</ambient-viewing-type></anyExt>'),
            lists=[b], sdp=dict(video_direction='a=recvonly', audio_direction='a=recvonly'),
            headers={'Priv-Answer-Mode': 'Auto'}),
        ambient_call('other-psi', b, uri=f'sip:mcvideo@{DOMAIN};mcvideo-session=probe-none'),
        S.rules('B', dict(method='INVITE', status=486, warning='399 probe-b "probe refuses the ambient call"',
                          count=1)),
        ambient_call('callee-refuses', b),
    ])
    # an empty resource list is no list at all
    step = 'ambient viewing refusals'
    status_check(t, step, 'probe-n (no ambient viewing right): 403 with warning 154', R('15.3.1.1/p1/4)*1'), r,
                 'not-authorised', 403, 154)
    status_check(t, step, 'not authorised by the controlling function (probe-n): 403 with a warning', R(
        '15.4.2/p1/3)'), r, 'not-authorised', 403, any_warning=True)
    status_check(t, step, 'probe-c without service authorisation: 404 with warning 141', R('15.3.1.1/p1/3)'), r,
                 'unknown-caller', 404, 141)
    ok = all(r.status(s) == 403 and warned(r.final(s), 145) for s in ('no-list', 'two'))
    t.check(step, 'an empty resource list, or two entries: 403 with warning 145', R('15.3.1.1/p1/6)'), ok,
            '403/145 twice', [(r.status(s), mc_warnings(r.final(s))) for s in ('no-list', 'two')])
    status_check(t, step, 'a call to probe-n (not callable): 403 with warning 127', R('15.3.2.1/p1/5)'), r,
                 'not-callable', 403, 127)
    status_check(t, step, 'an offer without the video media: 488', R('15.3.1.1/p1/9)', '15.4.2/p1/4)'), r,
                 'no-video', 488)
    status_check(t, step, '<mcvideo-calling-user-id> naming another user: 403', R('15.4.2/p1/2)'), r, 'calling-id',
                 403)
    status_check(t, step, 'an INVITE to a public service identity not allocated for ambient viewing: 404', R(
        '15.4.2/p1/1)'), r, 'other-psi', 404)
    got = r.status('callee-refuses')
    t.check(step, 'the viewed-to user refuses (486): the ambient viewing INVITE is rejected', R('15.4.2/p3'),
            got is not None and got >= 400, 'a 4xx-6xx final response', got)

    # The release reasons (TS 24.281 clause 15.4.3 step 3).
    r = t.run(uas={'A': 'probe-a', 'B': 'probe-b', 'C': 'probe-c'}, steps=[
        ambient_call('view-1', b),
        S.expect('b-1', 'INVITE', ua='B', timeout=5),
        S.wait(1.5),
        S.private_call('c-calls-b', b, ua='C', timeout=8),
        S.expect('bye-1', 'BYE', ua='A', timeout=6),
        S.wait(2),
        S.bye('end-c', 'c-calls-b', ua='C'),
        S.wait(1),
        ambient_call('view-2', b),
        S.expect('b-2', 'INVITE', ua='B', timeout=5),
        S.wait(1.5),
        S.private_call('b-calls-c', c, ua='B', timeout=8),
        S.expect('bye-2', 'BYE', ua='A', timeout=6),
        S.wait(2),
        S.bye('end-b', 'b-calls-c', ua='B'),
        S.wait(1),
        ambient_call('view-3', b),
        S.expect('b-3', 'INVITE', ua='B', timeout=5),
        S.wait(1.5),
        S.expect('bye-3', 'BYE', ua='A', timeout=1),
    ], settle=0.5)
    step = 'ambient viewing release'
    first = [m for m in r.incoming(ua='A', method='BYE')]
    for name, reason, item in (('bye-1', 'call-request-for-viewed-to-client', '15.4.3/p4/3)c)'),
                               ('bye-2', 'call-request-initiated-by-viewed-to-client', '15.4.3/p4/3)d)')):
        bye = r.received(name)
        got = xml_text(info_of(bye), 'release-reason') if bye else None
        t.check(step, f'the viewing user gets a BYE with <release-reason> "{reason}"', R(item),
                bye is not None and got == reason, reason, got if bye else 'no BYE')
    t.check(step, 'the ambient viewing calls were set up (200)', 'TS 24.281 15.4.2',
            all(r.status(s) == 200 for s in ('view-1', 'view-2')), '200, 200',
            [r.status(s) for s in ('view-1', 'view-2', 'view-3')])

    # Administrator action: the server's operator command "ambient-release all" (src/server/server.cpp) while the
    # third call is up, sent through its control FIFO.
    r = in_background(t, uas={'A': 'probe-a', 'B': 'probe-b'}, steps=[
        ambient_call('view', b),
        S.expect('b-invite', 'INVITE', ua='B', timeout=5),
        S.expect('bye', 'BYE', ua='A', timeout=12),
        S.expect('b-bye', 'BYE', ua='B', timeout=4),
    ])
    time.sleep(6)
    error = _server_command(t, 'ambient-release all')
    run = r()
    bye = run.received('bye') if run else None
    got = xml_text(info_of(bye), 'release-reason') if bye else None
    t.check(step, 'released by the administrator: BYE with <release-reason> "administrator-action"',
            R('15.4.3/p4/3)a)'), bye is not None and got == 'administrator-action', 'administrator-action',
            got if bye else f'no BYE (control command: {error or "sent"})',
            'stimulus: the operator command "ambient-release all" on the server\'s control FIFO')
    invite, b_bye = (run.received('b-invite'), run.received('b-bye')) if run else (None, None)
    answered = run.answer(invite) if invite else []
    contact = header(answered[-1], 'contact') if answered else ''
    t.check(step, 'the controlling function cached the viewed-to user\'s Contact: its BYE goes to that Contact',
            R('15.4.1/p3/1)'), b_bye is not None and bool(contact) and b_bye['uri'] in contact, contact,
            b_bye and b_bye['uri'])


def _server_command(t, command):
    """An operator command on the MCVideo server's control FIFO (its "control_fifo" path); the error, '' if sent."""
    import json
    import subprocess
    try:
        cfg = json.loads((t.lab.directory / 'generated/mcvideo-server.json').read_text())
        fifo = cfg.get('control_fifo')
        if not fifo:
            return 'no control_fifo'
        done = subprocess.run(t.lab.cli + ['exec', '-T', 'mcvideo-server', 'sh', '-c', f'echo "{command}" > {fifo}'],
                              capture_output=True, text=True, timeout=20)
        return (done.stderr or '').strip() if done.returncode else ''
    except Exception as error:  # noqa: BLE001 - reported in the check
        return str(error)


@case('MV.calls.7', 'Video push and pull: authorisation of the calling and called users; a push to the server '
                    'recorded')
def _(t):
    b, n = t.lab.mcvideo_id('probe-b'), t.lab.mcvideo_id('probe-n')
    url = 'https://mcvideo.mcx.test/recordings/0123456789abcdef0123456789abcdef'

    def video(name, kind, target=None, ua='A', extra='', **kw):
        info = S.info(kind, extra=extra)
        h = {'Answer-Mode': 'Auto'}
        return S.invite(name, info, lists=[target] if target else None, ua=ua, headers=h, **kw)
    r = t.run(uas={'A': 'probe-a', 'B': 'probe-b', 'N': 'probe-n'}, steps=[
        video('n-pull-server', 'one-from-server video pull', ua='N', extra=uri_element('video-pull-url', url)),
        video('n-push-server', 'one-to-server video push', ua='N'),
        video('n-pull', 'one-to-one video pull', b, ua='N'),
        video('pull-n', 'one-to-one video pull', n),
        video('n-push', 'one-to-one video push', b, ua='N'),
        video('push-n', 'one-to-one video push', n),
        video('push-other-psi', 'one-to-one video push', b, uri=f'sip:mcvideo@{DOMAIN};mcvideo-session=probe-none'),
        video('server-other-psi', 'one-to-server video push', uri=f'sip:mcvideo@{DOMAIN};mcvideo-session=probe-none'),
        video('push', 'one-to-one video push', b),
        S.expect('b-push', 'INVITE', ua='B', timeout=5),
        S.wait(1),
        S.bye('end-push', 'push'),
        S.wait(1),
        video('push-server', 'one-to-server video push'),
        S.expect('push-url', 'INFO', ua='A', timeout=5),
        S.tc('request', 'push-server', 'Transmission Request', [('Transmission Priority', 1)]),
        S.tc_wait('granted', 'push-server', 'Transmission Granted', timeout=4),
        S.rtp('push-server', kind='video', count=50, ssrc='granted'),
        S.wait(1),
        S.bye('end-server', 'push-server'),
    ])
    step = 'video push and pull'
    status_check(t, step, 'one-from-server video pull by probe-n (not authorised): 403 with a warning',
                 R('12.2.3.2.5/p1/1)'), r, 'n-pull-server', 403, any_warning=True)
    status_check(t, step, 'one-to-server video push by probe-n (not authorised): 403 with a warning',
                 R('13.2.3.2.3/p1/2)'), r, 'n-push-server', 403, any_warning=True)
    status_check(t, step, 'one-to-one video pull by probe-n (not authorised to initiate): 403 with a warning',
                 R('12.2.3.2.2/p2/1)'), r, 'n-pull', 403, any_warning=True)
    status_check(t, step, 'one-to-one video pull of probe-n (not authorised to receive): 403 with a warning',
                 R('12.2.3.2.2/p2/2)'), r, 'pull-n', 403, any_warning=True)
    status_check(t, step, 'one-to-one video push by probe-n (not authorised to initiate): 403 with a warning',
                 R('13.2.3.2.1/p1/2)'), r, 'n-push', 403, any_warning=True)
    status_check(t, step, 'one-to-one video push to probe-n (not authorised to receive): 403 with a warning',
                 R('13.2.3.2.1/p1/3)'), r, 'push-n', 403, any_warning=True)
    ok = r.status('push-other-psi') == 404 and r.status('push') == 200
    t.check(step, 'one-to-one video push: refused (404) to a PSI not allocated for it, accepted at the allocated one',
            R('13.2.3.2.1/p1/1)'), ok, '404, 200', [r.status('push-other-psi'), r.status('push')])
    ok = r.status('server-other-psi') == 404 and r.status('push-server') == 200
    t.check(step, 'one-to-server video push: refused (404) to a PSI not allocated for it, accepted at the allocated '
            'one', R('13.2.3.2.3/p1/1)'), ok, '404, 200', [r.status('server-other-psi'), r.status('push-server')])
    for name, item in (('push', '13.2.3.2.1/p1/4)'), ('push-server', '13.2.3.2.3/p1/3)')):
        contact = header(r.final(name), 'contact')
        t.check(step, f'{name}: the 200 (OK) Contact is a new MCVideo session identity (isfocus)', R(item),
                r.status(name) == 200 and 'isfocus' in contact and f'<{PSI}>' not in contact, '<session identity>;isfocus',
                contact or r.status(name))
    info = r.received('push-url')
    pushed = xml_text(info_of(info), 'video-push-url') if info else None
    stored = _recording_size(t, pushed) if pushed else None
    t.check(step, 'the pushed video is saved to a file (the file named by <video-push-url> holds the stream)',
            R('13.2.3.2.3/p1/5)'), bool(stored), 'a non-empty recording', f'{pushed} -> {stored}',
            'the recording file is read in the server container (recordings directory, last path element of the URL)')


def _recording_size(t, url):
    """The size of the recording of a <video-push-url> in the server container, None when not found."""
    import subprocess
    name = url.rstrip('/').rsplit('/', 1)[-1]
    done = subprocess.run(t.lab.cli + ['exec', '-T', 'mcvideo-server', 'sh', '-c',
                                       f'find /artifacts / -xdev -name {name} -type f -exec stat -c %s {{}} \\; 2>/dev/null'],
                          capture_output=True, text=True, timeout=60)
    sizes = [int(x) for x in done.stdout.split() if x.isdigit()]
    return max(sizes) if sizes else None


@case('MV.calls.8', 'Group emergency alert: refusals, cancellation with the emergency state, late alert')
def _(t):
    a = t.lab.mcvideo_id('probe-a')
    emergency_true = boolean('emergency-ind', 'true')
    emergency_false = boolean('emergency-ind', 'false')
    by_a = uri_element('originated-by', a)
    decline = dict(method='INVITE', match='<session-type>prearranged', status=486)
    alert_match = r'alert-ind'
    r = t.run(uas={'A': {'user': 'probe-a', 'affiliate': [VF]}, 'B': {'user': 'probe-b', 'affiliate': [VF]},
                   'C': {'user': 'probe-c', 'affiliate': [VF]}, 'N': {'user': 'probe-n', 'affiliate': [VF]}}, steps=[
        alert_message('no-icsi', VF, headers={'Accept-Contact': TAG_AC}),
        alert_message('preconfigured', REGROUP),
        alert_message('closed', CLOSED),
        alert_message('n-alert', VF, ua='N'),
        S.rules('C', decline), S.rules('N', decline),
        S.group_call('emergency', VF, info_extra=emergency_true + boolean('alert-ind', 'false'),
                     headers={'Resource-Priority': RP_EMERGENCY}),
        S.expect('b-call', 'INVITE', ua='B', timeout=5),
        S.wait(1),
        alert_message('alert', VF),
        S.wait(1),
        alert_message('n-cancel', VF, ua='N', alert='false', extra=emergency_false + by_a, location=False),
        S.wait(0.5),
        alert_message('b-cancel', VF, ua='B', alert='false', extra=emergency_false + by_a, location=False),
        S.expect('a-reinvite', 'INVITE', ua='A', timeout=4),
        S.expect('c-cancelled', 'MESSAGE', ua='C', timeout=4, match=r'originated-by'),
        S.expect('b-receipt', 'MESSAGE', ua='B', timeout=4, match=r'alert-ind-rcvd'),
        S.wait(0.5),
        S.bye('bye', 'emergency'),
    ])
    step = 'group emergency alert refusals'
    status_check(t, step, 'an alert without the MCVideo ICSI in Accept-Contact: 403', R('11.2.3.1/p1/2)'), r,
                 'no-icsi', 403)
    status_check(t, step, 'an alert on video-regroup (<preconfigured-group-use-only>): 403 with warning 168',
                 R('11.2.3.1/p1/2A)'), r, 'preconfigured', 403, 168)
    status_check(t, step, 'an alert on video-closed (probe-a not a member, not eligible to implicit affiliation): '
                 '403 with warning 120', R('11.2.3.1/p1/4)b)i)II)'), r, 'closed', 403, 120)
    final = r.final('n-alert')
    status_check(t, step, 'probe-n (no alert right) alerts: 403', R('11.2.3.1/p1/4)a)', '11.2.3.1/p1/4)a)ii)'), r,
                 'n-alert', 403)
    t.check(step, 'the 403 carries the mcvideo-info with <alert-ind> false', R('11.2.3.1/p1/4)a)i)'),
            flag(final, 'alert-ind') == 'false', '<alert-ind> false', flag(final, 'alert-ind'))
    step = 'cancellation by probe-n (unauthorised for the alert and the emergency state)'
    final = r.final('n-cancel')
    status_check(t, step, 'refused with 403', R('11.2.3.2/p1/1)a)', '11.2.3.2/p1/1)a)iii)'), r, 'n-cancel', 403)
    t.check(step, 'the 403 carries <alert-ind> true', R('11.2.3.2/p1/1)a)i)'), flag(final, 'alert-ind') == 'true',
            '<alert-ind> true', flag(final, 'alert-ind'))
    t.check(step, 'the 403 carries <emergency-ind> true (the group is in the in-progress emergency state)',
            R('11.2.3.2/p1/1)a)ii)'), flag(final, 'emergency-ind') == 'true', '<emergency-ind> true',
            flag(final, 'emergency-ind'))
    step = 'cancellation of probe-a\'s alert and of the emergency state by probe-b (authorised)'
    t.check(step, 'the emergency call and the alert were accepted', 'TS 24.281 11.2.3.1',
            r.status('emergency') == 200 and r.status('alert') == 200, '200, 200',
            [r.status('emergency'), r.status('alert')])
    status_check(t, step, 'the cancellation is answered 200 (OK)', R('11.2.3.2/p1/2)e)', '11.2.3.2/p1/2)f)'), r,
                 'b-cancel', 200)
    reinvite = r.received('a-reinvite')
    t.check(step, 'the joined member probe-a gets a re-INVITE with <emergency-ind> false (the state set to false)',
            R('11.2.3.2/p1/2)d)i)', '11.2.3.2/p1/2)d)iii)', '11.2.3.2/p1/2)d)iii)A)'),
            reinvite is not None and flag(reinvite, 'emergency-ind') == 'false', 're-INVITE, <emergency-ind> false',
            reinvite and flag(reinvite, 'emergency-ind'))
    note_c = r.received('c-cancelled')
    t.check(step, 'the affiliated, not joined probe-c gets the cancellation MESSAGE', R('11.2.3.2/p1/2)d)iv)A)'),
            note_c is not None, 'MESSAGE at probe-c', note_c and note_c['line'])
    b = t.lab.mcvideo_id('probe-b')
    for tag, value, item in (('mcvideo-calling-user-id', b, '11.2.3.2/p1/2)d)iv)B)'),
                             ('originated-by', a, '11.2.3.2/p1/2)d)iv)C)'),
                             ('alert-ind', 'false', '11.2.3.2/p1/2)d)iv)D)'),
                             ('emergency-ind', 'false', '11.2.3.2/p1/2)d)iv)E)')):
        got = flag(note_c, tag) if note_c else None
        t.check(step, f'probe-c\'s MESSAGE: <{tag}> {value}', R(item), got == value, value, got)
    receipt = r.received('b-receipt')
    got = {k: flag(receipt, k) for k in ('alert-ind', 'alert-ind-rcvd', 'emergency-ind')} if receipt else None
    t.check(step, 'probe-b gets the receipt MESSAGE (clause 6.3.3.1.20)', R('11.2.3.2/p1/2)g)', '11.2.3.2/p1/2)k)'),
            receipt is not None, 'MESSAGE at probe-b', receipt and receipt['line'])
    t.check(step, 'the receipt: <alert-ind> false, <alert-ind-rcvd> true', R('11.2.3.2/p1/2)h)'),
            got is not None and got['alert-ind'] == 'false' and got['alert-ind-rcvd'] == 'true',
            'false, true', got)
    t.check(step, 'the receipt: <mcvideo-client-id> of the request', R('11.2.3.2/p1/2)i)'),
            receipt is not None and flag(receipt, 'mcvideo-client-id') == r.ua('B').get('client_id'),
            r.ua('B').get('client_id'), receipt and flag(receipt, 'mcvideo-client-id'))
    t.check(step, 'the receipt: <emergency-ind> false (authorised emergency state cancellation)',
            R('11.2.3.2/p1/2)j)i)'), got is not None and got['emergency-ind'] == 'false', 'false', got)

    # Clause 11.2.3.2 1) b): client-c may cancel the group's emergency state but not another user's alert.
    carol = t.lab.mcvideo_id('client-c')
    join = in_background(t, uas={'A': {'user': 'probe-a', 'affiliate': [VF]}, 'B': {'user': 'probe-b',
                                                                                    'affiliate': [VF]},
                                 'C': {'user': 'probe-c', 'affiliate': [VF]}}, steps=[
        S.rules('C', decline),
        S.group_call('emergency', VF, info_extra=emergency_true + boolean('alert-ind', 'false'),
                     headers={'Resource-Priority': RP_EMERGENCY}),
        S.expect('b-call', 'INVITE', ua='B', timeout=5),
        S.wait(1),
        alert_message('alert', VF),
        S.expect('b-reinvite', 'INVITE', ua='B', timeout=25, match='emergency-ind'),
        S.expect('c-cancelled', 'MESSAGE', ua='C', timeout=3, match=r'emergency-ind'),
        S.wait(0.5),
        alert_message('cleanup', VF, alert='false', extra=emergency_false, location=False),
        S.bye('bye', 'emergency'),
    ])
    since = time.time()
    time.sleep(1)
    errors = [client(t, 'client-c', f'mcvideo-affiliate {VF}', 6),
              client(t, 'client-c', f'mcvideo-alert off user={a} group={VF} emergency', 4)]
    run = join()
    t.client('client-c', f'mcvideo-deaffiliate {VF}')
    messages = captured(t, since)
    step = 'client-c cancels probe-a\'s alert (unauthorised) and the emergency state (authorised)'
    note = '; '.join(e for e in errors if e)
    request = next(iter(requests_of(messages, 'MESSAGE', 'client-c', 'originated-by')), None)
    final = capture_status(t, step, 'the request is answered 200 (OK)', R('11.2.3.2/p1/1)b)v)', '11.2.3.2/p1/1)b)vi)'),
                           messages, request, 200, note=note)
    # without client-c's request (the real client did not send it) the server's reactions are not judged
    def chk(step_, name, refs, result, *rest):
        return t.check(step_, name, refs, result if request is not None else 'unchecked', *rest)
    reinvite = run.received('b-reinvite') if run else None
    chk(step, 'the joined probe-b gets a re-INVITE with <emergency-ind> false (state false, the originator\'s '
            'cache cleared)', R('11.2.3.2/p1/1)b)i)', '11.2.3.2/p1/1)b)ii)', '11.2.3.2/p1/1)b)iii)',
                               '11.2.3.2/p1/1)b)iii)A)'),
            reinvite is not None and flag(reinvite, 'emergency-ind') == 'false', '<emergency-ind> false',
            reinvite and flag(reinvite, 'emergency-ind'), note)
    note_c = run.received('c-cancelled') if run else None
    chk(step, 'the affiliated, not joined probe-c gets the cancellation MESSAGE', R('11.2.3.2/p1/1)b)iv)A)'),
            note_c is not None, 'MESSAGE at probe-c', note_c and note_c['line'], note)
    chk(step, 'probe-c\'s MESSAGE: <mcvideo-calling-user-id> client-c', R('11.2.3.2/p1/1)b)iv)B)'),
            note_c is not None and flag(note_c, 'mcvideo-calling-user-id') == carol, carol,
            note_c and flag(note_c, 'mcvideo-calling-user-id'))
    chk(step, 'probe-c\'s MESSAGE: <emergency-ind> false', R('11.2.3.2/p1/1)b)iv)C)'),
            note_c is not None and flag(note_c, 'emergency-ind') == 'false', 'false',
            note_c and flag(note_c, 'emergency-ind'))
    receipts = [m for m in requests_to(messages, 'MESSAGE', 'client-c', 'alert-ind-rcvd')]
    receipt = receipts[0] if receipts else None
    chk(step, 'client-c gets the receipt MESSAGE (clause 6.3.3.1.20)', R('11.2.3.2/p1/1)b)vii)',
                                                                            '11.2.3.2/p1/1)b)ix)'),
            receipt is not None, 'MESSAGE to client-c', receipt and receipt['line'], note)
    for tag, value, item in (('alert-ind', 'true', '11.2.3.2/p1/1)b)viii)A)'),
                             ('alert-ind-rcvd', 'true', '11.2.3.2/p1/1)b)viii)B)'),
                             ('emergency-ind', 'false', '11.2.3.2/p1/1)b)viii)C)')):
        got = flag(receipt, tag) if receipt else None
        chk(step, f'the receipt: <{tag}> {value}', R(item), got == value if receipt else 'unchecked', value, got)
    client_id = flag(request, 'mcvideo-client-id') if request else None
    got = flag(receipt, 'mcvideo-client-id') if receipt else None
    chk(step, 'the receipt: <mcvideo-client-id> of the request', R('11.2.3.2/p1/1)b)viii)D)'),
            got is not None and got == client_id if receipt else 'unchecked', client_id, got)

    # Clause 11.2.3.3: an outstanding alert, no call on the group: a newly affiliated member is told of it.
    c = t.lab.mcvideo_id('probe-c')
    pidf = ('<?xml version="1.0"?><presence xmlns="urn:ietf:params:xml:ns:pidf" '
            'xmlns:mc="urn:3gpp:ns:mcvideoPresInfo:1.0" entity="{{mcvideo_id}}"><tuple id="{{client_id}}">'
            f'<status><mc:affiliation group="{VF}"/></status></tuple><mc:p-id>probe-late-alert</mc:p-id></presence>')
    affiliate_info = S.info(None, c)
    r = t.run(uas={'A': {'user': 'probe-a', 'affiliate': [VF]}, 'C': 'probe-c'}, steps=[
        alert_message('alert', VF),
        S.wait(1),
        S.publish('affiliate', 'presence', [[VIDEO_INFO, affiliate_info], [PIDF, pidf]], ua='C'),
        S.expect('late', 'MESSAGE', ua='C', timeout=5, match=r'alert-ind'),
        alert_message('cancel', VF, alert='false', location=False),
    ])
    late = r.received('late')
    step = 'late emergency alert'
    t.check(step, 'probe-c, affiliating while probe-a\'s alert is outstanding, gets the alert MESSAGE with '
            '<mcvideo-calling-user-id> probe-a', R('11.2.3.3/p1/1)b)'),
            late is not None and flag(late, 'mcvideo-calling-user-id') == a, a,
            late and flag(late, 'mcvideo-calling-user-id') if late else f'no MESSAGE (alert {r.status("alert")}, '
            f'affiliation {r.status("affiliate")})')


@case('MV.calls.9', 'Ad hoc group emergency alert: refusals, cancellation of another user\'s alert, participants '
                    'no longer meeting the criteria')
def _(t):
    a, b = t.lab.mcvideo_id('probe-a'), t.lab.mcvideo_id('probe-b')
    criteria = f'affiliated:{VF}'

    def adhoc_alert(name, value='true', ua='A', extra='', request_uri=None, headers=None, location=True, **kw):
        info = S.info(None, request_uri, extra=extra + '<anyExt>' + (
            f'<call-participants-criteria>{criteria}</call-participants-criteria>' if value == 'true' else '')
            + f'<adhoc-alert-ind>{value}</adhoc-alert-ind></anyExt>')
        body = [[VIDEO_INFO, info]] + ([[LOCATION_MIME, LOCATION]] if location else [])
        return S.message(name, body, ua=ua, headers=MESSAGE_HEADERS if headers is None else headers, **kw)

    def modify(name, ua='A', headers=None, **kw):
        info = S.info(None, '{{xml:alert:mcvideo-calling-group-id}}', extra=(
            f'<anyExt><call-participants-criteria>{criteria}</call-participants-criteria>'
            '<adhoc-alert-ind>true</adhoc-alert-ind>'
            '<req-type>ad-hoc-emergency-alert-participant-criteria-modification</req-type></anyExt>'))
        return S.message(name, [[VIDEO_INFO, info]], ua=ua,
                         headers=MESSAGE_HEADERS if headers is None else headers, **kw)
    group = '{{xml:alert:mcvideo-calling-group-id}}'
    pidf_none = ('<?xml version="1.0"?><presence xmlns="urn:ietf:params:xml:ns:pidf" '
                 'xmlns:mc="urn:3gpp:ns:mcvideoPresInfo:1.0" entity="{{mcvideo_id}}"><tuple id="{{client_id}}">'
                 '<status></status></tuple><mc:p-id>probe-leave</mc:p-id></presence>')
    r = t.run(uas={'A': {'user': 'probe-a', 'affiliate': [VF]}, 'B': {'user': 'probe-b', 'affiliate': [VF]},
                   'C': {'user': 'probe-c', 'affiliate': [VF]}, 'N': {'user': 'probe-n', 'affiliate': [VF]},
                   }, steps=[
        adhoc_alert('no-icsi', headers={'Accept-Contact': TAG_AC}),
        adhoc_alert('n-alert', ua='N'),
        adhoc_alert('alert'),
        S.expect('c-alert', 'MESSAGE', ua='C', timeout=4, match='adhoc-alert-ind>true'),
        S.wait(0.5),
        modify('modify-no-icsi', headers={'Accept-Contact': TAG_AC}),
        modify('n-modify', ua='N'),
        adhoc_alert('cancel-no-icsi', 'false', ua='B', request_uri=group, location=False,
                    headers={'Accept-Contact': TAG_AC}),
        adhoc_alert('n-cancel', 'false', ua='N', request_uri=group, location=False),
        S.publish('c-leaves', 'presence', [[VIDEO_INFO, S.info(None, '{{mcvideo_id}}')], [PIDF, pidf_none]], ua='C'),
        S.expect('c-out', 'MESSAGE', ua='C', timeout=5, match='adhoc-alert-ind>false'),
        adhoc_alert('b-cancel', 'false', ua='B', request_uri=group, location=False,
                    extra=uri_element('originated-by', a)),
        S.expect('n-cancelled', 'MESSAGE', ua='N', timeout=4, match='adhoc-alert-ind>false'),
    ])
    step = 'ad hoc group emergency alert'
    status_check(t, step, 'an alert without the MCVideo ICSI in Accept-Contact: 403', R('12.1A.3.1/p1/2)'), r,
                 'no-icsi', 403)
    final = r.final('n-alert')
    status_check(t, step, 'probe-n (no ad hoc alert right) alerts: 403', R('12.1A.3.1/p1/3)a)',
                                                                         '12.1A.3.1/p1/3)a)ii)'), r, 'n-alert', 403)
    t.check(step, 'the 403 carries <anyExt><adhoc-alert-ind> false', R('12.1A.3.1/p1/3)a)i)'),
            flag(final, 'adhoc-alert-ind') == 'false', 'false', flag(final, 'adhoc-alert-ind'))
    t.check(step, 'probe-a\'s alert on the users affiliated to video-field is accepted', 'TS 24.281 12.1A.3.1',
            r.status('alert') == 200, 200, r.status('alert'))
    status_check(t, step, 'a criteria modification without the MCVideo ICSI in Accept-Contact: 403',
                 R('12.1A.3.5/p1/2)'), r, 'modify-no-icsi', 403)
    got = r.status('n-modify')
    t.check(step, 'probe-n (not the alert\'s originator, no right) modifies the criteria: refused, and the refusal '
            'reaches probe-n', R('12.1A.2.5/p1/5)', '12.1A.2.5/p3'), got is not None and got >= 400, '4xx', got)
    status_check(t, step, 'a cancellation without the MCVideo ICSI in Accept-Contact: 403', R('12.1A.3.2/p1/2)'), r,
                 'cancel-no-icsi', 403)
    final = r.final('n-cancel')
    status_check(t, step, 'probe-n (no cancellation right) cancels: 403', R('12.1A.3.2/p1/3)', '12.1A.3.2/p1/3)b)'),
                 r, 'n-cancel', 403)
    t.check(step, 'the 403 carries <anyExt><adhoc-alert-ind> true', R('12.1A.3.2/p1/3)a)'),
            flag(final, 'adhoc-alert-ind') == 'true', 'true', flag(final, 'adhoc-alert-ind'))
    out = r.received('c-out')
    t.check(step, 'probe-c, no longer affiliated to video-field (no longer meeting the criteria), gets the alert '
            'MESSAGE', R('12.1A.3.3/p1/2)a)', '12.1A.3.3/p1/2)d)'), out is not None, 'MESSAGE at probe-c',
            out and out['line'] if out else f'none (de-affiliation {r.status("c-leaves")})')
    t.check(step, 'that MESSAGE: <adhoc-alert-ind> false', R('12.1A.3.3/p1/2)b)'),
            out is not None and flag(out, 'adhoc-alert-ind') == 'false', 'false', out and flag(out, 'adhoc-alert-ind'))
    t.check(step, 'that MESSAGE: <call-participants-criteria>', R('12.1A.3.3/p1/2)c)'),
            out is not None and bool(flag(out, 'call-participants-criteria')), criteria,
            out and flag(out, 'call-participants-criteria'))
    status_check(t, step, 'probe-b cancels probe-a\'s alert (<originated-by>): 200', 'TS 24.281 12.1A.3.2', r,
                 'b-cancel', 200)
    got = r.received('n-cancelled')
    t.check(step, 'the members are told with <originated-by> probe-a copied', R('12.1A.3.2/p1/4)d)iii)'),
            got is not None and flag(got, 'originated-by') == a, a, got and flag(got, 'originated-by'))

    # Unbound users (no service authorisation): 404 with warning 141.
    r = t.run(uas={'C': {'user': 'probe-c', 'authorize': False}}, steps=[
        adhoc_alert('alert', ua='C'),
        S.message('modify', [[VIDEO_INFO, S.info(None, 'sip:adhoc-none@mcx.test', extra=(
            f'<anyExt><call-participants-criteria>{criteria}</call-participants-criteria>'
            '<adhoc-alert-ind>true</adhoc-alert-ind>'
            '<req-type>ad-hoc-emergency-alert-participant-criteria-modification</req-type></anyExt>'))]], ua='C',
            headers=MESSAGE_HEADERS),
    ])
    status_check(t, 'unbound user', 'ad hoc group emergency alert: 404 with warning 141', R('12.1A.2.1/p1/3)'), r,
                 'alert', 404, 141)
    status_check(t, 'unbound user', 'criteria modification: 404 with warning 141', R('12.1A.2.5/p1/3)'), r, 'modify',
                 404, 141)


@case('MV.calls.10', 'Private calls with functional aliases: 171, 172, and a called alias nobody activated (145)')
def _(t):
    def fa_call(name, calling, called):
        extra = '<anyExt>' + (uri_element('functional-alias-URI', calling) if calling else '') + \
            '<call-to-functional-alias-ind>true</call-to-functional-alias-ind></anyExt>'
        return S.private_call(name, called, info_extra=extra)
    camera = f'sip:incident-camera.alias@{DOMAIN}'
    room = f'sip:control-room.alias@{DOMAIN}'
    patrol = f'sip:patrol-car-12-camera.alias@{DOMAIN}'
    r = t.run(uas={'A': 'probe-a'}, steps=[
        fa_call('171', camera, patrol),
        fa_call('172', room, patrol),
        fa_call('nobody', None, patrol),
    ])
    step = 'functional alias calls'
    status_check(t, step, 'incident-camera (may call control-room only) calls patrol-car-12-camera: 403 with '
                 'warning 171', R('10.2.2.3.1.1/p1/11A)+2a)'), r, '171', 403, 171)
    status_check(t, step, 'control-room calls patrol-car-12-camera (called only from incident-camera): 403 with '
                 'warning 172', R('10.2.2.3.2/p2/6B)+2a)'), r, '172', 403, 172)
    status_check(t, step, 'a call to patrol-car-12-camera, which no user activated: 403 with warning 145',
                 R('10.2.2.4.2/p3/7a)b)'), r, 'nobody', 403, 145,
                 note='no probe user activates an alias in this lab; a real client may have (then the 300 follows)')


# ==============================================================================
# The "ext" cases (MV_PROBE.md, mcv_ext.py): extra probe users and groups of mcv_lab.py EXT_USERS / EXT_GROUPS.
import mcv_ext as X  # noqa: E402
from mcv_probe import sdp  # noqa: E402


# ------------------------------------------------------------------------------
@case('MV.calls.11', 'Private calls of probe-m (manual commencement only, no emergency private call): 125, emergency '
                     'call and upgrade refused')
def _(t):
    b = t.lab.mcvideo_id('probe-b')
    em = X.flags(emergency=True)
    r = t.run(uas={'M': X.U('probe-m'), 'B': X.U('probe-b')}, steps=[
        S.private_call('auto', b, ua='M'),
        S.private_call('em', b, ua='M', automatic=False, info_extra=em),
        S.private_call('call', b, ua='M', automatic=False),
        S.expect('b-inv', 'INVITE', ua='B', timeout=4, match=X.INITIAL),
        S.wait(0.5),
        X.reinvite('upgrade', 'call', ua='M', session_type='private', emergency=True, rp=X.RP_EMERGENCY),
        S.wait(0.5),
        S.bye('bye', 'call', ua='M'),
    ])
    X.refusal(t, r, 'auto', 'probe-m (no <allow-automatic-commencement>) calls with Answer-Mode Auto',
              X.R('10.2.2.3.1.1/p1/11)a)'), 403, 125)
    X.refusal(t, r, 'em', 'probe-m (private calls, no <allow-emergency-private-call>) makes an emergency private call',
              X.R('10.2.2.4.2/p3/6)a)', '10.2.2.4.2/p3/6)b)'), 403)
    t.check('probe-m calls probe-b with manual commencement', 'plumbing: the call is set up (200)',
            'TS 24.281 10.2.2.4.2', r.status('call') == 200, 200, X.show(r.final('call')))
    X.refusal(t, r, 'upgrade', 'probe-m upgrades its private call to an emergency private call (re-INVITE)',
              X.R('10.2.2.4.3/p2/3)a)', '10.2.2.4.3/p2/3)b)'), 403)


# ------------------------------------------------------------------------------
@case('MV.calls.12', 'Emergency first-to-answer and private calls of probe-e (no alert right) with an alert: 200 '
                     'with 149')
def _(t):
    b, c = t.lab.mcvideo_id('probe-b'), t.lab.mcvideo_id('probe-c')
    em_alert = X.flags(emergency=True, alert=True)
    r = t.run(uas={'E': X.U('probe-e'), 'B': X.U('probe-b'), 'C': X.U('probe-c')}, steps=[
        S.rules('C', dict(method='INVITE', match=X.INITIAL, provisional=[180], delay=2, status=200)),
        S.invite('fta', S.info('first-to-answer', extra=em_alert), lists=[b, c], ua='E',
                 headers={'Answer-Mode': 'Manual', 'Resource-Priority': X.RP_EMERGENCY},
                 extra_parts=[[X.LOCATION_INFO, X.LOCATION]]),
        S.expect('b-inv', 'INVITE', ua='B', timeout=4, match=X.INITIAL),
        S.expect('c-cancel', 'CANCEL', ua='C', timeout=4),
        S.wait(1),
        X.reinvite('fta-cancel', 'fta', ua='E', session_type='first-to-answer', emergency=False),
        S.wait(0.5), S.bye('fta-bye', 'fta', ua='E'), S.wait(1),
        S.private_call('call', b, ua='E'),
        S.wait(0.5),
        X.reinvite('upgrade', 'call', ua='E', session_type='private', emergency=True, alert=True,
                   rp=X.RP_EMERGENCY),
        S.wait(1),
        X.reinvite('downgrade', 'call', ua='E', session_type='private', emergency=False),
        S.wait(0.5), S.bye('bye', 'call', ua='E'),
    ])
    final = r.final('fta')
    step = 'probe-e (first-to-answer right) calls probe-b and probe-c first-to-answer in emergency with an alert'
    t.check(step, 'B answers first: probe-e gets a 200 (OK) with an SDP answer', X.R('10.2.2.4.2/p6/1)',
            '10.2.2.4.2/p6/2)', '10.2.2.4.2/p6/6)'), r.status('fta') == 200 and 'm=video' in sdp(final),
            '200 with SDP', X.show(final))
    t.check(step, 'the 200 (OK) has warning 149 (the alert is not authorised)', X.R('10.2.2.4.2/p6/4)'),
            149 in X.codes(final), '149', X.show(final))
    t.check(step, 'the emergency private call state is kept: probe-e\'s cancellation re-INVITE is accepted',
            X.R('10.2.2.4.2/p6/3)a)', '10.2.2.4.2/p6/3)b)'), r.status('fta-cancel') == 200, 200,
            X.show(r.final('fta-cancel')), 'the cache has no other effect at the interface')
    t.check(step, 'the other invitee C is cancelled (CANCEL)', 'TS 24.281 10.2.2.4.2', r.received('c-cancel') is not None,
            'CANCEL', r.received('c-cancel') is not None)
    final = r.final('fta')
    t.check(step, 'the media plane is set up for the call: the SDP answer has the transmission control section '
            '(m=application)', X.R('10.2.2.4.2/p6/5)'), r.status('fta') == 200 and 'm=application' in sdp(final),
            'm=application', X.show(final))
    final = r.final('upgrade')
    t.check('probe-e upgrades a private call to emergency with <alert-ind> true', 'the 200 (OK) has warning 149',
            X.R('10.2.2.4.3/p3/3)'), r.status('upgrade') == 200 and 149 in X.codes(final), '200 with 149',
            X.show(final))


# ------------------------------------------------------------------------------
@case('MV.calls.13', 'Emergency private call cancellations without the rights: probe-x (no emergency or alert '
                     'cancellation) refused 403; probe-e (no alert cancellation) relayed with <alert-ind> true')
def _(t):
    b = t.lab.mcvideo_id('probe-b')
    r = t.run(uas={'X': X.U('probe-x'), 'E': X.U('probe-e'), 'B': X.U('probe-b')}, steps=[
        S.private_call('x-em', b, ua='X', info_extra=X.flags(emergency=True, alert=True),
                       headers={'Resource-Priority': X.RP_EMERGENCY}, extra_parts=[[X.LOCATION_INFO, X.LOCATION]]),
        S.wait(0.5),
        X.reinvite('x-cancel', 'x-em', ua='X', session_type='private', emergency=False, alert=False),
        S.wait(0.5), S.bye('x-bye', 'x-em', ua='X'), S.wait(1),
        S.private_call('e-em', b, ua='E', info_extra=X.flags(emergency=True),
                       headers={'Resource-Priority': X.RP_EMERGENCY}),
        S.expect('b-inv', 'INVITE', ua='B', timeout=4, match=X.INITIAL),
        S.wait(0.5),
        X.reinvite('e-cancel', 'e-em', ua='E', session_type='private', emergency=False, alert=False),
        S.expect('b-re', 'INVITE', ua='B', timeout=4, match=X.REINVITE),
        S.expect('e-info', 'INFO', ua='E', timeout=4),
        S.wait(0.5), S.bye('e-bye', 'e-em', ua='E'),
    ])
    t.check('probe-x makes an emergency private call with an alert', 'plumbing: accepted (200)', 'TS 24.281 10.2.2.4.2',
            r.status('x-em') == 200, 200, X.show(r.final('x-em')))
    final = r.final('x-cancel')
    step = 'probe-x (no emergency private call cancellation right) cancels with <alert-ind> false'
    t.check(step, 'refused with 403', X.R('10.2.2.4.4/p2/3)a)', '10.2.2.4.4/p2/3)d)'), r.status('x-cancel') == 403,
            403, X.show(final))
    t.check(step, 'the 403 carries <emergency-ind> true', X.R('10.2.2.4.4/p2/3)b)'),
            X.ind(final, 'emergency-ind') == 'true', 'true', X.ind(final, 'emergency-ind'))
    t.check(step, 'the 403 carries <alert-ind> true (no alert cancellation right)', X.R('10.2.2.4.4/p2/3)c)'),
            X.ind(final, 'alert-ind') == 'true', 'true', X.ind(final, 'alert-ind'))
    m = r.received('b-re')
    t.check('probe-e (emergency cancellation right, no alert cancellation right) cancels its emergency private call '
            'with <alert-ind> false', 'the re-INVITE to probe-b has <alert-ind> true', X.R('10.2.2.4.6/p2/3)c)'),
            True if m is not None and X.ind(m, 'alert-ind') == 'true' else
            ('remark' if m is not None and X.ind(m, 'alert-ind') == 'false' else False), 'alert-ind true',
            f'{r.status("e-cancel")}; re-INVITE {m is not None} alert-ind {m and X.ind(m, "alert-ind")}',
            'probe-e has no alert right, so its call carried no alert: the literal text still asks for "true" (no '
            'outstanding alert makes the cancellation unauthorised by clause 6.3.3.1.13.3); "false" is a remark')
    step = ('probe-e (emergency cancellation right, no alert cancellation right) cancels its emergency private call '
            'with <alert-ind> false')
    final, info = r.final('e-cancel'), r.received('e-info')
    sent = r.sent('e-cancel')
    ack = next((m for m in r.messages if sent and m['ua'] == 'E' and m['dir'] == 'out' and m['request']
                and m['method'] == 'ACK' and m['call_id'] == sent['call_id']
                and m['cseq'].split()[0] == sent['cseq'].split()[0]), None)
    t.check(step, 'the 200 (OK) has warning 149 (the alert cancellation is not authorised)', X.R('10.2.2.4.4/p3/3)'),
            r.status('e-cancel') == 200 and 149 in X.codes(final), '200 with 149', X.show(final))
    t.check(step, 'the SIP INFO of clause 6.3.3.1.17 (<alert-ind> true) follows the ACK of that 200 (OK)',
            X.R('10.2.2.4.4/p4'), info is not None and ack is not None and info['time'] >= ack['time']
            and X.ind(info, 'alert-ind') == 'true', 'INFO after the ACK',
            f"ACK {ack and round(ack['time'], 3)} INFO {info and round(info['time'], 3)} "
            f"alert-ind {info and X.ind(info, 'alert-ind')}")


# ------------------------------------------------------------------------------
@case('MV.calls.14', 'Group emergency alert cancellation MESSAGEs: probe-e (emergency but no alert cancellation '
                     'right) ends the emergency state, the alert stays; probe-y (alert but no emergency cancellation)')
def _(t):
    g = X.G(t, 'video-ext3')
    a, e = t.lab.mcvideo_id('probe-a'), t.lab.mcvideo_id('probe-e')
    decline = dict(method='INVITE', match=X.INITIAL, status=486)
    uas = {'A': X.U('probe-a', affiliate=[g]), 'B': X.U('probe-b', affiliate=[g]), 'C': X.U('probe-c', affiliate=[g]),
           'E': X.U('probe-e', affiliate=[g]), 'Y': X.U('probe-y', affiliate=[g])}
    r = t.run(uas=uas, steps=[
        S.rules('C', decline), S.rules('E', decline), S.rules('Y', decline),
        X.call('em', g, emergency=True, rp=X.RP_EMERGENCY),
        S.expect('b-inv', 'INVITE', ua='B', timeout=4, match=X.INITIAL),
        S.wait(1),
        X.alert_message('alert', g),
        S.wait(1),
        X.alert_message('e-cancel', g, ua='E', alert=False, emergency=False, originated_by=a, location=False),
        S.expect('a-re', 'INVITE', ua='A', timeout=4, match=X.EMERGENCY_OFF),
        S.expect('b-re', 'INVITE', ua='B', timeout=4, match=X.EMERGENCY_OFF),
        S.expect('c-msg', 'MESSAGE', ua='C', timeout=4, match=r'<emergency-ind[^>]*>\s*<mcvideoBoolean>false'),
        S.expect('e-receipt', 'MESSAGE', ua='E', timeout=4, match='alert-ind-rcvd'),
        S.wait(1),
        X.reinvite('again', 'em', group=g, emergency=True, rp=X.RP_EMERGENCY),
        S.wait(1),
        X.alert_message('y-cancel', g, ua='Y', alert=False, emergency=False, originated_by=a, location=False),
        S.expect('y-receipt', 'MESSAGE', ua='Y', timeout=4, match='alert-ind-rcvd'),
        S.wait(1),
        X.reinvite('end', 'em', group=g, emergency=False),
        S.wait(0.5), S.bye('bye', 'em'),
    ])
    t.check('probe-a\'s emergency call on video-ext3 with B, then its emergency alert', 'plumbing: accepted',
            'TS 24.281 11.2.3.1', r.status('em') == 200 and r.status('alert') == 200, '200, 200',
            [r.status('em'), r.status('alert')])
    step = 'probe-e cancels probe-a\'s alert and the emergency state (authorised for the emergency only)'
    t.check(step, 'the MESSAGE is answered 200 (OK)', X.R('11.2.3.2/p1/1)b)v)', '11.2.3.2/p1/1)b)vi)'),
            r.status('e-cancel') == 200, 200, X.show(r.final('e-cancel')))
    ra, rb = r.received('a-re'), r.received('b-re')
    t.check(step, 'the joined members get a re-INVITE with <emergency-ind> false (state set to false, the cache of '
            'the triggering user cleared)', X.R('11.2.3.2/p1/1)b)i)', '11.2.3.2/p1/1)b)ii)', '11.2.3.2/p1/1)b)iii)',
                                               '11.2.3.2/p1/1)b)iii)A)'),
            ra is not None and rb is not None and X.ind(ra, 'emergency-ind') == 'false'
            and X.ind(rb, 'emergency-ind') == 'false', 're-INVITEs with emergency-ind false',
            [ra and X.ind(ra, 'emergency-ind'), rb and X.ind(rb, 'emergency-ind')])
    m = r.received('c-msg')
    t.check(step, 'the affiliated, not joined member C gets a MESSAGE notifying the cancellation of the emergency',
            X.R('11.2.3.2/p1/1)b)iv)A)', '11.2.3.2/p1/1)b)ix)'), m is not None, 'MESSAGE', X.show(m))
    t.check(step, 'the MESSAGE to C: <mcvideo-calling-user-id> as in the received request (probe-e)',
            X.R('11.2.3.2/p1/1)b)iv)B)'), m is not None and X.ind(m, 'mcvideo-calling-user-id') == e, e,
            m and X.ind(m, 'mcvideo-calling-user-id'))
    t.check(step, 'the MESSAGE to C: <emergency-ind> false', X.R('11.2.3.2/p1/1)b)iv)C)'),
            m is not None and X.ind(m, 'emergency-ind') == 'false', 'false', m and X.ind(m, 'emergency-ind'))
    m = r.received('e-receipt')
    note = ('step vi) ends with "skip the rest of the steps", so steps vii) to ix) are never reached as written: a '
            'missing receipt is a remark (spec-defect candidate)')
    for name, refs, tag, value in (
            ('a MESSAGE of successful receipt to probe-e', ('11.2.3.2/p1/1)b)vii)',), None, None),
            ('the receipt: <alert-ind> true (the alert stays)', ('11.2.3.2/p1/1)b)viii)A)',), 'alert-ind', 'true'),
            ('the receipt: <alert-ind-rcvd> true', ('11.2.3.2/p1/1)b)viii)B)',), 'alert-ind-rcvd', 'true'),
            ('the receipt: <emergency-ind> false', ('11.2.3.2/p1/1)b)viii)C)',), 'emergency-ind', 'false'),
            ('the receipt: <mcvideo-client-id> of the request', ('11.2.3.2/p1/1)b)viii)D)',), 'mcvideo-client-id',
             r.ua('E').get('client_id'))):
        ok = m is not None and (tag is None or X.ind(m, tag) == value)
        t.check(step, name, X.R(*refs), True if ok else ('remark' if m is None else False), value or 'MESSAGE',
                (X.ind(m, tag) if tag else X.show(m)) if m else None, note)
    step = 'probe-y (alert cancellation right, no emergency cancellation right) cancels probe-a\'s alert and the ' \
           'emergency state (upgraded again by probe-a)'
    m = r.received('y-receipt')
    t.check(step, 'the receipt MESSAGE to probe-y has <emergency-ind> true (the state stays)',
            X.R('11.2.3.2/p1/2)j)i)B)'), r.status('y-cancel') == 200 and m is not None
            and X.ind(m, 'emergency-ind') == 'true', 'emergency-ind true',
            f'{r.status("y-cancel")} {X.show(m)} emergency-ind {m and X.ind(m, "emergency-ind")}')


# ------------------------------------------------------------------------------
@case('MV.calls.15', 'Private call offered without the media-level section for transmission control')
def _(t):
    b = t.lab.mcvideo_id('probe-b')
    r = t.run(uas={'A': X.U('probe-a'), 'B': X.U('probe-b')}, steps=[
        S.private_call('call', b, sdp={'omit_media': ['control']}),
        S.expect('b-inv', 'INVITE', ua='B', timeout=4, match=X.INITIAL),
        S.wait(0.5), S.bye('bye', 'call'),
    ])
    m = r.received('b-inv')
    offer, answer = sdp(m) if m else '', sdp(r.final('call'))
    t.check('probe-a calls probe-b offering video without m=application (no transmission control)',
            'treated as a private call without transmission control: set up, no transmission control in the offer '
            'to probe-b nor in the answer', X.R('10.2.3.3.2/p1', '10.2.3.2.2/p1'),
            r.status('call') == 200 and m is not None and 'm=application' not in offer
            and 'm=application' not in answer, '200; no m=application either way',
            f'{r.status("call")}; offer to B: {"m=application" in offer if m else None}; answer: '
            f'{"m=application" in answer}')


# ------------------------------------------------------------------------------
@case('MV.calls.16', 'probe-v (no private call right; ambient viewing, push and pull rights): push and pull not '
                     'refused for the private call right; ambient viewing refused (107)')
def _(t):
    b = t.lab.mcvideo_id('probe-b')
    url = 'https://mcvideo.mcx.test/recordings/0123456789abcdef0123456789abcdef'

    def video(name, kind, target=None, extra=''):
        return S.invite(name, S.info(kind, extra=extra), lists=[target] if target else None, ua='V',
                        headers={'Answer-Mode': 'Auto'})
    direction = 'a=recvonly'
    r = t.run(uas={'V': X.U('probe-v'), 'B': X.U('probe-b')}, steps=[
        video('pull-server', 'one-from-server video pull', extra=X.uri_element('video-pull-url', url)),
        S.wait(0.5),
        video('push-server', 'one-to-server video push'),
        S.wait(1), S.bye('push-bye', 'push-server', ua='V'), S.wait(0.5),
        S.invite('ambient', S.info('ambient-viewing',
                                   extra='<anyExt><ambient-viewing-type>remote-init</ambient-viewing-type></anyExt>'),
                 lists=[b], ua='V', sdp=dict(video_direction=direction, audio_direction=direction),
                 headers={'Priv-Answer-Mode': 'Auto'}),
        S.wait(0.5),
    ])
    pull, push = r.final('pull-server'), r.final('push-server')
    t.check('probe-v pulls a recording from the server', 'not refused for the missing <allow-private-call> (no 403 '
            'with warning 107)', X.R('12.2.3.1.4/p1/1)'),
            r.status('pull-server') is not None and not (r.status('pull-server') == 403 and 107 in X.codes(pull)),
            'no 403/107', X.show(pull), 'the recording does not exist: any other answer is the server\'s')
    t.check('probe-v pushes video to the server', 'accepted (200), the private call right not checked',
            X.R('13.2.3.1.4/p1/1)'), r.status('push-server') == 200, 200, X.show(push))
    X.refusal(t, r, 'ambient', 'probe-v (ambient viewing right, no <allow-private-call>) views probe-b',
              X.R('15.3.1.1/p1/7)'), 403, 107)


# ------------------------------------------------------------------------------
@case('MV.calls.17', 'Private call timer (20 s in the lab): a private call and an ambient viewing call released on '
                     'expiry (release reason); a new ambient viewing call to the same user accepted', slow=True)
def _(t):
    b = t.lab.mcvideo_id('probe-b')
    a = t.lab.mcvideo_id('probe-a')
    uas = {'A': X.U('probe-a'), 'B': X.U('probe-b')}
    r = t.run(uas=uas, steps=[S.private_call('call', b), S.expect('bye', 'BYE', ua='A', timeout=26)])
    final, bye = r.final('call'), r.received('bye')
    after = round(bye['time'] - final['time'], 1) if final and bye else None
    t.check('a private call probe-a to probe-b left open', 'released by the server about 20 s after its setup '
            '(the configured maximum private call duration)', X.R('10.2.2.4.1/p2/9)', '10.2.2.4.1/p4'),
            after is not None and 18 <= after <= 23, '20 s', after)
    direction = 'a=recvonly'

    def ambient(name):
        return S.invite(name, S.info('ambient-viewing',
                                     extra='<anyExt><ambient-viewing-type>remote-init</ambient-viewing-type></anyExt>'),
                        lists=[b], sdp=dict(video_direction=direction, audio_direction=direction),
                        headers={'Priv-Answer-Mode': 'Auto'})
    r2 = t.run(uas=uas, steps=[ambient('view'), S.expect('bye', 'BYE', ua='A', timeout=26),
                               S.expect('b-bye', 'BYE', ua='B', timeout=3), S.wait(1),
                               ambient('again'), S.wait(1), S.bye('again-bye', 'again')])
    final, bye, b_bye = r2.final('view'), r2.received('bye'), r2.received('b-bye')
    after = round(bye['time'] - final['time'], 1) if final and bye else None
    step = 'an ambient viewing call (probe-a views probe-b) left open'
    t.check(step, 'released by the server about 20 s after its setup', X.R('15.4.1/p2/9)', '15.4.1/p4'),
            r2.status('view') == 200 and after is not None and 18 <= after <= 23, '20 s', after)
    reason = X.ind(bye, 'release-reason') if bye else None
    t.check(step, 'the BYE to the viewing user (probe-a) carries <release-reason> "private-call-expiry"',
            X.R('15.4.3/p4/3)b)'), reason == 'private-call-expiry', 'private-call-expiry', reason,
            'TS 24.281 clause 15.4.1 says "private-call-timer-expiry" for the same release (spec-defect candidate); '
            'clause 15.4.3 lists the value')
    t.check(step, 'a new ambient viewing call of the same users is accepted (the released call\'s viewing and '
            'viewed-to IDs and type no longer cached)', X.R('15.4.3/p3/1)', '15.4.3/p5/2)a)', '15.4.3/p5/2)b)',
                                                            '15.4.3/p5/2)c)', '15.4.4/p2/3)a)', '15.4.4/p2/3)b)',
                                                            '15.4.4/p2/3)c)'),
            r2.status('again') == 200, 200, X.show(r2.final('again')),
            'clause 15.4.4 is the release by the server\'s own decision: the same cache is cleared')
    t.check(step, 'plumbing: the identities', 'TS 24.281 15.4.3', bool(a and b), 'ids', [a, b])
