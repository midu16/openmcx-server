#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Active MCPTT server probe, family session, the pre-established session cases (MP.session.100-199): TS 24.379
clause 8 (establishment 8.2.2 behind 8.1A, modification 8.3.2, release 8.4.2) and the calls over a pre-established
session (clauses 6.3.2.1.7, 6.3.2.1.8.5/.6/.10, 6.3.2.2.5.x, 6.3.2.2.6.x, 6.3.2.2.8.2, 6.4), with the pre-established
session call control of TS 24.380 clause 9.3 (MCPC Connect, Disconnect, Acknowledge over mcp_fc).

They run on the --pre-established lab only (lab-mcpp.sh --pre-established, project mcppe: mcptt.resource_sharing "rx",
TS 24.379 clause 8.1A); on another lab each records one 'na' check without rows (needs_lab). MP.session.150 is the
exception: the refusal of clause 8.2.2 step 5, which needs the base lab (resource sharing "none").

The lab's server is the combined participating and controlling MCPTT server: the participating function's own INVITE
towards the controlling function (clauses 6.3.2.1.4, 6.3.2.1.1.2), its BYE (6.3.2.1.7 step 6) and the terminating
function's 200 (OK) to the controlling function (6.3.2.2.5.3, 6.3.2.2.2.2) are internal there: those rows are judged
on the wire only by a --pre-established --split lab (not run here).

The crafted UA as the client of TS 24.379 clauses 8.2.1 and 10.1.1.2.1.2: an INVITE to the PSI identifying the
pre-established session set-up (<service_uri>;mcptt-pre-established) with an SDP offer, the REFER to the session's URI
(its Contact) with Refer-To a cid URL of a resource list whose entry URI holds the call's MCPTT-Info (and an SDP) in its
headers portion, Refer-Sub "false" and Supported "norefersub"; the Connect and Disconnect of TS 24.380 clause 9.3
acknowledged with Acknowledge (Reason Code 0, accepted).
"""

import json
import re
import subprocess
import threading
import time
import urllib.parse

import mcp_ext as X

from mcv_probe import LISTS, MCPTT_INFO, S, case, header, headers, mc_warnings, part, sdp, sdp_fmtp, sdp_media, \
    tc_field, warnings, xml_text
from mcp_cases_session import R, field_group, lab_variant, needs_lab

ACCEPTED = 0  # TS 24.380 clause 8.3.3.8: Reason Code "Accepted"
SLOTS = {'probe-a': 0, 'probe-b': 1, 'probe-c': 2, 'probe-n': 3}
PCMU_SDP = ('v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=MCPTT\r\nc=IN IP4 {ip}\r\nt=0 0\r\n'
            'm=audio {port} RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n'
            'm=application {control} udp MCPTT\r\na=fmtp:MCPTT mc_floor_ssrc=12345;mc_queueing\r\n')


# ------------------------------------------------------------------------------
# Helpers
def pre_psi(t):
    """The PSI identifying the pre-established session set-up (TS 24.379 clause 6.3.1.1; the server's
    <service_uri>;mcptt-pre-established)."""
    return f'sip:mcptt@{t.lab.domain};mcptt-pre-established'


def pre_invite(name, t, ua='A', **kw):
    """The client's INVITE establishing a pre-established session (TS 24.379 clause 8.2.1): an SDP offer only."""
    return S.request(name, 'INVITE', ua=ua, uri=pre_psi(t), sdp=kw.pop('sdp', {}), **kw)


def media_base(user, dialogs_before=0):
    """The first port of a UA's dialog media (mcv_sip: 20000 + 1000 * slot + 10 per dialog with media)."""
    return 20000 + 1000 * SLOTS[user] + 10 * dialogs_before


def client_id(t, user):
    return t.lab.users[user]['client_id']


def esc(value):
    """RFC 3261 section 19.1.2: an hname / hvalue escaped (hnv-unreserved and unreserved kept)."""
    return urllib.parse.quote(value, safe="-_.!~*'()[]/?:+$")


def entry_uri(target, info, entry_sdp=None, extra_headers=()):
    """A resource list entry URI with the call's bodies in its headers portion (TS 24.379 clause 10.1.1.2.1.2: hname
    "body", Content-Type multipart/mixed with the MCPTT-Info and, optionally, an SDP offer)."""
    boundary = 'probe-entry'
    parts = ([('application/sdp', entry_sdp)] if entry_sdp else []) + [(MCPTT_INFO, info)]
    inner = ''.join(f'--{boundary}\r\nContent-Type: {kind}\r\n\r\n{text}\r\n' for kind, text in parts)
    inner += f'--{boundary}--\r\n'
    fields = [f'{esc(k)}={esc(v)}' for k, v in extra_headers]
    fields += [f'Content-Type={esc("multipart/mixed;boundary=" + boundary)}', f'body={esc(inner)}']
    return target + '?' + '&'.join(fields)


def xml_attr_escape(text):
    return text.replace('&', '&amp;').replace('"', '&quot;').replace('<', '&lt;').replace('>', '&gt;')


def refer_body(entries, extra_parts=()):
    """The REFER's multipart body: the resource list (Content-ID list@probe) and further parts."""
    boundary = 'probe-refer'
    xml = ('<?xml version="1.0" encoding="UTF-8"?><resource-lists xmlns="urn:ietf:params:xml:ns:resource-lists"><list>'
           + ''.join(f'<entry uri="{xml_attr_escape(u)}"/>' for u in entries) + '</list></resource-lists>')
    text = f'--{boundary}\r\nContent-Type: {LISTS}\r\nContent-ID: <list@probe>\r\n\r\n{xml}\r\n'
    for kind, body in extra_parts:
        text += f'--{boundary}\r\nContent-Type: {kind}\r\n\r\n{body}\r\n'
    text += f'--{boundary}--\r\n'
    return dict(body=text, content_type=f'multipart/mixed; boundary={boundary}')


def pre_refer(name, session_step, entries, ua='A', extra_parts=(), headers=None, **kw):
    """A "SIP REFER request for a pre-established session" (TS 24.379 clause 10.1.1.2.1.2) to the session's URI."""
    h = {'Refer-To': '<cid:list@probe>', 'Refer-Sub': 'false', 'Supported': 'norefersub',
         'Require': 'multiple-refer'}
    h.update(headers or {})
    return S.request(name, 'REFER', ua=ua, uri='{{target:' + session_step + '}}', headers=h,
                     **refer_body(entries, extra_parts), **kw)


def refer_bye(name, session_step, identity, ua='A', **kw):
    """The REFER "BYE" of a call over the session (TS 24.379 clause 10.1.1.2.3.2): Refer-To the MCPTT session identity
    with method BYE."""
    h = {'Refer-To': f'<{identity};method=BYE>', 'Refer-Sub': 'false', 'Supported': 'norefersub'}
    h.update(kw.pop('headers', None) or {})
    return S.request(name, 'REFER', ua=ua, uri='{{target:' + session_step + '}}', headers=h, **kw)


def group_info(t, user, group, extra=''):
    return S.info('prearranged', group, client_id=client_id(t, user), extra=extra)


def ack(name, dialog, ua='A'):
    return S.floor(name, dialog, 'Acknowledge', [('Reason Code', ACCEPTED)], ua=ua)


def show(m):
    if not m:
        return None
    return f"{m['line'][:80]} | {[w for w in warnings(m)]}"


def server_command(t, command):
    """An operator command to the MCPTT server (openmcx-mcptt-server --command)."""
    try:
        t.lab.compose('exec', '-T', 'mcptt-server', 'openmcx-mcptt-server', '--config', '/config/mcptt-server.json',
                      '--disable-tls', '--command', command, timeout=30)
        return ''
    except Exception as error:  # the case's checks say what is missing
        print(f'  server command {command!r} failed: {error}', flush=True)
        return str(error)


def server_events(t, since='3m'):
    """The MCPTT server's JSON events of the last minutes."""
    try:
        text = t.lab.compose('logs', '--no-log-prefix', '--since', since, 'mcptt-server', timeout=60)
    except Exception:
        return []
    out = []
    for line in text.splitlines():
        if line.startswith('{"event'):
            try:
                out.append(json.loads(line))
            except ValueError:
                pass
    return out


def when_started(t, user_id, delay, command, results, key, count=1):
    """In the background: once the server reports the pre-established session of user_id started (the
    pre_established_session_started event, after this call), wait `delay` s and run the operator command
    (results[key] = (time, error text))."""
    begun = time.time()
    since = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(begun - 1))

    def run():
        while time.time() < begun + 40:
            started = [e for e in server_events(t, since) if e.get('event') == 'pre_established_session_started'
                       and e.get('user_id') == user_id]
            if len(started) >= count:
                break
            time.sleep(0.5)
        time.sleep(delay)
        results[key] = (round(time.time() - begun, 1), server_command(t, command))
    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return thread


def sdp_of(m):
    return sdp(m) if m else None


def fmtp(m):
    text = sdp_of(m)
    return sdp_fmtp(text, 'MCPTT') if text else None


def media_kinds(text):
    return [(x['media'], x.get('port'), x.get('proto'), x.get('formats')) for x in sdp_media(text or '')]


def connection_address(text):
    found = re.search(r'(?m)^c=IN IP4 (\S+)', text or '')
    return found[1] if found else None


def tc_in(r, ua, msg, after=0.0):
    return [e for e in r.tc(ua=ua, msg=msg) if e['t'] >= after]


def pre_lab(t):
    return needs_lab(t, 'pre')


# ------------------------------------------------------------------------------
@case('MP.session.100', 'Pre-established session establishment (TS 24.379 clause 8.2.2): accepted with the session URI, '
      'the participating PSI, norefersub and its SDP answer; refusals (no speech codec 488, unauthorised); ICE; '
      'modification by the client (clause 8.3.2.1); release by the client (clause 8.4.2.1)')
def _(t):
    if not pre_lab(t):
        return
    ip = t.lab.address('probe')
    base = media_base('probe-a')
    ice_sdp = (f'v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=MCPTT\r\nc=IN IP4 {ip}\r\nt=0 0\r\n'
               'a=ice-ufrag:prb1\r\na=ice-pwd:probepasswordprobepassword\r\n'
               f'm=audio {base} RTP/AVP 96\r\na=rtpmap:96 AMR-WB/16000/1\r\n'
               'a=fmtp:96 octet-align=0;mode-change-capability=2;max-red=0\r\na=ptime:20\r\na=sendrecv\r\n'
               f'a=rtcp:{base + 1}\r\na=candidate:1 1 UDP 2130706431 {ip} {base} typ host\r\n'
               f'a=candidate:1 2 UDP 2130706430 {ip} {base + 1} typ host\r\n'
               f'm=application {base + 4} udp MCPTT\r\na=fmtp:MCPTT mc_floor_ssrc=12345;mc_queueing\r\n'
               f'a=candidate:2 1 UDP 2130706431 {ip} {base + 4} typ host\r\n')
    bad = PCMU_SDP.format(ip=ip, port=base + 40, control=base + 44)
    bad_dynamic = PCMU_SDP.format(ip=ip, port=base + 50, control=base + 54).replace(
        'RTP/AVP 0\r\na=rtpmap:0 PCMU/8000', 'RTP/AVP 96\r\na=rtpmap:96 opus/48000/2')
    r = t.run(uas={'A': 'probe-a', 'C': dict(user='probe-c', authorize=False)}, steps=[
        pre_invite('pre', t, sdp={'raw': ice_sdp}),
        S.wait(2.5),
        pre_invite('bad-codec', t, sdp={'raw': bad}),
        pre_invite('bad-codec2', t, sdp={'raw': bad_dynamic}),
        pre_invite('unauth', t, ua='C'),
        S.reinvite('modify', 'pre'),
        S.reinvite('modify-bad', 'pre', sdp={'raw': bad}),
        S.wait(0.5),
        S.bye('bye', 'pre'),
        S.wait(0.5),
    ])
    final = r.final('pre')
    answer = sdp_of(final)
    psi = pre_psi(t)
    server_ip = t.lab.address('mcptt-server')
    step = 'INVITE to the pre-established session set-up PSI (resource sharing "rx")'
    t.check(step, 'the PSI is allocated and the session allowed: 200 (OK)',
            R('8.2.2/p1/1)', '8.1A/p2', '8.2.2/p1/3)', '8.2.2/p1/9)', '8.2.2/p1/11)'), r.status('pre') == 200, 200,
            show(final), 'mcptt.resource_sharing "rx": clause 8.1A option 2 (PCC), the session allowed')
    contact = header(final, 'contact')
    t.check(step, 'a Contact with the URI the server allocated to identify the session', R('8.2.2/p1/8)', '8.2.2/p1/9)a)'),
            'mcptt-pre-session=' in contact, '<sip:mcptt@...;mcptt-pre-session=...>', contact)
    t.check(step, 'P-Asserted-Identity the PSI of the participating function', R('8.2.2/p1/9)b)'),
            any(psi in v for v in headers(final, 'p-asserted-identity')), psi,
            final and headers(final, 'p-asserted-identity'))
    t.check(step, 'Supported "norefersub"', R('8.2.2/p1/9)c)'),
            any('norefersub' in v for v in headers(final, 'supported')), 'norefersub',
            final and headers(final, 'supported'))
    kinds = media_kinds(answer)
    t.check(step, 'the SDP answer: the speech (AMR-WB, the offered codec) and the media plane control channel',
            R('8.2.2/p1/6)', '8.2.2/p1/9)e)'),
            bool(answer) and any(k[0] == 'audio' for k in kinds) and any(k[0] == 'application' for k in kinds)
            and 'AMR-WB' in answer, 'm=audio AMR-WB, m=application MCPTT', kinds)
    t.check(step, 'the IP address and ports of the participating function for each accepted stream and the control '
            'channel', R('6.3.2.1.2.2/p1/1.', '6.3.2.1.2.2/p1/2.'),
            connection_address(answer) == server_ip and all(k[1] for k in kinds),
            f'c=IN IP4 {server_ip}, non-zero ports', (connection_address(answer), kinds))
    f = fmtp(final) or {}
    offered = re.search(r'mc_floor_ssrc=(\d+)', sdp_of(r.sent('pre')) or '')
    got = f.get('mc_floor_ssrc')
    t.check(step, 'the mc_floor_ssrc fmtp attribute with the SSRC the participating function selected',
            'req 24.379:6.3.2.1.2.2/p1/2.3)', bool(got) and (not offered or got != offered[1]),
            'mc_floor_ssrc=<server SSRC>', f)
    ice_answer = [line for line in (answer or '').splitlines() if line.startswith(('a=ice-', 'a=candidate'))]
    t.check(step, 'an offer with ICE candidates: ICE candidates in the SDP answer (RFC 8839)', R('8.2.2/p1/9)e)'),
            any(x.startswith('a=candidate') for x in ice_answer) and any(x.startswith('a=ice-ufrag') for x in ice_answer),
            'a=ice-ufrag, a=ice-pwd, a=candidate', ice_answer)
    stun = [e for e in r.log if e['kind'] == 'media' and e['ua'] == 'A' and e['dir'] == 'in'
            and e.get('port') in ('control', 'audio')]
    t.check(step, 'the ICE candidates evaluated (RFC 8445): connectivity checks from the server to the offered '
            'candidate', R('8.2.2/p1/12)'), bool(stun), 'STUN at the candidate (control port)',
            [(e.get('port'), e.get('source'), e.get('size')) for e in stun[:3]],
            'the crafted UA does not answer STUN: only the server\'s checks are observed')
    events = server_events(t)
    started = [e for e in events if e.get('event') == 'pre_established_session_started']
    t.check(step, 'the media plane told: the session\'s call setup control started (TS 24.380 clause 9.3.2.2.2, '
            'server event pre_established_session_started)', R('8.2.2/p1/10)'), bool(started),
            'pre_established_session_started', len(started), 'judged from the server\'s own event log')
    t.check('INVITE whose offer has no MCPTT speech codec (PCMU only, static payload type 0)',
            'refused with 488 (Not Acceptable Here)', R('8.2.2/p1/6)'), r.status('bad-codec') == 488, 488,
            show(r.final('bad-codec')))
    t.check('INVITE whose offer has no MCPTT speech codec (opus, dynamic payload type 96)',
            'refused with 488 (Not Acceptable Here)', R('8.2.2/p1/6)'), r.status('bad-codec2') == 488, 488,
            show(r.final('bad-codec2')))
    t.check('INVITE of a user without service authorisation (probe-c, no PUBLISH)', 'not authorised: 403 (Forbidden)',
            R('8.2.2/p1/2)'), r.status('unauth') == 403, '403 (Forbidden)',
            show(r.final('unauth')))
    mod = r.final('modify')
    step = 'the client modifies the session: re-INVITE in its dialog (clause 8.3.2.1)'
    t.check(step, 'answered 200 (OK) with an SDP answer of the participating function', R('8.3.2.1/p1/2)a)'),
            r.status('modify') == 200 and connection_address(sdp_of(mod)) == server_ip, f'200, c=IN IP4 {server_ip}',
            (show(mod), connection_address(sdp_of(mod))))
    t.check(step, 'the 200 (OK) has the Contact with the URI identifying the session', R('8.3.2.1/p1/2)b)'),
            header(mod, 'contact') == contact and bool(contact), contact, header(mod, 'contact'))
    t.check(step, 'an offer without an acceptable codec: 488 (Not Acceptable Here)', R('8.3.2.1/p1/1)'),
            r.status('modify-bad') == 488, 488, show(r.final('modify-bad')))
    step = 'the client releases the session outside a call: BYE in its dialog (clause 8.4.2.1)'
    released = [e for e in server_events(t) if e.get('event') == 'pre_established_session_released']
    t.check(step, 'no call over it: the media plane resources released and 200 (OK)',
            R('8.4.2.1/p1/1)c)', '8.4.2.1/p1/1)c)ii)'), r.status('bye') == 200 and bool(released),
            '200, pre_established_session_released', (r.status('bye'), len(released)))


# ------------------------------------------------------------------------------
@case('MP.session.101', 'A prearranged group call over the pre-established session (REFER): 200 (OK) with Refer-Sub '
      '"false" and norefersub, Connect, floor over the session; the REFER "BYE" leaves the call keeping the session; '
      'REFER of a user with no binding; the client\'s BYE of a session in a call (clause 8.4.2.1)')
def _(t):
    if not pre_lab(t):
        return
    g = field_group(t)
    entry = entry_uri(g, group_info(t, 'probe-a', g))
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[g]), 'B': dict(user='probe-b', affiliate=[g]),
                   'C': dict(user='probe-c', authorize=False)}, steps=[
        pre_invite('pre', t),
        S.wait(1),
        pre_refer('refer', 'pre', [entry]),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5),
        S.floor_wait('connect', 'pre', 'Connect', timeout=5, since='dialog'),
        ack('connect-ack', 'pre'),
        S.wait(0.5),
        S.floor('req', 'pre', 'Floor Request', [('Floor Priority', 5)]),
        S.floor_wait('granted', 'pre', 'Floor Granted', timeout=3),
        S.floor_wait('b-taken', 'b-inv', 'Floor Taken', ua='B', timeout=3, since='dialog'),
        S.floor('rel', 'pre', 'Floor Release'),
        S.wait(0.5),
        refer_bye('leave-c', 'pre', '{{tcf:connect:MCPTT Session Identity}}', ua='C'),
        refer_bye('leave', 'pre', '{{tcf:connect:MCPTT Session Identity}}'),
        S.expect('b-bye', 'BYE', ua='B', timeout=5),
        S.wait(1),
        # the session is kept: a second call over it, then the client's BYE of the session during that call
        pre_refer('refer2', 'pre', [entry]),
        S.expect('b-inv2', 'INVITE', ua='B', timeout=5),
        S.floor_wait('connect2', 'pre', 'Connect', timeout=5),
        ack('connect2-ack', 'pre'),
        S.wait(1),
        S.bye('bye', 'pre'),
        S.expect('b-bye2', 'BYE', ua='B', timeout=5),
        S.wait(0.5),
    ])
    final = r.final('refer')
    step = 'REFER for a prearranged group call over the session (Refer-Sub "false", Supported "norefersub")'
    t.check(step, 'the call set up from it: the affiliated member B invited', R('8.2.2/p1/10)'),
            r.status('refer') == 200 and r.received('b-inv') is not None, '200, INVITE at B',
            (show(final), r.received('b-inv') is not None))
    connect = r.tc_of('connect')
    identity = tc_field(connect, 'MCPTT Session Identity')
    t.check(step, 'the Connect over the session with the MCPTT session identity (TS 24.380 clause 9.3.2.4.10)',
            'TS 24.380 9.3.2.4.10', connect is not None and bool(identity), 'Connect, MCPTT Session Identity',
            connect and connect.get('fields'))
    granted, taken = r.tc_of('granted'), r.tc_of('b-taken')
    t.check(step, 'floor control over the session: Floor Granted to A, Floor Taken to B', 'TS 24.380 9.3.2.3',
            granted is not None and taken is not None, 'Floor Granted, Floor Taken', (bool(granted), bool(taken)))
    leave = r.final('leave')
    step = 'REFER "BYE" (method BYE in Refer-To) of the call over the session (clause 6.3.2.1.7)'
    t.check(step, 'the calling user\'s MCPTT ID from P-Asserted-Identity: accepted, 200 (OK)', R('6.3.2.1.7/p1/1)',
                                                                                              '6.3.2.1.7/p1/4)',
                                                                                              '6.3.2.1.7/p1/5)'),
            r.status('leave') == 200, 200, show(leave))
    t.check(step, 'the 200 (OK) has Supported "norefersub"', R('6.3.2.1.7/p1/4)a)'),
            any('norefersub' in v for v in headers(leave, 'supported')), 'norefersub', leave and headers(leave, 'supported'))
    t.check(step, 'the REFER had Refer-Sub "false": the 200 (OK) has Refer-Sub "false", no implicit subscription '
            '(no NOTIFY)', R('6.3.2.1.7/p1/4)b)', '6.3.2.1.7/p1/3)'),
            header(leave, 'refer-sub').strip().lower() == 'false' and not r.incoming(ua='A', method='NOTIFY'),
            'Refer-Sub: false, no NOTIFY', (header(leave, 'refer-sub'), len(r.incoming(ua='A', method='NOTIFY'))))
    t.check(step, 'the call released towards the controlling function (BYE): A left; the initiator\'s leaving ends '
            'the call for B (BYE at B)', R('6.3.2.1.7/p1/6)'), r.received('b-bye') is not None, 'BYE at B',
            r.received('b-bye') is not None,
            'combined server: the participating function\'s BYE to the controlling function is internal; its effect '
            '(the call ended for B by the lab\'s end_when_initiator_leaves) is seen')
    st = r.status('leave-c')
    t.check('REFER "BYE" to A\'s session from probe-c, a user with no service authorisation (no binding)',
            'refused with 403 (Forbidden) and warning 141', R('6.3.2.1.7/p1/2)'),
            st == 403 and any(c == 141 for c, _ in mc_warnings(r.final('leave-c'))), '403, 141',
            show(r.final('leave-c')))
    t.check('the session kept after the REFER "BYE"', 'a second call over the same session: Connect again',
            'TS 24.380 9.3.2.4.4', r.status('refer2') == 200 and r.tc_of('connect2') is not None, '200, Connect',
            (r.status('refer2'), r.tc_of('connect2') is not None))
    step = 'the client\'s BYE of the session while a call is over it (clause 8.4.2.1)'
    t.check(step, 'the client removed from the MCPTT session (B gets BYE: the initiator left)', R('8.4.2.1/p1/1)a)'),
            r.received('b-bye2') is not None, 'BYE at B', r.received('b-bye2') is not None)
    t.check(step, 'the media plane released and 200 (OK) to the BYE', R('8.4.2.1/p2/1)', '8.4.2.1/p2/2)',
                                                                          '8.4.2.1/p2/3)'),
            r.status('bye') == 200, 200, show(r.final('bye')))

    # the client's BYE of the session while a private call over it is being established (B does not answer)
    b = t.lab.mcptt_id('probe-b')
    private = S.info('private', client_id=client_id(t, 'probe-a'))
    r2 = t.run(uas={'A': 'probe-a', 'B': 'probe-b'}, steps=[
        pre_invite('pre', t),
        S.wait(1),
        S.rules('B', dict(method='INVITE', status=None, provisional=[180])),
        pre_refer('refer', 'pre', [entry_uri(b, private, extra_headers=[('Answer-Mode', 'Manual')])]),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5),
        S.wait(0.5),
        S.bye('bye', 'pre'),
        S.expect('b-cancel', 'CANCEL', ua='B', timeout=5),
        S.wait(1),
    ])
    step = 'the client\'s BYE of the session while a private call over it is being established (B rings, no answer)'
    t.check(step, 'the MCPTT session being established cancelled: CANCEL to the invited user', R('8.4.2.1/p1/1)b)',
                                                                                             '8.4.2.1/p1/1)b)i)'),
            r2.received('b-inv') is not None and r2.received('b-cancel') is not None, 'CANCEL at B',
            (r2.received('b-inv') is not None, r2.received('b-cancel') is not None),
            f'REFER {r2.status("refer")}, BYE {r2.status("bye")}; combined server: the participating function\'s CANCEL '
            'to the controlling function is internal, its effect (the CANCEL to B) is seen')


# ------------------------------------------------------------------------------
@case('MP.session.102', 'Calls to a user with a pre-established session (terminating, TS 24.379 clauses 6.3.2.2.5, '
      '6.3.2.2.6, 6.3.2.2.8.2): automatic commencement by Connect, manual commencement by re-INVITE in the session, an '
      'emergency call as an INVITE with Replaces; the release keeps the session')
def _(t):
    if not pre_lab(t):
        return
    g = field_group(t)
    server_command(t, f'priority-reset {g}')
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[g]), 'B': dict(user='probe-b', affiliate=[g]),
                   'C': dict(user='probe-c', affiliate=[g])}, steps=[
        pre_invite('bpre', t, ua='B'),
        S.wait(1),
        S.group_call('call', g),
        S.expect('c-inv', 'INVITE', ua='C', timeout=5),
        S.floor_wait('b-connect', 'bpre', 'Connect', ua='B', timeout=5, since='dialog'),
        ack('b-connect-ack', 'bpre', ua='B'),
        S.wait(0.5),
        S.floor('req', 'call', 'Floor Request', [('Floor Priority', 5)]),
        S.floor_wait('b-taken', 'bpre', 'Floor Taken', ua='B', timeout=3),
        S.floor('rel', 'call', 'Floor Release'),
        S.wait(0.5),
        S.bye('bye', 'call'),
        S.floor_wait('b-disconnect', 'bpre', 'Disconnect', ua='B', timeout=5),
        ack('b-disconnect-ack', 'bpre', ua='B'),
        S.wait(1),
        # an emergency group call: an on-demand INVITE with Replaces naming the session
        S.invite('em', S.info('prearranged', g, extra=S.flag('emergency-ind', True) + S.flag('alert-ind', False)),
                 headers={'Resource-Priority': t.lab.resource_priority('emergency') or 'mcpttp.15'}),
        S.expect('b-em', 'INVITE', ua='B', timeout=5, match=r'(?mi)^Replaces:'),
        S.wait(1),
        S.bye('em-bye', 'em'),
        S.wait(1),
    ])
    server_command(t, f'priority-reset {g}')
    connect = r.tc_of('b-connect')
    b_invites = [m for m in r.incoming(ua='B', method='INVITE')
                 if not re.search(r'(?mi)^Replaces:', m['raw']) and m['call_id'] != (r.step('bpre').get('call_id'))]
    step = 'group call to B, who has a pre-established session not in use and answers automatically'
    t.check(step, 'the call offered over the session (clause 6.3.2.2.5.3): Connect to B, no INVITE',
            R('6.3.2.2.5.1/p1/1)*1', '6.3.2.2.5.3/p1/7)'), connect is not None and not b_invites,
            'Connect over the session, no INVITE at B', (connect and connect.get('msg'),
                                                         [m['line'][:60] for m in b_invites]))
    t.check('the same call to C, affiliated, without a pre-established session (automatic answer)',
            'clause 6.3.2.2.5.2: an on-demand INVITE to C', R('6.3.2.2.5.1/p1/2)'), r.received('c-inv') is not None,
            'INVITE at C', show(r.received('c-inv')))
    t.check(step, 'the Connect asks for an Acknowledge and has the Answer State "Unconfirmed" (P-Answer-State '
            '"Unconfirmed" of the 200 (OK))', R('6.3.2.2.5.3/p1/4)'),
            connect is not None and connect.get('ack_requested') and tc_field(connect, 'Answer State') == 0,
            'ack requested, Answer State 0 (Unconfirmed)', connect and connect.get('fields'),
            'combined server: the 200 (OK) to the controlling function is internal; the Answer State of the Connect '
            'reflects its P-Answer-State (TS 24.380 clause 9.3.2.3.3)')
    t.check(step, 'the call is set up for the originator: 200 (OK) to A\'s INVITE',
            R('6.3.2.2.5.3/p1/2)', '6.3.2.2.5.3/p1/6)'), r.status('call') == 200, 200, show(r.final('call')))
    t.check(step, 'floor control reaches B over the session: Floor Taken', 'TS 24.380 9.3', r.tc_of('b-taken') is not None,
            'Floor Taken at B', r.tc_of('b-taken') is not None)
    disconnect = r.tc_of('b-disconnect')
    step = 'the controlling function releases the call (A\'s BYE, the initiator)'
    t.check(step, 'the media plane disconnected towards B: Disconnect over the session (TS 24.380 clause 9.3)',
            R('6.3.2.2.8.2/p1/1)', '6.3.2.2.8.2/p1/3)'), disconnect is not None, 'Disconnect at B',
            disconnect and disconnect.get('fields'))
    bpre_bye = [m for m in r.incoming(ua='B', method='BYE') if m['call_id'] == r.step('bpre').get('call_id')
                and m['time'] < (r.sent('em') or {}).get('time', 1e18)]
    t.check(step, 'the pre-established session maintained (no BYE in its dialog)', R('6.3.2.2.8.2/p1/4)'),
            disconnect is not None and not bpre_bye, 'no BYE in B\'s session dialog', len(bpre_bye))
    t.check(step, 'the BYE answered 200 (OK)', R('6.3.2.2.8.2/p1/2)'), r.status('bye') == 200, 200,
            show(r.final('bye')), 'combined server: the participating function\'s 200 (OK) to the controlling function '
            'is internal; the originator\'s BYE is answered')
    em = r.received('b-em')
    replaces = header(em, 'replaces') if em else ''
    pre_call = r.step('bpre').get('call_id') or ''
    step = 'an emergency group call to B (clause 6.3.2.2.5.3 step 1: an on-demand INVITE with Replaces)'
    t.check(step, 'the INVITE to B has a Replaces header field with the session\'s call-id, to-tag and from-tag',
            R('6.3.2.2.5.3/p1/1)*1', '6.3.2.2.5.3/p1/1)*2', '6.3.2.2.6.3/p1/1)+2a)i)'),
            bool(replaces) and pre_call in replaces and 'to-tag=' in replaces and 'from-tag=' in replaces,
            f'Replaces: {pre_call};to-tag=..;from-tag=..', replaces, f'call {r.status("em")}')
    offer = sdp_of(em)
    pre_answer = sdp_of(r.final('bpre'))
    t.check(step, 'the SDP offer has the media parameters of the session (codec)', R('6.3.2.2.6.3/p1/1)+2a)ii)'),
            bool(offer) and 'AMR-WB' in offer and bool(pre_answer), 'AMR-WB as the session',
            media_kinds(offer))
    em_reinv = [x for x in r.incoming(ua='B', method='INVITE', call_id=pre_call) if x['time'] >= (em or {}).get('time', 1e18) - 1]
    t.check(step, 'the remaining steps skipped: no re-INVITE in the session\'s dialog for this call',
            R('6.3.2.2.6.3/p1/1)+2b)'), em is not None and not em_reinv, 'no INVITE in B\'s session dialog',
            [x['line'][:60] for x in em_reinv])
    t.check(step, 'no Resource-Share (the SIP core does not support resource sharing, "rx")',
            '', em is not None and not header(em, 'resource-share'), 'no Resource-Share',
            em and header(em, 'resource-share'))

    # manual commencement
    r2 = t.run(uas={'A': dict(user='probe-a', affiliate=[g]),
                    'B': dict(user='probe-b', affiliate=[g], answer_mode='manual'),
                    'C': dict(user='probe-c', affiliate=[g], answer_mode='manual')}, steps=[
        pre_invite('bpre', t, ua='B'),
        S.wait(1),
        S.group_call('call', g),
        S.expect('b-reinv', 'INVITE', ua='B', timeout=6),
        S.expect('c-inv', 'INVITE', ua='C', timeout=5),
        S.floor_wait('b-connect', 'bpre', 'Connect', ua='B', timeout=5, since='dialog'),
        ack('b-connect-ack', 'bpre', ua='B'),
        S.wait(1),
        S.bye('bye', 'call'),
        S.floor_wait('b-disconnect', 'bpre', 'Disconnect', ua='B', timeout=5),
        ack('b-disconnect-ack', 'bpre', ua='B'),
        S.wait(0.5),
    ])
    m = r2.received('b-reinv')
    pre_call = r2.step('bpre').get('call_id')
    step = 'group call to B (manual answer) with a pre-established session (clause 6.3.2.2.6.3)'
    t.check(step, 'a SIP re-INVITE to B in the dialog of the session', R('6.3.2.2.6.1/p1/1)*1', '6.3.2.2.6.3/p1/2)',
                                                                      '6.3.2.2.6.3/p1/5)'),
            m is not None and m['call_id'] == pre_call, 'INVITE with the session\'s Call-ID',
            m and (m['call_id'], m['line'][:60]))
    info = part(m, MCPTT_INFO) if m else None
    t.check(step, 'the re-INVITE has the MCPTT-Info of the call (the group, the caller)', R('6.3.2.2.6.3/p1/3)'),
            bool(info) and xml_text(info, 'mcptt-calling-group-id') == g, f'<mcptt-calling-group-id> {g}', info)
    t.check(step, 'the re-INVITE has an SDP offer based on the call\'s offer (speech and the control channel)',
            R('6.3.2.2.6.3/p1/4)'), bool(sdp_of(m)) and any(k[0] == 'application' for k in media_kinds(sdp_of(m))),
            'SDP offer, m=audio + m=application', media_kinds(sdp_of(m)))
    t.check(step, 'B\'s 200 (OK): the call set up (200 to A) and the Connect over the session',
            R('6.3.2.2.6.3/p4/2)', '6.3.2.2.6.3/p4/5)', '6.3.2.2.6.3/p4/6)'),
            r2.status('call') == 200 and r2.tc_of('b-connect') is not None, '200 at A, Connect at B',
            (r2.status('call'), r2.tc_of('b-connect') is not None))
    t.check('the same call to C (manual answer) without a pre-established session',
            'clause 6.3.2.2.6.2: an on-demand INVITE to C', R('6.3.2.2.6.1/p1/2)'), r2.received('c-inv') is not None,
            'INVITE at C', show(r2.received('c-inv')))
    t.check('the controlling function releases the call', 'Disconnect to B, the session kept',
            R('6.3.2.2.8.2/p1/3)', '6.3.2.2.8.2/p1/4)'), r2.tc_of('b-disconnect') is not None,
            'Disconnect', r2.tc_of('b-disconnect') is not None)


# ------------------------------------------------------------------------------
@case('MP.session.103', 'The participating function modifies the session (TS 24.379 clause 8.3.2.2: re-INVITE and '
      'UPDATE with an SDP offer) and releases it (clause 8.4.2.2: the call over it first, then BYE in its dialog)')
def _(t):
    if not pre_lab(t):
        return
    g = field_group(t)
    a = t.lab.mcptt_id('probe-a')
    entry = entry_uri(g, group_info(t, 'probe-a', g))
    results = {}
    when_started(t, a, 1.5, f'pre-session-modify {a} priority=7', results, 'modify')
    when_started(t, a, 4.0, f'pre-session-modify {a} update', results, 'update')
    when_started(t, a, 10.0, f'pre-session-release {a}', results, 'release')
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[g]), 'B': dict(user='probe-b', affiliate=[g])}, steps=[
        pre_invite('pre', t),
        S.expect('mod', 'INVITE', ua='A', timeout=12),
        S.expect('upd', 'UPDATE', ua='A', timeout=8),
        pre_refer('refer', 'pre', [entry]),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5),
        S.floor_wait('connect', 'pre', 'Connect', timeout=5, since='dialog'),
        ack('connect-ack', 'pre'),
        S.expect('b-bye', 'BYE', ua='B', timeout=15),
        S.expect('a-bye', 'BYE', ua='A', timeout=5),
        S.wait(0.5),
    ], timeout=120)
    pre_call = r.step('pre').get('call_id')
    mod, upd = r.received('mod'), r.received('upd')
    step = 'operator command pre-session-modify (priority=7): re-INVITE, then (update) UPDATE'
    t.check(step, 'a SIP re-INVITE and a SIP UPDATE request in the session\'s dialog', R('8.3.2.2/p1/1)', '8.3.2.2/p1/4)'),
            mod is not None and upd is not None and mod['call_id'] == pre_call and upd['call_id'] == pre_call,
            're-INVITE and UPDATE with the session\'s Call-ID', (show(mod), show(upd)), f'commands {results}')
    t.check(step, 'each has an SDP offer (the session\'s media, the new floor priority)', R('8.3.2.2/p1/2)'),
            bool(sdp_of(mod)) and bool(sdp_of(upd)) and 'mc_priority=7' in (sdp_of(mod) or ''),
            'SDP offers, mc_priority=7', (fmtp(mod), fmtp(upd)))
    t.check(step, 'removing a media-floor control entity (with its media plane interaction)', R('8.3.2.2/p1/3)'),
            'unchecked', 'an offer without the media-floor control entity', None,
            'the operator command offers no removal of the control channel: not reachable')
    b_bye, a_bye = r.received('b-bye'), r.received('a-bye')
    step = 'operator command pre-session-release during a call over the session (clause 8.4.2.2)'
    t.check(step, 'the participants of the call over the session released first (B gets BYE before A\'s session BYE)',
            R('8.4.2.2/p1/1)', '8.4.2.2/p1/1)a)'),
            b_bye is not None and a_bye is not None and b_bye['time'] < a_bye['time'],
            'BYE at B before the BYE to A', (b_bye and b_bye['time'], a_bye and a_bye['time']),
            'combined server: the BYE towards the controlling function (step 1 b) to e)) is internal; the call ends '
            'for B as the initiator left')
    t.check(step, 'a SIP BYE request to the client in the session\'s dialog, Request-URI the client\'s contact of '
            'the session', R('8.4.2.2/p1/2)', '8.4.2.2/p1/3)', '8.4.2.2/p1/4)'),
            a_bye is not None and a_bye['call_id'] == pre_call, 'BYE with the session\'s Call-ID',
            a_bye and (a_bye['call_id'], a_bye['line'][:80]),
            'the client\'s side of the dialog: its Request-URI is the client\'s Contact (the dialog\'s remote target); '
            'the item names the session URI (the server\'s own target) - judged as the BYE in the session\'s dialog')
    released = [e for e in server_events(t) if e.get('event') == 'pre_established_session_released'
                and e.get('user_id') == a]
    t.check(step, 'on the 200 (OK) to the BYE: the media plane told (the session\'s resources released, server event '
            'pre_established_session_released)', R('8.4.2.2/p1/5)'),
            a_bye is not None and bool(released) and bool(r.answer(a_bye)), 'released', len(released),
            'judged from the server\'s event log')


# ------------------------------------------------------------------------------
@case('MP.session.104', 'Priority calls over the pre-established session: the re-INVITE in the session with the '
      'Resource-Priority after the 2xx (TS 24.379 clauses 6.3.2.1.8.5, 6.3.2.1.8.6, 6.3.2.1.8.10); the warning 149 '
      'and SIP INFO correction as a re-INVITE (clause 6.3.2.1.8.5 last paragraphs)')
def _(t):
    if not pre_lab(t):
        return
    g = field_group(t)
    b, c = t.lab.mcptt_id('probe-b'), t.lab.mcptt_id('probe-c')
    emergency_rp = t.lab.resource_priority('emergency') or 'mcpttp.15'
    imminent_rp = t.lab.resource_priority('imminent') or 'mcpttp.10'
    em = S.flag('emergency-ind', True) + S.flag('alert-ind', False)
    server_command(t, f'priority-reset {g}')
    pre_rp = r'(?mi)^(From|f):[^\r\n]*mcptt-pre-established'  # a request in the session's dialog
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[g]), 'B': dict(user='probe-b', affiliate=[g]),
                   'C': dict(user='probe-c', affiliate=[g])}, steps=[
        pre_invite('pre', t),
        S.wait(1),
        pre_refer('refer', 'pre', [entry_uri(g, group_info(t, 'probe-a', g, em))],
                  headers={'Resource-Priority': emergency_rp}),
        S.floor_wait('connect', 'pre', 'Connect', timeout=5, since='dialog'),
        ack('connect-ack', 'pre'),
        S.expect('reinv', 'INVITE', ua='A', timeout=6, match=pre_rp),
        S.wait(1),
        refer_bye('leave', 'pre', '{{tcf:connect:MCPTT Session Identity}}'),
        S.wait(1.5),
    ])
    server_command(t, f'priority-reset {g}')
    m = r.received('reinv')
    pre_call = r.step('pre').get('call_id')
    step = 'emergency group call over the session (REFER with Resource-Priority emergency), the 2xx without warning 149'
    t.check(step, 'a SIP re-INVITE in the dialog of the pre-established session', R('6.3.2.1.8.5/p2/1)'),
            m is not None and m['call_id'] == pre_call, 'INVITE in the session\'s dialog', show(m),
            f'REFER {r.status("refer")}')
    t.check(step, 'its SDP offer based on the session\'s negotiated SDP', R('6.3.2.1.8.5/p2/2)'),
            bool(sdp_of(m)) and connection_address(sdp_of(m)) == connection_address(sdp_of(r.final('pre'))),
            'the session\'s SDP', media_kinds(sdp_of(m)))
    t.check(step, 'its Resource-Priority as in the INVITE to the controlling function (the REFER\'s)',
            R('6.3.2.1.8.5/p2/3)'), m is not None and header(m, 'resource-priority') == emergency_rp, emergency_rp,
            m and header(m, 'resource-priority'))
    after = [x for x in r.incoming(ua='A', method='INFO')]
    t.check(step, 'the remaining steps skipped (no SIP INFO to the client)', R('6.3.2.1.8.5/p2/4)'),
            m is not None and not after, 'no INFO', len(after))

    # warning 149: the group in the emergency state (C), A asks imminent peril over its session
    server_command(t, f'priority-reset {g}')
    r2 = t.run(uas={'A': dict(user='probe-a', affiliate=[g]), 'B': dict(user='probe-b', affiliate=[g]),
                    'C': dict(user='probe-c', affiliate=[g])}, steps=[
        pre_invite('pre', t),
        # A (a member) does not join C's emergency call: its INVITE outside the session's dialog is refused
        S.rules('A', dict(method='INVITE', status=480, match=r'(?mi)^(From|f):(?![^\r\n]*mcptt-pre-established)')),
        S.invite('c-em', S.info('prearranged', g, extra=em), ua='C', headers={'Resource-Priority': emergency_rp}),
        S.wait(1.5),
        pre_refer('refer', 'pre', [entry_uri(g, group_info(t, 'probe-a', g, S.flag('imminentperil-ind', True)))],
                  headers={'Resource-Priority': imminent_rp}),
        S.floor_wait('connect', 'pre', 'Connect', timeout=5, since='dialog'),
        ack('connect-ack', 'pre'),
        S.expect('reinv', 'INVITE', ua='A', timeout=6, match=pre_rp),
        S.wait(1),
        refer_bye('leave', 'pre', '{{tcf:connect:MCPTT Session Identity}}'),
        S.bye('c-bye', 'c-em', ua='C'),
        S.wait(1),
    ])
    server_command(t, f'priority-reset {g}')
    m = r2.received('reinv')
    pre_call = r2.step('pre').get('call_id')
    info = part(m, MCPTT_INFO) if m else None
    step = 'imminent peril request over the session while the group is in the emergency state (2xx with warning 149, ' \
           'then the controlling function\'s SIP INFO)'
    t.check(step, 'after the INFO: a SIP re-INVITE in the session\'s dialog', R('6.3.2.1.8.5/p3', '6.3.2.1.8.5/p4/1)'),
            m is not None and m['call_id'] == pre_call, 'INVITE in the session\'s dialog', show(m),
            f'call of C {r2.status("c-em")}, REFER {r2.status("refer")}')
    t.check(step, 'its SDP offer based on the session\'s SDP', R('6.3.2.1.8.5/p4/2)'), bool(sdp_of(m)), 'SDP offer',
            media_kinds(sdp_of(m)))
    t.check(step, 'its Resource-Priority as in the INVITE to the controlling function (the REFER\'s)',
            R('6.3.2.1.8.5/p4/3)'), m is not None and header(m, 'resource-priority') == imminent_rp, imminent_rp,
            m and header(m, 'resource-priority'))
    t.check(step, 'the MCPTT-Info of the INFO: <emergency-ind> "true" and <imminentperil-ind> "false"',
            R('6.3.2.1.8.5/p4/4)a)', '6.3.2.1.8.5/p4/4)c)'),
            bool(info) and xml_text(info, 'emergency-ind') == 'true' and xml_text(info, 'imminentperil-ind') == 'false',
            'emergency-ind true, imminentperil-ind false', info)
    t.check(step, 'an <alert-ind> only if the INFO had one', R('6.3.2.1.8.5/p4/4)b)'),
            bool(info) and xml_text(info, 'alert-ind') is None, 'no <alert-ind> (the INFO of this correction has none)',
            info and xml_text(info, 'alert-ind'),
            'the item is conditional; judged as no <alert-ind> where the INFO had none')

    # emergency private call over the session
    em_priv = S.info('private', client_id=client_id(t, 'probe-a'), extra=S.flag('emergency-ind', True))
    r3 = t.run(uas={'A': 'probe-a', 'B': 'probe-b'}, steps=[
        pre_invite('pre', t),
        S.wait(1),
        pre_refer('refer', 'pre', [entry_uri(b, em_priv)], headers={'Resource-Priority': emergency_rp}),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5),
        S.floor_wait('connect', 'pre', 'Connect', timeout=5, since='dialog'),
        ack('connect-ack', 'pre'),
        S.expect('reinv', 'INVITE', ua='A', timeout=6, match=pre_rp),
        S.wait(1),
        refer_bye('leave', 'pre', '{{tcf:connect:MCPTT Session Identity}}'),
        S.wait(1),
    ])
    m = r3.received('reinv')
    pre_call = r3.step('pre').get('call_id')
    step = 'emergency private call over the session (REFER with Resource-Priority emergency, 2xx without warning 149)'
    t.check(step, 'a SIP re-INVITE in the session\'s dialog', R('6.3.2.1.8.6/p2/1)'),
            m is not None and m['call_id'] == pre_call, 'INVITE in the session\'s dialog', show(m),
            f'REFER {r3.status("refer")}, B invited {r3.received("b-inv") is not None}')
    t.check(step, 'its SDP offer based on the session\'s SDP', R('6.3.2.1.8.6/p2/2)a)'), bool(sdp_of(m)), 'SDP offer',
            media_kinds(sdp_of(m)))
    t.check(step, 'its Resource-Priority the REFER\'s', R('6.3.2.1.8.6/p2/3)'),
            m is not None and header(m, 'resource-priority') == emergency_rp, emergency_rp,
            m and header(m, 'resource-priority'))
    t.check(step, 'the remaining steps skipped (no INFO)', R('6.3.2.1.8.6/p2/4)'),
            m is not None and not r3.incoming(ua='A', method='INFO'), 'no INFO', len(r3.incoming(ua='A', method='INFO')))

    # emergency ad hoc group call over the session
    adhoc = S.info('adhoc', client_id=client_id(t, 'probe-a'),
                   extra='<anyExt><adhoc-emergency-ind>true</adhoc-emergency-ind></anyExt>')
    r4 = t.run(uas={'A': 'probe-a', 'B': 'probe-b', 'C': 'probe-c'}, steps=[
        pre_invite('pre', t),
        S.wait(1),
        pre_refer('refer', 'pre', [b, c], extra_parts=[(MCPTT_INFO, adhoc)],
                  headers={'Resource-Priority': emergency_rp}, timeout=10),
        S.floor_wait('connect', 'pre', 'Connect', timeout=5, since='dialog'),
        ack('connect-ack', 'pre'),
        S.expect('reinv', 'INVITE', ua='A', timeout=6, match=pre_rp),
        S.wait(1),
        refer_bye('leave', 'pre', '{{tcf:connect:MCPTT Session Identity}}',
                  headers={'Reason': 'SIP;cause=200;text="User requested release"'}),
        S.wait(1),
    ])
    m = r4.received('reinv')
    pre_call = r4.step('pre').get('call_id')
    step = 'emergency ad hoc group call over the session (REFER by list, Resource-Priority emergency)'
    t.check(step, 'a SIP re-INVITE in the session\'s dialog', R('6.3.2.1.8.10/p2/1)'),
            m is not None and m['call_id'] == pre_call, 'INVITE in the session\'s dialog', show(m),
            f'REFER {show(r4.final("refer"))}')
    t.check(step, 'its SDP offer based on the session\'s SDP', R('6.3.2.1.8.10/p2/2)'), bool(sdp_of(m)), 'SDP offer',
            media_kinds(sdp_of(m)))
    t.check(step, 'its Resource-Priority the REFER\'s', R('6.3.2.1.8.10/p2/3)'),
            m is not None and header(m, 'resource-priority') == emergency_rp, emergency_rp,
            m and header(m, 'resource-priority'))
    t.check(step, 'the remaining steps skipped (no INFO)', R('6.3.2.1.8.10/p2/4)'),
            m is not None and not r4.incoming(ua='A', method='INFO'), 'no INFO', len(r4.incoming(ua='A', method='INFO')))


# ------------------------------------------------------------------------------
def session_sdp(ip, base, implicit, direction='sendrecv'):
    """An SDP offer like the crafted UA's (its ports of a dialog's media), for a REFER entry's body."""
    fm = 'mc_queueing' + (';mc_implicit_request' if implicit else '')
    return (f'v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=MCPTT\r\nc=IN IP4 {ip}\r\nt=0 0\r\n'
            f'm=audio {base} RTP/AVP 96\r\na=rtpmap:96 AMR-WB/16000/1\r\n'
            'a=fmtp:96 octet-align=0;mode-change-capability=2;max-red=0\r\na=ptime:20\r\n'
            f'a={direction}\r\na=rtcp:{base + 1}\r\nm=application {base + 4} udp MCPTT\r\na=fmtp:MCPTT {fm}\r\n')


@case('MP.session.105', 'Implicit floor request of a REFER over a pre-established session (TS 24.379 clause 6.4): the '
      'session\'s implicit request, the entry\'s SDP with or without mc_implicit_request; the implicit request to grant '
      'the floor to the terminating client of a remotely initiated ambient listening call')
def _(t):
    if not pre_lab(t):
        return
    g = field_group(t)
    ip = t.lab.address('probe')
    base = media_base('probe-a')
    implicit = {'fmtp': 'mc_floor_ssrc={{tc_ssrc}};mc_queueing;mc_implicit_request'}
    entry = lambda body_sdp=None: entry_uri(g, group_info(t, 'probe-a', g), body_sdp)  # noqa: E731
    outcomes = {}
    variants = [
        ('session-implicit', implicit, None, True, R('6.4/p5/1)')),
        ('session-implicit+entry-implicit', implicit, session_sdp(ip, base, True), True, R('6.4/p5/2)')),
        ('entry-implicit', {}, session_sdp(ip, base, True), True, R('6.4/p5/3)')),
        ('none', {}, None, False, R('6.4/p6')),
        ('session-implicit+entry-without', implicit, session_sdp(ip, base, False), False, R('6.4/p6')),
    ]
    for label, pre_sdp, body_sdp, expected, refs in variants:
        r = t.run(uas={'A': dict(user='probe-a', affiliate=[g]), 'B': dict(user='probe-b', affiliate=[g])}, steps=[
            pre_invite('pre', t, sdp=pre_sdp),
            S.wait(1),
            pre_refer('refer', 'pre', [entry(body_sdp)]),
            S.expect('b-inv', 'INVITE', ua='B', timeout=5),
            S.floor_wait('connect', 'pre', 'Connect', timeout=5, since='dialog'),
            ack('connect-ack', 'pre'),
            S.floor_wait('granted', 'pre', 'Floor Granted', timeout=3, since='dialog'),
            S.wait(0.5),
            refer_bye('leave', 'pre', '{{tcf:connect:MCPTT Session Identity}}'),
            S.wait(1),
        ])
        granted = r.tc_of('granted')
        outcomes[label] = granted is not None
        t.check(f'REFER over a session ({label})',
                'regarded as with an implicit floor request: Floor Granted' if expected else
                'regarded as without an implicit floor request: no Floor Granted', refs,
                (granted is not None) == expected, 'Floor Granted' if expected else 'no Floor Granted',
                [e.get('msg') for e in r.tc(ua='A')], f'REFER {r.status("refer")}, Connect {r.tc_of("connect") is not None}')

    # remotely initiated ambient listening call over the session
    b = t.lab.mcptt_id('probe-b')
    ambient = S.info('ambient-listening', client_id=client_id(t, 'probe-a'),
                     extra='<anyExt><ambient-listening-type>remote-init</ambient-listening-type></anyExt>')
    for label, body_sdp, expected, refs in (
            ('entry SDP with mc_implicit_request', session_sdp(ip, base, True, 'recvonly'), True,
             R('6.4/p7/1)', '6.4/p7/2)')),
            ('entry SDP without mc_implicit_request', session_sdp(ip, base, False, 'recvonly'), False, R('6.4/p8'))):
        r = t.run(uas={'A': 'probe-a', 'B': 'probe-b'}, steps=[
            pre_invite('pre', t),
            S.wait(1),
            pre_refer('refer', 'pre', [entry_uri(b, ambient, body_sdp)]),
            S.expect('b-inv', 'INVITE', ua='B', timeout=5),
            S.floor_wait('connect', 'pre', 'Connect', timeout=3, since='dialog'),
            ack('connect-ack', 'pre'),
            S.floor_wait('b-granted', 'b-inv', 'Floor Granted', ua='B', timeout=3, since='dialog'),
            S.wait(0.5),
            refer_bye('leave', 'pre', '{{tcf:connect:MCPTT Session Identity}}'),
            S.wait(1),
        ])
        granted = r.tc_of('b-granted')
        t.check(f'remotely initiated ambient listening call over the session ({label})',
                'implicit request to grant the floor to the terminating client: Floor Granted at B' if expected else
                'no implicit grant to the terminating client: no Floor Granted at B', refs,
                (granted is not None) == expected, 'Floor Granted at B' if expected else 'no Floor Granted at B',
                [e.get('msg') for e in r.tc(ua='B')],
                f'REFER {r.status("refer")}, INVITE at B {r.received("b-inv") is not None}')


# ------------------------------------------------------------------------------
@case('MP.session.150', 'A pre-established session where resource sharing is not supported (base lab, '
      'mcptt.resource_sharing "none"): refused with 403 and warning 100 (TS 24.379 clause 8.2.2 step 5)')
def _(t):
    if lab_variant(t) != 'base':
        t.check('lab', 'the case runs on the base lab (resource sharing "none")', '', 'na', 'base', lab_variant(t),
                'not this lab')
        return
    r = t.run(uas={'A': 'probe-a'}, steps=[pre_invite('pre', t)])
    t.check('INVITE to the pre-established session set-up PSI', 'resource sharing not supported: 403 (Forbidden) with '
            'warning 100', R('8.2.2/p1/5)'),
            r.status('pre') == 403 and any(c == 100 for c, _ in mc_warnings(r.final('pre'))), '403, 100',
            show(r.final('pre')))


# ------------------------------------------------------------------------------
# The --pre-established --split lab (lab-mcpp-presplit, project mcppes: mcv_lab.py prepare --service mcptt --split
# --pre-established; probe-a and probe-n served by mcptt-part-1, probe-b and probe-c by mcptt-part-2, mcptt-server
# controls): the participating function's requests and responses to the controlling function on the wire, captured
# at the participating server (t.sip_capture('mcptt-part-1')).
def presplit_lab(t):
    running = lab_variant(t)
    if running == 'split':
        server = json.loads((t.lab.directory / 'generated/mcptt-part-1.json').read_text())
        if server.get('mcptt', {}).get('resource_sharing'):
            return True
    t.check('lab', 'the case runs on the --pre-established --split lab variant', '', 'na', 'presplit', running,
            'not this lab: lab-mcpp-presplit (mcv_lab.py prepare --service mcptt --split --pre-established)')
    return False


def part_command(t, part, command):
    try:
        t.lab.compose('exec', '-T', part, 'openmcx-mcptt-server', '--config', f'/config/{part}.json', '--disable-tls',
                      '--command', command, timeout=30)
        return ''
    except Exception as error:
        return str(error)


def towards_controller(t, part, method, after=0.0, status=None, body=None):
    """The requests (or, with status, responses) of a method at a participating server's capture that its client
    did not send: the participating function's own towards (or from) the controlling function."""
    out = []
    for m in t.sip_capture(part):
        if m['time'] < after or m.get('method') != method:
            continue
        if status is None and not m.get('request'):
            continue
        if status is not None and (m.get('request') or m.get('status') != status):
            continue
        if body and body not in (m.get('body') or ''):
            continue
        out.append(m)
    return out


def own_invites(t, part, after=0.0):
    """The participating function's initial INVITEs to the controlling function (not the client's pre-established
    session INVITE): an mcptt-calling-user-id in the MCPTT-Info, no To tag."""
    return [m for m in towards_controller(t, part, 'INVITE', after)
            if 'mcptt-pre-established' not in m['target'] and ';tag=' not in header(m, 'to')
            and 'mcptt-calling-user-id' in (m.get('body') or '')]


@case('MP.session.110', 'Over the --pre-established --split lab: the participating function\'s INVITE to the '
      'controlling function built from the REFER (TS 24.379 clauses 6.3.2.1.4, 6.3.2.1.1.2) and its BYE for the REFER '
      '"BYE" (clause 6.3.2.1.7)')
def _(t):
    if not presplit_lab(t):
        return
    g = field_group(t)
    a = t.lab.mcptt_id('probe-a')
    begun = time.time()
    location = ('<?xml version="1.0" encoding="UTF-8"?><location-info xmlns="urn:3gpp:ns:mcpttLocationInfo:1.0">'
                '<Report ReportType="NonEmergency"><CurrentLocation><CurrentCoordinate><longitude type="Normal">'
                '<threebytes>91169</threebytes></longitude><latitude type="Normal"><threebytes>4473924</threebytes>'
                '</latitude></CurrentCoordinate></CurrentLocation></Report></location-info>')
    from mcv_probe import MCPTT_LOCATION_INFO
    entry = entry_uri(g, group_info(t, 'probe-a', g), extra_headers=[('Subject', 'probe-entry')])
    leave_info = S.info('prearranged', g, client_id=client_id(t, 'probe-a'))
    adhoc = S.info('adhoc', client_id=client_id(t, 'probe-a'))
    ip = t.lab.address('probe')
    base = media_base('probe-a')
    implicit = {'fmtp': 'mc_floor_ssrc={{tc_ssrc}};mc_queueing;mc_implicit_request'}
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[g]), 'B': dict(user='probe-b', affiliate=[g])}, steps=[
        pre_invite('pre', t, sdp=implicit),
        S.wait(1),
        pre_refer('refer', 'pre', [entry], extra_parts=[(MCPTT_LOCATION_INFO, location)]),
        S.expect('b-inv', 'INVITE', ua='B', timeout=6),
        S.floor_wait('connect', 'pre', 'Connect', timeout=6, since='dialog'),
        ack('connect-ack', 'pre'),
        S.wait(1),
        refer_bye('leave', 'pre', '{{tcf:connect:MCPTT Session Identity}}',
                  parts=[[MCPTT_INFO, leave_info]]),
        S.expect('b-bye', 'BYE', ua='B', timeout=5),
        S.wait(1),
        # the entry's SDP without mc_implicit_request (clause 6.4: not an implicit floor request)
        pre_refer('refer2', 'pre', [entry_uri(g, group_info(t, 'probe-a', g), session_sdp(ip, base, False))]),
        S.floor_wait('connect2', 'pre', 'Connect', timeout=6),
        ack('connect2-ack', 'pre'),
        S.wait(1),
        refer_bye('leave2', 'pre', '{{tcf:connect2:MCPTT Session Identity}}'),
        S.wait(1.5),
        # an ad hoc group call: the MCPTT-Info and an SDP offer without mc_implicit_request as MIME bodies of the REFER
        pre_refer('refer3', 'pre', [t.lab.mcptt_id('probe-b')],
                  extra_parts=[(MCPTT_INFO, adhoc), ('application/sdp', session_sdp(ip, base, False))]),
        S.floor_wait('connect3', 'pre', 'Connect', timeout=8),
        ack('connect3-ack', 'pre'),
        S.wait(1),
        refer_bye('leave3', 'pre', '{{tcf:connect3:MCPTT Session Identity}}'),
        S.wait(1.5),
    ])
    invites = own_invites(t, 'mcptt-part-1', begun)
    m = invites[0] if invites else None
    pre_answer = sdp_of(r.final('pre'))
    offer = sdp(m) if m else None
    part_ip = t.lab.address('mcptt-part-1')
    step = 'the INVITE of mcptt-part-1 to the controlling function for A\'s REFER'
    t.check(step, 'the INVITE is sent (captured at mcptt-part-1)', R('6.3.2.1.4/p2/12)'), m is not None, 'INVITE',
            len(invites), f'REFER {r.status("refer")}')
    t.check(step, 'the header fields of the entry\'s headers portion included (Subject)', R('6.3.2.1.4/p2/1)'),
            m is not None and header(m, 'subject') == 'probe-entry', 'Subject: probe-entry', m and header(m, 'subject'))
    se = header(m, 'session-expires') if m else ''
    t.check(step, 'Session-Expires refresher (if included) "uac"', R('6.3.2.1.4/p2/2)'),
            m is not None and ('refresher' not in se or 'refresher=uac' in se), 'refresher=uac or none', se)
    t.check(step, 'Supported has "timer"', R('6.3.2.1.4/p2/3)'),
            m is not None and any('timer' in v for v in headers(m, 'supported')), 'timer', m and headers(m, 'supported'))
    t.check(step, 'Supported has "tdialog"', R('6.3.2.1.4/p2/7)'),
            m is not None and any('tdialog' in v for v in headers(m, 'supported')), 'tdialog',
            m and headers(m, 'supported'))
    t.check(step, 'P-Asserted-Identity the PSI of the participating function', R('6.3.2.1.4/p2/4)'),
            m is not None and any(f'sip:mcptt@{t.lab.domain}' in v for v in headers(m, 'p-asserted-identity')),
            f'sip:mcptt@{t.lab.domain}', m and headers(m, 'p-asserted-identity'))
    contact = header(m, 'contact') if m else ''
    t.check(step, 'Contact with g.3gpp.mcptt and g.3gpp.icsi-ref the MCPTT ICSI', R('6.3.2.1.4/p2/5)'),
            '+g.3gpp.mcptt' in contact and 'ims.icsi.mcptt' in contact.replace('%3A', ':'),
            '+g.3gpp.mcptt;+g.3gpp.icsi-ref', contact)
    t.check(step, 'P-Asserted-Service the MCPTT ICSI', R('6.3.2.1.4/p2/6)'),
            m is not None and any('ims.icsi.mcptt' in v.replace('%3A', ':') for v in headers(m, 'p-asserted-service')),
            'urn:urn-7:3gpp-service.ims.icsi.mcptt', m and headers(m, 'p-asserted-service'))
    info = part(m, MCPTT_INFO) if m else None
    t.check(step, 'the MCPTT-Info copied (the group)', R('6.3.2.1.4/p2/11)'),
            bool(info) and xml_text(info, 'mcptt-request-uri') == g, f'<mcptt-request-uri> {g}', info)
    t.check(step, '<mcptt-calling-user-id> the calling user', R('6.3.2.1.4/p2/12)'),
            bool(info) and xml_text(info, 'mcptt-calling-user-id') == a, a, info and xml_text(info, 'mcptt-calling-user-id'))
    t.check(step, 'the entry\'s bodies without the hname "body" header field (no Body or Content-Type header from it)',
            R('6.3.2.1.4/p2/13)a)'), m is not None and not header(m, 'body'), 'no "body" header', m and header(m, 'body'))
    # 6.3.2.1.4 step 10): the REFER of 'refer' is an implicit floor request (the session's SDP has mc_implicit_request,
    # the entry none: clause 6.4 p5 1), MP.session.105); that of 'refer2' is not (an entry SDP without it: 6.4 p6)
    second = invites[1] if len(invites) > 1 else None
    fm1 = sdp_fmtp(offer or '', 'MCPTT') if offer else ''
    fm2 = sdp_fmtp(sdp(second) or '', 'MCPTT') if second else ''
    t.check(step, 'an implicit floor request (refer): mc_implicit_request in the INVITE\'s MCPTT fmtp',
            R('6.3.2.1.4/p2/10)a)'), 'mc_implicit_request' in (fm1 or ''), 'mc_implicit_request', fm1)
    t.check('the INVITE of mcptt-part-1 for A\'s second REFER (entry SDP without mc_implicit_request)',
            'no mc_implicit_request in the INVITE\'s MCPTT fmtp', R('6.3.2.1.4/p2/10)b)'),
            second is not None and 'mc_implicit_request' not in (fm2 or ''), 'no mc_implicit_request',
            fm2 if second else f'{len(invites)} INVITE(s)')
    t.check(step, 'the REFER\'s location-info copied', R('6.3.2.1.4/p2/14)*1'),
            m is not None and 'location-info' in (m.get('body') or ''), 'application/vnd.3gpp.mcptt-location-info+xml',
            m and header(m, 'content-type'))
    t.check(step, 'the SDP offer: the session\'s negotiated SDP', R('6.3.2.1.4/p2/8)a)'),
            bool(offer) and 'AMR-WB' in offer, 'the session\'s codec', media_kinds(offer))
    t.check(step, 'the session was established with an implicit floor request and the entry has no SDP: implicit '
            'floor request, "mc_implicit_request" in the offer', R('6.3.2.1.4/p2/9)', '6.3.2.1.4/p2/9)a)'),
            bool(offer) and 'mc_implicit_request' in offer, 'mc_implicit_request', sdp_fmtp(offer, 'MCPTT') if offer else None)
    t.check(step, 'the IP address of the participating function for the speech and the control channel',
            R('6.3.2.1.1.2/p2/1)', '6.3.2.1.1.2/p2/2)'), connection_address(offer) == part_ip, part_ip,
            connection_address(offer))
    kinds = media_kinds(offer)
    t.check(step, 'ports for the speech and the selected control channel', R('6.3.2.1.1.2/p2/3)a)', '6.3.2.1.1.2/p2/4)b)'),
            any(k[0] == 'audio' and k[1] for k in kinds) and any(k[0] == 'application' and k[1] for k in kinds),
            'm=audio <port>, m=application <port>', kinds)
    t.check(step, 'the codec and media parameters as negotiated for the session', R('6.3.2.1.1.2/p2/3)b)'),
            bool(offer) and 'AMR-WB' in offer and 'AMR-WB' in (pre_answer or ''), 'AMR-WB', media_kinds(offer))
    f = sdp_fmtp(offer, 'MCPTT') if offer else None
    t.check(step, 'the media plane control channel parameters as negotiated (mc_queueing), mc_floor_ssrc of the '
            'participating function', R('6.3.2.1.1.2/p2/4)a)', '6.3.2.1.1.2/p2/4)c)'),
            bool(f) and 'mc_queueing' in f and 'mc_floor_ssrc' in f, 'mc_queueing;mc_floor_ssrc=<part SSRC>', f)
    t.check(step, 'no a=key-mgmt (none in the offer)', R('6.3.2.1.1.2/p2/5)'),
            bool(offer) and 'a=key-mgmt' not in offer, 'no a=key-mgmt', bool(offer and 'a=key-mgmt' in offer),
            'clear lab: the item\'s condition (an a=key-mgmt in the offer) not met; checked as none added')
    second = invites[1] if len(invites) > 1 else None
    offer2 = sdp(second) if second else None
    t.check('a second REFER over the session (established with mc_implicit_request), the entry\'s SDP without it',
            'the offer from the entry\'s SDP; regarded as without an implicit floor request: no "mc_implicit_request"',
            R('6.3.2.1.4/p2/8)b)', '6.3.2.1.4/p2/9)b)', '6.3.2.1.4/p2/10)'),
            bool(offer2) and 'mc_implicit_request' not in offer2, 'no mc_implicit_request',
            sdp_fmtp(offer2, 'MCPTT') if offer2 else None, f'REFER {r.status("refer2")}, INVITEs {len(invites)}')
    third = invites[2] if len(invites) > 2 else None
    offer3 = sdp(third) if third else None
    info3 = part(third, MCPTT_INFO) if third else None
    t.check('an ad hoc group call REFER with the MCPTT-Info and an SDP offer (no mc_implicit_request) as its MIME bodies',
            'the INVITE has the REFER\'s MCPTT-Info (session type adhoc) and an offer from its SDP (no implicit request)',
            R('6.3.2.1.4/p2/8)c)', '6.3.2.1.4/p2/13)b)'),
            bool(info3) and xml_text(info3, 'session-type') == 'adhoc' and bool(offer3)
            and 'mc_implicit_request' not in offer3, 'adhoc, no mc_implicit_request',
            (info3 and xml_text(info3, 'session-type'), sdp_fmtp(offer3, 'MCPTT') if offer3 else None),
            f'REFER {show(r.final("refer3"))}')
    byes = [x for x in towards_controller(t, 'mcptt-part-1', 'BYE', begun) if 'mcpttinfo' in (x.get('body') or '')
            or x['target'] != '']
    b_ = [x for x in byes if x['call_id'] == (m or {}).get('call_id')]
    bye = b_[0] if b_ else None
    step = 'A\'s REFER "BYE": the BYE of mcptt-part-1 to the controlling function'
    t.check(step, 'a BYE toward the controlling function in the call\'s dialog', R('6.3.2.1.7/p1/6)', '6.3.2.1.7/p1/7)'),
            bye is not None, 'BYE', [x['line'][:70] for x in byes], f'REFER BYE {r.status("leave")}')
    ident = tc_field(r.tc_of('connect'), 'MCPTT Session Identity')
    ident = ident.get('uri') if isinstance(ident, dict) else ident
    t.check(step, 'Request-URI the MCPTT session identity of the Refer-To', R('6.3.2.1.7/p1/6)a)'),
            bye is not None and bool(ident) and bye['target'].split(';')[0] == str(ident).split(';')[0]
            or (bye is not None and bye['target'] == ident), ident, bye and bye['target'])
    t.check(step, 'P-Asserted-Identity the PSI of the participating function', R('6.3.2.1.7/p1/6)b)'),
            bye is not None and any(f'sip:mcptt@{t.lab.domain}' in v for v in headers(bye, 'p-asserted-identity')),
            f'sip:mcptt@{t.lab.domain}', bye and headers(bye, 'p-asserted-identity'))
    t.check(step, 'the REFER\'s MCPTT-Info copied into the BYE', R('6.3.2.1.7/p1/6)c)'),
            bye is not None and 'mcpttinfo' in (bye.get('body') or ''), 'mcptt-info body', bye and header(bye, 'content-type'))
    ok = towards_controller(t, 'mcptt-part-1', 'BYE', begun, status=200)
    t.check(step, 'the 200 (OK) to the BYE received; the media plane released (the session back to not in use)',
            R('6.3.2.1.7/p2'), bye is not None and any(x['call_id'] == bye['call_id'] for x in ok), '200 (OK)',
            [x['line'] for x in ok])


@case('MP.session.111', 'Over the --pre-established --split lab: the terminating participating function\'s answers to '
      'the controlling function for a member with a pre-established session (TS 24.379 clauses 6.3.2.2.5.3, '
      '6.3.2.2.6.3, 6.3.2.2.2.2, 6.3.2.2.8.2) and the participating function\'s release of a session in a call '
      '(clause 8.4.2.2)')
def _(t):
    if not presplit_lab(t):
        return
    g = field_group(t)
    begun = time.time()
    psi = f'sip:mcptt@{t.lab.domain}'
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[g]), 'B': dict(user='probe-b', affiliate=[g])}, steps=[
        pre_invite('bpre', t, ua='B'),
        S.wait(1),
        S.group_call('call', g),
        S.floor_wait('b-connect', 'bpre', 'Connect', ua='B', timeout=6, since='dialog'),
        ack('b-connect-ack', 'bpre', ua='B'),
        S.wait(1),
        S.bye('bye', 'call'),
        S.floor_wait('b-disconnect', 'bpre', 'Disconnect', ua='B', timeout=5),
        ack('b-disconnect-ack', 'bpre', ua='B'),
        S.wait(1),
    ])
    part_ip = t.lab.address('mcptt-part-2')
    oks = [x for x in towards_controller(t, 'mcptt-part-2', 'INVITE', begun, status=200)
           if 'mcptt-pre-established' not in x['target']]
    # the 200 (OK) of part-2 to the controlling function's INVITE (not the one to B's session INVITE)
    pre_call = r.step('bpre').get('call_id')
    oks = [x for x in oks if x['call_id'] != pre_call]
    ok = oks[0] if oks else None
    answer = sdp(ok) if ok else None
    step = 'automatic commencement over B\'s session: mcptt-part-2\'s 200 (OK) to the controlling function'
    t.check(step, 'a 200 (OK) to the controlling function\'s INVITE', R('6.3.2.2.5.3/p1/2)', '6.3.2.2.5.3/p1/6)'),
            ok is not None, '200 (OK)', len(oks), f'Connect at B {r.tc_of("b-connect") is not None}')
    t.check(step, 'P-Answer-State "Unconfirmed"', R('6.3.2.2.5.3/p1/4)'),
            ok is not None and header(ok, 'p-answer-state').strip().lower() == 'unconfirmed', 'Unconfirmed',
            ok and header(ok, 'p-answer-state'))
    t.check(step, 'P-Asserted-Identity the PSI of the participating function', R('6.3.2.2.5.3/p1/5)'),
            ok is not None and any(psi in v for v in headers(ok, 'p-asserted-identity')), psi,
            ok and headers(ok, 'p-asserted-identity'))
    t.check(step, 'an SDP answer based on the session\'s SDP and the offer', R('6.3.2.2.5.3/p1/3)'),
            bool(answer) and 'AMR-WB' in answer, 'SDP answer AMR-WB', media_kinds(answer))
    t.check(step, 'the IP address of the participating function for the speech and the media-floor control entity',
            R('6.3.2.2.2.2/p1/1)', '6.3.2.2.2.2/p1/2)'), connection_address(answer) == part_ip, part_ip,
            connection_address(answer))
    kinds = media_kinds(answer)
    t.check(step, 'the port for the speech and the codec selected', R('6.3.2.2.2.2/p1/3)a)', '6.3.2.2.2.2/p1/3)b)'),
            any(k[0] == 'audio' and k[1] for k in kinds) and 'AMR-WB' in (answer or ''), 'm=audio <port> AMR-WB', kinds)
    f = sdp_fmtp(answer, 'MCPTT') if answer else None
    t.check(step, 'the control channel: its port, the offer\'s parameters as negotiated, mc_floor_ssrc',
            R('6.3.2.2.2.2/p1/4)a)', '6.3.2.2.2.2/p1/4)b)', '6.3.2.2.2.2/p1/4)c)'),
            any(k[0] == 'application' and k[1] for k in kinds) and bool(f) and 'mc_floor_ssrc' in f,
            'm=application <port>, mc_floor_ssrc', (kinds, f))
    byes = [x for x in towards_controller(t, 'mcptt-part-2', 'BYE', begun, status=200) if ok and x['call_id'] == ok['call_id']]
    t.check('the controlling function\'s BYE of B\'s leg', 'mcptt-part-2 answers 200 (OK); Disconnect to B over the '
            'session', R('6.3.2.2.8.2/p1/2)', '6.3.2.2.8.2/p1/1)'), bool(byes) and r.tc_of('b-disconnect') is not None,
            '200 (OK), Disconnect', (len(byes), r.tc_of('b-disconnect') is not None))

    # manual commencement: re-INVITE to B in its session, B's 180, 183 and 200 forwarded
    begun = time.time()
    r2 = t.run(uas={'A': dict(user='probe-a', affiliate=[g]),
                    'B': dict(user='probe-b', affiliate=[g], answer_mode='manual')}, steps=[
        pre_invite('bpre', t, ua='B'),
        S.wait(1),
        S.rules('B', dict(method='INVITE', status=200, sdp=True, count=1, delay=1.0, provisional=[180, 183])),
        S.group_call('call', g),
        S.expect('b-reinv', 'INVITE', ua='B', timeout=6),
        S.floor_wait('b-connect', 'bpre', 'Connect', ua='B', timeout=6, since='dialog'),
        ack('b-connect-ack', 'bpre', ua='B'),
        S.wait(1),
        S.bye('bye', 'call'),
        S.floor_wait('b-disconnect', 'bpre', 'Disconnect', ua='B', timeout=5),
        ack('b-disconnect-ack', 'bpre', ua='B'),
        S.wait(1),
    ])
    pre_call = r2.step('bpre').get('call_id')

    def answers(status):
        return [x for x in towards_controller(t, 'mcptt-part-2', 'INVITE', begun, status=status)
                if x['call_id'] != pre_call and 'mcptt-pre-established' not in x['target']]
    step = 'manual commencement over B\'s session: mcptt-part-2\'s responses to the controlling function'
    ringing, progress, ok = answers(180), answers(183), answers(200)
    t.check(step, 'B\'s 180 (Ringing) forwarded with P-Asserted-Identity the participating PSI',
            R('6.3.2.2.6.3/p2/1)', '6.3.2.2.6.3/p2/2)', '6.3.2.2.6.3/p2/3)'),
            bool(ringing) and any(psi in v for v in headers(ringing[0], 'p-asserted-identity')), f'180, PAI {psi}',
            [headers(x, 'p-asserted-identity') for x in ringing])
    t.check(step, 'B\'s 183 (Session Progress) forwarded with P-Asserted-Identity the participating PSI',
            R('6.3.2.2.6.3/p3/1)', '6.3.2.2.6.3/p3/2)', '6.3.2.2.6.3/p3/4)'),
            bool(progress) and any(psi in v for v in headers(progress[0], 'p-asserted-identity')), f'183, PAI {psi}',
            [headers(x, 'p-asserted-identity') for x in progress])
    o = ok[0] if ok else None
    t.check(step, 'the 200 (OK) with P-Asserted-Identity the participating PSI and an SDP answer based on B\'s',
            R('6.3.2.2.6.3/p4/3)', '6.3.2.2.6.3/p4/4)'),
            o is not None and any(psi in v for v in headers(o, 'p-asserted-identity')) and bool(sdp(o)),
            f'200, PAI {psi}, SDP', o and (headers(o, 'p-asserted-identity'), media_kinds(sdp(o))))

    # the participating function releases A's session during a call over it (clause 8.4.2.2)
    begun = time.time()
    a = t.lab.mcptt_id('probe-a')
    results = {}
    thread = threading.Thread(target=lambda: (time.sleep(9), results.update(
        release=part_command(t, 'mcptt-part-1', f'pre-session-release {a}'))), daemon=True)
    entry = entry_uri(g, group_info(t, 'probe-a', g))
    thread.start()
    r3 = t.run(uas={'A': dict(user='probe-a', affiliate=[g]), 'B': dict(user='probe-b', affiliate=[g])}, steps=[
        pre_invite('pre', t),
        S.wait(1),
        pre_refer('refer', 'pre', [entry]),
        S.floor_wait('connect', 'pre', 'Connect', timeout=6, since='dialog'),
        ack('connect-ack', 'pre'),
        S.expect('a-bye', 'BYE', ua='A', timeout=15),
        S.wait(1),
    ])
    thread.join(5)
    invites = own_invites(t, 'mcptt-part-1', begun)
    call = invites[0] if invites else None
    byes = [x for x in towards_controller(t, 'mcptt-part-1', 'BYE', begun) if call and x['call_id'] == call['call_id']]
    bye = byes[0] if byes else None
    a_bye = r3.received('a-bye')
    pre_call = r3.step('pre').get('call_id')
    client_byes = [x for x in towards_controller(t, 'mcptt-part-1', 'BYE', begun) if x['call_id'] == pre_call]
    client_bye = client_byes[0] if client_byes else None
    step = 'operator pre-session-release at mcptt-part-1 while A\'s session carries a call'
    t.check(step, 'a SIP BYE to the controlling function for the call over the session',
            R('8.4.2.2/p1/1)b)', '8.4.2.2/p1/1)e)'), bye is not None, 'BYE to the controlling function',
            bye and bye['line'][:70], f'command {results}')
    t.check(step, 'the call over the session released first: the BYE to the controlling function before the BYE in '
            'the session\'s dialog (both captured at mcptt-part-1)', R('8.4.2.2/p1/1)'),
            bye is not None and client_bye is not None and bye['time'] < client_bye['time'],
            'BYE to the controlling function, then BYE to A', (bye and bye['time'], client_bye and client_bye['time']))
    t.check(step, 'its Request-URI the MCPTT session identity', R('8.4.2.2/p1/1)c)'),
            bye is not None and 'mcptt-session' in bye['target'] or (bye is not None and bye['target'] != psi),
            'the session identity', bye and bye['target'])
    t.check(step, 'P-Asserted-Identity the PSI of the participating function', R('8.4.2.2/p1/1)d)'),
            bye is not None and any(psi in v for v in headers(bye, 'p-asserted-identity')), psi,
            bye and headers(bye, 'p-asserted-identity'))
    ok = towards_controller(t, 'mcptt-part-1', 'BYE', begun, status=200)
    ok_call = [x for x in ok if bye is not None and x['call_id'] == bye['call_id']]
    t.check(step, 'the 200 (OK) to that BYE received; then the BYE to the client in the session\'s dialog',
            R('8.4.2.2/p1/1)f)', '8.4.2.2/p1/2)'),
            bool(ok_call) and client_bye is not None and ok_call[0]['time'] <= client_bye['time'],
            '200 (OK) of the controlling function, then BYE to A',
            (ok_call and ok_call[0]['time'], client_bye and client_bye['time']))


# ------------------------------------------------------------------------------
# Resource sharing by the SIP core (lab: prepare --pre-established, then mcv_lab.py sip-core: mcptt.resource_sharing
# "sip-core"). The lab's SIP core sends a third-party REGISTER without a registration token: the crafted UA S plays the
# S-CSCF and sends its own straight to mcptt-server (TS 24.229 clause 5.4.1.7: the client's REGISTER as message/sip,
# with "Resource-Share: supported"; the UE's "+g.3gpp.registration-token" in the Contact).
SHARE = re.compile(r'media-sharing\s*;(?P<params>.*)', re.I | re.S)


def share_params(value):
    """{'origin': ..., 'timestamp': ..., 'rules': [(key, directionality), ...]} of a Resource-Share value."""
    m = SHARE.match((value or '').strip())
    if not m:
        return None
    out = {}
    for name, val in re.findall(r'(\w+)\s*=\s*("[^"]*"|[^;]*)', m.group('params')):
        out[name.lower()] = val.strip().strip('"')
    rules = []
    for rule in (out.get('rules') or '').split(','):
        if rule.strip():
            parts = rule.strip().split(':')
            rules.append((parts[0], parts[-1]))
    out['rules'] = rules
    return out


@case('MP.session.116', 'REFERs over a pre-established session the participating function refuses itself (403 with '
      'warning 145, 107; the emergency validation): the REFER\'s final response, no Connect or Disconnect, the session '
      'free for the next call; a refusal by the controlling function: 200 (OK) to the REFER, then a Disconnect')
def _(t):
    if not pre_lab(t):
        return
    g = field_group(t)
    b, n = t.lab.mcptt_id('probe-b'), t.lab.mcptt_id('probe-n')
    private = S.info('private', client_id=client_id(t, 'probe-a'))
    n_private = S.info('private', client_id=client_id(t, 'probe-n'))
    n_emergency = group_info(t, 'probe-n', g, extra=S.flag('emergency-ind', True) + S.flag('alert-ind', False))
    server_command(t, f'priority-reset {g}')
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[g]), 'B': dict(user='probe-b', affiliate=[g]),
                   'N': dict(user='probe-n', affiliate=[g])}, steps=[
        pre_invite('a-pre', t), pre_invite('n-pre', t, ua='N'),
        S.wait(1),
        # no resource list behind the Refer-To cid URL
        pre_refer('a-nocid', 'a-pre', [entry_uri(b, private)], headers={'Refer-To': '<cid:missing@probe>'}),
        S.wait(0.5),
        # probe-n has no <allow-private-call>
        pre_refer('n-priv', 'n-pre', [entry_uri(b, n_private)], ua='N'),
        S.wait(0.5),
        # probe-n has no emergency right
        pre_refer('n-em', 'n-pre', [entry_uri(g, n_emergency)], ua='N'),
        S.wait(1),
        # A calls probe-n, who may not be called in a private call: the controlling function's refusal (127)
        pre_refer('a-to-n', 'a-pre', [entry_uri(n, private)]),
        S.floor_wait('a-to-n-disc', 'a-pre', 'Disconnect', timeout=5, since='dialog'),
        S.wait(1),
        # the sessions are free: A's private call to B, N's group call
        pre_refer('a-priv', 'a-pre', [entry_uri(b, private)]),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5),
        S.floor_wait('a-connect', 'a-pre', 'Connect', timeout=5),
        ack('a-connect-ack', 'a-pre'),
        S.wait(1),
        refer_bye('a-leave', 'a-pre', '{{tcf:a-connect:MCPTT Session Identity}}'),
        S.wait(1),
        pre_refer('n-group', 'n-pre', [entry_uri(g, group_info(t, 'probe-n', g))], ua='N'),
        S.floor_wait('n-connect', 'n-pre', 'Connect', ua='N', timeout=5),
        ack('n-connect-ack', 'n-pre', ua='N'),
        S.wait(1),
        refer_bye('n-leave', 'n-pre', '{{tcf:n-connect:MCPTT Session Identity}}', ua='N'),
        S.wait(1),
    ])
    server_command(t, f'priority-reset {g}')

    def refused(step, title, refs, status, code=None, ua='A'):
        final = r.final(step)
        sent = r.sent(step)
        after = sent['time'] if sent else 0.0
        warned = [c for c, _ in mc_warnings(final)]
        t.check(title, f'the REFER refused: {status}' + (f' with warning {code}' if code else ''), refs,
                r.status(step) == status and (code is None or code in warned), f'{status} {code or ""}'.strip(),
                show(final))
        soon = [e.get('msg') for e in r.tc(ua=ua, after=after) if e['t'] < after + 0.5
                and e.get('msg') in ('Connect', 'Disconnect')]
        t.check(title, 'no Connect or Disconnect over the session for it (the REFER\'s final response told the client)',
                refs, r.status(step) == status and not soon, 'none', soon)

    refused('a-nocid', 'REFER whose Refer-To cid URL names no resource list of the REFER',
            R('11.1.1.3.1.2/p2/4)'), 403, 145)
    refused('n-priv', 'private call REFER of probe-n (no <allow-private-call>)', R('11.1.1.3.1.2/p2/9)'), 403, 107,
            ua='N')
    refused('n-em', 'emergency group call REFER of probe-n (not authorised: clause 6.3.2.1.8.3)',
            R('10.1.1.3.1.2/p2/7)', '10.1.1.3.1.2/p2/8)*1'), 403, ua='N')
    step = 'A\'s private call REFER to probe-n (not callable in private calls: the controlling function refuses it)'
    t.check(step, 'the REFER answered 200 (OK), the refusal a Disconnect over the session (TS 24.380 9.3.2.4.11)',
            'TS 24.380 9.3.2.4.11', r.status('a-to-n') == 200 and r.tc_of('a-to-n-disc') is not None,
            '200, Disconnect', (show(r.final('a-to-n')), r.tc_of('a-to-n-disc') is not None))
    final, inv = r.final('a-priv'), r.received('b-inv')
    step = 'A\'s private call REFER to probe-b after the refusals'
    t.check(step, 'the session is free again: the call set up (INVITE at B, Connect over the session)',
            R('11.1.1.3.1.2/p2/14)', '11.1.1.3.1.2/p2/15)#2'), r.status('a-priv') == 200 and inv is not None and r.tc_of('a-connect') is not None,
            '200, INVITE, Connect', (show(final), inv is not None, r.tc_of('a-connect') is not None))
    t.check('probe-n\'s group call REFER after its two refused REFERs', 'the session is free again: Connect',
            R('10.1.1.3.1.2/p2/13)', '10.1.1.3.1.2/p2/14)'), r.status('n-group') == 200 and r.tc_of('n-connect') is not None, '200, Connect',
            (show(r.final('n-group')), r.tc_of('n-connect') is not None))


@case('MP.session.160', 'Resource sharing by the SIP core (mcptt.resource_sharing "sip-core"): the Resource-Share of '
      'the 200 (OK) to a pre-established session and of the INVITE with Replaces of an emergency call over it')
def _(t):
    if not pre_lab(t):
        return
    server = json.loads((t.lab.directory / 'generated/mcptt-server.json').read_text())
    if server['mcptt'].get('resource_sharing') != 'sip-core':
        t.check('lab', 'the pre-established lab with resource sharing "sip-core" (mcv_lab.py sip-core)', '', 'na',
                'sip-core', server['mcptt'].get('resource_sharing'), 'not this lab')
        return
    d = t.lab.domain
    g = field_group(t)
    # the lab's SIP core (mcv_lab.py sip-core) gives probe-a the registration token tok-probe-a in its third-party
    # REGISTER, with "Resource-Share: supported" in the UE's REGISTER it carries
    token = 'tok-probe-a'
    caps = {'Feature-Caps': f'*;+g.3gpp.registration-token="{token}"'}
    server_command(t, f'priority-reset {g}')
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[g]), 'B': dict(user='probe-b', affiliate=[g])}, steps=[
        pre_invite('pre-wrong', t, headers={'Feature-Caps': '*;+g.3gpp.registration-token="other"'}),
        pre_invite('pre', t, headers=caps),
        S.wait(1),
        S.invite('em', S.info('prearranged', g, extra=S.flag('emergency-ind', True) + S.flag('alert-ind', False)),
                 ua='B', headers={'Resource-Priority': t.lab.resource_priority('emergency') or 'mcpttp.15'}),
        S.expect('a-em', 'INVITE', ua='A', timeout=5, match=r'(?mi)^Replaces:'),
        S.wait(1),
        S.bye('em-bye', 'em', ua='B'),
        S.wait(1),
        S.bye('bye', 'pre'),
        S.wait(0.5),
    ])
    server_command(t, f'priority-reset {g}')
    wrong = r.final('pre-wrong')
    t.check('pre-established session INVITE whose Feature-Caps names another registration token',
            'refused 403 with warning 100 (no binding of the MCPTT ID to that UE)', R('8.2.2/p1/3)', '8.2.2/p1/5)'),
            r.status('pre-wrong') == 403 and 100 in [c for c, _ in mc_warnings(wrong)], '403, 100', show(wrong))
    final = r.final('pre')
    share = share_params(header(final, 'Resource-Share')) if final else None
    answer = sdp_of(final) or ''
    lines = [line.split()[0][2:] for line in answer.splitlines() if line.startswith('m=')]
    step = 'pre-established session INVITE with the registration token in its Feature-Caps (resource sharing "sip-core")'
    t.check(step, 'accepted: 200 (OK)', R('8.1A/p2'), r.status('pre') == 200, 200, show(final))
    t.check(step, 'a Resource-Share header field with the value "media-sharing"', R('8.2.2/p1/9)d)A)'),
            share is not None, 'media-sharing;...', header(final, 'Resource-Share') if final else None)
    t.check(step, 'origin "session-initiator"', R('8.2.2/p1/9)d)B)'), (share or {}).get('origin') == 'session-initiator',
            'session-initiator', (share or {}).get('origin'))
    t.check(step, 'a "timestamp" parameter', R('8.2.2/p1/9)d)C)'), bool((share or {}).get('timestamp')), 'timestamp',
            (share or {}).get('timestamp'))
    rules = (share or {}).get('rules') or []
    t.check(step, 'a "rules" parameter, one rule per m-line of the SDP in their order', R('8.2.2/p1/9)d)D)'),
            bool(rules) and len(rules) == len(lines), f'{len(lines)} rules ({lines})', rules)
    t.check(step, 'each rule with a new-sharing-key part', R('8.2.2/p1/9)d)D)-1'),
            bool(rules) and all(k for k, _ in rules), 'a key per rule', rules)
    t.check(step, 'each rule with a directionality part', R('8.2.2/p1/9)d)D)-2'),
            bool(rules) and all(dr in ('UL', 'DL', 'UL-DL', 'none') for _, dr in rules), 'UL / DL / UL-DL', rules)
    inv = r.received('a-em')
    share2 = share_params(header(inv, 'Resource-Share')) if inv else None
    rules2 = (share2 or {}).get('rules') or []
    step = 'probe-b\'s emergency group call to probe-a, who has the session: an INVITE with Replaces naming it'
    t.check(step, 'a Resource-Share header field with the value "media-sharing"', R('6.3.2.2.6.3/p1/1)+2a)iii)',
                                                                                     '6.3.2.2.6.3/p1/1)+2a)iii)A)'),
            share2 is not None, 'media-sharing;...', header(inv, 'Resource-Share') if inv else 'no INVITE with Replaces')
    t.check(step, 'origin "session-receiver"', R('6.3.2.2.6.3/p1/1)+2a)iii)B)'),
            (share2 or {}).get('origin') == 'session-receiver', 'session-receiver', (share2 or {}).get('origin'))
    t.check(step, 'a "timestamp" parameter', R('6.3.2.2.6.3/p1/1)+2a)iii)C)'), bool((share2 or {}).get('timestamp')),
            'timestamp', (share2 or {}).get('timestamp'))
    t.check(step, 'a "rules" parameter, one rule per m-line of the offer', R('6.3.2.2.6.3/p1/1)+2a)iii)D)'),
            bool(rules2) and len(rules2) == len([x for x in (sdp_of(inv) or '').splitlines() if x.startswith('m=')]),
            'a rule per m-line', rules2)
    t.check(step, 'each rule\'s new-sharing-key the key of the session\'s bearer (the 200 (OK) to its INVITE)',
            R('6.3.2.2.6.3/p1/1)+2a)iii)D)-1'), bool(rules2) and [k for k, _ in rules2] == [k for k, _ in rules],
            [k for k, _ in rules], [k for k, _ in rules2])
    t.check(step, 'each rule with the directionality of the session\'s bearer', R('6.3.2.2.6.3/p1/1)+2a)iii)D)-2'),
            bool(rules2) and [dr for _, dr in rules2] == [dr for _, dr in rules], [dr for _, dr in rules],
            [dr for _, dr in rules2])


# ------------------------------------------------------------------------------
@case('MP.session.161', 'No media port left (50 per server, pre-established sessions included): 500 with '
      'Retry-After for private and ambient listening calls at the callee\'s and at the caller\'s leg')
def _(t):
    if not pre_lab(t):
        return
    from mcp_cases_calls import ambient_call
    b = t.lab.mcptt_id('probe-b')
    fill = [pre_invite(f'fill-{k}', t, timeout=4) for k in range(52)]

    def run():
        return t.run(uas={'A': 'probe-a', 'B': 'probe-b', 'C': 'probe-c'}, steps=fill + [
            S.wait(0.5),
            S.bye('free-1', 'fill-0'),
            S.wait(0.5),
            # one port left: the caller's leg takes it, the callee's leg has none (terminating side)
            S.private_call('t-private', b, ua='C', timeout=4),
            ambient_call('t-ambient', b, ua='C', timeout=4),
            # no port left (the free one taken by another session of A): the caller's leg has none
            pre_invite('last', t, timeout=4),
            S.private_call('o-private', b, ua='C', timeout=4),
            ambient_call('o-ambient', b, ua='C', timeout=4),
            S.wait(0.5),
        ], timeout=400)
    r = run()
    statuses = [r.status(f'fill-{k}') for k in range(52)]
    accepted = sum(1 for s in statuses if s == 200)
    full = 500 in statuses
    note = (f'probe-a\'s pre-established sessions: {accepted} accepted, then {statuses.count(500)} refused 500 '
            f'(statuses {statuses}); fill-0 released, so one port is left for the "t-" calls; "last" takes it')
    t.check('setup', 'probe-a\'s pre-established sessions fill the media ports (a 500 once none is left)',
            'TS 24.379 8.2.2', full and r.status('free-1') == 200 and accepted >= 40, 'sessions up to the limit, then 500',
            f'{accepted} accepted; free-1 {r.status("free-1")}', note)

    def busy(name):
        final = r.final(name)
        return r.status(name) == 500 and bool(header(final, 'Retry-After')) if final else False
    for name, row, what in (
            ('t-private', '11.1.1.3.2/p3/1)', 'a private call, one port left (the callee\'s leg finds none)'),
            ('t-ambient', '11.1.6.3.2.1/p1/1)', 'an ambient listening call, one port left (the callee\'s leg)'),
            ('o-private', '11.1.1.3.1.1/p1/2)', 'a private call, no port left (the caller\'s leg finds none)'),
            ('o-ambient', '11.1.6.3.1.1/p1/1)', 'an ambient listening call, no port left (the caller\'s leg)')):
        # (a REFER over a pre-established session, 11.1.1.3.1.2 p2 1), is not among them: its call takes the
        # session's own ports, so the participating function lacks none and accepts it with 200)
        final = r.final(name)
        t.check(what, '500 (Server Internal Error) with a Retry-After header field', R(row), busy(name),
                '500, Retry-After', f'{r.status(name)} Retry-After {header(final, "Retry-After") if final else None}',
                f'"last" session: {r.status("last")}')
    refused = next((f'fill-{k}' for k in range(52) if r.status(f'fill-{k}') == 500), None)
    t.check('a pre-established session INVITE once no media port is left',
            '500 (Server Internal Error) with a Retry-After header field', R('8.2.2/p1/7)'),
            refused is not None and busy(refused), '500, Retry-After',
            refused and f'{r.status(refused)} Retry-After {header(r.final(refused), "Retry-After")}')


@case('MP.session.162', 'Pre-established lab with overload limits (mcv_lab.py overload: one call in progress): REFERs '
      'for a private, a prearranged and a chat group call over probe-a\'s session while a call is up are refused 500 '
      'with Retry-After (TS 24.379 clauses 11.1.1.3.1.2 p2 1), 10.1.1.3.1.2 p2 1), 10.1.2.3.2.1 p2 1))')
def _(t):
    if not pre_lab(t):
        return
    cfg = json.loads((t.lab.directory / 'generated/mcptt-server.json').read_text())
    if not (cfg.get('mcptt') or {}).get('overload'):
        t.check('lab', 'the case needs the pre-established lab with overload limits (mcv_lab.py overload)', '', 'na',
                'overload', 'none')
        return
    g, chat = field_group(t), f'sip:ptt-chat@{t.lab.domain}'
    b = t.lab.mcptt_id('probe-b')
    cid = client_id(t, 'probe-a')
    r = t.run(uas={'A': 'probe-a', 'B': dict(user='probe-b', affiliate=[g]), 'C': dict(user='probe-c', affiliate=[g])},
              steps=[
        pre_invite('pre', t),
        S.wait(1.2),
        S.group_call('call', g, ua='B'),
        S.expect('c-inv', 'INVITE', ua='C', timeout=5),
        S.wait(1.2),
        pre_refer('priv', 'pre', [entry_uri(b, S.info('private', client_id=cid))]),
        S.wait(1.2),
        pre_refer('grp', 'pre', [entry_uri(g, group_info(t, 'probe-a', g))]),
        S.wait(1.2),
        pre_refer('chat', 'pre', [entry_uri(chat, S.info('chat', chat, client_id=cid))]),
        S.wait(1.2),
        S.bye('bye', 'call', ua='B'),
        S.wait(1),
    ])
    t.check('setup', 'plumbing: probe-a\'s pre-established session (200) and probe-b\'s group call (200) up',
            'TS 24.379 8.2.2', r.status('pre') == 200 and r.status('call') == 200, '200, 200',
            (show(r.final('pre')), show(r.final('call'))))
    for name, row, what in (('priv', '11.1.1.3.1.2/p2/1)', 'a private call REFER'),
                            ('grp', '10.1.1.3.1.2/p2/1)', 'a prearranged group call REFER'),
                            ('chat', '10.1.2.3.2.1/p2/1)', 'a chat group call REFER')):
        final = r.final(name)
        t.check(f'{what} over the session while the one allowed call is up (risk of congestion)',
                '500 (Server Internal Error) with a Retry-After header field, the rest of the steps not done',
                R(row), r.status(name) == 500 and bool(final and header(final, 'Retry-After')), '500, Retry-After',
                f'{r.status(name)} Retry-After {header(final, "Retry-After") if final else None}')


# ------------------------------------------------------------------------------
PRESPLIT_LOCATION = ('<?xml version="1.0" encoding="UTF-8"?><location-info xmlns="urn:3gpp:ns:mcpttLocationInfo:1.0">'
                     '<Report ReportType="NonEmergency"><CurrentLocation><CurrentCoordinate><longitude type="Normal">'
                     '<threebytes>91169</threebytes></longitude><latitude type="Normal"><threebytes>4473924'
                     '</threebytes></latitude></CurrentCoordinate></CurrentLocation></Report></location-info>')


def controller_psi(t, part='mcptt-part-1'):
    """The PSI of the controlling function a participating server of the split lab sends its calls to."""
    cfg = json.loads((t.lab.directory / f'generated/{part}.json').read_text())['mcptt']
    servers = cfg.get('servers', {})
    ctl = servers.get(cfg.get('controller')) or next((s for s in servers.values() if s.get('controlling')), {})
    return ctl.get('service_uri')


@case('MP.session.112', 'Over the --pre-established --split lab: private and emergency private calls REFERred over '
      'probe-a\'s session (TS 24.379 clause 11.1.1.3.1.2): the INVITE of mcptt-part-1 to the controlling function, '
      'the responses kept from the client, the re-INVITE of the emergency call, an upgrade re-INVITE in the session '
      '(clause 11.1.1.3.1.3)')
def _(t):
    if not presplit_lab(t):
        return
    from mcv_probe import MCPTT_LOCATION_INFO
    a, b = t.lab.mcptt_id('probe-a'), t.lab.mcptt_id('probe-b')
    begun = time.time()
    rp_normal = t.lab.resource_priority('normal') or 'mcpttp.0'
    rp_em = t.lab.resource_priority('emergency') or 'mcpttp.15'
    private = S.info('private', client_id=client_id(t, 'probe-a'))
    em = S.info('private', client_id=client_id(t, 'probe-a'), extra=S.flag('emergency-ind', True))
    r = t.run(uas={'A': 'probe-a', 'B': 'probe-b'}, steps=[
        # the session with an implicit floor request (clause 6.4): the REFERs' location goes on (step 19b)
        pre_invite('pre', t, sdp={'fmtp': 'mc_floor_ssrc={{tc_ssrc}};mc_queueing;mc_implicit_request'}),
        S.wait(1),
        pre_refer('refer', 'pre', [entry_uri(b, private, extra_headers=[('Priv-Answer-Mode', 'Manual')])],
                  extra_parts=[(MCPTT_LOCATION_INFO, PRESPLIT_LOCATION)], headers={'Resource-Priority': rp_normal}),
        S.expect('b-inv', 'INVITE', ua='B', timeout=6),
        S.floor_wait('connect', 'pre', 'Connect', timeout=6, since='dialog'),
        ack('connect-ack', 'pre'),
        S.wait(1),
        # an upgrade to an emergency private call by probe-a, a re-INVITE in its session's dialog (11.1.1.3.1.3)
        S.reinvite('up', 'pre', parts=[[MCPTT_INFO, em]], headers={'Resource-Priority': rp_em}, timeout=6),
        S.wait(1),
        refer_bye('leave', 'pre', '{{tcf:connect:MCPTT Session Identity}}'),
        S.expect('b-bye', 'BYE', ua='B', timeout=5),
        S.wait(1),
        # an emergency private call: after the 200 (OK) a re-INVITE to probe-a in its session (6.3.2.1.8.6)
        pre_refer('erefer', 'pre', [entry_uri(b, em)], headers={'Resource-Priority': rp_em}),
        S.expect('b-inv2', 'INVITE', ua='B', timeout=6),
        S.expect('a-reinv', 'INVITE', ua='A', timeout=6, match=r'emergency-ind'),
        S.floor_wait('connect2', 'pre', 'Connect', timeout=6),
        ack('connect2-ack', 'pre'),
        S.wait(1),
        # cancelled before probe-a leaves: a release alone keeps the in-progress emergency private call state of
        # probe-a and probe-b (annex G.9), which would make the private calls of the later cases emergency calls
        S.reinvite('cancel', 'pre', parts=[[MCPTT_INFO, S.info('private', client_id=client_id(t, 'probe-a'),
                                                                extra=S.flag('emergency-ind', False))]],
                   headers={'Resource-Priority': t.lab.resource_priority('normal') or 'mcpttp.0'}, timeout=6),
        S.wait(1),
        refer_bye('leave2', 'pre', '{{tcf:connect2:MCPTT Session Identity}}'),
        S.wait(1.5),
    ])
    ctl = controller_psi(t)
    invites = own_invites(t, 'mcptt-part-1', begun)
    m = invites[0] if invites else None
    info = part(m, MCPTT_INFO) if m else None
    step = 'probe-a\'s private call REFER (Priv-Answer-Mode Manual in the entry, Resource-Priority, location-info)'
    t.check(step, 'the INVITE of mcptt-part-1 to the controlling function: Request-URI its PSI', R('11.1.1.3.1.2/p2/17)'),
            m is not None and bool(ctl) and m['target'].split(';')[0] == ctl, ctl, m and m['target'],
            f'REFER {show(r.final("refer"))}')
    t.check(step, '<mcptt-calling-user-id> the MCPTT ID bound to the REFER\'s P-Asserted-Identity',
            R('11.1.1.3.1.2/p2/2)'), bool(info) and xml_text(info, 'mcptt-calling-user-id') == a, a,
            info and xml_text(info, 'mcptt-calling-user-id'))
    t.check(step, 'the entry\'s Priv-Answer-Mode "Manual" copied into the INVITE', R('11.1.1.3.1.2/p2/18)a)'),
            m is not None and header(m, 'priv-answer-mode').strip().lower() == 'manual', 'Manual',
            m and header(m, 'priv-answer-mode'))
    t.check(step, 'the REFER\'s Resource-Priority in the INVITE', R('11.1.1.3.1.2/p2/19)'),
            m is not None and rp_normal in header(m, 'resource-priority'), rp_normal, m and header(m, 'resource-priority'))
    t.check(step, 'the REFER\'s location-info copied into the INVITE', R('11.1.1.3.1.2/p2/19b)*1'),
            m is not None and 'location-info' in (m.get('body') or ''), MCPTT_LOCATION_INFO,
            m and header(m, 'content-type'))
    provisional = [x for x in r.messages if x['dir'] == 'in' and x['ua'] == 'A' and not x['request']
                   and 100 < (x.get('status') or 0) < 200]
    t.check(step, 'the provisional responses of the controlling function not forwarded to probe-a',
            R('11.1.1.3.1.2/p3/1)'), m is not None and not provisional, 'none at probe-a',
            [x['line'][:40] for x in provisional])
    # the upgrade re-INVITE in the session: part-1's re-INVITE to the controlling function and its answer to A
    ups = [x for x in towards_controller(t, 'mcptt-part-1', 'INVITE', begun)
           if m is not None and x['call_id'] == m['call_id'] and ';tag=' in header(x, 'to')]
    up = ups[0] if ups else None
    offer = sdp(up) if up else None
    step = 'probe-a\'s upgrade re-INVITE within its pre-established session'
    t.check(step, 'mcptt-part-1\'s re-INVITE to the controlling function: an SDP offer from the session\'s negotiated '
            'SDP (6.3.2.1.1.2)', R('11.1.1.3.1.3/p2/8)'),
            bool(offer) and 'AMR-WB' in offer and connection_address(offer) == t.lab.address('mcptt-part-1'),
            f'AMR-WB at {t.lab.address("mcptt-part-1")}', offer and connection_address(offer),
            f'up {show(r.final("up"))}, {len(ups)} re-INVITE(s)')
    answer = sdp_of(r.final('up'))
    t.check(step, 'the 200 (OK) to probe-a within the session: an SDP answer from the session\'s negotiated SDP',
            R('11.1.1.3.1.3/p3/3)'), r.status('up') == 200 and bool(answer) and 'AMR-WB' in answer,
            '200 with AMR-WB answer', show(r.final('up')))
    re_ = r.received('a-reinv')
    step = 'probe-a\'s emergency private call REFER'
    t.check(step, 'after the 200 (OK) of the controlling function a re-INVITE to probe-a within its pre-established '
            'session (6.3.2.1.8.6)', R('11.1.1.3.1.2/p4/2)a)', '11.1.1.3.1.2/p4/2)b)'),
            re_ is not None and re_['call_id'] == r.step('pre').get('call_id'), 're-INVITE in the session\'s dialog',
            re_ and re_['line'][:60], f'REFER {show(r.final("erefer"))}')



@case('MP.session.117', 'Over the --pre-established --split lab: an imminent peril chat call REFERred over probe-a\'s '
      'session while the chat group is in emergency: the controlling function\'s 200 (OK) with warning 149 and its '
      'INFO, answered 200 by mcptt-part-1, then a re-INVITE to probe-a in its session (TS 24.379 clause 10.1.2.3.2.1 '
      'p6)')
def _(t):
    # MP-CHT-2: the participating server answers the controlling server's INFO itself and sends the client the
    # re-INVITE of clause 6.3.2.1.8.5 (it passed the INFO on into the session's dialog before).
    if not presplit_lab(t):
        return
    from mcp_cases_group import server_command
    chat = f'sip:ptt-chat@{t.lab.domain}'
    rp_em = t.lab.resource_priority('emergency') or 'mcpttp.15'
    em = S.flag('emergency-ind', True) + S.flag('alert-ind', False)
    imminent = S.flag('imminentperil-ind', True)
    begun = time.time()
    # probe-a is not affiliated to ptt-chat (an emergency chat call invites the affiliated members): its REFER
    # affiliates it implicitly
    r = t.run(uas={'A': 'probe-a', 'B': dict(user='probe-b', affiliate=[chat])}, steps=[
        pre_invite('pre', t),
        S.wait(1),
        S.invite('b-em', S.info('chat', chat, extra=em), ua='B', headers={'Resource-Priority': rp_em}),
        S.wait(1),
        pre_refer('refer', 'pre', [entry_uri(chat, S.info('chat', chat, client_id=client_id(t, 'probe-a'),
                                                          extra=imminent))],
                  headers={'Resource-Priority': rp_em}),
        S.floor_wait('connect', 'pre', 'Connect', timeout=6, since='dialog'),
        ack('connect-ack', 'pre'),
        S.expect('a-reinv', 'INVITE', ua='A', timeout=6, match=r'emergency-ind'),
        S.wait(1),
        refer_bye('leave', 'pre', '{{tcf:connect:MCPTT Session Identity}}'),
        S.wait(1),
        S.bye('b-end', 'b-em', ua='B'),
        S.wait(1),
    ])
    server_command(t, f'priority-reset {chat}')
    step = 'probe-a REFERs an imminent peril chat call over its session while ptt-chat is in emergency'
    t.check(step, 'plumbing: probe-b\'s emergency chat call (200) and the REFER (200, Connect)', 'TS 24.379 10.1.2.3.2.1',
            r.status('b-em') == 200 and r.status('refer') == 200 and r.tc_of('connect') is not None, '200, 200, Connect',
            (show(r.final('b-em')), show(r.final('refer')), r.tc_of('connect') is not None))
    oks = towards_controller(t, 'mcptt-part-1', 'INFO', begun, status=200)
    infos = towards_controller(t, 'mcptt-part-1', 'INFO', begun)
    at_client = [x for x in r.messages if x['ua'] == 'A' and x['dir'] == 'in' and x['request'] and x['method'] == 'INFO']
    t.check(step, 'mcptt-part-1 answers the controlling function\'s INFO with 200 (OK) itself, the client gets no INFO',
            R('10.1.2.3.2.1/p6/1)'), bool(oks) and not at_client, '200 to INFO, none at probe-a',
            (len(infos), len(oks), len(at_client)))
    m = r.received('a-reinv')
    t.check(step, 'a re-INVITE to probe-a in its pre-established session\'s dialog (clause 6.3.2.1.8.5), with the '
            'indicators of the INFO', R('10.1.2.3.2.1/p6/2)', '10.1.2.3.2.1/p6/3)'),
            m is not None and m['call_id'] == r.step('pre').get('call_id'), 're-INVITE in the session dialog',
            m and m['line'][:60])


@case('MP.session.113', 'Over the --pre-established --split lab: an ambient listening call REFERred over probe-a\'s '
      'session to probe-b, who has its own session at mcptt-part-2 (TS 24.379 clauses 11.1.6.3.1.4, 11.1.6.3.2.3, '
      '11.1.3.2.2.2)')
def _(t):
    if not presplit_lab(t):
        return
    from mcv_probe import MCPTT_LOCATION_INFO
    from mcp_cases_calls import anyext
    a, b = t.lab.mcptt_id('probe-a'), t.lab.mcptt_id('probe-b')
    begun = time.time()
    amb = S.info('ambient-listening', client_id=client_id(t, 'probe-a'),
                 extra=anyext('<ambient-listening-type>remote-init</ambient-listening-type>'))
    r = t.run(uas={'A': 'probe-a', 'B': 'probe-b'}, steps=[
        pre_invite('bpre', t, ua='B'),
        pre_invite('pre', t, sdp={'fmtp': 'mc_floor_ssrc={{tc_ssrc}};mc_queueing;mc_implicit_request'}),
        S.wait(1),
        # the listener's entry SDP receives the speech only (a remotely initiated call, clause 11.1.6.2.1.1)
        pre_refer('amb', 'pre', [entry_uri(b, amb, session_sdp(t.lab.address('probe'), media_base('probe-a'), True,
                                                                'recvonly'))],
                  extra_parts=[(MCPTT_LOCATION_INFO, PRESPLIT_LOCATION)]),
        S.floor_wait('b-connect', 'bpre', 'Connect', ua='B', timeout=6, since='dialog'),
        ack('b-connect-ack', 'bpre', ua='B'),
        S.floor_wait('connect', 'pre', 'Connect', timeout=6, since='dialog'),
        ack('connect-ack', 'pre'),
        S.wait(1),
        refer_bye('leave', 'pre', '{{tcf:connect:MCPTT Session Identity}}'),
        S.wait(1.5),
        # a private call over both sessions (no Priv-Answer-Mode, so over probe-b's session too), released by probe-a:
        # the controlling function's BYE to mcptt-part-2 (clause 11.1.4.3.2.2 with clause 11.1.3.2.2.2)
        pre_refer('priv', 'pre', [entry_uri(b, S.info('private', client_id=client_id(t, 'probe-a')))]),
        S.floor_wait('b-connect2', 'bpre', 'Connect', ua='B', timeout=6),
        ack('b-connect2-ack', 'bpre', ua='B'),
        S.floor_wait('connect2', 'pre', 'Connect', timeout=6),
        ack('connect2-ack', 'pre'),
        S.wait(1),
        refer_bye('leave2', 'pre', '{{tcf:connect2:MCPTT Session Identity}}'),
        S.floor_wait('b-disconnect', 'bpre', 'Disconnect', ua='B', timeout=5),
        ack('b-disconnect-ack', 'bpre', ua='B'),
        S.wait(1),
    ])
    ctl = controller_psi(t)
    invites = own_invites(t, 'mcptt-part-1', begun)
    m = invites[0] if invites else None
    info = part(m, MCPTT_INFO) if m else None
    step = 'probe-a\'s ambient listening call REFER (location-info)'
    t.check(step, 'the INVITE of mcptt-part-1 to the controlling function: Request-URI its PSI',
            R('11.1.6.3.1.4/p2/18)'), m is not None and bool(ctl) and m['target'].split(';')[0] == ctl, ctl,
            m and m['target'], f'REFER {show(r.final("amb"))}')
    t.check(step, '<mcptt-calling-user-id> the MCPTT ID bound to the REFER\'s P-Asserted-Identity',
            R('11.1.6.3.1.4/p2/2)'), bool(info) and xml_text(info, 'mcptt-calling-user-id') == a, a,
            info and xml_text(info, 'mcptt-calling-user-id'))
    t.check(step, 'Priv-Answer-Mode "Auto" in the INVITE', R('11.1.6.3.1.4/p2/17)'),
            m is not None and header(m, 'priv-answer-mode').strip().lower() == 'auto', 'Auto',
            m and header(m, 'priv-answer-mode'))
    t.check(step, 'the REFER\'s location-info copied into the INVITE', R('11.1.6.3.1.4/p2/18a)*1'),
            m is not None and 'location-info' in (m.get('body') or ''), MCPTT_LOCATION_INFO,
            m and header(m, 'content-type'))
    provisional = [x for x in r.messages if x['dir'] == 'in' and x['ua'] == 'A' and not x['request']
                   and 100 < (x.get('status') or 0) < 200]
    t.check(step, 'the provisional responses of the controlling function not forwarded to probe-a',
            R('11.1.6.3.1.4/p3/1)'), m is not None and not provisional, 'none at probe-a',
            [x['line'][:40] for x in provisional])
    left = (r.sent('leave2') or {}).get('time', 0)
    byes = [x for x in t.sip_capture('mcptt-part-2') if x.get('method') == 'BYE' and x.get('request')
            and x['time'] >= left - 0.5 and x['call_id'] != r.step('bpre').get('call_id')]
    bye = byes[0] if byes else None
    oks = [x for x in towards_controller(t, 'mcptt-part-2', 'BYE', left - 0.5, status=200)
           if bye is not None and x['call_id'] == bye['call_id']]
    step = 'probe-a ends a private call over both sessions: the controlling function\'s BYE to mcptt-part-2'
    t.check(step, 'a 200 (OK) to the controlling function\'s BYE, a Disconnect to probe-b over its session',
            R('11.1.3.2.2.2/p1/2)', '11.1.4.3.2.2/p1'), bool(oks) and r.tc_of('b-disconnect') is not None,
            '200 (OK); Disconnect', f'{[x["line"] for x in oks]}; Disconnect {r.tc_of("b-disconnect") is not None}',
            f'REFER {show(r.final("priv"))}; BYE from the controlling function {bye is not None}')
    kept = not r.incoming(ua='B', method='BYE', call_id=r.step('bpre').get('call_id'))
    t.check(step, 'probe-b\'s pre-established session kept', R('11.1.3.2.2.2/p1/4)'), kept, 'no BYE in the session',
            'kept' if kept else 'BYE')


@case('MP.session.114', 'Over the --pre-established --split lab: probe-a\'s upgrade re-INVITE of a group call within its '
      'session (TS 24.379 clause 10.1.1.3.1.3) and an ad hoc group call REFER without a location body after a '
      'location report (clause 17.3.2.2.1 step 16 b))')
def _(t):
    if not presplit_lab(t):
        return
    from mcv_probe import MCPTT_LOCATION_INFO
    g = field_group(t)
    b = t.lab.mcptt_id('probe-b')
    begun = time.time()
    rp_em = t.lab.resource_priority('emergency') or 'mcpttp.15'
    rp = t.lab.resource_priority('normal') or 'mcpttp.4'
    em = S.info('prearranged', g, client_id=client_id(t, 'probe-a'),
                extra=S.flag('emergency-ind', True) + S.flag('alert-ind', False))
    adhoc = S.info('adhoc', client_id=client_id(t, 'probe-a'))
    ip, base = t.lab.address('probe'), media_base('probe-a')
    server_command(t, f'priority-reset {g}')
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[g]), 'B': dict(user='probe-b', affiliate=[g])}, steps=[
        pre_invite('pre', t, sdp={'fmtp': 'mc_floor_ssrc={{tc_ssrc}};mc_queueing;mc_implicit_request'}),
        S.message('a-report', [[MCPTT_LOCATION_INFO, PRESPLIT_LOCATION]]),
        S.wait(1),
        pre_refer('grp', 'pre', [entry_uri(g, group_info(t, 'probe-a', g))]),
        S.floor_wait('connect', 'pre', 'Connect', timeout=6, since='dialog'),
        ack('connect-ack', 'pre'),
        S.wait(1),
        S.reinvite('up', 'pre', parts=[[MCPTT_INFO, em]], headers={'Resource-Priority': rp_em}, timeout=6),
        S.wait(1),
        refer_bye('leave', 'pre', '{{tcf:connect:MCPTT Session Identity}}'),
        S.wait(1.5),
        # an ad hoc group call: the MCPTT-Info and an SDP offer as the REFER's MIME bodies, no location-info
        pre_refer('adh', 'pre', [b], extra_parts=[(MCPTT_INFO, adhoc), ('application/sdp', session_sdp(ip, base, True))],
                  headers={'Answer-Mode': 'Auto', 'Priv-Answer-Mode': 'Auto', 'Resource-Priority': rp}),
        S.floor_wait('connect2', 'pre', 'Connect', timeout=8),
        ack('connect2-ack', 'pre'),
        S.wait(1),
        refer_bye('leave2', 'pre', '{{tcf:connect2:MCPTT Session Identity}}'),
        S.wait(1.5),
        # with a location-info <Report> of its own (copied: step 16 a))
        pre_refer('adh2', 'pre', [b], extra_parts=[(MCPTT_INFO, adhoc), ('application/sdp', session_sdp(ip, base, True)),
                                                   (MCPTT_LOCATION_INFO, COPY_LOCATION)]),
        S.floor_wait('connect3', 'pre', 'Connect', timeout=8),
        ack('connect3-ack', 'pre'),
        S.wait(1),
        refer_bye('leave3', 'pre', '{{tcf:connect3:MCPTT Session Identity}}'),
        S.wait(1.5),
    ])
    server_command(t, f'priority-reset {g}')
    invites = own_invites(t, 'mcptt-part-1', begun)
    first = invites[0] if invites else None
    ups = [x for x in towards_controller(t, 'mcptt-part-1', 'INVITE', begun)
           if first is not None and x['call_id'] == first['call_id'] and ';tag=' in header(x, 'to')]
    offer = sdp(ups[0]) if ups else None
    t.check('probe-a\'s emergency upgrade re-INVITE of its group call within its pre-established session',
            'mcptt-part-1\'s re-INVITE to the controlling function: an SDP offer from the session\'s negotiated SDP '
            '(6.3.2.1.1.2)', R('10.1.1.3.1.3/p2/6)'),
            bool(offer) and 'AMR-WB' in offer and connection_address(offer) == t.lab.address('mcptt-part-1'),
            f'AMR-WB at {t.lab.address("mcptt-part-1")}', offer and connection_address(offer),
            f'up {show(r.final("up"))}, {len(ups)} re-INVITE(s)')
    adh = [x for x in invites if 'adhoc' in (part(x, MCPTT_INFO) or '')]
    m = adh[0] if adh else None
    t.check('probe-a\'s ad hoc group call REFER (no location-info) after its location report',
            'mcptt-part-1\'s INVITE carries a location-info with a <Report> of the location it has for probe-a',
            R('17.3.2.2.1/p2/16)b)'), m is not None and '<Report' in (part(m, MCPTT_LOCATION_INFO) or ''),
            MCPTT_LOCATION_INFO, m and header(m, 'content-type'),
            f'REFER {show(r.final("adh"))}; report {r.status("a-report")}')
    step = 'probe-a\'s ad hoc group call REFER with Answer-Mode, Priv-Answer-Mode and Resource-Priority'
    psi = controller_psi(t)
    t.check(step, 'the INVITE built from the REFER (clause 6.3.2.1.4) forwarded to the controlling function, its '
            'Request-URI the PSI of the controlling function of the ad hoc group call service',
            R('17.3.2.2.1/p2/13)', '17.3.2.2.1/p2/17)'),
            m is not None and psi is not None and m['target'].split(';')[0] == psi.split(';')[0], psi, m and m['target'])
    t.check(step, 'no Answer-Mode and no Priv-Answer-Mode copied from the REFER', R('17.3.2.2.1/p2/14)a)',
                                                                                  '17.3.2.2.1/p2/14)b)'),
            m is not None and not header(m, 'answer-mode') and not header(m, 'priv-answer-mode'), 'neither',
            m and (header(m, 'answer-mode'), header(m, 'priv-answer-mode')))
    t.check(step, 'Resource-Priority the REFER\'s', R('17.3.2.2.1/p2/15)'),
            m is not None and header(m, 'resource-priority') == rp, rp, m and header(m, 'resource-priority'))
    t2 = X.sent_time(r, 'adh2')
    m2 = next((x for x in adh if t2 and x['time'] >= t2 - 0.05), None)
    t.check('probe-a\'s ad hoc group call REFER with a location-info <Report> of its own',
            'the REFER\'s location-info copied into mcptt-part-1\'s INVITE', R('17.3.2.2.1/p2/16)a)'),
            '70707' in location_of(m2), 'the REFER\'s <Report> (70707)', location_of(m2)[:120] or None,
            f'REFER {show(r.final("adh2"))}')


@case('MP.session.115', 'Over the --pre-established --split lab (mcv_lab.py ptt-ext ext-emadhoc): private call REFERs '
      'with probe-a\'s activated functional alias and to a functional alias (the REFER answered on the INVITE\'s '
      'response); probe-e\'s emergency private call with an unauthorised alert: the controlling function\'s INFO '
      'within the dialog, the re-INVITE in probe-e\'s session (TS 24.379 clause 11.1.1.3.1.2)')
def _(t):
    if not presplit_lab(t):
        return
    from mcp_cases_calls import INITIAL, LOCATION, U as CU, flags, RP_EMERGENCY
    from mcp_cases_emadhoc import fa_publish, PATROL
    from mcv_probe import MCPTT_LOCATION_INFO
    d = t.lab.domain
    duty = f'sip:duty-officer.alias@{d}'
    b = t.lab.mcptt_id('probe-b')
    begun = time.time()
    alias_ext = f'<anyExt>{S.uri("functional-alias-URI", duty)}</anyExt>'
    priv = lambda extra='', client='probe-a': S.info('private', client_id=client_id(t, client), extra=extra)  # noqa
    emergency = S.info('private', client_id=client_id(t, 'probe-e'), extra=flags(emergency=True, alert=True))
    r = t.run(uas={'A': 'probe-a', 'B': 'probe-b', 'E': CU('probe-e')}, steps=[
        fa_publish('a-on', 'A', [duty], 'sess115-a'),
        fa_publish('b-on', 'B', [PATROL], 'sess115-b'),
        S.wait(1),
        pre_invite('pre', t),
        S.wait(1),
        # a) probe-a's private call naming its activated alias
        pre_refer('fa', 'pre', [entry_uri(b, priv(alias_ext))]),
        S.expect('b-fa', 'INVITE', ua='B', timeout=6, match=INITIAL),
        S.floor_wait('connect', 'pre', 'Connect', timeout=6),
        ack('connect-ack', 'pre'),
        S.wait(1),
        refer_bye('fa-bye', 'pre', '{{tcf:connect:MCPTT Session Identity}}'),
        S.wait(1.5),
        # b2) probe-a's private call naming an alias it has not activated (probe-b's PATROL): removed (6.3.2.1.4 11A)
        pre_refer('fa-off', 'pre', [entry_uri(b, priv(f'<anyExt>{S.uri("functional-alias-URI", PATROL)}</anyExt>'))]),
        S.expect('b-fa-off', 'INVITE', ua='B', timeout=6, match=INITIAL),
        S.floor_wait('connect-off', 'pre', 'Connect', timeout=6),
        ack('connect-off-ack', 'pre'),
        S.wait(1),
        refer_bye('fa-off-bye', 'pre', '{{tcf:connect-off:MCPTT Session Identity}}'),
        S.wait(1.5),
        # c) probe-e (no alert right) in emergency with an alert over its own session
        pre_invite('epre', t, ua='E'),
        S.wait(1),
        pre_refer('em', 'epre', [entry_uri(b, emergency)], ua='E', headers={'Resource-Priority': RP_EMERGENCY},
                  extra_parts=[(MCPTT_LOCATION_INFO, LOCATION)]),
        S.expect('b-em', 'INVITE', ua='B', timeout=6, match=INITIAL),
        S.floor_wait('e-connect', 'epre', 'Connect', ua='E', timeout=6),
        ack('e-connect-ack', 'epre', ua='E'),
        S.expect('e-reinv', 'INVITE', ua='E', timeout=8),
        S.wait(1.5),
        # b) a private call to the alias patrol-car-12 (probe-b), refused by probe-b: the REFER answered with it
        S.rules('B', dict(method='INVITE', match=INITIAL, count=1, status=486, delay=1)),
        pre_refer('to-alias', 'pre', [entry_uri(PATROL, S.info('first-to-answer', client_id=client_id(t, 'probe-a'),
                                                              extra='<anyExt><call-to-functional-alias-ind>true'
                                                                    '</call-to-functional-alias-ind></anyExt>'))],
                  timeout=10),
        S.wait(2),
        fa_publish('a-off', 'A', [], 'sess115-a-off', expires='0'),
        fa_publish('b-off', 'B', [], 'sess115-b-off', expires='0'),
    ])
    invites = own_invites(t, 'mcptt-part-1', begun)
    fa = next((m for m in invites if duty in (m.get('body') or '')), None)
    t.check('probe-a\'s private call REFER naming its activated alias duty-officer',
            'mcptt-part-1\'s INVITE: <functional-alias-URI> the alias', R('11.1.1.3.1.2/p2/19a)',
                                                                          '11.1.1.3.1.2/p2/19a)#2'),
            fa is not None and duty in (xml_text(part(fa, MCPTT_INFO), 'functional-alias-URI') or ''), duty,
            xml_text(part(fa, MCPTT_INFO), 'functional-alias-URI') if fa else f'{len(invites)} INVITE(s); '
            f'activation {r.status("a-on")}; REFER {show(r.final("fa"))}')
    to_alias = next((m for m in invites if PATROL in (m.get('body') or '')), None)
    resp = [x for x in t.sip_capture('mcptt-part-1') if to_alias is not None and not x.get('request')
            and x['call_id'] == to_alias['call_id'] and (x.get('status') or 0) >= 200]
    refer = r.final('to-alias')
    t.check('probe-a\'s call REFER to the alias patrol-car-12 (first-to-answer, <call-to-functional-alias-ind>), refused by probe-b (486)',
            'mcptt-part-1 answers the REFER only on the INVITE\'s final response, with that response',
            R('11.1.1.3.1.2/p2/15)', '11.1.1.3.1.2/p6/2)'),
            bool(resp) and refer is not None and refer['time'] >= resp[0]['time']
            and r.status('to-alias') == resp[0]['status'], 'the REFER answered after, and with, the INVITE\'s final',
            f'REFER {show(refer)}; INVITE final {[x["status"] for x in resp]}',
            f'activation of probe-b {r.status("b-on")}; INVITE to the controlling function {to_alias is not None}')
    infos = [m for m in t.sip_capture('mcptt-part-1') if m.get('request') and m.get('method') == 'INFO'
             and m['time'] >= begun and 'probe-e' not in m.get('target', '')]
    info = infos[0] if infos else None
    ok = [x for x in t.sip_capture('mcptt-part-1') if info is not None and not x.get('request')
          and x['call_id'] == info['call_id'] and x.get('status') == 200 and x.get('cseq_method', 'INFO') == 'INFO']
    reinv = r.received('e-reinv')
    e_call = r.step('epre').get('call_id')
    step = 'probe-e\'s emergency private call REFER with an alert (no alert right): the controlling function\'s INFO'
    t.check(step, 'mcptt-part-1 answers the INFO in the dialog of its INVITE 200 (OK)', R('11.1.1.3.1.2/p5',
                                                                                         '11.1.1.3.1.2/p5/1)'),
            info is not None and bool(ok), 'INFO, 200 (OK)', f'{len(infos)} INFO(s); {len(ok)} 200 (OK)',
            f'REFER {show(r.final("em"))}')
    t.check(step, 'a re-INVITE to probe-e within its pre-established session (clause 6.3.2.1.8.6)',
            R('11.1.1.3.1.2/p5/2)', '11.1.1.3.1.2/p5/3)'),
            reinv is not None and reinv['call_id'] == e_call, 're-INVITE in the session',
            f're-INVITE {reinv is not None}' + (f' in the session {reinv["call_id"] == e_call}' if reinv else ''),
            f'INFO(s) at probe-e in its session: {len(r.incoming(ua="E", method="INFO", call_id=e_call))}')
    t_off, t_em = X.sent_time(r, 'fa-off'), X.sent_time(r, 'em')
    off = [x for x in own_invites(t, 'mcptt-part-1', begun) if t_off and t_off - 0.05 <= x['time'] < (t_em or 1e12)
           and 'probe-a' in (part(x, MCPTT_INFO) or '')]
    t.check('probe-a\'s private call REFER naming a functional alias it has not activated (probe-b\'s)',
            'mcptt-part-1\'s INVITE: the <functional-alias-URI> removed (the alias status checked, not active)',
            R('6.3.2.1.4/p2/11A)', '6.3.2.1.4/p2/11A)#2'),
            bool(off) and 'functional-alias-URI' not in (part(off[0], MCPTT_INFO) or ''),
            'no <functional-alias-URI>', off and ('functional-alias-URI' in (part(off[0], MCPTT_INFO) or '')),
            f'REFER {show(r.final("fa-off"))}, {len(off)} INVITE(s)')
    sent = [x for x in own_invites(t, 'mcptt-part-1', begun) if 'probe-e' in (part(x, MCPTT_INFO) or '')]
    rp_sent = header(sent[0], 'resource-priority') if sent else None
    offer = sdp(reinv) if reinv else None
    info_body = (part(reinv, MCPTT_INFO) or '') if reinv else ''
    alert = re.search(r'<alert-ind[^>]*>\s*<mcpttBoolean>(\w+)', info_body)
    t.check(step, 'the re-INVITE (2xx with warning 149, then the INFO): an SDP offer from the session\'s negotiated SDP, '
            'the Resource-Priority of the INVITE to the controlling function, <alert-ind> as in the INFO ("false")',
            R('6.3.2.1.8.6/p3', '6.3.2.1.8.6/p4/1)', '6.3.2.1.8.6/p4/2)a)', '6.3.2.1.8.6/p4/3)', '6.3.2.1.8.6/p4/4)a)'),
            reinv is not None and bool(offer) and 'AMR-WB' in offer and rp_sent is not None
            and header(reinv, 'resource-priority') == rp_sent and alert is not None and alert[1] == 'false',
            f'AMR-WB offer, {rp_sent}, alert-ind false',
            reinv and (bool(offer) and 'AMR-WB' in offer, header(reinv, 'resource-priority'), alert and alert[1]))


COPY_LOCATION = PRESPLIT_LOCATION.replace('91169', '70707')     # the REFER's own location-info (a copy is told apart)


def location_of(m):
    from mcv_probe import MCPTT_LOCATION_INFO
    return (part(m, MCPTT_LOCATION_INFO) or '') if m else ''


@case('MP.session.118', 'Over the --pre-established --split lab (mcv_lab.py talking-location): the INVITE of '
      'mcptt-part-1 to the controlling function for prearranged and chat group call REFERs with an implicit floor '
      'request (TS 24.379 clauses 10.1.1.3.1.2 p2, 10.1.2.3.2.1 p3): Request-URI, <mcptt-request-uri>, '
      'Resource-Priority, location-info copied or added; the chat call\'s re-INVITE (clause 10.1.2.3.1.2)')
def _(t):
    if not presplit_lab(t):
        return
    from mcv_probe import MCPTT_LOCATION_INFO
    from mcp_cases_group import server_command
    g, chat = field_group(t), f'sip:ptt-chat@{t.lab.domain}'
    rp = t.lab.resource_priority('normal') or 'mcpttp.4'
    rp_em = t.lab.resource_priority('emergency') or 'mcpttp.15'
    cid = client_id(t, 'probe-a')
    chat_info = S.info('chat', chat, client_id=cid)
    chat_em = S.info('chat', chat, client_id=cid, extra=S.flag('emergency-ind', True) + S.flag('alert-ind', False))
    begun = time.time()
    loc = [(MCPTT_LOCATION_INFO, COPY_LOCATION)]
    rph = {'Resource-Priority': rp}
    calls = [('grp1', [entry_uri(g, group_info(t, 'probe-a', g))], loc),
             ('grp2', [entry_uri(g, group_info(t, 'probe-a', g))], ()),
             ('chat1', [entry_uri(chat, chat_info)], loc),
             ('chat2', [entry_uri(chat, chat_info)], ())]
    steps = [pre_invite('pre', t, sdp={'fmtp': 'mc_floor_ssrc={{tc_ssrc}};mc_queueing;mc_implicit_request'}),
             S.message('a-report', [[MCPTT_LOCATION_INFO, PRESPLIT_LOCATION]]),
             S.wait(1)]
    for name, entries, parts in calls:
        steps += [pre_refer(name, 'pre', entries, extra_parts=parts, headers=rph),
                  S.floor_wait(f'{name}-connect', 'pre', 'Connect', timeout=6, since='dialog'),
                  ack(f'{name}-ack', 'pre'), S.wait(1)]
        if name == 'chat2':
            steps += [S.reinvite('chat-up', 'pre', parts=[[MCPTT_INFO, chat_em]], headers={'Resource-Priority': rp_em},
                                 timeout=6), S.wait(1)]
        steps += [refer_bye(f'{name}-leave', 'pre', '{{tcf:' + name + '-connect:MCPTT Session Identity}}'), S.wait(1.5)]
    server_command(t, f'priority-reset {chat}')
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[g, chat]), 'B': dict(user='probe-b', affiliate=[g, chat])},
              steps=steps)
    server_command(t, f'priority-reset {chat}')
    psi = controller_psi(t)
    invites = own_invites(t, 'mcptt-part-1', begun)

    def invite_for(name, group):
        t0 = X.sent_time(r, name)
        later = [x for x in invites if t0 is not None and x['time'] >= t0 - 0.05 and group in (part(x, MCPTT_INFO) or '')]
        return later[0] if later else None

    for name, group, base, kind in (('grp1', g, '10.1.1.3.1.2/p2/', 'prearranged'), ('chat1', chat, '10.1.2.3.2.1/p3/', 'chat')):
        m = invite_for(name, group)
        step = f'probe-a\'s {kind} group call REFER over its session (Resource-Priority, a location-info <Report>)'
        info = part(m, MCPTT_INFO) if m else ''
        req_uri = (re.search(r'<mcptt-request-uri[^>]*>\s*(?:<mcpttURI>)?([^<]+)', info or '') or [None, None])[1]
        items = ('16)', '17)', '15)', '19)') if kind == 'prearranged' else ('4)', '5)', '3)', '8)')
        t.check(step, 'plumbing: the REFER accepted, a Connect', 'TS 24.379 ' + base.split('/')[0],
                r.status(name) == 200 and r.tc_of(f'{name}-connect') is not None, '200, Connect',
                (show(r.final(name)), r.tc_of(f'{name}-connect') is not None))
        t.check(step, 'an INVITE built from the REFER (clause 6.3.2.1.4) forwarded to the controlling function',
                R(base + items[2], base + items[3]), m is not None, 'INVITE at mcptt-part-1', len(invites))
        t.check(step, 'Request-URI the PSI of the controlling function of the group', R(base + items[0]),
                m is not None and psi is not None and m['target'].split(';')[0] == psi.split(';')[0], psi,
                m and m['target'])
        t.check(step, '<mcptt-request-uri> the group identity of the REFER\'s entry', R(base + items[1]),
                req_uri == group, group, req_uri)
        t.check(step, 'Resource-Priority the REFER\'s', R(base + ('18)' if kind == 'prearranged' else '6)')),
                m is not None and header(m, 'resource-priority') == rp, rp, m and header(m, 'resource-priority'))
        t.check(step, 'the REFER\'s location-info copied into the INVITE (implicit floor request, location allowed when '
                'talking)', R(base + ('18a)*1' if kind == 'prearranged' else '7)*1')),
                '70707' in location_of(m), 'the REFER\'s <Report> (70707)', location_of(m)[:120] or None)
    for name, group, base, kind in (('grp2', g, '10.1.1.3.1.2/p2/', 'prearranged'), ('chat2', chat, '10.1.2.3.2.1/p3/', 'chat')):
        m = invite_for(name, group)
        step = f'probe-a\'s {kind} group call REFER without location-info, after its location report'
        t.check(step, 'mcptt-part-1 includes a location-info <Report> of the location it has for probe-a',
                R(base + ('18a)*4' if kind == 'prearranged' else '7)*4')),
                '<Report' in location_of(m) and '91169' in location_of(m), '<Report> of the report (91169)',
                location_of(m)[:120] or None, f'REFER {show(r.final(name))}, report {r.status("a-report")}')
    first = invite_for('chat2', chat)
    ups = [x for x in towards_controller(t, 'mcptt-part-1', 'INVITE', begun)
           if first is not None and x['call_id'] == first['call_id'] and ';tag=' in header(x, 'to')]
    up = ups[0] if ups else None
    offer = sdp(up) if up else None
    step = 'probe-a\'s emergency re-INVITE of its chat call within its pre-established session'
    t.check(step, 'mcptt-part-1\'s re-INVITE to the controlling function: <mcptt-calling-user-id> probe-a, an SDP offer '
            'from the session\'s negotiated SDP, the Resource-Priority of the client\'s re-INVITE',
            R('10.1.2.3.1.2/p2/3)', '10.1.2.3.1.2/p2/4)', '10.1.2.3.1.2/p2/6)', '10.1.2.3.1.2/p2/7)',
              '10.1.2.3.1.2/p2/8)'),
            up is not None and t.lab.mcptt_id('probe-a') in (part(up, MCPTT_INFO) or '') and bool(offer)
            and 'AMR-WB' in offer and connection_address(offer) == t.lab.address('mcptt-part-1')
            and header(up, 'resource-priority') == rp_em,
            f'calling user, AMR-WB at {t.lab.address("mcptt-part-1")}, {rp_em}',
            up and (connection_address(offer) if offer else None, header(up, 'resource-priority')),
            f'chat-up {show(r.final("chat-up"))}, {len(ups)} re-INVITE(s)')


@case('MP.session.119', 'Over the --pre-established --split lab: an imminent peril prearranged group call REFERred '
      'while the group is in emergency (the controlling function\'s 200 (OK) with warning 149 and its INFO, answered '
      'by mcptt-part-1, then a re-INVITE to probe-a in its session: TS 24.379 clause 10.1.1.3.1.2 p6), and an '
      'emergency chat call REFER answered without warning 149 (a re-INVITE to probe-a: clause 10.1.2.3.2.1 p5 3))')
def _(t):
    if not presplit_lab(t):
        return
    from mcp_cases_group import server_command
    g, chat = field_group(t), f'sip:ptt-chat@{t.lab.domain}'
    rp_em = t.lab.resource_priority('emergency') or 'mcpttp.15'
    cid = client_id(t, 'probe-a')
    em = S.flag('emergency-ind', True) + S.flag('alert-ind', False)
    imminent = S.flag('imminentperil-ind', True)
    rph = {'Resource-Priority': rp_em}
    for x in (g, chat):
        server_command(t, f'priority-reset {x}')
    begun = time.time()
    r = t.run(uas={'A': 'probe-a', 'B': dict(user='probe-b', affiliate=[g]), 'C': dict(user='probe-c', affiliate=[g])},
              steps=[
        pre_invite('pre', t),
        S.wait(1),
        S.group_call('b-em', g, ua='B', info_extra=em, headers=rph),
        S.wait(1),
        # probe-a is not affiliated to the group: the REFER affiliates it implicitly (the call of an affiliated
        # member would have been invited by probe-b's emergency call)
        pre_refer('refer', 'pre', [entry_uri(g, group_info(t, 'probe-a', g, extra=imminent))], headers=rph),
        S.floor_wait('connect', 'pre', 'Connect', timeout=6, since='dialog'),
        ack('connect-ack', 'pre'),
        S.expect('a-reinv', 'INVITE', ua='A', timeout=6, match=r'emergency-ind'),
        S.wait(1),
        refer_bye('leave', 'pre', '{{tcf:connect:MCPTT Session Identity}}'),
        S.wait(1),
        S.bye('b-end', 'b-em', ua='B'),
        S.wait(1.5),
        pre_refer('chat-em', 'pre', [entry_uri(chat, S.info('chat', chat, client_id=cid, extra=em))], headers=rph),
        S.floor_wait('connect2', 'pre', 'Connect', timeout=6, since='dialog'),
        ack('connect2-ack', 'pre'),
        S.expect('a-reinv2', 'INVITE', ua='A', timeout=6, match=r'emergency-ind'),
        S.wait(1),
        refer_bye('leave2', 'pre', '{{tcf:connect2:MCPTT Session Identity}}'),
        S.wait(1),
    ])
    for x in (g, chat):
        server_command(t, f'priority-reset {x}')
    step = 'probe-a REFERs an imminent peril group call over its session while ptt-field is in emergency'
    t.check(step, 'plumbing: probe-b\'s emergency group call (200) and the REFER (200, Connect)',
            'TS 24.379 10.1.1.3.1.2', r.status('b-em') == 200 and r.status('refer') == 200
            and r.tc_of('connect') is not None, '200, 200, Connect',
            (show(r.final('b-em')), show(r.final('refer')), r.tc_of('connect') is not None))
    t_chat = X.sent_time(r, 'chat-em') or time.time()
    oks = [x for x in towards_controller(t, 'mcptt-part-1', 'INFO', begun, status=200) if x['time'] < t_chat]
    infos = [x for x in towards_controller(t, 'mcptt-part-1', 'INFO', begun) if x['time'] < t_chat]
    at_client = [x for x in r.messages if x['ua'] == 'A' and x['dir'] == 'in' and x['request'] and x['method'] == 'INFO']
    t.check(step, 'mcptt-part-1 answers the controlling function\'s INFO with 200 (OK) itself, the client gets no INFO',
            R('10.1.1.3.1.2/p6/1)'), bool(oks) and not at_client, '200 to INFO, none at probe-a',
            (len(infos), len(oks), len(at_client)))
    m = r.received('a-reinv')
    t.check(step, 'a re-INVITE to probe-a in its pre-established session\'s dialog (clause 6.3.2.1.8.5)',
            R('10.1.1.3.1.2/p6/2)', '10.1.1.3.1.2/p6/3)'),
            m is not None and m['call_id'] == r.step('pre').get('call_id'), 're-INVITE in the session dialog',
            m and m['line'][:60])
    step = 'probe-a REFERs an emergency chat call over its session (Resource-Priority emergency, ptt-chat not in ' \
           'emergency)'
    ok = r.final('chat-em')
    t.check(step, 'plumbing: the REFER accepted, a Connect, no INFO from the controlling function',
            'TS 24.379 10.1.2.3.2.1', r.status('chat-em') == 200 and r.tc_of('connect2') is not None
            and not [x for x in towards_controller(t, 'mcptt-part-1', 'INFO', t_chat)], '200, Connect, no INFO',
            (show(ok), r.tc_of('connect2') is not None))
    m = r.received('a-reinv2')
    t.check(step, 'the 2xx without warning 149: a re-INVITE to probe-a within its pre-established session (clause '
            '6.3.2.1.8.5)', R('10.1.2.3.2.1/p5/3)', '10.1.2.3.2.1/p5/3)a)', '10.1.2.3.2.1/p5/3)b)'),
            m is not None and m['call_id'] == r.step('pre').get('call_id'), 're-INVITE in the session dialog',
            m and m['line'][:60])


def part_config(t, part='mcptt-part-1'):
    return json.loads((t.lab.directory / f'generated/{part}.json').read_text()).get('mcptt', {})


@case('MP.session.163', 'Over the --pre-established --split lab (mcv_lab.py adhoc-initiators: only probe-b may '
      'initiate ad hoc group calls by local policy): probe-a\'s ad hoc group call REFER is refused 403 with warning 184 '
      '(TS 24.379 clause 17.3.2.2.1 step 4)')
def _(t):
    if not presplit_lab(t):
        return
    if not part_config(t).get('adhoc_call', {}).get('initiators'):
        t.check('lab', 'the case needs mcv_lab.py adhoc-initiators', '', 'na', 'initiators', 'none')
        return
    ip, base = t.lab.address('probe'), media_base('probe-a')
    adhoc = S.info('adhoc', client_id=client_id(t, 'probe-a'))
    r = t.run(uas={'A': 'probe-a', 'B': 'probe-b'}, steps=[
        pre_invite('pre', t),
        S.wait(1),
        pre_refer('adh', 'pre', [t.lab.mcptt_id('probe-b')],
                  extra_parts=[(MCPTT_INFO, adhoc), ('application/sdp', session_sdp(ip, base, False))]),
        S.wait(1.5),
    ])
    final = r.final('adh')
    t.check('probe-a (not among the local policy\'s initiators) REFERs an ad hoc group call over its session',
            '403 (Forbidden) with warning 184 "user not authorised to make adhoc group calls"', R('17.3.2.2.1/p2/4)'),
            r.status('adh') == 403 and any(c == 184 for c, _ in mc_warnings(final)), '403 with 184', show(final))


@case('MP.session.120', 'Over the --pre-established --split lab (mcv_lab.py ptt-ext): the INVITE of mcptt-part-1 to '
      'the controlling function built from a first-to-answer REFER keeps only the <PrivateCall> entries of the user '
      'profile; a private call REFER with Priv-Answer-Mode "Auto" in its entry has it copied (TS 24.379 clause '
      '11.1.1.3.1.2 steps 16) a), 18) b))')
def _(t):
    if not presplit_lab(t):
        return
    from mcp_cases_calls import U as CU
    a, b, c = (t.lab.mcptt_id(u) for u in ('probe-a', 'probe-b', 'probe-c'))
    begun = time.time()
    fta = S.info('first-to-answer', client_id=client_id(t, 'probe-o'))
    private = S.info('private', client_id=client_id(t, 'probe-a'))
    r = t.run(uas={'A': 'probe-a', 'B': 'probe-b', 'C': 'probe-c', 'O': CU('probe-o')}, steps=[
        pre_invite('opre', t, ua='O'),
        pre_invite('pre', t),
        S.wait(1),
        # 16) a): probe-o's <PrivateCall> list is probe-a and probe-b; probe-c is not in it
        S.rules('A', dict(method='INVITE', match='first-to-answer', count=1, status=486)),
        S.rules('B', dict(method='INVITE', match='first-to-answer', count=1, status=486)),
        pre_refer('fta', 'opre', [entry_uri(x, fta) for x in (a, b, c)], ua='O', timeout=10),
        S.wait(2.5),
        # 18) b): probe-a holds <allow-force-auto-answer> "true" (MCPTT_FULL)
        pre_refer('auto', 'pre', [entry_uri(b, private, extra_headers=[('Priv-Answer-Mode', 'Auto')])]),
        S.expect('b-auto', 'INVITE', ua='B', timeout=6, match=r'Priv-Answer-Mode'),
        S.floor_wait('connect', 'pre', 'Connect', timeout=6),
        ack('connect-ack', 'pre'),
        S.wait(1),
        refer_bye('auto-bye', 'pre', '{{tcf:connect:MCPTT Session Identity}}'),
        S.wait(1.5),
    ])
    invites = own_invites(t, 'mcptt-part-1', begun) + own_invites(t, 'mcptt-part-2', begun)
    first = next((m for m in invites if 'first-to-answer' in (m.get('body') or '')), None)
    lists = part(first, LISTS) if first else ''
    named = [u for u in (a, b, c) if u in (lists or '')]
    t.check('probe-o\'s first-to-answer REFER to probe-a, probe-b and probe-c (its <PrivateCall> list: probe-a, '
            'probe-b)', 'the INVITE to the controlling function lists only the <PrivateCall> entries',
            R('11.1.1.3.1.2/p2/16)a)'), first is not None and named == [a, b], [a, b], named,
            f'REFER {show(r.final("fta"))}; {len(invites)} INVITE(s)')
    auto = next((m for m in invites if 'first-to-answer' not in (m.get('body') or '')
                 and header(m, 'priv-answer-mode')), None) or next(
        (m for m in invites if 'first-to-answer' not in (m.get('body') or '')), None)
    t.check('probe-a\'s private call REFER with Priv-Answer-Mode "Auto" in the entry (allow-force-auto-answer true)',
            'the Priv-Answer-Mode "Auto" copied into the INVITE to the controlling function', R('11.1.1.3.1.2/p2/18)b)'),
            auto is not None and header(auto, 'priv-answer-mode').strip().lower() == 'auto', 'Auto',
            auto and header(auto, 'priv-answer-mode'), f'REFER {show(r.final("auto"))}')
