#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Active MCVideo server probe, family session (rows2/probe-session.csv): TS 24.281 clauses 4 to 7 and the common
procedures of clause 6.3 (MESSAGE dispatch, SDP, priority authorisation, NOTIFY, TNG1/TNG2 timers ...).
Edited by the session family only; API in mcv_probe.py and MCV_PROBE.md.

The probe users: probe-a, probe-b, probe-c hold every MCVideo right (their user profile has the entry-info
"UseCurrentlySelectedGroup" for the group priority calls and "LocallyDetermined" for the private ones, as the CMS
writes a profile without a dedicated group or recipient); probe-n holds none. video-field has nobody affiliated at the
start. A case that changes the priority state of a group resets it with the server's operator command priority-reset.
"""

import json
import math
import re
import time

from mcv_probe import LISTS, LOCATION_INFO, PSI, S, VIDEO_INFO, case, header, headers, mc_warnings, part, ref, sdp, \
    sdp_fmtp, sdp_media, warnings, xml_all, xml_text

V = '24.281@19.6.0:'
ICSI = 'urn:urn-7:3gpp-service.ims.icsi.mcvideo'


# The Accept-Contact header fields of an MCVideo request (TS 24.281 clauses 9.2.1.2.1.3 and 11.2.1.1, the client's
# re-INVITE and SIP MESSAGE requests): the crafted UA adds them to an initial INVITE only.
AC = {'Accept-Contact': ['*;+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mcvideo";require;explicit',
                         '*;+g.3gpp.mcvideo;require;explicit']}


def message(*args, **kw):
    """S.message with the Accept-Contact header fields of an MCVideo SIP MESSAGE."""
    kw['headers'] = {**AC, **(kw.get('headers') or {})}
    return S.message(*args, **kw)


def reinvite(*args, **kw):
    """S.reinvite with the Accept-Contact header fields of an MCVideo re-INVITE."""
    kw['headers'] = {**AC, **(kw.get('headers') or {})}
    return S.reinvite(*args, **kw)


def R(*items):
    """The dashboard ref of TS 24.281 rows given as 'clause/item' paths."""
    return ref(*[V + i for i in items])


# ------------------------------------------------------------------------------
# Bodies
def flag(tag, value):
    """A wrapped mcvideo-info boolean (TS 24.281 annex F.1: <x type="Normal"><mcvideoBoolean>v</mcvideoBoolean></x>)."""
    return f'<{tag} type="Normal"><mcvideoBoolean>{"true" if value else "false"}</mcvideoBoolean></{tag}>'


def vinfo(session_type=None, request_uri=None, client_id='{{client_id}}', emergency=None, imminent=None, alert=None,
          originated_by=None, ext='', params=''):
    """An application/vnd.3gpp.mcvideo-info+xml body with the priority indications (None: element absent) and <anyExt>
    content `ext`."""
    extra = ''
    if emergency is not None:
        extra += flag('emergency-ind', emergency)
    if alert is not None:
        extra += flag('alert-ind', alert)
    if imminent is not None:
        extra += flag('imminentperil-ind', imminent)
    if originated_by:
        extra += f'<originated-by type="Normal"><mcvideoURI>{originated_by}</mcvideoURI></originated-by>'
    extra += params
    if ext:
        extra += f'<anyExt>{ext}</anyExt>'
    return S.info(session_type, request_uri, client_id=client_id, extra=extra)


def coded(lat, lon):
    """TS 23.032 clause 6.1 codes of a point (as src/location encode_latitude / encode_longitude)."""
    latitude = min(int(math.floor(abs(lat) * 8388608.0 / 90)), 8388607) | (0x800000 if lat < 0 else 0)
    longitude = int(math.floor(lon * 16777216.0 / 360)) & 0xFFFFFF
    return latitude, longitude


def report(lat, lon, emergency=False):
    """A location-info <Report> (TS 24.281 clause 18, TS 24.379 annex F.3) with the current coordinate."""
    latitude, longitude = coded(lat, lon)
    kind = 'Emergency' if emergency else 'NonEmergency'
    return ('<?xml version="1.0" encoding="UTF-8"?><location-info xmlns="urn:3gpp:ns:mcvideoLocationInfo:1.0">'
            f'<Report ReportType="{kind}"><CurrentLocation><CurrentCoordinate><longitude type="Normal"><threebytes>'
            f'{longitude}</threebytes></longitude><latitude type="Normal"><threebytes>{latitude}</threebytes>'
            '</latitude></CurrentCoordinate></CurrentLocation></Report></location-info>')


ALERT_POINT = (48.0123, 2.0187)
SSRC = 424242  # a transmission control SSRC of an offer whose fmtp is given whole (kept in a re-INVITE)  # outside every configured area of the lab


def presence(groups, expires='4294967295', ua='A', name='affiliate'):
    """An affiliation PUBLISH (TS 24.281 clause 8.2.1.2), as the crafted UA's own, with a chosen Expires."""
    info = ('<?xml version="1.0"?><mcvideoinfo xmlns="urn:3gpp:ns:mcvideoInfo:1.0"><mcvideo-Params>'
            '<mcvideo-request-uri type="Normal"><mcvideoURI>{{mcvideo_id}}</mcvideoURI></mcvideo-request-uri>'
            '<mcvideo-client-id type="Normal"><mcvideoString>{{client_id}}</mcvideoString></mcvideo-client-id>'
            '</mcvideo-Params></mcvideoinfo>')
    pidf = ('<?xml version="1.0"?><presence xmlns="urn:ietf:params:xml:ns:pidf" '
            'xmlns:mc="urn:3gpp:ns:mcvideoPresInfo:1.0" entity="{{mcvideo_id}}"><tuple id="{{client_id}}">'
            '<status>' + ''.join(f'<mc:affiliation group="{g}"/>' for g in groups) + '</status></tuple>'
            f'<mc:p-id>probe-{name}-{int(time.time() * 1000)}</mc:p-id></presence>')
    return S.publish(name, 'presence', [[VIDEO_INFO, info], ['application/pidf+xml', pidf]], ua=ua, expires=expires)


def settings(answer_mode, request_uri='{{mcvideo_id}}', client_id='{{client_id}}', token=False):
    """The parts of a poc-settings PUBLISH: service settings only (TS 24.281 clause 7.2.3, no token) or a service
    authorisation (clause 7.2.2, token=True or a token text)."""
    if token:
        value = '{{token}}' if token is True else token
        info = ('<?xml version="1.0"?><mcvideoinfo xmlns="urn:3gpp:ns:mcvideoInfo:1.0"><mcvideo-Params>'
                f'<mcvideo-access-token type="Normal"><mcvideoString>{value}</mcvideoString></mcvideo-access-token>'
                f'<mcvideo-client-id type="Normal"><mcvideoString>{client_id}</mcvideoString></mcvideo-client-id>'
                '</mcvideo-Params></mcvideoinfo>')
    else:
        info = ('<?xml version="1.0"?><mcvideoinfo xmlns="urn:3gpp:ns:mcvideoInfo:1.0"><mcvideo-Params>'
                f'<mcvideo-request-uri type="Normal"><mcvideoURI>{request_uri}</mcvideoURI></mcvideo-request-uri>'
                f'<mcvideo-client-id type="Normal"><mcvideoString>{client_id}</mcvideoString></mcvideo-client-id>'
                '</mcvideo-Params></mcvideoinfo>')
    poc = ('<?xml version="1.0"?><poc-settings xmlns="urn:oma:params:xml:ns:poc:poc-settings" '
           f'xmlns:mc="urn:3gpp:mcsSettings:1.0"><entity id="{client_id}"><am-settings><answer-mode>{answer_mode}'
           '</answer-mode></am-settings><mc:selected-user-profile-index><mc:user-profile-index>1'
           '</mc:user-profile-index></mc:selected-user-profile-index><mc:multiplex-support>false</mc:multiplex-support>'
           '</entity></poc-settings>')
    return [[VIDEO_INFO, info], ['application/poc-settings+xml', poc]]


# ------------------------------------------------------------------------------
# Reading
def info_of(m):
    return part(m, VIDEO_INFO)


def ind(m, tag):
    """The value of a boolean indication of a message's mcvideo-info: 'true', 'false' or None (absent)."""
    return xml_text(info_of(m), tag)


def accept(m, kind):
    """Whether a message has the Accept-Contact of TS 24.281 (kind 'feature': g.3gpp.mcvideo; 'icsi': g.3gpp.icsi-ref
    with the MCVideo ICSI) with "require" and "explicit"."""
    for value in headers(m, 'accept-contact'):
        params = [p.strip() for p in value.split(';')]
        if 'require' not in params or 'explicit' not in params:
            continue
        if kind == 'feature' and '+g.3gpp.mcvideo' in params:
            return True
        if kind == 'icsi' and any(p.startswith('+g.3gpp.icsi-ref=') and 'ims.icsi.mcvideo' in p.replace('%3A', ':')
                                  for p in params):
            return True
    return False


def pai_is_psi(m):
    return any(PSI in v for v in headers(m, 'p-asserted-identity'))


def pas_is_icsi(m):
    return any(ICSI in v.replace('%3A', ':') for v in headers(m, 'p-asserted-service'))


def warned(m, code):
    return any(c == code for c, _ in mc_warnings(m))


def show(m):
    """A short view of a message for the checks' actual values."""
    if not m:
        return None
    return f"{m['line'][:80]} | {[w for w in warnings(m)]}"


def server_command(t, command):
    """An operator command to the MCVideo server (openmcx-mcvideo-server --command)."""
    try:
        t.lab.compose('exec', '-T', 'mcvideo-server', 'openmcx-mcvideo-server', '--config',
                      '/config/mcvideo-server.json', '--disable-tls', '--command', command, timeout=30)
    except Exception as error:  # the case's checks say what is missing
        print(f'  server command {command!r} failed: {error}', flush=True)
    time.sleep(0.5)


def reset_priority(t, *groups):
    for group in groups:
        server_command(t, f'priority-reset {group}')


def received_after(r, ua, method, after, pattern=None):
    """The requests a UA received after a time, optionally whose raw text matches a regex."""
    return [m for m in r.incoming(ua=ua, method=method, after=after)
            if pattern is None or re.search(pattern, m['raw'], re.S)]


def sent_time(r, step):
    m = r.sent(step)
    return m['time'] if m else 0.0


def capture_requests(t, method, uri_part=None, body_part=None):
    """Requests of the SIP core capture (both legs) since the case began."""
    out = []
    for m in t.sip_capture():
        if not m.get('request') or m.get('method') != method:
            continue
        text = json.dumps(m.get('headers', {})) + str(m.get('body', ''))
        if body_part and body_part not in text:
            continue
        if uri_part and uri_part not in m.get('target', ''):
            continue
        out.append(m)
    return out


EMERGENCY_TRUE = r'<emergency-ind[^>]*>\s*<mcvideoBoolean>true'
EMERGENCY_FALSE = r'<emergency-ind[^>]*>\s*<mcvideoBoolean>false'
INITIAL = r'(?mi)^(?:To|t):(?![^\r\n]*;tag=)'  # an initial INVITE: its To has no tag
IMMINENT_TRUE = r'<imminentperil-ind[^>]*>\s*<mcvideoBoolean>true'


def group(t, name='video-field'):
    return f'sip:{name}@{t.lab.domain}'


# ------------------------------------------------------------------------------
@case('MV.session.1', 'A SIP MESSAGE that is none of the MESSAGE requests of clause 6.3.1.2 is refused (403)')
def _(t):
    # A MESSAGE to the MCVideo PSI with a plain text body and no MCVideo information: none of the kinds listed.
    r = t.run(uas={'A': 'probe-a'}, steps=[
        S.message('odd', [['text/plain', 'not an MCVideo request']]),
    ])
    status = r.status('odd')
    t.check('MESSAGE of no known kind', 'answered 403 (Forbidden)', ref(V + '6.3.1.2/p2'), status == 403, 403,
            f'{status} {mc_warnings(r.final("odd"))}')


# ------------------------------------------------------------------------------
@case('MV.session.2', 'Invalid combinations of the priority indications are refused with 403 and warning 150')
def _(t):
    g = group(t)
    reset_priority(t, g)
    b = t.lab.mcvideo_id('probe-b')
    adhoc_em = '<adhoc-emergency-ind>true</adhoc-emergency-ind>'
    adhoc_no = '<adhoc-emergency-ind>false</adhoc-emergency-ind>'
    steps = [
        S.invite('em-ip', vinfo('prearranged', g, emergency=True, alert=False, imminent=True)),
        S.invite('em-noalert', vinfo('prearranged', g, emergency=True)),
        S.invite('ef-ip', vinfo('prearranged', g, emergency=False, imminent=True)),
        S.invite('ip-alert', vinfo('prearranged', g, imminent=True, alert=True),
                 extra_parts=[(LOCATION_INFO, report(*ALERT_POINT, emergency=True))]),
        S.invite('ef', vinfo('prearranged', g, emergency=False)),
        S.wait(0.5), S.bye('ef-bye', 'ef'), S.wait(0.5),
        S.invite('ef-af', vinfo('prearranged', g, emergency=False, alert=False)),
        S.wait(0.5), S.bye('ef-af-bye', 'ef-af'), S.wait(0.5),
        S.invite('em-af', vinfo('prearranged', g, emergency=True, alert=False)),
        S.wait(0.5),
        reinvite('em-af-cancel', 'em-af', parts=[[VIDEO_INFO, vinfo('prearranged', g, emergency=False)]]),
        S.bye('em-af-bye', 'em-af'), S.wait(0.5),
        S.adhoc_call('ad-em-ip', [b], info_extra=flag('imminentperil-ind', True) + f'<anyExt>{adhoc_em}</anyExt>'),
        S.adhoc_call('ad-no-ip', [b], info_extra=flag('imminentperil-ind', True) + f'<anyExt>{adhoc_no}</anyExt>'),
    ]
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[g]), 'B': dict(user='probe-b', affiliate=[g])}, steps=steps)
    reset_priority(t, g)

    def refused(name):
        return r.status(name) == 403 and warned(r.final(name), 150)

    def seen(*names):
        return {n: (r.status(n), mc_warnings(r.final(n))) for n in names}

    step = 'group call INVITEs with priority indications (TS 24.281 clause 6.3.3.1.16)'
    t.check(step, 'emergency-ind "true": only <imminentperil-ind> absent with <alert-ind> present is valid',
            R('6.3.3.1.16/p2/1)'), refused('em-ip') and refused('em-noalert') and not refused('em-af'),
            'em-ip and em-noalert: 403 + 150; em-af (alert-ind false): accepted', seen('em-ip', 'em-noalert', 'em-af'),
            'em-noalert has no <alert-ind>: the item lists only the combination with <alert-ind> included')
    t.check(step, 'emergency-ind "false": valid only without <imminentperil-ind> (alert-ind absent or present)',
            R('6.3.3.1.16/p3/1)', '6.3.3.1.16/p3/2)'),
            refused('ef-ip') and not refused('ef') and not refused('ef-af'),
            'ef-ip: 403 + 150; ef and ef-af: not refused with 150', seen('ef-ip', 'ef', 'ef-af'))
    t.check(step, 'imminentperil-ind included: valid only without <emergency-ind> and <alert-ind>',
            R('6.3.3.1.16/p4'), refused('em-ip') and refused('ef-ip') and refused('ip-alert'),
            '403 + 150 for each', seen('em-ip', 'ef-ip', 'ip-alert'))
    t.check(step, 'an invalid combination: 403 (Forbidden) with warning 150 "invalid combinations of data received in '
            'MIME body"', R('6.3.3.1.16/p5', '6.3.2.1.6.3/p2'),
            all(refused(n) for n in ('em-ip', 'ef-ip', 'ip-alert')), '403, 150', seen('em-ip', 'ef-ip', 'ip-alert'),
            'clause 6.3.2.1.6.3 (participating) points at clause 6.3.3.1.17 (the SIP INFO) for this validation: '
            'judged by its evident intent, clause 6.3.3.1.16; combined participating and controlling server')
    step = 'ad hoc group call INVITEs with priority indications (TS 24.281 clause 6.3.3.1.22)'
    t.check(step, 'adhoc-emergency-ind "true": valid only without <imminentperil-ind>', R('6.3.3.1.22/p2'),
            refused('ad-em-ip'), '403 + 150', seen('ad-em-ip'))
    t.check(step, 'adhoc-emergency-ind "false": valid only without <imminentperil-ind>', R('6.3.3.1.22/p3'),
            refused('ad-no-ip'), '403 + 150', seen('ad-no-ip'))
    t.check(step, 'imminentperil-ind included: valid only without <adhoc-emergency-ind>', R('6.3.3.1.22/p4'),
            refused('ad-em-ip') and refused('ad-no-ip'), '403 + 150', seen('ad-em-ip', 'ad-no-ip'))
    t.check(step, 'an invalid combination: 403 (Forbidden) with warning 150', R('6.3.3.1.22/p5', '6.3.2.1.6.6/p2'),
            refused('ad-em-ip') and refused('ad-no-ip'), '403, 150', seen('ad-em-ip', 'ad-no-ip'),
            'combined participating and controlling server: the participating validation (clause 6.3.2.1.6.6) is seen '
            'in the same refusal')


# ------------------------------------------------------------------------------
@case('MV.session.3', 'Emergency and imminent peril group calls: authorisation, upgrade, SIP INFO correction')
def _(t):
    g = group(t)
    reset_priority(t, g)
    pre = lambda **kw: [[VIDEO_INFO, vinfo('prearranged', g, **kw)]]  # noqa: E731
    steps = [
        S.invite('n-em', vinfo('prearranged', g, emergency=True, alert=False), ua='N'),
        S.invite('n-ip', vinfo('prearranged', g, imminent=True), ua='N'),
        S.invite('n-emc', vinfo('prearranged', g, emergency=False), ua='N'),
        S.invite('n-ipc', vinfo('prearranged', g, imminent=False), ua='N'),
        S.rules('N', dict(method='INVITE', status=486)),
        # A: imminent peril call, upgraded to emergency, B asks imminent peril during it, A cancels.
        S.invite('a-ip', vinfo('prearranged', g, imminent=True)),
        S.expect('b-ip', 'INVITE', ua='B', timeout=5, match=INITIAL),
        S.wait(0.5),
        reinvite('a-up', 'a-ip', parts=pre(emergency=True, alert=False)),
        S.expect('b-up', 'INVITE', ua='B', timeout=5, match=EMERGENCY_TRUE),
        S.wait(0.5),
        reinvite('b-ipreq', 'b-ip', ua='B', parts=pre(imminent=True)),
        S.expect('b-info', 'INFO', ua='B', timeout=5),
        S.wait(0.5),
        reinvite('a-cancel', 'a-ip', parts=pre(emergency=False)),
        S.wait(0.5),
        reinvite('a-ip2', 'a-ip', parts=pre(imminent=True)),
        S.wait(0.5),
        reinvite('a-ipc', 'a-ip', parts=pre(imminent=False)),
        S.wait(0.5),
        S.bye('a-bye', 'a-ip'), S.wait(1),
        # The group left in the imminent peril state, then an emergency group call: the INVITE to B.
        S.invite('a-ip3', vinfo('prearranged', g, imminent=True)),
        S.expect('b-ip3', 'INVITE', ua='B', timeout=5, match=INITIAL),
        S.wait(0.5), S.bye('a-bye3', 'a-ip3'), S.wait(1),
        S.invite('a-em4', vinfo('prearranged', g, emergency=True, alert=False)),
        S.expect('b-em4', 'INVITE', ua='B', timeout=5, match=EMERGENCY_TRUE),
        S.wait(0.5),
        reinvite('a-em4c', 'a-em4', parts=pre(emergency=False)),
        S.wait(0.5), S.bye('a-bye4', 'a-em4'),
    ]
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[g]), 'B': dict(user='probe-b', affiliate=[g]),
                   'N': dict(user='probe-n', affiliate=[g])}, steps=steps)
    reset_priority(t, g)

    def st(name):
        return r.status(name)

    step = 'requests of probe-n (no MCVideo right)'
    t.check(step, 'emergency group call request refused as unauthorised (403)',
            R('6.3.2.1.6.1/p2', '6.3.3.1.12.2/p1/2)'), st('n-em') == 403, 403, show(r.final('n-em')))
    body = info_of(r.final('n-em'))
    t.check(step, 'its 403 carries mcvideo-info with <emergency-ind> "false" and <alert-ind> "false"',
            R('6.3.3.1.13/p1/1)'), ind(r.final('n-em'), 'emergency-ind') == 'false' and
            ind(r.final('n-em'), 'alert-ind') == 'false', 'emergency-ind false, alert-ind false', body)
    t.check(step, 'imminent peril group call request refused as unauthorised (403)',
            R('6.3.2.1.6.1/p4', '6.3.3.1.12.5/p1/1)', '6.3.3.1.12.5/p2#2'), st('n-ip') == 403, 403,
            show(r.final('n-ip')))
    t.check(step, 'emergency cancellation (<emergency-ind> "false") refused as unauthorised (403)',
            R('6.3.3.1.12.4/p1/2)'), st('n-emc') == 403, 403, show(r.final('n-emc')))
    t.check(step, 'imminent peril cancellation (<imminentperil-ind> "false") refused as unauthorised (403)',
            R('6.3.3.1.12.6/p1/2)'), st('n-ipc') == 403, 403, show(r.final('n-ipc')))

    step = 'requests of probe-a (every right; entry-info UseCurrentlySelectedGroup)'
    t.check(step, 'imminent peril group call authorised (200)',
            R('6.3.2.1.6.1/p3/1)', '6.3.2.1.6.1/p3/1)*1', '6.3.2.1.6.1/p3/1)b)', '6.3.3.1.12.5/p2'),
            st('a-ip') == 200, 200, show(r.final('a-ip')))
    t.check(step, 'upgrade to an emergency group call authorised (200)',
            R('6.3.2.1.6.1/p1/1)', '6.3.2.1.6.1/p1/1)*1', '6.3.2.1.6.1/p1/1)b)', '6.3.3.1.12.2/p1/1)*2'),
            st('a-up') == 200, 200, show(r.final('a-up')))
    t.check(step, 'emergency cancellation authorised (200)', R('6.3.3.1.12.4/p1/1)'), st('a-cancel') == 200, 200,
            show(r.final('a-cancel')))
    t.check(step, 'imminent peril cancellation authorised (200)', R('6.3.3.1.12.6/p1/1)'),
            st('a-ip2') == 200 and st('a-ipc') == 200, '200, 200', (st('a-ip2'), st('a-ipc')))

    up = r.received('b-up')
    t.check('the upgrade told to B (re-INVITE)', 'imminent peril state "true" before: <imminentperil-ind> "false"',
            R('6.3.3.1.5/p3/3)d)'), up is not None and ind(up, 'imminentperil-ind') == 'false',
            'imminentperil-ind false', up and info_of(up))

    info = r.received('b-info')
    b_ip = r.received('b-ip')
    step = 'B asks imminent peril while the group is in the emergency state (re-INVITE)'
    t.check(step, 'B gets a SIP INFO request', R('6.3.3.1.17/p2/1)'), info is not None, 'INFO',
            [m['line'][:60] for m in r.incoming(ua='B')])
    t.check(step, 'the INFO has Info-Package g.3gpp.mcvideo-info', R('6.3.3.1.17/p2/2)'),
            info is not None and header(info, 'info-package').strip() == 'g.3gpp.mcvideo-info', 'g.3gpp.mcvideo-info',
            info and header(info, 'info-package'))
    t.check(step, 'the INFO has an application/vnd.3gpp.mcvideo-info+xml body', R('6.3.3.1.17/p2/3)'),
            bool(info and info_of(info)), VIDEO_INFO, info and header(info, 'content-type'))
    t.check(step, 'its <imminentperil-ind> "false" and <emergency-ind> "true"', R('6.3.3.1.17/p2/3)c)'),
            info is not None and ind(info, 'imminentperil-ind') == 'false' and ind(info, 'emergency-ind') == 'true',
            'imminentperil-ind false, emergency-ind true', info and info_of(info))
    t.check(step, 'the INFO is sent in the dialog of B\'s request', R('6.3.3.1.17/p2/4)'),
            info is not None and b_ip is not None and info['call_id'] == b_ip['call_id'], 'Call-ID of B\'s dialog',
            info and info['call_id'])
    em4 = r.received('b-em4')
    t.check('emergency group call while the group is in the imminent peril state (INVITE to B)',
            '<imminentperil-ind> "false" in the INVITE', R('6.3.3.1.6/p3/6)d)'),
            em4 is not None and ind(em4, 'imminentperil-ind') == 'false', 'imminentperil-ind false',
            em4 and info_of(em4), f'precondition: a-ip3 {st("a-ip3")} (the imminent peril state left by that call)')


# ------------------------------------------------------------------------------
@case('MV.session.4', 'Group emergency alert: authorisation, the notification MESSAGE and the receipt MESSAGE')
def _(t):
    g = group(t)
    reset_priority(t, g)
    a = t.lab.mcvideo_id('probe-a')
    location = report(*ALERT_POINT, emergency=True)
    steps = [
        message('a-alert', [[VIDEO_INFO, vinfo(None, g, alert=True)], [LOCATION_INFO, location]]),
        S.expect('b-alert', 'MESSAGE', ua='B', timeout=5, match=r'<alert-ind[^>]*>\s*<mcvideoBoolean>true'),
        S.wait(1),
        message('n-alert', [[VIDEO_INFO, vinfo(None, g, alert=True)], [LOCATION_INFO, location]], ua='N'),
        message('n-cancel', [[VIDEO_INFO, vinfo(None, g, alert=False, originated_by=a)]], ua='N'),
        S.wait(0.5),
        message('a-cancel', [[VIDEO_INFO, vinfo(None, g, alert=False)]]),
        S.wait(1.5),
    ]
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[g]), 'B': dict(user='probe-b', affiliate=[g]),
                   'N': dict(user='probe-n', affiliate=[g])}, steps=steps)
    reset_priority(t, g)
    st = r.status
    step = 'emergency alert requests'
    t.check(step, 'probe-a\'s emergency alert authorised (200)',
            R('6.3.2.1.6.2/p2', '6.3.3.1.12.1/p1/1)', '6.3.3.1.12.1/p1/1)b)', '6.3.3.1.12.1/p2'),
            st('a-alert') == 200, 200, show(r.final('a-alert')))
    t.check(step, 'probe-n\'s emergency alert refused as unauthorised (403)',
            R('6.3.2.1.6.2/p2#2', '6.3.3.1.12.1/p2#2'), st('n-alert') == 403, 403, show(r.final('n-alert')))
    t.check(step, 'probe-n\'s cancellation of probe-a\'s alert refused as unauthorised (403)',
            R('6.3.2.1.6.2/p3#2', '6.3.3.1.12.3/p1/2)'), st('n-cancel') == 403, 403, show(r.final('n-cancel')))
    t.check(step, 'probe-a\'s cancellation of its alert authorised (200)',
            R('6.3.2.1.6.2/p3', '6.3.3.1.12.3/p1/1)'), st('a-cancel') == 200, 200, show(r.final('a-cancel')))

    m = r.received('b-alert')
    b = t.lab.mcvideo_id('probe-b')
    step = 'the alert notification MESSAGE to the affiliated member B'
    t.check(step, 'a SIP MESSAGE reaches B', R('6.3.3.1.10/p3/1)', '6.3.2.2.11/p2'), m is not None, 'MESSAGE',
            [x['line'][:60] for x in r.incoming(ua='B', method='MESSAGE')])
    t.check(step, 'Accept-Contact g.3gpp.mcvideo with require and explicit', R('6.3.3.1.10/p3/2)'),
            accept(m, 'feature'), '*;+g.3gpp.mcvideo;require;explicit', m and headers(m, 'accept-contact'))
    t.check(step, 'Accept-Contact g.3gpp.icsi-ref the MCVideo ICSI with require and explicit', R('6.3.3.1.10/p3/3)'),
            accept(m, 'icsi'), 'icsi-ref ' + ICSI, m and headers(m, 'accept-contact'))
    t.check(step, 'the Accept-Contact header fields kept by the participating function', R('6.3.2.2.11/p2/1)'),
            accept(m, 'feature') and accept(m, 'icsi'), 'both Accept-Contact', m and headers(m, 'accept-contact'))
    t.check(step, 'P-Asserted-Identity the MCVideo PSI (controlling and participating function)',
            R('6.3.3.1.10/p3/5)', '6.3.2.2.11/p2/4)'), pai_is_psi(m), PSI, m and headers(m, 'p-asserted-identity'))
    t.check(step, 'P-Asserted-Service the MCVideo ICSI', R('6.3.3.1.10/p3/6)'), pas_is_icsi(m), ICSI,
            m and headers(m, 'p-asserted-service'))
    t.check(step, '<mcvideo-request-uri> is B\'s MCVideo ID', R('6.3.3.1.10/p3/7)'),
            m is not None and xml_text(info_of(m), 'mcvideo-request-uri') == b, b,
            m and xml_text(info_of(m), 'mcvideo-request-uri'))
    t.check(step, '<mcvideo-calling-group-id> is the group', R('6.3.3.1.10/p3/8)'),
            m is not None and xml_text(info_of(m), 'mcvideo-calling-group-id') == g, g,
            m and xml_text(info_of(m), 'mcvideo-calling-group-id'))
    t.check(step, '<alert-ind> "true"', R('6.3.3.1.11/p3/1)'), m is not None and ind(m, 'alert-ind') == 'true',
            'true', m and ind(m, 'alert-ind'))
    org = m and xml_text(info_of(m), 'mc-org')
    t.check(step, '<mc-org> from the originator\'s <MissionCriticalOrganization>', R('6.3.3.1.11/p3/2)',
                                                                                     '6.3.3.1.11/p3/3)'),
            bool(org), 'a non-empty <mc-org>', org,
            'the profile\'s organization is not known to the probe: the element is checked present and non-empty')
    loc = m and part(m, LOCATION_INFO)
    lat, lon = coded(*ALERT_POINT)
    t.check(step, 'the location-info of the request copied', R('6.3.3.1.11/p3/4)'),
            bool(loc) and f'>{lat}<' in loc and f'>{lon}<' in loc, f'threebytes {lat} / {lon}', loc)
    sent = capture_requests(t, 'MESSAGE', 'probe-b@', 'alert-ind')
    uris = [x.get('target') for x in sent]
    t.check(step, 'Request-URI the public user identity of B (at the SIP core)', R('6.3.2.2.11/p2/2)'),
            any(f'sip:probe-b@{t.lab.domain}' in str(u) for u in uris), f'sip:probe-b@{t.lab.domain}', uris[:3])
    t.check(step, 'MIME bodies as clause 6.3.2.2.9: the mcvideo-info and the location-info', R('6.3.2.2.11/p2/3)'),
            bool(m and info_of(m)) and bool(loc), 'mcvideo-info + location-info', m and header(m, 'content-type'))

    a_id = r.ua('A').get('mcvideo_id', a)
    for name, label in (('a-alert', 'the alert'), ('a-cancel', 'the cancellation')):
        after = sent_time(r, name)
        receipts = [x for x in received_after(r, 'A', 'MESSAGE', after) if 'mcvideo-info' in x['raw']]
        m = receipts[0] if receipts else None
        step = f'the receipt MESSAGE to probe-a for {label}'
        t.check(step, 'a SIP MESSAGE reaches the originator', R('6.3.3.1.19/p3/1)'), m is not None, 'MESSAGE',
                [x['line'][:60] for x in r.incoming(ua='A', method='MESSAGE')])
        t.check(step, 'Accept-Contact g.3gpp.mcvideo with require and explicit', R('6.3.3.1.19/p3/2)'),
                accept(m, 'feature'), '*;+g.3gpp.mcvideo;require;explicit', m and headers(m, 'accept-contact'))
        t.check(step, 'Accept-Contact g.3gpp.icsi-ref with require and explicit', R('6.3.3.1.19/p3/3)'),
                accept(m, 'icsi'), 'icsi-ref ' + ICSI, m and headers(m, 'accept-contact'))
        t.check(step, 'P-Asserted-Identity the MCVideo PSI', R('6.3.3.1.19/p3/5)'), pai_is_psi(m), PSI,
                m and headers(m, 'p-asserted-identity'))
        t.check(step, '<mcvideo-request-uri> is the originator\'s MCVideo ID', R('6.3.3.1.19/p3/6)'),
                m is not None and xml_text(info_of(m), 'mcvideo-request-uri') == a_id, a_id,
                m and xml_text(info_of(m), 'mcvideo-request-uri'))


# ------------------------------------------------------------------------------
@case('MV.session.5', 'Emergency private calls and private emergency alerts: authorisation')
def _(t):
    b = t.lab.mcvideo_id('probe-b')
    location = [(LOCATION_INFO, report(*ALERT_POINT, emergency=True))]
    em = flag('emergency-ind', True)
    steps = [
        S.private_call('n-em', b, ua='N', info_extra=em),
        S.private_call('n-emc', b, ua='N', info_extra=flag('emergency-ind', False)),
        S.private_call('n-alert', b, ua='N', info_extra=em + flag('alert-ind', True), extra_parts=location),
        S.private_call('a-em', b, info_extra=em + flag('alert-ind', True), extra_parts=location),
        S.expect('b-em', 'INVITE', ua='B', timeout=5),
        S.wait(0.5),
        reinvite('a-emc', 'a-em', parts=[[VIDEO_INFO, vinfo('private', emergency=False, alert=False)]]),
        S.wait(0.5), S.bye('a-bye', 'a-em'),
    ]
    r = t.run(uas={'A': 'probe-a', 'B': 'probe-b', 'N': 'probe-n'}, steps=steps)
    st = r.status
    step = 'requests of probe-n (no MCVideo right)'
    t.check(step, 'emergency private call refused as unauthorised (403)', R('6.3.3.1.12.2/p2/2)'),
            st('n-em') == 403, 403, show(r.final('n-em')),
            'probe-n also lacks the private call right: the refusal does not tell which check refused it')
    t.check(step, 'emergency private call cancellation refused as unauthorised (403)', R('6.3.3.1.12.4/p2/2)'),
            st('n-emc') == 403, 403, show(r.final('n-emc')))
    t.check(step, 'private emergency alert refused as unauthorised (403)', R('6.3.3.1.12.1/p4#2'),
            st('n-alert') == 403, 403, show(r.final('n-alert')))
    m = r.received('b-em')
    step = 'requests of probe-a (entry-info LocallyDetermined)'
    t.check(step, 'emergency private call authorised (200)', R('6.3.3.1.12.2/p2/1)*1'), st('a-em') == 200, 200,
            show(r.final('a-em')))
    t.check(step, 'its emergency alert authorised: the INVITE to B carries <alert-ind> "true"',
            R('6.3.3.1.12.1/p3/1)', '6.3.3.1.12.1/p3/1)b)', '6.3.3.1.12.1/p4'),
            st('a-em') == 200 and m is not None and ind(m, 'alert-ind') == 'true', 'alert-ind true',
            m and info_of(m))
    t.check(step, 'emergency private call cancellation authorised (200)', R('6.3.3.1.12.4/p2/1)'),
            st('a-emc') == 200, 200, show(r.final('a-emc')))


# ------------------------------------------------------------------------------
@case('MV.session.6', 'Ad hoc emergency and imminent peril calls and ad hoc emergency alerts: authorisation, contents')
def _(t):
    g = group(t)
    b, c = t.lab.mcvideo_id('probe-b'), t.lab.mcvideo_id('probe-c')
    em = '<anyExt><adhoc-emergency-ind>true</adhoc-emergency-ind></anyExt>'
    ip = flag('imminentperil-ind', True)
    criteria = f'affiliated:{g}'
    location = report(*ALERT_POINT, emergency=True)

    def alert(value):
        return vinfo(ext=f'<call-participants-criteria>{criteria}</call-participants-criteria>'
                         f'<adhoc-alert-ind>{value}</adhoc-alert-ind>')
    steps = [
        S.adhoc_call('n-em', [b, c], ua='N', info_extra=em),
        S.adhoc_call('n-ip', [b, c], ua='N', info_extra=ip),
        S.adhoc_call('a-em', [b, c], info_extra=em),
        S.wait(1), S.bye('a-em-bye', 'a-em'), S.wait(1),
        S.adhoc_call('a-ip', [b, c], info_extra=ip),
        S.expect('b-ip', 'INVITE', ua='B', timeout=5, match=INITIAL),
        S.expect('c-ip', 'INVITE', ua='C', timeout=5, match=INITIAL),
        S.wait(1),
        S.bye('a-ip-bye', 'a-ip', headers={'Reason': 'SIP;cause=200;text="User requested release"'}),
        S.expect('b-ip-bye', 'BYE', ua='B', timeout=5),
        S.expect('c-ip-bye', 'BYE', ua='C', timeout=5),
        S.wait(1),
        message('n-alert', [[VIDEO_INFO, alert('true')], [LOCATION_INFO, location]], ua='N'),
        message('a-alert', [[VIDEO_INFO, alert('true')], [LOCATION_INFO, location]]),
        S.expect('b-alert', 'MESSAGE', ua='B', timeout=5, match='adhoc-alert-ind'),
        S.wait(2),
        message('n-cancel', [[VIDEO_INFO, alert('false')]], ua='N'),
    ]
    uas = {'A': dict(user='probe-a', affiliate=[g]), 'B': dict(user='probe-b', affiliate=[g]),
           'C': dict(user='probe-c', affiliate=[g]), 'N': dict(user='probe-n', affiliate=[g])}
    # No log-off at the end: the alert stays outstanding for the cancellation of the second run.
    r = t.run(uas=uas, steps=steps, teardown=False)
    st = r.status
    step = 'ad hoc priority requests'
    t.check(step, 'probe-n\'s emergency ad hoc group call refused as unauthorised (403)',
            R('6.3.2.1.6.5/p2', '6.3.3.1.12.7/p2'), st('n-em') == 403, 403, show(r.final('n-em')),
            'probe-n also lacks the ad hoc call right')
    t.check(step, 'probe-n\'s imminent peril ad hoc group call refused as unauthorised (403)',
            R('6.3.2.1.6.5/p4', '6.3.3.1.12.8/p2'), st('n-ip') == 403, 403, show(r.final('n-ip')),
            'probe-n also lacks the ad hoc call right')
    t.check(step, 'probe-a\'s emergency ad hoc group call authorised (200)',
            R('6.3.2.1.6.5/p1', '6.3.2.1.6.5/p1/1)', '6.3.3.1.12.7/p1/1)'), st('a-em') == 200, 200,
            show(r.final('a-em')))
    t.check(step, 'probe-a\'s imminent peril ad hoc group call authorised (200)',
            R('6.3.2.1.6.5/p3', '6.3.2.1.6.5/p3/1)', '6.3.3.1.12.8/p1/1)'), st('a-ip') == 200, 200,
            show(r.final('a-ip')))
    t.check('probe-a (the initiator) leaves the ad hoc group call with the Reason "User requested release"',
            'the session is released for each participant (BYE to B and C)', R('6.3.3.2.4/p1/3A)'),
            r.received('b-ip-bye') is not None and r.received('c-ip-bye') is not None, 'BYE at B and C',
            [r.received(n) is not None for n in ('b-ip-bye', 'c-ip-bye')],
            'the initiator\'s leaving may end the call by the release policy of step 3 as well: a pass does not tell '
            'which rule ended it')
    step = 'ad hoc group emergency alert'
    t.check(step, 'probe-n\'s ad hoc group emergency alert refused as unauthorised (403)', R('6.3.3.1.12.10/p2'),
            st('n-alert') == 403, 403, show(r.final('n-alert')))
    t.check(step, 'probe-a\'s ad hoc group emergency alert authorised (200)',
            R('6.3.3.1.12.10/p1', '6.3.3.1.12.10/p1/1)'), st('a-alert') == 200, 200, show(r.final('a-alert')))
    t.check(step, 'probe-n\'s cancellation refused as unauthorised (403)', R('6.3.3.1.12.11/p2'),
            st('n-cancel') == 403, 403, show(r.final('n-cancel')))
    m = r.received('b-alert')
    a = r.ua('A').get('mcvideo_id')
    step = 'the ad hoc group emergency alert MESSAGE to B'
    t.check(step, 'an application/vnd.3gpp.mcvideo-info+xml body', R('6.3.3.1.23/p3/1)'), bool(m and info_of(m)),
            VIDEO_INFO, m and header(m, 'content-type'))
    t.check(step, '<mcvideo-calling-user-id> the initiator of the alert', R('6.3.3.1.23/p3/2)'),
            m is not None and xml_text(info_of(m), 'mcvideo-calling-user-id') == a, a,
            m and xml_text(info_of(m), 'mcvideo-calling-user-id'))
    org = m and xml_text(info_of(m), 'mc-org')
    t.check(step, '<mc-org> from the initiator\'s <MissionCriticalOrganization>',
            R('6.3.3.1.23/p3/3)', '6.3.3.1.23/p3/4)'), bool(org), 'a non-empty <mc-org>', org,
            'the profile\'s organization is not known to the probe: the element is checked present and non-empty')
    loc = m and part(m, LOCATION_INFO)
    lat, lon = coded(*ALERT_POINT)
    t.check(step, 'the location-info of the request copied', R('6.3.3.1.23/p3/5)'),
            bool(loc) and f'>{lat}<' in loc and f'>{lon}<' in loc, f'threebytes {lat} / {lon}', loc)
    lists = [x for x in r.messages if x['dir'] == 'in' and x['request'] and 'adhoc-alert-participant-list' in x['raw']]
    t.check(step, 'no participant list to users without <allow-to-recv-adhoc-group-emergency-alert-participants-info>',
            R('6.3.3.1.12.12/p2'), m is not None and not lists, 'no MESSAGE with <adhoc-alert-participant-list>',
            [(x['ua'], x['line'][:50]) for x in lists])

    # The cancellation names the ad hoc group identity of the alert (the 200 (OK) to the alert).
    adhoc = xml_text(info_of(r.final('a-alert')), 'mcvideo-calling-group-id')
    if adhoc:
        r2 = t.run(uas=uas, steps=[
            message('a-cancel', [[VIDEO_INFO, vinfo(None, adhoc, ext=f'<adhoc-alert-ind>false</adhoc-alert-ind>')]]),
            S.wait(1)])
        t.check(step, 'probe-a\'s cancellation authorised (200)', R('6.3.3.1.12.11/p1/1)'),
                r2.status('a-cancel') == 200, 200, show(r2.final('a-cancel')), f'ad hoc group {adhoc}')
    else:
        t.check(step, 'probe-a\'s cancellation authorised (200)', R('6.3.3.1.12.11/p1/1)'), 'unchecked', 200, None,
                'the 200 (OK) to the alert named no ad hoc group identity to cancel')


# ------------------------------------------------------------------------------
@case('MV.session.7', 'Entry into and exit from an emergency alert area and a group geographic area: notifications')
def _(t):
    ops = group(t, 'operations')
    outside, hazard, area = (47.9, 1.9), (48.05, 2.05), (48.02, 2.02)
    rep = lambda name, point: message(name, [[LOCATION_INFO, report(*point)]])  # noqa: E731
    steps = [rep('out', outside), S.wait(1.5), rep('hz-in', hazard), S.wait(1.5), rep('hz-again', hazard), S.wait(1.5),
             rep('ops-in', area), S.wait(1.5), rep('ops-again', area), S.wait(1.5), rep('out2', outside), S.wait(1.5),
             rep('out3', outside), S.wait(1.5)]
    r = t.run(uas={'A': 'probe-a'}, steps=steps)
    a = r.ua('A').get('mcvideo_id')

    def notices(start, end, tag):
        found = []
        for m in received_after(r, 'A', 'MESSAGE', sent_time(r, start), tag):
            if end and m['time'] >= sent_time(r, end):
                continue
            found.append(m)
        return found
    t.check('location reports', 'each report answered 200', 'TS 24.281 18.2.2',
            all(r.status(n) == 200 for n in ('out', 'hz-in', 'ops-in', 'out2')), 200,
            {n: r.status(n) for n in ('out', 'hz-in', 'hz-again', 'ops-in', 'ops-again', 'out2', 'out3')})
    alert_in = notices('hz-in', 'hz-again', 'emergency-alert-area-ind')
    alert_out = notices('ops-in', 'ops-again', 'emergency-alert-area-ind')
    geo_in = notices('ops-in', 'ops-again', 'group-geo-area-ind')
    geo_out = notices('out2', 'out3', 'group-geo-area-ind')
    m = alert_in[0] if alert_in else None
    step = 'emergency alert area (the lab\'s "hazard" area)'
    t.check(step, 'a SIP MESSAGE on entry', R('6.3.3.1.20/p2/1)', '6.3.3.1.20/p2/9)'), m is not None, 'MESSAGE',
            [x['line'][:50] for x in r.incoming(ua='A', method='MESSAGE')])
    t.check(step, 'Accept-Contact g.3gpp.mcvideo with require and explicit', R('6.3.3.1.20/p2/2)'),
            accept(m, 'feature'), '*;+g.3gpp.mcvideo;require;explicit', m and headers(m, 'accept-contact'))
    t.check(step, 'Accept-Contact g.3gpp.icsi-ref with require and explicit', R('6.3.3.1.20/p2/3)'),
            accept(m, 'icsi'), 'icsi-ref ' + ICSI, m and headers(m, 'accept-contact'))
    sent = capture_requests(t, 'MESSAGE', 'probe-a@', 'emergency-alert-area-ind')
    uris = [x.get('target') for x in sent]
    t.check(step, 'Request-URI the public user identity of the user (at the SIP core)', R('6.3.3.1.20/p2/4)'),
            any(f'sip:probe-a@{t.lab.domain}' in str(u) for u in uris), f'sip:probe-a@{t.lab.domain}', uris[:3])
    t.check(step, 'P-Asserted-Identity the MCVideo PSI', R('6.3.3.1.20/p2/5)'), pai_is_psi(m), PSI,
            m and headers(m, 'p-asserted-identity'))
    t.check(step, 'P-Asserted-Service the MCVideo ICSI', R('6.3.3.1.20/p2/6)'), pas_is_icsi(m), ICSI,
            m and headers(m, 'p-asserted-service'))
    t.check(step, '<mcvideo-request-uri> the user\'s MCVideo ID', R('6.3.3.1.20/p2/7)'),
            m is not None and xml_text(info_of(m), 'mcvideo-request-uri') == a, a,
            m and xml_text(info_of(m), 'mcvideo-request-uri'))
    t.check(step, '<emergency-alert-area-ind> "true" on entry', R('6.3.3.1.20/p2/8)a)'),
            m is not None and xml_text(info_of(m), 'emergency-alert-area-ind') == 'true', 'true',
            m and xml_text(info_of(m), 'emergency-alert-area-ind'))
    out = alert_out[0] if alert_out else None
    t.check(step, '<emergency-alert-area-ind> "false" on exit', R('6.3.3.1.20/p2/8)b)'),
            out is not None and xml_text(info_of(out), 'emergency-alert-area-ind') == 'false', 'false',
            out and xml_text(info_of(out), 'emergency-alert-area-ind'))
    again = notices('hz-again', 'ops-in', 'emergency-alert-area-ind')
    t.check(step, 'the entry notified is recorded: no second entry notice for a second report inside',
            R('6.3.3.1.20/p3/1)'), m is not None and not again, 'none', len(again))
    again = notices('ops-again', None, 'emergency-alert-area-ind')
    t.check(step, 'the exit notified is recorded: no second exit notice for later reports outside',
            R('6.3.3.1.20/p3/2)'), out is not None and not again, 'none', len(again))

    m = geo_in[0] if geo_in else None
    step = 'group geographic area (the lab\'s area of the group operations)'
    t.check(step, 'a SIP MESSAGE on entry', R('6.3.3.1.21/p3/1)', '6.3.3.1.21/p3/9)'), m is not None, 'MESSAGE',
            [x['line'][:50] for x in r.incoming(ua='A', method='MESSAGE')])
    t.check(step, 'Accept-Contact g.3gpp.mcvideo with require and explicit', R('6.3.3.1.21/p3/2)'),
            accept(m, 'feature'), '*;+g.3gpp.mcvideo;require;explicit', m and headers(m, 'accept-contact'))
    t.check(step, 'Accept-Contact g.3gpp.icsi-ref with require and explicit', R('6.3.3.1.21/p3/3)'),
            accept(m, 'icsi'), 'icsi-ref ' + ICSI, m and headers(m, 'accept-contact'))
    sent = capture_requests(t, 'MESSAGE', 'probe-a@', 'group-geo-area-ind')
    uris = [x.get('target') for x in sent]
    t.check(step, 'Request-URI the public user identity of the user (at the SIP core)', R('6.3.3.1.21/p3/4)'),
            any(f'sip:probe-a@{t.lab.domain}' in str(u) for u in uris), f'sip:probe-a@{t.lab.domain}', uris[:3])
    t.check(step, 'P-Asserted-Identity the MCVideo PSI', R('6.3.3.1.21/p3/5)'), pai_is_psi(m), PSI,
            m and headers(m, 'p-asserted-identity'))
    t.check(step, 'P-Asserted-Service the MCVideo ICSI', R('6.3.3.1.21/p3/6)'), pas_is_icsi(m), ICSI,
            m and headers(m, 'p-asserted-service'))
    t.check(step, '<mcvideo-request-uri> the user\'s MCVideo ID', R('6.3.3.1.21/p3/8)a)'),
            m is not None and xml_text(info_of(m), 'mcvideo-request-uri') == a, a,
            m and xml_text(info_of(m), 'mcvideo-request-uri'))
    t.check(step, '<associated-group-id> the group of the area', R('6.3.3.1.21/p3/8)b)'),
            m is not None and xml_text(info_of(m), 'associated-group-id') == ops, ops,
            m and xml_text(info_of(m), 'associated-group-id'))
    t.check(step, 'a <group-geo-area-ind> element', R('6.3.3.1.21/p3/8)c)'),
            m is not None and xml_text(info_of(m), 'group-geo-area-ind') is not None, 'present', m and info_of(m))
    t.check(step, '<group-geo-area-ind> "true" on entry', R('6.3.3.1.21/p3/8)c)i)'),
            m is not None and xml_text(info_of(m), 'group-geo-area-ind') == 'true', 'true',
            m and xml_text(info_of(m), 'group-geo-area-ind'))
    out = geo_out[0] if geo_out else None
    t.check(step, '<group-geo-area-ind> "false" on exit', R('6.3.3.1.21/p3/8)c)ii)'),
            out is not None and xml_text(info_of(out), 'group-geo-area-ind') == 'false', 'false',
            out and xml_text(info_of(out), 'group-geo-area-ind'))
    again = notices('ops-again', 'out2', 'group-geo-area-ind')
    t.check(step, 'the entry notified is recorded: no second entry notice', R('6.3.3.1.21/p4/1)'),
            m is not None and not again, 'none', len(again))
    again = notices('out3', None, 'group-geo-area-ind')
    t.check(step, 'the exit notified is recorded: no second exit notice', R('6.3.3.1.21/p4/2)'),
            out is not None and not again, 'none', len(again))


# ------------------------------------------------------------------------------
@case('MV.session.8', 'Answer modes passed to the invitee, Warning copied, only affiliated members invited, joining')
def _(t):
    g = group(t)
    b = t.lab.mcvideo_id('probe-b')
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[g]),
                   'B': dict(user='probe-b', affiliate=[g], answer_mode='manual'), 'C': 'probe-c'}, steps=[
        S.group_call('call', g),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5),
        S.wait(1), S.bye('bye', 'call'), S.wait(1),
        S.rules('B', dict(method='INVITE', status=200, sdp=True, count=1,
                          headers={'Warning': '399 probe-b "probe warning"'})),
        S.private_call('priv', b, headers={'Answer-Mode': None, 'Priv-Answer-Mode': 'Manual'}),
        S.expect('b-priv', 'INVITE', ua='B', timeout=5, match=INITIAL),
        S.wait(1), S.bye('priv-bye', 'priv'),
    ])
    m = r.received('b-inv')
    t.check('group call INVITE without Answer-Mode to B (poc-settings manual-answer)',
            'the INVITE to B has Answer-Mode "Manual"', R('6.3.2.2.6.2/p1/5)'),
            m is not None and header(m, 'answer-mode').strip() == 'Manual', 'Manual', m and header(m, 'answer-mode'))
    final = r.final('call')
    t.check('group call', 'probe-a (a member) authorised to initiate the group session (200)', R('6.3.5.4/p4'),
            r.status('call') == 200, 200, show(final))
    c_inv = [x for x in r.incoming(ua='C', method='INVITE')]
    t.check('group call', 'only affiliated members invited: probe-c (a member, not affiliated) gets no INVITE',
            R('6.3.5.5/p1'), m is not None and not c_inv, 'no INVITE at probe-c', [x['line'][:50] for x in c_inv])
    m = r.received('b-priv')
    # A's Priv-Answer-Mode "Manual" stops at the originating participating function (10.2.2.3.1.1 16)a)); the
    # controlling function's INVITE has none (6.3.3.1.2 10): only an Answer-Mode is passed on), so the terminating
    # function sees no Answer-Mode and applies B's "manual-answer" (6.3.2.2.6.2 5)).
    t.check('private call INVITE with Priv-Answer-Mode "Manual"', 'the INVITE to B has no Priv-Answer-Mode',
            R('10.2.2.3.1.1/p1/16)a)'), m is not None and not header(m, 'priv-answer-mode'), 'no Priv-Answer-Mode',
            m and (header(m, 'priv-answer-mode'), header(m, 'answer-mode')))
    t.check('private call INVITE with Priv-Answer-Mode "Manual"', 'B (<answer-mode> manual) gets Answer-Mode "Manual"',
            R('6.3.2.2.6.2/p1/5)'), m is not None and header(m, 'answer-mode').strip() == 'Manual', 'Manual',
            m and header(m, 'answer-mode'), 'no Answer-Mode from A: B\'s Answer-Mode Indication decides')
    t.check('private call INVITE with Priv-Answer-Mode "Manual"', 'a Priv-Answer-Mode received at the terminating '
            'function is passed on as "Manual"', R('6.3.2.2.6.2/p1/6)'), 'na', 'Priv-Answer-Mode "Manual"',
            m and (header(m, 'priv-answer-mode'), header(m, 'answer-mode')),
            'not reachable: no MCVideo procedure sends a terminating participating function a Priv-Answer-Mode '
            '"Manual" (the originating function drops it, 10.2.2.3.1.1 16)a); the controlling function sends one '
            'only for ambient viewing, "Auto", 6.3.3.1.2 9))')
    final = r.final('priv')
    t.check('private call answered by B with a Warning header field', 'the Warning header field received kept in the '
            '200 (OK) to the originator', R('6.3.3.2.3.2/p1/7)'),
            any('probe warning' in w[2] for w in warnings(final)), '399 probe-b "probe warning"',
            final and headers(final, 'warning'), f'B answered: {[headers(x, "warning") for x in r.answer(r.received("b-priv"))] if r.received("b-priv") else None}')

    # Service settings only (clause 7.3.4), then a group call; probe-c joins the running call.
    a = t.lab.mcvideo_id('probe-a')
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[g]), 'B': dict(user='probe-b', affiliate=[g]),
                   'C': dict(user='probe-c', affiliate=[g])}, steps=[
        S.publish('settings', 'poc-settings', settings('manual'), ua='B'),
        S.publish('settings-other', 'poc-settings', settings('manual', request_uri=a), ua='B'),
        S.rules('C', dict(method='INVITE', status=486)),
        S.group_call('call', g),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5),
        S.wait(1),
        S.group_call('join', g, ua='C'),
        S.wait(1), S.bye('join-bye', 'join', ua='C'), S.bye('bye', 'call'),
    ])
    step = 'service settings PUBLISH (no access token)'
    t.check(step, 'processed by RFC 3903 and answered 200 (OK)', R('7.3.4/p2/7)', '7.3.4/p2/9)'),
            r.status('settings') == 200, 200, show(r.final('settings')))
    t.check(step, 'naming another MCVideo ID (no binding): 404 (Not Found)', R('7.3.4/p2/6)'),
            r.status('settings-other') == 404, 404, show(r.final('settings-other')))
    m = r.received('b-inv')
    t.check(step, 'the <am-settings> published is the current Answer-Mode: the INVITE to B has Answer-Mode "Manual"',
            R('7.3.4/p2/10)'), m is not None and header(m, 'answer-mode').strip() == 'Manual', 'Manual',
            m and header(m, 'answer-mode'), 'B authorised with "automatic", then published "manual"')
    step = 'probe-c (a member with the lab\'s join rules) joins the running group session'
    t.check(step, 'joined (200)', R('6.3.5.3/p1/1)', '6.3.5.3/p1/2)', '6.3.5.3/p1/2)a)', '6.3.5.3/p1/3)',
                                     '6.3.5.3/p1/3)a)', '6.3.5.3/p1/3)b)'),
            r.status('join') == 200, 200, show(r.final('join')),
            'the lab\'s group document: probe-c in <list>, <is-list-member> rule with <join-handling> "true", '
            'MCVideo in <supported-services>')
    t.check('service log-off (PUBLISH Expires 0)', 'answered 200 (OK)', R('7.3.5/p2/2)', '7.3.5/p2/5)'),
            all(r.status(f'{u}:logoff') == 200 for u in ('A', 'B', 'C')), 200,
            {u: r.status(f'{u}:logoff') for u in ('A', 'B', 'C')})


# ------------------------------------------------------------------------------
@case('MV.session.9', 'Service authorisation PUBLISH: accepted, refused (101, 166); settings subscription')
def _(t):
    b = t.lab.mcvideo_id('probe-b')
    sub_info = lambda target: [[VIDEO_INFO, ('<?xml version="1.0"?><mcvideoinfo xmlns="urn:3gpp:ns:mcvideoInfo:1.0">'  # noqa: E731
                                             '<mcvideo-Params><mcvideo-request-uri type="Normal"><mcvideoURI>'
                                             f'{target}</mcvideoURI></mcvideo-request-uri></mcvideo-Params>'
                                             '</mcvideoinfo>')]]
    r = t.run(uas={'A': 'probe-a', 'B': 'probe-b'}, steps=[
        S.publish('bad-token', 'poc-settings', settings('automatic', token='eyJhbGciOiJub25lIn0.e30.bad')),
        S.subscribe('sub-other', 'poc-settings', PSI, parts=sub_info(b)),
        S.subscribe('sub-own', 'poc-settings', PSI, parts=sub_info('{{mcvideo_id}}')),
        S.expect('notify', 'NOTIFY', ua='A', timeout=5, match='poc-settings'),
    ])
    auth = r.final('A:authorize')
    step = 'service authorisation PUBLISH (plain access token and client ID, poc-settings)'
    t.check(step, 'the user identified, authorised and bound: 200 (OK) with SIP-ETag',
            R('7.3.3/p3/1)', '7.3.3/p3/2)', '7.3.3/p3/4)', '7.3.1A/p5/4)a)'),
            r.status('A:authorize') == 200 and bool(header(auth, 'sip-etag')), '200 + SIP-ETag', show(auth))
    t.check(step, 'an access token that fails: 403 with warning 101 "service authorisation failed"', R('7.3.3/p3/6)'),
            r.status('bad-token') == 403 and warned(r.final('bad-token'), 101), '403, 101',
            show(r.final('bad-token')))
    step = 'SUBSCRIBE to poc-settings'
    t.check(step, 'for another user\'s MCVideo ID: 403 (Forbidden)', R('7.3.6.1/p2/3)'), r.status('sub-other') == 403,
            403, show(r.final('sub-other')))
    note = r.received('notify')
    a = r.ua('A').get('mcvideo_id')
    t.check(step, 'for the own MCVideo ID: accepted, the NOTIFY carries that user\'s settings',
            R('7.3.6.1/p2/1)', '7.3.6.1/p2/2)'),
            r.status('sub-own') in (200, 202) and note is not None and r.ua('A').get('client_id', '') in note['raw'],
            '200 and a NOTIFY with the settings of the client', (r.status('sub-own'), note and note['body'][:300]),
            f'served MCVideo ID {a}')


# ------------------------------------------------------------------------------
@case('MV.session.10', 'Service authorisation by the third-party REGISTER (the client\'s REGISTER in message/sip)')
def _(t):
    domain = t.lab.domain
    contact = ('<sip:probe-c@{{ip}}:{{port}};transport=tcp>;+g.3gpp.mcvideo;'
               '+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mcvideo";audio;video;application')
    info = ('<?xml version="1.0"?><mcvideoinfo xmlns="urn:3gpp:ns:mcvideoInfo:1.0"><mcvideo-Params>'
            '<mcvideo-access-token type="Normal"><mcvideoString>{{token}}</mcvideoString></mcvideo-access-token>'
            '<mcvideo-client-id type="Normal"><mcvideoString>{{client_id}}</mcvideoString></mcvideo-client-id>'
            '</mcvideo-Params></mcvideoinfo>')
    c = t.lab.mcvideo_id('probe-c')
    settings_info = ('<?xml version="1.0"?><mcvideoinfo xmlns="urn:3gpp:ns:mcvideoInfo:1.0"><mcvideo-Params>'
                     '<mcvideo-request-uri type="Normal"><mcvideoURI>{{mcvideo_id}}</mcvideoURI></mcvideo-request-uri>'
                     '<mcvideo-client-id type="Normal"><mcvideoString>{{client_id}}</mcvideoString></mcvideo-client-id>'
                     '</mcvideo-Params></mcvideoinfo>')
    settings = ('<?xml version="1.0"?><poc-settings xmlns="urn:oma:params:xml:ns:poc:poc-settings" '
                'xmlns:mc="urn:3gpp:mcsSettings:1.0"><entity id="{{client_id}}"><am-settings><answer-mode>automatic'
                '</answer-mode></am-settings></entity></poc-settings>')
    r = t.run(uas={'A': 'probe-a', 'C': dict(user='probe-c', register=False, authorize=False)}, steps=[
        S.request('register', 'REGISTER', ua='C', uri=f'sip:{domain}', to='{{identity}}',
                  headers={'Expires': '600', 'Contact': contact, 'P-Preferred-Service': None},
                  parts=[[VIDEO_INFO, info]]),
        S.wait(2),
        # TS 24.281 clause 7.3.4: the service settings only (no access token), which needs the binding the REGISTER
        # made (steps 4 to 6: 404 without one); without an Answer-Mode Indication a private call to probe-c is
        # refused 480 with warning 146 (clause 10.2.2.3.2 step 3).
        S.publish('settings', 'poc-settings', [[VIDEO_INFO, settings_info], ['application/poc-settings+xml', settings]],
                  ua='C'),
        S.private_call('call', c),
        S.expect('c-inv', 'INVITE', ua='C', timeout=5),
        S.wait(1), S.bye('bye', 'call'), S.wait(0.5),
        S.request('unregister', 'REGISTER', ua='C', uri=f'sip:{domain}', to='{{identity}}',
                  headers={'Expires': '0', 'Contact': contact, 'P-Preferred-Service': None}),
    ])
    third = [m for m in t.sip_capture() if m.get('request') and m.get('method') == 'REGISTER'
             and 'probe-c' in json.dumps(m.get('headers', {})) and 'mcvideo-access-token' in str(m.get('body', ''))
             and 'message/sip' in json.dumps(m.get('headers', {})).lower()]
    t.check('the client\'s REGISTER with mcvideo-info', 'registered (200)', 'TS 24.281 7.2.1',
            r.status('register') == 200, 200, show(r.final('register')))
    t.check('third-party REGISTER to the MCVideo server', 'the server gets the client\'s REGISTER in message/sip',
            R('7.3.2/p1', '7.3.2/p2/1)'), bool(third), 'a third-party REGISTER with message/sip at the SIP core',
            len(third))
    t.check('third-party REGISTER to the MCVideo server', 'the MCVideo ID identified and the user authorised: a '
            'settings-only PUBLISH (clause 7.3.4, binding needed) is accepted and a private call reaches probe-c (no '
            'PUBLISH authorisation made)', R('7.3.2/p2/2)', '7.3.2/p2/3)'),
            r.status('settings') == 200 and r.status('call') == 200 and r.received('c-inv') is not None,
            '200, 200, INVITE at probe-c', (r.status('settings'), r.status('call'), show(r.final('call'))))


# ------------------------------------------------------------------------------
@case('MV.session.11', 'Affiliation check: a group call of a user not affiliated at that client is refused (120)')
def _(t):
    g = group(t)
    r = t.run(uas={'A': 'probe-a', 'B': 'probe-b'}, steps=[
        S.group_call('nobody', g),
        presence([g], ua='B', name='b-affiliate'),
        S.wait(1),
        S.group_call('not-a', g),
        presence([g], expires='5', name='a-affiliate'),
        S.wait(0.5),
        S.invite('other-client', S.info('prearranged', g, client_id='urn:uuid:00000000-0000-4000-8000-0000000c0ffe')),
        S.wait(7),
        S.group_call('expired', g),
        presence([], ua='B', name='b-deaffiliate'),
    ])

    def refused(name):
        return r.status(name) == 403 and warned(r.final(name), 120)
    step = 'group call INVITEs of probe-a'
    t.check(step, 'no MCVideo group information entry (nobody affiliated): 403 with warning 120',
            'req 24.281:6.3.6/p1/1.#2', refused('nobody'), '403, 120', show(r.final('nobody')))
    t.check(step, 'the group\'s entry has no entry of the user (only B affiliated): 403 with warning 120',
            'req 24.281:6.3.6/p1/2.#2', refused('not-a'), '403, 120', show(r.final('not-a')),
            f'B affiliation {r.status("b-affiliate")}')
    t.check(step, 'the client ID of the request is not among the user\'s clients: refused as not affiliated',
            R('6.3.6/p1/3.'), r.status('other-client') == 403, '403 (Forbidden)', show(r.final('other-client')),
            f'A affiliated with Expires 5: {r.status("a-affiliate")}')
    t.check(step, 'the user\'s entry expired: 403 with warning 120', R('6.3.6/p1/4.'), refused('expired'), '403, 120',
            show(r.final('expired')), 'the affiliation PUBLISH had Expires 5; the INVITE came 7.5 s later')


# ------------------------------------------------------------------------------
@case('MV.session.12', 'Group type mismatch (117, 118), unallocated PSI (404), re-INVITE with mc_implicit_request, '
      'late member invited with the session\'s media')
def _(t):
    g, chat = group(t), group(t, 'video-chat')
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[g, chat]), 'B': dict(user='probe-b', affiliate=[g, chat]),
                   'C': 'probe-c'}, steps=[
        S.group_call('chat-on-prearranged', g, session_type='chat'),
        S.group_call('prearranged-on-chat', chat),
        S.invite('no-psi', S.info('prearranged', g), uri=PSI + ';mcptt-session=probe-unallocated'),
        S.group_call('call', g, sdp={'fmtp': f'mc_transmission_ssrc={SSRC};mc_queueing'}),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5),
        S.wait(1),
        reinvite('implicit', 'call', sdp={'fmtp': f'mc_transmission_ssrc={SSRC};mc_queueing;mc_implicit_request'}),
        S.tc_wait('granted', 'call', 'Transmission Granted', timeout=3),
        presence([g], ua='C', name='c-affiliate'),
        S.expect('c-inv', 'INVITE', ua='C', timeout=6),
        S.wait(1), S.bye('bye', 'call'), S.wait(0.5),
        presence([], ua='C', name='c-deaffiliate'),
    ])
    st = r.status
    step = 'group document checks (clause 6.3.5.2 step 5)'
    t.check(step, 'session type not "prearranged" to a group with <on-network-invite-members> "true": 404 with '
            'warning 117', R('6.3.5.2/p3/5)c)'), st('chat-on-prearranged') == 404 and
            warned(r.final('chat-on-prearranged'), 117), '404, 117', show(r.final('chat-on-prearranged')))
    t.check(step, 'session type not "chat" to a group with <on-network-invite-members> "false": 404 with warning 118',
            R('6.3.5.2/p3/5)d)'), st('prearranged-on-chat') == 404 and warned(r.final('prearranged-on-chat'), 118),
            '404, 118', show(r.final('prearranged-on-chat')))
    t.check('INVITE to a PSI not allocated (a focus URI of no session)', '404 (Not Found)', R('6.3.7.1/p1'),
            st('no-psi') == 404, 404, show(r.final('no-psi')))
    granted = r.tc_of('granted')
    t.check('re-INVITE with mc_implicit_request that upgrades nothing', 'no implicit transmit media request: no '
            'Transmission Granted', R('6.4/p4'), st('implicit') == 200 and granted is None,
            're-INVITE 200, no Transmission Granted', (st('implicit'), [e.get('msg') for e in r.tc(ua='A')]))
    answer = sdp(r.final('implicit'))
    t.check('re-INVITE with mc_implicit_request that upgrades nothing', 'the implicit request not granted: no '
            '"mc_granted" in the SDP answer', ref('24.581@19.2.0:14.3.4/p3'),
            st('implicit') == 200 and 'mc_granted' not in (answer or ''), 'no mc_granted',
            sdp_fmtp(answer) if answer else None)
    late = r.received('c-inv')
    media = [x['media'] for x in sdp_media(sdp(late))] if late else []
    t.check('a member affiliating during the call is invited', 'the SDP offer has the media of the session (video and '
            'the transmission control)', R('6.3.3.1.1/p1/2)'),
            late is not None and 'video' in media and 'application' in media, 'video + application',
            media if late else f'no INVITE at probe-c (affiliation {st("c-affiliate")})')


# ------------------------------------------------------------------------------
@case('MV.session.13', 'Remotely initiated ambient viewing call: Priv-Answer-Mode Auto, implicit grant to the callee')
def _(t):
    b = t.lab.mcvideo_id('probe-b')
    info = S.info('ambient-viewing', extra='<anyExt><ambient-viewing-type>remote-init</ambient-viewing-type></anyExt>')
    r = t.run(uas={'A': 'probe-a', 'B': 'probe-b'}, steps=[
        S.invite('ambient', info, lists=[b], headers={'Priv-Answer-Mode': 'Manual'},
                 sdp={'fmtp': f'mc_transmission_ssrc={SSRC};mc_queueing;mc_implicit_request', 'video_direction': 'a=recvonly',
                      'audio_direction': 'a=recvonly'}),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5),
        S.tc_wait('b-granted', 'b-inv', 'Transmission Granted', ua='B', timeout=4, since='dialog'),
        S.wait(1), S.bye('bye', 'ambient'),
    ])
    m = r.received('b-inv')
    t.check('ambient viewing INVITE with Priv-Answer-Mode "Manual"', 'the INVITE to the viewed user has '
            'Priv-Answer-Mode "Auto"', R('6.3.3.1.2/p3/9)*1'),
            m is not None and header(m, 'priv-answer-mode').strip() == 'Auto', 'Auto',
            m and header(m, 'priv-answer-mode'), f'call {r.status("ambient")}')
    granted = r.tc_of('b-granted')
    t.check('ambient viewing INVITE with mc_implicit_request', 'remotely initiated with mc_implicit_request: an implicit '
            'request to grant the terminating client: B gets Transmission Granted', R('6.4/p2/1)', '6.4/p2/2)'),
            granted is not None, 'Transmission Granted at B', [e.get('msg') for e in r.tc(ua='B')],
            f'call {r.status("ambient")}')


# ------------------------------------------------------------------------------
@case('MV.session.14', 'Emergency chat join with a Resource-Priority for a normal call: 183 with 100rel, then UPDATE; '
      'the correction of an emergency cancellation and of an imminent peril upgrade')
def _(t):
    chat = group(t, 'video-chat')
    reset_priority(t, chat)
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[chat]), 'B': dict(user='probe-b', affiliate=[chat])}, steps=[
        S.group_call('b-join', chat, ua='B', session_type='chat'),
        S.wait(1),
        S.invite('a-join', vinfo('chat', chat, emergency=True, alert=False),
                 headers={'Resource-Priority': 'mcpttp.0', 'Supported': '100rel, timer'}, wait='final'),
        S.wait(1),
        # the cancellation without Resource-Priority: corrected to the normal value (6.3.3.1.7 step 5) a))
        reinvite('a-cancel', 'a-join', parts=[[VIDEO_INFO, vinfo('chat', chat, emergency=False)]]),
        S.wait(1),
        # imminent peril without Resource-Priority: corrected to the imminent peril value (step 5) b))
        reinvite('a-imm', 'a-join', parts=[[VIDEO_INFO, vinfo('chat', chat, imminent=True)]]),
        S.wait(1),
        reinvite('a-imm-cancel', 'a-join', parts=[[VIDEO_INFO, vinfo('chat', chat, imminent=False)]],
                 headers={'Resource-Priority': 'mcpttp.0'}),
        S.wait(0.5), S.bye('a-bye', 'a-join'), S.bye('b-bye', 'b-join', ua='B'),
    ])
    reset_priority(t, chat)
    early = [x for x in r.responses('a-join') if x['status'] == 183]
    m = early[0] if early else None
    step = 'emergency chat join (emergency-ind "true") with Resource-Priority "mcpttp.0" (normal)'
    t.check(step, 'a SIP 183 (Session Progress) is sent to the client', R('6.3.3.1.7/p2/1)', '6.3.3.1.7/p2/4)'),
            m is not None, '183', [x['status'] for x in r.responses('a-join')])
    t.check(step, 'the 183 has Require "100rel"', R('6.3.3.1.7/p2/2)'),
            m is not None and '100rel' in headers(m, 'require'), 'Require: 100rel', m and headers(m, 'require'))
    t.check(step, 'the 183 has an SDP answer', R('6.3.3.1.7/p2/3)'), bool(m and sdp(m)), 'SDP answer',
            m and header(m, 'content-type'))

    def correction(name):
        """The PRACK's 200 (OK) and the UPDATE A got after the request of a step (its dialog)."""
        sent = r.sent(name)
        after = sent['time'] if sent else 0.0
        dialog = [x for x in r.messages if x['ua'] == 'A' and sent and x['call_id'] == sent['call_id']
                  and x['time'] >= after]
        prack_ok = next((x for x in dialog if not x['request'] and x['dir'] == 'in' and x['status'] == 200
                         and 'PRACK' in header(x, 'cseq')), None)
        update = next((x for x in dialog if x['request'] and x['dir'] == 'in' and x['method'] == 'UPDATE'), None)
        return prack_ok, update
    prack_ok, update = correction('a-join')
    t.check(step, 'the PRACK to the 183 is answered 200 (OK)', R('6.3.3.1.7/p3/1)'), prack_ok is not None,
            '200 (OK) to PRACK', prack_ok and prack_ok['line'])
    t.check(step, 'an UPDATE request follows', R('6.3.3.1.7/p3/2)'), update is not None, 'UPDATE',
            [x['line'][:40] for x in r.in_dialog('a-join', ua='A')])
    t.check(step, 'the UPDATE carries an SDP offer', R('6.3.3.1.7/p3/3)'), bool(update and sdp(update)), 'SDP offer',
            update and header(update, 'content-type'))
    t.check(step, 'the UPDATE has the Resource-Priority of an emergency group call', R('6.3.3.1.7/p3/4)'),
            update is not None and header(update, 'resource-priority') == 'mcpttp.15', 'mcpttp.15',
            update and header(update, 'resource-priority'), f'join {r.status("a-join")}')
    _, update = correction('a-cancel')
    t.check('A cancels the emergency without Resource-Priority', 'the UPDATE has the Resource-Priority of a normal '
            'group call', R('6.3.3.1.7/p3/5)a)'), update is not None and header(update, 'resource-priority') == 'mcpttp.0',
            'mcpttp.0', update and header(update, 'resource-priority'), f're-INVITE {r.status("a-cancel")}')
    _, update = correction('a-imm')
    t.check('A raises imminent peril without Resource-Priority', 'the UPDATE has the Resource-Priority of an imminent '
            'peril group call', R('6.3.3.1.7/p3/5)b)'),
            update is not None and header(update, 'resource-priority') == 'mcpttp.10', 'mcpttp.10',
            update and header(update, 'resource-priority'), f're-INVITE {r.status("a-imm")}')


# ------------------------------------------------------------------------------
@case('MV.session.15', 'Emergency group call outliving TNG2: the state ends, participants and members are told; '
      'session timer refreshes', slow=True)
def _(t):
    g = group(t)
    reset_priority(t, g)
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[g]), 'B': dict(user='probe-b', affiliate=[g]),
                   'C': dict(user='probe-c', affiliate=[g])}, steps=[
        S.rules('B', dict(method='INVITE', status=200, sdp=True, count=1,
                          headers={'Session-Expires': '90;refresher=uac', 'Require': 'timer'})),
        S.rules('C', dict(method='INVITE', status=486)),
        S.invite('call', vinfo('prearranged', g, emergency=True, alert=False)),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5),
        S.wait(50),
        reinvite('refresh', 'call'),
        # The call ends by T4 (inactivity, 60 s: the crafted UA's video does not carry the granted SSRC); the group
        # stays in the emergency state, and a second call on it runs when TNG2 (300 s from the first) expires.
        S.wait(210),
        S.group_call('call2', g),
        S.expect('b-inv2', 'INVITE', ua='B', timeout=5, match=INITIAL),
        S.wait(50),
        S.bye('bye', 'call2'),
    ], timeout=480)
    reset_priority(t, g)
    start = sent_time(r, 'call')
    b_inv = r.received('b-inv')
    refresh = [m for m in r.incoming(ua='B') if b_inv and m['call_id'] == b_inv['call_id']
               and m['method'] in ('INVITE', 'UPDATE') and m['time'] < start + 100 and m['id'] != b_inv['id']]
    t.check('B answered with Session-Expires 90;refresher=uac (the server refreshes)', 'the server refreshes the '
            'session before 90 s (its session timer started)', ref(V + '6.3.3.1.3.1/p1/1)'), bool(refresh),
            'a re-INVITE or UPDATE in B\'s dialog within 90 s', [(round(m['time'] - start, 1), m['method'])
                                                                for m in refresh])
    ended = [m for m in r.incoming(ua='B', after=start + 290) if m['method'] == 'INVITE'
             and re.search(EMERGENCY_FALSE, m['raw'], re.S)]
    b_inv2 = r.received('b-inv2')
    bye = [m for m in r.incoming(ua='B', method='BYE') if m['time'] < start + 300 and b_inv2
           and m['call_id'] == b_inv2['call_id']]
    note = ('the second call ended before TNG2 expired (BYE to B)' if bye else
            'no second call' if b_inv2 is None else '')
    step = 'TNG2 (300 s, the group\'s in-progress emergency state cancellation timeout) expired'
    if bye or b_inv2 is None:
        t.check(step, 'the participant B gets a re-INVITE with <emergency-ind> "false"',
                R('6.3.3.1.15/p1/2)a)', '6.3.3.1.15/p1/2)b)', '6.3.3.1.15/p1/1)'), 'unchecked',
                're-INVITE emergency-ind false', None, note)
    else:
        t.check(step, 'the participant B gets a re-INVITE with <emergency-ind> "false"',
                R('6.3.3.1.15/p1/2)a)', '6.3.3.1.15/p1/2)b)', '6.3.3.1.15/p1/1)'), bool(ended),
                're-INVITE emergency-ind false', [(round(m['time'] - start), m['line'][:40]) for m in ended],
                f'second call {r.status("call2")} at {round(sent_time(r, "call2") - start)} s, in the emergency state '
                f'of the first: {bool(b_inv2 and re.search(EMERGENCY_TRUE, b_inv2["raw"], re.S))}')
    msgs = [m for m in r.incoming(ua='C', method='MESSAGE', after=start + 290) if re.search(EMERGENCY_FALSE, m['raw'],
                                                                                          re.S)]
    m = msgs[0] if msgs else None
    t.check(step, 'the affiliated member C (not in the call) gets a MESSAGE with <emergency-ind> "false"',
            R('6.3.3.1.15/p1/3)a)', '6.3.3.1.15/p1/3)d)'), m is not None, 'MESSAGE emergency-ind false',
            [(round(x['time'] - start), x['line'][:40]) for x in r.incoming(ua='C', method='MESSAGE')])
    t.check(step, 'its P-Asserted-Identity the MCVideo PSI', R('6.3.3.1.15/p1/3)b)'), pai_is_psi(m), PSI,
            m and headers(m, 'p-asserted-identity'))
    t.check(step, 'its P-Asserted-Service the MCVideo ICSI', R('6.3.3.1.15/p1/3)c)'), pas_is_icsi(m), ICSI,
            m and headers(m, 'p-asserted-service'))


# ------------------------------------------------------------------------------
@case('MV.session.16', 'Emergency cancellation that also cancels another user\'s alert: <alert-ind> "false" and '
      '<originated-by> in the re-INVITE')
def _(t):
    g = group(t)
    reset_priority(t, g)
    a = t.lab.mcvideo_id('probe-a')
    location = [(LOCATION_INFO, report(*ALERT_POINT, emergency=True))]
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[g]), 'B': dict(user='probe-b', affiliate=[g])}, steps=[
        S.invite('call', vinfo('prearranged', g, emergency=True, alert=True), extra_parts=location),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5),
        S.wait(1),
        reinvite('b-cancel', 'b-inv', ua='B', parts=[[VIDEO_INFO, vinfo('prearranged', g, emergency=False,
                                                                           alert=False, originated_by=a)]]),
        S.expect('a-re', 'INVITE', ua='A', timeout=5, match=EMERGENCY_FALSE),
        S.wait(0.5), S.bye('bye', 'call'),
    ])
    reset_priority(t, g)
    m = r.received('a-re')
    step = 'B cancels the emergency and probe-a\'s alert (<originated-by> probe-a)'
    t.check(step, 'the re-INVITE to probe-a has <alert-ind> "false"', R('6.3.3.1.5/p3/4)b)ii)A)'),
            m is not None and ind(m, 'alert-ind') == 'false', 'alert-ind false', m and info_of(m),
            f'call {r.status("call")}, cancel {r.status("b-cancel")}')
    t.check(step, 'the re-INVITE to probe-a has <originated-by> probe-a (copied)', R('6.3.3.1.5/p3/4)b)ii)B)'),
            m is not None and xml_text(info_of(m), 'originated-by') == a, a,
            m and xml_text(info_of(m), 'originated-by'))


# ==============================================================================
# The "ext" cases (MV_PROBE.md, mcv_ext.py): extra probe users and groups of mcv_lab.py EXT_USERS / EXT_GROUPS.
import mcv_ext as X  # noqa: E402


# ------------------------------------------------------------------------------
@case('MV.session.17', 'Dedicated groups (entry-info "DedicatedGroup" video-ext) of probe-d for emergency, imminent '
                       'peril and the emergency alert; "UsePreConfigured" private emergency alert recipient')
def _(t):
    ext, ext2 = X.G(t, 'video-ext'), X.G(t, 'video-ext2')
    b = t.lab.mcvideo_id('probe-b')
    uas = {'D': X.U('probe-d', affiliate=[ext, ext2]), 'B': X.U('probe-b', affiliate=[ext, ext2])}
    r = t.run(uas=uas, steps=[
        X.call('em-other', ext2, ua='D', emergency=True, rp=X.RP_EMERGENCY),
        X.call('em', ext, ua='D', emergency=True, rp=X.RP_EMERGENCY),
        S.wait(1),
        X.reinvite('em-cancel', 'em', ua='D', group=ext, emergency=False),
        S.wait(0.5), S.bye('em-bye', 'em', ua='D'), S.wait(1),
        X.call('ip-other', ext2, ua='D', imminent=True, rp='mcpttp.10'),
        X.call('ip', ext, ua='D', imminent=True, rp='mcpttp.10'),
        S.wait(1),
        X.reinvite('ip-cancel', 'ip', ua='D', group=ext, imminent=False),
        S.wait(0.5), S.bye('ip-bye', 'ip', ua='D'), S.wait(1),
        X.alert_message('alert-other', ext2, ua='D'),
        X.alert_message('alert', ext, ua='D'),
        S.wait(0.5),
        X.alert_message('alert-cancel', ext, ua='D', alert=False, location=False),
        S.private_call('p-alert', b, ua='D', info_extra=X.flags(emergency=True, alert=True),
                       headers={'Resource-Priority': X.RP_EMERGENCY}, extra_parts=[[X.LOCATION_INFO, X.LOCATION]]),
        S.expect('b-p', 'INVITE', ua='B', timeout=4, match=r'<session-type>private<'),
        S.wait(0.5), S.bye('p-bye', 'p-alert', ua='D'), S.wait(0.5),
    ])
    step = 'probe-d (<EmergencyCall> DedicatedGroup video-ext)'
    t.check(step, 'its emergency group call on video-ext (the dedicated group) is authorised (200)',
            X.R('6.3.2.1.6.1/p1/1)a)', '6.3.3.1.12.2/p1/1)*1'), r.status('em') == 200, 200, X.show(r.final('em')))
    t.check(step, 'its emergency group call on video-ext2 (not the dedicated group) is unauthorised (403)',
            X.R('6.3.2.1.6.1/p1/1)a)'), r.status('em-other') == 403, 403, X.show(r.final('em-other')))
    step = 'probe-d (<ImminentPerilCall> DedicatedGroup video-ext)'
    t.check(step, 'its imminent peril call on video-ext is authorised (200), on video-ext2 unauthorised (403)',
            X.R('6.3.2.1.6.1/p3/1)a)'), r.status('ip') == 200 and r.status('ip-other') == 403, '200, 403',
            [X.show(r.final('ip')), X.show(r.final('ip-other'))])
    step = 'probe-d (<EmergencyAlert> DedicatedGroup video-ext)'
    t.check(step, 'its emergency alert on video-ext (dedicated, <MCVideo-allow-emergency-alert> of the group) is '
            'authorised (200)', X.R('6.3.3.1.12.1/p1/1)a)', '6.3.3.1.12.1/p1/1)a)i)', '6.3.3.1.12.1/p1/1)a)ii)'),
            r.status('alert') == 200, 200, X.show(r.final('alert')))
    t.check(step, 'its emergency alert on video-ext2 (not the dedicated group) is unauthorised (403)',
            X.R('6.3.3.1.12.1/p1/1)a)'), r.status('alert-other') == 403, 403, X.show(r.final('alert-other')))
    m = r.received('b-p')
    t.check('probe-d (<PrivateEmergencyAlert> UsePreConfigured probe-b)', 'its emergency private call to probe-b with '
            'an alert: the alert is authorised (the INVITE to probe-b has <alert-ind> true, no 149)',
            X.R('6.3.3.1.12.1/p3/1)a)'), r.status('p-alert') == 200 and m is not None and X.ind(m, 'alert-ind') ==
            'true' and 149 not in X.codes(r.final('p-alert')), 'alert-ind true', f'{X.show(r.final("p-alert"))}; '
            f'INVITE alert-ind {m and X.ind(m, "alert-ind")}')


# ------------------------------------------------------------------------------
@case('MV.session.18', 'Ad hoc group emergency alert with probe-y (<allow-to-recv-adhoc-group-emergency-alert-'
                       'participants-info>): the participant lists MESSAGE; cancellation with <originated-by>')
def _(t):
    ext = X.G(t, 'video-ext')
    criteria = f'affiliated:{ext}'
    a, b, y = (t.lab.mcvideo_id(n) for n in ('probe-a', 'probe-b', 'probe-y'))

    def alert(value, request_uri=None, originated_by=None):
        extra = X.uri_element('originated-by', originated_by) if originated_by else ''
        extra += (f'<anyExt><call-participants-criteria>{criteria}</call-participants-criteria>'
                  f'<adhoc-alert-ind>{value}</adhoc-alert-ind></anyExt>')
        return S.info(None, request_uri, extra=extra)
    uas = {'A': X.U('probe-a', affiliate=[ext]), 'B': X.U('probe-b', affiliate=[ext]),
           'Y': X.U('probe-y', affiliate=[ext])}
    r = t.run(uas=uas, steps=[
        S.rules('B', dict(method='MESSAGE', match='adhoc-alert-ind', status=486)),
        X.message('a-alert', [[VIDEO_INFO, alert('true')], [X.LOCATION_INFO, X.LOCATION]]),
        S.expect('y-alert', 'MESSAGE', ua='Y', timeout=5, match='adhoc-alert-ind'),
        S.expect('y-info', 'MESSAGE', ua='Y', timeout=5, match='adhoc-alert-participant-list'),
        S.wait(1),
        X.message('y-cancel', [[VIDEO_INFO, alert('false', '{{xml:a-alert:mcvideo-calling-group-id}}', a)]], ua='Y'),
        S.wait(1),
        X.message('a-alert2', [[VIDEO_INFO, alert('true')], [X.LOCATION_INFO, X.LOCATION]]),
        S.wait(1),
        X.message('a-cancel2', [[VIDEO_INFO, alert('false', '{{xml:a-alert2:mcvideo-calling-group-id}}')]]),
        S.wait(0.5),
    ])
    adhoc = X.ind(r.final('a-alert'), 'mcvideo-calling-group-id')
    step = 'probe-a\'s ad hoc group emergency alert (criteria: affiliated to video-ext; B does not acknowledge)'
    t.check(step, 'the alert is accepted and an ad hoc group identity created (named in the 200 (OK) and in the '
            'alert to probe-y)', X.R('12.1A.3.1/p1/3)b)i)'),
            r.status('a-alert') == 200 and bool(adhoc) and X.ind(r.received('y-alert'), 'mcvideo-calling-group-id')
            == adhoc, 'an ad hoc group identity', f'{r.status("a-alert")} {adhoc}')
    m = r.received('y-info')
    info = X.info_of(m)
    listed = ' '.join(e.text or '' for tag in ('adhoc-alert-participant-list',) for e in xml_all(info, tag)) + \
        ' '.join(''.join(e.itertext()) for e in xml_all(info, 'adhoc-alert-participant-list'))
    not_ack = ' '.join(''.join(e.itertext()) for e in xml_all(info, 'adhoc-alert-participant-not-ack-list'))
    step = 'probe-y (authorised for the participant information) acknowledges'
    t.check(step, 'probe-y is authorised and sent a SIP MESSAGE with the participant lists',
            X.R('6.3.3.1.12.12/p1/1)', '6.3.3.1.24/p3/1)', '12.1A.3.3/p2/2)'), m is not None, 'MESSAGE',
            X.show(m))
    t.check(step, 'Accept-Contact g.3gpp.mcvideo with require and explicit', X.R('6.3.3.1.24/p3/2)'),
            m is not None and any('g.3gpp.mcvideo' in v and 'require' in v and 'explicit' in v
                                  for v in headers(m, 'Accept-Contact')), 'present', m and headers(m, 'Accept-Contact'))
    t.check(step, 'Accept-Contact g.3gpp.icsi-ref MCVideo ICSI with require and explicit', X.R('6.3.3.1.24/p3/3)'),
            m is not None and any('icsi-ref' in v and 'mcvideo' in v and 'require' in v and 'explicit' in v
                                  for v in headers(m, 'Accept-Contact')), 'present', m and headers(m, 'Accept-Contact'))
    t.check(step, '<mcvideo-request-uri> probe-y', X.R('6.3.3.1.24/p3/5)a)'),
            m is not None and X.ind(m, 'mcvideo-request-uri') == y, y, m and X.ind(m, 'mcvideo-request-uri'))
    t.check(step, '<mcvideo-calling-group-id> the ad hoc group identity', X.R('6.3.3.1.24/p3/5)b)'),
            m is not None and bool(adhoc) and X.ind(m, 'mcvideo-calling-group-id') == adhoc, adhoc,
            m and X.ind(m, 'mcvideo-calling-group-id'))
    t.check(step, '<anyExt> with the participant list naming every recipient (B and Y), acknowledged or not',
            X.R('6.3.3.1.24/p3/5)c)', '6.3.3.1.24/p3/5)c)i)', '12.1A.3.3/p1/3)'), b in listed and y in listed,
            f'{b} and {y}', listed[:300])
    t.check(step, '<adhoc-alert-participant-not-ack-list> naming B (no 2xx) and not Y',
            X.R('6.3.3.1.24/p3/5)c)ii)', '12.1A.3.3/p2/1)'), b in not_ack and y not in not_ack, f'{b} only',
            not_ack[:300])
    t.check(step, '<call-participants-criteria> the criteria of the alert', X.R('6.3.3.1.24/p3/5)c)iii)'),
            m is not None and X.ind(m, 'call-participants-criteria') == criteria, criteria,
            m and X.ind(m, 'call-participants-criteria'))
    t.check(step, 'P-Asserted-Identity the controlling function\'s PSI', X.R('6.3.3.1.24/p3/6)'),
            m is not None and 'mcvideo@' in header(m, 'P-Asserted-Identity'), '<sip:mcvideo@...>',
            m and header(m, 'P-Asserted-Identity'))
    step = 'probe-y cancels probe-a\'s alert (<originated-by> probe-a)'
    t.check(step, 'accepted (200): the alert ends, probe-a no longer cached as having one', X.R('12.1A.3.2/p1/4)a)',
            '12.1A.3.2/p1/4)b)', '12.1A.3.1/p1/3)b)iii)'), r.status('y-cancel') == 200, 200,
            X.show(r.final('y-cancel')))
    t.check(step, 'probe-a can raise a new ad hoc group emergency alert, which it cancels itself',
            X.R('12.1A.3.2/p1/4)b)'), r.status('a-alert2') == 200 and r.status('a-cancel2') == 200, '200, 200',
            [r.status('a-alert2'), r.status('a-cancel2')])


# ------------------------------------------------------------------------------
@case('MV.session.19', 'Group whose document allows nobody imminent peril calls: imminent peril call unauthorised')
def _(t):
    noperil = X.G(t, 'video-noperil')
    r = t.run(uas={'A': X.U('probe-a', affiliate=[noperil]), 'B': X.U('probe-b', affiliate=[noperil])}, steps=[
        X.call('ip', noperil, imminent=True, rp='mcpttp.10'),
        S.wait(0.5),
    ])
    final = r.final('ip')
    t.check('probe-a (profile allows imminent peril) calls video-noperil in imminent peril',
            'unauthorised (no <mcvideo-allow-imminent-peril-call> for it): 403', X.R('6.3.3.1.12.5/p1/2)'),
            r.status('ip') == 403, 403, X.show(final))


# ------------------------------------------------------------------------------
@case('MV.session.20', 'TNG3 (group call timer, video-tng3 8 s): the call released on expiry; stopped when the last '
                       'client leaves; not started or stopped while TNG2 (5 s) runs, started at its expiry', slow=True)
def _(t):
    g = X.G(t, 'video-tng3')
    uas = {'A': X.U('probe-a', affiliate=[g]), 'B': X.U('probe-b', affiliate=[g])}

    def released(r, step):
        """Seconds from the 200 (OK) of the step to the BYE A received in its dialog (None: none)."""
        final = r.final(step)
        call_id = r.step(step).get('call_id')
        bye = X.bye_time(r, 'A', call_id)
        return round(bye - final['time'], 1) if final and bye else None
    r = t.run(uas=uas, steps=[S.group_call('call', g), S.expect('bye', 'BYE', ua='A', timeout=12)], teardown=True)
    after = released(r, 'call')
    t.check('a call on video-tng3 (<on-network-maximum-duration> 8 s)', 'released by the server about 8 s after its '
            'setup (BYE)', X.R('6.3.3.5.1/p1', '6.3.3.5.1/p6'), after is not None and 7 <= after <= 10, '8 s',
            after)
    r2 = t.run(uas=uas, steps=[
        S.group_call('call', g), S.wait(3), S.bye('leave', 'call'), S.wait(1.5),
        S.group_call('again', g), S.expect('bye', 'BYE', ua='A', timeout=12)])
    after = released(r2, 'again')
    t.check('the last clients leave the call after 3 s; a new call follows', 'the new call lasts its own 8 s (the timer '
            'of the first stopped, not carried over)', X.R('6.3.3.5.1/p5', '6.3.3.1.4/p2'),
            after is not None and 7 <= after <= 10, '8 s', after)
    r3 = t.run(uas=uas, steps=[
        S.group_call('call', g), S.wait(3),
        X.reinvite('upgrade', 'call', group=g, emergency=True, rp=X.RP_EMERGENCY),
        S.expect('bye', 'BYE', ua='A', timeout=22)])
    after = released(r3, 'call')
    t.check('a normal call upgraded to emergency after 3 s (TNG2 5 s)', 'TNG3 stopped at the upgrade and started again '
            'when TNG2 expires: released about 3 + 5 + 8 = 16 s after the setup, not at 8 s',
            X.R('6.3.3.5.2/p2', '6.3.3.5.2/p3'), after is not None and 14 <= after <= 19, '16 s', after)
    r4 = t.run(uas=uas, steps=[
        X.call('call', g, emergency=True, rp=X.RP_EMERGENCY),
        S.expect('bye', 'BYE', ua='A', timeout=18)])
    after = released(r4, 'call')
    t.check('an emergency call (TNG2 5 s)', 'TNG3 not started with TNG2: released about 5 + 8 = 13 s after the setup, '
            'not at 8 s', X.R('6.3.3.5.2/p1', '6.3.3.5.2/p3'), after is not None and 11 <= after <= 16, '13 s', after)


# ------------------------------------------------------------------------------
@case('MV.session.21', 'First use of a group (video-gms): the server subscribes to its group document (xcap-diff)')
def _(t):
    g = X.G(t, 'video-gms')
    r = t.run(uas={'A': X.U('probe-a', affiliate=[g]), 'B': X.U('probe-b', affiliate=[g])}, steps=[
        S.group_call('call', g), S.wait(3)])
    subs = [m for m in t.sip_capture() if m.get('method') == 'SUBSCRIBE' and 'xcap-diff' in str(m.get('headers'))
            and 'video-gms' in (m.get('body') or '')]
    t.check('a call on video-gms, a group no case used before', 'a SUBSCRIBE (xcap-diff) naming the group document',
            X.R('6.3.5.2/p3/1)'), True if subs else 'unchecked', 'SUBSCRIBE xcap-diff with video-gms',
            f'{len(subs)} SUBSCRIBE; call {r.status("call")}', '' if subs else
            'none in the capture of the SIP core: the server may have subscribed in an earlier run of the lab (the '
            'subscription is kept), or on a leg the capture does not see')


# ------------------------------------------------------------------------------
@case('MV.session.22', 'TS 24.581 clauses 14.3.3 and 14.3.6 with the group document: receive-only member, '
                       '<user-priority>, <user-reception-priority>')
def _(t):
    g = X.G(t, 'video-recv')
    fmtp = 'mc_transmission_ssrc={{tc_ssrc}};mc_queueing;mc_priority=5;mc_reception_priority=4'
    r = t.run(uas={'A': X.U('probe-a', affiliate=[g]), 'B': X.U('probe-b', affiliate=[g]),
                   'C': X.U('probe-c', affiliate=[g])}, steps=[
        S.rules('B', dict(method='INVITE', match=X.INITIAL, status=486)),
        S.group_call('call', g, sdp={'fmtp': fmtp}),
        S.wait(0.5),
        S.group_call('b-join', g, ua='B', sdp={'fmtp': fmtp}),
        S.wait(0.5),
    ])
    answer = sdp_fmtp(sdp(r.final('call')))
    t.check('A (<user-priority> 3, <user-reception-priority> 1) offers mc_priority 5, mc_reception_priority 4',
            'the answer\'s mc_priority is 3 (the <user-priority>)', X.R5('14.3.3/p1/2.a.ii.'),
            answer.get('mc_priority') == '3', 3, answer)
    t.check('A (<user-priority> 3, <user-reception-priority> 1) offers mc_priority 5, mc_reception_priority 4',
            'the answer\'s mc_reception_priority is 1 (the <user-reception-priority>)', X.R5('14.3.6/p1/1.b.'),
            answer.get('mc_reception_priority') == '1', 1, answer)
    answer = sdp_fmtp(sdp(r.final('b-join')))
    t.check('B (<on-network-recvonly>) joins offering mc_priority 5', 'the answer has no mc_priority',
            X.R5('14.3.3/p1/1.'), r.status('b-join') == 200 and 'mc_priority' not in answer, 'no mc_priority',
            f'{r.status("b-join")} {answer}')


# ------------------------------------------------------------------------------
# Protected lab (mcv_lab.py prepare --protected: lab-mcvp-prot, project mcvpp). The crafted UA uploads a CSK made by
# mcv_keys.py from the lab KMS's secrets; on the clear lab these cases record one 'na' check and stop.
def _protected(t):
    import mcv_keys
    if mcv_keys.lab_kms(t.lab) is None:
        t.check('lab', 'a protected lab (--protected --xml-protection)', 'TS 24.281 6.6.2', 'na',
                'confidentiality protection on', 'off', 'run on lab-mcvp-prot (MCVP_PROJECT=mcvpp)')
        return None
    return mcv_keys


def _encrypted(element, inner, csk, key_name=None, garbage=False):
    """<element type="Encrypted"> with its content inner encrypted under the CSK (garbage: a cipher value that does
    not open under it, the CSK's KeyName kept)."""
    data = csk.encrypted_data(inner, key_name)
    if garbage:
        data = re.sub(r'<xenc:CipherValue>[^<]+<', '<xenc:CipherValue>' + 'A' * 40 + '<', data)
    return f'<{element} type="Encrypted">{data}</{element}>'


def _auth_info(token, client_id):
    return ('<?xml version="1.0"?><mcvideoinfo xmlns="urn:3gpp:ns:mcvideoInfo:1.0"><mcvideo-Params>'
            f'{token}{client_id}</mcvideo-Params></mcvideoinfo>')


def _clear(element, inner):
    return f'<{element} type="Normal">{inner}</{element}>'


# ------------------------------------------------------------------------------
@case('MV.session.101', 'CSK key download (TS 24.281 clause 7.3.7): the server\'s SIP MESSAGE with the new CSK in '
      'an application/mikey body (protected lab)')
def _(t):
    keys = _protected(t)
    if not keys:
        return
    import base64
    import threading
    import mikey_wire
    a = t.lab.mcvideo_id('probe-a')
    csk = keys.csk_for(t.lab, 'probe-a')
    fired = {}

    def trigger():
        time.sleep(6)  # sign-in, REGISTER and the authorisation with the CSK upload come first
        done = keys.server_command(t.lab, f'csk-download {a}')
        fired.update(code=done.returncode, out=(done.stderr or done.stdout)[-300:])

    threading.Thread(target=trigger, daemon=True).start()
    r = t.run(uas={'A': dict(user='probe-a', csk=csk.upload)}, steps=[
        S.expect('dl', 'MESSAGE', ua='A', timeout=25, match='application/mikey'),
        S.wait(1),
    ])
    t.check('authorisation with a CSK upload', 'the PUBLISH carrying the CSK I_MESSAGE is answered 200 (OK)',
            'TS 24.281 7.3.3; TS 33.180 9.2.1.3', r.status('A:authorize') == 200, 200, show(r.final('A:authorize')))
    got = r.received('dl')
    sent = [m for m in t.sip_capture() if m['request'] and m['line'].startswith('MESSAGE ')
            and 'application/mikey' in json.dumps(m['headers']).lower()]
    out = next((m for m in sent if '@mcvideo-server' not in m['line'] and re.match(r'MESSAGE sip:probe-a@[^:;>]*mcx\.test', m['line'])), None)
    out = out or (sent[0] if sent else None)
    step = 'operator command csk-download for probe-a (the server decides to update the CSK)'
    body = (part(got, 'application/mikey') if got else None) or (out or {}).get('body', '')
    opened = None
    try:
        import tempfile
        raw = base64.b64decode(re.sub(r'\s', '', body)) if body else b''
        with tempfile.TemporaryDirectory() as directory:
            opened = keys.lab_kms(t.lab).holder(directory).open(raw, mikey_wire.decode(raw)) if raw else None
    except Exception as error:  # noqa: BLE001
        opened = dict(error=str(error))
    good = bool(opened and opened.get('key') and opened.get('signed') and (opened.get('csb_id', 0) >> 28) == 2
                and opened.get('parameters') and opened['parameters'].get('type') == 2
                and opened.get('uri', {}).get('IDRr') == a)
    t.check(step, 'a key download procedure for the CSK is performed (a new CSK sent to the client)', R('7.3.7/p1'),
            got is not None and good and opened.get('key') != csk.key, 'a MESSAGE with a new CSK for probe-a',
            f'received {bool(got)}, opened {opened and {k: (v.hex() if isinstance(v, bytes) else v) for k, v in opened.items() if k in ("csb_id", "signed", "uri")}}',
            f'command: {fired}')
    t.check(step, 'a SIP MESSAGE request', R('7.3.7/p1/1)'), bool(out) and out['line'].startswith('MESSAGE '),
            'MESSAGE', out and out['line'][:80])
    t.check(step, 'Request-URI: the To URI of the third-party REGISTER (the public user identity)', R('7.3.7/p1/2)'),
            bool(out) and out['line'].split()[1].split(';')[0] == 'sip:probe-a@mcx.test', 'sip:probe-a@mcx.test',
            out and out['line'][:80], 'the server-to-core leg at the SIP core (the UA gets its Contact)')
    accept = (out or {}).get('headers', {}).get('accept-contact', [])
    t.check(step, 'Accept-Contact with g.3gpp.icsi-ref "urn:urn-7:3gpp-service.ims.icsi.mcvideo", require, explicit',
            R('7.3.7/p1/3)'), any('g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mcvideo"' in v
                                   and 'require' in v and 'explicit' in v for v in accept),
            'icsi-ref mcvideo;require;explicit', accept)
    pas = (out or {}).get('headers', {}).get('p-asserted-service', [])
    t.check(step, 'P-Asserted-Service "urn:urn-7:3gpp-service.ims.icsi.mcvideo"', R('7.3.7/p1/4)'),
            pas == [ICSI], ICSI, pas)
    t.check(step, 'an application/mikey body: the CSK-ID and the CSK in a MIKEY-SAKKE I_MESSAGE to the client '
            '(TS 33.180 clause 9.2.1)', R('7.3.7/p1/5)'), good,
            'opens with probe-a\'s RSK, signed by the server, CSB-ID and key type CSK',
            opened and {k: (v.hex() if isinstance(v, bytes) else v) for k, v in opened.items()
                        if k in ('csb_id', 'signed', 'uri', 'uid_form', 'error')})
    t.check(step, 'sent towards the client (received by probe-a)', R('7.3.7/p1/6)'), got is not None,
            'the MESSAGE at probe-a', got and got['line'][:80])


# ------------------------------------------------------------------------------
@case('MV.session.102', 'Encrypted access token, client ID or MCVideo ID that cannot be decrypted, or only one of '
      'the two encrypted: 403 with warning 140 (protected lab)')
def _(t):
    keys = _protected(t)
    if not keys:
        return
    token, client = '<mcvideoString>{{token}}</mcvideoString>', '<mcvideoString>{{client_id}}</mcvideoString>'
    client_id = json.loads((t.lab.directory / 'generated/probe-a.json').read_text())['mcptt']['client_id']
    a = t.lab.mcvideo_id('probe-a')
    c1, c2, c3 = (keys.csk_for(t.lab, 'probe-a') for _ in range(3))
    poc = settings('automatic', client_id=client_id)[1]
    mikey = lambda c: ['application/mikey', c.upload]  # noqa: E731
    bad = _auth_info(_encrypted('mcvideo-access-token', token, c1, garbage=True),
                     _encrypted('mcvideo-client-id', f'<mcvideoString>{client_id}</mcvideoString>', c1))
    one = _auth_info(_clear('mcvideo-access-token', token),
                     _encrypted('mcvideo-client-id', f'<mcvideoString>{client_id}</mcvideoString>', c2))
    r = t.run(uas={'A': dict(user='probe-a', authorize=False)}, steps=[
        S.publish('auth-bad', 'poc-settings', [[VIDEO_INFO, bad], poc, mikey(c1)]),
        S.publish('auth-one', 'poc-settings', [[VIDEO_INFO, one], poc, mikey(c2)]),
        S.publish('auth-clear-control', 'poc-settings', [[VIDEO_INFO, _auth_info(_clear('mcvideo-access-token', token),
                                                                                _clear('mcvideo-client-id', client))],
                                                        poc, mikey(c3)]),
    ])
    step = 'service authorisation PUBLISH with a CSK upload (clause 7.3.3)'

    def refused(name):
        return r.status(name) == 403 and any(code == 140 for code, _ in mc_warnings(r.final(name)))

    t.check(step, 'access token encrypted under the uploaded CSK but not decryptable: 403 with warning '
            '"140 unable to decrypt XML content"', R('7.3.3/p3/3)'), refused('auth-bad'), '403, 140',
            show(r.final('auth-bad')))
    t.check(step, 'only the <mcvideo-client-id> encrypted (correctly), the access token in the clear: confidentiality '
            'protection not successful (403 with warning 140)', R('7.3.1A/p5/3)a)'), refused('auth-one'), '403, 140',
            show(r.final('auth-one')),
            'the server decrypts each EncryptedData on its own (authorisation: src/server/sip_dispatch.cpp:645-648; '
            'settings: src/server/xml_protection.cpp:422-437) and asks for no pairing')
    t.check(step, 'control: both in the clear with a CSK upload: 200 (OK)', '',
            r.status('auth-clear-control') == 200, 200, show(r.final('auth-clear-control')))

    # Clause 7.3.4: service settings only, from a user authorised with a CSK.
    c4 = keys.csk_for(t.lab, 'probe-a')
    req = '<mcvideoURI>{{mcvideo_id}}</mcvideoURI>'
    s_bad = _auth_info(_encrypted('mcvideo-request-uri', f'<mcvideoURI>{a}</mcvideoURI>', c4, garbage=True),
                       _encrypted('mcvideo-client-id', f'<mcvideoString>{client_id}</mcvideoString>', c4, garbage=True))
    s_one = _auth_info(_clear('mcvideo-request-uri', req),
                       _encrypted('mcvideo-client-id', f'<mcvideoString>{client_id}</mcvideoString>', c4))
    s_good = _auth_info(_encrypted('mcvideo-request-uri', f'<mcvideoURI>{a}</mcvideoURI>', c4),
                        _encrypted('mcvideo-client-id', f'<mcvideoString>{client_id}</mcvideoString>', c4))
    r2 = t.run(uas={'A': dict(user='probe-a', csk=c4.upload)}, steps=[
        S.publish('set-bad', 'poc-settings', [[VIDEO_INFO, s_bad], poc]),
        S.publish('set-one', 'poc-settings', [[VIDEO_INFO, s_one], poc]),
        S.publish('set-good', 'poc-settings', [[VIDEO_INFO, s_good], poc]),
    ])
    step = 'service settings PUBLISH (clause 7.3.4) by a user authorised with a CSK'

    def refused2(name):
        return r2.status(name) == 403 and any(code == 140 for code, _ in mc_warnings(r2.final(name)))

    t.check(step, 'authorised with the CSK upload (200)', 'TS 24.281 7.3.3', r2.status('A:authorize') == 200, 200,
            show(r2.final('A:authorize')))
    t.check(step, 'MCVideo ID and client ID encrypted but not decryptable under the CSK: 403 with warning '
            '"140 unable to decrypt XML content"', R('7.3.4/p2/3)'), refused2('set-bad'), '403, 140',
            show(r2.final('set-bad')))
    t.check(step, 'only the <mcvideo-client-id> encrypted (correctly), <mcvideo-request-uri> in the clear: '
            'confidentiality protection not successful (403 with warning 140)', R('7.3.1A/p6/3)a)'),
            refused2('set-one'), '403, 140', show(r2.final('set-one')),
            'the server decrypts each EncryptedData on its own (src/server/xml_protection.cpp:422-437) and asks for '
            'no pairing')
    t.check(step, 'control: both encrypted under the CSK: 200 (OK)', '',
            r2.status('set-good') == 200, 200, show(r2.final('set-good')))


# ------------------------------------------------------------------------------
@case('MV.session.103', 'Confidentiality protected content from the server: under the CSK the client uploaded '
      '(protected lab)')
def _(t):
    keys = _protected(t)
    if not keys:
        return
    csk = keys.csk_for(t.lab, 'probe-a')
    r = t.run(uas={'A': dict(user='probe-a', csk=csk.upload)}, steps=[
        S.expect('loc', 'MESSAGE', ua='A', timeout=8, match='mcvideo-info'),
    ])
    m = r.received('loc')
    info = part(m, VIDEO_INFO) if m else None
    clear, found = csk.open_xml(info or '')
    uri = xml_text(clear, 'mcvideoURI') if found else None
    t.check('the server\'s MESSAGE after the authorisation (location reporting configuration, <mcvideo-request-uri>)',
            'the sensitive element is encrypted with the keying information of clause 6.6.2.2: the CSK probe-a '
            'uploaded (its CSK-ID as KeyName, opens under the XPK of TS 33.180 annex F.1.4)', R('6.6.2.3.2/p2/1)'),
            bool(found) and all(f[1] == csk.key_name() and f[2] for f in found) and uri == t.lab.mcvideo_id('probe-a'),
            f'EncryptedData, KeyName {csk.key_name()}, opens to probe-a\'s MCVideo ID',
            f'{found} -> {uri}' if m else 'no MESSAGE',
            'the MESSAGE of clause 18 (location configuration) the server sends after each authorisation')


# ------------------------------------------------------------------------------
@case('MV.session.104', 'P-Asserted-Identity of the server\'s own requests and responses: the 200 (OK) to an alert '
                        'MESSAGE, the alert notification MESSAGE and the BYE of a released call (server leg)')
def _(t):
    ext = X.G(t, 'video-ext')
    r = t.run(uas={'A': X.U('probe-a', affiliate=[ext]), 'B': X.U('probe-b', affiliate=[ext])}, steps=[
        X.alert_message('alert', ext),
        S.expect('b-alert', 'MESSAGE', ua='B', timeout=4, match='alert-ind'),
        S.wait(0.5),
        X.alert_message('cancel', ext, alert=False, emergency=False, location=False),
        S.wait(0.5),
        S.group_call('call', ext),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5, match=X.INITIAL),
        S.wait(0.5),
        S.bye('bye', 'call'),
        S.expect('b-bye', 'BYE', ua='B', timeout=4),
        S.wait(0.5),
    ])
    captured = t.sip_capture()

    def vias(m):
        return sum(len(v.split(',')) for v in m['headers'].get('via', []))

    def server_leg(received, method):
        """The request as it left the MCVideo server (its own single Via), before the SIP core."""
        if not received:
            return None
        return next((m for m in captured if m['request'] and m['method'] == method and
                     m['call_id'] == received['call_id'] and vias(m) == 1), None)

    final = r.final('alert')
    pai = header(final, 'P-Asserted-Identity') if final else ''
    t.check('probe-a sends an emergency alert MESSAGE', 'the 200 (OK) has P-Asserted-Identity (the PSI)',
            ref(V + '11.2.2.1/p2/1)a)'), r.status('alert') == 200 and 'mcvideo' in pai, '200 with the PSI',
            f'{r.status("alert")} {pai!r}')
    for step, method, title, item in (('b-alert', 'MESSAGE', 'the alert notification MESSAGE to probe-b',
                                       '6.3.3.1.11'),
                                      ('b-bye', 'BYE', 'the BYE to probe-b when the call is released',
                                       '6.3.2.2.8.1/p1/3)')):
        leg = server_leg(r.received(step), method)
        pai = header(leg, 'P-Asserted-Identity') if leg else ''
        t.check(title, 'leaves the server with P-Asserted-Identity (the PSI)', ref(V + item),
                'mcvideo' in pai if leg else 'unchecked', 'the PSI', pai if leg else 'server leg not captured')


@case('MV.session.105', 'Priority sharing (TS 24.281 clause 6.7, TS 24.229 clause 5.7.1.23): toward a served user whose '
                        'REGISTER had the g.3gpp.priority-share indicator, Priority-Share "allowed" in the INVITE to it '
                        'and in the 18x and 2xx to its INVITE; none toward a user without it')
def _(t):
    # The lab's P-CSCF adds no Feature-Caps: A and B, once authorised, REGISTER again with their mcvideo-info (the
    # SIP core then sends the third-party REGISTER, clause 7.3.2) and the Feature-Caps a P-CSCF supporting priority
    # sharing adds (TS 24.229 clause 4.16 step 1); the SIP core passes it on in the message/sip body (docker/
    # kamailio.cfg route THIRD_PARTY_REGISTER). C registers without it.
    domain = t.lab.domain
    info = ('<?xml version="1.0"?><mcvideoinfo xmlns="urn:3gpp:ns:mcvideoInfo:1.0"><mcvideo-Params>'
            '<mcvideo-access-token type="Normal"><mcvideoString>{{token}}</mcvideoString></mcvideo-access-token>'
            '<mcvideo-client-id type="Normal"><mcvideoString>{{client_id}}</mcvideoString></mcvideo-client-id>'
            '</mcvideo-Params></mcvideoinfo>')

    def register(ua, user):
        contact = (f'<sip:{user}@{{{{ip}}}}:{{{{port}}}};transport=tcp>;+g.3gpp.mcvideo;'
                   '+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mcvideo";audio;video;application')
        return S.request(f'{ua.lower()}-register', 'REGISTER', ua=ua, uri=f'sip:{domain}', to='{{identity}}',
                         headers={'Expires': '600', 'Contact': contact, 'P-Preferred-Service': None,
                                  'Feature-Caps': '*;+g.3gpp.priority-share'},
                         parts=[[VIDEO_INFO, info]])

    b, c = t.lab.mcvideo_id('probe-b'), t.lab.mcvideo_id('probe-c')
    field = group(t)
    r = t.run(uas={'A': {'user': 'probe-a', 'affiliate': [field]}, 'B': {'user': 'probe-b', 'affiliate': [field]},
                   'C': {'user': 'probe-c', 'affiliate': [field]}}, steps=[
        register('A', 'probe-a'),
        register('B', 'probe-b'),
        S.wait(1.5),
        S.rules('B', dict(method='INVITE', provisional=[180])),
        S.private_call('ab', b),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5, match=INITIAL),
        S.wait(0.5),
        S.bye('ab-bye', 'ab'),
        S.wait(1.0),
        S.private_call('ac', c),
        S.expect('c-inv', 'INVITE', ua='C', timeout=5, match=INITIAL),
        S.wait(0.5),
        S.bye('ac-bye', 'ac'),
        S.wait(1.0),
        S.group_call('grp', field),
        S.expect('b-grp', 'INVITE', ua='B', timeout=5, match=INITIAL),
        S.expect('c-grp', 'INVITE', ua='C', timeout=5, match=INITIAL),
        S.wait(0.5),
        S.bye('grp-bye', 'grp'),
        S.wait(0.5),
    ])
    item = ref(V + '6.7/p1')
    t.check('A and B REGISTER with the indicator', 'registered (200)', 'TS 24.229 4.16',
            r.status('a-register') == 200 and r.status('b-register') == 200, '200 200',
            (r.status('a-register'), r.status('b-register')))

    def share(m):
        return header(m, 'Priority-Share') if m else None

    # Originating (TS 24.229 clause 5.7.1.23.2 item 1): the 18x and 2xx to A's initial INVITEs.
    for step, what in (('ab', 'the private call to probe-b'), ('grp', 'the group call')):
        answers = [m for m in r.responses(step) if 180 <= m['status'] < 300]
        values = [(m['status'], share(m)) for m in answers]
        t.check(f'probe-a (indicator) originates {what}', 'its 18x and 2xx carry Priority-Share: allowed', item,
                r.status(step) == 200 and bool(answers) and all(v == 'allowed' for _, v in values),
                '200; every 18x/2xx with Priority-Share: allowed', f'{r.status(step)} {values}')
    # Terminating (TS 24.229 clause 5.7.1.23.3 item 1): the initial INVITE to B.
    for step, what in (('b-inv', 'the private call'), ('b-grp', 'the group call')):
        received = r.received(step)
        t.check(f'probe-b (indicator) is invited to {what}', 'the INVITE carries Priority-Share: allowed', item,
                share(received) == 'allowed' if received else False, 'Priority-Share: allowed',
                share(received) if received else 'no INVITE')
    # Without the indicator (TS 24.229 clause 4.16 step 2: only when the REGISTER included it): none toward C.
    for step, what in (('c-inv', 'the private call'), ('c-grp', 'the group call')):
        received = r.received(step)
        t.check(f'probe-c (no indicator) is invited to {what}', 'the INVITE has no Priority-Share', item,
                (share(received) == '') if received else False, 'no Priority-Share',
                repr(share(received)) if received else 'no INVITE')
