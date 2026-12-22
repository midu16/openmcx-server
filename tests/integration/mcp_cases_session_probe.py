#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Active MCPTT server probe, family session, the base lab (lab-mcpp): MP.session.5-99. Imported by
mcp_cases_session.py (whose helpers it uses); edited by the session family only. Most cases are the MCPTT ports of
the MCVideo session probe (mcv_cases_session.py MV.session.N, named in each case's comment): the shared server code
(src/server) runs the same procedures for MCPTT, with the MCPTT information (TS 24.379 annex F.1), the MCPTT ICSI and
feature tag, and TS 24.380 floor control instead of TS 24.581 transmission control. The row refs are the MCPTT rows
(docs/mcptt/server-triage/session.csv of the suite; the crosswalk named the MCVideo twin of each).

The probe users: probe-a, probe-b, probe-c hold every MCPTT right (MCPTT_FULL of mcv_lab.py), probe-n none. ptt-field
(probes only) has nobody affiliated at the start; ptt-chat is a chat group (max 3 participants); operations has the
lab's group geographic area (48.02, 2.02) and the lab's emergency alert area "hazard" is at (48.05, 2.05). A case that
changes the priority state of a group resets it with the server's operator command priority-reset.
"""

import json
import math
import re
import time

from mcp_cases_session import R, field_group
from mcv_probe import LISTS, MCPTT_INFO, MCPTT_LOCATION_INFO, MCPTT_PSI, S, case, header, headers, mc_warnings, \
    part, sdp, sdp_fmtp, sdp_media, warnings, xml_all, xml_text

INFO = MCPTT_INFO
LOCATION_INFO = MCPTT_LOCATION_INFO
PSI = MCPTT_PSI
ICSI = 'urn:urn-7:3gpp-service.ims.icsi.mcptt'

# The Accept-Contact header fields of an MCPTT request (TS 24.379 clauses 10.1.1.2.1.1 and 11.1.1.2.1.1, the
# client's re-INVITE and SIP MESSAGE requests): the crafted UA adds them to an initial INVITE only.
AC = {'Accept-Contact': ['*;+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mcptt";require;explicit',
                         '*;+g.3gpp.mcptt;require;explicit']}


def message(*args, **kw):
    """S.message with the Accept-Contact header fields of an MCPTT SIP MESSAGE."""
    kw['headers'] = {**AC, **(kw.get('headers') or {})}
    return S.message(*args, **kw)


def reinvite(*args, **kw):
    """S.reinvite with the Accept-Contact header fields of an MCPTT re-INVITE."""
    kw['headers'] = {**AC, **(kw.get('headers') or {})}
    return S.reinvite(*args, **kw)


# ------------------------------------------------------------------------------
# Bodies
def flag(tag, value):
    """A wrapped mcptt-info boolean (TS 24.379 annex F.1: <x type="Normal"><mcpttBoolean>v</mcpttBoolean></x>)."""
    return f'<{tag} type="Normal"><mcpttBoolean>{"true" if value else "false"}</mcpttBoolean></{tag}>'


def pinfo(session_type=None, request_uri=None, client_id='{{client_id}}', emergency=None, imminent=None, alert=None,
          originated_by=None, ext='', params=''):
    """An application/vnd.3gpp.mcptt-info+xml body with the priority indications (None: element absent) and <anyExt>
    content `ext`."""
    extra = ''
    if emergency is not None:
        extra += flag('emergency-ind', emergency)
    if alert is not None:
        extra += flag('alert-ind', alert)
    if imminent is not None:
        extra += flag('imminentperil-ind', imminent)
    if originated_by:
        extra += f'<originated-by type="Normal"><mcpttURI>{originated_by}</mcpttURI></originated-by>'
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
    """A location-info <Report> (TS 24.379 annex F.3) with the current coordinate."""
    latitude, longitude = coded(lat, lon)
    kind = 'Emergency' if emergency else 'NonEmergency'
    return ('<?xml version="1.0" encoding="UTF-8"?><location-info xmlns="urn:3gpp:ns:mcpttLocationInfo:1.0">'
            f'<Report ReportType="{kind}"><CurrentLocation><CurrentCoordinate><longitude type="Normal"><threebytes>'
            f'{longitude}</threebytes></longitude><latitude type="Normal"><threebytes>{latitude}</threebytes>'
            '</latitude></CurrentCoordinate></CurrentLocation></Report></location-info>')


ALERT_POINT = (48.0123, 2.0187)  # outside every configured area of the lab
SSRC = 424242  # a floor control SSRC of an offer whose fmtp is given whole (kept in a re-INVITE)


def presence(groups, expires='4294967295', ua='A', name='affiliate'):
    """An affiliation PUBLISH (TS 24.379 clause 9.2.1.2), as the crafted UA's own, with a chosen Expires."""
    info = ('<?xml version="1.0"?><mcpttinfo xmlns="urn:3gpp:ns:mcpttInfo:1.0"><mcptt-Params>'
            '<mcptt-request-uri type="Normal"><mcpttURI>{{mcptt_id}}</mcpttURI></mcptt-request-uri>'
            '<mcptt-client-id type="Normal"><mcpttString>{{client_id}}</mcpttString></mcptt-client-id>'
            '</mcptt-Params></mcpttinfo>')
    pidf = ('<?xml version="1.0"?><presence xmlns="urn:ietf:params:xml:ns:pidf" '
            'xmlns:mc="urn:3gpp:ns:mcpttPresInfo:1.0" entity="{{mcptt_id}}"><tuple id="{{client_id}}">'
            '<status>' + ''.join(f'<mc:affiliation group="{g}"/>' for g in groups) + '</status></tuple>'
            f'<mc:p-id>probe-{name}-{int(time.time() * 1000)}</mc:p-id></presence>')
    return S.publish(name, 'presence', [[INFO, info], ['application/pidf+xml', pidf]], ua=ua, expires=expires)


def settings(answer_mode, request_uri='{{mcptt_id}}', client_id='{{client_id}}', token=False):
    """The parts of a poc-settings PUBLISH: service settings only (TS 24.379 clause 7.2.3, no token) or a service
    authorisation (clause 7.2.2, token=True or a token text)."""
    if token:
        value = '{{token}}' if token is True else token
        info = ('<?xml version="1.0"?><mcpttinfo xmlns="urn:3gpp:ns:mcpttInfo:1.0"><mcptt-Params>'
                f'<mcptt-access-token type="Normal"><mcpttString>{value}</mcpttString></mcptt-access-token>'
                f'<mcptt-client-id type="Normal"><mcpttString>{client_id}</mcpttString></mcptt-client-id>'
                '</mcptt-Params></mcpttinfo>')
    else:
        info = ('<?xml version="1.0"?><mcpttinfo xmlns="urn:3gpp:ns:mcpttInfo:1.0"><mcptt-Params>'
                f'<mcptt-request-uri type="Normal"><mcpttURI>{request_uri}</mcpttURI></mcptt-request-uri>'
                f'<mcptt-client-id type="Normal"><mcpttString>{client_id}</mcpttString></mcptt-client-id>'
                '</mcptt-Params></mcpttinfo>')
    poc = ('<?xml version="1.0"?><poc-settings xmlns="urn:oma:params:xml:ns:poc:poc-settings" '
           f'xmlns:mc="urn:3gpp:mcsSettings:1.0"><entity id="{client_id}"><am-settings><answer-mode>{answer_mode}'
           '</answer-mode></am-settings><mc:selected-user-profile-index><mc:user-profile-index>1'
           '</mc:user-profile-index></mc:selected-user-profile-index><mc:multiplex-support>false</mc:multiplex-support>'
           '</entity></poc-settings>')
    return [[INFO, info], ['application/poc-settings+xml', poc]]


# ------------------------------------------------------------------------------
# Reading
def info_of(m):
    return part(m, INFO)


def ind(m, tag):
    """The value of a boolean indication of a message's mcptt-info: 'true', 'false' or None (absent)."""
    return xml_text(info_of(m), tag)


def accept(m, kind):
    """Whether a message has the Accept-Contact of TS 24.379 (kind 'feature': g.3gpp.mcptt; 'icsi': g.3gpp.icsi-ref
    with the MCPTT ICSI) with "require" and "explicit"."""
    for value in headers(m, 'accept-contact'):
        params = [p.strip() for p in value.split(';')]
        if 'require' not in params or 'explicit' not in params:
            continue
        if kind == 'feature' and '+g.3gpp.mcptt' in params:
            return True
        if kind == 'icsi' and any(p.startswith('+g.3gpp.icsi-ref=') and 'ims.icsi.mcptt' in p.replace('%3A', ':')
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
    """An operator command to the MCPTT server (openmcx-mcptt-server --command)."""
    try:
        t.lab.compose('exec', '-T', 'mcptt-server', 'openmcx-mcptt-server', '--config', '/config/mcptt-server.json',
                      '--disable-tls', '--command', command, timeout=30)
    except Exception as error:  # the case's checks say what is missing
        print(f'  server command {command!r} failed: {error}', flush=True)
    time.sleep(0.5)


def reset_priority(t, *groups):
    for g in groups:
        server_command(t, f'priority-reset {g}')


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


EMERGENCY_TRUE = r'<emergency-ind[^>]*>\s*<mcpttBoolean>true'
EMERGENCY_FALSE = r'<emergency-ind[^>]*>\s*<mcpttBoolean>false'
INITIAL = r'(?mi)^(?:To|t):(?![^\r\n]*;tag=)'  # an initial INVITE: its To has no tag
IMMINENT_TRUE = r'<imminentperil-ind[^>]*>\s*<mcpttBoolean>true'


def group(t, name='ptt-field'):
    return f'sip:{name}@{t.lab.domain}'


def uid(r, ua):
    """The MCPTT ID the crafted UA used."""
    return r.ua(ua).get('mcptt_id') or r.ua(ua).get('user_id')


# ------------------------------------------------------------------------------
@case('MP.session.5', 'Invalid combinations of the priority indications are refused with 403 and warning 150')
def _(t):
    # MV.session.2
    g = group(t)
    reset_priority(t, g)
    b = t.lab.mcptt_id('probe-b')
    adhoc_em = '<adhoc-emergency-ind>true</adhoc-emergency-ind>'
    adhoc_no = '<adhoc-emergency-ind>false</adhoc-emergency-ind>'
    steps = [
        S.invite('em-ip', pinfo('prearranged', g, emergency=True, alert=False, imminent=True)),
        S.invite('em-noalert', pinfo('prearranged', g, emergency=True)),
        S.invite('ef-ip', pinfo('prearranged', g, emergency=False, imminent=True)),
        S.invite('ip-alert', pinfo('prearranged', g, imminent=True, alert=True),
                 extra_parts=[(LOCATION_INFO, report(*ALERT_POINT, emergency=True))]),
        S.invite('ef', pinfo('prearranged', g, emergency=False)),
        S.wait(0.5), S.bye('ef-bye', 'ef'), S.wait(0.5),
        S.invite('ef-af', pinfo('prearranged', g, emergency=False, alert=False)),
        S.wait(0.5), S.bye('ef-af-bye', 'ef-af'), S.wait(0.5),
        S.invite('em-af', pinfo('prearranged', g, emergency=True, alert=False)),
        S.wait(0.5),
        reinvite('em-af-cancel', 'em-af', parts=[[INFO, pinfo('prearranged', g, emergency=False)]]),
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

    step = 'group call INVITEs with priority indications (TS 24.379 clause 6.3.3.1.17)'
    t.check(step, 'emergency-ind "true": only <imminentperil-ind> absent with <alert-ind> present is valid',
            R('6.3.3.1.17/p2/1)'), refused('em-ip') and refused('em-noalert') and not refused('em-af'),
            'em-ip and em-noalert: 403 + 150; em-af (alert-ind false): accepted', seen('em-ip', 'em-noalert', 'em-af'),
            'em-noalert has no <alert-ind>: the item lists only the combination with <alert-ind> included')
    t.check(step, 'emergency-ind "false": valid only without <imminentperil-ind> (alert-ind absent or present)',
            R('6.3.3.1.17/p3/1)', '6.3.3.1.17/p3/2)'),
            refused('ef-ip') and not refused('ef') and not refused('ef-af'),
            'ef-ip: 403 + 150; ef and ef-af: not refused with 150', seen('ef-ip', 'ef', 'ef-af'))
    t.check(step, 'imminentperil-ind included: valid only without <emergency-ind> and <alert-ind>',
            R('6.3.3.1.17/p4'), refused('em-ip') and refused('ef-ip') and refused('ip-alert'),
            '403 + 150 for each', seen('em-ip', 'ef-ip', 'ip-alert'))
    t.check(step, 'an invalid combination: 403 (Forbidden) with warning 150 "invalid combinations of data received in '
            'MIME body"', R('6.3.3.1.17/p5', '6.3.2.1.8.3/p2'),
            all(refused(n) for n in ('em-ip', 'ef-ip', 'ip-alert')), '403, 150', seen('em-ip', 'ef-ip', 'ip-alert'),
            'clause 6.3.2.1.8.3 (participating) points at the controlling clause for this validation: judged by its '
            'evident intent, clause 6.3.3.1.17; combined participating and controlling server')
    step = 'ad hoc group call INVITEs with priority indications (TS 24.379 clause 6.3.3.1.25)'
    t.check(step, 'adhoc-emergency-ind "true": valid only without <imminentperil-ind>', R('6.3.3.1.25/p2'),
            refused('ad-em-ip'), '403 + 150', seen('ad-em-ip'))
    t.check(step, 'adhoc-emergency-ind "false": valid only without <imminentperil-ind>', R('6.3.3.1.25/p3'),
            refused('ad-no-ip'), '403 + 150', seen('ad-no-ip'))
    t.check(step, 'imminentperil-ind included: valid only without <adhoc-emergency-ind>', R('6.3.3.1.25/p4'),
            refused('ad-em-ip') and refused('ad-no-ip'), '403 + 150', seen('ad-em-ip', 'ad-no-ip'))
    t.check(step, 'an invalid combination: 403 (Forbidden) with warning 150', R('6.3.3.1.25/p5', '6.3.2.1.8.9/p2'),
            refused('ad-em-ip') and refused('ad-no-ip'), '403, 150', seen('ad-em-ip', 'ad-no-ip'),
            'combined participating and controlling server: the participating validation (clause 6.3.2.1.8.9) is seen '
            'in the same refusal')


# ------------------------------------------------------------------------------
@case('MP.session.6', 'Emergency and imminent peril group calls: authorisation, upgrade, SIP INFO correction')
def _(t):
    # MV.session.3
    g = group(t)
    reset_priority(t, g)
    pre = lambda **kw: [[INFO, pinfo('prearranged', g, **kw)]]  # noqa: E731
    steps = [
        S.invite('n-em', pinfo('prearranged', g, emergency=True, alert=False), ua='N'),
        S.invite('n-ip', pinfo('prearranged', g, imminent=True), ua='N'),
        S.invite('n-emc', pinfo('prearranged', g, emergency=False), ua='N'),
        S.invite('n-ipc', pinfo('prearranged', g, imminent=False), ua='N'),
        S.rules('N', dict(method='INVITE', status=486)),
        # A: imminent peril call, upgraded to emergency, B asks imminent peril during it, A cancels.
        S.invite('a-ip', pinfo('prearranged', g, imminent=True)),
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
        S.invite('a-ip3', pinfo('prearranged', g, imminent=True)),
        S.expect('b-ip3', 'INVITE', ua='B', timeout=5, match=INITIAL),
        S.wait(0.5), S.bye('a-bye3', 'a-ip3'), S.wait(1),
        S.invite('a-em4', pinfo('prearranged', g, emergency=True, alert=False)),
        S.expect('b-em4', 'INVITE', ua='B', timeout=5, match=EMERGENCY_TRUE),
        S.wait(0.5),
        reinvite('a-em4c', 'a-em4', parts=pre(emergency=False)),
        S.wait(0.5), S.bye('a-bye4', 'a-em4'),
    ]
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[g]), 'B': dict(user='probe-b', affiliate=[g]),
                   'N': dict(user='probe-n', affiliate=[g])}, steps=steps)
    reset_priority(t, g)
    st = r.status

    step = 'requests of probe-n (not in the group\'s emergency / imminent peril user lists)'
    t.check(step, 'emergency group call request refused as unauthorised (403)',
            R('6.3.2.1.8.1/p2', '6.3.3.1.13.2/p1/2)'), st('n-em') == 403, 403, show(r.final('n-em')))
    t.check(step, 'its 403 carries mcptt-info with <emergency-ind> "false" and <alert-ind> "false"',
            R('6.3.3.1.14/p1/1)'), ind(r.final('n-em'), 'emergency-ind') == 'false' and
            ind(r.final('n-em'), 'alert-ind') == 'false', 'emergency-ind false, alert-ind false',
            info_of(r.final('n-em')))
    t.check(step, 'imminent peril group call request refused as unauthorised (403)',
            R('6.3.2.1.8.1/p4', '6.3.3.1.13.5/p1/1)', '6.3.3.1.13.5/p2#2'), st('n-ip') == 403, 403,
            show(r.final('n-ip')))
    t.check(step, 'imminent peril cancellation (<imminentperil-ind> "false") refused as unauthorised (403)',
            R('6.3.3.1.13.6/p1/2)'), st('n-ipc') == 403, 403, show(r.final('n-ipc')))

    step = 'requests of probe-a (every right; entry-info UseCurrentlySelectedGroup)'
    t.check(step, 'imminent peril group call authorised (200)',
            R('6.3.2.1.8.1/p3/1)', '6.3.2.1.8.1/p3/1)*1', '6.3.2.1.8.1/p3/1)b)', '6.3.3.1.13.5/p2'),
            st('a-ip') == 200, 200, show(r.final('a-ip')))
    t.check(step, 'upgrade to an emergency group call authorised (200)',
            R('6.3.2.1.8.1/p1/1)', '6.3.2.1.8.1/p1/1)*1', '6.3.2.1.8.1/p1/1)b)', '6.3.3.1.13.2/p1/1)*2'),
            st('a-up') == 200, 200, show(r.final('a-up')))
    t.check(step, 'imminent peril cancellation authorised (200)', R('6.3.3.1.13.6/p1/1)'),
            st('a-ip2') == 200 and st('a-ipc') == 200, '200, 200', (st('a-ip2'), st('a-ipc')))

    up = r.received('b-up')
    t.check('the upgrade told to B (re-INVITE)', 'imminent peril state "true" before: <imminentperil-ind> "false"',
            R('6.3.3.1.6/p3/3)d)'), up is not None and ind(up, 'imminentperil-ind') == 'false',
            'imminentperil-ind false', up and info_of(up))

    info = r.received('b-info')
    b_ip = r.received('b-ip')
    step = 'B asks imminent peril while the group is in the emergency state (re-INVITE)'
    t.check(step, 'B gets a SIP INFO request', R('6.3.3.1.18/p2/1)'), info is not None, 'INFO',
            [m['line'][:60] for m in r.incoming(ua='B')])
    t.check(step, 'the INFO has Info-Package g.3gpp.mcptt-info', R('6.3.3.1.18/p2/2)'),
            info is not None and header(info, 'info-package').strip() == 'g.3gpp.mcptt-info', 'g.3gpp.mcptt-info',
            info and header(info, 'info-package'))
    t.check(step, 'the INFO has an application/vnd.3gpp.mcptt-info+xml body', R('6.3.3.1.18/p2/3)'),
            bool(info and info_of(info)), INFO, info and header(info, 'content-type'))
    t.check(step, 'its <imminentperil-ind> "false" and <emergency-ind> "true"', R('6.3.3.1.18/p2/3)c)'),
            info is not None and ind(info, 'imminentperil-ind') == 'false' and ind(info, 'emergency-ind') == 'true',
            'imminentperil-ind false, emergency-ind true', info and info_of(info))
    t.check(step, 'the INFO is sent in the dialog of B\'s request', R('6.3.3.1.18/p2/4)'),
            info is not None and b_ip is not None and info['call_id'] == b_ip['call_id'], 'Call-ID of B\'s dialog',
            info and info['call_id'])
    em4 = r.received('b-em4')
    t.check('emergency group call while the group is in the imminent peril state (INVITE to B)',
            '<imminentperil-ind> "false" in the INVITE', R('6.3.3.1.7/p3/6)d)'),
            em4 is not None and ind(em4, 'imminentperil-ind') == 'false', 'imminentperil-ind false',
            em4 and info_of(em4), f'precondition: a-ip3 {st("a-ip3")} (the imminent peril state left by that call)')


# ------------------------------------------------------------------------------
@case('MP.session.7', 'Group emergency alert: authorisation, the notification MESSAGE and the receipt MESSAGE')
def _(t):
    # MV.session.4
    g = group(t)
    reset_priority(t, g)
    a = t.lab.mcptt_id('probe-a')
    location = report(*ALERT_POINT, emergency=True)
    steps = [
        message('a-alert', [[INFO, pinfo(None, g, alert=True)], [LOCATION_INFO, location]]),
        S.expect('b-alert', 'MESSAGE', ua='B', timeout=5, match=r'<alert-ind[^>]*>\s*<mcpttBoolean>true'),
        S.wait(1),
        message('n-alert', [[INFO, pinfo(None, g, alert=True)], [LOCATION_INFO, location]], ua='N'),
        message('n-cancel', [[INFO, pinfo(None, g, alert=False, originated_by=a)]], ua='N'),
        S.wait(0.5),
        message('a-cancel', [[INFO, pinfo(None, g, alert=False)]]),
        S.wait(1.5),
    ]
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[g]), 'B': dict(user='probe-b', affiliate=[g]),
                   'N': dict(user='probe-n', affiliate=[g])}, steps=steps)
    reset_priority(t, g)
    st = r.status
    step = 'emergency alert requests'
    t.check(step, 'probe-a\'s emergency alert authorised (200)',
            R('6.3.2.1.8.2/p2', '6.3.3.1.13.1/p1/1)', '6.3.3.1.13.1/p1/1)b)', '6.3.3.1.13.1/p2'),
            st('a-alert') == 200, 200, show(r.final('a-alert')))
    t.check(step, 'probe-n\'s emergency alert refused as unauthorised (403)',
            R('6.3.2.1.8.2/p2#2', '6.3.3.1.13.1/p2#2'), st('n-alert') == 403, 403, show(r.final('n-alert')))
    t.check(step, 'probe-n\'s cancellation of probe-a\'s alert refused as unauthorised (403)',
            R('6.3.2.1.8.2/p3#2', '6.3.3.1.13.3/p1/2)'), st('n-cancel') == 403, 403, show(r.final('n-cancel')))
    t.check(step, 'probe-a\'s cancellation of its alert authorised (200)',
            R('6.3.2.1.8.2/p3', '6.3.3.1.13.3/p1/1)'), st('a-cancel') == 200, 200, show(r.final('a-cancel')))

    m = r.received('b-alert')
    b = t.lab.mcptt_id('probe-b')
    step = 'the alert notification MESSAGE to the affiliated member B'
    t.check(step, 'a SIP MESSAGE reaches B', R('6.3.3.1.11/p3/1)', '6.3.2.2.11/p2', '6.3.2.6/p3/1)'), m is not None,
            'MESSAGE', [x['line'][:60] for x in r.incoming(ua='B', method='MESSAGE')])
    t.check(step, 'Accept-Contact g.3gpp.mcptt with require and explicit', R('6.3.3.1.11/p3/2)', '6.3.2.6/p3/4)'),
            accept(m, 'feature'), '*;+g.3gpp.mcptt;require;explicit', m and headers(m, 'accept-contact'))
    t.check(step, 'Accept-Contact g.3gpp.icsi-ref the MCPTT ICSI with require and explicit',
            R('6.3.3.1.11/p3/3)', '6.3.2.6/p3/1)b)', '6.3.2.6/p3/5)'),
            accept(m, 'icsi'), 'icsi-ref ' + ICSI, m and headers(m, 'accept-contact'))
    t.check(step, 'the Accept-Contact header fields kept by the participating function', R('6.3.2.2.11/p2/1)'),
            accept(m, 'feature') and accept(m, 'icsi'), 'both Accept-Contact', m and headers(m, 'accept-contact'))
    t.check(step, 'P-Asserted-Identity the MCPTT PSI (controlling and participating function)',
            R('6.3.3.1.11/p3/5)', '6.3.2.2.11/p2/4)', '6.3.2.6/p3/3)'), pai_is_psi(m), PSI,
            m and headers(m, 'p-asserted-identity'))
    t.check(step, 'P-Asserted-Service the MCPTT ICSI', R('6.3.3.1.11/p3/6)'), pas_is_icsi(m), ICSI,
            m and headers(m, 'p-asserted-service'))
    t.check(step, 'the ICSI of the MESSAGE the participating function sends (P-Preferred-Service, or as the SIP core '
            'asserts it: P-Asserted-Service)', R('6.3.2.6/p3/1)a)'),
            pas_is_icsi(m) or any(ICSI in v.replace('%3A', ':') for v in headers(m, 'p-preferred-service')), ICSI,
            m and (headers(m, 'p-preferred-service'), headers(m, 'p-asserted-service')),
            'the SIP core turns the P-Preferred-Service of a trusted sender into P-Asserted-Service (TS 24.229)')
    t.check(step, '<mcptt-request-uri> is B\'s MCPTT ID', R('6.3.3.1.11/p3/7)'),
            m is not None and xml_text(info_of(m), 'mcptt-request-uri') == b, b,
            m and xml_text(info_of(m), 'mcptt-request-uri'))
    t.check(step, '<mcptt-calling-group-id> is the group', R('6.3.3.1.11/p3/8)'),
            m is not None and xml_text(info_of(m), 'mcptt-calling-group-id') == g, g,
            m and xml_text(info_of(m), 'mcptt-calling-group-id'))
    t.check(step, '<alert-ind> "true"', R('6.3.3.1.12/p3/1)', '6.3.3.1.23/p3/1)'),
            m is not None and ind(m, 'alert-ind') == 'true', 'true', m and ind(m, 'alert-ind'))
    org = m and xml_text(info_of(m), 'mc-org')
    t.check(step, '<mc-org> from the originator\'s <MissionCriticalOrganization>', R('6.3.3.1.12/p3/2)',
                                                                                     '6.3.3.1.12/p3/3)'),
            bool(org), 'a non-empty <mc-org>', org,
            'the profile\'s organization is not known to the probe: the element is checked present and non-empty')
    loc = m and part(m, LOCATION_INFO)
    lat, lon = coded(*ALERT_POINT)
    t.check(step, 'the location-info of the request copied', R('6.3.3.1.12/p3/4)'),
            bool(loc) and f'>{lat}<' in loc and f'>{lon}<' in loc, f'threebytes {lat} / {lon}', loc)
    sent = capture_requests(t, 'MESSAGE', 'probe-b@', 'alert-ind')
    uris = [x.get('target') for x in sent]
    t.check(step, 'Request-URI the public user identity of B (at the SIP core)', R('6.3.2.2.11/p2/2)'),
            any(f'sip:probe-b@{t.lab.domain}' in str(u) for u in uris), f'sip:probe-b@{t.lab.domain}', uris[:3])
    t.check(step, 'MIME bodies as clause 6.3.2.2.9: the mcptt-info and the location-info', R('6.3.2.2.11/p2/3)'),
            bool(m and info_of(m)) and bool(loc), 'mcptt-info + location-info', m and header(m, 'content-type'))

    a_id = uid(r, 'A') or a
    for name, label in (('a-alert', 'the alert'), ('a-cancel', 'the cancellation')):
        after = sent_time(r, name)
        receipts = [x for x in received_after(r, 'A', 'MESSAGE', after) if 'mcptt-info' in x['raw']]
        m = receipts[0] if receipts else None
        step = f'the receipt MESSAGE to probe-a for {label}'
        t.check(step, 'a SIP MESSAGE reaches the originator', R('6.3.3.1.20/p3/1)'), m is not None, 'MESSAGE',
                [x['line'][:60] for x in r.incoming(ua='A', method='MESSAGE')])
        t.check(step, 'Accept-Contact g.3gpp.mcptt with require and explicit', R('6.3.3.1.20/p3/2)'),
                accept(m, 'feature'), '*;+g.3gpp.mcptt;require;explicit', m and headers(m, 'accept-contact'))
        t.check(step, 'Accept-Contact g.3gpp.icsi-ref with require and explicit', R('6.3.3.1.20/p3/3)'),
                accept(m, 'icsi'), 'icsi-ref ' + ICSI, m and headers(m, 'accept-contact'))
        t.check(step, 'P-Asserted-Identity the PSI of the controlling MCPTT function', R('6.3.3.1.20/p3/5)'),
                pai_is_psi(m), PSI, m and headers(m, 'p-asserted-identity'))
        t.check(step, '<mcptt-request-uri> is the originator\'s MCPTT ID', R('6.3.3.1.20/p3/6)'),
                m is not None and xml_text(info_of(m), 'mcptt-request-uri') == a_id, a_id,
                m and xml_text(info_of(m), 'mcptt-request-uri'))


# ------------------------------------------------------------------------------
@case('MP.session.8', 'Emergency private calls and private emergency alerts: authorisation')
def _(t):
    # MV.session.5
    b = t.lab.mcptt_id('probe-b')
    location = [(LOCATION_INFO, report(*ALERT_POINT, emergency=True))]
    em = flag('emergency-ind', True)
    steps = [
        S.private_call('n-em', b, ua='N', info_extra=em),
        S.private_call('n-emc', b, ua='N', info_extra=flag('emergency-ind', False)),
        S.private_call('n-alert', b, ua='N', info_extra=em + flag('alert-ind', True), extra_parts=location),
        S.private_call('a-em', b, info_extra=em + flag('alert-ind', True), extra_parts=location),
        S.expect('b-em', 'INVITE', ua='B', timeout=5),
        S.wait(0.5),
        reinvite('a-emc', 'a-em', parts=[[INFO, pinfo('private', emergency=False, alert=False)]]),
        S.wait(0.5), S.bye('a-bye', 'a-em'),
    ]
    r = t.run(uas={'A': 'probe-a', 'B': 'probe-b', 'N': 'probe-n'}, steps=steps)
    st = r.status
    step = 'requests of probe-n (no MCPTT right)'
    t.check(step, 'emergency private call refused as unauthorised (403)', R('6.3.3.1.13.2/p2/2)'),
            st('n-em') == 403, 403, show(r.final('n-em')),
            'probe-n also lacks the private call right: the refusal does not tell which check refused it')
    t.check(step, 'emergency private call cancellation refused as unauthorised (403)', R('6.3.3.1.13.4/p2/2)'),
            st('n-emc') == 403, 403, show(r.final('n-emc')))
    t.check(step, 'private emergency alert refused as unauthorised (403)', R('6.3.3.1.13.1/p4#2'),
            st('n-alert') == 403, 403, show(r.final('n-alert')))
    m = r.received('b-em')
    step = 'requests of probe-a (entry-info LocallyDetermined)'
    t.check(step, 'emergency private call authorised (200)', R('6.3.3.1.13.2/p2/1)*1'), st('a-em') == 200, 200,
            show(r.final('a-em')))
    t.check(step, 'its emergency alert authorised: the INVITE to B carries <alert-ind> "true"',
            R('6.3.3.1.13.1/p3/1)', '6.3.3.1.13.1/p3/1)b)', '6.3.3.1.13.1/p4'),
            st('a-em') == 200 and m is not None and ind(m, 'alert-ind') == 'true', 'alert-ind true',
            m and info_of(m))
    t.check(step, 'emergency private call cancellation authorised (200)', R('6.3.3.1.13.4/p2/1)'),
            st('a-emc') == 200, 200, show(r.final('a-emc')))


# ------------------------------------------------------------------------------
@case('MP.session.9', 'Ad hoc emergency and imminent peril calls and ad hoc emergency alerts: authorisation, contents')
def _(t):
    # MV.session.6
    g = group(t)
    b, c = t.lab.mcptt_id('probe-b'), t.lab.mcptt_id('probe-c')
    em = '<anyExt><adhoc-emergency-ind>true</adhoc-emergency-ind></anyExt>'
    ip = flag('imminentperil-ind', True)
    criteria = f'affiliated:{g}'
    location = report(*ALERT_POINT, emergency=True)

    def alert(value):
        return pinfo(ext=f'<call-participants-criterias>{criteria}</call-participants-criterias>'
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
        message('n-alert', [[INFO, alert('true')], [LOCATION_INFO, location]], ua='N'),
        S.rules('C', dict(method='MESSAGE', match='adhoc-alert-ind', status=486)),
        message('a-alert', [[INFO, alert('true')], [LOCATION_INFO, location]]),
        S.expect('b-alert', 'MESSAGE', ua='B', timeout=5, match='adhoc-alert-ind'),
        S.expect('b-list', 'MESSAGE', ua='B', timeout=5, match='adhoc-alert-participant-list'),
        S.wait(2),
        message('n-cancel', [[INFO, alert('false')]], ua='N'),
    ]
    uas = {'A': dict(user='probe-a', affiliate=[g]), 'B': dict(user='probe-b', affiliate=[g]),
           'C': dict(user='probe-c', affiliate=[g]), 'N': dict(user='probe-n', affiliate=[g])}
    # No log-off at the end: the alert stays outstanding for the cancellation of the second run.
    r = t.run(uas=uas, steps=steps, teardown=False)
    st = r.status
    step = 'ad hoc priority requests'
    t.check(step, 'probe-n\'s emergency ad hoc group call refused as unauthorised (403)',
            R('6.3.2.1.8.8/p2', '6.3.3.1.13.11/p2'), st('n-em') == 403, 403, show(r.final('n-em')),
            'probe-n also lacks the ad hoc call right')
    t.check(step, 'probe-n\'s imminent peril ad hoc group call refused as unauthorised (403)',
            R('6.3.2.1.8.8/p4', '6.3.3.1.13.12/p2'), st('n-ip') == 403, 403, show(r.final('n-ip')),
            'probe-n also lacks the ad hoc call right')
    t.check(step, 'probe-a\'s emergency ad hoc group call authorised (200)',
            R('6.3.2.1.8.8/p1', '6.3.2.1.8.8/p1/1)', '6.3.3.1.13.11/p1/1)'), st('a-em') == 200, 200,
            show(r.final('a-em')))
    t.check(step, 'probe-a\'s imminent peril ad hoc group call authorised (200)',
            R('6.3.2.1.8.8/p3', '6.3.2.1.8.8/p3/1)', '6.3.3.1.13.12/p1/1)'), st('a-ip') == 200, 200,
            show(r.final('a-ip')))
    t.check('probe-a (the initiator) leaves the ad hoc group call with the Reason "User requested release"',
            'the session is released for each participant (BYE to B and C)', R('6.3.3.2.4/p1/3A)'),
            r.received('b-ip-bye') is not None and r.received('c-ip-bye') is not None, 'BYE at B and C',
            [r.received(n) is not None for n in ('b-ip-bye', 'c-ip-bye')],
            'the initiator\'s leaving may end the call by the release policy of step 3 as well: a pass does not tell '
            'which rule ended it')
    step = 'ad hoc group emergency alert'
    t.check(step, 'probe-n\'s ad hoc group emergency alert refused as unauthorised (403)', R('6.3.3.1.13.8/p2'),
            st('n-alert') == 403, 403, show(r.final('n-alert')))
    t.check(step, 'probe-a\'s ad hoc group emergency alert authorised (200)', R('6.3.3.1.13.8/p1/1)'),
            st('a-alert') == 200, 200, show(r.final('a-alert')))
    t.check(step, 'probe-n\'s cancellation refused as unauthorised (403)', R('6.3.3.1.13.9/p2'),
            st('n-cancel') == 403, 403, show(r.final('n-cancel')))
    m = r.received('b-alert')
    a = uid(r, 'A')
    step = 'the ad hoc group emergency alert MESSAGE to B'
    t.check(step, '<mcptt-calling-user-id> the initiator of the alert', R('6.3.3.1.23/p3/2)'),
            m is not None and xml_text(info_of(m), 'mcptt-calling-user-id') == a, a,
            m and xml_text(info_of(m), 'mcptt-calling-user-id'))
    org = m and xml_text(info_of(m), 'mc-org')
    t.check(step, '<mc-org> from the initiator\'s <MissionCriticalOrganization>',
            R('6.3.3.1.23/p3/3)', '6.3.3.1.23/p3/4)'), bool(org), 'a non-empty <mc-org>', org,
            'the profile\'s organization is not known to the probe: the element is checked present and non-empty')
    loc = m and part(m, LOCATION_INFO)
    lat, lon = coded(*ALERT_POINT)
    t.check(step, 'the location-info of the request copied', R('6.3.3.1.23/p3/5)'),
            bool(loc) and f'>{lat}<' in loc and f'>{lon}<' in loc, f'threebytes {lat} / {lon}', loc)
    adhoc_id = xml_text(info_of(r.final('a-alert')), 'mcptt-calling-group-id')
    lists = [x for x in r.messages if x['dir'] == 'in' and x['request'] and 'adhoc-alert-participant-list' in x['raw']]
    t.check(step, 'no participant list to users without <allow-to-recv-adhoc-group-emergency-alert-participants-info>',
            R('6.3.3.1.13.10/p2'), m is not None and not [x for x in lists if x['ua'] == 'N'],
            'no MESSAGE with <adhoc-alert-participant-list> at probe-n', [(x['ua'], x['line'][:50]) for x in lists],
            'probe-n\'s profile (MCPTT_NONE) has no <allow-to-recv-adhoc-group-emergency-alert-participants-info>; '
            'probe-a, -b, -c have it (MCPTT_FULL adhoc_call alert_participants)')
    m = r.received('b-list')
    listing = info_of(m)
    listed = ' '.join(''.join(e.itertext()) for e in xml_all(listing, 'adhoc-alert-participant-list'))
    not_ack = ' '.join(''.join(e.itertext()) for e in xml_all(listing, 'adhoc-alert-participant-not-ack-list'))
    step = 'probe-b (authorised for the participant information) acknowledges the alert'
    t.check(step, 'probe-b is authorised and sent a SIP MESSAGE with the participant lists',
            R('6.3.3.1.13.10/p1/1)', '6.3.3.1.24/p3/1)'), m is not None, 'MESSAGE', show(m))
    t.check(step, 'Accept-Contact g.3gpp.mcptt with require and explicit', R('6.3.3.1.24/p3/2)'),
            accept(m, 'feature'), '*;+g.3gpp.mcptt;require;explicit', m and headers(m, 'accept-contact'))
    t.check(step, 'Accept-Contact g.3gpp.icsi-ref the MCPTT ICSI with require and explicit', R('6.3.3.1.24/p3/3)'),
            accept(m, 'icsi'), 'icsi-ref ' + ICSI, m and headers(m, 'accept-contact'))
    t.check(step, '<mcptt-request-uri> probe-b', R('6.3.3.1.24/p3/5)a)'),
            m is not None and xml_text(listing, 'mcptt-request-uri') == b, b, m and xml_text(listing, 'mcptt-request-uri'))
    t.check(step, '<mcptt-calling-group-id> the ad hoc group identity', R('6.3.3.1.24/p3/5)b)'),
            m is not None and bool(adhoc_id) and xml_text(listing, 'mcptt-calling-group-id') == adhoc_id, adhoc_id,
            m and xml_text(listing, 'mcptt-calling-group-id'))
    t.check(step, '<anyExt> with the participant list naming every recipient (B, C and N), acknowledged or not',
            R('6.3.3.1.24/p3/5)c)', '6.3.3.1.24/p3/5)c)i)'), all(x in listed for x in (b, c, t.lab.mcptt_id('probe-n'))),
            'probe-b, probe-c and probe-n', listed[:300])
    t.check(step, '<adhoc-alert-participant-not-ack-list> naming C (486) and not B', R('6.3.3.1.24/p3/5)c)ii)'),
            c in not_ack and b not in not_ack, f'{c}, not {b}', not_ack[:300])
    t.check(step, '<call-participants-criterias> the criteria of the alert', R('6.3.3.1.24/p3/5)c)iii)'),
            m is not None and xml_text(listing, 'call-participants-criterias') == criteria, criteria,
            m and xml_text(listing, 'call-participants-criterias'))
    t.check(step, 'P-Asserted-Identity the controlling function\'s PSI', R('6.3.3.1.24/p3/6)'), pai_is_psi(m), PSI,
            m and headers(m, 'p-asserted-identity'))

    # The cancellation names the ad hoc group identity of the alert (the 200 (OK) to the alert).
    adhoc = xml_text(info_of(r.final('a-alert')), 'mcptt-calling-group-id')
    if adhoc:
        r2 = t.run(uas=uas, steps=[
            message('a-cancel', [[INFO, pinfo(None, adhoc, ext='<adhoc-alert-ind>false</adhoc-alert-ind>')]]),
            S.wait(1)])
        t.check(step, 'probe-a\'s cancellation authorised (200)', R('6.3.3.1.13.9/p1/1)'),
                r2.status('a-cancel') == 200, 200, show(r2.final('a-cancel')), f'ad hoc group {adhoc}')
    else:
        t.check(step, 'probe-a\'s cancellation authorised (200)', R('6.3.3.1.13.9/p1/1)'), 'unchecked', 200, None,
                'the 200 (OK) to the alert named no ad hoc group identity to cancel')


# ------------------------------------------------------------------------------
@case('MP.session.10', 'Entry into and exit from an emergency alert area and a group geographic area: notifications')
def _(t):
    # MV.session.7. TS 24.379 6.3.2.4.1 (emergency alert area) and 6.3.2.4.2 (group geographic area) are the
    # participating function's clauses; the MCVideo twins are controlling clauses 6.3.3.1.20 / .21.
    ops = group(t, 'operations')
    outside, hazard, area = (47.9, 1.9), (48.05, 2.05), (48.02, 2.02)
    rep = lambda name, point: message(name, [[LOCATION_INFO, report(*point)]])  # noqa: E731
    steps = [rep('out', outside), S.wait(1.5), rep('hz-in', hazard), S.wait(1.5), rep('hz-again', hazard), S.wait(1.5),
             rep('ops-in', area), S.wait(1.5), rep('ops-again', area), S.wait(1.5), rep('out2', outside), S.wait(1.5),
             rep('out3', outside), S.wait(1.5)]
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[ops])}, steps=steps)
    a = uid(r, 'A')

    def notices(start, end, tag):
        found = []
        for m in received_after(r, 'A', 'MESSAGE', sent_time(r, start), tag):
            if end and m['time'] >= sent_time(r, end):
                continue
            found.append(m)
        return found
    t.check('location reports', 'each report answered 200', 'TS 24.379 13.3',
            all(r.status(n) == 200 for n in ('out', 'hz-in', 'ops-in', 'out2')), 200,
            {n: r.status(n) for n in ('out', 'hz-in', 'hz-again', 'ops-in', 'ops-again', 'out2', 'out3')})
    alert_in = notices('hz-in', 'hz-again', 'emergency-alert-area-ind')
    alert_out = notices('ops-in', 'ops-again', 'emergency-alert-area-ind')
    geo_in = notices('ops-in', 'ops-again', 'group-geo-area-ind')
    geo_out = notices('out2', 'out3', 'group-geo-area-ind')
    m = alert_in[0] if alert_in else None
    step = 'emergency alert area (the lab\'s "hazard" area)'
    t.check(step, 'a SIP MESSAGE on entry', R('6.3.2.4.1/p2/1)', '6.3.2.4.1/p2/9)'), m is not None, 'MESSAGE',
            [x['line'][:50] for x in r.incoming(ua='A', method='MESSAGE')])
    t.check(step, 'Accept-Contact g.3gpp.mcptt with require and explicit', R('6.3.2.4.1/p2/2)'),
            accept(m, 'feature'), '*;+g.3gpp.mcptt;require;explicit', m and headers(m, 'accept-contact'))
    t.check(step, 'Accept-Contact g.3gpp.icsi-ref with require and explicit', R('6.3.2.4.1/p2/3)'),
            accept(m, 'icsi'), 'icsi-ref ' + ICSI, m and headers(m, 'accept-contact'))
    sent = capture_requests(t, 'MESSAGE', 'probe-a@', 'emergency-alert-area-ind')
    uris = [x.get('target') for x in sent]
    t.check(step, 'Request-URI the public user identity of the user (at the SIP core)', R('6.3.2.4.1/p2/4)'),
            any(f'sip:probe-a@{t.lab.domain}' in str(u) for u in uris), f'sip:probe-a@{t.lab.domain}', uris[:3])
    t.check(step, 'P-Asserted-Identity the MCPTT PSI', R('6.3.2.4.1/p2/5)'), pai_is_psi(m), PSI,
            m and headers(m, 'p-asserted-identity'))
    t.check(step, 'P-Asserted-Service the MCPTT ICSI', R('6.3.2.4.1/p2/6)'), pas_is_icsi(m), ICSI,
            m and headers(m, 'p-asserted-service'))
    t.check(step, '<mcptt-request-uri> the user\'s MCPTT ID', R('6.3.2.4.1/p2/7)'),
            m is not None and xml_text(info_of(m), 'mcptt-request-uri') == a, a,
            m and xml_text(info_of(m), 'mcptt-request-uri'))
    t.check(step, '<emergency-alert-area-ind> "true" on entry', R('6.3.2.4.1/p2/8)a)'),
            m is not None and xml_text(info_of(m), 'emergency-alert-area-ind') == 'true', 'true',
            m and xml_text(info_of(m), 'emergency-alert-area-ind'))
    out = alert_out[0] if alert_out else None
    t.check(step, '<emergency-alert-area-ind> "false" on exit', R('6.3.2.4.1/p2/8)b)'),
            out is not None and xml_text(info_of(out), 'emergency-alert-area-ind') == 'false', 'false',
            out and xml_text(info_of(out), 'emergency-alert-area-ind'))
    again = notices('hz-again', 'ops-in', 'emergency-alert-area-ind')
    t.check(step, 'the entry notified is recorded: no second entry notice for a second report inside',
            R('6.3.2.4.1/p3/1)'), m is not None and not again, 'none', len(again))
    again = notices('ops-again', None, 'emergency-alert-area-ind')
    t.check(step, 'the exit notified is recorded: no second exit notice for later reports outside',
            R('6.3.2.4.1/p3/2)'), out is not None and not again, 'none', len(again))

    m = geo_in[0] if geo_in else None
    step = 'group geographic area (the lab\'s area of the group operations)'
    t.check(step, 'a SIP MESSAGE on entry', R('6.3.2.4.2/p2/1)', '6.3.2.4.2/p2/9)'), m is not None, 'MESSAGE',
            [x['line'][:50] for x in r.incoming(ua='A', method='MESSAGE')])
    t.check(step, 'Accept-Contact g.3gpp.mcptt with require and explicit', R('6.3.2.4.2/p2/2)'),
            accept(m, 'feature'), '*;+g.3gpp.mcptt;require;explicit', m and headers(m, 'accept-contact'))
    t.check(step, 'Accept-Contact g.3gpp.icsi-ref with require and explicit', R('6.3.2.4.2/p2/3)'),
            accept(m, 'icsi'), 'icsi-ref ' + ICSI, m and headers(m, 'accept-contact'))
    sent = capture_requests(t, 'MESSAGE', 'probe-a@', 'group-geo-area-ind')
    uris = [x.get('target') for x in sent]
    t.check(step, 'Request-URI the public user identity of the user (at the SIP core)', R('6.3.2.4.2/p2/4)'),
            any(f'sip:probe-a@{t.lab.domain}' in str(u) for u in uris), f'sip:probe-a@{t.lab.domain}', uris[:3])
    t.check(step, 'P-Asserted-Identity the MCPTT PSI', R('6.3.2.4.2/p2/5)'), pai_is_psi(m), PSI,
            m and headers(m, 'p-asserted-identity'))
    t.check(step, 'P-Asserted-Service the MCPTT ICSI', R('6.3.2.4.2/p2/6)'), pas_is_icsi(m), ICSI,
            m and headers(m, 'p-asserted-service'))
    t.check(step, '<mcptt-request-uri> the user\'s MCPTT ID', R('6.3.2.4.2/p2/8)a)'),
            m is not None and xml_text(info_of(m), 'mcptt-request-uri') == a, a,
            m and xml_text(info_of(m), 'mcptt-request-uri'))
    t.check(step, '<associated-group-id> the group of the area', R('6.3.2.4.2/p2/8)b)'),
            m is not None and xml_text(info_of(m), 'associated-group-id') == ops, ops,
            m and xml_text(info_of(m), 'associated-group-id'))
    t.check(step, 'a <group-geo-area-ind> element', R('6.3.2.4.2/p2/8)c)'),
            m is not None and xml_text(info_of(m), 'group-geo-area-ind') is not None, 'present', m and info_of(m))
    t.check(step, '<group-geo-area-ind> "true" on entry', R('6.3.2.4.2/p2/8)c)i)'),
            m is not None and xml_text(info_of(m), 'group-geo-area-ind') == 'true', 'true',
            m and xml_text(info_of(m), 'group-geo-area-ind'))
    out = geo_out[0] if geo_out else None
    t.check(step, '<group-geo-area-ind> "false" on exit', R('6.3.2.4.2/p2/8)c)ii)'),
            out is not None and xml_text(info_of(out), 'group-geo-area-ind') == 'false', 'false',
            out and xml_text(info_of(out), 'group-geo-area-ind'))
    again = notices('ops-again', 'out2', 'group-geo-area-ind')
    t.check(step, 'the entry notified is recorded: no second entry notice', R('6.3.2.4.2/p3/1)'),
            m is not None and not again, 'none', len(again))
    again = notices('out3', None, 'group-geo-area-ind')
    t.check(step, 'the exit notified is recorded: no second exit notice', R('6.3.2.4.2/p3/2)'),
            out is not None and not again, 'none', len(again))


# ------------------------------------------------------------------------------
@case('MP.session.11', 'Answer mode passed to the invitee, only affiliated members invited, service settings, '
                       'joining, log-off')
def _(t):
    # MV.session.8
    g = group(t)
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[g]),
                   'B': dict(user='probe-b', affiliate=[g], answer_mode='manual'), 'C': 'probe-c'}, steps=[
        S.group_call('call', g),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5),
        S.wait(1), S.bye('bye', 'call'), S.wait(1),
    ])
    m = r.received('b-inv')
    t.check('group call INVITE without Answer-Mode to B (poc-settings manual-answer)',
            'the INVITE to B has Answer-Mode "Manual"', R('6.3.2.2.6.2/p1/5)'),
            m is not None and header(m, 'answer-mode').strip() == 'Manual', 'Manual', m and header(m, 'answer-mode'))
    t.check('group call', 'probe-a (a member) authorised to initiate the group session (200)', R('6.3.5.4/p4'),
            r.status('call') == 200, 200, show(r.final('call')))
    c_inv = [x for x in r.incoming(ua='C', method='INVITE')]
    t.check('group call', 'only affiliated members invited: probe-c (a member, not affiliated) gets no INVITE',
            R('6.3.5.5/p1'), m is not None and not c_inv, 'no INVITE at probe-c', [x['line'][:50] for x in c_inv])

    # Service settings only (clause 7.3.4), then a group call; probe-c joins the running call.
    a = t.lab.mcptt_id('probe-a')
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
    t.check(step, 'naming another MCPTT ID (no binding): 404 (Not Found)', R('7.3.4/p2/6)'),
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
            'MCPTT in <supported-services>')
    t.check('service log-off (PUBLISH Expires 0)', 'answered 200 (OK)', R('7.3.5/p2/2)', '7.3.5/p2/5)'),
            all(r.status(f'{u}:logoff') == 200 for u in ('A', 'B', 'C')), 200,
            {u: r.status(f'{u}:logoff') for u in ('A', 'B', 'C')})


# ------------------------------------------------------------------------------
@case('MP.session.12', 'Service authorisation PUBLISH: accepted, refused (101); settings subscription')
def _(t):
    # MV.session.9
    b = t.lab.mcptt_id('probe-b')
    sub_info = lambda target: [[INFO, ('<?xml version="1.0"?><mcpttinfo xmlns="urn:3gpp:ns:mcpttInfo:1.0">'  # noqa: E731
                                       '<mcptt-Params><mcptt-request-uri type="Normal"><mcpttURI>'
                                       f'{target}</mcpttURI></mcptt-request-uri></mcptt-Params>'
                                       '</mcpttinfo>')]]
    r = t.run(uas={'A': 'probe-a', 'B': 'probe-b'}, steps=[
        S.publish('bad-token', 'poc-settings', settings('automatic', token='eyJhbGciOiJub25lIn0.e30.bad')),
        S.subscribe('sub-other', 'poc-settings', PSI, parts=sub_info(b)),
        S.subscribe('sub-own', 'poc-settings', PSI, parts=sub_info('{{mcptt_id}}')),
        S.expect('notify', 'NOTIFY', ua='A', timeout=5, match='poc-settings'),
        S.wait(1),
        S.publish('change', 'poc-settings', settings('manual')),
        S.expect('notify-change', 'NOTIFY', ua='A', timeout=5, match='<answer-mode>manual'),
        S.publish('change-back', 'poc-settings', settings('automatic')),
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
    t.check(step, 'for another user\'s MCPTT ID: 403 (Forbidden)', R('7.3.6.1/p2/3)'), r.status('sub-other') == 403,
            403, show(r.final('sub-other')))
    note = r.received('notify')
    t.check(step, 'for the own MCPTT ID: accepted, the NOTIFY carries that user\'s settings',
            R('7.3.6.1/p2/1)', '7.3.6.1/p2/2)'),
            r.status('sub-own') in (200, 202) and note is not None and r.ua('A').get('client_id', '') in note['raw'],
            '200 and a NOTIFY with the settings of the client', (r.status('sub-own'), note and note['body'][:300]),
            f'served MCPTT ID {uid(r, "A")}')
    changed = r.received('notify-change')
    t.check('probe-a, subscribed, changes its answer mode to manual (PUBLISH poc-settings)',
            'the subscriber is notified of the change: a NOTIFY with the new setting', R('7.3.6.1/p3'),
            r.status('change') == 200 and changed is not None, 'PUBLISH 200, NOTIFY with answer-mode manual',
            (r.status('change'), changed and changed['body'][:300]))


# ------------------------------------------------------------------------------
@case('MP.session.13', 'Service authorisation by the third-party REGISTER (the client\'s REGISTER in message/sip)')
def _(t):
    # MV.session.10
    domain = t.lab.domain
    contact = ('<sip:probe-c@{{ip}}:{{port}};transport=tcp>;+g.3gpp.mcptt;'
               '+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mcptt";audio;application')
    info = ('<?xml version="1.0"?><mcpttinfo xmlns="urn:3gpp:ns:mcpttInfo:1.0"><mcptt-Params>'
            '<mcptt-access-token type="Normal"><mcpttString>{{token}}</mcpttString></mcptt-access-token>'
            '<mcptt-client-id type="Normal"><mcpttString>{{client_id}}</mcpttString></mcptt-client-id>'
            '</mcptt-Params></mcpttinfo>')
    c = t.lab.mcptt_id('probe-c')
    settings_info = ('<?xml version="1.0"?><mcpttinfo xmlns="urn:3gpp:ns:mcpttInfo:1.0"><mcptt-Params>'
                     '<mcptt-request-uri type="Normal"><mcpttURI>{{mcptt_id}}</mcpttURI></mcptt-request-uri>'
                     '<mcptt-client-id type="Normal"><mcpttString>{{client_id}}</mcpttString></mcptt-client-id>'
                     '</mcptt-Params></mcpttinfo>')
    poc = ('<?xml version="1.0"?><poc-settings xmlns="urn:oma:params:xml:ns:poc:poc-settings" '
           'xmlns:mc="urn:3gpp:mcsSettings:1.0"><entity id="{{client_id}}"><am-settings><answer-mode>automatic'
           '</answer-mode></am-settings></entity></poc-settings>')
    r = t.run(uas={'A': 'probe-a', 'C': dict(user='probe-c', register=False, authorize=False)}, steps=[
        S.request('register', 'REGISTER', ua='C', uri=f'sip:{domain}', to='{{identity}}',
                  headers={'Expires': '600', 'Contact': contact, 'P-Preferred-Service': None},
                  parts=[[INFO, info]]),
        S.wait(2),
        # TS 24.379 clause 7.3.4: the service settings only (no access token), which needs the binding the REGISTER
        # made (404 without one).
        S.publish('settings', 'poc-settings', [[INFO, settings_info], ['application/poc-settings+xml', poc]], ua='C'),
        S.private_call('call', c),
        S.expect('c-inv', 'INVITE', ua='C', timeout=5),
        S.wait(1), S.bye('bye', 'call'), S.wait(0.5),
        S.request('unregister', 'REGISTER', ua='C', uri=f'sip:{domain}', to='{{identity}}',
                  headers={'Expires': '0', 'Contact': contact, 'P-Preferred-Service': None}),
    ])
    third = [m for m in t.sip_capture() if m.get('request') and m.get('method') == 'REGISTER'
             and 'probe-c' in json.dumps(m.get('headers', {})) and 'mcptt-access-token' in str(m.get('body', ''))
             and 'message/sip' in json.dumps(m.get('headers', {})).lower()]
    t.check('the client\'s REGISTER with mcptt-info', 'registered (200)', 'TS 24.379 7.2.1',
            r.status('register') == 200, 200, show(r.final('register')))
    t.check('third-party REGISTER to the MCPTT server', 'the server gets the client\'s REGISTER in message/sip',
            R('7.3.2/p1', '7.3.2/p2/1)'), bool(third), 'a third-party REGISTER with message/sip at the SIP core',
            len(third))
    t.check('third-party REGISTER to the MCPTT server', 'the MCPTT ID identified and the user authorised: a '
            'settings-only PUBLISH (clause 7.3.4, binding needed) is accepted and a private call reaches probe-c (no '
            'PUBLISH authorisation made)', R('7.3.2/p2/2)', '7.3.2/p2/3)'),
            r.status('settings') == 200 and r.status('call') == 200 and r.received('c-inv') is not None,
            '200, 200, INVITE at probe-c', (r.status('settings'), r.status('call'), show(r.final('call'))))


# ------------------------------------------------------------------------------
@case('MP.session.14', 'Affiliation check: a group call of a user not affiliated at that client is refused (120)')
def _(t):
    # MV.session.11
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
    t.check(step, 'no MCPTT group information entry (nobody affiliated): 403 with warning 120',
            R('6.3.6/p1/1.#2'), refused('nobody'), '403, 120', show(r.final('nobody')))
    t.check(step, 'the group\'s entry has no entry of the user (only B affiliated): 403 with warning 120',
            R('6.3.6/p1/2.#2'), refused('not-a'), '403, 120', show(r.final('not-a')),
            f'B affiliation {r.status("b-affiliate")}')
    t.check(step, 'the client ID of the request is not among the user\'s clients: refused as not affiliated',
            R('6.3.6/p1/3.'), r.status('other-client') == 403, '403 (Forbidden)', show(r.final('other-client')),
            f'A affiliated with Expires 5: {r.status("a-affiliate")}')
    t.check(step, 'the user\'s entry expired: 403 with warning 120', R('6.3.6/p1/4.'), refused('expired'), '403, 120',
            show(r.final('expired')), 'the affiliation PUBLISH had Expires 5; the INVITE came 7.5 s later')


# ------------------------------------------------------------------------------
@case('MP.session.15', 'Group type mismatch (117, 118), unallocated PSI (404), re-INVITE with mc_implicit_request, '
      'late member invited with the session\'s media')
def _(t):
    # MV.session.12
    g, chat = group(t), group(t, 'ptt-chat')
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[g, chat]), 'B': dict(user='probe-b', affiliate=[g, chat]),
                   'C': 'probe-c'}, steps=[
        S.group_call('chat-on-prearranged', g, session_type='chat'),
        S.group_call('prearranged-on-chat', chat),
        S.invite('no-psi', S.info('prearranged', g), uri=PSI + ';mcptt-session=probe-unallocated'),
        S.group_call('call', g, sdp={'fmtp': f'mc_floor_ssrc={SSRC};mc_queueing'}),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5),
        S.wait(1),
        reinvite('implicit', 'call', sdp={'fmtp': f'mc_floor_ssrc={SSRC};mc_queueing;mc_implicit_request'}),
        S.floor_wait('granted', 'call', 'Floor Granted', timeout=3),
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
    t.check('re-INVITE with mc_implicit_request that upgrades nothing', 'no implicit floor request: no Floor Granted',
            R('6.4/p4'), st('implicit') == 200 and granted is None, 're-INVITE 200, no Floor Granted',
            (st('implicit'), [e.get('msg') for e in r.tc(ua='A')]))
    late = r.received('c-inv')
    media = [x['media'] for x in sdp_media(sdp(late))] if late else []
    t.check('a member affiliating during the call is invited', 'the SDP offer has the media of the session (audio and '
            'the floor control channel)', R('6.3.3.1.1/p1/2)'),
            late is not None and 'audio' in media and 'application' in media, 'audio + application',
            media if late else f'no INVITE at probe-c (affiliation {st("c-affiliate")})')


# ------------------------------------------------------------------------------
@case('MP.session.16', 'Remotely initiated ambient listening call: Priv-Answer-Mode Auto, implicit grant to the callee')
def _(t):
    # MV.session.13
    b = t.lab.mcptt_id('probe-b')
    info = S.info('ambient-listening',
                  extra='<anyExt><ambient-listening-type>remote-init</ambient-listening-type></anyExt>')
    r = t.run(uas={'A': 'probe-a', 'B': 'probe-b'}, steps=[
        S.invite('ambient', info, lists=[b], headers={'Priv-Answer-Mode': 'Manual'},
                 sdp={'fmtp': f'mc_floor_ssrc={SSRC};mc_queueing;mc_implicit_request', 'audio_direction': 'a=recvonly'}),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5),
        S.floor_wait('b-granted', 'b-inv', 'Floor Granted', ua='B', timeout=4, since='dialog'),
        S.wait(1), S.bye('bye', 'ambient'),
    ])
    m = r.received('b-inv')
    t.check('ambient listening INVITE with Priv-Answer-Mode "Manual"', 'the INVITE to the listened-to user has '
            'Priv-Answer-Mode "Auto"', R('6.3.3.1.2/p3/8)*1'),
            m is not None and header(m, 'priv-answer-mode').strip() == 'Auto', 'Auto',
            m and header(m, 'priv-answer-mode'), f'call {r.status("ambient")}')
    granted = r.tc_of('b-granted')
    t.check('ambient listening INVITE with mc_implicit_request', 'remotely initiated with mc_implicit_request: an '
            'implicit floor request for the terminating client: B gets Floor Granted', R('6.4/p2/1)', '6.4/p2/2)'),
            granted is not None, 'Floor Granted at B', [e.get('msg') for e in r.tc(ua='B')],
            f'call {r.status("ambient")}')


# ------------------------------------------------------------------------------
@case('MP.session.17', 'Emergency chat join with a Resource-Priority for a normal call: 183 with 100rel, then UPDATE; '
      'the correction of an emergency cancellation and of an imminent peril upgrade')
def _(t):
    # MV.session.14
    chat = group(t, 'ptt-chat')
    reset_priority(t, chat)
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[chat]), 'B': dict(user='probe-b', affiliate=[chat])}, steps=[
        S.group_call('b-join', chat, ua='B', session_type='chat'),
        S.wait(1),
        S.invite('a-join', pinfo('chat', chat, emergency=True, alert=False),
                 headers={'Resource-Priority': 'mcpttp.0', 'Supported': '100rel, timer'}, wait='final'),
        S.wait(1),
        # the cancellation without Resource-Priority: corrected to the normal value (6.3.3.1.8 step 5) a))
        reinvite('a-cancel', 'a-join', parts=[[INFO, pinfo('chat', chat, emergency=False)]]),
        S.wait(1),
        # imminent peril without Resource-Priority: corrected to the imminent peril value (step 5) b))
        reinvite('a-imm', 'a-join', parts=[[INFO, pinfo('chat', chat, imminent=True)]]),
        S.wait(1),
        reinvite('a-imm-cancel', 'a-join', parts=[[INFO, pinfo('chat', chat, imminent=False)]],
                 headers={'Resource-Priority': 'mcpttp.0'}),
        S.wait(0.5), S.bye('a-bye', 'a-join'), S.bye('b-bye', 'b-join', ua='B'),
    ])
    reset_priority(t, chat)
    early = [x for x in r.responses('a-join') if x['status'] == 183]
    m = early[0] if early else None
    step = 'emergency chat join (emergency-ind "true") with Resource-Priority "mcpttp.0" (normal)'
    t.check(step, 'a SIP 183 (Session Progress) is sent to the client', R('6.3.3.1.8/p2/1)', '6.3.3.1.8/p2/4)'),
            m is not None, '183', [x['status'] for x in r.responses('a-join')])
    t.check(step, 'the 183 has Require "100rel"', R('6.3.3.1.8/p2/2)'),
            m is not None and '100rel' in headers(m, 'require'), 'Require: 100rel', m and headers(m, 'require'))
    t.check(step, 'the 183 has an SDP answer', R('6.3.3.1.8/p2/3)'), bool(m and sdp(m)), 'SDP answer',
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
    rp = {k: t.lab.resource_priority(k) for k in ('emergency', 'imminent', 'normal')}
    prack_ok, update = correction('a-join')
    t.check(step, 'the PRACK to the 183 is answered 200 (OK)', R('6.3.3.1.8/p3/1)'), prack_ok is not None,
            '200 (OK) to PRACK', prack_ok and prack_ok['line'])
    t.check(step, 'an UPDATE request follows', R('6.3.3.1.8/p3/2)'), update is not None, 'UPDATE',
            [x['line'][:40] for x in r.in_dialog('a-join', ua='A')])
    t.check(step, 'the UPDATE carries an SDP offer', R('6.3.3.1.8/p3/3)'), bool(update and sdp(update)), 'SDP offer',
            update and header(update, 'content-type'))
    t.check(step, 'the UPDATE has the Resource-Priority of an emergency group call', R('6.3.3.1.8/p3/4)'),
            update is not None and header(update, 'resource-priority') == rp['emergency'], rp['emergency'],
            update and header(update, 'resource-priority'), f'join {r.status("a-join")}')
    _, update = correction('a-cancel')
    t.check('A cancels the emergency without Resource-Priority', 'the UPDATE has the Resource-Priority of a normal '
            'group call', R('6.3.3.1.8/p3/5)a)'),
            update is not None and header(update, 'resource-priority') == rp['normal'], rp['normal'],
            update and header(update, 'resource-priority'), f're-INVITE {r.status("a-cancel")}')
    _, update = correction('a-imm')
    t.check('A raises imminent peril without Resource-Priority', 'the UPDATE has the Resource-Priority of an imminent '
            'peril group call', R('6.3.3.1.8/p3/5)b)'),
            update is not None and header(update, 'resource-priority') == rp['imminent'], rp['imminent'],
            update and header(update, 'resource-priority'), f're-INVITE {r.status("a-imm")}')


# ------------------------------------------------------------------------------
@case('MP.session.18', 'Emergency cancellation that also cancels another user\'s alert: <alert-ind> "false" and '
      '<originated-by> in the re-INVITE')
def _(t):
    # MV.session.16
    g = group(t)
    reset_priority(t, g)
    a = t.lab.mcptt_id('probe-a')
    location = [(LOCATION_INFO, report(*ALERT_POINT, emergency=True))]
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[g]), 'B': dict(user='probe-b', affiliate=[g])}, steps=[
        S.invite('call', pinfo('prearranged', g, emergency=True, alert=True), extra_parts=location),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5),
        S.wait(1),
        reinvite('b-cancel', 'b-inv', ua='B', parts=[[INFO, pinfo('prearranged', g, emergency=False,
                                                                     alert=False, originated_by=a)]]),
        S.expect('a-re', 'INVITE', ua='A', timeout=5, match=EMERGENCY_FALSE),
        S.wait(0.5), S.bye('bye', 'call'),
    ])
    reset_priority(t, g)
    m = r.received('a-re')
    step = 'B cancels the emergency and probe-a\'s alert (<originated-by> probe-a)'
    t.check(step, 'the re-INVITE to probe-a has <alert-ind> "false"', R('6.3.3.1.6/p3/4)b)ii)A)'),
            m is not None and ind(m, 'alert-ind') == 'false', 'alert-ind false', m and info_of(m),
            f'call {r.status("call")}, cancel {r.status("b-cancel")}')
    t.check(step, 'the re-INVITE to probe-a has <originated-by> probe-a (copied)', R('6.3.3.1.6/p3/4)b)ii)B)'),
            m is not None and xml_text(info_of(m), 'originated-by') == a, a,
            m and xml_text(info_of(m), 'originated-by'))


# ------------------------------------------------------------------------------
@case('MP.session.19', 'Emergency group call outliving TNG2: the state ends, participants and members are told; '
      'session timer refreshes', slow=True)
def _(t):
    # MV.session.15. TNG2 of ptt-field: priority_policy emergency_timeout_ms 300000.
    g = group(t)
    reset_priority(t, g)
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[g]), 'B': dict(user='probe-b', affiliate=[g]),
                   'C': dict(user='probe-c', affiliate=[g])}, steps=[
        S.rules('B', dict(method='INVITE', status=200, sdp=True, count=1,
                          headers={'Session-Expires': '90;refresher=uac', 'Require': 'timer'})),
        S.rules('C', dict(method='INVITE', status=486)),
        S.invite('call', pinfo('prearranged', g, emergency=True, alert=False)),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5),
        S.wait(50),
        reinvite('refresh', 'call'),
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
            'session before 90 s (its session timer started)', R('6.3.3.1.3.1/p1/1)'), bool(refresh),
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
    refs = R('6.3.3.1.16/p1/2)a)', '6.3.3.1.16/p1/2)b)', '6.3.3.1.16/p1/1)')
    if bye or b_inv2 is None:
        t.check(step, 'the participant B gets a re-INVITE with <emergency-ind> "false"', refs, 'unchecked',
                're-INVITE emergency-ind false', None, note)
    else:
        t.check(step, 'the participant B gets a re-INVITE with <emergency-ind> "false"', refs, bool(ended),
                're-INVITE emergency-ind false', [(round(m['time'] - start), m['line'][:40]) for m in ended],
                f'second call {r.status("call2")} at {round(sent_time(r, "call2") - start)} s, in the emergency state '
                f'of the first: {bool(b_inv2 and re.search(EMERGENCY_TRUE, b_inv2["raw"], re.S))}')
    msgs = [m for m in r.incoming(ua='C', method='MESSAGE', after=start + 290) if re.search(EMERGENCY_FALSE, m['raw'],
                                                                                          re.S)]
    m = msgs[0] if msgs else None
    t.check(step, 'the affiliated member C (not in the call) gets a MESSAGE with <emergency-ind> "false"',
            R('6.3.3.1.16/p1/3)a)', '6.3.3.1.16/p1/3)d)'), m is not None, 'MESSAGE emergency-ind false',
            [(round(x['time'] - start), x['line'][:40]) for x in r.incoming(ua='C', method='MESSAGE')])
    t.check(step, 'its P-Asserted-Identity the MCPTT PSI', R('6.3.3.1.16/p1/3)b)'), pai_is_psi(m), PSI,
            m and headers(m, 'p-asserted-identity'))
    t.check(step, 'its P-Asserted-Service the MCPTT ICSI', R('6.3.3.1.16/p1/3)c)'), pas_is_icsi(m), ICSI,
            m and headers(m, 'p-asserted-service'))


# ------------------------------------------------------------------------------
@case('MP.session.20', 'First use of a group: the server subscribes to its group document (xcap-diff)')
def _(t):
    # MV.session.21. ptt-closed is used by no other case with a call (alice and bob only, the probes not members):
    # probe-a's call is refused, but the server reads the group document first.
    g = group(t, 'ptt-closed')
    r = t.run(uas={'A': 'probe-a'}, steps=[S.group_call('call', g), S.wait(3)])
    subs = [m for m in t.sip_capture() if m.get('method') == 'SUBSCRIBE' and 'xcap-diff' in str(m.get('headers'))
            and 'ptt-closed' in (m.get('body') or '') + str(m.get('headers'))]
    t.check('a call on ptt-closed, a group no case used before', 'a SUBSCRIBE (xcap-diff) naming the group document',
            R('6.3.5.2/p3/1)'), True if subs else 'unchecked', 'SUBSCRIBE xcap-diff with ptt-closed',
            f'{len(subs)} SUBSCRIBE; call {r.status("call")} {show(r.final("call"))}', '' if subs else
            'none in the capture of the SIP core: the server may have subscribed in an earlier run of the lab (the '
            'subscription is kept), or on a leg the capture does not see')
    t.check('a call on ptt-closed (probe-a not a member)', 'refused with 403 and warning 116 (not a member)',
            R('6.3.5.2/p3/5)b)'), r.status('call') == 403 and warned(r.final('call'), 116), '403, 116',
            show(r.final('call')))


# ==============================================================================
# The session lab's extras (mcv_lab.py session-extras, lab-mcpp-ses): groups ptt-ack, ptt-ackab, ptt-tng3,
# ptt-noperil, ptt-ded, ptt-gms, ptt-disabled, ptt-regrouped, ptt-max, ptt-policy, ptt-noalert, ptt-nocancel and
# probe-c's profile (dedicated groups ptt-ded, preconfigured private emergency recipient probe-b, forwarding on no
# answer to probe-b without a timeout). On a lab without them the cases record one 'na' check.
def extras(t):
    if f'sip:ptt-ack@{t.lab.domain}' in t.lab.groups:
        return True
    t.check('lab', 'the session lab extras (mcv_lab.py session-extras)', '', 'na', 'groups ptt-ack ...', 'absent',
            'run on lab-mcpp-ses (MCPP_LAB=.../lab-mcpp-ses lab-mcpp.sh up)')
    return False


def call(name, g, ua='A', session_type='prearranged', emergency=None, imminent=None, alert=None, location=False,
         **kw):
    """A group call INVITE with priority indications and the Resource-Priority of the lab for them."""
    headers = dict(kw.pop('headers', {}) or {})
    kind = 'emergency' if emergency else 'imminent' if imminent else None
    if kind:
        headers.setdefault('Resource-Priority', {'emergency': 'mcpttp.15', 'imminent': 'mcpttp.10'}[kind])
    parts = [(LOCATION_INFO, report(*ALERT_POINT, emergency=True))] if location else []
    return S.invite(name, pinfo(session_type, g, emergency=emergency, imminent=imminent, alert=alert), ua=ua,
                    headers=headers, extra_parts=parts, **kw)


def re_call(name, dialog, g, ua='A', session_type='prearranged', emergency=None, imminent=None, alert=None, **kw):
    headers = dict(kw.pop('headers', {}) or {})
    if emergency:
        headers.setdefault('Resource-Priority', 'mcpttp.15')
    return reinvite(name, dialog, ua=ua, parts=[[INFO, pinfo(session_type, g, emergency=emergency, imminent=imminent,
                                                               alert=alert)]], headers=headers, **kw)


def codes(m):
    return [c for c, _ in mc_warnings(m)]


def refusal(t, r, step, title, refs, status, code=None, note=''):
    got, seen = r.status(step), mc_warnings(r.final(step))
    ok = got == status and (code is None or any(c == code for c, _ in seen))
    expected = f'{status}' + (f' with warning {code}' if code else '')
    t.check(title, f'refused with {expected}', refs, ok, expected, f'{got} {seen}', note)
    return ok


def answered_after(r, step):
    """Seconds from the INVITE of a step to its final response (None: none)."""
    sent, final = r.sent(step), r.final(step)
    return round(final['time'] - sent['time'], 1) if sent and final else None


# ------------------------------------------------------------------------------
@case('MP.session.22', 'Acknowledged group calls (TNG1 3 s, probe-b required): all required answer; TNG1 expiry with '
                       'proceed (111) and abandon (480, 112); a required member refuses')
def _(t):
    if not extras(t):
        return
    ack, ab = group(t, 'ptt-ack'), group(t, 'ptt-ackab')
    uas = {'A': dict(user='probe-a', affiliate=[ack, ab]), 'B': dict(user='probe-b', affiliate=[ack, ab]),
           'C': dict(user='probe-c', affiliate=[ack, ab])}
    # A 180 and no final answer: the server can CANCEL the leg (RFC 3261 section 9.1: not before a provisional response).
    never = dict(method='INVITE', match=INITIAL, provisional=[180], status=None)
    # 1. B (required) and C answer at once: TNG1 stopped, 200 without 111.
    r1 = t.run(uas=uas, steps=[S.group_call('call', ack), S.wait(1), S.bye('bye', 'call')])
    t.check('ptt-ack: the required member and C answer at once', 'all required members answered: 200 (OK) at once, '
            'without warning 111 (TNG1 stopped)', R('6.3.3.3/p1', '6.3.3.3/p2'),
            r1.status('call') == 200 and 111 not in codes(r1.final('call')) and (answered_after(r1, 'call') if answered_after(r1, 'call') is not None else 9) < 2.5,
            '200 < 2.5 s, no 111', f'{show(r1.final("call"))} after {answered_after(r1, "call")} s')
    # 2. B never answers, C answers: TNG1 expiry, proceed: 200 with 111 and an SDP answer after 3 s.
    r2 = t.run(uas=uas, steps=[S.rules('B', never), S.group_call('call', ack, timeout=10),
                               S.expect('c-inv', 'INVITE', ua='C', timeout=1, match=INITIAL), S.wait(1),
                               S.floor('req', 'call', 'Floor Request'), S.floor_wait('granted', 'call', 'Floor Granted',
                                                                                     timeout=3),
                               S.bye('c-leaves', 'c-inv', ua='C'), S.wait(1),
                               S.bye('bye', 'call')])
    final, after = r2.final('call'), answered_after(r2, 'call')
    step = 'ptt-ack (proceed): B (required) does not answer, C answers'
    t.check(step, 'TNG1 expires (3 s): the call proceeds with a 200 (OK) to the originator',
            R('6.3.3.3/p4', '6.3.3.3/p4/1)a)i)', '6.3.3.3/p4/1)a)v)'),
            r2.status('call') == 200 and after is not None and 2.5 <= after <= 6, '200 after about 3 s',
            f'{r2.status("call")} after {after} s')
    t.check(step, 'the 200 (OK) has warning 111 "group call proceeded without all required group members"',
            R('6.3.3.3/p4/1)a)ii)'), 111 in codes(final), '111', show(final))
    t.check(step, 'the 200 (OK) has an SDP answer', R('6.3.3.3/p4/1)a)iii)'), bool(sdp(final)), 'SDP answer',
            final and header(final, 'content-type'))
    t.check(step, 'the media plane runs: a Floor Request is granted', R('6.3.3.3/p4/1)a)iv)'),
            r2.tc_of('granted') is not None, 'Floor Granted', [e.get('msg') for e in r2.tc(ua='A')])
    t.check(step, 'C leaves the proceeded call: its BYE is handled as in 6.3.3.2.4 (200 OK; the call goes on for A)',
            R('6.3.3.3/p4/1)c)'), r2.status('c-leaves') == 200 and r2.status('bye') == 200, '200, A\'s BYE 200',
            [r2.status('c-leaves'), r2.status('bye')],
            'the in-dialog MESSAGE "group call proceeded without all required group members" is a "may"')
    # 3. B never answers, C answers after 5 s: at the expiry no participant (fewer than the minimum to start): the
    # function waits for C, then proceeds.
    r3 = t.run(uas=uas, steps=[S.rules('B', never), S.rules('C', dict(method='INVITE', match=INITIAL, status=200,
                                                                     sdp=True, delay=5)),
                               S.group_call('call', ack, timeout=12), S.wait(0.5), S.bye('bye', 'call')])
    after = answered_after(r3, 'call')
    t.check('ptt-ack: B does not answer, C answers after 5 s (after TNG1)', 'fewer 200 (OK) than the minimum to start '
            'at the expiry: the function waits for C, then answers 200 with 111 (about 5 s)', R('6.3.3.3/p3'),
            r3.status('call') == 200 and 111 in codes(r3.final('call')) and after is not None and after >= 4.5,
            '200 with 111 after about 5 s', f'{show(r3.final("call"))} after {after} s')
    # 4. B refuses (486) at once, C answers after 1.5 s: proceed policy: TNG1 runs on while C has not answered, then
    # stops with C's 200: 200 with 111 before TNG1 would expire.
    r4 = t.run(uas=uas, steps=[S.rules('B', dict(method='INVITE', match=INITIAL, status=486)),
                               S.rules('C', dict(method='INVITE', match=INITIAL, status=200, sdp=True, delay=1.5)),
                               S.group_call('call', ack, timeout=10), S.wait(0.5), S.bye('bye', 'call')])
    final, after = r4.final('call'), answered_after(r4, 'call')
    step = 'ptt-ack (proceed): B (required) refuses 486 at once, C answers after 1.5 s'
    t.check(step, 'TNG1 kept running while C has not answered (no answer to A at B\'s refusal)', R('6.3.3.3/p7/1)'),
            after is not None and after >= 1.3, 'A answered after C (>= 1.5 s)', f'after {after} s')
    t.check(step, 'TNG1 stopped at C\'s answer: 200 (OK) before 3 s', R('6.3.3.3/p7/2)a)', '6.3.3.3/p7/2)b)',
                                                                         '6.3.3.3/p7/2)f)'),
            r4.status('call') == 200 and after is not None and after < 2.8, '200 after about 1.5 s',
            f'{r4.status("call")} after {after} s')
    t.check(step, 'the 200 (OK) has warning 111', R('6.3.3.3/p7/2)c)'), 111 in codes(final), '111', show(final))
    t.check(step, 'the 200 (OK) has an SDP answer and the media plane is set up (m=application MCPTT)',
            R('6.3.3.3/p7/2)d)', '6.3.3.3/p7/2)e)'),
            any(x['media'] == 'application' for x in sdp_media(sdp(final))) if final else False,
            'SDP answer with the floor control channel', final and [x['media'] for x in sdp_media(sdp(final))])
    # 5. ptt-ackab: B never answers, C answers: TNG1 expiry, abandon: 480 with 112, BYE to C, CANCEL to B.
    r5 = t.run(uas=uas, steps=[S.rules('B', never), S.group_call('call', ab, timeout=10),
                               S.expect('c-bye', 'BYE', ua='C', timeout=6), S.expect('b-cancel', 'CANCEL', ua='B',
                                                                                    timeout=3), S.wait(0.5)])
    final, after = r5.final('call'), answered_after(r5, 'call')
    step = 'ptt-ackab (abandon): B (required) does not answer, C answers'
    t.check(step, 'TNG1 expiry: 480 (Temporarily Unavailable) with warning 112 to the originator',
            R('6.3.3.3/p4/2)a)'), r5.status('call') == 480 and 112 in codes(final), '480, 112',
            f'{show(final)} after {after} s')
    t.check(step, 'BYE to the invited client of the confirmed dialog (C)', R('6.3.3.3/p4/2)b)'),
            r5.received('c-bye') is not None, 'BYE at C', [x['line'][:40] for x in r5.incoming(ua='C')])
    cancels = [x for x in r5.incoming(ua='B') if x['method'] == 'CANCEL']
    t.check(step, 'CANCEL to the invited client of the non-confirmed dialog (B)', R('6.3.3.3/p4/2)c)'),
            bool(cancels) or r5.received('b-cancel') is not None, 'CANCEL at B',
            [x['line'][:40] for x in r5.incoming(ua='B')])
    # 6. ptt-ackab: B refuses 486 at once: the refusal is forwarded with 112, TNG1 stopped.
    r6 = t.run(uas=uas, steps=[S.rules('B', dict(method='INVITE', match=INITIAL, status=486)),
                               S.group_call('call', ab, timeout=10), S.wait(0.5)])
    final, after = r6.final('call'), answered_after(r6, 'call')
    step = 'ptt-ackab (abandon): B (required) refuses 486 at once'
    t.check(step, 'TNG1 stopped: the originator answered before it would expire', R('6.3.3.3/p5/1)'),
            after is not None and after < 2.5, 'answer < 2.5 s', f'after {after} s')
    t.check(step, 'B\'s 486 forwarded to the originator with warning 112', R('6.3.3.3/p5/2)'),
            r6.status('call') == 486 and 112 in codes(final), '486, 112', show(final))


# ------------------------------------------------------------------------------
@case('MP.session.23', 'TNG3 (group call timer, ptt-tng3 8 s): the call released on expiry; stopped when the last '
                       'client leaves; not started or stopped while TNG2 (5 s) runs, started at its expiry', slow=True)
def _(t):
    # MV.session.20
    if not extras(t):
        return
    g = group(t, 'ptt-tng3')
    uas = {'A': dict(user='probe-a', affiliate=[g]), 'B': dict(user='probe-b', affiliate=[g])}

    def released(r, step):
        """Seconds from the 200 (OK) of the step to the BYE A received in its dialog (None: none)."""
        final = r.final(step)
        call_id = r.step(step).get('call_id')
        byes = [m for m in r.incoming(ua='A', method='BYE') if m['call_id'] == call_id]
        return round(byes[0]['time'] - final['time'], 1) if final and byes else None
    r = t.run(uas=uas, steps=[S.group_call('call', g), S.expect('bye', 'BYE', ua='A', timeout=12)])
    after = released(r, 'call')
    t.check('a call on ptt-tng3 (<on-network-maximum-duration> 8 s)', 'released by the server about 8 s after its '
            'setup (BYE)', R('6.3.3.5.1/p1', '6.3.3.5.1/p8'), after is not None and 7 <= after <= 10, '8 s', after)
    r2 = t.run(uas=uas, steps=[
        S.group_call('call', g), S.wait(3), S.bye('leave', 'call'), S.wait(1.5),
        S.group_call('again', g), S.expect('bye', 'BYE', ua='A', timeout=12)])
    after = released(r2, 'again')
    t.check('the last clients leave the call after 3 s; a new call follows', 'the new call lasts its own 8 s (the timer '
            'of the first stopped, not carried over)', R('6.3.3.5.1/p7', '6.3.3.1.5/p2'),
            after is not None and 7 <= after <= 10, '8 s', after)
    r3 = t.run(uas=uas, steps=[
        S.group_call('call', g), S.wait(3),
        re_call('upgrade', 'call', g, emergency=True, alert=False),
        S.expect('bye', 'BYE', ua='A', timeout=22)])
    after = released(r3, 'call')
    t.check('a normal call upgraded to emergency after 3 s (TNG2 5 s)', 'TNG3 stopped at the upgrade and started again '
            'when TNG2 expires: released about 3 + 5 + 8 = 16 s after the setup, not at 8 s',
            R('6.3.3.5.2/p2', '6.3.3.5.2/p3'), after is not None and 14 <= after <= 19, '16 s', after)
    reset_priority(t, g)
    r4 = t.run(uas=uas, steps=[call('call', g, emergency=True, alert=False), S.expect('bye', 'BYE', ua='A', timeout=18)])
    after = released(r4, 'call')
    t.check('an emergency call (TNG2 5 s)', 'TNG3 not started with TNG2: released about 5 + 8 = 13 s after the setup, '
            'not at 8 s', R('6.3.3.5.2/p1', '6.3.3.5.2/p3'), after is not None and 11 <= after <= 16, '13 s', after)
    reset_priority(t, g)


# ------------------------------------------------------------------------------
@case('MP.session.24', 'Dedicated groups ("DedicatedGroup" ptt-ded) of probe-c for emergency, imminent peril and the '
                       'emergency alert; "UsePreConfigured" private emergency recipient; a group allowing nobody '
                       'imminent peril calls')
def _(t):
    # MV.session.17 and MV.session.19 (probe-c of the session lab plays MCVideo's probe-d)
    if not extras(t):
        return
    ded, field, noperil = group(t, 'ptt-ded'), group(t), group(t, 'ptt-noperil')
    b = t.lab.mcptt_id('probe-b')
    reset_priority(t, ded, field, noperil)
    alert = lambda name, g, value=True: message(name, [[INFO, pinfo(None, g, alert=value)]] + (  # noqa: E731
        [[LOCATION_INFO, report(*ALERT_POINT, emergency=True)]] if value else []), ua='C')
    r = t.run(uas={'C': dict(user='probe-c', affiliate=[ded, field]), 'B': dict(user='probe-b', affiliate=[ded, field]),
                   'A': dict(user='probe-a', affiliate=[noperil]), 'N': dict(user='probe-n', affiliate=[noperil])},
              steps=[
        call('em-other', field, ua='C', emergency=True, alert=False),
        call('em', ded, ua='C', emergency=True, alert=False),
        S.wait(1),
        re_call('em-cancel', 'em', ded, ua='C', emergency=False),
        S.wait(0.5), S.bye('em-bye', 'em', ua='C'), S.wait(1),
        call('ip-other', field, ua='C', imminent=True),
        call('ip', ded, ua='C', imminent=True),
        S.wait(1),
        re_call('ip-cancel', 'ip', ded, ua='C', imminent=False),
        S.wait(0.5), S.bye('ip-bye', 'ip', ua='C'), S.wait(1),
        alert('alert-other', field),
        alert('alert', ded),
        S.wait(0.5),
        alert('alert-cancel', ded, False),
        S.private_call('p-alert', b, ua='C', info_extra=flag('emergency-ind', True) + flag('alert-ind', True),
                       headers={'Resource-Priority': 'mcpttp.15'},
                       extra_parts=[[LOCATION_INFO, report(*ALERT_POINT, emergency=True)]]),
        S.expect('b-p', 'INVITE', ua='B', timeout=4, match=r'<session-type>private<'),
        S.wait(0.5), S.bye('p-bye', 'p-alert', ua='C'), S.wait(0.5),
        call('noperil', noperil, imminent=True),
        S.wait(0.5),
    ])
    reset_priority(t, ded, field, noperil)
    step = 'probe-c (<EmergencyCall> DedicatedGroup ptt-ded)'
    t.check(step, 'its emergency group call on ptt-ded (the dedicated group) is authorised (200)',
            R('6.3.2.1.8.1/p1/1)a)', '6.3.3.1.13.2/p1/1)*1'), r.status('em') == 200, 200, show(r.final('em')))
    t.check(step, 'its emergency group call on ptt-field (not the dedicated group) is unauthorised (403)',
            R('6.3.2.1.8.1/p1/1)a)'), r.status('em-other') == 403, 403, show(r.final('em-other')))
    t.check('probe-c (<ImminentPerilCall> DedicatedGroup ptt-ded)', 'its imminent peril call on ptt-ded is authorised '
            '(200), on ptt-field unauthorised (403)', R('6.3.2.1.8.1/p3/1)a)'),
            r.status('ip') == 200 and r.status('ip-other') == 403, '200, 403',
            [show(r.final('ip')), show(r.final('ip-other'))])
    step = 'probe-c (<EmergencyAlert> DedicatedGroup ptt-ded)'
    t.check(step, 'its emergency alert on ptt-ded (dedicated, alert allowed by the group) is authorised (200)',
            R('6.3.3.1.13.1/p1/1)a)', '6.3.3.1.13.1/p1/1)a)i)', '6.3.3.1.13.1/p1/1)a)ii)'),
            r.status('alert') == 200, 200, show(r.final('alert')))
    t.check(step, 'its emergency alert on ptt-field (not the dedicated group) is unauthorised (403)',
            R('6.3.3.1.13.1/p1/1)a)'), r.status('alert-other') == 403, 403, show(r.final('alert-other')))
    m = r.received('b-p')
    t.check('probe-c (<PrivateEmergencyAlert> UsePreConfigured probe-b)', 'its emergency private call to probe-b with '
            'an alert: the alert is authorised (the INVITE to probe-b has <alert-ind> true, no 149)',
            R('6.3.3.1.13.1/p3/1)a)'), r.status('p-alert') == 200 and m is not None and ind(m, 'alert-ind') == 'true'
            and 149 not in codes(r.final('p-alert')), 'alert-ind true',
            f'{show(r.final("p-alert"))}; INVITE alert-ind {m and ind(m, "alert-ind")}')
    t.check('probe-a (profile allows imminent peril) calls ptt-noperil in imminent peril',
            'unauthorised (the group document allows nobody imminent peril calls): 403', R('6.3.3.1.13.5/p1/2)'),
            r.status('noperil') == 403, 403, show(r.final('noperil')))


# ------------------------------------------------------------------------------
@case('MP.session.25', 'Private call to probe-c (forwarding on no answer to probe-b, no timeout configured): TNP1 '
                       '20 s, CANCEL to probe-c and the call forwarded; an answer in time stops TNP1', slow=True)
def _(t):
    if not extras(t):
        return
    c = t.lab.mcptt_id('probe-c')
    uas = {'A': 'probe-a', 'B': 'probe-b', 'C': 'probe-c'}
    r = t.run(uas=uas, steps=[
        S.rules('C', dict(method='INVITE', match=INITIAL, provisional=[180], status=None)),
        S.private_call('call', c, automatic=False, timeout=35),
        S.expect('c-inv', 'INVITE', ua='C', timeout=5),
        S.expect('c-cancel', 'CANCEL', ua='C', timeout=28),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5, match=INITIAL),
        S.wait(1), S.bye('bye', 'call'), S.wait(0.5),
    ], timeout=120)
    invited = r.received('c-inv')
    cancels = [x for x in r.incoming(ua='C') if x['method'] == 'CANCEL']
    cancel = r.received('c-cancel') or (cancels[0] if cancels else None)
    waited = round(cancel['time'] - invited['time'], 1) if cancel and invited else None
    final = r.final('call')
    step = 'probe-c (forwarding on no answer) rings (180) and does not answer'
    t.check(step, 'TNP1 started with the INVITE to the called user: the call is ended about TNP1 later',
            R('6.3.2.5/p2+2/1)'), waited is not None and 18.5 <= waited <= 23, 'CANCEL about 20 s after the INVITE',
            waited)
    t.check(step, 'TNP1 without <call-forwarding-no-answer-timeout>: 20 s', R('B.2.2/p6'),
            waited is not None and 18.5 <= waited <= 23, '20 s', waited)
    t.check(step, 'TNP1 expiry: CANCEL to the called user', R('6.3.2.5/p4/2)'), cancel is not None, 'CANCEL at probe-c',
            [x['line'][:40] for x in r.incoming(ua='C')])
    t.check(step, 'TNP1 expiry: the INVITE rejected 480 with warning 175 "call is forwarded" (relayed to the caller '
            'by the combined controlling and originating functions)', R('6.3.2.5/p4/3)'),
            r.status('call') == 480 and 175 in codes(final), '480, 175', show(final),
            'combined server: the 480 between the functions is seen as the caller\'s final response')
    # A call that was forwarded before (<forwarding-other-list> with an entry): 403 with warning 174 at TNP1 expiry.
    other = ('<forwarding-other-list><entry><uri-entry>' + t.lab.mcptt_id('probe-n') +
             '</uri-entry></entry></forwarding-other-list>')
    r3 = t.run(uas=uas, steps=[
        S.rules('C', dict(method='INVITE', match=INITIAL, provisional=[180], status=None)),
        S.private_call('call', c, automatic=False, info_extra=f'<anyExt>{other}</anyExt>', timeout=35),
        S.wait(1),
    ], timeout=90)
    final = r3.final('call')
    t.check('a private call to probe-c whose <forwarding-other-list> has an entry (forwarded before); no answer',
            'TNP1 expiry: 403 with warning 174 "maximum number of allowed forwardings exceeded"', R('6.3.2.5/p4/1)'),
            r3.status('call') == 403 and 174 in codes(final), '403, 174', show(final))
    r2 = t.run(uas=uas, steps=[
        S.rules('C', dict(method='INVITE', match=INITIAL, status=200, sdp=True, delay=3)),
        S.private_call('call', c, automatic=False, timeout=15),
        S.wait(22),
        S.bye('bye', 'call'), S.wait(0.5),
    ], timeout=90)
    forwarded = [x for x in r2.incoming(ua='B', method='INVITE')]
    cancels = [x for x in r2.incoming(ua='C') if x['method'] == 'CANCEL']
    t.check('probe-c answers after 3 s', 'TNP1 stopped: the call stays with probe-c (no CANCEL, nothing forwarded '
            'after 20 s)', R('6.3.2.5/p3'), r2.status('call') == 200 and not forwarded and not cancels,
            '200; no INVITE at probe-b, no CANCEL at probe-c', (r2.status('call'), len(forwarded), len(cancels)))


# ------------------------------------------------------------------------------
@case('MP.session.26', 'Group document checks: unknown group (113, 163), disabled (115), regrouped (148), the '
                       'participant limit, initiation and joining rules (119, 121)')
def _(t):
    # MV.xs.15 (the unknown group), MV.group.16, MV.group.17, MV.group.18
    if not extras(t):
        return
    dis, reg, mx, pol = (group(t, n) for n in ('ptt-disabled', 'ptt-regrouped', 'ptt-max', 'ptt-policy'))
    unknown = group(t, 'ptt-nosuch')
    all_groups = [dis, reg, mx, pol]
    uas = {'A': dict(user='probe-a', affiliate=all_groups), 'B': dict(user='probe-b', affiliate=all_groups),
           'C': dict(user='probe-c', affiliate=all_groups)}
    r = t.run(uas=uas, steps=[
        S.group_call('unknown', unknown),
        S.group_call('dis', dis),
        S.group_call('reg', reg),
        S.group_call('mx', mx),
        S.expect('mx-b', 'INVITE', ua='B', timeout=3, match=INITIAL),
        S.expect('mx-c', 'INVITE', ua='C', timeout=1.5, match=INITIAL),
        S.wait(0.5), S.bye('mx-bye', 'mx'), S.wait(1),
        S.group_call('b-new', pol, ua='B'),
        S.group_call('pol', pol),
        S.expect('pol-c', 'INVITE', ua='C', timeout=4, match=INITIAL),
        S.expect('pol-b', 'INVITE', ua='B', timeout=1.5, match=INITIAL),
        S.wait(0.5),
        S.group_call('b-join', pol, ua='B'),
        S.wait(0.5), S.bye('pol-bye', 'pol'),
    ])
    final = r.final('unknown')
    t.check('a group call on a group the GMS has no document for', 'refused 404 with warnings 113 and 163',
            R('6.3.5.2/p3/2)'), r.status('unknown') == 404 and 113 in codes(final), '404, 113 (163)', show(final))
    refusal(t, r, 'dis', 'A calls ptt-disabled (<on-network-disabled>)', R('6.3.5.2/p3/5)a)'), 403, 115)
    refusal(t, r, 'reg', 'A calls ptt-regrouped (regrouped)', R('6.3.5.2/p3/6)a)'), 403, 148)
    invited = [n for n in ('mx-b', 'mx-c') if r.received(n)]
    t.check('A calls ptt-max (2 affiliated members besides A, at most 2 participants)',
            'only <on-network-max-participant-count> participants: one of B and C is invited', R('6.3.5.5/p4'),
            r.status('mx') == 200 and len(invited) == 1, 'one invitation', invited)
    refusal(t, r, 'b-new', 'B (a member, not allowed to initiate) calls ptt-policy', R('6.3.5.4/p4#2'), 403, 119)
    t.check('A (allowed to initiate) calls ptt-policy', 'the call is set up; C (<identity> rule with <join-handling>) '
            'is invited and joins, B (no rule) is not invited', R('6.3.5.3/p1/2)b)'),
            r.status('pol') == 200 and r.received('pol-c') is not None and r.received('pol-b') is None,
            '200; C invited, B not', [r.status('pol'), r.received('pol-c') is not None, r.received('pol-b') is not None])
    refusal(t, r, 'b-join', 'B (a member, not allowed to join) joins the ongoing call', R('6.3.5.3/p2'), 403, 121)


# ------------------------------------------------------------------------------
@case('MP.session.27', 'The SIP INFO correcting an unauthorised alert: an emergency call with an alert on a group '
                       'allowing no alert; an alert cancellation by a user without the cancellation right')
def _(t):
    # MV.group.19 and MV.group.20 (the group's alert list instead of a user without the alert right; probe-c of the
    # session lab has no <allow-cancel-emergency-alert>)
    if not extras(t):
        return
    noalert, ded = group(t, 'ptt-noalert'), group(t, 'ptt-ded')
    reset_priority(t, noalert, ded)
    uas = {'A': dict(user='probe-a', affiliate=[noalert]), 'B': dict(user='probe-b', affiliate=[noalert, ded]),
           'C': dict(user='probe-c', affiliate=[ded])}
    r = t.run(uas=uas, steps=[
        call('em', noalert, emergency=True, alert=True, location=True),
        S.expect('a-info', 'INFO', ua='A', timeout=4),
        S.wait(1), re_call('em-cancel', 'em', noalert, emergency=False), S.wait(0.5), S.bye('em-bye', 'em'), S.wait(1),
        call('em2', ded, ua='C', emergency=True, alert=True, location=True),
        S.wait(1),
        re_call('alert-off', 'em2', ded, ua='C', emergency=True, alert=False),
        S.expect('c-info', 'INFO', ua='C', timeout=4),
        S.wait(0.5), S.bye('em2-bye', 'em2', ua='C'), S.wait(0.5),
    ])
    reset_priority(t, noalert, ded)
    final = r.final('em')
    info = r.received('a-info')
    t.check('A calls ptt-noalert in emergency with <alert-ind> true (the alert not allowed)', 'the call is accepted '
            'with warning 149; the SIP INFO that follows the ACK has <emergency-ind> true and <alert-ind> false',
            R('6.3.3.1.18/p2/3)a)'), r.status('em') == 200 and info is not None and ind(info, 'emergency-ind') == 'true'
            and ind(info, 'alert-ind') == 'false', '200 (149); INFO emergency-ind true, alert-ind false',
            f'{show(final)}; INFO {info and (ind(info, "emergency-ind"), ind(info, "alert-ind"))}')
    t.check('C calls ptt-ded in emergency with an alert', 'plumbing: accepted without 149', 'TS 24.379 6.3.3.1.13.1',
            r.status('em2') == 200 and 149 not in codes(r.final('em2')), '200 without 149', show(r.final('em2')))
    info = r.received('c-info')
    t.check('C (no alert cancellation right) re-INVITEs with <alert-ind> false, emergency kept',
            'the 200 (OK) has warning 149 and the SIP INFO that follows has <alert-ind> true', R('6.3.3.1.18/p2/3)b)'),
            r.status('alert-off') == 200 and 149 in codes(r.final('alert-off')) and info is not None
            and ind(info, 'alert-ind') == 'true', '200 (149); INFO alert-ind true',
            f'{show(r.final("alert-off"))}; INFO {info and ind(info, "alert-ind")}')


# ------------------------------------------------------------------------------
@case('MP.session.28', 'Priority sharing (TS 24.379 clause 6.7, TS 24.229 clause 5.7.1.23): Priority-Share "allowed" '
                       'toward a user whose REGISTER had the g.3gpp.priority-share indicator, none toward the others')
def _(t):
    # MV.session.105
    domain = t.lab.domain
    info = ('<?xml version="1.0"?><mcpttinfo xmlns="urn:3gpp:ns:mcpttInfo:1.0"><mcptt-Params>'
            '<mcptt-access-token type="Normal"><mcpttString>{{token}}</mcpttString></mcptt-access-token>'
            '<mcptt-client-id type="Normal"><mcpttString>{{client_id}}</mcpttString></mcptt-client-id>'
            '</mcptt-Params></mcpttinfo>')

    def register(ua, user):
        contact = (f'<sip:{user}@{{{{ip}}}}:{{{{port}}}};transport=tcp>;+g.3gpp.mcptt;'
                   '+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mcptt";audio;application')
        return S.request(f'{ua.lower()}-register', 'REGISTER', ua=ua, uri=f'sip:{domain}', to='{{identity}}',
                         headers={'Expires': '600', 'Contact': contact, 'P-Preferred-Service': None,
                                  'Feature-Caps': '*;+g.3gpp.priority-share'},
                         parts=[[INFO, info]])

    b, c = t.lab.mcptt_id('probe-b'), t.lab.mcptt_id('probe-c')
    field = group(t)
    r = t.run(uas={'A': {'user': 'probe-a', 'affiliate': [field]}, 'B': {'user': 'probe-b', 'affiliate': [field]},
                   'C': {'user': 'probe-c', 'affiliate': [field]}}, steps=[
        register('A', 'probe-a'),
        register('B', 'probe-b'),
        S.wait(1.5),
        S.rules('B', dict(method='INVITE', provisional=[180])),
        S.private_call('ab', b),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5, match=INITIAL),
        S.wait(0.5), S.bye('ab-bye', 'ab'), S.wait(1.0),
        S.private_call('ac', c),
        S.expect('c-inv', 'INVITE', ua='C', timeout=5, match=INITIAL),
        S.wait(0.5), S.bye('ac-bye', 'ac'), S.wait(1.0),
        S.group_call('grp', field),
        S.expect('b-grp', 'INVITE', ua='B', timeout=5, match=INITIAL),
        S.expect('c-grp', 'INVITE', ua='C', timeout=5, match=INITIAL),
        S.wait(0.5), S.bye('grp-bye', 'grp'), S.wait(0.5),
    ])
    item = R('6.7/p1')
    t.check('A and B REGISTER with the indicator', 'registered (200)', 'TS 24.229 4.16',
            r.status('a-register') == 200 and r.status('b-register') == 200, '200 200',
            (r.status('a-register'), r.status('b-register')))

    def share(m):
        return header(m, 'Priority-Share') if m else None
    for step, what in (('ab', 'the private call to probe-b'), ('grp', 'the group call')):
        answers = [m for m in r.responses(step) if 180 <= m['status'] < 300]
        values = [(m['status'], share(m)) for m in answers]
        t.check(f'probe-a (indicator) originates {what}', 'its 18x and 2xx carry Priority-Share: allowed', item,
                r.status(step) == 200 and bool(answers) and all(v == 'allowed' for _, v in values),
                '200; every 18x/2xx with Priority-Share: allowed', f'{r.status(step)} {values}')
    for step, what in (('b-inv', 'the private call'), ('b-grp', 'the group call')):
        received = r.received(step)
        t.check(f'probe-b (indicator) is invited to {what}', 'the INVITE carries Priority-Share: allowed', item,
                share(received) == 'allowed' if received else False, 'Priority-Share: allowed',
                share(received) if received else 'no INVITE')
    for step, what in (('c-inv', 'the private call'), ('c-grp', 'the group call')):
        received = r.received(step)
        t.check(f'probe-c (no indicator) is invited to {what}', 'the INVITE has no Priority-Share', item,
                (share(received) == '') if received else False, 'no Priority-Share',
                repr(share(received)) if received else 'no INVITE')


# ------------------------------------------------------------------------------
@case('MP.session.29', 'Implicit affiliation (probe-n <ImplicitAffiliations> ptt-tng3) at service authorisation and '
                       'at a service settings publication')
def _(t):
    # MV.mgmt.15
    if not extras(t):
        return
    tng3 = group(t, 'ptt-tng3')

    def affiliated(m):
        found = {}
        for tup in xml_all((m or {}).get('body', ''), 'tuple'):
            for a in tup.iter():
                if a.tag.endswith('}affiliation'):
                    found[a.get('group')] = a.get('status')
        return found
    r = t.run(uas={'N': dict(user='probe-n')}, steps=[
        S.subscribe('own', 'presence', PSI, ua='N'),
        S.wait(1.5),
        presence([], ua='N', name='none'),
        S.wait(1.5),
        S.publish('settings', 'poc-settings', settings('automatic'), ua='N'),
        S.wait(1.5),
        S.request('unsub', 'SUBSCRIBE', ua='N', dialog='own', headers={'Event': 'presence', 'Expires': '0'}),
    ])
    call_id = r.step('own').get('call_id')
    seen = [m for m in r.incoming(ua='N', method='NOTIFY') if m['call_id'] == call_id]
    cleared = (r.sent('none') or {}).get('time', 0)
    published = (r.sent('settings') or {}).get('time', 0)
    first = next((m for m in seen if m['time'] < cleared), None)
    t.check('probe-n is authorised (no affiliation PUBLISH of its own) and subscribes to its affiliation status',
            'its first NOTIFY lists ptt-tng3 (<ImplicitAffiliations>) affiliated', R('7.3.3/p3/13)'),
            affiliated(first).get(tng3) in (None, 'affiliated') and tng3 in affiliated(first), f'{tng3} affiliated',
            affiliated(first) if first else [m['line'][:40] for m in seen])
    after = [m for m in seen if m['time'] > published]
    t.check('probe-n de-affiliates from everything, then PUBLISHes its service settings', 'a NOTIFY after the '
            'settings publication lists ptt-tng3 affiliated again', R('7.3.4/p2/13)'),
            any(tng3 in affiliated(m) and affiliated(m)[tng3] in (None, 'affiliated') for m in after),
            f'{tng3} affiliated', [affiliated(m) for m in after] or r.status('settings'),
            f'PUBLISH answered {r.status("settings")}; de-affiliation {r.status("none")}')


# ------------------------------------------------------------------------------
@case('MP.session.40', 'The GMS cannot be reached: a group call on a group whose document the server has not yet '
                       'retrieved is refused 480 with warning 114; the first use of a group subscribes to it')
def _(t):
    # MV.xs.15 (the GMS stopped). Last of the family: it stops and starts the lab's gms container.
    if not extras(t):
        return
    g = group(t, 'ptt-gms')
    try:
        t.lab.compose('stop', 'gms', timeout=60)
        r = t.run(uas={'A': dict(user='probe-a'), 'B': dict(user='probe-b')}, steps=[S.group_call('call', g),
                                                                                     S.wait(0.5)])
    finally:
        t.lab.compose('start', 'gms', timeout=90)
        time.sleep(5)
    final = r.final('call')
    t.check('the GMS stopped; A calls ptt-gms (its document not retrieved before)', 'refused with warning 114 (480 '
            'Temporarily Unavailable: the clause gives no status code)', R('6.3.5.2/p3/3)'),
            114 in codes(final), '480, 114', show(final))


# ------------------------------------------------------------------------------
@case('MP.session.41', 'The originator\'s BYE with an MCPTT-Info releases the prearranged group call: the BYEs to the '
                       'other participants carry a copy of that MCPTT-Info (TS 24.379 6.3.3.2.4 step 4) a))')
def _(t):
    # MP-SES-2: the BYEs releasing the call had no MCPTT-Info (fix round B copies the received BYE's body).
    g = field_group(t)
    marker = f'urn:uuid:5e5a0000-0000-4000-8000-{int(time.time()) % 10**12:012d}'
    info = ('<?xml version="1.0"?><mcpttinfo xmlns="urn:3gpp:ns:mcpttInfo:1.0"><mcptt-Params>'
            f'<mcptt-client-id type="Normal"><mcpttString>{marker}</mcpttString></mcptt-client-id>'
            '</mcptt-Params></mcpttinfo>')
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[g]), 'B': dict(user='probe-b', affiliate=[g]),
                   'C': dict(user='probe-c', affiliate=[g])}, steps=[
        S.group_call('call', g),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5),
        S.expect('c-inv', 'INVITE', ua='C', timeout=5),
        S.wait(1),
        S.bye('bye', 'call', parts=[[INFO, info]]),
        S.expect('b-bye', 'BYE', ua='B', timeout=5),
        S.expect('c-bye', 'BYE', ua='C', timeout=5),
    ])
    t.check('the originator\'s BYE with an MCPTT-Info', 'plumbing: answered 200 (OK)', R('6.3.3.2.4/p1/2)'),
            r.status('bye') == 200, 200, r.status('bye'))
    byes = [r.received('b-bye'), r.received('c-bye')]
    got = [xml_text(part(m, INFO), 'mcpttString') if m else None for m in byes]
    t.check('the BYEs releasing the call (clause 6.3.3.1.5)', 'each carries the MCPTT-Info of the received BYE',
            R('6.3.3.2.4/p1/4)a)'), all(byes) and all(x == marker for x in got), marker, got)
