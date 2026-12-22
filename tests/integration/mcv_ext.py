#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Helpers of the "ext" cases of the active MCVideo server probe: the cases that need the extra probe users and groups
of mcv_lab.py (EXT_USERS, EXT_GROUPS). The cases themselves are in mcv_cases_<family>.py, numbered after the others.

Extra users (mcv_lab.py EXT_USERS; members of the extra groups only):
  probe-e  emergency without the emergency alert rights; first-to-answer calls; RemoteGroupSelectionURIList [b, c]
  probe-x  emergency and alerts, neither emergency cancellation nor alert cancellation
  probe-y  emergency and alerts with alert cancellation, no emergency cancellation; ad hoc alert participants info
  probe-l  every right, MaxSimultaneousCallsN6 1, MaxAffiliationsN2 3
  probe-m  private calls with manual commencement only, no emergency private call; no ad hoc participation
  probe-v  no private call; ambient viewing, video push and pull
  probe-d  every right; DedicatedGroup video-ext for emergency, imminent peril and the alert; UsePreConfigured private
           emergency call and alert recipient probe-b
  probe-i  every right; ImplicitAffiliations video-ext, video-ext2, video-ext3; MaxAffiliationsN2 2
Extra groups (the four probe users and the extra users are members of all; MCVideo priority lists in EXT_POLICY):
  video-ext, -ext2, -ext3 plain; video-ack required member probe-b, TNG1 3 s; video-tng3 TNG3 8 s, TNG2 5 s;
  video-max max participants 2; video-policy initiate [a], join [a, c], conference state [a]; video-disabled;
  video-regrouped; video-noperil nobody may make imminent peril calls; video-recv probe-b receive only, user priorities;
  video-extchat chat; video-maxchat chat, max participants 2; video-min minimum number to start 2; video-gms (one case); video-ackmax required member
  probe-b and max participants 2.
The private call timer of the lab is 20 s.
"""

from mcv_lab import EXT_SLOTS
from mcv_probe import S, VIDEO_INFO, mc_warnings, part, ref, warnings, xml_text

V = '24.281@19.6.0:'
V5 = '24.581@19.2.0:'
SLOTS = {'probe-a': 0, 'probe-b': 1, 'probe-c': 2, 'probe-n': 3, **EXT_SLOTS}
ICSI_AC = '*;+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mcvideo";require;explicit'
VIDEO_AC = '*;+g.3gpp.mcvideo;require;explicit'
AC = {'Accept-Contact': [ICSI_AC, VIDEO_AC]}
RP_EMERGENCY = 'mcpttp.15'
LOCATION_INFO = 'application/vnd.3gpp.mcvideo-location-info+xml'
LOCATION = ('<?xml version="1.0"?><location-info xmlns="urn:3gpp:ns:mcvideoLocationInfo:1.0">'
            '<Report ReportType="Emergency"><CurrentLocation><CurrentCoordinate><longitude type="Normal">'
            '<threebytes>2</threebytes></longitude><latitude type="Normal"><threebytes>1</threebytes></latitude>'
            '</CurrentCoordinate></CurrentLocation></Report></location-info>')
INITIAL = r'(?mi)^(?:To|t):(?![^\r\n]*;tag=)'  # an initial INVITE: its To has no tag
REINVITE = r'(?si)(?=.*\n(?:To|t):[^\r\n]*;tag=)'  # a request in a dialog: its To has a tag
EMERGENCY_OFF = r'(?si)(?=.*\n(?:To|t):[^\r\n]*;tag=)(?=.*<emergency-ind[^>]*>\s*<mcvideoBoolean>false)'


def R(*items):
    """The ref of TS 24.281 rows given as 'clause/item' paths."""
    return ref(*(V + i for i in items))


def R5(*items):
    """The ref of TS 24.581 rows."""
    return ref(*(V5 + i for i in items))


def U(user, **kw):
    """A UA spec with the user's own slot (SIP port and media ports of mcv_sip.py)."""
    return dict(user=user, slot=SLOTS[user], **kw)


def G(t, name):
    return f'sip:{name}@{t.lab.domain}'


def flag(tag, value):
    """A wrapped mcvideo-info boolean (TS 24.281 annex F.1)."""
    return f'<{tag} type="Normal"><mcvideoBoolean>{"true" if value in (True, "true") else "false"}</mcvideoBoolean></{tag}>'


def uri_element(tag, value):
    return f'<{tag} type="Normal"><mcvideoURI>{value}</mcvideoURI></{tag}>'


def flags(emergency=None, alert=None, imminent=None, originated_by=None):
    out = ''
    if emergency is not None:
        out += flag('emergency-ind', emergency)
    if alert is not None:
        out += flag('alert-ind', alert)
    if imminent is not None:
        out += flag('imminentperil-ind', imminent)
    if originated_by:
        out += uri_element('originated-by', originated_by)
    return out


def call(name, group, ua='A', session_type='prearranged', rp=None, uri=None, location=False, **kw):
    """A group call INVITE with priority indications (emergency=, alert=, imminent=)."""
    ind = {k: kw.pop(k) for k in ('emergency', 'alert', 'imminent') if k in kw}
    if ind.get('emergency') is True:
        ind.setdefault('alert', False)  # the server wants <alert-ind> with <emergency-ind> true (else 403/150)
    extra = flags(**ind)
    opts = dict(kw)
    if rp:
        opts['headers'] = {**opts.get('headers', {}), 'Resource-Priority': rp}
    if uri:
        opts['uri'] = uri
    parts = [[LOCATION_INFO, LOCATION]] if location else []
    return S.invite(name, S.info(session_type, group, extra=extra), ua=ua, extra_parts=parts, **opts)


def reinvite(name, dialog, ua='A', session_type='prearranged', group=None, rp=None, sdp=None, **ind):
    """A re-INVITE with the mcvideo-info of the call's priority change and the MCVideo Accept-Contact."""
    headers = dict(AC)
    if rp:
        headers['Resource-Priority'] = rp
    if ind.get('emergency') is True:
        ind.setdefault('alert', False)
    info = S.info(session_type, group, extra=flags(**ind))
    parts = [[VIDEO_INFO, info]] + ([[LOCATION_INFO, LOCATION]] if ind.get('alert') is True else [])
    return S.reinvite(name, dialog, ua=ua, parts=parts, headers=headers, sdp=sdp)


def message(name, parts, ua='A', **kw):
    kw['headers'] = {**AC, **(kw.get('headers') or {})}
    return S.message(name, parts, ua=ua, **kw)


def alert_message(name, group, ua='A', alert=True, emergency=None, originated_by=None, location=True):
    """A group emergency alert MESSAGE (TS 24.281 clause 11.2.1.1) or its cancellation (alert False)."""
    info = S.info(None, group, extra=flags(emergency=emergency, alert=alert, originated_by=originated_by))
    parts = [[VIDEO_INFO, info]] + ([[LOCATION_INFO, LOCATION]] if location else [])
    return message(name, parts, ua=ua)


def affiliation(ua, groups, name):
    """An affiliation PUBLISH (TS 24.281 clause 8.2.1.2) during the steps."""
    info = ('<?xml version="1.0"?><mcvideoinfo xmlns="urn:3gpp:ns:mcvideoInfo:1.0"><mcvideo-Params>'
            '<mcvideo-request-uri type="Normal"><mcvideoURI>{{mcvideo_id}}</mcvideoURI></mcvideo-request-uri>'
            '<mcvideo-client-id type="Normal"><mcvideoString>{{client_id}}</mcvideoString></mcvideo-client-id>'
            '</mcvideo-Params></mcvideoinfo>')
    pidf = ('<?xml version="1.0"?><presence xmlns="urn:ietf:params:xml:ns:pidf" '
            'xmlns:mc="urn:3gpp:ns:mcvideoPresInfo:1.0" entity="{{mcvideo_id}}"><tuple id="{{client_id}}">'
            '<status>' + ''.join(f'<mc:affiliation group="{g}"/>' for g in groups) + '</status></tuple>'
            f'<mc:p-id>ext-{name}</mc:p-id></presence>')
    return S.publish(name, 'presence', [[VIDEO_INFO, info], ['application/pidf+xml', pidf]], ua=ua)


def info_of(m):
    return part(m, VIDEO_INFO)


def ind(m, tag):
    """The value of an element of a message's mcvideo-info ('true' / 'false' / text), None when absent."""
    return xml_text(info_of(m), tag)


def codes(m):
    return [c for c, _ in mc_warnings(m)]


def show(m):
    if not m:
        return None
    return f"{m['line'][:80]} | {[w for w in warnings(m)]}"


def refusal(t, r, step, title, refs, status, code=None, note=''):
    """One check: the step's final response is `status` (with MC warning `code` when given)."""
    got, warned = r.status(step), mc_warnings(r.final(step))
    ok = got == status and (code is None or any(c == code for c, _ in warned))
    expected = f'{status}' + (f' with warning {code}' if code else '')
    t.check(title, f'refused with {expected}', refs, ok, expected, f'{got} {warned}', note)
    return ok


def bye_time(r, ua, call_id=None, after=0):
    """The time of the first BYE a UA received (in a dialog), None when none."""
    found = [m for m in r.incoming(ua=ua, method='BYE', after=after) if call_id is None or m['call_id'] == call_id]
    return found[0]['time'] if found else None
