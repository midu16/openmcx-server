#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Helpers of the MCPTT group and chat probe cases (mcp_cases_group.py, mcp_cases_chat.py): the MCPTT form of
mcv_ext.py (mcptt-info flags, the MCPTT Accept-Contact, Resource-Priority values, the affiliation PUBLISH, refusal
checks) and the extra users and groups of mcv_lab.py GRP_EXT_USERS / GRP_EXT_GROUPS (`mcv_lab.py ext-group <lab>
--service mcptt` on a prepared MCPTT lab).

Extra users (members of the extra groups only; slot = crafted UA slot, SIP port 5071 + slot):
  probe-l  4  every right, <MaxSimultaneousCallsN6> 1, <MaxAffiliationsN2> 3
  probe-e  5  emergency without the emergency alert rights; <RemoteGroupSelectionURIList> probe-b, probe-c
  probe-x  6  emergency and alerts, neither the emergency nor the alert cancellation right
  probe-v  7  every right; the participating function's local policy forbids its prearranged and chat group calls
Extra groups (copies of ptt-field; the four probe users and the extra users are members of all):
  ptt-ext, -ext2, -ext3 plain; ptt-ack required member probe-b, TNG1 3 s; ptt-ackmax the same with at most 2
  participants; ptt-max at most 2 participants; ptt-policy initiate [a], join [a, c], conference state [a]; ptt-min
  minimum number to start 2 (minimum_participants 3); ptt-minaff minimum number of affiliated members 3; ptt-reqaff
  probe-c an affiliation-required member; ptt-disabled; ptt-regrouped; ptt-noperil nobody may make imminent
  peril calls; ptt-extchat chat; ptt-maxchat chat, at most 2 participants (chat inactivity 300 s).
"""

import json

from mcv_probe import MCPTT_INFO, MCPTT_LOCATION_INFO, S, mc_warnings, part, ref, warnings, xml_text

V = '24.379@19.7.0:'
F = '24.380@19.2.0:'
SLOTS = {'probe-a': 0, 'probe-b': 1, 'probe-c': 2, 'probe-n': 3, 'probe-l': 4, 'probe-e': 5, 'probe-x': 6,
         'probe-v': 7}
ICSI_AC = '*;+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mcptt";require;explicit'
PTT_AC = '*;+g.3gpp.mcptt;require;explicit'
AC = {'Accept-Contact': [ICSI_AC, PTT_AC]}
RP = dict(emergency='mcpttp.15', imminent='mcpttp.10', normal='mcpttp.0')
# An Emergency location report (TS 24.379 clause 6.2.8.1.x: an emergency alert carries one; annex F.3).
LOCATION = ('<?xml version="1.0"?><location-info xmlns="urn:3gpp:ns:mcpttLocationInfo:1.0">'
            '<Report ReportType="Emergency"><CurrentLocation><CurrentCoordinate><longitude type="Normal">'
            '<threebytes>2</threebytes></longitude><latitude type="Normal"><threebytes>1</threebytes></latitude>'
            '</CurrentCoordinate></CurrentLocation></Report></location-info>')
INITIAL = r'(?mi)^(?:To|t):(?![^\r\n]*;tag=)'  # an initial INVITE: its To has no tag
REINVITE = r'(?si)(?=.*\n(?:To|t):[^\r\n]*;tag=)'  # a request in a dialog: its To has a tag
UNCONFIRMED = {'status': 183, 'headers': {'Require': '100rel', 'RSeq': '1', 'P-Answer-State': 'Unconfirmed'}}


def R(*items):
    """The dashboard ref of TS 24.379 rows given as 'clause/item' paths."""
    return ref(*(V + i for i in items))


def FR(*items):
    return ref(*(F + i for i in items))


def U(user, **kw):
    """A UA spec with the user's own slot (SIP port and media ports of mcv_sip.py)."""
    return dict(user=user, slot=SLOTS[user], **kw)


def G(t, name):
    return f'sip:{name}@{t.lab.domain}'


def flag(tag, value):
    return f'<{tag} type="Normal"><mcpttBoolean>{"true" if value in (True, "true") else "false"}</mcpttBoolean></{tag}>'


def flags(emergency=None, alert=None, imminent=None, originated_by=None):
    out = ''
    if emergency is not None:
        out += flag('emergency-ind', emergency)
    if alert is not None:
        out += flag('alert-ind', alert)
    if imminent is not None:
        out += flag('imminentperil-ind', imminent)
    if originated_by:
        out += f'<originated-by type="Normal"><mcpttURI>{originated_by}</mcpttURI></originated-by>'
    return out


def call(name, group, ua='A', session_type='prearranged', rp=None, uri=None, location=False, **kw):
    """A group call INVITE with priority indications (emergency=, alert=, imminent=)."""
    ind = {k: kw.pop(k) for k in ('emergency', 'alert', 'imminent') if k in kw}
    if ind.get('emergency') is True:
        ind.setdefault('alert', False)
    opts = dict(kw)
    if rp:
        opts['headers'] = {**opts.get('headers', {}), 'Resource-Priority': rp}
    if uri:
        opts['uri'] = uri
    parts = [[MCPTT_LOCATION_INFO, LOCATION]] if location else []
    return S.invite(name, S.info(session_type, group, extra=flags(**ind)), ua=ua, extra_parts=parts, **opts)


def reinvite(name, dialog, ua='A', session_type='prearranged', group=None, rp=None, sdp=None, location=None, **ind):
    """A re-INVITE with the mcptt-info of the call's priority change and the MCPTT Accept-Contact (the server
    refuses a group call re-INVITE without them)."""
    headers = dict(AC)
    if rp:
        headers['Resource-Priority'] = rp
    if ind.get('emergency') is True:
        ind.setdefault('alert', False)
    info = S.info(session_type, group, extra=flags(**ind))
    with_location = ind.get('alert') is True if location is None else location
    parts = [[MCPTT_INFO, info]] + ([[MCPTT_LOCATION_INFO, LOCATION]] if with_location else [])
    return S.reinvite(name, dialog, ua=ua, parts=parts, headers=headers, sdp=sdp)


def message(name, parts, ua='A', **kw):
    kw['headers'] = {**AC, **(kw.get('headers') or {})}
    return S.message(name, parts, ua=ua, **kw)


def alert_message(name, group, ua='A', alert=True, emergency=None, originated_by=None, location=True):
    """A group emergency alert MESSAGE (TS 24.379 clause 12.1.1.1) or its cancellation (alert False)."""
    info = S.info(None, group, extra=flags(emergency=emergency, alert=alert, originated_by=originated_by))
    parts = [[MCPTT_INFO, info]] + ([[MCPTT_LOCATION_INFO, LOCATION]] if location else [])
    return message(name, parts, ua=ua)


def affiliation(ua, groups, name):
    """An affiliation PUBLISH (TS 24.379 clause 9.2.1.2) during the steps; an empty list de-affiliates from all."""
    info = ('<?xml version="1.0"?><mcpttinfo xmlns="urn:3gpp:ns:mcpttInfo:1.0"><mcptt-Params>'
            '<mcptt-request-uri type="Normal"><mcpttURI>{{mcptt_id}}</mcpttURI></mcptt-request-uri>'
            '<mcptt-client-id type="Normal"><mcpttString>{{client_id}}</mcpttString></mcptt-client-id>'
            '</mcptt-Params></mcpttinfo>')
    pidf = ('<?xml version="1.0"?><presence xmlns="urn:ietf:params:xml:ns:pidf" '
            'xmlns:mc="urn:3gpp:ns:mcpttPresInfo:1.0" entity="{{mcptt_id}}"><tuple id="{{client_id}}">'
            '<status>' + ''.join(f'<mc:affiliation group="{g}"/>' for g in groups) + '</status></tuple>'
            f'<mc:p-id>ext-{name}</mc:p-id></presence>')
    return S.publish(name, 'presence', [[MCPTT_INFO, info], ['application/pidf+xml', pidf]], ua=ua)


def info_of(m):
    return part(m, MCPTT_INFO)


def ind(m, tag):
    """The value of an element of a message's mcptt-info ('true' / 'false' / text), None when absent."""
    return xml_text(info_of(m), tag)


def inds(m):
    return {t: ind(m, t) for t in ('emergency-ind', 'alert-ind', 'imminentperil-ind')} if m else None


def codes(m):
    return [c for c, _ in mc_warnings(m)]


def show(m):
    if not m:
        return None
    return f"{m['line'][:80]} | {[w for w in warnings(m)]}"


def refusal(t, r, step, title, refs, status, code=None, note=''):
    """One check: the step's final response is `status` (with MC warning `code` when given); refs already resolved."""
    got, warned = r.status(step), mc_warnings(r.final(step))
    ok = got == status and (code is None or any(c == code for c, _ in warned))
    expected = f'{status}' + (f' with warning {code}' if code else '')
    t.check(title, f'refused with {expected}', refs, ok, expected, f'{got} {warned}', note)
    return ok


def oks(r, ua):
    """The times of the 200 (OK) responses a UA sent to initial INVITEs."""
    return [m['time'] for m in r.messages if m['ua'] == ua and m['dir'] == 'out' and not m['request']
            and m['status'] == 200 and m.get('cseq_method') == 'INVITE']


def sent_time(r, step):
    m = r.sent(step)
    return m['time'] if m else 0


def correction(r, ua, after, before=None):
    """The Resource-Priority correction of TS 24.379 clause 6.3.3.1.8 a UA got after a time: a reliable 183 (Require
    100rel) to its INVITE or an UPDATE request."""
    seen = []
    for m in r.messages:
        if m['ua'] != ua or m['dir'] != 'in' or m['time'] < after or (before and m['time'] >= before):
            continue
        if m['request'] and m['method'] == 'UPDATE':
            seen.append(f"UPDATE RP={(m['headers'].get('resource-priority') or [''])[0]}")
        if not m['request'] and m['status'] == 183 and '100rel' in ' '.join(m['headers'].get('require') or []):
            seen.append('183 Require: 100rel')
    return seen


def json_line(line):
    """One server log line as a dict (the JSON event lines); {} for any other line."""
    try:
        value = json.loads(line[line.index('{'):])
    except ValueError:
        return {}
    return value if isinstance(value, dict) else {}
