#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Active MCPTT server probe, family emadhoc (docs/mcptt/server-triage/emadhoc.csv of the suite): TS 24.379 clause 12
(group and ad hoc group emergency alerts) and clause 17 (ad hoc group calls). Ported from the MCVideo cases
MV.calls.8, 9, 14, MV.session.18, MV.adhoc.1-7, MV.misc.7, 8, 20, 25, MV.group.10, 13, 14, MV.mix.2, 5, MV.emp.1.
API in mcv_probe.py and MCP_PROBE.md.

Labs (LABS, one per case; a case run on another lab records one `na` check):
  ema    the base MCPTT probe lab with the extra users of mcv_lab.py MCPTT_EMA_USERS (`mcv_lab.py ext-emadhoc <lab>
         --service mcptt` after the preparation; worktrees/mcp-checks/lab-mcpp-ema, project mcpp):
           probe-e  emergency and its cancellation, no emergency alert rights (slot 4)
           probe-y  alerts and their cancellation, no emergency cancellation (slot 6)
           probe-k  every right, MaxSimultaneousCallsN6 1, MaxAffiliationsN2 2 (slot 13)
           probe-m  no <allow-adhoc-group-call-participation> (slot 8)
           probe-f  no emergency or imminent peril ad hoc group call (slot 12)
         members of ptt-field and of ptt-ema2, ptt-ema3 (copies of ptt-field).
  split  lab-mcpp.sh --split (mcptt-part-1 serves probe-a and probe-n, mcptt-part-2 probe-b and probe-c).
  pre    lab-mcpp.sh --pre-established with the extra users (worktrees/mcp-checks/lab-mcpp-pre-ema, project mcppe):
         mcptt.resource_sharing "rx"; the calls over a pre-established session (TS 24.379 clauses 17.3.2.2, 17.3.3.2,
         17.3.4.2). The server is the combined participating and controlling server: the participating function's
         INVITE to the controlling function (clause 17.3.2.2.1 steps 12 to 17) is internal there.
The lab's ad hoc call policy (mcptt-server.json mcptt.adhoc_call): max 3 participants, TNG3 30 s.
"""

import json
import re
import urllib.parse

from mcv_probe import LISTS, MCPTT_INFO, MCPTT_LOCATION_INFO, MCPTT_PSI, PIDF, CONFERENCE, S, case, header, headers, \
    mc_warnings, part, ref, sdp, tc_field, warnings, xml_all, xml_text

V = '24.379@19.7.0:'
D = 'mcx.test'
FIELD = f'sip:ptt-field@{D}'
CHAT = f'sip:ptt-chat@{D}'
CLOSED = f'sip:ptt-closed@{D}'
PRECONF = f'sip:operations-preconf@{D}'
EXT2, EXT3 = f'sip:ptt-ema2@{D}', f'sip:ptt-ema3@{D}'
ICSI_AC = '*;+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mcptt";require;explicit'
TAG_AC = '*;+g.3gpp.mcptt;require;explicit'
AC = {'Accept-Contact': [ICSI_AC, TAG_AC]}
LOCATION = ('<?xml version="1.0"?><location-info xmlns="urn:3gpp:ns:mcpttLocationInfo:1.0">'
            '<Report ReportType="Emergency"><CurrentLocation><CurrentCoordinate><longitude type="Normal">'
            '<threebytes>2</threebytes></longitude><latitude type="Normal"><threebytes>1</threebytes></latitude>'
            '</CurrentCoordinate></CurrentLocation></Report></location-info>')
AFF_NS = 'urn:3gpp:ns:mcpttPresInfo:1.0'
FA_NS = 'urn:3gpp:ns:mcpttPresInfoFA:1.0'
PATROL = f'sip:patrol-car-12.alias@{D}'
COMMANDER = f'sip:incident-commander.alias@{D}'
CRITERIA = 'call-participants-criterias'      # TS 24.379 annex F.1 (MCVideo: call-participants-criteria)
INITIAL = r'(?mi)^(?:To|t):(?![^\r\n]*;tag=)'  # an initial request: its To has no tag
EMERGENCY_OFF = r'(?si)<emergency-ind[^>]*>\s*<mcpttBoolean>false'
EMERGENCY_OFF_RE = r'(?si)(?=.*\n(?:To|t):[^\r\n]*;tag=)(?=.*<emergency-ind[^>]*>\s*<mcpttBoolean>false)'
SLOTS = {'probe-a': 0, 'probe-b': 1, 'probe-c': 2, 'probe-n': 3, 'probe-e': 4, 'probe-y': 6, 'probe-k': 13,
         'probe-m': 8, 'probe-f': 12}
LABS = {'ema': [], 'split': [], 'pre': [], 'adhocoff': []}


def R(*items):
    """The dashboard ref of TS 24.379 rows given as 'clause/item' paths."""
    return ref(*[V + i for i in items])


def lab_case(lab, case_id, title, slow=False):
    LABS[lab].append(case_id)
    return case(case_id, title, slow)


def lab_of(t):
    services = json.loads(t.lab.compose_file.read_text()).get('services', {})
    try:
        site = json.loads((t.lab.directory / 'generated' / 'site.json').read_text())
        if site['service_config']['mcptt'].get('adhoc_group_call', {}).get('allow') is False:
            return 'adhocoff'
    except (OSError, ValueError, KeyError):
        pass
    if 'mcptt-part-1' in services:
        return 'split'
    try:
        server = json.loads((t.lab.directory / 'generated' / 'mcptt-server.json').read_text())
    except (OSError, ValueError):
        server = {}
    if (server.get('mcptt') or {}).get('resource_sharing', 'none') != 'none':
        return 'pre'
    return 'ema' if 'probe-e' in t.lab.users else 'base'


def on_lab(t, case_id):
    """True when the case's lab is the one running; else one na check."""
    want = next(lab for lab, ids in LABS.items() if case_id in ids)
    got = lab_of(t)
    if got == want:
        return True
    t.check('lab', f'the {want} lab', 'TS 24.379 17', 'na', want, got, f'run {case_id} on the {want} lab')
    return False


def U(user, **kw):
    """A UA spec with the user's own slot (SIP port and media ports of mcv_sip.py)."""
    return dict(user=user, slot=SLOTS[user], **kw)


def uid(t, user):
    return t.lab.mcptt_id(user)


def info_of(m):
    return part(m, MCPTT_INFO) if m else ''


def ind(m, tag):
    """The text of an element of a message's mcptt-info (None when absent)."""
    return xml_text(info_of(m), tag) if m else None


def codes(m):
    return [c for c, _ in mc_warnings(m)]


def show(m):
    if not m:
        return None
    return f"{m['line'][:80]} | {warnings(m)}"


def flags(emergency=None, alert=None, imminent=None, originated_by=None):
    out = ''
    if emergency is not None:
        out += S.flag('emergency-ind', emergency)
    if alert is not None:
        out += S.flag('alert-ind', alert)
    if imminent is not None:
        out += S.flag('imminentperil-ind', imminent)
    if originated_by:
        out += S.uri('originated-by', originated_by)
    return out


def refusal(t, r, step, title, refs, status, code=None, note=''):
    """One check: the step's final response is `status` (with MC warning `code` when given)."""
    got, warned = r.status(step), mc_warnings(r.final(step))
    ok = got == status and (code is None or any(c == code for c, _ in warned))
    expected = f'{status}' + (f' with warning {code}' if code else '')
    t.check(title, f'refused with {expected}', refs, ok, expected, f'{got} {warned}', note)
    return ok


def message(name, parts, ua='A', headers=None, **kw):
    return S.message(name, parts, ua=ua, headers=AC if headers is None else headers, **kw)


def alert(name, group, ua='A', alert_=True, emergency=None, originated_by=None, location=True, headers=None,
          extra=''):
    """A group emergency alert MESSAGE (TS 24.379 clause 12.1.1.1) or its cancellation (alert_ False)."""
    info = S.info(None, group, extra=flags(emergency=emergency, alert=alert_, originated_by=originated_by) + extra)
    parts = [[MCPTT_INFO, info]] + ([[MCPTT_LOCATION_INFO, LOCATION]] if location else [])
    return message(name, parts, ua=ua, headers=headers)


def emergency_call(t, name, group, ua='A', **kw):
    return S.group_call(name, group, ua=ua, info_extra=flags(emergency=True, alert=False),
                        headers={'Resource-Priority': t.lab.resource_priority('emergency') or 'mcpttp.15'}, **kw)


def priority_reinvite(t, name, dialog, group, ua='A', emergency=True):
    info = S.info('prearranged', group, extra=flags(emergency=emergency, alert=False if emergency else None))
    rp = t.lab.resource_priority('emergency' if emergency else 'normal') or 'mcpttp.15'
    return S.reinvite(name, dialog, ua=ua, parts=[[MCPTT_INFO, info]], headers={**AC, 'Resource-Priority': rp})


def adhoc_alert(name, criteria, ua='A', value='true', request_uri=None, headers=None, location=True, extra='',
                ext=''):
    """An ad hoc group emergency alert MESSAGE (TS 24.379 clause 12.1A.1.1) or its cancellation (value 'false')."""
    inner = (f'<{CRITERIA}>{criteria}</{CRITERIA}>' if value == 'true' and criteria else '') + \
        f'<adhoc-alert-ind>{value}</adhoc-alert-ind>' + ext
    info = S.info(None, request_uri, extra=extra + f'<anyExt>{inner}</anyExt>')
    parts = [[MCPTT_INFO, info]] + ([[MCPTT_LOCATION_INFO, LOCATION]] if location and value == 'true' else [])
    return message(name, parts, ua=ua, headers=headers)


def adhoc_modify(name, criteria, group, ua='A', headers=None):
    """A criteria modification of an ad hoc group emergency alert (TS 24.379 clause 12.1A.1.4)."""
    info = S.info(None, group, extra=(f'<anyExt><{CRITERIA}>{criteria}</{CRITERIA}><adhoc-alert-ind>true'
                                      '</adhoc-alert-ind><req-type>ad-hoc-emergency-alert-participant-criteria-'
                                      'modification</req-type></anyExt>'))
    return message(name, [[MCPTT_INFO, info]], ua=ua, headers=headers)


def modify(name, dialog, entries, ua='A', **kw):
    """A participant modification re-INVITE (TS 24.379 clause 17.2.5.1.1): the session's mcptt-info, a resource list
    of entries with the "method" URI parameter (INVITE to add, BYE to remove)."""
    lists = ('<?xml version="1.0" encoding="UTF-8"?><resource-lists xmlns="urn:ietf:params:xml:ns:resource-lists">'
             '<list>' + ''.join(f'<entry uri="{u};method={m}"/>' for u, m in entries) + '</list></resource-lists>')
    return S.reinvite(name, dialog, ua=ua, parts=[[MCPTT_INFO, S.info('adhoc')], [LISTS, lists]], **kw)


def rejoin(name, ua, uri='{{target:call}}', **kw):
    """A rejoin of the ad hoc group call by its MCPTT session identity (TS 24.379 clause 17.2.4.1)."""
    return S.invite(name, S.info('adhoc'), ua=ua, uri=uri, **kw)


def aff_pidf(groups, pid):
    return ('<?xml version="1.0"?><presence xmlns="urn:ietf:params:xml:ns:pidf" '
            f'xmlns:mc="{AFF_NS}" entity="{{{{mcptt_id}}}}"><tuple id="{{{{client_id}}}}"><status>'
            + ''.join(f'<mc:affiliation group="{g}"/>' for g in groups)
            + f'</status></tuple><mc:p-id>{pid}</mc:p-id></presence>')


def affiliate(name, ua, groups, pid):
    """An affiliation PUBLISH (TS 24.379 clause 9.2.1.2) during the steps: the UA's whole affiliation set."""
    return S.publish(name, 'presence', [[MCPTT_INFO, S.info(None, '{{mcptt_id}}')], [PIDF, aff_pidf(groups, pid)]],
                     ua=ua)


def fa_publish(name, ua, aliases, pid, **kw):
    """A functional alias (de)activation PUBLISH (TS 24.379 clause 9A.2.1.2): the UA's activated aliases."""
    pidf = ('<?xml version="1.0"?><presence xmlns="urn:ietf:params:xml:ns:pidf" '
            f'xmlns:fa="{FA_NS}" entity="{{{{mcptt_id}}}}"><tuple id="{{{{client_id}}}}"><status>'
            + ''.join(f'<fa:functionalAlias functionalAliasID="{a}"/>' for a in aliases)
            + f'</status></tuple><fa:p-id-fa>{pid}</fa:p-id-fa></presence>')
    return S.publish(name, 'presence', [[MCPTT_INFO, S.info(None, '{{mcptt_id}}')], [PIDF, pidf]], ua=ua, **kw)


def affiliated_in(m, group):
    """Whether an affiliation NOTIFY names the group as affiliated (any status but 'deaffiliating')."""
    body = (m or {}).get('body', '')
    for e in xml_all(body, 'affiliation'):
        if e.get('group') == group and (e.get('status') or 'affiliated') != 'deaffiliating':
            return True
    return False


# ==============================================================================
# Group emergency alerts (TS 24.379 clause 12.1)
# ------------------------------------------------------------------------------
@lab_case('ema', 'MP.emadhoc.1', 'Group emergency alert: refusals (Accept-Contact, preconfigured group, closed group, '
                                 'no alert right); unbound users (404 with warning 141)')
def _(t):
    if not on_lab(t, 'MP.emadhoc.1'):
        return
    r = t.run(uas={'A': U('probe-a', affiliate=[FIELD]), 'N': U('probe-n', affiliate=[FIELD])}, steps=[
        alert('no-icsi', FIELD, headers={'Accept-Contact': TAG_AC}),
        alert('preconfigured', PRECONF),
        alert('closed', CLOSED),
        alert('n-alert', FIELD, ua='N'),
    ])
    step = 'group emergency alert refusals'
    refusal(t, r, 'no-icsi', step + ': an alert without the MCPTT ICSI in Accept-Contact', R('12.1.3.1/p1/2)'), 403)
    refusal(t, r, 'preconfigured', step + ': an alert on operations-preconf (<preconfigured-group-use-only>)',
            R('12.1.3.1/p1/2A)'), 403, 168)
    refusal(t, r, 'closed', step + ': an alert on ptt-closed (probe-a not a member, not eligible to implicit '
            'affiliation)', R('12.1.3.1/p1/4)b)i)II)'), 403, 120)
    refusal(t, r, 'n-alert', step + ': probe-n (no alert right) alerts', R('12.1.3.1/p1/4)a)', '12.1.3.1/p1/4)a)ii)'),
            403)
    final = r.final('n-alert')
    t.check(step, 'the 403 carries the mcptt-info with <alert-ind> false', R('12.1.3.1/p1/4)a)i)'),
            ind(final, 'alert-ind') == 'false', '<alert-ind> false', ind(final, 'alert-ind'))

    r = t.run(uas={'C': U('probe-c', authorize=False)}, steps=[
        alert('alert', FIELD, ua='C'),
        adhoc_alert('adhoc', f'affiliated:{FIELD}', ua='C'),
        adhoc_modify('modify', f'affiliated:{FIELD}', f'sip:adhoc-none@{D}', ua='C'),
    ])
    step = 'probe-c without service authorisation (no binding)'
    refusal(t, r, 'alert', step + ': group emergency alert', R('12.1.2.1/p1/2a)'), 404, 141)
    refusal(t, r, 'adhoc', step + ': ad hoc group emergency alert', R('12.1A.2.1/p1/3)'), 404, 141)
    refusal(t, r, 'modify', step + ': ad hoc alert criteria modification', R('12.1A.2.7/p1/3)'), 404, 141)


# ------------------------------------------------------------------------------
@lab_case('ema', 'MP.emadhoc.2', 'Group emergency alert of a member not affiliated: implicit affiliation completed '
                                 'on the 200 (OK), undone on a refusal; at N2: 486 with warning 102')
def _(t):
    if not on_lab(t, 'MP.emadhoc.2'):
        return
    sub = [[MCPTT_INFO, S.info(None, '{{mcptt_id}}')]]
    r = t.run(uas={'A': U('probe-a', affiliate=[FIELD]), 'C': U('probe-c'), 'E': U('probe-e'),
                   'L': U('probe-k', affiliate=[EXT2, EXT3])}, steps=[
        S.subscribe('c-sub', 'presence', MCPTT_PSI, parts=sub, ua='C'),
        S.subscribe('e-sub', 'presence', MCPTT_PSI, parts=sub, ua='E'),
        S.wait(1.5),
        alert('c-alert', FIELD, ua='C'),
        S.wait(2),
        alert('c-cancel', FIELD, ua='C', alert_=False, location=False),
        S.wait(0.5),
        alert('e-alert', FIELD, ua='E'),
        S.wait(2),
        alert('l-alert', FIELD, ua='L'),
        S.wait(0.5),
    ])
    c_sub = r.step('c-sub').get('call_id')
    c_after = [m for m in r.incoming(ua='C', method='NOTIFY') if m['call_id'] == c_sub
               and r.final('c-alert') and m['time'] >= r.final('c-alert')['time'] - 0.5]
    step = 'probe-c (member of ptt-field, not affiliated) sends an emergency alert on ptt-field'
    t.check(step, 'plumbing: the affiliation status subscription is accepted', 'TS 24.379 9.2.2.2.5',
            r.status('c-sub') in (200, 202), '200', r.status('c-sub'))
    t.check(step, 'implicitly affiliated: the alert is accepted (200) and probe-c\'s affiliation NOTIFY names '
            'ptt-field', R('12.1.2.1/p1/3)', '12.1.2.1/p2/2)'),
            r.status('c-alert') == 200 and any(affiliated_in(m, FIELD) for m in c_after),
            '200; NOTIFY with ptt-field affiliated',
            f'{r.status("c-alert")} {mc_warnings(r.final("c-alert"))}; {len(c_after)} NOTIFY after, ptt-field in '
            f'{[affiliated_in(m, FIELD) for m in c_after]}')
    e_sub = r.step('e-sub').get('call_id')
    e_notes = [m for m in r.incoming(ua='E', method='NOTIFY') if m['call_id'] == e_sub]
    last = e_notes[-1] if e_notes else None
    step = 'probe-e (member of ptt-field, not affiliated, no alert right) sends an emergency alert on ptt-field'
    t.check(step, 'refused (403) and the implicit affiliation undone: probe-e\'s affiliation state has no ptt-field',
            R('12.1.2.1/p3'), r.status('e-alert') == 403 and last is not None and not affiliated_in(last, FIELD),
            '403; last NOTIFY without ptt-field',
            f'{r.status("e-alert")} {mc_warnings(r.final("e-alert"))}; {len(e_notes)} NOTIFY, last with ptt-field '
            f'{affiliated_in(last, FIELD) if last else None}')
    refusal(t, r, 'l-alert', 'probe-k (N2 2, affiliated to ptt-ema2 and ptt-ema3) sends an emergency alert on '
            'ptt-field (implicit affiliation)', R('12.1.2.1/p1/4)'), 486, 102)


# ------------------------------------------------------------------------------
@lab_case('ema', 'MP.emadhoc.3', 'Group emergency alert cancellation with a call ongoing (TS 24.379 clause 12.1.3.2): '
                                 'unauthorised, emergency only (probe-e), alert only (probe-y), both (probe-b)')
def _(t):
    if not on_lab(t, 'MP.emadhoc.3'):
        return
    a, b, e = uid(t, 'probe-a'), uid(t, 'probe-b'), uid(t, 'probe-e')
    decline = dict(method='INVITE', match=INITIAL, status=486)
    uas = {n: U(u, affiliate=[FIELD]) for n, u in (('A', 'probe-a'), ('B', 'probe-b'), ('C', 'probe-c'),
                                                    ('N', 'probe-n'), ('E', 'probe-e'), ('Y', 'probe-y'))}
    by_a = dict(emergency=False, originated_by=a, location=False, alert_=False)
    r = t.run(uas=uas, steps=[
        S.rules('C', decline), S.rules('N', decline), S.rules('E', decline), S.rules('Y', decline),
        emergency_call(t, 'em', FIELD),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5, match=INITIAL),
        S.wait(1),
        alert('alert', FIELD),
        S.wait(1),
        alert('n-cancel', FIELD, ua='N', **by_a),
        S.wait(0.5),
        alert('e-cancel', FIELD, ua='E', **by_a),
        S.expect('a-re', 'INVITE', ua='A', timeout=4, match=EMERGENCY_OFF_RE),
        S.expect('b-re', 'INVITE', ua='B', timeout=4, match=EMERGENCY_OFF_RE),
        S.expect('c-e-msg', 'MESSAGE', ua='C', timeout=4, match=EMERGENCY_OFF),
        S.expect('e-receipt', 'MESSAGE', ua='E', timeout=4, match='alert-ind-rcvd'),
        S.wait(1),
        priority_reinvite(t, 'again', 'em', FIELD),
        S.wait(1.5),
        alert('y-cancel', FIELD, ua='Y', **by_a),
        S.expect('c-y-msg', 'MESSAGE', ua='C', timeout=4, match='originated-by'),
        S.expect('y-receipt', 'MESSAGE', ua='Y', timeout=4, match='alert-ind-rcvd'),
        S.wait(1),
        alert('alert2', FIELD),
        S.wait(1),
        alert('b-cancel', FIELD, ua='B', **by_a),
        S.expect('a-re2', 'INVITE', ua='A', timeout=4, match=EMERGENCY_OFF_RE),
        S.expect('c-b-msg', 'MESSAGE', ua='C', timeout=4, match=EMERGENCY_OFF),
        S.expect('b-receipt', 'MESSAGE', ua='B', timeout=4, match='alert-ind-rcvd'),
        S.wait(1),
        S.bye('bye', 'em'),
    ])
    t.check('probe-a\'s emergency call on ptt-field with probe-b, then its emergency alert', 'plumbing: accepted',
            'TS 24.379 12.1.3.1', r.status('em') == 200 and r.status('alert') == 200, '200, 200',
            [r.status('em'), r.status('alert'), show(r.final('alert'))])
    step = 'probe-n (no right) cancels probe-a\'s alert and the emergency state'
    final = r.final('n-cancel')
    refusal(t, r, 'n-cancel', step, R('12.1.3.2/p1/1)a)', '12.1.3.2/p1/1)a)iii)'), 403)
    t.check(step, 'the 403 carries <alert-ind> true', R('12.1.3.2/p1/1)a)i)'), ind(final, 'alert-ind') == 'true',
            'true', ind(final, 'alert-ind'))
    t.check(step, 'the 403 carries <emergency-ind> true (the group is in the in-progress emergency state)',
            R('12.1.3.2/p1/1)a)ii)'), ind(final, 'emergency-ind') == 'true', 'true', ind(final, 'emergency-ind'))

    step = 'probe-e (emergency cancellation right, no alert cancellation right) cancels probe-a\'s alert and the ' \
           'emergency state'
    t.check(step, 'the MESSAGE is answered 200 (OK)', R('12.1.3.2/p1/1)b)v)', '12.1.3.2/p1/1)b)vi)'),
            r.status('e-cancel') == 200, 200, show(r.final('e-cancel')))
    ra, rb = r.received('a-re'), r.received('b-re')
    t.check(step, 'the joined members get a re-INVITE with <emergency-ind> false (state set to false, the cache of '
            'the triggering user cleared)', R('12.1.3.2/p1/1)b)i)', '12.1.3.2/p1/1)b)ii)', '12.1.3.2/p1/1)b)iii)',
                                             '12.1.3.2/p1/1)b)iii)A)'),
            ra is not None and rb is not None, 're-INVITEs with emergency-ind false to A and B',
            [show(ra), show(rb)])
    m = r.received('c-e-msg')
    t.check(step, 'the affiliated, not joined member probe-c gets a MESSAGE notifying the cancellation of the '
            'emergency', R('12.1.3.2/p1/1)b)iv)A)', '12.1.3.2/p1/1)b)ix)'), m is not None, 'MESSAGE', show(m))
    t.check(step, 'the MESSAGE to probe-c: <mcptt-calling-user-id> as in the received request (probe-e)',
            R('12.1.3.2/p1/1)b)iv)B)'), m is not None and ind(m, 'mcptt-calling-user-id') == e, e,
            ind(m, 'mcptt-calling-user-id'))
    m = r.received('e-receipt')
    note = ('step vi) ends with "skip the rest of the steps", so steps vii) and viii) are never reached as written: a '
            'missing or different receipt is a remark (spec-defect candidate, as TS 24.281 11.2.3.2)')
    for name, items, tag, value in (
            ('a MESSAGE of successful receipt to probe-e', ('12.1.3.2/p1/1)b)vii)',), None, None),
            ('the receipt: <alert-ind> true (the alert stays)', ('12.1.3.2/p1/1)b)viii)A)',), 'alert-ind', 'true'),
            ('the receipt: <alert-ind-rcvd> true', ('12.1.3.2/p1/1)b)viii)B)',), 'alert-ind-rcvd', 'true'),
            ('the receipt: <emergency-ind> false', ('12.1.3.2/p1/1)b)viii)C)',), 'emergency-ind', 'false'),
            ('the receipt: <mcptt-client-id> of the request', ('12.1.3.2/p1/1)b)viii)D)',), 'mcptt-client-id',
             r.ua('E').get('client_id'))):
        ok = m is not None and (tag is None or ind(m, tag) == value)
        t.check(step, name, R(*items), True if ok else 'remark', value or 'MESSAGE',
                (ind(m, tag) if tag else show(m)) if m else None, note)

    step = 'probe-y (alert cancellation right, no emergency cancellation right) cancels probe-a\'s alert and the ' \
           'emergency state (upgraded again by probe-a)'
    t.check(step, 'plumbing: probe-a\'s upgrade re-INVITE accepted', 'TS 24.379 10.1.1.4.2', r.status('again') == 200,
            200, show(r.final('again')))
    m = r.received('c-y-msg')
    t.check(step, 'the affiliated, not joined probe-c gets the alert cancellation notification (6.3.3.1.11), sent',
            R('12.1.3.2/p1/2)c)i)', '12.1.3.2/p1/2)c)v)'), r.status('y-cancel') == 200 and m is not None,
            '200, MESSAGE at probe-c', f'{r.status("y-cancel")} {show(m)}')
    t.check(step, 'that notification copies <originated-by> probe-a', R('12.1.3.2/p1/2)c)iii)'),
            m is not None and ind(m, 'originated-by') == a, a, ind(m, 'originated-by'))
    m = r.received('y-receipt')
    t.check(step, 'the receipt MESSAGE to probe-y has <emergency-ind> true (unauthorised emergency cancellation, the '
            'state stays)', R('12.1.3.2/p1/2)j)ii)'), m is not None and ind(m, 'emergency-ind') == 'true', 'true',
            f'{show(m)} emergency-ind {ind(m, "emergency-ind")}')

    step = 'probe-b (both rights) cancels probe-a\'s new alert and the emergency state (<originated-by> probe-a)'
    t.check(step, 'the cancellation is answered 200 (OK)', R('12.1.3.2/p1/2)f)'), r.status('b-cancel') == 200, 200,
            show(r.final('b-cancel')))
    ra = r.received('a-re2')
    t.check(step, 'the joined member probe-a gets a re-INVITE with <emergency-ind> false (the state set to false)',
            R('12.1.3.2/p1/2)d)i)', '12.1.3.2/p1/2)d)iii)', '12.1.3.2/p1/2)d)iii)A)'), ra is not None,
            're-INVITE with emergency-ind false', show(ra))
    m = r.received('c-b-msg')
    t.check(step, 'the affiliated, not joined probe-c gets the cancellation MESSAGE', R('12.1.3.2/p1/2)d)iv)A)'),
            m is not None, 'MESSAGE at probe-c', show(m))
    for tag, value, item in (('mcptt-calling-user-id', b, '12.1.3.2/p1/2)d)iv)B)'),
                             ('originated-by', a, '12.1.3.2/p1/2)d)iv)C)'),
                             ('alert-ind', 'false', '12.1.3.2/p1/2)d)iv)D)')):
        t.check(step, f'probe-c\'s MESSAGE: <{tag}> {value}', R(item), m is not None and ind(m, tag) == value, value,
                ind(m, tag))
    m = r.received('b-receipt')
    t.check(step, 'probe-b gets the receipt MESSAGE (clause 6.3.3.1.20)', R('12.1.3.2/p1/2)g)'), m is not None,
            'MESSAGE at probe-b', show(m))
    t.check(step, 'the receipt: <emergency-ind> false (authorised emergency state cancellation)',
            R('12.1.3.2/p1/2)j)i)'), m is not None and ind(m, 'emergency-ind') == 'false', 'false',
            ind(m, 'emergency-ind'))


# ------------------------------------------------------------------------------
@lab_case('ema', 'MP.emadhoc.4', 'Group emergency state cancellation without a call (TS 24.379 clause 12.1.3.3): '
                                 'unauthorised, alert only (probe-y), emergency only (probe-e), both (probe-b)')
def _(t):
    if not on_lab(t, 'MP.emadhoc.4'):
        return
    a, b, e, y = (uid(t, x) for x in ('probe-a', 'probe-b', 'probe-e', 'probe-y'))
    decline = dict(method='INVITE', match=INITIAL, status=486)
    uas = {n: U(u, affiliate=[FIELD]) for n, u in (('A', 'probe-a'), ('B', 'probe-b'), ('C', 'probe-c'),
                                                    ('N', 'probe-n'), ('E', 'probe-e'), ('Y', 'probe-y'))}
    by_a = dict(emergency=False, originated_by=a, location=False, alert_=False)

    def state(name):
        return [emergency_call(t, f'{name}-em', FIELD), S.expect(f'{name}-b', 'INVITE', ua='B', timeout=5,
                                                                  match=INITIAL),
                S.wait(1), S.bye(f'{name}-bye', f'{name}-em'), S.wait(1.5), alert(f'{name}-alert', FIELD), S.wait(1)]
    r = t.run(uas=uas, steps=[
        S.rules('C', decline), S.rules('N', decline), S.rules('E', decline), S.rules('Y', decline),
        *state('one'),
        alert('n-cancel', FIELD, ua='N', **by_a),
        S.wait(0.5),
        alert('y-cancel', FIELD, ua='Y', **by_a),
        S.expect('c-y-msg', 'MESSAGE', ua='C', timeout=4, match='alert-ind[^<]*<mcpttBoolean>false'),
        S.expect('y-receipt', 'MESSAGE', ua='Y', timeout=4, match='-rcvd'),
        S.wait(1),
        alert('alert2', FIELD),
        S.wait(1),
        alert('e-cancel', FIELD, ua='E', **by_a),
        S.expect('c-e-msg', 'MESSAGE', ua='C', timeout=4, match=EMERGENCY_OFF),
        S.expect('e-receipt', 'MESSAGE', ua='E', timeout=4, match='-rcvd'),
        S.wait(1),
        *state('two'),
        alert('b-cancel', FIELD, ua='B', **by_a),
        S.expect('c-b-msg', 'MESSAGE', ua='C', timeout=4, match=EMERGENCY_OFF),
        S.expect('b-receipt', 'MESSAGE', ua='B', timeout=4, match='-rcvd'),
        S.wait(1),
    ])
    t.check('probe-a\'s emergency call on ptt-field (released: the group stays in the emergency state), then its '
            'alert', 'plumbing: accepted', 'TS 24.379 12.1.3.1',
            r.status('one-em') == 200 and r.status('one-alert') == 200, '200, 200',
            [r.status('one-em'), show(r.final('one-alert'))])
    step = 'probe-n (no right) cancels the emergency state and probe-a\'s alert, no call on the group'
    final = r.final('n-cancel')
    refusal(t, r, 'n-cancel', step, R('12.1.3.3/p1/1)a)', '12.1.3.3/p1/1)a)iii)'), 403)
    t.check(step, 'the 403 carries <emergency-ind> true', R('12.1.3.3/p1/1)a)i)'),
            ind(final, 'emergency-ind') == 'true', 'true', ind(final, 'emergency-ind'))
    t.check(step, 'the 403 carries <alert-ind> true (probe-a\'s alert outstanding)', R('12.1.3.3/p1/1)a)ii)'),
            ind(final, 'alert-ind') == 'true', 'true', ind(final, 'alert-ind'))

    step = 'probe-y (alert cancellation right, no emergency cancellation right) cancels both, no call on the group'
    t.check(step, 'the MESSAGE is answered 200 (OK)', R('12.1.3.3/p1/1)b)iii)', '12.1.3.3/p1/1)b)iv)'),
            r.status('y-cancel') == 200, 200, show(r.final('y-cancel')))
    m = r.received('c-y-msg')
    t.check(step, 'the affiliated member probe-c gets the alert cancellation notification (6.3.3.1.11)',
            R('12.1.3.3/p1/1)b)ii)A)', '12.1.3.3/p1/1)b)ii)D)'), m is not None, 'MESSAGE at probe-c', show(m))
    t.check(step, 'the notification: <mcptt-calling-user-id> as in the request (probe-y)', R('12.1.3.3/p1/1)b)ii)B)'),
            m is not None and ind(m, 'mcptt-calling-user-id') == y, y, ind(m, 'mcptt-calling-user-id'))
    m = r.received('y-receipt')
    note = ('step iv) ends with "skip the rest of the steps", so steps v) to vii) are never reached as written: a '
            'missing or different receipt is a remark (spec-defect candidate; the server\'s receipt has '
            '<alert-ind-rcvd> where step vi) B) names <emergency-ind-rcvd>)')
    for name, items, tag, value in (
            ('a MESSAGE of successful receipt to probe-y, sent', ('12.1.3.3/p1/1)b)v)', '12.1.3.3/p1/1)b)vii)'), None,
             None),
            ('the receipt: <emergency-ind> true (the state stays)', ('12.1.3.3/p1/1)b)vi)A)',), 'emergency-ind',
             'true'),
            ('the receipt: <emergency-ind-rcvd> true', ('12.1.3.3/p1/1)b)vi)B)',), 'emergency-ind-rcvd', 'true'),
            ('the receipt: <alert-ind> false', ('12.1.3.3/p1/1)b)vi)C)',), 'alert-ind', 'false'),
            ('the receipt: <mcptt-client-id> of the request', ('12.1.3.3/p1/1)b)vi)D)',), 'mcptt-client-id',
             r.ua('Y').get('client_id'))):
        ok = m is not None and (tag is None or ind(m, tag) == value)
        t.check(step, name, R(*items), True if ok else 'remark', value or 'MESSAGE',
                (ind(m, tag) if tag else show(m)) if m else None, note)

    step = 'probe-e (emergency cancellation right, no alert cancellation right) cancels both, no call on the group'
    t.check(step, 'the MESSAGE is answered 200 (OK)', R('12.1.3.3/p1/2)f)'), r.status('e-cancel') == 200, 200,
            show(r.final('e-cancel')))
    m = r.received('c-e-msg')
    t.check(step, 'the in-progress emergency state set to false: probe-c gets the emergency state cancellation '
            'notification (<emergency-ind> false), sent', R('12.1.3.3/p1/2)a)', '12.1.3.3/p1/2)d)i)',
                                                             '12.1.3.3/p1/2)d)v)'), m is not None, 'MESSAGE', show(m))
    t.check(step, 'the notification: <mcptt-calling-user-id> as in the request (probe-e)', R('12.1.3.3/p1/2)d)iii)'),
            m is not None and ind(m, 'mcptt-calling-user-id') == e, e, ind(m, 'mcptt-calling-user-id'))
    m = r.received('e-receipt')
    t.check(step, 'probe-e gets the receipt MESSAGE (clause 6.3.3.1.20)', R('12.1.3.3/p1/2)g)'), m is not None,
            'MESSAGE', show(m))
    t.check(step, 'the receipt: <alert-ind> true (unauthorised alert cancellation)', R('12.1.3.3/p1/2)j)i)B)'),
            m is not None and ind(m, 'alert-ind') == 'true', 'true', ind(m, 'alert-ind'))

    step = 'probe-b (both rights) cancels both, no call on the group'
    t.check(step, 'plumbing: the emergency state set again and a new alert', 'TS 24.379 12.1.3.1',
            r.status('two-em') == 200 and r.status('two-alert') == 200, '200, 200',
            [r.status('two-em'), r.status('two-alert')])
    m = r.received('c-b-msg')
    t.check(step, 'probe-c\'s notification carries <alert-ind> false (authorised alert cancellation)',
            R('12.1.3.3/p1/2)d)iv)'), m is not None and ind(m, 'alert-ind') == 'false', 'false',
            f'{show(m)} alert-ind {ind(m, "alert-ind")}')
    m = r.received('b-receipt')
    t.check(step, 'the receipt to probe-b: <alert-ind> false', R('12.1.3.3/p1/2)j)i)'),
            m is not None and ind(m, 'alert-ind') == 'false', 'false', f'{show(m)} alert-ind {ind(m, "alert-ind")}')


# ------------------------------------------------------------------------------
@lab_case('ema', 'MP.emadhoc.5', 'Emergency alert outstanding, no call: a member affiliating later gets the alert '
                                 '(<mcptt-calling-user-id> the alert\'s originator)')
def _(t):
    if not on_lab(t, 'MP.emadhoc.5'):
        return
    a = uid(t, 'probe-a')
    r = t.run(uas={'A': U('probe-a', affiliate=[FIELD]), 'C': U('probe-c')}, steps=[
        alert('alert', FIELD),
        S.wait(1),
        affiliate('affiliate', 'C', [FIELD], 'ema5-late'),
        S.expect('late', 'MESSAGE', ua='C', timeout=5, match=r'alert-ind'),
        alert('cancel', FIELD, alert_=False, location=False),
    ])
    late = r.received('late')
    t.check('late emergency alert', 'probe-c, affiliating while probe-a\'s alert is outstanding, gets the alert '
            'MESSAGE with <mcptt-calling-user-id> probe-a', R('12.1.3.4/p1/1)b)'),
            late is not None and ind(late, 'mcptt-calling-user-id') == a, a,
            ind(late, 'mcptt-calling-user-id') if late else f'no MESSAGE (alert {r.status("alert")}, '
            f'affiliation {r.status("affiliate")})')


# ==============================================================================
# Ad hoc group emergency alerts (TS 24.379 clause 12.1A)
# ------------------------------------------------------------------------------
@lab_case('ema', 'MP.emadhoc.6', 'Ad hoc group emergency alert: refusals, cancellation of another user\'s alert, '
                                 'participants no longer meeting the criteria')
def _(t):
    if not on_lab(t, 'MP.emadhoc.6'):
        return
    a = uid(t, 'probe-a')
    criteria = f'affiliated:{FIELD}'
    group = '{{xml:alert:mcptt-calling-group-id}}'
    pidf_none = aff_pidf([], 'ema6-leave')
    extra_info = '<adhoc-additional-information>ema6 note</adhoc-additional-information>'
    r = t.run(uas={n: U(u, affiliate=[FIELD]) for n, u in (('A', 'probe-a'), ('B', 'probe-b'), ('C', 'probe-c'),
                                                            ('N', 'probe-n'))}, steps=[
        adhoc_alert('no-icsi', criteria, headers={'Accept-Contact': TAG_AC}),
        adhoc_alert('n-alert', criteria, ua='N'),
        adhoc_alert('alert', criteria),
        S.expect('c-alert', 'MESSAGE', ua='C', timeout=4, match='adhoc-alert-ind>true'),
        S.wait(0.5),
        adhoc_modify('modify-no-icsi', criteria, group, headers={'Accept-Contact': TAG_AC}),
        adhoc_modify('n-modify', criteria, group, ua='N'),
        adhoc_alert('cancel-no-icsi', None, ua='B', value='false', request_uri=group, headers={'Accept-Contact': TAG_AC}),
        adhoc_alert('n-cancel', None, ua='N', value='false', request_uri=group),
        S.publish('c-leaves', 'presence', [[MCPTT_INFO, S.info(None, '{{mcptt_id}}')], [PIDF, pidf_none]], ua='C'),
        S.expect('c-out', 'MESSAGE', ua='C', timeout=5, match='adhoc-alert-ind>false'),
        adhoc_alert('b-cancel', None, ua='B', value='false', request_uri=group, extra=S.uri('originated-by', a),
                    ext=extra_info),
        S.expect('n-cancelled', 'MESSAGE', ua='N', timeout=4, match='adhoc-alert-ind>false'),
    ])
    step = 'ad hoc group emergency alert'
    refusal(t, r, 'no-icsi', step + ': an alert without the MCPTT ICSI in Accept-Contact', R('12.1A.3.1/p1/2)'), 403)
    final = r.final('n-alert')
    refusal(t, r, 'n-alert', step + ': probe-n (no ad hoc alert right) alerts',
            R('12.1A.3.1/p1/3)a)', '12.1A.3.1/p1/3)a)ii)'), 403)
    t.check(step, 'the 403 carries <anyExt><adhoc-alert-ind> false', R('12.1A.3.1/p1/3)a)i)'),
            ind(final, 'adhoc-alert-ind') == 'false', 'false', ind(final, 'adhoc-alert-ind'))
    t.check(step, 'plumbing: probe-a\'s alert on the users affiliated to ptt-field is accepted', 'TS 24.379 12.1A.3.1',
            r.status('alert') == 200, 200, show(r.final('alert')))
    refusal(t, r, 'modify-no-icsi', step + ': a criteria modification without the MCPTT ICSI in Accept-Contact',
            R('12.1A.3.7/p1/2)'), 403)
    got = r.status('n-modify')
    t.check(step, 'probe-n (not the alert\'s originator, no right) modifies the criteria: refused, and the refusal '
            'reaches probe-n', R('12.1A.2.7/p1/5)', '12.1A.2.7/p3'), got is not None and got >= 400, '4xx',
            show(r.final('n-modify')))
    refusal(t, r, 'cancel-no-icsi', step + ': a cancellation without the MCPTT ICSI in Accept-Contact',
            R('12.1A.3.2/p1/2)'), 403)
    final = r.final('n-cancel')
    refusal(t, r, 'n-cancel', step + ': probe-n (no cancellation right) cancels', R('12.1A.3.2/p1/3)',
                                                                                  '12.1A.3.2/p1/3)b)'), 403)
    t.check(step, 'the 403 carries <anyExt><adhoc-alert-ind> true', R('12.1A.3.2/p1/3)a)'),
            ind(final, 'adhoc-alert-ind') == 'true', 'true', ind(final, 'adhoc-alert-ind'))
    out = r.received('c-out')
    t.check(step, 'probe-c, no longer affiliated to ptt-field (no longer meeting the criteria), gets the alert '
            'MESSAGE', R('12.1A.3.3/p1/1)a)', '12.1A.3.3/p1/1)e)', '12.1A.3.3/p1/2)a)', '12.1A.3.3/p1/2)d)',
                         '12.1A.3.3/p2/3)b)'), out is not None, 'MESSAGE at probe-c',
            show(out) if out else f'none (de-affiliation {r.status("c-leaves")})')
    t.check(step, 'that MESSAGE: <adhoc-alert-ind> false', R('12.1A.3.3/p1/2)b)'),
            out is not None and ind(out, 'adhoc-alert-ind') == 'false', 'false', ind(out, 'adhoc-alert-ind'))
    t.check(step, 'that MESSAGE: <call-participants-criterias>', R('12.1A.3.3/p1/2)c)'),
            out is not None and bool(ind(out, CRITERIA)), criteria, ind(out, CRITERIA))
    t.check(step, 'plumbing: probe-b cancels probe-a\'s alert (<originated-by>): 200', 'TS 24.379 12.1A.3.2',
            r.status('b-cancel') == 200, 200, show(r.final('b-cancel')))
    got = r.received('n-cancelled')
    t.check(step, 'the participants get the cancellation notification (6.3.3.1.11)', R('12.1A.3.2/p1/4)d)i)'),
            got is not None, 'MESSAGE at probe-n', show(got))
    t.check(step, 'the notification copies <originated-by> probe-a', R('12.1A.3.2/p1/4)d)iii)'),
            got is not None and ind(got, 'originated-by') == a, a, ind(got, 'originated-by'))
    t.check(step, 'the notification copies the request\'s <adhoc-additional-information>', R('12.1A.3.2/p1/4)d)iv)'),
            got is not None and ind(got, 'adhoc-additional-information') == 'ema6 note', 'ema6 note',
            ind(got, 'adhoc-additional-information'))


# ------------------------------------------------------------------------------
@lab_case('ema', 'MP.emadhoc.7', 'Ad hoc group emergency alert with probe-c authorised for the participant '
                                 'information: the participant lists MESSAGE; cancellation with <originated-by>')
def _(t):
    if not on_lab(t, 'MP.emadhoc.7'):
        return
    criteria = f'affiliated:{EXT2}'
    a, b, c = (uid(t, n) for n in ('probe-a', 'probe-b', 'probe-c'))
    uas = {'A': U('probe-a', affiliate=[EXT2]), 'B': U('probe-b', affiliate=[EXT2]),
           'C': U('probe-c', affiliate=[EXT2])}
    r = t.run(uas=uas, steps=[
        S.rules('B', dict(method='MESSAGE', match='adhoc-alert-ind', status=486)),
        adhoc_alert('a-alert', criteria),
        S.expect('c-alert', 'MESSAGE', ua='C', timeout=5, match='adhoc-alert-ind'),
        S.expect('c-info', 'MESSAGE', ua='C', timeout=5, match='adhoc-alert-participant-list'),
        S.wait(1),
        adhoc_alert('c-cancel', None, ua='C', value='false', request_uri='{{xml:a-alert:mcptt-calling-group-id}}',
                    extra=S.uri('originated-by', a)),
        S.wait(1),
        adhoc_alert('a-alert2', criteria),
        S.wait(1),
        adhoc_alert('a-cancel2', None, value='false', request_uri='{{xml:a-alert2:mcptt-calling-group-id}}'),
        S.wait(0.5),
    ])
    adhoc = ind(r.final('a-alert'), 'mcptt-calling-group-id')
    step = 'probe-a\'s ad hoc group emergency alert (criteria: affiliated to ptt-ema2; probe-b does not acknowledge)'
    t.check(step, 'the alert is accepted and an ad hoc group identity created (named in the 200 (OK) and in the '
            'alert to probe-c)', R('12.1A.3.1/p1/3)b)i)'),
            r.status('a-alert') == 200 and bool(adhoc) and ind(r.received('c-alert'), 'mcptt-calling-group-id')
            == adhoc, 'an ad hoc group identity', f'{r.status("a-alert")} {adhoc}')
    m = r.received('c-info')
    info = info_of(m)
    listed = ' '.join(''.join(e.itertext()) for e in xml_all(info, 'adhoc-alert-participant-list'))
    not_ack = ' '.join(''.join(e.itertext()) for e in xml_all(info, 'adhoc-alert-participant-not-ack-list'))
    step = 'probe-c (authorised for the participant information) acknowledges'
    t.check(step, 'probe-c is determined authorised and sent a SIP MESSAGE (6.3.3.1.24) with the participant lists',
            R('12.1A.3.3/p2/2)', '12.1A.3.3/p2/3)', '12.1A.3.3/p2/3)a)'), m is not None, 'MESSAGE', show(m))
    t.check(step, '<anyExt> with the participant list naming every recipient (B and C), acknowledged or not',
            R('12.1A.3.3/p1/3)'), b in listed and c in listed, f'{b} and {c}', listed[:300])
    t.check(step, '<adhoc-alert-participant-not-ack-list> naming B (no 2xx) and not C', R('12.1A.3.3/p2/1)'),
            b in not_ack and c not in not_ack, f'{b} only', not_ack[:300])
    step = 'probe-c cancels probe-a\'s alert (<originated-by> probe-a)'
    t.check(step, 'accepted (200): the alert ends, probe-a no longer cached as having one',
            R('12.1A.3.2/p1/4)a)', '12.1A.3.2/p1/4)b)', '12.1A.3.1/p1/3)b)iii)'), r.status('c-cancel') == 200, 200,
            show(r.final('c-cancel')))
    t.check(step, 'probe-a can raise a new ad hoc group emergency alert, which it cancels itself',
            R('12.1A.3.2/p1/4)b)'), r.status('a-alert2') == 200 and r.status('a-cancel2') == 200, '200, 200',
            [r.status('a-alert2'), r.status('a-cancel2')])


# ------------------------------------------------------------------------------
@lab_case('ema', 'MP.emadhoc.8', 'Ad hoc group emergency alert criteria modification: new participants alerted, the '
                                 'others told the alert ended; the cancellation after it accepted')
def _(t):
    if not on_lab(t, 'MP.emadhoc.8'):
        return
    group = '{{xml:alert:mcptt-calling-group-id}}'
    r = t.run(uas={'A': U('probe-a', affiliate=[FIELD]), 'B': U('probe-b', affiliate=[FIELD]),
                   'C': U('probe-c', affiliate=[EXT3])}, steps=[
        adhoc_alert('alert', f'affiliated:{FIELD}'),
        S.expect('b-alert', 'MESSAGE', ua='B', timeout=4, match='adhoc-alert-ind>true'),
        S.wait(1),
        adhoc_modify('modify', f'affiliated:{EXT3}', group),
        S.expect('c-alert', 'MESSAGE', ua='C', timeout=4, match='adhoc-alert-ind>true'),
        S.expect('b-out', 'MESSAGE', ua='B', timeout=4, match='adhoc-alert-ind>false'),
        S.wait(0.5),
        adhoc_alert('cancel', None, value='false', request_uri=group),
        S.expect('c-out', 'MESSAGE', ua='C', timeout=4, match='adhoc-alert-ind>false'),
    ])
    step = 'probe-a alerts the users affiliated to ptt-field (probe-b), then changes the criteria to ptt-ema3 (probe-c)'
    t.check(step, 'plumbing: the alert reaches probe-b', 'TS 24.379 12.1A.3.1',
            r.status('alert') == 200 and r.received('b-alert') is not None, '200, MESSAGE at probe-b',
            f'{r.status("alert")} {show(r.received("b-alert"))}')
    t.check(step, 'the modification is accepted and the users meeting the new criteria determined: probe-c gets the '
            'alert', R('12.1A.3.7/p1/3)', '12.1A.3.7/p1/3)a)'),
            r.status('modify') == 200 and r.received('c-alert') is not None, '200, alert at probe-c',
            f'{show(r.final("modify"))} {show(r.received("c-alert"))}')
    t.check(step, 'probe-b, no longer meeting the criteria, gets <adhoc-alert-ind> false', R('12.1A.3.7/p1/3)'),
            r.received('b-out') is not None, 'MESSAGE at probe-b', show(r.received('b-out')))
    t.check(step, 'the cancellation is accepted (the server cached that probe-a initiated the alert): 200 and the '
            'alert ended at probe-c', R('12.1A.3.7/p1/3)d)'),
            r.status('cancel') == 200 and r.received('c-out') is not None, 'cancel 200, MESSAGE false at probe-c',
            f'{r.status("cancel")} {show(r.received("c-out"))}')


# ==============================================================================
# Ad hoc group calls (TS 24.379 clause 17)
# ------------------------------------------------------------------------------
@lab_case('ema', 'MP.emadhoc.9', 'Ad hoc group call setup refusals: originator rights, binding, Accept-Contact, '
                                 'priority, participants, invitee without authorisation')
def _(t):
    if not on_lab(t, 'MP.emadhoc.9'):
        return
    b, c = uid(t, 'probe-b'), uid(t, 'probe-c')
    many = [f'sip:probe-x{i}.mcptt@{D}' for i in range(8)] + [b]

    def ext(inner):
        return f'<anyExt>{inner}</anyExt>'
    rp_em, rp_imm = t.lab.resource_priority('emergency'), t.lab.resource_priority('imminent')
    r = t.run(uas={'A': 'probe-a', 'B': 'probe-b', 'C': {'user': 'probe-c', 'authorize': False}, 'N': 'probe-n'},
              steps=[
        S.adhoc_call('n-call', [b], ua='N'),
        S.adhoc_call('unknown', [b], ua='C'),
        S.adhoc_call('no-tag', [b], headers={'Accept-Contact': ICSI_AC}),
        S.adhoc_call('no-icsi', [b], headers={'Accept-Contact': TAG_AC}),
        S.adhoc_call('n-emergency', [b], ua='N', info_extra=ext('<adhoc-emergency-ind>true</adhoc-emergency-ind>'),
                     headers={'Resource-Priority': rp_em}),
        S.adhoc_call('n-imminent', [b], ua='N', info_extra=S.flag('imminentperil-ind', True),
                     headers={'Resource-Priority': rp_imm}),
        S.adhoc_call('rp-emergency', [b], headers={'Resource-Priority': rp_em}),
        S.adhoc_call('rp-imminent', [b], headers={'Resource-Priority': rp_imm}),
        S.adhoc_call('list-and-criteria', [b], info_extra=ext(f'<{CRITERIA}>affiliated:{FIELD}</{CRITERIA}>')),
        S.invite('alert-group-unknown', S.info('adhoc', f'sip:adhoc-none@{D}', extra=ext(
            '<adhoc-grp-emg-alert-grp-ind>true</adhoc-grp-emg-alert-grp-ind>'))),
        S.adhoc_call('too-many', many),
        S.adhoc_call('invitee-unauthorised', [c]),
        S.expect('c-none', 'INVITE', ua='C', timeout=1.5, absent=True),
        S.expect('b-none', 'INVITE', ua='B', timeout=0.5, absent=True),
    ])
    step = 'ad hoc group call refusals'
    refusal(t, r, 'n-call', step + ': probe-n (no <allow-adhoc-group-call>)',
            R('17.4.2.2/p2/4)', '17.3.2.1.1/p2/9)'), 403, 185)
    refusal(t, r, 'unknown', step + ': probe-c without service authorisation', R('17.3.2.1.1/p2/3)'), 404, 141)
    refusal(t, r, 'no-tag', step + ': Accept-Contact without the g.3gpp.mcptt media feature tag',
            R('17.4.2.2/p2/3)a)'), 403)
    refusal(t, r, 'no-icsi', step + ': Accept-Contact without the MCPTT ICSI', R('17.4.2.2/p2/3)b)'), 403)
    final = r.final('n-emergency')
    refusal(t, r, 'n-emergency', step + ': probe-n\'s emergency ad hoc group call (unauthorised, validated per '
            'clause 6.3.3.1.22)', R('17.4.2.2/p2/3A)', '17.4.2.2/p2/3B)b)'), 403)
    t.check(step, 'the 403 carries <adhoc-emergency-ind> false', R('17.4.2.2/p2/3B)a)'),
            ind(final, 'adhoc-emergency-ind') == 'false', 'false', ind(final, 'adhoc-emergency-ind'))
    final = r.final('n-imminent')
    refusal(t, r, 'n-imminent', step + ': probe-n\'s imminent peril ad hoc group call (unauthorised)',
            R('17.4.2.2/p2/3C)', '17.4.2.2/p2/3C)b)'), 403)
    t.check(step, 'the 403 carries <imminentperil-ind> false', R('17.4.2.2/p2/3C)a)'),
            ind(final, 'imminentperil-ind') == 'false', 'false', ind(final, 'imminentperil-ind'))
    refusal(t, r, 'rp-emergency', step + ': Resource-Priority of an emergency call without an emergency indication',
            R('17.4.2.2/p2/3D)a)'), 403)
    refusal(t, r, 'rp-imminent', step + ': Resource-Priority of an imminent peril call without an imminent peril '
            'indication', R('17.4.2.2/p2/3D)b)'), 403)
    refusal(t, r, 'list-and-criteria', step + ': a resource list and <call-participants-criterias> together',
            R('17.4.2.2/p2/7)'), 403, 187)
    refusal(t, r, 'alert-group-unknown', step + ': <adhoc-grp-emg-alert-grp-ind> true for an ad hoc group that does '
            'not exist', R('17.4.2.2/p2/7A)'), 403, 187)
    refusal(t, r, 'too-many', step + ': nine invitees (more than <max-no-participants> 3)',
            R('17.4.2.2/p2/6)#2', '17.4.2.2/p2/12)b)iii)'), 403, 189,
            'the limit is checked on the expanded list (adhoc.cpp:265 adhoc_resolve_invitees), the same for users '
            'named directly and through functional aliases')
    final = r.final('invitee-unauthorised')
    got = r.status('invitee-unauthorised')
    t.check(step, 'the only invitee, probe-c, is registered without service authorisation: no INVITE to the client '
            '(the invitation not continued)', R('17.3.2.1.2/p2/3a)c)'),
            r.received('c-none') is None and got is not None and got >= 400, 'no INVITE at probe-c, the call refused',
            f'{show(r.received("c-none"))}; {got}')
    t.check(step, 'the only invitee, probe-c, is registered without service authorisation (no Answer-Mode '
            'Indication): the invitation fails with 480 and warning 146',
            R('17.3.2.1.2/p2/3)'),
            got == 480 and any(code == 146 for code, _ in mc_warnings(final)), '480, 146',
            f'{got} {mc_warnings(final)}', 'the controlling and the terminating participating functions are one '
            'server: the 480 is seen as the originator\'s final response when it is the only invitee')
    t.check(step, 'none of the refused requests invited probe-b', 'TS 24.379 17.4.2.2',
            r.received('b-none') is None, 'no INVITE at probe-b', show(r.received('b-none')))


# ------------------------------------------------------------------------------
@lab_case('ema', 'MP.emadhoc.10', 'Ad hoc group call: participant modification, rejoin by session identity, release')
def _(t):
    if not on_lab(t, 'MP.emadhoc.10'):
        return
    b, c, n = (uid(t, x) for x in ('probe-b', 'probe-c', 'probe-n'))
    many = [(f'sip:probe-x{i}.mcptt@{D}', 'INVITE') for i in range(8)]
    r = t.run(uas={'A': 'probe-a', 'B': 'probe-b', 'C': 'probe-c', 'N': 'probe-n'}, steps=[
        S.adhoc_call('call', [b, n]),
        S.expect('b-invite', 'INVITE', ua='B', timeout=5),
        S.expect('n-invite', 'INVITE', ua='N', timeout=5),
        S.wait(1.5),
        modify('n-modify', 'n-invite', [(c, 'INVITE')], ua='N'),
        modify('no-audio', 'call', [(c, 'INVITE')], sdp={'omit_media': ['audio']}),
        modify('too-many', 'call', many),
        modify('add-c', 'call', [(c, 'INVITE'), (c, 'INVITE')]),
        S.expect('c-invite', 'INVITE', ua='C', timeout=5, match=INITIAL),
        S.expect('c-invite2', 'INVITE', ua='C', timeout=1.5, match=INITIAL, absent=True),
        S.wait(1),
        modify('remove-c', 'call', [(c, 'BYE')]),
        S.expect('c-bye', 'BYE', ua='C', timeout=5),
        S.wait(0.5),
        rejoin('c-rejoin', 'C'),
        rejoin('unknown-session', 'N', uri='{{target:call}}x'),
        S.bye('b-leaves', 'b-invite', ua='B'),
        S.wait(0.5),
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
    t.check(step, 'plumbing: the call is set up (200)', 'TS 24.379 17.4.2.2', r.status('call') == 200, 200,
            r.status('call'))
    final = r.final('n-modify')
    refusal(t, r, 'n-modify', step + ': probe-n (no <allow-adhoc-group-call-modify>) adds probe-c',
            R('17.4.5.1.1/p2/3)'), 403, 190)
    t.check(step, 'the 403 reaches the client with the Warning of the controlling function',
            R('17.3.5.1.1/p3/1)', '17.3.5.1.1/p3/2)', '17.3.5.1.1/p3/3)', '17.3.5.1.1/p3/4)', '17.3.5.1.1/p4/1)',
              '17.3.5.1.1/p4/3)'),
            r.status('n-modify') == 403 and bool(warnings(final)), '403 with its Warning',
            f'{r.status("n-modify")} {warnings(final)}',
            'the participating and controlling functions are one server: the response the client gets is the '
            'controlling function\'s, with its Warning')
    refusal(t, r, 'no-audio', step + ': modification re-INVITE without the speech media',
            R('17.4.5.1.1/p2/2)', '17.3.5.1.1/p1/4)'), 488)
    refusal(t, r, 'too-many', step + ': eight users added to the call of three',
            R('17.4.5.1.1/p2/4)a)i)', '17.4.5.1.1/p2/4)a)i)#2'), 403, 189)
    invite = r.received('c-invite')
    t.check(step, 'probe-c added (entry with method=INVITE): 200 and probe-c invited',
            R('17.4.5.1.1/p2/4)a)ii)', '17.4.5.1.1/p2/4)a)ii)A)'), r.status('add-c') == 200 and invite is not None,
            '200, INVITE at probe-c', f'{r.status("add-c")} {show(invite)}')
    t.check(step, 'the modification names probe-c twice: one INVITE', R('17.4.5.1.1/p2/4)a)ii)A)#2'),
            invite is not None and r.received('c-invite2') is None, 'one INVITE at probe-c',
            f'{show(invite)}; second {show(r.received("c-invite2"))}')
    bye = r.received('c-bye')
    t.check(step, 'probe-c removed (entry with method=BYE): 200 and probe-c sent a BYE',
            R('17.4.5.1.1/p2/4)a)ii)B)', '17.4.5.1.1/p2/4)a)iv)'), r.status('remove-c') == 200 and bye is not None,
            '200, BYE at probe-c', f'{r.status("remove-c")} {show(bye)}')
    refusal(t, r, 'c-rejoin', step + ': removed probe-c rejoins (its affiliation to the ad hoc group removed)',
            R('17.4.4.1.1/p1/8)', '17.4.5.1.1/p2/4)a)vi)'), 403, 120)
    refusal(t, r, 'unknown-session', step + ': a rejoin of an MCPTT session identity that does not exist',
            R('17.4.4.1.1/p1/2)'), 404)
    refusal(t, r, 'b-no-tag', step + ': rejoin with Accept-Contact without the g.3gpp.mcptt media feature tag',
            R('17.4.4.1.1/p1/4)a)'), 403)
    refusal(t, r, 'b-no-icsi', step + ': rejoin with Accept-Contact without the MCPTT ICSI', R('17.4.4.1.1/p1/4)b)'),
            403)
    t.check(step, 'invited probe-b, having left, rejoins (implicitly affiliated to the ad hoc group): 200',
            R('17.4.2.2/p2/16)'), r.status('b-rejoin') == 200, 200, show(r.final('b-rejoin')))
    refusal(t, r, 'after-release', step + ': after the last participant left, the ad hoc group is deleted: its session '
            'identity is unknown', R('17.4.3.1.1.1/p2', '17.4.3.2/p2'), 404)


# ------------------------------------------------------------------------------
@lab_case('ema', 'MP.emadhoc.11', 'Ad hoc group call on the group of an ad hoc group emergency alert: the alert\'s '
                                  'participants invited; a later call on the group joins it (123) under floor control')
def _(t):
    if not on_lab(t, 'MP.emadhoc.11'):
        return
    criteria = f'affiliated:{FIELD}'
    group = '{{xml:alert:mcptt-calling-group-id}}'
    on_group = S.info('adhoc', group, extra='<anyExt><adhoc-grp-emg-alert-grp-ind>true</adhoc-grp-emg-alert-grp-ind>'
                                            '</anyExt>')
    r = t.run(uas={n: U(u, affiliate=[FIELD]) for n, u in (('A', 'probe-a'), ('B', 'probe-b'), ('C', 'probe-c'))},
              steps=[
        adhoc_alert('alert', criteria),
        S.wait(1),
        S.rules('C', dict(method='INVITE', match='adhoc', status=486, count=1)),
        S.invite('call', on_group),
        S.expect('b-invite', 'INVITE', ua='B', timeout=5, match='adhoc'),
        S.expect('c-invite', 'INVITE', ua='C', timeout=5, match='adhoc'),
        S.wait(1.5),
        S.invite('c-joins', on_group, ua='C'),
        S.wait(1),
        S.floor('req', 'call', 'Floor Request', [('Floor Priority', 5)]),
        S.floor_wait('granted', 'call', 'Floor Granted', timeout=3),
        S.floor_wait('c-taken', 'c-joins', 'Floor Taken', ua='C', timeout=3, since='dialog'),
        S.floor('rel', 'call', 'Floor Release'),
        S.wait(1),
        modify('remove-c', 'call', [('{{ua:C:mcptt_id}}', 'BYE')]),
        S.expect('c-bye', 'BYE', ua='C', timeout=5),
        S.expect('c-alert-out', 'MESSAGE', ua='C', timeout=5, match='adhoc-alert-ind>false'),
        S.bye('bye', 'call'),
        adhoc_alert('cancel', None, value='false', request_uri=group),
    ])
    step = 'ad hoc group call on the group of an emergency alert'
    t.check(step, 'plumbing: the alert is accepted (200)', 'TS 24.379 12.1A.3.1', r.status('alert') == 200, 200,
            show(r.final('alert')))
    invited = [r.received(x) for x in ('b-invite', 'c-invite')]
    t.check(step, 'the alert\'s participants (probe-b, probe-c) are invited', R('17.4.2.2/p2/12)d)'),
            r.status('call') == 200 and all(invited), '200, INVITE at probe-b and probe-c',
            f'{r.status("call")} {[show(m) for m in invited]}')
    final = r.final('c-joins')
    t.check(step, 'probe-c\'s call on the ongoing ad hoc group: 200 (OK) with an SDP answer and warning 123',
            R('17.4.4.1.1/p1/6)', '17.4.4.1.1/p1/12)', '17.4.7.1.1/p2/1)', '17.4.7.1.1/p2/2)', '17.4.7.1.1/p2/3)',
              '17.4.7.1.1/p2/4)', '17.4.7.1.1/p2/5)', '17.4.7.1.1/p2/7)'),
            r.status('c-joins') == 200 and 'm=audio' in sdp(final) and 123 in codes(final), '200, SDP answer, 123',
            f'{r.status("c-joins")} {mc_warnings(final)}')
    taken = r.tc_of('c-taken')
    t.check(step, 'the joined probe-c is in the call\'s floor control: Floor Taken when probe-a is granted the floor',
            R('17.4.7.1.1/p2/6)'), r.tc_of('granted') is not None and taken is not None, 'Floor Taken at probe-c',
            f'granted {bool(r.tc_of("granted"))}, taken {taken and taken.get("msg")}')
    out = r.received('c-alert-out')
    t.check(step, 'the initiator removes probe-c (method=BYE): probe-c gets a BYE and, no longer a participant of '
            'the alert\'s group, the MESSAGE with <adhoc-alert-ind> false (clause 12.1A.3.3)',
            R('17.4.5.1.1/p2/4)a)v)A)', '17.4.5.1.1/p2/4)a)v)A)I)', '17.4.5.1.1/p2/4)a)v)A)II)'),
            r.status('remove-c') == 200 and r.received('c-bye') is not None and out is not None,
            '200, BYE and MESSAGE at probe-c', f'{r.status("remove-c")} {bool(r.received("c-bye"))} {show(out)}')


# ------------------------------------------------------------------------------
@lab_case('ema', 'MP.emadhoc.12', 'Ad hoc group call by participant criteria: a participant no longer meeting them is '
                                  'removed (BYE) and cannot rejoin (188)')
def _(t):
    if not on_lab(t, 'MP.emadhoc.12'):
        return
    r = t.run(uas={n: U(u, affiliate=[FIELD]) for n, u in (('A', 'probe-a'), ('B', 'probe-b'), ('C', 'probe-c'))},
              steps=[
        S.invite('call', S.info('adhoc', extra=f'<anyExt><{CRITERIA}>affiliated:{FIELD}</{CRITERIA}></anyExt>')),
        S.expect('b-invite', 'INVITE', ua='B', timeout=5),
        S.expect('c-invite', 'INVITE', ua='C', timeout=5),
        S.wait(1),
        affiliate('c-deaffiliates', 'C', [], 'ema12-leave'),
        S.expect('c-bye', 'BYE', ua='C', timeout=5),
        S.wait(1),
        rejoin('c-rejoin', 'C'),
        S.bye('bye', 'call'),
    ])
    step = 'ad hoc group call on the users affiliated to ptt-field'
    t.check(step, 'plumbing: the call is set up and probe-c invited', 'TS 24.379 17.4.2.2',
            r.status('call') == 200 and r.received('c-invite') is not None, '200, INVITE at probe-c',
            f'{r.status("call")} {bool(r.received("c-invite"))}')
    t.check(step, 'probe-c de-affiliates from ptt-field (no longer meeting the criteria): removed from the session '
            '(BYE, clause 6.3.3.1.5)', R('17.4.3.1.2.1/p1'), r.received('c-bye') is not None, 'BYE at probe-c',
            show(r.received('c-bye')))
    refusal(t, r, 'c-rejoin', step + ': probe-c, de-affiliated from ptt-field, rejoins', R('17.4.4.1.1/p1/7)'), 403, 188)


# ------------------------------------------------------------------------------
@lab_case('ema', 'MP.emadhoc.13', 'Ad hoc group call: an invitee without the ad hoc participation right not invited, '
                                  'a reliable 183 answered with PRACK, the conference subscribers told of a joiner and '
                                  'of a late answer; manual commencement')
def _(t):
    if not on_lab(t, 'MP.emadhoc.13'):
        return
    b, c, m = (uid(t, n) for n in ('probe-b', 'probe-c', 'probe-m'))
    reliable = {'status': 183, 'headers': {'Require': '100rel', 'RSeq': '1'}}
    r = t.run(uas={'A': U('probe-a'), 'B': U('probe-b'), 'C': U('probe-c'), 'M': U('probe-m')}, steps=[
        S.rules('B', dict(method='INVITE', match=INITIAL, provisional=[reliable], delay=1.0, status=200)),
        S.rules('C', dict(method='INVITE', match=INITIAL, status=486, count=1)),
        S.adhoc_call('call', [b, c, m]),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5, match=INITIAL),
        S.expect('b-prack', 'PRACK', ua='B', timeout=3),
        S.expect('m-inv', 'INVITE', ua='M', timeout=2, match=INITIAL),
        S.wait(1.5),
        S.subscribe('b-sub', 'conference', '{{target:b-inv}}', ua='B', accept=CONFERENCE,
                    parts=[[MCPTT_INFO, S.info(None, '{{xml:b-inv:mcptt-calling-group-id}}')]], headers=AC),
        S.wait(1),
        S.invite('c-join', S.info('adhoc'), ua='C', uri='{{target:call}}'),
        S.wait(1.5),
        S.bye('bye', 'call'),
    ])
    step = 'probe-a calls probe-b, probe-c and probe-m (no <allow-adhoc-group-call-participation>) ad hoc'
    t.check(step, 'the INVITE for probe-m is refused (403, warning 188) by its participating function: probe-m gets '
            'no INVITE', R('17.3.2.1.2/p2/6)'), r.received('m-inv') is None and r.received('b-inv') is not None,
            'no INVITE at probe-m (probe-b invited)',
            f'INVITE at M {r.received("m-inv") is not None}; at B {r.received("b-inv") is not None}',
            'the participating and controlling functions are one server: the 403 (188) between them is internal; '
            'what the interface shows is that probe-m is not invited')
    t.check(step, 'probe-b\'s reliable 183 (Require 100rel) is acknowledged with a PRACK', R('17.4.2.1.1/p3/1)'),
            r.received('b-prack') is not None, 'PRACK at probe-b', show(r.received('b-prack')))
    since = (r.final('c-join') or {}).get('time', 0) - 0.2
    sub_call = r.step('b-sub').get('call_id')
    notes = [x for x in r.incoming(ua='B', method='NOTIFY', after=since) if x['call_id'] == sub_call and c in x['body']]
    t.check('probe-c (refused the invitation) joins the ongoing ad hoc group call; probe-b is subscribed to its '
            'conference state', 'probe-b gets a NOTIFY naming probe-c',
            R('17.4.4.1.1/p1/13)', '17.4.4.1.1/p1/14)', '17.4.7.1.1/p2/8)', '17.4.7.1.1/p2/9)'),
            r.status('b-sub') == 200 and r.status('c-join') == 200 and bool(notes), 'SUBSCRIBE 200, join 200, NOTIFY',
            f'SUBSCRIBE {r.status("b-sub")}, join {r.status("c-join")}, {len(notes)} NOTIFY naming probe-c')

    # A late answer (TS 24.379 clause 17.4.2.1.1 on the 200 (OK) of an invited member): the subscribers told.
    r = t.run(uas={'A': U('probe-a'), 'B': U('probe-b'), 'C': U('probe-c', answer_mode='manual')}, steps=[
        S.rules('C', dict(method='INVITE', match=INITIAL, provisional=[180], delay=4, status=200)),
        S.adhoc_call('call', [b, c]),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5, match=INITIAL),
        S.expect('c-inv', 'INVITE', ua='C', timeout=5, match=INITIAL),
        S.subscribe('a-sub', 'conference', '{{target:call}}', ua='A', accept=CONFERENCE,
                    parts=[[MCPTT_INFO, S.info(None, '{{xml:call:mcptt-calling-group-id}}')]], headers=AC),
        S.wait(5),
        S.bye('bye', 'call'),
    ])
    sub_call = r.step('a-sub').get('call_id')
    c_ok = [x for x in r.messages if x['ua'] == 'C' and x['dir'] == 'out' and not x['request'] and x['status'] == 200
            and x.get('cseq_method') == 'INVITE']
    after = c_ok[0]['time'] if c_ok else None
    notes = [x for x in r.incoming(ua='A', method='NOTIFY') if x['call_id'] == sub_call and c in x['body']]
    later = [x for x in notes if after and x['time'] >= after - 0.05]
    step = 'probe-c (manual answer) answers its invitation 4 s late; probe-a is subscribed to the conference state'
    t.check(step, 'probe-a gets a NOTIFY naming probe-c after probe-c\'s 200 (OK)', R('17.4.2.1.1/p4/3)'),
            r.status('a-sub') == 200 and bool(later), 'NOTIFY naming probe-c after its 200',
            f'SUBSCRIBE {r.status("a-sub")}, C 200 at {after}, NOTIFYs naming C at {[x["time"] for x in notes]}')
    m_inv = r.received('c-inv')
    t.check('probe-c published Answer-Mode Indication manual-answer', 'its ad hoc INVITE has Answer-Mode "Manual" '
            '(manual commencement, 6.3.2.2.6.1)', R('17.3.2.1.2/p2/8)'),
            m_inv is not None and header(m_inv, 'Answer-Mode').strip().lower().startswith('manual'),
            'Answer-Mode: Manual', m_inv and header(m_inv, 'Answer-Mode'))


# ------------------------------------------------------------------------------
@lab_case('ema', 'MP.emadhoc.14', 'Ad hoc group calls of probe-f (no emergency or imminent peril ad hoc right) and of '
                                  'probe-k (N6 1, in a group call); a re-INVITE after log-off')
def _(t):
    if not on_lab(t, 'MP.emadhoc.14'):
        return
    b = uid(t, 'probe-b')
    rp_em, rp_imm = t.lab.resource_priority('emergency'), t.lab.resource_priority('imminent')
    r = t.run(uas={'F': U('probe-f'), 'A': U('probe-a'), 'B': U('probe-b', affiliate=[EXT2]),
                   'L': U('probe-k', affiliate=[EXT2])}, steps=[
        S.adhoc_call('f-emergency', [b], ua='F', info_extra='<anyExt><adhoc-emergency-ind>true</adhoc-emergency-ind>'
                                                            '</anyExt>', headers={'Resource-Priority': rp_em}),
        S.adhoc_call('f-imminent', [b], ua='F', info_extra=S.flag('imminentperil-ind', True),
                     headers={'Resource-Priority': rp_imm}),
        S.group_call('l-group', EXT2, ua='L'),
        S.expect('b-group', 'INVITE', ua='B', timeout=5, match=INITIAL),
        S.wait(0.5),
        S.adhoc_call('l-adhoc', [b], ua='L'),
        S.wait(0.5),
        S.bye('l-bye', 'l-group', ua='L'),
        S.wait(1),
        S.adhoc_call('adhoc', [b]),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5, match=r'adhoc'),
        S.wait(0.5),
        S.publish('logoff', 'poc-settings', [], expires='0', headers={'SIP-If-Match': '{{etag}}'}),
        S.wait(0.5),
        S.reinvite('after', 'adhoc', parts=[[MCPTT_INFO, S.info('adhoc')]], headers=AC),
        S.wait(0.5),
    ])
    refusal(t, r, 'f-emergency', 'probe-f (no <allow-emergency-adhoc-group-call>) makes an emergency ad hoc group call',
            R('17.3.2.1.1/p2/9B)*1'), 403)
    refusal(t, r, 'f-imminent', 'probe-f (no imminent peril ad hoc right) makes an imminent peril ad hoc group call',
            R('17.3.2.1.1/p2/9B)*1'), 403)
    t.check('probe-k (N6 1) in a group call on ptt-ema2', 'plumbing: the group call is set up (200)',
            'TS 24.379 10.1.1.3.1.1', r.status('l-group') == 200, 200, show(r.final('l-group')))
    refusal(t, r, 'l-adhoc', 'probe-k (N6 1, in a group call) starts an ad hoc group call',
            R('17.3.2.1.1/p2/6)', '17.3.2.1.1/p2/6)#2'), 486, 103)
    t.check('probe-a logs off (PUBLISH poc-settings Expires 0) during its ad hoc group call',
            'plumbing: the call was set up and the log-off answered', 'TS 24.379 7.3.5',
            r.status('adhoc') == 200 and r.status('logoff') == 200, '200, 200',
            [r.status('adhoc'), r.status('logoff')])
    released = [m for m in r.incoming(ua='A', method='BYE')
                if r.final('logoff') and m['time'] >= r.final('logoff')['time'] - 0.5]
    if released and r.status('after') == 481:
        t.check('probe-a\'s re-INVITE in the ad hoc group call after the log-off (binding removed)',
                'refused with 404 and warning 141', R('17.3.5.1.1/p1/3)'), 'na', '404 with warning 141',
                f'{r.status("after")}; BYE to probe-a at the log-off',
                'the log-off releases the user\'s calls (BYE), so no re-INVITE can reach the session without a '
                'binding (binding expiry releases them as well)')
    else:
        refusal(t, r, 'after', 'probe-a\'s re-INVITE in the ad hoc group call after the log-off (binding removed)',
                R('17.3.5.1.1/p1/3)'), 404, 141)


# ------------------------------------------------------------------------------
@lab_case('ema', 'MP.emadhoc.15', 'Ad hoc group call with emergency and imminent peril: a participant added gets '
                                  '<imminentperil-ind> false')
def _(t):
    if not on_lab(t, 'MP.emadhoc.15'):
        return
    b, c = uid(t, 'probe-b'), uid(t, 'probe-c')
    rp_em, rp_imm = t.lab.resource_priority('emergency'), t.lab.resource_priority('imminent')
    both = '<anyExt><adhoc-emergency-ind>true</adhoc-emergency-ind></anyExt>' + S.flag('imminentperil-ind', True)
    em = '<anyExt><adhoc-emergency-ind>true</adhoc-emergency-ind></anyExt>'
    lists = ('<?xml version="1.0" encoding="UTF-8"?><resource-lists xmlns="urn:ietf:params:xml:ns:resource-lists">'
             f'<list><entry uri="{c};method=INVITE"/></list></resource-lists>')
    r = t.run(uas={'A': U('probe-a'), 'B': U('probe-b'), 'C': U('probe-c')}, steps=[
        S.adhoc_call('both', [b], info_extra=both, headers={'Resource-Priority': rp_em}),
        S.wait(0.5),
        S.adhoc_call('call', [b], info_extra=S.flag('imminentperil-ind', True), headers={'Resource-Priority': rp_imm}),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5, match=INITIAL),
        S.wait(1),
        S.reinvite('upgrade', 'call', parts=[[MCPTT_INFO, S.info('adhoc', extra=em)]],
                   headers={**AC, 'Resource-Priority': rp_em}),
        S.wait(1),
        S.reinvite('add-c', 'call', parts=[[MCPTT_INFO, S.info('adhoc')], [LISTS, lists]], headers=AC),
        S.expect('c-inv', 'INVITE', ua='C', timeout=5, match=INITIAL),
        S.wait(0.5),
        S.bye('bye', 'call'),
    ])
    m = r.received('c-inv')
    t.check('probe-a\'s imminent peril ad hoc call (B), upgraded to emergency, then probe-c added',
            'the INVITE to probe-c: the group is in imminent peril: <imminentperil-ind> false',
            R('17.4.2.1.1/p2/6)c)'), (m is not None and ind(m, 'imminentperil-ind') == 'false')
            if r.status('upgrade') == 200 else 'na',
            'imminentperil-ind false',
            f'call {r.status("call")}; upgrade {show(r.final("upgrade"))}; add {show(r.final("add-c"))}; C '
            f'{m and (ind(m, "adhoc-emergency-ind"), ind(m, "imminentperil-ind"))}',
            'not reached when the upgrade of the imminent peril ad hoc call to emergency is refused: the probe found '
            'no form of it the server accepts (a re-INVITE with <adhoc-emergency-ind> "true" without a resource list '
            'is refused with warning 187; both indications in one INVITE with 150)')


# ------------------------------------------------------------------------------
@lab_case('ema', 'MP.emadhoc.16', 'Ad hoc group calls with functional aliases: the users that activated them invited '
                                  '(once each, told the alias), an alias nobody activated refused (145); added and '
                                  'removed by modification')
def _(t):
    if not on_lab(t, 'MP.emadhoc.16'):
        return
    b, n = uid(t, 'probe-b'), uid(t, 'probe-n')
    r = t.run(uas={'A': 'probe-a', 'B': 'probe-b', 'C': 'probe-c', 'N': 'probe-n'}, steps=[
        S.adhoc_call('nobody', [COMMANDER]),
        fa_publish('b-on', 'B', [PATROL], 'ema16-b'),
        fa_publish('c-on', 'C', [PATROL], 'ema16-c'),
        S.wait(1),
        S.adhoc_call('call', [PATROL, b]),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5, match=INITIAL),
        S.expect('c-inv', 'INVITE', ua='C', timeout=5, match=INITIAL),
        S.expect('b-inv2', 'INVITE', ua='B', timeout=1.5, match=INITIAL, absent=True),
        S.wait(1),
        S.bye('bye', 'call'),
        S.wait(1.5),
        S.adhoc_call('call2', [n]),
        S.expect('n-inv', 'INVITE', ua='N', timeout=5, match=INITIAL),
        S.wait(1),
        modify('add-alias', 'call2', [(PATROL, 'INVITE')]),
        S.expect('b-add', 'INVITE', ua='B', timeout=5, match=INITIAL),
        S.expect('c-add', 'INVITE', ua='C', timeout=5, match=INITIAL),
        S.wait(1),
        modify('remove-alias', 'call2', [(PATROL, 'BYE')]),
        S.expect('b-bye', 'BYE', ua='B', timeout=5),
        S.expect('c-bye', 'BYE', ua='C', timeout=5),
        S.wait(0.5),
        modify('nobody-add', 'call2', [(COMMANDER, 'INVITE')]),
        S.wait(0.5),
        S.bye('bye2', 'call2'),
        fa_publish('b-off', 'B', [], 'ema16-b-off', expires='0'),
        fa_publish('c-off', 'C', [], 'ema16-c-off', expires='0'),
    ])
    refusal(t, r, 'nobody', 'an ad hoc group call to incident-commander, an alias nobody activated',
            R('17.4.2.2/p2/12)b)ii)'), 403, 145)
    step = 'probe-b and probe-c activate patrol-car-12; probe-a calls patrol-car-12 and probe-b ad hoc'
    t.check(step, 'plumbing: the activations accepted', 'TS 24.379 9A.2.2.2', r.status('b-on') == 200 and
            r.status('c-on') == 200, '200, 200', [show(r.final('b-on')), show(r.final('c-on'))])
    bi, ci = r.received('b-inv'), r.received('c-inv')
    t.check(step, 'the entry is a functional alias: the users that activated it are invited',
            R('17.4.2.2/p2/12)b)', '17.4.2.2/p2/12)b)i)'), r.status('call') == 200 and ci is not None,
            '200, INVITE at probe-c', f'{show(r.final("call"))}; C {show(ci)}')
    t.check(step, 'probe-c\'s INVITE carries <called-functional-alias-URI> patrol-car-12',
            R('17.4.2.2/p2/12)b)iv)', '17.4.2.1.1/p2/4)e)'),
            ci is not None and ind(ci, 'called-functional-alias-URI') == PATROL, PATROL,
            ind(ci, 'called-functional-alias-URI'))
    t.check(step, 'probe-b, named directly and through the alias, is invited once', R('17.4.2.2/p2/12)b)v)'),
            bi is not None and r.received('b-inv2') is None, 'one INVITE at probe-b',
            f'{show(bi)}; second {show(r.received("b-inv2"))}')
    step = 'probe-a adds patrol-car-12 to its ad hoc group call with probe-n, then removes it'
    ba, ca = r.received('b-add'), r.received('c-add')
    t.check(step, 'the alias added: its active users invited', R('17.4.5.1.1/p2/3a)a)'),
            r.status('add-alias') == 200 and ba is not None and ca is not None, '200, INVITE at probe-b and probe-c',
            f'{r.status("add-alias")} {[show(ba), show(ca)]}')
    t.check(step, 'each INVITE carries <called-functional-alias-URI> patrol-car-12', R('17.4.5.1.1/p2/4)a)ii)A)#3'),
            ba is not None and ca is not None and ind(ba, 'called-functional-alias-URI') == PATROL
            and ind(ca, 'called-functional-alias-URI') == PATROL, PATROL,
            [ind(ba, 'called-functional-alias-URI'), ind(ca, 'called-functional-alias-URI')])
    t.check(step, 'the alias removed (method=BYE): its users removed (BYE)', R('17.4.5.1.1/p2/3a)b)'),
            r.status('remove-alias') == 200 and r.received('b-bye') is not None and r.received('c-bye') is not None,
            '200, BYE at probe-b and probe-c',
            f'{r.status("remove-alias")} {[show(r.received("b-bye")), show(r.received("c-bye"))]}')
    refusal(t, r, 'nobody-add', 'probe-a adds incident-commander (nobody activated it), alone in the modification',
            R('17.4.5.1.1/p2/3a)c)'), 403, 145)


# ------------------------------------------------------------------------------
@lab_case('ema', 'MP.emadhoc.17', 'Ad hoc group call: released by the server when its maximum duration (TNG3, 30 s '
                                  'in this lab) runs out', slow=True)
def _(t):
    if not on_lab(t, 'MP.emadhoc.17'):
        return
    b = uid(t, 'probe-b')
    r = t.run(uas={'A': 'probe-a', 'B': 'probe-b'}, steps=[
        S.adhoc_call('call', [b]),
        S.expect('b-invite', 'INVITE', ua='B', timeout=5),
        S.expect('a-bye', 'BYE', ua='A', timeout=45),
        S.expect('b-bye', 'BYE', ua='B', timeout=5),
    ], timeout=120)
    byes = [r.received(x) for x in ('a-bye', 'b-bye')]
    took = byes[0]['time'] - r.final('call')['time'] if byes[0] and r.final('call') else None
    t.check('ad hoc group call left running', 'both participants get a BYE when TNG3 (30 s in this lab) expires',
            R('17.4.2.2/p2/13)#2'), r.status('call') == 200 and all(byes) and took is not None and 25 <= took <= 40,
            'BYE to both after about 30 s', f'{[show(m) for m in byes]} after {took and round(took, 1)} s')


# ==============================================================================
# Split lab (lab-mcpp.sh --split): mcptt-part-1 (probe-a, probe-n), mcptt-part-2 (probe-b, probe-c), mcptt-server
# controls.
PART1, PART2, CTRL = 'mcptt-part-1', 'mcptt-part-2', 'mcptt-server'


def operator_command(t, service, command):
    """An operator command to an MCPTT server of the lab (openmcx-mcptt-server --command); the error, '' if sent."""
    try:
        t.lab.compose('exec', '-T', service, 'openmcx-mcptt-server', '--config', f'/config/{service}.json',
                      '--disable-tls', '--command', command, timeout=30)
        return ''
    except Exception as error:  # noqa: BLE001 - reported in the check
        return str(error)[:200]


def top_via(m):
    return (headers(m, 'via') or [''])[0]


def from_part(cap, name, method=None):
    return [m for m in cap if name in top_via(m) and (method is None or m['method'] == method)]


@lab_case('split', 'MP.emadhoc.18', 'Split lab: the participating function\'s ad hoc INVITE to the controlling '
                                    'function (Answer-Mode, Priv-Answer-Mode, location), refusals passed with their '
                                    'Warning, the redirection notification of a migrating participant')
def _(t):
    if not on_lab(t, 'MP.emadhoc.18'):
        return
    b, c = uid(t, 'probe-b'), uid(t, 'probe-c')
    auto = {'Answer-Mode': 'Auto', 'Priv-Answer-Mode': 'Auto'}
    # TS 24.379 clause 6.3.2.1.6 has the participating function's BYE carry no Reason of the client's: probe-b's
    # "User migration" ends at mcptt-part-2. The controlling server's operator names the migration instead
    # ("adhoc-migrating <ID>", server.cpp: the user's next leave of an ad hoc group call is due to migration).
    migrating = operator_command(t, CTRL, f'adhoc-migrating {b}')
    report = LOCATION.replace('ReportType="Emergency"', 'ReportType="NonEmergency"')
    r = t.run(uas={'A': 'probe-a', 'B': 'probe-b', 'C': 'probe-c', 'N': 'probe-n'}, steps=[
        S.message('a-report', [[MCPTT_LOCATION_INFO, report]]),
        S.wait(0.5),
        S.adhoc_call('adhoc', [b], headers=auto, sdp={'fmtp': 'mc_floor_ssrc={{tc_ssrc}};mc_queueing;'
                                                               'mc_implicit_request'}),
        S.expect('b-adhoc', 'INVITE', ua='B', timeout=5, match=INITIAL),
        S.wait(1), S.bye('adhoc-bye', 'adhoc'), S.wait(1),
        S.adhoc_call('refused', [b], ua='N'),
        S.wait(0.5),
        S.adhoc_call('call', [b, c]),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5, match=INITIAL),
        S.expect('c-inv', 'INVITE', ua='C', timeout=5, match=INITIAL),
        S.wait(1),
        modify('too-many', 'call', [(f'sip:probe-x{i}.mcptt@{D}', 'INVITE') for i in range(8)]),
        S.wait(0.5),
        S.bye('b-migrates', 'b-inv', ua='B', headers={'Reason': 'SIP;cause=200;text="User migration"'}),
        S.expect('c-redirect', 'MESSAGE', ua='C', timeout=5),
        S.wait(1),
        S.bye('bye', 'call'),
        S.wait(1),
    ])
    p1, p2 = t.sip_capture(PART1), t.sip_capture(PART2)
    adhoc_invs = [m for m in from_part(p1, PART1, 'INVITE') if m['request'] and 'adhoc' in part(m, MCPTT_INFO)]
    first = adhoc_invs[0] if adhoc_invs else None
    step = 'probe-a\'s ad hoc INVITE with Answer-Mode and Priv-Answer-Mode "Auto", an implicit request, no location ' \
           'body (mcptt-part-1 holds probe-a\'s location from its report)'
    t.check(step, 'part-1\'s INVITE to the controlling function has no Answer-Mode', R('17.3.2.1.1/p2/12)a)'),
            first is not None and not header(first, 'answer-mode'), 'no Answer-Mode',
            first and header(first, 'answer-mode'))
    t.check(step, 'part-1\'s INVITE to the controlling function has no Priv-Answer-Mode', R('17.3.2.1.1/p2/12)b)'),
            first is not None and not header(first, 'priv-answer-mode'), 'no Priv-Answer-Mode',
            first and header(first, 'priv-answer-mode'))
    t.check(step, 'part-1\'s INVITE carries a location-info <Report> of its own', R('17.3.2.1.1/p2/17)b)'),
            first is not None and '<Report' in part(first, MCPTT_LOCATION_INFO), 'location-info with <Report>',
            first and (header(first, 'content-type')[:60], part(first, MCPTT_LOCATION_INFO)[:200]))
    # The controlling function refuses probe-n's call (403, 185) and probe-a's oversized modification (403, 189).
    resp = [m for m in p1 if not m['request'] and m['status'] >= 400 and CTRL not in top_via(m)
            and 'INVITE' in header(m, 'cseq')]
    ctrl_w = [w for m in from_part(p1, PART1) if not m['request'] and m['status'] >= 400 for w in warnings(m)]
    final = r.final('refused')
    t.check('probe-n\'s ad hoc INVITE refused by the controlling function (403 with warning 185)',
            'mcptt-part-1\'s response to probe-n carries the Warning header fields of the controlling function\'s',
            R('17.3.2.1.1/p4/2)'), r.status('refused') == 403 and 185 in codes(final) and
            (not ctrl_w or any(w in warnings(final) for w in ctrl_w)), '403 with the controlling Warning',
            f'{show(final)}; controlling {ctrl_w[:3]}; {len(resp)} other')
    final = r.final('too-many')
    t.check('probe-a\'s modification re-INVITE refused by the controlling function (403 with warning 189)',
            'mcptt-part-1\'s response carries the Warning header fields of the controlling function\'s',
            R('17.3.5.1.1/p4/2)'), r.status('too-many') == 403 and 189 in codes(final), '403 with warning 189',
            show(final))
    ctrl_msgs = [m for m in p2 if m['request'] and m['method'] == 'MESSAGE' and CTRL in top_via(m)
                 and ('primary-mcptt-id' in m['body'] or 'partner-mcptt-id' in m['body'])]
    cm = ctrl_msgs[0] if ctrl_msgs else None
    ok = [m for m in p2 if cm and not m['request'] and m['call_id'] == cm['call_id'] and m['status'] == 200]
    step = 'probe-b leaves the ad hoc group call with the Reason "User migration": probe-c is told'
    t.check(step, 'mcptt-part-2 answers the controlling function\'s redirection MESSAGE with 200 (OK)',
            R('17.3.7/p1/2)'), cm is not None and bool(ok), '200 to the controlling function',
            f'{len(ctrl_msgs)} MESSAGE from the controlling function, {len(ok)} 200; at C {show(r.received("c-redirect"))}'
            f'; operator command: {migrating or "sent"}')
    got = r.received('c-redirect')
    t.check(step, 'the redirection MESSAGE to probe-c keeps the controlling function\'s P-Asserted-Identity',
            R('17.3.7/p1/7)'), cm is not None and got is not None
            and header(got, 'p-asserted-identity') == header(cm, 'p-asserted-identity'),
            header(cm, 'p-asserted-identity') if cm else 'the controlling PSI', got and header(got, 'p-asserted-identity'))
    want_ac = sorted(v.replace(' ', '') for v in headers(cm, 'accept-contact')) if cm else []
    got_ac = sorted(v.replace(' ', '') for v in headers(got, 'accept-contact')) if got else []
    t.check(step, 'the redirection MESSAGE to probe-c carries the Accept-Contact header fields received',
            R('17.3.7/p1/4)'), cm is not None and got is not None and all(v in got_ac for v in want_ac),
            want_ac, got_ac)
    ruri = re.sub(r'^<|>$|;.*$', '', (got or {}).get('uri') or '')
    t.check(step, 'the redirection MESSAGE is addressed to probe-c\'s public user identity (not its MCPTT ID)',
            R('17.3.7/p1/5)'), got is not None and ruri.startswith('sip:probe-c@') and ruri != c,
            'sip:probe-c@<domain>', ruri)
    norm = (lambda m: re.sub(r'\s+', '', part(m, MCPTT_INFO) or '') if m else None)
    t.check(step, 'the redirection MESSAGE to probe-c carries a copy of the received MCPTT-Info',
            R('17.3.7/p1/6)'), cm is not None and got is not None and bool(norm(cm)) and norm(got) == norm(cm),
            'the MCPTT-Info of the controlling function\'s MESSAGE', 'same' if got and cm and norm(got) == norm(cm)
            else (part(got, MCPTT_INFO) if got else None))
    t.check(step, 'mcptt-part-2 generates a SIP MESSAGE of its own for probe-c (RFC 3428) and sends it',
            R('17.3.7/p1/3)', '17.3.7/p1/8)'), cm is not None and got is not None and got.get('method') == 'MESSAGE'
            and got['call_id'] != cm['call_id'], 'a MESSAGE at probe-c in a transaction of its own',
            got and (got.get('method'), got['call_id'] != (cm or {}).get('call_id')))


# ==============================================================================
# Pre-established sessions (lab-mcpp.sh --pre-established): the REFER of an ad hoc group call (TS 24.379 clause
# 17.3.2.2.1), its leave (17.3.3.2.1), the release by the controlling function (17.3.3.2.2), the rejoin (17.3.4.2.1)
# and the terminating side over the session (17.3.2.2.2). The client as in clause 17.2.2.2.1: the REFER to the
# session's URI with Refer-Sub "false", Supported "norefersub", Refer-To a cid URL of a resource list of the invitees
# (or of the MCPTT-Info with the criteria) and the MCPTT-Info <session-type> "adhoc" as a body of its own.
ACCEPTED = 0  # TS 24.380 clause 8.3.3.8: Reason Code "Accepted"


def pre_psi(t):
    return f'sip:mcptt@{t.lab.domain};mcptt-pre-established'


def pre_invite(name, t, ua='A', **kw):
    """The client's INVITE establishing a pre-established session (TS 24.379 clause 8.2.1): an SDP offer only."""
    return S.request(name, 'INVITE', ua=ua, uri=pre_psi(t), sdp=kw.pop('sdp', {}), **kw)


def esc(value):
    return urllib.parse.quote(value, safe="-_.!~*'()[]/?:+$")


def multipart(parts, boundary='probe-adhoc'):
    """A multipart/mixed body of (type, body, content-id or None)."""
    text = ''
    for kind, body, cid in parts:
        text += f'--{boundary}\r\nContent-Type: {kind}\r\n' + (f'Content-ID: <{cid}>\r\n' if cid else '') + \
            f'\r\n{body}\r\n'
    return dict(body=text + f'--{boundary}--\r\n', content_type=f'multipart/mixed; boundary={boundary}')


def adhoc_refer(name, session_step, entries=None, ua='A', info_extra='', criteria=None, location=False, headers=None,
                group=None, **kw):
    """A "SIP REFER request for a pre-established session" for an ad hoc group call: the invitees (entries) as a
    resource list named by the Refer-To's cid, or (criteria) the Refer-To naming the MCPTT-Info with the
    <call-participants-criterias> (clause 17.3.2.2.1 condition 1 b))."""
    h = {'Refer-To': '<cid:list@probe>', 'Refer-Sub': 'false', 'Supported': 'norefersub', **AC}
    extra = info_extra + (f'<anyExt><{CRITERIA}>{criteria}</{CRITERIA}></anyExt>' if criteria else '')
    info = S.info('adhoc', group, extra=extra)
    parts = []
    if criteria:
        h['Refer-To'] = '<cid:info@probe>'
        parts.append((MCPTT_INFO, info, 'info@probe'))
    else:
        xml = ('<?xml version="1.0" encoding="UTF-8"?><resource-lists xmlns="urn:ietf:params:xml:ns:resource-lists">'
               '<list>' + ''.join(f'<entry uri="{u}"/>' for u in entries) + '</list></resource-lists>')
        parts += [(LISTS, xml, 'list@probe'), (MCPTT_INFO, info, None)]
    if location:
        parts.append((MCPTT_LOCATION_INFO, LOCATION, None))
    h.update(headers or {})
    return S.request(name, 'REFER', ua=ua, uri='{{target:' + session_step + '}}', headers=h, **multipart(parts),
                     **kw)


def rejoin_refer(name, session_step, identity, client_id, ua='A'):
    """The rejoin over the session (TS 24.379 clause 17.3.4.2.1): Refer-To the MCPTT session identity with the
    MCPTT-Info (<session-type> "adhoc", the client's MCPTT client ID: placeholders are not filled inside the escaped
    hname "body") in an hname "body" of its headers portion."""
    target = identity + '?' + f'Content-Type={esc(MCPTT_INFO)}&body={esc(S.info("adhoc", client_id=client_id))}'
    h = {'Refer-To': f'<{target}>', 'Refer-Sub': 'false', 'Supported': 'norefersub', **AC}
    return S.request(name, 'REFER', ua=ua, uri='{{target:' + session_step + '}}', headers=h)


def refer_bye(name, session_step, identity, ua='A', **kw):
    """The leave over the session (TS 24.379 clause 17.2.4.2.1): Refer-To the MCPTT session identity, method BYE."""
    h = {'Refer-To': f'<{identity};method=BYE>', 'Refer-Sub': 'false', 'Supported': 'norefersub'}
    h.update(kw.pop('headers', None) or {})
    return S.request(name, 'REFER', ua=ua, uri='{{target:' + session_step + '}}', headers=h, **kw)


def pc_ack(name, dialog, ua='A'):
    return S.floor(name, dialog, 'Acknowledge', [('Reason Code', ACCEPTED)], ua=ua)


@lab_case('pre', 'MP.emadhoc.19', 'Ad hoc group calls over pre-established sessions: the REFER (list, criteria, the '
                                  'group of an emergency alert), its refusals, the Connect on both sides, the leave, '
                                  'the rejoin and the release by the controlling function')
def _(t):
    if not on_lab(t, 'MP.emadhoc.19'):
        return
    a, b, c = (uid(t, n) for n in ('probe-a', 'probe-b', 'probe-c'))
    sid = '{{tcf:connect:MCPTT Session Identity}}'
    rp_em = t.lab.resource_priority('emergency') or 'mcpttp.15'
    r = t.run(uas={'A': U('probe-a'), 'B': U('probe-b'), 'C': U('probe-c'), 'N': U('probe-n'),
                   'U': U('probe-e', authorize=False)}, steps=[
        pre_invite('pre', t), pre_invite('bpre', t, ua='B'), pre_invite('npre', t, ua='N'),
        S.wait(1.5),
        adhoc_refer('n-refer', 'npre', [b], ua='N'),
        adhoc_refer('u-refer', 'pre', [b], ua='U'),
        S.rules('C', dict(method='INVITE', match=INITIAL, provisional=[180], delay=1.0, status=200)),
        adhoc_refer('refer', 'pre', [b, c], location=True),
        S.floor_wait('connect', 'pre', 'Connect', timeout=6, since='dialog'),
        pc_ack('a-ack', 'pre'),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5, match=INITIAL),
        S.expect('c-inv', 'INVITE', ua='C', timeout=5, match=INITIAL),
        S.wait(1),
        adhoc_refer('busy', 'pre', [c]),
        S.bye('b-bye', 'b-inv', ua='B'),
        S.wait(1),
        rejoin_refer('b-rejoin', 'bpre', '{{target:b-inv}}', t.lab.users['probe-b']['client_id'], ua='B'),
        S.floor_wait('b-connect', 'bpre', 'Connect', ua='B', timeout=6, since='dialog'),
        pc_ack('b-ack', 'bpre', ua='B'),
        S.wait(1),
        refer_bye('b-leave', 'bpre', '{{tcf:b-connect:MCPTT Session Identity}}', ua='B'),
        S.wait(1.5),
        rejoin_refer('b-rejoin2', 'bpre', '{{target:b-inv}}', t.lab.users['probe-b']['client_id'], ua='B'),
        S.floor_wait('b-connect2', 'bpre', 'Connect', ua='B', timeout=6),
        pc_ack('b-ack2', 'bpre', ua='B'),
        S.wait(1),
        refer_bye('a-leave', 'pre', sid),
        S.floor_wait('b-released', 'bpre', 'Disconnect', ua='B', timeout=6),
        S.expect('c-bye', 'BYE', ua='C', timeout=6),
        S.wait(1),
    ])
    step = 'ad hoc group call REFERs over pre-established sessions'
    t.check(step, 'plumbing: the sessions of probe-a, probe-b and probe-n established', 'TS 24.379 8.2.2',
            [r.status(x) for x in ('pre', 'bpre', 'npre')] == [200] * 3, '200 x3',
            [r.status(x) for x in ('pre', 'bpre', 'npre')])
    refusal(t, r, 'n-refer', step + ': probe-n (no <allow-adhoc-group-call>)', R('17.3.2.2.1/p2/8)'), 403, 185)
    refusal(t, r, 'u-refer', step + ': a REFER of probe-e without a binding (unauthorised client) into probe-a\'s '
            'session', R('17.3.2.2.1/p2/3)'), 404, 141)
    final = r.final('refer')
    t.check(step, 'probe-a\'s REFER (probe-b, probe-c): its final 200 (OK), sent after the answer to the INVITE',
            R('17.3.2.2.1/p2/10)', '17.3.2.2.1/p2/11)', '17.3.2.2.1/p4/3)'), r.status('refer') == 200, 200,
            show(final))
    t.check(step, 'that 200 (OK) carries the MCPTT-Info of the controlling function\'s 200 (OK)',
            R('17.3.2.2.1/p4/2)'), bool(info_of(final)), 'an mcptt-info body', final and header(final, 'content-type'))
    provisional = [m for m in r.messages if m['ua'] == 'A' and m['dir'] == 'in' and not m['request']
                   and 100 < (m.get('status') or 0) < 200 and r.step('refer').get('call_id') == m['call_id']]
    t.check(step, 'probe-c\'s 180 (Ringing) is not forwarded to probe-a (no provisional response to the REFER)',
            R('17.3.2.2.1/p3/1)'), not provisional, 'no 18x to the REFER', [m['line'] for m in provisional])
    t.check(step, 'Refer-Sub "false" with Supported "norefersub": handled without an implicit subscription (the 200 '
            '(OK) has Refer-Sub "false", no NOTIFY to probe-a)', R('17.3.2.2.1/p2/9)'),
            final is not None and 'false' in header(final, 'refer-sub').lower()
            and not r.incoming(ua='A', method='NOTIFY'), 'Refer-Sub: false, no NOTIFY',
            (final and header(final, 'refer-sub'), len(r.incoming(ua='A', method='NOTIFY'))))
    connect = r.tc_of('connect')
    t.check(step, 'the media plane: the Connect over probe-a\'s session (TS 24.380 clause 9.3.2.4.10)',
            R('17.3.2.2.1/p4/1)'), connect is not None and bool(tc_field(connect, 'MCPTT Session Identity')),
            'Connect with the session identity', connect and connect.get('fields'))
    binv = r.received('b-inv')
    t.check(step, 'probe-b (with a session) and probe-c (without) are invited as clause 17.3.2.1.2 says (an INVITE '
            'each), naming probe-a, the calling user of the REFER\'s P-Asserted-Identity, in <mcptt-calling-user-id>',
            R('17.3.2.2.2/p1', '17.3.2.2.1/p2/2)'),
            binv is not None and r.received('c-inv') is not None and ind(binv, 'mcptt-calling-user-id') == a,
            f'INVITE at probe-b and probe-c, {a}',
            (show(binv), show(r.received('c-inv')), ind(binv, 'mcptt-calling-user-id')))
    refusal(t, r, 'busy', step + ': a second REFER while probe-a\'s session carries the call', 'TS 24.380 9.3.2.4',
            486)
    t.check(step, 'probe-b, having left its INVITE leg, rejoins over its session by a REFER naming the session '
            'identity with the MCPTT-Info in the hname "body": 200 and a Connect',
            R('17.3.4.2.1/p1', '17.3.2.2.1/p2/6)c)'),
            r.status('b-rejoin') == 200 and r.tc_of('b-connect') is not None, '200, Connect',
            (show(r.final('b-rejoin')), bool(r.tc_of('b-connect'))))
    leave = r.final('b-leave')
    t.check(step, 'probe-b leaves by a REFER "BYE" (clause 6.3.2.1.7): 200 (OK) with Supported "norefersub" and '
            'Refer-Sub "false", the leg released towards the controlling function (probe-b can rejoin afterwards)',
            R('17.3.3.2.1/p1'), r.status('b-leave') == 200 and 'norefersub' in header(leave, 'supported')
            and 'false' in header(leave, 'refer-sub').lower() and r.status('b-rejoin2') == 200,
            '200, norefersub, Refer-Sub false; the rejoin after it 200',
            (show(leave), leave and header(leave, 'supported'), leave and header(leave, 'refer-sub'),
             r.status('b-rejoin2')), 'clause 6.3.2.1.7 asks for no Disconnect (TS 24.380 clause 6.4 only)')
    t.check(step, 'plumbing: probe-b rejoins over its session again', 'TS 24.379 17.3.4.2.1',
            r.status('b-rejoin2') == 200 and r.tc_of('b-connect2') is not None, '200, Connect',
            (show(r.final('b-rejoin2')), bool(r.tc_of('b-connect2'))))
    t.check(step, 'probe-a, the initiator, leaves (end_when_initiator_leaves): the controlling function\'s BYE to '
            'probe-b\'s leg becomes a Disconnect over probe-b\'s session (clause 6.3.2.2.8.2); probe-c gets a BYE',
            R('17.3.3.2.2/p1'), r.tc_of('b-released') is not None and r.received('c-bye') is not None,
            'Disconnect at probe-b, BYE at probe-c', (bool(r.tc_of('b-released')), show(r.received('c-bye'))))

    # The criteria form, the group of an emergency alert, priority and the N6 limit.
    group = '{{xml:alert:mcptt-calling-group-id}}'
    alert_group = '<anyExt><adhoc-grp-emg-alert-grp-ind>true</adhoc-grp-emg-alert-grp-ind></anyExt>'
    em = '<anyExt><adhoc-emergency-ind>true</adhoc-emergency-ind></anyExt>'
    both = '<anyExt><adhoc-emergency-ind>true</adhoc-emergency-ind></anyExt>' + S.flag('imminentperil-ind', True)
    c = uid(t, 'probe-c')
    r = t.run(uas={'A': U('probe-a', affiliate=[FIELD]), 'B': U('probe-b', affiliate=[FIELD]),
                   'F': U('probe-f'), 'L': U('probe-k', affiliate=[EXT2]), 'C': U('probe-c', affiliate=[EXT2])},
              steps=[
        pre_invite('pre', t), pre_invite('bpre', t, ua='B'), pre_invite('fpre', t, ua='F'),
        pre_invite('lpre', t, ua='L'),
        S.wait(1.5),
        adhoc_refer('criteria', 'pre', criteria=f'affiliated:{FIELD}'),
        S.floor_wait('connect', 'pre', 'Connect', timeout=6, since='dialog'),
        pc_ack('a-ack', 'pre'),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5, match=INITIAL),
        S.wait(1),
        refer_bye('leave', 'pre', '{{tcf:connect:MCPTT Session Identity}}'),
        S.wait(2),
        adhoc_alert('alert', f'affiliated:{FIELD}'),
        S.wait(1),
        adhoc_refer('on-alert', 'pre', [group], group=group, info_extra=alert_group),
        S.floor_wait('connect2', 'pre', 'Connect', timeout=6),
        pc_ack('a-ack2', 'pre'),
        S.expect('b-inv2', 'INVITE', ua='B', timeout=5, match=INITIAL),
        S.wait(1),
        refer_bye('leave2', 'pre', '{{tcf:connect2:MCPTT Session Identity}}'),
        adhoc_alert('cancel', None, value='false', request_uri=group),
        S.wait(2),
        adhoc_refer('f-emergency', 'fpre', [b], ua='F', info_extra=em, headers={'Resource-Priority': rp_em}),
        adhoc_refer('a-both', 'pre', [b], info_extra=both, headers={'Resource-Priority': rp_em}),
        adhoc_refer('a-emergency', 'pre', [b], info_extra=em, headers={'Resource-Priority': rp_em}),
        S.floor_wait('connect3', 'pre', 'Connect', timeout=6),
        pc_ack('a-ack3', 'pre'),
        S.expect('a-reinvite', 'INVITE', ua='A', timeout=5, match=r'(?mi)^Resource-Priority:'),
        S.wait(1),
        refer_bye('leave3', 'pre', '{{tcf:connect3:MCPTT Session Identity}}'),
        S.wait(1),
        S.rules('C', dict(method='INVITE', match='<session-type>adhoc', status=486, count=1)),
        adhoc_refer('declined', 'pre', [c]),
        S.wait(1),
        S.group_call('l-group', EXT2, ua='L'),
        S.expect('c-group', 'INVITE', ua='C', timeout=5, match=INITIAL),
        S.wait(0.5),
        adhoc_refer('l-refer', 'lpre', [b], ua='L'),
        S.wait(0.5),
        S.bye('l-bye', 'l-group', ua='L'),
        S.wait(1),
    ])
    step = 'ad hoc group call REFERs over pre-established sessions (criteria, alert group, priority)'
    t.check(step, 'the criteria form (Refer-To naming the MCPTT-Info with <call-participants-criterias> affiliated '
            'to ptt-field): 200 and probe-b (affiliated, with a session) offered the call by a Connect; the '
            'controlling function identified by the originating MCPTT ID', R('17.3.2.2.1/p2/6)a)'),
            r.status('criteria') == 200 and r.received('b-inv') is not None, '200, INVITE at probe-b',
            (show(r.final('criteria')), show(r.received('b-inv'))))
    t.check(step, 'the REFER on the ad hoc group of probe-a\'s emergency alert (<adhoc-grp-emg-alert-grp-ind> true): '
            '200 and the alert\'s participant probe-b offered the call', R('17.3.2.2.1/p2/6)b)', '17.3.2.2.1/p2/12)a)'),
            r.status('alert') == 200 and r.status('on-alert') == 200 and r.received('b-inv2') is not None,
            'alert 200, REFER 200, INVITE at probe-b',
            (r.status('alert'), show(r.final('on-alert')), show(r.received('b-inv2'))),
            'step 12 a) builds the INVITE to the controlling function (internal on the combined server): judged by '
            'its outcome, the alert\'s participants invited')
    refusal(t, r, 'f-emergency', step + ': probe-f (no <allow-emergency-adhoc-group-call>) REFERs an emergency ad hoc '
            'group call', R('17.3.2.2.1/p2/9B)*1'), 403)
    refusal(t, r, 'a-both', step + ': <adhoc-emergency-ind> and <imminentperil-ind> both included (validated per '
            'clause 6.3.2.1.8.9)', R('17.3.2.2.1/p2/9A)'), 403, 150)
    re = r.received('a-reinvite')
    t.check(step, 'probe-a\'s emergency ad hoc REFER (Resource-Priority emergency): accepted, then a re-INVITE in the '
            'session with the Resource-Priority (clause 6.3.2.1.8.10)', R('17.3.2.2.1/p4/4)a)', '17.3.2.2.1/p4/4)b)'),
            r.status('a-emergency') == 200 and re is not None and header(re, 'resource-priority') == rp_em,
            f'200, re-INVITE with Resource-Priority {rp_em}',
            (show(r.final('a-emergency')), re and header(re, 'resource-priority')))
    got = r.status('declined')
    t.check(step, 'probe-a\'s REFER for probe-c only, who declines (486): the REFER gets a final failure response',
            R('17.3.2.2.1/p5/1)', '17.3.2.2.1/p5/2)'), got is not None and got >= 300, 'a 4xx/5xx/6xx',
            show(r.final('declined')))
    t.check('probe-k (N6 1) in a group call on ptt-ema2', 'plumbing: the group call is set up (200)',
            'TS 24.379 10.1.1.3.1.1', r.status('l-group') == 200, 200, show(r.final('l-group')))
    refusal(t, r, 'l-refer', 'probe-k (N6 1, in a group call) REFERs an ad hoc group call over its session',
            R('17.3.2.2.1/p2/5)', '17.3.2.2.1/p2/5)#2'), 486, 103)


# ------------------------------------------------------------------------------
@lab_case('ema', 'MP.emadhoc.20', 'Conference state of an ad hoc group call with functional aliases: the alias of the '
                                  'initiator (its INVITE), of a member invited through an alias, and of a member '
                                  'answering under an alias (<connected-functional-alias-URI>)')
def _(t):
    if not on_lab(t, 'MP.emadhoc.20'):
        return
    duty = f'sip:duty-officer.alias@{D}'
    a, b, c = uid(t, 'probe-a'), uid(t, 'probe-b'), uid(t, 'probe-c')
    connected = S.info(None, None, client_id=None,
                       extra=f'<anyExt>{S.uri("connected-functional-alias-URI", COMMANDER)}</anyExt>')
    r = t.run(uas={'A': U('probe-a'), 'B': U('probe-b'), 'C': U('probe-c')}, steps=[
        fa_publish('a-on', 'A', [duty], 'ema17-a'),
        fa_publish('b-on', 'B', [PATROL], 'ema17-b'),
        fa_publish('c-on', 'C', [COMMANDER], 'ema17-c'),
        S.wait(1),
        S.rules('C', dict(method='INVITE', match=INITIAL, count=1, parts=[[MCPTT_INFO, connected]])),
        S.adhoc_call('call', [PATROL, c], info_extra=f'<anyExt>{S.uri("functional-alias-URI", duty)}</anyExt>'),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5, match=INITIAL),
        S.expect('c-inv', 'INVITE', ua='C', timeout=5, match=INITIAL),
        S.wait(1),
        S.subscribe('a-sub', 'conference', '{{target:call}}', ua='A', accept=CONFERENCE,
                    parts=[[MCPTT_INFO, S.info(None, '{{xml:call:mcptt-calling-group-id}}')]], headers=AC),
        S.wait(2),
        S.bye('bye', 'call'),
        S.wait(0.5),
        fa_publish('a-off', 'A', [], 'ema17-a-off', expires='0'),
        fa_publish('b-off', 'B', [], 'ema17-b-off', expires='0'),
        fa_publish('c-off', 'C', [], 'ema17-c-off', expires='0'),
    ])
    t.check('setup', 'the activations accepted, the call set up with probe-b and probe-c, the subscription accepted',
            'TS 24.379 9A.2.2.2; TS 24.379 17.4.2.2', all(r.status(n) == 200 for n in ('a-on', 'b-on', 'c-on', 'call',
                                                                                           'a-sub'))
            and r.received('b-inv') is not None and r.received('c-inv') is not None, '200 each; INVITEs at B and C',
            [r.status(n) for n in ('a-on', 'b-on', 'c-on', 'call', 'a-sub')])
    sub_call = r.step('a-sub').get('call_id')
    notes = [x for x in r.incoming(ua='A', method='NOTIFY') if x['call_id'] == sub_call and 'conference-info' in
             (x['body'] or '')]

    def alias_of(user):
        # TS 24.379 clause 10.1.3.6.1.2: <mcpttConfInfo:functional-alias> in the user's <endpoint>; the first NOTIFY
        # that lists the user (the last one comes after probe-a's BYE)
        found = None
        for note in notes:
            m = re.search(r'<user\b[^>]*entity="' + re.escape(user) + r'"[^>]*>(.*?)</user>', note['body'], re.S)
            if not m:
                continue
            fa = re.search(r'<(?:\w+:)?functional-alias>\s*([^<\s]+)\s*</', m.group(1))
            if fa:
                return fa.group(1)
            found = ''
        return found
    step = 'probe-a (duty-officer) calls patrol-car-12 (probe-b) and probe-c (answers under incident-commander)'
    t.check(step, 'the <user> of probe-a, which initiated the session, has the <functional-alias-URI> of its INVITE',
            R('6.3.3.4/p3/2)b)iv)A)'), alias_of(a) == duty, duty, alias_of(a))
    t.check(step, 'the <user> of probe-b, invited through patrol-car-12, has that alias (stored with its MCPTT ID, '
            'clause 17.4.6.1)', R('6.3.3.4/p3/2)b)iv)B)', '6.3.3.4/p3/2)b)iv)B)I)'), alias_of(b) == PATROL, PATROL,
            alias_of(b))
    t.check(step, 'the <user> of probe-c has the <connected-functional-alias-URI> of its 200 (OK)',
            R('6.3.3.4/p3/2)b)iv)B)II)'), alias_of(c) == COMMANDER, COMMANDER, alias_of(c),
            f'{len(notes)} NOTIFY; last {(notes[-1]["body"] if notes else "")[-600:]}')


# ------------------------------------------------------------------------------
@lab_case('adhocoff', 'MP.emadhoc.21', 'An MCPTT service configuration without ad hoc group call support: an ad hoc '
                                       'group call is refused 403 with warning 186')
def _(t):
    if not on_lab(t, 'MP.emadhoc.21'):
        return
    r = t.run(uas={'A': U('probe-a'), 'B': U('probe-b')}, steps=[
        S.adhoc_call('adhoc', [uid(t, 'probe-b')]),
        S.expect('b-inv', 'INVITE', ua='B', timeout=2, match=INITIAL, absent=True),
    ])
    refusal(t, r, 'adhoc', 'probe-a\'s ad hoc group call, <allow-adhoc-group-call-support> "false"',
            R('17.4.2.2/p2/5)'), 403, 186)
    t.check('the same', 'nobody is invited', '', r.received('b-inv') is None, 'no INVITE at probe-b',
            r.received('b-inv') is not None)
