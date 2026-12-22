#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Active MCPTT server probe, family mgmt (docs/mcptt/server-triage/mgmt.csv of the suite): TS 24.379 clauses 9
(affiliation), 9A (functional aliases), 13 (location), 16 (regroup) and 18 (emergency remote floor request trigger).
The cases MP.mgmt.1-15 port the MCVideo cases MV.mgmt.1-15 (mcv_cases_mgmt.py) and MP.mgmt.16 the N2 part of
MV.group.14; MP.mgmt.17-21 are MCPTT-only. Edited by the mgmt family only; API in mcv_probe.py and MCP_PROBE.md.

Lab facts the cases rely on (lab-mcpp/generated, mcv_lab.py --service mcptt): mcptt.location max_age_ms 4000 and
wait_ms 4000, the emergency alert area "hazard" (48.047..48.053 N, 2.047..2.053 E) and the group area of
sip:operations@mcx.test (48.017..48.023 N, 2.017..2.023 E); client-c shares its location only with bob; the functional
aliases duty-officer (max 1 activation, take-over allowed), patrol-car-12 (max 2) and incident-commander (max 1) list
probe-a, -b and -c, not probe-n; operations-north forbids the de-affiliation of a user who activated
incident-commander (<forbidden-deaffiliation-FAs>); probe-n has no MCPTT right of these clauses (no regroup, binding,
alias query, location, affiliation of others, remote floor trigger). The extra users of mcv_lab.MCPTT_EXT_USERS:
probe-l (slot 7, MaxAffiliationsN2 3) and probe-i (slot 11, ImplicitAffiliations ptt-ext, -ext2, -ext3,
MaxAffiliationsN2 2), members of the extra groups ptt-ext, ptt-ext2, ptt-ext3 and ptt-extchat (chat).
"""

import datetime
import math
import re

from mcv_lab import MCPTT_EXT_USERS
from mcv_probe import LISTS, MCPTT_INFO, MCPTT_LOCATION_INFO, PIDF, S, case, header, mc_warnings, part, parts, ref, \
    xml_all, xml_attr, xml_text

V = '24.379@19.7.0:'
D = 'mcx.test'
INFO = MCPTT_INFO
LOCATION_INFO = MCPTT_LOCATION_INFO
LOC_NS = 'urn:3gpp:ns:mcpttLocationInfo:1.0'
CONFIGURATION = (f'<?xml version="1.0"?><location-info xmlns="{LOC_NS}">'
                 '<Configuration ConfigScope="Full"><NonEmergencyLocationInformation><ServingEcgi/>'
                 '<minimumIntervalLength>10</minimumIntervalLength></NonEmergencyLocationInformation>'
                 '<TriggeringCriteria/></Configuration></location-info>')
# Two trigger criteria without TriggerId (TS 24.379 clause 13.2.2A step 7 a)).
CONFIG_NO_IDS = (f'<?xml version="1.0"?><location-info xmlns="{LOC_NS}">'
                 '<Configuration ConfigScope="Full"><NonEmergencyLocationInformation><ServingEcgi/>'
                 '<minimumIntervalLength>10</minimumIntervalLength></NonEmergencyLocationInformation>'
                 '<TriggeringCriteria><PeriodicReport>61</PeriodicReport><TravelledDistance>517</TravelledDistance>'
                 '</TriggeringCriteria></Configuration></location-info>')
AC = ['*;+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mcptt";require;explicit',
      '*;+g.3gpp.mcptt;require;explicit']
FA_NS = 'urn:3gpp:ns:mcpttPresInfoFA:1.0'
AFF_NS = 'urn:3gpp:ns:mcpttPresInfo:1.0'
FILTER = 'application/simple-filter+xml'
REGROUP = 'application/vnd.3gpp.mcptt-regroup+xml'
COMMAND = 'application/vnd.3gpp.mcptt-affiliation-command+xml'
FIELD, CHAT, CLOSED, OPS = (f'sip:ptt-field@{D}', f'sip:ptt-chat@{D}', f'sip:ptt-closed@{D}', f'sip:operations@{D}')
NORTH = f'sip:operations-north@{D}'
PRECONF = f'sip:operations-preconf@{D}'
# the preconfigured group document with ptt-field's priority policy (mcv_lab.py MCPTT_PRECONF_GROUPS)
PTT_PRECONF = f'sip:ptt-preconf@{D}'
EXT, EXT2, EXT3, EXTCHAT = (f'sip:{g}@{D}' for g in ('ptt-ext', 'ptt-ext2', 'ptt-ext3', 'ptt-extchat'))
CONTROL, PATROL = f'sip:duty-officer.alias@{D}', f'sip:patrol-car-12.alias@{D}'
COMMANDER = f'sip:incident-commander.alias@{D}'
TRIGGER = 'emergency-remote-floor-request-trigger'


def R(*items):
    """The dashboard ref of TS 24.379 rows given as 'clause/item' paths."""
    return ref(*[V + i for i in items])


def U(user, **kw):
    """A UA spec of an extra user (MCPTT_EXT_USERS) in its own crafted-UA slot."""
    return dict(user=user, slot=MCPTT_EXT_USERS[user][0], **kw)


# ------------------------------------------------------------------------------
# Bodies
def coded(lat, lon):
    """TS 23.032 clause 6.1 codes of a point (as the server's encode_latitude / encode_longitude)."""
    return int(math.floor(abs(lat) * 8388608.0 / 90)), int(math.floor(lon * 16777216.0 / 360)) & 0xffffff


def report(lat, lon, trigger=None, kind='NonEmergency'):
    la, lo = coded(lat, lon)
    tid = f'<TriggerId>{trigger}</TriggerId>' if trigger else ''
    return (f'<?xml version="1.0"?><location-info xmlns="{LOC_NS}"><Report ReportType="{kind}">{tid}<CurrentLocation>'
            f'<CurrentCoordinate><longitude type="Normal"><threebytes>{lo}</threebytes></longitude>'
            f'<latitude type="Normal"><threebytes>{la}</threebytes></latitude></CurrentCoordinate></CurrentLocation>'
            '</Report></location-info>')


def loc_request(request_id, refresh=False):
    return (f'<?xml version="1.0"?><location-info xmlns="{LOC_NS}"><Request RequestId="{request_id}"'
            + (' refresh="true"' if refresh else '') + '/></location-info>')


def info(uri=None, client='{{client_id}}', ext='', **elements):
    """An mcptt-info with <mcptt-request-uri> (uri), the client ID and <anyExt> (ext)."""
    return S.info(None, uri, client_id=client, extra=f'<anyExt>{ext}</anyExt>' if ext else '', **elements)


def req_type(value):
    return f'<req-type><mcpttString>{value}</mcpttString></req-type>'


# TS 24.379 annex F.1.3: MCPTT carries "functional-alias-status-determination" in <request-type> (plain), unlike
# MCVideo's <req-type>; "fa-user-status-determination" is a <req-type> in both.
FA_STATUS = '<request-type>functional-alias-status-determination</request-type>'


def aff_pidf(entity, client, groups, pid='mgmt-pid'):
    return (f'<?xml version="1.0"?><presence xmlns="urn:ietf:params:xml:ns:pidf" xmlns:mc="{AFF_NS}" entity="{entity}">'
            f'<tuple id="{client}"><status>' + ''.join(f'<mc:affiliation group="{g}"/>' for g in groups)
            + f'</status></tuple><mc:p-id>{pid}</mc:p-id></presence>')


def fa_pidf(entity, client, aliases, pid, take_over=False):
    return (f'<?xml version="1.0"?><presence xmlns="urn:ietf:params:xml:ns:pidf" xmlns:fa="{FA_NS}" entity="{entity}">'
            f'<tuple id="{client}"><status>'
            + ''.join(f'<fa:functionalAlias functionalAliasID="{a}"/>' for a in aliases)
            + ('<fa:take-over>true</fa:take-over>' if take_over else '')
            + f'</status></tuple><fa:p-id-fa>{pid}</fa:p-id-fa></presence>')


def gdd_filter():
    return ('<?xml version="1.0"?><filter-set xmlns="urn:ietf:params:xml:ns:simple-filter"><ns-bindings>'
            '<ns-binding prefix="pidf" urn="urn:ietf:params:xml:ns:pidf"/>'
            f'<ns-binding prefix="mcpttPI10" urn="{AFF_NS}"/></ns-bindings><filter id="gdd"><what>'
            '<include>//pidf:presence/pidf:groupStatus/@pidf:ModifiedBy</include>'
            '<include>//pidf:presence/pidf:additionalData/@pidf:groupCallOngoing</include>'
            '<include>//pidf:presence/pidf:tuple/pidf:status/pidf:affiliation/@pidf:client[@pidf:status="affiliated"]'
            '</include></what></filter></filter-set>')


def regroup_xml(action, uri, preconfigured=None, groups=(), users=()):
    out = ('<?xml version="1.0"?><mcpttregroup xmlns="urn:3gpp:ns:preconfiguredRegroup:1.0"><mcpttregroup-Params>'
           '<preconfig-group-id>' + (f'<preconfigured-group>{preconfigured}</preconfigured-group>' if preconfigured
                                     else '') + '</preconfig-group-id>'
           f'<mcptt-regroup-uri><mcptt-regroup-uri>{uri}</mcptt-regroup-uri></mcptt-regroup-uri>')
    if groups:
        out += '<groups-for-regroup>' + ''.join(f'<group>{g}</group>' for g in groups) + '</groups-for-regroup>'
    if users:
        out += '<users-for-regroup>' + ''.join(f'<user>{u}</user>' for u in users) + '</users-for-regroup>'
    return out + f'<regroup-action>{action}</regroup-action></mcpttregroup-Params></mcpttregroup>'


def binding_info(ind=None, bind=None, unbind=None):
    ext = '<request-type>fa-group-binding-req</request-type>'
    if ind is not None:
        ext += f'<binding-ind>{ind}</binding-ind>'
    if bind:
        ext += f'<binding-fa-uri>{bind}</binding-fa-uri>'
    if unbind:
        ext += f'<unbinding-fa-uri>{unbind}</unbinding-fa-uri>'
    return info(ext=ext)


def msg(name, parts_, ua='A', accept=True, **kw):
    headers = dict(kw.pop('headers', {}) or {})
    if accept:
        headers.setdefault('Accept-Contact', AC)
    return S.message(name, parts_, ua=ua, headers=headers, **kw)


def warned(r, step, code):
    return any(c == code for c, _ in mc_warnings(r.final(step)))


def outcome(r, step):
    return f'{r.status(step)} {mc_warnings(r.final(step))}'


def notifies(r, ua, step):
    """The NOTIFY requests a UA received in the dialog of its SUBSCRIBE step, in order."""
    call_id = r.step(step).get('call_id')
    return [m for m in r.incoming(ua=ua, method='NOTIFY') if m['call_id'] == call_id]


def affiliations(m):
    """{group: (status, tuple id)} of an affiliation NOTIFY."""
    out = {}
    for t in xml_all((m or {}).get('body', ''), 'tuple'):
        for a in t.iter():
            if a.tag.endswith('}affiliation'):
                out[a.get('group')] = (a.get('status'), t.get('id'))
    return out


def fa_entries(m):
    """[(functionalAliasID or user, status, expires)] of a functional alias NOTIFY."""
    return [(e.get('functionalAliasID') or e.get('user'), e.get('status'), e.get('expires'))
            for e in xml_all((m or {}).get('body', ''), 'functionalAlias')]


def own(groups, pid):
    """The parts of an own affiliation PUBLISH."""
    return [[INFO, info('{{mcptt_id}}')], [PIDF, aff_pidf('{{mcptt_id}}', '{{client_id}}', groups, pid)]]


def fa_publish(name, aliases, pid, ua='A', expires='4294967295', entity='{{mcptt_id}}', served='{{mcptt_id}}', **kw):
    return S.publish(name, 'presence', [[INFO, info(served)], [PIDF, fa_pidf(entity, '{{client_id}}', aliases, pid)]],
                     ua=ua, expires=expires, **kw)


def unsub(name, dialog, ua='A'):
    return S.request(name, 'SUBSCRIBE', dialog=dialog, ua=ua, headers={'Event': 'presence', 'Expires': '0'})


# ------------------------------------------------------------------------------
@case('MP.mgmt.1', 'Location configuration and request without a target list: 403 with warning 192')
def _(t):
    b = t.lab.mcptt_id('probe-b')
    r = t.run(uas={'A': 'probe-a'}, steps=[
        S.message('no-list', [[LOCATION_INFO, CONFIGURATION]]),
        S.message('with-list', [[LOCATION_INFO, CONFIGURATION], [LISTS, S.lists([b])]]),
        S.message('request-no-list', [[LOCATION_INFO, loc_request('mgmt1')]]),
    ])
    t.check('configuration request without application/resource-lists+xml', 'refused with 403 and warning 192',
            R('13.2.2A/p1/4)'), r.status('no-list') == 403 and warned(r, 'no-list', 192),
            '403, 192 invalid location request target client list', outcome(r, 'no-list'))
    t.check('configuration request with a target list (authorised requester)', 'accepted with 200 (OK)',
            'TS 24.379 13.2.2A', r.status('with-list') == 200, 200, r.status('with-list'))
    t.check('location information request without application/resource-lists+xml (and no functional alias)',
            'refused with 403 and warning 192', R('13.2.3.2/p1/4)'),
            r.status('request-no-list') == 403 and warned(r, 'request-no-list', 192),
            '403, 192 invalid location request target client list', outcome(r, 'request-no-list'))


@case('MP.mgmt.2', 'Location and binding requests of a public user identity without an MCPTT ID binding: 404 '
                   'warning 141')
def _(t):
    b = t.lab.mcptt_id('probe-b')
    r = t.run(uas={'A': {'user': 'probe-a', 'authorize': False}}, steps=[
        S.message('config', [[LOCATION_INFO, CONFIGURATION], [LISTS, S.lists([b])]]),
        S.message('request', [[LOCATION_INFO, loc_request('mgmt2')], [LISTS, S.lists([b])]]),
        msg('binding', [[INFO, binding_info('true', bind=PATROL)], [LISTS, S.lists([FIELD])]]),
    ])
    for step, row, what in (('config', '13.2.2A/p1/3)', 'location reporting configuration request'),
                            ('request', '13.2.3.2/p1/3)', 'location information request'),
                            ('binding', '9A.4.2.2.2/p1/3)', 'functional alias binding request')):
        t.check(f'{what} from a registered user that is not authorised for MCPTT (no binding)',
                'refused with 404 and warning 141', R(row), r.status(step) == 404 and warned(r, step, 141),
                '404, 141 user unknown to the participating function', outcome(r, step))


@case('MP.mgmt.3', 'Location configuration for several clients: one TriggerId per criterion for all, a target not '
                   'sharing its location is ignored, the configuration is stored')
def _(t):
    b, c = t.lab.mcptt_id('probe-b'), t.lab.mcptt_id('probe-c')
    carol = t.lab.mcptt_id('client-c')
    match = r'<PeriodicReport[^>]*>61<'
    r = t.run(uas={'A': 'probe-a', 'B': 'probe-b', 'C': 'probe-c'}, steps=[
        S.message('config', [[LOCATION_INFO, CONFIG_NO_IDS], [LISTS, S.lists([b, c, carol])]]),
        S.expect('at-b', 'MESSAGE', ua='B', match=match, timeout=8),
        S.expect('at-c', 'MESSAGE', ua='C', match=match, timeout=8),
        S.wait(3),
    ])
    t.check('configuration request for probe-b, probe-c and client-c', 'accepted with 200 (OK)', 'TS 24.379 13.2.2A',
            r.status('config') == 200, 200, r.status('config'))
    ids = {}
    for who, step in (('B', 'at-b'), ('C', 'at-c')):
        body = part(r.received(step), LOCATION_INFO)
        ids[who] = (xml_attr(body, 'PeriodicReport', 'TriggerId'), xml_attr(body, 'TravelledDistance', 'TriggerId'))
    same = ids['B'] == ids['C'] and all(ids['B'])
    distinct = ids['B'][0] != ids['B'][1]
    t.check('the configuration sent to probe-b and to probe-c', 'each trigger criterion has a TriggerId, the same for '
            'both clients, different for the two criteria', R('13.2.2A/p1/7)a)'),
            bool(r.received('at-b') and r.received('at-c') and same and distinct),
            'PeriodicReport and TravelledDistance with one TriggerId each, equal at B and C, not equal to each other',
            f'B {ids["B"]} C {ids["C"]}')
    carol_sip = t.lab.users['client-c']['sip_uri']
    sent = [m for m in t.sip_capture() if m['request'] and m['line'].startswith('MESSAGE ')
            and re.search(match, m.get('body', ''))]
    to_carol = [m for m in sent if carol_sip.split(':', 1)[1] in m['line'] or 'client-c' in m['line']]
    to_probes = [m for m in sent if 'probe-b' in m['line'] or 'probe-c' in m['line']]
    t.check('client-c (shares its location only with bob) named as a target by probe-a',
            'no configuration MESSAGE is sent to client-c (silently ignored)', R('13.2.2A/p1/7)c)i)'),
            bool(to_probes) and not to_carol,
            'the configuration at the SIP core towards probe-b and probe-c only',
            f'{len(to_probes)} towards the probes, {len(to_carol)} towards client-c')
    # Clause 13.2.2 step 10: the configuration is stored; a report naming its TriggerId is taken against it.
    trigger = ids['B'][0] or 'none'
    r2 = t.run(uas={'B': 'probe-b'}, steps=[
        S.message('report', [[LOCATION_INFO, report(48.0, 2.0, trigger=trigger)]], ua='B'),
    ])
    t.check('probe-b reports with the TriggerId of the configuration it was sent',
            'the report is accepted against the stored configuration (200)', R('13.2.2/p1/10)'),
            r2.status('report') == 200 and bool(ids['B'][0]), 200, f'{r2.status("report")} (trigger {trigger})',
            'the stored configuration itself is not visible at the interface; the report naming its TriggerId is '
            'accepted')


@case('MP.mgmt.4', 'Location request: a stale stored location and a functional alias make the server ask the client')
def _(t):
    b = t.lab.mcptt_id('probe-b')
    request_match = r'<Request\b'
    r = t.run(uas={'A': 'probe-a', 'B': 'probe-b'}, steps=[
        S.message('report', [[LOCATION_INFO, report(47.9, 1.9)]], ua='B'),
        S.message('fresh', [[LOCATION_INFO, loc_request('mgmt4-fresh')], [LISTS, S.lists([b])]]),
        S.expect('fresh-report', 'MESSAGE', ua='A', match=r'ReportID="mgmt4-fresh"', timeout=4),
        S.wait(5.5),
        S.message('stale', [[LOCATION_INFO, loc_request('mgmt4-stale')], [LISTS, S.lists([b])]]),
        S.expect('stale-at-b', 'MESSAGE', ua='B', match=request_match, timeout=4),
        S.wait(4.5),
        fa_publish('activate', [PATROL], 'mgmt4', ua='B'),
        S.wait(1),
        msg('alias', [[INFO, info(ext=f'<location-of-functional-alias-URI><mcpttURI>{PATROL}</mcpttURI>'
                                       '</location-of-functional-alias-URI>')],
                      [LOCATION_INFO, loc_request('mgmt4-alias', refresh=True)]]),
        S.expect('alias-at-b', 'MESSAGE', ua='B', match=request_match, timeout=4),
        fa_publish('deactivate', [], 'mgmt4-off', ua='B', expires='0'),
    ])
    stale_before = [m for m in r.incoming(ua='B', method='MESSAGE') if re.search(request_match, m['raw'])
                    and r.received('stale-at-b') and m['time'] < r.received('stale-at-b')['time']]
    t.check('request for probe-b right after its report (stored location fresh)',
            'answered from the stored location (report to probe-a with the ReportID), no request to probe-b',
            'TS 24.379 13.2.3.2', bool(r.received('fresh-report')) and not stale_before,
            'a Report ReportID="mgmt4-fresh" to probe-a', f'report {bool(r.received("fresh-report"))}, '
            f'requests to B before {len(stale_before)}')
    stale = r.received('stale-at-b')
    t.check('request for probe-b 5.5 s after its report (older than the server\'s 4 s)',
            'the server sends probe-b a location information request (clause 13.2.3.1)',
            R('13.2.3.2/p1/7A)b)iii)'), r.status('stale') == 200 and bool(stale),
            'a MESSAGE with a location-info <Request> to probe-b',
            f'{r.status("stale")}, {"request" if stale else "none"} at probe-b')
    t.check('probe-b activates patrol-car-12', 'accepted (200)', 'TS 24.379 9A.2.2.2.3',
            r.status('activate') == 200, 200, r.status('activate'))
    alias = r.received('alias-at-b')
    t.check('location request naming the functional alias patrol-car-12 in <location-of-functional-alias-URI> '
            '(no resource list, refresh)', 'the server sends probe-b, which activated the alias, a location '
            'information request', R('13.2.3.2/p1/7)b)'), r.status('alias') == 200 and bool(alias),
            '200, then a MESSAGE with a location-info <Request> to probe-b',
            f'{outcome(r, "alias")}, {"request" if alias else "none"} at probe-b',
            'step 4 read alone refuses any request without a resource list (403 192), which leaves step 7 b) '
            'unreachable (as TS 24.281 18.2.3.2, a spec-defect candidate there); the server answers 200')


@case('MP.mgmt.5', 'A location report entering or leaving an emergency alert area or a group area: notification')
def _(t):
    hazard, group_area, away = (48.05, 2.05), (48.02, 2.02), (47.5, 1.5)
    r = t.run(uas={'A': 'probe-a'}, steps=[
        S.message('in-hazard', [[LOCATION_INFO, report(*hazard)]]),
        S.expect('hazard-in', 'MESSAGE', ua='A', match=r'emergency-alert-area-ind', timeout=5),
        S.message('in-group-area', [[LOCATION_INFO, report(*group_area)]]),
        S.expect('hazard-out', 'MESSAGE', ua='A', match=r'emergency-alert-area-ind', timeout=5),
        S.expect('group-in', 'MESSAGE', ua='A', match=r'group-geo-area-ind', timeout=5),
        S.message('away', [[LOCATION_INFO, report(*away)]]),
        S.expect('group-out', 'MESSAGE', ua='A', match=r'group-geo-area-ind', timeout=5),
    ])
    me = r.ua('A').get('mcptt_id')

    def judge(step, element, value, group=None):
        m = r.received(step)
        body = part(m, INFO) or (m or {}).get('body', '')
        ok = (m is not None and xml_text(body, element) == value and xml_text(body, 'mcptt-request-uri') == me
              and (group is None or xml_text(body, 'associated-group-id') == group))
        return ok, (f'{element}={xml_text(body, element)} request-uri={xml_text(body, "mcptt-request-uri")} '
                    f'group={xml_text(body, "associated-group-id")}' if m else 'no MESSAGE')

    for step, value, text in (('hazard-in', 'true', 'enters'), ('hazard-out', 'false', 'leaves')):
        ok, actual = judge(step, 'emergency-alert-area-ind', value)
        t.check(f'probe-a reports a position that {text} the emergency alert area "hazard"',
                f'a MESSAGE to probe-a with <mcptt-request-uri> probe-a and <emergency-alert-area-ind> {value} '
                '(clause 6.3.2.4.1)', R('13.2.4.1/p2/2)'), ok, value, actual)
    for step, value, text in (('group-in', 'true', 'enters'), ('group-out', 'false', 'leaves')):
        ok, actual = judge(step, 'group-geo-area-ind', value, OPS)
        t.check(f'probe-a reports a position that {text} the group geographic area of operations',
                f'a MESSAGE to probe-a with <associated-group-id> operations and <group-geo-area-ind> {value} '
                '(clause 6.3.2.4.2)', R('13.2.4.1/p2/3)'), ok, value, actual)


@case('MP.mgmt.6', 'A location configuration in a request to another user is removed')
def _(t):
    b = t.lab.mcptt_id('probe-b')
    r = t.run(uas={'A': 'probe-a', 'B': 'probe-b'}, steps=[
        S.private_call('call', b, extra_parts=[(LOCATION_INFO, CONFIGURATION)]),
        S.expect('at-b', 'INVITE', ua='B', timeout=8),
        S.wait(1),
        S.bye('bye', 'call'),
    ])
    m = r.received('at-b')
    kinds = [k for k, _ in parts(m)] if m else []
    t.check('private call INVITE of probe-a carrying a location-info <Configuration>',
            'the INVITE that reaches probe-b has no application/vnd.3gpp.mcptt-location-info+xml body',
            R('13.2.5/p3'), m is not None and LOCATION_INFO not in kinds, 'no location-info part at probe-b',
            f'{r.status("call")}; parts at B: {kinds}' if m else f'{r.status("call")}; no INVITE at probe-b')


@case('MP.mgmt.7', 'Affiliation: own change notified, another user\'s change, status and negotiated request need '
                   'authorisation, Expires 4294967295, a PIDF entity of another user is not applied')
def _(t):
    rights = [[INFO, info('{{ua:B:mcptt_id}}')], [PIDF, aff_pidf('{{ua:B:mcptt_id}}', '{{ua:B:client_id}}', [CHAT])]]
    command = ('<?xml version="1.0"?><command-list xmlns="urn:3gpp:ns:affiliationCommand:1.0">'
               f'<affiliate><group>{CHAT}</group></affiliate></command-list>')
    r = t.run(uas={'A': {'user': 'probe-a', 'affiliate': [FIELD]}, 'B': 'probe-b', 'N': 'probe-n'}, steps=[
        S.subscribe('own', 'presence', f'sip:mcptt@{D}'),
        S.wait(1),
        S.publish('add-chat', 'presence', own([FIELD, CHAT], 'mgmt7-1')),
        S.wait(1.5),
        S.publish('no-expires', 'presence', own([FIELD, CHAT], 'mgmt7-2'), headers={'Expires': None}),
        S.publish('short', 'presence', own([FIELD, CHAT], 'mgmt7-3'), expires='3600'),
        S.publish('entity-b', 'presence', [[INFO, info('{{mcptt_id}}')],
                                           [PIDF, aff_pidf('{{ua:B:mcptt_id}}', '{{client_id}}',
                                                           [FIELD, CHAT, OPS], 'mgmt7-4')]]),
        S.wait(1.5),
        S.publish('n-for-b', 'presence', rights, ua='N'),
        S.subscribe('n-sub-b', 'presence', f'sip:mcptt@{D}', ua='N', parts=[[INFO, info('{{ua:B:mcptt_id}}')]]),
        msg('n-negotiated', [[INFO, info('{{ua:B:mcptt_id}}')], [COMMAND, command]], ua='N'),
        S.subscribe('a-sub-b', 'presence', f'sip:mcptt@{D}', parts=[[INFO, info('{{ua:B:mcptt_id}}')]]),
        msg('a-negotiated', [[INFO, info('{{ua:B:mcptt_id}}')], [COMMAND, command]]),
        S.expect('negotiated-at-b', 'MESSAGE', ua='B', match='affiliation-command', timeout=5),
        S.publish('a-for-b', 'presence', rights),
        S.wait(1),
        unsub('a-unsub-b', 'a-sub-b'),
        unsub('unsub', 'own'),
    ])
    me, client = r.ua('A').get('mcptt_id'), r.ua('A').get('client_id')
    seen = notifies(r, 'A', 'own')
    add_time = (r.final('add-chat') or {}).get('time', 0)
    after_add = [m for m in seen if m['time'] >= add_time and CHAT in affiliations(m)]
    first = after_add[0] if after_add else None
    groups = affiliations(first)
    t.check('probe-a (affiliated to ptt-field, subscribed to its own status) publishes ptt-field and ptt-chat',
            'the served user and its client are found: 200 (OK) with Expires 4294967295, then a NOTIFY whose tuple of '
            'probe-a\'s client lists both groups affiliated',
            R('9.2.2.2.3/p2/11)a)', '9.2.2.2.3/p2/11)b)', '9.2.2.2.3/p2/12)a)', '9.2.2.2.3/p2/12)b)',
              '9.2.2.2.3/p2/13)'),
            r.status('add-chat') == 200 and header(r.final('add-chat'), 'Expires') == '4294967295'
            and first is not None and xml_attr(first['body'], 'presence', 'entity') == me
            and groups.get(FIELD, (None, None))[1] == client and groups.get(CHAT, (None, None))[1] == client
            and all(groups.get(g, ('',))[0] in (None, 'affiliated') for g in (FIELD, CHAT)),
            'ptt-field and ptt-chat in the tuple of probe-a\'s client',
            f'{r.status("add-chat")} Expires {header(r.final("add-chat"), "Expires")}; NOTIFY {groups}')
    for step, text in (('no-expires', 'without Expires'), ('short', 'with Expires 3600')):
        m = r.final(step)
        t.check(f'affiliation PUBLISH {text}', '423 (Interval Too Brief) with Min-Expires 4294967295',
                R('9.2.2.2.3/p2/5)'), r.status(step) == 423 and header(m, 'Min-Expires') == '4294967295',
                '423 Min-Expires 4294967295', f'{r.status(step)} Min-Expires {header(m, "Min-Expires")!r}')
    entity_time = (r.final('entity-b') or {}).get('time', 0)
    later = [m for m in seen if m['time'] >= entity_time and OPS in affiliations(m)]
    t.check('affiliation PUBLISH of probe-a whose PIDF entity is probe-b (operations added)',
            'the request goes no further: operations is not affiliated', R('9.2.2.2.3/p2/9)'), not later,
            'no NOTIFY with operations', f'{len(later)} NOTIFY with operations')
    t.check('the same PUBLISH (served ID probe-a, entity probe-b)', 'answered 200 (OK) (step 8 comes before the '
            'entity check of step 9)', 'TS 24.379 9.2.2.2.3', r.status('entity-b') == 200, 200, r.status('entity-b'))
    t.check('probe-n (no right to affiliate others) publishes probe-b\'s affiliation',
            '403 (Forbidden); the originating MCPTT ID is probe-n\'s from P-Asserted-Identity',
            R('9.2.2.2.3/p2/2)', '9.2.2.2.3/p2/4)'), r.status('n-for-b') == 403, 403, r.status('n-for-b'))
    t.check('probe-a (allowed to affiliate others) publishes probe-b\'s affiliation (mandatory mode)', '200 (OK)',
            'TS 24.379 9.2.2.2.3', r.status('a-for-b') == 200, 200, r.status('a-for-b'))
    t.check('probe-n (not authorised) subscribes to probe-b\'s affiliation status', '403 (Forbidden)',
            R('9.2.2.2.4/p2/2)', '9.2.2.2.4/p2/4)'), r.status('n-sub-b') == 403, 403, r.status('n-sub-b'))
    t.check('probe-a (authorised) subscribes to probe-b\'s affiliation status', '200 (OK)', 'TS 24.379 9.2.2.2.4',
            r.status('a-sub-b') == 200, 200, r.status('a-sub-b'))
    t.check('probe-n (not authorised) sends probe-b an affiliation status change request in negotiated mode',
            '403 (Forbidden)', R('9.2.2.2.8/p2/3)'), r.status('n-negotiated') == 403, 403, r.status('n-negotiated'))
    t.check('probe-a (authorised) sends probe-b an affiliation status change request in negotiated mode',
            'passed on to probe-b', 'TS 24.379 9.2.2.2.8', bool(r.received('negotiated-at-b')),
            'MESSAGE at probe-b', f'{r.status("a-negotiated")}, at B {bool(r.received("negotiated-at-b"))}')


@case('MP.mgmt.8', 'Implicit affiliation by a chat join on a group the user is not affiliated to')
def _(t):
    r = t.run(uas={'A': {'user': 'probe-a', 'affiliate': [FIELD]}, 'B': {'user': 'probe-b', 'affiliate': [CHAT]}},
              steps=[
        S.subscribe('own', 'presence', f'sip:mcptt@{D}'),
        S.wait(1),
        S.group_call('b-join', CHAT, ua='B', session_type='chat'),
        S.wait(1),
        S.group_call('a-join', CHAT, session_type='chat'),
        S.wait(2),
        S.bye('a-bye', 'a-join'),
        S.bye('b-bye', 'b-join', ua='B'),
        unsub('unsub', 'own'),
    ])
    me, client = r.ua('A').get('mcptt_id'), r.ua('A').get('client_id')
    seen = notifies(r, 'A', 'own')
    join_time = (r.sent('a-join') or {}).get('time', 0)
    hit = next((m for m in seen if m['time'] >= join_time and CHAT in affiliations(m)), None)
    groups = affiliations(hit)
    t.check('probe-a joins the chat on ptt-chat', 'accepted (200)', 'TS 24.379 10.1.2.3.1',
            r.status('a-join') == 200, 200, outcome(r, 'a-join'))
    t.check('the NOTIFY of probe-a\'s own affiliation status after the join',
            'ptt-chat (from <mcptt-request-uri>) is listed for probe-a (from P-Asserted-Identity) in the tuple of '
            'the client of <mcptt-client-id>, status affiliated',
            R('9.2.2.2.12/p2/1)', '9.2.2.2.12/p2/2)', '9.2.2.2.12/p2/3)', '9.2.2.2.12/p2/7)b)', '9.2.2.2.12/p2/7)b)i)',
              '9.2.2.2.12/p2/7)b)iii)', '9.2.2.2.13/p2/1)', '9.2.2.2.13/p2/2)'),
            hit is not None and xml_attr(hit['body'], 'presence', 'entity') == me
            and groups.get(CHAT, (None, None))[1] == client and groups[CHAT][0] in (None, 'affiliated'),
            f'ptt-chat affiliated in tuple {client}', f'{groups}' if hit else f'no NOTIFY with ptt-chat '
            f'({len(seen)} NOTIFY)')
    t.check('the same NOTIFY', 'the client\'s earlier affiliation (ptt-field) is kept beside the new one: the '
            'served user and client entries are found and their group list copied into the candidate list that '
            'replaces it',
            R('9.2.2.2.12/p2/4)a)', '9.2.2.2.12/p2/4)b)', '9.2.2.2.12/p2/5)a)', '9.2.2.2.12/p2/5)b)',
              '9.2.2.2.12/p2/6)', '9.2.2.2.12/p2/7)a)', '9.2.2.2.12/p2/11)'),
            hit is not None and groups.get(FIELD, (None, None))[1] == client, 'ptt-field and ptt-chat', f'{groups}')


@case('MP.mgmt.9', 'Subscription to group dynamic data: Expires 4294967295, unknown group and non-member 403, '
                   'changes notified')
def _(t):
    def gdd(name, group, ua='A', **kw):
        return S.subscribe(name, 'presence', f'sip:mcptt@{D}', ua=ua, parts=[[INFO, info(group)], [FILTER, gdd_filter()]],
                           **kw)

    r = t.run(uas={'A': 'probe-a', 'B': 'probe-b'}, steps=[
        gdd('short', FIELD, expires='3600'),
        gdd('no-expires', FIELD, headers={'Expires': None}),
        gdd('unknown', f'sip:no-such-group@{D}', expires='4294967295'),
        gdd('closed', CLOSED, expires='4294967295'),
        gdd('sub', FIELD, expires='4294967295'),
        S.wait(1.5),
        S.publish('b-affiliates', 'presence', own([FIELD], 'mgmt9'), ua='B'),
        S.wait(2),
        unsub('unsub', 'sub'),
    ])
    for step, text in (('short', 'with Expires 3600'), ('no-expires', 'without Expires')):
        t.check(f'group dynamic data SUBSCRIBE for ptt-field {text}',
                '423 (Interval Too Brief) with Min-Expires 4294967295', R('9.2.2.3.9/p2/3)'),
                r.status(step) == 423 and header(r.final(step), 'Min-Expires') == '4294967295', '423 4294967295',
                f'{r.status(step)} Min-Expires {header(r.final(step), "Min-Expires")!r}')
    t.check('group dynamic data SUBSCRIBE for a group the GMS does not know', '403 (Forbidden)',
            R('9.2.2.3.9/p2/4)'), r.status('unknown') == 403, 403, r.status('unknown'))
    t.check('group dynamic data SUBSCRIBE by probe-a for ptt-closed (not a member: not authorised)',
            '403 (Forbidden)', R('9.2.2.2.16/p2/3)', '9.2.2.3.9/p2/5)'), r.status('closed') == 403, 403,
            r.status('closed'), 'combined server: the participating and controlling checks are one; the group is '
            'served here')
    seen = notifies(r, 'A', 'sub')
    pub = (r.final('b-affiliates') or {}).get('time', 0)
    b = r.ua('B').get('mcptt_id')
    changed = [m for m in seen if m['time'] >= pub and b in m.get('body', '')]
    t.check('probe-b affiliates to ptt-field during probe-a\'s subscription to its dynamic data',
            'probe-a is sent a NOTIFY listing probe-b', R('9.2.2.3.9/p3'),
            r.status('sub') == 200 and bool(changed), 'NOTIFY naming probe-b after the change',
            f'subscribe {r.status("sub")}, {len(seen)} NOTIFY, {len(changed)} naming probe-b')


@case('MP.mgmt.10', 'Affiliation to a group with an outstanding emergency alert: the late alert is sent')
def _(t):
    def alert(value):
        body = [[INFO, S.info(None, FIELD, extra=S.flag('alert-ind', value == 'true'))]]
        return body + ([[LOCATION_INFO, report(47.6, 1.6, kind='Emergency')]] if value == 'true' else [])

    r = t.run(uas={'A': {'user': 'probe-a', 'affiliate': [FIELD]}, 'B': 'probe-b'}, steps=[
        msg('alert', alert('true')),
        S.wait(1),
        S.publish('b-affiliates', 'presence', own([FIELD], 'mgmt10'), ua='B'),
        S.expect('late', 'MESSAGE', ua='B', match=r'alert-ind', timeout=5),
        msg('cancel', alert('false')),
        S.wait(1),
    ])
    m = r.received('late')
    body = part(m, INFO) or (m or {}).get('body', '')
    me = r.ua('A').get('mcptt_id')
    t.check('probe-a sends an emergency alert on ptt-field', 'accepted (200)', 'TS 24.379 12.1.2.1',
            r.status('alert') == 200, 200, outcome(r, 'alert'))
    t.check('probe-b affiliates to ptt-field while the alert is outstanding (no call on the group)',
            'probe-b is sent the emergency alert (clause 12.1.3.4): <alert-ind> true, <mcptt-calling-user-id> '
            'probe-a', R('9.2.2.3.3/p2/14)'),
            m is not None and xml_text(body, 'alert-ind') == 'true' and xml_text(body, 'mcptt-calling-user-id') == me,
            f'alert-ind true, calling user {me}',
            f'alert-ind {xml_text(body, "alert-ind")}, calling {xml_text(body, "mcptt-calling-user-id")}' if m
            else f'no MESSAGE at probe-b (affiliation {r.status("b-affiliates")})')
    t.check('probe-a cancels its alert', 'accepted (200)', 'TS 24.379 12.1.2.2', r.status('cancel') == 200, 200,
            outcome(r, 'cancel'), 'clean-up')


@case('MP.mgmt.11', 'Functional alias status: authorisation, Expires 4294967295, entity check, take-over-possible, '
                    'a left-out alias deactivating, subscription to the users of an alias')
def _(t):
    def own_sub(name, ua):
        return S.subscribe(name, 'presence', f'sip:mcptt@{D}', ua=ua, parts=[[INFO, info(
            '{{mcptt_id}}', ext=FA_STATUS)]])

    def users_sub(name, ua):
        return S.subscribe(name, 'presence', f'sip:mcptt@{D}', ua=ua, expires='4294967295',
                           parts=[[INFO, info(PATROL, ext=req_type('fa-user-status-determination'))]])

    r = t.run(uas={'A': 'probe-a', 'B': 'probe-b', 'C': 'probe-c', 'N': 'probe-n'}, steps=[
        own_sub('a-own', 'A'),
        own_sub('b-own', 'B'),
        S.subscribe('n-sub-b', 'presence', f'sip:mcptt@{D}', ua='N', parts=[[INFO, info(
            '{{ua:B:mcptt_id}}', ext=FA_STATUS)]]),
        users_sub('n-users', 'N'),
        users_sub('c-users', 'C'),
        fa_publish('for-b', [PATROL], 'mgmt11-0', served='{{ua:B:mcptt_id}}'),
        fa_publish('no-expires', [PATROL], 'mgmt11-1', headers={'Expires': None}),
        fa_publish('short', [PATROL], 'mgmt11-2', expires='3600'),
        fa_publish('entity-b', [PATROL], 'mgmt11-3', entity='{{ua:B:mcptt_id}}'),
        S.wait(1),
        fa_publish('both', [CONTROL, PATROL], 'mgmt11-pid-both'),
        S.wait(1.5),
        fa_publish('b-incident', [CONTROL], 'mgmt11-b', ua='B'),
        S.wait(1.5),
        fa_publish('leave-out', [PATROL], 'mgmt11-pid-leave'),
        S.wait(1.5),
        fa_publish('a-off', [], 'mgmt11-off', expires='0'),
        fa_publish('b-off', [], 'mgmt11-boff', ua='B', expires='0'),
        S.wait(1),
        unsub('a-unsub', 'a-own', 'A'), unsub('b-unsub', 'b-own', 'B'), unsub('c-unsub', 'c-users', 'C'),
    ])
    a = r.ua('A').get('mcptt_id')
    t.check('probe-n subscribes to probe-b\'s functional alias status (functional-alias-status-determination)',
            '403 (Forbidden): the originating ID (P-Asserted-Identity) differs and is not authorised',
            R('9A.2.2.2.4/p2/2)', '9A.2.2.2.4/p2/4)'), r.status('n-sub-b') == 403, 403, r.status('n-sub-b'))
    t.check('probe-n (no <allow-query-functional-alias-other-user>) subscribes to the users of patrol-car-12',
            '403 (Forbidden)', R('9A.2.2.2.10/p2/1)'), r.status('n-users') == 403, 403, r.status('n-users'))
    t.check('probe-c (allowed) subscribes to the users of patrol-car-12', '200 (OK)',
            R('9A.2.2.2.10/p2/2)', '9A.2.2.3.4/p2/6)'), r.status('c-users') == 200, 200, r.status('c-users'),
            'combined server: the participating function finds patrol-car-12 in <mcptt-request-uri>; the '
            'controlling function answers')
    t.check('probe-a publishes the functional alias status of probe-b (<mcptt-request-uri> probe-b)',
            '403 (Forbidden): the originating ID from P-Asserted-Identity differs from the served ID',
            R('9A.2.2.2.3/p2/2)', '9A.2.2.2.3/p2/4)'), r.status('for-b') == 403, 403, r.status('for-b'))
    for step, text in (('no-expires', 'without Expires'), ('short', 'with Expires 3600')):
        t.check(f'functional alias PUBLISH {text}', '423 (Interval Too Brief) with Min-Expires 4294967295',
                R('9A.2.2.2.3/p2/5)'),
                r.status(step) == 423 and header(r.final(step), 'Min-Expires') == '4294967295', '423 4294967295',
                f'{r.status(step)} Min-Expires {header(r.final(step), "Min-Expires")!r}')
    a_seen = notifies(r, 'A', 'a-own')
    t_entity = (r.final('entity-b') or {}).get('time', 0)
    t_both = (r.sent('both') or {}).get('time', 1e18)
    wrongly = [m for m in a_seen if t_entity <= m['time'] < t_both
               and any(x == PATROL and s == 'activated' for x, s, _ in fa_entries(m))]
    t.check('functional alias PUBLISH of probe-a whose PIDF entity is probe-b',
            'the request goes no further: patrol-car-12 is not activated for probe-a', R('9A.2.2.2.3/p2/9)'),
            not wrongly, 'no NOTIFY with it activated', f'{len(wrongly)}')
    t.check('the same PUBLISH', 'answered 200 (OK) (step 8 comes before the entity check of step 9)',
            'TS 24.379 9A.2.2.2.3', r.status('entity-b') == 200, 200, r.status('entity-b'))
    a_own_first = next((m for m in a_seen if m['time'] < t_entity), None)
    t.check('probe-a subscribes to its own functional alias status', 'NOTIFY of probe-a\'s entry (entity probe-a)',
            R('9A.2.2.2.5/p1/1)a)', '9A.2.2.2.5/p1/1)b)'),
            r.status('a-own') == 200 and a_own_first is not None
            and xml_attr(a_own_first['body'], 'presence', 'entity') == a, f'entity {a}',
            xml_attr((a_own_first or {}).get('body', ''), 'presence', 'entity'))
    both = next((m for m in a_seen if m['time'] >= t_both and {CONTROL, PATROL} <= {x for x, s, _ in fa_entries(m)
                                                                                       if s == 'activated'}), None)
    t.check('probe-a activates duty-officer and patrol-car-12', 'its NOTIFY lists both activated, with its p-id-fa',
            R('9A.2.2.2.5/p1/1)a)', '9A.2.2.2.5/p1/1)b)'),
            r.status('both') == 200 and both is not None, 'both activated', [fa_entries(m) for m in a_seen][-3:])
    c_seen = notifies(r, 'C', 'c-users')
    pid_hit = [m for m in c_seen if m['time'] >= t_both and a in [x for x, _, _ in fa_entries(m)]]
    t.check('probe-c\'s subscription to the users of patrol-car-12 when probe-a activates it',
            'probe-c is notified of the change: probe-a listed', R('9A.2.2.3.4/p3'), bool(pid_hit),
            'NOTIFY naming probe-a', f'{len(c_seen)} NOTIFY, {len(pid_hit)} naming probe-a')
    a_expires = next((e for x, _, e in fa_entries(pid_hit[0]) if x == a), None) if pid_hit else None
    t.check('the same NOTIFY (per-functional alias status)', 'probe-a\'s <functionalAlias user=...> carries the '
            '"expires" of its activation', R('9A.2.2.3.5/p1/3)a)'), bool(a_expires), 'an "expires" attribute',
            a_expires)
    first_c = pid_hit[0] if pid_hit else None
    ctype = (header(first_c, 'Content-Type') or '') if first_c else ''
    entity = xml_attr(first_c['body'], 'presence', 'entity') if first_c else None
    t.check('the same NOTIFY', 'it carries an application/pidf+xml body of the per-functional alias information '
            '(entity patrol-car-12, the users of the alias)', R('9A.2.2.3.5/p1/3)', '9A.2.2.3.5/p1/4)'),
            'application/pidf+xml' in ctype.lower() and entity == PATROL and bool(pid_hit),
            f'application/pidf+xml, entity {PATROL}', f'{ctype}; entity {entity}')
    pid = xml_text(pid_hit[0]['body'], 'p-id-fa') if pid_hit else None
    t.check('the same NOTIFY', '<p-id-fa> is that of probe-a\'s PUBLISH', R('9A.2.2.3.5/p1/3)b)'),
            pid == 'mgmt11-pid-both', 'mgmt11-pid-both', pid)
    b_seen = notifies(r, 'B', 'b-own')
    t_b = (r.sent('b-incident') or {}).get('time', 0)
    offered = [m for m in b_seen if m['time'] >= t_b and (CONTROL, 'take-over-possible') in
               [(x, s) for x, s, _ in fa_entries(m)]]
    t.check('probe-b (may take over) activates duty-officer, held by probe-a at its limit of 1',
            'probe-b\'s NOTIFY offers duty-officer "take-over-possible"', R('9A.2.2.3.2/p3/2)'),
            bool(offered), 'take-over-possible', [fa_entries(m) for m in b_seen if m['time'] >= t_b],
            'duty-officer: at most 1 activation, allow_takeover; probe-b has the take-over right')
    t_leave = (r.sent('leave-out') or {}).get('time', 0)
    after = [m for m in a_seen if m['time'] >= t_leave]
    first = after[0] if after else None
    entry = next(((s, e) for x, s, e in fa_entries(first) if x == CONTROL), None)
    t.check('probe-a publishes patrol-car-12 only (duty-officer left out)',
            'the next NOTIFY still lists duty-officer, its entry copied with status "deactivating"',
            R('9A.2.2.2.3/p2/12)b)', '9A.2.2.2.3/p2/12)b)i)', '9A.2.2.2.3/p2/12)b)ii)'),
            r.status('leave-out') == 200 and entry is not None and entry[0] == 'deactivating',
            'duty-officer deactivating', f'{r.status("leave-out")}; {fa_entries(first) if first else "no NOTIFY"}')
    when = first['time'] if first else 0
    expires = entry[1] if entry else None
    ahead = None
    try:
        ahead = datetime.datetime.strptime(expires, '%Y-%m-%dT%H:%M:%SZ').replace(
            tzinfo=datetime.timezone.utc).timestamp() - when
    except (TypeError, ValueError):
        pass
    # 'req <row id>': the dashboard names the split row (cdash/tests.py EXACT); "p2 12)b)ii)-2" would be read as
    # 12)b)ii).
    t.check('the same entry', 'its expiration time is the current time plus twice timer F (2 x 32 s)',
            'req 24.379:9A.2.2.2.3/p2/12)b)ii)-2', ahead is not None and 60 <= ahead <= 66,
            '"expires" 64 s after the NOTIFY (60..66 s: the PUBLISH precedes the NOTIFY, whole seconds)', expires,
            f'NOTIFY at {when:.0f}, "expires" {ahead if ahead is None else round(ahead, 1)} s ahead')


@case('MP.mgmt.12', 'Functional alias to group binding: authorisation 176, missing targets 177, MCPTT ICSI in '
                    'Accept-Contact')
def _(t):
    ok_info = binding_info('true', bind=PATROL)
    lists = [LISTS, S.lists([FIELD])]
    r = t.run(uas={'A': 'probe-a', 'N': 'probe-n'}, steps=[
        msg('n-bind', [[INFO, ok_info], lists], ua='N'),
        msg('no-list', [[INFO, ok_info]]),
        msg('no-fa-uri', [[INFO, binding_info('true')], lists]),
        msg('no-ind', [[INFO, binding_info(None, bind=PATROL)], lists]),
        msg('unbind-no-uri', [[INFO, binding_info('false')], lists]),
        msg('unbind-no-list', [[INFO, binding_info('false', unbind=PATROL)]]),
        msg('no-accept', [[INFO, ok_info], lists], accept=False),
        msg('bind', [[INFO, ok_info], lists]),
        msg('unbind', [[INFO, binding_info('false', unbind=PATROL)], lists]),
    ])
    t.check('binding request by probe-n (no <allow-functional-alias-binding-with-group>)',
            '403 with warning 176; the calling user is probe-n from P-Asserted-Identity',
            R('9A.4.2.2.2/p1/2)', '9A.4.2.2.2/p1/4)a)'), r.status('n-bind') == 403 and warned(r, 'n-bind', 176),
            '403 176', outcome(r, 'n-bind'))
    for step, text, rows in (
            ('no-list', 'binding request without application/resource-lists+xml',
             ('9A.4.2.2.2/p1/4)b)', '9A.4.2.3.2/p2/3)')),
            ('no-fa-uri', 'binding request (<binding-ind> true) without <binding-fa-uri>',
             ('9A.4.2.2.2/p1/4)b)', '9A.4.2.3.2/p2/3)')),
            ('no-ind', 'binding request without <binding-ind>', ('9A.4.2.2.2/p1/4)b)', '9A.4.2.3.2/p2/3)')),
            ('unbind-no-uri', 'unbinding request (<binding-ind> false) without <unbinding-fa-uri>',
             ('9A.4.2.2.2/p1/4)c)', '9A.4.2.3.2/p2/4)')),
            ('unbind-no-list', 'unbinding request without application/resource-lists+xml',
             ('9A.4.2.2.2/p1/4)c)', '9A.4.2.3.2/p2/4)'))):
        t.check(text, '403 with warning 177 "unable to determine target functional alias or group ..."', R(*rows),
                r.status(step) == 403 and warned(r, step, 177), '403 177', outcome(r, step),
                'the MCPTT text of the step has no code; table 4.4.2-2 gives it 177')
    t.check('binding request by probe-a without an Accept-Contact with the MCPTT ICSI', '403 (Forbidden)',
            R('9A.4.2.3.2/p2/2)'), r.status('no-accept') == 403, 403, outcome(r, 'no-accept'))
    t.check('the same binding request with the Accept-Contact header fields', '200 (OK)', 'TS 24.379 9A.4.2.3.2',
            r.status('bind') == 200, 200, outcome(r, 'bind'))
    t.check('unbinding with the Accept-Contact header fields', '200 (OK)', 'TS 24.379 9A.4.2.3.2',
            r.status('unbind') == 200, 200, outcome(r, 'unbind'), 'clean-up')


def regroup_msg(name, body, ua='A'):
    return msg(name, [[INFO, info()], [REGROUP, body]], ua=ua)


@case('MP.mgmt.13', 'Regroup requests: <allow-regroup> 160/161, the controlling function\'s refusal with its Warning '
                    'reaches the client')
def _(t):
    b = t.lab.mcptt_id('probe-b')
    r = t.run(uas={'A': 'probe-a', 'N': 'probe-n'}, steps=[
        regroup_msg('n-group', regroup_xml('create', f'sip:mgmt-rg-1@{D}', PRECONF, groups=[CHAT]), ua='N'),
        regroup_msg('n-remove', regroup_xml('remove', f'sip:mgmt-rg-1@{D}'), ua='N'),
        regroup_msg('n-user', regroup_xml('create', f'sip:mgmt-rg-2@{D}', PRECONF, users=[b]), ua='N'),
        regroup_msg('a-group-taken', regroup_xml('create', FIELD, PRECONF, groups=[CHAT])),
        regroup_msg('a-user-taken', regroup_xml('create', CHAT, PRECONF, users=[b])),
        regroup_msg('a-remove-unknown', regroup_xml('remove', f'sip:mgmt-no-regroup@{D}')),
    ])
    t.check('group regroup request by probe-n (no <allow-regroup>)', '403 with warning 160; the user from '
            'P-Asserted-Identity is authorised first', R('16.2.2.2/p1/2)', '16.2.2.2/p1/3)', '16.2.2.2/p1/3)#2'),
            r.status('n-group') == 403 and warned(r, 'n-group', 160), '403 160', outcome(r, 'n-group'))
    t.check('regroup removal request by probe-n (no <allow-regroup>)', '403 with warning 161',
            R('16.2.2.3/p1/2)', '16.2.2.3/p1/3)', '16.2.2.3/p1/3)#2'),
            r.status('n-remove') == 403 and warned(r, 'n-remove', 161), '403 161', outcome(r, 'n-remove'))
    t.check('user regroup request by probe-n (no <allow-regroup>)', '403 with warning 160',
            R('16.3.2.2/p1/2)', '16.3.2.2/p1/3)', '16.3.2.2/p1/3)#2'),
            r.status('n-user') == 403 and warned(r, 'n-user', 160), '403 160', outcome(r, 'n-user'))
    for step, rows, text in (
            ('a-group-taken', ('16.2.2.2/p4/1)', '16.2.2.2/p4/2)', '16.2.2.2/p4/3)'),
             'group regroup request by probe-a whose regroup URI is an existing group (ptt-field)'),
            ('a-user-taken', ('16.3.2.2/p4/1)', '16.3.2.2/p4/2)', '16.3.2.2/p4/3)'),
             'user regroup request by probe-a whose regroup URI is an existing group (ptt-chat)'),
            ('a-remove-unknown', ('16.2.2.3/p3/1)', '16.2.2.3/p3/2)', '16.2.2.3/p3/3)'),
             'removal by probe-a of a regroup that does not exist')):
        status = r.status(step)
        t.check(text, 'the controlling function\'s refusal reaches probe-a as a 4xx-6xx response with its Warning '
                '(165 identity in use; 163 for the removal)', R(*rows),
                status is not None and status >= 400 and status != 480 and bool(mc_warnings(r.final(step))),
                '4xx with an MC Warning', outcome(r, step),
                'combined server: the controlling function\'s response is the one the client gets')


# ------------------------------------------------------------------------------
@case('MP.mgmt.14', 'Affiliation PUBLISH beyond N2 (probe-l, MaxAffiliationsN2 3): the candidate list reduced to 3; '
                    'the NOTIFY carries the affiliating p-id')
def _(t):
    groups = [EXT, EXT2, EXT3, EXTCHAT]
    r = t.run(uas={'L': U('probe-l')}, steps=[
        S.subscribe('own', 'presence', f'sip:mcptt@{D}', ua='L'),
        S.wait(1),
        S.publish('four', 'presence', own(groups, 'mgmt14-n2'), ua='L'),
        S.wait(1.5),
        S.publish('none', 'presence', own([], 'mgmt14-end'), ua='L'),
        S.wait(1),
        unsub('unsub', 'own', 'L'),
    ])
    since = (r.final('four') or {}).get('time', 0)
    seen = [m for m in notifies(r, 'L', 'own') if m['time'] >= since and 'mgmt14-n2' in m['body']]
    last = seen[-1] if seen else None
    affiliated = [g for g, (status, _) in affiliations(last).items() if g in groups and status in (None, 'affiliated')]
    t.check('probe-l publishes 4 groups (N2 3)', 'the candidate list is reduced to 3: the NOTIFY lists 3 of them',
            R('9.2.2.2.3/p2/14)c)'), r.status('four') == 200 and len(affiliated) == 3, '3 groups',
            f'{r.status("four")}; {affiliated}')
    t.check('probe-l publishes with <p-id> mgmt14-n2', 'the NOTIFY of its affiliation carries that p-id',
            R('9.2.2.2.2/p4/4)'), last is not None and xml_text(last['body'], 'p-id') == 'mgmt14-n2',
            'mgmt14-n2', last and xml_text(last['body'], 'p-id'))


@case('MP.mgmt.15', 'Implicit affiliation to the user profile\'s <ImplicitAffiliations> at service authorisation and '
                    'at a service settings publication (probe-i: ptt-ext, -ext2, -ext3; MaxAffiliationsN2 2)')
def _(t):
    poc = ('<?xml version="1.0"?><poc-settings xmlns="urn:oma:params:xml:ns:poc:poc-settings" '
           'xmlns:mc="urn:3gpp:mcsSettings:1.0"><entity id="{{client_id}}"><am-settings><answer-mode>automatic'
           '</answer-mode></am-settings><mc:selected-user-profile-index><mc:user-profile-index>1'
           '</mc:user-profile-index></mc:selected-user-profile-index><mc:multiplex-support>false</mc:multiplex-support>'
           '</entity></poc-settings>')
    r = t.run(uas={'I': U('probe-i')}, steps=[
        S.subscribe('own', 'presence', f'sip:mcptt@{D}', ua='I'),
        S.wait(1.5),
        S.publish('only-ext3', 'presence', own([EXT3], 'mgmt15-ext3'), ua='I'),
        S.wait(1.5),
        S.publish('settings', 'poc-settings', [[INFO, info('{{mcptt_id}}')], ['application/poc-settings+xml', poc]],
                  ua='I'),
        S.wait(1.5),
        S.publish('none', 'presence', own([], 'mgmt15-end'), ua='I'),
        S.wait(1),
        unsub('unsub', 'own', 'I'),
    ])
    seen = notifies(r, 'I', 'own')
    me, client = r.ua('I').get('mcptt_id'), r.ua('I').get('client_id')

    def affiliated(m):
        return sorted(g for g, (status, tuple_id) in affiliations(m).items()
                      if status in (None, 'affiliated') and tuple_id == client)

    sub_time = (r.final('own') or {}).get('time', 0)
    publish_time = (r.sent('only-ext3') or {}).get('time', 0)
    first = next((m for m in seen if sub_time <= m['time'] < publish_time), None)
    rows = ('9.2.2.2.15/p2/1)', '9.2.2.2.15/p2/2)', '9.2.2.2.15/p2/3)', '9.2.2.2.15/p2/4)', '9.2.2.2.15/p2/5)a)',
            '9.2.2.2.15/p2/5)b)', '9.2.2.2.15/p2/6)a)', '9.2.2.2.15/p2/6)b)', '9.2.2.2.15/p2/7)', '9.2.2.2.15/p2/8)a)',
            '9.2.2.2.15/p2/8)b)', '9.2.2.2.15/p2/8)b)i)', '9.2.2.2.15/p2/8)b)iii)', '9.2.2.2.15/p2/9)c)',
            '9.2.2.2.15/p2/10)', '9.2.2.2.15/p2/11)')
    t.check('probe-i is authorised (no affiliation PUBLISH of its own) and subscribes to its affiliation status',
            'its first NOTIFY lists ptt-ext and ptt-ext2 affiliated at its client: the <ImplicitAffiliations> '
            'groups in their order, reduced to N2 2', R(*rows),
            first is not None and xml_attr(first['body'], 'presence', 'entity') == me
            and affiliated(first) == sorted([EXT, EXT2]), sorted([EXT, EXT2]), affiliated(first) if first else None,
            'service authorisation, TS 24.379 clause 7.3.3, starts the procedure')
    settings_time = (r.sent('settings') or {}).get('time', 0)
    after_own = [m for m in seen if publish_time <= m['time'] < settings_time]
    t.check('probe-i publishes ptt-ext3 only', 'its NOTIFY lists ptt-ext3 alone (the client\'s list replaces the '
            'implicit one)', 'TS 24.379 9.2.2.2.3', r.status('only-ext3') == 200 and bool(after_own)
            and affiliated(after_own[-1]) == [EXT3], [EXT3], affiliated(after_own[-1]) if after_own else None)
    none_time = (r.sent('none') or {}).get('time', 0)
    after_settings = [m for m in seen if settings_time <= m['time'] < none_time]
    last = after_settings[-1] if after_settings else None
    t.check('probe-i publishes its service settings only (clause 7.3.4)',
            'implicit affiliation again: ptt-ext3 is kept and ptt-ext, without an entry, is added; ptt-ext2 '
            'would go over N2 2 (NOTIFY: ptt-ext and ptt-ext3)',
            R('9.2.2.2.15/p2/8)a)', '9.2.2.2.15/p2/8)b)', '9.2.2.2.15/p2/9)c)'),
            r.status('settings') == 200 and last is not None and affiliated(last) == sorted([EXT, EXT3]),
            sorted([EXT, EXT3]), f'{r.status("settings")}; {affiliated(last) if last else "no NOTIFY"}')


@case('MP.mgmt.16', 'N2: an implicit affiliation by a chat join beyond <MaxAffiliationsN2> 3 is refused with 486 and '
                    'warning 102')
def _(t):
    r = t.run(uas={'L': U('probe-l', affiliate=[EXT, EXT2, EXT3])}, steps=[
        S.group_call('chat', EXTCHAT, ua='L', session_type='chat'),
        S.wait(0.5),
    ])
    got, warned_ = r.status('chat'), mc_warnings(r.final('chat'))
    t.check('probe-l (3 affiliations, N2 3) joins the chat group ptt-extchat (implicit affiliation)',
            'refused with 486 and warning 102: the candidate list (3 + 1 groups) exceeds N2, reduced or discarded, '
            'the implicit affiliation fails', R('9.2.2.2.12/p2/9)', '9.2.2.2.12/p2/10)'),
            got == 486 and any(c == 102 for c, _ in warned_), '486 with warning 102', f'{got} {warned_}')


# ------------------------------------------------------------------------------
# MCPTT-only cases (no MCVideo twin).
@case('MP.mgmt.17', 'Functional alias status PUBLISH for an alias whose user list does not name the user: 403 with '
                    'warning 201')
def _(t):
    r = t.run(uas={'N': 'probe-n', 'A': 'probe-a'}, steps=[
        fa_publish('n-patrol', [PATROL], 'mgmt17-n', ua='N'),
        fa_publish('a-mixed', [PATROL, f'sip:no-such-alias.alias@{D}'], 'mgmt17-a'),
    ])
    for step, text in (('n-patrol', 'probe-n (not in the user list of patrol-car-12) activates patrol-car-12'),
                       ('a-mixed', 'probe-a activates patrol-car-12 and an alias no definition names it for')):
        t.check(text, 'refused with 403 and warning 201 (step 4A fails for an included alias)', R('9A.2.2.2.3/p2/4B)'),
                r.status(step) == 403 and warned(r, step, 201),
                '403, 201 user not authorized to change the functional alias status', outcome(r, step))


@case('MP.mgmt.18', 'De-affiliation from a group whose <forbidden-deaffiliation-FAs> names an alias the user activated: '
                    'refused, the user stays affiliated')
def _(t):
    r = t.run(uas={'A': {'user': 'probe-a', 'affiliate': [FIELD, NORTH]}}, steps=[
        S.subscribe('own', 'presence', f'sip:mcptt@{D}'),
        fa_publish('commander', [COMMANDER], 'mgmt18-fa'),
        S.wait(1.5),
        S.publish('leave-north', 'presence', own([FIELD], 'mgmt18-leave')),
        S.wait(1.5),
        fa_publish('commander-off', [], 'mgmt18-fa-off', expires='0'),
        S.wait(1),
        S.publish('leave-again', 'presence', own([FIELD], 'mgmt18-again')),
        S.wait(1.5),
        unsub('unsub', 'own'),
    ])
    seen = notifies(r, 'A', 'own')
    t_leave = (r.final('leave-north') or {}).get('time', 0)
    t_off = (r.sent('commander-off') or {}).get('time', 1e18)
    t_again = (r.final('leave-again') or {}).get('time', 1e18)
    during = [m for m in seen if t_leave <= m['time'] < t_off and 'mgmt18-leave' in m.get('body', '')]
    kept = during[-1] if during else None
    t.check('probe-a activates incident-commander', 'accepted (200)', 'TS 24.379 9A.2.2.2.3',
            r.status('commander') == 200, 200, outcome(r, 'commander'))
    t.check('probe-a (incident-commander activated) publishes its affiliation without operations-north',
            'the de-affiliation from operations-north is refused: the NOTIFY after the PUBLISH still lists '
            'operations-north affiliated', R('9.2.2.3.3/p2/10)a0)*1'),
            r.status('leave-north') == 200 and kept is not None
            and affiliations(kept).get(NORTH, ('', None))[0] in (None, 'affiliated'),
            'operations-north affiliated', f'{r.status("leave-north")}; {affiliations(kept) if kept else "no NOTIFY"}',
            'combined server: the owning server\'s 403 to the participating function\'s PUBLISH (clause 9.2.2.2.6) '
            'is internal; its effect, the group kept, is what the user is notified of (PUBLISH 200, step 8 of '
            'clause 9.2.2.2.3)')
    later = [m for m in seen if m['time'] >= t_again and 'mgmt18-again' in m.get('body', '')]
    gone = later[-1] if later else None
    t.check('the same de-affiliation after incident-commander is deactivated', 'operations-north is no longer listed',
            'TS 24.379 9.2.2.3.3', gone is not None and NORTH not in affiliations(gone), 'operations-north gone',
            affiliations(gone) if gone else 'no NOTIFY')


@case('MP.mgmt.19', 'Removal of a regroup in the in-progress emergency state: 403 with warning 169')
def _(t):
    rg = f'sip:mgmt-rg-em@{D}'
    rp = t.lab.resource_priority('emergency') or 'mcpttp.15'
    # a call on a regroup names the constituent group in <associated-group-id> (TS 24.379 clause 10.1.1.2.1.1 step
    # 14 d); else 403, sip_dispatch.cpp regroup_constituent_allowed)
    emergency = S.flag('emergency-ind', True) + S.flag('alert-ind', False) + S.uri('associated-group-id', FIELD)
    r = t.run(uas={'A': {'user': 'probe-a', 'affiliate': [FIELD]}, 'B': {'user': 'probe-b', 'affiliate': [FIELD]}},
              steps=[
        regroup_msg('create', regroup_xml('create', rg, PTT_PRECONF, groups=[FIELD])),
        S.wait(1.5),
        S.invite('em', S.info('prearranged', rg, extra=emergency), headers={'Resource-Priority': rp}),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5),
        S.wait(1),
        regroup_msg('remove-em', regroup_xml('remove', rg)),
        S.reinvite('em-cancel', 'em', parts=[[INFO, S.info('prearranged', rg, extra=S.flag('emergency-ind', False)
                                                           + S.uri('associated-group-id', FIELD))]],
                   headers={'Resource-Priority': rp, 'Accept-Contact': AC}),
        S.wait(1),
        S.bye('bye', 'em'),
        S.wait(1),
        regroup_msg('remove', regroup_xml('remove', rg)),
    ])
    t.check('probe-a creates the regroup mgmt-rg-em of ptt-field', 'accepted (200)', 'TS 24.379 16.2.3.1',
            r.status('create') == 200, 200, outcome(r, 'create'))
    t.check('probe-a makes an emergency group call on the regroup', 'answered 200 (OK): the regroup is in the '
            'in-progress emergency state', 'TS 24.379 10.1.1.4.1.1', r.status('em') == 200, 200, outcome(r, 'em'))
    t.check('removal request of the regroup during its in-progress emergency state',
            'refused with 403 and warning 169', R('16.2.3.2/p1/2)a)'),
            r.status('remove-em') == 403 and warned(r, 'remove-em', 169),
            '403, 169 user not authorised to remove regroup in an emergency state', outcome(r, 'remove-em'),
            '' if r.status('em') == 200 else 'the emergency call was not set up: the state was not reached')
    t.check('removal after the emergency is cancelled', 'accepted (200)', 'TS 24.379 16.2.3.2',
            r.status('remove') == 200, 200, f'cancel {outcome(r, "em-cancel")}; remove {outcome(r, "remove")}',
            'clean-up')



@case('MP.mgmt.39', 'Removal of a regroup using a preconfigured group: the removal notice to an affiliated member '
                    'copies the request\'s regroup body (no <preconfigured-group> the request did not carry; no '
                    '<groups-for-regroup>) (TS 24.379 clause 16.2.2.5 step 3) e))')
def _(t):
    # MP-MGT-2: the notice was rebuilt from the stored regroup and carried its preconfigured group.
    rg = f'sip:mgmt-rg39-{int(time.time())}@{D}'
    removal = regroup_xml('remove', rg)  # an empty <preconfig-group-id>, the regroup URI and the action
    r = t.run(uas={'A': {'user': 'probe-a', 'affiliate': [FIELD]}, 'B': {'user': 'probe-b', 'affiliate': [FIELD]}},
              steps=[
        regroup_msg('create', regroup_xml('create', rg, PTT_PRECONF, groups=[FIELD])),
        S.wait(1.5),
        regroup_msg('remove', removal),
        S.wait(1.5),
    ])
    t.check('probe-a creates the regroup of ptt-field, then removes it (a removal body without a preconfigured '
            'group)', 'plumbing: both answered 200', 'TS 24.379 16.2.3.1, 16.2.3.2',
            r.status('create') == 200 and r.status('remove') == 200, '200, 200',
            (outcome(r, 'create'), outcome(r, 'remove')))
    notices = [m for m in incoming(r, 'B', 'MESSAGE', '<regroup-action>remove') if rg in m['raw']]
    m = notices[0] if notices else None
    body = part(m, REGROUP) if m else None
    step = 'the removal notice to probe-b (affiliated to ptt-field)'
    t.check(step, 'its regroup body is the request\'s: the regroup URI and "remove", no <preconfigured-group>, no '
            '<groups-for-regroup> or <users-for-regroup>', R('16.2.2.5/p1/3)e)'),
            bool(body) and rg in body and 'preconfigured-group>' not in body and 'groups-for-regroup' not in body
            and 'users-for-regroup' not in body, 'URI and action only', body)


@case('MP.mgmt.20', 'Emergency remote floor request trigger refused: no binding (404 141), no '
                    '<allow-trigger-remote-floor-request> (403 200), a target without binding (404)')
def _(t):
    b, c = t.lab.mcptt_id('probe-b'), t.lab.mcptt_id('probe-c')
    trigger = lambda name, target, ua: msg(name, [[INFO, info(FIELD, ext=req_type(TRIGGER))],  # noqa: E731
                                                  [LISTS, S.lists([target])]], ua=ua)
    r = t.run(uas={'A': {'user': 'probe-a', 'authorize': False}}, steps=[trigger('unbound', b, 'A')])
    t.check('trigger from a registered user that is not authorised for MCPTT (no binding)',
            'refused with 404 and warning 141', R('18.1.2.1/p1/3)'),
            r.status('unbound') == 404 and warned(r, 'unbound', 141),
            '404, 141 user unknown to the participating function', outcome(r, 'unbound'))
    r = t.run(uas={'N': 'probe-n', 'A': 'probe-a', 'B': 'probe-b'}, steps=[
        trigger('n-trigger', b, 'N'),
        trigger('to-unbound', c, 'A'),
    ])
    t.check('trigger from probe-n (no <allow-trigger-remote-floor-request>)', 'refused with 403 and warning 200',
            R('18.1.2.1/p1/4)'), r.status('n-trigger') == 403 and warned(r, 'n-trigger', 200),
            '403, 200 user not authorised to trigger an emergency remote floor request', outcome(r, 'n-trigger'))
    t.check('trigger from probe-a to probe-c, which has no binding (not signed in)', 'refused with 404 (Not Found)',
            R('18.1.2.2/p1/3)'), r.status('to-unbound') == 404, 404, outcome(r, 'to-unbound'))
    # probe-b refuses the trigger with 486 while its own emergency group call on ptt-field goes on (the target user in
    # the emergency state: else 403 with warning 197 or 199): the error goes back to probe-a
    rp = t.lab.resource_priority('emergency') or 'mcpttp.15'
    emergency = S.flag('emergency-ind', True) + S.flag('alert-ind', False)
    r = t.run(uas={'A': {'user': 'probe-a', 'affiliate': [FIELD]}, 'B': {'user': 'probe-b', 'affiliate': [FIELD]}},
              steps=[
        S.invite('em', S.info('prearranged', FIELD, extra=emergency), ua='B', headers={'Resource-Priority': rp}),
        S.expect('a-inv', 'INVITE', ua='A', timeout=5),
        S.wait(1),
        S.rules('B', dict(method='MESSAGE', status=486, count=1, match='remote')),
        trigger('b-refuses', b, 'A'),
        S.expect('b-trigger', 'MESSAGE', ua='B', timeout=4, match='remote'),
        S.wait(0.5),
        S.reinvite('em-cancel', 'em', ua='B',
                   parts=[[INFO, S.info('prearranged', FIELD, extra=S.flag('emergency-ind', False))]],
                   headers={'Resource-Priority': rp, 'Accept-Contact': AC}),
        S.wait(0.5),
        S.bye('bye', 'em', ua='B'),
        S.wait(0.5),
    ])
    got = [m for m in [r.received('b-trigger')] if m]
    t.check('trigger from probe-a to probe-b, which refuses the MESSAGE with 486 (Busy Here)',
            'the error response forwarded to probe-a by the terminating and originating participating functions and '
            'the controlling function', R('18.1.2.2/p3', '18.1.3/p3', '18.1.2.1/p3'),
            bool(got) and r.status('b-refuses') == 486, '486 at probe-a',
            f'MESSAGE at probe-b {bool(got)}; {outcome(r, "b-refuses")}')


# ------------------------------------------------------------------------------
# Ports of MV.misc.12 and of the last part of MV.misc.9 (on the MCVideo probe-peer lab for its extra users only; no
# peer needed): the base lab.
@case('MP.mgmt.21', 'Affiliation NOTIFY after a de-affiliation: the entry no longer listed')
def _(t):
    r = t.run(uas={'A': {'user': 'probe-a', 'affiliate': [EXT, EXT2]}}, steps=[
        S.subscribe('sub', 'presence', f'sip:mcptt@{D}', parts=[[INFO, info('{{mcptt_id}}')]]),
        S.wait(1),
        S.publish('deaff', 'presence', own([EXT2], 'mgmt21-deaff')),
        S.wait(1.5),
        S.publish('end', 'presence', own([], 'mgmt21-end')),
        S.wait(0.5),
        unsub('unsub', 'sub'),
    ])
    seen = notifies(r, 'A', 'sub')
    t_de = (r.sent('deaff') or {}).get('time', 1e18)
    t_end = (r.sent('end') or {}).get('time', 1e18)
    after = [m for m in seen if t_de <= m['time'] < t_end]
    groups = affiliations(after[0]) if after else {}
    t.check('probe-a de-affiliates from ptt-ext (keeps ptt-ext2)', 'the next affiliation NOTIFY no longer lists '
            'ptt-ext (its entry ended)', R('9.2.2.2.5/p1/3)a)'), bool(after) and EXT not in groups and EXT2 in groups,
            'ptt-ext2 only', groups if after else f'no NOTIFY ({len(seen)} in all)')


@case('MP.mgmt.22', 'A user who de-affiliated from a group is not invited to its next group call')
def _(t):
    r = t.run(uas={'B': {'user': 'probe-b', 'affiliate': [EXT]}, 'C': {'user': 'probe-c', 'affiliate': [EXT]},
                   'A': {'user': 'probe-a', 'affiliate': [EXT]}}, steps=[
        S.publish('c-leave', 'presence', own([], 'mgmt22'), ua='C'),
        S.wait(1),
        S.group_call('call', EXT, ua='B'),
        S.expect('a-inv', 'INVITE', ua='A', timeout=5),
        S.wait(1.5),
        S.bye('bye', 'call', ua='B'),
    ])
    c_inv = r.incoming(ua='C', method='INVITE')
    t.check('probe-c de-affiliated from ptt-ext; probe-b calls ptt-ext', 'probe-c, not affiliated, is not invited '
            '(probe-a, affiliated, is)', R('9.2.2.2.11/p2/3)b)'),
            r.status('c-leave') == 200 and r.received('a-inv') is not None and not c_inv,
            'INVITE at probe-a, none at probe-c', f'leave {r.status("c-leave")}, call {r.status("call")}, '
            f'A {bool(r.received("a-inv"))}, {len(c_inv)} INVITE at probe-c')


# ==============================================================================
# The probe-peer cases (ports of MV.misc.1-4): requests of another MCPTT server. They need the probe-peer variant
# (mcv_lab.py prepare --service mcptt --probe-peer: mcptt-server.json mcptt.servers "probe-peer" on the probe container,
# remote-x a location user of probe-peer); on a lab without it each records one 'na' check.
from mcv_lab import PEER_SLOT  # noqa: E402

DIRECT = 'mcptt-server:5060'
PEER_PSI = f'sip:mcptt-peer@{D}'
ICSI = 'urn:urn-7:3gpp-service.ims.icsi.mcptt'
REMOTE = f'sip:remote-x.mcptt@{D}'
REMOTE_SIP = f'sip:remote-x@{D}'
P = dict(user='probe-n', slot=PEER_SLOT, register=False, authorize=False)
PEER_HEADERS = {'P-Asserted-Identity': f'<{PEER_PSI}>', 'P-Asserted-Service': ICSI}
# Inside the enter_area trigger t4 of the lab location configuration (48.008..48.012 N, 1.998..2.002 E), and outside.
IN_AREA, OUT_AREA = (48.010, 2.000), (47.5, 1.5)
LOC_REQUEST = r'<Request\b'


def has_peer(t):
    import json
    server = json.loads((t.lab.directory / 'generated/mcptt-server.json').read_text())
    if 'probe-peer' in (server.get('mcptt', {}).get('servers') or {}):
        return True
    t.check('lab', 'the probe-peer variant (mcv_lab.py prepare --service mcptt --probe-peer)', 'TS 24.379 13.2.3.3',
            'na', 'probe-peer in mcptt-server.json', 'absent', 'run this case on the probe-peer lab')
    return False


def peer(name, method, uri=f'sip:mcptt@{D}', headers=None, **kw):
    """A request of the peer server (UA P) straight to mcptt-server."""
    h = dict(PEER_HEADERS)
    h.update(headers or {})
    return S.request(name, method, ua='P', uri=uri, direct=DIRECT, headers=h, **kw)


def peer_info(request_uri=None, calling=None, ext=''):
    """The mcptt-info of a request between servers: <mcptt-request-uri>, <mcptt-calling-user-id>, no client."""
    extra = S.uri('mcptt-calling-user-id', calling) if calling else ''
    return S.info(None, request_uri, client_id=None, extra=extra + ext)


def filtered_request(request_id, area, inside):
    return (f'<?xml version="1.0"?><location-info xmlns="{LOC_NS}">'
            f'<Request RequestId="{request_id}"><anyExt><LocationFilter><AreaIdentifier>{area}</AreaIdentifier>'
            f'<AreaIn>{"true" if inside else "false"}</AreaIn></LocationFilter></anyExt></Request></location-info>')


def remote_report(report_id, lat, lon):
    la, lo = coded(lat, lon)
    return (f'<?xml version="1.0"?><location-info xmlns="{LOC_NS}">'
            f'<Report ReportType="NonEmergency" ReportID="{report_id}"><mcptt-reporting-uri>{REMOTE}'
            '</mcptt-reporting-uri><CurrentLocation><CurrentCoordinate><longitude type="Normal"><threebytes>'
            f'{lo}</threebytes></longitude><latitude type="Normal"><threebytes>{la}</threebytes></latitude>'
            '</CurrentCoordinate></CurrentLocation></Report></location-info>')


def got_report(r, ua, report_id, after=0):
    return [m for m in r.incoming(ua=ua, method='MESSAGE', after=after) if f'ReportID="{report_id}"' in m['raw']]


@case('MP.mgmt.23', 'Location information requests from another MCPTT server: requester from P-Asserted-Identity, '
                    'stored/refreshed/stale location, LocationFilter, unauthorised target; a report from another '
                    'server relayed to the requesting client')
def _(t):
    if not has_peer(t):
        return
    b, c = t.lab.mcptt_id('probe-b'), t.lab.mcptt_id('client-c')
    pai = {'P-Asserted-Identity': f'<{REMOTE_SIP}>'}

    def request(name, body, targets=(b,)):
        return peer(name, 'MESSAGE', parts=[[LOCATION_INFO, body], [LISTS, S.lists(list(targets))]], headers=pai)
    r = t.run(uas={'P': P, 'A': 'probe-a', 'B': 'probe-b'}, steps=[
        S.message('b-in', [[LOCATION_INFO, report(*IN_AREA)]], ua='B'),
        S.wait(0.5),
        request('fresh', loc_request('m23-fresh'), (b, c)),
        S.expect('p-fresh', 'MESSAGE', ua='P', match='ReportID="m23-fresh"', timeout=4),
        request('in-true', filtered_request('m23-in-true', 't4', True)),
        S.expect('p-in-true', 'MESSAGE', ua='P', match='ReportID="m23-in-true"', timeout=3),
        request('in-false', filtered_request('m23-in-false', 't4', False)),
        S.wait(1.5),
        S.message('b-out', [[LOCATION_INFO, report(*OUT_AREA)]], ua='B'),
        S.wait(0.5),
        request('out-true', filtered_request('m23-out-true', 't4', True)),
        request('out-false', filtered_request('m23-out-false', 't4', False)),
        S.expect('p-out-false', 'MESSAGE', ua='P', match='ReportID="m23-out-false"', timeout=3),
        S.wait(1.5),
        S.rules('B', dict(method='MESSAGE', match=LOC_REQUEST, status=200)),
        request('refresh', loc_request('m23-refresh', refresh=True)),
        S.expect('b-refresh', 'MESSAGE', ua='B', match=LOC_REQUEST, timeout=4),
        S.message('b-answer1', [[LOCATION_INFO, report(*OUT_AREA)]], ua='B'),
        S.expect('p-refresh', 'MESSAGE', ua='P', match='ReportID="m23-refresh"', timeout=4),
        S.wait(5.0),
        request('stale', loc_request('m23-stale')),
        S.expect('b-stale', 'MESSAGE', ua='B', match=LOC_REQUEST, timeout=4),
        S.message('b-answer2', [[LOCATION_INFO, report(*OUT_AREA)]], ua='B'),
        S.expect('p-stale', 'MESSAGE', ua='P', match='ReportID="m23-stale"', timeout=4),
        # Clause 13.2.4.2: probe-a asks for remote-x (served by probe-peer): the request goes to the peer, whose
        # report comes back to probe-a.
        S.message('a-remote', [[LOCATION_INFO, loc_request('m23-remote')], [LISTS, S.lists([REMOTE])]]),
        S.expect('p-forwarded', 'MESSAGE', ua='P', match=LOC_REQUEST, timeout=4),
        peer('p-report', 'MESSAGE', parts=[[LOCATION_INFO, remote_report('m23-remote', *IN_AREA)]]),
        S.expect('a-report', 'MESSAGE', ua='A', match='ReportID="m23-remote"', timeout=4),
    ])
    fresh = r.received('p-fresh')
    step = 'probe-peer asks for the location of probe-b (fresh report stored) and client-c (shares only with bob)'
    t.check(step, 'answered 200 (OK)', R('13.2.3.3/p1/3)'), r.status('fresh') == 200, 200, r.status('fresh'))
    t.check(step, 'the report goes to probe-peer: Request-URI the public service identity of the participating '
            'function of the requesting user', R('13.2.3.3/p1/4)v)', '13.2.3.3/p1/4)v)A)', '13.2.3.3/p1/4)v)E)'),
            fresh is not None and PEER_PSI in fresh['line'], PEER_PSI, fresh and fresh['line'])
    body = part(fresh, LOCATION_INFO) if fresh else ''
    t.check(step, 'a location-info <Report> with ReportID the request\'s RequestID', R('13.2.3.3/p1/4)v)B)'),
            xml_attr(body, 'Report', 'ReportID') == 'm23-fresh', 'm23-fresh', xml_attr(body, 'Report', 'ReportID'))
    t.check(step, 'its <CurrentLocation> holds the stored location of probe-b', R('13.2.3.3/p1/4)v)C)'),
            '<CurrentLocation>' in body and 'CurrentCoordinate' in body, 'CurrentLocation with coordinates', body[:300])
    t.check(step, '<mcptt-reporting-uri> probe-b', R('13.2.3.3/p1/4)v)D)'),
            xml_text(body, 'mcptt-reporting-uri') == b, b, xml_text(body, 'mcptt-reporting-uri'))
    t.check(step, 'the requesting user taken from P-Asserted-Identity (remote-x, no mcptt-info): probe-b shares with '
            'everybody, so the report is sent', R('13.2.3.3/p1/2)'), fresh is not None, 'a report', bool(fresh),
            'the requester is only seen through the authorisation of the targets (client-c below)')
    c_reports = [m for m in r.incoming(ua='P', method='MESSAGE') if c in m['raw']]
    c_core = [m for m in t.sip_capture() if m['request'] and m['line'].startswith('MESSAGE ') and 'client-c' in
              m['line'] and '<Request' in m['body']]
    t.check(step, 'client-c (shares its location only with bob) is silently ignored: no location request to it, no '
            'report about it', R('13.2.3.3/p1/4)i)'), not c_reports and not c_core,
            'nothing about client-c', f'{len(c_reports)} reports, {len(c_core)} requests to client-c')
    t.check('LocationFilter AreaIn true, probe-b inside the area t4', 'reported', R('13.2.3.3/p1/4)iv)'),
            r.received('p-in-true') is not None, 'a report', bool(r.received('p-in-true')))
    t.check('LocationFilter AreaIn false, probe-b inside the area t4', 'no report (the remaining steps skipped)',
            R('13.2.3.3/p1/4)iv)B)'), r.status('in-false') == 200 and not got_report(r, 'P', 'm23-in-false'),
            'no report', f'{r.status("in-false")}, {len(got_report(r, "P", "m23-in-false"))} reports')
    t.check('LocationFilter AreaIn true, probe-b outside the area t4', 'no report (the remaining steps skipped)',
            R('13.2.3.3/p1/4)iv)A)'), r.status('out-true') == 200 and not got_report(r, 'P', 'm23-out-true'),
            'no report', f'{r.status("out-true")}, {len(got_report(r, "P", "m23-out-true"))} reports')
    t.check('LocationFilter AreaIn false, probe-b outside the area t4', 'reported', R('13.2.3.3/p1/4)iv)'),
            r.received('p-out-false') is not None, 'a report', bool(r.received('p-out-false')))
    t.check('request with refresh="true" (location stored)', 'probe-b is asked for an immediate update; its report '
            'goes to probe-peer', R('13.2.3.3/p1/4)ii)'),
            r.received('b-refresh') is not None and r.received('p-refresh') is not None, 'request to B, report to P',
            f'{bool(r.received("b-refresh"))} {bool(r.received("p-refresh"))}')
    t.check('request 5 s after the last report (older than the server\'s 4 s)', 'probe-b is asked for an immediate '
            'update; its report goes to probe-peer', R('13.2.3.3/p1/4)iii)'),
            r.received('b-stale') is not None and r.received('p-stale') is not None, 'request to B, report to P',
            f'{bool(r.received("b-stale"))} {bool(r.received("p-stale"))}')
    fwd, rep = r.received('p-forwarded'), r.received('a-report')
    t.check('probe-a asks for remote-x (served by probe-peer); probe-peer reports with ReportID and '
            '<mcptt-reporting-uri>', 'the report is forwarded to probe-a (Request-URI updated)', R('13.2.4.2/p2'),
            fwd is not None and r.status('p-report') == 200 and rep is not None and
            xml_text(part(rep, LOCATION_INFO), 'mcptt-reporting-uri') == REMOTE,
            'report at probe-a', f'forwarded {bool(fwd)}, report {r.status("p-report")}, at A {rep and rep["line"]}')


@case('MP.mgmt.24', 'Location reporting configuration from another MCPTT server: requester from '
                    '<mcptt-calling-user-id>, 200, configuration sent to the target, unauthorised target ignored')
def _(t):
    if not has_peer(t):
        return
    b, c = t.lab.mcptt_id('probe-b'), t.lab.mcptt_id('client-c')
    r = t.run(uas={'P': P, 'B': 'probe-b'}, steps=[
        peer('config', 'MESSAGE', parts=[[INFO, peer_info(calling=REMOTE)], [LOCATION_INFO, CONFIGURATION],
                                         [LISTS, S.lists([b, c])]]),
        S.expect('b-config', 'MESSAGE', ua='B', match='<Configuration.*remote-x|remote-x.*<Configuration', timeout=4),
        S.wait(1.5),
    ])
    m = r.received('b-config')
    step = 'probe-peer configures probe-b and client-c (shares only with bob) for remote-x'
    t.check(step, 'answered 200 (OK)', R('13.2.2B/p1/3)'), r.status('config') == 200, 200, r.status('config'))
    t.check(step, 'probe-b gets the configuration (clause 13.2.2)', R('13.2.2B/p1/4)ii)'), m is not None,
            'MESSAGE with <Configuration> at probe-b', m and m['line'])
    t.check(step, 'the requesting user is the one of <mcptt-calling-user-id> (remote-x): the configuration to '
            'probe-b names it', R('13.2.2B/p1/2)'),
            m is not None and xml_text(part(m, INFO), 'mcptt-calling-user-id') == REMOTE,
            REMOTE, m and xml_text(part(m, INFO), 'mcptt-calling-user-id'))
    c_core = [x for x in t.sip_capture() if x['request'] and x['line'].startswith('MESSAGE ') and 'client-c' in
              x['line'] and '<Configuration' in x['body']]
    t.check(step, 'client-c, which does not authorise remote-x, is silently ignored (no configuration sent)',
            R('13.2.2B/p1/4)i)'), r.status('config') == 200 and not c_core, 'no MESSAGE to client-c', len(c_core))


def peer_affiliation(name, group, user, expires='4294967295', entity=None, tuple_id=None, client='probe-peer-x'):
    """A participating server's per-group affiliation PUBLISH (TS 24.379 clause 9.2.2.2.6)."""
    status = '' if expires == '0' else f'<mc:affiliation client="{client}"/>'
    pidf = ('<?xml version="1.0"?><presence xmlns="urn:ietf:params:xml:ns:pidf" '
            f'xmlns:mc="{AFF_NS}" entity="{entity or group}"><tuple id="{tuple_id or user}">'
            f'<status>{status}</status></tuple><mc:p-id>{name}</mc:p-id></presence>')
    h = {'Event': 'presence'}
    if expires is not None:
        h['Expires'] = expires
    return peer(name, 'PUBLISH', headers=h, parts=[[INFO, peer_info(group, user)], [PIDF, pidf]])


@case('MP.mgmt.25', 'Affiliation status change from another MCPTT server (probe-peer serving probe-l): 423, unknown '
                    'group, non-member, document about another group or user')
def _(t):
    if not has_peer(t):
        return
    x, y = t.lab.mcptt_id('probe-l'), t.lab.mcptt_id('probe-i')
    r = t.run(uas={'P': P, 'A': {'user': 'probe-a', 'affiliate': [EXT]}}, steps=[
        S.rules('P', dict(method='INVITE', status=480)),
        peer_affiliation('no-expires', EXT, x, expires=None),
        peer_affiliation('short', EXT, x, expires='3600'),
        peer_affiliation('unknown', f'sip:ptt-none@{D}', x),
        peer_affiliation('nonmember', EXT, REMOTE),
        peer_affiliation('entity', EXT, x, entity=EXT2),
        peer_affiliation('tuple', EXT, x, tuple_id=y),
        S.wait(0.5),
        S.group_call('call1', EXT),
        S.expect('p-inv1', 'INVITE', ua='P', timeout=3),
        S.wait(0.5), S.bye('bye1', 'call1'), S.wait(1),
        peer_affiliation('good', EXT, x),
        S.wait(0.5),
        S.group_call('call2', EXT),
        S.expect('p-inv2', 'INVITE', ua='P', timeout=4),
        S.wait(0.5), S.bye('bye2', 'call2'), S.wait(0.5),
        peer_affiliation('leave', EXT, x, expires='0'),
    ])
    for step, text in (('no-expires', 'without Expires'), ('short', 'with Expires 3600')):
        final = r.final(step)
        t.check(f'affiliation PUBLISH from probe-peer {text}', '423 (Interval Too Brief) with Min-Expires 4294967295',
                R('9.2.2.3.3/p2/3)'), r.status(step) == 423 and header(final, 'Min-Expires') == '4294967295',
                '423 4294967295', f'{r.status(step)} {header(final, "Min-Expires")!r}')
    for step, row, text in (('unknown', '9.2.2.3.3/p2/4)', 'for a group the server does not know'),
                            ('nonmember', '9.2.2.3.3/p2/5)', 'for remote-x (not a member of ptt-ext)')):
        t.check(f'affiliation PUBLISH from probe-peer {text}', 'refused with 403', R(row), r.status(step) == 403, 403,
                outcome(r, step))
    inv1, inv2 = r.received('p-inv1'), r.received('p-inv2')
    for step, item, text in (('entity', '9.2.2.3.3/p2/7)', 'PIDF entity ptt-ext2 (mcptt-info: ptt-ext)'),
                             ('tuple', '9.2.2.3.3/p2/8)', 'PIDF tuple id probe-i (mcptt-info: probe-l)')):
        t.check(f'affiliation PUBLISH from probe-peer for probe-l to ptt-ext, {text}', '200 (OK) and no change: '
                'a group call on ptt-ext does not invite probe-l', R(item),
                r.status(step) == 200 and inv1 is None and inv2 is not None, '200; no INVITE to probe-peer, an INVITE '
                'after the matching PUBLISH', f'{r.status(step)}; first call {bool(inv1)}, after "good" '
                f'{r.status("good")} {bool(inv2)}')


def peer_fa(name, alias, user, expires='4294967295', entity=None, tuple_id=None, status='activating'):
    """A serving server's per-functional alias PUBLISH (TS 24.379 clause 9A.2.2.2.6)."""
    entry = f'<fa:functionalAlias user="{user}" status="{status}"/>' if expires != '0' else ''
    pidf = ('<?xml version="1.0"?><presence xmlns="urn:ietf:params:xml:ns:pidf" '
            f'xmlns:fa="{FA_NS}" entity="{entity or alias}"><tuple id="{tuple_id or user}">'
            f'<status>{entry}</status></tuple><fa:p-id-fa>{name}</fa:p-id-fa></presence>')
    h = {'Event': 'presence'}
    if expires is not None:
        h['Expires'] = expires
    return peer(name, 'PUBLISH', headers=h, parts=[[INFO, peer_info(alias, user)], [PIDF, pidf]])


def fa_filter(user):
    return ('<?xml version="1.0"?><filter-set xmlns="urn:ietf:params:xml:ns:simple-filter"><ns-bindings>'
            '<ns-binding prefix="pidf" urn="urn:ietf:params:xml:ns:pidf"/>'
            f'<ns-binding prefix="mcpttPIFA10" urn="{FA_NS}"/></ns-bindings>'
            '<filter id="fa-user"><what><include>//pidf:presence/pidf:tuple[@id=&quot;'
            f'{user}&quot;]</include></what></filter></filter-set>')


def peer_fa_subscribe(name, alias, user, expires='4294967295'):
    return peer(name, 'SUBSCRIBE', headers={'Event': 'presence', 'Expires': expires, 'Accept': PIDF},
                parts=[[INFO, peer_info(alias, user)], [FILTER, fa_filter(user)]])


@case('MP.mgmt.26', 'Functional alias status from another MCPTT server at the server owning the aliases (423, '
                    'unknown alias, user not listed, entity or tuple of another alias or user), its status '
                    'subscription; another user\'s status at the terminating PSI')
def _(t):
    if not has_peer(t):
        return
    import json
    c, b = t.lab.mcptt_id('probe-c'), t.lab.mcptt_id('probe-b')
    none = f'sip:no-such.alias@{D}'
    site = json.loads((t.lab.directory / 'generated/site.json').read_text())
    b_client = next(u['client_id'] for u in site['users'] if u.get('mcptt_id') == b)
    r = t.run(uas={'P': P, 'B': 'probe-b'}, steps=[
        peer_fa_subscribe('sub-short', PATROL, c, expires='3600'),
        peer_fa_subscribe('sub-unknown', none, c),
        peer_fa_subscribe('sub-remote', PATROL, REMOTE),
        peer_fa_subscribe('sub', PATROL, c),
        S.wait(1),
        peer_fa('no-expires', PATROL, c, expires=None),
        peer_fa('short', PATROL, c, expires='3600'),
        peer_fa('unknown', none, c),
        peer_fa('remote', PATROL, REMOTE),
        peer_fa('entity', PATROL, c, entity=CONTROL),
        peer_fa('tuple', PATROL, c, tuple_id=b),
        S.wait(1.5),
        peer_fa('good', PATROL, c),
        S.wait(1.5),
        peer_fa('off', PATROL, c, expires='0'),
        S.wait(1),
        S.request('unsub', 'SUBSCRIBE', ua='P', dialog='sub', headers={'Event': 'presence', 'Expires': '0'}),
        # TS 24.379 clauses 9A.2.2.2.3 step 3 and 9A.2.2.2.4 step 3: another server passes on to the terminating
        # participating PSI a request about probe-b (originating user in <mcptt-calling-user-id>, here probe-b itself,
        # so the authorisation of step 4 holds).
        peer('t-sub', 'SUBSCRIBE', headers={'Event': 'presence', 'Expires': '3600', 'Accept': PIDF},
             parts=[[INFO, peer_info(b, b, ext=f'<anyExt>{FA_STATUS}</anyExt>')]]),
        peer('t-pub', 'PUBLISH', headers={'Event': 'presence', 'Expires': '4294967295'},
             parts=[[INFO, peer_info(b, b)], [PIDF, fa_pidf(b, b_client, [PATROL], 'mgmt26-t')]]),
        S.wait(1),
        peer('t-pub-off', 'PUBLISH', headers={'Event': 'presence', 'Expires': '0'},
             parts=[[INFO, peer_info(b, b)], [PIDF, fa_pidf(b, b_client, [], 'mgmt26-t-off')]]),
    ])
    for step, item, text, status in (
            ('sub-short', '9A.2.2.3.4/p2/3)', 'Expires 3600', 423),
            ('sub-unknown', '9A.2.2.3.4/p2/4)', 'an alias the server does not have', 403),
            ('sub-remote', '9A.2.2.3.4/p2/5)', 'remote-x, not in the alias user list', 403)):
        final = r.final(step)
        extra = status != 423 or header(final, 'Min-Expires') == '4294967295'
        t.check(f'probe-peer subscribes to a user\'s status for an alias: {text}', f'{status}' +
                (' with Min-Expires 4294967295' if status == 423 else ''), R(item),
                r.status(step) == status and extra, status, f'{r.status(step)} {header(final, "Min-Expires")!r}')
    for step, item, text, status in (
            ('no-expires', '9A.2.2.3.3/p2/3)', 'without Expires', 423),
            ('short', '9A.2.2.3.3/p2/3)', 'with Expires 3600', 423),
            ('unknown', '9A.2.2.3.3/p2/4)', 'for an alias the server does not have', 403),
            ('remote', '9A.2.2.3.3/p2/4a)*1', 'activating patrol-car-12 for remote-x (not in its user list)', 403)):
        final = r.final(step)
        extra = status != 423 or header(final, 'Min-Expires') == '4294967295'
        t.check(f'functional alias PUBLISH from probe-peer {text}', f'{status}' +
                (' with Min-Expires 4294967295' if status == 423 else ''), R(item), r.status(step) == status and extra,
                status, f'{r.status(step)} {header(final, "Min-Expires")!r}')
    seen = notifies(r, 'P', 'sub')
    t_good = (r.sent('good') or {}).get('time', 1e18)

    def active(m):
        return any(x == c and s in (None, 'activated') for x, s, _ in fa_entries(m))
    before = [m for m in seen if m['time'] < t_good and active(m)]
    after = [m for m in seen if m['time'] >= t_good and active(m)]
    for step, item, text in (('entity', '9A.2.2.3.3/p2/8)', 'PIDF entity duty-officer (mcptt-info: patrol-car-12)'),
                             ('tuple', '9A.2.2.3.3/p2/9)', 'PIDF tuple id probe-b (mcptt-info: probe-c)')):
        t.check(f'functional alias PUBLISH from probe-peer for probe-c, {text}', '200 (OK) and no change: the '
                'subscription of probe-peer to probe-c\'s status gets no "activated"', R(item),
                r.status(step) == 200 and r.status('sub') == 200 and not before and bool(after),
                '200; activated only after the matching PUBLISH',
                f'{r.status(step)}; sub {r.status("sub")}; activated before {len(before)}, after "good" '
                f'({r.status("good")}) {len(after)}; entries {[fa_entries(m) for m in seen][-4:]}')
    t.check('another server passes on a SUBSCRIBE to probe-b\'s functional alias status to the terminating PSI '
            '(<mcptt-calling-user-id> probe-b)', 'the originating ID taken from <mcptt-calling-user-id>: the '
            'subscriber is the served user, so 200 (OK)', R('9A.2.2.2.4/p2/3)'), r.status('t-sub') == 200, 200,
            outcome(r, 't-sub'))
    t.check('another server passes on a PUBLISH of probe-b\'s functional alias status to the terminating PSI '
            '(<mcptt-calling-user-id> probe-b)', 'the originating ID taken from <mcptt-calling-user-id>: the '
            'publisher is the served user, so 200 (OK)', R('9A.2.2.2.3/p2/3)'), r.status('t-pub') == 200, 200,
            outcome(r, 't-pub'))


# ==============================================================================
# Regroup refusals of the controlling function itself (port of MV.xs.10, which needs no peer): the base lab.
def mc_codes(m):
    return [c for c, _ in mc_warnings(m)] if m else []


@case('MP.mgmt.27', 'Regroup requests the controlling function refuses itself: preconfigured group it cannot handle '
                    '(480), regroup identity in use (403, 165), removal of an unknown regroup (403, 163)')
def _(t):
    b = t.lab.mcptt_id('probe-b')
    nopre = f'sip:mgmt-no-such-preconfigured@{D}'
    r = t.run(uas={'A': 'probe-a'}, steps=[
        regroup_msg('group-nopre', regroup_xml('create', f'sip:mgmt-rg27a@{D}', nopre, groups=[EXT3])),
        regroup_msg('user-nopre', regroup_xml('create', f'sip:mgmt-rg27b@{D}', nopre, users=[b])),
        regroup_msg('group-taken', regroup_xml('create', EXT, PRECONF, groups=[EXT3])),
        regroup_msg('user-taken', regroup_xml('create', EXT2, PRECONF, users=[b])),
        regroup_msg('remove-unknown', regroup_xml('remove', f'sip:mgmt-rg27-unknown@{D}')),
    ])
    t.check('group regroup request whose preconfigured group the GMS does not have', '480 (Temporarily Unavailable)',
            R('16.2.3.1/p1/2)a)', '16.2.3.1/p1/2)b)'), r.status('group-nopre') == 480, 480,
            outcome(r, 'group-nopre'))
    t.check('user regroup request whose preconfigured group the GMS does not have', '480 (Temporarily Unavailable)',
            R('16.3.3.1/p1/2)'), r.status('user-nopre') == 480, 480, outcome(r, 'user-nopre'))
    t.check('group regroup request whose regroup identity is a group (ptt-ext)', '403 with warning 165',
            R('16.2.3.1/p1/3)'), r.status('group-taken') == 403 and 165 in mc_codes(r.final('group-taken')),
            '403 165', outcome(r, 'group-taken'))
    t.check('user regroup request whose regroup identity is a group (ptt-ext2)', '403 with warning 165',
            R('16.3.3.1/p1/3)'), r.status('user-taken') == 403 and 165 in mc_codes(r.final('user-taken')),
            '403 165', outcome(r, 'user-taken'))
    t.check('removal of a regroup that does not exist', '403 with warning 163', R('16.2.3.2/p1/3)'),
            r.status('remove-unknown') == 403 and 163 in mc_codes(r.final('remove-unknown')), '403 163',
            outcome(r, 'remove-unknown'))


# ==============================================================================
# The cross-server cases (ports of MV.xs.7-9, 11, 12, 14): mcptt-server against other MCPTT functions played by the
# probe container (mcv_lab.py prepare --service mcptt --cross-server, mcptt_xs_lab): X probe-ctl (slot 19, sends
# straight to mcptt-server) controls ptt-remote and ptt-remotechat and serves probe-l; Y probe-ctl2 (slot 18, answers
# only) controls ptt-remote2, is the regroup_controllers entry and serves probe-i. On another lab each records 'na'.
import time  # noqa: E402

XS_ICSI = ICSI


def has_xs(t):
    import json
    server = json.loads((t.lab.directory / 'generated/mcptt-server.json').read_text())
    if 'probe-ctl' in (server.get('mcptt', {}).get('servers') or {}):
        return True
    t.check('lab', 'the cross-server variant (mcv_lab.py prepare --service mcptt --cross-server)', 'TS 24.379 16.2.3.1',
            'na', 'probe-ctl in mcptt-server.json', 'absent', 'run this case on the cross-server lab')
    return False


def G(name):
    return f'sip:{name}@{D}'


def xpsi(which='X'):
    return f'sip:{"mcptt-xs" if which == "X" else "mcptt-xs2"}@{D}'


def peer_ua(which='X'):
    """A crafted peer function: X (probe-ctl, sends straight to mcptt-server) or Y (probe-ctl2, answers only)."""
    spec = dict(user='probe-c', token=False, register=False, authorize=False)
    if which == 'X':
        spec.update(slot=19, direct=DIRECT)
    else:
        spec.update(slot=18)
    return spec


def xs_outcome(r, step):
    final = r.final(step)
    if final is None:
        return 'no final response'
    from mcv_probe import warnings
    return f'{final.get("status")} {warnings(final)}'


def x_message(name, parts_, uri=None, **kw):
    """A MESSAGE of X (probe-ctl) to mcptt-server's PSI, asserting X's PSI."""
    headers = {'P-Asserted-Identity': f'<{xpsi()}>', 'P-Asserted-Service': XS_ICSI, 'Accept-Contact': AC}
    headers.update(kw.pop('headers', {}) or {})
    return S.message(name, parts_, ua='X', uri=uri or f'sip:mcptt@{D}', headers=headers, **{'from': xpsi()}, **kw)


def xs_status(t, service='mcptt-server'):
    import json
    try:
        return json.loads((t.lab.directory / 'artifacts' / service / 'status.json').read_text())
    except (FileNotFoundError, ValueError):
        return {}


def server_command(t, text):
    import subprocess
    return subprocess.run(t.lab.cli + ['exec', '-T', 'mcptt-server', 'openmcx-mcptt-server', '--config',
                                       '/config/mcptt-server.json', '--command', text],
                          capture_output=True, text=True, timeout=20)


def later(delay, fn):
    """Run fn on the host after delay seconds, while the crafted UAs run (an operator command): a thread."""
    import threading
    out = {}

    def go():
        time.sleep(delay)
        try:
            out['result'] = fn()
        except Exception as error:  # noqa: BLE001 - reported by the case
            out['error'] = error
    thread = threading.Thread(target=go, daemon=True)
    thread.start()
    out['thread'] = thread
    return out


def y_affiliation(t, name, group, affiliate=True, client='urn:uuid:00000000-0000-0000-0000-0000000000aa',
                  user='probe-l'):
    """X's per-group affiliation PUBLISH for probe-l (TS 24.379 clause 9.2.2.2.6) to mcptt-server's PSI."""
    uid = t.lab.mcptt_id(user)
    pidf = ('<?xml version="1.0"?><presence xmlns="urn:ietf:params:xml:ns:pidf" '
            f'xmlns:mc="{AFF_NS}" entity="{group}"><tuple id="{uid}"><status>'
            + (f'<mc:affiliation client="{client}"/>' if affiliate else '')
            + f'</status></tuple><mc:p-id>{name}-{int(time.time() * 1000)}</mc:p-id></presence>')
    return S.publish(name, 'presence', [[INFO, peer_info(group, uid)], [PIDF, pidf]], ua='X', uri=f'sip:mcptt@{D}',
                     expires='4294967295' if affiliate else '0',
                     headers={'P-Asserted-Identity': f'<{xpsi()}>', 'P-Asserted-Service': XS_ICSI}, **{'from': xpsi()})


def y_call(t, name, group, emergency=False, client='urn:uuid:00000000-0000-0000-0000-0000000000aa', user='probe-l',
           session_type='prearranged', **kw):
    """X, the participating function of probe-l, passes on probe-l's group call INVITE to mcptt-server's PSI (the
    controlling function): the group in <mcptt-request-uri>, probe-l in <mcptt-calling-user-id>, X's PSI asserted."""
    extra = S.uri('mcptt-calling-user-id', t.lab.mcptt_id(user))
    if emergency:
        extra += S.flag('emergency-ind', True) + S.flag('alert-ind', False)
    info_ = S.info(session_type, group, client_id=client, extra=extra)
    headers = {'P-Asserted-Identity': f'<{xpsi()}>', 'P-Asserted-Service': XS_ICSI}
    if emergency:
        headers['Resource-Priority'] = t.lab.resource_priority('emergency') or 'mcpttp.15'
    headers.update(kw.pop('headers', {}) or {})
    return S.invite(name, info_, ua='X', headers=headers, **{'from': xpsi()}, **kw)


def incoming(r, ua, method, match=None):
    return [m for m in r.incoming(ua=ua, method=method) if match is None or re.search(match, m['raw'], re.S)]


def request_uri(m):
    return (m or {}).get('line', '').split(' ')[1] if m else None


def bare(value):
    found = re.search(r'<([^>]+)>', value or '')
    return found[1] if found else (value or '').split(';')[0].strip()


def regroup_of(m):
    """(action, regroup URI, preconfigured group, [groups], [users]) of the regroup body of a message."""
    body = part(m, REGROUP) if m else None
    if not body:
        return None
    return (xml_text(body, 'regroup-action'), xml_text(body, 'mcptt-regroup-uri'),
            xml_text(body, 'preconfigured-group'), [e.text for e in xml_all(body, 'group')],
            [e.text for e in xml_all(body, 'user')])


def elements(text):
    """The leaf elements of an XML body as a sorted list of (local tag, text), for comparing copies."""
    if not text:
        return []
    import xml.etree.ElementTree as ET
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return [('unparsed', text)]
    return sorted((e.tag.split('}')[-1], (e.text or '').strip()) for e in root.iter() if len(e) == 0)


def warned_text(m, text):
    from mcv_probe import headers as all_headers
    return any(text in w for w in all_headers(m or {}, 'warning'))


def regroup_message_checks(t, r, ua, m, request, rows, what):
    """The checks of a regroup MESSAGE mcptt-server (controlling function of the regroup) sent a non-controlling
    function (ua X or Y): Request-URI its PSI, Accept-Contact copied, mcptt-info and regroup bodies copied,
    P-Asserted-Identity mcptt-server's PSI."""
    from mcv_probe import headers as all_headers
    psi = xpsi(ua)
    sent = r.sent(request) if request else None
    rows = dict(rows)
    if 'exists' in rows:
        t.check(f'{what}: a MESSAGE to the non-controlling function {ua}', 'sent (one per non-controlling function)',
                R(*rows['exists']), m is not None, 'a MESSAGE', 'none' if m is None else request_uri(m))
    if m is None:
        return
    if 'uri' in rows:
        t.check(f'{what}: the Request-URI', f'the PSI of the non-controlling function {psi}', R(*rows['uri']),
                bare(request_uri(m)) == psi, psi, request_uri(m))
    if 'contact' in rows:
        t.check(f'{what}: Accept-Contact', 'the Accept-Contact header fields of probe-a\'s request',
                R(*rows['contact']), sorted(all_headers(m, 'accept-contact')) == sorted(AC), AC,
                all_headers(m, 'accept-contact'))
    if 'info' in rows:
        t.check(f'{what}: mcptt-info', 'a copy of the mcptt-info of probe-a\'s request', R(*rows['info']),
                sent is not None and elements(part(m, INFO)) == elements(part(sent, INFO)),
                elements(part(sent, INFO)) if sent else '', elements(part(m, INFO)))
    if 'regroup' in rows:
        t.check(f'{what}: regroup body', 'a copy of the regroup body of probe-a\'s request', R(*rows['regroup']),
                sent is not None and regroup_of(m) == regroup_of(sent), regroup_of(sent) if sent else '',
                regroup_of(m))
    if 'remove' in rows:
        found = regroup_of(m)
        t.check(f'{what}: regroup body', '<mcptt-regroup-uri> the regroup, <regroup-action> "remove"',
                R(*rows['remove'][1:]), found is not None and found[0] == 'remove' and found[1] == rows['remove'][0],
                f'remove {rows["remove"][0]}', found)
    if 'pai' in rows:
        t.check(f'{what}: P-Asserted-Identity', 'the PSI of the controlling function (mcptt-server)',
                R(*rows['pai']), bare(header(m, 'p-asserted-identity')) == f'sip:mcptt@{D}', f'sip:mcptt@{D}',
                header(m, 'p-asserted-identity'))


@case('MP.mgmt.28', 'Group regroup whose constituent groups are controlled by other functions: the MESSAGE to each, '
                    'all answers awaited, 480 when one refuses and the removal sent to the one that accepted')
def _(t):
    if not has_xs(t):
        return
    uri = f'sip:xs-rg28-{int(time.time())}@{D}'
    r = t.run(uas={'A': 'probe-a', 'X': peer_ua('X'), 'Y': peer_ua('Y')}, steps=[
        S.rules('X', dict(method='MESSAGE', status=200, delay=1.0, match='<regroup-action>create')),
        S.rules('Y', dict(method='MESSAGE', status=403, warning='399 mcptt-xs2 "xs28 refused"', delay=0.5)),
        regroup_msg('create', regroup_xml('create', uri, PRECONF, groups=[EXT2, G('ptt-remote'), G('ptt-remote2')])),
        S.wait(1.5),
    ])
    x = incoming(r, 'X', 'MESSAGE', '<regroup-action>create')
    y = incoming(r, 'Y', 'MESSAGE', '<regroup-action>create')
    for ua, m in (('X', x[0] if x else None), ('Y', y[0] if y else None)):
        regroup_message_checks(t, r, ua, m, 'create', dict(
            exists=('16.2.3.1/p1/4)a)', '16.2.3.1/p1/4)b)', '16.2.3.1/p1/4)h)'), uri=('16.2.3.1/p1/4)d)',),
            contact=('16.2.3.1/p1/4)c)',), info=('16.2.3.1/p1/4)e)',), regroup=('16.2.3.1/p1/4)f)',),
            pai=('16.2.3.1/p1/4)g)',)), 'creation of a regroup of ptt-ext2, ptt-remote (X), ptt-remote2 (Y)')
    final = r.final('create')

    def answer_time(m):
        found = r.answer(m)
        found = found[-1] if isinstance(found, list) and found else found
        return (found or {}).get('time') if found else None
    answered = [answer_time(m) for m in x + y]
    last = max(answered) if len(answered) == 2 and all(answered) else None
    t.check('X answers 200 (OK) after 1 s, Y answers 403 after 0.5 s', 'mcptt-server answers probe-a only after '
            'both have answered', R('16.2.3.1/p1/5)'),
            final is not None and last is not None and final['time'] >= last, 'final after both answers',
            f'final {final and round(final["time"], 3)}, last answer {last}')
    t.check('Y refused (not a 2xx)', 'probe-a gets 480 (Temporarily Unavailable)', R('16.2.3.1/p1/7)a)'),
            r.status('create') == 480, 480, xs_outcome(r, 'create'))
    removal = incoming(r, 'X', 'MESSAGE', '<regroup-action>remove')
    m = removal[0] if removal else None
    t.check('X accepted the creation', 'X is sent a MESSAGE removing the regroup',
            R('16.2.3.1/p1/7)b)i)', '16.2.3.1/p1/7)b)iv)'), m is not None, 'a removal MESSAGE at X',
            f'{len(removal)}; at Y: {len(incoming(r, "Y", "MESSAGE", "<regroup-action>remove"))} (Y refused: none '
            'expected)')
    regroup_message_checks(t, r, 'X', m, None, dict(uri=('16.2.3.1/p1/7)b)ii)',),
                                                     remove=(uri, '16.2.3.1/p1/7)b)iii)')),
                           'the removal after the refused creation')


@case('MP.mgmt.29', 'Group regroup with a constituent group controlled by X: created, then removed on request and '
                    'decided by the controlling function (operator command): the removal MESSAGE to X')
def _(t):
    if not has_xs(t):
        return
    stamp = int(time.time())
    one, two = f'sip:xs-rg29a-{stamp}@{D}', f'sip:xs-rg29b-{stamp}@{D}'
    job = later(6.0, lambda: server_command(t, f'regroup-remove {two}'))
    r = t.run(uas={'A': 'probe-a', 'X': peer_ua('X')}, steps=[
        regroup_msg('create', regroup_xml('create', one, PRECONF, groups=[EXT3, G('ptt-remote')])),
        S.wait(0.5),
        regroup_msg('remove', regroup_xml('remove', one)),
        S.wait(0.5),
        regroup_msg('create2', regroup_xml('create', two, PRECONF, groups=[EXT2, G('ptt-remote')])),
        S.wait(7),
    ])
    job['thread'].join(10)
    t.check('probe-a creates a regroup of ptt-ext3 and ptt-remote; X accepts', '200 (OK) to probe-a',
            'TS 24.379 16.2.3.1; ' + R('F.7.3/p6/1)a)'), r.status('create') == 200, 200, xs_outcome(r, 'create'))
    removal = [m for m in incoming(r, 'X', 'MESSAGE', '<regroup-action>remove') if one in m['raw']]
    m = removal[0] if removal else None
    regroup_message_checks(t, r, 'X', m, 'remove', dict(
        exists=('16.2.3.2/p1/5)a)i)', '16.2.3.2/p1/5)a)ii)', '16.2.3.2/p1/5)a)viii)'), uri=('16.2.3.2/p1/5)a)iv)',),
        contact=('16.2.3.2/p1/5)a)iii)',), info=('16.2.3.2/p1/5)a)v)',), regroup=('16.2.3.2/p1/5)a)vi)',),
        pai=('16.2.3.2/p1/5)a)vii)',)), 'probe-a removes the regroup')
    t.check('probe-a removes the regroup', '200 (OK)', 'TS 24.379 16.2.3.2; ' + R('F.7.3/p7/1)'), r.status('remove') == 200, 200,
            xs_outcome(r, 'remove'))
    decided = [m for m in incoming(r, 'X', 'MESSAGE', '<regroup-action>remove') if two in m['raw']]
    m = decided[0] if decided else None
    t.check('the operator removes the second regroup (ptt-ext2, ptt-remote) at mcptt-server (regroup-remove)',
            'X, the non-controlling function of ptt-remote, is sent a MESSAGE',
            R('16.2.3.3/p1/1)a)i)', '16.2.3.3/p1/1)a)ii)', '16.2.3.3/p1/1)a)v)'),
            r.status('create2') == 200 and m is not None, 'a removal MESSAGE at X',
            f'create {xs_outcome(r, "create2")}; {len(decided)} at X; command {job.get("result") or job.get("error")}')
    regroup_message_checks(t, r, 'X', m, None, dict(uri=('16.2.3.3/p1/1)a)iii)',),
                                                     remove=(two, '16.2.3.3/p1/1)a)iv)A)', '16.2.3.3/p1/1)a)iv)B)')),
                           'the removal decided by the controlling function')


@case('MP.mgmt.30', 'User regroup with a member served by X: X refuses (480 to the requester); X accepts, then the '
                    'controlling function removes the regroup on its own (operator command)')
def _(t):
    if not has_xs(t):
        return
    y = t.lab.mcptt_id('probe-l')
    stamp = int(time.time())
    one, two = f'sip:xs-rg30a-{stamp}@{D}', f'sip:xs-rg30b-{stamp}@{D}'
    job = later(5.0, lambda: server_command(t, f'regroup-remove {two}'))
    r = t.run(uas={'A': 'probe-a', 'X': peer_ua('X')}, steps=[
        S.rules('X', dict(method='MESSAGE', status=486, warning='399 mcptt-xs "xs30 busy"', match=one)),
        regroup_msg('refused', regroup_xml('create', one, PRECONF, users=[y])),
        S.wait(0.5),
        regroup_msg('create', regroup_xml('create', two, PRECONF, users=[y])),
        S.wait(6),
    ])
    job['thread'].join(10)
    at_x = incoming(r, 'X', 'MESSAGE', one)
    t.check('probe-a asks for a user regroup of probe-l (served by X); X answers 486', '480 (Temporarily '
            'Unavailable) to probe-a: no 200 (OK) to the MESSAGE sent to X', R('16.3.3.1/p1/7)', 'F.7.3/p6/2)a)'),
            bool(at_x) and r.status('refused') == 480, 480, f'{xs_outcome(r, "refused")} (at X: {len(at_x)})')
    removal = [m for m in incoming(r, 'X', 'MESSAGE', '<regroup-action>remove') if two in m['raw']]
    m = removal[0] if removal else None
    t.check('the operator removes the user regroup of probe-l that X accepted', 'X, the terminating participating '
            'function of probe-l, is sent a MESSAGE', R('16.2.3.3/p1/2)', '16.2.3.3/p1/2)a)', '16.2.3.3/p1/2)d)'),
            r.status('create') == 200 and m is not None, 'a removal MESSAGE at X',
            f'create {xs_outcome(r, "create")}; {len(removal)} at X; command {job.get("result") or job.get("error")}')
    if m is not None:
        found = regroup_of(m)
        t.check('the removal decided by the controlling function: Request-URI', f'the PSI of X {xpsi()}',
                R('16.2.3.3/p1/2)b)'), bare(request_uri(m)) == xpsi(), xpsi(), request_uri(m))
        t.check('the removal decided by the controlling function: regroup body', '<mcptt-regroup-uri> the regroup, '
                '<regroup-action> "remove", <users-for-regroup> probe-l (the members X serves affiliated to it)',
                R('16.2.3.3/p1/2)c)i)', '16.2.3.3/p1/2)c)ii)', '16.2.3.3/p1/2)c)iii)'),
                found is not None and found[0] == 'remove' and found[1] == two and found[4] == [y],
                f'remove {two} users [{y}]', found)


@case('MP.mgmt.31', 'Regroup requests whose preconfigured group X controls: X\'s 480 (another controlling function '
                    'selected), X\'s 200 (OK) with Warning to a removal and to a user regroup')
def _(t):
    if not has_xs(t):
        return
    remote = G('ptt-remote')
    b = t.lab.mcptt_id('probe-b')
    stamp = int(time.time())
    r = t.run(uas={'A': 'probe-a', 'X': peer_ua('X'), 'Y': peer_ua('Y')}, steps=[
        S.rules('X', dict(method='MESSAGE', status=480, match='xs-rg31a|xs-rg31b'),
                dict(method='MESSAGE', status=200, warning='399 mcptt-xs "xs31 removed"', match='xs-rg31c'),
                dict(method='MESSAGE', status=200, warning='399 mcptt-xs "xs31 user regroup"', match='xs-rg31d')),
        regroup_msg('group', regroup_xml('create', f'sip:xs-rg31a-{stamp}@{D}', remote, groups=[EXT3])),
        regroup_msg('user', regroup_xml('create', f'sip:xs-rg31b-{stamp}@{D}', remote, users=[b])),
        regroup_msg('remove', regroup_xml('remove', f'sip:xs-rg31c-{stamp}@{D}', remote)),
        regroup_msg('user-ok', regroup_xml('create', f'sip:xs-rg31d-{stamp}@{D}', remote, users=[b])),
        S.wait(1),
        regroup_msg('cleanup', regroup_xml('remove', f'sip:xs-rg31d-{stamp}@{D}', remote)),
    ])
    for step, kind, rows in (('group', 'group', ('16.2.2.2/p2/1)', '16.2.2.2/p2/2)', '16.2.2.2/p2/3)')),
                             ('user', 'user', ('16.3.2.2/p2/1)', '16.3.2.2/p2/2)', '16.3.2.2/p2/3)'))):
        mark = f'xs-rg31{"a" if kind == "group" else "b"}'
        tries = incoming(r, 'X', 'MESSAGE', mark)
        other = [m for m in r.incoming(method='MESSAGE') if m['ua'] == 'Y' and mark in m['raw']]
        t.check(f'{kind} regroup request on ptt-remote: X, its controlling function, answers 480', 'the '
                'participating function selects another controlling function and sends the request there (not '
                'the 480 to probe-a)', R(*rows), bool(tries) and (len(tries) > 1 or bool(other))
                and r.status(step) != 480, 'a second MESSAGE to another controlling function',
                f'{xs_outcome(r, step)}; MESSAGEs at X {len(tries)}, at another function {len(other)}')
    t.check('removal request of a regroup on ptt-remote; X answers 200 (OK) with Warning 399 "xs31 removed"',
            'the 200 (OK) to probe-a carries that Warning', R('16.2.2.3/p2/2)'),
            r.status('remove') == 200 and warned_text(r.final('remove'), 'xs31 removed'), '200 "xs31 removed"',
            xs_outcome(r, 'remove'))
    t.check('user regroup request on ptt-remote; X answers 200 (OK) with Warning 399 "xs31 user regroup"',
            'the 200 (OK) to probe-a carries that Warning', R('16.3.2.2/p3/2)'),
            r.status('user-ok') == 200 and warned_text(r.final('user-ok'), 'xs31 user regroup'),
            '200 "xs31 user regroup"', xs_outcome(r, 'user-ok'))


@case('MP.mgmt.32', 'mcptt-server as the non-controlling function of a regroup X controls: creation 200 (OK), group '
                    'already regrouped 403 (148), late affiliation notice to the participating function, removal')
def _(t):
    if not has_xs(t):
        return
    from mcv_probe import headers as all_headers
    y = t.lab.mcptt_id('probe-l')
    stamp = int(time.time())
    local, mine = f'sip:xs-rg32a-{stamp}@{D}', f'sip:xs-rg32b-{stamp}@{D}'
    remote = G('ptt-remote')
    xinfo = [INFO, S.info(None, None, client_id=None, extra='<anyExt>xs32</anyExt>')]
    r = t.run(uas={'A': 'probe-a', 'X': peer_ua('X')}, steps=[
        y_affiliation(t, 'y-clear', EXT, affiliate=False),
        regroup_msg('local', regroup_xml('create', local, PRECONF, groups=[EXT2])),
        S.wait(0.5),
        x_message('taken', [xinfo, [REGROUP, regroup_xml('create', f'sip:xs-rg32c-{stamp}@{D}', remote,
                                                         groups=[EXT2])]]),
        S.wait(0.5),
        x_message('create', [xinfo, [REGROUP, regroup_xml('create', mine, remote, groups=[EXT])]]),
        S.wait(0.5),
        y_affiliation(t, 'y-aff', EXT),
        S.wait(2),
        y_affiliation(t, 'y-deaff', EXT, affiliate=False),
        x_message('remove', [[REGROUP, regroup_xml('remove', mine)]]),
        S.wait(0.5),
        regroup_msg('local-rm', regroup_xml('remove', local)),
        S.wait(0.5),
    ])
    st = xs_status(t)
    t.check('probe-a regroups ptt-ext2 (local regroup, 200)', 'X\'s creation of a regroup of ptt-ext2 is refused '
            '403 with warning 148 "group is regrouped"', R('16.2.4.1/p1/2)a)', '16.2.4.1/p1/2)a)i)'),
            r.status('local') == 200 and r.status('taken') == 403 and 148 in mc_codes(r.final('taken')), '403 148',
            f'local {r.status("local")}; {xs_outcome(r, "taken")}')
    t.check('after the refusal', 'ptt-ext2 stays in probe-a\'s regroup only (the remaining steps not processed: '
            'no regroup of X stored)', R('16.2.4.1/p1/2)a)ii)'),
            r.status('taken') == 403 and f'sip:xs-rg32c-{stamp}@{D}' not in str(st.get('regroups', {})),
            'no xs-rg32c', sorted(k for k in st.get('regroups', {}) if 'xs-rg32' in k))
    t.check('X asks mcptt-server, controlling function of ptt-ext, to take part in its regroup of ptt-ext',
            '200 (OK)', R('16.2.4.1/p1/4)', 'F.7.3/p6/1)b)'), r.status('create') == 200, 200, xs_outcome(r, 'create'))
    t.check('X removes its regroup', '200 (OK)', R('16.2.4.2/p1/2)'), r.status('remove') == 200, 200,
            xs_outcome(r, 'remove'))
    aff_at = (r.final('y-aff') or {}).get('time', 0)
    notices = [m for m in incoming(r, 'X', 'MESSAGE', '<regroup-action>create') if m['time'] >= aff_at - 0.2
               and mine in m['raw']]
    m = notices[0] if notices else None
    created = r.sent('create')
    t.check('X (participating function of probe-l) affiliates probe-l to ptt-ext while ptt-ext is in X\'s regroup',
            'mcptt-server, the server owning ptt-ext, sends a regroup notice MESSAGE towards probe-l\'s participating '
            'function X (clause 16.2.4.3)', R('9.2.2.3.3/p2/15)'), r.status('y-aff') == 200 and m is not None,
            'a MESSAGE at X', f'affiliation {xs_outcome(r, "y-aff")}; {len(notices)} notices at X')
    if m is None:
        return
    found = regroup_of(m)
    t.check('the late notice: Request-URI', f'the PSI of the terminating participating function {xpsi()}',
            'TS 24.379 16.2.4.3', bare(request_uri(m)) == xpsi(), xpsi(), request_uri(m))
    t.check('the late notice: Accept-Contact', 'copies of those of X\'s creation request', 'TS 24.379 16.2.4.3',
            sorted(all_headers(m, 'accept-contact')) == sorted(all_headers(created, 'accept-contact')),
            all_headers(created, 'accept-contact') if created else '', all_headers(m, 'accept-contact'))
    t.check('the late notice: regroup body', 'from the regroup body of X\'s creation request (identity, '
            'preconfigured group, groups, action create), <users-for-regroup> probe-l', 'TS 24.379 16.2.4.3',
            found is not None and created is not None and found[:4] == regroup_of(created)[:4] and found[4] == [y],
            regroup_of(created) if created else '', found)


@case('MP.mgmt.33', 'Implicit affiliation at the controlling function: an emergency group call passed on by X for '
                    'probe-l (not affiliated): eligible member affiliated with its client, ineligible users refused')
def _(t):
    if not has_xs(t):
        return
    y = t.lab.mcptt_id('probe-l')
    remote = G('ptt-remote')
    client = f'urn:uuid:00000000-0000-0000-0000-{int(time.time()) % 10 ** 12:012d}'
    gdd = ('<?xml version="1.0"?><filter-set xmlns="urn:ietf:params:xml:ns:simple-filter"><ns-bindings>'
           '<ns-binding prefix="pidf" urn="urn:ietf:params:xml:ns:pidf"/>'
           f'<ns-binding prefix="mcpttPI10" urn="{AFF_NS}"/></ns-bindings><filter id="gdd">'
           '<what><include>//pidf:presence/pidf:tuple/pidf:status/pidf:affiliation/@pidf:client'
           '[@pidf:status="affiliated"]</include></what></filter></filter-set>')
    before = (xs_status(t).get('affiliations') or {}).get(y) or []
    r = t.run(uas={'A': 'probe-a', 'B': dict(user='probe-b', affiliate=[EXT]), 'X': peer_ua('X')}, steps=[
        y_affiliation(t, 'y-clear', EXT, affiliate=False),
        S.subscribe('gdd', 'presence', f'sip:mcptt@{D}', parts=[[INFO, S.info(None, EXT)], [FILTER, gdd]],
                    expires='4294967295'),
        S.wait(1),
        y_call(t, 'nogroup', f'sip:xs-no-group@{D}', emergency=True, client=client),
        y_call(t, 'closed', CLOSED, emergency=True, client=client),
        y_call(t, 'remote', remote, emergency=True, client=client),
        y_call(t, 'remotechat', G('ptt-remotechat'), client=client, session_type='chat'),
        y_call(t, 'em', EXT, emergency=True, client=client),
        S.wait(3),
        S.bye('bye', 'em', ua='X'),
        S.wait(0.5),
        S.request('unsub', 'SUBSCRIBE', dialog='gdd', headers={'Event': 'presence', 'Expires': '0'}),
    ])
    time.sleep(1)
    after = (xs_status(t).get('affiliations') or {}).get(y) or []
    t.run(uas={'X': peer_ua('X')}, steps=[y_affiliation(t, 'y-end', EXT, affiliate=False),
                                          y_affiliation(t, 'y-end-remote', remote, affiliate=False)])
    call_at = (r.sent('em') or {}).get('time', 0)
    seen = [m for m in r.incoming(ua='A', method='NOTIFY') if m['time'] >= call_at and y in m['body']]
    note = seen[-1]['body'] if seen else ''
    tup = re.search(r'<tuple id="' + re.escape(y) + r'".*?</tuple>', note, re.S)
    t.check('X passes on an emergency group call of probe-l (a member of ptt-ext, not affiliated)', 'eligible: '
            'probe-l is implicitly affiliated and the call proceeds (200)',
            R('9.2.2.3.6/p2/1)', '9.2.2.3.6/p2/2)', '9.2.2.3.8/p2', '9.2.2.3.8/p2/1)', '9.2.2.3.8/p2/2)',
              '9.2.2.3.8/p2/6)', '9.2.2.3.7/p2/1)', '9.2.2.3.7/p2/2)', '9.2.2.3.7/p2/3)a)', '9.2.2.3.7/p2/3)b)',
              '9.2.2.3.7/p2/4)a)', '9.2.2.3.7/p2/4)b)', '9.2.2.3.7/p2/4)c)', '9.2.2.3.7/p2/4)c)i)',
              '9.2.2.3.7/p2/4)c)ii)'),
            r.status('em') == 200 and EXT not in before and EXT in after, 'call 200; probe-l affiliated to ptt-ext',
            f'{xs_outcome(r, "em")}; affiliations of probe-l before {before}, during/after {after}')
    t.check('the implicit affiliation: the affiliation status change procedure (clause 9.2.2.3.5)', 'probe-a, '
            'subscribed to the dynamic data of ptt-ext, is sent a NOTIFY with probe-l affiliated, its client the '
            'MCPTT client ID of the request', R('9.2.2.3.7/p2/5)', '9.2.2.3.7/p2/4)d)i)'),
            tup is not None and client in tup[0], f'tuple {y} with client {client}',
            (tup[0] if tup else note)[:400] or 'no NOTIFY naming probe-l')
    t.check('the implicit affiliation: the expiration time of probe-l\'s entry', 'set by local policy',
            R('9.2.2.3.7/p2/4)d)ii)'), 'expires' in (tup[0] if tup else ''), 'an expires in the entry',
            (tup[0] if tup else note)[:400] or 'no NOTIFY naming probe-l',
            'the expiration of the entry shows only in the NOTIFY (no status field)')
    t.check('X passes on an emergency group call of probe-l for ptt-closed (probe-l not a member)', 'ineligible: '
            '403 (the membership check first, or 120), probe-l not affiliated', R('9.2.2.3.8/p2/4)'),
            r.status('closed') == 403 and CLOSED not in after, '403', xs_outcome(r, 'closed'))
    t.check('X passes on an emergency group call of probe-l for a group the GMS does not have', 'ineligible: '
            'refused, probe-l not affiliated', R('9.2.2.3.8/p2/3)'),
            (r.status('nogroup') or 0) >= 400 and f'sip:xs-no-group@{D}' not in after, 'refused',
            xs_outcome(r, 'nogroup'))
    t.check('X passes on an emergency group call of probe-l for ptt-remote (a group not served here: no group '
            'information entry)', 'ineligible: refused, probe-l not affiliated', R('9.2.2.3.8/p2/5)'),
            (r.status('remote') or 0) >= 400 and remote not in after, 'refused',
            f'{xs_outcome(r, "remote")}; probe-l affiliated to {after}')


@case('MP.mgmt.40', 'Ad hoc group call INVITE of X (probe-ctl, a controlling function on another server) for users '
                    'served here (TS 24.379 clause 17.3.2.1.2): without isfocus 403 (104); a user with no binding 404; '
                    'with isfocus the user invited')
def _(t):
    if not has_xs(t):
        return
    b, n = t.lab.mcptt_id('probe-b'), t.lab.mcptt_id('probe-n')
    adhoc = f'sip:xs-adhoc-{int(time.time()) % 100000}@{D}'

    def x_adhoc(name, target, isfocus=True):
        info_ = S.info('adhoc', target, client_id=None,
                       extra=S.uri('mcptt-calling-user-id', t.lab.mcptt_id('probe-l'))
                       + S.uri('mcptt-calling-group-id', adhoc))
        contact = '<sip:xs-adhoc@{{ip}}:{{port}};transport=tcp>' + (';isfocus' if isfocus else '') + ';+g.3gpp.mcptt'
        headers = {'P-Asserted-Identity': f'<{xpsi()}>', 'P-Asserted-Service': XS_ICSI, 'Contact': contact,
                   'Answer-Mode': 'Auto'}
        return S.invite(name, info_, ua='X', headers=headers, **{'from': xpsi()})
    r = t.run(uas={'B': 'probe-b', 'X': peer_ua('X')}, steps=[
        x_adhoc('nofocus', b, isfocus=False),
        S.expect('b-none', 'INVITE', ua='B', timeout=1.5, absent=True),
        x_adhoc('nobinding', n),
        x_adhoc('ok', b),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5),
        S.wait(0.5),
        S.bye('bye', 'ok', ua='X'),
        S.wait(0.5),
    ])
    t.check('X invites probe-b to an ad hoc group call with a Contact without isfocus',
            '403 (Forbidden) with warning 104 "isfocus not assigned"; probe-b not invited', R('17.3.2.1.2/p2/2)'),
            r.status('nofocus') == 403 and any(c == 104 for c, _ in mc_warnings(r.final('nofocus')))
            and r.received('b-none') is None, '403 104', xs_outcome(r, 'nofocus'))
    t.check('X invites probe-n (served here, not registered: no binding) to an ad hoc group call',
            '404 (Not Found)', R('17.3.2.1.2/p2/5)'), r.status('nobinding') == 404, 404, xs_outcome(r, 'nobinding'))
    t.check('X invites probe-b with isfocus', 'plumbing: probe-b invited, the call answered 200',
            'TS 24.379 17.3.2.1.2', r.status('ok') == 200 and r.received('b-inv') is not None, '200; INVITE at probe-b',
            f'{xs_outcome(r, "ok")}; INVITE at probe-b {r.received("b-inv") is not None}')


# ==============================================================================
# The split-lab cases (ports of MV.misc.22/23): mcv_lab.py prepare --service mcptt --split: mcptt-server controls (and
# owns the functional aliases), mcptt-part-1 serves probe-a and probe-n, mcptt-part-2 probe-b and probe-c. On another
# lab each records one 'na' check.
import secrets  # noqa: E402

PART1, PART2 = 'mcptt-part-1', 'mcptt-part-2'


def on_lab(t, service, what, row):
    import json
    if service in json.loads(t.lab.compose_file.read_text()).get('services', {}):
        return True
    t.check('lab', f'the {what} variant ({service} in the compose file)', row, 'na', service, 'absent',
            f'run this case on the {what} lab')
    return False


def top_via(m):
    from mcv_probe import headers as all_headers
    return (all_headers(m, 'via') or [''])[0]


def from_part(cap, name, method=None):
    """Requests a server sent (its Via on top)."""
    return [m for m in cap if m['request'] and name in top_via(m) and (method is None or m['method'] == method)]


def split_aff(ua, groups, name):
    """An own affiliation PUBLISH with a fresh p-id; the participating function passes it to the controlling one
    (TS 24.379 clause 9.2.2.2.6)."""
    return S.publish(name, 'presence', own(groups, f'{name}-{secrets.token_hex(4)}'), ua=ua, expires='4294967295')


@case('MP.mgmt.34', 'Split lab: another user\'s functional alias status subscription (target served by the other '
                    'participating server) forwarded; the subscription to the users of an alias forwarded to the '
                    'server owning the alias')
def _(t):
    if not on_lab(t, PART1, 'split', 'TS 24.379 9A.2.2.2.9'):
        return
    b = t.lab.mcptt_id('probe-b')
    r = t.run(uas={'A': 'probe-a', 'B': 'probe-b'}, steps=[
        S.wait(1),
        fa_publish('b-on', [PATROL], f'm34-b-{secrets.token_hex(3)}', ua='B'),
        S.wait(1),
        S.subscribe('other', 'presence', f'sip:mcptt@{D}', parts=[[INFO, info(b, ext=FA_STATUS)]]),
        S.wait(1.5),
        S.subscribe('users', 'presence', f'sip:mcptt@{D}', expires='4294967295',
                    parts=[[INFO, info(PATROL, ext=req_type('fa-user-status-determination'))]]),
        S.wait(1.5),
        unsub('other-end', 'other'), unsub('users-end', 'users'),
        fa_publish('b-off', [], f'm34-b-off-{secrets.token_hex(3)}', ua='B', expires='0'),
    ])
    p1 = t.sip_capture(PART1)
    subs = from_part(p1, PART1, 'SUBSCRIBE')
    fwd = [m for m in subs if b in (part(m, INFO) or '') and 'fa-user-status' not in m['body']]
    m = fwd[0] if fwd else None
    mi = part(m, INFO) if m else ''
    seen = notifies(r, 'A', 'other')
    t.check('probe-a (mcptt-part-1) subscribes to the functional alias status of probe-b (mcptt-part-2)',
            'mcptt-part-1 sends a SUBSCRIBE toward the participating function of probe-b, the 200 (OK) and the NOTIFY '
            'come back to probe-a', R('9A.2.2.2.9/p2/1)', '9A.2.2.2.9/p2/2)', '9A.2.2.2.9/p2/3)', '9A.2.2.2.9/p2/3)a)',
                                      '9A.2.2.2.9/p2/3)d)', '9A.2.2.2.9/p2/4)', '9A.2.2.2.9/p3'),
            m is not None and r.status('other') == 200 and bool(seen), 'a SUBSCRIBE from part-1, 200, NOTIFY at A',
            f'{outcome(r, "other")}; part-1 SUBSCRIBEs {[x["line"][:70] for x in subs]}; NOTIFY {len(seen)}')
    if m is not None:
        t.check('the forwarded SUBSCRIBE: P-Asserted-Identity', 'the PSI of the participating function mcptt-part-1',
                R('9A.2.2.2.9/p2/3)b)'), 'part' in (header(m, 'p-asserted-identity') or '') or
                header(m, 'p-asserted-identity') not in (None, ''), 'the PSI of mcptt-part-1',
                header(m, 'p-asserted-identity'))
        t.check('the forwarded SUBSCRIBE: mcptt-info', '<mcptt-request-uri> probe-b, <mcptt-calling-user-id> probe-a',
                R('9A.2.2.2.9/p2/3)c)', '9A.2.2.2.9/p2/3)c)A)', '9A.2.2.2.9/p2/3)c)B)'),
                xml_text(mi, 'mcptt-request-uri') == b and
                xml_text(mi, 'mcptt-calling-user-id') == t.lab.mcptt_id('probe-a'),
                f'{b} / {t.lab.mcptt_id("probe-a")}',
                f'{xml_text(mi, "mcptt-request-uri")} / {xml_text(mi, "mcptt-calling-user-id")}')
    users = [x for x in subs if 'fa-user-status' in x['body']]
    u = users[0] if users else None
    ui = part(u, INFO) if u else ''
    t.check('probe-a (mcptt-part-1) subscribes to the users of patrol-car-12 (owned by mcptt-server)', 'mcptt-part-1 '
            'passes the SUBSCRIBE on to the controlling function of the alias; the 200 (OK) comes back',
            R('9A.2.2.2.10/p2/2)', '9A.2.2.2.10/p2/3)', '9A.2.2.2.10/p2/4)', '9A.2.2.2.10/p2/4)a)',
              '9A.2.2.2.10/p2/4)d)', '9A.2.2.2.10/p2/5)'),
            u is not None and r.status('users') == 200, 'a SUBSCRIBE from part-1, 200',
            f'{outcome(r, "users")}; part-1 SUBSCRIBEs {[x["line"][:70] for x in subs]}')
    if u is not None:
        t.check('the forwarded SUBSCRIBE to the users of an alias: P-Asserted-Identity and mcptt-info',
                'PAI the PSI of mcptt-part-1; <mcptt-request-uri> the alias, <mcptt-calling-user-id> probe-a',
                R('9A.2.2.2.10/p2/4)b)', '9A.2.2.2.10/p2/4)c)', '9A.2.2.2.10/p2/4)c)A)', '9A.2.2.2.10/p2/4)c)B)'),
                bool(header(u, 'p-asserted-identity')) and xml_text(ui, 'mcptt-request-uri') == PATROL and
                xml_text(ui, 'mcptt-calling-user-id') == t.lab.mcptt_id('probe-a'),
                f'{PATROL} / {t.lab.mcptt_id("probe-a")}',
                f'PAI {header(u, "p-asserted-identity")}; {xml_text(ui, "mcptt-request-uri")} / '
                f'{xml_text(ui, "mcptt-calling-user-id")}')
    users_seen = notifies(r, 'A', 'users')
    t.check('the subscription to the users of patrol-car-12 passed on by mcptt-part-1',
            'the response and, for the subscription, the NOTIFY requests are forwarded to probe-a',
            R('9A.2.2.2.10/p3'), r.status('users') == 200 and bool(users_seen), '200 (OK) and a NOTIFY at probe-a',
            f'{outcome(r, "users")}; {len(users_seen)} NOTIFY at probe-a')


@case('MP.mgmt.35', 'Split lab: functional alias and affiliation entries after expiry: a new activation or affiliation '
                    'published again to the controlling function', slow=True)
def _(t):
    if not on_lab(t, PART1, 'split', 'TS 24.379 9A.2.2.2.3'):
        return
    tag = secrets.token_hex(3)
    r = t.run(uas={'A': 'probe-a'}, steps=[
        S.wait(2),
        fa_publish('on', [PATROL], f'm35-on-{tag}'),
        S.wait(1),
        fa_publish('off', [], f'm35-off-{tag}', expires='0'),
        split_aff('A', [FIELD], 'aff'),
        S.wait(1),
        split_aff('A', [], 'deaff'),
        S.wait(68),
        fa_publish('on-again', [PATROL], f'm35-again-{tag}'),
        split_aff('A', [FIELD], 'aff-again'),
        S.wait(2),
        fa_publish('off-end', [], f'm35-end-{tag}', expires='0'),
        split_aff('A', [], 'deaff-end'),
    ], timeout=200)
    p1 = t.sip_capture(PART1)
    t_again = (r.sent('on-again') or {}).get('time', 1e18)
    pubs = [m for m in from_part(p1, PART1, 'PUBLISH') if m['time'] >= t_again - 0.5]
    fa = [m for m in pubs if 'functionalAlias' in m['body']]
    aff = [m for m in pubs if 'affiliation' in m['body'] and 'functionalAlias' not in m['body']]
    t.check('probe-a activates patrol-car-12 again 68 s after deactivating it (its entry, "deactivating", expired '
            'after 2 x timer F)', 'mcptt-part-1 publishes the activation to the server owning the alias '
            '(clause 9A.2.2.2.6)', R('9A.2.2.2.3/p2/15)b)'), r.status('on-again') == 200 and bool(fa),
            'a PUBLISH from part-1', f'{r.status("on-again")}; {[m["line"][:60] for m in fa]}')
    t.check('probe-a affiliates to ptt-field again 68 s after de-affiliating', 'mcptt-part-1 publishes the '
            'affiliation to the controlling function (clause 9.2.2.2.6)', R('9.2.2.2.3/p2/17)b)'),
            r.status('aff-again') == 200 and bool(aff), 'a PUBLISH from part-1',
            f'{r.status("aff-again")}; {[m["line"][:60] for m in aff]}')


# ==============================================================================
# The nc-lab case (port of MV.nc.7): mcv_lab.py prepare --service mcptt --temporary-merge: mcptt-south controls the
# group south; mcptt-server is the participating function of the probes.
SOUTH = 'mcptt-south'


@case('MP.mgmt.36', 'Group dynamic data of operations-south from its owning server (mcptt-south) for a client served by '
                    'mcptt-server: the group information entry lists the affiliated users and their clients')
def _(t):
    if not on_lab(t, SOUTH, 'temporary-merge (nc)', 'TS 24.379 9.2.2.3.2'):
        return
    south = f'sip:operations-south@{D}'
    r = t.run(uas={'B': 'probe-b', 'C': 'probe-c'}, steps=[
        S.subscribe('c-own', 'presence', f'sip:mcptt@{D}', ua='C'),
        S.subscribe('gdd', 'presence', f'sip:mcptt@{D}', ua='C', expires='4294967295',
                    parts=[[INFO, S.info(None, south)], [FILTER, gdd_filter()]]),
        S.wait(1.5),
        S.subscribe('b-own', 'presence', f'sip:mcptt@{D}', ua='B'),
        split_aff('B', [south], 'b-aff'),
        S.wait(2.5),
        unsub('unsub', 'gdd', ua='C'),
        split_aff('B', [], 'b-deaff'),
        S.wait(0.5),
    ])
    cap = t.sip_capture(SOUTH)
    b_id = t.lab.mcptt_id('probe-b')
    b_client = r.ua('B').get('client_id')
    at_south = [m for m in cap if m['request'] and m['method'] == 'SUBSCRIBE' and 'simple-filter' in (m['body'] or '')]
    from_south = [m for m in cap if m['request'] and m['method'] == 'NOTIFY' and SOUTH in top_via(m)
                  and b_id in (m['body'] or '') and f'entity="{south}"' in (m['body'] or '')]
    seen = notifies(r, 'C', 'gdd')
    pub = (r.final('b-aff') or {}).get('time', 0)
    later = [m for m in seen if m['time'] >= pub and b_id in (m.get('body') or '')]
    pidf = (part(later[-1], PIDF) or later[-1]['body']) if later else ''
    step = 'probe-c (served by mcptt-server) subscribes to the dynamic data of south; probe-b affiliates to south'
    t.check(step, 'the subscription reaches the server owning south (mcptt-south), is accepted, and mcptt-south '
            'notifies the change', 'TS 24.379 9.2.2.2.16; TS 24.379 9.2.2.3.9',
            r.status('gdd') == 200 and bool(at_south) and bool(from_south),
            '200, SUBSCRIBE seen at mcptt-south, its NOTIFY naming probe-b',
            f'{outcome(r, "gdd")}, {len(at_south)} SUBSCRIBE at mcptt-south, {len(from_south)} NOTIFY from it; '
            f'b-aff {outcome(r, "b-aff")}')
    t.check(step, 'mcptt-south keeps a group information entry for south: the NOTIFY after the change lists probe-b '
            'as an affiliated user of south', R('9.2.2.3.2/p1', '9.2.2.3.2/p2/1)', '9.2.2.3.2/p2/3)',
                                               '9.2.2.3.2/p3/1)', '9.2.2.3.10/p1/1)a)', '9.2.2.3.10/p1/1)b)'),
            bool(later) and south in pidf, f'a NOTIFY for {south} naming {b_id}',
            f'{len(seen)} NOTIFY, {len(later)} naming probe-b')
    t.check(step, 'the user entry holds probe-b\'s client and an expiration time (the "expires" attribute)',
            R('9.2.2.3.2/p3/2)', '9.2.2.3.2/p3/3)', '9.2.2.3.2/p4/1)'),
            bool(later) and (b_client or '') in pidf and re.search(r'expires="[^"]+"', pidf) is not None,
            f'client {b_client} and expires=', pidf[:600] if later else 'no NOTIFY')


# ------------------------------------------------------------------------------
def peer_resolution_subscribe(name, alias, expires='4294967295'):
    """A functional alias resolution SUBSCRIBE of another server (TS 24.379 clause 9A.2.2.2.8): the alias in
    <mcptt-request-uri>, no <mcptt-calling-user-id>, the per-functional alias filter (clause 9A.3.2.2)."""
    headers = {'Event': 'presence', 'Accept': PIDF}
    if expires is not None:
        headers['Expires'] = expires
    return peer(name, 'SUBSCRIBE', headers=headers, parts=[[INFO, peer_info(alias)], [FILTER, fa_filter(alias)]])


@case('MP.mgmt.37', 'Functional alias resolution subscription from another MCPTT server at the server owning the '
                    'alias (TS 24.379 clauses 9A.2.2.3.7, 9A.2.2.3.8): 423, unknown alias, 200 and the NOTIFY with '
                    'the users that activated it, Expires 0')
def _(t):
    if not has_peer(t):
        return
    c = t.lab.mcptt_id('probe-c')
    none = f'sip:no-such.alias@{D}'
    r = t.run(uas={'P': P}, steps=[
        peer_resolution_subscribe('res-none', PATROL, expires=None),
        peer_resolution_subscribe('res-short', PATROL, expires='3600'),
        peer_resolution_subscribe('res-unknown', none),
        peer_resolution_subscribe('res', PATROL),
        S.wait(1),
        peer_fa('act', PATROL, c),
        S.wait(1.5),
        peer_resolution_subscribe('res-once', PATROL, expires='0'),
        S.wait(1),
        peer_fa('off', PATROL, c, expires='0'),
        S.wait(1),
        S.request('unsub', 'SUBSCRIBE', ua='P', dialog='res', headers={'Event': 'presence', 'Expires': '0'}),
        S.wait(0.5),
    ])
    for step, item, text, status in (
            ('res-none', '9A.2.2.3.7/p2/2)', 'without Expires', 423),
            ('res-short', '9A.2.2.3.7/p2/2)', 'Expires 3600', 423),
            ('res-unknown', '9A.2.2.3.7/p2/3)', 'an alias the server does not have', 403)):
        final = r.final(step)
        extra = status != 423 or header(final, 'Min-Expires') == '4294967295'
        t.check(f'probe-peer\'s functional alias resolution SUBSCRIBE, {text}', f'{status}' +
                (' with Min-Expires 4294967295' if status == 423 else ''), R(item),
                r.status(step) == status and extra, status, f'{r.status(step)} {header(final, "Min-Expires")!r}')
    step = 'probe-peer\'s functional alias resolution SUBSCRIBE for patrol-car-12 (Expires 4294967295)'
    t.check(step, 'the alias identified from <mcptt-request-uri>: accepted, 200 (OK)',
            R('9A.2.2.3.7/p2/1)', '9A.2.2.3.7/p2/4)'), r.status('res') == 200, 200, outcome(r, 'res'))
    seen = notifies(r, 'P', 'res')
    t_act = (r.sent('act') or {}).get('time', 1e18)
    t_off = (r.sent('off') or {}).get('time', 1e18)
    listed = [m for m in seen if t_act <= m['time'] < t_off and any(x == c for x, _, _ in fa_entries(m))]
    good = [m for m in listed if f'entity="{PATROL}"' in m['body'] and 'application/pidf+xml' in
            (header(m, 'content-type') or '')]
    t.check(step, 'a NOTIFY in the subscription when probe-c activates the alias: a PIDF of the alias listing '
            'probe-c (the users of its functional alias information entry)', R('9A.2.2.3.7/p3', '9A.2.2.3.8/p1/1)a)',
                                                                             '9A.2.2.3.8/p1/1)b)', '9A.2.2.3.8/p1/2)',
                                                                             '9A.2.2.3.8/p1/3)', '9A.2.2.3.8/p1/4)'),
            r.status('res') == 200 and bool(good), 'NOTIFY, entity patrol-car-12, user probe-c',
            [fa_entries(m) for m in seen][-4:])
    once = notifies(r, 'P', 'res-once')
    t.check('probe-peer\'s resolution SUBSCRIBE with Expires 0', '200 (OK) and one NOTIFY with the current users '
            '(probe-c), the subscription terminated', R('9A.2.2.3.7/p2/4)', '9A.2.2.3.8/p1/4)'),
            r.status('res-once') == 200 and bool(once) and any(x == c for x, _, _ in fa_entries(once[0]))
            and 'terminated' in (header(once[-1], 'subscription-state') or ''),
            '200, NOTIFY probe-c, terminated', (r.status('res-once'), [fa_entries(m) for m in once],
                                                [header(m, 'subscription-state') for m in once]))


# ------------------------------------------------------------------------------
@case('MP.mgmt.38', 'Overload (lab overload: mcv_lab.py overload, mcptt.overload one call, 4 new requests a second, '
                    'Retry-After 7): a new call while one is up and the MESSAGE requests past the rate are refused '
                    '500 with Retry-After')
def _(t):
    import json as _json
    cfg = _json.loads((t.lab.directory / 'generated/mcptt-server.json').read_text())
    if not (cfg.get('mcptt') or {}).get('overload'):
        t.check('lab', 'the case needs the overload lab (mcv_lab.py overload)', '', 'na', 'overload', 'none')
        return
    b, c = t.lab.mcptt_id('probe-b'), t.lab.mcptt_id('probe-c')
    fill = [S.message(f'fill-{k}', [[LOCATION_INFO, CONFIGURATION], [LISTS, S.lists([b])]]) for k in range(4)]
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[FIELD]), 'B': dict(user='probe-b', affiliate=[FIELD]),
                   'C': 'probe-c'}, steps=[
        S.group_call('call', FIELD),
        S.expect('b-invite', 'INVITE', ua='B', timeout=5),
        S.wait(1.2),
        S.private_call('second', b, ua='C', timeout=4),
        S.wait(1.2),
        *fill,
        S.message('config', [[LOCATION_INFO, CONFIGURATION], [LISTS, S.lists([b])]]),
        S.message('request', [[LOCATION_INFO, loc_request('mgmt38')], [LISTS, S.lists([b])]]),
        regroup_msg('regroup', regroup_xml('create', f'sip:mgmt-rg-38@{D}', PRECONF, groups=[FIELD])),
        S.wait(1.5),
        S.message('after', [[LOCATION_INFO, CONFIGURATION], [LISTS, S.lists([b])]]),
        S.bye('bye', 'call'),
    ])
    _ = c

    def busy(name):
        final = r.final(name)
        return r.status(name) == 500 and header(final, 'Retry-After') == '7' if final else False
    t.check('probe-a calls ptt-field', 'plumbing: set up (200)', 'TS 24.379 10.1.1.4.1', r.status('call') == 200, 200,
            r.status('call'))
    t.check('a private call while the one call allowed is up', '500 with Retry-After 7 (lack of resources)',
            'TS 24.379 11.1.1.3.1.1', busy('second'), '500, Retry-After 7',
            (r.status('second'), header(r.final('second'), 'Retry-After') if r.final('second') else None))
    t.check('4 MESSAGE requests within a second', 'accepted (the limit is 4)', 'TS 24.379 13.2.2A',
            all(r.status(f'fill-{k}') == 200 for k in range(4)), '200 x4', [r.status(f'fill-{k}') for k in range(4)])
    for name, row, what in (('config', '13.2.2A/p1/1)', 'location reporting configuration request'),
                            ('request', '13.2.3.2/p1/1)', 'location information request'),
                            ('regroup', '16.2.3.1/p1/1)', 'regroup creation request')):
        final = r.final(name)
        t.check(f'a {what} past the rate (risk of congestion)', '500 (Server Internal Error) with Retry-After',
                R(row), busy(name), '500, Retry-After 7',
                (r.status(name), header(final, 'Retry-After') if final else None))
    t.check('a request a second later', 'accepted again', 'TS 24.379 13.2.2A', r.status('after') == 200, 200,
            r.status('after'))
