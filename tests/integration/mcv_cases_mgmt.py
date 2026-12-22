#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Active MCVideo server probe, family mgmt (rows2/probe-mgmt.csv): TS 24.281 clauses 8 (affiliation), 18 (location),
20 (functional aliases), 21 (regroup). Edited by the mgmt family only; API in mcv_probe.py and MCV_PROBE.md.

Lab facts the cases rely on (lab-mcvp/generated): mcvideo.location max_age_ms 4000 and wait_ms 4000, the emergency
alert area "hazard" (48.047..48.053 N, 2.047..2.053 E) and the group area of sip:operations@mcx.test
(48.017..48.023 N, 2.017..2.023 E); client-c shares its location only with bob; the functional aliases
control-room (max 1 activation, take-over allowed) and patrol-car-12-camera (max 2) list the probe users; probe-n has
no MCVideo right (no regroup, binding, alias query, location request or configuration, affiliation of others).
"""

import datetime
import math
import re

from mcv_probe import LISTS, LOCATION_INFO, PIDF, S, VIDEO_INFO, case, header, mc_warnings, part, parts, ref, \
    xml_all, xml_attr, xml_text

V = '24.281@19.6.0:'
D = 'mcx.test'
LOC_NS = 'urn:3gpp:ns:mcvideoLocationInfo:1.0'
CONFIGURATION = ('<?xml version="1.0"?><location-info xmlns="urn:3gpp:ns:mcvideoLocationInfo:1.0">'
                 '<Configuration ConfigScope="Full"><NonEmergencyLocationInformation><ServingEcgi/>'
                 '<minimumIntervalLength>10</minimumIntervalLength></NonEmergencyLocationInformation>'
                 '<TriggeringCriteria/></Configuration></location-info>')
# Two trigger criteria without TriggerId (TS 24.281 clause 18.2.2A step 7 a)).
CONFIG_NO_IDS = ('<?xml version="1.0"?><location-info xmlns="urn:3gpp:ns:mcvideoLocationInfo:1.0">'
                 '<Configuration ConfigScope="Full"><NonEmergencyLocationInformation><ServingEcgi/>'
                 '<minimumIntervalLength>10</minimumIntervalLength></NonEmergencyLocationInformation>'
                 '<TriggeringCriteria><PeriodicReport>61</PeriodicReport><TravelledDistance>517</TravelledDistance>'
                 '</TriggeringCriteria></Configuration></location-info>')
AC = ['*;+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mcvideo";require;explicit',
      '*;+g.3gpp.mcvideo;require;explicit']
FA_NS = 'urn:3gpp:ns:mcvideoPresInfoFA:1.0'
AFF_NS = 'urn:3gpp:ns:mcvideoPresInfo:1.0'
FILTER = 'application/simple-filter+xml'
REGROUP = 'application/vnd.3gpp.mcvideo-regroup+xml'
COMMAND = 'application/vnd.3gpp.mcvideo-affiliation-command+xml'
FIELD, CHAT, CLOSED, OPS = (f'sip:video-field@{D}', f'sip:video-chat@{D}', f'sip:video-closed@{D}',
                            f'sip:operations@{D}')
PRECONF = f'sip:video-regroup@{D}'
CONTROL, PATROL = f'sip:control-room.alias@{D}', f'sip:patrol-car-12-camera.alias@{D}'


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
    """An mcvideo-info with <mcvideo-request-uri> (uri), the client ID and <anyExt> (ext)."""
    return S.info(None, uri, client_id=client, extra=f'<anyExt>{ext}</anyExt>' if ext else '', **elements)


def req_type(value):
    return f'<req-type><mcvideoString>{value}</mcvideoString></req-type>'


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
            f'<ns-binding prefix="mcvideoPI10" urn="{AFF_NS}"/></ns-bindings><filter id="gdd"><what>'
            '<include>//pidf:presence/pidf:groupStatus/@pidf:ModifiedBy</include>'
            '<include>//pidf:presence/pidf:additionalData/@pidf:groupCallOngoing</include>'
            '<include>//pidf:presence/pidf:tuple/pidf:status/pidf:affiliation/@pidf:client[@pidf:status="affiliated"]'
            '</include></what></filter></filter-set>')


def regroup_xml(action, uri, preconfigured=None, groups=(), users=()):
    out = ('<?xml version="1.0"?><mcvideoregroup xmlns="urn:3gpp:ns:preconfiguredRegroup:1.0"><mcvideoregroup-Params>'
           '<preconfig-group-id>' + (f'<preconfigured-group>{preconfigured}</preconfigured-group>' if preconfigured
                                     else '') + '</preconfig-group-id>'
           f'<mcvideo-regroup-uri><mcvideo-regroup-uri>{uri}</mcvideo-regroup-uri></mcvideo-regroup-uri>')
    if groups:
        out += '<groups-for-regroup>' + ''.join(f'<group>{g}</group>' for g in groups) + '</groups-for-regroup>'
    if users:
        out += '<users-for-regroup>' + ''.join(f'<user>{u}</user>' for u in users) + '</users-for-regroup>'
    return out + f'<regroup-action>{action}</regroup-action></mcvideoregroup-Params></mcvideoregroup>'


def binding_info(ind=None, bind=None, unbind=None):
    ext = '<request-type>fa-group-binding-req</request-type>'
    if ind is not None:
        ext += f'<binding-ind>{ind}</binding-ind>'
    if bind:
        ext += f'<binding-fa-uri>{bind}</binding-fa-uri>'
    if unbind:
        ext += f'<unbinding-fa-uri>{unbind}</unbinding-fa-uri>'
    return info(ext=ext)


def msg(name, parts, ua='A', accept=True, **kw):
    headers = dict(kw.pop('headers', {}) or {})
    if accept:
        headers.setdefault('Accept-Contact', AC)
    return S.message(name, parts, ua=ua, headers=headers, **kw)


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


# ------------------------------------------------------------------------------
@case('MV.mgmt.1', 'Location configuration and request without a target list: 403 with warning 191')
def _(t):
    b = t.lab.mcvideo_id('probe-b')
    r = t.run(uas={'A': 'probe-a'}, steps=[
        S.message('no-list', [[LOCATION_INFO, CONFIGURATION]]),
        S.message('with-list', [[LOCATION_INFO, CONFIGURATION], [LISTS, S.lists([b])]]),
        S.message('request-no-list', [[LOCATION_INFO, loc_request('mgmt1')]]),
    ])
    t.check('configuration request without application/resource-lists+xml', 'refused with 403 and warning 191',
            ref(V + '18.2.2A/p1/4)'), r.status('no-list') == 403 and warned(r, 'no-list', 191),
            '403, 191 invalid location request target client list', outcome(r, 'no-list'))
    t.check('configuration request with a target list (authorised requester)', 'accepted with 200 (OK)',
            'TS 24.281 18.2.2A', r.status('with-list') == 200, 200, r.status('with-list'))
    t.check('location information request without application/resource-lists+xml (and no functional alias)',
            'refused with 403 and warning 191', ref(V + '18.2.3.2/p1/4)'),
            r.status('request-no-list') == 403 and warned(r, 'request-no-list', 191),
            '403, 191 invalid location request target client list', outcome(r, 'request-no-list'))


@case('MV.mgmt.2', 'Location and binding requests of a public user identity without MCVideo binding: 404 warning 141')
def _(t):
    b = t.lab.mcvideo_id('probe-b')
    r = t.run(uas={'A': {'user': 'probe-a', 'authorize': False}}, steps=[
        S.message('config', [[LOCATION_INFO, CONFIGURATION], [LISTS, S.lists([b])]]),
        S.message('request', [[LOCATION_INFO, loc_request('mgmt2')], [LISTS, S.lists([b])]]),
        msg('binding', [[VIDEO_INFO, binding_info('true', bind=PATROL)], [LISTS, S.lists([FIELD])]]),
    ])
    for step, row, what in (('config', '18.2.2A/p1/3)', 'location reporting configuration request'),
                            ('request', '18.2.3.2/p1/3)', 'location information request'),
                            ('binding', '20.4.2.2.2/p1/3)', 'functional alias binding request')):
        t.check(f'{what} from a registered user that is not authorised for MCVideo (no binding)',
                'refused with 404 and warning 141', ref(V + row), r.status(step) == 404 and warned(r, step, 141),
                '404, 141 user unknown to the participating function', outcome(r, step))


@case('MV.mgmt.3', 'Location configuration for several clients: one TriggerId per criterion for all, a target not '
                   'sharing its location is ignored, the configuration is stored')
def _(t):
    b, c = t.lab.mcvideo_id('probe-b'), t.lab.mcvideo_id('probe-c')
    carol = t.lab.mcvideo_id('client-c')
    match = r'<PeriodicReport[^>]*>61<'
    r = t.run(uas={'A': 'probe-a', 'B': 'probe-b', 'C': 'probe-c'}, steps=[
        S.message('config', [[LOCATION_INFO, CONFIG_NO_IDS], [LISTS, S.lists([b, c, carol])]]),
        S.expect('at-b', 'MESSAGE', ua='B', match=match, timeout=8),
        S.expect('at-c', 'MESSAGE', ua='C', match=match, timeout=8),
        S.wait(3),
    ])
    t.check('configuration request for probe-b, probe-c and client-c', 'accepted with 200 (OK)', 'TS 24.281 18.2.2A',
            r.status('config') == 200, 200, r.status('config'))
    ids = {}
    for who, step in (('B', 'at-b'), ('C', 'at-c')):
        body = part(r.received(step), LOCATION_INFO)
        ids[who] = (xml_attr(body, 'PeriodicReport', 'TriggerId'), xml_attr(body, 'TravelledDistance', 'TriggerId'))
    same = ids['B'] == ids['C'] and all(ids['B'])
    distinct = ids['B'][0] != ids['B'][1]
    t.check('the configuration sent to probe-b and to probe-c', 'each trigger criterion has a TriggerId, the same for '
            'both clients, different for the two criteria', ref(V + '18.2.2A/p1/7)a)'),
            bool(r.received('at-b') and r.received('at-c') and same and distinct),
            'PeriodicReport and TravelledDistance with one TriggerId each, equal at B and C, not equal to each other',
            f'B {ids["B"]} C {ids["C"]}')
    carol_sip = t.lab.users['client-c']['sip_uri']
    sent = [m for m in t.sip_capture() if m['request'] and m['line'].startswith('MESSAGE ')
            and re.search(match, m.get('body', ''))]
    to_carol = [m for m in sent if carol_sip.split(':', 1)[1] in m['line']]
    to_probes = [m for m in sent if 'probe-b' in m['line'] or 'probe-c' in m['line']]
    t.check('client-c (shares its location only with bob) named as a target by probe-a',
            'no configuration MESSAGE is sent to client-c (silently ignored)', ref(V + '18.2.2A/p1/7)c)i)'),
            bool(to_probes) and not to_carol,
            'the configuration at the SIP core towards probe-b and probe-c only',
            f'{len(to_probes)} towards the probes, {len(to_carol)} towards client-c')
    # Clause 18.2.2 step 10: the configuration is stored; a report naming its TriggerId is taken against it.
    trigger = ids['B'][0] or 'none'
    r2 = t.run(uas={'B': 'probe-b'}, steps=[
        S.message('report', [[LOCATION_INFO, report(48.0, 2.0, trigger=trigger)]], ua='B'),
    ])
    t.check('probe-b reports with the TriggerId of the configuration it was sent',
            'the report is accepted against the stored configuration (200)', ref(V + '18.2.2/p1/10)'),
            r2.status('report') == 200 and bool(ids['B'][0]), 200, f'{r2.status("report")} (trigger {trigger})',
            'the stored configuration itself is not visible at the interface; the report naming its TriggerId is '
            'accepted')


@case('MV.mgmt.4', 'Location request: a stale stored location and a functional alias make the server ask the client')
def _(t):
    b = t.lab.mcvideo_id('probe-b')
    request_match = r'<Request\b'
    r = t.run(uas={'A': 'probe-a', 'B': 'probe-b'}, steps=[
        S.message('report', [[LOCATION_INFO, report(47.9, 1.9)]], ua='B'),
        S.message('fresh', [[LOCATION_INFO, loc_request('mgmt4-fresh')], [LISTS, S.lists([b])]]),
        S.expect('fresh-report', 'MESSAGE', ua='A', match=r'ReportID="mgmt4-fresh"', timeout=4),
        S.wait(5.5),
        S.message('stale', [[LOCATION_INFO, loc_request('mgmt4-stale')], [LISTS, S.lists([b])]]),
        S.expect('stale-at-b', 'MESSAGE', ua='B', match=request_match, timeout=4),
        S.wait(4.5),
        S.publish('activate', 'presence', [[VIDEO_INFO, info('{{mcvideo_id}}')],
                                           [PIDF, fa_pidf('{{mcvideo_id}}', '{{client_id}}', [PATROL], 'mgmt4')]],
                  ua='B'),
        S.wait(1),
        msg('alias', [[VIDEO_INFO, info(ext=f'<location-of-functional-alias-URI><mcvideoURI>{PATROL}</mcvideoURI>'
                                             '</location-of-functional-alias-URI>')],
                      [LOCATION_INFO, loc_request('mgmt4-alias', refresh=True)]]),
        S.expect('alias-at-b', 'MESSAGE', ua='B', match=request_match, timeout=4),
        S.publish('deactivate', 'presence', [[VIDEO_INFO, info('{{mcvideo_id}}')],
                                             [PIDF, fa_pidf('{{mcvideo_id}}', '{{client_id}}', [], 'mgmt4-off')]],
                  ua='B', expires='0'),
    ])
    stale_before = [m for m in r.incoming(ua='B', method='MESSAGE') if re.search(request_match, m['raw'])
                    and r.received('stale-at-b') and m['time'] < r.received('stale-at-b')['time']]
    t.check('request for probe-b right after its report (stored location fresh)',
            'answered from the stored location (report to probe-a with the ReportID), no request to probe-b',
            'TS 24.281 18.2.3.2', bool(r.received('fresh-report')) and not stale_before,
            'a Report ReportID="mgmt4-fresh" to probe-a', f'report {bool(r.received("fresh-report"))}, '
            f'requests to B before {len(stale_before)}')
    stale = r.received('stale-at-b')
    t.check('request for probe-b 5.5 s after its report (older than the server\'s 4 s)',
            'the server sends probe-b a location information request (clause 18.2.3.1)',
            ref(V + '18.2.3.2/p1/7A)b)iii)'), r.status('stale') == 200 and bool(stale),
            'a MESSAGE with a location-info <Request> to probe-b',
            f'{r.status("stale")}, {"request" if stale else "none"} at probe-b')
    t.check('probe-b activates patrol-car-12-camera', 'accepted (200)', 'TS 24.281 20.2.2.2.3',
            r.status('activate') == 200, 200, r.status('activate'))
    alias = r.received('alias-at-b')
    t.check('location request naming the functional alias patrol-car-12-camera in <location-of-functional-alias-URI> '
            '(no resource list, refresh)', 'the server sends probe-b, which activated the alias, a location '
            'information request', ref(V + '18.2.3.2/p1/7)b)'), r.status('alias') == 200 and bool(alias),
            '200, then a MESSAGE with a location-info <Request> to probe-b',
            f'{outcome(r, "alias")}, {"request" if alias else "none"} at probe-b',
            'step 4 read alone refuses any request without a resource list (403 191), which leaves step 7 b) '
            'unreachable: spec-defect candidate; the server answers 200')


@case('MV.mgmt.5', 'A location report entering or leaving an emergency alert area or a group area: notification')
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
    me = r.ua('A').get('mcvideo_id')

    def judge(step, element, value, group=None):
        m = r.received(step)
        body = part(m, VIDEO_INFO) or (m or {}).get('body', '')
        ok = (m is not None and xml_text(body, element) == value and xml_text(body, 'mcvideo-request-uri') == me
              and (group is None or xml_text(body, 'associated-group-id') == group))
        return ok, (f'{element}={xml_text(body, element)} request-uri={xml_text(body, "mcvideo-request-uri")} '
                    f'group={xml_text(body, "associated-group-id")}' if m else 'no MESSAGE')

    for step, value, text in (('hazard-in', 'true', 'enters'), ('hazard-out', 'false', 'leaves')):
        ok, actual = judge(step, 'emergency-alert-area-ind', value)
        t.check(f'probe-a reports a position that {text} the emergency alert area "hazard"',
                f'a MESSAGE to probe-a with <mcvideo-request-uri> probe-a and <emergency-alert-area-ind> {value} '
                '(clause 6.3.3.1.20)', ref(V + '18.2.4.1/p2/2)'), ok, value, actual)
    for step, value, text in (('group-in', 'true', 'enters'), ('group-out', 'false', 'leaves')):
        ok, actual = judge(step, 'group-geo-area-ind', value, OPS)
        t.check(f'probe-a reports a position that {text} the group geographic area of operations',
                f'a MESSAGE to probe-a with <associated-group-id> operations and <group-geo-area-ind> {value} '
                '(clause 6.3.3.1.21)', ref(V + '18.2.4.1/p2/3)'), ok, value, actual)


@case('MV.mgmt.6', 'A location configuration or request in a request to another user is removed')
def _(t):
    b = t.lab.mcvideo_id('probe-b')
    r = t.run(uas={'A': 'probe-a', 'B': 'probe-b'}, steps=[
        S.private_call('call', b, extra_parts=[(LOCATION_INFO, CONFIGURATION)]),
        S.expect('at-b', 'INVITE', ua='B', timeout=8),
        S.wait(1),
        S.bye('bye', 'call'),
    ])
    m = r.received('at-b')
    kinds = [k for k, _ in parts(m)] if m else []
    t.check('private call INVITE of probe-a carrying a location-info <Configuration> (MCVideo Accept-Contact tags)',
            'the INVITE that reaches probe-b has no application/vnd.3gpp.mcvideo-location-info+xml body',
            ref(V + '18.2.5/p3'), m is not None and LOCATION_INFO not in kinds, 'no location-info part at probe-b',
            f'{r.status("call")}; parts at B: {kinds}' if m else f'{r.status("call")}; no INVITE at probe-b')


@case('MV.mgmt.7', 'Affiliation: own change notified, another user\'s change, status and negotiated request need '
                   'authorisation, Expires 4294967295, a PIDF entity of another user is not applied')
def _(t):
    rights = [[VIDEO_INFO, info('{{ua:B:mcvideo_id}}')],
              [PIDF, aff_pidf('{{ua:B:mcvideo_id}}', '{{ua:B:client_id}}', [CHAT])]]
    command = ('<?xml version="1.0"?><command-list xmlns="urn:3gpp:ns:affiliationCommand:1.0">'
               f'<affiliate><group>{CHAT}</group></affiliate></command-list>')
    own = lambda groups, pid: [[VIDEO_INFO, info('{{mcvideo_id}}')],
                               [PIDF, aff_pidf('{{mcvideo_id}}', '{{client_id}}', groups, pid)]]
    r = t.run(uas={'A': {'user': 'probe-a', 'affiliate': [FIELD]}, 'B': 'probe-b', 'N': 'probe-n'}, steps=[
        S.subscribe('own', 'presence', 'sip:mcvideo@mcx.test'),
        S.wait(1),
        S.publish('add-chat', 'presence', own([FIELD, CHAT], 'mgmt7-1')),
        S.wait(1.5),
        S.publish('no-expires', 'presence', own([FIELD, CHAT], 'mgmt7-2'), headers={'Expires': None}),
        S.publish('short', 'presence', own([FIELD, CHAT], 'mgmt7-3'), expires='3600'),
        S.publish('entity-b', 'presence', [[VIDEO_INFO, info('{{mcvideo_id}}')],
                                           [PIDF, aff_pidf('{{ua:B:mcvideo_id}}', '{{client_id}}',
                                                           [FIELD, CHAT, OPS], 'mgmt7-4')]]),
        S.wait(1.5),
        S.publish('n-for-b', 'presence', rights, ua='N'),
        S.subscribe('n-sub-b', 'presence', 'sip:mcvideo@mcx.test', ua='N', parts=[[VIDEO_INFO,
                                                                                    info('{{ua:B:mcvideo_id}}')]]),
        msg('n-negotiated', [[VIDEO_INFO, info('{{ua:B:mcvideo_id}}')], [COMMAND, command]], ua='N'),
        S.subscribe('a-sub-b', 'presence', 'sip:mcvideo@mcx.test', parts=[[VIDEO_INFO, info('{{ua:B:mcvideo_id}}')]]),
        msg('a-negotiated', [[VIDEO_INFO, info('{{ua:B:mcvideo_id}}')], [COMMAND, command]]),
        S.expect('negotiated-at-b', 'MESSAGE', ua='B', match='affiliation-command', timeout=5),
        S.publish('a-for-b', 'presence', rights),
        S.wait(1),
        S.request('a-unsub-b', 'SUBSCRIBE', dialog='a-sub-b', headers={'Event': 'presence', 'Expires': '0'}),
        S.request('unsub', 'SUBSCRIBE', dialog='own', headers={'Event': 'presence', 'Expires': '0'}),
    ])
    me, client = r.ua('A').get('mcvideo_id'), r.ua('A').get('client_id')
    seen = notifies(r, 'A', 'own')
    add_time = (r.final('add-chat') or {}).get('time', 0)
    after_add = [m for m in seen if m['time'] >= add_time and CHAT in affiliations(m)]
    first = after_add[0] if after_add else None
    groups = affiliations(first)
    t.check('probe-a (affiliated to video-field, subscribed to its own status) publishes video-field and video-chat',
            'the served user and its client are found: 200 (OK) with Expires 4294967295, then a NOTIFY whose tuple of '
            'probe-a\'s client lists both groups affiliated',
            ref(V + '8.2.2.2.3/p2/11)a)', V + '8.2.2.2.3/p2/11)b)', V + '8.2.2.2.3/p2/12)a)', V + '8.2.2.2.3/p2/12)b)',
                V + '8.2.2.2.3/p2/13)'),
            r.status('add-chat') == 200 and header(r.final('add-chat'), 'Expires') == '4294967295'
            and first is not None and xml_attr(first['body'], 'presence', 'entity') == me
            and groups.get(FIELD, (None, None))[1] == client and groups.get(CHAT, (None, None))[1] == client
            and all(groups.get(g, ('',))[0] in (None, 'affiliated') for g in (FIELD, CHAT)),
            'video-field and video-chat in the tuple of probe-a\'s client',
            f'{r.status("add-chat")} Expires {header(r.final("add-chat"), "Expires")}; NOTIFY {groups}')
    for step, text in (('no-expires', 'without Expires'), ('short', 'with Expires 3600')):
        m = r.final(step)
        t.check(f'affiliation PUBLISH {text}', '423 (Interval Too Brief) with Min-Expires 4294967295',
                ref(V + '8.2.2.2.3/p2/5)'), r.status(step) == 423 and header(m, 'Min-Expires') == '4294967295',
                '423 Min-Expires 4294967295', f'{r.status(step)} Min-Expires {header(m, "Min-Expires")!r}')
    entity_time = (r.final('entity-b') or {}).get('time', 0)
    later = [m for m in seen if m['time'] >= entity_time and OPS in affiliations(m)]
    t.check('affiliation PUBLISH of probe-a whose PIDF entity is probe-b (operations added)',
            'the request goes no further: operations is not affiliated', ref(V + '8.2.2.2.3/p2/9)'), not later,
            'no NOTIFY with operations', f'{len(later)} NOTIFY with operations')
    t.check('the same PUBLISH (served ID probe-a, entity probe-b)', 'answered 200 (OK) (step 8 comes before the '
            'entity check of step 9)', ref(V + '8.2.2.2.3/p2/8)'), r.status('entity-b') == 200, 200,
            r.status('entity-b'))
    t.check('probe-n (no right to affiliate others) publishes probe-b\'s affiliation',
            '403 (Forbidden); the originating MCVideo ID is probe-n\'s from P-Asserted-Identity',
            ref(V + '8.2.2.2.3/p2/2)', V + '8.2.2.2.3/p2/4)'), r.status('n-for-b') == 403, 403, r.status('n-for-b'))
    t.check('probe-a (allowed to affiliate others) publishes probe-b\'s affiliation (mandatory mode)', '200 (OK)',
            'TS 24.281 8.2.2.2.3', r.status('a-for-b') == 200, 200, r.status('a-for-b'))
    t.check('probe-n (not authorised) subscribes to probe-b\'s affiliation status', '403 (Forbidden)',
            ref(V + '8.2.2.2.4/p2/2)', V + '8.2.2.2.4/p2/4)'), r.status('n-sub-b') == 403, 403, r.status('n-sub-b'))
    t.check('probe-a (authorised) subscribes to probe-b\'s affiliation status', '200 (OK)', 'TS 24.281 8.2.2.2.4',
            r.status('a-sub-b') == 200, 200, r.status('a-sub-b'))
    t.check('probe-n (not authorised) sends probe-b an affiliation status change request in negotiated mode',
            '403 (Forbidden)', ref(V + '8.2.2.2.8/p2/3)'), r.status('n-negotiated') == 403, 403,
            r.status('n-negotiated'))
    t.check('probe-a (authorised) sends probe-b an affiliation status change request in negotiated mode',
            'passed on to probe-b', 'TS 24.281 8.2.2.2.8', bool(r.received('negotiated-at-b')),
            'MESSAGE at probe-b', f'{r.status("a-negotiated")}, at B {bool(r.received("negotiated-at-b"))}')


@case('MV.mgmt.8', 'Implicit affiliation by a chat join on a group the user is not affiliated to')
def _(t):
    r = t.run(uas={'A': {'user': 'probe-a', 'affiliate': [FIELD]}, 'B': {'user': 'probe-b', 'affiliate': [CHAT]}},
              steps=[
        S.subscribe('own', 'presence', 'sip:mcvideo@mcx.test'),
        S.wait(1),
        S.group_call('b-join', CHAT, ua='B', session_type='chat'),
        S.wait(1),
        S.group_call('a-join', CHAT, session_type='chat'),
        S.wait(2),
        S.bye('a-bye', 'a-join'),
        S.bye('b-bye', 'b-join', ua='B'),
        S.request('unsub', 'SUBSCRIBE', dialog='own', headers={'Event': 'presence', 'Expires': '0'}),
    ])
    me, client = r.ua('A').get('mcvideo_id'), r.ua('A').get('client_id')
    seen = notifies(r, 'A', 'own')
    join_time = (r.sent('a-join') or {}).get('time', 0)
    hit = next((m for m in seen if m['time'] >= join_time and CHAT in affiliations(m)), None)
    groups = affiliations(hit)
    t.check('probe-a joins the chat on video-chat', 'accepted (200)', 'TS 24.281 9.2.2.3.1.1',
            r.status('a-join') == 200, 200, outcome(r, 'a-join'))
    t.check('the NOTIFY of probe-a\'s own affiliation status after the join',
            'video-chat (from <mcvideo-request-uri>) is listed for probe-a (from P-Asserted-Identity) in the tuple of '
            'the client of <mcvideo-client-id>, status affiliated',
            ref(V + '8.2.2.2.12/p2/1)', V + '8.2.2.2.12/p2/2)', V + '8.2.2.2.12/p2/3)', V + '8.2.2.2.12/p2/7)b)',
                V + '8.2.2.2.12/p2/7)b)i)', V + '8.2.2.2.12/p2/7)b)iii)', V + '8.2.2.2.13/p2/1)',
                V + '8.2.2.2.13/p2/2)'),
            hit is not None and xml_attr(hit['body'], 'presence', 'entity') == me
            and groups.get(CHAT, (None, None))[1] == client and groups[CHAT][0] in (None, 'affiliated'),
            f'video-chat affiliated in tuple {client}', f'{groups}' if hit else f'no NOTIFY with video-chat '
            f'({len(seen)} NOTIFY)')
    t.check('the same NOTIFY', 'the client\'s earlier affiliation (video-field) is kept beside the new one: the '
            'served user and client entries are found and their group list copied into the candidate list that '
            'replaces it',
            ref(V + '8.2.2.2.12/p2/4)a)', V + '8.2.2.2.12/p2/4)b)', V + '8.2.2.2.12/p2/5)a)', V + '8.2.2.2.12/p2/5)b)',
                V + '8.2.2.2.12/p2/6)', V + '8.2.2.2.12/p2/7)a)', V + '8.2.2.2.12/p2/11)'),
            hit is not None and groups.get(FIELD, (None, None))[1] == client, 'video-field and video-chat',
            f'{groups}')


@case('MV.mgmt.9', 'Subscription to group dynamic data: Expires 4294967295, unknown group and non-member 403, '
                   'changes notified')
def _(t):
    gdd = lambda name, group, ua='A', **kw: S.subscribe(name, 'presence', 'sip:mcvideo@mcx.test', ua=ua,
                                                        parts=[[VIDEO_INFO, info(group)], [FILTER, gdd_filter()]], **kw)
    r = t.run(uas={'A': 'probe-a', 'B': 'probe-b'}, steps=[
        gdd('short', FIELD, expires='3600'),
        gdd('no-expires', FIELD, headers={'Expires': None}),
        gdd('unknown', f'sip:no-such-group@{D}', expires='4294967295'),
        gdd('closed', CLOSED, expires='4294967295'),
        gdd('sub', FIELD, expires='4294967295'),
        S.wait(1.5),
        S.publish('b-affiliates', 'presence', [[VIDEO_INFO, info('{{mcvideo_id}}')],
                                               [PIDF, aff_pidf('{{mcvideo_id}}', '{{client_id}}', [FIELD])]], ua='B'),
        S.wait(2),
        S.request('unsub', 'SUBSCRIBE', dialog='sub', headers={'Event': 'presence', 'Expires': '0'}),
    ])
    for step, text in (('short', 'with Expires 3600'), ('no-expires', 'without Expires')):
        t.check(f'group dynamic data SUBSCRIBE for video-field {text}',
                '423 (Interval Too Brief) with Min-Expires 4294967295', ref(V + '8.2.2.3.9/p2/3)'),
                r.status(step) == 423 and header(r.final(step), 'Min-Expires') == '4294967295', '423 4294967295',
                f'{r.status(step)} Min-Expires {header(r.final(step), "Min-Expires")!r}')
    t.check('group dynamic data SUBSCRIBE for a group the GMS does not know', '403 (Forbidden)',
            ref(V + '8.2.2.3.9/p2/4)'), r.status('unknown') == 403, 403, r.status('unknown'))
    t.check('group dynamic data SUBSCRIBE by probe-a for video-closed (not a member: not authorised)',
            '403 (Forbidden)', ref(V + '8.2.2.2.16/p2/3)', V + '8.2.2.3.9/p2/5)'), r.status('closed') == 403, 403,
            r.status('closed'), 'combined server: the participating and controlling checks are one; the group is '
            'served here')
    seen = notifies(r, 'A', 'sub')
    pub = (r.final('b-affiliates') or {}).get('time', 0)
    b = r.ua('B').get('mcvideo_id')
    changed = [m for m in seen if m['time'] >= pub and b in m.get('body', '')]
    t.check('probe-b affiliates to video-field during probe-a\'s subscription to its dynamic data',
            'probe-a is sent a NOTIFY listing probe-b', ref(V + '8.2.2.3.9/p3'),
            r.status('sub') == 200 and bool(changed), 'NOTIFY naming probe-b after the change',
            f'subscribe {r.status("sub")}, {len(seen)} NOTIFY, {len(changed)} naming probe-b')


@case('MV.mgmt.10', 'Affiliation to a group with an outstanding emergency alert: the late alert is sent')
def _(t):
    alert = lambda value: [[VIDEO_INFO, S.info(None, FIELD, alert_ind=f'<mcvideoBoolean>{value}</mcvideoBoolean>')]] \
        + ([[LOCATION_INFO, report(47.6, 1.6, kind='Emergency')]] if value == 'true' else [])
    r = t.run(uas={'A': {'user': 'probe-a', 'affiliate': [FIELD]}, 'B': 'probe-b'}, steps=[
        msg('alert', alert('true')),
        S.wait(1),
        S.publish('b-affiliates', 'presence', [[VIDEO_INFO, info('{{mcvideo_id}}')],
                                               [PIDF, aff_pidf('{{mcvideo_id}}', '{{client_id}}', [FIELD])]], ua='B'),
        S.expect('late', 'MESSAGE', ua='B', match=r'alert-ind', timeout=5),
        msg('cancel', alert('false')),
        S.wait(1),
    ])
    m = r.received('late')
    body = part(m, VIDEO_INFO) or (m or {}).get('body', '')
    me = r.ua('A').get('mcvideo_id')
    t.check('probe-a sends an emergency alert on video-field', 'accepted (200)', 'TS 24.281 11.2.3.1',
            r.status('alert') == 200, 200, outcome(r, 'alert'))
    t.check('probe-b affiliates to video-field while the alert is outstanding (no call on the group)',
            'probe-b is sent the emergency alert (clause 11.2.3.3): <alert-ind> true, <mcvideo-calling-user-id> '
            'probe-a', ref(V + '8.2.2.2.3/p2/20)'),
            m is not None and xml_text(body, 'alert-ind') == 'true' and xml_text(body, 'mcvideo-calling-user-id') == me,
            f'alert-ind true, calling user {me}',
            f'alert-ind {xml_text(body, "alert-ind")}, calling {xml_text(body, "mcvideo-calling-user-id")}' if m
            else f'no MESSAGE at probe-b (affiliation {r.status("b-affiliates")})')
    t.check('probe-a cancels its alert', 'accepted (200)', 'TS 24.281 11.2.3.2', r.status('cancel') == 200, 200,
            outcome(r, 'cancel'), 'clean-up')


@case('MV.mgmt.11', 'Functional alias status: authorisation, Expires 4294967295, entity check, take-over-possible, '
                    'a left-out alias deactivating, subscription to the users of an alias')
def _(t):
    own_sub = lambda name, ua: S.subscribe(name, 'presence', 'sip:mcvideo@mcx.test', ua=ua, parts=[[VIDEO_INFO, info(
        '{{mcvideo_id}}', ext=req_type('functional-alias-status-determination'))]])
    users_sub = lambda name, ua: S.subscribe(name, 'presence', 'sip:mcvideo@mcx.test', ua=ua, expires='4294967295',
                                             parts=[[VIDEO_INFO, info(PATROL, ext=req_type(
                                                 'fa-user-status-determination'))]])
    fa = lambda name, aliases, pid, ua='A', expires='4294967295', entity='{{mcvideo_id}}', served='{{mcvideo_id}}', \
        **kw: S.publish(name, 'presence', [[VIDEO_INFO, info(served)],
                                           [PIDF, fa_pidf(entity, '{{client_id}}', aliases, pid)]], ua=ua,
                        expires=expires, **kw)
    unsub = lambda name, dialog, ua: S.request(name, 'SUBSCRIBE', dialog=dialog, ua=ua,
                                                headers={'Event': 'presence', 'Expires': '0'})
    r = t.run(uas={'A': 'probe-a', 'B': 'probe-b', 'C': 'probe-c', 'N': 'probe-n'}, steps=[
        own_sub('a-own', 'A'),
        own_sub('b-own', 'B'),
        S.subscribe('n-sub-b', 'presence', 'sip:mcvideo@mcx.test', ua='N', parts=[[VIDEO_INFO, info(
            '{{ua:B:mcvideo_id}}', ext=req_type('functional-alias-status-determination'))]]),
        users_sub('n-users', 'N'),
        users_sub('c-users', 'C'),
        fa('for-b', [PATROL], 'mgmt11-0', served='{{ua:B:mcvideo_id}}'),
        fa('no-expires', [PATROL], 'mgmt11-1', headers={'Expires': None}),
        fa('short', [PATROL], 'mgmt11-2', expires='3600'),
        fa('entity-b', [PATROL], 'mgmt11-3', entity='{{ua:B:mcvideo_id}}'),
        S.wait(1),
        fa('both', [CONTROL, PATROL], 'mgmt11-pid-both'),
        S.wait(1.5),
        fa('b-incident', [CONTROL], 'mgmt11-b', ua='B'),
        S.wait(1.5),
        fa('leave-out', [PATROL], 'mgmt11-pid-leave'),
        S.wait(1.5),
        fa('a-off', [], 'mgmt11-off', expires='0'),
        fa('b-off', [], 'mgmt11-boff', ua='B', expires='0'),
        S.wait(1),
        unsub('a-unsub', 'a-own', 'A'), unsub('b-unsub', 'b-own', 'B'), unsub('c-unsub', 'c-users', 'C'),
    ])
    a, b = r.ua('A').get('mcvideo_id'), r.ua('B').get('mcvideo_id')
    t.check('probe-n subscribes to probe-b\'s functional alias status (functional-alias-status-determination)',
            '403 (Forbidden): the originating ID (P-Asserted-Identity) differs and is not authorised',
            ref(V + '20.2.2.2.4/p2/2)', V + '20.2.2.2.4/p2/4)'), r.status('n-sub-b') == 403, 403,
            r.status('n-sub-b'))
    t.check('probe-n (no <allow-query-functional-alias-other-user>) subscribes to the users of patrol-car-12-camera',
            '403 (Forbidden)', ref(V + '20.2.2.2.10/p2/1)'), r.status('n-users') == 403, 403, r.status('n-users'))
    t.check('probe-c (allowed) subscribes to the users of patrol-car-12-camera', '200 (OK)', 'TS 24.281 20.2.2.2.10',
            r.status('c-users') == 200, 200, r.status('c-users'))
    t.check('probe-a publishes the functional alias status of probe-b (<mcvideo-request-uri> probe-b)',
            '403 (Forbidden): the originating ID from P-Asserted-Identity differs from the served ID',
            ref(V + '20.2.2.2.3/p2/2)', V + '20.2.2.2.3/p2/4)'), r.status('for-b') == 403, 403, r.status('for-b'))
    for step, text in (('no-expires', 'without Expires'), ('short', 'with Expires 3600')):
        t.check(f'functional alias PUBLISH {text}', '423 (Interval Too Brief) with Min-Expires 4294967295',
                ref(V + '20.2.2.2.3/p2/5)'),
                r.status(step) == 423 and header(r.final(step), 'Min-Expires') == '4294967295', '423 4294967295',
                f'{r.status(step)} Min-Expires {header(r.final(step), "Min-Expires")!r}')
    a_seen = notifies(r, 'A', 'a-own')
    t_entity = (r.final('entity-b') or {}).get('time', 0)
    t_both = (r.sent('both') or {}).get('time', 1e18)
    wrongly = [m for m in a_seen if t_entity <= m['time'] < t_both
               and any(x == PATROL and s == 'activated' for x, s, _ in fa_entries(m))]
    t.check('functional alias PUBLISH of probe-a whose PIDF entity is probe-b',
            'the request goes no further: patrol-car-12-camera is not activated for probe-a',
            ref(V + '20.2.2.2.3/p2/9)'), not wrongly, 'no NOTIFY with it activated', f'{len(wrongly)}')
    t.check('the same PUBLISH', 'answered 200 (OK) (step 8 comes before the entity check of step 9)',
            ref(V + '20.2.2.2.3/p2/8)'), r.status('entity-b') == 200, 200, r.status('entity-b'))
    a_own_first = next((m for m in a_seen if m['time'] < t_entity), None)
    t.check('probe-a subscribes to its own functional alias status', 'NOTIFY of probe-a\'s entry (entity probe-a)',
            ref(V + '20.2.2.2.5/p1/1)a)', V + '20.2.2.2.5/p1/1)b)'),
            r.status('a-own') == 200 and a_own_first is not None
            and xml_attr(a_own_first['body'], 'presence', 'entity') == a, f'entity {a}',
            xml_attr((a_own_first or {}).get('body', ''), 'presence', 'entity'))
    both = next((m for m in a_seen if m['time'] >= t_both and {CONTROL, PATROL} <= {x for x, s, _ in fa_entries(m)
                                                                                       if s == 'activated'}), None)
    t.check('probe-a activates control-room and patrol-car-12-camera', 'its NOTIFY lists both activated, with its '
            'p-id-fa', ref(V + '20.2.2.2.5/p1/1)a)', V + '20.2.2.2.5/p1/1)b)'),
            r.status('both') == 200 and both is not None, 'both activated', [fa_entries(m) for m in a_seen][-3:])
    c_seen = notifies(r, 'C', 'c-users')
    pid_hit = [m for m in c_seen if m['time'] >= t_both and a in [x for x, _, _ in fa_entries(m)]]
    t.check('probe-c\'s subscription to the users of patrol-car-12-camera when probe-a activates it',
            'probe-c is notified of the change: probe-a listed', ref(V + '20.2.2.3.4/p3'), bool(pid_hit),
            'NOTIFY naming probe-a', f'{len(c_seen)} NOTIFY, {len(pid_hit)} naming probe-a')
    a_expires = next((e for x, _, e in fa_entries(pid_hit[0]) if x == a), None) if pid_hit else None
    t.check('the same NOTIFY (per-functional alias status)', 'probe-a\'s <functionalAlias user=...> carries the '
            '"expires" of its activation', ref(V + '20.2.2.3.5/p1/3)a)'), bool(a_expires), 'an "expires" attribute',
            a_expires)
    pid = xml_text(pid_hit[0]['body'], 'p-id-fa') if pid_hit else None
    t.check('the same NOTIFY', '<p-id-fa> is that of probe-a\'s PUBLISH', ref(V + '20.2.2.3.5/p1/3)b)'),
            pid == 'mgmt11-pid-both', 'mgmt11-pid-both', pid)
    b_seen = notifies(r, 'B', 'b-own')
    t_b = (r.sent('b-incident') or {}).get('time', 0)
    offered = [m for m in b_seen if m['time'] >= t_b and (CONTROL, 'take-over-possible') in
               [(x, s) for x, s, _ in fa_entries(m)]]
    t.check('probe-b (may take over) activates control-room, held by probe-a at its limit of 1',
            'probe-b\'s NOTIFY offers control-room "take-over-possible"', ref(V + '20.2.2.3.2/p3/2)'),
            bool(offered), 'take-over-possible', [fa_entries(m) for m in b_seen if m['time'] >= t_b],
            'control-room: at most 1 activation, allow_takeover; probe-b has the take-over right')
    t_leave = (r.sent('leave-out') or {}).get('time', 0)
    after = [m for m in a_seen if m['time'] >= t_leave]
    first = after[0] if after else None
    entry = next(((s, e) for x, s, e in fa_entries(first) if x == CONTROL), None)
    t.check('probe-a publishes patrol-car-12-camera only (control-room left out)',
            'the next NOTIFY still lists control-room, its entry copied with status "deactivating"',
            ref(V + '20.2.2.2.3/p2/12)b)', V + '20.2.2.2.3/p2/12)b)i)', V + '20.2.2.2.3/p2/12)b)ii)'),
            r.status('leave-out') == 200 and entry is not None and entry[0] == 'deactivating',
            'control-room deactivating', f'{r.status("leave-out")}; {fa_entries(first) if first else "no NOTIFY"}')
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
            'req 24.281:20.2.2.2.3/p2/12)b)ii)-2', ahead is not None and 60 <= ahead <= 66,
            '"expires" 64 s after the NOTIFY (60..66 s: the PUBLISH precedes the NOTIFY, whole seconds)', expires,
            f'NOTIFY at {when:.0f}, "expires" {ahead if ahead is None else round(ahead, 1)} s ahead')


@case('MV.mgmt.12', 'Functional alias to group binding: authorisation 176, missing targets 177, MCVideo ICSI in '
                    'Accept-Contact')
def _(t):
    ok_info = binding_info('true', bind=PATROL)
    lists = [LISTS, S.lists([FIELD])]
    r = t.run(uas={'A': 'probe-a', 'N': 'probe-n'}, steps=[
        msg('n-bind', [[VIDEO_INFO, ok_info], lists], ua='N'),
        msg('no-list', [[VIDEO_INFO, ok_info]]),
        msg('no-fa-uri', [[VIDEO_INFO, binding_info('true')], lists]),
        msg('no-ind', [[VIDEO_INFO, binding_info(None, bind=PATROL)], lists]),
        msg('unbind-no-uri', [[VIDEO_INFO, binding_info('false')], lists]),
        msg('unbind-no-list', [[VIDEO_INFO, binding_info('false', unbind=PATROL)]]),
        msg('no-accept', [[VIDEO_INFO, ok_info], lists], accept=False),
        msg('bind', [[VIDEO_INFO, ok_info], lists]),
        msg('unbind', [[VIDEO_INFO, binding_info('false', unbind=PATROL)], lists]),
    ])
    t.check('binding request by probe-n (no <allow-functional-alias-binding-with-group>)',
            '403 with warning 176; the calling user is probe-n from P-Asserted-Identity',
            ref(V + '20.4.2.2.2/p1/2)', V + '20.4.2.2.2/p1/4)a)'), r.status('n-bind') == 403 and warned(r, 'n-bind', 176),
            '403 176', outcome(r, 'n-bind'))
    for step, text, rows in (
            ('no-list', 'binding request without application/resource-lists+xml',
             ('20.4.2.2.2/p1/4)b)', '20.4.2.3.2/p2/3)')),
            ('no-fa-uri', 'binding request (<binding-ind> true) without <binding-fa-uri>',
             ('20.4.2.2.2/p1/4)b)', '20.4.2.3.2/p2/3)')),
            ('no-ind', 'binding request without <binding-ind>', ('20.4.2.2.2/p1/4)b)', '20.4.2.3.2/p2/3)')),
            ('unbind-no-uri', 'unbinding request (<binding-ind> false) without <unbinding-fa-uri>',
             ('20.4.2.2.2/p1/4)c)', '20.4.2.3.2/p2/4)')),
            ('unbind-no-list', 'unbinding request without application/resource-lists+xml',
             ('20.4.2.2.2/p1/4)c)', '20.4.2.3.2/p2/4)'))):
        t.check(text, '403 with warning 177', ref(*[V + x for x in rows]),
                r.status(step) == 403 and warned(r, step, 177), '403 177', outcome(r, step))
    t.check('binding request by probe-a without an Accept-Contact with the MCVideo ICSI', '403 (Forbidden)',
            ref(V + '20.4.2.3.2/p2/2)'), r.status('no-accept') == 403, 403, outcome(r, 'no-accept'))
    t.check('the same binding request with the Accept-Contact header fields', '200 (OK)', 'TS 24.281 20.4.2.3.2',
            r.status('bind') == 200, 200, outcome(r, 'bind'))
    t.check('unbinding with the Accept-Contact header fields', '200 (OK)', 'TS 24.281 20.4.2.3.2',
            r.status('unbind') == 200, 200, outcome(r, 'unbind'), 'clean-up')


@case('MV.mgmt.13', 'Regroup requests: <allow-regroup> 160/161, the controlling function\'s refusal with its Warning '
                    'reaches the client')
def _(t):
    b = t.lab.mcvideo_id('probe-b')
    rg = lambda name, body, ua='A': msg(name, [[VIDEO_INFO, info()], [REGROUP, body]], ua=ua)
    r = t.run(uas={'A': 'probe-a', 'N': 'probe-n'}, steps=[
        rg('n-group', regroup_xml('create', f'sip:mgmt-rg-1@{D}', PRECONF, groups=[CHAT]), ua='N'),
        rg('n-remove', regroup_xml('remove', f'sip:mgmt-rg-1@{D}'), ua='N'),
        rg('n-user', regroup_xml('create', f'sip:mgmt-rg-2@{D}', PRECONF, users=[b]), ua='N'),
        rg('a-group-taken', regroup_xml('create', FIELD, PRECONF, groups=[CHAT])),
        rg('a-user-taken', regroup_xml('create', CHAT, PRECONF, users=[b])),
        rg('a-remove-unknown', regroup_xml('remove', f'sip:mgmt-no-regroup@{D}')),
        rg('cleanup-1', regroup_xml('remove', FIELD)),
        rg('cleanup-2', regroup_xml('remove', CHAT)),
    ])
    t.check('group regroup request by probe-n (no <allow-regroup>)', '403 with warning 160; the user from '
            'P-Asserted-Identity is authorised first', ref(V + '21.2.2.2/p1/2)', V + '21.2.2.2/p1/3)',
                                                            V + '21.2.2.2/p1/3)#2'),
            r.status('n-group') == 403 and warned(r, 'n-group', 160), '403 160', outcome(r, 'n-group'))
    t.check('regroup removal request by probe-n (no <allow-regroup>)', '403 with warning 161',
            ref(V + '21.2.2.3/p1/2)', V + '21.2.2.3/p1/3)', V + '21.2.2.3/p1/3)#2'),
            r.status('n-remove') == 403 and warned(r, 'n-remove', 161), '403 161', outcome(r, 'n-remove'))
    t.check('user regroup request by probe-n (no <allow-regroup>)', '403 with warning 160',
            ref(V + '21.3.2.2/p1/2)', V + '21.3.2.2/p1/3)', V + '21.3.2.2/p1/3)#2'),
            r.status('n-user') == 403 and warned(r, 'n-user', 160), '403 160', outcome(r, 'n-user'))
    for step, rows, text in (
            ('a-group-taken', ('21.2.2.2/p4/1)', '21.2.2.2/p4/2)', '21.2.2.2/p4/3)'),
             'group regroup request by probe-a whose regroup URI is an existing group (video-field)'),
            ('a-user-taken', ('21.3.2.2/p4/1)', '21.3.2.2/p4/2)', '21.3.2.2/p4/3)'),
             'user regroup request by probe-a whose regroup URI is an existing group (video-chat)'),
            ('a-remove-unknown', ('21.2.2.3/p3/1)', '21.2.2.3/p3/2)', '21.2.2.3/p3/3)'),
             'removal by probe-a of a regroup that does not exist')):
        status = r.status(step)
        t.check(text, 'the controlling function\'s refusal reaches probe-a as a 4xx-6xx response with its Warning '
                '(165 identity in use; 163 for the removal)', ref(*[V + x for x in rows]),
                status is not None and status >= 400 and status != 480 and bool(mc_warnings(r.final(step))),
                '4xx with an MC Warning', outcome(r, step),
                'combined server: the controlling function\'s response is the one the client gets')


# ------------------------------------------------------------------------------
@case('MV.mgmt.14', 'Affiliation PUBLISH beyond N2 (probe-l, MaxAffiliationsN2 3): the candidate list reduced to 3; '
                    'the NOTIFY carries the affiliating p-id')
def _(t):
    import mcv_ext as X
    groups = [X.G(t, g) for g in ('video-ext', 'video-ext2', 'video-ext3', 'video-extchat')]
    own = [[VIDEO_INFO, info('{{mcvideo_id}}')], [PIDF, aff_pidf('{{mcvideo_id}}', '{{client_id}}', groups, 'mgmt13-n2')]]
    r = t.run(uas={'L': X.U('probe-l')}, steps=[
        S.subscribe('own', 'presence', 'sip:mcvideo@mcx.test', ua='L'),
        S.wait(1),
        S.publish('four', 'presence', own, ua='L'),
        S.wait(1.5),
        S.publish('none', 'presence', [[VIDEO_INFO, info('{{mcvideo_id}}')],
                                       [PIDF, aff_pidf('{{mcvideo_id}}', '{{client_id}}', [], 'mgmt13-end')]], ua='L'),
        S.wait(1),
        S.request('unsub', 'SUBSCRIBE', ua='L', dialog='own', headers={'Event': 'presence', 'Expires': '0'}),
    ])
    since = (r.final('four') or {}).get('time', 0)
    seen = [m for m in notifies(r, 'L', 'own') if m['time'] >= since and 'mgmt13-n2' in m['body']]
    last = seen[-1] if seen else None
    affiliated = [g for g, (status, _) in affiliations(last).items() if g in groups and status in (None, 'affiliated')]
    t.check('probe-l publishes 4 groups (N2 3)', 'the candidate list is reduced to 3: the NOTIFY lists 3 of them',
            ref(V + '8.2.2.2.3/p2/14)c)'), r.status('four') == 200 and len(affiliated) == 3, '3 groups',
            f'{r.status("four")}; {affiliated}')
    t.check('probe-l publishes with <p-id> mgmt13-n2', 'the NOTIFY of its affiliation carries that p-id',
            ref(V + '8.2.2.2.2/p4/4)'), last is not None and xml_text(last['body'], 'p-id') == 'mgmt13-n2',
            'mgmt13-n2', last and xml_text(last['body'], 'p-id'))


# ------------------------------------------------------------------------------
@case('MV.mgmt.15', 'Implicit affiliation to the user profile\'s <ImplicitAffiliations> at service authorisation and '
                    'at a service settings publication (probe-i: video-ext, -ext2, -ext3; MaxAffiliationsN2 2)')
def _(t):
    import mcv_ext as X
    ext, ext2, ext3 = (X.G(t, g) for g in ('video-ext', 'video-ext2', 'video-ext3'))
    poc = ('<?xml version="1.0"?><poc-settings xmlns="urn:oma:params:xml:ns:poc:poc-settings" '
           'xmlns:mc="urn:3gpp:mcsSettings:1.0"><entity id="{{client_id}}"><am-settings><answer-mode>automatic'
           '</answer-mode></am-settings><mc:selected-user-profile-index><mc:user-profile-index>1'
           '</mc:user-profile-index></mc:selected-user-profile-index><mc:multiplex-support>false</mc:multiplex-support>'
           '</entity></poc-settings>')
    r = t.run(uas={'I': X.U('probe-i')}, steps=[
        S.subscribe('own', 'presence', 'sip:mcvideo@mcx.test', ua='I'),
        S.wait(1.5),
        S.publish('only-ext3', 'presence', [[VIDEO_INFO, info('{{mcvideo_id}}')],
                                            [PIDF, aff_pidf('{{mcvideo_id}}', '{{client_id}}', [ext3], 'mgmt15-ext3')]],
                  ua='I'),
        S.wait(1.5),
        S.publish('settings', 'poc-settings', [[VIDEO_INFO, info('{{mcvideo_id}}')],
                                               ['application/poc-settings+xml', poc]], ua='I'),
        S.wait(1.5),
        S.publish('none', 'presence', [[VIDEO_INFO, info('{{mcvideo_id}}')],
                                       [PIDF, aff_pidf('{{mcvideo_id}}', '{{client_id}}', [], 'mgmt15-end')]], ua='I'),
        S.wait(1),
        S.request('unsub', 'SUBSCRIBE', ua='I', dialog='own', headers={'Event': 'presence', 'Expires': '0'}),
    ])
    seen = notifies(r, 'I', 'own')
    me, client = r.ua('I').get('mcvideo_id'), r.ua('I').get('client_id')

    def affiliated(m):
        return sorted(g for g, (status, tuple_id) in affiliations(m).items()
                      if status in (None, 'affiliated') and tuple_id == client)

    sub_time = (r.final('own') or {}).get('time', 0)
    publish_time = (r.sent('only-ext3') or {}).get('time', 0)
    first = next((m for m in seen if sub_time <= m['time'] < publish_time), None)
    t.check('probe-i is authorised (no affiliation PUBLISH of its own) and subscribes to its affiliation status',
            'its first NOTIFY lists video-ext and video-ext2 affiliated at its client: the <ImplicitAffiliations> '
            'groups in their order, reduced to N2 2',
            ref(V + '7.3.3/p3/13)', V + '8.2.2.2.15/p2/1)', V + '8.2.2.2.15/p2/2)', V + '8.2.2.2.15/p2/3)',
                V + '8.2.2.2.15/p2/4)', V + '8.2.2.2.15/p2/5)a)', V + '8.2.2.2.15/p2/5)b)', V + '8.2.2.2.15/p2/6)a)',
                V + '8.2.2.2.15/p2/6)b)', V + '8.2.2.2.15/p2/7)', V + '8.2.2.2.15/p2/8)a)', V + '8.2.2.2.15/p2/8)b)',
                V + '8.2.2.2.15/p2/8)b)i)', V + '8.2.2.2.15/p2/8)b)iii)', V + '8.2.2.2.15/p2/9)c)',
                V + '8.2.2.2.15/p2/10)', V + '8.2.2.2.15/p2/11)'),
            first is not None and xml_attr(first['body'], 'presence', 'entity') == me
            and affiliated(first) == sorted([ext, ext2]), sorted([ext, ext2]), affiliated(first) if first else None)
    settings_time = (r.sent('settings') or {}).get('time', 0)
    after_own = [m for m in seen if publish_time <= m['time'] < settings_time]
    t.check('probe-i publishes video-ext3 only', 'its NOTIFY lists video-ext3 alone (the client\'s list replaces the '
            'implicit one)', 'TS 24.281 8.2.2.2.3', r.status('only-ext3') == 200 and bool(after_own)
            and affiliated(after_own[-1]) == [ext3], [ext3], affiliated(after_own[-1]) if after_own else None)
    none_time = (r.sent('none') or {}).get('time', 0)
    after_settings = [m for m in seen if settings_time <= m['time'] < none_time]
    last = after_settings[-1] if after_settings else None
    t.check('probe-i publishes its service settings only (clause 7.3.4)',
            'implicit affiliation again: video-ext3 is kept and video-ext, without an entry, is added; video-ext2 '
            'would go over N2 2 (NOTIFY: video-ext and video-ext3)',
            ref(V + '7.3.4/p2/13)', V + '8.2.2.2.15/p2/8)a)', V + '8.2.2.2.15/p2/8)b)', V + '8.2.2.2.15/p2/9)c)'),
            r.status('settings') == 200 and last is not None and affiliated(last) == sorted([ext, ext3]),
            sorted([ext, ext3]), f'{r.status("settings")}; {affiliated(last) if last else "no NOTIFY"}')
