#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Active MCVideo server probe, family misc: the rows that needed a stimulus none of the other families gives
(unchk bucket m): requests from another MCVideo server (location, affiliation, functional aliases), Answer-Mode and
Priv-Answer-Mode, Warning and MCVideo-Info copies between the participating and the controlling function, the 500
with Retry-After when the media ports run out, refusals of probe-f, and a few transmission control steps.

Each case runs on one lab variant of mcv_lab.py (LABS below); run the family with the cases of one lab at a time:

  peer   prepare --probe-peer: the combined lab with the extra probe users and the peer server "probe-peer", played
         by a crafted UA in slot PEER_SLOT (5084) that sends straight to mcvideo-server (mcv_sip "direct");
         remote-x is a user of probe-peer for location.
  split  prepare --split: the participating functions mcvideo-part-1 (probe-a and the others) and mcvideo-part-2
         (probe-b, probe-c), the controlling function mcvideo-server; the SIP of both is captured
         (t.sip_capture('mcvideo-part-1')).
  xs     prepare --cross-server (mcv_cases_xs.py's lab): X (probe-ctl, slot 19) plays the controlling function of a
         temporary group (a regroup) that takes in video-ext, so mcvideo-server is its non-controlling function.
  xml    prepare --split --xml-only --adhoc-off: the split lab with the protected lab's keys (CSK upload, SPK between
         the servers), XML confidentiality disabled toward clients and between servers, and an
         MCVideo service configuration without ad hoc group call support.
"""

import json
import secrets
import time

from mcv_cases_mgmt import (CONFIGURATION, CONTROL, FILTER, PATROL, aff_pidf, fa_entries, fa_pidf, info as minfo,
                            loc_request, notifies, report, req_type)
from mcv_lab import PEER_SLOT
from mcv_probe import LISTS, PIDF, S, VIDEO_INFO, case, header, headers, mc_warnings, part, ref, warnings, xml_attr, \
    xml_text
import mcv_ext as X

V = '24.281@19.6.0:'
D = 'mcx.test'
R, R5 = X.R, X.R5
LOCATION_INFO = X.LOCATION_INFO
ICSI = 'urn:urn-7:3gpp-service.ims.icsi.mcvideo'
DIRECT = 'mcvideo-server:5060'
PEER_PSI = f'sip:mcvideo-peer@{D}'
REMOTE = f'sip:remote-x.mcvideo@{D}'
REMOTE_SIP = f'sip:remote-x@{D}'
P = dict(user='probe-n', slot=PEER_SLOT, register=False, authorize=False)
PEER_HEADERS = {'P-Asserted-Identity': f'<{PEER_PSI}>', 'P-Asserted-Service': ICSI}
LABS = {'peer': [], 'split': [], 'xs': [], 'xml': []}


def lab_case(lab, case_id, title, slow=False):
    LABS[lab].append(case_id)
    return case(case_id, title, slow)


def mid(t, user):
    return t.lab.mcvideo_id(user)


def peer(name, method, uri=f'sip:mcvideo@{D}', headers=None, **kw):
    """A request of the peer server (UA P) straight to mcvideo-server."""
    h = dict(PEER_HEADERS)
    h.update(headers or {})
    return S.request(name, method, ua='P', uri=uri, direct=DIRECT, headers=h, **kw)


def peer_info(request_uri=None, calling=None, ext=''):
    """The mcvideo-info of a request between servers: <mcvideo-request-uri>, <mcvideo-calling-user-id>, no client."""
    extra = X.uri_element('mcvideo-calling-user-id', calling) if calling else ''
    return S.info(None, request_uri, client_id=None, extra=extra + ext)


def filtered_request(request_id, area, inside):
    return (f'<?xml version="1.0"?><location-info xmlns="urn:3gpp:ns:mcvideoLocationInfo:1.0">'
            f'<Request RequestId="{request_id}"><anyExt><LocationFilter><AreaIdentifier>{area}</AreaIdentifier>'
            f'<AreaIn>{"true" if inside else "false"}</AreaIn></LocationFilter></anyExt></Request></location-info>')


def remote_report(report_id, lat, lon):
    from mcv_cases_mgmt import coded
    la, lo = coded(lat, lon)
    return ('<?xml version="1.0"?><location-info xmlns="urn:3gpp:ns:mcvideoLocationInfo:1.0">'
            f'<Report ReportType="NonEmergency" ReportID="{report_id}"><mcvideo-reporting-uri>{REMOTE}'
            '</mcvideo-reporting-uri><CurrentLocation><CurrentCoordinate><longitude type="Normal"><threebytes>'
            f'{lo}</threebytes></longitude><latitude type="Normal"><threebytes>{la}</threebytes></latitude>'
            '</CurrentCoordinate></CurrentLocation></Report></location-info>')


def got_report(r, ua, report_id, after=0):
    return [m for m in r.incoming(ua=ua, method='MESSAGE', after=after) if f'ReportID="{report_id}"' in m['raw']]


def calling_user(body):
    return xml_text(body, 'mcvideo-calling-user-id')


# ==============================================================================
# Lab "peer": requests of another MCVideo server (the crafted UA P plays probe-peer)
# Inside the enter_area trigger t4 of the lab location configuration (48.008..48.012 N, 1.998..2.002 E), and outside.
IN_AREA, OUT_AREA = (48.010, 2.000), (47.5, 1.5)
LOC_REQUEST = r'<Request\b'


@lab_case('peer', 'MV.misc.1', 'Location information requests from another MCVideo server: requester from '
                               'P-Asserted-Identity, stored/refreshed/stale location, LocationFilter, unauthorised '
                               'target; a report from another server relayed to the requesting client')
def _(t):
    b, c = mid(t, 'probe-b'), mid(t, 'client-c')
    pai = {'P-Asserted-Identity': f'<{REMOTE_SIP}>'}

    def request(name, body, targets=(b,)):
        return peer(name, 'MESSAGE', parts=[[LOCATION_INFO, body], [LISTS, S.lists(list(targets))]], headers=pai)
    r = t.run(uas={'P': P, 'A': X.U('probe-a'), 'B': X.U('probe-b')}, steps=[
        S.message('b-in', [[LOCATION_INFO, report(*IN_AREA)]], ua='B'),
        S.wait(0.5),
        request('fresh', loc_request('m1-fresh'), (b, c)),
        S.expect('p-fresh', 'MESSAGE', ua='P', match='ReportID="m1-fresh"', timeout=4),
        request('in-true', filtered_request('m1-in-true', 't4', True)),
        S.expect('p-in-true', 'MESSAGE', ua='P', match='ReportID="m1-in-true"', timeout=3),
        request('in-false', filtered_request('m1-in-false', 't4', False)),
        S.wait(1.5),
        S.message('b-out', [[LOCATION_INFO, report(*OUT_AREA)]], ua='B'),
        S.wait(0.5),
        request('out-true', filtered_request('m1-out-true', 't4', True)),
        request('out-false', filtered_request('m1-out-false', 't4', False)),
        S.expect('p-out-false', 'MESSAGE', ua='P', match='ReportID="m1-out-false"', timeout=3),
        S.wait(1.5),
        S.rules('B', dict(method='MESSAGE', match=LOC_REQUEST, status=200)),
        request('refresh', loc_request('m1-refresh', refresh=True)),
        S.expect('b-refresh', 'MESSAGE', ua='B', match=LOC_REQUEST, timeout=4),
        S.message('b-answer1', [[LOCATION_INFO, report(*OUT_AREA)]], ua='B'),
        S.expect('p-refresh', 'MESSAGE', ua='P', match='ReportID="m1-refresh"', timeout=4),
        S.wait(5.0),
        request('stale', loc_request('m1-stale')),
        S.expect('b-stale', 'MESSAGE', ua='B', match=LOC_REQUEST, timeout=4),
        S.message('b-answer2', [[LOCATION_INFO, report(*OUT_AREA)]], ua='B'),
        S.expect('p-stale', 'MESSAGE', ua='P', match='ReportID="m1-stale"', timeout=4),
        # Clause 18.2.4.2: probe-a asks for remote-x (served by probe-peer): the request goes to the peer, whose
        # report comes back to probe-a.
        S.message('a-remote', [[LOCATION_INFO, loc_request('m1-remote')], [LISTS, S.lists([REMOTE])]]),
        S.expect('p-forwarded', 'MESSAGE', ua='P', match=LOC_REQUEST, timeout=4),
        peer('p-report', 'MESSAGE', uri=f'sip:mcvideo@{D}', parts=[[LOCATION_INFO, remote_report('m1-remote', *IN_AREA)]]),
        S.expect('a-report', 'MESSAGE', ua='A', match='ReportID="m1-remote"', timeout=4),
    ])
    fresh = r.received('p-fresh')
    step = 'probe-peer asks for the location of probe-b (fresh report stored) and client-c (shares only with bob)'
    t.check(step, 'answered 200 (OK)', R('18.2.3.3/p1/3)'), r.status('fresh') == 200, 200, r.status('fresh'))
    t.check(step, 'the report goes to probe-peer: Request-URI the public service identity of the participating '
            'function of the requesting user', R('18.2.3.3/p1/4)v)', '18.2.3.3/p1/4)v)A)', '18.2.3.3/p1/4)v)E)'),
            fresh is not None and PEER_PSI in fresh['line'], PEER_PSI, fresh and fresh['line'])
    body = part(fresh, LOCATION_INFO) if fresh else ''
    t.check(step, 'a location-info <Report> with ReportID the request\'s RequestID', R('18.2.3.3/p1/4)v)B)'),
            xml_attr(body, 'Report', 'ReportID') == 'm1-fresh', 'm1-fresh', xml_attr(body, 'Report', 'ReportID'))
    t.check(step, 'its <CurrentLocation> holds the stored location of probe-b', R('18.2.3.3/p1/4)v)C)'),
            '<CurrentLocation>' in body and 'CurrentCoordinate' in body, 'CurrentLocation with coordinates', body[:300])
    t.check(step, '<mcvideo-reporting-uri> probe-b', R('18.2.3.3/p1/4)v)D)'),
            xml_text(body, 'mcvideo-reporting-uri') == b, b, xml_text(body, 'mcvideo-reporting-uri'))
    t.check(step, 'the requesting user taken from P-Asserted-Identity (remote-x, no mcvideo-info): probe-b shares with '
            'everybody, so the report is sent', R('18.2.3.3/p1/2)'), fresh is not None, 'a report', bool(fresh),
            'the requester is only seen through the authorisation of the targets (client-c below)')
    c_reports = [m for m in r.incoming(ua='P', method='MESSAGE') if c in m['raw']]
    c_core = [m for m in t.sip_capture() if m['request'] and m['line'].startswith('MESSAGE ') and 'client-c' in
              m['line'] and '<Request' in m['body']]
    t.check(step, 'client-c (shares its location only with bob) is silently ignored: no location request to it, no '
            'report about it', R('18.2.3.3/p1/4)', '18.2.3.3/p1/4)i)'), not c_reports and not c_core,
            'nothing about client-c', f'{len(c_reports)} reports, {len(c_core)} requests to client-c')
    t.check('LocationFilter AreaIn true, probe-b inside the area t4', 'reported', R('18.2.3.3/p1/4)iv)'),
            r.received('p-in-true') is not None, 'a report', bool(r.received('p-in-true')))
    t.check('LocationFilter AreaIn false, probe-b inside the area t4', 'no report (the remaining steps skipped)',
            R('18.2.3.3/p1/4)iv)B)'), r.status('in-false') == 200 and not got_report(r, 'P', 'm1-in-false'),
            'no report', f'{r.status("in-false")}, {len(got_report(r, "P", "m1-in-false"))} reports')
    t.check('LocationFilter AreaIn true, probe-b outside the area t4', 'no report (the remaining steps skipped)',
            R('18.2.3.3/p1/4)iv)A)'), r.status('out-true') == 200 and not got_report(r, 'P', 'm1-out-true'),
            'no report', f'{r.status("out-true")}, {len(got_report(r, "P", "m1-out-true"))} reports')
    t.check('LocationFilter AreaIn false, probe-b outside the area t4', 'reported', R('18.2.3.3/p1/4)iv)'),
            r.received('p-out-false') is not None, 'a report', bool(r.received('p-out-false')))
    t.check('request with refresh="true" (location stored)', 'probe-b is asked for an immediate update; its report '
            'goes to probe-peer', R('18.2.3.3/p1/4)ii)'),
            r.received('b-refresh') is not None and r.received('p-refresh') is not None, 'request to B, report to P',
            f'{bool(r.received("b-refresh"))} {bool(r.received("p-refresh"))}')
    t.check('request 5 s after the last report (older than the server\'s 4 s)', 'probe-b is asked for an immediate '
            'update; its report goes to probe-peer', R('18.2.3.3/p1/4)iii)'),
            r.received('b-stale') is not None and r.received('p-stale') is not None, 'request to B, report to P',
            f'{bool(r.received("b-stale"))} {bool(r.received("p-stale"))}')
    fwd, rep = r.received('p-forwarded'), r.received('a-report')
    t.check('probe-a asks for remote-x (served by probe-peer); probe-peer reports with ReportID and '
            '<mcvideo-reporting-uri>', 'the report is forwarded to probe-a (Request-URI updated)', R('18.2.4.2/p2'),
            fwd is not None and r.status('p-report') == 200 and rep is not None and
            xml_text(part(rep, LOCATION_INFO), 'mcvideo-reporting-uri') == REMOTE,
            'report at probe-a', f'forwarded {bool(fwd)} ({xml_attr(part(fwd, LOCATION_INFO), "Request", "RequestId") if fwd else None}), '
            f'report {r.status("p-report")}, at A {rep and rep["line"]}')


@lab_case('peer', 'MV.misc.2', 'Location reporting configuration from another MCVideo server: requester from '
                               '<mcvideo-calling-user-id>, 200, configuration sent to the target, unauthorised target '
                               'ignored')
def _(t):
    b, c = mid(t, 'probe-b'), mid(t, 'client-c')
    r = t.run(uas={'P': P, 'B': X.U('probe-b')}, steps=[
        peer('config', 'MESSAGE', parts=[[VIDEO_INFO, peer_info(calling=REMOTE)], [LOCATION_INFO, CONFIGURATION],
                                         [LISTS, S.lists([b, c])]]),
        S.expect('b-config', 'MESSAGE', ua='B', match='<Configuration.*remote-x|remote-x.*<Configuration', timeout=4),
        S.wait(1.5),
    ])
    m = r.received('b-config')
    step = 'probe-peer configures probe-b and client-c (shares only with bob) for remote-x'
    t.check(step, 'answered 200 (OK)', R('18.2.2B/p1/3)'), r.status('config') == 200, 200, r.status('config'))
    t.check(step, 'probe-b gets the configuration (clause 18.2.2)', R('18.2.2B/p1/4)ii)'), m is not None,
            'MESSAGE with <Configuration> at probe-b', m and m['line'])
    t.check(step, 'the requesting user is the one of <mcvideo-calling-user-id> (remote-x): the configuration to '
            'probe-b names it', R('18.2.2B/p1/2)'), m is not None and calling_user(part(m, VIDEO_INFO)) == REMOTE,
            REMOTE, m and calling_user(part(m, VIDEO_INFO)))
    c_core = [x for x in t.sip_capture() if x['request'] and x['line'].startswith('MESSAGE ') and 'client-c' in
              x['line'] and '<Configuration' in x['body']]
    t.check(step, 'client-c, which does not authorise remote-x, is silently ignored (no configuration sent)',
            R('18.2.2B/p1/4)i)'), r.status('config') == 200 and not c_core, 'no MESSAGE to client-c', len(c_core))


def peer_affiliation(name, group, user, expires='4294967295', entity=None, tuple_id=None, client='probe-peer-x'):
    """A participating server's per-group affiliation PUBLISH (TS 24.281 clause 8.2.2.2.6)."""
    affiliated = '' if expires == '0' else f'<mc:affiliation client="{client}"/>'
    pidf = ('<?xml version="1.0"?><presence xmlns="urn:ietf:params:xml:ns:pidf" '
            f'xmlns:mc="urn:3gpp:ns:mcvideoPresInfo:1.0" entity="{entity or group}"><tuple id="{tuple_id or user}">'
            f'<status>{"" if expires == "0" else f"<mc:affiliation client=\"{client}\"/>"}</status></tuple>'
            f'<mc:p-id>{name}</mc:p-id></presence>')
    h = {'Event': 'presence'}
    if expires is not None:
        h['Expires'] = expires
    return peer(name, 'PUBLISH', uri=f'sip:mcvideo@{D}', headers=h,
                parts=[[VIDEO_INFO, peer_info(group, user)], [PIDF, pidf]])


@lab_case('peer', 'MV.misc.3', 'Affiliation status change from another MCVideo server (probe-peer serving probe-x): '
                               '423, unknown group, non-member, document about another group or user')
def _(t):
    ext, ext2 = X.G(t, 'video-ext'), X.G(t, 'video-ext2')
    x, y = mid(t, 'probe-x'), mid(t, 'probe-y')
    r = t.run(uas={'P': P, 'A': X.U('probe-a', affiliate=[ext])}, steps=[
        S.rules('P', dict(method='INVITE', status=480)),
        peer_affiliation('no-expires', ext, x, expires=None),
        peer_affiliation('short', ext, x, expires='3600'),
        peer_affiliation('unknown', f'sip:video-none@{D}', x),
        peer_affiliation('nonmember', ext, REMOTE),
        peer_affiliation('entity', ext, x, entity=ext2),
        peer_affiliation('tuple', ext, x, tuple_id=y),
        S.wait(0.5),
        S.group_call('call1', ext),
        S.expect('p-inv1', 'INVITE', ua='P', timeout=3),
        S.wait(0.5), S.bye('bye1', 'call1'), S.wait(1),
        peer_affiliation('good', ext, x),
        S.wait(0.5),
        S.group_call('call2', ext),
        S.expect('p-inv2', 'INVITE', ua='P', timeout=4),
        S.wait(0.5), S.bye('bye2', 'call2'), S.wait(0.5),
        peer_affiliation('leave', ext, x, expires='0'),
    ])
    for step, text in (('no-expires', 'without Expires'), ('short', 'with Expires 3600')):
        final = r.final(step)
        t.check(f'affiliation PUBLISH from probe-peer {text}', '423 (Interval Too Brief) with Min-Expires 4294967295',
                R('8.2.2.3.3/p2/3)'), r.status(step) == 423 and header(final, 'Min-Expires') == '4294967295',
                '423 4294967295', f'{r.status(step)} {header(final, "Min-Expires")!r}')
    X.refusal(t, r, 'unknown', 'affiliation PUBLISH from probe-peer for a group the server does not know',
              R('8.2.2.3.3/p2/4)'), 403)
    X.refusal(t, r, 'nonmember', 'affiliation PUBLISH from probe-peer for remote-x (not a member of video-ext)',
              R('8.2.2.3.3/p2/5)'), 403)
    inv1, inv2 = r.received('p-inv1'), r.received('p-inv2')
    for step, item, text in (('entity', '8.2.2.3.3/p2/7)', 'PIDF entity video-ext2 (mcvideo-info: video-ext)'),
                             ('tuple', '8.2.2.3.3/p2/8)', 'PIDF tuple id probe-y (mcvideo-info: probe-x)')):
        t.check(f'affiliation PUBLISH from probe-peer for probe-x to video-ext, {text}', '200 (OK) and no change: '
                'a group call on video-ext does not invite probe-x', R(item),
                r.status(step) == 200 and inv1 is None and inv2 is not None, '200; no INVITE to probe-peer, an INVITE '
                'after the matching PUBLISH', f'{r.status(step)}; first call {bool(inv1)}, after "good" '
                f'{r.status("good")} {bool(inv2)}')


def peer_fa(name, alias, user, expires='4294967295', entity=None, tuple_id=None, status='activating',
            uri=f'sip:mcvideo@{D}'):
    """A serving server's per-functional alias PUBLISH (TS 24.281 clause 20.2.2.2.6)."""
    entry = f'<fa:functionalAlias user="{user}" status="{status}"/>' if expires != '0' else ''
    pidf = ('<?xml version="1.0"?><presence xmlns="urn:ietf:params:xml:ns:pidf" '
            f'xmlns:fa="urn:3gpp:ns:mcvideoPresInfoFA:1.0" entity="{entity or alias}"><tuple id="{tuple_id or user}">'
            f'<status>{entry}</status></tuple><fa:p-id-fa>{name}</fa:p-id-fa></presence>')
    h = {'Event': 'presence'}
    if expires is not None:
        h['Expires'] = expires
    return peer(name, 'PUBLISH', uri=uri, headers=h, parts=[[VIDEO_INFO, peer_info(alias, user)], [PIDF, pidf]])


def fa_filter(user):
    return ('<?xml version="1.0"?><filter-set xmlns="urn:ietf:params:xml:ns:simple-filter"><ns-bindings>'
            '<ns-binding prefix="pidf" urn="urn:ietf:params:xml:ns:pidf"/>'
            '<ns-binding prefix="mcvideoPIFA10" urn="urn:3gpp:ns:mcvideoPresInfoFA:1.0"/></ns-bindings>'
            '<filter id="fa-user"><what><include>//pidf:presence/pidf:tuple[@id=&quot;'
            f'{user}&quot;]</include></what></filter></filter-set>')


def peer_fa_subscribe(name, alias, user, expires='4294967295'):
    return peer(name, 'SUBSCRIBE', headers={'Event': 'presence', 'Expires': expires, 'Accept': PIDF},
                parts=[[VIDEO_INFO, peer_info(alias, user)], [FILTER, fa_filter(user)]])


@lab_case('peer', 'MV.misc.4', 'Functional alias status from another MCVideo server at the server owning the aliases '
                               '(423, unknown alias, user not listed, entity or tuple of another alias or user), its '
                               'status subscription; another user\'s status at the terminating PSI')
def _(t):
    c, b = mid(t, 'probe-c'), mid(t, 'probe-b')
    none = f'sip:no-such.alias@{D}'
    # The terminating PSI serves probe-b while it has a binding (TS 24.281 clauses 20.2.2.2.3 and 20.2.2.2.4 condition
    # 2: an MCVideo ID served by the server): probe-b registers, and its PIDF names its own client.
    site = json.loads((t.lab.directory / 'generated/site.json').read_text())
    b_client = next(u['client_id'] for u in site['users'] if u.get('mcvideo_id') == b)
    r = t.run(uas={'P': P, 'B': X.U('probe-b')}, steps=[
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
        # TS 24.281 clauses 20.2.2.2.3 step 3 and 20.2.2.2.4 step 3: another server passes on to the terminating
        # participating PSI a request about probe-b (originating user in <mcvideo-calling-user-id>, here probe-b itself,
        # so the authorisation of step 4 holds).
        peer('t-sub', 'SUBSCRIBE', headers={'Event': 'presence', 'Expires': '3600', 'Accept': PIDF},
             parts=[[VIDEO_INFO, peer_info(b, b, ext=req_type('functional-alias-status-determination'))]]),
        peer('t-pub', 'PUBLISH', headers={'Event': 'presence', 'Expires': '4294967295'},
             parts=[[VIDEO_INFO, peer_info(b, b)], [PIDF, fa_pidf(b, b_client, [PATROL], 'misc4-t')]]),
        S.wait(1),
        peer('t-pub-off', 'PUBLISH', headers={'Event': 'presence', 'Expires': '0'},
             parts=[[VIDEO_INFO, peer_info(b, b)], [PIDF, fa_pidf(b, b_client, [], 'misc4-t-off')]]),
    ])
    for step, item, text, status in (
            ('sub-short', '20.2.2.3.4/p2/3)', 'Expires 3600', 423),
            ('sub-unknown', '20.2.2.3.4/p2/4)', 'an alias the server does not have', 403),
            ('sub-remote', '20.2.2.3.4/p2/5)', 'remote-x, not in the alias user list', 403)):
        final = r.final(step)
        extra = status != 423 or header(final, 'Min-Expires') == '4294967295'
        t.check(f'probe-peer subscribes to a user\'s status for an alias: {text}', f'{status}' +
                (' with Min-Expires 4294967295' if status == 423 else ''), R(item),
                r.status(step) == status and extra, status, f'{r.status(step)} {header(final, "Min-Expires")!r}')
    for step, item, text, status in (
            ('no-expires', '20.2.2.3.3/p2/3)', 'without Expires', 423),
            ('short', '20.2.2.3.3/p2/3)', 'with Expires 3600', 423),
            ('unknown', '20.2.2.3.3/p2/4)', 'for an alias the server does not have', 403),
            ('remote', '20.2.2.3.3/p2/4a)*1', 'activating patrol-car-12-camera for remote-x (not in its user list)',
             403)):
        final = r.final(step)
        extra = status != 423 or header(final, 'Min-Expires') == '4294967295'
        t.check(f'functional alias PUBLISH from probe-peer {text}', f'{status}' +
                (' with Min-Expires 4294967295' if status == 423 else ''), R(item), r.status(step) == status and extra,
                status, f'{r.status(step)} {header(final, "Min-Expires")!r}')
    seen = notifies(r, 'P', 'sub')
    t_good = (r.sent('good') or {}).get('time', 1e18)

    def active(m):
        # the owning server's per-functional alias document lists the users who activated the alias
        return any(x == c and s in (None, 'activated') for x, s, _ in fa_entries(m))
    before = [m for m in seen if m['time'] < t_good and active(m)]
    after = [m for m in seen if m['time'] >= t_good and active(m)]
    for step, item, text in (('entity', '20.2.2.3.3/p2/8)', 'PIDF entity control-room (mcvideo-info: '
                                                             'patrol-car-12-camera)'),
                             ('tuple', '20.2.2.3.3/p2/9)', 'PIDF tuple id probe-b (mcvideo-info: probe-c)')):
        t.check(f'functional alias PUBLISH from probe-peer for probe-c, {text}', '200 (OK) and no change: the '
                'subscription of probe-peer to probe-c\'s status gets no "activated"', R(item),
                r.status(step) == 200 and r.status('sub') == 200 and not before and bool(after),
                '200; activated only after the matching PUBLISH',
                f'{r.status(step)}; sub {r.status("sub")}; activated before {len(before)}, after "good" '
                f'({r.status("good")}) {len(after)}; entries {[fa_entries(m) for m in seen][-4:]}')
    t.check('another server passes on a SUBSCRIBE to probe-b\'s functional alias status to the terminating PSI '
            '(<mcvideo-calling-user-id> probe-b)', 'the originating ID taken from <mcvideo-calling-user-id>: the '
            'subscriber is the served user, so 200 (OK)', R('20.2.2.2.4/p2/3)'), r.status('t-sub') == 200, 200,
            r.status('t-sub'), 'a refusal names the step not taken: the server serves no SUBSCRIBE from another '
            'server about a served user\'s status (sip_dispatch.cpp peer_request: 403 at the end)')
    t.check('another server passes on a PUBLISH of probe-b\'s functional alias status to the terminating PSI '
            '(<mcvideo-calling-user-id> probe-b)', 'the originating ID taken from <mcvideo-calling-user-id>: the '
            'publisher is the served user, so 200 (OK)', R('20.2.2.2.3/p2/3)'), r.status('t-pub') == 200, 200,
            r.status('t-pub'), 'sip_dispatch.cpp peer_presence_publish hands every functional alias PIDF from a '
            'server to the owning-server procedure (owned_alias_publish), which reads <mcvideo-request-uri> as the '
            'alias')


# ------------------------------------------------------------------------------
def answer_modes(t, r, step, title, items_answer, items_priv):
    m = r.received(step)
    t.check(title, 'the INVITE to probe-b carries no Answer-Mode "Auto" copied from the originator (probe-b\'s own '
            'manual answer mode applies: "Manual")', R(*items_answer),
            m is not None and header(m, 'answer-mode').strip() == 'Manual', 'Answer-Mode Manual',
            m and (header(m, 'answer-mode'), header(m, 'priv-answer-mode')))
    t.check(title, 'the INVITE to probe-b carries no Priv-Answer-Mode copied from the originator',
            R(*items_priv), m is not None and not header(m, 'priv-answer-mode'), 'no Priv-Answer-Mode',
            m and header(m, 'priv-answer-mode'))


@lab_case('peer', 'MV.misc.5', 'Answer-Mode and Priv-Answer-Mode of the originator not copied (group, ad hoc); '
                               'Priv-Answer-Mode "Auto" with and without <allow-force-auto-answer>')
def _(t):
    ext = X.G(t, 'video-ext')
    b = mid(t, 'probe-b')
    auto = {'Answer-Mode': 'Auto', 'Priv-Answer-Mode': 'Auto'}
    r = t.run(uas={'A': X.U('probe-a', affiliate=[ext]), 'B': X.U('probe-b', affiliate=[ext], answer_mode='manual'),
                   'F': X.U('probe-f')}, steps=[
        S.group_call('group', ext, headers={**auto, 'Supported': '100rel, timer'}),
        S.expect('b-group', 'INVITE', ua='B', timeout=5, match=X.INITIAL),
        S.wait(0.5), S.bye('group-bye', 'group'), S.wait(1),
        S.adhoc_call('adhoc', [b], headers=auto),
        S.expect('b-adhoc', 'INVITE', ua='B', timeout=5, match=X.INITIAL),
        S.wait(0.5), S.bye('adhoc-bye', 'adhoc'), S.wait(1),
        S.private_call('f-force', b, ua='F', headers={'Answer-Mode': None, 'Priv-Answer-Mode': 'Auto'}),
        S.private_call('a-force', b, headers={'Answer-Mode': None, 'Priv-Answer-Mode': 'Auto'}),
        S.expect('b-force', 'INVITE', ua='B', timeout=5, match=X.INITIAL),
        S.wait(0.5), S.bye('force-bye', 'a-force'),
    ])
    answer_modes(t, r, 'b-group', 'prearranged group call INVITE with Answer-Mode and Priv-Answer-Mode "Auto"',
                 ['9.2.1.3.1.1/p2+2/4)a)'], ['9.2.1.3.1.1/p2+2/4)b)'])
    answer_modes(t, r, 'b-adhoc', 'ad hoc group call INVITE with Answer-Mode and Priv-Answer-Mode "Auto"',
                 ['22.3.2.1.1/p2/12)a)'], ['22.3.2.1.1/p2/12)b)'])
    final = r.final('f-force')
    t.check('probe-f (<allow-force-auto-answer> false) calls probe-b with Priv-Answer-Mode "Auto"',
            'refused with 403 and warning 143', R('10.2.2.3.1.1/p1/16)b)'),
            r.status('f-force') == 403 and any(code == 143 for code, _ in mc_warnings(final)), '403 with warning 143',
            f'{r.status("f-force")} {mc_warnings(final)}')
    m = r.received('b-force')
    t.check('probe-a (<allow-force-auto-answer> true) calls probe-b with Priv-Answer-Mode "Auto"',
            'the INVITE towards probe-b carries Priv-Answer-Mode "Auto"', R('10.2.2.3.1.1/p1/16)c)'),
            m is not None and header(m, 'priv-answer-mode').strip() == 'Auto', 'Priv-Answer-Mode Auto',
            m and (header(m, 'priv-answer-mode'), header(m, 'answer-mode')),
            'combined server: the originating participating function\'s INVITE is internal; the terminating INVITE to '
            'probe-b shows what it passed on')


# ------------------------------------------------------------------------------
def media_used(t):
    """(used, total) media ports of the MCVideo server's status file, None when unreadable."""
    for path in (t.lab.directory / 'artifacts/mcvideo-server/status.json', t.lab.directory / 'artifacts/status.json'):
        try:
            ports = json.loads(path.read_text()).get('media_ports') or {}
            return ports.get('used'), ports.get('total')
        except Exception:  # noqa: BLE001 - the next path
            continue
    try:
        out = t.lab.compose('exec', '-T', 'mcvideo-server', 'sh', '-c',
                            'cat $(find / -xdev -name status.json -path "*mcvideo*" 2>/dev/null | head -1)')
        ports = json.loads(out).get('media_ports') or {}
        return ports.get('used'), ports.get('total')
    except Exception:  # noqa: BLE001 - reported
        return None, None


def capacity_refusal(t, r, step, title, items, note=''):
    final = r.final(step)
    ra = header(final, 'Retry-After')
    t.check(title, 'refused with 500 (Server Internal Error) and a Retry-After header field', R(*items),
            r.status(step) == 500 and ra.strip().isdigit(), '500 with Retry-After', f'{r.status(step)} Retry-After '
            f'{ra!r}', note)


@lab_case('peer', 'MV.misc.6', 'No media port left (50 per server): 500 with Retry-After for private and ambient '
                               'viewing calls, at the callee\'s leg and at the caller\'s')
def _(t):
    ext = X.G(t, 'video-ext')
    b = mid(t, 'probe-b')
    used, total = media_used(t)
    base = used or 0
    pushes = 49 - base
    direction = 'a=recvonly'

    def push(name):
        return S.invite(name, S.info('one-to-server video push'), headers={'Answer-Mode': 'Auto'}, timeout=4)

    def ambient(name):
        return S.invite(name, S.info('ambient-viewing',
                                     extra='<anyExt><ambient-viewing-type>remote-init</ambient-viewing-type></anyExt>'),
                        lists=[b], ua='C', sdp=dict(video_direction=direction, audio_direction=direction),
                        headers={'Priv-Answer-Mode': 'Auto'})
    # One-to-server pushes of probe-a take one media port each (one leg); probe-c, in no call, then calls probe-b.
    r = t.run(uas={'A': X.U('probe-a'), 'B': X.U('probe-b', affiliate=[ext]), 'C': X.U('probe-c', affiliate=[ext])},
              steps=[push(f'fill-{k}') for k in range(pushes)] + [
        S.wait(0.3),
        S.private_call('t-private', b, ua='C', timeout=4),
        ambient('t-ambient'),
        push('last-push'),
        S.private_call('o-private', b, ua='C', timeout=4),
        ambient('o-ambient'),
    ], timeout=400)
    fills = [r.status(f'fill-{k}') for k in range(pushes)]
    note = (f'status file before: {used} of {total} media ports used; {pushes} one-to-server pushes of probe-a (one '
            f'leg each) fill {base} + {pushes} = 49; then 1 port is left for each "t-" call of probe-c (the caller\'s '
            f'leg); "last-push" takes it, the "o-" calls find none. Fill answers: {sorted(set(fills))}')
    ok_fill = all(s == 200 for s in fills)
    t.check('plumbing: the media ports filled to 49 of 50', 'every filling push accepted', 'TS 24.281 13.2.3.2.3',
            ok_fill and used is not None, 'all 200', fills, note)
    capacity_refusal(t, r, 't-private', 'private call with one media port left (the callee\'s leg finds none)',
                     ['10.2.2.3.2/p2/1)'], note)
    capacity_refusal(t, r, 't-ambient', 'ambient viewing call with one media port left (the viewed user\'s leg '
                     'finds none)', ['15.3.2.1/p1/1)'], note)
    # The group and ad hoc invitee's terminating participating function answers its controlling function: internal on
    # a combined server (the caller gets 480 when no invitee joins); checked on the split lab, MV.misc.24.
    t.check('one-to-server push taking the last port', 'accepted (200)', 'TS 24.281 13.2.3.2.3',
            r.status('last-push') == 200, 200, r.status('last-push'))
    capacity_refusal(t, r, 'o-private', 'private call with no media port left (the caller\'s leg finds none)',
                     ['10.2.2.3.1.1/p1/2)'], note)
    capacity_refusal(t, r, 'o-ambient', 'ambient viewing call with no media port left (the viewing user\'s leg finds '
                     'none)', ['15.3.1.1/p1/1)'], note)


# ------------------------------------------------------------------------------
@lab_case('peer', 'MV.misc.7', 'probe-f (ad hoc calls, no emergency or imminent peril ad hoc right): refused; ambient '
                               'viewing of a user without binding (404); ad hoc re-INVITE after log-off (404/141)')
def _(t):
    b, l_ = mid(t, 'probe-b'), mid(t, 'probe-l')
    direction = 'a=recvonly'
    r = t.run(uas={'F': X.U('probe-f'), 'A': X.U('probe-a'), 'B': X.U('probe-b')}, steps=[
        S.adhoc_call('f-emergency', [b], ua='F', info_extra=X.flags(emergency=True, alert=False),
                     headers={'Resource-Priority': X.RP_EMERGENCY}),
        S.adhoc_call('f-imminent', [b], ua='F', info_extra=X.flags(imminent=True)),
        S.invite('ambient', S.info('ambient-viewing',
                                   extra='<anyExt><ambient-viewing-type>remote-init</ambient-viewing-type></anyExt>'),
                 lists=[l_], sdp=dict(video_direction=direction, audio_direction=direction),
                 headers={'Priv-Answer-Mode': 'Auto'}),
        S.adhoc_call('adhoc', [b]),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5, match=X.INITIAL),
        S.wait(0.5),
        S.publish('logoff', 'poc-settings', [], expires='0', headers={'SIP-If-Match': '{{etag}}'}),
        S.wait(0.5),
        S.reinvite('after', 'adhoc', parts=[[VIDEO_INFO, S.info('adhoc')]], headers=X.AC),
        S.wait(0.5),
    ])
    X.refusal(t, r, 'f-emergency', 'probe-f (no <allow-emergency-adhoc-group-call>) makes an emergency ad hoc group '
              'call', R('22.3.2.1.1/p2/9B)*1'), 403)
    X.refusal(t, r, 'f-imminent', 'probe-f (no imminent peril ad hoc right) makes an imminent peril ad hoc group call',
              R('22.3.2.1.1/p2/9B)*1'), 403)
    X.refusal(t, r, 'ambient', 'probe-a views probe-l, which has no binding (never authorised)',
              R('15.3.2.1/p1/4)'), 404)
    t.check('probe-a logs off (PUBLISH poc-settings Expires 0) during its ad hoc group call',
            'plumbing: the call was set up and the log-off answered', 'TS 24.281 7.3.5',
            r.status('adhoc') == 200 and r.status('logoff') == 200, '200, 200',
            [r.status('adhoc'), r.status('logoff')])
    released = [m for m in r.incoming(ua='A', method='BYE') if r.final('logoff') and m['time'] >= r.final('logoff')['time'] - 0.5]
    if released and r.status('after') == 481:
        t.check('probe-a\'s re-INVITE in the ad hoc group call after the log-off (binding removed)',
                'refused with 404 and warning 141', R('22.3.5.1.1/p1/3)'), 'na', '404 with warning 141',
                f'{r.status("after")}; BYE to probe-a at the log-off',
                'the log-off releases the user\'s calls (BYE), so no re-INVITE can reach the session without a binding '
                '(binding expiry releases them as well, src/server/server.cpp:575-600)')
    else:
        X.refusal(t, r, 'after', 'probe-a\'s re-INVITE in the ad hoc group call after the log-off (binding removed)',
                  R('22.3.5.1.1/p1/3)'), 404, 141)


# ------------------------------------------------------------------------------
@lab_case('peer', 'MV.misc.8', 'Ad hoc: call with emergency and imminent peril indications, a participant added '
                               '(<imminentperil-ind> false); ad hoc alert criteria modification then cancellation')
def _(t):
    vf = f'sip:video-field@{D}'
    b, c = mid(t, 'probe-b'), mid(t, 'probe-c')
    lists = ('<?xml version="1.0" encoding="UTF-8"?><resource-lists xmlns="urn:ietf:params:xml:ns:resource-lists">'
             f'<list><entry uri="{c};method=INVITE"/></list></resource-lists>')
    em = X.flags(emergency=True, alert=False)
    r = t.run(uas={'A': X.U('probe-a'), 'B': X.U('probe-b'), 'C': X.U('probe-c')}, steps=[
        # No clause 22 procedure upgrades an ad hoc call; the only way into both states is an INVITE with both
        # indications (the emergency one with <alert-ind> false).
        S.adhoc_call('call', [b], info_extra=X.flags(emergency=True, alert=False, imminent=True),
                     headers={'Resource-Priority': X.RP_EMERGENCY}),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5, match=X.INITIAL),
        S.wait(1),
        S.reinvite('add-c', 'call', parts=[[VIDEO_INFO, S.info('adhoc', extra=em)], [LISTS, lists]],
                   headers={**X.AC, 'Resource-Priority': X.RP_EMERGENCY}),
        S.expect('c-inv', 'INVITE', ua='C', timeout=5, match=X.INITIAL),
        S.wait(0.5),
        S.bye('bye', 'call'),
    ])
    m = r.received('c-inv')
    both = r.status('call') == 403 and any(code == 150 for code, _ in mc_warnings(r.final('call')))
    t.check('ad hoc group call set up with both the emergency and the imminent peril indication; probe-c added',
            'the INVITE to probe-c has <emergency-ind> true and <imminentperil-ind> false',
            R('22.4.2.1.1/p2/6)c)'), 'na' if both else (m is not None and X.ind(m, 'imminentperil-ind') == 'false'
                                                        and X.ind(m, 'emergency-ind') == 'true'),
            'emergency true, imminent peril false',
            f'call {r.status("call")} {X.show(r.final("call"))}, add {r.status("add-c")}; B '
            f'{r.received("b-inv") and (X.ind(r.received("b-inv"), "emergency-ind"), X.ind(r.received("b-inv"), "imminentperil-ind"))}; C '
            f'{m and (X.ind(m, "emergency-ind"), X.ind(m, "imminentperil-ind"))}',
            'no clause 22 procedure upgrades an ad hoc group call, and an INVITE with both indications is refused '
            '(403, warning 150): the ad hoc group is never in both states' if both else '')

    criteria = f'affiliated:{vf}'

    def alert(name, value, req=None, group=None, ua='A'):
        extra = (f'<anyExt><call-participants-criteria>{criteria}</call-participants-criteria>'
                 f'<adhoc-alert-ind>{value}</adhoc-alert-ind>' + (f'<req-type>{req}</req-type>' if req else '')
                 + '</anyExt>')
        body = [[VIDEO_INFO, S.info(None, group, extra=extra)]]
        if value == 'true' and not req:
            body.append([LOCATION_INFO, X.LOCATION])
        return X.message(name, body, ua=ua)
    group = '{{xml:alert:mcvideo-calling-group-id}}'
    r = t.run(uas={'A': X.U('probe-a', affiliate=[vf]), 'B': X.U('probe-b', affiliate=[vf])}, steps=[
        alert('alert', 'true'),
        S.wait(1),
        alert('modify', 'true', 'ad-hoc-emergency-alert-participant-criteria-modification', group),
        S.expect('a-modified', 'MESSAGE', ua='A', timeout=4,
                 match='ad-hoc-emergency-alert-participant-criteria-modification'),
        S.wait(0.5),
        alert('cancel', 'false', group=group),
        S.expect('b-out', 'MESSAGE', ua='B', timeout=4, match='adhoc-alert-ind>false'),
        alert('cancel-again', 'false', group=group),
    ])
    t.check('probe-a modifies the criteria of its ad hoc group emergency alert, then cancels the alert',
            'the cancellation is accepted (the server cached that probe-a initiated the alert): 200 and the alert '
            'ended at probe-b', R('12.1A.3.5/p1/3)d)'),
            r.status('modify') == 200 and r.status('cancel') == 200 and r.received('b-out') is not None,
            'modify 200, cancel 200, MESSAGE false at probe-b',
            f'alert {r.status("alert")}, modify {r.status("modify")}, receipt {bool(r.received("a-modified"))}, '
            f'cancel {r.status("cancel")}, at B {bool(r.received("b-out"))}, again {r.status("cancel-again")}')


# ------------------------------------------------------------------------------
@lab_case('peer', 'MV.misc.9', 'Implicit affiliation undone after a refused group or chat call; a de-affiliated user '
                               'not invited')
def _(t):
    ack, chat, ext = X.G(t, 'video-ack'), X.G(t, 'video-maxchat'), X.G(t, 'video-ext')
    r = t.run(uas={'A': X.U('probe-a'), 'B': X.U('probe-b', affiliate=[ext]), 'C': X.U('probe-c', affiliate=[ext])},
              steps=[
        S.subscribe('aff', 'presence', f'sip:mcvideo@{D}', parts=[[VIDEO_INFO, minfo('{{mcvideo_id}}')]]),
        S.wait(1),
        # An imminent peril call on video-ack (not affiliated: implicit affiliation), refused when TNG1 (3 s) ends
        # without the required member probe-b, which is not affiliated to video-ack.
        X.call('group', ack, imminent=True, timeout=8),
        S.wait(1),
        # video-maxchat (chat, at most 2 participants): B and C join, then A (not affiliated: implicit affiliation).
        S.group_call('b-chat', chat, ua='B', session_type='chat'),
        S.group_call('c-chat', chat, ua='C', session_type='chat'),
        S.group_call('chat', chat, session_type='chat'),
        S.wait(1),
        S.bye('b-chat-bye', 'b-chat', ua='B'), S.bye('c-chat-bye', 'c-chat', ua='C'),
        S.wait(1),
        # probe-c de-affiliates from video-ext; a call on video-ext then invites probe-b only.
        S.publish('c-leave', 'presence', [[VIDEO_INFO, minfo('{{mcvideo_id}}')],
                                          [PIDF, aff_pidf('{{mcvideo_id}}', '{{client_id}}', [], 'misc9')]], ua='C'),
        S.wait(1),
        S.group_call('call', ext, ua='B'),
        S.wait(1.5),
        S.bye('bye', 'call', ua='B'),
    ])
    seen = notifies(r, 'A', 'aff')
    last = seen[-1]['body'] if seen else ''
    for step, group, item in (('group', ack, '9.2.1.3.1.1/p5/4)'), ('chat', chat, '9.2.2.3.1.1/p5/4)')):
        t.check(f'probe-a\'s {step} call on {group.split(":")[1].split("@")[0]} (not affiliated: implicit '
                'affiliation) refused', 'afterwards probe-a is not affiliated to the group (the implicit affiliation '
                'undone, clause 8.2.2.2.14)', R(item), (r.status(step) or 0) >= 400 and bool(seen) and group not in last,
                f'{step} refused; no {group} in probe-a\'s affiliation NOTIFY',
                f'{r.status(step)} {X.show(r.final(step))}; NOTIFY {len(seen)}, listing the group: '
                f'{[group in m["body"] for m in seen]}; last {last[-200:]}')
    c_inv = r.incoming(ua='C', method='INVITE')
    t.check('probe-c de-affiliated from video-ext; probe-b calls video-ext', 'probe-c, not affiliated, is not '
            'invited', R('8.2.2.2.11/p2/3)b)'), r.status('c-leave') == 200 and r.status('call') is not None
            and not c_inv, 'no INVITE at probe-c', f'leave {r.status("c-leave")}, call {r.status("call")}, '
            f'{len(c_inv)} INVITE at probe-c')


# ------------------------------------------------------------------------------
@lab_case('peer', 'MV.misc.10', 'Transmission control: Queue Position Info of a queued client whose position changed '
                                '(video-recv priorities), Transmission End Request in \'U: permitted\'')
def _(t):
    from mcv_cases_tc import QUEUE, IMPLICIT, queue_info
    recv = X.G(t, 'video-recv')
    dlg = {'A': 'call', 'E': 'e-call', 'C': 'c-join'}
    r = t.run(uas={'A': X.U('probe-a', affiliate=[recv]), 'E': X.U('probe-e', affiliate=[recv]),
                   'C': X.U('probe-c', affiliate=[recv])}, steps=[
        S.rules('C', dict(method='INVITE', status=480, count=1)),
        S.group_call('call', recv, sdp={'fmtp': QUEUE}),
        S.expect('e-call', 'INVITE', ua='E', timeout=5),
        S.wait(1),
        S.tc('a-req', 'call', 'Transmission Request', [('Transmission Priority', 3)]),
        S.tc_wait('a-granted', 'call', 'Transmission Granted'),
        S.tc('e-req', 'e-call', 'Transmission Request', [('Transmission Priority', 1)], ua='E'),
        S.tc_wait('e-qpi', 'e-call', 'Queue Position Info', ua='E'),
        S.tc('e-qpr', 'e-call', 'Queue Position Request', ua='E'),
        S.tc_wait('e-qpi2', 'e-call', 'Queue Position Info', ua='E'),
        # C offers "mc_priority" 5: its implicit request is queued at the negotiated maximum, its <user-priority> 2
        # (TS 24.581 clauses 14.3.3 and 6.3.5.2.2 p1 3.c.i.), ahead of probe-e (priority 0). Without "mc_priority" in
        # the offer nothing is negotiated, C is queued at 0 behind probe-e and no position moves (wave 10, agent w2).
        S.group_call('c-join', recv, ua='C', sdp={'fmtp': IMPLICIT + ';mc_priority=5'}),
        S.wait(2),
        S.tc('a-end', 'call', 'Transmission End Request'),
        S.tc_wait('a-end-ok', 'call', 'Transmission End Response'),
        S.wait(1.5),
    ])
    del dlg
    q2 = r.tc_of('e-qpi2')
    joined = r.final('c-join')
    # only a Queue Position Info sent after the one answering probe-e's Queue Position Request (e-qpi2) and after the
    # join, and one whose position moved: the answer to the request itself shows the old position (wave 9, agent s2)
    before = queue_info(q2) if q2 else None
    after = [e for e in r.tc(ua='E', msg='Queue Position Info')
             if joined and q2 and e['t'] > q2['t'] and e['t'] >= joined['time'] - 0.1]
    qi = queue_info(after[0]) if after else None
    moved = bool(qi and before and qi.get('position') != before.get('position'))
    t.check('probe-e (priority 0) queued behind probe-a\'s transmission, asked for its queue status; probe-c '
            '(priority 2, offers mc_priority 5) joins with an implicit request', 'probe-e gets a Queue Position Info '
            'with its new position '
            'and its transmission priority', R5('6.3.5.2.2/p1/3.c.iv.A.'),
            qi is not None and moved and qi.get('position') is not None and qi.get('priority') is not None,
            'a new Queue Info with the moved position and the priority', f'before {before}; after the join {qi}; '
            f'join {r.status("c-join")}')
    end_ok = r.tc_of('a-end-ok')
    idle = [e for e in r.tc(ua='A') if end_ok and e['t'] >= end_ok['t'] and e.get('msg') != 'Transmission End Response']
    t.check('probe-a (granted, \'U: permitted\') sends a Transmission End Request', 'Transmission End Response; the '
            'request goes to the arbitration, which then ends the transmission', R5('6.3.5.5.3/p1/3.'),
            end_ok is not None, 'Transmission End Response', [e.get('msg') for e in r.tc(ua='A')][-6:],
            'remaining in \'U: permitted\' is the state until the arbitration\'s Transmission Idle / Granted to the '
            f'next; seen after: {[e.get("msg") for e in idle][:3]}')


# ------------------------------------------------------------------------------
@lab_case('peer', 'MV.misc.11', 'A one-to-server video push ended by the server (operator command "hangup" on '
                                'its control FIFO): BYE to the client')
def _(t):
    from mcv_cases_calls import _server_command, in_background
    r = in_background(t, uas={'A': 'probe-a'}, steps=[
        S.invite('push', S.info('one-to-server video push'), headers={'Answer-Mode': 'Auto'}),
        S.expect('bye', 'BYE', ua='A', timeout=15),
    ])
    time.sleep(5)
    error = _server_command(t, 'hangup')
    run = r()
    final, bye = (run.final('push'), run.received('bye')) if run else (None, None)
    after = round(bye['time'] - final['time'], 1) if final and bye else None
    t.check('a one-to-server video push that the server ends', 'the participating function sends the client a BYE '
            '(clause 10.2.5)', R('13.2.3.1.5/p2'), run is not None and run.status('push') == 200 and bye is not None,
            'BYE', f'{run and run.status("push")}; BYE after {after} s (control command: {error or "sent"})',
            'combined server: the controlling function\'s BYE is internal; stimulus: the operator command "hangup" '
            '(src/server/server.cpp:946) ends every call')


# ==============================================================================
# Lab "split": the participating functions mcvideo-part-1 (probe-a ...) and mcvideo-part-2 (probe-b, probe-c)
PART1, PART2, CTRL = 'mcvideo-part-1', 'mcvideo-part-2', 'mcvideo-server'


def top_via(m):
    return (headers(m, 'via') or [''])[0]


def split_aff(groups_of):
    """Steps making the UAs' affiliations reach the controlling server of the split lab: each UA affiliates again; the
    participating function publishes the affiliations to the controlling function (TS 24.281 clause 8.2.2.2.6), with
    no affiliation status subscription of the user needed."""
    # (after the previous case's log-offs settled) a new p-id each time: a p-id already handled is not applied again
    steps, tag = [S.wait(2)], secrets.token_hex(4)
    for ua, groups in groups_of.items():
        steps += [S.publish(f'{ua}-aff', 'presence', [[VIDEO_INFO, minfo('{{mcvideo_id}}')],
                                                       [PIDF, aff_pidf('{{mcvideo_id}}', '{{client_id}}', groups,
                                                                       f'split-{ua}-{tag}')]], ua=ua)]
    return steps + [S.wait(1.5)]


def from_part(cap, part_name, method=None, status=None):
    """Requests sent by a server (its Via on top), or the responses to them."""
    return [m for m in cap if part_name in top_via(m) and (method is None or m['method'] == method)
            and (status is None or m['status'] == status)]


def info_body(m):
    return part(m, VIDEO_INFO)


@lab_case('split', 'MV.misc.20', 'Split lab: MCVideo-Info, Warning and P-Answer-State on the participating hops; '
                                 'Answer-Mode not copied; location copied into the INVITE to the controlling function')
def _(t):
    b = mid(t, 'probe-b')
    ext, chat = X.G(t, 'video-ext'), X.G(t, 'video-extchat')
    b_info = S.info(None, b, client_id=None, extra='<anyExt><probe-marker>misc20</probe-marker></anyExt>')
    auto = {'Answer-Mode': 'Auto', 'Priv-Answer-Mode': 'Auto'}
    r = t.run(uas={'A': X.U('probe-a'), 'B': X.U('probe-b',
                                                                        answer_mode='manual')}, steps=[
        *split_aff({'A': [ext, chat], 'B': [ext, chat]}),
        S.message('a-report', [[LOCATION_INFO, report(*IN_AREA)]]),
        S.wait(0.5),
        # Private call: B answers 180 and 200 with an mcvideo-info body and a Warning; A ends with a BYE with a body.
        S.rules('B', dict(method='INVITE', match=X.INITIAL, count=1, provisional=[{'status': 180, 'headers': {
            'Warning': '399 probe-b "misc20 ringing"'}, 'parts': [[VIDEO_INFO, b_info]]}],
            headers={'Warning': '399 probe-b "misc20 answer"'}, parts=[[VIDEO_INFO, b_info]])),
        S.private_call('private', b, automatic=False),
        S.expect('b-private', 'INVITE', ua='B', timeout=5, match=X.INITIAL),
        S.wait(0.5),
        S.bye('private-bye', 'private', parts=[[VIDEO_INFO, S.info('private')]]),
        S.wait(1),
        # Ad hoc call with Answer-Mode / Priv-Answer-Mode, an implicit request and a location report.
        S.rules('B', dict(method='INVITE', match=X.INITIAL, count=1, headers={'Warning': '399 probe-b "misc20 adhoc"'})),
        S.adhoc_call('adhoc', [b], headers=auto, sdp={'fmtp': 'mc_transmission_ssrc={{tc_ssrc}};mc_queueing;'
                                                               'mc_implicit_request'},
                     extra_parts=[[LOCATION_INFO, report(*IN_AREA)]]),
        S.expect('b-adhoc', 'INVITE', ua='B', timeout=5, match=X.INITIAL),
        S.wait(0.5), S.bye('adhoc-bye', 'adhoc'), S.wait(1),
        # Ad hoc call with an implicit request, no location in the INVITE (the participating function has probe-a's).
        S.adhoc_call('adhoc2', [b], sdp={'fmtp': 'mc_transmission_ssrc={{tc_ssrc}};mc_queueing;mc_implicit_request'}),
        S.wait(1), S.bye('adhoc2-bye', 'adhoc2'), S.wait(1),
        # Group call with Answer-Mode / Priv-Answer-Mode; chat call with a location body.
        S.group_call('group', ext, headers={**auto, 'Supported': '100rel, timer'}),
        S.expect('b-group', 'INVITE', ua='B', timeout=5, match=X.INITIAL),
        S.wait(0.5), S.bye('group-bye', 'group'), S.wait(1),
        S.group_call('chat', chat, session_type='chat', extra_parts=[[LOCATION_INFO, report(*IN_AREA)]]),
        S.wait(1), S.bye('chat-bye', 'chat'), S.wait(1),
    ])
    p1, p2 = t.sip_capture(PART1), t.sip_capture(PART2)
    pcall = r.step('private').get('call_id')
    # Toward the controlling function: part-1's requests (top Via part-1) and the responses to them.
    up = [m for m in p1 if m['call_id'] != pcall or True]

    def p1_invite(match):
        found = [m for m in from_part(p1, PART1, 'INVITE') if m['request'] and match(m)]
        return found[0] if found else None

    def p1_responses(inv, status=None):
        if not inv:
            return []
        return [m for m in p1 if not m['request'] and m['call_id'] == inv['call_id'] and PART1 in top_via(m)
                and (status is None or m['status'] == status) and header(m, 'cseq') == header(inv, 'cseq')]
    del up
    # Private call, terminating side (part-2): B's 180 / 200 with mcvideo-info, copied in part-2's responses upward.
    p2_inv = [m for m in p2 if m['request'] and m['method'] == 'INVITE' and CTRL in top_via(m)
              and info_body(m) and 'private' in info_body(m)]
    p2_inv = p2_inv[0] if p2_inv else None
    up180 = [m for m in p2 if p2_inv and not m['request'] and m['call_id'] == p2_inv['call_id'] and m['status'] == 180
             and CTRL in top_via(m)]
    up200 = [m for m in p2 if p2_inv and not m['request'] and m['call_id'] == p2_inv['call_id'] and m['status'] == 200
             and CTRL in top_via(m) and 'INVITE' in header(m, 'cseq')]
    t.check('probe-b answers the private call with a 180 (Ringing) carrying an mcvideo-info body',
            'mcvideo-part-2\'s 180 to the controlling function carries the mcvideo-info body',
            R('6.3.2.2.4.1/p2/2)'), bool(up180) and 'misc20' in info_body(up180[0]), 'mcvideo-info in the 180',
            f'{len(up180)} 180; {info_body(up180[0])[:200] if up180 else None}')
    t.check('probe-b answers the private call with a 200 (OK) carrying an mcvideo-info body',
            'mcvideo-part-2\'s 200 (OK) to the controlling function carries the mcvideo-info body',
            R('6.3.2.2.4.2/p2/5)'), bool(up200) and 'misc20' in info_body(up200[0]), 'mcvideo-info in the 200',
            f'{len(up200)} 200; {info_body(up200[0])[:200] if up200 else None}')
    inv1 = p1_invite(lambda m: 'private' in info_body(m))
    r180 = p1_responses(inv1, 180)
    r200 = p1_responses(inv1, 200)
    a180 = [m for m in r.responses('private') if m['status'] == 180]
    has_info = bool(r180) and bool(info_body(r180[0]))
    t.check('the controlling function\'s 180 (Ringing) to mcvideo-part-1', 'if it carries an mcvideo-info body, '
            'part-1\'s 180 to probe-a carries it', R('6.3.2.1.4.1/p1/4)'),
            (bool(a180) and bool(info_body(a180[0]))) if has_info else 'na', 'mcvideo-info copied',
            f'from the controlling function: {len(r180)} 180, body {has_info}; at A: '
            f'{[bool(info_body(m)) for m in a180]}',
            '' if has_info else 'the controlling function\'s 180 carries no mcvideo-info body (it does not copy '
            'probe-b\'s): the condition of the step is not met')
    w180 = [w for m in r180 for w in warnings(m)]
    t.check('probe-b\'s 180 (Ringing) with a Warning header field', 'part-1\'s 180 to probe-a carries the Warning '
            'received from the controlling function', R('10.2.2.3.1.1/p2/3)'),
            (any('misc20 ringing' in w[2] for m in a180 for w in warnings(m))) if w180 else 'na',
            'Warning copied', f'controlling 180 warnings {w180}; at A {[warnings(m) for m in a180]}',
            '' if w180 else 'the controlling function\'s 180 carries no Warning: nothing to copy')
    w200 = [w for m in r200 for w in warnings(m)]
    final = r.final('private')
    t.check('probe-b\'s 200 (OK) with a Warning header field', 'part-1\'s 200 (OK) to probe-a carries the Warning '
            'received from the controlling function', R('10.2.2.3.1.1/p3/3)'),
            (any('misc20 answer' in w[2] for w in warnings(final))) if w200 else 'na', 'Warning copied',
            f'controlling 200 warnings {w200}; at A {warnings(final)}')
    bye1 = [m for m in from_part(p1, PART1, 'BYE') if m['request'] and inv1 and m['call_id'] == inv1['call_id']]
    t.check('probe-a\'s BYE with an mcvideo-info body', 'mcvideo-part-1\'s BYE to the controlling function carries '
            'the mcvideo-info body', R('6.3.2.1.5/p1/5)'), bool(bye1) and bool(info_body(bye1[0])),
            'mcvideo-info in the BYE', f'{len(bye1)} BYE; body {[bool(info_body(m)) for m in bye1]}')
    # Ad hoc
    inv2 = p1_invite(lambda m: 'adhoc' in info_body(m) and LOCATION_INFO in header(m, 'content-type').lower()
                     or ('adhoc' in info_body(m) and part(m, LOCATION_INFO) and 'misc' not in m['body']))
    adhoc_invs = [m for m in from_part(p1, PART1, 'INVITE') if m['request'] and 'adhoc' in info_body(m)]
    first = adhoc_invs[0] if adhoc_invs else None
    second = adhoc_invs[1] if len(adhoc_invs) > 1 else None
    del inv2
    t.check('probe-a\'s ad hoc INVITE with Answer-Mode and Priv-Answer-Mode "Auto"', 'part-1\'s INVITE to the '
            'controlling function has no Answer-Mode', R('22.3.2.1.1/p2/12)a)'),
            first is not None and not header(first, 'answer-mode'), 'no Answer-Mode',
            first and header(first, 'answer-mode'))
    t.check('probe-a\'s ad hoc INVITE with Answer-Mode and Priv-Answer-Mode "Auto"', 'part-1\'s INVITE to the '
            'controlling function has no Priv-Answer-Mode', R('22.3.2.1.1/p2/12)b)'),
            first is not None and not header(first, 'priv-answer-mode'), 'no Priv-Answer-Mode',
            first and header(first, 'priv-answer-mode'))
    t.check('probe-a\'s ad hoc INVITE with an implicit request and a location-info <Report>', 'part-1\'s INVITE to '
            'the controlling function carries the location-info body', R('22.3.2.1.1/p2/17)*1'),
            first is not None and '<Report' in part(first, LOCATION_INFO), 'location-info with <Report>',
            first and part(first, LOCATION_INFO)[:200])
    t.check('probe-a\'s ad hoc INVITE with an implicit request, no location body; part-1 has probe-a\'s location '
            '(its report before)', 'part-1\'s INVITE to the controlling function carries a location-info <Report>',
            R('22.3.2.1.1/p2/17)*4'), second is not None and '<Report' in part(second, LOCATION_INFO),
            'location-info with <Report>', second and (header(second, 'content-type'), part(second, LOCATION_INFO)[:200]),
            'src/server/split_relay.cpp:139 (relay bodies of MCVideo passed unchanged) and src/server/'
            'talking_location.hpp (own location only for MCPTT)')
    ar = from_part(p1, PART1)
    a_resp = [m for m in ar if not m['request'] and first and m['call_id'] == first['call_id'] and m['status'] == 200
              and 'INVITE' in header(m, 'cseq')]
    adhoc_final = r.final('adhoc')
    w = [x for m in a_resp for x in warnings(m)]
    t.check('the controlling function\'s 200 (OK) to the ad hoc INVITE', 'its Warning header fields are in part-1\'s '
            '200 (OK) to probe-a', R('22.3.2.1.1/p3/3)'),
            (all(any(x == y for y in warnings(adhoc_final)) for x in w)) if w else 'na', 'Warnings copied',
            f'controlling: {w}; at A: {warnings(adhoc_final)}',
            '' if w else 'the controlling function\'s 200 (OK) carries no Warning (probe-b\'s is not passed on '
            'for an ad hoc call): the condition of the step is not met')
    pas = [header(m, 'p-answer-state') for m in a_resp if header(m, 'p-answer-state')]
    t.check('the controlling function\'s 200 (OK) to the ad hoc INVITE', 'its P-Answer-State is in part-1\'s 200 (OK) '
            'to probe-a', R('22.3.2.1.1/p3/6)'),
            (header(adhoc_final, 'p-answer-state') == pas[0]) if pas else 'na', 'P-Answer-State copied',
            f'controlling: {pas}; at A: {header(adhoc_final, "p-answer-state")!r}',
            '' if pas else 'the controlling function sends no P-Answer-State in its 200 (OK) to an ad hoc INVITE')
    ginv = p1_invite(lambda m: 'prearranged' in info_body(m))
    t.check('probe-a\'s group call INVITE with Answer-Mode and Priv-Answer-Mode "Auto"', 'part-1\'s INVITE to the '
            'controlling function has no Answer-Mode', R('9.2.1.3.1.1/p2+2/4)a)'),
            ginv is not None and not header(ginv, 'answer-mode'), 'no Answer-Mode', ginv and header(ginv, 'answer-mode'))
    t.check('probe-a\'s group call INVITE with Answer-Mode and Priv-Answer-Mode "Auto"', 'part-1\'s INVITE to the '
            'controlling function has no Priv-Answer-Mode', R('9.2.1.3.1.1/p2+2/4)b)'),
            ginv is not None and not header(ginv, 'priv-answer-mode'), 'no Priv-Answer-Mode',
            ginv and header(ginv, 'priv-answer-mode'))
    cinv = p1_invite(lambda m: 'chat' in info_body(m))
    t.check('probe-a\'s chat group call INVITE with a location-info body', 'part-1\'s INVITE to the controlling '
            'function carries the location-info body (its Content-Type and content)',
            R('9.2.2.3.1.1/p2/13)a)', '9.2.2.3.1.1/p2/13)b)'),
            cinv is not None and '<Report' in part(cinv, LOCATION_INFO), 'location-info copied',
            cinv and (header(cinv, 'content-type')[:60], part(cinv, LOCATION_INFO)[:160]),
            'the clause names application/vnd.3gpp.location-info+xml; MCVideo\'s location MIME type is '
            'application/vnd.3gpp.mcvideo-location-info+xml (annex F.3)')


@lab_case('split', 'MV.misc.21', 'Split lab: a client\'s refusal of a group selection change or of an imminent peril '
                                 'state cancel notification forwarded to the controlling function')
def _(t):
    ext2, field = X.G(t, 'video-ext2'), f'sip:video-field@{D}'
    b = mid(t, 'probe-b')
    sel = '<anyExt><request-type>group-selection-change-request</request-type></anyExt>'
    r = t.run(uas={'E': X.U('probe-e'), 'A': X.U('probe-a'),
                   'B': X.U('probe-b')}, steps=[
        *split_aff({'A': [field], 'B': [field, ext2]}),
        S.rules('B', dict(method='MESSAGE', status=486)),
        S.message('select', [[VIDEO_INFO, S.info(None, ext2, extra=sel)], [LISTS, S.lists([b])]], ua='E',
                  headers=X.AC),
        S.expect('b-select', 'MESSAGE', ua='B', timeout=4, match='group-selection-change-request'),
        S.wait(1),
        S.group_call('imminent', field, info_extra=X.flags(imminent=True)),
        S.wait(1),
        S.bye('bye', 'imminent'),
        S.wait(1),
        X.message('cancel', [[VIDEO_INFO, S.info(None, field, extra=X.flag('imminentperil-ind', False))]]),
        S.expect('b-cancel', 'MESSAGE', ua='B', timeout=4, match='imminentperil-ind'),
        S.wait(1.5),
    ])
    p2 = t.sip_capture(PART2)

    def forwarded(received, word):
        msgs = [m for m in p2 if m['request'] and m['method'] == 'MESSAGE' and CTRL in top_via(m) and word in m['body']]
        if not msgs:
            return None, [m['line'][:60] for m in p2 if m['request'] and m['method'] == 'MESSAGE']
        resp = [m for m in p2 if not m['request'] and m['call_id'] == msgs[0]['call_id'] and m['status'] >= 400]
        return msgs[0], [m['status'] for m in resp]
    m, got = forwarded(r.received('b-select'), 'group-selection-change')
    t.check('probe-b refuses (486) the group selection change MESSAGE', 'mcvideo-part-2 forwards the 486 to the '
            'controlling function', R('9.2.4.3.2/p3'), m is not None and 486 in got, '486 toward the controlling '
            'function', f'MESSAGE at B {bool(r.received("b-select"))}; part-2 responses {got}')
    m, got = forwarded(r.received('b-cancel'), 'imminentperil')
    t.check('probe-b refuses (486) the imminent peril state cancel notification MESSAGE', 'mcvideo-part-2 forwards '
            'the 486 to the controlling function', R('9.2.5.3.2.1/p3'), m is not None and 486 in got,
            '486 toward the controlling function', f'call {r.status("imminent")}, cancel {r.status("cancel")}, '
            f'MESSAGE at B {bool(r.received("b-cancel"))}; part-2 responses {got}')


@lab_case('split', 'MV.misc.22', 'Split lab: another user\'s functional alias status subscription (target served by '
                                 'the other participating server) forwarded; the ad hoc call of an emergency alert '
                                 'group to the controlling function')
def _(t):
    b = mid(t, 'probe-b')
    vf = f'sip:video-field@{D}'
    criteria = f'affiliated:{vf}'
    alert = S.info(None, extra=(f'<anyExt><call-participants-criteria>{criteria}</call-participants-criteria>'
                                '<adhoc-alert-ind>true</adhoc-alert-ind></anyExt>'))
    group = '{{xml:alert:mcvideo-calling-group-id}}'
    on_group = S.info('adhoc', group, extra='<anyExt><adhoc-grp-emg-alert-grp-ind>true</adhoc-grp-emg-alert-grp-ind>'
                                            '</anyExt>')
    cancel = S.info(None, group, extra='<anyExt><adhoc-alert-ind>false</adhoc-alert-ind></anyExt>')
    r = t.run(uas={'A': X.U('probe-a'), 'B': X.U('probe-b')}, steps=[
        *split_aff({'A': [vf], 'B': [vf]}),
        S.subscribe('other', 'presence', f'sip:mcvideo@{D}', parts=[[VIDEO_INFO, minfo(
            b, ext=req_type('functional-alias-status-determination'))]]),
        S.wait(1),
        X.message('alert', [[VIDEO_INFO, alert], [LOCATION_INFO, X.LOCATION]]),
        S.wait(1),
        S.invite('call', on_group),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5, match='adhoc'),
        S.wait(0.5), S.bye('bye', 'call'), S.wait(0.5),
        X.message('cancel', [[VIDEO_INFO, cancel]]),
    ])
    p1 = t.sip_capture(PART1)
    fwd = [m for m in from_part(p1, PART1, 'SUBSCRIBE') if m['request']]
    t.check('probe-a (mcvideo-part-1) subscribes to the functional alias status of probe-b (mcvideo-part-2)',
            'mcvideo-part-1 generates a SUBSCRIBE toward the participating function of probe-b',
            R('20.2.2.2.9/p2/1)', '20.2.2.2.9/p2/2)', '20.2.2.2.9/p2/3)', '20.2.2.2.9/p2/3)a)', '20.2.2.2.9/p2/3)b)',
              '20.2.2.2.9/p2/3)c)', '20.2.2.2.9/p2/3)c)A)', '20.2.2.2.9/p2/3)c)B)', '20.2.2.2.9/p2/3)d)',
              '20.2.2.2.9/p2/4)', '20.2.2.2.9/p3'),
            bool(fwd) and r.status('other') == 200, 'a SUBSCRIBE from part-1, 200 to probe-a',
            f'{r.status("other")} {X.show(r.final("other"))}; part-1 SUBSCRIBEs {[m["line"][:70] for m in fwd]}',
            'src/server/functional_alias.cpp:259 refuses (403 "status of another user") before looking where the '
            'target is served')
    inv = [m for m in from_part(p1, PART1, 'INVITE') if m['request'] and 'adhoc-grp-emg-alert-grp-ind' in m['body']]
    ctrl = json.loads((t.lab.directory / 'generated/mcvideo-part-1.json').read_text())
    t.check('probe-a\'s ad hoc INVITE on the group of its ad hoc emergency alert (<adhoc-grp-emg-alert-grp-ind> '
            'true)', 'mcvideo-part-1 sends it to the controlling function of that ad hoc group (the one holding the '
            'alert): the call is set up and the alert\'s participant probe-b invited', R('22.3.2.1.1/p2/7)a)'),
            bool(inv) and r.status('call') == 200 and r.received('b-inv') is not None,
            'INVITE to the controlling PSI, 200, INVITE at probe-b',
            f'{[m["line"][:70] for m in inv]}; {r.status("call")}; B {bool(r.received("b-inv"))}; alert '
            f'{r.status("alert")}', f'one controlling function in the lab ({list((ctrl.get("mcvideo") or {}).get("servers", {}))})')


@lab_case('split', 'MV.misc.41', 'Split lab: the subscription to the affiliations of a user of the other participating '
                                 'server, refreshed and ended within its dialog')
def _(t):
    b = mid(t, 'probe-b')
    vf = f'sip:video-field@{D}'
    presence = {'Event': 'presence'}
    r = t.run(uas={'A': X.U('probe-a'), 'B': X.U('probe-b')}, steps=[
        *split_aff({'A': [vf], 'B': [vf]}),
        S.subscribe('other', 'presence', f'sip:mcvideo@{D}', parts=[[VIDEO_INFO, minfo(b)]], expires='4294967295'),
        S.wait(1),
        S.request('refresh', 'SUBSCRIBE', dialog='other', headers={**presence, 'Expires': '4294967295'}),
        S.wait(0.7),
        S.request('end', 'SUBSCRIBE', dialog='other', headers={**presence, 'Expires': '0'}),
        S.wait(1.2),
    ])
    last = [header(m, 'Subscription-State') or '' for m in r.incoming(ua='A', method='NOTIFY')]
    t.check('probe-a (mcvideo-part-1) subscribes to the affiliations of probe-b (mcvideo-part-2)', 'passed on: 200',
            R('8.2.2.2.10/p3'), r.status('other') == 200, '200', f'{r.status("other")} {X.show(r.final("other"))}')
    for step, text in (('refresh', 'refreshes it'), ('end', 'ends it (Expires 0)')):
        t.check(f'probe-a {text} within the dialog', 'passed on, the answer of the other server passed back: 200',
                R('8.2.2.2.10/p3'), r.status(step) == 200, '200', f'{r.status(step)} {X.show(r.final(step))}')
    t.check('the ended subscription', 'a last NOTIFY with Subscription-State terminated', R('8.2.2.2.10/p3'),
            bool(last) and last[-1].startswith('terminated'), 'terminated', str(last[-3:]))


@lab_case('split', 'MV.misc.23', 'Split lab: functional alias and affiliation entries after expiry: a new activation '
                                 'or affiliation published again to the controlling function', slow=True)
def _(t):
    ext = X.G(t, 'video-ext')
    a_pub = lambda name, aliases, expires='4294967295': S.publish(  # noqa: E731
        name, 'presence', [[VIDEO_INFO, minfo('{{mcvideo_id}}')],
                           [PIDF, fa_pidf('{{mcvideo_id}}', '{{client_id}}', aliases, name)]], expires=expires)
    # the participating function publishes the affiliations to the controlling function without an affiliation status
    # subscription of the user (TS 24.281 clause 8.2.2.2.6)
    r = t.run(uas={'A': X.U('probe-a')}, steps=[
        S.wait(2),
        a_pub('on', [PATROL]),
        S.wait(1),
        a_pub('off', [], expires='0'),
        X.affiliation('A', [ext], 'aff'),
        S.wait(1),
        X.affiliation('A', [], 'deaff'),
        S.wait(68),
        a_pub('on-again', [PATROL]),
        X.affiliation('A', [ext], 'aff-again'),
        S.wait(2),
        a_pub('off-end', [], expires='0'),
        X.affiliation('A', [], 'deaff-end'),
    ], timeout=200)
    p1 = t.sip_capture(PART1)
    t_again = (r.sent('on-again') or {}).get('time', 1e18)
    pubs = [m for m in from_part(p1, PART1, 'PUBLISH') if m['request'] and m['time'] >= t_again - 0.5]
    fa = [m for m in pubs if 'functionalAlias' in m['body']]
    aff = [m for m in pubs if 'affiliation' in m['body'] and 'functionalAlias' not in m['body']]
    t.check('probe-a activates patrol-car-12-camera again 68 s after deactivating it (its entry, "deactivating", '
            'expired after 2 x timer F)', 'mcvideo-part-1 publishes the activation to the server owning the alias '
            '(clause 20.2.2.2.6)', R('20.2.2.2.3/p2/15)b)'), r.status('on-again') == 200 and bool(fa),
            'a PUBLISH from part-1', f'{r.status("on-again")}; {[m["line"][:60] for m in fa]}')
    t.check('probe-a affiliates to video-ext again 68 s after de-affiliating', 'mcvideo-part-1 publishes the '
            'affiliation to the controlling function (clause 8.2.2.2.6)', R('8.2.2.2.3/p2/17)b)'),
            r.status('aff-again') == 200 and bool(aff), 'a PUBLISH from part-1',
            f'{r.status("aff-again")}; {[m["line"][:60] for m in aff]}')


# ------------------------------------------------------------------------------
@lab_case('peer', 'MV.misc.12', 'Affiliation NOTIFY after a de-affiliation: the entry no longer listed')
def _(t):
    ext, ext2 = X.G(t, 'video-ext'), X.G(t, 'video-ext2')
    r = t.run(uas={'A': X.U('probe-a')}, steps=[
        X.affiliation('A', [ext, ext2], 'aff'),
        S.subscribe('sub', 'presence', f'sip:mcvideo@{D}', parts=[[VIDEO_INFO, minfo('{{mcvideo_id}}')]]),
        S.wait(1),
        X.affiliation('A', [ext2], 'deaff'),
        S.wait(1.5),
        X.affiliation('A', [], 'end'),
    ])
    seen = notifies(r, 'A', 'sub')
    t_de = (r.sent('deaff') or {}).get('time', 1e18)
    after = [m for m in seen if m['time'] >= t_de]
    body = after[0]['body'] if after else ''
    t.check('probe-a de-affiliates from video-ext (keeps video-ext2)', 'the next affiliation NOTIFY no longer lists '
            'video-ext (its entry ended)', R('8.2.2.2.5/p1/3)a)'), bool(after) and ext not in body and ext2 in body,
            'video-ext2 only', body[-300:])


# ------------------------------------------------------------------------------
def server_ports(t, name):
    """(used, total) media ports from the status file of one server of the lab, (None, None) when unreadable."""
    try:
        ports = json.loads((t.lab.directory / f'artifacts/{name}/status.json').read_text()).get('media_ports') or {}
        return ports.get('used'), ports.get('total')
    except Exception:  # noqa: BLE001 - reported
        return None, None


@lab_case('split', 'MV.misc.24', 'Split lab: no media port left at mcvideo-part-2: its 500 with Retry-After to the '
                                 'controlling function\'s group and ad hoc call INVITEs for probe-b')
def _(t):
    from mcv_cases_calls import in_background
    ext = X.G(t, 'video-ext')
    b = mid(t, 'probe-b')

    def push(name, ua='B'):
        return S.invite(name, S.info('one-to-server video push'), ua=ua, headers={'Answer-Mode': 'Auto'}, timeout=4)
    # Calibration: the ports two pushes of probe-b take at mcvideo-part-2 and at the controlling server.
    before = {n: server_ports(t, n)[0] for n in (PART2, CTRL)}
    cal = in_background(t, uas={'B': X.U('probe-b')}, steps=[push('c-1'), push('c-2'), S.wait(6)])
    time.sleep(4.5)
    during = {n: server_ports(t, n)[0] for n in (PART2, CTRL)}
    cal()
    time.sleep(1)
    base = {n: server_ports(t, n) for n in (PART2, CTRL)}
    try:
        p2_each = (during[PART2] - before[PART2]) / 2
        ctrl_each = (during[CTRL] - before[CTRL]) / 2
    except TypeError:
        p2_each = ctrl_each = None
    note = (f'calibration: two pushes of probe-b took {during} - {before} ports (part-2, controlling); base {base}')
    if not p2_each:
        t.check('plumbing: the media ports of mcvideo-part-2 can be filled', 'pushes of probe-b take part-2 ports',
                'TS 24.281 13.2.3.1', False, 'ports taken', note)
        return
    p2_used, p2_total = base[PART2]
    ctrl_used, ctrl_total = base[CTRL]
    # The status file counts a relay's two dialogs (legs_ + relays_, src/server/server.cpp:646) while a relay takes one
    # media port pair (media_offset, src/server/split.cpp:203-212): the ports of part-2 are half its count.
    p2_slots = p2_each / 2
    pushes = int((p2_total - p2_used / 2) // p2_slots)
    ctrl_free = ctrl_total - ctrl_used - pushes * ctrl_each
    note += f'; {pushes} pushes fill part-2, leaving {ctrl_free} at the controlling server'
    if ctrl_free < 3:
        t.check('plumbing: part-2 full while the controlling server has ports left', 'reachable', 'TS 24.281 13.2.3.1',
                'na', '>= 3 controlling ports left', ctrl_free, note + ': every push takes a controlling port as well, '
                'so the controlling function is full no later than part-2 (50 media port pairs each, a constant: '
                'src/server/server.hpp:811); a part-2 with fewer ports than its controlling server would be needed')
        return
    run = in_background(t, uas={'A': X.U('probe-a'), 'B': X.U('probe-b')},
                        steps=split_aff({'A': [ext], 'B': [ext]}) + [push(f'fill-{k}') for k in range(pushes)] + [
        S.wait(5),
        S.group_call('t-group', ext, timeout=6),
        S.wait(0.5),
        S.adhoc_call('t-adhoc', [b], timeout=6),
        S.wait(0.5),
    ], timeout=400)
    peak = {PART2: 0, CTRL: 0}
    for _ in range(60):
        time.sleep(0.5)
        for n in peak:
            peak[n] = max(peak[n], server_ports(t, n)[0] or 0)
    r = run()
    note += f'; peak ports used during the run {peak}'
    p2 = t.sip_capture(PART2)
    fills = sorted({r.status(f'fill-{k}') for k in range(pushes)})
    t.check('plumbing: mcvideo-part-2 filled by pushes of probe-b', 'every filling push accepted', 'TS 24.281 13.2.3.1',
            fills == [200], [200], fills, note)

    def refusal(step, title, item, word):
        invs = [m for m in p2 if m['request'] and m['method'] == 'INVITE' and CTRL in top_via(m) and word in m['body']
                and m['time'] >= (r.final(f'fill-{pushes - 1}') or {'time': 0})['time']]
        resp = [m for m in p2 if not m['request'] and invs and m['call_id'] == invs[0]['call_id']
                and m['status'] >= 300 and CTRL in top_via(m)]
        got = resp[0] if resp else None
        ra = header(got, 'Retry-After') if got else ''
        t.check(title, 'mcvideo-part-2 answers the controlling function\'s INVITE 500 (Server Internal Error) with '
                'Retry-After', R(item), got is not None and got['status'] == 500 and ra.strip().isdigit(),
                '500 with Retry-After', f'caller {r.status(step)}; INVITE from the controlling function '
                f'{bool(invs)}; part-2 answer {got and got["status"]} Retry-After {ra!r}', note)
    refusal('t-group', 'group call on video-ext for probe-b at a full mcvideo-part-2', '9.2.1.3.2/p2/1)', 'prearranged')
    refusal('t-adhoc', 'ad hoc group call for probe-b at a full mcvideo-part-2', '22.3.2.1.2/p2/1)', 'adhoc')


@lab_case('split', 'MV.misc.25', 'Split lab: the controlling function\'s refusals of an ad hoc group call INVITE and '
                                 're-INVITE carry a Warning: mcvideo-part-1 passes it on to the client')
def _(t):
    b = mid(t, 'probe-b')
    nobody = f'sip:nobody.mcvideo@{D}'
    r = t.run(uas={'A': X.U('probe-a'), 'B': X.U('probe-b')}, steps=[
        S.adhoc_call('unknown', [nobody], timeout=6),
        S.wait(0.5),
        S.adhoc_call('call', [b], timeout=6),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5),
        S.wait(1),
        # a re-INVITE with neither a participant list nor criteria: refused by the controlling function (403)
        S.reinvite('modify', 'call', parts=[[VIDEO_INFO, S.info('adhoc')]], headers=X.AC, timeout=6),
        S.wait(0.5),
        S.bye('bye', 'call'),
    ])
    p1 = t.sip_capture(PART1)

    def ctrl_refusal(step):
        """The controlling function's last refusal to mcvideo-part-1 (a response with part-1's Via on top) before the
        client's final response."""
        final = r.final(step)
        if not final:
            return None
        found = [m for m in p1 if not m['request'] and m['method'] == 'INVITE' and m['status'] >= 400
                 and PART1 in top_via(m) and final['time'] - 3 <= m['time'] <= final['time'] + 0.3]
        return found[-1] if found else None
    for step, item, what in (('unknown', '22.3.2.1.1/p4/2)', 'INVITE'), ('modify', '22.3.5.1.1/p4/2)', 're-INVITE')):
        ctrl = ctrl_refusal(step)
        ctrl_w = mc_warnings(ctrl) if ctrl else []
        got = mc_warnings(r.final(step))
        t.check(f'the controlling function refuses the ad hoc group call {what} with a Warning',
                'the participating function\'s response to the client carries the same Warning', R(item),
                bool(ctrl_w) and r.status(step) == ctrl['status'] and
                {c for c, _ in ctrl_w} <= {c for c, _ in got},
                'the controlling function\'s Warning', f'controlling {ctrl and ctrl["status"]} {ctrl_w}; client '
                f'{r.status(step)} {got}')


@lab_case('split', 'MV.misc.26', 'Split lab: a one-from-server video pull ended by the controlling server (operator '
                                 '"hangup"): mcvideo-part-1 ends it toward the client; automatic commencement at '
                                 'mcvideo-part-2 (183 before the 200)')
def _(t):
    import re
    from mcv_cases_calls import _server_command, in_background
    ext = X.G(t, 'video-ext')
    auto = {'Answer-Mode': 'Auto'}
    # A recording to pull: a one-to-server push of probe-a, its URL told by INFO (TS 24.281 13.2.3.2.3).
    r = t.run(uas={'A': X.U('probe-a'), 'B': X.U('probe-b')}, steps=[
        *split_aff({'A': [ext], 'B': [ext]}),
        S.invite('push', S.info('one-to-server video push'), headers=auto),
        S.expect('push-url', 'INFO', ua='A', timeout=5),
        S.tc('request', 'push', 'Transmission Request', [('Transmission Priority', 1)]),
        S.tc_wait('granted', 'push', 'Transmission Granted', timeout=4),
        S.rtp('push', kind='video', count=50, ssrc='granted'),
        S.wait(1),
        S.bye('end-push', 'push'),
        S.wait(0.5),
        # automatic commencement at mcvideo-part-2: a group call of probe-a with probe-b affiliated
        S.group_call('group', ext, headers={**auto, 'Supported': '100rel, timer'}),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5),
        S.wait(1),
        S.bye('end-group', 'group'),
    ])
    p2 = t.sip_capture(PART2)
    invs = [m for m in p2 if m['request'] and m['method'] == 'INVITE' and CTRL in top_via(m)
            and 'prearranged' in m['body']]
    resp = [m for m in p2 if not m['request'] and invs and m['call_id'] == invs[-1]['call_id']
            and m['method'] == 'INVITE' and m['status'] in (183, 200)]
    order = [m['status'] for m in resp]
    progress = next((m for m in resp if m['status'] == 183), None)
    reliable = bool(progress) and '100rel' in header(progress, 'Require')
    offered = bool(invs) and ('100rel' in header(invs[-1], 'Supported') or '100rel' in header(invs[-1], 'Require'))
    detail = (f'group {r.status("group")}; INVITE from the controlling function {bool(invs)} (100rel offered '
              f'{offered}); part-2 answers {order}; 183 P-Answer-State {header(progress, "P-Answer-State")!r}, '
              f'Require {header(progress, "Require")!r}' if progress else
              f'group {r.status("group")}; INVITE from the controlling function {bool(invs)}; part-2 answers {order}')
    t.check('automatic commencement group call INVITE of the controlling function for probe-b at mcvideo-part-2',
            'the 183 (Session Progress) was sent unreliably: the 200 (OK) follows at once on the client\'s 200',
            R('6.3.2.2.5.2/p3/1)'), progress is not None and not reliable and 200 in order
            and order.index(183) < order.index(200), '183 (unreliable) then 200', detail)
    for item, what in (('6.3.2.2.5.2/p2', 'the 200 (OK) to the PRACK'),
                       ('6.3.2.2.5.2/p3/2)a)', 'the 200 (OK) after the PRACK was answered'),
                       ('6.3.2.2.5.2/p3/2)b)', 'the 200 (OK) held until the PRACK')):
        t.check('automatic commencement with a reliable 183 (Session Progress)', what, R(item),
                'na' if not offered else (reliable and 200 in order), 'a reliable 183 and its PRACK', detail,
                'the controlling function offers no 100rel in its INVITE (src/server: no Supported 100rel on the '
                'controlling side), so the 183 is never sent reliably and no PRACK exists' if not offered else '')

    info = r.received('push-url')
    found = re.search(r'https?://[^<\s"]+', info['body']) if info else None
    url = found.group(0) if found else ''
    run = in_background(t, uas={'A': X.U('probe-a')}, steps=[
        S.invite('pull', S.info('one-from-server video pull', extra=X.uri_element('video-pull-url', url)),
                 headers=auto),
        S.expect('bye', 'BYE', ua='A', timeout=15),
        S.wait(0.5),
    ])
    time.sleep(5)
    error = _server_command(t, 'hangup')
    r2 = run()
    bye = r2.received('bye') if r2 else None
    p1 = t.sip_capture(PART1)
    ctrl_bye = [m for m in p1 if m['request'] and m['method'] == 'BYE' and CTRL in top_via(m)]
    ctrl_ok = [m for m in p1 if not m['request'] and ctrl_bye and m['call_id'] == ctrl_bye[-1]['call_id']
               and m['method'] == 'BYE' and m['status'] == 200]
    pai = header(bye, 'P-Asserted-Identity') if bye else ''
    t.check('the controlling server ends a one-from-server video pull of probe-a (its BYE to mcvideo-part-1)',
            'mcvideo-part-1 sends the client a BYE with P-Asserted-Identity its PSI (clause 10.2.5) and answers the '
            'controlling server 200 (OK)', R('12.2.3.1.6/p2'),
            r2 is not None and r2.status('pull') == 200 and bye is not None and 'mcvideo' in pai and bool(ctrl_ok),
            'BYE to the client (PAI the PSI), 200 to the controlling server',
            f'URL {url[-40:]!r}; pull {r2 and r2.status("pull")}; BYE to A {bye is not None} PAI {pai!r}; BYE of the '
            f'controlling server {len(ctrl_bye)}, 200 {len(ctrl_ok)} (control command: {error or "sent"})',
            'stimulus: the operator command "hangup" on the controlling server (src/server/server.cpp:946)')


# ==============================================================================
# Lab "xs": mcvideo-server as the non-controlling function of video-ext in a temporary group X controls.
def nc_setup(t, stamp, broadcast=False):
    """X regroups video-ext into a temporary group, then invites mcvideo-server (its non-controlling function of
    video-ext) to the temporary group call; probe-b and probe-c, affiliated to video-ext, are invited."""
    from mcv_cases_xs import REGROUP, regroup_xml, x_message, xpsi, focus_contact
    d = t.lab.domain
    ext, remote = X.G(t, 'video-ext'), X.G(t, 'video-remote')
    tgi = f'sip:xs-misc-{stamp}@{d}'
    info = S.info('prearranged', ext, client_id=None,
                  mcvideo_calling_user_id=f'<mcvideoURI>{mid(t, "probe-a")}</mcvideoURI>',
                  mcvideo_calling_group_id=f'<mcvideoURI>{tgi}</mcvideoURI>',
                  extra='<broadcast-ind>true</broadcast-ind>' if broadcast else '')
    headers = {'P-Asserted-Identity': f'<{xpsi(t)}>', 'Contact': focus_contact(f'xs-misc-{stamp}'),
               'P-Asserted-Service': 'urn:urn-7:3gpp-service.ims.icsi.mcvideo', 'Answer-Mode': 'Auto'}
    regroup = [[VIDEO_INFO, S.info(None, None, client_id=None)],
               [REGROUP, regroup_xml('create', tgi, remote, groups=[ext])]]
    return tgi, [
        S.wait(1),
        x_message(t, 'create', regroup),
        S.wait(1),
        S.invite('nc', info, ua='X', headers=headers, **{'from': xpsi(t)}),
        S.expect('b-inv', 'INVITE', ua='B', timeout=6),
        S.expect('c-inv', 'INVITE', ua='C', timeout=6),
        S.wait(1),
    ], lambda: [S.bye('nc-bye', 'nc', ua='X'), S.wait(0.5),
                x_message(t, 'remove', [[REGROUP, regroup_xml('remove', tgi)]]), S.wait(0.5)]


def xpsi_of(t):
    from mcv_cases_xs import xpsi
    return xpsi(t)


def xs_uas(t):
    from mcv_cases_xs import peer_ua
    ext = X.G(t, 'video-ext')
    return {'X': peer_ua('X'), 'B': X.U('probe-b', affiliate=[ext]), 'C': X.U('probe-c', affiliate=[ext])}


@lab_case('xs', 'MV.misc.30', 'Non-controlling function (mcvideo-server for video-ext in X\'s temporary group): '
                              'Answer-Mode passed on, the conference NOTIFY to the controlling function, a '
                              'Transmission Granted with a Transmission Indicator')
def _(t):
    stamp = int(time.time())
    tgi, setup, teardown = nc_setup(t, stamp)
    r = t.run(uas=xs_uas(t), steps=setup + [
        # TS 24.281 clause 9.2.3.4.3 step 8: <mcvideo-request-uri> the constituent group, <mcvideo-calling-group-id>
        # the temporary group
        S.subscribe('conf', 'conference', '{{target:nc}}', ua='X', parts=[[VIDEO_INFO, S.info(
            None, X.G(t, 'video-ext'), client_id=None, mcvideo_calling_group_id=f'<mcvideoURI>{tgi}</mcvideoURI>')]],
                    headers={
            'Accept': 'application/conference-info+xml', 'P-Asserted-Identity': f'<{xpsi_of(t)}>',
            'P-Asserted-Service': 'urn:urn-7:3gpp-service.ims.icsi.mcvideo'}, **{'from': xpsi_of(t)}),
        S.expect('conf-notify', 'NOTIFY', ua='X', timeout=5),
        S.wait(0.5),
        S.tc('b-req', 'b-inv', 'Transmission Request', [('Transmission Priority', 1)], ua='B'),
        S.tc_wait('x-req', 'nc', 'Transmission Request', ua='X', timeout=4),
        S.tc('x-grant', 'nc', 'Transmission Granted', [('Duration', 30), ('Transmission Priority', 1),
                                                      ('User ID', mid(t, 'probe-b')),
                                                      ('Transmission Indicator', 0x8000),  # A: normal call
                                                      ('Track Info', {'copy': 'x-req'})], ua='X'),
        S.tc_wait('b-granted', 'b-inv', 'Transmission Granted', ua='B', timeout=4),
        S.tc_wait('c-mtn', 'c-inv', 'Media Transmission Notification', ua='C', timeout=4, since='dialog'),
        S.wait(0.5),
    ] + teardown(), timeout=120)
    b_inv, c_inv = r.received('b-inv'), r.received('c-inv')
    t.check('X\'s INVITE to the non-controlling function carries Answer-Mode: Auto',
            'the non-controlling function\'s INVITE to each member carries the Answer-Mode unmodified',
            R('6.3.4.1.2/p3/12)'), b_inv is not None and c_inv is not None
            and header(b_inv, 'Answer-Mode') == 'Auto' and header(c_inv, 'Answer-Mode') == 'Auto', 'Answer-Mode: Auto',
            f'create {r.status("create")}, nc {r.status("nc")}; B {header(b_inv, "Answer-Mode") if b_inv else None!r}, '
            f'C {header(c_inv, "Answer-Mode") if c_inv else None!r}')
    n = r.received('conf-notify')
    body = part(n, VIDEO_INFO) if n else ''
    t.check('X (the controlling function) subscribes to the conference event package of the non-controlling '
            'function\'s session', 'the NOTIFY to X carries <mcvideo-request-uri> the temporary group ID and '
            '<mcvideo-calling-group-id> video-ext', R('6.3.4.3/p2/5)c)'),
            n is not None and tgi in (body or '') and X.G(t, 'video-ext') in (body or ''), tgi,
            f'SUBSCRIBE {r.status("conf")}; NOTIFY {n is not None}; mcvideo-info {(body or "")[-300:]}',
            'the SUBSCRIBE of the controlling function to the non-controlling function\'s session is taken as a '
            'participant\'s (src/server/sip_dispatch.cpp:818 conference_subscribe needs a served user: 404 "service '
            'authorization required"); function_conference_subscribe (src/server/non_controlling.cpp:1204) handles only '
            'the other direction')
    mtn = r.tc_of('c-mtn')
    fields = mtn.get('fields') if mtn else None
    t.check('X grants probe-b (the Track Info of the request it got) with a Transmission Indicator',
            'the Media Transmission Notification to probe-c carries the received Transmission Indicator',
            R5('6.5.4.6/p1/2.vi.e.'), mtn is not None and any(f[0] == 'Transmission Indicator' for f in fields or []),
            'Transmission Indicator', f'request at X {r.tc_of("x-req") is not None}; granted at B '
            f'{r.tc_of("b-granted") is not None}; notification at C {fields}; C received '
            f'{[e.get("msg") for e in r.tc(ua="C")]}')


@lab_case('xs', 'MV.misc.31', 'Non-controlling function in a broadcast temporary group call: the Media Transmission '
                              'Notification forbids requests (Permission to Request the Transmission 0)')
def _(t):
    stamp = int(time.time())
    tgi, setup, teardown = nc_setup(t, stamp, broadcast=True)
    r = t.run(uas=xs_uas(t), steps=setup + [
        S.tc('b-req', 'b-inv', 'Transmission Request', [('Transmission Priority', 1)], ua='B'),
        S.tc_wait('x-req', 'nc', 'Transmission Request', ua='X', timeout=4),
        # the controlling function marks the broadcast group call in the grant's Transmission Indicator (bit B)
        S.tc('x-grant', 'nc', 'Transmission Granted', [('Duration', 30), ('Transmission Priority', 1),
                                                      ('User ID', mid(t, 'probe-b')),
                                                      ('Transmission Indicator', 0x4000),
                                                      ('Track Info', {'copy': 'x-req'})], ua='X'),
        S.tc_wait('c-mtn', 'c-inv', 'Media Transmission Notification', ua='C', timeout=4),
        S.wait(0.5),
    ] + teardown(), timeout=120)
    mtn = r.tc_of('c-mtn')
    fields = mtn.get('fields') if mtn else None
    perm = None
    for f in fields or []:
        if f[0] == 'Permission to Request the Transmission':
            perm = f[1]
    t.check('broadcast temporary group call (<broadcast-ind> true in X\'s INVITE): X grants probe-b with the '
            'broadcast bit B of the Transmission Indicator',
            'the Media Transmission Notification to probe-c has Permission to Request the Transmission 0',
            R5('6.5.4.6/p1/2.iv.'), mtn is not None and str(perm) == '0', 0,
            f'nc {r.status("nc")}; B invited {r.received("b-inv") is not None}; notification at C {fields}')


# ==============================================================================
# Lab "xml": split servers with XML protection keys, confidentiality disabled, ad hoc group calls not supported.
def a_ok_sent(r):
    sent = r.sent('group')
    return sent['time'] - 0.5 if sent else 0


def encrypted_uri(csk, uri):
    """An XML URI attribute value encrypted under a CSK (TS 24.281 clause 6.6.2.3.4, TS 33.180 clause 9.3.4.3)."""
    import base64
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    iv = secrets.token_bytes(12)
    sealed = AESGCM(csk.xpk()).encrypt(iv, uri.encode(), b'')
    return (f'sip:{base64.b64encode(sealed).decode()};iv={base64.b64encode(iv).decode()};key-id={csk.key_name()};'
            'alg=128-aes-gcm@mc1-encryption.3gppnetwork.org')


@lab_case('xml', 'MV.misc.40', 'XML lab: ad hoc group call refused 186 (service configuration without ad hoc '
                               'support); an encrypted URI attribute copied in the clear to the controlling function; '
                               'a member\'s 183 Unconfirmed before its 200')
def _(t):
    import mcv_keys as keys
    b = mid(t, 'probe-b')
    ext = X.G(t, 'video-ext')
    csk = keys.csk_for(t.lab, 'probe-a')
    enc = encrypted_uri(csk, b)
    lists = ('<?xml version="1.0" encoding="UTF-8"?><resource-lists xmlns="urn:ietf:params:xml:ns:resource-lists">'
             f'<list><entry uri="{enc}"/></list></resource-lists>')
    auto = {'Answer-Mode': 'Auto'}
    r = t.run(uas={'A': dict(X.U('probe-a'), csk=csk.upload), 'B': X.U('probe-b'), 'C': X.U('probe-c')}, steps=[
        *split_aff({'A': [ext], 'B': [ext]}),
        S.adhoc_call('adhoc', [b, mid(t, 'probe-c')], timeout=6),
        S.wait(0.5),
        S.invite('private', S.info('private', None), extra_parts=[[LISTS, lists]], headers=auto, timeout=6),
        S.expect('b-private', 'INVITE', ua='B', timeout=5),
        S.wait(1),
        S.bye('private-bye', 'private'),
        S.wait(0.5),
        # a member that answers late: its participating function's 183 (Unconfirmed) reaches the controlling function
        # (the protected lab's group media: SRTP, RTP/SAVP offers and answers)
        S.rules('B', dict(method='INVITE', match=X.INITIAL, count=1, delay=3, status=200, sdp=True,
                          sdp_options={'profile': 'RTP/SAVP'})),
        S.group_call('group', ext, headers=auto, timeout=8, sdp={'profile': 'RTP/SAVP'}),
        S.expect('b-group', 'INVITE', ua='B', timeout=5),
        S.wait(4),
        S.bye('group-bye', 'group'),
        S.wait(0.5),
    ], timeout=150)
    X.refusal(t, r, 'adhoc', 'probe-a\'s ad hoc group call; the MCVideo service configuration document has '
              '<allow-adhoc-group-call-support> false', R('22.4.2.2/p2/5)'), 403, 186,
              'the server\'s own configuration (mcvideo.adhoc_call.enabled, src/server/adhoc.cpp:386) still allows '
              'ad hoc calls in this lab: only the document says no')
    p1 = t.sip_capture(PART1)
    sent = r.sent('private')
    fwd = [m for m in from_part(p1, PART1, 'INVITE') if m['request'] and sent and m['time'] >= sent['time'] - 0.2
           and 'resource-lists' in m['body']][:1]
    body = part(fwd[0], LISTS) if fwd else ''
    t.check('probe-a\'s private call INVITE whose resource list entry URI is encrypted under its CSK (XML '
            'confidentiality disabled between the servers)', 'mcvideo-part-1 copies the decrypted URI into its INVITE '
            'to the controlling function', R('6.6.2.5/p2/3)c)'),
            bool(fwd) and f'uri="{b}' in (body or '') and 'mc1-encryption' not in (body or ''), f'entry uri="{b}"',
            f'private {r.status("private")}; authorised {r.status("A:authorize")}; INVITE to the controlling '
            f'function {bool(fwd)}; resource-lists {(body or "")[-200:]}')
    a_ok, b_ok = r.final('group'), None
    b_in = r.received('b-group')
    answers = [m for m in r.answer(b_in) if m['status'] == 200] if b_in else []
    b_ok = answers[0] if answers else None
    state = header(a_ok, 'P-Answer-State') if a_ok else ''
    early = a_ok is not None and b_ok is not None and a_ok['time'] < b_ok['time']
    p2 = t.sip_capture(PART2)
    unconfirmed = [m for m in p2 if not m['request'] and m['status'] == 183 and b_in and m['time'] >= a_ok_sent(r)
                   and 'Unconfirmed' in str(m['headers'])] if a_ok else []
    t.check('probe-b (mcvideo-part-2, automatic commencement) answers 3 s late; its participating function sends '
            'the controlling function a 183 (P-Answer-State Unconfirmed)', 'the controlling function answers '
            'probe-a 200 (OK) with P-Answer-State Unconfirmed before probe-b\'s 200 (if it supports media buffering)',
            R('9.2.1.4.2/p4'), 'na' if not early and state != 'Unconfirmed' else (early and state == 'Unconfirmed'),
            '200 Unconfirmed before probe-b answers',
            f'group {r.status("group")} P-Answer-State {state!r}; A 200 at {a_ok and a_ok["time"]}, B 200 at '
            f'{b_ok and b_ok["time"]}; 183 Unconfirmed from mcvideo-part-2 {len(unconfirmed)}', 'the server has no media buffering (no buffering of media anywhere in '
            'src/server; docs/LIMITATIONS.md "Jitter"), the precondition of p4: the 200 waits for the member\'s 200')
