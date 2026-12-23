#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Active MCData server probe, family gaps: requirements the reading of the server found missing (the MS-... ids of
openmcx-conformance-tests/docs/mcdata/server-triage/GAPS.md) that no other case touches. Every check asks what the text asks:
a fail confirms the gap on the wire, a pass refutes it (mcd_lib.py, mcd_lab.py)."""

import json
import re
import uuid

from mcd_cases_comms import TUNNEL, notify, tunnel
from mcd_cases_fd import discover, fdi, meta
from mcd_cases_sds import pre_invite
from mcd_cases_session import change, settings
from mcd_lib import (D, split_servers, FA_NS, INFO, LISTS, LOCATED, LOCATION, M, PSI, S, SIGNALLING, accepted, adhoc_alert, agent, alert, answered, body_octets, case,
                     codes, element, group, group_filter, groups_of, header, headers, info, notified, octets, part, refused, regroup, req, server_config,
                     signalling, told, uas, uploaded, user, watch)

OPEN = ['data-open']
ONE, GROUP = 'one-to-one-sds-session', 'group-sds-session'


@case('MD.gaps.1', 'INVITE refused: subservice tags, priority headers, rights (MS-SDS-2, 3, 4, 5, MS-SES-3, 7, MS-EMA-15, MS-FD-20)')
def _(t):
    both = info('adhoc-group-sds-session', mcdata_client_id='{{client_id}}', comn_participants_criteria='member:' + group('data-one'))
    r = t.run(uas(A=agent('probe-a', affiliate=OPEN), B=agent('probe-b', affiliate=OPEN), N='probe-n', K='probe-k'), [
        D.invite('no tags', ONE, to='probe-b', headers={'Accept-Contact': None}), S.wait(0.5), D.invite('n', ONE, to='probe-b', ua='N'),
        D.invite('to n', ONE, to='probe-n'), S.wait(0.5),
        D.invite('k', ONE, to='probe-b', ua='K', info_=dict(emergency_ind=True)),
        D.invite('no alert-ind', GROUP, group_='data-open', info_=dict(emergency_ind=True, alert_ind=None)), S.wait(0.7),
        change('no alert-ind off', 'no alert-ind', emergency_ind=False), S.wait(0.5), S.bye('bye 1', 'no alert-ind'), S.wait(0.5),
        D.invite('priority only', GROUP, group_='data-open', headers={'Resource-Priority': 'mcpttp.15'}), S.wait(0.7),
        dict(D.invite('list and criteria', 'adhoc-group-sds-session'), parts=[[INFO, both], [LISTS, S.lists([user('probe-b')])]]), S.wait(0.7)])
    refused(t, r, 'no tags', 403, None, req('9.2.4.4.4/p2/3)a)', '9.2.4.4.4/p2/3)b)'))
    refused(t, r, 'n', 403, 221, req('9.2.4.3.3/p1/7)a)'))
    refused(t, r, 'to n', 403, None, req('11.1/p1/9)#2'))
    m = refused(t, r, 'k', 403, 233, req('9.2.4.3.3/p1/7A)', '9.2.4.4.4/p2/3B)a)'))
    got = [element(m, x) for x in ('emergency-ind', 'alert-ind')] if m else []
    t.check('k', '<emergency-ind> and <alert-ind> false in the 403', req('6.3.7.2.7/p1/1)'), got == ['false', 'false'], ['false', 'false'], got)
    refused(t, r, 'no alert-ind', 403, 150, req('6.3.7.1.9/p3/1)', '6.3.7.1.9/p5'))
    refused(t, r, 'priority only', 403, None, req('9.2.4.4.4/p2/3D)a)', '9.2.4.4.4/p2/3D)b)'))
    refused(t, r, 'list and criteria', 403, 240, req('24.4.2.2/p2/9)'))


@case('MD.gaps.2', 'FD: sizes, mandatory download, discovery, inactive alias (MS-FD-2, 3, 12, 13, 14, 15)')
def _(t):
    url = uploaded(t)
    on = ['data-field', 'data-fdlimit']
    big = lambda n: dict(sdp={'file_selector': f'name:"probe.txt" type:text/plain size:{n}'})  # noqa: E731
    small = M.fd_signalling(metadata=meta(12))
    r = t.run(uas(A=agent('probe-a', affiliate=on), B=agent('probe-b', affiliate=on), N=agent('probe-n', affiliate=on)), [
        fdi('too large', 'probe-b', **big(70000)), fdi('request limit', session='group-fd', group_='data-field', **big(1000)),
        fdi('file limit', session='group-fd', group_='data-fdlimit', **big(1500)), S.wait(0.5),
        fdi('small', session='group-fd', group_='data-field', signalling=small), S.expect('small in', 'INVITE', ua='B', timeout=4), S.wait(0.5),
        fdi('small one', 'probe-b', signalling=small), S.expect('small one in', 'INVITE', ua='B', timeout=4), S.wait(0.5),
        D.fd('no metadata', url, group_='data-field'), S.expect('no metadata in', 'MESSAGE', ua='B', timeout=4, match='group-fd'),
        discover('discover', 'data-field', ua='N'),
        D.fd('alias', url, to='probe-b', metadata=meta(12), info_=dict(functional_alias_uri=group('probe-desk.fa'))),
        S.expect('alias in', 'MESSAGE', ua='B', timeout=4, match='one-to-one-fd')])
    m = refused(t, r, 'too large', 403, 220, req('10.2.5.4.4/p3/8)a)'))
    want = 'user not authorised for FD communications due to file size'
    t.check('too large', 'the text of warning 220', req('10.2.5.4.4/p3/8)a)'), bool(m) and want in header(m, 'warning'), want, m and header(m, 'warning'))
    refused(t, r, 'request limit', 403, 208, req('10.2.5.4.4/p3/9)f)ii)'))
    refused(t, r, 'file limit', 403, 219, req('10.2.5.4.4/p3/9)f)iii)'))
    for step, refs in (('small', ('10.2.5.4.3/p2/9A)a)', '10.2.5.4.3/p2/9A)b)', '11.2/p2/1)', '11.2/p2/3)', '11.2/p2/4)')), ('small one', ('11.2/p2/1)', '11.2/p2/2)', '11.2/p2/4)')), ('no metadata', ('11.2/p1/2)',))):
        s = signalling(r.received(step + ' in'))
        got = bool(s.mandatory_download) if s is not None else 'nothing came'
        t.check(step, 'the Mandatory download IE at the recipient', req(*refs), got is True, True, got)
    refused(t, r, 'discover', 403, 200, req('10.2.1.3.3/p1/7)'))
    m = r.received('alias in')
    got = element(m, 'functional-alias-URI') if m else 'nothing came'
    t.check('alias', 'an alias the sender has not active is not passed on', req('10.2.4.3.1/p1/10A)#2'), got is None, None, got)


@case('MD.gaps.3', 'Dispositions and conference state (MS-COM-3, 4, 6)')
def _(t):
    url, c, m = uploaded(t), uuid.uuid4(), uuid.uuid4()

    def done(name, group_=None, lists=()):
        return D.message(name, [[INFO, info(mcdata_calling_group_id=group_ and group(group_))]] + (
            [[LISTS, S.lists(lists)]] if lists else []) + [[SIGNALLING, octets(M.fd_notification('FILE DOWNLOAD COMPLETED', c, m))]], kind='fd', ua='B')
    r = t.run(uas(A=agent('probe-a', affiliate=OPEN), B=agent('probe-b', affiliate=OPEN)), [
        D.fd('fd', url, group_='data-open', conversation=c, message=m, metadata=meta(12)), S.wait(0.7),
        done('no list'), done('no member', 'data-closed', [user('probe-a')]), S.wait(0.5),
        D.invite('inv', GROUP, group_='data-open'), S.wait(1),
        S.subscribe('sub', 'conference', '{{target:inv}}', [[INFO, info(mcdata_request_uri=group('data-open'))]],
                    accept='application/conference-info+xml', expires='5'), S.wait(9)])
    accepted(t, r, 'no list', req('12.2.2.1/p2/6a)', '12.2.2.1/p2/6a)a)'))
    refused(t, r, 'no member', 403, 116, req('12.2.3/p2/15)b)#2'))
    accepted(t, r, 'sub', req('25.4.3/p2'))
    until = (r.sent('sub') or {}).get('time', 0) + 8  # before the clean-up ends the session
    seen = [header(x, 'subscription-state') for x in r.in_dialog('sub', 'A') if x['dir'] == 'in' and x['method'] == 'NOTIFY' and x['time'] < until]
    t.check('sub', 'the subscription ends at its expiry', req('25.4.3/p2'), any('terminated' in x for x in seen), 'terminated', seen)


@case('MD.gaps.4', 'Affiliation and functional alias requests (MS-MGT-10, 13, 14, MS-SES-12)')
def _(t):
    pidf = (f'<?xml version="1.0"?><presence xmlns="urn:ietf:params:xml:ns:pidf" xmlns:fa="{FA_NS}" entity="{user("probe-b")}">'
            f'<tuple id="{{{{client_id}}}}"><status><fa:functionalAlias functionalAliasID="{group("probe-desk.fa")}"/></status></tuple>'
            '<fa:p-id-fa>p9</fa:p-id-fa></presence>')
    bad = LOCATED('<Report ReportType="NonEmergency"><CurrentLocation/></Report>')
    r = t.run(uas(A='probe-a', K='probe-k'), [
        watch('sub'), watch('sub k', ua='K'), S.wait(0.7),
        D.message('bad alert', [[INFO, info(mcdata_request_uri=group('data-one'), alert_ind=True, mcdata_client_id='{{client_id}}')],
                                [LOCATION, bad]], kind=''), S.wait(1), watch('fetch', expires='0'), S.wait(0.7),
        S.publish('other entity', 'presence', [[INFO, info(mcdata_request_uri='{{mcdata_id}}')], ['application/pidf+xml', pidf]], uri=PSI,
                  expires='4294967295'),
        watch('unknown group', target=group('data-unknown'), bodies=[group_filter('data-unknown')]),
        D.affiliate('none', [], ua='K'), S.wait(1), settings('settings', ua='K', target='{{mcdata_id}}'), S.wait(1.5)])
    m = r.final('bad alert')
    t.check('bad alert', 'refused', req('8.3.2.14/p2/1)a)'), bool(m) and m['status'] >= 400, '4xx', m and m['status'])
    now = [groups_of(x) for x in notified(r, 'A')]
    t.check('bad alert', 'the user is not affiliated to the group by the refused alert', req(*[f'8.3.2.14/p2/1){i})' for i in 'abc']),
            bool(now) and 'data-one' not in (now[-1] or []), 'no data-one', now)
    accepted(t, r, 'other entity', req('22.2.2.2.3/p2/9)'))
    refused(t, r, 'unknown group', 403, None, req('8.3.3.9/p2/4)'))
    accepted(t, r, 'settings', req('7.3.4/p2/12)'))
    since = (r.sent('settings') or {}).get('time', float('inf'))
    after = [groups_of(x) for x in notified(r, 'K') if x['time'] >= since]
    t.check('settings', 'affiliated again to the implicit group', req('7.3.4/p2/12)'), bool(after) and 'data-implicit' in after[-1],
            'NOTIFY with data-implicit', after or 'no NOTIFY')


@case('MD.gaps.5', 'Re-INVITEs (MS-SES-2, 4, 14, 16, MS-MGT-11, MS-EMA-12)')
def _(t):
    on = ['data-noalert']
    config = LOCATED('<Configuration ConfigScope="Full"><NonEmergencyLocationInformation><minimumIntervalLength>60</minimumIntervalLength>'
                     '</NonEmergencyLocationInformation></Configuration>')
    up = lambda n, *extra, **kw: S.reinvite(n, 'inv', parts=[[INFO, info(ONE, mcdata_client_id='{{client_id}}', **kw)], *extra])  # noqa: E731
    r = t.run(uas(A=agent('probe-a', affiliate=on), B=agent('probe-b', affiliate=on)), [
        D.invite('inv', ONE, to='probe-b'), S.expect('in', 'INVITE', ua='B', timeout=4), S.wait(0.5),
        up('up', [LOCATION, config], emergency_ind=True, alert_ind=True, functional_alias_uri=group('probe-desk.fa')),
        S.expect('up in', 'INVITE', ua='B', timeout=4), S.wait(0.5),
        up('both', emergency_ind=False, imminentperil_ind=False), S.wait(0.5), up('down', emergency_ind=False), S.wait(0.5), S.bye('bye', 'inv'),
        S.wait(0.5), D.invite('group', GROUP, group_='data-noalert'), S.wait(1), change('alert', 'group', emergency_ind=True, alert_ind=True),
        S.wait(1.5), change('off', 'group', emergency_ind=False), S.wait(0.5), S.bye('bye group', 'group'), S.wait(0.5),
        pre_invite('pre'), S.wait(0.5), S.reinvite('no media', 'pre', sdp={'media': False}), S.wait(0.5), S.bye('bye pre', 'pre'), S.wait(0.3),
        D.invite('last', ONE, to='probe-b'), S.wait(1), settings('log-off', expires='0', body=False, etag='{{etag}}'), S.wait(0.5),
        S.reinvite('after', 'last', parts=[[INFO, info(ONE, emergency_ind=True)]]), S.wait(0.5)])
    m = r.received('up in')
    t.check('up', 'the location configuration of a client is not passed on', req('17.2.5/p3'), bool(m) and '<Configuration' not in (part(m, LOCATION) or ''),
            'no Configuration', (part(m, LOCATION) or 'no location body')[:200] if m else 'no re-INVITE')
    got = element(m, 'functional-alias-URI') if m else 'no re-INVITE'
    t.check('up', 'an alias the user has not active is not passed on', req('6.3.7.1.18/p2/6)', '6.3.7.1.18/p2/6)#2'), got is None, None, got)
    refused(t, r, 'both', 403, 150, req('6.3.7.1.20/p2/1)'))
    m = accepted(t, r, 'alert', req('6.3.7.1.10/p3/3)a)'))
    t.check('alert', 'warning 149 in the 200 (OK) and then a SIP INFO', req('6.3.7.1.10/p3/3)a)', '6.3.7.1.10/p3/3)b)'),
            149 in codes(m) and bool(r.incoming('A', 'INFO')), '149, INFO', (codes(m), len(r.incoming('A', 'INFO'))))
    m = r.final('no media')
    t.check('no media', 'an offer without MSRP media is not accepted', req('18.3.4.2.1/p1/1)'), bool(m) and m['status'] >= 400, '4xx', m and m['status'])
    refused(t, r, 'after', 404, 141, req('24.3.5.1.1/p1/3)', '6.3.7.1.18/p2/3)'))


@case('MD.gaps.6', 'Size limit of a media plane SDS, warnings of the called client, a regrouped group (MS-SDS-9, 13, MS-SES-17)')
def _(t):
    on = ['data-one']
    tunnel = {'raw': 'v=0\r\no=- 1 1 IN IP4 {{ip}}\r\ns=IP connectivity\r\nc=IN IP4 {{ip}}\r\nt=0 0\r\nm=application 29000 udp MCDATA\r\n'
                     'a=fmtp:MCDATA mcdata-ipconn-s-port=29000\r\n'}
    r = t.run(uas(A=agent('probe-a', affiliate=on), B=agent('probe-b', affiliate=on), L='probe-l'), [
        D.invite('l', 'one-to-one-sds', to='probe-a', ua='L'), S.wait(1), D.msrp_sds('l sds', 'l', text='x' * 300, ua='L'), S.wait(0.5),
        S.rules('B', dict(method='INVITE', status=200, warning='399 probe-b "note of the called client"', sdp=True, sdp_options=tunnel, connect=False)),
        D.invite('ipconn', 'one-to-one-ipconn', to='probe-b', kind='ipconn', sdp=tunnel, connect=False), S.wait(0.7),
        regroup('regroup', 'regroup-g', on, preconfigured='data-field'), S.wait(1), D.sds('to constituent', group_='data-one'), S.wait(1),
        regroup('remove', 'regroup-g', action='remove'), S.wait(0.5)])
    accepted(t, r, 'l', req('582:6.2.1.4.3/p1/1.'))
    t.check('l sds', 'MSRP 403 above <MaxData1To1>', req('582:6.2.1.4.3/p1/1.', '582:6.2.1.4.3/p1/2.'), r.msrp_status('l sds') == 403, 403,
            r.msrp_status('l sds'))
    m = accepted(t, r, 'ipconn', req('6.3.7.1.23/p2/8)'))
    t.check('ipconn', 'the Warning of the called client in the 200 (OK)', req('6.3.7.1.23/p2/8)'), bool(m) and 'note of the called' in header(m, 'warning'),
            'the warning', m and header(m, 'warning') or 'none')
    refused(t, r, 'to constituent', 403, 148, req('9.2.2.4.2/p1/6)i)ii)'))
    since = (r.sent('to constituent') or {}).get('time', float('inf'))
    n = len([x for x in r.incoming('A', 'MESSAGE', after=since) if 'mcdataregroup' in x['body'] and re.search('create', x['body'])])
    t.check('to constituent', 'the regroup is notified to the sender again', req('9.2.2.4.2/p1/6)i)ii)'), answered(r, 'to constituent') and n >= 1, 1, n)


@case('MD.gaps.7', 'An alert cancellation that ends the emergency of the group (MS-EMA-1)')
def _(t):
    r = t.run(uas(A=agent('probe-a', affiliate=OPEN), B=agent('probe-b', affiliate=OPEN)), [
        D.invite('inv', GROUP, group_='data-open', info_=dict(emergency_ind=True, alert_ind=True)), S.wait(1), S.bye('bye', 'inv'), S.wait(0.7),
        D.message('cancel', [[INFO, info(mcdata_request_uri=group('data-open'), alert_ind=False, emergency_ind=False,
                                         mcdata_client_id='{{client_id}}')]], kind=''), S.wait(1.5),
        D.invite('next', GROUP, group_='data-open'), S.expect('next in', 'INVITE', ua='B', timeout=4, match='emergency-ind|group-sds-session'),
        S.wait(0.5), change('off', 'next', emergency_ind=False), S.wait(0.5)])
    refs = req('16.2.3.2/p1/1)a)ii)', *[f'16.2.3.2/p1/1)b){i})' for i in ('i', 'ii', 'iii')])
    accepted(t, r, 'cancel', refs)
    since = (r.sent('cancel') or {}).get('time', float('inf'))
    got = [element(m, 'emergency-ind') for m in r.incoming('B', 'MESSAGE', after=since)]
    t.check('cancel', 'the members are told that the emergency of the group ended', refs, 'false' in got, '<emergency-ind> false', got or 'no MESSAGE')


@case('MD.gaps.8', 'The group document: disabled, none; an ended regroup; no controlling function (MS-SDS-1, 15, MS-SES-11)')
def _(t):
    on, other = ['data-one'], PSI + ';probe=other'
    r = t.run(uas(A=agent('probe-a', affiliate=on), B=agent('probe-b', affiliate=on)), [
        D.sds('sds off', group_='data-off'), D.fd('fd off', group_='data-off'), D.invite('session off', GROUP, group_='data-off'),
        fdi('file off', session='group-fd', group_='data-off'), discover('discover off', 'data-off'), S.wait(0.5),
        D.sds('sds none', group_='data-unknown'), D.fd('fd none', group_='data-unknown'), D.invite('session none', GROUP, group_='data-unknown'),
        regroup('regroup', 'regroup-e', on, preconfigured='data-field'), S.wait(1), regroup('remove', 'regroup-e', action='remove'), S.wait(1),
        D.sds('sds ended', group_='regroup-e'), D.invite('session psi', ONE, to='probe-b', uri=other),
        D.invite('sds psi', 'one-to-one-sds', to='probe-b', uri=other), fdi('file psi', 'probe-b', uri=other),
        pre_invite('pre psi', uri=other), S.wait(0.7)])
    for step, ref_ in (('sds off', '9.2.2.4.2/p1/6)d)'), ('fd off', '10.2.4.4.2/p2/12)b)'), ('session off', '9.2.4.4.4/p2/8)b)'),
                       ('file off', '10.2.5.4.4/p3/9)b)'), ('discover off', '10.2.1.3.4/p1/4)b)')):
        refused(t, r, step, 403, 115, req(ref_), nobody='B' if step == 'sds off' else ())
    for step in ('sds none', 'fd none', 'session none'):
        refused(t, r, step, 404, 113, req('6.3.3/p2/2)'))
    refused(t, r, 'sds ended', 404, 163, req('9.2.2.4.2/p1/6)b)ii)A)'))
    for step, ref_ in (('session psi', '9.2.4.3.3/p1/5)'), ('sds psi', '9.2.3.3.3/p1/5)'), ('file psi', '10.2.5.3.3/p1/5)')):
        refused(t, r, step, 404, 142, req(ref_))
    refused(t, r, 'pre psi', 404, None, req('18.3.2.2/p1/1)'))


@case('MD.gaps.9', 'What the server sends: Referred-By, a=sendrecv, the controlling function of an intent (MS-SDS-6, 8, MS-COM-8, 9)')
def _(t):
    url, c, m = uploaded(t), uuid.uuid4(), uuid.uuid4()
    term = lambda name, kind: D.message(name, [[INFO, info('one-to-one-fd')], [SIGNALLING, octets(  # noqa: E731
        M.fd_http_termination(c, m, kind, file_url=url))]], kind='fd', ua='B')
    r = t.run(uas(A=agent('probe-a', affiliate=OPEN), B=agent('probe-b', affiliate=OPEN)), [
        D.invite('one', ONE, to='probe-b'), S.expect('one in', 'INVITE', ua='B', timeout=4), S.wait(0.5), S.bye('bye', 'one'), S.wait(0.5),
        D.invite('group', GROUP, group_='data-open'), S.expect('group in', 'INVITE', ua='B', timeout=4), S.wait(0.5), S.bye('bye 2', 'group'),
        S.wait(0.5), D.invite('sds', 'one-to-one-sds', to='probe-b'), S.wait(0.3), D.msrp_sds('sds send', 'sds'),
        S.expect('sds in', 'INVITE', ua='B', timeout=4), S.wait(1), fdi('file', 'probe-b'), S.expect('file in', 'INVITE', ua='B', timeout=4), S.wait(0.5), S.bye('bye 3', 'file'),
        S.wait(0.5), D.fd('fd', url, to='probe-b', conversation=c, message=m), S.wait(0.5), term('intent', 'INTENT TO RELEASE COMM OVER HTTP'),
        S.wait(1), term('release', 'AUTH USER TERMINATION REQUEST FOR COMM OVER HTTP'), S.wait(0.7)])
    for step, ref_ in (('one', '9.2.4.4.3/p2/6)'), ('group', '9.2.4.4.3/p2/6)')):
        x = r.received(step + ' in')
        got = header(x, 'referred-by') if x else 'no INVITE'
        if not split_servers(t):  # LIMITATIONS "Split MCData servers": the MCData ID there
            t.check(step, 'the identity of the inviting client in Referred-By', req(ref_), 'probe-a@' in (got or ''), 'sip:probe-a@...', got)
        final = accepted(t, r, step, req('9.2.4.4.2/p1/1)c)'))
        t.check(step, 'a=sendrecv in the SDP answer', req('9.2.4.4.2/p1/1)c)'), bool(final) and 'a=sendrecv' in final['body'], 'a=sendrecv',
                final and re.findall(r'a=(?:send|recv)\w+', final['body']))
    for step, ref_ in (('sds', '9.2.3.4.3/p2/6)'), ('file', '10.2.5.4.3/p2/6)')):
        x = r.received(step + ' in')
        got = header(x, 'referred-by') if x else 'no INVITE'
        if not split_servers(t):  # LIMITATIONS "Split MCData servers": the MCData ID there
            t.check(step, 'the identity of the inviting client in Referred-By', req(ref_), 'probe-a@' in (got or ''), 'sip:probe-a@...', got)
    accepted(t, r, 'intent', req('13.2.6.3.4.1/p1/3)'))
    sent = [x for x in r.incoming('A', 'MESSAGE') if getattr(signalling(x), 'type', None) == 0x0D]
    got = [element(x, 'mcdata-controller-psi') for x in sent]
    t.check('intent', '<mcdata-controller-psi> with the intent', req('13.2.4.5.4.1/p1/2)'), PSI in got, PSI, got)
    final = accepted(t, r, 'release', req('13.2.5.3.4.1/p1/2)c)ii)', '13.2.5.3.4.1/p1/2)c)+2ii)'))
    t.check('release', '200 (OK) to the authorised user', req('13.2.5.3.4.1/p1/2)c)ii)'), bool(final) and final['status'] == 200, 200,
            final and final['status'])


@case('MD.gaps.10', 'The service settings that come with the access token (MS-SES-20)')
def _(t):
    r = t.run(uas(A=agent('probe-a', authorize=False)), [
        settings('authorised', token=True), S.wait(0.5),
        S.subscribe('sub', 'poc-settings', PSI, [[INFO, info(mcdata_request_uri='{{mcdata_id}}')]], expires='4294967295',
                    accept='application/poc-settings+xml'), S.wait(1),
        settings('log-off', expires='0', body=False, etag='{{etag}}'), S.wait(0.3)])
    accepted(t, r, 'authorised', req('7.3.3/p3/8)'))
    seen = [m['body'] for m in r.incoming('A', 'NOTIFY') if 'poc-settings' in header(m, 'event')]
    t.check('sub', 'the active user profile in the settings notified', req('7.3.6.2/p1/1)a)'), any('user-profile-index>1<' in x for x in seen[:1]),
            '<selected-user-profile-index>', (seen or ['no NOTIFY'])[0][-300:])


@case('MD.gaps.11', 'N2 of the user profile: PUBLISH and emergency alert beyond it (MS-MGT-4)')
def _(t):
    r = t.run(uas(M='probe-m'), [
        watch('sub', ua='M'), S.wait(0.7), D.affiliate('three', ['data-open', 'data-field', 'data-implicit'], ua='M'), S.wait(1),
        alert('fourth', 'data-noalert', ua='M'), alert('third', 'data-conf', ua='M'), S.wait(1)])
    accepted(t, r, 'three', req('8.3.2.3/p2/14)c)'))
    seen = [groups_of(m) for m in notified(r, 'M')]
    t.check('three', 'the two groups N2 allows', req('8.3.2.3/p2/14)c)', '8.3.2.12/p2/9)'), len(seen[-1] or []) == 2 if seen else False, 2, seen)
    refused(t, r, 'third', 486, 102, req('16.2.2.1/p1/4)', '8.3.2.12/p2/10)'))


@case('MD.gaps.12', 'A user that affiliates to a group while it is regrouped is told of the regroup (23.2.4.3)')
def _(t):
    r = t.run(uas(A=agent('probe-a', affiliate=['data-one']), B='probe-b'), [
        regroup('regroup', 'regroup-l', ['data-one'], preconfigured='data-field'), S.wait(1),
        D.affiliate('late', ['data-one'], ua='B'), S.wait(1), D.sds('to regroup', group_='regroup-l'), S.wait(1),
        regroup('remove', 'regroup-l', action='remove'), S.wait(0.5)])
    refs = req(*[f'23.2.4.3/p1/{i})' for i in range(1, 10)])
    accepted(t, r, 'late', refs)
    since = (r.sent('late') or {}).get('time', float('inf'))
    got = [m for m in r.incoming('B', 'MESSAGE', after=since) if 'mcdataregroup' in m['body'] and 'create' in m['body']]
    t.check('late', 'one MESSAGE with the regroup to the user', refs, len(got) == 1, 1, len(got))
    accepted(t, r, 'to regroup', refs)
    sds = [m for m in told(r, 'B', 'MESSAGE') if 'group-sds' in m['body']]
    t.check('to regroup', 'an SDS to the regroup reaches the user', refs, bool(sds), 'the SDS', len(sds))


@case('MD.gaps.13', 'Release: the Reason of a policy release, a minimum of affiliated members (MS-EMA-16, MS-COM-10)')
def _(t):
    both = [user('probe-b')]
    with server_config(t, {'mcdata.release.minimum_affiliated': True}):
        r = t.run(uas(A=agent('probe-a', affiliate=['data-min']), B=agent('probe-b', affiliate=['data-min']), C=agent('probe-c', affiliate=['data-min'])), [
            D.invite('adhoc', 'adhoc-group-sds-session', lists=both), S.expect('adhoc in', 'INVITE', ua='B', timeout=4), S.wait(0.7),
            S.bye('leave', 'adhoc in', ua='B'), S.wait(1.5), D.invite('group', GROUP, group_='data-min'), S.wait(4),
            D.affiliate('away', [], ua='C'), S.wait(5)])
    end = [header(m, 'reason') for m in r.in_dialog('adhoc', 'A') if m['dir'] == 'in' and m['method'] == 'BYE']
    t.check('leave', 'a Reason in the BYE of the release', req('24.4.3.2/p1/3)a)'), any('text=' in x for x in end), 'Reason with a text', end)
    accepted(t, r, 'group', req('13.2.2.2.4.1/p1/5)'))
    left = (r.sent('away') or {}).get('time', float('inf'))
    end = [m['time'] >= left for m in r.in_dialog('group', 'A') if m['dir'] == 'in' and m['method'] == 'BYE']
    t.check('away', 'released once the minimum is not there, not before', req('13.2.2.2.4.1/p1/5)'), end == [True], 'one BYE after', end)


@case('MD.gaps.14', 'An ongoing ad hoc group emergency alert: members come and go, participant lists (MS-EMA-3, MS-EMA-6)')
def _(t):
    tell = 'adhoc-alert-participant-list'
    r = t.run(uas(A='probe-a', B=agent('probe-b', affiliate=OPEN), C='probe-c', M=agent('probe-m', affiliate=OPEN)), [
        S.rules('B', dict(method='MESSAGE', status=486, match='adhoc-alert-ind', times=1)),
        adhoc_alert('alert', criteria=f'affiliated:{group("data-open")}'),
        S.expect('receipt', 'MESSAGE', ua='A', timeout=4, match='adhoc-alert-ind-rcvd'), S.wait(1),
        D.affiliate('leave', [], ua='B', expires='0'), D.affiliate('join', OPEN, ua='C'), S.wait(3.5),
        adhoc_alert('modify', criteria=f'affiliated:{group("data-one")}', modify=True, group_='{{xml:receipt:mcdata-calling-group-id}}'),
        S.wait(1), D.affiliate('join one', ['data-one'], ua='B'), S.wait(3.5),
        adhoc_alert('cancel', on=False, group_='{{xml:receipt:mcdata-calling-group-id}}'), S.wait(0.7)])
    accepted(t, r, 'alert', req('16.2A.3.1/p1/4)'))
    state = lambda ua: [element(m, 'adhoc-alert-ind') for m in r.incoming(ua, 'MESSAGE') if 'adhoc-alert-ind' in m['body']]  # noqa: E731
    t.check('leave', 'the user no longer affiliated is told of the end; the one affiliating to the new group of the alert again', req(
        '16.2A.3.1/p1/4)', '16.2A.3.5/p1/5)'), state('B') == ['true', 'false', 'true', 'false'], ['true', 'false', 'true', 'false'], state('B'))
    t.check('join', 'the user affiliating is told of the alert, and of its end with the criteria changed', req('16.2A.3.1/p1/4)'),
            state('C') == ['true', 'false'], ['true', 'false'], state('C'))
    got = [m for m in r.incoming('M', 'MESSAGE') if tell in m['body']]
    p = '6.3.7.1.25/p3/'
    t.check('alert', 'the authorised user is sent the participant lists once, nobody else', req(
        '6.3.7.2.10/p1/1)', p + '1)', '16.2A.3.3/p2/2)', '16.2A.3.3/p2/3)', '16.2A.3.3/p2/3)a)', '16.2A.3.3/p2/3)b)'),
            len(got) == 1 and not [1 for u in 'ABC' for m in r.incoming(u, 'MESSAGE') if tell in m['body']], 1, len(got))
    m = got[0] if got else None
    listed = lambda tag: sorted(re.findall(r'<(?:\w+:)?uri-entry>([^<]+)', (re.search(  # noqa: E731
        rf'<(?:\w+:)?{tag}>(.*?)</(?:\w+:)?{tag}>', m['body'], re.S) or ['', ''])[1])) if m else None
    everybody = sorted([user('probe-b'), user('probe-m')])
    t.check('alert', 'all participants', req(p + '5)c)i)', p + '5)c)'), listed(tell) == everybody, everybody, listed(tell))
    t.check('alert', 'the one that answered 486 has not acknowledged', req(p + '5)c)ii)', '16.2A.3.3/p2/1)'),
            m is not None and user('probe-b') in listed('adhoc-alert-participant-not-ack-list'), user('probe-b'), listed('adhoc-alert-participant-not-ack-list'))
    accept = ' '.join(headers(m, 'accept-contact')) if m else ''
    t.check('alert', 'its header fields and elements', req(p + '2)', p + '3)', p + '4)', p + '5)a)', p + '5)b)', p + '5)c)iii)'),
            'g.3gpp.mcdata' in accept and 'icsi.mcdata' in accept and element(m, 'mcdata-request-uri') == user('probe-m')
            and bool(element(m, 'mcdata-calling-group-id')) and bool(element(m, 'comn-participants-criteria')), 'all', accept)


@case('MD.gaps.15', 'Participants of an ad hoc session on the group of an emergency alert changed (MS-EMA-17)')
def _(t):
    g = '{{xml:receipt:mcdata-calling-group-id}}'
    change = lambda n, who, how: S.reinvite(n, 'session', parts=[  # noqa: E731
        [INFO, info('adhoc-group-sds-session', mcdata_client_id='{{client_id}}')], [LISTS, S.lists([user(who) + ';method=' + how])]])
    r = t.run(uas(A='probe-a', B=agent('probe-b', affiliate=OPEN), C='probe-c'), [
        adhoc_alert('alert', criteria=f'affiliated:{group("data-open")}'), S.expect('receipt', 'MESSAGE', ua='A', timeout=4, match='adhoc-alert-ind-rcvd'),
        S.wait(0.5), D.invite('session', 'adhoc-group-sds-session', info_=dict(
            mcdata_request_uri=g, mcdata_client_id='{{client_id}}', adhoc_grp_emg_alert_grp_ind=True)), S.wait(1),
        change('add', 'probe-c', 'INVITE'), S.wait(3), change('remove', 'probe-b', 'BYE'), S.wait(3), S.bye('bye', 'session'), S.wait(0.5),
        adhoc_alert('cancel', on=False, group_=g), S.wait(0.7)])
    p = '24.4.5.1.1/p2/4)a)vi)A)'
    accepted(t, r, 'add', req(p))
    accepted(t, r, 'remove', req(p))
    state = lambda ua: [element(m, 'adhoc-alert-ind') for m in r.incoming(ua, 'MESSAGE') if 'adhoc-alert-ind' in m['body']]  # noqa: E731
    t.check('add', 'the user added to the session is told of the alert', req(p, p + 'I)'), state('C')[:1] == ['true'] and len(state('C')) == 2,
            ['true', 'false'], state('C'))
    t.check('remove', 'the user removed is told of its end', req(p, p + 'II)'), state('B') == ['true', 'false'], ['true', 'false'], state('B'))


@case('MD.gaps.16', 'The network resources of the media asked for over N5 (MS-SES-QOS)')
def _(t):
    record = t.lab.directory / 'artifacts/mock-pcf/requests.jsonl'
    pcf = dict(enabled=True, pcf_uri='http://mock-pcf:8080', ue_subnets=['0.0.0.0/0'])
    seen = len(record.read_text().splitlines()) if record.exists() else 0
    with server_config(t, {'pcf': pcf}):
        r = t.run(uas(A=agent('probe-a', affiliate=OPEN), B=agent('probe-b', affiliate=OPEN)), [
            S.rules('B', dict(method='INVITE', status=200, match='ipconn', sdp=True, sdp_options=TUNNEL, connect=False)),
            D.invite('session', GROUP, group_='data-open'), S.wait(1.5), change('up', 'session', GROUP, emergency_ind=True), S.wait(1.5),
            S.bye('bye', 'session'), S.wait(1), tunnel('ipconn', 'probe-b'), S.wait(1.5), S.bye('bye 2', 'ipconn'), S.wait(1)])
    asked = [json.loads(x) for x in record.read_text().splitlines()[seen:]] if record.exists() else []
    create = [x['body']['ascReqData'] for x in asked if x['method'] == 'POST' and x['path'].endswith('/app-sessions')]
    kinds = [c['medComponents']['1']['medType'] for c in create]
    refs = req('4.13/p1/-2')
    accepted(t, r, 'session', refs)
    t.check('session', 'an app session for each client of the session and of the tunnel', refs, kinds == ['MESSAGE'] * 2 + ['APPLICATION'] * 2,
            'MESSAGE twice, APPLICATION twice', kinds)
    flows = [c['medComponents']['1']['medSubComps']['1']['fDescs'] for c in create[:2]]
    t.check('session', 'the MSRP flows, over TCP', refs, bool(flows) and all(len(f) == 2 and f[0].startswith('permit out 6 from ') for f in flows), 'TCP', flows)
    raised = [x['body']['ascReqData'].get('resPrio') for x in asked if x['method'] == 'PATCH']
    t.check('up', 'the priority of both is raised with the emergency', refs, raised == ['PRIO_16'] * 2, ['PRIO_16'] * 2, raised)
    ended = [x for x in asked if x['path'].endswith('/delete')]
    t.check('bye', 'every app session is ended', refs, len(ended) == 4, 4, len(ended))


@case('MD.gaps.17', 'A deferred group file: in the list with its group, gone once it is downloaded (MS-FD-25, MS-COM-4)')
def _(t):
    url, c, m = uploaded(t), uuid.uuid4(), uuid.uuid4()
    ask = lambda n: D.message(n, [[INFO, info()], [SIGNALLING, octets(M.deferred_request())]], kind='fd', ua='B')  # noqa: E731
    say = lambda n, what, lists: notify(n, c, m, kind='fd', type_=what, group_='data-open', lists=lists)  # noqa: E731
    r = t.run(uas(A=agent('probe-a', affiliate=OPEN), B=agent('probe-b', affiliate=OPEN)), [
        D.fd('fd', url, group_='data-open', conversation=c, message=m, metadata=meta(12)), S.wait(1), say('defer', 'FILE DOWNLOAD DEFERRED', None), S.wait(0.7),
        ask('list'), S.wait(1), say('done', 'FILE DOWNLOAD COMPLETED', ()), S.wait(0.7), ask('list again'), S.wait(1)])
    refs = req('11.3.3.2/p2/1)', '11.3.3.2/p2/2)', '11.3.3.2/p2/2)a)', '11.3.3.2/p2/2)b)')
    accepted(t, r, 'list', refs)
    got = [body_octets(x, SIGNALLING) for x in r.incoming('B', 'MESSAGE') if getattr(signalling(x), 'type', None) == 0x0C]
    t.check('list', 'one payload with the FD signalling, and its group', refs, len(got) >= 1 and url.encode() in got[0] and group('data-open').encode() in got[0], (url, group('data-open')),
            [x[:300] for x in got[:1]])
    accepted(t, r, 'done', req('12.2.2.1/p2/6a)b)'))
    t.check('done', 'the deferred file is no longer in the list', req('12.2.2.1/p2/6a)c)'), len(got) == 2 and url.encode() not in got[1], 'an empty list', [x[:300] for x in got[1:]])


@case('MD.gaps.18', 'INVITEs refused: a disabled group, tags, priority of FD, rights, ipconn without a controlling function (MS-SDS-1, 2, 4, 5, 15)')
def _(t):
    bare, rp = {'Accept-Contact': None}, lambda k: {'Resource-Priority': t.lab.resource_priority(k)}
    to_b = dict(lists=[user('probe-b')])
    r = t.run(uas(A=agent('probe-a', affiliate=OPEN), B=agent('probe-b', affiliate=OPEN + ['data-tx'])), [
        D.invite('disabled', 'group-sds', group_='data-off'), D.invite('no tags', 'one-to-one-sds', to='probe-b', headers=bare), fdi('no fd tags', 'probe-b', headers=bare),
        D.invite('no adhoc tags', 'adhoc-group-sds-session', headers=bare, **to_b), fdi('no adhoc fd tags', session='adhoc-group-fd', headers=bare, **to_b),
        fdi('emergency only', session='group-fd', group_='data-open', headers=rp('emergency')), fdi('peril only', session='group-fd', group_='data-open', headers=rp('imminent')),
        D.invite('no right', GROUP, group_='data-tx', ua='B'), tunnel('ipconn psi', 'probe-b', uri=PSI + ';probe=other'), S.wait(1)])
    refused(t, r, 'disabled', 403, 115, req('9.2.3.4.4/p2/7)b)'))
    a = '24.4.2.2/p2/4)'
    for step, refs in (('no tags', ('9.2.3.4.4/p2/3)a)', '9.2.3.4.4/p2/3)b)')), ('no fd tags', ('10.2.5.4.4/p3/5)a)', '10.2.5.4.4/p3/5)b)')),
                       ('no adhoc tags', (a + 'a)', a + 'b)')), ('no adhoc fd tags', (a + 'c)', a + 'd)')), ('emergency only', ('10.2.5.4.4/p3/3D)a)',)),
                       ('peril only', ('10.2.5.4.4/p3/3D)b)',))):
        refused(t, r, step, 403, None, req(*refs))
    refused(t, r, 'no right', 403, 222, req('9.2.4.4.4/p2/8)f)'))
    refused(t, r, 'ipconn psi', 404, 142, req('20.3.1/p1/5)'))
    t.check('no tags', 'nothing reaches B', req('9.2.3.4.4/p2/3)a)', '10.2.5.4.4/p3/5)a)', a + 'a)'), not told(r, 'B'), 'nothing', [m['line'] for m in told(r, 'B')])


@case('MD.gaps.19', 'The group management server does not answer: warning 114 (MS-SES-11)')
def _(t):
    with server_config(t, {}):                      # restarted: no group document kept
        t.lab.compose('stop', '-t', '2', 'gms')
        try:
            r = t.run(uas(A='probe-a'), [D.invite('session', GROUP, group_='data-two'), D.sds('sds', group_='data-two'), S.wait(0.5)])
        finally:
            t.lab.compose('start', 'gms')
            t.lab.compose('up', '-d', '--wait', '--no-recreate', 'gms')
    for step in ('session', 'sds'):
        m = r.final(step)
        t.check(step, 'refused with warning 114 "unable to retrieve group document"', req('6.3.3/p2/3)'),
                bool(m) and m['status'] >= 400 and '114 unable to retrieve group document' in (header(m, 'warning') or ''), '4xx or 5xx, 114',
                m and (m['status'], header(m, 'warning')))
