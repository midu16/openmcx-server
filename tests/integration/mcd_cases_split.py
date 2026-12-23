#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Active MCData server probe, family split: what the relay between separate participating and controlling servers does with
requests and answers our own clients never give (lab: mcd_lab.py prepare --split; not in the default families). mcdata-part-1
serves the probe users, mcdata-part-2 probe-b, whom the controlling server knows from their affiliation on (LIMITATIONS "Split MCData servers"); the SIP between the servers is read at the participating ones (t.sip_capture)."""

import re
import subprocess
import threading
import uuid

from mcd_cases_comms import TUNNEL, notify, release, tunnel
from mcd_cases_mgmt import alias_follower_checks, alias_followers
from mcd_cases_emadhoc import adhoc_over_session, adhoc_session_checks, determine
from mcd_cases_fd import discover, fd_signal, fdi, meta
from mcd_cases_mgmt import configuration, located, location, own_report
from mcd_cases_sds import pre_invite, pre_refer
from mcd_cases_session import change, heard, settings
from mcd_lib import (D, FOREVER, INFO, LISTS, LOCATION, M, S, SIGNALLING, accepted, activate, adhoc_alert, agent, alert, aliases_of, case, element, group, group_filter, groups_of, header, headers, info, msrp_capture, part,
                     notified, octets, refused, regroup, req, signalling, told, uas, uploaded, user, watch)

OPEN, FIELD = ['data-open'], ['data-field']
PARTS = ('mcdata-part-1', 'mcdata-part-2')
NOTE = 'note of the called client'


def branch(m):
    found = re.search(r'branch=([^;,\s]+)', header(m, 'via') or '')
    return found[1] if found else ''


def hops(t):
    """The SIP at each participating server."""
    return {p: t.sip_capture(p) for p in PARTS}


def answers(cap, request):
    return [m for m in cap if not m['request'] and m['call_id'] == request['call_id'] and branch(m) == branch(request)
            and header(m, 'cseq') == header(request, 'cseq') and m['status'] >= 200]


def between(cap, method, to_peer=None):
    """The requests between the servers: from and to the PSI. to_peer True: sent by the participating server."""
    found = [m for m in cap if m['request'] and m['method'] == method and 'sip:mcdata@' in (header(m, 'from') or '')
             and 'sip:mcdata@' in (header(m, 'to') or '')]
    out, seen = [], set()
    for m in found:
        key = (m['call_id'], header(m, 'cseq'), branch(m))
        if key not in seen:
            seen.add(key)
            out.append(m)
    return [m for m in out if to_peer is None or ('mcdata-part' in (header(m, 'via') or '')) == to_peer]


def passed_on(t, caps, step, method, status, refs, match=''):
    """A client's refusal with a Warning goes to the controlling server with the same status and Warning."""
    got = [(a['status'], header(a, 'warning') or '') for cap in caps.values() for m in between(cap, method, False)
           if match in m['body'] for a in answers(cap, m)]
    t.check(step, 'the answer to the controlling server has the client\'s status and Warning', refs,
            any(s == status and NOTE in w for s, w in got) if got else 'unchecked', (status, NOTE), got)


@case('MD.split.1', 'The called client refuses with a Warning: standalone SDS, FD over HTTP, IP connectivity')
def _(t):
    url = uploaded(t)
    no = lambda method, status: dict(method=method, status=status, warning=f'399 probe-b "{NOTE}"')  # noqa: E731
    r = t.run(uas(A=agent('probe-a', affiliate=OPEN), B=agent('probe-b', affiliate=OPEN)), [
        S.rules('B', no('INVITE', 480), dict(no('MESSAGE', 403), match='one-to-one-fd')),
        D.invite('sds', 'one-to-one-sds', to='probe-b'), S.wait(0.5), D.msrp_sds('send', 'sds'), S.wait(1),
        D.fd('fd', url, to='probe-b', metadata=meta(12)), S.wait(1), tunnel('ipconn', 'probe-b'), S.wait(1)])
    caps = hops(t)
    passed_on(t, caps, 'sds', 'INVITE', 480, req(*[f'9.2.3.3.4/p3/{i})' for i in (1, 2, 3)]), 'one-to-one-sds')
    passed_on(t, caps, 'fd', 'MESSAGE', 403, req(*[f'10.2.4.3.2/p4/{i})' for i in (1, 2, 3)]), 'one-to-one-fd')
    passed_on(t, caps, 'ipconn', 'INVITE', 480, req(*[f'20.3.2/p3/{i})' for i in (1, 2, 3)]), 'one-to-one-ipconn')
    refused(t, r, 'ipconn', 480, None, req('20.3.2/p3/3)'))


@case('MD.split.2', 'The called client answers 200 (OK) with an MCData-Info body')
def _(t):
    body = info('probe-answer')
    tunnel_sdp = {'raw': 'v=0\r\no=- 1 1 IN IP4 {{ip}}\r\ns=IP connectivity\r\nc=IN IP4 {{ip}}\r\nt=0 0\r\nm=application 29000 udp MCDATA\r\n'
                         'a=fmtp:MCDATA mcdata-ipconn-s-port=29000\r\n'}
    r = t.run(uas(A=agent('probe-a', affiliate=OPEN), B=agent('probe-b', affiliate=OPEN)), [
        S.rules('B', dict(method='INVITE', status=200, match='ipconn', parts=[[INFO, body]], sdp=True, sdp_options=tunnel_sdp, connect=False),
                dict(method='INVITE', status=200, parts=[[INFO, body]])),
        D.invite('sds', 'one-to-one-sds', to='probe-b'), S.wait(0.5), D.msrp_sds('send', 'sds'), S.wait(1.5),
        D.invite('session', 'one-to-one-sds-session', to='probe-b'), S.wait(1), S.bye('bye', 'session'), S.wait(0.5),
        fdi('fd', 'probe-b'), S.wait(1), tunnel('ipconn', 'probe-b'), S.wait(1)])
    accepted(t, r, 'session', req('9.2.4.3.4/p2/6)'))
    caps = hops(t)
    for step, kind, ref_ in (('sds', 'one-to-one-sds<', '9.2.3.3.4/p2/6)'), ('session', 'one-to-one-sds-session<', '9.2.4.3.4/p2/6)'),
                             ('fd', 'one-to-one-fd<', '10.2.5.3.4/p2/6)'), ('ipconn', 'one-to-one-ipconn<', '20.3.2/p2/5)')):
        got = [a for cap in caps.values() for m in between(cap, 'INVITE', False) if kind in m['body'] for a in answers(cap, m)
               if a['status'] == 200]
        t.check(step, 'the 200 (OK) to the controlling server has the client\'s MCData-Info', req(ref_),
                all('probe-answer' in a['body'] for a in got) if got else 'unchecked', 'the body', [a['body'][-200:] for a in got])


@case('MD.split.3', 'A functional alias in requests passed on, active and not active; a refusal of the controlling server')
def _(t):
    url = uploaded(t)
    desk, field = dict(functional_alias_uri=group('probe-desk.fa')), ['data-field']
    r = t.run(uas(A=agent('probe-a', affiliate=field), B=agent('probe-b', affiliate=field)), [
        D.invite('inactive', 'one-to-one-sds-session', to='probe-b', info_=desk), S.wait(0.7), S.bye('bye 1', 'inactive'), S.wait(0.3),
        activate('on', ['probe-desk.fa']), S.wait(0.7), D.invite('active', 'one-to-one-sds-session', to='probe-b', info_=desk), S.wait(0.7),
        S.bye('bye 2', 'active'), activate('off', [], expires='0'), S.wait(0.5),
        D.fd('large', url, group_='data-field', metadata=meta(5000)), S.wait(0.5)])
    accepted(t, r, 'inactive', req('9.2.4.3.3/p1/12A)'))
    accepted(t, r, 'active', req('9.2.4.3.3/p1/12A)'))
    sent = sorted((m for cap in hops(t).values() for m in between(cap, 'INVITE', True)), key=lambda m: m['time'])
    got = [element(m, 'functional-alias-URI') for m in sent]
    t.check('active', 'the alias goes to the controlling server only while it is active', req('9.2.4.3.3/p1/12A)', '9.2.4.3.3/p1/12A)#2'),
            got == [None, group('probe-desk.fa')] if got else 'unchecked', [None, group('probe-desk.fa')], got)
    m = r.final('large')
    t.check('large', 'the refusal of the controlling server with its Warning', req('10.2.4.3.1/p4/2)'),
            bool(m) and m['status'] >= 400 and bool(header(m, 'warning')), '4xx with Warning', m and (m['status'], header(m, 'warning')))


@case('MD.split.4', 'Aliases: one of two given up, an activation the owning server refuses; an affiliation it refuses')
def _(t):
    r = t.run(uas(A='probe-a', B='probe-b', C='probe-c'), [
        watch('sub', request_type='functional-alias-status-determination'), watch('groups'), S.wait(0.5),
        activate('two', ['probe-desk.fa', 'probe-car.fa']), S.wait(1), activate('one', ['probe-car.fa']), S.wait(1.5),
        activate('desk', ['probe-desk.fa']), S.wait(0.7), activate('b', ['probe-car.fa'], ua='B'), activate('c', ['probe-car.fa'], ua='C'), S.wait(0.7),
        activate('taken', ['probe-desk.fa', 'probe-car.fa']), S.wait(1.5),
        D.affiliate('closed', ['data-open', 'data-closed']), S.wait(1.5),
        activate('off', [], expires='0'), activate('b off', [], ua='B', expires='0'), activate('c off', [], ua='C', expires='0'), S.wait(1)])
    lists = [(m['time'], aliases_of(m)) for m in notified(r, 'A') if 'functionalAlias' in m['body'] or 'PresInfoFA' in m['body']]
    at = lambda name: (r.sent(name) or {}).get('time', float('inf'))  # noqa: E731
    span = lambda a, b: [x for when, x in lists if at(a) <= when < at(b)]  # noqa: E731
    accepted(t, r, 'one', req('22.2.2.2.3/p2/12)a)ii)'))
    got = span('one', 'desk')
    t.check('one', 'the alias left out goes, the other stays', req('22.2.2.2.3/p2/12)a)ii)', '22.2.2.2.3/p2/12)b)ii)', '22.2.2.2.3/p2/12)b)ii)-1'),
            bool(got) and got[-1] == ['probe-car.fa'], ['probe-car.fa'], got)
    got = span('taken', 'closed')
    t.check('taken', 'an alias its owner refuses is not active in the end, the other stays', req('22.2.2.2.6/p2/9)', '22.2.2.2.6/p2/9)a)', '22.2.2.2.6/p2/9)b)'),
            bool(got) and got[-1] == ['probe-desk.fa'], ['probe-desk.fa'], got)
    m = r.final('closed')
    bodies = [m2['body'] for m2 in notified(r, 'A') if 'mcdataPresInfo:' in m2['body'] and m2['time'] >= at('closed')]
    last = re.findall(r'affiliation[^>]*group="sip:([^"@]+)', bodies[-1]) if bodies else (m and m['status'])
    t.check('closed', 'the group the controlling server refuses is not in the final status, the other is',
            req('8.3.2.6/p4/1)a)', '8.3.2.6/p4/1)b)', '8.3.2.6/p4/1)c)'), last == ['data-open'] if bodies else 'unchecked', ['data-open'], last)


@case('MD.split.5', 'A user no longer bound; an intent to release without the right; a priority re-INVITE in an FD dialog')
def _(t):
    c, m = uuid.uuid4(), uuid.uuid4()
    r = t.run(uas(A=agent('probe-a', affiliate=OPEN), B=agent('probe-b', affiliate=OPEN), K=agent('probe-k', affiliate=OPEN)), [
        D.invite('session', 'group-sds-session', group_='data-open', ua='K'), S.wait(1), release('intent', 'session', 'INTENT TO RELEASE', ua='K'),
        S.wait(0.7), S.bye('bye', 'session', ua='K'), S.wait(0.5),
        fdi('fd', session='group-fd', group_='data-open'), S.wait(0.7), change('up', 'fd', 'group-fd', emergency_ind=True), S.wait(1),
        change('down', 'fd', 'group-fd', emergency_ind=False), S.wait(0.7), S.bye('bye fd', 'fd'), S.wait(0.5),
        D.sds('sds', to='probe-b', conversation=c, message=m, disposition='DELIVERY'), S.wait(0.7),
        settings('log-off', expires='0', body=False, etag='{{etag}}'), S.wait(0.7),
        notify('late', c, m, ua='B'), S.wait(1), tunnel('ipconn', 'probe-a', ua='B'), S.wait(0.7)])
    refused(t, r, 'intent', 403, None, req('13.2.6.2.3.1/p2/1)', '13.2.6.2.3.1/p2/2)'))
    accepted(t, r, 'up', req('10.2.5.3.5/p1'))
    caps = hops(t)
    up = [x for cap in caps.values() for x in between(cap, 'INVITE', True) if 'group-fd' in x['body'] and element(x, 'emergency-ind') == 'true']
    t.check('up', 'the re-INVITE goes to the controlling server', req('10.2.5.3.5/p1'), bool(up), 'INVITE with <emergency-ind> true', len(up))
    since = (r.sent('late') or {}).get('time', float('inf')) - 0.5
    for step, method, ref_, match in (('late', 'MESSAGE', '12.2.2.2/p1/-23)', ''), ('ipconn', 'INVITE', '20.3.2/p1/4)', 'ipconn')):
        got = [a['status'] for cap in caps.values() for x in between(cap, method, False) if x['time'] >= since and match in x['body'] for a in answers(cap, x)]
        t.check(step, 'the request of the controlling server for a user without a binding is answered 404', req(ref_),
                404 in got if got else 'unchecked', 404, got)


@case('MD.split.6', 'One-to-one communication over a pre-established session ended by the other user')
def _(t):
    r = t.run(uas(A=agent('probe-a', affiliate=OPEN), B=agent('probe-b', affiliate=OPEN)), [
        pre_invite('pre'), S.wait(0.5), pre_refer('go', 'pre', user('probe-b'), 'one-to-one-sds-session', offer=True),
        S.expect('in', 'INVITE', ua='B', timeout=5), S.wait(1), S.bye('b leaves', 'in', ua='B'), S.wait(1.5)])
    accepted(t, r, 'go', req('9.2.5.4.2.2/p1/2)'))
    accepted(t, r, 'b leaves', req('9.2.5.4.2.2/p1/2)'))
    got = [a['status'] for cap in hops(t).values() for m in between(cap, 'BYE', False) for a in answers(cap, m)]
    t.check('b leaves', 'the BYE of the controlling server is answered 200 (OK)', req('9.2.5.4.2.2/p1/2)'), got == [200] if got else 'unchecked', [200], got)
    states = [element(m, 'mcdata-communication-state') for m in r.incoming('A', 'INVITE')]
    t.check('b leaves', 'the client is told in its session', req('9.2.5.4.2.2/p1/2)'), any((s or '').startswith('terminat') for s in states),
            'terminate-request', states)


def psi(m):
    return 'sip:mcdata@' in (header(m, 'p-asserted-identity') or '')


@case('MD.split.7', 'Header fields of relayed INVITEs and answers, a BYE with its MCData-Info, FD notifications (MS-PAI, SDS-11, 12, EMA-10, COM-14, FD-18)')
def _(t):
    no = dict(method='INVITE', status=480, match='one-to-one-fd', times=1)
    r = t.run(uas(A=agent('probe-a', affiliate=OPEN), B=agent('probe-b', affiliate=OPEN)), [
        D.invite('session', 'one-to-one-sds-session', to='probe-b'), S.expect('in', 'INVITE', ua='B', timeout=4), S.wait(1),
        S.bye('bye', 'session', parts=[[INFO, info('probe-bye')]]), S.wait(1),
        fdi('fd', 'probe-b'), S.wait(1.5), S.bye('bye fd', 'fd'), S.wait(0.5), S.rules('B', no), fdi('fd refused', 'probe-b'), S.wait(1.5)])
    accepted(t, r, 'session', req('9.2.4.3.4/p2/5)a)'))
    caps = hops(t)
    ok = [a for cap in caps.values() for m in between(cap, 'INVITE', False) if 'one-to-one-sds-session' in m['body'] for a in answers(cap, m)]
    contact = header(ok[0], 'contact') if ok else ''
    p = '9.2.4.3.4/p2/'
    t.check('session', 'the 200 (OK) to the controlling server: Contact with the session identity and the SDS tags', req(p + '5)a)', p + '5)b)', p + '5)c)'),
            'mcdata-session=' in contact and 'mcdata.sds' in contact and 'icsi.mcdata.sds' in contact, 'identity, tag, ICSI', contact or 'no answer')
    timer = header(ok[0], 'session-expires') if ok else ''
    t.check('session', 'refresher "uas" when the INVITE names none', req(p + '4)#2'), 'refresher=uas' in (timer or ''), 'uas', timer)
    every = [m for cap in caps.values() for m in cap if m['request'] and m['method'] in ('INVITE', 'BYE', 'MESSAGE', 'NOTIFY')
             and 'mcdata-part' in (header(m, 'via') or '').split(',')[0]]
    t.check('session', 'P-Asserted-Identity the PSI in the requests of the participating servers', req('6.3.2.1/p2/4)'),
            all(psi(m) for m in every) if every else 'unchecked', 'every one', [m['line'] for m in every if not psi(m)][:5])
    byes = between(caps['mcdata-part-1'], 'BYE', True)  # the controlling server ends the other leg with a BYE of its own
    t.check('bye', 'the BYE goes on to the controlling server with the MCData-Info', req('24.3.3.1.1/p1/1)'),
            bool(byes) and 'probe-bye' in byes[0]['body'], 'the body', [m['body'][-120:] for m in byes])
    late = r.final('bye')
    onward = [(m, a) for m in between(caps['mcdata-part-1'], 'BYE', True) for a in answers(caps['mcdata-part-1'], m)]
    mine = [m for m in caps['mcdata-part-1'] if not m['request'] and late and m['call_id'] == late['call_id'] and 'BYE' in (header(m, 'cseq') or '')]
    t.check('bye', 'answered once the controlling server answered it', req('13.2.2.2.3.1/p2/1)'),
            onward[0][1]['time'] <= mine[0]['time'] if onward and mine else 'unchecked', 'after', (len(onward), len(mine)))
    at = (r.sent('fd refused') or {}).get('time', float('inf'))
    notes = [(m['time'] >= at, s.notification, element(m, 'mcdata-calling-user-id')) for m in told(r, 'A', 'MESSAGE')
             for s in [signalling(m)] if s is not None and s.type == 0x06]
    n = [f'10.2.5.3.4/p2/11)', '12.2.2.3/p3', *[f'12.2.2.3/p4/{i})' for i in (1, 2, 3, 5, 6, 7)], '6.3.8.1/p1/1)', '6.3.8.1/p1/2)', '6.3.8.1/p2/1)',
         '6.3.8.1/p2/4)', '6.3.8.1/p2/5)']
    t.check('fd', 'an FD NOTIFICATION accepted from the participating server', req(*n), [x[1:] for x in notes if not x[0]] == [('FILE DOWNLOAD REQUEST ACCEPTED', user('probe-b'))],
            ('FILE DOWNLOAD REQUEST ACCEPTED', user('probe-b')), notes)
    t.check('fd refused', 'and one rejected', req('10.2.5.3.4/p4/4)', '10.2.5.3.4/p5/1)', '6.3.8.1/p2/2)'),
            [x[1:] for x in notes if x[0]] == [('FILE DOWNLOAD REQUEST REJECTED', user('probe-b'))], ('FILE DOWNLOAD REQUEST REJECTED', user('probe-b')), notes)


@case('MD.split.8', 'Requests passed on to the controlling server: regroup, ad hoc alert, alias binding, discovery, deferred list')
def _(t):
    one = ['data-one']
    binding = lambda n, on: D.message(n, [[INFO, info('fa-group-binding-req', binding_ind=on, mcdata_client_id='{{client_id}}', **{  # noqa: E731
        'binding_fa_uri' if on else 'unbinding_fa_uri': group('probe-desk.fa')})], [LISTS, S.lists([group('data-one')])]], kind='')
    r = t.run(uas(A=agent('probe-a', affiliate=one), B=agent('probe-b', affiliate=one)), [
        regroup('regroup', 'regroup-s', one, preconfigured='data-field'), S.wait(1), D.sds('to regroup', group_='regroup-s'), S.wait(1),
        regroup('remove', 'regroup-s', action='remove'), S.wait(1), regroup('unknown', 'regroup-s', action='remove'),
        adhoc_alert('alert', criteria=f'affiliated:{group("data-one")}'), S.wait(1),
        binding('bind', True), binding('unbind', False), discover('discovery', 'data-one'), S.wait(1), discover('discovery one'), S.wait(1),
        D.fd('psi', 'https://content.example/none', to='probe-b', info_=dict(mcdata_controller_psi='sip:mcdata@mcx.test')),
        D.fd('psi unknown', 'https://content.example/none', to='probe-b', info_=dict(mcdata_controller_psi='sip:other@mcx.test')),
        D.message('deferred', [[INFO, info()], [SIGNALLING, octets(M.deferred_request())]], kind='fd'), S.wait(1)])
    sent = [m for cap in hops(t).values() for m in between(cap, 'MESSAGE', True)]
    back = [m for cap in hops(t).values() for m in between(cap, 'MESSAGE', False)]
    many = lambda clause, *steps: [f'{clause}/{x}' for x in steps]  # noqa: E731
    five = ('p1/4)', 'p1/5)', 'p1/5)a)', 'p1/5)b)', 'p1/5)c)', 'p1/5)d)', 'p1/5)e)', 'p1/6)')
    for step, mark, refs in (
            ('regroup', '<regroup-action>create', many('23.2.2.2', *five)), ('remove', '<regroup-action>remove', many('23.2.2.3', *five)),
            ('alert', 'adhoc-alert-ind', many('16.2A.2.1', *[f'p1/{i})' for i in (4, 5, 6, 7, 9, 10, 11, 12)])),
            ('bind', 'fa-group-binding-req', many('22.4.2.2.2', *[f'p1/{i})' for i in (5, 6, 7, 9, 10, 11, 12, 13, 14, 15)])),
            ('discovery', 'msf-disc-req', many('10.2.1.3.3', 'p1/4)b)', *[f'p1/{i})' for i in range(8, 15)]))):
        accepted(t, r, step, req(*refs))
        got = [m for m in sent if mark in m['body']]
        t.check(step, 'passed on to the controlling server, for its user', req(*refs), bool(got) and psi(got[0]) and
                user('probe-a') in (element(got[0], 'mcdata-calling-user-id') or ''), 'MESSAGE', [m['line'] for m in got] or 'none')
    refused(t, r, 'unknown', 403, 163, req('23.2.2.3/p1/6)'))
    note = [m for m in back if '<regroup-action>create' in m['body']]
    t.check('regroup', 'one MESSAGE to each participating server with its users', req(*many('23.2.3.1', 'p1/6)'), '23.2.2.4/p1/2)'),
            len(note) == 2 and all('users-for-regroup' in m['body'] for m in note), 2, [m['body'][-400:] for m in note])
    got = [m for m in r.incoming('B', 'MESSAGE') if '<regroup-action>create' in m['body']]
    t.check('regroup', 'the user is told, without <users-for-regroup>', req('23.2.2.4/p1/3)e)'), len(got) == 1 and 'users-for-regroup' not in got[0]['body'],
            1, len(got))
    accepted(t, r, 'to regroup', req('23.2.2.4/p1/3)h)'))
    t.check('to regroup', 'an SDS to the regroup reaches the member', req('23.2.2.4/p1/3)h)'), any('group-sds' in m['body'] for m in told(r, 'B', 'MESSAGE')),
            'the SDS', len(told(r, 'B', 'MESSAGE')))
    got = [m for m in r.incoming('B', 'MESSAGE') if 'adhoc-alert-ind' in m['body']]
    t.check('alert', 'the participant is told', req('16.2A.2.1/p1/12)'), bool(got), 'MESSAGE', len(got))
    got = [m for m in back if 'msf-disc-res' in m['body']]
    t.check('discovery', 'the answer comes to the participating server and the client', req('10.2.1.3.3/p3', '10.2.1.3.3/p4/1)', '10.2.1.3.4/p1/7)e)'),
            bool(got) and any('msf-disc-res' in m['body'] for m in r.incoming('A', 'MESSAGE')), 'msf-disc-res', len(got))
    accepted(t, r, 'discovery one', req('10.2.1.3.3/p1/4)a)'))
    t.check('discovery one', 'without a group: also passed on and answered', req('10.2.1.3.3/p1/4)a)', '10.2.1.3.4/p1/7)f)'), len(got) == 2 and all(map(psi, got)), 2, len(got))
    replies = [a['status'] for cap in hops(t).values() for m in got for a in answers(cap, m)]
    t.check('discovery', 'the controlling server is answered 200 (OK)', req('10.2.1.3.3/p4/2)'), bool(replies) and set(replies) == {200}, 200, replies)
    refused(t, r, 'psi unknown', 404, 142, req('10.2.4.3.1/p1/4)'))
    t.check('psi', 'the FD request goes to the server <mcdata-controller-psi> names', req('10.2.4.3.1/p1/4)'), any('one-to-one-fd' in m['body'] for m in sent), 'MESSAGE',
            len([m for m in sent if 'one-to-one-fd' in m['body']]))
    accepted(t, r, 'deferred', req('11.3.3.2/p2/2)'))
    t.check('deferred', 'the list comes from the controlling server', req('11.3.3.2/p2/2)'), any(s is not None and s.type == 0x0C for s in map(
        signalling, r.incoming('A', 'MESSAGE'))), 'DEFERRED DATA RESPONSE', len(r.incoming('A', 'MESSAGE')))


@case('MD.split.9', 'Subscriptions passed on: group dynamic data, conference events, another user, each refreshed and ended')
def _(t):
    again = lambda n, of, event, expires, accept: S.subscribe(n, event, None, dialog=of, expires=expires, accept=accept)  # noqa: E731
    pidf, conf = 'application/pidf+xml', 'application/conference-info+xml'
    r = t.run(uas(A=agent('probe-a', affiliate=OPEN), B=agent('probe-b', affiliate=OPEN)), [
        watch('gdd', target=group('data-open'), bodies=[group_filter('data-open')]), S.wait(1),
        again('gdd again', 'gdd', 'presence', FOREVER, pidf), S.wait(0.5), again('gdd end', 'gdd', 'presence', '0', pidf), S.wait(0.7),
        watch('no member', target=group('data-closed'), bodies=[group_filter('data-closed')]),
        D.invite('inv', 'group-sds-session', group_='data-open'), S.wait(1),
        S.subscribe('conf', 'conference', '{{target:inv}}', [[INFO, info(mcdata_request_uri=group('data-open'))]], accept=conf), S.wait(1),
        again('conf again', 'conf', 'conference', '600', conf), S.wait(0.5), again('conf end', 'conf', 'conference', '0', conf), S.wait(0.7),
        S.bye('bye', 'inv'), S.wait(0.5),
        watch('other', target=user('probe-b')), S.wait(1), again('other again', 'other', 'presence', FOREVER, pidf), S.wait(0.5),
        again('other end', 'other', 'presence', '0', pidf), S.wait(0.7)])
    out = [m for cap in hops(t).values() for m in between(cap, 'SUBSCRIBE', True)]
    refs = dict(gdd=['8.3.3.8/p2/1)', '8.3.3.8/p2/2)', '8.3.3.8/p2/4)', '8.3.3.8/p2/4)a)', '8.3.3.8/p2/4)b)', '8.3.3.8/p2/4)c)', '8.3.3.8/p2/4)c)A)', '8.3.3.8/p2/4)c)B)', '8.3.3.8/p2/4)d)', '8.3.3.8/p2+2/4)', '8.3.3.8/p3'],
                conf=['25.3/p2/3)', '25.3/p2/4)', '25.3/p2/5)', '25.3/p2/7)', '25.3/p3/1)', '25.3/p3/2)', '25.3/p3/3)', '25.3/p4/2)', '25.3/p4/3)'],
                other=['8.3.2.10/p3', '8.3.2.10/p2/3)d)'])
    refused(t, r, 'no member', 403, None, req('8.3.3.8/p2/3)'))
    for name, content, mark in (('gdd', pidf, group('data-open')), ('conf', conf, group('data-open')), ('other', pidf, user('probe-b'))):
        for step in (name, name + ' again', name + ' end'):
            accepted(t, r, step, req(*refs[name]))
        event = 'conference' if name == 'conf' else 'presence'
        got = [m for m in out if (header(m, 'event') or '').startswith(event) and element(m, 'mcdata-request-uri') == mark]
        t.check(name, 'passed on with the subscriber and the group or user', req(*refs[name]),
                bool(got) and element(got[0], 'mcdata-calling-user-id') == user('probe-a'), user('probe-a'), [m['line'] for m in got] or 'none')
        told_ = [header(m, 'subscription-state') for m in r.in_dialog(name, 'A') if m['dir'] == 'in' and m['method'] == 'NOTIFY']
        if name == 'conf':
            routes = [header(m, 'record-route') or '' for m in got]
            t.check(name, 'Record-Route with the participating server\'s address in the SUBSCRIBE passed on', req('25.3/p2/6)'),
                    bool(routes) and all('mcdata-part' in x for x in routes[:1]), 'sip:mcdata-part-1...;lr', routes)
            replies = [a['status'] for cap in hops(t).values() for m in between(cap, 'NOTIFY', False) if 'conference-info' in m['body'] for a in answers(cap, m)]
            t.check(name, 'the client\'s answer to a NOTIFY goes back', req('25.3/p5/1)', '25.3/p5/3)'), bool(replies) and set(replies) == {200}, 200, replies)
        t.check(name, 'its NOTIFYs come back, the last one terminated', req(refs[name][-1] if name != 'other' else refs[name][0]),
                len(told_) >= 3 and 'active' in told_[0] and 'terminated' in told_[-1], 'active ... terminated', told_)


@case('MD.split.10', 'A location configuration and a request for a user of the other participating server (MS-MGT-8)')
def _(t):
    ask = '<Request RequestId="probe-1" refresh="true"/>'
    report = ('<Report ReportType="NonEmergency"><CurrentLocation><CurrentCoordinate><longitude type="Normal"><threebytes>93206</threebytes></longitude>'
              '<latitude type="Normal"><threebytes>4473924</threebytes></latitude></CurrentCoordinate></CurrentLocation></Report>')
    r = t.run(uas(A='probe-a', B='probe-b'), [configuration('configure', 'probe-b', 'probe-c'), S.wait(1.5), location('request', ask, 'probe-b'), S.wait(1.5),
        own_report('b reports', report, 'B'), S.wait(1), location('stored', ask.replace('probe-1" refresh="true', 'probe-2'), 'probe-b'), S.wait(1.5)])
    p, q = '17.2.2B/p1/', '17.2.3.3/p1/'
    accepted(t, r, 'configure', req(p + '2)', p + '3)'))
    t.check('configure', 'the configuration reaches the user of the other server', req(p + '2)', p + '3)', p + '4)i)', p + '4)ii)'),
            bool(located(r, 'B', 'Configuration')), 'Configuration', len(r.incoming('B', 'MESSAGE')))
    accepted(t, r, 'request', req(q + '2)', q + '3)'))
    t.check('request', 'the user of the other server is asked for its location', req(q + '2)', q + '3)', q + '4)i)', q + '4)ii)'),
            bool(located(r, 'B', 'Request')), 'Request', len(r.incoming('B', 'MESSAGE')))
    accepted(t, r, 'b reports', req(q + '4)v)'))
    accepted(t, r, 'stored', req(q + '4)v)'))
    p2 = hops(t)['mcdata-part-2']
    got = [m for m in by_server(p2, 'MESSAGE') if '<Report' in m['body'] and 'probe-2' in m['body']]
    t.check('stored', 'a report known already goes to the PSI of the asking user\'s server', req(*[q + x for x in ('4)v)', '4)v)A)', '4)v)B)', '4)v)C)', '4)v)D)', '4)v)E)')]),
            bool(got) and 'sip:mcdata@' in got[0]['line'] and 'CurrentLocation' in got[0]['body'] and 'mcdata-reporting-uri' in got[0]['body'], 'MESSAGE', [m['line'] for m in got])
    got = located(r, 'A', 'Report')
    t.check('stored', 'and from there to the user', req('17.2.4.2/p2'), any('probe-2' in x for x in got), 'Report probe-2', [x[-300:] for x in got])
    copy_ = [m for m in between(hops(t)['mcdata-part-1'], 'MESSAGE') if '<Configuration' in m['body']]
    m, b = copy_[0] if copy_ else None, '17.2.2A/p1/7)b)'
    t.check('configure', "a copy goes to the PSI of the user's server", req(b, b + 'i)', b + 'iv)'), bool(m) and m['line'].split()[1].startswith('sip:mcdata@') and 'mcdata-part-2' in str(headers(m, 'route')), 'sip:mcdata@', m and (m['line'], headers(m, 'route')))
    t.check('configure', 'its resource list has only that user, <mcdata-calling-user-id> is the asking user', req(b + 'ii)', b + 'iii)'), bool(m) and re.findall('uri="([^"]+)"', part(m, LISTS) or '') == [user('probe-b')]
            and element(m, 'mcdata-calling-user-id') == user('probe-a'), user('probe-b'), m and (part(m, LISTS), element(m, 'mcdata-calling-user-id')))
    mine = [m for m in to_client(p2, 'MESSAGE') if '<Configuration' in m['body']]
    t.check('configure', 'P-Asserted-Identity the PSI in the configuration to the client', req('17.2.2/p1/6)'), bool(mine) and all(map(psi, mine)), 'the PSI', len(mine))


def every(refs, clause, *steps):
    return [f'{clause}/{x}' for x in steps] + list(refs)


def by_server(cap, method):
    """The requests a participating server itself sent (its Via on top), to the SIP core or to the controlling server."""
    out, seen = [], set()
    for m in cap:
        if m['request'] and m['method'] == method and 'mcdata-part' in (header(m, 'via') or '').split(',')[0] and (m['call_id'], header(m, 'cseq')) not in seen:
            seen.add((m['call_id'], header(m, 'cseq')))
            out.append(m)
    return out


def squeeze(xml):
    return re.sub(r'\s+', '', xml or '')


def local(uri):
    """The user part of an MCData ID, without ".mcdata": that of the public user identity in this lab."""
    return re.sub(r'^sip:|(\.mcdata)?@.*$', '', uri or '-')


def to_client(cap, method):
    return [m for m in by_server(cap, method) if 'sip:mcdata@' not in (header(m, 'to') or '')]


def told_client(t, r, step, refs, cap):
    """The final response of the participating server to a client's request asserts the server's PSI."""
    m = r.final(step)
    got = [a for a in cap if m and not a['request'] and a['call_id'] == m['call_id'] and a['status'] == m['status'] and header(a, 'cseq') == header(m, 'cseq')]
    t.check(step, 'P-Asserted-Identity the PSI in the answer to the client', req(*refs), all(psi(a) for a in got) if got else 'unchecked', 'the PSI',
            [header(a, 'p-asserted-identity') for a in got])


@case('MD.split.11', 'The invited side of every kind of communication over the media plane (MS-SDS-11, 12, MS-PAI, MS-FD-18)')
def _(t):
    adhoc = dict(lists=[user('probe-b')])
    r = t.run(uas(A=agent('probe-a', affiliate=OPEN), B=agent('probe-b', affiliate=OPEN)), [
        S.rules('B', dict(method='INVITE', status=200, match='ipconn', sdp=True, sdp_options=TUNNEL, connect=False)),
        D.invite('sds', 'one-to-one-sds', to='probe-b'), S.wait(0.3), D.msrp_sds('send', 'sds'), S.wait(1.5),
        D.invite('session', 'one-to-one-sds-session', to='probe-b'), S.wait(1), S.bye('bye 1', 'session'), S.wait(0.5),
        fdi('fd', 'probe-b'), S.wait(1.2), S.bye('bye 2', 'fd'), S.wait(0.5), tunnel('ipconn', 'probe-b'), S.wait(1), S.bye('bye 3', 'ipconn'), S.wait(0.5),
        D.invite('adhoc', 'adhoc-group-sds-session', **adhoc), S.wait(1), S.bye('bye 4', 'adhoc'), S.wait(0.5),
        fdi('adhoc fd', session='adhoc-group-fd-session', **adhoc), S.wait(1.5), S.bye('bye 5', 'adhoc fd'), S.wait(0.5),
        S.rules('B', dict(method='INVITE', status=480, match='adhoc-group-fd-session', times=1)), fdi('adhoc refused', session='adhoc-group-fd-session', **adhoc), S.wait(1.5)])
    caps = hops(t)
    a, t4 = '24.3.2.1.2', '9.2.3.3.4/p2/'
    kinds = (('sds', 'one-to-one-sds', 'sds', [t4 + x for x in ('5)a)', '5)b)', '5)c)')], [t4 + '4)#2'], '9.2.3.3.4/p1/12)'),
             ('session', 'one-to-one-sds-session', 'sds', [f'9.2.4.3.4/p2/5){x})' for x in 'abc'], ['9.2.4.3.4/p2/4)#2'], '9.2.4.3.4/p1/12)'),
             ('fd', 'one-to-one-fd', 'fd', [f'10.2.5.3.4/p2/5){x})' for x in 'abc'], ['10.2.5.3.4/p2/4)#2'], '10.2.5.3.4/p1/12)'),
             ('ipconn', 'one-to-one-ipconn', 'ipconn', [f'20.3.2/p2/4){x})' for x in 'abc'], ['20.3.2/p2/3)#2'], '20.3.2/p1/12)'),
             ('adhoc', 'adhoc-group-sds-session', 'sds', [f'{a}/p2/5){x})' for x in 'abef'], [a + '/p2/4)#2'], a + '/p1+2/12)'),
             ('adhoc fd', 'adhoc-group-fd-session', 'fd', [f'{a}/p2/5){x})' for x in 'cdef'], [a + '/p2/4)#2'], a + '/p1+2/12)'))
    for step, kind, tag, contact_refs, timer_refs, onward_ref in kinds:
        accepted(t, r, step, req(*contact_refs))
        asked = [m for cap in caps.values() for m in between(cap, 'INVITE', False) if kind + '<' in m['body']]
        ok = [x for cap in caps.values() for m in asked for x in answers(cap, m) if x['status'] == 200]
        contact = header(ok[0], 'contact') if ok else ''
        want = ['mcdata-session=', f'mcdata.{tag}', f'icsi.mcdata.{tag}'] + (['isfocus'] if step.startswith('adhoc') else [])
        t.check(step, 'the Contact of the 200 (OK) to the controlling server', req(*contact_refs), all(x in contact for x in want), want, contact or 'no answer')
        timer = header(ok[0], 'session-expires') if ok else ''
        t.check(step, 'refresher "uas" when the INVITE names none', req(*timer_refs), 'refresher=uas' in (timer or '') if ok and 'refresher' not in (
            header(asked[0], 'session-expires') or '') else 'unchecked', 'uas', (timer, header(asked[0], 'session-expires') if asked else None))
        got = [m for m in to_client(caps['mcdata-part-2'], 'INVITE') if kind + '<' in m['body']]
        t.check(step, 'P-Asserted-Identity the PSI in the INVITE to the client', req(onward_ref), bool(got) and all(map(psi, got)), 'the PSI',
                [header(m, 'p-asserted-identity') for m in got])
        got = [x for cap in caps.values() for m in between(cap, 'INVITE', True) if kind + '<' in m['body'] for x in answers(cap, m)]
        refs = ['6.3.7.1.23/p2/4)'] + (['20.4.1/p2/10)'] if step == 'ipconn' else [])
        got = got if step != 'ipconn' else asked
        t.check(step, 'and in what the controlling server sends', req(*refs), bool(got) and all(map(psi, got)), 'the PSI', [header(m, 'p-asserted-identity') for m in got])
    at = (r.sent('adhoc fd') or {}).get('time', float('inf'))
    notes = [(s.notification, element(m, 'mcdata-calling-group-id')) for m in told(r, 'A', 'MESSAGE') for s in [signalling(m)] if m['time'] >= at and s is not None and s.type == 0x06]
    t.check('adhoc fd', 'an FD NOTIFICATION for the acceptance and one for the rejection, naming the group', req(
        a + '/p2/11)', a + '/p4/4)', a + '/p5/1)', '12.2.2.3/p4/4)'), [x[0] for x in notes] == ['FILE DOWNLOAD REQUEST ACCEPTED', 'FILE DOWNLOAD REQUEST REJECTED']
        and all(x[1] for x in notes), 'accepted, rejected, with <mcdata-calling-group-id>', notes)
    for ref_, cap in (('13.2.2.2.3.1/p1/3)', [m for m in by_server(caps['mcdata-part-1'], 'BYE')]), ('13.2.2.2.3.2/p1/2)', to_client(caps['mcdata-part-2'], 'BYE'))):
        t.check('bye 1', 'P-Asserted-Identity the PSI in the BYE passed on', req(ref_), bool(cap) and all(map(psi, cap)), 'the PSI', [header(m, 'p-asserted-identity') for m in cap])
    got = [a2['status'] for m in between(caps['mcdata-part-2'], 'BYE', False) for a2 in answers(caps['mcdata-part-2'], m)]
    t.check('bye 1', 'the BYE of the controlling server is answered 200 (OK)', req('13.2.2.2.3.2/p2/1)'), bool(got) and set(got) == {200}, 200, got)


@case('MD.split.12', 'Alerts, ad hoc alerts and bindings passed on: aliases, criteria, a refusal, asserted identities (MS-EMA-2, MS-MGT-7, 9, MS-PAI)')
def _(t):
    one, g, desk = ['data-one'], '{{xml:receipt:mcdata-calling-group-id}}', 'probe-desk.fa'
    crit = f'affiliated:{group("data-one")}'
    binding = lambda n: D.message(n, [[INFO, info('fa-group-binding-req', binding_ind=True, mcdata_client_id='{{client_id}}', binding_fa_uri=group(desk),  # noqa: E731
                                                functional_alias_uri=group(desk))], [LISTS, S.lists([group('data-one')])]], kind='')
    r = t.run(uas(A=agent('probe-a', affiliate=one), B=agent('probe-b', affiliate=one), C='probe-c'), [
        watch('sub', ua='C'), S.wait(0.5), alert('not affiliated', 'data-open', ua='C'), S.wait(1), alert('off', 'data-open', on=False, ua='C'), S.wait(0.5),
        alert('alert', 'data-one'), S.wait(1), alert('alert off', 'data-one', on=False), S.wait(0.7),
        adhoc_alert('inactive', criteria=crit, alias=desk), S.expect('receipt', 'MESSAGE', ua='A', timeout=4, match='adhoc-alert-ind-rcvd'), S.wait(0.5),
        binding('bind inactive'), adhoc_alert('modify inactive', criteria=crit, modify=True, group_=g, alias=desk), S.wait(0.7), activate('on', [desk]), S.wait(0.7),
        adhoc_alert('modify', criteria=crit, modify=True, group_=g, alias=desk), S.wait(0.7),
        adhoc_alert('modify unknown', criteria=crit, modify=True, group_=group('no-alert')), adhoc_alert('adhoc off', on=False, group_=g), S.wait(0.7),
        adhoc_alert('active', criteria=crit, alias=desk), S.expect('receipt 2', 'MESSAGE', ua='A', timeout=4, match='adhoc-alert-ind-rcvd'), S.wait(0.5),
        adhoc_alert('adhoc off 2', on=False, group_='{{xml:receipt 2:mcdata-calling-group-id}}'), binding('bind active'), S.wait(0.5),
        activate('fa off', [], expires='0'), S.wait(0.7)])
    caps = hops(t)
    p1, p2 = caps['mcdata-part-1'], caps['mcdata-part-2']
    sent = sorted(between(p1, 'MESSAGE', True), key=lambda m: m['time'])
    alias = lambda ms: [element(m, 'functional-alias-URI') for m in ms]  # noqa: E731
    for step, refs, got in (
            ('active', ['16.2A.2.1/p1/8)', '16.2A.2.1/p1/8)#2'], [m for m in sent if element(m, 'adhoc-alert-ind') == 'true' and 'modification' not in m['body']]),
            ('modify', ['16.2A.2.5/p1/10)', '16.2A.2.5/p1/10)#2'], [m for m in sent if 'criteria-modification' in m['body']][:2]),
            ('bind active', ['22.4.2.2.2/p1/8)', '22.4.2.2.2/p1/8)#2'], [m for m in sent if 'fa-group-binding-req' in m['body']])):
        accepted(t, r, step, req(*refs))
        t.check(step, 'the alias goes to the controlling server only while it is active', req(*refs), alias(got) == [None, group(desk)], [None, group(desk)], alias(got))
    refs = [f'16.2A.2.5/p1/{i})' for i in (4, 6, 7, 8, 11, 12, 13, 14)]
    got = [m for m in sent if 'criteria-modification' in m['body']]
    t.check('modify', 'passed on for its user with the criteria and the location', req(*refs), bool(got) and psi(got[0]) and crit in got[0]['body'] and LOCATION in got[0]['body']
            and element(got[0], 'mcdata-calling-user-id') == user('probe-a'), 'MESSAGE', [m['body'][:600] for m in got[:1]])
    refused(t, r, 'modify unknown', 404, None, req('16.2A.2.5/p3'))
    for step, refs in (('alert', ['16.2.2.1/p2/1)a)']), ('active', ['16.2A.2.1/p2/1)a)']), ('modify', ['16.2A.2.5/p2/1)a)'])):
        told_client(t, r, step, refs, p1)
    for mark, no, server_refs, control_refs in (('<alert-ind', 'adhoc-alert', ['16.2.2.3/p1/4)d)'], ['6.3.7.1.2/p3/5)']), ('adhoc-alert-ind', '-rcvd', ['16.2A.2.3/p1/4)d)'], []),
                                                ('<alert-ind-rcvd', 'adhoc-alert', [], ['6.3.7.1.5/p3/5)'])):
        mine = [m for m in to_client(p2, 'MESSAGE') + to_client(p1, 'MESSAGE') if mark in m['body'] and no not in m['body']]
        theirs = [m for cap in caps.values() for m in between(cap, 'MESSAGE', False) if mark in m['body'] and no not in m['body']]
        for refs, got, who in ((server_refs, mine, 'participating'), (control_refs, theirs, 'controlling')):
            if refs:
                t.check('alert', f'P-Asserted-Identity the PSI in the {who} server\'s MESSAGE', req(*refs), bool(got) and all(map(psi, got)), 'the PSI', [m['line'] for m in got if not psi(m)] or len(got))
    # the controlling server's ad hoc alert and receipt at the participating servers: found by <mcdata-request-uri>, copied
    for c, mark, no, n in (('16.2A.2.2/p2/', '<adhoc-alert-ind>', 'rcvd', '4)'), ('16.2A.2.3/p1/', '<adhoc-alert-ind-rcvd>', '<none>', '4)c)')):
        pairs = [(m, next((x for x in to_client(cap, 'MESSAGE') if x['time'] >= m['time'] and mark in x['body']
                           and element(x, 'mcdata-request-uri') == element(m, 'mcdata-request-uri')), None))
                 for cap in (p1, p2) for m in between(cap, 'MESSAGE', False) if mark in m['body'] and no not in m['body']]
        users = [(element(m, 'mcdata-request-uri'), x and header(x, 'to')) for m, x in pairs]
        t.check('active', 'sent to the client of the MCData ID in <mcdata-request-uri>', req(c + '2)'), bool(pairs) and all(
            to and local(who) in to for who, to in users), 'the user of the MCData ID', users)
        same = [x is not None and squeeze(part(m, INFO)) == squeeze(part(x, INFO)) for m, x in pairs]
        t.check('active', 'the MCData-Info goes on as received', req(c + n), bool(pairs) and all(same), 'the same body',
                [(part(m, INFO), x and part(x, INFO)) for (m, x), ok in zip(pairs, same) if not ok][:1] or len(pairs))
    accepted(t, r, 'not affiliated', req('8.3.2.13/p2/1)'))
    since = (r.sent('not affiliated') or {}).get('time', float('inf'))
    lists = [groups_of(m) for m in notified(r, 'C') if m['time'] >= since]
    t.check('not affiliated', 'the accepted alert affiliates the user, who is notified', req('8.3.2.13/p2/1)', '8.3.2.13/p2/2)'), ['data-open'] in lists, ['data-open'], lists)


@case('MD.split.13', 'A regroup of users and the end of regroups across the servers (MS-MGT-6, MS-PAI)')
def _(t):
    r = t.run(uas(A=agent('probe-a', affiliate=['data-one']), B=agent('probe-b', affiliate=['data-one']), C=agent('probe-c', affiliate=OPEN)), [
        regroup('users', 'regroup-u', users=['probe-a', 'probe-b', 'probe-c'], preconfigured='data-field'), S.wait(1.5),
        D.sds('to users', group_='regroup-u'), S.wait(1), regroup('end', 'regroup-u', action='remove'), S.wait(1.5),
        regroup('groups', 'regroup-g', ['data-one'], preconfigured='data-field'), S.wait(1), regroup('end groups', 'regroup-g', action='remove'), S.wait(1.5)])
    caps = hops(t)
    p1, p2 = caps['mcdata-part-1'], caps['mcdata-part-2']
    sent, back = between(p1, 'MESSAGE', True), [m for cap in caps.values() for m in between(cap, 'MESSAGE', False)]
    u = group('regroup-u')
    of = lambda ms, action, uri=u: [m for m in ms if f'<regroup-action>{action}' in m['body'] and uri in m['body']]  # noqa: E731
    ask, tell, gone = of(sent, 'create'), of(back, 'create'), of(back, 'remove')
    refs = every([], '23.3.2.2', 'p1/4)', 'p1/5)', *[f'p1/5){x})' for x in 'abcde'], 'p1/6)')
    accepted(t, r, 'users', req(*refs))
    t.check('users', 'passed on to the controlling server, for its user', req(*refs), len(ask) == 1 and psi(ask[0]) and 'g.3gpp.mcdata' in (header(ask[0], 'accept-contact') or '')
            and element(ask[0], 'mcdata-calling-user-id') == user('probe-a') and 'users-for-regroup' in ask[0]['body'], 'MESSAGE', [m['body'][:500] for m in ask])
    served = lambda m: sorted(re.findall(r'<user>(?:sip:)?([\w-]+)', m['body']))  # noqa: E731
    refs = every([], '23.3.3.1', 'p1/4)', *[f'p1/5){x})' for x in 'abcdefgh'])
    t.check('users', 'one MESSAGE to each participating server with the users it serves', req(*refs), sorted(map(served, tell)) == [['probe-a', 'probe-c'], ['probe-b']] and all(
        psi(m) and 'g.3gpp.mcdata' in (header(m, 'accept-contact') or '') and 'probe-a' in (element(m, 'mcdata-calling-user-id') or 'probe-a') for m in tell), '[a, c], [b]',
        [(served(m), psi(m)) for m in tell])
    refs = every([], '23.2.3.2', 'p1/5)', *[f'p1/5){x})' for x in 'abcdefgh'])
    accepted(t, r, 'end', req(*refs))
    t.check('end', 'its end likewise', req(*refs), sorted(map(served, gone)) == [['probe-a', 'probe-c'], ['probe-b']] and all(map(psi, gone)), '[a, c], [b]', [(served(m), psi(m)) for m in gone])
    for step, ref_, asked in (('users', '23.3.2.4/p1/2)', tell), ('end', '23.2.2.5/p1/2)', gone)):
        got = [a['status'] for cap in caps.values() for m in asked for a in answers(cap, m)]
        t.check(step, 'the participating servers answer 200 (OK)', req(ref_), bool(got) and set(got) == {200}, 200, got)
    for step, action, uri, ref_ in (('users', 'create', u, '23.3.2.4/p1/3)f)'), ('end', 'remove', u, '23.2.2.5/p1/3)f)'), ('groups', 'create', group('regroup-g'), '23.2.2.4/p1/3)f)')):
        got = of(to_client(p1, 'MESSAGE') + to_client(p2, 'MESSAGE'), action, uri)
        t.check(step, 'P-Asserted-Identity the PSI in the MESSAGE to each client', req(ref_), bool(got) and all(map(psi, got)), 'the PSI', [m['line'] for m in got if not psi(m)] or len(got))
    told_client(t, r, 'users', ['23.3.2.2/p3/3)'], p1)
    told_client(t, r, 'end groups', ['23.2.2.3/p2/3)'], p1)
    t.check('to users', 'an SDS to the regroup reaches the users of both servers', req('23.3.2.4/p1/3)h)'), all(
        any('group-sds' in m['body'] for m in told(r, x, 'MESSAGE')) for x in 'BC'), 'B and C', [len(told(r, x, 'MESSAGE')) for x in 'BC'])


@case('MD.split.14', 'Dialogs across the servers: priority, a rejoin, an invitee that logged off (MS-EMA-11, 13, MS-SES-15, MS-PAI)')
def _(t):
    conf = 'application/conference-info+xml'
    r = t.run(uas(A=agent('probe-a', affiliate=OPEN), B=agent('probe-b', affiliate=OPEN), C=agent('probe-c', affiliate=OPEN)), [
        D.invite('session', 'adhoc-group-sds-session', lists=[user('probe-b')]), heard('session'), S.wait(1), S.reinvite('up', 'session', parts=[
            [INFO, info('adhoc-group-sds-session', mcdata_client_id='{{client_id}}')], [LISTS, S.lists([user('probe-c') + ';method=INVITE'])]]), S.wait(1),
        S.subscribe('conf', 'conference', '{{target:session}}', [[INFO, info(mcdata_request_uri='{{xml:session in:mcdata-calling-group-id}}')]], accept=conf), S.wait(0.7),
        S.bye('left', 'session in', ua='B'), S.wait(1),
        D.invite('back', 'adhoc-group-sds-session', uri='{{target:session in}}', ua='B', info_=dict(mcdata_request_uri='{{xml:session in:mcdata-calling-group-id}}')), S.wait(1.5),
        S.bye('end', 'session'), S.wait(1),
        D.invite('one', 'one-to-one-sds-session', to='probe-b'), heard('one'), S.wait(1), change('one up', 'one', 'one-to-one-sds-session', emergency_ind=True), S.wait(1),
        settings('log-off', expires='0', body=False, etag='{{etag}}', ua='B'), S.wait(0.7), change('one down', 'one', 'one-to-one-sds-session', emergency_ind=False), S.wait(1.5)])
    caps = hops(t)
    p1, p2 = caps['mcdata-part-1'], caps['mcdata-part-2']
    accepted(t, r, 'up', req('24.3.5.1.1/p2/5)'))
    told_client(t, r, 'up', ['24.3.5.1.1/p2/5)'], p1)
    m = r.final('up')
    t.check('up', 'Supported tdialog and norefersub in the 200 (OK)', req('24.3.5.1.1/p2/6)', '24.3.5.1.1/p2/7)'), bool(m) and all(x in ' '.join(
        h for h in [header(m, 'supported') or '']) for x in ('tdialog', 'norefersub')), 'tdialog, norefersub', m and header(m, 'supported'))
    accepted(t, r, 'one up', req('6.3.7.1.18/p3/4)'))
    told_client(t, r, 'one up', ['6.3.7.1.18/p3/4)'], p1)
    again = [m for m in between(p2, 'INVITE', False) if 'one-to-one-sds-session' in m['body'] and 'tag=' in (header(m, 'to') or '')]
    got = [(a['status'], psi(a)) for m in again for a in answers(p2, m)]
    t.check('one up', 'the answer of the invited side asserts the PSI', req('6.3.7.1.15/p3/2)'), (200, True) in got, (200, True), got)
    t.check('one down', 'the re-INVITE for a user no longer bound is answered 404', req('6.3.7.1.15/p2/3)'), bool(got) and got[-1][0] == 404, 404, got)
    accepted(t, r, 'back', req('24.3.4.1.1/p1'))
    got = [m['line'] for m in between(p2, 'INVITE', True) if 'adhoc-group-sds-session' in m['body']]
    t.check('back', 'the rejoin goes to the session identity', req('24.3.4.1.1/p1'), bool(got) and 'mcdata-session=' in got[-1], 'mcdata-session', got)
    since = (r.sent('back') or {}).get('time', float('inf'))
    until = (r.sent('end') or {}).get('time', float('inf'))
    got = [m for m in r.in_dialog('conf', 'A') if m['dir'] == 'in' and m['method'] == 'NOTIFY' and since <= m['time'] <= until and 'probe-b' in m['body']]
    t.check('back', 'the subscriber of the conference state is told of it', req('24.4.4.1.1/p1/10)', '24.4.4.1.1/p1/11)'), bool(got), 'NOTIFY with probe-b', len(got))


@case('MD.split.15', 'Pre-established sessions: the INVITE to the controlling server, a re-INVITE from it, an operator\'s release (MS-SDS-14, MS-COM-15, MS-SES-13)')
def _(t):
    def command():
        subprocess.run(t.lab.cli + ['exec', '-T', 'mcdata-part-1', 'sh', '-c', 'echo "pre-session-release all" > /run/mcx/control'], capture_output=True, timeout=20, check=False)
    timer = threading.Timer(9, command)
    timer.start()
    r = t.run(uas(A=agent('probe-a', affiliate=OPEN), B=agent('probe-b', affiliate=OPEN)), [
        pre_invite('pre'), S.wait(0.5), pre_refer('go', 'pre', user('probe-b'), 'one-to-one-sds-session', offer=True), S.expect('in', 'INVITE', ua='B', timeout=5), S.wait(1),
        change('up', 'in', 'one-to-one-sds-session', ua='B', emergency_ind=True), S.wait(1), change('down', 'in', 'one-to-one-sds-session', ua='B', emergency_ind=False), S.wait(8)])
    timer.join()
    accepted(t, r, 'go', req('9.2.5.1.1/p2/5)'))
    p1 = hops(t)['mcdata-part-1']
    got = [header(m, 'contact') or '' for m in between(p1, 'INVITE', True)]
    t.check('go', 'the SDS tag and ICSI in the Contact of the INVITE to the controlling server', req('9.2.5.1.1/p2/5)'), bool(got) and 'g.3gpp.mcdata.sds' in got[0] and 'icsi.mcdata.sds' in got[0],
            'both', got)
    for step in ('up', 'down'):
        accepted(t, r, step, req('9.2.5.2.2.4/p1'))
    got = [element(m, 'emergency-ind') for m in r.incoming('A', 'INVITE') if element(m, 'emergency-ind')]
    t.check('up', 'both re-INVITEs of the controlling server reach the client in its session', req('9.2.5.2.2.4/p1'), got == ['true', 'false'], ['true', 'false'], got)
    first, last_ = between(p1, 'BYE', True), to_client(p1, 'BYE')
    t.check('pre', 'the communication is left before the session is released', req('18.3.3.2.2/p1/1)', '18.3.3.2.2/p1/1)#2'), bool(first) and bool(last_) and first[0]['time'] <= last_[0]['time'],
            'BYE to the controlling server, then to the client', (len(first), len(last_), last_[0]['time'] - first[0]['time'] if first and last_ else None))


@case('MD.split.16', 'The states of an affiliation at the participating server; the end of an alias (MS-MGT-2, 5)')
def _(t):
    r = t.run(uas(A='probe-a', B='probe-b'), [
        watch('sub'), S.wait(0.7), D.affiliate('on', OPEN), S.wait(1.5), D.affiliate('other', ['data-one']), S.wait(1.5), D.affiliate('off', [], expires='0'), S.wait(1.5),
        watch('fa', request_type='functional-alias-status-determination'), S.wait(0.5), activate('desk', ['probe-desk.fa']), S.wait(1), activate('desk off', [], expires='0'), S.wait(1.5)])
    states = {}
    for m in notified(r, 'A'):
        for tag in re.findall(r'<(?:[\w.-]+:)?affiliation\b[^>]*>', m['body']):
            g, s = re.search(r'group="sip:([^"@]+)', tag), re.search(r'status="([^"]+)', tag)
            if g and s and states.setdefault(g[1], [None])[-1] != s[1]:
                states[g[1]].append(s[1])
    want = {'data-open': [None, 'affiliating', 'affiliated', 'deaffiliating'], 'data-one': [None, 'affiliating', 'affiliated', 'deaffiliating']}
    p = '8.3.2.3/p2/1'
    for step in ('on', 'other', 'off'):
        accepted(t, r, step, req('8.3.2.2/p4/2)'))
    t.check('on', 'affiliating, then affiliated when the controlling server has accepted; deaffiliating before the end', req(
        '8.3.2.2/p4/2)', p + '4)a)ii)B)', p + '4)a)ii)B)-1', p + '4)a)iii)+2B)', p + '5)a)ii)'), states == want, want, states)
    ids = [re.search(r'<(?:\w+:)?p-id>([^<]+)', m['body']) for m in notified(r, 'A')]
    t.check('on', 'the p-id of the PUBLISH in the NOTIFY', req('8.3.2.2/p4/4)', p + '4)a)iii)+2D)', '8.3.2.6/p2/9)', '8.3.2.6/p2/9)*1'), any(ids), 'a p-id', [x and x[1] for x in ids])
    accepted(t, r, 'desk off', req('22.2.2.2.7/p4/2)+3a)'))
    p1 = hops(t)['mcdata-part-1']
    got = [a['status'] for m in between(p1, 'NOTIFY', False) for a in answers(p1, m)]
    aliases = [aliases_of(m) for m in notified(r, 'A') if 'functionalAlias' in m['body'] or 'PresInfoFA' in m['body']]
    t.check('desk off', 'the last NOTIFY of the owning server is taken: 200 (OK), the alias gone', req('22.2.2.2.7/p4/2)+3a)', '22.2.2.2.7/p4/2)+3b)'), bool(got) and set(got) == {200}
            and bool(aliases) and aliases[-1] == [], (200, []), (got, aliases))


@case('MD.split.17', 'The asserted identity of what the servers send: priority INVITE, FD notifications, alert participants, determination, area (MS-PAI)')
def _(t):
    url, c, m = uploaded(t), uuid.uuid4(), uuid.uuid4()
    lon, lat = round(2.05 / 360 * 2 ** 24), round(48.05 / 90 * 2 ** 23)
    hazard = (f'<Report ReportType="NonEmergency"><CurrentLocation><CurrentCoordinate><longitude type="Normal"><threebytes>{lon}</threebytes></longitude>'
              f'<latitude type="Normal"><threebytes>{lat}</threebytes></latitude></CurrentCoordinate></CurrentLocation></Report>')
    tell = 'adhoc-alert-participant-list'
    r = t.run(uas(A=agent('probe-a', affiliate=OPEN), B=agent('probe-b', affiliate=OPEN), M=agent('probe-m', affiliate=OPEN)), [
        D.fd('fd', url, to='probe-b', conversation=c, message=m, metadata=meta(12)), S.wait(0.7),
        notify('accepted', c, m, kind='fd', type_='FILE DOWNLOAD REQUEST ACCEPTED'), S.wait(0.5),
        D.invite('peril', 'group-sds-session', group_='data-open', info_=dict(imminentperil_ind=True)), S.wait(1), S.bye('bye', 'peril'), S.wait(0.5),
        determine('determine', 'probe-b'), own_report('area', hazard, 'A'), S.wait(0.7),
        adhoc_alert('alert', criteria=f'affiliated:{group("data-open")}'), S.expect('receipt', 'MESSAGE', ua='A', timeout=4, match='adhoc-alert-ind-rcvd'),
        S.wait(1), adhoc_alert('cancel', on=False, group_='{{xml:receipt:mcdata-calling-group-id}}'), S.wait(18)])
    caps = hops(t)
    controller = [x for cap in caps.values() for x in between(cap, 'MESSAGE', False) + between(cap, 'INVITE', False)]

    def asserted(step, what, refs, got):
        t.check(step, f'P-Asserted-Identity the PSI: {what}', req(*refs), bool(got) and all(map(psi, got)), 'the PSI', [x['line'] for x in got if not psi(x)] or len(got))
    kinds = [(x, getattr(signalling(x), 'type', None)) for x in controller]
    accepted(t, r, 'accepted', req('12.2.3/p2/13)'))
    asserted('accepted', 'the FD NOTIFICATION passed on', ['12.2.3/p2/13)'], [x for x, k in kinds if k == 0x06])
    asserted('fd', 'the FD NETWORK NOTIFICATION of the expiry', ['12.4.2.1/p2/7)'], [x for x, k in kinds if k == 0x09])
    asserted('peril', 'the INVITE of an imminent peril communication', ['6.3.7.1.11/p3/4)'], [x for x in controller if x['method'] == 'INVITE' and element(x, 'imminentperil-ind') == 'true'])
    asserted('alert', 'the participant lists', ['6.3.7.1.25/p3/6)'], [x for x in controller if tell in x['body']])
    accepted(t, r, 'determine', req('24.3.7.2/p2/4)'))
    told_client(t, r, 'determine', ['24.3.7.2/p2/4)'], caps['mcdata-part-1'])
    accepted(t, r, 'area', req('6.3.7.1.6/p2/5)'))
    asserted('area', 'the notification of the entry into an emergency alert area', ['6.3.7.1.6/p2/5)'],
             [x for x in to_client(caps['mcdata-part-1'], 'MESSAGE') if 'emergency-alert-area-ind' in x['body']])


@case('MD.split.18', 'Emergency one-to-one communication over a pre-established session: "establish-success" with an SDP offer (MS-SML-1)')
def _(t):
    one = 'one-to-one-sds-session'
    r = t.run(uas(A=agent('probe-a', affiliate=OPEN), B=agent('probe-b', affiliate=OPEN), M=agent('probe-m', affiliate=OPEN), C=agent('probe-c', affiliate=OPEN)), [
        pre_invite('pre'), pre_invite('pre m', ua='M'), S.wait(0.5),
        pre_refer('ordinary', 'pre', user('probe-b'), one, offer=True), S.expect('in 1', 'INVITE', ua='B', timeout=5), S.wait(1), S.bye('b leaves', 'in 1', ua='B'), S.wait(1.5),
        pre_refer('emergency', 'pre', user('probe-b'), one, offer=True, emergency_ind=True, alert_ind=False), S.expect('in 2', 'INVITE', ua='B', timeout=5), S.wait(1.5),
        pre_refer('alert refused', 'pre m', user('probe-c'), one, ua='M', offer=True, emergency_ind=True, alert_ind=True), S.expect('in 3', 'INVITE', ua='C', timeout=5), S.wait(2)])
    for step, ua, at, want, refs in (('ordinary', 'A', 0, False, ('9.2.5.1.2/p1',)), ('emergency', 'A', 1, True, ('6.3.7.1.16/p3/3)',)),
                                     ('alert refused', 'M', 0, True, ('9.2.5.2.2.1/p3/3)a)ii)', '6.3.7.1.16/p3/3)'))):
        accepted(t, r, step, req(*refs))
        got = [m for m in r.incoming(ua, 'INVITE') if element(m, 'mcdata-communication-state') == 'establish-success']
        t.check(step, 'the re-INVITE "establish-success" ' + ('with' if want else 'without') + ' an SDP offer', req(*refs),
                len(got) > at and ('m=message' in got[at]['body']) == want, want, ['m=message' in m['body'] for m in got])


# --- the MSRP between the servers (TS 24.282 9.2.3.3, 9.2.4.3, 10.2.5.3; TS 24.582 6.2.1.4.3 to 7.2.5.3) ------------------
def media_of(m):
    """The MSRP media of an SDP body: (address, port, a=path as a list), None without m=message."""
    body = m['body'] if m else ''
    port, paths, ip = re.search(r'm=message (\d+)', body), re.search(r'a=path:([^\r\n]+)', body), re.findall(r'c=IN IP4 (\S+)', body)
    return (ip[-1] if ip else None, int(port[1]), paths[1].split() if paths else []) if port else None


def through(t, step, what, refs, received, sent, ip):
    """The SDP sent on names the participating server: its address and port, its MSRP URI before the received path."""
    got, was = media_of(sent), media_of(received)
    own = got[2][0] if got and got[2] else ''
    t.check(step, f'{what}: address and port of the participating server, its MSRP URI before the path received', refs,
            bool(got and was) and got[0] == ip and f'msrp://{ip}:{got[1]}/' in own and got[2][1:] == was[2] and bool(was[2]),
            (ip, 'own URI', was and was[2]), got)


def media_hops(t):
    """Per participating server: (its address, the MSRP it saw)."""
    return {p: (t.probe.extra_media[p][1], msrp_capture(t, p)) for p in PARTS}


def legs(hop, controller, method='SEND', body=True):
    """The requests with content at a participating server by leg: from the client, to the controlling server, from it, to the client."""
    ip, seen = hop
    seen = [m for m in seen if m['method'] == method and (m['body'] or not body)]
    return ([m for m in seen if m['dst'] == ip and m['src'] != controller], [m for m in seen if m['src'] == ip and m['dst'] == controller],
            [m for m in seen if m['src'] == controller and m['dst'] == ip], [m for m in seen if m['src'] == ip and m['dst'] != controller])


def reply(hop, request):
    return next((m for m in hop[1] if m['status'] and m['tid'] == request['tid'] and m['src'] == request['dst']), None)


def octets_of(requests):
    return b''.join(m['body'] for m in requests)


KINDS = (('one', 'one-to-one-sds', dict(to='probe-b'), 'sds', '9.2.3.3'), ('session', 'one-to-one-sds-session', dict(to='probe-b'), 'sds', '9.2.4.3'),
         ('group', 'group-sds-session', dict(group_='data-open'), 'sds', '9.2.4.3'), ('fd', 'one-to-one-fd', dict(to='probe-b'), 'fd', '10.2.5.3'))


@case('MD.split.19', 'The SDP offers and answers passed on name the participating server before the path received (MS-MP-1)')
def _(t):
    steps = []
    for step, kind, to, media, _ in KINDS:
        steps += [fdi(step, 'probe-b') if media == 'fd' else D.invite(step, kind, **to), S.wait(0.7),
                  *([D.msrp_sds(f'{step} sds', step)] if step == 'one' else []), S.expect(f'{step} in', 'INVITE', ua='B', timeout=5), S.wait(1), S.bye(f'{step} bye', step), S.wait(0.5)]
    r = t.run(uas(A=agent('probe-a', affiliate=OPEN), B=agent('probe-b', affiliate=OPEN)), steps)
    caps, at = hops(t), {p: t.probe.extra_media[p][1] for p in PARTS}
    p1, p2 = PARTS
    for step, kind, _, _, clause in KINDS:
        offer, answer = req(f'{clause}.1/p2/1)', f'{clause}.1/p2/2)'), req(f'{clause}.2/p1/1)', f'{clause}.2/p1/2)')
        accepted(t, r, step, offer)
        mine = lambda m: kind + '<' in m['body']  # noqa: E731
        up = [m for m in between(caps[p1], 'INVITE', True) if mine(m)]
        down, last_ = [m for m in between(caps[p2], 'INVITE', False) if mine(m)], [m for m in to_client(caps[p2], 'INVITE') if mine(m)]
        through(t, step, 'the offer to the controlling server', offer, r.sent(step), up and up[0], at[p1])
        through(t, step, 'the offer to the called client', offer, down and down[0], last_ and last_[0], at[p2])
        # the SDP answer is in the first reliable response: the 183 when one precedes the 200 (OK) (RFC 3262 section 5)
        ok = lambda cap, asked: next((x for m in asked for x in cap if not x['request'] and x['call_id'] == m['call_id'] and media_of(x)), None)  # noqa: E731
        through(t, step, 'the answer to the calling client', answer, ok(caps[p1], up), next((x for x in r.responses(step) if media_of(x)), None), at[p1])
        through(t, step, 'the answer to the controlling server', answer, ok(caps[p2], last_), ok(caps[p2], down), at[p2])


@case('MD.split.20', 'SDS and file octets relayed by the participating servers in both directions (MS-MP-1)')
def _(t):
    size, big = 3900, bytes(range(250)) * 15 + bytes(150)
    r = t.run(uas(A=agent('probe-a', affiliate=OPEN), B=agent('probe-b', affiliate=OPEN)), [
        D.invite('one', 'one-to-one-sds', to='probe-b'), S.wait(0.7),
        D.msrp_sds('one sds', 'one', text='standalone'), S.expect('one in', 'INVITE', ua='B', timeout=5), D.msrp_wait('one got', 'one in'), S.wait(1.5),
        D.invite('session', 'one-to-one-sds-session', to='probe-b'), S.expect('session in', 'INVITE', ua='B', timeout=5), S.wait(0.7),
        D.msrp_sds('forth', 'session', text='forth'), D.msrp_wait('forth got', 'session in'),
        D.msrp_sds('back', 'session in', ua='B', text='back'), D.msrp_wait('back got', 'session', ua='A'),
        D.msrp_sds('chunked', 'session', text='y' * 1200, chunk=500), D.msrp_wait('chunked got', 'session in'), S.bye('bye 1', 'session'), S.wait(0.5),
        D.invite('fd', 'one-to-one-fd', to='probe-b', kind='fd', signalling=fd_signal(), sdp={'file_selector': f'name:"probe.bin" type:application/octet-stream size:{size}'}),
        S.expect('fd in', 'INVITE', ua='B', timeout=5), S.wait(0.7), D.msrp_send('file', 'fd', data=big, content_type='application/vnd.3gpp.mcdata-file', chunk=300),
        D.msrp_wait('file got', 'fd in', timeout=10), S.wait(0.5), S.bye('bye 2', 'fd'), S.wait(0.5)])
    controller, found = t.probe.server_ip, media_hops(t)
    up, down = '6.2.1.4.3', '6.2.1.5.3'
    flows = (('one sds', 'one got', b'standalone', 'one', up, down), ('forth', 'forth got', b'forth', 'session', '6.2.2.4.3', '6.2.2.5.3'),
             ('chunked', 'chunked got', b'y' * 400, 'session', '6.2.2.4.3', '6.2.2.5.3'), ('back', 'back got', b'back', 'session', '6.2.2.4.3', '6.2.2.5.3'),
             ('file', 'file got', None, 'fd', '7.2.4.3', '7.2.5.3'))
    for step, at, mark, invite, first, second in flows:
        to_up = [f'582:{first}/p1/{x}' for x in (('3.', '3.#2', '4.') if first == up else ('1.', '1.#2', '2.'))]
        ok_up, ok_down = [f'582:{first}/p2', '582:5.1.1/p3#2'], [f'582:{second}/p1/1.']
        to_down = [f'582:{second}/p1/' + ('2.+2a)' if step == 'file' else '2.')]
        accepted(t, r, invite, req(*to_up))
        whole = r.msrp(at)
        t.check(step, 'the sender gets 200 (OK) and the message arrives', req(*ok_up, *to_down), r.msrp_status(step) == 200 and bool(whole) and (
            bytes.fromhex(whole['hex']) == big if step == 'file' else mark in bytes.fromhex(whole['hex'])), 200, (r.msrp_status(step), whole and len(whole['hex']) // 2))
        near, far = (found[p] for p in (PARTS if step != 'back' else PARTS[::-1]))
        belongs = (lambda m: 'mcdata-file' in m['type']) if step == 'file' else (lambda m: mark in m['body'])
        a, b, _, _ = ([m for m in x if belongs(m)] for x in legs(near, controller))
        _, _, c, d = ([m for m in x if belongs(m)] for x in legs(far, controller))
        t.check(step, 'the SEND goes to the sender\'s participating server and from it to the controlling server', req(*to_up), bool(a and b), 'both', (len(a), len(b)))
        t.check(step, 'the SEND goes to the recipient\'s participating server and from it to the recipient', req(*to_down), bool(c and d), 'both', (len(c), len(d)))
        if step == 'file':
            t.check(step, 'chunk by chunk, the octets unchanged', req(*to_up, *to_down), octets_of(a) == octets_of(b) == big and octets_of(c) == octets_of(d) == big and len(a) == len(b) > 5 and len(c) == len(d),
                    size, [(len(x), len(octets_of(x))) for x in (a, b, c, d)])
        for name, hop, asked, refs in (('sender', near, b, to_up), ('recipient', far, d, to_down)):
            t.check(step, f'To-Path starts at the next hop, From-Path at the {name}\'s participating server', req(*refs), bool(asked) and all(
                m['to_path'] and m['dst'] in m['to_path'][0] and m['from_path'] and hop[0] in m['from_path'][0] for m in asked), 'the hops',
                [(m['to_path'], m['from_path']) for m in asked[:1]])
        got = [(reply(near, x), reply(near, y)) for x, y in ((a[-1], b[-1]),)] if a and b else []
        t.check(step, 'the 200 (OK) to the sender follows that of the controlling server', req(*ok_up), bool(got) and all(got[0]) and got[0][0]['status'] == got[0][1]['status'] == 200
                and got[0][0]['time'] >= got[0][1]['time'], '200 after 200', [tuple(x and (x['status'], round(x['time'], 4)) for x in g) for g in got])
        t.check(step, 'the controlling server is answered 200 (OK) by the recipient\'s participating server', req(*ok_down), bool(c) and all((reply(far, m) or {}).get('status') == 200 for m in c), 200,
                [(reply(far, m) or {}).get('status') for m in c][:4])


@case('MD.split.21', 'Refusals over the relay: above the one-to-one limit at the participating server, an error of the controlling server, a client that refuses (MS-MP-1)')
def _(t):
    r = t.run(uas(A=agent('probe-a', affiliate=FIELD), B=agent('probe-b', affiliate=FIELD)), [
        D.invite('one', 'one-to-one-sds', to='probe-b'), S.wait(0.7),
        D.msrp_sds('one large', 'one', text='x' * 9000), S.wait(1), S.bye('bye 1', 'one'), S.wait(0.5),
        D.invite('group', 'group-sds', group_='data-field'), S.wait(0.7),
        D.msrp_sds('group large', 'group', text='x' * 900), S.wait(1), S.bye('bye 2', 'group'), S.wait(0.5),
        D.invite('session', 'one-to-one-sds-session', to='probe-b'), S.expect('session in', 'INVITE', ua='B', timeout=5), S.wait(0.7),
        dict(do='msrp_rules', ua='B', status=403), D.msrp_sds('not taken', 'session', text='not taken'), S.wait(1), S.bye('bye 3', 'session'), S.wait(0.5)])
    controller, found = t.probe.server_ip, media_hops(t)
    for step in ('one', 'group', 'session'):
        accepted(t, r, step, req('582:6.2.1.4.3/p1/3.'))
    a, b, _, _ = legs(found[PARTS[0]], controller)
    t.check('one large', '403 of the participating server, nothing of it passed on', req('582:6.2.1.4.3/p1/1.', '582:6.2.1.4.3/p1/2.'),
            r.msrp_status('one large') == 403 and not any(b'x' * 1000 in m['body'] for m in b), 403, (r.msrp_status('one large'), [len(m['body']) for m in b]))
    passed = [m for m in b if b'x' * 400 in m['body'] and len(m['body']) < 2000]
    t.check('group large', 'the error of the controlling server is passed back to the client', req('582:6.2.1.4.3/p3'),
            bool(passed) and [(reply(found[PARTS[0]], m) or {}).get('status') for m in passed] == [403] and r.msrp_status('group large') == 403, 403,
            (r.msrp_status('group large'), len(passed)))
    c = [m for m in legs(found[PARTS[1]], controller)[2] if b'not taken' in m['body']]
    t.check('not taken', 'the controlling server is answered 200 whatever the client answers', req('582:6.2.2.5.3/p1/1.'),
            bool(c) and [(reply(found[PARTS[1]], m) or {}).get('status') for m in c] == [200], 200, [(reply(found[PARTS[1]], m) or {}).get('status') for m in c])


@case('MD.split.22', 'A priority re-INVITE and a release while a file is under way (MS-MP-1)')
def _(t):
    size, one = 3900, 'one-to-one-sds-session'
    big = bytes(range(250)) * 15 + bytes(150)
    r = t.run(uas(A=agent('probe-a', affiliate=OPEN), B=agent('probe-b', affiliate=OPEN)), [
        D.invite('session', one, to='probe-b'), S.expect('in', 'INVITE', ua='B', timeout=5), S.wait(0.7), D.msrp_sds('before', 'session', text='before'), D.msrp_wait('before got', 'in'),
        change('up', 'session', one, emergency_ind=True), S.wait(1), D.msrp_sds('after', 'session', text='after'), D.msrp_wait('after got', 'in'),
        D.msrp_sds('after back', 'in', ua='B', text='after back'), D.msrp_wait('after back got', 'session', ua='A'), S.bye('bye 1', 'session'), S.wait(0.5),
        D.invite('fd', 'one-to-one-fd', to='probe-b', kind='fd', signalling=fd_signal(), sdp={'file_selector': f'name:"probe.bin" type:application/octet-stream size:{size}'}),
        S.expect('fd in', 'INVITE', ua='B', timeout=5), S.wait(0.7), D.msrp_send('file', 'fd', data=big, content_type='application/vnd.3gpp.mcdata-file', chunk=300),
        S.bye('bye 2', 'fd'), S.wait(1.5)])
    accepted(t, r, 'up', req('582:6.2.2.4.3/p1/2.'))
    for step, got in (('before', 'before got'), ('after', 'after got'), ('after back', 'after back got')):
        media = ['6.3.7.1.15/p3/3)', '6.3.7.1.18/p3/6)'] if step != 'before' else []
        t.check(step, 'the SDS arrives', req('582:6.2.2.4.3/p1/2.', '582:6.2.2.5.3/p1/2.', *media), r.msrp_status(step) == 200 and r.msrp(got) is not None, 'arrives', (r.msrp_status(step), bool(r.msrp(got))))
    at = t.probe.extra_media[PARTS[0]][1]
    again = [m for m in between(hops(t)[PARTS[0]], 'INVITE', True) if element(m, 'emergency-ind') == 'true' and media_of(m)]
    t.check('up', 'the SDP of the re-INVITE passed on names the participating server too', req('9.2.4.3.1/p2/1)', '9.2.4.3.1/p2/2)'),
            bool(again) and all(media_of(m)[0] == at and len(media_of(m)[2]) == 2 for m in again), at, [media_of(m) for m in again])
    found = media_hops(t)
    got = octets_of([m for m in legs(found[PARTS[1]], t.probe.server_ip)[3] if 'mcdata-file' in m['type']])
    t.check('bye 2', 'a file the controlling server has answered 200 still reaches the client when the sender leaves at once', req('582:7.2.5.3/p1/2.+2a)'),
            r.msrp_status('file') == 200 and got == big, size, (r.msrp_status('file'), len(got)))


@case('MD.split.23', 'Ad hoc group session within a pre-established session, passed on to the controlling server (MS-AH-1)')
def _(t):
    r = adhoc_over_session(t)
    adhoc_session_checks(t, r)
    a, b = '24.3.2.2.1/p2/', '24.3.3.2.1/p1/'
    p1 = hops(t)[PARTS[0]]
    sent = [m for m in between(p1, 'INVITE', True) if 'adhoc-group-sds-session' in m['body']]
    t.check('go', 'an INVITE to the controlling server for each REFER', req(a + '5)', a + '15)'), len(sent) == 4, 4, len(sent))
    refuse, go, rejoin, alert = (sent + [None] * 4)[:4]
    t.check('go', 'the Request-URI the PSI, P-Asserted-Identity the PSI', req(a + '12)'), bool(go) and go['line'].split()[1].startswith('sip:mcdata@') and psi(go), 'the PSI', go and go['line'])
    t.check('go', '<mcdata-calling-user-id> the MCData ID of the user', req(a + '14)'), bool(go) and element(go, 'mcdata-calling-user-id') == user('probe-a'), user('probe-a'), go and element(go, 'mcdata-calling-user-id'))
    t.check('go', 'the Resource-Priority of the REFER', req(a + '13)'), bool(go) and header(go, 'resource-priority') == 'mcpttp.5', 'mcpttp.5', go and header(go, 'resource-priority'))
    named = r.final('go') and re.search(r'<([^>]+)>', header(r.final('go'), 'contact') or '')
    key = named and re.search(r'mcdata-session=([^;>?]+)', named[1])
    t.check('rejoin', 'the Request-URI the MCData session identity', req(a + '12)'), bool(rejoin and key) and key[1] in rejoin['line'], key and key[1], rejoin and rejoin['line'])
    t.check('after alert', 'the ad hoc group in <mcdata-request-uri>, no resource list', req(a + '11)a)'), bool(alert) and bool(element(alert, 'mcdata-request-uri')) and 'resource-lists' not in alert['body'],
            'the group', alert and element(alert, 'mcdata-request-uri'))
    byes = between(p1, 'BYE', True)
    t.check('leave', 'a BYE to the controlling server for each leave: the session identity, P-Asserted-Identity the PSI', req(b + '6)', b + '6)a)', b + '6)b)', b + '7)'),
            len(byes) == 3 and all(psi(m) and 'mcdata-session=' in m['line'] for m in byes), 3, [m['line'] for m in byes])
    t.check('leave', 'answered 200 (OK), the MSRP towards the controlling server closed', req('24.3.3.2.1/p2'), bool(byes) and all(a_['status'] == 200 for m in byes for a_ in answers(p1, m)), 200,
            [a_['status'] for m in byes for a_ in answers(p1, m)])


@case('MD.split.24', "The users of a functional alias and another user's functional aliases, asked of the server that knows them (MS-FA-1)")
def _(t):
    r = alias_followers(t)
    alias_follower_checks(t, r, split=True)
    desk, eight, nine = group('probe-desk.fa'), '22.2.2.2.8/p2/', '22.2.2.2.9/p2/'
    subs = [m for m in between(hops(t)[PARTS[0]], 'SUBSCRIBE', True) if element(m, 'mcdata-request-uri')]
    ask = [m for m in subs if element(m, 'mcdata-request-uri') == desk and 'simple-filter' in m['body'] and not element(m, 'mcdata-calling-user-id')]
    for_other = [m for m in subs if element(m, 'mcdata-request-uri') == user('probe-b')]
    m, o = ask[0] if ask else None, for_other[0] if for_other else None
    h = lambda x, name: (header(x, name) or '') if x else None  # noqa: E731
    t.check('users', 'a functional alias resolution to the server owning the alias', req('22.2.2.2.8/p1', eight + '1)', '22.2.2.2.10/p2/3)'), bool(m) and m['line'].split()[1].startswith('sip:mcdata@'), 'SUBSCRIBE to its PSI', m and m['line'])
    t.check('users', 'the alias in the mcdata-info', req(eight + '2)', eight + '2)#2', '22.2.2.2.10/p2/2)'), bool(m), desk, len(ask))
    t.check('users', 'the MCData ICSI, Accept, Event', req(eight + '3)', eight + '5)', eight + '6)'), bool(m) and 'icsi.mcdata' in h(m, 'p-asserted-service') and 'application/pidf+xml' in h(m, 'accept') and h(m, 'event') == 'presence',
            'all', m and [h(m, x) for x in ('p-asserted-service', 'accept', 'event')])
    t.check('users', 'the filter names the alias', req(eight + '7)'), bool(m) and desk in m['body'].split('filter-set', 1)[-1], desk, bool(m))
    got = [h(x, 'expires') for x in ask]
    t.check('fetch', 'Expires 0 for the current state, 4294967295 to follow it', req(eight + '4)'), '0' in got and FOREVER in got, ['0', FOREVER], got)
    t.check('other', 'to the server of the other user: a PSI as Request-URI, this PSI asserted', req(nine + '3)', nine + '3)a)', nine + '3)b)', nine + '4)'), bool(o) and o['line'].split()[1].startswith('sip:mcdata@') and psi(o), 'both', o and (o['line'], h(o, 'p-asserted-identity')))
    t.check('other', 'the target and the originating MCData ID in the mcdata-info', req(nine + '1)', nine + '2)', nine + '3)c)', nine + '3)c)A)', nine + '3)c)B)'), bool(o) and element(o, 'mcdata-calling-user-id') == user('probe-a'), user('probe-a'), o and element(o, 'mcdata-calling-user-id'))
    t.check('other', 'the other elements: Expires, Accept, the request type', req(nine + '3)d)'), bool(o) and h(o, 'expires') == FOREVER and 'pidf' in h(o, 'accept') and element(o, 'request-type') == 'functional-alias-status-determination', 'all',
            o and [h(o, 'expires'), h(o, 'accept'), element(o, 'request-type')])
