#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Active MCData server probe, family comms: disposition notifications (TS 24.282 clause 12), the release of
communications (13), IP connectivity (20) and the conference event package (25) (mcd_lib.py, mcd_lab.py)."""

import re
import uuid

from mcd_lib import (D, INFO, LISTS, M, S, SIGNALLING, accepted, agent, answered, case, group, header, info, notified,
                     octets, refused, req, server_config, signalling, told, uas, uploaded, user)

OPEN = ['data-open']


# --- disposition notifications (12.2) -----------------------------------------------------------------------------------
def notify(name, conversation, message, to='probe-a', ua='B', kind='sds', type_=None, group_=None, sender=None, lists=None, **kw):
    """The disposition notification MESSAGE of clause 12.2.1.1 for an SDS or an FD request."""
    body = (M.sds_notification(type_ or 'DELIVERED', conversation, message, sender=sender and user(sender)) if kind == 'sds' else
            M.fd_notification(type_ or 'FILE DOWNLOAD COMPLETED', conversation, message, sender=sender and user(sender)))
    lists = [user(to)] if lists is None else lists
    return D.message(name, [[INFO, info(mcdata_calling_group_id=group_ and group(group_))]] + (
        [[LISTS, S.lists(lists)]] if lists else []) + [[SIGNALLING, octets(body)]], kind=kw.pop('tag', kind), ua=ua, **kw)


@case('MD.comms.1', 'Disposition notification refused')
def _(t):
    c, m = uuid.uuid4(), uuid.uuid4()
    r = t.run(uas(A=agent('probe-a', affiliate=OPEN), B=agent('probe-b', affiliate=OPEN), C='probe-c',
                  N=agent('probe-n', authorize=False)), [
        D.sds('sds', group_='data-open', conversation=c, message=m, disposition='DELIVERY'), S.wait(0.7),
        notify('no binding', c, m, ua='N'), notify('no icsi', c, m, headers={'Accept-Contact': '*;+g.3gpp.mcptt;require;explicit'}),
        notify('no list', c, m, lists=[]), notify('two entries', c, m, lists=[user('probe-a'), user('probe-c')]),
        notify('unknown message', c, uuid.uuid4()), notify('unknown group', c, m, group_='data-unknown'),
        notify('not in the group', c, m, group_='data-closed'), S.wait(0.5), notify('good', c, m, group_='data-open', sender='probe-b'),
        S.wait(0.7)])
    refused(t, r, 'no binding', 404, 141, req('12.2.2.1/p2/3)'))
    refused(t, r, 'no icsi', 403, None, req('12.2.3/p2/2)'))
    refused(t, r, 'no list', 403, 145, req('12.2.3/p2/3)'))
    refused(t, r, 'two entries', 403, 145, req('12.2.3/p2/3)'))
    refused(t, r, 'unknown message', 403, 216, req('12.2.3/p2/4)', '12.2.3/p2/5)'))
    refused(t, r, 'unknown group', 404, 113, req('12.2.3/p2/15)a)'))
    refused(t, r, 'not in the group', 403, 116, req('12.2.3/p2/15)b)'))
    got = [x for x in told(r, 'A', 'MESSAGE') if signalling(x)]
    t.check('good', 'only the correct notification reaches the originator', req('12.2.3/p2/4)', '12.2.3/p2/15)b)', '9.2.2.4.2/p1/4)'), len(got) == 1, 1,
            len(got))


@case('MD.comms.2', 'Notifications of a group aggregated: at TDC1, and at once when all have reported')
def _(t):
    p = '12.2.3/p2/15)'
    with server_config(t, {'mcdata.aggregation.enabled': True}):
        one, two = (uuid.uuid4(), uuid.uuid4()), (uuid.uuid4(), uuid.uuid4())
        note = lambda n, ids, ua, who: notify(n, *ids, ua=ua, group_='data-open', sender=who)  # noqa: E731
        r = t.run(uas(**{k: agent(v, affiliate=OPEN) for k, v in dict(A='probe-a', B='probe-b', C='probe-c').items()}), [
            D.sds('first', group_='data-open', conversation=one[0], message=one[1], disposition='DELIVERY'), S.wait(0.7),
            note('b1', one, 'B', 'probe-b'), S.wait(4.5),
            D.sds('second', group_='data-open', conversation=two[0], message=two[1], disposition='DELIVERY'), S.wait(0.7),
            note('b2', two, 'B', 'probe-b'), note('c2', two, 'C', 'probe-c'), S.wait(1.5)])
        got = {}
        for m in r.incoming('A', 'MESSAGE'):
            s = signalling(m)
            if s is not None:
                got.setdefault(s.message_id, []).append((m['time'], m['body'].count('Content-Type: ' + SIGNALLING)))
        b1 = (r.sent('b1') or {}).get('time', 0)
        first, second = got.get(one[1], []), got.get(two[1], [])
        late = round(first[0][0] - b1, 1) if first else None
        t.check('b1', 'one MESSAGE when TDC1 (3 s) expires', req(p + 'c)i)', p + 'c)iii)'), len(first) == 1 and 2.5 <= late <= 4.4,
                'after about 3 s', (len(first), late))
        c2 = (r.sent('c2') or {}).get('time', 0)
        t.check('c2', 'one MESSAGE at once when every recipient has reported', req(p + 'c)iv)'), len(second) == 1 and
                second[0][0] - c2 < 1.2, 'within 1.2 s', [(round(x - c2, 1), n) for x, n in second])
        t.check('c2', 'with the body of each notification', req(p + 'c)ii)'), bool(second) and second[0][1] == 2, 2, [n for _, n in second])


@case('MD.comms.3', 'Every recipient rejects an FD: the file is deleted, no expiry notification; an expiry with its Application ID')
def _(t):
    url, other = uploaded(t), uploaded(t)
    ids, app = (uuid.uuid4(), uuid.uuid4()), (uuid.uuid4(), uuid.uuid4())
    r = t.run(uas(A='probe-a', B='probe-b'), [
        D.fd('fd', url, to='probe-b', conversation=ids[0], message=ids[1]), S.wait(0.5), D.http('there', 'GET', url),
        D.fd('with application', other, to='probe-b', conversation=app[0], message=app[1],
             signalling=M.fd_signalling(*app, other, application=7, extra=M.extended_application_ie('urn:probe:app'))),
        notify('reject', *ids, kind='fd', type_='FILE DOWNLOAD REQUEST REJECTED'), S.wait(1), D.http('gone', 'GET', url), S.wait(23)])
    p = '12.2.3/p2/6)+2'
    t.check('fd', 'the file is there before', req(p + 'a)'), r.http('there').get('status') == 200, 200, r.http('there').get('status'))
    t.check('reject', 'the file is deleted', req(p + 'a)', '10.2.4.4.2/p2/8)', '10.2.4.3.2/p2/4)'), r.http('gone').get('status') == 404, 404, r.http('gone').get('status'))
    expiry = [s for s in map(signalling, r.incoming('B', 'MESSAGE')) if s is not None and 'NETWORK' in s.name]
    t.check('reject', 'no expiry notification for it', req(p + 'b)'), ids[1] not in [s.message_id for s in expiry] and bool(expiry),
            'only the other file', [str(s.message_id) for s in expiry])
    mine = next((s for s in expiry if s.message_id == app[1]), None)
    got = mine.application_id if mine else 'no notification'
    t.check('with application', 'the Application ID in the expiry notification', req('12.4.2.2/p2/2)e)'), got == 7, 7, got)
    got = mine.fields.get('Extended application ID') if mine else 'no notification'
    t.check('with application', 'the Extended application ID in the expiry notification', req('12.4.2.2/p2/2)f)', '10.2.4.4.2/p2/14)'),
            b'urn:probe:app' in bytes(got or b'') if not isinstance(got, str) else 'urn:probe:app' in got, 'urn:probe:app', got)


# --- release of communications (13.2) -----------------------------------------------------------------------------------
def release(name, dialog, kind, ua='A', query=False, extension=None):
    """The SIP INFO with a COMMUNICATION RELEASE (clauses 13.2.5.2.2, 13.2.6.2.2; annex H)."""
    return dict(do='request', ua=ua, name=name, method='INFO', dialog=dialog, body=octets(M.comm_release(kind, query, extension)),
                content_type=SIGNALLING, headers={'Info-Package': 'g.3gpp.mcdata-com-release', 'Content-Disposition': 'Info-Package'})


def releases(r, ua):
    return [s for s in map(signalling, r.incoming(ua, 'INFO')) if s is not None and s.type == 0x0A]


@case('MD.comms.4', 'Release of a session by a user without the right')
def _(t):
    r = t.run(uas(A='probe-a', K='probe-k'), [
        D.invite('inv', 'one-to-one-sds-session', to='probe-k'), S.expect('in', 'INVITE', ua='K', timeout=4), S.wait(0.7),
        release('auth release', 'in', 'AUTH USER RELEASE REQ', ua='K'), release('intent', 'in', 'INTENT TO RELEASE', ua='K'), S.wait(1.5),
        D.msrp_sds('after', 'inv'), D.msrp_wait('got', 'in', ua='K', timeout=3)])
    for step, p in (('auth release', '13.2.5.2.4.1/p1/3)'), ('intent', '13.2.6.2.4.1/p1/3)')):
        refused(t, r, step, 403, None, req(p + 'a)', p + 'b)'))
        t.check(step, 'the session goes on', req(p + 'c)'), not r.incoming('A', 'BYE') and not releases(r, 'A') and r.msrp('got') is not None,
                'no BYE, no INFO, media delivered', (len(r.incoming('A', 'BYE')), len(releases(r, 'A')), r.msrp('got') is not None))


@case('MD.comms.5', 'Release of a file distribution by another user, with and without the right')
def _(t):
    url = uploaded(t)
    ids = (uuid.uuid4(), uuid.uuid4())
    term = lambda name, kind, ua='K', c=ids[0], m=ids[1], u=url: D.message(name, [[INFO, info('one-to-one-fd')], [  # noqa: E731
        SIGNALLING, octets(M.fd_http_termination(c, m, kind, file_url=u))]], kind='fd', ua=ua)
    auth, intent = 'AUTH USER TERMINATION REQUEST FOR COMM OVER HTTP', 'INTENT TO RELEASE COMM OVER HTTP'
    r = t.run(uas(A='probe-a', B='probe-b', K='probe-k'), [
        D.fd('fd', url, to='probe-k', conversation=ids[0], message=ids[1]), S.wait(0.5), term('auth no right', auth), term('intent no right', intent),
        S.wait(0.5), D.http('there', 'GET', url), term('unknown message', auth, ua='B', m=uuid.uuid4()),
        term('unknown conversation', auth, ua='B', c=uuid.uuid4()), term('unknown file', auth, ua='B', u=url + 'x'), S.wait(0.5)])
    for step, p, last in (('auth no right', '13.2.5.3.4.1/p1/2)b)', ('i)', 'ii)', 'iii)')), ('intent no right', '13.2.6.3.4.1/p1/3)', ('a)', 'b)', 'c)'))):
        refused(t, r, step, 403, None, req(p + last[0], p + last[1]))
        n = [s for s in map(signalling, r.incoming('A', 'MESSAGE')) if s is not None and s.type == 0x0D]
        t.check(step, 'the file stays and the originator is told nothing', req(p + last[2]), r.http('there').get('status') == 200 and not n,
                '200, nothing', (r.http('there').get('status'), len(n)))
    for step in ('unknown message', 'unknown conversation', 'unknown file'):
        refused(t, r, step, 404, 224, req('13.2.5.3.4.1/p1/2)c)i)'))


@case('MD.comms.6', 'Request for extension of a file distribution refused by the server')
def _(t):
    url = uploaded(t)
    ids = (uuid.uuid4(), uuid.uuid4())
    with server_config(t, {'mcdata.fd.intent_before_release_ms': 6000, 'mcdata.fd.default_file_availability_ms': 9000,
                           'mcdata.fd.extension_ms': 9000}):
        ask = lambda n: D.message(n, [[INFO, info('one-to-one-fd')], [SIGNALLING, octets(M.fd_http_termination(  # noqa: E731
            *ids, 'EXTENSION REQUEST FOR COMM OVER HTTP', file_url=url))]], kind='fd')
        r = t.run(uas(A='probe-a', B='probe-b'), [
            D.fd('fd', url, to='probe-b', conversation=ids[0], message=ids[1]), S.wait(1), ask('too early'), S.wait(30)])
        got = [(s.termination_type, s.extension_response) for s in map(signalling, r.incoming('A', 'MESSAGE'))
               if s is not None and s.type == 0x0D]
        t.check('too early', 'EXTENSION RESPONSE with "REJECTED"', req('13.2.4.5.4.3/p1/3)b)'), any(x[1] == 'REJECTED' for x in got), 'REJECTED', got)
        end = [s for s in map(signalling, r.incoming('B', 'MESSAGE')) if s is not None and 'NETWORK' in s.name]
        t.check('too early', 'the distribution is released', req('13.2.4.5.4.3/p2/1)'), bool(end) or any(x[0] == 'TRANSMISSION STOPPED' for x in got),
                'released', (len(end), got))


# --- IP connectivity (20) -----------------------------------------------------------------------------------------------
TUNNEL = {'raw': 'v=0\r\no=- 1 1 IN IP4 {{ip}}\r\ns=IP connectivity\r\nc=IN IP4 {{ip}}\r\nt=0 0\r\nm=application 29000 udp MCDATA\r\n'
                 'a=fmtp:MCDATA mcdata-ipconn-s-port=29000\r\n'}


def tunnel(name, *names, ua='A', **kw):
    return D.invite(name, 'one-to-one-ipconn', kind='ipconn', ua=ua, lists=[n if n.startswith('sip:') else user(n) for n in names],
                    sdp=TUNNEL, connect=False, **kw)


@case('MD.comms.7', 'IP connectivity INVITE refused; the refusal of the called client passed on')
def _(t):
    tag = '*;+g.3gpp.mcdata.ipconn;require;explicit'
    icsi = '*;+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mcdata.ipconn";require;explicit'
    r = t.run(uas(A='probe-a', B='probe-b', C='probe-c', N=agent('probe-n', authorize=False)), [
        S.rules('B', dict(method='INVITE', status=480, warning='399 mcx.test "104 isfocus not assigned"')),
        S.rules('C', dict(method='INVITE', status=486, warning='399 mcx.test "110 user declined the call invitation"')),
        tunnel('no binding', 'probe-b', ua='N'), tunnel('no tag', 'probe-b', headers={'Accept-Contact': icsi}),
        tunnel('no icsi', 'probe-b', headers={'Accept-Contact': tag}), tunnel('no list'), tunnel('two entries', 'probe-b', 'probe-c'),
        tunnel('idle alias', group('probe-idle.fa'), info_=dict(call_to_functional_alias_ind=True)), S.wait(0.5),
        tunnel('busy b', 'probe-b'), tunnel('busy c', 'probe-c'), S.wait(0.5)])
    refused(t, r, 'no binding', 404, 141, req('20.3.1/p1/3)'))
    refused(t, r, 'no tag', 403, None, req('20.4.2/p2/2)a)'))
    refused(t, r, 'no icsi', 403, None, req('20.4.2/p2/2)b)'))
    refused(t, r, 'no list', 403, 227, req('20.4.2/p2/5)a)'))
    refused(t, r, 'two entries', 403, 227, req('20.4.2/p2/5)a)'))
    refused(t, r, 'idle alias', 403, 145, req('20.4.2/p2/5)a1)i)A)'))
    for step, status, code in (('busy b', 480, 104), ('busy c', 486, 110)):
        refused(t, r, step, status, code, req('20.3.1/p3/1)', '20.3.1/p3/2)', '20.3.1/p3/3)'))
    n = [len(told(r, u, 'INVITE')) for u in 'BC']
    t.check('all', 'the called clients got the last two INVITEs only', req('20.4.2/p2/2)a)', '20.4.2/p2/5)a)'), n == [1, 1], [1, 1], n)


# --- conference event package (25.3, 25.4) ------------------------------------------------------------------------------
@case('MD.comms.8', 'Conference event subscription refused')
def _(t):
    on = ['data-conf']
    sub = lambda n, uri, ua='A': S.subscribe(n, 'conference', uri, [[INFO, info(mcdata_request_uri=group('data-conf'))]], ua=ua,  # noqa: E731
                                             accept='application/conference-info+xml', expires='3600')
    r = t.run(uas(A=agent('probe-a', affiliate=on), B=agent('probe-b', affiliate=on)), [
        D.invite('inv', 'group-sds-session', group_='data-conf'), S.expect('in', 'INVITE', ua='B', timeout=4), S.wait(0.7),
        sub('unknown session', 'sip:mcdata@mcx.test;mcdata-session=none'), sub('not allowed', '{{target:inv}}'),
        sub('allowed', '{{target:in}}', ua='B'), S.wait(1)])
    refused(t, r, 'unknown session', 404, 137, req('25.3/p2/1)', '25.3/p2/2)'))
    refused(t, r, 'not allowed', 403, 138, req('25.4.1/p2/1)', '25.4.1/p2/1)a)'))
    n = len(notified(r, 'A', 'conference-info'))
    t.check('not allowed', 'no NOTIFY', req('25.4.1/p2/1)b)'), answered(r, 'not allowed') and n == 0, 0, n)
    accepted(t, r, 'allowed', req('25.3/p2/1)', '25.4.1/p2/1)'))


# --- the transmission limits and TDC3 (13.2.2.2.4.1, 13.2.2.2.4.2, 13.2.4) ------------------------------------------------
KINDS = (('group', 'group-sds-session', dict(group_='data-open'), '13.2.2.2.4.1/p1/'),
         ('one', 'one-to-one-sds-session', dict(to='probe-b'), '13.2.2.2.4.2/p1/'))


def reasons(r, ua, dialog):
    """The Reason of each BYE a UA got in the dialog of a step."""
    return [header(m, 'reason') for m in r.in_dialog(dialog, ua) if m['dir'] == 'in' and m['request'] and m['method'] == 'BYE']


@case('MD.comms.9', 'A session at the transmission time limit and at the data limit is released')
def _(t):
    for what, change, text, item in (('time', {'mcdata.release.max_duration_ms': 4000}, 'time limit expiry', '1)'),
                                     ('data', {'mcdata.release.max_bytes': 1500}, 'data volume limit', '2)')):
        with server_config(t, change):
            steps = []
            for name, kind, target, _p in KINDS:
                n = f'{name} {what}'
                steps += [D.invite(n, kind, **target), S.expect(n + ' in', 'INVITE', ua='B', timeout=4), S.wait(1.5)]
                if what == 'data':
                    steps += [D.msrp_sds(n + ' small', n, text='x' * 100), S.wait(1), D.msrp_sds(n + ' large', n, text='x' * 2500)]
                steps.append(S.wait(4))
            r = t.run(uas(A=agent('probe-a', affiliate=OPEN), B=agent('probe-b', affiliate=OPEN)), steps)
        for name, kind, target, p in KINDS:
            n = f'{name} {what}'
            accepted(t, r, n, req(p + item))
            got = [reasons(r, 'A', n), reasons(r, 'B', n + ' in')]
            t.check(n, f'BYE to both participants with the reason "{text}"', req(p + item), all(len(x) == 1 and text in x[0] for x in got),
                    text, got)


@case('MD.comms.10', 'An extension asked for in time stops TDC3 of a session')
def _(t):
    with server_config(t, {'mcdata.release.max_duration_ms': 6000, 'mcdata.release.prior_indication': True,
                           'mcdata.release.tdc3_ms': 3000}):
        r = t.run(uas(A='probe-a', B='probe-b'), [
            D.invite('inv', 'one-to-one-sds-session', to='probe-b'), S.expect('in', 'INVITE', ua='B', timeout=4),
            S.expect('intent', 'INFO', ua='A', timeout=9), S.wait(1), release('ask', 'inv', 'EXTENSION REQUEST'),
            # TDC3 would end it 3 s after the intent; the extended session has its next limit 6 s after the extension
            S.wait(4), D.msrp_sds('later', 'inv'), D.msrp_wait('got', 'in', timeout=2)])
    ref_ = req('13.2.4.4.3/p1/2)a)')
    accepted(t, r, 'ask', ref_)
    kinds = [s.comm_release_type for s in releases(r, 'A')]
    t.check('intent', 'INTENT TO RELEASE before the extension request', ref_, kinds[:1] == ['INTENT TO RELEASE'], 'INTENT TO RELEASE', kinds)
    t.check('ask', 'no release when TDC3 would have expired', ref_, r.msrp('got') is not None, 'the session goes on',
            (r.msrp_status('later'), reasons(r, 'A', 'inv')))


@case('MD.comms.11', 'TDC3 of a file distribution: expiry without an extension request, stopped by one')
def _(t):
    urls = uploaded(t), uploaded(t)
    ids = [(uuid.uuid4(), uuid.uuid4()) for _ in urls]
    with server_config(t, {'mcdata.fd.intent_before_release_ms': 17000, 'mcdata.fd.default_file_availability_ms': 20000,
                           'mcdata.fd.extension_ms': 30000, 'mcdata.fd.tdc3_ms': 4000}):
        # the intent comes about 3 s after the request, TDC3 4 s after the intent, the expiry of the file (TDC2) at 20 s
        r = t.run(uas(A='probe-a', B='probe-b'), [
            D.fd('left', urls[0], to='probe-b', conversation=ids[0][0], message=ids[0][1]),
            D.fd('extended', urls[1], to='probe-b', conversation=ids[1][0], message=ids[1][1]), S.wait(5),
            D.http('left before', 'GET', urls[0]),
            D.message('ask', [[INFO, info('one-to-one-fd')], [SIGNALLING, octets(M.fd_http_termination(
                *ids[1], 'EXTENSION REQUEST FOR COMM OVER HTTP', file_url=urls[1]))]], kind='fd'), S.wait(6),
            D.http('left after', 'GET', urls[0]), D.http('extended after', 'GET', urls[1])])
    got = [[s.termination_type for s in map(signalling, r.incoming('A', 'MESSAGE')) if s is not None and s.type == 0x0D and
            s.message_id == m] for _c, m in ids]
    p = '13.2.4.5.4.1/'
    t.check('left', 'announced, then TRANSMISSION STOPPED', req(p + 'p2/1)', p + 'p3'), got[0] == ['INTENT TO RELEASE COMM OVER HTTP',
            'TRANSMISSION STOPPED'], 'INTENT TO RELEASE, TRANSMISSION STOPPED', got[0])
    status = [r.http(s).get('status') for s in ('left before', 'left after')]
    t.check('left', 'the file is there until TDC3 expires, then deleted', req(p + 'p2/1)', p + 'p3'), status == [200, 404], [200, 404], status)
    ref_ = req('13.2.4.5.4.2/p1/2)a)')
    accepted(t, r, 'ask', ref_)
    t.check('extended', 'not stopped at TDC3; the file stays', ref_, 'EXTENSION RESPONSE FOR COMM OVER HTTP' in got[1] and
            'TRANSMISSION STOPPED' not in got[1] and r.http('extended after').get('status') == 200, 'extension response, 200',
            (got[1], r.http('extended after').get('status')))


@case('MD.comms.12', 'The Reason of an authorised user who announces a release reaches the originator')
def _(t):
    url, ids = uploaded(t), (uuid.uuid4(), uuid.uuid4())
    why = {'Reason': 'SIP ;cause=200 ;text="probe needs the channel"'}
    intent = release('session intent', 'in', 'INTENT TO RELEASE', ua='B')
    intent['headers'].update(why)
    r = t.run(uas(A='probe-a', B='probe-b'), [
        D.invite('inv', 'one-to-one-sds-session', to='probe-b'), S.expect('in', 'INVITE', ua='B', timeout=4), S.wait(0.7), intent, S.wait(1),
        S.bye('bye', 'inv'), D.fd('fd', url, to='probe-b', conversation=ids[0], message=ids[1]), S.wait(0.7),
        D.message('file intent', [[INFO, info('one-to-one-fd')], [SIGNALLING, octets(M.fd_http_termination(
            *ids, 'INTENT TO RELEASE COMM OVER HTTP', file_url=url))]], kind='fd', ua='B', headers=why), S.wait(1)])
    for step, method, kind, ref_ in (('session intent', 'INFO', 0x0A, '13.2.6.2.4.1/p1/5)a)'), ('file intent', 'MESSAGE', 0x0D, '13.2.6.3.4.1/p1/5)a)')):
        accepted(t, r, step, req(ref_))
        got = [header(m, 'reason') for m in r.incoming('A', method) if getattr(signalling(m), 'type', None) == kind]
        t.check(step, 'the Reason of the authorised user at the originator', req(ref_), any('probe needs the channel' in x for x in got),
                why['Reason'], got)


@case('MD.comms.13', 'Conference state notified to every subscriber when a participant leaves')
def _(t):
    sub = lambda n, uri, ua: S.subscribe(n, 'conference', uri, [[INFO, info(mcdata_request_uri=group('data-open'))]], ua=ua,  # noqa: E731
                                         accept='application/conference-info+xml', expires='3600')
    r = t.run(uas(A=agent('probe-a', affiliate=OPEN), B=agent('probe-b', affiliate=OPEN), C=agent('probe-c', affiliate=OPEN)), [
        D.invite('inv', 'group-sds-session', group_='data-open'), S.expect('in b', 'INVITE', ua='B', timeout=4),
        S.expect('in c', 'INVITE', ua='C', timeout=4), S.wait(0.7), sub('sub a', '{{target:inv}}', 'A'), sub('sub b', '{{target:in b}}', 'B'),
        S.wait(1), S.bye('leave', 'in c', ua='C'), S.wait(2)])
    left = (r.sent('leave') or {}).get('time', 0)
    refs = req('25.4.1/p2/3)', '25.4.2/p2/2)')
    for step, ua in (('sub a', 'A'), ('sub b', 'B')):
        accepted(t, r, step, req('25.4.1/p2/3)'))
        got = [m['time'] > left for m in notified(r, ua, 'conference-info')]
        t.check(step, 'a NOTIFY after the SUBSCRIBE and one after the participant left', refs, bool(left) and False in got and True in got,
                'before and after', got)
    t.check('leave', 'the participant who did not subscribe gets no NOTIFY', req('25.4.2/p2/2)'), answered(r, 'leave') and
            not notified(r, 'C', 'conference-info'), 0, len(notified(r, 'C', 'conference-info')))


# --- deferred files (11.3, 12.2.2.1) ---------------------------------------------------------------------------------------
@case('MD.comms.14', 'A deferred file leaves the stored list when it is accepted or rejected')
def _(t):
    names = ('kept', 'rejected', 'accepted')
    urls, ids = [uploaded(t) for _ in names], [(uuid.uuid4(), uuid.uuid4()) for _ in names]
    ask = lambda n: D.message(n, [[INFO, info()], [SIGNALLING, octets(M.deferred_request())]], kind='fd', ua='B')  # noqa: E731
    r = t.run(uas(A='probe-a', B='probe-b'), [
        D.fd(n, u, to='probe-b', conversation=c, message=m) for n, u, (c, m) in zip(names, urls, ids)] + [S.wait(0.7)] + [
        notify(n + ' deferred', *i, kind='fd', type_='FILE DOWNLOAD DEFERRED') for n, i in zip(names, ids)] + [
        ask('list before'), S.wait(1), notify('reject', *ids[1], kind='fd', type_='FILE DOWNLOAD REQUEST REJECTED'),
        notify('accept', *ids[2], kind='fd', type_='FILE DOWNLOAD REQUEST ACCEPTED'), ask('list after'), S.wait(1)])
    lists = [s for s in map(signalling, r.incoming('B', 'MESSAGE')) if s is not None and s.type == 0x0C]
    has = [[any(m.bytes in bytes(d) for d in s.deferred) for _c, m in ids] for s in lists]
    ref_ = req('12.2.2.1/p2/13)')
    t.check('list before', 'the three deferred files', ref_, has[:1] == [[True] * 3], [True] * 3, has)
    t.check('list after', 'only the one neither accepted nor rejected', ref_, has[1:2] == [[True, False, False]], [True, False, False], has)


@case('MD.comms.15', 'IP connectivity accepted: the 200 (OK) of the controlling function')
def _(t):
    r = t.run(uas(A='probe-a', B='probe-b'), [
        S.rules('B', dict(method='INVITE', status=200, sdp_options=TUNNEL, connect=False)), tunnel('inv', 'probe-b'), S.wait(1)])
    p = '6.3.7.1.23/p2/'
    m = accepted(t, r, 'inv', req(p + '6)c)', p + '7)d)'))
    contact, sdp = (header(m, 'contact'), m.get('body', '')) if m else ('', '')
    icsi = 'urn%3Aurn-7%3A3gpp-service.ims.icsi.mcdata.ipconn'
    for what, item, there in (('g.3gpp.mcdata.ipconn', 'i)', 'g.3gpp.mcdata.ipconn' in contact), ('the IP connectivity ICSI', 'ii)', icsi in contact),
                              ('isfocus', 'iii)', 'isfocus' in contact)):
        t.check('inv', f'Contact with {what}', req(p + '6)c)', p + '6)c)' + item), there, 'present', contact)
    t.check('inv', 'an SDP answer with the MCDATA application media', req(p + '7)d)'), bool(re.search(r'm=application [1-9]\d* udp MCDATA', sdp, re.I)),
            'm=application <port> udp MCDATA', re.findall(r'm=.*', sdp))


@case('MD.comms.16', 'A group session its invited participants leave one after the other')
def _(t):
    r = t.run(uas(A=agent('probe-a', affiliate=OPEN), B=agent('probe-b', affiliate=OPEN), C=agent('probe-c', affiliate=OPEN)), [
        D.invite('inv', 'group-sds-session', group_='data-open'), S.expect('in b', 'INVITE', ua='B', timeout=4),
        S.expect('in c', 'INVITE', ua='C', timeout=4), S.wait(0.7), S.bye('b leaves', 'in b', ua='B'), S.wait(1.5),
        S.bye('c leaves', 'in c', ua='C'), S.wait(3)])
    accepted(t, r, 'inv', req('13.2.2.2.4.1/p1/3)'))
    at = (r.sent('c leaves') or {}).get('time', 0)
    byes = [m['time'] >= at for m in r.in_dialog('inv', 'A') if m['dir'] == 'in' and m['request'] and m['method'] == 'BYE']
    t.check('c leaves', 'the originator, left alone, gets a BYE then and not before', req('13.2.2.2.4.1/p1/3)'), bool(at) and byes == [True], [True], byes)
