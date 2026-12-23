#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Active MCData server probe, family priority: emergency, imminent peril and alerts of one-to-one and group communications
over the media plane (TS 24.282 clauses 6.3.7.1.x, 6.3.7.2.x, 9.2.4.4, 10.2.5.4, 16.2.3.2, 24.4.4; mcd_lib.py, mcd_lab.py)."""

import re

from mcd_cases_fd import fdi
from mcd_cases_session import change, heard
from mcd_lib import (D, INFO, S, accepted, agent, case, codes, element, group, header, info, part, refused, req, uas, user)

OPEN = ['data-open']
ONE, GROUP = 'one-to-one-sds-session', 'group-sds-session'


def has(t, m, step, what, refs, **want):
    """Elements of a message's MCData-Info: emergency_ind='true'; None: absent."""
    got = {k: element(m, k.replace('_', '-')) for k in want} if m else 'no message'
    t.check(step, what, req(*refs), got == want, want, got)


def informed(t, r, ua, step, refs, **want):
    """The SIP INFO a UA got after the 200 (OK) with warning 149 to its request."""
    m = r.final(step)
    t.check(step, 'warning 149 in the 200 (OK)', req(*refs), bool(m) and m['status'] == 200 and 149 in codes(m), '200 [149]',
            m and (m['status'], codes(m)))
    since = (r.sent(step) or {}).get('time', float('inf'))
    has(t, next(iter(r.incoming(ua, 'INFO', after=since)), None), step, 'the SIP INFO after the ACK', refs, **want)


def priority_of(t, step, m, kind, refs, what='the re-INVITE'):
    want, got = t.lab.resource_priority(kind), header(m, 'resource-priority') if m else 'no request'
    t.check(step, f'{what} has the Resource-Priority of a communication in the state "{kind}"', req(*refs), got == want, want, got)


@case('MD.priority.1', 'One-to-one emergency re-INVITEs: what is invalid; the priority of the cancellation (MS-SES-2, 6, 21)')
def _(t):
    rp = {k: {'Resource-Priority': t.lab.resource_priority(k)} for k in ('emergency', 'normal')}
    down = [[INFO, info(ONE, mcdata_client_id='{{client_id}}', emergency_ind=False)]]
    r = t.run(uas(A='probe-a', B='probe-b'), [
        D.invite('inv', ONE, to='probe-b'), heard('inv'), S.wait(0.5),
        S.reinvite('no media', 'inv', sdp={'media': False}, parts=[[INFO, info(ONE, emergency_ind=True)]]),
        change('both', 'inv', ONE, emergency_ind=True, imminentperil_ind=True), change('no alert-ind', 'inv', ONE, emergency_ind=True, alert_ind=None),
        change('up', 'inv', ONE, emergency_ind=True), heard('up'), S.wait(0.5),
        S.reinvite('down high', 'inv', parts=down, headers=rp['emergency']), S.wait(0.3),
        S.reinvite('down', 'inv', parts=down, headers=rp['normal']), heard('down'), S.wait(0.5),
        change('up b', 'inv in', ONE, ua='B', emergency_ind=True), heard('up b', ua='A'), S.wait(0.5),
        S.reinvite('one way', 'inv in', ua='B', sdp={'direction': 'sendonly'}, parts=[[INFO, info(ONE, emergency_ind=True, alert_ind=False)]]), S.wait(0.5)])
    refused(t, r, 'no media', 488, None, req('6.3.7.1.19/p2/1)'))
    refused(t, r, 'both', 403, 150, req('6.3.7.1.19/p2/2)', '6.3.7.1.9/p3/1)'))
    refused(t, r, 'no alert-ind', 403, 150, req('6.3.7.1.19/p2/2)', '6.3.7.1.9/p3/1)'))
    accepted(t, r, 'up', req('6.3.7.1.19/p2/1)', '6.3.7.1.19/p2/2)'))
    priority_of(t, 'up', r.received('up in'), 'emergency', ('6.3.7.1.21/p2',))
    refused(t, r, 'down high', 403, None, req('6.3.7.1.20/p2/4)'))
    accepted(t, r, 'down', req('6.3.7.1.20/p2/4)'))
    priority_of(t, 'down', r.received('down in'), 'normal', ('6.3.7.1.22/p2/4)', '9.2.4.4.8/p1'))
    m = accepted(t, r, 'up b', req('6.3.7.1.23/p2/7)b)'))
    got = re.findall(r'a=setup:(\w+)', part(m, 'application/sdp') or '') if m else None
    t.check('up b', 'the SDP answer to a client the server had invited says active or passive', req('6.3.7.1.23/p2/7)b)'),
            got in (['active'], ['passive']), 'active or passive', got)
    m = accepted(t, r, 'one way', req('6.3.7.1.23/p2/7)b)'))
    got = re.findall(r'a=(sendrecv|sendonly|recvonly|inactive)', part(m, 'application/sdp') or '') if m else None
    t.check('one way', 'an offer of one direction is answered with the other (RFC 3264 6.1)', req('6.3.7.1.23/p2/7)b)'),
            got == ['recvonly'], 'recvonly', got)


@case('MD.priority.2', 'One-to-one emergency without the rights: bodies of the 403, warning 149 and SIP INFO (MS-SES-3, 4, 5, MS-SDS-16)')
def _(t):
    r = t.run(uas(A='probe-a', B='probe-b', L='probe-l', K='probe-k', M='probe-m'), [
        D.invite('l', ONE, to='probe-a', ua='L'), S.wait(0.7), change('l up', 'l', ONE, ua='L', emergency_ind=True, alert_ind=True), S.wait(0.3),
        S.bye('bye l', 'l', ua='L'), S.wait(0.3),
        D.invite('k', ONE, to='probe-a', ua='K', info_=dict(emergency_ind=True)), S.wait(0.7),
        change('k down', 'k', ONE, ua='K', emergency_ind=False), change('k down both', 'k', ONE, ua='K', emergency_ind=False, alert_ind=False),
        S.wait(0.3), S.bye('bye k', 'k', ua='K'), S.wait(0.3),
        D.invite('m', ONE, to='probe-a', ua='M'), heard('m', ua='A'), S.wait(0.7), change('m up', 'm', ONE, ua='M', emergency_ind=True, alert_ind=True), heard('m up', ua='A'),
        S.wait(1), S.bye('bye m', 'm', ua='M'), S.wait(0.3),
        D.invite('mb', ONE, to='probe-b', ua='M'), heard('mb'), S.wait(0.7), change('mb up', 'mb', ONE, ua='M', emergency_ind=True, alert_ind=True), heard('mb up'),
        S.wait(0.7), change('mb down', 'mb', ONE, ua='M', emergency_ind=False, alert_ind=False), heard('mb down'), S.wait(1),
        S.bye('bye mb', 'mb', ua='M'), S.wait(0.3),
        D.invite('m first', ONE, to='probe-a', ua='M', info_=dict(emergency_ind=True, alert_ind=True)), heard('m first', ua='A'), S.wait(1),
        S.bye('bye first', 'm first', ua='M'), S.wait(0.3),
        fdi('m file', 'probe-a', ua='M', info_=dict(emergency_ind=True, alert_ind=True)), heard('m file', ua='A'), S.wait(1),
        S.bye('bye file', 'm file', ua='M'), S.wait(0.3)])
    has(t, refused(t, r, 'l up', 403, None, req('6.3.7.1.19/p2/3)a)')), 'l up', 'the body of the 403', ('6.3.7.1.19/p2/3)a)', '6.3.7.2.7/p1/1)'),
        emergency_ind='false', alert_ind='false')
    has(t, refused(t, r, 'k down', 403, None, req('6.3.7.1.20/p2/2)b)')), 'k down', 'the body of the 403', ('6.3.7.1.20/p2/2)b)',), emergency_ind='true')
    has(t, refused(t, r, 'k down both', 403, None, req('6.3.7.1.20/p2/2)c)')), 'k down both', 'the body of the 403',
        ('6.3.7.1.20/p2/2)b)', '6.3.7.1.20/p2/2)c)'), emergency_ind='true', alert_ind='true')
    informed(t, r, 'M', 'm up', ('6.3.7.1.19/p3/2)', '6.3.7.1.19/p4', '6.3.7.1.10/p3/3)a)', '6.3.7.2.1/p4/1)a)'), emergency_ind='true', alert_ind='false')
    has(t, r.received('m up in'), 'm up', 'no alert reaches the other user', ('6.3.7.2.1/p4/1)a)',), emergency_ind='true', alert_ind='false')
    accepted(t, r, 'mb up', req('6.3.7.2.1/p4/1)a)'))
    has(t, r.received('mb up in'), 'mb up', 'the alert to the recipient the profile names goes on', ('6.3.7.2.1/p4/1)a)', '6.3.7.1.19/p2/5)b)'),
        emergency_ind='true', alert_ind='true')
    informed(t, r, 'M', 'mb down', ('6.3.7.1.20/p3/2)', '6.3.7.1.20/p4', '6.3.7.1.10/p3/3)b)'), alert_ind='true')
    informed(t, r, 'M', 'm first', ('9.2.4.4.4/p3/2)', '6.3.7.1.10/p3/3)a)'), emergency_ind='true', alert_ind='false')
    informed(t, r, 'M', 'm file', ('10.2.5.4.4/p4/2A)', '6.3.7.1.10/p3/3)a)'), emergency_ind='true', alert_ind='false')


@case('MD.priority.3', 'Group: indications not valid together, a refused alert cancellation, what the members are told (MS-SES-4, 7, 9, MS-SDS-7)')
def _(t):
    on = OPEN
    r = t.run(uas(A=agent('probe-a', affiliate=on), B=agent('probe-b', affiliate=on), M=agent('probe-m', affiliate=on)), [
        D.invite('peril alert', GROUP, group_='data-open', info_=dict(imminentperil_ind=True, alert_ind=False)), S.wait(0.3),
        D.invite('peril', GROUP, group_='data-open', info_=dict(imminentperil_ind=True)), heard('peril'), S.wait(0.7), S.bye('bye 1', 'peril'), S.wait(0.7),
        D.invite('alarm', GROUP, group_='data-open', ua='M', info_=dict(emergency_ind=True, alert_ind=True)), heard('alarm'), S.wait(1),
        change('off', 'alarm', ua='M', emergency_ind=False, alert_ind=False), heard('off'), S.wait(1), S.bye('bye 2', 'alarm', ua='M'), S.wait(0.7),
        D.invite('peril 2', GROUP, group_='data-open', info_=dict(imminentperil_ind=True)), S.wait(0.7), S.bye('bye 3', 'peril 2'), S.wait(0.7),
        fdi('file', session='group-fd', group_='data-open', info_=dict(emergency_ind=True)),
        S.expect('file in', 'INVITE', ua='B', timeout=4, match='group-fd'), S.wait(0.7), S.bye('bye 4', 'file'), S.wait(0.7),
        D.invite('clear', GROUP, group_='data-open'), S.wait(0.7), change('clear off', 'clear', emergency_ind=False), S.wait(0.5)])
    refused(t, r, 'peril alert', 403, 150, req('6.3.7.1.9/p5'))
    accepted(t, r, 'alarm', req('6.3.7.1.3/p3/2)'))
    refs = ('9.2.4.4.3/p2/1A)c)', '9.2.4.4.3/p2/1A)d)', '6.3.7.1.11/p3/6)d)')
    has(t, r.received('alarm in'), 'alarm', 'emergency with an alert on a group in imminent peril', refs, emergency_ind='true', alert_ind='true',
        imminentperil_ind='false')
    has(t, r.received('alarm in'), 'alarm', 'the organization of the user', ('6.3.7.1.3/p3/2)', '6.3.7.1.3/p3/3)'), mc_org='Probe')
    informed(t, r, 'M', 'off', ('6.3.7.1.10/p3/3)b)',), alert_ind='true')
    has(t, r.received('file in'), 'file', 'emergency without an alert on a group in imminent peril',
        ('10.2.5.4.3/p2/1A)c)', '10.2.5.4.3/p2/1A)d)', '6.3.7.1.11/p3/6)c)#2'), emergency_ind='true', alert_ind='false', imminentperil_ind='false')


@case('MD.priority.4', 'The Resource-Priority of an INVITE corrected: 183 with 100rel, PRACK, UPDATE (MS-SES-1)')
def _(t):
    rel = {'Supported': '100rel, timer'}
    late = lambda n, **kw: D.invite(n, GROUP, group_='data-open', ua='B', headers=rel, **kw)  # noqa: E731
    r = t.run(uas(A=agent('probe-a', affiliate=OPEN), B=agent('probe-b', affiliate=OPEN)), [
        D.invite('alarm', GROUP, group_='data-open', info_=dict(emergency_ind=True)), S.wait(0.7), S.bye('bye 1', 'alarm'), S.wait(0.7),
        late('in emergency'), S.wait(1), change('off', 'in emergency', ua='B', emergency_ind=False), S.wait(0.5), S.bye('bye 2', 'in emergency', ua='B'),
        S.wait(0.7), D.invite('peril', GROUP, group_='data-open', info_=dict(imminentperil_ind=True)), S.wait(0.7), S.bye('bye 3', 'peril'), S.wait(0.7),
        late('in peril'), S.wait(1), change('peril off', 'in peril', ua='B', imminentperil_ind=False), S.wait(0.5), S.bye('bye 4', 'in peril', ua='B')])
    for step, kind, last in (('in emergency', 'emergency', '6.3.7.1.12/p3/4)'), ('in peril', 'imminent', '6.3.7.1.12/p3/5)b)')):
        early = next((x for x in r.responses(step) if x['status'] == 183), None)
        t.check(step, 'a 183 (Session Progress)', req('6.3.7.1.12/p2/1)', '6.3.7.1.12/p2/4)'), early is not None, 183, [x['status'] for x in r.responses(step)])
        t.check(step, 'Require 100rel in the 183', req('6.3.7.1.12/p2/2)'), bool(early) and '100rel' in (header(early, 'require') or ''), '100rel',
                early and header(early, 'require'))
        t.check(step, 'an SDP answer in the 183', req('6.3.7.1.12/p2/3)'), bool(early) and 'm=message' in (part(early, 'application/sdp') or ''), 'm=message',
                early and header(early, 'content-type'))
        contact, asserted = (early and header(early, 'contact')) or '', (early and header(early, 'p-asserted-identity')) or ''
        t.check(step, 'the 183 asserts the server\'s PSI', req('5.3.1A/p1/1)', '5.3.1A/p1/2)'), 'sip:mcdata@' in asserted, 'the PSI', asserted)
        t.check(step, 'Contact of the 183: the session identity, isfocus', req('5.3.1A/p1/3)', '5.3.1A/p1/4)c)'),
                'mcdata-session=' in contact and 'isfocus' in contact, 'session identity, isfocus', contact)
        t.check(step, 'Contact of the 183: g.3gpp.mcdata and the ICSI of MCData', req('5.3.1A/p1/4)a)', '5.3.1A/p1/4)b)'),
                bool(re.search(r'g\.3gpp\.mcdata(;|$)', contact) and re.search(r'ims\.icsi\.mcdata"', contact)), 'both', contact)
        sent = r.sent(step) or {}
        mine = [x for x in r.messages if x['ua'] == 'B' and x['call_id'] == sent.get('call_id')]
        prack = next((x for x in mine if not x['request'] and x['dir'] == 'in' and x['status'] == 200 and 'PRACK' in header(x, 'cseq')), None)
        t.check(step, 'the PRACK is answered 200', req('6.3.7.1.12/p3/1)'), bool(prack), 200, prack and prack['line'])
        update = next((x for x in mine if x['request'] and x['dir'] == 'in' and x['method'] == 'UPDATE'), None)
        t.check(step, 'an UPDATE with an SDP offer', req('6.3.7.1.12/p3/2)', '6.3.7.1.12/p3/3)'), bool(update) and 'm=message' in update['body'], 'm=message',
                update and update['body'][:200] or 'no UPDATE')
        priority_of(t, step, update, kind, (last,), 'the UPDATE')
        accepted(t, r, step, req('6.3.7.1.12/p3/1)'))


@case('MD.priority.5', 'The cancellation of another user\'s alert that ends the emergency of the group (MS-EMA-1)')
def _(t):
    p1, p2 = '16.2.3.2/p1/1)', '16.2.3.2/p1/2)'
    cancel = lambda n, ua, by=None: D.message(n, [[INFO, info(mcdata_request_uri=group('data-open'), alert_ind=False, emergency_ind=False,  # noqa: E731
                                                             originated_by=by, mcdata_client_id='{{client_id}}')]], kind='', ua=ua)
    r = t.run(uas(A=agent('probe-a', affiliate=OPEN), B=agent('probe-b', affiliate=OPEN), C=agent('probe-c', affiliate=OPEN),
                  K=agent('probe-k', affiliate=OPEN), M=agent('probe-m', affiliate=OPEN)), [
        S.rules('M', dict(method='INVITE', status=480)),  # an affiliated member that does not join
        D.invite('alarm', GROUP, group_='data-open', info_=dict(emergency_ind=True, alert_ind=True)), S.wait(1.5), cancel('k', 'K', user('probe-a')),
        S.wait(0.7), cancel('c', 'C', user('probe-a')), S.wait(2), S.bye('bye', 'alarm'), S.wait(1),
        S.rules('C', dict(method='INVITE', status=480)), D.invite('own', GROUP, group_='data-open', info_=dict(emergency_ind=True, alert_ind=True)), S.wait(1.5),
        cancel('own off', 'M', user('probe-a')), S.wait(2), S.bye('bye own', 'own')])
    has(t, refused(t, r, 'k', 403, None, req(p1 + 'a)ii)')), 'k', 'the group stays in emergency', (p1 + 'a)ii)', p2 + 'j)ii)'), emergency_ind='true')
    refs = [p2 + f'd){i}' for i in ('i)', 'ii)', 'iii)', 'iii)A)')]
    accepted(t, r, 'c', req(*refs))
    accepted(t, r, 'own off', req(p1 + 'b)v)', p1 + 'b)vi)'))
    since = (r.sent('own off') or {}).get('time', float('inf'))
    again = [element(m, 'emergency-ind') for m in r.incoming('B', 'INVITE', after=since)]
    t.check('own off', 'the joined members get a re-INVITE that ends the emergency', req(p1 + 'b)iii)', p1 + 'b)iii)A)'), again[:1] == ['false'], ['false'], again)
    notes = r.incoming('C', 'MESSAGE', after=since)
    has(t, notes[0] if notes else None, 'own off', 'the member that has not joined is told', [p1 + f'b)iv){i})' for i in 'ABCD'], mcdata_calling_user_id=user('probe-m'),
        emergency_ind='false')
    receipts = [m for m in r.incoming('M', 'MESSAGE', after=since) if element(m, 'alert-ind-rcvd')]
    has(t, receipts[0] if receipts else None, 'own off', 'the receipt to the user', [p1 + 'b)vii)', *[p1 + f'b)viii){i})' for i in 'BC'], p1 + 'b)ix)'], alert_ind_rcvd='true',
        emergency_ind='false')
    has(t, receipts[0] if receipts else None, 'own off', '<alert-ind> and the client ID in it', [p1 + 'b)viii)A)', p1 + 'b)viii)D)'], alert_ind='true',
        mcdata_client_id=element(r.sent('own off'), 'mcdata-client-id') if r.sent('own off') else None)
    since = (r.sent('c') or {}).get('time', float('inf'))
    again = [element(m, 'emergency-ind') for m in r.incoming('B', 'INVITE', after=since)]
    t.check('c', 'the joined members get a re-INVITE that ends the emergency', req(*refs), again[:1] == ['false'], ['false'], again)
    notes = [m for m in r.incoming('M', 'MESSAGE', after=since)]
    has(t, notes[0] if notes else None, 'c', 'the member that has not joined is told', [p2 + f'd)iv){i})' for i in 'ABCDEF'], mcdata_calling_user_id=user('probe-c'),
        originated_by=user('probe-a'), alert_ind='false', emergency_ind='false')
    receipts = [m for m in r.incoming('C', 'MESSAGE', after=since) if element(m, 'alert-ind-rcvd')]
    has(t, receipts[0] if receipts else None, 'c', 'the receipt to the user', (p2 + 'j)i)',), alert_ind_rcvd='true', emergency_ind='false')


@case('MD.priority.6', 'Rejoin of an ad hoc group session by a user its criteria do not take in (MS-EMA-11)')
def _(t):
    r = t.run(uas(A='probe-a', B='probe-b', C='probe-c'), [
        D.invite('session', 'adhoc-group-sds-session', info_=dict(comn_participants_criteria='member:' + group('data-one'))), heard('session'), S.wait(1),
        D.invite('outsider', 'adhoc-group-sds-session', uri='{{target:session in}}', ua='C',
                 info_=dict(mcdata_request_uri='{{xml:session in:mcdata-calling-group-id}}')), S.wait(0.5),
        S.bye('left', 'session in', ua='B'), S.wait(0.5),
        D.invite('back', 'adhoc-group-sds-session', uri='{{target:session in}}', ua='B',
                 info_=dict(mcdata_request_uri='{{xml:session in:mcdata-calling-group-id}}')), S.wait(1), S.bye('end', 'session')])
    accepted(t, r, 'session', req('24.4.4.1.1/p1/7)'))
    refused(t, r, 'outsider', 403, 188, req('24.4.4.1.1/p1/7)'))
