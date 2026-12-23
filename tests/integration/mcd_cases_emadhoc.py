#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Active MCData server probe, family emadhoc: emergency alerts (TS 24.282 clause 16.2), ad hoc group emergency alerts
(16.2A) and ad hoc group data communications (24.3, 24.4) (mcd_lib.py, mcd_lab.py)."""

import re
import urllib.parse

from mcd_cases_sds import pre_invite
from mcd_lib import (events, D, INFO, LISTS, M, S, SIGNALLING, accepted, activate, adhoc_alert, agent, answered, alert, case, codes, element, group,
                     groups_of, header, headers, info, notified, refused, req, server_config, told, uas, user, watch)

OPEN = ['data-open']
ONE, TWO = 'member:' + group('data-one'), 'member:' + group('data-two')          # probe-a, probe-b; probe-a, probe-c
NO_ICSI = {'Accept-Contact': '*;+g.3gpp.mcptt;require;explicit'}
RECEIPT = 'adhoc-alert-ind-rcvd'


def alerts(r, ua, tag='alert-ind'):
    """The alert MESSAGEs (not the receipts) that reached a UA."""
    return [m for m in r.incoming(ua, 'MESSAGE') if element(m, tag) is not None and element(m, tag + '-rcvd') is None]


def shows(t, step, m, tag, value, refs, what=None):
    got = element(m, tag) if m else 'no message'
    t.check(step, what or f'<{tag}> {value}', refs, got == value, value, got)


# --- emergency alert (16.2.2.1, 16.2.3) -------------------------------------------------------------------------------
@case('MD.emadhoc.1', 'Emergency alert of a member not affiliated: implicitly affiliated, unless refused')
def _(t):
    r = t.run(uas(A=agent('probe-a', affiliate=['data-one']), B=agent('probe-b', affiliate=OPEN), N='probe-n'), [
        watch('sub'), watch('sub n', ua='N'), S.wait(0.7), alert('alert', 'data-open'), S.wait(1),
        alert('no right', 'data-open', ua='N'), S.wait(1), watch('fetch', expires='0'),
        watch('fetch n', ua='N', expires='0'), S.wait(1),
        alert('no icsi', 'data-open', headers=NO_ICSI), alert('no member', 'data-closed'),
        alert('off', 'data-open', on=False), S.wait(0.5)])
    accepted(t, r, 'alert', req('16.2.2.1/p1/3)', '16.2.3.1/p1/4)b)i)I)', '8.3.3.6/p2/6)'))
    now = groups_of((notified(r, 'A') or [None])[-1])
    t.check('alert', 'the affiliation NOTIFY lists the group beside those it had',
            req('16.2.2.1/p1/3)', '16.2.2.1/p2/2)', '16.2.3.1/p1/4)b)i)III)', *[f'8.3.2.12/p2/{i}' for i in (
                '1)', '2)', '3)', '4)a)', '4)b)', '5)a)', '5)b)', '6)', '7)a)', '7)b)', '7)b)i)', '11)')],
                *[f'8.3.3.6/p2/{i}' for i in ('1)', '2)')]), now == ['data-one', 'data-open'], ['data-one', 'data-open'], now)
    m = refused(t, r, 'no right', 403, None, req('16.2.2.1/p3', '6.3.7.2.1/p2/1)', '6.3.7.2.1/p3#2'))
    shows(t, 'no right', m, 'alert-ind', 'false', req('6.3.7.2.1/p3#2'))
    gone = groups_of((notified(r, 'N') or [None])[-1])
    t.check('no right', 'no affiliation of the refused user', req('16.2.2.1/p3'), gone == [], [], gone)
    refused(t, r, 'no icsi', 403, None, req('16.2.3.1/p1/2)'))
    refused(t, r, 'no member', 403, 120, req('16.2.3.1/p1/4)b)i)II)', '8.3.3.6/p2/4)'))


@case('MD.emadhoc.2', 'A member affiliating while an alert is outstanding gets it; cancellation without the right')
def _(t):
    r = t.run(uas(K=agent('probe-k', affiliate=OPEN), B='probe-b', C='probe-c'), [
        alert('alert', 'data-open', ua='K'), S.wait(0.7), D.affiliate('late', OPEN, ua='B'), S.wait(1.5),
        alert('cancel', 'data-open', on=False, ua='K'), S.wait(0.5),
        alert('cancel by b', 'data-open', on=False, ua='B', originated_by=user('probe-k')), S.wait(0.7),
        D.affiliate('later', OPEN, ua='C'), S.wait(1.5)])
    accepted(t, r, 'alert', req('6.3.7.2.1/p2/1)', '6.3.7.2.1/p2/1)a)', '6.3.7.2.1/p2/1)a)i)', '6.3.7.2.1/p2/1)a)ii)',
                                '6.3.7.2.1/p3'))
    got = [m for m in alerts(r, 'B') if element(m, 'alert-ind') == 'true']
    t.check('late', 'the outstanding alert, naming the alerting user', req('16.2.3.1/p1/4)b)iii)A)', '16.2.3.3/p1/1)b)',
            '8.3.3.3/p2/14)'), len(got) == 1 and element(got[0], 'mcdata-calling-user-id') == user('probe-k'), user('probe-k'),
            [element(m, 'mcdata-calling-user-id') for m in got])
    m = refused(t, r, 'cancel', 403, None, req('16.2.3.2/p1/1)a)', '16.2.3.2/p1/1)a)iii)', '6.3.7.2.2/p1/2)'))
    shows(t, 'cancel', m, 'alert-ind', 'true', req('16.2.3.2/p1/1)a)i)'))
    accepted(t, r, 'cancel by b', req('6.3.7.2.2/p1/1)'))
    n = [element(m, 'alert-ind') for m in alerts(r, 'C')]
    t.check('later', 'no alert to a member affiliating after the cancellation', req('6.3.7.2.2/p1/1)'), answered(r, 'cancel by b', 'later') and 'true' not in n,
            'none', n)


# --- ad hoc group emergency alert (16.2A) -----------------------------------------------------------------------------
def receipt(name, ua='A'):
    return S.expect(name, 'MESSAGE', ua=ua, timeout=4, match=RECEIPT)


@case('MD.emadhoc.3', 'Ad hoc group emergency alert refused')
def _(t):
    r = t.run(uas(A=agent('probe-a', authorize=False), B='probe-b', N='probe-n', K='probe-k'), [
        adhoc_alert('no binding', criteria=ONE), adhoc_alert('modify no binding', criteria=ONE, modify=True,
                                                             group_=group('adhoc-none')),
        adhoc_alert('no icsi', criteria=ONE, ua='B', headers=NO_ICSI),
        adhoc_alert('cancel no icsi', on=False, group_=group('adhoc-none'), ua='B', headers=NO_ICSI),
        adhoc_alert('modify no icsi', criteria=ONE, modify=True, group_=group('adhoc-none'), ua='B', headers=NO_ICSI),
        adhoc_alert('no right', criteria=ONE, ua='N'), S.wait(0.5),
        adhoc_alert('by k', criteria=ONE, ua='K'), receipt('k receipt', 'K'),
        adhoc_alert('cancel no right', on=False, group_='{{xml:k receipt:mcdata-calling-group-id}}', ua='K'), S.wait(0.5),
        adhoc_alert('clean', on=False, group_='{{xml:k receipt:mcdata-calling-group-id}}', ua='B',
                    originated_by=user('probe-k')), S.wait(0.7)])
    refused(t, r, 'no binding', 404, 141, req('16.2A.2.1/p1/3)'))
    refused(t, r, 'modify no binding', 404, 141, req('16.2A.2.5/p1/3)'))
    refused(t, r, 'no icsi', 403, None, req('16.2A.3.1/p1/2)'))
    refused(t, r, 'cancel no icsi', 403, None, req('16.2A.3.2/p1/2)'))
    refused(t, r, 'modify no icsi', 403, None, req('16.2A.3.5/p1/2)'))
    m = refused(t, r, 'no right', 403, None, req('16.2A.3.1/p1/3)a)', '16.2A.3.1/p1/3)a)ii)', '6.3.7.2.8/p2'))
    shows(t, 'no right', m, 'adhoc-alert-ind', 'false', req('16.2A.3.1/p1/3)a)i)'))
    n = [element(x, 'adhoc-alert-ind') for x in alerts(r, 'N', 'adhoc-alert-ind')]
    t.check('no right', 'no participant information to the refused user', req('6.3.7.2.10/p2'), answered(r, 'no right') and not n,
            'nothing', n)
    accepted(t, r, 'by k', req('6.3.7.2.8/p1', '6.3.7.2.8/p1/1)'))
    m = refused(t, r, 'cancel no right', 403, None, req('16.2A.3.2/p1/3)', '16.2A.3.2/p1/3)b)', '6.3.7.2.9/p2'))
    shows(t, 'cancel no right', m, 'adhoc-alert-ind', 'true', req('16.2A.3.2/p1/3)a)'))
    accepted(t, r, 'clean', req('6.3.7.2.9/p1/1)'))
    ended = [m for m in alerts(r, 'K', 'adhoc-alert-ind') if element(m, 'adhoc-alert-ind') == 'false']
    shows(t, 'clean', (ended or [None])[-1], 'originated-by', user('probe-k'), req('16.2A.3.2/p1/4)d)iii)'))


@case('MD.emadhoc.4', 'Ad hoc group emergency alert modified, its group used, and cancelled')
def _(t):
    g = '{{xml:receipt:mcdata-calling-group-id}}'
    follow = lambda n, ua='A': D.invite(n, 'adhoc-group-sds-session', ua=ua, info_=dict(  # noqa: E731
        mcdata_request_uri=g, mcdata_client_id='{{client_id}}', adhoc_grp_emg_alert_grp_ind=True))
    r = t.run(uas(A='probe-a', B='probe-b', C='probe-c'), [
        adhoc_alert('alert', criteria=ONE), receipt('receipt'), S.wait(0.7),
        follow('session'), S.expect('session b', 'INVITE', ua='B', timeout=4), S.wait(0.5), S.bye('bye', 'session'), S.wait(0.7),
        adhoc_alert('modify', criteria=TWO, modify=True, group_=g), S.wait(1),
        adhoc_alert('cancel', on=False, group_=g), S.wait(1), follow('after'), S.wait(0.7)])
    accepted(t, r, 'alert', req('16.2A.3.1/p1/3)b)iii)'))
    accepted(t, r, 'session', req('16.2A.3.1/p1/3)b)iii)', '24.4.2.2/p2/15)d)'))
    t.check('session', "the alert's member is invited, nobody else", req('24.4.2.2/p2/15)d)'),
            bool(r.received('session b')) and not told(r, 'C', 'INVITE'), 'probe-b only',
            [len(told(r, u, 'INVITE')) for u in 'BC'])
    accepted(t, r, 'modify', req('16.2A.3.5/p1/3)'))
    b, c = alerts(r, 'B', 'adhoc-alert-ind'), alerts(r, 'C', 'adhoc-alert-ind')
    t.check('modify', 'the user newly meeting the criteria is alerted', req('16.2A.3.5/p1/3)', '16.2A.3.5/p1/3)a)'),
            bool(c) and element(c[0], 'adhoc-alert-ind') == 'true', 'true', [element(m, 'adhoc-alert-ind') for m in c])
    end = next((m for m in b if element(m, 'adhoc-alert-ind') == 'false'), None)
    t.check('modify', 'the user no longer meeting them gets <adhoc-alert-ind> false', req('16.2A.3.5/p1/3)a)', '16.2A.3.3/p1/2)a)',
            '16.2A.3.3/p1/2)b)', '16.2A.3.3/p1/2)d)'), end is not None, 'false', [element(m, 'adhoc-alert-ind') for m in b])
    t.check('modify', 'with the criteria', req('16.2A.3.3/p1/2)c)'), bool(element(end, 'comn-participants-criteria')) if end
            else False, 'present', element(end, 'comn-participants-criteria') if end else 'no message')
    accepted(t, r, 'cancel', req('16.2A.3.5/p1/3)d)'))
    t.check('cancel', 'the member of the modified alert is told', req('16.2A.3.3/p1/3)'),
            bool(c) and element(c[-1], 'adhoc-alert-ind') == 'false', 'false', [element(m, 'adhoc-alert-ind') for m in c])
    refused(t, r, 'after', 403, 240, req('16.2A.3.2/p1/4)a)', '16.2A.3.2/p1/4)b)', '24.4.2.2/p2/9A)'))


# --- ad hoc group data communication (24.3, 24.4) ---------------------------------------------------------------------
def adhoc(name, *names, ua='A', **kw):
    return D.invite(name, kw.pop('request_type', 'adhoc-group-sds-session'), ua=ua,
                    lists=[n if n.startswith('sip:') else user(n) for n in names], **kw)


def determine(name, *names, ua='A', **kw):
    return D.message(name, [[INFO, info('ad-hoc-group-determination', mcdata_client_id='{{client_id}}')],
                            [LISTS, S.lists([user(n) for n in names])]], kind='', ua=ua, **kw)


@case('MD.emadhoc.5', 'Ad hoc group session INVITE and determination refused')
def _(t):
    r = t.run(uas(A='probe-a', B='probe-b', C=agent('probe-c', authorize=False), N='probe-n', L='probe-l'), [
        adhoc('no binding', 'probe-b', ua='C'), adhoc('no right', 'probe-b', ua='L'), adhoc('no path', 'probe-b', sdp={'path': False}),
        adhoc('fd without signalling', 'probe-b', request_type='adhoc-group-fd-session', kind='fd'),
        adhoc('too many', 'probe-b', 'probe-c', 'probe-n', 'probe-l', 'probe-k', 'alice', 'bob'),
        D.invite('criteria', 'adhoc-group-sds-session', info_=dict(comn_participants_criteria='nobody meets this')),
        adhoc('idle alias', group('probe-idle.fa')),
        D.invite('unknown alert group', 'adhoc-group-sds-session', info_=dict(
            mcdata_request_uri=group('adhoc-none'), mcdata_client_id='{{client_id}}', adhoc_grp_emg_alert_grp_ind=True)),
        determine('determine no binding', 'probe-b', ua='C'), determine('determine no right', 'probe-b', ua='N'), S.wait(0.7)])
    refused(t, r, 'no binding', 404, 141, req('24.3.2.1.1/p1/3)'), nobody='B')
    refused(t, r, 'no right', 403, 238, req('24.3.2.1.1/p1/7)', '24.4.2.2/p2/6)'), nobody='B')
    refused(t, r, 'no path', 488, None, req('24.4.2.2/p2/3)'), nobody='B')
    refused(t, r, 'fd without signalling', 403, None, req('24.4.2.2/p2/5)'), nobody='B')
    refused(t, r, 'too many', 403, 242, req('24.4.2.2/p2/8)', '24.4.2.2/p2/8)#2'), nobody='B')
    refused(t, r, 'criteria', 403, 240, req('24.4.2.2/p2/15)c)#2'))
    refused(t, r, 'idle alias', 403, 145, req('24.4.2.2/p2/15)b)ii)'))
    refused(t, r, 'unknown alert group', 403, 240, req('24.4.2.2/p2/9A)'))
    refused(t, r, 'determine no binding', 404, 141, req('24.3.7.2/p1/3)'))
    refused(t, r, 'determine no right', 403, 238, req('24.3.7.2/p1/4)', '24.3.7.2/p1/5)'))


@case('MD.emadhoc.6', 'Ad hoc group data communication not supported by the service')
def _(t):
    with server_config(t, {'mcdata.adhoc.allow': False}):
        r = t.run(uas(A='probe-a', B='probe-b'), [adhoc('inv', 'probe-b'), S.wait(0.7)])
        refused(t, r, 'inv', 403, 239, req('24.4.2.2/p2/7)'), nobody='B')


@case('MD.emadhoc.7', 'Ad hoc group session to a functional alias')
def _(t):
    r = t.run(uas(A='probe-a', B='probe-b', C='probe-c'), [
        activate('b active', ['probe-car.fa'], ua='B'), activate('c active', ['probe-car.fa'], ua='C'), S.wait(0.7),
        adhoc('inv', group('probe-car.fa'), 'probe-b'), S.wait(1.5)])
    for s in ('b active', 'c active'):
        accepted(t, r, s, req('24.4.2.2/p2/15)b)'))
    accepted(t, r, 'inv', req('24.4.2.2/p2/15)b)', '24.4.2.2/p2/15)b)i)'))
    got = {u: told(r, u, 'INVITE') for u in 'BC'}
    n = [len(v) for v in got.values()]
    t.check('inv', 'every user with the alias active is invited once', req('24.4.2.2/p2/15)b)i)', '24.4.2.2/p2/15)b)v)'),
            n == [1, 1], [1, 1], n)
    shows(t, 'inv', (got['C'] or [None])[0], 'called-functional-alias-URI', group('probe-car.fa'), req('24.4.2.2/p2/15)b)iv)'))
    with server_config(t, {'mcdata.adhoc.max_participants': 1}):
        r = t.run(uas(A='probe-a', B='probe-b', C='probe-c'), [
            activate('b active', ['probe-car.fa'], ua='B'), activate('c active', ['probe-car.fa'], ua='C'), S.wait(0.7),
            adhoc('over the limit', group('probe-car.fa')), S.wait(0.7)])
        refused(t, r, 'over the limit', 403, 242, req('24.4.2.2/p2/15)b)iii)'), nobody=['B', 'C'])


@case('MD.emadhoc.8', 'Ad hoc group session: members, conference event, modification')
def _(t):
    change = lambda n, dialog, add=(), remove=(), ua='A', sdp=None: S.reinvite(  # noqa: E731
        n, dialog, ua=ua, sdp=sdp, parts=[[INFO, info('adhoc-group-sds-session', mcdata_client_id='{{client_id}}')], [
            LISTS, S.lists([user(x) + ';method=INVITE' for x in add] + [user(x) + ';method=BYE' for x in remove])]])
    g = '{{xml:in b:mcdata-calling-group-id}}'
    send = lambda n, ua: D.sds(n, request_type='ad-hoc-group-sds', ua=ua, info_=dict(  # noqa: E731
        mcdata_request_uri=g, mcdata_client_id='{{client_id}}'))
    r = t.run(uas(A='probe-a', B='probe-b', C='probe-c', K='probe-k'), [
        adhoc('inv', 'probe-b'), S.expect('in b', 'INVITE', ua='B', timeout=4), S.wait(0.5),
        S.subscribe('conf', 'conference', '{{target:inv}}', [[INFO, info(mcdata_request_uri='{{xml:inv:mcdata-calling-group-id}}')]],
                    accept='application/conference-info+xml', expires='3600'), S.wait(0.7),
        change('no path', 'inv', add=['probe-c'], sdp={'path': False}), change('add', 'inv', add=['probe-c']),
        S.expect('in c', 'INVITE', ua='C', timeout=4), S.wait(0.7),
        change('over', 'inv', add=['probe-n', 'probe-l', 'probe-k', 'alice', 'bob']), S.wait(0.5),
        send('member', 'C'), S.wait(0.7), change('remove', 'inv', remove=['probe-c']), S.wait(1), send('removed', 'C'), S.wait(0.7),
        S.bye('bye', 'inv'), S.wait(0.5), adhoc('by k', 'probe-b', ua='K'), S.wait(0.7), change('no right', 'by k', add=['probe-a'], ua='K'),
        S.wait(0.5)])
    accepted(t, r, 'inv', req('24.4.2.1.1/p3/3)'))
    accepted(t, r, 'conf', req('24.4.2.1.1/p3/3)'))
    n = notified(r, 'A', 'conference-info')
    t.check('conf', 'NOTIFY of the invited user having joined and of the one added', req('24.4.2.1.1/p3/3)'),
            len(n) >= 2 and 'probe-c' in ''.join(m['body'] for m in n), 'probe-b, then probe-c', len(n))
    refused(t, r, 'no path', 488, None, req('24.3.5.1.1/p1/4)', '24.4.5.1.1/p2/2)'))
    accepted(t, r, 'add', req('24.4.5.1.1/p2/4)a)i)'))
    t.check('add', 'the added user is invited', req('24.4.5.1.1/p2/4)a)v)'), bool(r.received('in c')), 'INVITE', r.received('in c') is not None)
    refused(t, r, 'over', 403, 242, req('24.4.5.1.1/p2/4)a)i)', '24.4.5.1.1/p2/4)a)i)#2'), nobody='K')
    m = r.final('member')
    t.check('member', 'an SDS of the added user to the ad hoc group is accepted', req('24.4.5.1.1/p2/4)a)v)', '24.4.2.2/p2/17)'),
            bool(m) and m['status'] in (200, 202), '200 or 202', m and (m['status'], codes(m)))
    accepted(t, r, 'remove', req('24.4.5.1.1/p2/4)a)v)'))
    t.check('remove', 'BYE to the removed user', req('24.4.5.1.1/p2/4)a)v)'), bool(r.incoming('C', 'BYE')), 'BYE', len(r.incoming('C', 'BYE')))
    refused(t, r, 'removed', 403, None, req('24.4.5.1.1/p2/4)a)v)'))
    refused(t, r, 'no right', 403, 243, req('24.4.5.1.1/p2/3)'))
    n = len(told(r, 'A', 'INVITE'))
    t.check('no right', 'the user to add is not invited', req('24.4.5.1.1/p2/3)'), answered(r, 'no right') and not n, 0, n)


@case('MD.emadhoc.9', 'Ad hoc group FD session modified; rejoin without an MSRP path')
def _(t):
    named = dict(mcdata_client_id='{{client_id}}', mcdata_request_uri='{{xml:in b:mcdata-calling-group-id}}')
    r = t.run(uas(A='probe-a', B='probe-b', C='probe-c'), [
        adhoc('fd', 'probe-b', request_type='adhoc-group-fd-session', kind='fd', signalling=M.fd_signalling()),
        S.expect('fd b', 'INVITE', ua='B', timeout=4), S.wait(0.5),
        S.reinvite('add', 'fd', sdp={'direction': 'sendonly', 'file_selector': 'name:"probe.txt" type:text/plain size:12'},
                   parts=[[INFO, info('adhoc-group-fd-session', mcdata_client_id='{{client_id}}')],
                          [LISTS, S.lists([user('probe-c') + ';method=INVITE'])]]), S.wait(0.7), S.bye('bye', 'fd'), S.wait(0.5),
        adhoc('session', 'probe-b', 'probe-c'), S.expect('in b', 'INVITE', ua='B', timeout=4), S.wait(1),
        S.bye('left', 'in b', ua='B'), S.wait(0.3),
        D.invite('rejoin no path', 'adhoc-group-sds-session', uri='{{target:in b}}', sdp={'path': False}, ua='B', info_=named),
        D.invite('rejoin no tags', 'adhoc-group-sds-session', uri='{{target:in b}}', ua='B', info_=named, headers={'Accept-Contact': None}),
        D.invite('rejoin no fd tags', 'adhoc-group-fd-session', kind='fd', signalling=M.fd_signalling(), uri='{{target:in b}}', ua='B', info_=named,
                 headers={'Accept-Contact': None}),
        S.wait(0.3), D.invite('rejoin', 'adhoc-group-sds-session', uri='{{target:in b}}', ua='B', info_=named), S.wait(1),
        S.bye('initiator leaves', 'session'), S.wait(1),
        D.invite('initiator rejoins', 'adhoc-group-sds-session', uri='{{target:session}}', info_=named), S.wait(1),
        S.bye('end', 'initiator rejoins', headers={'Reason': 'SIP;cause=200;text="User requested release"'}), S.wait(0.5),
        D.invite('rejoin ended', 'adhoc-group-sds-session', uri='{{target:in b}}', ua='B',
                 info_=dict(mcdata_client_id='{{client_id}}')), S.wait(0.5)])
    accepted(t, r, 'fd', req('24.4.5.1.1/p2/10)c)'))
    m = accepted(t, r, 'add', req('24.4.5.1.1/p2/10)c)'))
    contact = header(m, 'contact') if m else ''
    t.check('add', 'Contact with g.3gpp.mcdata.fd', req('24.4.5.1.1/p2/10)c)'), 'g.3gpp.mcdata.fd' in contact, 'g.3gpp.mcdata.fd', contact)
    t.check('add', 'Contact with the FD ICSI', req('24.4.5.1.1/p2/10)d)'), 'icsi.mcdata.fd' in contact, 'icsi.mcdata.fd', contact)
    refused(t, r, 'rejoin no path', 488, None, req('24.4.4.1.1/p1/3)'))
    refused(t, r, 'rejoin no tags', 403, None, req('24.4.4.1.1/p1/4)a)', '24.4.4.1.1/p1/4)b)'))
    refused(t, r, 'rejoin no fd tags', 403, None, req('24.4.4.1.1/p1/4)c)', '24.4.4.1.1/p1/4)d)'))
    m = accepted(t, r, 'rejoin', req('24.4.4.1.1/p1/9)'))
    first, again = (header(x, 'contact') if x else '' for x in (r.received('in b'), m))
    ids = [re.findall(r'mcdata-session=([^;>]+)', x) for x in (first, again)]
    t.check('rejoin', 'the 200 (OK) names the session joined', req('24.4.4.1.1/p1/8)'), bool(ids[0]) and ids[0] == ids[1], ids[0], ids[1])
    accepted(t, r, 'initiator rejoins', req('24.4.4.1.1/p1/9)'))
    released = (r.sent('end') or {}).get('time', float('inf'))
    left = (r.sent('initiator leaves') or {}).get('time', 0)
    ends = [m['time'] >= released for m in r.incoming('C', 'BYE', after=left)]
    t.check('initiator leaves', 'the session goes on for the others until its initiator releases it',
            req('13.2.2.2.4.1/p1/4)'), ends == [True], 'one BYE to probe-c, after the release', ends)
    refused(t, r, 'rejoin ended', 404, None, req('24.4.4.1.1/p1/2)'))


@case('MD.emadhoc.10', 'Ad hoc group session over the time limit')
def _(t):
    with server_config(t, {'mcdata.release.max_duration_ms': 4000}):
        r = t.run(uas(A='probe-a', B='probe-b'), [adhoc('inv', 'probe-b'), S.expect('in', 'INVITE', ua='B', timeout=4), S.wait(7)])
        accepted(t, r, 'inv', req('24.4.3.1.1.1/p1'))
        for u in 'AB':
            byes = r.incoming(u, 'BYE')
            t.check('inv', f'BYE to {u}', req('24.4.3.1.1.1/p1'), len(byes) == 1, 1, len(byes))
            reason = headers(byes[0], 'reason') if byes else []
            t.check('inv', f'Reason of the BYE to {u}', req('24.4.3.1.1.1/p2+2/1)'), 'time limit' in ' '.join(reason).lower(),
                    'time limit expiry', reason)


@case('MD.emadhoc.11', 'Ad hoc group session: the initiator is answered when the first invited user accepts (MS-ANS-1)')
def _(t):
    refs = ['24.4.2.2/p3/1)', '24.4.2.2/p3/2)']
    late = dict(method='INVITE', status=200, delay=4)  # an expect step waits up to 2 s for the answer: the subscription precedes it
    no = dict(method='INVITE', status=486, warning='399 mcx.test "110 user declined the call invitation"')
    r = t.run(invited(), [
        S.rules('B', late), S.rules('C', no), adhoc('one accepts', 'probe-b', 'probe-c', wait='none'), S.expect('in', 'INVITE', ua='B', timeout=4),
        S.subscribe('conf', 'conference', '{{target:in}}', [[INFO, info(mcdata_request_uri='{{xml:in:mcdata-calling-group-id}}')]], ua='B',
                    accept='application/conference-info+xml', expires='3600'), dict(do='await', ua='A', of='one accepts', timeout=8), S.wait(0.7), S.bye('bye', 'one accepts'), S.wait(1),
        S.rules('B', no), adhoc('both refuse', 'probe-b', 'probe-c', timeout=8), S.wait(0.5),
        adhoc('one refuses', 'probe-b', timeout=8), S.wait(0.5),
        S.rules('B', dict(method='INVITE', status=200, delay=5, provisional=[180])), adhoc('given up', 'probe-b', wait='none'), S.wait(1),
        S.cancel('given up'), dict(do='await', ua='A', of='given up', timeout=3), S.wait(1)])
    m = accepted(t, r, 'one accepts', req(*refs))
    took = [a['time'] for a in r.incoming('B', 'INVITE')][:1]
    waited = m['time'] - took[0] if m and took else None
    t.check('one accepts', 'the 200 (OK) after that of the invited user, 4 s after its INVITE', req(*refs), waited is not None and waited >= 3.9, '>= 4 s', waited)
    shown = element(m, 'mcdata-calling-group-id') if m else None
    t.check('one accepts', 'the ad hoc group identity in the 200 (OK)', req('24.4.2.2/p3/1)a)i)'), bool(shown), 'an identity', shown)
    counted = [e.get('accepted') for e in events(t, 'mcdata_adhoc_member_answered')]
    t.check('one accepts', 'the 200 (OK) responses of the invited users are counted', req('24.4.2.1.1/p3/2)', '24.4.2.2/p2/12)'), 1 in counted, 1, counted)
    told_ = [(m_['time'], user('probe-a') in m_['body']) for m_ in notified(r, 'B', 'conference-info')]
    t.check('one accepts', 'a subscriber of the conference state is told that the inviting user joined, once it is answered', req('24.4.2.2/p3/3)', '24.4.2.2/p3/4)'),
            bool(m) and [x for _, x in told_][:2] == [False, True] and told_[1][0] >= m['time'] - 0.05, 'not joined, then joined', told_)
    refused(t, r, 'both refuse', 480, None, req('24.4.2.2/p2/12)'))
    refused(t, r, 'one refuses', 486, 110, req('24.4.2.2/p2/12)'))
    m = r.final('given up')
    t.check('given up', 'the cancelled INVITE is answered 487', req('24.4.2.2/p2/12)'), bool(m) and m['status'] == 487, 487, m and m['status'])
    t.check('given up', 'the invitation of the user ends (CANCEL)', req('24.4.2.2/p2/12)'), bool(r.incoming('B', 'CANCEL')), 'CANCEL', len(r.incoming('B', 'CANCEL')))


# --- an ad hoc group session within a pre-established session (24.3.2.2.1, 24.3.3.2.1, 24.3.4.2.1) --------------------------
SESSION_SDP = ('v=0\r\no=- 1 1 IN IP4 {{ip}}\r\ns=MCData\r\nc=IN IP4 {{ip}}\r\nt=0 0\r\nm=message 20000 TCP/MSRP *\r\na=path:msrp://{{ip}}:20000/probe;tcp\r\n'
               f'a=setup:actpass\r\na=sendrecv\r\na=accept-types:{SIGNALLING} application/vnd.3gpp.mcdata-payload\r\n')


def invited():
    """The UAs of an ad hoc group session: the invited users affiliated to a group, by which a separate controlling server knows
    the participating server of each."""
    return uas(A='probe-a', B=agent('probe-b', affiliate=['data-field']), C=agent('probe-c', affiliate=['data-field']))


def adhoc_refer(name, session, *names, ua='A', headers=None, kind='adhoc-group-sds-session', timeout=8, **elements):
    """A REFER to the pre-established session of an earlier step that starts an ad hoc group communication with the users named, or
    with none those meeting the criteria of the MCData-Info, which the Refer-To then points to (24.2.2.2.1 step 9)."""
    lists = '<list>' + ''.join(f'<entry uri="{n if n.startswith("{{") else user(n)}"/>' for n in names) + '</list>'
    body = [['application/sdp', SESSION_SDP, None], [INFO, info(kind, mcdata_client_id='{{client_id}}', **elements), None],
            [LISTS, f'<?xml version="1.0" encoding="UTF-8"?><resource-lists xmlns="urn:ietf:params:xml:ns:resource-lists">{lists}</resource-lists>', 'list@probe']]
    if not names:
        body = body[:1] + [[INFO, body[1][1], 'list@probe']]
    text = ''.join(f'--refer\r\nContent-Type: {t}\r\n' + (f'Content-ID: <{i}>\r\n' if i else '') + f'\r\n{x}\r\n' for t, x, i in body) + '--refer--\r\n'
    return S.request(name, 'REFER', ua=ua, uri='{{target:' + session + '}}', body=text, content_type='multipart/mixed; boundary=refer', timeout=timeout, headers={
        'Refer-To': '<cid:list@probe>', 'Refer-Sub': 'false', 'Supported': 'norefersub', 'Require': 'multiple-refer', **(headers or {})})


def leave_refer(name, session, of, ua='A', **headers):
    """The REFER "BYE" to the pre-established session for the communication an earlier REFER's 200 (OK) named in its Contact."""
    return S.request(name, 'REFER', ua=ua, uri='{{target:' + session + '}}', headers={
        'Refer-To': '<{{target:' + of + '}};method=BYE>', 'Refer-Sub': 'false', 'Supported': 'norefersub', **headers})


def rejoin_refer(name, session, of, ua='A', kind='adhoc-group-sds-session'):
    """The REFER that rejoins the communication an earlier REFER's 200 (OK) named (24.3.4.2.1): the MCData session identity in
    Refer-To, the MCData-Info in the hname "body" of its headers portion."""
    esc = lambda x: urllib.parse.quote(x, safe="-_.!~*'()[]/?:+$")  # noqa: E731
    who = '{{client_id}}'
    inner = esc(info(kind, mcdata_client_id=who)).replace(esc(who), who)
    body = [['application/sdp', SESSION_SDP], [INFO, info(kind, mcdata_client_id=who)]]
    text = ''.join(f'--refer\r\nContent-Type: {t}\r\n\r\n{x}\r\n' for t, x in body) + '--refer--\r\n'
    return S.request(name, 'REFER', ua=ua, uri='{{target:' + session + '}}', body=text, content_type='multipart/mixed; boundary=refer', headers={
        'Refer-To': '<{{target:' + of + '}}?Content-Type=' + esc(INFO) + '&body=' + inner + '>', 'Refer-Sub': 'false', 'Supported': 'norefersub'})


def adhoc_over_session(t):
    """The steps the cases on one server and on separate servers share: refused, accepted after 2 s, data, leave, rejoin, release."""
    no = dict(method='INVITE', status=486, warning='399 mcx.test "110 user declined the call invitation"')
    late, alert = dict(method='INVITE', status=200, delay=2), '{{xml:receipt:mcdata-calling-group-id}}'
    return t.run(invited(), [
        pre_invite('pre'), S.wait(0.5),
        S.rules('B', no), adhoc_refer('one refuses', 'pre', 'probe-b'), S.expect('refused', 'INVITE', ua='B'), S.wait(0.5),
        S.rules('B', late), S.rules('C', dict(late, delay=3)), adhoc_refer('go', 'pre', 'probe-b', 'probe-c', headers={'Resource-Priority': 'mcpttp.5'}),
        S.expect('in', 'INVITE', ua='B', timeout=5), S.wait(1.5), D.msrp_sds('send', 'pre', text='over the session'), D.msrp_wait('got', 'in'),
        leave_refer('leave', 'pre', 'go'), S.wait(1), S.rules('B', dict(method='INVITE', status=200)), rejoin_refer('rejoin', 'pre', 'go'), S.wait(1),
        D.msrp_sds('send again', 'pre', text='after the rejoin'), D.msrp_wait('got again', 'in'),
        leave_refer('release', 'pre', 'go', Reason='SIP;cause=200;text="User requested release"'), S.wait(1.5),
        S.rules('C', dict(method='INVITE', status=200)), adhoc_alert('alert', criteria='member:' + group('data-one')),
        S.expect('receipt', 'MESSAGE', ua='A', timeout=4, match='adhoc-alert-ind-rcvd'), S.wait(0.7),
        adhoc_refer('after alert', 'pre', alert, adhoc_grp_emg_alert_grp_ind=True), S.wait(1), leave_refer('end', 'pre', 'after alert'), S.wait(0.7),
        adhoc_alert('cancel', on=False, group_=alert), S.wait(0.5)])


def adhoc_session_checks(t, r):
    a, b = '24.3.2.2.1/', '24.3.3.2.1/'
    refused(t, r, 'one refuses', 486, 110, req(a + 'p2/10)', '24.4.2.2/p2/12)'))
    m = accepted(t, r, 'go', req(a + 'p2/10)', a + 'p2/11)', '24.4.2.2/p3/1)'))
    took = [x['time'] for x in r.incoming('B', 'INVITE')]
    waited = m['time'] - took[1] if m and len(took) > 1 else None
    t.check('go', 'the REFER is answered after the first invited user, 2 s after its INVITE', req(a + 'p2/10)', '24.4.2.2/p3/1)'), waited is not None and 1.9 <= waited < 2.9, '2 s', waited)
    got = [x['status'] for x in r.responses('go')]
    t.check('go', 'no provisional response of the INVITE reaches the client', req(a + 'p3/1)'), [x for x in got if x != 100 and x < 200] == [], 'none', got)
    shown = element(m, 'mcdata-calling-group-id') if m else None
    t.check('go', 'the ad hoc group and the focus in the 200 (OK) to the REFER', req('24.4.2.2/p3/1)a)i)'), bool(shown) and 'isfocus' in (header(m, 'contact') or ''), 'both', (shown, m and header(m, 'contact')))
    for step, at in (('send', 'got'), ('send again', 'got again')):
        t.check(step, 'the SDS over the session arrives', req(a + 'p2/11)'), r.msrp_status(step) == 200 and r.msrp(at) is not None, 'arrives', (r.msrp_status(step), bool(r.msrp(at))))
    for step in ('leave', 'rejoin', 'release', 'after alert', 'end'):
        accepted(t, r, step, req(*((b + 'p1/6)', b + 'p1/7)') if step in ('leave', 'release', 'end') else (a + 'p2/12)',) if step == 'rejoin' else (a + 'p2/11)a)',))))
    at = {s: (r.sent(s) or {}).get('time', float('inf')) for s in ('leave', 'release', 'after alert')}
    byes = {u: [x['time'] for x in r.incoming(u, 'BYE')] for u in 'BC'}
    t.check('leave', 'the communication goes on for the others', req(b + 'p1/7)'), not any(at['leave'] <= x < at['release'] for v in byes.values() for x in v), 'no BYE', byes)
    t.check('release', 'the communication ends for everyone', req(b + 'p1/7)'), all(any(at['release'] <= x < at['after alert'] for x in v) for v in byes.values()), 'BYE to both', byes)


@case('MD.emadhoc.12', 'Ad hoc group session within a pre-established session: answered with the first invited user, leave, rejoin, release (MS-ANS-1)')
def _(t):
    adhoc_session_checks(t, adhoc_over_session(t))
