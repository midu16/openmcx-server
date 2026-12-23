#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Active MCData server probe, family sds: the refusals and rare variants of TS 24.282 clause 9 (standalone SDS over the
signalling control plane, SDS and SDS sessions over the media plane) and of TS 24.582 clause 6 (mcd_lib.py, mcd_lab.py)."""

import re
import subprocess
import threading
import urllib.parse
from xml.sax.saxutils import escape

from mcd_lib import (D, INFO, M, PSI, S, SIGNALLING, accepted, activate, adhoc_alert, agent, answered, case, element, group, header,
                     info, part, refused, req, server_config, told, uas, user)

FIELD = ['data-field']


# --- originating participating function (9.2.2.3.1) and transmission control (11.1) -----------------------------------
@case('MD.sds.1', 'Standalone SDS from a public user identity without service authorisation')
def _(t):
    r = t.run(uas(A=agent('probe-a', authorize=False), B='probe-b'), [D.sds('sds', to='probe-b'), S.wait(0.7)])
    refused(t, r, 'sds', 404, 141, req('9.2.2.3.1/p1/3)'), nobody='B')


@case('MD.sds.2', 'One-to-one SDS refused by transmission control: right, size, target')
def _(t):
    r = t.run(uas(N='probe-n', L='probe-l', A='probe-a', B='probe-b'), [
        D.sds('no right', to='probe-b', ua='N'),
        D.sds('too large for the user', to='probe-a', ua='L', text='x' * 150),
        D.sds('outside the list', to='probe-b', ua='L'),
        D.sds('too large for the signalling plane', to='probe-b', ua='A', text='x' * 1100),
        S.wait(0.7),
        D.sds('allowed', to='probe-a', ua='L', text='x' * 60), S.wait(0.7)])
    refused(t, r, 'no right', 403, 200, req('9.2.2.3.1/p1/6)', '9.2.2.3.1/p1/7)a)'), nobody='B')
    refused(t, r, 'too large for the user', 403, 202, req('9.2.2.3.1/p1/7)b)'))
    refused(t, r, 'outside the list', 403, 229, req('9.2.2.3.1/p1/7)c)'), nobody='B')
    refused(t, r, 'too large for the signalling plane', 403, 203, req('9.2.2.3.1/p1/8)'), nobody='B')
    accepted(t, r, 'allowed', req('9.2.2.3.1/p1/6)'), 202 if r.status('allowed') == 202 else 200)
    t.check('allowed', 'only the allowed SDS reaches probe-a', req('9.2.2.3.1/p1/7)b)'), len(told(r, 'A')) == 1, 1,
            len(told(r, 'A')))


# --- terminating participating function (9.2.2.3.2) -------------------------------------------------------------------
@case('MD.sds.3', 'One-to-one SDS to a user not logged on, and to one that does not take data from the sender')
def _(t):
    r = t.run(uas(A='probe-a', B='probe-b', L='probe-l'), [
        D.sds('not logged on', to='probe-c'), D.sds('not in the incoming list', to='probe-l', ua='B'), S.wait(0.7)])
    refused(t, r, 'not logged on', 404, None, req('9.2.2.3.2/p1/3)'))
    refused(t, r, 'not in the incoming list', 403, 230, req('9.2.2.3.2/p1/3a)+2i)'), nobody='L')


# --- controlling function (9.2.2.4.2) ---------------------------------------------------------------------------------
@case('MD.sds.4', 'Standalone SDS without a signalling or payload body, or with a wrong number of targets')
def _(t):
    r = t.run(uas(A='probe-a', B='probe-b', C='probe-c'), [
        D.sds('no signalling', to='probe-b', signalling=False), D.sds('no payload', to='probe-b', payload=False),
        D.sds('no list', to=None), D.sds('two entries', lists=[user('probe-b'), user('probe-c')]), S.wait(0.7)])
    refused(t, r, 'no signalling', 403, 199, req('9.2.2.4.2/p1/2)*1'), nobody='B')
    refused(t, r, 'no payload', 403, 199, req('9.2.2.4.2/p1/2)*1'), nobody='B')
    refused(t, r, 'no list', 403, 204, req('9.2.2.4.2/p1/5)b)i)'))
    refused(t, r, 'two entries', 403, 204, req('9.2.2.4.2/p1/5)b)i)'), nobody=['B', 'C'])


@case('MD.sds.5', 'One-to-one SDS above <max-data-size-sds-bytes>')
def _(t):
    with server_config(t, {'mcdata.max_data_size_sds_bytes': 300}):
        r = t.run(uas(A='probe-a', B='probe-b'), [D.sds('large', to='probe-b', text='x' * 500), S.wait(0.7)])
        refused(t, r, 'large', 403, 218, req('9.2.2.4.2/p1/5)a)'), nobody='B')


@case('MD.sds.6', 'SDS to a functional alias: one nobody activated')
def _(t):
    r = t.run(uas(A='probe-a', B='probe-b'), [
        D.sds('idle alias', lists=[group('probe-idle.fa')], info_=dict(call_to_functional_alias_ind=True)), S.wait(0.5)])
    refused(t, r, 'idle alias', 403, 145, req('9.2.2.4.2/p1/5)b)ii)A)I)'), nobody='B')


GROUP_REFUSALS = [
    # name, group, text size, sender, status, warning, requirement
    ('unknown group', 'data-unknown', 5, 'A', 404, 113, '6.3.3/p2/2)'),
    ('disabled', 'data-off', 5, 'A', 403, 115, '9.2.2.4.2/p1/6)d)'),
    ('preconfigured use only', 'data-preconf', 5, 'A', 403, 167, '9.2.2.4.2/p1/6)c)'),
    ('not a member', 'data-closed', 5, 'A', 403, 116, '9.2.2.4.2/p1/6)e)'),
    ('SDS not allowed', 'data-nosds', 5, 'A', 403, 206, '9.2.2.4.2/p1/6)f)'),
    ('no SDS enabler', 'data-noenabler', 5, 'A', 488, 207, '9.2.2.4.2/p1/6)g)'),
    ('regrouped', 'data-regrouped', 5, 'A', 403, 148, '9.2.2.4.2/p1/6)i)'),
    ('no transmit right', 'data-tx', 5, 'B', 403, 201, '9.2.2.4.2/p1/6)i)+3i)'),
    ('above the request limit', 'data-field', 900, 'A', 403, 208, '9.2.2.4.2/p1/6)i)+3ii)'),
    ('above the SDS limit', 'data-field', 500, 'A', 403, 217, '9.2.2.4.2/p1/6)i)+3iii)'),
]


@case('MD.sds.7', 'Group SDS refused by the group document')
def _(t):
    on = ['data-field', 'data-tx', 'data-nosds', 'data-noenabler']
    r = t.run(uas(A=agent('probe-a', affiliate=on), B=agent('probe-b', affiliate=on), C=agent('probe-c', affiliate=on)),
              [D.sds(n, group_=g, text='x' * size, ua=who) for n, g, size, who, *_ in GROUP_REFUSALS] + [S.wait(1)])
    for n, g, size, who, status, code, ref_ in GROUP_REFUSALS:
        refused(t, r, n, status, code, req(ref_))
    t.check('all', 'no member gets any of them', req('9.2.2.4.2/p1/6)f)', '9.2.2.4.2/p1/6)g)'),
            answered(r) and not told(r, 'C'), 0, [m['line'] for m in told(r, 'C')])


@case('MD.sds.8', 'Group SDS with nobody else affiliated, and from a member not affiliated')
def _(t):
    r = t.run(uas(A=agent('probe-a', affiliate=FIELD), B='probe-b'), [
        D.sds('alone', group_='data-field'), D.sds('not affiliated', group_='data-field', ua='B'), S.wait(0.7)])
    refused(t, r, 'alone', 403, 198, req('9.2.2.4.2/p1/6)k)ii)'), nobody='B')
    refused(t, r, 'not affiliated', 403, 120, req('6.3.5/p1/1.'), nobody='A')


# --- ad hoc group SDS (9.2.2.4.2 6A)) ---------------------------------------------------------------------------------
@case('MD.sds.9', 'Ad hoc group SDS: idle aliases only, criteria nobody meets, a user listed twice')
def _(t):
    alias = activate('activate', ['probe-desk.fa'], ua='B')
    r = t.run(uas(A='probe-a', B='probe-b', C='probe-c'), [
        D.sds('idle aliases', lists=[group('probe-idle.fa')], request_type='ad-hoc-group-sds'),
        D.sds('criteria', request_type='ad-hoc-group-sds', info_=dict(comn_participants_criteria='nobody meets this')),
        alias, S.wait(0.5),
        D.sds('twice', lists=[user('probe-b'), group('probe-desk.fa'), user('probe-c')], request_type='ad-hoc-group-sds'),
        S.wait(1)])
    refused(t, r, 'idle aliases', 403, 145, req('9.2.2.4.2/p1/6A)b)ii)B)'))
    refused(t, r, 'criteria', 403, 240, req('9.2.2.4.2/p1/6A)b)iii)#2'))
    if r.status('activate') != 200:
        t.check('twice', 'alias activated', req('9.2.2.4.2/p1/6A)b)ii)E)'), 'unchecked', 200, r.status('activate'))
        return
    n = len(told(r, 'B', 'MESSAGE'))
    t.check('twice', 'one MESSAGE to the user listed by identity and by alias', req('9.2.2.4.2/p1/6A)b)ii)E)'), n == 1, 1, n)


# --- media plane: participating function (9.2.3.3.3, 9.2.3.3.4, 9.2.4.3.3) ---------------------------------------------
@case('MD.sds.10', 'SDS INVITE refused by the participating function')
def _(t):
    r = t.run(uas(A=agent('probe-a', authorize=False), N='probe-n', L='probe-l', B='probe-b'), [
        D.invite('unknown identity', 'one-to-one-sds', to='probe-b'),
        D.invite('no right', 'one-to-one-sds', to='probe-b', ua='N'),
        D.invite('outside the list', 'one-to-one-sds', to='probe-b', ua='L'),
        D.invite('session outside the list', 'one-to-one-sds-session', to='probe-b', ua='L'),
        D.invite('not logged on', 'one-to-one-sds', to='probe-c', ua='B'),
        D.invite('not in the incoming list', 'one-to-one-sds', to='probe-l', ua='B'), S.wait(0.7)])
    refused(t, r, 'unknown identity', 404, 141, req('9.2.3.3.3/p1/3)'), nobody='B')
    refused(t, r, 'no right', 403, 200, req('9.2.3.3.3/p1/7)', '9.2.3.3.3/p1/6)'), nobody='B')
    refused(t, r, 'outside the list', 403, 229, req('9.2.3.3.3/p1/6)b)'), nobody='B')
    refused(t, r, 'session outside the list', 403, 229, req('9.2.4.3.3/p1/7)b)'), nobody='B')
    refused(t, r, 'not logged on', 404, None, req('9.2.3.3.4/p1/4)', '9.2.5.2.2.2/p1/2)i)'))
    refused(t, r, 'not in the incoming list', 403, 230, req('9.2.3.3.4/p1/4A)+2i)'), nobody='L')


# --- media plane: controlling function (9.2.3.4.4, 9.2.4.4.4) ----------------------------------------------------------
@case('MD.sds.11', 'SDS INVITE with an unusable SDP offer or a wrong number of targets')
def _(t):
    r = t.run(uas(A='probe-a', B='probe-b', C='probe-c'), [
        D.invite('no message media', 'one-to-one-sds', to='probe-b', sdp={'media': False}),
        D.invite('no path', 'one-to-one-sds', to='probe-b', sdp={'path': False}),
        D.invite('no list', 'one-to-one-sds'),
        D.invite('two entries', 'one-to-one-sds', lists=[user('probe-b'), user('probe-c')]),
        D.invite('idle alias', 'one-to-one-sds', lists=[group('probe-idle.fa')],
                 info_=dict(call_to_functional_alias_ind=True)), S.wait(0.7)])
    refused(t, r, 'no message media', 488, None, req('9.2.3.4.4/p2/2)'), nobody='B')
    refused(t, r, 'no path', 488, None, req('9.2.3.4.4/p2/2)'), nobody='B')
    refused(t, r, 'no list', 403, 204, req('9.2.3.4.4/p2/6)a)'))
    refused(t, r, 'two entries', 403, 204, req('9.2.3.4.4/p2/6)a)'), nobody=['B', 'C'])
    refused(t, r, 'idle alias', 403, 145, req('9.2.3.4.4/p2/6)a1)i)A)'))


@case('MD.sds.12', 'Group SDS INVITE refused by the group document or the affiliation')
def _(t):
    r = t.run(uas(A=agent('probe-a', affiliate=['data-field', 'data-tx']), B=agent('probe-b', affiliate=['data-tx']),
                  C='probe-c'), [
        D.invite('preconfigured', 'group-sds', group_='data-preconf'),
        D.invite('preconfigured session', 'group-sds-session', group_='data-preconf'),
        D.invite('not a member', 'group-sds', group_='data-closed'),
        D.invite('no transmit right', 'group-sds', group_='data-tx', ua='B'),
        D.invite('not affiliated', 'group-sds', group_='data-field', ua='C'),
        D.invite('alone', 'group-sds', group_='data-field'), S.wait(0.7)])
    refused(t, r, 'preconfigured', 403, 167, req('9.2.3.4.4/p2/1A)'))
    refused(t, r, 'preconfigured session', 403, 167, req('9.2.4.4.4/p2/8)b1)'))
    refused(t, r, 'not a member', 403, 116, req('9.2.3.4.4/p2/7)c)'))
    refused(t, r, 'no transmit right', 403, 201, req('9.2.3.4.4/p2/7)f)'), nobody='A')
    refused(t, r, 'not affiliated', 403, 120, req('9.2.3.4.4/p2/7)g)'), nobody='A')
    refused(t, r, 'alone', 403, 198, req('9.2.3.4.4/p2/7)i)'), nobody='C')


@case('MD.sds.13', 'Priority SDS sessions: both indications, and a group that allows none')
def _(t):
    on = ['data-noprio', 'data-field']
    r = t.run(uas(A=agent('probe-a', affiliate=on), B=agent('probe-b', affiliate=on), L=agent('probe-l', affiliate=on)), [
        D.invite('both', 'group-sds-session', group_='data-field', info_=dict(emergency_ind=True, imminentperil_ind=True)),
        D.invite('emergency', 'group-sds-session', group_='data-noprio', info_=dict(emergency_ind=True)),
        D.invite('imminent peril', 'group-sds-session', group_='data-noprio', info_=dict(imminentperil_ind=True)),
        D.invite('user imminent peril', 'group-sds-session', group_='data-field', ua='L', info_=dict(imminentperil_ind=True)),
        S.wait(0.7)])
    refused(t, r, 'both', 403, 150, req('9.2.4.4.4/p2/3A)'), nobody='B')
    m = refused(t, r, 'emergency', 403, None, req('9.2.4.4.4/p2/3B)b)'), nobody='B')
    t.check('emergency', '<emergency-ind> false in the 403', req('9.2.4.4.4/p2/3B)b)'), element(m, 'emergency-ind') == 'false',
            'false', element(m, 'emergency-ind'))
    m = refused(t, r, 'imminent peril', 403, None, req('9.2.4.4.4/p2/3C)', '9.2.4.4.4/p2/3C)b)'), nobody='B')
    t.check('imminent peril', '<imminentperil-ind> false in the 403', req('9.2.4.4.4/p2/3C)', '9.2.4.4.4/p2/3C)a)'),
            element(m, 'imminentperil-ind') == 'false', 'false', element(m, 'imminentperil-ind'))
    refused(t, r, 'user imminent peril', 403, 236, req('9.2.4.3.3/p1/7B)'), nobody=['A', 'B'])


@case('MD.sds.14', 'SDS session INVITE with <user-requested-priority>')
def _(t):
    r = t.run(uas(A='probe-a', B='probe-b'), [
        D.invite('inv', 'one-to-one-sds-session', to='probe-b', info_=dict(user_requested_priority=5)),
        S.expect('in', 'INVITE', ua='B', timeout=4), S.wait(0.5)])
    accepted(t, r, 'inv', req('9.2.4.4.3/p2/8)d)'))
    got = element(r.received('in'), 'used-priority')
    t.check('inv', '<used-priority> in the INVITE to the other user', req('9.2.4.4.3/p2/8)d)'), got is not None, 'present', got)


# --- the media plane limits (TS 24.582 6.3.1.3) ------------------------------------------------------------------------
@case('MD.sds.15', 'SDS over the media plane above the one-to-one and the group limits')
def _(t):
    r = t.run(uas(A=agent('probe-a', affiliate=FIELD), B=agent('probe-b', affiliate=FIELD)), [
        D.invite('one', 'one-to-one-sds', to='probe-b'), S.expect('one in', 'INVITE', ua='B', timeout=4), S.wait(0.5),
        D.msrp_sds('one large', 'one', text='x' * 5000), D.msrp_wait('one got', 'one in', timeout=2),
        S.bye('bye1', 'one'), S.wait(0.5),
        D.invite('two', 'group-sds', group_='data-field'), S.expect('two in', 'INVITE', ua='B', timeout=4), S.wait(0.5),
        D.msrp_sds('group SDS limit', 'two', text='x' * 500), D.msrp_wait('two got', 'two in', timeout=2),
        S.bye('bye2', 'two'), S.wait(0.5),
        D.invite('three', 'group-sds', group_='data-field'), S.expect('three in', 'INVITE', ua='B', timeout=4), S.wait(0.5),
        D.msrp_sds('group request limit', 'three', text='x' * 900), D.msrp_wait('three got', 'three in', timeout=2)])
    for step, inv, got, ref_ in (('one large', 'one', 'one got', '582:6.3.1.3/p1/1.'),
                                 ('group SDS limit', 'two', 'two got', '582:6.3.1.3/p1/2.b.'),
                                 ('group request limit', 'three', 'three got', '582:6.3.1.3/p1/2.a.')):
        accepted(t, r, inv, req(ref_))
        t.check(step, 'the SEND is answered 403', req(ref_), r.msrp_status(step) == 403, 403, r.msrp_status(step))
        t.check(step, 'nothing at the recipient', req('582:6.3.1.3/p1/3.'), r.msrp_status(step) and r.msrp(got) is None, 'nothing',
                (r.msrp(got) or {}).get('type', 'nothing'))


# --- SDS session: participating and controlling function (9.2.4.3.3, 9.2.4.3.4, 9.2.4.4.4) --------------------------------
SESSION, GROUP_SESSION = 'one-to-one-sds-session', 'group-sds-session'


@case('MD.sds.16', 'One-to-one SDS session INVITE refused')
def _(t):
    r = t.run(uas(A='probe-a', B='probe-b', C='probe-c', N=agent('probe-n', authorize=False), L='probe-l'), [
        D.invite('unknown identity', SESSION, to='probe-b', ua='N'),
        D.invite('not in the incoming list', SESSION, to='probe-l', ua='B'),
        D.invite('not logged on', SESSION, to='probe-k'),
        D.invite('no message media', SESSION, to='probe-b', sdp={'media': False}),
        D.invite('no path', SESSION, to='probe-b', sdp={'path': False}),
        D.invite('no list', SESSION), D.invite('two entries', SESSION, lists=[user('probe-b'), user('probe-c')]),
        D.invite('idle alias', SESSION, lists=[group('probe-idle.fa')], info_=dict(call_to_functional_alias_ind=True)),
        S.wait(0.7)])
    refused(t, r, 'unknown identity', 404, 141, req('9.2.4.3.3/p1/3)'), nobody='B')
    refused(t, r, 'not in the incoming list', 403, 230, req('9.2.4.3.4/p1/4A)+2i)'), nobody='L')
    refused(t, r, 'not logged on', 404, None, req('9.2.4.3.4/p1/4)', '9.2.5.3.2.2/p1/2)i)'))
    refused(t, r, 'no message media', 488, None, req('9.2.4.4.4/p2/2)'), nobody='B')
    refused(t, r, 'no path', 488, None, req('9.2.4.4.4/p2/2)'), nobody='B')
    refused(t, r, 'no list', 403, 204, req('9.2.4.4.4/p2/7)a)'))
    refused(t, r, 'two entries', 403, 204, req('9.2.4.4.4/p2/7)a)'), nobody=['B', 'C'])
    refused(t, r, 'idle alias', 403, 145, req('9.2.4.4.4/p2/7)a1)i)A)'))


@case('MD.sds.17', 'Group SDS session INVITE refused; the group rules of the standalone SDS INVITE')
def _(t):
    r = t.run(uas(A=agent('probe-a', affiliate=['data-field', 'data-nosds', 'data-noenabler']),
                  B=agent('probe-b', affiliate=['data-nosds', 'data-noenabler']), C='probe-c', N='probe-n'), [
        D.invite(f'{n} {kind}', kind, group_=g, ua=who) for kind in ('group-sds', GROUP_SESSION) for n, g, who in (
            ('SDS not allowed', 'data-nosds', 'A'), ('no SDS enabler', 'data-noenabler', 'A'))] + [
        D.invite('not a member', GROUP_SESSION, group_='data-closed'),
        D.invite('not affiliated', GROUP_SESSION, group_='data-field', ua='C'),
        D.invite('alone', GROUP_SESSION, group_='data-field'),
        D.invite('no right', GROUP_SESSION, group_='data-field', ua='N'), S.wait(0.7)])
    for kind, base in (('group-sds', '9.2.3.4.4/p2/7)'), (GROUP_SESSION, '9.2.4.4.4/p2/8)')):
        refused(t, r, 'SDS not allowed ' + kind, 403, 206, req(base + 'd)'), nobody='B')
        refused(t, r, 'no SDS enabler ' + kind, 488, 207, req(base + 'e)'), nobody='B')
    refused(t, r, 'not a member', 403, 116, req('9.2.4.4.4/p2/8)c)'))
    refused(t, r, 'not affiliated', 403, 120, req('9.2.4.4.4/p2/8)g)'), nobody='A')
    refused(t, r, 'alone', 403, 198, req('9.2.4.4.4/p2/8)i)'), nobody='C')
    refused(t, r, 'no right', 403, 200, req('9.2.4.3.3/p1/6)'), nobody='A')


@case('MD.sds.18', 'SDS session to a functional alias: 300 (Multiple Choices)')
def _(t):
    r = t.run(uas(A='probe-a', B='probe-b'), [
        activate('active', ['probe-desk.fa'], ua='B'), S.wait(0.5),
        D.invite('inv', SESSION, lists=[group('probe-desk.fa')], info_=dict(call_to_functional_alias_ind=True)), S.wait(0.5)])
    accepted(t, r, 'active', req('9.2.4.4.4/p2/7)a1)i)'))
    m = accepted(t, r, 'inv', req('9.2.4.4.4/p2/7)a1)i)'), status=300)
    contact = header(m, 'contact') if m else ''
    t.check('inv', 'Contact with a SIP URI for the session identity', req('9.2.4.4.4/p2/7)a1)i)B)I)'), 'sip:' in (contact or ''),
            'sip:...', contact)
    got = element(m, 'mcdata-request-uri') if m else None
    t.check('inv', '<mcdata-request-uri> names the user who activated the alias', req('9.2.4.4.4/p2/7)a1)i)B)II)'),
            got == user('probe-b'), user('probe-b'), got)


@case('MD.sds.19', 'MESSAGE to a Request-URI that is no public service identity of the server')
def _(t):
    other = PSI + ';probe=other'
    r = t.run(uas(A='probe-a', B='probe-b'), [
        D.sds('sds', to='probe-b', uri=other), D.fd('fd', to='probe-b', uri=other),
        D.message('discovery', [[INFO, info('msf-disc-req')]], kind='fd', uri=other), S.wait(0.5)])
    for step, ref_ in (('sds', '9.2.2.3.1/p1/5)'), ('fd', '10.2.4.3.1/p1/5)'), ('discovery', '10.2.1.3.3/p1/5)')):
        refused(t, r, step, 404, 142, req(ref_), nobody='B')


@case('MD.sds.20', 'Ad hoc group SDS to the group of an ongoing ad hoc group emergency alert')
def _(t):
    r = t.run(uas(A='probe-a', B='probe-b', C='probe-c'), [
        adhoc_alert('alert', criteria='member:' + group('data-one')),
        S.expect('receipt', 'MESSAGE', ua='A', timeout=4, match='adhoc-alert-ind-rcvd'), S.wait(0.7),
        D.sds('sds', request_type='ad-hoc-group-sds', info_=dict(
            mcdata_request_uri='{{xml:receipt:mcdata-calling-group-id}}', mcdata_client_id='{{client_id}}',
            adhoc_grp_emg_alert_grp_ind=True)), S.wait(1),
        adhoc_alert('cancel', on=False, group_='{{xml:receipt:mcdata-calling-group-id}}'), S.wait(0.5)])
    ref_ = req('9.2.2.4.2/p1/6A)b)iv)')
    accepted(t, r, 'sds', ref_)
    n = [len([m for m in told(r, u, 'MESSAGE') if part(m, SIGNALLING)]) for u in 'BC']
    t.check('sds', 'one SDS to the member of the alert, none to another user', ref_, n == [1, 0], [1, 0], n)


# --- REFER over a pre-established session refused (9.2.5.2.2.1, 9.2.5.3.2.1, 9.2.5.4.2.1) ----------------------------------
def pre_invite(name, ua='A', **kw):
    return D.invite(name, None, ua=ua, info_=dict(pre_established_session_ind=True), **kw)


def pre_refer(name, session, target, kind, ua='A', offer=False, fields=None, **elements):
    """A REFER to the session of an earlier step, its resource list entry carrying the communication's MCData-Info and,
    with offer, an SDP offer; fields: header fields in the entry's URI; target None: a Refer-To that names no resource list."""
    head = {'Refer-Sub': 'false', 'Supported': 'norefersub'}
    where = '{{target:' + session + '}}'
    if target is None:
        return S.request(name, 'REFER', ua=ua, uri=where, headers={'Refer-To': f'<{user("probe-b")}>', **head})
    esc = lambda x: urllib.parse.quote(x, safe="-_.!~*'()[]/?:+$")  # noqa: E731
    if kind.startswith('group'):
        elements['mcdata_request_uri'] = target
    sdp = ('--entry\r\nContent-Type: application/sdp\r\n\r\nv=0\r\no=- 1 1 IN IP4 {{ip}}\r\ns=MCData\r\nc=IN IP4 {{ip}}\r\nt=0 0\r\n'
           'm=message 20000 TCP/MSRP *\r\na=path:msrp://{{ip}}:20000/probe;tcp\r\na=setup:actpass\r\na=sendrecv\r\n'
           f'a=accept-types:{SIGNALLING} application/vnd.3gpp.mcdata-payload\r\n\r\n') if offer else ''
    inner = sdp + f'--entry\r\nContent-Type: {INFO}\r\n\r\n{info(kind, **elements)}\r\n--entry--\r\n'
    more = ''.join(f'&{k}={esc(v)}' for k, v in (fields or {}).items())
    uri = escape(f'{target}?Content-Type={esc("multipart/mixed;boundary=entry")}{more}&body={esc(inner)}'.replace('%7B%7Bip%7D%7D', '{{ip}}'), {'"': '&quot;'})
    text = ('--refer\r\nContent-Type: application/resource-lists+xml\r\nContent-ID: <list@probe>\r\n\r\n<?xml version="1.0" '
            'encoding="UTF-8"?><resource-lists xmlns="urn:ietf:params:xml:ns:resource-lists"><list>'
            f'<entry uri="{uri}"/></list></resource-lists>\r\n--refer--\r\n')
    return S.request(name, 'REFER', ua=ua, uri=where, headers={'Refer-To': '<cid:list@probe>', 'Require': 'multiple-refer', **head},
                     body=text, content_type='multipart/mixed; boundary=refer')


@case('MD.sds.21', 'REFER over a pre-established session refused')
def _(t):
    one, noprio = user('probe-b'), group('data-noprio')
    on = ['data-noprio']
    leave = S.request('leave no binding', 'REFER', ua='C', uri='{{target:pre}}', headers={
        'Refer-To': '<{{target:pre}};method=BYE>', 'Refer-Sub': 'false', 'Supported': 'norefersub'})
    r = t.run(uas(A=agent('probe-a', affiliate=on), B=agent('probe-b', affiliate=on), C=agent('probe-c', authorize=False), N='probe-n'), [
        pre_invite('pre'), pre_invite('pre n', ua='N'), S.wait(0.7),
        pre_refer('one no binding', 'pre', one, SESSION, ua='C'), pre_refer('group no binding', 'pre', noprio, GROUP_SESSION, ua='C'), leave,
        pre_refer('one no right', 'pre n', one, SESSION, ua='N'), pre_refer('group no right', 'pre n', noprio, GROUP_SESSION, ua='N'),
        pre_refer('no list', 'pre', None, SESSION), pre_refer('one imminent peril', 'pre', one, SESSION, imminentperil_ind=True),
        pre_refer('group both', 'pre', noprio, GROUP_SESSION, emergency_ind=True, imminentperil_ind=True),
        pre_refer('group emergency', 'pre', noprio, GROUP_SESSION, emergency_ind=True), S.wait(0.7)])
    p1, pg = '9.2.5.2.2.1/p2/', '9.2.5.3.2.1/p2/'
    for step in ('pre', 'pre n'):
        t.check(step, 'the pre-established session is there', req(p1 + '3)', pg + '3)'), r.status(step) == 200 or 'unchecked', 200,
                r.status(step))
    for step, status, code, refs in (
            ('one no binding', 404, 141, (p1 + '3)',)), ('group no binding', 404, 141, (pg + '3)',)),
            ('leave no binding', 404, 141, ('9.2.5.4.2.1/p1/2)',)), ('one no right', 403, 200, (p1 + '4)i)',)),
            ('group no right', 403, 200, (pg + '4)i)',)), ('no list', 403, 145, (p1 + '5)', pg + '5)')),
            ('one imminent peril', 403, 236, (p1 + '4)iii)',)), ('group both', 403, 150, (pg + '6A)',)),
            ('group emergency', 403, None, (pg + '6B)*1',))):
        refused(t, r, step, status, code, req(*refs), nobody='B')


# --- functional aliases somebody has active ----------------------------------------------------------------------------
@case('MD.sds.22', 'INVITE to a functional alias another user has active: SDS and FD over the media plane')
def _(t):
    to = dict(lists=[group('probe-desk.fa')], info_=dict(call_to_functional_alias_ind=True))
    r = t.run(uas(A='probe-a', B='probe-b'), [
        activate('active', ['probe-desk.fa'], ua='B'), S.wait(0.7), D.invite('sds', 'one-to-one-sds', **to),
        D.invite('fd', 'one-to-one-fd', kind='fd', signalling=M.fd_signalling(), **to), S.wait(0.5)])
    for step, p in (('sds', '9.2.3.4.4/p2/6)a1)i)'), ('fd', '10.2.5.4.4/p3/8)a1)i)')):
        accepted(t, r, 'active', req(p))
        m = refused(t, r, step, 300, None, req(p), nobody='B')
        contact = header(m, 'contact') if m else ''
        t.check(step, 'a session identity in the Contact', req(p + 'B)I)'), 'mcdata-session=' in contact, 'mcdata-session', contact)
        got = element(m, 'mcdata-request-uri') if m else None
        t.check(step, 'the user that has it active', req(p + 'B)II)'), got == user('probe-b'), user('probe-b'), got)


@case('MD.sds.23', 'Ad hoc group SDS to a list with a functional alias another user has active')
def _(t):
    r = t.run(uas(A='probe-a', B='probe-b', C='probe-c'), [
        activate('active', ['probe-desk.fa'], ua='B'), S.wait(0.7),
        D.sds('sds', lists=[group('probe-desk.fa'), user('probe-c')], request_type='ad-hoc-group-sds'), S.wait(1)])
    p = '9.2.2.4.2/p1/6A)b)ii)'
    accepted(t, r, 'active', req(p))
    accepted(t, r, 'sds', req(p))
    got = {u: told(r, u, 'MESSAGE') for u in 'BC'}
    n = [len(x) for x in got.values()]
    t.check('sds', 'the user with the alias active and the listed user get it', req(p, p + 'A)'), n == [1, 1], [1, 1], n)
    alias = element((got['B'] or [None])[0], 'called-functional-alias-URI') if got['B'] else None
    t.check('sds', 'it names the alias called', req(p + 'D)'), alias == group('probe-desk.fa'), group('probe-desk.fa'), alias)


# --- the session timer (RFC 4028) ---------------------------------------------------------------------------------------
@case('MD.sds.24', 'The session timer of a dialog held open: standalone SDS and FD over the media plane')
def _(t):
    timer = {'Supported': 'timer', 'Session-Expires': '90;refresher=uac'}
    ref_ = {'sds': req('9.2.3.3.3/p2/12)', '9.2.3.4.4/p2/5)'), 'fd': req('10.2.5.3.3/p2/12)', '10.2.5.4.4/p3/7)')}
    with server_config(t, {'mcdata.media.session_ms': 200000}):  # longer than the timer: it is not what ends the dialogs
        r = t.run(uas(A='probe-a', B='probe-b', C='probe-c'), [
            D.invite('sds', 'one-to-one-sds', to='probe-b', headers=timer),
            D.invite('fd', 'one-to-one-fd', to='probe-c', kind='fd', signalling=M.fd_signalling(), headers=timer), S.wait(3),
            S.reinvite('sds refresh', 'sds', headers=timer), S.reinvite('fd refresh', 'fd', headers=timer), S.wait(75)])
    for step, refs in ref_.items():
        accepted(t, r, step, refs)
        m = accepted(t, r, step + ' refresh', refs)
        for what, x in ((step, r.final(step)), (step + ' refresh', m)):
            got = header(x, 'session-expires') if x else ''
            t.check(what, 'Session-Expires in the 200 (OK)', refs, got.startswith('90'), '90', got or 'none')
        since = (r.sent(step + ' refresh') or {}).get('time', 0)
        byes = [round(x['time'] - since) for x in r.in_dialog(step, 'A') if x['dir'] == 'in' and x['request'] and x['method'] == 'BYE']
        t.check(step, 'without a further refresh the session ends in time', refs, bool(byes) and 30 <= byes[0] <= 90, '30 to 90 s', byes or 'no BYE')


# --- a recipient that is the passive MSRP end (TS 24.582) ---------------------------------------------------------------
@case('MD.sds.25', 'The recipient answers a=setup:passive: the server connects and binds the connection')
def _(t):
    passive = dict(method='INVITE', status=200, sdp=True, sdp_options={'setup': 'passive'})
    kinds = (('sds', 'one-to-one-sds', dict(to='probe-b'), ('6.2.1.3/p1/1.a.', '6.3.1.2.2/p1/3.a.', '6.3.1.2.2/p1/5.')),
             ('session', SESSION, dict(to='probe-b'), ('6.2.2.3/p1/1.a.', '6.3.2.2.2/p1/3.a.', '6.3.2.2.2/p1/5.')),
             ('fd', 'one-to-one-fd', dict(to='probe-b', kind='fd', signalling=M.fd_signalling()),
              ('7.2.3/p1/1.a.', '7.3.2.2/p1/3.a.', '7.3.2.2/p1/5.')))
    steps = [S.rules('B', passive)]
    for name, request, kw, _ in kinds:
        steps += [D.invite(name, request, **kw), S.wait(0.5)] + ([D.msrp_sds('send', name)] if name == 'sds' else [])
        steps += [S.expect(name + ' in', 'INVITE', ua='B', timeout=4), S.wait(1), S.bye(name + ' bye', name),
                  S.wait(0.7)]
    r = t.run(uas(A='probe-a', B='probe-b'), steps)
    for name, _, _, refs in kinds:
        accepted(t, r, name, req(*('582:' + x for x in refs)))
        since, until = ((r.sent(x) or {}).get('time', 0) for x in (name, name + ' bye'))
        got = [e for e in r.log if e['kind'] == 'msrp' and e['ua'] == 'B' and e['dir'] == 'in' and since <= e['t'] <= until
               and e.get('method') == 'SEND']
        t.check(name, 'the server connects and its first request is an empty SEND', req(*('582:' + x for x in refs)),
                bool(got) and not got[0].get('hex'), 'empty SEND', [(e['method'], len(e.get('hex') or '') // 2) for e in got] or 'nothing')


# --- the pre-established session itself (18.3) --------------------------------------------------------------------------
@case('MD.sds.26', 'Pre-established session: ended while in use, modified by the client and by the server; emergency without the right')
def _(t):
    def command():
        split = (t.lab.directory / 'generated/mcdata-part-1.json').exists()  # there the participating server has the session
        subprocess.run(t.lab.cli + ['exec', '-T', 'mcdata-part-1' if split else 'mcdata-server', 'sh', '-c', 'echo "pre-session-modify all" > /run/mcx/control'],
                       capture_output=True, timeout=20, check=False)
    r = t.run(uas(A='probe-a', B='probe-b', K='probe-k'), [
        pre_invite('pre k', ua='K'), S.wait(0.5), pre_refer('emergency', 'pre k', user('probe-b'), SESSION, ua='K', emergency_ind=True),
        S.wait(0.5), pre_invite('pre'), S.wait(0.5), S.reinvite('offer', 'pre'), S.wait(0.5),
        pre_refer('go', 'pre', user('probe-b'), SESSION, offer=True), S.expect('in', 'INVITE', ua='B', timeout=4), S.wait(1), S.bye('end', 'pre'),
        S.wait(1)])
    refused(t, r, 'emergency', 403, 233, req('9.2.5.2.2.1/p2/4)ii)'))
    m = accepted(t, r, 'offer', req('18.3.4.2.1/p1/2)a)'))
    t.check('offer', 'an SDP answer with the MSRP media', req('18.3.4.2.1/p1/2)a)'), bool(m) and 'm=message' in m['body'], 'm=message',
            m and m['body'][:200])
    refs = req('18.3.3.2.1/p1/1)a)', '18.3.3.2.1/p2/1)', '18.3.3.2.1/p2/3)')
    t.check('go', 'the communication reaches the other user', refs, bool(r.received('in')), 'INVITE', bool(r.received('in')))
    accepted(t, r, 'end', refs)
    byes = [x for x in r.in_dialog('in', 'B') if x['dir'] == 'in' and x['request'] and x['method'] == 'BYE']
    t.check('end', 'the other user is released', refs, bool(byes), 'BYE', len(byes))
    timer = threading.Timer(5, command)
    timer.start()
    r = t.run(uas(A='probe-a'), [pre_invite('pre'), S.wait(9)])
    timer.join()
    got = [x for x in r.in_dialog('pre', 'A') if x['dir'] == 'in' and x['request'] and x['method'] == 'INVITE']
    t.check('pre', 'a re-INVITE of the server in the dialog, with an SDP offer', req(*[f'18.3.4.2.2/p1/{i})' for i in '123']),
            bool(got) and 'm=message' in got[0]['body'], 're-INVITE', [x['body'][:200] for x in got] or 'none')


@case('MD.sds.27', 'Pre-established session with ICE: the candidate in the answer, the checks, a communication under ICE (MS-ICE-1)')
def _(t):
    r = t.run(uas(A='probe-a', B='probe-b', C='probe-c', K='probe-k', M='probe-m'), [
        pre_invite('with', sdp={'ice': True}), pre_invite('without', ua='C'), pre_invite('wrong', ua='K', sdp={'ice': {'password': 'not-the-password-of-it'}}),
        pre_invite('unchecked', ua='M', sdp={'ice': {'checks': False}}), S.wait(0.5), S.reinvite('offer', 'with', sdp={'ice': True}), S.wait(0.3),
        pre_refer('go', 'with', user('probe-b'), SESSION, offer=True), S.expect('in', 'INVITE', ua='B', timeout=4), S.wait(1),
        D.msrp_sds('send', 'with', text='under ICE'), D.msrp_wait('got', 'in'), D.msrp_sds('back', 'in', text='and back', ua='B'), D.msrp_wait('answer', 'with', ua='A'),
        S.bye('end', 'with'), S.wait(0.5)])
    media = lambda ua, name: ((r.ua(ua).get('dialogs') or {}).get((r.ua(ua).get('names') or {}).get(name)) or {}).get('remote') or {}  # noqa: E731
    gives, runs = req('18.3.2.2/p1/9)e)'), req('18.3.2.2/p1/12)')
    m = accepted(t, r, 'with', gives)
    got, body = media('A', 'with'), m['body'] if m else ''
    ice = got.get('ice') or {}
    words = [c.split() for c in ice.get('candidate', [])]
    default = [w for w in words if w[2:3] == ['TCP'] and w[4:6] == [got.get('address'), str(got.get('message'))]]
    t.check('with', 'a user fragment and a password in the SDP answer', gives, [len(x[0]) >= n for x, n in ((ice.get('ice-ufrag') or [''], 4), (ice.get('ice-pwd') or [''], 22))] == [True, True],
            'both', {k: v for k, v in ice.items() if k != 'candidate'})
    t.check('with', 'the passive TCP candidate of the MSRP listener, the default of the m= line', gives,
            bool(default) and default[0][6:] == ['typ', 'host', 'tcptype', 'passive'] and got.get('setup') == 'passive', 'the candidate', ice.get('candidate'))
    seen = got.get('ice_checks') or {}
    t.check('with', 'the check of the client is answered with its own transport address, the nomination too', runs,
            seen.get('completed') is True and seen.get('mapped') == list(seen.get('own') or []), 'completed', seen)
    peer = seen.get('check') or {}
    own = re.search(r'a=ice-ufrag:(\S+)', (r.sent('with') or {}).get('body', ''))
    t.check('with', 'the server checks the pair itself: controlled, both user fragments, signed with the password of the client', runs,
            bool(own and ice) and peer == dict(username=f"{own[1]}:{ice['ice-ufrag'][0]}", controlled=True, priority=True, signed=True, use_candidate=False),
            'the check', peer or None)
    m = accepted(t, r, 'offer', gives)
    t.check('offer', 'the same ICE description in the answer to a later offer', gives, bool(ice) and bool(m) and all(f'{k}:{v}' in m['body'] for k, vs in ice.items() for v in vs),
            'unchanged', m and re.findall(r'a=(?:ice|cand)[^\r\n]*', m['body']))
    t.check('send', 'an SDS of the client under ICE arrives', runs, seen.get('completed') is True and r.msrp_status('send') == 200 and r.msrp('got') is not None, 'arrives',
            (r.msrp_status('send'), bool(r.msrp('got'))))
    t.check('back', 'an SDS to the client under ICE arrives', runs, seen.get('completed') is True and r.msrp('answer') is not None, 'arrives', bool(r.msrp('answer')))
    m = accepted(t, r, 'without', gives)
    t.check('without', 'no ICE attributes in the answer to an offer without ICE', gives, bool(m) and not re.search('a=(ice-|candidate)', m['body']), 'none',
            m and re.findall(r'a=(?:ice|cand)[^\r\n]*', m['body']))
    bad = media('K', 'wrong').get('ice_checks') or {}
    t.check('wrong', 'a check with another password is answered 401 and never completes', runs, bad.get('error') == 401 and not bad.get('completed'), 401, bad)
    ended = [x for x in r.log if x.get('kind') == 'msrp' and x.get('ua') == 'M' and x.get('method') == 'closed']
    t.check('unchecked', 'MSRP without checks on a session with ICE is not answered: the connection ends', runs,
            bool(media('M', 'unchecked').get('ice')) and bool(ended), 'closed', len(ended))
