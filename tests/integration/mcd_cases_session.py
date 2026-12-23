#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Active MCData server probe, family session: service authorisation and settings (TS 24.282 clause 7), the common
procedures and authorisations of clause 6.3 on SDS sessions (mcd_lib.py, mcd_lab.py)."""



from mcd_lib import (D, INFO, LOCATION, POSITION, PSI, S, accepted, agent, alert, answered, case, element, events,
                     group, header, info, notified, part, refused, req, server_config, told, uas, user)

OPEN = ['data-open']
OTHER = 'urn:uuid:00000000-0000-4000-8000-000000000001'


def settings(name, expires='4294967295', ua='A', token=False, target=None, client='{{client_id}}', etag=None, body=True, index=1):
    """A PUBLISH for poc-settings: the service authorisation (token, clause 7.2.2), settings alone (7.2.3), the log-off
    (7.2.5)."""
    extra = dict(mcdata_client_id=client)
    if token:
        extra['mcdata_access_token'] = '{{token}}' if token is True else token
    if target:
        extra['mcdata_request_uri'] = target
    xml = ('<?xml version="1.0"?><poc-settings xmlns="urn:oma:params:xml:ns:poc:poc-settings" '
           f'xmlns:mc="urn:3gpp:mcsSettings:1.0"><entity id="{client}"><mc:selected-user-profile-index>'
           f'<mc:user-profile-index>{index}</mc:user-profile-index></mc:selected-user-profile-index></entity></poc-settings>')
    return S.publish(name, 'poc-settings', [[INFO, info(**extra)], ['application/poc-settings+xml', xml]] if body else [], ua=ua,
                     uri=PSI, expires=expires, headers={'SIP-If-Match': etag} if etag else {})


# --- service authorisation (7.3) ----------------------------------------------------------------------------------------
@case('MD.session.1', 'Service authorisation refused: token; settings of another user')
def _(t):
    r = t.run(uas(A='probe-a', B=agent('probe-b', affiliate=['data-open']),
                  N=agent('probe-n', authorize=False)), [
        settings('invalid token', ua='N', token='not.a.token'),
        settings('foreign token', ua='N', token='{{ua:A:token}}'),
        settings('another user', target=user('probe-b')), settings('another client', target='{{mcdata_id}}', client=OTHER),
        settings('unknown tag', target='{{mcdata_id}}', etag='no-such-tag'), settings('log-off unknown tag', expires='0', body=False,
                                                                                    etag='no-such-tag'),
        D.sds('still bound', to='probe-b'), S.wait(0.7),
        S.subscribe('settings of another', 'poc-settings', PSI, [[INFO, info(mcdata_request_uri=user('probe-b'))]], expires='4294967295',
                    accept='application/poc-settings+xml')])
    refused(t, r, 'invalid token', 403, 101, req('7.3.3/p3/6)'))
    refused(t, r, 'foreign token', 403, 101, req('7.3.3/p3/6)'))
    refused(t, r, 'another user', 404, None, req('7.3.4/p2/6)'))
    refused(t, r, 'another client', 404, None, req('7.3.4/p2/6)'))
    refused(t, r, 'unknown tag', 412, None, req('7.3.4/p2/7)'))
    refused(t, r, 'log-off unknown tag', 412, None, req('7.3.5/p2/2)'))
    accepted(t, r, 'still bound', req('7.3.5/p2/2)'), r.status('still bound') if r.status('still bound') in (200, 202) else 200)
    refused(t, r, 'settings of another', 403, None, req('7.3.6.1/p2/3)'))


@case('MD.session.2', 'Log-off: the binding and the settings go')
def _(t):
    r = t.run(uas(A='probe-a', B='probe-b'), [
        S.subscribe('sub', 'poc-settings', PSI, [[INFO, info(mcdata_request_uri='{{mcdata_id}}')]], expires='4294967295',
                    accept='application/poc-settings+xml'), S.wait(0.7),
        settings('log-off', expires='0', body=False, etag='{{etag}}'), S.wait(1), D.sds('after', to='probe-b'),
        settings('settings after', target='{{mcdata_id}}'), S.wait(0.7)])
    accepted(t, r, 'log-off', req('7.3.5/p2/1)', '7.3.5/p2/2)', '7.3.5/p2/5)'))
    refused(t, r, 'after', 404, 141, req('7.3.5/p2/4)'), nobody='B')
    refused(t, r, 'settings after', 404, None, req('7.3.4/p2/6)'))
    n = [header(m, 'subscription-state') for m in r.incoming('A', 'NOTIFY') if 'poc-settings' in header(m, 'event')]
    t.check('log-off', 'the settings subscription ends or tells of their removal', req('7.3.5/p2/3)'), len(n) >= 2, '2 NOTIFY', n)


@case('MD.session.3', 'Service authorisation by REGISTER of a user authorised on another client')
def _(t):
    body = info(mcdata_access_token='{{token}}', mcdata_client_id=OTHER)
    r = t.run(uas(A='probe-a', S=agent('probe-a', slot=5, authorize=False, client_id=OTHER), B='probe-b'), [
        S.request('register', 'REGISTER', ua='S', uri='sip:mcx.test', parts=[[INFO, body]], to='{{identity}}',
                  headers={'Expires': '3600', 'Contact': '<sip:{{user}}@{{ip}}:{{port}};transport=tcp>;+g.3gpp.mcdata',
                           'P-Preferred-Service': None}), S.wait(1.5),
        S.publish('probe', 'presence', [[INFO, info(mcdata_request_uri='{{mcdata_id}}', mcdata_client_id=OTHER)], [
            'application/pidf+xml', '<?xml version="1.0"?><presence xmlns="urn:ietf:params:xml:ns:pidf" '
            f'xmlns:mc="urn:3gpp:ns:mcdataPresInfo:1.0" entity="{{{{mcdata_id}}}}"><tuple id="{OTHER}"><status>'
            f'<mc:affiliation group="{group("data-open")}"/></status></tuple><mc:p-id>p1</mc:p-id></presence>']], ua='S', uri=PSI),
        D.affiliate('first client', OPEN), S.wait(0.5)])
    refs = req('7.3.2/p2/2A)', '7.3.2/p2/2A)#2', '7.3.2/p2/2B)', '7.3.2/p2/2B)#2')
    refused(t, r, 'probe', 403, None, refs, title='register')
    t.check('register', 'the first client stays the authorised one', refs, r.status('first client') == 200, 200, r.status('first client'))


# --- requests of no listed form, membership, affiliation (6.3.1.1, 6.3.5) -----------------------------------------------
@case('MD.session.4', 'SIP MESSAGE of no listed form; group SDS and the affiliation of its sender and members')
def _(t):
    r = t.run(uas(A=agent('probe-a', affiliate=OPEN), B=agent('probe-b', affiliate=OPEN), C='probe-c'), [
        S.message('no icsi', [[INFO, info('one-to-one-sds')], ['text/plain', 'hello']], uri=PSI),
        D.message('no body of a kind', [['text/plain', 'hello']], kind='sds'),
        D.sds('not affiliated', group_='data-open', ua='C'), S.wait(0.5), D.sds('affiliated', group_='data-open'), S.wait(0.8),
        D.sds('other client', group_='data-open', info_=dict(mcdata_client_id=OTHER)), S.wait(0.5)])
    refused(t, r, 'no icsi', 403, None, req('6.3.1.1/p2'))
    refused(t, r, 'no body of a kind', 403, None, req('6.3.1.1/p2'))
    refused(t, r, 'not affiliated', 403, 120, req('6.3.5/p1/1.', '6.3.5/p1/2.'), nobody='A')  # B gets the SDS sent after it
    accepted(t, r, 'affiliated', req('6.3.5/p1/1.', '6.3.5/p1/2.', '6.3.5/p1/4.'), r.status('affiliated') if r.status('affiliated') in (
        200, 202) else 200)
    n = [len(told(r, u, 'MESSAGE')) for u in 'BC']
    t.check('affiliated', 'delivered to the affiliated member only', req('6.3.5/p1/1.', '6.3.5/p1/2.', '6.3.5/p1/4.'), n == [1, 0], [1, 0], n)
    refused(t, r, 'other client', 403, None, req('6.3.5/p1/3.'), nobody='C')


# --- the emergency alert of a group (6.3.7.2.1) -------------------------------------------------------------------------
@case('MD.session.5', 'Emergency alert refused: the right, the group, a dedicated group, a preconfigured group')
def _(t):
    p = '6.3.7.2.1/'
    r = t.run(uas(A='probe-a', N='probe-n', K='probe-k'), [
        alert('no right', 'data-open', ua='N'), alert('group rule', 'data-noprio'), alert('dedicated elsewhere', 'data-field', ua='K'),
        alert('preconfigured', 'data-preconf'), alert('dedicated', 'data-open', ua='K'), alert('selected', 'data-open'), S.wait(0.5),
        alert('off a', 'data-open', on=False), alert('off k', 'data-open', on=False, originated_by=user('probe-k')), S.wait(0.5)])
    for step, code, refs in (('no right', None, (p + 'p2/1)', p + 'p3#2')), ('group rule', None, (p + 'p2/1)a)ii)', p + 'p2/1)b)', p + 'p3#2')),
                             ('dedicated elsewhere', None, (p + 'p2/1)a)', p + 'p2/1)a)i)', p + 'p3#2')), ('preconfigured', 168, (p + 'p1',))):
        m = refused(t, r, step, 403, code, req(*refs))
        got = element(m, 'alert-ind') if m else 'no answer'
        t.check(step, '<alert-ind> false', req(*refs), got == 'false', 'false', got)
    accepted(t, r, 'dedicated', req(p + 'p2/1)', p + 'p2/1)a)', p + 'p2/1)a)i)', p + 'p2/1)a)ii)', p + 'p3'))
    accepted(t, r, 'selected', req(p + 'p2/1)', p + 'p2/1)b)', p + 'p3'))


# --- priority group sessions (6.3.7.1.1, 6.3.7.1.9, 6.3.7.2.3 to 6.3.7.2.6) ---------------------------------------------
def change(name, dialog, request_type='group-sds-session', ua='A', located=False, **elements):
    """A re-INVITE raising or cancelling a priority condition (clauses 6.2.8.1.x)."""
    return S.reinvite(name, dialog, ua=ua, parts=[[INFO, info(request_type, mcdata_client_id='{{client_id}}', **elements)]] + (
        [[LOCATION, POSITION]] if located else []))


# the answer to a re-INVITE with a new remote target (RFC 3261 section 12.2.1.2): the server's later requests go there
def moving(name):
    return S.rules('B', dict(method='INVITE', status=200, headers={'Contact': f'<sip:{name}@{{{{ip}}}}:{{{{port}}}};transport=tcp>'}))


def moved(t, step, name, m, refs):
    line = m['line'] if m else 'no request'
    t.check(step, 'the next request of the server goes to the Contact of the last 200 (OK)', refs, f'sip:{name}@' in line,
            f'sip:{name}@', line)


def told_by(t, r, step, tag, value, refs):
    m = r.received(step + ' in')
    got = element(m, tag) if m else 'no re-INVITE'
    t.check(step, f'<{tag}> {value} in the re-INVITE to the other participant', refs, got == value, value, got)


def heard(step, ua='B', timeout=4):
    return S.expect(step + ' in', 'INVITE', ua=ua, timeout=timeout)


@case('MD.session.6', 'Group SDS session: imminent peril, emergency with an alert, cancellation')
def _(t):
    r = t.run(uas(A=agent('probe-a', affiliate=OPEN), B=agent('probe-b', affiliate=OPEN)), [
        D.invite('inv', 'group-sds-session', group_='data-open', info_=dict(imminentperil_ind=True)), heard('inv'), S.wait(0.5),
        change('emergency', 'inv', emergency_ind=True, alert_ind=True, located=True), heard('emergency'), S.wait(0.7),
        change('invalid', 'inv', emergency_ind=False, imminentperil_ind=False),
        change('cancel', 'inv', emergency_ind=False, alert_ind=False, originated_by=user('probe-a')), heard('cancel'), S.wait(0.7),
        change('again', 'inv', emergency_ind=True), heard('again'), S.wait(0.5), change('cancel only', 'inv', emergency_ind=False),
        heard('cancel only'), S.wait(0.7),
        change('peril', 'inv', imminentperil_ind=True), heard('peril'), S.wait(0.5),
        change('peril off', 'inv', imminentperil_ind=False), heard('peril off'), S.wait(0.7)])
    accepted(t, r, 'inv', req('6.3.7.2.4/p2'))
    accepted(t, r, 'emergency', req('6.3.7.1.1/p3/3)c)', '6.3.7.1.1/p3/3)d)'))
    told_by(t, r, 'emergency', 'alert-ind', 'true', req('6.3.7.1.1/p3/3)c)'))
    m = r.received('emergency in')
    t.check('emergency', 'the location body goes along', req('6.3.7.1.1/p3/3)c)'), bool(m and part(m, LOCATION)), 'present',
            bool(m and part(m, LOCATION)))
    told_by(t, r, 'emergency', 'imminentperil-ind', 'false', req('6.3.7.1.1/p3/3)d)'))
    refused(t, r, 'invalid', 403, 150, req('6.3.7.1.9/p6'))
    accepted(t, r, 'cancel', req('6.3.7.1.9/p4/2)', '6.3.7.2.3/p1/1)'))
    told_by(t, r, 'cancel', 'alert-ind', 'false', req('6.3.7.1.1/p3/4)b)ii)A)'))
    told_by(t, r, 'cancel', 'originated-by', user('probe-a'), req('6.3.7.1.1/p3/4)b)ii)B)'))
    accepted(t, r, 'cancel only', req('6.3.7.1.9/p4/1)', '6.3.7.2.3/p1/1)'))
    accepted(t, r, 'peril', req('6.3.7.2.4/p2'))
    accepted(t, r, 'peril off', req('6.3.7.2.5/p1/1)'))


@case('MD.session.7', 'Priority group sessions refused: the right to start, the group rule, the right to cancel')
def _(t):
    on = ['data-open', 'data-noprio']
    r = t.run(uas(A=agent('probe-a', affiliate=on), B=agent('probe-b', affiliate=on), N=agent('probe-l', affiliate=on),
                  K=agent('probe-k', affiliate=on)), [
        D.invite('peril no right', 'group-sds-session', group_='data-open', ua='N', info_=dict(imminentperil_ind=True)),
        D.invite('peril group rule', 'group-sds-session', group_='data-noprio', info_=dict(imminentperil_ind=True)),
        D.invite('emergency no right', 'group-sds-session', group_='data-open', ua='N', info_=dict(emergency_ind=True)),
        D.invite('emergency group rule', 'group-sds-session', group_='data-noprio', info_=dict(emergency_ind=True)), S.wait(0.5),
        D.invite('inv', 'group-sds-session', group_='data-open', ua='K', info_=dict(emergency_ind=True)), S.wait(1),
        change('cancel no right', 'inv', ua='K', emergency_ind=False), S.wait(0.5), S.bye('bye', 'inv', ua='K'), S.wait(0.5),
        D.invite('clear', 'group-sds-session', group_='data-open'), S.wait(1), change('clear off', 'clear', emergency_ind=False), S.wait(0.5),
        S.bye('bye clear', 'clear'), S.wait(0.5),
        D.invite('peril', 'group-sds-session', group_='data-open', ua='K', info_=dict(imminentperil_ind=True)), S.wait(1),
        change('peril off no right', 'peril', ua='K', imminentperil_ind=False), S.wait(0.5)])
    refused(t, r, 'peril no right', 403, 236, req('6.3.7.2.4/p1/1)', '6.3.7.2.4/p2#2'))
    refused(t, r, 'peril group rule', 403, 236, req('6.3.7.2.4/p1/2)', '6.3.7.2.4/p2#2'))
    refused(t, r, 'emergency no right', 403, 233, req('6.3.7.2.6/p1/1)a)i)', '6.3.7.2.6/p1/2)'))
    refused(t, r, 'emergency group rule', 403, 233, req('6.3.7.2.6/p1/1)b)', '6.3.7.2.6/p1/2)'))
    accepted(t, r, 'inv', req('6.3.7.2.6/p1/1)b)'))
    refused(t, r, 'cancel no right', 403, None, req('6.3.7.2.3/p1/2)'))
    accepted(t, r, 'peril', req('6.3.7.2.4/p2'))
    refused(t, r, 'peril off no right', 403, None, req('6.3.7.2.5/p1/2)'))


# --- priority one-to-one sessions (6.3.7.1.19, 6.3.7.1.20) --------------------------------------------------------------
@case('MD.session.8', 'One-to-one SDS session raised to emergency and back, with and without the rights')
def _(t):
    one = 'one-to-one-sds-session'
    r = t.run(uas(A='probe-a', B='probe-b', K='probe-k', L='probe-l'), [
        D.invite('inv', one, to='probe-b'), heard('inv'), S.wait(0.5), moving('moved-1'),
        change('up', 'inv', one, emergency_ind=True, alert_ind=True, located=True), heard('up'), S.wait(0.5), moving('moved-2'),
        change('down', 'inv', one, emergency_ind=False, alert_ind=False), heard('down'), S.wait(0.5), S.bye('bye', 'inv'), S.wait(0.5),
        D.invite('k', one, to='probe-a', ua='K', info_=dict(emergency_ind=True)), S.wait(1),
        change('k down', 'k', one, ua='K', emergency_ind=False), S.wait(0.5), S.bye('bye k', 'k', ua='K'), S.wait(0.5),
        D.invite('k outside', one, to='probe-b', ua='K', info_=dict(emergency_ind=True)), S.wait(0.7),
        D.invite('l', one, to='probe-a', ua='L'), S.expect('l in', 'INVITE', ua='A', timeout=4), S.wait(0.5),
        change('l up', 'l', one, ua='L', emergency_ind=True, alert_ind=True), S.wait(0.7), S.bye('bye l', 'l', ua='L'), S.wait(0.5)])
    accepted(t, r, 'up', req('6.3.7.2.1/p4/1)', '6.3.7.2.1/p4/1)b)', '6.3.7.2.1/p5'))
    told_by(t, r, 'up', 'alert-ind', 'true', req('6.3.7.2.1/p4/1)', '6.3.7.2.1/p5'))
    accepted(t, r, 'down', req('6.3.7.2.3/p2/1)'))
    states = [e.get('emergency') for e in events(t, 'mcdata_session_emergency') if e.get('user_id') == user('probe-a')]
    t.check('up', 'the session is kept as in emergency (server event)', req('6.3.7.1.19/p2/5)a)'), states[:1] == [True], True, states)
    t.check('down', 'the session is no longer kept as in emergency (server event)', req('6.3.7.1.20/p2/5)a)'), states[1:2] == [False],
            False, states)
    moved(t, 'up', 'moved-1', r.received('down in'), req('6.3.7.1.21/p3/1)'))
    moved(t, 'down', 'moved-2', (r.incoming('B', 'BYE') or [None])[0], req('6.3.7.1.22/p3/1)'))
    accepted(t, r, 'k', req('6.3.7.2.6/p2/1)*1'))
    refused(t, r, 'k down', 403, None, req('6.3.7.1.20/p2/2)a)', '6.3.7.1.20/p2/2)d)', '6.3.7.2.3/p2/2)'))
    refused(t, r, 'k outside', 403, None, req('6.3.7.2.6/p2/2)'))  # its warning: MD.gaps.1 (9.2.4.4.4 step 3B)
    n = [m for m in told(r, 'B', 'INVITE') if element(m, 'mcdata-calling-user-id') == user('probe-k')]
    t.check('k outside', 'nothing reaches B', req('6.3.7.2.6/p2/2)'), answered(r, 'k outside') and not n, 'nothing', len(n))
    refused(t, r, 'l up', 403, None, req('6.3.7.1.19/p2/3)b)', '6.3.7.2.1/p5#2'))
    n = [m for m in told(r, 'A', 'INVITE') if element(m, 'emergency-ind') == 'true' and element(m, 'mcdata-calling-user-id') == user('probe-l')]
    t.check('l up', 'nothing reaches the other user', req('6.3.7.2.1/p5#2', '6.3.7.1.19/p2/3)b)'), answered(r, 'l up') and not n, 'nothing', len(n))


# --- the 200 (OK) of the terminating client (6.3.7.1.23) ----------------------------------------------------------------
TUNNEL = ('v=0\r\no=- 1 1 IN IP4 {{ip}}\r\ns=IP connectivity\r\nc=IN IP4 {{ip}}\r\nt=0 0\r\nm=application 29000 udp MCDATA\r\n'
          'a=fmtp:MCDATA mcdata-ipconn-s-port=29000\r\n')


@case('MD.session.9', "IP connectivity: the called client's MCData-Info goes to the caller")
def _(t):
    r = t.run(uas(A='probe-a', B='probe-b'), [
        S.rules('B', dict(method='INVITE', status=200, sdp_options={'raw': TUNNEL}, connect=False, parts=[[INFO, info(mc_org='Probe answer')]])),
        D.invite('inv', 'one-to-one-ipconn', to='probe-b', kind='ipconn', sdp={'raw': TUNNEL}, connect=False), S.wait(1)])
    m = accepted(t, r, 'inv', req('6.3.7.1.23/p2/9.)'))
    got = element(m, 'mc-org') if m else 'no answer'
    t.check('inv', "the called client's MCData-Info in the 200 (OK)", req('6.3.7.1.23/p2/9.)'), got == 'Probe answer', 'Probe answer', got)


@case('MD.session.10', 'The first use of a group: the server subscribes to its document')
def _(t):
    with server_config(t, {}):  # restarted: no subscription left
        r = t.run(uas(A=agent('probe-a', affiliate=['data-one']), B=agent('probe-b', affiliate=['data-one'])), [
            D.sds('sds', group_='data-one'), S.wait(3)])
        found = [m for m in t.sip_capture() if m['request'] and m['line'].startswith('SUBSCRIBE') and
                 'xcap-diff' in str(m['headers'].get('event')) and PSI in str(m['headers'].get('from'))]
    refs = req('6.3.3/p2/1)')
    accepted(t, r, 'sds', refs)
    t.check('sds', 'SUBSCRIBE for xcap-diff from the server naming the group document', refs, any(group('data-one') in m['body'] for m in found),
            group('data-one'), [m['body'][:300] for m in found] or 'no SUBSCRIBE')


@case('MD.session.11', 'A settings change is notified to the subscription of the user')
def _(t):
    r = t.run(uas(A='probe-a'), [
        S.subscribe('sub', 'poc-settings', PSI, [[INFO, info(mcdata_request_uri='{{mcdata_id}}')]], expires='4294967295',
                    accept='application/poc-settings+xml'), S.wait(1), settings('change', target='{{mcdata_id}}', index=2), S.wait(1)])
    accepted(t, r, 'sub', req('7.3.6.1/p3'))
    accepted(t, r, 'change', req('7.3.6.1/p3'))
    sent = (r.sent('change') or {}).get('time', float('inf'))
    n = [m for m in notified(r, 'A', 'poc-settings+xml') if m['time'] >= sent]
    t.check('change', 'a NOTIFY with the settings after the PUBLISH', req('7.3.6.1/p3'), bool(n), '1 or more', len(n))
