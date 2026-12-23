#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Active MCData server probe, family ends: pre-established sessions refused and ended at every point, REFERs for ad hoc group
communications refused, a right withdrawn, a file that expires, an unusable message store, a recipient that listens for MSRP
over TLS."""

import contextlib
import json
import subprocess
import threading
import uuid

from mcd_cases_comms import notify
from mcd_cases_emadhoc import adhoc_refer, leave_refer
from mcd_cases_fd import fd_signal, fdi, meta, when
from mcd_cases_sds import pre_invite, pre_refer
from mcd_lib import (D, INFO, S, accepted, adhoc_alert, agent, case, events, group, info, refused, req, server_config, signalling, told, uas, uploaded, user)

ONE, OPEN = 'one-to-one-sds-session', ['data-open']


@case('MD.ends.1', 'Pre-established session refused: resource sharing not supported, SDP offers without a usable MSRP URI, no media resources')
def _(t):
    p = '18.3.2.2/p1/'
    r = t.run(uas(A='probe-a'), [pre_invite('yes'), S.wait(0.5), S.bye('bye', 'yes'), pre_invite('no path', sdp={'path': False}), pre_invite('passive', sdp={'setup': 'passive'})])
    accepted(t, r, 'yes', req(p + '3)'))
    for step in ('no path', 'passive'):
        refused(t, r, step, 488, None, req(p + '6)'))
    with server_config(t, {'mcdata.resource_sharing': 'none'}):
        r = t.run(uas(A='probe-a'), [pre_invite('none')])
    refused(t, r, 'none', 403, 226, req(p + '3)', p + '5)'))
    # an msrps offer whose TLS listener cannot be made: the server's key file holds no key
    with server_config(t, {'tls.key_file': '/config/tls/ca.crt'}):
        r = t.run(uas(A='probe-a'), [pre_invite('no media', sdp={'tls': True})])
    refused(t, r, 'no media', 500, None, req(p + '7)'))


@case('MD.ends.2', 'Pre-established session ended by the client while the called user rings, while nothing uses it; ended by the server')
def _(t):
    ringing = dict(method='INVITE', status=200, provisional=[180], delay=3)
    steps = [S.rules('B', ringing), pre_invite('pre'), S.wait(0.5), pre_refer('go', 'pre', user('probe-b'), ONE, offer=True), S.expect('in', 'INVITE', ua='B', timeout=4), S.wait(0.7), S.bye('end', 'pre'), S.wait(4)]
    p = '18.3.3.2.1/p1/1)b)'
    r = t.run(uas(A='probe-a', B='probe-b'), steps)
    accepted(t, r, 'end', req(p))
    asked = (r.sent('end') or {}).get('time', float('inf'))
    got = [m for m in r.incoming('B', 'CANCEL')]
    t.check('end', 'the INVITE that rings is cancelled', req(p, p + 'i)'), len(got) == 1 and 0 <= got[0]['time'] - asked < 1.5, 'CANCEL', [round(m['time'] - asked, 2) for m in got])
    r = t.run(uas(A='probe-a', B=agent('probe-b', ok_after_cancel=True)), steps)
    byes = [m for m in r.in_dialog('in', 'B') if m['dir'] == 'in' and m['request'] and m['method'] == 'BYE']
    t.check('end', 'a 200 (OK) that crosses the CANCEL is followed by a BYE', req(p + 'ii)'), bool(r.incoming('B', 'CANCEL')) and len(byes) == 1, 'BYE', (len(r.incoming('B', 'CANCEL')), len(byes)))

    def command():
        subprocess.run(t.lab.cli + ['exec', '-T', 'mcdata-server', 'sh', '-c', 'echo "pre-session-release all" > /run/mcx/control'], capture_output=True, timeout=20, check=False)
    closed = lambda r, since: [e['t'] - since for e in r.log if e['kind'] == 'msrp' and e['ua'] == 'A' and e.get('method') == 'closed' and e['t'] >= since - 0.05]  # noqa: E731
    r = t.run(uas(A='probe-a'), [pre_invite('pre'), S.wait(1), S.bye('end', 'pre'), S.wait(1.5)])
    m = accepted(t, r, 'end', req('18.3.3.2.1/p1/1)c)'))
    got = closed(r, r.sent('end')['time'])
    t.check('end', "the client's MSRP connection is closed", req('18.3.3.2.1/p1/1)c)', '18.3.3.2.1/p2/2)'), bool(m) and bool(got), 'closed', got)
    timer = threading.Timer(4, command)
    timer.start()
    r = t.run(uas(A='probe-a'), [pre_invite('pre'), S.wait(7)])
    timer.join()
    byes = [m for m in r.in_dialog('pre', 'A') if m['dir'] == 'in' and m['request'] and m['method'] == 'BYE']
    got = closed(r, byes[0]['time']) if byes else []
    t.check('pre', "after the 200 (OK) to the server's BYE the MSRP connection is closed", req('18.3.3.2.2/p1/5)'), bool(got), 'closed', (len(byes), got))


@case('MD.ends.3', 'REFERs for an ad hoc group communication refused: no service authorisation, no right, criteria nobody meets')
def _(t):
    p = '24.3.2.2.1/'
    r = t.run(uas(A='probe-a', B='probe-b', C=agent('probe-c', authorize=False), N='probe-l'), [
        pre_invite('pre'), pre_invite('pre n', ua='N'), S.wait(0.7), adhoc_refer('no binding', 'pre', 'probe-b', ua='C'), leave_refer('leave no binding', 'pre', 'pre', ua='C'),
        adhoc_refer('no right', 'pre n', 'probe-b', ua='N'), adhoc_refer('criteria', 'pre', comn_participants_criteria='member:' + group('data-unknown')), S.wait(0.5)])
    accepted(t, r, 'pre', req(p + 'p2/3)'))
    accepted(t, r, 'pre n', req(p + 'p2/7)'))
    refused(t, r, 'no binding', 404, 141, req(p + 'p2/3)'), nobody='B')
    refused(t, r, 'leave no binding', 404, 141, req('24.3.3.2.1/p1/2)'))
    refused(t, r, 'no right', 403, 238, req(p + 'p2/7)'), nobody='B')
    refused(t, r, 'criteria', 403, 240, req(p + 'p5/1)', p + 'p5/2)'), nobody='B')


@contextlib.contextmanager
def without_right(t, name, right, after):
    """An MCData right of a user withdrawn at the CMS some seconds into a run, and given back."""
    path = t.lab.directory / 'generated/site.json'
    before = path.read_text()

    def restart():
        t.lab.compose('restart', '-t', '2', 'cms')
        t.lab.compose('up', '-d', '--wait', '--no-recreate', 'cms')

    def withdraw():
        site = json.loads(before)
        user_ = next(u for u in site['users'] if u['username'] == name)
        for part, field in right:
            user_[part][field] = False
        path.write_text(json.dumps(site, indent=2) + '\n')
        restart()
    timer = threading.Timer(after, withdraw)
    timer.start()
    try:
        yield
    finally:
        timer.join()
        path.write_text(before)
        restart()


@case('MD.ends.4', 'The right to raise an ad hoc group emergency alert withdrawn before the criteria are modified')
def _(t):
    crit, g = 'member:' + group('data-one'), '{{xml:receipt:mcdata-calling-group-id}}'
    with without_right(t, 'probe-a', (('mcdata', 'adhoc_alert'), ('adhoc_call', 'alert')), 5):
        r = t.run(uas(A='probe-a', B='probe-b'), [
            adhoc_alert('alert', criteria=crit), S.expect('receipt', 'MESSAGE', ua='A', timeout=4, match='adhoc-alert-ind-rcvd'), S.wait(0.3), adhoc_alert('modify', criteria=crit, modify=True, group_=g),
            S.wait(14), adhoc_alert('modify again', criteria=crit, modify=True, group_=g), adhoc_alert('cancel', on=False, group_=g), S.wait(0.5)])
    accepted(t, r, 'modify', req('16.2A.2.5/p1/5)'))
    refused(t, r, 'modify again', 403, None, req('16.2A.2.5/p1/5)'))


@case('MD.ends.5', 'A file that expires: the users who have not downloaded it are told (TDC2)')
def _(t):
    # one-to-one and group; of the group, B downloads the file and C does not
    one, many = uploaded(t, to='probe-b'), uploaded(t, group_='data-open')
    a, b, c = (uuid.uuid4() for _ in range(3))
    r = t.run(uas(A=agent('probe-a', affiliate=OPEN), B=agent('probe-b', affiliate=OPEN), C=agent('probe-c', affiliate=OPEN)), [
        D.fd('one', one, to='probe-b', message=a, metadata=meta(11, availability=when(9))), D.fd('group', many, group_='data-open', conversation=c, message=b, metadata=meta(11, availability=when(9))), S.wait(1),
        D.http('get', 'GET', many, ua='B'), notify('done', c, b, kind='fd', type_='FILE DOWNLOAD COMPLETED', group_='data-open'), S.wait(13)])
    names = {}
    for ua in 'BC':
        found = [signalling(m) for m in r.incoming(ua, 'MESSAGE')]
        names[ua] = [x.get('Message ID').hex() for x in found if x and x.name == 'FD NETWORK NOTIFICATION' and x.get('FD notification type') == b'\1']
    accepted(t, r, 'one', req('12.4.2.2/p1/-1'))
    accepted(t, r, 'group', req('12.4.2.2/p1/-2'))
    has = lambda ua, mid: mid.hex in names[ua]  # noqa: E731
    t.check('one', 'the recipient that has not downloaded it is told that it expired', req('12.4.2.2/p1/-1'), has('B', a), 'FILE EXPIRED', names['B'])
    t.check('group', 'only the member that has not downloaded it is told', req('12.4.2.2/p1/-2'), has('C', b) and not has('B', b) and r.http('get').get('status') == 200, 'C, not B', (names, r.http('get').get('status')))


@case('MD.ends.6', 'The message store does not take a communication: another HTTP response than 201')
def _(t):
    with server_config(t, {'mcdata.msgstore.uri': 'https://content-server:8443'}):   # no such resource there: 404
        r = t.run(uas(A='probe-a', B='probe-b'), [D.message('on', [[INFO, info('store-comms-in-msgstore-ctrl-req', store_all_private_comms_in_msgstore=True)]], kind=''), D.sds('sds', to='probe-b'), S.wait(1.5)])
        failed = events(t, 'mcdata_msgstore_deposit_failed')
    accepted(t, r, 'sds', req('21.2.5A.1/p2'))
    t.check('sds', 'the communication reaches the other user all the same', req('21.2.5A.1/p2'), bool(told(r, 'B')), 'MESSAGE', len(told(r, 'B')))
    t.check('sds', "the store's response is taken as a failed deposit", req('21.2.5A.1/p2'), any('answered 4' in e.get('reason', '') for e in failed) if failed else 'unchecked', 'message store answered 4xx', failed[:2])


@case('MD.ends.7', 'A recipient that listens for MSRP over TLS: the server connects as TLS client')
def _(t):
    listen = dict(method='INVITE', status=200, sdp_options={'tls': True, 'setup': 'passive'})
    kinds = (('sds', D.invite('sds', 'one-to-one-sds', to='probe-b'), '6.3.1.2.2/p1/1.'), ('session', D.invite('session', ONE, to='probe-b'), '6.3.2.2.2/p1/1.'),
             ('fd', fdi('fd', 'probe-b', signalling=fd_signal()), '7.3.2.2/p1/1.'))
    steps = [S.rules('B', listen)]
    for name, invite, _ in kinds:
        data = D.msrp_send(name + ' data', name, data=b'probe file!!', content_type='application/vnd.3gpp.mcdata-file') if name == 'fd' else D.msrp_sds(name + ' data', name, text='over TLS')
        steps += [invite, S.wait(0.7), data, S.expect(name + ' in', 'INVITE', ua='B', timeout=4), D.msrp_wait(name + ' got', name + ' in'), S.wait(0.4), S.bye(name + ' bye', name), S.wait(0.4)]
    r = t.run(uas(A='probe-a', B='probe-b'), steps)
    for name, _, item in kinds:
        accepted(t, r, name, req('582:' + item))
        since, until = ((r.sent(x) or {}).get('time', 0) for x in (name, name + ' bye'))
        up = [e.get('version') for e in r.log if e['kind'] == 'msrp' and e.get('method') == 'tls' and since <= e['t'] <= until]
        t.check(name, 'the server makes the TLS connection and the data arrives over it', req('582:' + item), len(up) == 1 and r.msrp(name + ' got') is not None, 'TLS', (up, bool(r.msrp(name + ' got'))))
