#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Active MCData server probe, family fd: the refusals and rare variants of TS 24.282 clause 10 (media storage function
discovery, FD using HTTP, FD over the media plane), clause 11.2 and clause 21.3 (storage control)."""

import re
import time
import uuid

from mcd_lib import (D, INFO, M, S, SIGNALLING, accepted, agent, answered, case, codes, element, group, info, octets, refused, req,
                     signalling, told, uas, uploaded, user)

ALL = ['data-field', 'data-tx', 'data-nosds', 'data-noenabler', 'data-open']
CTRL = 'application/vnd.3gpp.mcdata-msgstore-ctrl-request+xml'


def meta(size, name='probe.txt', availability=None):
    """TS 24.282 clause 15.2.17: the Metadata of a file."""
    lines = [f'file-selector:name:"{name}" type:text/plain size:{size}']
    if availability:
        lines.append('file-availability:' + availability)
    return '\r\n'.join(lines)


def when(seconds):
    return time.strftime('%a, %d %b %Y %H:%M:%S +0000', time.gmtime(time.time() + seconds))


def selector(size):
    return {'file_selector': f'name:"probe.txt" type:text/plain size:{size}'}


# --- discovery of the media storage function (10.2.1.3) ----------------------------------------------------------------
def discover(name, group_=None, ua='A', body=True, **kw):
    fields = dict(mcdata_client_id='{{client_id}}')
    if group_:
        fields['mcdata_calling_group_id'] = group(group_)
    parts = [[INFO, info('msf-disc-req', **fields)]] if body else [['text/plain', 'probe']]
    return D.message(name, parts, kind='fd', ua=ua, **kw)


@case('MD.fd.1', 'Discovery of the media storage function refused')
def _(t):
    r = t.run(uas(A=agent('probe-a', affiliate=ALL), B=agent('probe-b', affiliate=['data-tx']), N='probe-n',
                  L=agent('probe-l', authorize=False)), [
        discover('unknown identity', ua='L'), discover('no right', ua='N'), discover('no info body', body=False),
        discover('preconfigured', 'data-preconf'), discover('not a member', 'data-closed'),
        discover('FD not allowed', 'data-nosds'), discover('no FD enabler', 'data-noenabler'),
        discover('no transmit right', 'data-tx', ua='B'), discover('not affiliated', 'data-field', ua='B')])
    for step, status, code, ref_ in (
            ('unknown identity', 404, 141, '10.2.1.3.3/p1/3)'), ('no right', 403, 200, '10.2.1.3.3/p1/6)'),
            ('no info body', 403, 199, '10.2.1.3.4/p1/2)'), ('preconfigured', 403, 167, '10.2.1.3.4/p1/4)b1)'),
            ('not a member', 403, 116, '10.2.1.3.4/p1/4)c)'), ('FD not allowed', 403, 213, '10.2.1.3.4/p1/4)d)'),
            ('no FD enabler', 488, 214, '10.2.1.3.4/p1/4)e)'), ('no transmit right', 403, 201, '10.2.1.3.4/p1/4)f)i)'),
            ('not affiliated', 403, 120, '10.2.1.3.4/p1/4)f)ii)')):
        refused(t, r, step, status, code, req(ref_))


# --- FD using HTTP: participating functions (10.2.4.3) and transmission control ------------------------------------------
@case('MD.fd.2', 'FD request refused by the participating functions')
def _(t):
    url = uploaded(t)
    r = t.run(uas(A=agent('probe-a', authorize=False), N='probe-n', L='probe-l', B='probe-b'), [
        D.fd('unknown identity', url, to='probe-b'), D.fd('no right', url, to='probe-b', ua='N'),
        D.fd('outside the list', url, to='probe-b', ua='L'), D.fd('not logged on', url, to='probe-c', ua='B'),
        D.fd('not in the incoming list', url, to='probe-l', ua='B'), S.wait(0.7)])
    refused(t, r, 'unknown identity', 404, 141, req('10.2.4.3.1/p1/3)'), nobody='B')
    refused(t, r, 'no right', 403, 200, req('10.2.4.3.1/p1/7)a)', '10.2.4.3.1/p1/6)'), nobody='B')
    refused(t, r, 'outside the list', 403, 229, req('10.2.4.3.1/p1/7)c)'), nobody='B')
    refused(t, r, 'not logged on', 404, None, req('10.2.4.3.2/p2/3)'))
    refused(t, r, 'not in the incoming list', 403, 230, req('10.2.4.3.2/p2+2/5A)+2i)'), nobody='L')


@case('MD.fd.3', 'One-to-one FD request with a file size above <MaxData1To1>')
def _(t):
    url = uploaded(t)
    r = t.run(uas(A='probe-a', L='probe-l'), [D.fd('large', url, to='probe-a', ua='L', metadata=meta(500)), S.wait(0.7)])
    refused(t, r, 'large', 403, 202, req('10.2.4.3.1/p1/7)b)'), nobody='A')


# --- FD using HTTP: controlling function (10.2.4.4.2) --------------------------------------------------------------------
@case('MD.fd.4', 'FD request with wrong bodies, payload or targets')
def _(t):
    url = uploaded(t)
    ids = lambda: (uuid.uuid4(), uuid.uuid4())  # noqa: E731
    r = t.run(uas(A='probe-a', B='probe-b', C='probe-c'), [
        D.fd('no signalling', to='probe-b', signalling=False),
        D.fd('another message type', to='probe-b', signalling=M.data_payload((url, 'FILEURL'))),
        D.fd('no payload IE', to='probe-b', signalling=M.fd_signalling(*ids())),
        D.fd('two URLs', to='probe-b', signalling=M.fd_signalling(*ids(), url, extra=M.payload_ie(url, 'FILEURL'))),
        D.fd('content type TEXT', to='probe-b', signalling=M.fd_signalling(*ids(), extra=M.payload_ie(url, 'TEXT'))),
        D.fd('unknown file', re.sub(r'/files/[^/]+/', '/files/' + uuid.uuid4().hex + '/', url), to='probe-b'),
        D.fd('no list', url), D.fd('two entries', url, lists=[user('probe-b'), user('probe-c')]),
        D.fd('idle alias', url, lists=[group('probe-idle.fa')], info_=dict(call_to_functional_alias_ind=True)), S.wait(0.7)])
    for step, status, code, ref_ in (
            ('no signalling', 403, 199, '10.2.4.4.2/p2/3)*1'), ('another message type', 403, 209, '10.2.4.4.2/p2/5)'),
            ('no payload IE', 403, 210, '10.2.4.4.2/p2/6)'), ('two URLs', 403, 210, '10.2.4.4.2/p2/6)'),
            ('content type TEXT', 403, 211, '10.2.4.4.2/p2/7)a)'), ('unknown file', 403, 212, '10.2.4.4.2/p2/7)b)'),
            ('no list', 403, 205, '10.2.4.4.2/p2/10)a)'), ('two entries', 403, 205, '10.2.4.4.2/p2/10)a)'),
            ('idle alias', 403, 145, '10.2.4.4.2/p2/10)b)ii)')):
        refused(t, r, step, status, code, req(ref_))
    t.check('all', 'none of them reaches the target', req('10.2.4.4.2/p2/6)', '10.2.4.4.2/p2/7)a)', '10.2.4.4.2/p2/7)b)'),
            answered(r) and not told(r, 'B'), 0, len(told(r, 'B')))


@case('MD.fd.5', 'Group FD request refused by the group document or the affiliation')
def _(t):
    url = uploaded(t, group_='data-field')
    r = t.run(uas(A=agent('probe-a', affiliate=ALL), B=agent('probe-b', affiliate=['data-tx', 'data-nosds', 'data-noenabler']),
                  C='probe-c'), [
        D.fd('preconfigured', url, group_='data-preconf'), D.fd('not a member', url, group_='data-closed'),
        D.fd('FD not allowed', url, group_='data-nosds'), D.fd('no FD enabler', url, group_='data-noenabler'),
        D.fd('no transmit right', url, group_='data-tx', ua='B'),
        D.fd('above the group limit', url, group_='data-field', metadata=meta(2500)),
        D.fd('above the request limit', url, group_='data-field', metadata=meta(1500)),
        D.fd('not affiliated', url, group_='data-field', ua='C'), D.fd('alone', url, group_='data-field'), S.wait(0.7)])
    for step, status, code, ref_ in (
            ('preconfigured', 403, 167, '10.2.4.4.2/p2/12)b1)'), ('not a member', 403, 116, '10.2.4.4.2/p2/12)c)'),
            ('FD not allowed', 403, 213, '10.2.4.4.2/p2/12)d)'), ('no FD enabler', 488, 214, '10.2.4.4.2/p2/12)e)'),
            ('no transmit right', 403, 201, '10.2.4.4.2/p2/12)f)i)'),
            ('above the group limit', 403, 208, '10.2.4.4.2/p2/12)f)iii)'),
            ('above the request limit', 403, 208, '10.2.4.4.2/p2/12)f)ii)'),
            ('not affiliated', 403, 120, '10.2.4.4.2/p2/12)g)'), ('alone', 403, 198, '10.2.4.4.2/p2/12)i)')):
        refused(t, r, step, status, code, req(ref_))
    t.check('all', 'none of them reaches a member', req('10.2.4.4.2/p2/12)d)', '10.2.4.4.2/p2/12)e)'),
            answered(r) and not told(r, 'B'), 0, len(told(r, 'B')))


@case('MD.fd.6', 'FD HTTP TERMINATION without identifiers, and for an unknown transmission')
def _(t):
    zero = uuid.UUID(int=0)
    term = lambda name, c, m: D.message(name, [[INFO, info('one-to-one-fd')], [SIGNALLING, octets(  # noqa: E731
        M.fd_http_termination(c, m, 'TERMINATION REQUEST'))]], kind='fd')
    r = t.run(uas(A='probe-a'), [term('no identifiers', zero, zero), term('no Message ID', uuid.uuid4(), zero),
                                 term('unknown', uuid.uuid4(), uuid.uuid4())])
    refused(t, r, 'no identifiers', 403, 223, req('10.2.4.4.2/p2/11)a)'))
    refused(t, r, 'no Message ID', 403, 223, req('10.2.4.4.2/p2/11)a)'))
    refused(t, r, 'unknown', 404, 224, req('10.2.4.4.2/p2/11)b)'))


@case('MD.fd.7', 'The availability of a file: the default, and a shorter one of its Metadata')
def _(t):
    one, two = uploaded(t), uploaded(t)
    ids = {n: (uuid.uuid4(), uuid.uuid4()) for n in ('with', 'without')}
    r = t.run(uas(A='probe-a', B='probe-b'), [
        D.fd('with', one, to='probe-b', conversation=ids['with'][0], message=ids['with'][1], metadata=meta(11, availability=when(8))),
        D.fd('without', two, to='probe-b', conversation=ids['without'][0], message=ids['without'][1], metadata=meta(11)),
        S.wait(26)])
    sent = {n: (r.sent(n) or {}).get('time') for n in ids}
    seen = {}
    for m in r.incoming('B', 'MESSAGE'):  # the client that has not downloaded it (12.4.2.2)
        s = signalling(m)
        for n, (_, mid) in ids.items():
            if s is not None and 'NETWORK' in s.name and s.message_id == mid:
                seen[n] = round(m['time'] - sent[n], 1)
    t.check('with', 'expiry notification at the time of the Metadata', req('10.2.4.4.2/p2/9)a)'),
            'with' in seen and 5 <= seen['with'] <= 13, 'after about 8 s', seen.get('with', 'none'))
    t.check('without', 'expiry notification after the default time (20 s)', req('10.2.4.4.2/p2/9)b)'),
            'without' in seen and 17 <= seen['without'] <= 25, 'after about 20 s', seen.get('without', 'none'))


@case('MD.fd.8', 'Mandatory download at and above the automatic reception limit')
def _(t):
    url = uploaded(t)
    on = ['data-field']
    r = t.run(uas(A=agent('probe-a', affiliate=on), B=agent('probe-b', affiliate=on)), [
        step for n, size, kw in (('user at', 64, dict(to='probe-b')), ('user above', 65, dict(to='probe-b')),
                                 ('group at', 64, dict(group_='data-field')), ('group above', 65, dict(group_='data-field')))
        for step in (D.fd(n, url, metadata=meta(size), **kw), S.expect(n + ' in', 'MESSAGE', ua='B', timeout=4, match='mcdata-signalling'))])
    for n, want, ref_ in (('user at', True, '11.2/p1/3)'), ('user above', False, '11.2/p1/3)'),
                          ('group at', True, '11.2/p1/4)'), ('group above', False, '11.2/p1/4)')):
        s = signalling(r.received(n + ' in'))
        got = None if s is None else bool(s.mandatory_download)
        t.check(n, 'the Mandatory download IE is ' + ('present' if want else 'absent'),
                req(ref_, '10.2.4.4.1/p2/5)a)', '11.2/p1/1)', *(('10.2.4.4.1/p2/5)b)', '11.2/p1/5)') if want else ())), got == want, want, got)


# --- FD over the media plane (10.2.5) -------------------------------------------------------------------------------------
def fd_signal():
    return M.fd_signalling(uuid.uuid4(), uuid.uuid4(), metadata=meta(12))


def fdi(name, to=None, session='one-to-one-fd', **kw):
    kw.setdefault('signalling', fd_signal())
    return D.invite(name, session, to=to, kind='fd', **kw)


@case('MD.fd.9', 'FD INVITE refused by the participating functions')
def _(t):
    r = t.run(uas(A=agent('probe-a', authorize=False), N='probe-n', L='probe-l', B='probe-b'), [
        fdi('unknown identity', 'probe-b'), fdi('no right', 'probe-b', ua='N'), fdi('outside the list', 'probe-b', ua='L'),
        fdi('not logged on', 'probe-c', ua='B'), fdi('not in the incoming list', 'probe-l', ua='B'), S.wait(0.7)])
    refused(t, r, 'unknown identity', 404, 141, req('10.2.5.3.3/p1/3)'), nobody='B')
    refused(t, r, 'no right', 403, 200, req('10.2.5.3.3/p1/7)a)', '10.2.5.3.3/p1/6)'), nobody='B')
    refused(t, r, 'outside the list', 403, 229, req('10.2.5.3.3/p1/7)c)'), nobody='B')
    refused(t, r, 'not logged on', 404, None, req('10.2.5.3.4/p1/4)'))
    refused(t, r, 'not in the incoming list', 403, 230, req('10.2.5.3.4/p1/4A)+2i)'), nobody='L')


@case('MD.fd.10', 'FD INVITE too large, and priority FD of a user without the right')
def _(t):
    on = ['data-field']
    r = t.run(uas(A=agent('probe-a', affiliate=on), L=agent('probe-l', affiliate=on)), [
        fdi('too large', 'probe-a', ua='L', sdp=selector(500)),
        fdi('emergency', session='group-fd', group_='data-field', ua='L', info_=dict(emergency_ind=True)),
        fdi('imminent peril', session='group-fd', group_='data-field', ua='L', info_=dict(imminentperil_ind=True)), S.wait(0.7)])
    refused(t, r, 'too large', 403, 202, req('10.2.5.3.3/p1/7)b)'), nobody='A')
    refused(t, r, 'emergency', 403, 233, req('10.2.5.3.3/p1/7A)'), nobody='A')
    refused(t, r, 'imminent peril', 403, 236, req('10.2.5.3.3/p1/7B)'), nobody='A')


@case('MD.fd.11', 'FD INVITE with an unusable offer, signalling body or target')
def _(t):
    r = t.run(uas(A='probe-a', B='probe-b', C='probe-c'), [
        fdi('no message media', 'probe-b', sdp={'media': False}), fdi('no path', 'probe-b', sdp={'path': False}),
        fdi('no signalling', 'probe-b', signalling=None), fdi('undecodable', 'probe-b', signalling=b'\x02\x00'),
        fdi('no list'), fdi('two entries', lists=[user('probe-b'), user('probe-c')]),
        fdi('idle alias', lists=[group('probe-idle.fa')], info_=dict(call_to_functional_alias_ind=True)), S.wait(0.7)])
    for step, status, code, ref_ in (
            ('no message media', 488, None, '10.2.5.4.4/p3/3)'), ('no path', 488, None, '10.2.5.4.4/p3/3)'),
            ('no signalling', 403, 199, '10.2.5.4.4/p3/4)'), ('undecodable', 488, None, '10.2.5.4.4/p3/4)'),
            ('no list', 403, 205, '10.2.5.4.4/p3/8)b)i)'), ('two entries', 403, 205, '10.2.5.4.4/p3/8)b)i)'),
            ('idle alias', 403, 145, '10.2.5.4.4/p3/8)a1)i)A)')):
        refused(t, r, step, status, code, req(ref_))
    t.check('all', 'none of them reaches the target', req('10.2.5.4.4/p3/3)'), answered(r) and not told(r, 'B'), 0,
            len(told(r, 'B')))


@case('MD.fd.12', 'Group FD INVITE refused by the group document, the affiliation or the priority')
def _(t):
    on = ALL + ['data-noprio']
    r = t.run(uas(A=agent('probe-a', affiliate=on), B=agent('probe-b', affiliate=['data-tx', 'data-noprio']), C='probe-c'), [
        fdi(n, session='group-fd', group_=g, ua=who, info_=extra) for n, g, who, extra in (
            ('both', 'data-noprio', 'A', dict(emergency_ind=True, imminentperil_ind=True)),
            ('emergency', 'data-noprio', 'A', dict(emergency_ind=True)),
            ('imminent peril', 'data-noprio', 'A', dict(imminentperil_ind=True)),
            ('preconfigured', 'data-preconf', 'A', None), ('not a member', 'data-closed', 'A', None),
            ('FD not allowed', 'data-nosds', 'A', None), ('no FD enabler', 'data-noenabler', 'A', None),
            ('no transmit right', 'data-tx', 'B', None), ('not affiliated', 'data-field', 'C', None),
            ('alone', 'data-field', 'A', None))] + [S.wait(0.7)])
    refused(t, r, 'both', 403, 150, req('10.2.5.4.4/p3/3A)'), nobody='B')
    for step, tag, refs in (('emergency', 'emergency-ind', ('10.2.5.4.4/p3/3B)a)', '10.2.5.4.4/p3/3B)b)')),
                            ('imminent peril', 'imminentperil-ind', ('10.2.5.4.4/p3/3C)', '10.2.5.4.4/p3/3C)a)',
                                                                     '10.2.5.4.4/p3/3C)b)'))):
        m = refused(t, r, step, 403, None, req(*refs), nobody='B')
        t.check(step, f'<{tag}> false in the 403', req(*refs), element(m, tag) == 'false', 'false', element(m, tag))
    for step, status, code, ref_ in (
            ('preconfigured', 403, 167, 'b1)'), ('not a member', 403, 116, 'c)'), ('FD not allowed', 403, 213, 'd)'),
            ('no FD enabler', 488, 214, 'e)'), ('no transmit right', 403, 201, 'f)i)'), ('not affiliated', 403, 120, 'g)'),
            ('alone', 403, 198, 'i)')):
        refused(t, r, step, status, code, req('10.2.5.4.4/p3/9)' + ref_))


@case('MD.fd.13', 'Imminent peril FD on a group in emergency')
def _(t):
    on = ['data-open']
    r = t.run(uas(A=agent('probe-a', affiliate=on), B=agent('probe-b', affiliate=on), C=agent('probe-c', affiliate=on)), [
        fdi('emergency', session='group-fd', group_='data-open', info_=dict(emergency_ind=True)), S.wait(1),
        fdi('imminent', session='group-fd', group_='data-open', ua='C', info_=dict(imminentperil_ind=True)), S.wait(1)])
    accepted(t, r, 'emergency', req('10.2.5.4.4/p5/2B)'))
    m = accepted(t, r, 'imminent', req('10.2.5.4.4/p5/2B)'))
    t.check('imminent', 'warning 149 in the 200 (OK)', req('10.2.5.4.4/p5/2B)'), 149 in codes(m), 149, codes(m))


@case('MD.fd.14', 'Priority re-INVITEs in an FD dialog')
def _(t):
    on = ['data-open']
    r = t.run(uas(A=agent('probe-a', affiliate=on), B=agent('probe-b', affiliate=on)), [
        fdi('group', session='group-fd', group_='data-open'), S.expect('group in', 'INVITE', ua='B', timeout=4), S.wait(0.5),
        S.reinvite('group up', 'group', sdp={}, parts=[[INFO, info('group-fd', mcdata_request_uri=group('data-open'),
                                                                   emergency_ind=True)]]),
        S.expect('group up in', 'INVITE', ua='B', timeout=4), S.bye('bye', 'group'), S.wait(0.7),
        fdi('one', 'probe-b'), S.expect('one in', 'INVITE', ua='B', timeout=4), S.wait(0.5),
        S.reinvite('one up', 'one', sdp={}, parts=[[INFO, info('one-to-one-fd', emergency_ind=True)]]),
        S.expect('one up in', 'INVITE', ua='B', timeout=4)])
    for step, sent, answered in (('group up', '10.2.5.4.5/p1', '10.2.5.4.6/p1'), ('one up', '10.2.5.4.7/p1', '10.2.5.4.8/p1')):
        accepted(t, r, step, req(answered))
        m = r.received(step + ' in')
        got = element(m, 'emergency-ind') if m else 'no re-INVITE'
        t.check(step, 're-INVITE to the other participant with <emergency-ind> true', req(sent), got == 'true', 'true', got)


# --- storage of communications in the message store (21.3.3.2) ------------------------------------------------------------
def control(name, ua='A', bodies=(), **fields):
    return D.message(name, [[INFO, info('store-comms-in-msgstore-ctrl-req', **fields)]] + [list(b) for b in bodies], kind='', ua=ua)


def command(enable=(), disable=()):
    part = lambda tag, items: f'<{tag}>' + ''.join(  # noqa: E731
        f'<{k}>{v}</{k}>' for k, v in items) + f'</{tag}>' if items else ''
    return [CTRL, '<?xml version="1.0" encoding="UTF-8"?><msgstore-ctrl-command-list '
            f'xmlns="urn:3gpp:ns:msgstoreControlRequest:1.0">{part("enable", enable)}{part("disable", disable)}'
            '</msgstore-ctrl-command-list>']


@case('MD.fd.15', 'Storage control request refused')
def _(t):
    r = t.run(uas(A='probe-a', K='probe-k', L='probe-l', N=agent('probe-n', authorize=False)), [
        control('unknown identity', ua='N', store_all_private_comms_in_msgstore=True),
        control('no right', ua='L', store_all_private_comms_in_msgstore=True),
        control('no private right', ua='K', store_all_private_comms_in_msgstore=True),
        control('no group right', ua='K', store_all_group_comms_in_msgstore=True),
        control('nothing asked'), control('group not allowed', bodies=[command(enable=[('group', group('data-open'))])],
                                          store_specific_group_comms_in_msgstore='enable'),
        control('no list', store_specific_private_comms_in_msgstore='enable')])
    for step, status, code, ref_ in (
            ('unknown identity', 404, 141, '3)'), ('no right', 403, 234, '4)a)'), ('no private right', 403, 234, '4)b)'),
            ('no group right', 403, 234, '4)c)'), ('nothing asked', 403, 235, '4)d)'), ('group not allowed', 403, 234, '4)e)'),
            ('no list', 403, 235, '4)f)')):
        refused(t, r, step, status, code, req('21.3.3.2/p1/' + ref_))


SEARCH = dict(selectionCriteria=dict(maxEntries=200))


@case('MD.fd.16', 'Storage of one user\'s or group\'s communications switched on and off')
def _(t):
    on = ['data-field']
    find = lambda n: D.http(n, 'POST', 'msgstore:/nms/v1/mcdata/{{mcdata_id}}/objects/operations/search', json_=SEARCH)  # noqa: E731
    steps = []
    for kind, field, entry, send in (
            ('private', 'store_specific_private_comms_in_msgstore', user('probe-b'), dict(to='probe-b')),
            ('group', 'store_specific_group_comms_in_msgstore', group('data-field'), dict(group_='data-field'))):
        for way in ('enable', 'disable'):
            n = f'{kind} {way}'
            steps += [control(n, bodies=[command(**{way: [(kind, entry)]})], **{field: way}), S.wait(0.3), find(n + ' before'),
                      D.sds(n + ' sds', text=n, **send), S.wait(1.5), find(n + ' after')]
    r = t.run(uas(A=agent('probe-a', affiliate=on), B=agent('probe-b', affiliate=on)), steps)
    for n, ref_ in (('private enable', '5)c)'), ('private disable', '5)d)'), ('group enable', '5)g)'), ('group disable', '5)h)')):
        accepted(t, r, n, req('21.3.3.2/p1/' + ref_))
        count = [bytes.fromhex(r.http(f'{n} {w}').get('response_hex', '')).count(b'"resourceURL"') for w in ('before', 'after')]
        ok = r.http(n + ' after').get('status') == 200 and (count[1] > count[0]) == n.endswith('enable')
        t.check(n, 'the SDS sent after it is stored' if n.endswith('enable') else 'the SDS sent after it is not stored',
                req('21.3.3.2/p1/' + ref_), ok, 'more objects' if n.endswith('enable') else 'no more objects',
                f"{count}, status {r.http(n + ' after').get('status')}")
    # the box of the recipient of the entry only names what was asked for: by <mcdata-id>, by <group>
    for n, ref_ in (('group enable', 'p2/1)'), ('private enable', 'p2/2)'), ('group disable', 'p3/1)'), ('private disable', 'p3/2)')):
        count = [bytes.fromhex(r.http(f'{n} {w}').get('response_hex', '')).count(b'"resourceURL"') for w in ('before', 'after')]
        ok = r.http(n + ' after').get('status') == 200 and (count[1] > count[0]) == n.endswith('enable')
        t.check(n, 'the list of the control request is applied', req('D.7.3/' + ref_), ok, n, count)


@case('MD.fd.17', 'The server asks the content server for the file of an FD request')
def _(t):
    url = uploaded(t)
    gone = re.sub(r'/files/[^/]+/', '/files/' + uuid.uuid4().hex + '/', url)
    r = t.run(uas(A='probe-a', B='probe-b'), [
        D.http('no token', 'HEAD', url, token=False), D.fd('stored', url, to='probe-b'), D.fd('not stored', gone, to='probe-b'),
        S.wait(0.7)])
    e = r.http('no token')
    t.check('no token', 'the content server answers a HEAD without a token 403 (TS 24.482 A.2.3)', req('6.7.3.1/p1/1)c)'), e.get('status') == 403, 403,
            e.get('status'))
    accepted(t, r, 'stored', req('6.7.3.1/p1/1)a)', '6.7.3.1/p1/1)b)', '6.7.3.1/p1/1)c)', '6.7.3.1/p1/2)', '6.7.3.1/p3', '10.2.3.2/p1'))
    refused(t, r, 'not stored', 403, 212, req('6.7.3.1/p2'))
    n = len(told(r, 'B', 'MESSAGE'))
    t.check('not stored', 'B gets the FD request of the stored file only', req('6.7.3.1/p2'), answered(r) and n == 1, 1, n)


@case('MD.fd.18', 'Emergency group FD with an alert the user may not send')
def _(t):
    on = ['data-noalert']
    r = t.run(uas(A=agent('probe-a', affiliate=on), B=agent('probe-b', affiliate=on)), [
        fdi('inv', session='group-fd', group_='data-noalert', info_=dict(emergency_ind=True, alert_ind=True)), S.wait(1)])
    m = accepted(t, r, 'inv', req('10.2.5.4.4/p5/2A)'))
    t.check('inv', 'warning 149 in the 200 (OK)', req('10.2.5.4.4/p5/2A)'), 149 in codes(m), 149, codes(m))


@case('MD.fd.19', 'Storage of all private or all group communications switched on and off')
def _(t):
    on = ['data-field']
    find = lambda n: D.http(n, 'POST', 'msgstore:/nms/v1/mcdata/{{mcdata_id}}/objects/operations/search', json_=SEARCH)  # noqa: E731
    steps, cases = [], []
    for kind, field, send, refs in (('private', 'store_all_private_comms_in_msgstore', dict(to='probe-b'), ('5)a)', '5)b)')),
                                    ('group', 'store_all_group_comms_in_msgstore', dict(group_='data-field'), ('5)e)', '5)f)'))):
        for value, ref_ in zip((True, False), refs):
            n = f'{kind} {value}'
            cases.append((n, value, ref_))
            steps += [control(n, **{field: value}), S.wait(0.3), find(n + ' before'), D.sds(n + ' sds', text=n, **send), S.wait(1.5),
                      find(n + ' after')]
    r = t.run(uas(A=agent('probe-a', affiliate=on), B=agent('probe-b', affiliate=on)), steps)
    for n, value, ref_ in cases:
        refs = req('21.3.3.2/p1/2)', '21.3.3.2/p1/' + ref_)
        accepted(t, r, n, refs)
        e = [r.http(f'{n} {w}') for w in ('before', 'after')]
        count = [bytes.fromhex(x.get('response_hex', '')).count(b'"resourceURL"') for x in e]
        sent = r.status(n + ' sds') in (200, 202) and all(x.get('status') == 200 for x in e)
        t.check(n, 'the SDS sent after it is ' + ('stored in the box of the user' if value else 'not stored'), refs,
                sent and (count[1] > count[0]) == value, 'more objects' if value else 'no more objects', (sent, count))


@case('MD.fd.20', 'Discovery of the media storage function answered')
def _(t):
    on = ['data-field']
    r = t.run(uas(A=agent('probe-a', affiliate=on)), [
        discover('user'), S.expect('user answer', 'MESSAGE', ua='A', timeout=4, match='msf-disc-res'),
        discover('group', 'data-field'), S.expect('group answer', 'MESSAGE', ua='A', timeout=4, match='msf-disc-res')])
    p, c = '10.2.1.3.3/', '10.2.1.3.4/p1/'
    for step in ('user', 'group'):
        accepted(t, r, step, req(p + 'p1/2)', p + 'p2/1)', p + 'p2/2)', c + '3)', c + '4)a)', c + '5)', c + '6)'))
        m = r.received(step + ' answer')
        head = lambda n: str((m or {}).get('headers', {}).get(n))  # noqa: E731,B023
        t.check(step, 'a MESSAGE with the answer comes', req(c + '7)', c + '8)', c + '7)d)i)'), m is not None, 'msf-disc-res', m and m['line'])
        t.check(step, 'Accept-Contact with the FD ICSI, require, explicit', req(c + '7)a)'), all(
            x in head('accept-contact') for x in ('icsi.mcdata.fd', 'require', 'explicit')), 'icsi.mcdata.fd', head('accept-contact'))
        t.check(step, 'P-Asserted-Service with the FD ICSI', req(c + '7)c)'), 'mcdata.fd' in head('p-asserted-service'), 'mcdata.fd',
                head('p-asserted-service'))
        url = element(m, 'mcdata-controller-psi') if m else None
        t.check(step, 'the absolute URI of the media storage function', req(c + '7)b)', c + '7)d)ii)'), str(url).startswith('https://'),
                'https://...', url)


@case('MD.fd.21', 'FD INVITE: the description of the file in the offer goes to the recipient')
def _(t):
    offer = ('v=0\r\no=- 1 1 IN IP4 {{ip}}\r\ns=MCData\r\nc=IN IP4 {{ip}}\r\nt=0 0\r\nm=message {{msrp_port}} TCP/MSRP *\r\n'
             'a=path:{{path}}\r\na=setup:actpass\r\na=sendonly\r\na=accept-types:*\r\n'
             'a=file-selector:name:"probe.txt" type:text/plain size:12\r\na=file-description:title of the probe\r\n')
    r = t.run(uas(A='probe-a', B='probe-b'), [
        fdi('inv', 'probe-b', sdp={'raw': offer}), S.expect('in', 'INVITE', ua='B', timeout=4), S.wait(0.5)])
    accepted(t, r, 'inv', req('10.2.5.4.1/p1/1)i)'))
    m = r.received('in')
    got = re.findall(r'^a=file-description:.*?$', m['body'], re.M) if m else 'no INVITE'
    t.check('inv', 'the same file-description attribute (RFC 5547 itself writes the description as i=)', req('10.2.5.4.1/p1/1)i)'), [x.strip() for x in got] == ['a=file-description:title of the probe'], 'title of the probe', got)
