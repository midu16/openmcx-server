#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Active MCData server probe, family store: the HTTP servers of MCData, asked directly over HTTPS: the media storage
function of the content server (TS 24.282 clauses 6.7, 10.2.2.2, 10.2.3.2) and the MCData message store and notification
server (clause 21). A request without a token is answered 403 (TS 24.482 clause A.2.3), one with an invalid token 401
(RFC 6750). Each operation of the store is sent without a token, with another user's token, and as its user."""

import json
import re
import uuid

from mcd_lib import D, INFO, S, case, info, octets, req, uas, uploaded, user

BOX = 'msgstore:/nms/v1/mcdata/{{mcdata_id}}'
CHANNELS = 'notification:/notificationchannel/v1/{{mcdata_id}}/channels'


def answered(t, r, step, status, refs, title=None, what=None):
    e = r.http(step)
    t.check(title or step, what or f'answered {status}', refs, e.get('status') == status, status, e.get('status', 'no answer'))
    return e


def body(r, step):
    """The JSON body of an http step's response, {} when it is none."""
    try:
        return json.loads(bytes.fromhex(r.http(step).get('response_hex', '')))
    except ValueError:
        return {}


def text(r, step):
    return bytes.fromhex(r.http(step).get('response_hex', ''))


# --- media storage function ---------------------------------------------------------------------------------------------
@case('MD.store.1', 'Upload to the media storage function: stored and served, or refused')
def _(t):
    r = t.run(uas(A='probe-a', B='probe-b', N='probe-n'), [
        D.upload('one-to-one', b'probe one\n', to='probe-b'), D.upload('group', b'probe two\n', group_='data-field'),
        D.http('get one', 'GET', '{{http:one-to-one:location}}'), D.http('get two', 'GET', '{{http:group:location}}', ua='B'),
        D.upload('no right', to='probe-b', ua='N'), D.upload('no token', to='probe-b', token=False),
        D.upload('above the service limit', b'x' * 66000, to='probe-b'),
        D.upload('above the group limit', b'x' * 2500, group_='data-field'),
        D.upload('at the group limit', b'x' * 2000, group_='data-field')])
    for step, data, get in (('one-to-one', b'probe one\n', 'get one'), ('group', b'probe two\n', 'get two')):
        e = answered(t, r, step, 201, req('10.2.2.2/p1', '10.2.2.2/p2/1)b)', '10.2.2.2/p2/2)'))
        t.check(step, 'Location with the absolute URL of the file', req('10.2.2.2/p2/2)b)'),
                e.get('response_headers', {}).get('location', '').startswith('https://'), 'https://...',
                e.get('response_headers', {}).get('location', 'none'))
        t.check(step, 'the file is served there', req('10.2.2.2/p2/2)a)', '10.2.3.2/p2/2)', '6.7.2.2/p1/2)'),
                r.http(get).get('status') == 200 and text(r, get) == data, data, (r.http(get).get('status'), text(r, get)[:20]))
    answered(t, r, 'no right', 403, req('10.2.2.2/p2/1)a)'))
    answered(t, r, 'no token', 403, req('10.2.2.2/p1'))
    answered(t, r, 'above the service limit', 413, req('10.2.2.2/p2/1)+2a)'))
    answered(t, r, 'above the group limit', 413, req('10.2.2.2/p2/1)+2b)ii)', '10.2.2.2/p2/1)+2b)'))
    answered(t, r, 'at the group limit', 201, req('10.2.2.2/p2/1)+2b)i)'))


@case('MD.store.2', 'Download and HEAD of a stored file: token, membership, unknown file')
def _(t):
    one, two = uploaded(t, b'probe one\n', to='probe-b'), uploaded(t, b'probe two\n', group_='data-one')
    gone = re.sub(r'/files/[^/]+/', '/files/' + uuid.uuid4().hex + '/', one)
    bad = {'Authorization': 'Bearer not.a.token'}
    steps = []
    for m in ('GET', 'HEAD'):
        steps += [D.http(f'{m} no token', m, one, token=False), D.http(f'{m} invalid token', m, one, headers=bad),
                  D.http(f'{m} valid token', m, one), D.http(f'{m} unknown file', m, gone),
                  D.http(f'{m} no member', m, two, ua='C')]
    r = t.run(uas(A='probe-a', C='probe-c'), steps)
    for m, base, nf in (('GET', '6.7.2.2/p1/', '1)c)'), ('HEAD', '6.7.3.2/p1/', '1)c)')):
        for step in ('no token', 'invalid token'):
            answered(t, r, f'{m} {step}', 403 if step == 'no token' else 401, req(base + '1)a)', base + '1)'))
        answered(t, r, f'{m} valid token', 200, req(base + '2)'))
        answered(t, r, f'{m} unknown file', 404, req(base + nf))
    answered(t, r, 'GET no member', 403, req('6.7.2.2/p1/1)b)', '10.2.3.2/p2/1)'))
    e = r.http('HEAD valid token')
    t.check('HEAD valid token', 'Content-Length of the file and no body', req('6.7.3.2/p1/2)'),
            e.get('response_headers', {}).get('content-length') == '10' and not e.get('size'), '10, no body',
            (e.get('response_headers', {}).get('content-length'), e.get('size')))


@case('MD.store.3', 'Upload of a file held by the message store (message/external-body)')
def _(t):
    def reference(name, url, ua='A'):
        head = (f'--probe\r\nContent-Type: {INFO}\r\n\r\n{info("one-to-one-fd", mcdata_calling_user_id="{{mcdata_id}}")}\r\n'
                f'--probe\r\nContent-Type: message/external-body; access-type=URL; URL="{url}"\r\n\r\n\r\n--probe--\r\n')
        return dict(do='http', ua=ua, name=name, method='POST', url='content:/mcdata/files', body=head,
                    content_type='multipart/mixed; boundary=probe')
    r = t.run(uas(A='probe-a', N='probe-n'), [
        create('object'), reference('upload', '{{json:object:reference.resourceURL}}/payload'),
        D.http('get', 'GET', '{{http:upload:location}}'),
        reference('no right', '{{json:object:reference.resourceURL}}/payload', ua='N')])
    e = answered(t, r, 'upload', 201, req('10.2.2.2/p3/2)', '10.2.2.2/p3/2)c)'))
    t.check('upload', 'the file of the store is served at the Location', req('10.2.2.2/p3/2)a)', '10.2.2.2/p3/2)b)'),
            bool(e) and text(r, 'get') == b'stored probe\n', 'stored probe', text(r, 'get')[:40])
    answered(t, r, 'no right', 403, req('10.2.2.2/p3/1)', '10.2.2.2/p3/1)a)'))


# --- message store: objects and folders -----------------------------------------------------------------------------------
def create(name, subject='probe', data=b'stored probe\n', ua='A', **kw):
    """POST objects (clause 21.2.15.1): a new object of the user's box with one payload part."""
    fields = json.dumps(dict(object=dict(attributes=dict(attribute=[dict(name='Subject', value=[subject])]))))
    raw = (f'--nms\r\nContent-Disposition: form-data; name="root-fields"\r\nContent-Type: application/json\r\n\r\n{fields}'
           '\r\n--nms\r\nContent-Disposition: form-data; name="attachments"; filename="probe.txt"\r\n'
           'Content-Type: application/octet-stream\r\n\r\n').encode() + data + b'\r\n--nms--\r\n'
    return dict(do='http', ua=ua, name=name, method='POST', url=kw.pop('url', BOX + '/objects'), body=octets(raw),
                content_type='multipart/form-data; boundary=nms', **kw)


O, F = '{{json:object:reference.resourceURL}}', '{{json:folder:reference.resourceURL}}'
REFS = dict(objectReference=[dict(resourceURL=O)])


def folder(name, title, **kw):
    return D.http(name, 'POST', BOX + '/folders', json_=dict(folder=dict(name=title)), **kw)


# The operations: (name, clause, method, URL, JSON body, expected status, what its answer holds)
OPERATIONS = [
    ('get object', '21.2.1.2', 'GET', O, None, 200, lambda b: b['object']['resourceURL']),
    ('search objects', '21.2.2.2', 'POST', BOX + '/objects/operations/search', dict(selectionCriteria=dict(maxEntries=20)), 200,
     lambda b: b['objectList']),
    ('put flags', '21.2.3.2', 'PUT', O + '/flags', dict(flagList=dict(flag=['\\Seen'])), 200,
     lambda b: '\\Seen' in b['flagList']['flag']),
    ('create folder', '21.2.8.2', 'POST', BOX + '/folders', dict(folder=dict(name='probe-{{port}}-x')), 201,
     lambda b: b['reference']['resourceURL']),
    ('get folder', '21.2.18.2', 'GET', F, None, 200, lambda b: b['folder']['resourceURL']),
    ('copy to folder', '21.2.6.2', 'POST', BOX + '/objects/operations/copyToFolder',
     dict(targetSourceRef=dict(targetFolder=F, sourceObjects=REFS)), 200, lambda b: b['bulkResponseList']['response']),
    ('move to folder', '21.2.10.2', 'POST', BOX + '/objects/operations/moveToFolder',
     dict(targetSourceRef=dict(targetFolder=F, sourceObjects=REFS)), 200, lambda b: b['bulkResponseList']['response']),
    ('search folders', '21.2.11.2', 'POST', BOX + '/folders/operations/search',
     dict(selectionCriteria=dict(searchCriteria=dict(criterion=[dict(type='Name', value='probe')]))), 200,
     lambda b: b['folderList']),
    ('list folders', '21.2.23.2', 'POST', BOX + '/folders/operations/search', dict(selectionCriteria={}), 200,
     lambda b: b['folderReferenceList']['folderReference']),
    ('retrieve', '21.2.24.2', 'POST', O + '/retrieve', dict(empty={}), 200, lambda b: b['object']),
    ('delete object', '21.2.4.2', 'DELETE', '{{json:second:reference.resourceURL}}', None, 204, None),
    ('delete folder', '21.2.7.2', 'DELETE', '{{json:spare:reference.resourceURL}}', None, 204, None),
]


def checked(t, r, name, clause, status, holds):
    base = clause + '/p1/'
    answered(t, r, name + ' without token', 403, req(base + '1)'), title=name, what='without a token: 403')
    answered(t, r, name + ' of another user', 403, req(base + '1)'), title=name, what="with another user's token: 403")
    e = answered(t, r, name, status, req(base + '2)a)', base + '3)'), what=f'as its user: {status}')
    if holds and e.get('status') == status:
        try:
            ok = bool(holds(body(r, name)))
        except (KeyError, TypeError, IndexError):
            ok = False
        t.check(name, 'the answer holds the resource asked for', req(base + '3)'), ok, 'present', text(r, name)[:160])


@case('MD.store.4', 'Message store objects and folders: without a token, with another user\'s, and as their user')
def _(t):
    steps = [create('object'), create('second', 'second'), folder('folder', 'probe-{{port}}-a'), folder('spare', 'probe-{{port}}-b')]
    for name, clause, method, url, json_, status, holds in OPERATIONS:
        other = url.replace('{{mcdata_id}}', user('probe-a'))
        steps += [D.http(name + ' without token', method, url, json_=json_, token=False),
                  D.http(name + ' of another user', method, other, ua='B', json_=json_), D.http(name, method, url, json_=json_)]
    # clean up what a second run would find in its way
    steps += [D.http('gone object', 'GET', '{{json:second:reference.resourceURL}}'),
              D.http('gone folder', 'GET', '{{json:spare:reference.resourceURL}}'),
              D.http('clean a', 'DELETE', F), D.http('clean x', 'DELETE', '{{json:create folder:reference.resourceURL}}')]
    r = t.run(uas(A='probe-a', B='probe-b'), steps)
    for name, clause, method, url, json_, status, holds in OPERATIONS:
        checked(t, r, name, clause, status, holds)
    answered(t, r, 'gone object', 404, req('21.2.4.2/p1/2)a)'), what='the deleted object is gone')
    answered(t, r, 'gone folder', 404, req('21.2.7.2/p1/2)a)'), what='the deleted folder is gone')
    t.check('list folders', '<FolderReferenceList> with the folders below the root', req('21.2.23.2/p1/3)#2'),
            len(body(r, 'list folders').get('folderReferenceList', {}).get('folderReference', [])) >= 2, 'at least 2',
            text(r, 'list folders')[:200])


@case('MD.store.5', 'Message store: creating objects, bulk operations, retrieving into the store')
def _(t):
    bulk = lambda n, op, b: D.http(n, 'POST', BOX + '/objects/operations/' + op, json_=b)  # noqa: E731
    r = t.run(uas(A='probe-a', B='probe-b'), [
        create('without token', token=False), create('of another user', ua='B', url=BOX.replace('{{mcdata_id}}', user('probe-a')) + '/objects'),
        create('object'), D.http('read', 'GET', O + '/payload'),
        bulk('flags', 'bulkUpdate', dict(bulkUpdate=dict(objects=REFS, flags=dict(flag=['\\Flagged']), operation='AddFlag'))),
        D.http('flagged', 'GET', O + '/flags'), D.http('retrieve once', 'POST', O + '/retrieve', json_=dict(empty={})),
        D.http('retrieve twice', 'POST', O + '/retrieve', json_=dict(empty={})),
        D.http('retrieve unknown', 'POST', BOX + '/objects/unknown-object/retrieve', json_=dict(empty={})),
        bulk('delete', 'bulkDelete', dict(objectReferenceList=REFS)), D.http('deleted', 'GET', O)])
    answered(t, r, 'without token', 403, req('21.2.15.2/p1/1)'))
    answered(t, r, 'of another user', 403, req('21.2.15.2/p1/1)'))
    answered(t, r, 'object', 201, req('21.2.15.2/p1/2)a)', '21.2.15.2/p1/3)'))
    t.check('object', 'its payload is kept', req('21.2.15.2/p1/2)a)'), text(r, 'read') == b'stored probe\n', 'stored probe',
            text(r, 'read')[:40])
    answered(t, r, 'flags', 200, req('21.2.3.2/p1/2)b)'))
    t.check('flags', 'the flag is set', req('21.2.3.2/p1/2)b)'), b'Flagged' in text(r, 'flagged'), '\\Flagged', text(r, 'flagged')[:100])
    for step in ('retrieve once', 'retrieve twice'):
        answered(t, r, step, 200, req('21.2.24.2/p1/3)a)'))
    answered(t, r, 'retrieve unknown', 404, req('21.2.24.2/p1/2)a)i)'))
    answered(t, r, 'delete', 200, req('21.2.4.2/p1/2)b)'))
    answered(t, r, 'deleted', 404, req('21.2.4.2/p1/2)b)'))


# --- subscriptions, notification channel ----------------------------------------------------------------------------------
@case('MD.store.6', 'Notification channel and message store subscription, with a change notified')
def _(t):
    channel = dict(notificationChannel=dict(channelType='LongPolling', clientCorrelator=uuid.uuid4().hex, applicationTag='probe',
                                            channelData=dict(maxNotifications=20), channelLifetime=600))
    sub = dict(nmsSubscription=dict(callbackReference=dict(notifyURL='{{json:create channel:notificationChannel.callbackURL}}',
                                                           callbackData='probe'), duration=600, clientCorrelator=uuid.uuid4().hex))
    ch, su = '{{json:create channel:notificationChannel.resourceURL}}', '{{json:subscribe:nmsSubscription.resourceURL}}'
    poll = '{{json:create channel:notificationChannel.channelData.channelURL}}'
    operations = [
        ('create channel', '21.2.19.2', 'POST', CHANNELS, channel, 201, lambda b: b['notificationChannel']['callbackURL']),
        ('subscribe', '21.2.12A.2', 'POST', BOX + '/subscriptions', sub, 201, lambda b: b['nmsSubscription']['resourceURL']),
        ('update subscription', '21.2.14A.2', 'POST', su, dict(nmsSubscriptionUpdate=dict(duration=900)), 200,
         lambda b: b['nmsSubscription']),
        ('channel lifetime', '21.2.21.2', 'PUT', ch + '/channelLifetime',
         dict(notificationChannelLifetime=dict(channelLifetime=900)), 200, lambda b: b['channelLifetime']),
        ('poll', '21.2.22.2', 'POST', poll, {}, 200, lambda b: b['notificationList']),
        ('unsubscribe', '21.2.13A.2', 'DELETE', su, None, 204, None),
        ('delete channel', '21.2.20.2', 'DELETE', ch, None, 204, None)]
    steps = []
    for name, clause, method, url, json_, status, holds in operations:
        if name == 'poll':  # a change of the store to be notified
            steps += [create('object', 'notified'), D.http('retrieve', 'POST', O + '/retrieve', json_=dict(empty={})), S.wait(1.5)]
        steps += [D.http(name + ' without token', method, url, json_=json_, token=False),
                  D.http(name + ' of another user', method, url.replace('{{mcdata_id}}', user('probe-a')), ua='B', json_=json_),
                  D.http(name, method, url, json_=json_, timeout=40)]
    steps += [D.http('cursor', 'POST', BOX + '/objects/operations/search', json_=dict(selectionCriteria=dict(searchCriteria=dict(
                  criterion=[dict(type='CreatedObjects', value='0')])))),
              D.http('after', 'POST', poll, json_={}, timeout=40), D.http('clean', 'DELETE', O)]
    r = t.run(uas(A='probe-a', B='probe-b'), steps)
    for name, clause, method, url, json_, status, holds in operations:
        checked(t, r, name, clause, status, holds)
    got = text(r, 'poll')
    t.check('poll', 'an NmsEventList naming the new object', req('21.2.16.1/p1', '21.2.16.1/p1/1)', '21.2.16.1/p1/1)a)', '21.2.16.1/p1/1)b)', '21.2.16.3/p1/1)',
            '21.2.16.3/p1/2)', '21.2.22.2/p1/3)#2'),
            b'nmsEventList' in got and body(r, 'object').get('reference', {}).get('resourceURL', '?').encode() in got,
            'nmsEventList with the object', got[:200])
    t.check('poll', 'the retrieve is notified as changedObject', req('21.2.24.2/p1/3)b)'), b'changedObject' in got, 'changedObject', got[:200])
    answered(t, r, 'after', 404, req('21.2.20.2/p1/2)a)'), what='the deleted channel is gone')
    t.check('cursor', 'the search for new objects gives a creationCursor', req('21.2.17.2/p1', '21.2.17.2/p1/1)'),
            b'creationCursor' in text(r, 'cursor'), 'creationCursor', text(r, 'cursor')[:200])


@case('MD.store.7', 'Deposit of an SDS and of a file by the MCData server')
def _(t):
    url = uploaded(t, b'deposited file\n', to='probe-b')
    mark = uuid.uuid4().hex
    control = D.message('store', [[INFO, info('store-comms-in-msgstore-ctrl-req', store_all_private_comms_in_msgstore=True)]], kind='')
    search = lambda n, ua='A': D.http(n, 'POST', BOX + '/objects/operations/search', ua=ua, json_=dict(  # noqa: E731
        selectionCriteria=dict(maxEntries=200)))
    r = t.run(uas(A='probe-a', B='probe-b'), [
        control, S.wait(0.3), search('before'), D.sds('sds', to='probe-b', text=mark), S.wait(1.5), search('with SDS'),
        D.fd('fd', url, to='probe-b'), S.wait(2), search('with file')])
    t.check('store', 'control request answered 200', req('21.2.5A.1/p1'), r.status('store') == 200, 200, r.status('store'))
    n = [text(r, s).count(b'"resourceURL"') for s in ('before', 'with SDS', 'with file')]
    t.check('sds', 'the SDS is in the sender\'s box', req('21.2.5A.1/p1', '21.2.5A.1/p1/2)', '21.2.5A.1/p1/1)b)', '21.2.5A.2/p1/2)a)'),
            n[1] > n[0], 'more objects', n)
    t.check('fd', 'the file distribution is in the sender\'s box', req('21.2.5A.1/p1', '21.2.5A.2/p1/3)'), n[2] > n[1], 'more objects', n)
    # TS 24.282 21.2.5A.2: the store fetched the file, which its own payload resource now serves
    found = [u for u in re.findall(r'"href"\s*:\s*"([^"]+)"', text(r, 'with file').decode('utf-8', 'replace')) if '/payload' in u]
    r = t.run(uas(A='probe-a'), [D.http(f'part {i}', 'GET', u) for i, u in enumerate(found[-12:])] or [S.wait(0.1)])
    got = [text(r, f'part {i}') for i in range(len(found[-12:]))]
    t.check('fd', 'the deposited file is served by the store itself', req('21.2.5A.1/p1/1)a)', '21.2.5A.2/p1/2)a)i)'),
            b'deposited file\n' in got, 'deposited file', [g[:30] for g in got])


@case('MD.store.8', 'Message store and notification server: a TLS server with the NMS and NotificationChannel resources')
def _(t):
    bad = {'Authorization': 'Bearer not.a.token'}
    channel = dict(notificationChannel=dict(channelType='LongPolling', clientCorrelator=uuid.uuid4().hex, applicationTag='probe',
                                            channelData=dict(maxNotifications=5), channelLifetime=60))
    r = t.run(uas(A='probe-a'), [
        D.http('store', 'POST', BOX + '/objects/operations/search', json_=dict(selectionCriteria=dict(maxEntries=5))),
        D.http('store invalid token', 'POST', BOX + '/objects/operations/search', headers=bad,
               json_=dict(selectionCriteria=dict(maxEntries=5))),
        D.http('channel', 'POST', CHANNELS, json_=channel), D.http('channel invalid token', 'POST', CHANNELS, headers=bad, json_=channel),
        D.http('clean', 'DELETE', '{{json:channel:notificationChannel.resourceURL}}')])
    answered(t, r, 'store', 200, req('21.1/p3', '21.1/p6', '21.1/p10'))
    t.check('store', 'an <objectList> of the OMA NMS API', req('21.1/p10'), 'objectList' in body(r, 'store'), 'objectList', text(r, 'store')[:100])
    answered(t, r, 'channel', 201, req('21.1/p3', '21.1/p11'))
    t.check('channel', 'a <notificationChannel> with its channel and callback URLs', req('21.1/p11'),
            'callbackURL' in body(r, 'channel').get('notificationChannel', {}), 'callbackURL', text(r, 'channel')[:200])
    answered(t, r, 'store invalid token', 401, req('21.1/p8'))
    answered(t, r, 'channel invalid token', 401, req('21.1/p8'))


@case('MD.store.9', 'Retrieve of an object that refers to a file of the content server')
def _(t):
    url = uploaded(t, b'referred file\n')
    r = t.run(uas(A='probe-a'), [
        D.http('object', 'POST', BOX + '/objects', json_=dict(object=dict(payloadPart=[dict(contentType='text/plain', size=14, href=url)]))),
        D.http('before', 'GET', O), D.http('retrieve', 'POST', O + '/retrieve', json_=dict(empty={})), D.http('after', 'GET', O),
        D.http('served', 'GET', '{{json:after:object.payloadPart.0.href}}'), D.http('clean', 'DELETE', O)])
    ref_ = req('21.2.24.2/p1/2)a)ii)', '21.2.24.2/p1/2)a)iii)')
    answered(t, r, 'object', 201, ref_)
    answered(t, r, 'retrieve', 200, ref_)
    href = [((body(r, s).get('object') or {}).get('payloadPart') or [{}])[0].get('href', 'none') for s in ('before', 'after')]
    t.check('retrieve', 'the payloadPart href, the content server before, then names the store', req('21.2.24.2/p1/2)a)iii)'),
            href[0] == url and '/nms/' in href[1], [url, '.../nms/...'], href)
    t.check('retrieve', 'the store serves the file it fetched', ref_, text(r, 'served') == b'referred file\n', 'referred file',
            text(r, 'served')[:40])
