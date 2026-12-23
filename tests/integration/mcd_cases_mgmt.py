#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Active MCData server probe, family mgmt: affiliation and group dynamic data (TS 24.282 clause 8), location (17),
functional aliases (22) and regrouping (23) (mcd_lib.py, mcd_lab.py)."""

import re

from mcd_lib import (COMMAND, D, INFO, LISTS, LOCATED, LOCATION, S, accepted, activate, agent, answered, alert, aliases_of,
                     case, codes, element, events, group, group_filter, groups_of, header, info, notified, part, refused, regroup, req, told,
                     uas, user, watch)

OPEN = ['data-open']
NO_ICSI = {'Accept-Contact': '*;+g.3gpp.mcptt;require;explicit'}


def brief(t, r, step, refs):
    """A 423 (Interval Too Brief) with Min-Expires 4294967295."""
    m = refused(t, r, step, 423, None, refs)
    got = header(m, 'min-expires') if m else 'no answer'
    t.check(step, 'Min-Expires 4294967295', refs, got == '4294967295', '4294967295', got)


def last(r, ua, what=groups_of):
    seen = [what(m) for m in notified(r, ua)]
    return seen[-1] if seen else 'no NOTIFY'


# --- affiliation (8.3.2) ------------------------------------------------------------------------------------------------
@case('MD.mgmt.1', 'Affiliation PUBLISH: another client ID, Expires, another user; status of another user')
def _(t):
    p = '8.3.2.3/p2/'
    r = t.run(uas(A='probe-a', N='probe-n'), [
        watch('sub'), S.wait(0.5), D.affiliate('own', ['data-open', 'data-field']), S.wait(1),
        D.affiliate('one left', ['data-field']), S.wait(1),
        D.affiliate('other client', ['data-tx'], client='urn:uuid:00000000-0000-4000-8000-000000000001'),
        D.affiliate('no expires', ['data-tx'], expires=None), D.affiliate('short', ['data-tx'], expires='3600'), S.wait(1),
        D.affiliate('other user', ['data-tx'], ua='N', target=user('probe-a')),
        watch('other status', target=user('probe-a'), ua='N'),
        D.message('negotiated', [[INFO, info(mcdata_request_uri=user('probe-a'), mcdata_client_id='{{client_id}}')],
                                 [COMMAND, '<command-list xmlns="urn:3gpp:ns:affiliationCommand:1.0"><affiliate><group>'
                                  f'{group("data-tx")}</group></affiliate></command-list>']], kind='', ua='N'), S.wait(1)])
    accepted(t, r, 'own', req(*[p + i for i in ('1)', '11)a)', '11)b)', '12)a)', '12)b)')]))
    accepted(t, r, 'one left', req('8.3.2.5/p1/3)a)'))
    seen = [groups_of(m) for m in notified(r, 'A')]
    t.check('own', 'NOTIFY with both groups', req(*[p + i for i in ('11)a)', '11)b)', '12)a)', '12)b)')]),
            ['data-field', 'data-open'] in seen, 'data-field, data-open', seen)
    t.check('one left', 'the last NOTIFY lists the group kept only', req('8.3.2.5/p1/3)a)', p + '12)b)'), bool(seen) and
            seen[-1] == ['data-field'], ['data-field'], seen)
    refused(t, r, 'other client', 403, None, req(p + '12)b)'))
    brief(t, r, 'no expires', req(p + '5)'))
    brief(t, r, 'short', req(p + '5)'))
    refused(t, r, 'other user', 403, None, req(p + '4)'))
    refused(t, r, 'other status', 403, None, req('8.3.2.4/p2/4)'))
    refused(t, r, 'negotiated', 403, None, req('8.3.2.8/p2/3)'))
    n = [m['line'] for m in r.incoming('A', 'MESSAGE') if part(m, COMMAND)]
    t.check('negotiated', 'nothing reaches the targeted user', req('8.3.2.8/p2/3)'), answered(r, 'negotiated') and not n, 'nothing', n)


@case('MD.mgmt.2', 'Implicit affiliation at the service authorisation')
def _(t):
    r = t.run(uas(K='probe-k', A='probe-a'), [watch('k', ua='K'), watch('a'), S.wait(1), D.affiliate('more', ['data-implicit', 'data-open'],
                                                                                                 ua='K'), S.wait(1)])
    all_ = [f'8.3.2.15/p2/{i}' for i in ('1)', '2)', '3)', '5)a)', '5)b)', '6)a)', '6)b)', '7)', '8)a)', '8)b)', '8)b)i)', '10)')]
    k, a = [groups_of(m) for m in notified(r, 'K')], [groups_of(m) for m in notified(r, 'A')]
    t.check('k', 'the first NOTIFY lists the group of <ImplicitAffiliations> and no other', req(*all_), bool(k) and
            k[0] == ['data-implicit'], ['data-implicit'], k)
    t.check('a', 'without <ImplicitAffiliations> none', req('8.3.2.15/p2/4)', '8.3.2.2/p1'), bool(a) and a[0] == [], [], a)
    # the user authorised again with the implicit group in its list already: nothing new, no NOTIFY of a change
    n = r.final('more')
    t.check('more', 'the group already listed is kept beside the new one', req('8.3.2.15/p2/8)c)', '8.3.2.15/p2/8)c)i)',
            '8.3.2.15/p2/8)c)ii)'), 'unchecked' if not n or n['status'] != 200 else k[-1] == ['data-implicit', 'data-open'],
            ['data-implicit', 'data-open'], k, note='the candidate list itself is not visible on the wire')


@case('MD.mgmt.3', 'Affiliation check of an emergency alert: affiliated, de-affiliated, another client ID')
def _(t):
    p = '8.3.2.11/p2/'
    r = t.run(uas(A=agent('probe-a', affiliate=OPEN), B=agent('probe-b', affiliate=OPEN)), [
        watch('sub'), S.wait(1), alert('affiliated', 'data-open'), S.wait(1), S.rules('A'),
        alert('off', 'data-open', on=False), D.affiliate('leave', []), S.wait(1), alert('left', 'data-open'), S.wait(1),
        alert('other client', 'data-open', client='urn:uuid:00000000-0000-4000-8000-000000000001'),
        alert('unknown group', 'data-unknown'), alert('off again', 'data-open', on=False), S.wait(0.5)])
    refs = [p + i for i in ('1)', '1)a)', '2)', '3)', '3)a)')]
    accepted(t, r, 'affiliated', req(*refs))
    seen = [groups_of(m) for m in notified(r, 'A')]
    t.check('affiliated', 'no change of affiliation for an affiliated member', req(*refs), seen[:1] == [['data-open']] and
            (len(seen) < 2 or seen[1] in ([], ['data-open'])), "['data-open'] until the de-affiliation", seen)
    accepted(t, r, 'left', req(p + '3)b)', p + '3)c)'))
    t.check('left', 'implicitly affiliated again after the de-affiliation', req(p + '3)b)', p + '3)c)'), [] in seen and
            seen[-1] == ['data-open'], '[], then data-open', seen)
    refused(t, r, 'other client', 403, None, req(p + '2)a)'))
    refused(t, r, 'unknown group', 404, 113, req('8.3.3.6/p2/3)'))


@case('MD.mgmt.4', 'Group dynamic data: Expires, no member, a user implicitly affiliated')
def _(t):
    p = '8.3.3.7/p2/'
    sub = lambda n, g, **kw: watch(n, target=group(g), bodies=[group_filter(g)], **kw)  # noqa: E731
    r = t.run(uas(A='probe-a', B=agent('probe-b', affiliate=OPEN)), [
        sub('no expires', 'data-open', expires=None), sub('short', 'data-open', expires='3600'), sub('no member', 'data-closed'),
        sub('gdd', 'data-open'), S.wait(1), alert('alert', 'data-open'), S.wait(1.5), alert('off', 'data-open', on=False), S.wait(0.5)])
    brief(t, r, 'no expires', req('8.3.3.9/p2/3)'))
    brief(t, r, 'short', req('8.3.3.9/p2/3)'))
    refused(t, r, 'no member', 403, None, req('8.3.3.9/p2/5)'))
    accepted(t, r, 'gdd', req('8.3.3.9/p2/5)'))
    accepted(t, r, 'alert', req(p + '1)', p + '2)'))
    body = (notified(r, 'A') or [{'body': ''}])[-1]['body']
    found = re.search(r'<[^>]*' + re.escape(user('probe-a')) + r'.*?(?=<(?:\w+:)?tuple\b|</(?:\w+:)?presence>)', body, re.S)
    t.check('alert', 'the group\'s dynamic data list the implicitly affiliated user', req(*[p + i for i in (
        '1)', '2)', '3)a)', '3)b)', '4)a)', '4)b)', '4)c)', '4)c)i)', '4)c)ii)')], '8.3.3.2/p1', '8.3.3.2/p2/1)', '8.3.3.2/p2/2)',
            '8.3.3.2/p3/1)'), user('probe-a') in body, user('probe-a'), body[:600])
    t.check('alert', 'with its client ID', req(p + '4)d)i)', '8.3.3.2/p3/2)', '8.3.3.2/p4/1)'), 'urn:uuid:' in body and bool(found), 'client ID', body[:600])
    t.check('alert', 'with an expiry', req(p + '4)d)ii)', '8.3.3.2/p3/3)'), 'expires=' in body, 'expires', body[:600])


# --- location (17.2) ----------------------------------------------------------------------------------------------------
def location(name, content, *targets, ua='A', **kw):
    return D.message(name, [[INFO, info()], [LOCATION, LOCATED(content)]] + (
        [[LISTS, S.lists([user(x) for x in targets])]] if targets else []), kind='', ua=ua, **kw)


def own_report(name, content, ua):
    """A client's own location report: the location body alone (clause 17.3.4.2)."""
    return D.message(name, [[LOCATION, LOCATED(content)]], kind='', ua=ua)


def configuration(name, *targets, interval=600, trigger='', ua='A'):
    return location(name, '<Configuration ConfigScope="Full"><NonEmergencyLocationInformation><GeographicalCoordinate/>'
                    f'<minimumIntervalLength>{interval}</minimumIntervalLength></NonEmergencyLocationInformation>'
                    f'<TriggeringCriteria><PeriodicReport{trigger}>600</PeriodicReport></TriggeringCriteria>'
                    '<anyExt><EmergencyTriggeringCriteria/></anyExt></Configuration>', *targets, ua=ua)


def located(r, ua, tag):
    """The location bodies with an element that reached a UA."""
    return [part(m, LOCATION) for m in r.incoming(ua, 'MESSAGE') if f'<{tag}' in (part(m, LOCATION) or '')]


@case('MD.mgmt.5', 'Location configuration and request of another user')
def _(t):
    request = '<Request RequestId="r{}"/>'.format
    report = ('<Report ReportType="NonEmergency"{}><CurrentLocation><CurrentCoordinate><longitude type="Normal"><threebytes>93206'
              '</threebytes></longitude><latitude type="Normal"><threebytes>4473924</threebytes></latitude></CurrentCoordinate>'
              '</CurrentLocation></Report>').format
    r = t.run(uas(A='probe-a', B='probe-b', C='probe-c', N=agent('probe-n', authorize=False)), [
        S.wait(1), configuration('no binding', 'probe-b', ua='N'), configuration('no list'),
        location('request no binding', request(1), 'probe-b', ua='N'), location('request no list', request(2)),
        configuration('two', 'probe-a', 'probe-b', interval=601), S.wait(1), configuration('hidden', 'probe-c', interval=602), S.wait(1),
        configuration('by c', 'probe-b', interval=603, trigger=' TriggerId="c1"', ua='C'), S.wait(1),
        own_report('b reports', report(''), 'B'), S.wait(5), location('request b', request(3), 'probe-b'), S.wait(2)], settle=5)
    for step in ('no binding', 'request no binding'):
        refused(t, r, step, 404, 141, req('17.2.2A/p1/3)' if step == 'no binding' else '17.2.3.2/p1/3)'))
    refused(t, r, 'no list', 403, 244, req('17.2.2A/p1/4)'))
    refused(t, r, 'request no list', 403, 244, req('17.2.3.2/p1/4)'))
    accepted(t, r, 'two', req('17.2.2A/p1/7)c)'))
    a, b, c = ([x for x in located(r, u, 'Configuration')] for u in 'ABC')
    new = [[x for x in got if '>601<' in x] for got in (a, b)]
    t.check('two', 'the configuration reaches both clients', req('17.2.2A/p1/7)c)'), all(new), 'one each', [len(x) for x in new])
    ids = [re.findall(r'<PeriodicReport TriggerId="([^"]+)"', x[0]) if x else None for x in new]
    t.check('two', 'the same TriggerId for both, set by the server', req('17.2.2A/p1/7)a)'), bool(ids[0]) and ids[0] == ids[1],
            'equal', ids)
    t.check('hidden', 'nothing to a user who does not share its location', req('17.2.2A/p1/7)c)i)'),
            answered(r, 'hidden') and not [x for x in c if '>602<' in x], 'nothing', len([x for x in c if '>602<' in x]))
    t.check('hidden', 'the request is ignored silently', req('17.2.2A/p1/7)c)i)'), r.status('hidden') == 200, 200, r.status('hidden'))
    t.check('by c', "the second user's configuration replaces the first at the client", req('17.2.2/p1/10)'),
            bool(b) and '>603<' in b[-1], 'interval 603 last', [re.findall(r'Length>(\d+)<', x) for x in b])
    accepted(t, r, 'b reports', req('17.2.4.1/p2', '17.2.4.1/p2/1)', '17.2.3.2/p1/7A)b)iii)'))
    n = located(r, 'B', 'Request')
    t.check('request b', 'a Request to the target, its last report being older than the limit', req('17.2.3.2/p1/7A)b)iii)'),
            bool(n), 'Request', len(n))


# --- functional aliases (22.2.2.2, 22.4) --------------------------------------------------------------------------------
STATUS = 'functional-alias-status-determination'


@case('MD.mgmt.6', 'Functional alias status change and subscription')
def _(t):
    r = t.run(uas(A='probe-a', B='probe-b', L='probe-l'), [
        watch('sub a', request_type=STATUS), watch('sub b', ua='B', request_type=STATUS), S.wait(0.5),
        activate('other user', ['probe-desk.fa'], target=user('probe-b')), activate('no expires', ['probe-desk.fa'], expires=None),
        activate('short', ['probe-desk.fa'], expires='3600'), watch('other status', target=user('probe-b'), request_type=STATUS, ua='L'),
        activate('a', ['probe-desk.fa']), activate('b', ['probe-car.fa'], ua='B'), S.wait(1.5)])
    refused(t, r, 'other user', 403, None, req('22.2.2.2.3/p2/4)'))
    brief(t, r, 'no expires', req('22.2.2.2.3/p2/5)'))
    brief(t, r, 'short', req('22.2.2.2.3/p2/5)'))
    refused(t, r, 'other status', 403, None, req('22.2.2.2.4/p2/4)'))
    for step, ua, want in (('a', 'A', ['probe-desk.fa']), ('b', 'B', ['probe-car.fa'])):
        accepted(t, r, step, req('22.2.2.2.5/p1/1)a)'))
        got = last(r, ua, aliases_of)
        t.check(step, "the NOTIFY lists the user's own aliases only", req('22.2.2.2.5/p1/1)a)', '22.2.2.2.5/p1/1)b)',
                '22.2.2.2.2/p1', '22.2.2.2.2/p2/1)', '22.2.2.2.3/p2/10)a)', '22.2.2.2.3/p2/10)b)'), got == want, want, got)


@case('MD.mgmt.7', 'Binding of groups to a functional alias')
def _(t):
    def bind(name, alias='probe-desk.fa', groups=('data-open',), on=True, ua='A', **kw):
        extra = {} if alias is None else {'binding_fa_uri' if on else 'unbinding_fa_uri': group(alias)}
        return D.message(name, [[INFO, info('fa-group-binding-req', binding_ind=on, mcdata_client_id='{{client_id}}', **extra)]] + (
            [[LISTS, S.lists([group(g) for g in groups])]] if groups else []), kind='', ua=ua, **kw)
    r = t.run(uas(A='probe-a', N=agent('probe-n', authorize=False)), [
        bind('no binding', ua='N'), bind('no list', groups=()), bind('no alias', alias=None), bind('off no list', groups=(), on=False),
        bind('off no alias', alias=None, on=False), bind('no icsi', headers=NO_ICSI), bind('one'),
        bind('second alias', alias='probe-car.fa'), bind('off', on=False), bind('second alias again', alias='probe-car.fa'),
        bind('clean', alias='probe-car.fa', on=False)])
    refused(t, r, 'no binding', 404, 141, req('22.4.2.2.2/p1/3)'))
    for step in ('no list', 'no alias'):
        refused(t, r, step, 403, 177, req('22.4.2.2.2/p1/4)b)', '22.4.2.3.2/p2/3)'))
    for step in ('off no list', 'off no alias'):
        refused(t, r, step, 403, 177, req('22.4.2.2.2/p1/4)c)', '22.4.2.3.2/p2/4)'))
    refused(t, r, 'no icsi', 403, None, req('22.4.2.3.2/p2/2)'))
    accepted(t, r, 'one', req('22.4.2.3.2/p2/6)a)'))
    refused(t, r, 'second alias', 403, 178, req('22.4.2.3.2/p2/5)', '22.4.2.3.2/p2/6)a)'))
    accepted(t, r, 'off', req('22.4.2.3.2/p2/6)b)'))
    accepted(t, r, 'second alias again', req('22.4.2.3.2/p2/6)b)'))


# --- regrouping (23.2, 23.3) --------------------------------------------------------------------------------------------
@case('MD.mgmt.8', 'Regroups refused, and a regroup removed')
def _(t):
    one, two = ['data-one', 'data-two'], ['probe-b', 'probe-c']
    on = ['data-one', 'data-two']
    r = t.run(uas(A=agent('probe-a', affiliate=on), B=agent('probe-b', affiliate=['data-one']),
                  C=agent('probe-c', affiliate=['data-two']), N='probe-n'), [
        regroup('no right', 'regroup-n', one, ua='N'), regroup('no right users', 'regroup-n', users=two, ua='N'),
        regroup('no right remove', 'regroup-n', action='remove', ua='N'), regroup('unknown', 'regroup-none', action='remove'),
        regroup('unknown preconfigured', 'regroup-p', one, preconfigured='data-unknown'),
        regroup('unknown preconfigured users', 'regroup-p', users=two, preconfigured='data-unknown'),
        regroup('identity in use', 'data-open', one), regroup('identity in use users', 'data-open', users=two),
        regroup('nobody served', 'regroup-e', users=['nobody-1', 'nobody-2']),
        regroup('create', 'regroup-1', one, preconfigured='data-field'), S.wait(1), regroup('constituent regrouped', 'regroup-2', ['data-one']),
        D.sds('to the regroup', group_='regroup-1'), S.wait(1), regroup('remove', 'regroup-1', action='remove'), S.wait(1),
        D.sds('after the removal', group_='regroup-1', text='late'), S.wait(1)])
    refused(t, r, 'no right', 403, 160, req('23.2.2.2/p1/3)#2'))
    refused(t, r, 'no right users', 403, 160, req('23.3.2.2/p1/3)#2'))
    refused(t, r, 'no right remove', 403, 161, req('23.2.2.3/p1/3)#2'))
    refused(t, r, 'unknown', 403, 163, req('23.2.2.3/p3/1)', '23.2.2.3/p3/2)', '23.2.2.3/p3/3)', '23.2.3.2/p1/2)'))
    refused(t, r, 'unknown preconfigured', 480, None, req('23.2.3.1/p1/2)a)', '23.2.3.1/p1/2)b)'))
    refused(t, r, 'unknown preconfigured users', 480, None, req('23.3.3.1/p1/2)'))
    refused(t, r, 'identity in use', 403, 165, req('23.2.3.1/p1/3)', *[f'23.2.2.2/p4/{i})' for i in '123']))
    refused(t, r, 'identity in use users', 403, 165, req('23.3.3.1/p1/3)', *[f'23.3.2.2/p4/{i})' for i in '123']))
    refused(t, r, 'nobody served', 480, None, req('23.3.3.1/p1/7)'))
    accepted(t, r, 'create', req('23.2.2.5/p1/3)h)'))
    refused(t, r, 'constituent regrouped', 480, None, req('23.2.3.1/p1/7)a)'))
    accepted(t, r, 'to the regroup', req('23.2.2.5/p1/3)h)'), r.status('to the regroup') if r.status('to the regroup') in (200, 202) else 200)
    accepted(t, r, 'remove', req('23.2.2.5/p1/3)h)'))
    m = r.final('after the removal')
    t.check('after the removal', 'refused', req('23.2.2.5/p1/3)h)'), bool(m) and m['status'] >= 400, '4xx', m and (m['status'], codes(m)))
    n = [len(told(r, u, 'MESSAGE')) for u in 'BC']
    t.check('to the regroup', 'the SDS to the regroup reaches the members of its constituent groups', req(
        '23.2.3.1/p1/6)b)', '23.2.3.1/p1/6)c)', '23.2.2.4/p1/4)a)', '23.2.2.4/p1/4)c)'), min(n) >= 1, 'both', n)
    t.check('after the removal', 'the members got the SDS to the regroup only', req('23.2.2.5/p1/3)h)'), n == [1, 1], [1, 1], n)


@case('MD.mgmt.9', 'What a server keeps of a regroup: its identity, its members, its preconfigured group')
def _(t):
    on = ['data-one']
    r = t.run(uas(A=agent('probe-a', affiliate=on), B=agent('probe-b', affiliate=on), C='probe-c'), [
        regroup('users', 'regroup-u', users=['probe-a', 'probe-b'], preconfigured='data-field'), S.wait(1), D.sds('to users', group_='regroup-u'), S.wait(1),
        regroup('users off', 'regroup-u', action='remove'),
        regroup('users no SDS', 'regroup-v', users=['probe-a', 'probe-b'], preconfigured='data-nosds'), S.wait(1),
        D.sds('to users no SDS', group_='regroup-v'), regroup('users no SDS off', 'regroup-v', action='remove'),
        regroup('groups no SDS', 'regroup-w', on, preconfigured='data-nosds'), S.wait(1), D.sds('to groups no SDS', group_='regroup-w'),
        regroup('groups no SDS off', 'regroup-w', action='remove'), regroup('use only', 'regroup-x', on), S.wait(1),
        D.sds('to use only', group_='regroup-x'), regroup('use only off', 'regroup-x', action='remove'), S.wait(0.5)])
    keep = req('23.3.3.1/p1/6)b)', '23.3.3.1/p1/6)d)', '23.3.2.4/p1/4)a)', '23.3.2.4/p1/4)c)')
    accepted(t, r, 'users', keep)
    m = r.final('to users')
    n = [len([m for m in told(r, u, 'MESSAGE') if element(m, 'mcdata-calling-group-id') == group('regroup-u')]) for u in 'BC']
    t.check('to users', 'an SDS to the user regroup reaches its members only', keep, n == [1, 0], [1, 0],
            (n, m and (m['status'], codes(m))))
    refused(t, r, 'to users no SDS', 403, 206, req('23.3.3.1/p1/6)c)', '23.3.2.4/p1/4)b)'))
    refused(t, r, 'to groups no SDS', 403, 206, req('23.2.3.1/p1/6)d)', '23.2.2.4/p1/4)b)'))
    # the group kept for regroups only (<preconfigured-group-use-only>) is refused itself, a regroup based on it is not
    accepted(t, r, 'to use only', req('9.2.2.4.2/p1/6)b)i)'))


@case('MD.mgmt.10', 'Service authorisation from an MCData gateway UE')
def _(t):
    r = t.run(uas(A='probe-a'), [S.publish('publish', 'poc-settings', [
        [INFO, info(mcdata_access_token='{{token}}', mcdata_client_id='{{client_id}}', gw_mcdata_usage=True)],
        ['application/poc-settings+xml', '<?xml version="1.0"?><poc-settings xmlns="urn:oma:params:xml:ns:poc:poc-settings">'
         '<entity id="{{client_id}}"/></poc-settings>']]), S.wait(0.3)])
    refs = req('7.3.2/p2/2C)', '7.3.3/p3/3C)')
    accepted(t, r, 'publish', refs)
    got = [e.get('gateway_ue') for e in events(t, 'mcdata_service_authorised') if e.get('user_id') == user('probe-a')]
    t.check('publish', 'the server takes the client for one of a gateway UE (server event); not before', refs, got[-2:] == [False, True],
            [False, True], got)


@case('MD.mgmt.11', 'Location request for a functional alias another user has active')
def _(t):
    r = t.run(uas(A='probe-a', B='probe-b'), [
        activate('active', ['probe-desk.fa'], ua='B'), S.wait(0.7), D.message('request', [
            [INFO, info(location_of_functional_alias_uri=group('probe-desk.fa'))], [LOCATION, LOCATED('<Request RequestId="r9"/>')],
            [LISTS, S.lists([])]], kind=''), S.wait(1.5)])
    ref_ = req('17.2.3.2/p1/7)b)')
    accepted(t, r, 'active', ref_)
    accepted(t, r, 'request', ref_)
    n = [len(located(r, 'B', 'Request')), len(located(r, 'A', 'Report'))]
    t.check('request', 'a Request to that user, or a Report from the store', ref_, max(n) >= 1, 'Request or Report', n)


@case('MD.mgmt.12', 'Functional aliases: one of two given up, and one taken again after its end')
def _(t):
    p = '22.2.2.2.3/p2/12)'
    r = t.run(uas(A='probe-a'), [
        watch('sub', request_type=STATUS), S.wait(0.5), activate('both', ['probe-desk.fa', 'probe-car.fa']), S.wait(1),
        activate('one', ['probe-desk.fa']), S.wait(1), activate('none', ['probe-desk.fa'], expires='0'), S.wait(1),
        activate('again', ['probe-desk.fa']), S.wait(1)])
    for step, want, refs in (('both', ['probe-car.fa', 'probe-desk.fa'], (p + 'b)',)), ('one', ['probe-desk.fa'], (p + 'b)', p + 'b)i)')),
                             ('again', ['probe-desk.fa'], (p + 'c)ii)',))):
        accepted(t, r, step, req(*refs))
        since = (r.sent(step) or {}).get('time', float('inf'))
        seen = [m for m in notified(r, 'A') if since <= m['time'] <= since + 1]
        active = [re.findall(r'<[^>]*functionalAliasID="sip:([^"@]+)[^>]*>', m['body']) for m in seen]
        text = seen[-1]['body'] if seen else ''
        gone = [a for a in ('probe-car.fa', 'probe-desk.fa') if re.search(
            r'<[^>]*' + re.escape(group(a)) + r'[^>]*status="deactivat', text)]
        got = sorted(set(active[-1]) - set(gone)) if active else 'no NOTIFY'
        t.check(step, 'the aliases active in the NOTIFY that follows', req(*refs), got == want, want, (got, text[-500:]))


@case('MD.mgmt.13', 'Group dynamic data: a NOTIFY when another user affiliates and de-affiliates')
def _(t):
    r = t.run(uas(A='probe-a', B='probe-b'), [
        watch('gdd', target=group('data-open'), bodies=[group_filter('data-open')]), S.wait(1), D.affiliate('on', OPEN, ua='B'), S.wait(1.5),
        D.affiliate('off', [], ua='B'), S.wait(1.5)])
    ref_ = req('8.3.3.9/p3')
    accepted(t, r, 'gdd', ref_)
    for step, there in (('on', True), ('off', False)):
        accepted(t, r, step, ref_)
        since = (r.sent(step) or {}).get('time', float('inf'))
        seen = [m['body'] for m in notified(r, 'A') if since <= m['time'] <= since + 1.5]
        t.check(step, 'a NOTIFY ' + ('with' if there else 'without') + ' the user', ref_, bool(seen) and (user('probe-b') in seen[-1]) == there,
                there, seen[-1][-400:] if seen else 'no NOTIFY')


@case('MD.mgmt.14', 'Affiliation PUBLISH whose PIDF names another user: 200 (OK), and nothing applied (MS-SML-1)')
def _(t):
    pidf = ('<?xml version="1.0"?><presence xmlns="urn:ietf:params:xml:ns:pidf" xmlns:mc="urn:3gpp:ns:mcdataPresInfo:1.0" '
            f'entity="{user("probe-b")}"><tuple id="{{{{client_id}}}}"><status><mc:affiliation group="{group("data-open")}"/></status></tuple>'
            '<mc:p-id>0f6c1a5e</mc:p-id></presence>')
    other = lambda n, **kw: S.publish(n, 'presence', [[INFO, info(mcdata_request_uri='{{mcdata_id}}')], ['application/pidf+xml', pidf]],  # noqa: E731
                                      uri='sip:mcdata@mcx.test', **kw)
    r = t.run(uas(A='probe-a', B='probe-b'), [watch('a'), watch('b', ua='B'), S.wait(1), other('other', expires='4294967295'), S.wait(1),
                                             other('brief', expires='60'), S.wait(0.5)])
    m = accepted(t, r, 'other', req('8.3.2.3/p2/9)', '8.3.2.3/p2/8)'))
    t.check('other', 'the candidate expiration time in Expires', req('8.3.2.3/p2/8)'), bool(m) and header(m, 'expires') == '4294967295', '4294967295',
            header(m, 'expires') if m else 'no answer')
    seen = {u: [groups_of(n) for n in notified(r, u)] for u in 'AB'}
    t.check('other', 'nobody is affiliated by it', req('8.3.2.3/p2/9)'), all(v and not any(v) for v in seen.values()), 'no group', seen)
    brief(t, r, 'brief', req('8.3.2.3/p2/7)'))


ALIAS_USERS = 'fa-user-status-determination'


def alias_followers(t):
    """Subscriptions to the users of an alias and to another user's aliases: refused, followed over a change, ended, fetched."""
    desk = group('probe-desk.fa')
    end = lambda name, of: S.request(name, 'SUBSCRIBE', dialog=of, headers={'Event': 'presence', 'Expires': '0', 'Accept': 'application/pidf+xml'})  # noqa: E731
    return t.run(uas(A='probe-a', B='probe-b', L='probe-l'), [
        watch('users no right', desk, ua='L', request_type=ALIAS_USERS), watch('unknown alias', group('no-such.fa'), request_type=ALIAS_USERS),
        watch('users brief', desk, request_type=ALIAS_USERS, expires='3600'),
        watch('users', desk, request_type=ALIAS_USERS), watch('other', user('probe-b'), request_type=STATUS), S.wait(1),
        activate('on', ['probe-desk.fa'], ua='B'), S.wait(1.5), watch('fetch', desk, request_type=ALIAS_USERS, expires='0'), S.wait(1),
        activate('off', [], ua='B', expires='0'), S.wait(1.5), end('users end', 'users'), end('other end', 'other'), S.wait(1),
        activate('on again', ['probe-desk.fa'], ua='B'), S.wait(1.5), activate('off again', [], ua='B', expires='0'), S.wait(1)])


def alias_follower_checks(t, r, split=False):
    own, note, step10, step8 = '22.2.2.3.7/', '22.2.2.3.8/p1/', '22.2.2.2.10/p2/', '22.2.2.2.8/'
    refused(t, r, 'users no right', 403, None, req(step10 + '1)'))
    refused(t, r, 'unknown alias', 403, None, req(own + 'p2/3)'))
    brief(t, r, 'users brief', req(own + 'p2/2)'))
    accepted(t, r, 'users', req(own + 'p2/1)', own + 'p2/4)', step10 + '2)', step10 + '3)', '22.2.2.2.10/p3'))
    accepted(t, r, 'other', req('22.2.2.2.9/p3') if split else req('22.2.2.2.4/p2/4)'))
    at = lambda name: (r.sent(name) or {}).get('time', float('inf'))  # noqa: E731
    seen = lambda name: [m for m in r.in_dialog(name, 'A') if m['dir'] == 'in' and m['request'] and m['method'] == 'NOTIFY']  # noqa: E731
    who = lambda m: user('probe-b') in m['body']  # noqa: E731
    state = lambda name: [(who(m) if name != 'other' else aliases_of(m) == ['probe-desk.fa'], (header(m, 'subscription-state') or '').split(';')[0]) for m in seen(name)]  # noqa: E731
    follow = [(False, 'active'), (True, 'active'), (False, 'active'), (False, 'terminated')]
    t.check('users', 'the users of the alias: nobody, probe-b while it has it, nobody, the end; no NOTIFY after it',
            req(own + 'p3', *(note + x for x in ('1)a)', '1)b)', '2)', '3)', '4)')), '22.2.2.2.10/p3'), state('users') == follow, follow, state('users'))
    got = [x for i, x in enumerate(state('other')) if not i or x != state('other')[i - 1]]
    t.check('other', "the aliases of the other user: none, the alias while it is active, none, the end", req('22.2.2.2.9/p3') if split else req('22.2.2.2.4/p2/4)'), got == follow, follow, got)
    t.check('fetch', 'Expires 0: one NOTIFY with the user, terminated', req(step8 + 'p2/4)', note + '4)'), state('fetch') == [(True, 'terminated')], [(True, 'terminated')], state('fetch'))
    late = [m['line'] for n in ('users', 'other') for m in seen(n) if m['time'] > at('on again')]
    t.check('users end', 'no NOTIFY after the end of the subscription', req(own + 'p3'), not late, 0, len(late))


@case('MD.mgmt.15', "The users of a functional alias and another user's functional aliases (MS-FA-1)")
def _(t):
    alias_follower_checks(t, alias_followers(t))
