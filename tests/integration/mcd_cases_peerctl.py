#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Active MCData server probe, family peerctl: a participating or controlling MCData server facing a scripted server of the
other role, which answers and sends what this system's own servers never do (lab: mcd_lab.py prepare --split --scripted-peers;
not in the default families).

  C  probe-pctl, the controlling function of mcdata-part-2, which serves B (probe-b); C sends straight to mcdata-part-2;
  D  probe-ppart, a participating function of mcdata-server; D sends straight to mcdata-server."""

import re
import uuid

from mcd_cases_comms import notify, tunnel
from mcd_cases_emadhoc import adhoc, determine
from mcd_cases_fd import fd_signal, fdi
from mcd_cases_sds import pre_invite, pre_refer
from mcd_cases_session import change
from mcd_lab import PCTL_SLOT, PPART_SLOT
from mcd_lib import (DOMAIN, FA_NS, FILTER, FOREVER, ICSI, INFO, LISTS, M, PSI, S, SIGNALLING, D, accepted, activate, adhoc_alert, agent, alert,
                     aliases_of, case, codes, element, group, group_filter, header, info, notified, octets, part, req, tags, uas, user, watch)

PCTL, PPART = f'sip:mcdata-pctl@{DOMAIN}', f'sip:mcdata-ppart@{DOMAIN}'
SESSION = 'mcdata-session=peerctl;x-probe=kept'
MODIFIED = 'ad-hoc-emergency-alert-participant-criteria-modification'
FOCUS = f'<sip:mcdata-pctl@{{{{ip}}}}:{{{{port}}}};transport=tcp;{SESSION}>'


def peers(**names):
    """The UAs of a run with the two scripted servers."""
    bare = dict(user='probe-n', token=False, register=False, authorize=False)
    return {**uas(**names), 'C': dict(bare, slot=PCTL_SLOT, direct='mcdata-part-2:5060'),
            'D': dict(bare, slot=PPART_SLOT, direct='mcdata-server:5060')}


def focus(kind):
    enc = (ICSI + '.' + kind).replace(':', '%3A')
    return f'{FOCUS};+g.3gpp.mcdata.{kind};+g.3gpp.icsi-ref="{enc}";isfocus'


def told_by(mark):
    return f'399 mcdata-pctl "peerctl {mark}"'


def answer(match, mark, kind='sds', status=200, body=True, **kw):
    """A rule of C: a final response with a Warning, an MCData-Info body and, in a 2xx, the Contact of a focus."""
    ok = status == 200
    return dict(method=kw.pop('method', 'INVITE'), match=match, status=status, connect=False, headers={
        'Warning': told_by(mark), **({'Contact': focus(kind)} if ok and kw.pop('contact', True) else {})}, **(
        {'parts': [[INFO, info(f'mark-{mark}')]]} if body else {}), **kw)


def ordered(name, request_type, kind='sds', target='probe-b', caller='probe-a', **el):
    """An INVITE of C for a served user."""
    head = {'P-Asserted-Identity': f'<{PCTL}>', 'P-Asserted-Service': f'{ICSI}.{kind}', 'P-Preferred-Service': None, 'Contact': focus(kind)}
    more = {k: el.pop(k) for k in ('signalling', 'bodies', 'wait', 'sdp') if k in el}
    return D.invite(name, request_type, ua='C', kind=kind, headers=head, **{'from': PCTL}, connect=False, info_=dict(
        mcdata_request_uri=user(target), mcdata_calling_user_id=user(caller), **el), **more)


def sent_down(name, target='probe-b', bodies=(), kind='', request_type=None, **el):
    """A MESSAGE of C for a served user."""
    icsi = ICSI + (f'.{kind}' if kind else '')
    return S.message(name, [[INFO, info(request_type, mcdata_request_uri=user(target), **el)], *[list(b) for b in bodies]], ua='C', uri=PSI, headers={
        **tags(kind), 'Contact': None, 'P-Preferred-Service': None, 'P-Asserted-Service': icsi, 'P-Asserted-Identity': f'<{PCTL}>'}, **{'from': PCTL})


def final(r, step):
    m = r.final(step)
    return m and (m['status'], header(m, 'warning') or '', (part(m, INFO) or m['body'])[-160:])


def warned(t, r, step, status, refs, mark=None):
    m = r.final(step)
    t.check(step, "the client gets the controlling server's status and Warning", refs, bool(m) and m['status'] == status and f'peerctl {mark or step}' in (header(m, 'warning') or ''),
            (status, told_by(mark or step)), final(r, step))


def informed(t, r, step, refs, mark=None):
    m = r.final(step)
    t.check(step, "the client gets the controlling server's MCData-Info", refs, bool(m) and f'mark-{mark or step}' in m['body'], f'mark-{mark or step}', final(r, step))


@case('MD.peerctl.1', 'Warning and MCData-Info in the 200 (OK) of the controlling server to an INVITE: standalone SDS, FD, IP connectivity, ad hoc group')
def _(t):
    raw = {'raw': 'v=0\r\no=- 1 1 IN IP4 {{ip}}\r\ns=IP connectivity\r\nc=IN IP4 {{ip}}\r\nt=0 0\r\nm=application 29000 udp MCDATA\r\n'
                  'a=fmtp:MCDATA mcdata-ipconn-s-port=29000\r\n'}
    r = t.run(peers(B='probe-b'), [
        S.rules('C', answer('one-to-one-sds<', 'sds'), answer('one-to-one-fd<', 'fd', 'fd'), answer('ipconn', 'ipconn', 'ipconn', sdp=True, sdp_options=raw),
                answer('adhoc-group-sds-session', 'adhoc')),
        D.invite('sds', 'one-to-one-sds', to='probe-a', ua='B', connect=False), S.wait(0.5), S.bye('bye 1', 'sds', ua='B'),
        fdi('fd', 'probe-a', ua='B', connect=False), S.wait(0.5), S.bye('bye 2', 'fd', ua='B'),
        tunnel('ipconn', 'probe-a', ua='B'), S.wait(0.5), S.bye('bye 3', 'ipconn', ua='B'),
        adhoc('adhoc', 'probe-a', 'probe-c', ua='B', connect=False), S.wait(0.5), S.bye('bye 4', 'adhoc', ua='B')])
    for step, warning in (('sds', '9.2.3.3.3/p2/6)'), ('fd', '10.2.5.3.3/p2/6)'), ('ipconn', '20.3.1/p2/5)'), ('adhoc', '24.3.2.1.1/p2/3)')):
        warned(t, r, step, 200, req(warning))
    informed(t, r, 'ipconn', req('20.3.1/p2/7)'))


@case('MD.peerctl.2', 'Re-INVITEs of the client: an emergency in a one-to-one session with its resource list, changes of an ad hoc group accepted and refused')
def _(t):
    later = r'(?s)^INVITE .*?\r\nTo:[^\r\n]*;tag='
    modify = lambda name, kind, *names: S.reinvite(name, kind, ua='B', parts=[[INFO, info(f'adhoc-group-{kind}-session', mcdata_client_id='{{client_id}}')],  # noqa: E731
                                                                             [LISTS, S.lists([user(n) for n in names])]])
    r = t.run(peers(B='probe-b'), [
        S.rules('C', answer(later + '.*one-to-one-sds-session', 'up', contact=False), answer(later + '.*probe-k', 'taken', contact=False),
                answer(later + '.*probe-l', 'forbidden', status=403), answer(later + '.*probe-m', 'busy', status=480),
                answer(later + '.*adhoc-group-fd', 'fd change', 'fd'), answer('adhoc-group-fd', 'fd', 'fd'), answer('', 'first')),
        D.invite('one', 'one-to-one-sds-session', to='probe-a', ua='B', connect=False), S.wait(0.5),
        S.reinvite('up', 'one', ua='B', parts=[[INFO, info('one-to-one-sds-session', emergency_ind=True, mcdata_client_id='{{client_id}}')], [LISTS, S.lists([user('probe-a')])]]),
        S.expect('up in', 'INVITE', ua='C', timeout=3, match='emergency-ind'), S.wait(0.5), S.bye('bye 1', 'one', ua='B'),
        adhoc('sds', 'probe-a', 'probe-c', ua='B', connect=False), S.wait(0.5), modify('taken', 'sds', 'probe-a', 'probe-k'), S.wait(0.4),
        modify('forbidden', 'sds', 'probe-a', 'probe-l'), S.wait(0.4), modify('busy', 'sds', 'probe-a', 'probe-m'), S.wait(0.4), S.bye('bye 2', 'sds', ua='B'),
        adhoc('fd', 'probe-a', 'probe-c', ua='B', request_type='adhoc-group-fd-session', kind='fd', signalling=fd_signal(), connect=False), S.wait(0.5),
        modify('fd change', 'fd', 'probe-a'), S.wait(0.5), S.bye('bye 3', 'fd', ua='B')])
    up = r.received('up in')
    t.check('up', 'the resource list goes to the controlling server', req('6.3.7.1.18/p2/4)a)'), bool(up) and user('probe-a') in (part(up, LISTS) or ''), user('probe-a'), up and (part(up, LISTS) or '')[-150:])
    warned(t, r, 'up', 200, req('6.3.7.1.18/p3/3)'))
    warned(t, r, 'taken', 200, req('24.3.5.1.1/p2/3)'))
    informed(t, r, 'taken', req('24.3.5.1.1/p2/8)'))
    m = r.final('forbidden')
    t.check('forbidden', 'the 403 with its MCData-Info', req('24.3.5.1.1/p3/2)'), bool(m) and m['status'] == 403 and 'mark-forbidden' in m['body'], '403 mark-forbidden', final(r, 'forbidden'))
    warned(t, r, 'busy', 480, req('24.3.5.1.1/p4/1)', '24.3.5.1.1/p4/2)', '24.3.5.1.1/p4/3)'))
    contact = header(r.final('fd change'), 'contact') or '' if r.final('fd change') else ''
    t.check('fd change', 'the Contact of the 200 (OK) has the tags of FD', req('24.3.5.1.1/p2/4)c)', '24.3.5.1.1/p2/4)d)'), '+g.3gpp.mcdata.fd' in contact and 'icsi.mcdata.fd' in contact.replace('%3A', ':'),
            '+g.3gpp.mcdata.fd and its ICSI', contact)


@case('MD.peerctl.3', 'MESSAGEs of the client answered 200 (OK) by the controlling server: a determination with a Warning, a disposition notification')
def _(t):
    r = t.run(peers(B='probe-b'), [
        S.rules('C', answer('ad-hoc-group-determination', 'determine', method='MESSAGE', contact=False), dict(method='MESSAGE', status=200)),
        determine('determine', 'probe-a', 'probe-c', ua='B'), S.wait(0.3), notify('note', uuid.uuid4(), uuid.uuid4()), S.wait(0.5)])
    warned(t, r, 'determine', 200, req('24.3.7.2/p2/2)'))
    m = r.final('note')
    t.check('note', 'the 200 (OK) of the controlling server goes to the client', req('12.2.2.1/p4/1)', '12.2.2.1/p4/2)'), bool(m) and m['status'] == 200 and len(r.incoming('C', 'MESSAGE')) >= 2, 200, final(r, 'note'))


@case('MD.peerctl.4', 'INVITEs of the controlling server: uri-parameters of its Contact, MCData-Info in the 200 (OK) of the client, re-INVITEs')
def _(t):
    mark = [[INFO, info('mark-client')]]
    up = lambda name, session, kind: S.reinvite(name, session, ua='C', headers={'Resource-Priority': 'mcpttp.5', 'Contact': focus('fd' if '-fd' in kind else 'sds')},  # noqa: E731
                                              parts=[[INFO, info(kind, mcdata_request_uri=user('probe-b'), mcdata_calling_user_id=user('probe-a'), emergency_ind=True)], [LISTS, S.lists([user('probe-b')])]])
    r = t.run(peers(B='probe-b'), [
        S.rules('B', dict(method='INVITE', match='emergency-ind.*refuse-me|refuse-me.*emergency-ind', status=480, warning='399 probe-b "not now"'),
                dict(method='INVITE', status=200, parts=mark, connect=False)),
        ordered('adhoc', 'adhoc-group-sds-session', mcdata_calling_group_id=group('adhoc-peerctl')), S.wait(0.5), S.bye('bye 1', 'adhoc', ua='C'),
        ordered('one', 'one-to-one-sds-session'), S.wait(0.5), up('one up', 'one', 'one-to-one-sds-session'), S.expect('one in', 'INVITE', ua='B', timeout=3, match='emergency-ind'), S.wait(0.4),
        S.rules('B', dict(method='INVITE', status=480, warning='399 probe-b "not now"')), up('one again', 'one', 'one-to-one-sds-session'), S.wait(0.4),
        S.rules('B', dict(method='INVITE', status=200, connect=False)), S.bye('bye 2', 'one', ua='C'),
        ordered('fd', 'one-to-one-fd', kind='fd', signalling=fd_signal()), S.wait(0.5), up('fd up', 'fd', 'one-to-one-fd'), S.expect('fd in', 'INVITE', ua='B', timeout=3, match='emergency-ind.*|one-to-one-fd'),
        S.wait(0.4), S.bye('bye 3', 'fd', ua='C')])
    m = accepted(t, r, 'adhoc', req('24.3.2.1.2/p2/5)g)'))
    contact = header(m, 'contact') or '' if m else ''
    t.check('adhoc', 'the Contact of the 200 (OK) keeps the uri-parameters received', req('24.3.2.1.2/p2/5)g)'), 'x-probe=kept' in contact, SESSION, contact)
    t.check('adhoc', "the 200 (OK) has the client's MCData-Info", req('24.3.2.1.2/p2/6)'), bool(m) and 'mark-client' in m['body'], 'mark-client', final(r, 'adhoc'))
    accepted(t, r, 'one up', req('6.3.7.1.17/p2/2)', '6.3.7.1.15/p3/3)'))
    got = r.received('one in')
    t.check('one up', 'the resource list goes to the client', req('6.3.7.1.17/p2/2)'), bool(got) and user('probe-b') in (part(got, LISTS) or ''), user('probe-b'), got and (part(got, LISTS) or '')[-150:])
    m = r.final('one again')
    t.check('one again', "the client's refusal goes to the controlling server", req('6.3.7.1.15/p4'), bool(m) and m['status'] == 480 and 'not now' in (header(m, 'warning') or ''), '480 not now', final(r, 'one again'))
    accepted(t, r, 'fd up', req('10.2.5.3.6/p1'))
    got = [x for x in r.incoming('B', 'INVITE') if 'one-to-one-fd' in x['body'] and element(x, 'emergency-ind') == 'true']
    t.check('fd up', 'the priority re-INVITE in an FD dialog reaches the client', req('10.2.5.3.6/p1'), bool(got) and 'mcpttp.5' in (header(got[0], 'resource-priority') or ''), 'mcpttp.5', [header(x, 'resource-priority') for x in got])


@case('MD.peerctl.5', 'Requests of the controlling server for a user with no binding: 404')
def _(t):
    other = 'probe-c'  # served by mcdata-part-1: mcdata-part-2 has no binding for it
    alerted = dict(mcdata_calling_user_id=user('probe-a'), mcdata_calling_group_id=group('data-open'))
    signal = [[SIGNALLING, octets(M.sds_notification('DELIVERED', uuid.uuid4(), uuid.uuid4()))]]
    r = t.run(peers(B='probe-b'), [
        sent_down('alert', other, alert_ind=True, **alerted), sent_down('receipt', other, alert_ind=True, alert_ind_rcvd=True, mcdata_client_id='x', **alerted),
        sent_down('adhoc alert', other, adhoc_alert_ind=True, **alerted), sent_down('adhoc receipt', other, adhoc_alert_ind=True, adhoc_alert_ind_rcvd=True, mcdata_client_id='x', **alerted),
        sent_down('criteria', other, response_type=MODIFIED, adhoc_alert_ind_rcvd=True, **alerted),
        ordered('invite', 'adhoc-group-sds-session', target=other, mcdata_calling_group_id=group('adhoc-peerctl')),
        sent_down('note', other, bodies=signal, kind='sds', mcdata_calling_user_id=user('probe-a')), S.wait(0.3)])
    for step, item in (('alert', '16.2.2.2/p2/3)'), ('receipt', '16.2.2.3/p1/3)'), ('adhoc alert', '16.2A.2.2/p2/3)'), ('adhoc receipt', '16.2A.2.3/p1/3)'), ('criteria', '16.2A.2.6/p1/3)'),
                       ('invite', '24.3.2.1.2/p1/4)'), ('note', '12.2.2.2/p1/-23)')):
        accepted(t, r, step, req(item), status=404)


@case('MD.peerctl.6', 'The response to a criteria modification and a disposition notification passed to the client')
def _(t):
    signal = [[SIGNALLING, octets(M.sds_notification('DELIVERED', uuid.uuid4(), uuid.uuid4()))]]
    r = t.run(peers(B='probe-b'), [
        sent_down('criteria', response_type=MODIFIED, adhoc_alert_ind_rcvd=True, mcdata_calling_user_id=user('probe-a'), mcdata_calling_group_id=group('adhoc-peerctl')), S.wait(0.3),
        sent_down('note', bodies=signal, kind='sds', mcdata_calling_user_id=user('probe-a')), S.wait(0.5)])
    accepted(t, r, 'criteria', req('16.2A.2.6/p2'))
    got = [m for m in r.incoming('B', 'MESSAGE') if MODIFIED in m['body']]
    m = got[0] if got else None
    t.check('criteria', 'a MESSAGE to the client bound to the MCData ID', req('16.2A.2.6/p1/2)', '16.2A.2.6/p1/4)', '16.2A.2.6/p1/6)'), len(got) == 1 and 'probe-b' in m['line'], 1, [x['line'] for x in got])
    t.check('criteria', 'its MCData-Info is the one received', req('16.2A.2.6/p1/5)'), bool(m) and (element(m, 'mcdata-calling-user-id'), element(m, 'mcdata-calling-group-id')) == (user('probe-a'), group('adhoc-peerctl')),
            'the elements', m and part(m, INFO)[-300:])
    accepted(t, r, 'note', req('12.2.2.2/p1/-22)'))
    got = [x for x in r.incoming('B', 'MESSAGE') if SIGNALLING in x['body']]
    t.check('note', 'the notification reaches the client bound to the MCData ID', req('12.2.2.2/p1/-22)'), len(got) == 1 and 'probe-b' in got[0]['line'], 1, [x['line'] for x in got])
    seen = [x for x in t.sip_capture('mcdata-part-2') if x['request'] and x['method'] == 'MESSAGE' and SIGNALLING in x['body'] and 'probe-b' in x['line']]
    t.check('note', 'P-Asserted-Service: the ICSI of SDS', req('12.2.2.2/p1/-25)'), bool(seen) and header(seen[0], 'p-asserted-service') == ICSI + '.sds', ICSI + '.sds', [header(x, 'p-asserted-service') for x in seen])


@case('MD.peerctl.7', 'One-to-one emergency communication from a pre-established session: 200 (OK) with warning 149, then the SIP INFO; header fields of the entry')
def _(t):
    one = 'one-to-one-sds-session'
    r = t.run(peers(B='probe-b'), [
        S.rules('C', dict(method='INVITE', status=200, connect=False, headers={'Warning': '399 mcdata-pctl "149 SIP INFO request pending"', 'Contact': focus('sds'), 'Resource-Priority': 'mcpttp.5'},
                          parts=[[INFO, info(one, emergency_ind=True, alert_ind=True)]])),
        pre_invite('pre', ua='B', connect=False), S.wait(0.5), pre_refer('go', 'pre', user('probe-a'), one, ua='B', offer=True, fields={'Resource-Priority': 'mcpttp.6', 'Answer-Mode': 'Auto'}, emergency_ind=True, alert_ind=True),
        S.expect('in', 'INVITE', ua='C', timeout=4), S.expect('early', 'INVITE', ua='B', timeout=2, absent=True),
        S.info_request('info', 'in', ua='C', parts=[[INFO, info(None, alert_ind=False)]], headers={'Info-Package': 'g.3gpp.mcdata-info'}),
        S.expect('re', 'INVITE', ua='B', timeout=4), S.wait(0.5), S.bye('bye', 'pre', ua='B'), S.wait(0.5)])
    a, b = '9.2.5.2.2.1/p3/', '6.3.7.1.16/'
    sent, asked, re_ = r.received('in'), r.sent('info'), r.received('re')
    accepted(t, r, 'info', req(a + '3)', b + 'p5'))
    t.check('go', 'no re-INVITE before the SIP INFO', req(a + '3)', b + 'p5'), bool(sent and asked and re_) and re_['time'] >= asked['time'], 'after the INFO', (bool(sent), bool(asked), bool(re_)))
    t.check('info', "a re-INVITE in the session's dialog", req(a + '3)a)i)', b + 'p6/1)'), bool(re_) and re_['call_id'] == r.sent('pre')['call_id'], 'the dialog of the session', re_ and re_['line'])
    t.check('info', 'with an SDP offer of the session', req(b + 'p6/2)'), bool(re_) and 'm=message' in re_['body'] and 'a=path:' in re_['body'], 'm=message', re_ and re_['body'][:200])
    t.check('go', "the header fields of the entry's URI are in the INVITE to the controlling server", req('9.2.5.1.1/p2/1)'), bool(sent) and (header(sent, 'resource-priority'), header(sent, 'answer-mode')) == ('mcpttp.6', 'Auto'),
            ('mcpttp.6', 'Auto'), sent and (header(sent, 'resource-priority'), header(sent, 'answer-mode')))
    want = sent and header(sent, 'resource-priority')
    t.check('info', 'the Resource-Priority of the INVITE to the controlling server', req(a + '3)a)iii)', b + 'p6/3)'), bool(re_ and want) and header(re_, 'resource-priority') == want, want, re_ and header(re_, 'resource-priority'))
    t.check('info', '<alert-ind> of the SIP INFO', req(a + '3)a)iv)', b + 'p6/4)a)'), bool(re_) and element(re_, 'alert-ind') == 'false', 'false', re_ and element(re_, 'alert-ind'))


def per_alias(alias, who, on=True, handled=None):
    entry = f'<tuple id="{who}"><status>' + (f'<fa:functionalAlias user="{who}"/>' if on else '') + '</status></tuple>'
    return ['application/pidf+xml', f'<?xml version="1.0"?><presence xmlns="urn:ietf:params:xml:ns:pidf" xmlns:fa="{FA_NS}" entity="{alias}">{entry if who else ""}'
                                    f'<fa:p-id-fa>{handled or uuid.uuid4().hex}</fa:p-id-fa></presence>']


@case('MD.peerctl.8', "The owning server's NOTIFY leaves out the functional alias being activated")
def _(t):
    desk = group('probe-desk.fa')
    r = t.run(peers(B='probe-b'), [
        watch('sub', ua='B', request_type='functional-alias-status-determination'), S.wait(0.4), activate('on', ['probe-desk.fa'], ua='B'),
        S.expect('sub in', 'SUBSCRIBE', ua='C', timeout=4, match='probe-desk'), S.expect('pub in', 'PUBLISH', ua='C', timeout=4, match='probe-desk'), S.wait(0.3),
        S.request('told', 'NOTIFY', ua='C', dialog='sub in', headers={'Event': 'presence', 'Subscription-State': 'active;expires=4294967295'},
                  parts=[per_alias(desk, None, handled='{{xml:pub in:p-id-fa}}')]), S.wait(1)])
    items = req('22.2.2.2.7/p4/3)+3a)', '22.2.2.2.7/p4/3)+3b)')
    accepted(t, r, 'told', items)
    since = (r.sent('told') or {}).get('time', float('inf'))
    got = [m for m in notified(r, 'B', after=since) if 'PresInfoFA' in m['body'] or 'functionalAlias' in m['body']]
    mine = re.search(r'p-id-fa>([^<]+)<', (r.sent('on') or {}).get('body', ''))
    t.check('told', 'the client is told that the alias is not active, with the p-id-fa of its PUBLISH', items, bool(got and mine) and aliases_of(got[-1]) == [] and mine[1] in got[-1]['body'], [], [m['body'][-250:] for m in got])


def publish(name, target, who, body, expires=FOREVER, **kw):
    """D's PUBLISH for a user it serves: an affiliation to a group or a functional alias."""
    return S.publish(name, 'presence', [[INFO, info(mcdata_request_uri=target, mcdata_calling_user_id=who)], body], ua='D', uri=PSI, expires=expires, **{'from': PPART},
                     headers={'P-Asserted-Identity': f'<{PPART}>', 'P-Asserted-Service': ICSI, 'P-Preferred-Service': None}, **kw)


def per_group(name, who, *clients, entity=None):
    return ['application/pidf+xml', '<?xml version="1.0"?><presence xmlns="urn:ietf:params:xml:ns:pidf" xmlns:mc="urn:3gpp:ns:mcdataPresInfo:1.0" '
            f'entity="{entity or name}"><tuple id="{who}"><status>' + ''.join(f'<mc:affiliation client="{c}"/>' for c in clients)
            + f'</status></tuple><mc:p-id>{uuid.uuid4().hex}</mc:p-id></presence>']


def brief(t, r, step, refs):
    m = r.final(step)
    t.check(step, 'refused with 423 and Min-Expires 4294967295', refs, bool(m) and m['status'] == 423 and header(m, 'min-expires') == FOREVER, (423, FOREVER), m and (m['status'], header(m, 'min-expires')))


def fetch(name, group_, who='probe-m'):
    """D's fetch of a group's dynamic data for a user it serves."""
    return S.subscribe(name, 'presence', PSI, [[INFO, info(mcdata_request_uri=group(group_), mcdata_calling_user_id=user(who))], group_filter(group_)], ua='D', expires='0', accept='application/pidf+xml',
                       headers={'P-Asserted-Identity': f'<{PPART}>', 'P-Asserted-Service': ICSI, 'P-Preferred-Service': None}, **{'from': PPART})


@case('MD.peerctl.9', 'Affiliations a participating server publishes: refused, about another group or user, repeated with another client; group dynamic data asked for a user')
def _(t):
    m, g, two = user('probe-m'), group('data-open'), 'urn:uuid:' + str(uuid.uuid4())
    one, none = 'urn:uuid:' + str(uuid.uuid4()), group('data-unknown')
    r = t.run(peers(), [
        publish('short', g, m, per_group(g, m, one), expires='3600'), publish('no expires', g, m, per_group(g, m, one), expires=None),
        publish('unknown', none, m, per_group(none, m, one)), publish('no member', group('data-closed'), m, per_group(group('data-closed'), m, one)),
        publish('other entity', g, m, per_group(g, m, one, entity=group('data-one'))), publish('other user', g, m, per_group(g, user('probe-k'), one)), S.wait(0.4), fetch('before', 'data-open'), S.wait(0.7),
        publish('first', g, m, per_group(g, m, one)), S.wait(0.4), fetch('one', 'data-open'), S.wait(0.7), publish('again', g, m, per_group(g, m, two)), S.wait(0.4), fetch('two', 'data-open'), S.wait(0.7),
        fetch('not allowed', 'data-closed'), publish('off', g, m, per_group(g, m), expires='0'), S.wait(0.5)])
    p = '8.3.3.3/p2/'
    brief(t, r, 'short', req(p + '3)'))
    brief(t, r, 'no expires', req(p + '3)'))
    accepted(t, r, 'unknown', req(p + '4)'), status=403)
    accepted(t, r, 'no member', req(p + '5)'), status=403)
    seen = {}
    for step in ('before', 'one', 'two'):
        accepted(t, r, step, req('8.3.3.9/p2/2)'))
        call = (r.sent(step) or {}).get('call_id')
        seen[step] = ''.join(x['body'] for x in r.incoming('D', 'NOTIFY', call_id=call))
    t.check('other entity', 'nothing changes: the user is not affiliated', req(p + '7)', p + '8)'), bool(seen['before']) and m not in seen['before'], f'no {m}', seen['before'][-300:])
    accepted(t, r, 'first', req(p + '11)c)i)'))
    accepted(t, r, 'again', req(p + '11)c)i)', p + '11)c)ii)'))
    t.check('again', 'the client of the last PUBLISH is the one listed', req(p + '11)c)i)', p + '11)c)ii)'), m in seen['one'] and one in seen['one'] and two in seen['two'] and one not in seen['two'], two, (seen['one'][-300:], seen['two'][-300:]))
    accepted(t, r, 'not allowed', req('8.3.3.9/p2/2)'), status=403)


@case('MD.peerctl.10', 'Functional aliases a participating server publishes and follows: refused, about another alias or user')
def _(t):
    c, car, idle = user('probe-c'), group('probe-car.fa'), group('probe-idle.fa')
    names = lambda who: [FILTER, '<?xml version="1.0"?><filter-set xmlns="urn:ietf:params:xml:ns:simple-filter"><ns-bindings><ns-binding prefix="pidf" urn="urn:ietf:params:xml:ns:pidf"/></ns-bindings>'  # noqa: E731
                                 f'<filter id="1"><what><include>//pidf:presence/pidf:tuple[@id=&quot;{who}&quot;]</include></what></filter></filter-set>']
    follow = lambda name, alias, who, expires='0': S.subscribe(name, 'presence', PSI, [[INFO, info(mcdata_request_uri=alias, mcdata_calling_user_id=who)], names(who)], ua='D', expires=expires,  # noqa: E731
                                                              accept='application/pidf+xml', headers={'P-Asserted-Identity': f'<{PPART}>', 'P-Asserted-Service': ICSI, 'P-Preferred-Service': None}, **{'from': PPART})
    r = t.run(peers(), [
        publish('short', car, c, per_alias(car, c), expires='3600'), publish('no expires', car, c, per_alias(car, c), expires=None),
        publish('unknown', group('no.fa'), c, per_alias(group('no.fa'), c)), publish('not listed', idle, c, per_alias(idle, c)),
        publish('other entity', car, c, per_alias(idle, c)), publish('other user', car, c, per_alias(car, user('probe-m'))), S.wait(0.3),
        follow('sub short', car, c, '3600'), follow('sub no expires', car, c, None), follow('sub unknown', group('no.fa'), c), follow('sub not listed', idle, c), follow('state', car, c), S.wait(0.7),
        publish('on', car, c, per_alias(car, c)), S.wait(0.3), follow('state on', car, c), S.wait(0.7), publish('off', car, c, per_alias(car, c, on=False), expires='0'), S.wait(0.4)])
    p, s = '22.2.2.3.3/p2/', '22.2.2.3.4/p2/'
    for step, item in (('short', p), ('no expires', p), ('sub short', s), ('sub no expires', s)):
        brief(t, r, step, req(item + '3)'))
    for step, item in (('unknown', p + '4)'), ('not listed', p + '4a)*1'), ('sub unknown', s + '4)'), ('sub not listed', s + '5)')):
        accepted(t, r, step, req(item), status=403)
    seen = {step: ''.join(x['body'] for x in r.incoming('D', 'NOTIFY', call_id=(r.sent(step) or {}).get('call_id'))) for step in ('state', 'state on')}
    # the control: an activation that applies is seen by the same subscription
    t.check('other entity', 'a PUBLISH about another alias or user activates nothing', req(p + '8)', p + '9)'), bool(seen['state']) and 'functionalAlias ' not in seen['state'] and 'functionalAlias ' in seen['state on'],
            'none, then the alias', (seen['state'][-200:], seen['state on'][-200:]))


@case('MD.peerctl.11', 'The session timer of the participating server towards the controlling one', slow=True)
def _(t):
    raw = {'raw': 'v=0\r\no=- 1 1 IN IP4 {{ip}}\r\ns=IP connectivity\r\nc=IN IP4 {{ip}}\r\nt=0 0\r\nm=application 29000 udp MCDATA\r\na=fmtp:MCDATA mcdata-ipconn-s-port=29000\r\n'}
    kinds = (('sds', 'one-to-one-sds', 'sds', '9.2.3.3.4/p2/8)'), ('session', 'one-to-one-sds-session', 'sds', '9.2.4.3.4/p2/8)'), ('fd', 'one-to-one-fd', 'fd', '10.2.5.3.4/p2/8)'), ('ipconn', 'one-to-one-ipconn', 'ipconn', '20.3.2/p2/7)'))
    r = t.run(peers(B='probe-b'), [
        S.rules('B', dict(method='INVITE', match='ipconn', status=200, sdp=True, sdp_options=raw, connect=False), dict(method='INVITE', status=200, connect=False)),
        *[ordered(step, kind, tag, **(dict(signalling=fd_signal()) if tag == 'fd' else {}), **(dict(sdp=raw) if tag == 'ipconn' else {})) for step, kind, tag, _ in kinds],
        S.wait(50), *[S.bye(f'bye {step}', step, ua='C') for step, *_ in kinds], S.wait(0.5)])
    for step, _, _, item in kinds:
        m = accepted(t, r, step, req(item))
        first = header(m, 'session-expires') or '' if m else ''
        got = [x for x in r.incoming('C') if m and x['call_id'] == m['call_id'] and x['method'] in ('UPDATE', 'INVITE')]
        t.check(step, 'Session-Expires in the 200 (OK) and a refresh by half of it', req(item), 'refresher=uas' in first and bool(got) and 30 <= got[0]['time'] - m['time'] <= 50, '90;refresher=uas, UPDATE after 45 s',
                (first, [(x['method'], round(x['time'] - m['time'], 1)) for x in got] if m else None))


@case('MD.peerctl.12', 'Requests passed to the controlling server: a functional alias not active and active, Resource-Priority, an ad hoc group after its alert; refusals passed back')
def _(t):
    desk = dict(functional_alias_uri=group('probe-desk.fa'), mcdata_client_id='{{client_id}}')
    ask = lambda name, **kw: S.message(name, [[INFO, info('ad-hoc-group-determination', **kw)], [LISTS, S.lists([user('probe-a')])]], ua='B', uri=PSI, headers=tags(''))  # noqa: E731
    raise_ = lambda name: S.message(name, [[INFO, info(mcdata_request_uri=group('data-open'), alert_ind=True, **desk)]], ua='B', uri=PSI, headers=tags(''))  # noqa: E731
    call = lambda name: adhoc(name, 'probe-a', 'probe-c', ua='B', info_=desk, connect=False, headers={'Resource-Priority': 'mcpttp.5'})  # noqa: E731
    taken = [answer('', 'taken', body=False), dict(method='MESSAGE', status=200)]
    r = t.run(peers(B=agent('probe-b', affiliate=['data-open'])), [
        S.rules('C', *taken), raise_('alert 1'), ask('ask 1', **desk), call('call 1'), S.wait(0.4), S.bye('bye 1', 'call 1', ua='B'), S.wait(0.3), activate('on', ['probe-desk.fa'], ua='B'),
        S.expect('sub in', 'SUBSCRIBE', ua='C', timeout=4, match='probe-desk'), S.expect('pub in', 'PUBLISH', ua='C', timeout=4, match='probe-desk'), S.wait(0.2),
        S.request('active', 'NOTIFY', ua='C', dialog='sub in', headers={'Event': 'presence', 'Subscription-State': 'active;expires=4294967295'},
                  parts=[per_alias(group('probe-desk.fa'), user('probe-b'), handled='{{xml:pub in:p-id-fa}}')]), S.wait(0.4),
        raise_('alert 2'), ask('ask 2', **desk), call('call 2'), S.wait(0.4), S.bye('bye 2', 'call 2', ua='B'),
        D.sds('sds', ua='B', request_type='adhoc-group-sds', info_=dict(mcdata_request_uri=group('adhoc-peerctl'), adhoc_grp_emg_alert_grp_ind=True)), S.wait(0.4),
        S.rules('C', answer('', 'no', status=403, body=False), answer('', 'no', status=403, body=False, method='MESSAGE')), ask('ask 3', mcdata_client_id='{{client_id}}'), call('call 3'), S.wait(0.4),
        S.rules('C', *taken), activate('off', [], ua='B', expires='0'), S.wait(0.4)])
    got = lambda method, text: [element(m, 'functional-alias-URI') for m in r.incoming('C', method) if text in m['body']][:2]  # noqa: E731
    for step, method, text, items in (('alert', 'MESSAGE', '<alert-ind', ['16.2.2.1/p1/12)']), ('ask', 'MESSAGE', 'ad-hoc-group-determination', ['24.3.7.2/p1/12)']),
                                      ('call', 'INVITE', 'adhoc-group-sds-session', ['24.3.2.1.1/p1/14)', '24.3.2.1.1/p1/14)#2'])):
        t.check(step, 'the functional alias goes to the controlling server only while it is active', req(*items), got(method, text) == [None, group('probe-desk.fa')], [None, group('probe-desk.fa')], got(method, text))
    m = r.incoming('C', 'INVITE')
    t.check('call', 'Resource-Priority as the client gave it', req('24.3.2.1.1/p1/18)'), bool(m) and header(m[0], 'resource-priority') == 'mcpttp.5', 'mcpttp.5', m and header(m[0], 'resource-priority'))
    sds = [x for x in r.incoming('C', 'MESSAGE') if 'adhoc-grp-emg-alert-grp-ind' in x['body']]
    accepted(t, r, 'sds', req('9.2.2.3.1/p1/4)c)i)'))
    t.check('sds', "sent to the ad hoc group's controlling server", req('9.2.2.3.1/p1/4)c)i)'), len(sds) == 1 and sds[0]['line'].split()[1].startswith('sip:mcdata-pctl@'), PCTL, [x['line'] for x in sds])
    warned(t, r, 'ask 3', 403, req('24.3.7.2/p3/1)', '24.3.7.2/p3/2)'), mark='no')
    warned(t, r, 'call 3', 403, req('24.3.2.1.1/p3/2)'), mark='no')


@case('MD.peerctl.13', 'A group and a functional alias given up and taken again: published to the owning server again; the implicit affiliation at log-on')
def _(t):
    k = agent('probe-k')
    r = t.run(peers(B='probe-b', K=k), [
        S.wait(0.7), D.affiliate('on', ['data-one'], ua='B'), S.wait(0.7), D.affiliate('off', [], ua='B'), S.wait(1), D.affiliate('again', ['data-one'], ua='B'), S.wait(0.7),
        activate('fa on', ['probe-desk.fa'], ua='B'), S.wait(0.7), activate('fa off', [], ua='B', expires='0'), S.wait(1), activate('fa again', ['probe-desk.fa'], ua='B'), S.wait(0.7),
        activate('fa end', [], ua='B', expires='0'), S.wait(0.4)])
    for step, name, item in (('again', 'data-one', '8.3.2.3/p2/17)b)'), ('fa again', 'probe-desk.fa', '22.2.2.2.3/p2/15)b)')):
        accepted(t, r, step, req(item))
        end = (r.sent('fa end') or {}).get('time', 0)
        got = [header(m, 'expires') for m in r.incoming('C', 'PUBLISH') if f'entity="{group(name)}"' in m['body'] and m['time'] < end]
        t.check(step, 'PUBLISHed to the owning server again after its end', req(item), got == [FOREVER, '0', FOREVER], [FOREVER, '0', FOREVER], got)
    got = [m for m in t.sip_capture('mcdata-part-1') if m['request'] and m['method'] == 'PUBLISH' and f'entity="{group("data-implicit")}"' in m['body'] and user('probe-k') in m['body']]
    t.check('log-on', 'the implicit affiliation is PUBLISHed to the controlling server', req('8.3.2.15/p2/11)'), bool(got) and header(got[0], 'expires') == FOREVER, FOREVER, [header(m, 'expires') for m in got])


@case('MD.peerctl.14', 'MSRP errors of the controlling server passed back to the client: an SDS session and a file')
def _(t):
    size = 900
    r = t.run(peers(B='probe-b'), [
        S.rules('C', *[dict(method='INVITE', match=x, status=200, headers={'Contact': focus(k)}) for x, k in (('one-to-one-fd', 'fd'), ('', 'sds'))]),
        D.invite('session', 'one-to-one-sds-session', to='probe-a', ua='B'), S.wait(0.7), D.msrp_sds('taken', 'session', ua='B', text='taken'), dict(do='msrp_rules', ua='C', status=403),
        D.msrp_sds('refused', 'session', ua='B', text='refused'), S.wait(0.3), S.bye('bye 1', 'session', ua='B'), dict(do='msrp_rules', ua='C', status=200),
        fdi('fd', 'probe-a', ua='B', sdp={'file_selector': f'name:"probe.bin" type:application/octet-stream size:{size}'}), S.wait(0.7), dict(do='msrp_rules', ua='C', status=413),
        D.msrp_send('file', 'fd', ua='B', data=bytes(size), content_type='application/vnd.3gpp.mcdata-file', chunk=300), S.wait(0.3), S.bye('bye 2', 'fd', ua='B')])
    accepted(t, r, 'session', req('582:6.2.2.4.3/p3'))
    accepted(t, r, 'fd', req('582:7.2.4.3/p3'))
    t.check('refused', "the controlling server's 403 goes to the client", req('582:6.2.2.4.3/p3'), (r.msrp_status('taken'), r.msrp_status('refused')) == (200, 403), (200, 403), (r.msrp_status('taken'), r.msrp_status('refused')))
    t.check('file', "the controlling server's 413 goes to the client", req('582:7.2.4.3/p3'), r.msrp_status('file') == 413, 413, r.msrp_status('file'))
