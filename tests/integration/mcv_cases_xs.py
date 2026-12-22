#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Active MCVideo server probe, family xs: mcvideo-server against another MCVideo function (TS 24.281 clauses 8.2.2.3,
9.2, 21 and 6.3): the participating function's reaction to a controlling function's answers and requests, regroups
whose constituent groups are controlled elsewhere, and group requests reaching the controlling function from another
participating function. Needs the cross-server lab:

    mcv_lab.py prepare <lab> --project <p> --cross-server       (or MCVP_CROSS_SERVER=1)

The probe container plays two peer MCVideo functions of mcvideo-server (mcv_lab.py xs_lab): crafted UAs without
sign-in, registration or authorisation, listening on their own ports:
  X  probe-ctl  (slot 19, SIP 5090, PSI sip:mcvideo-xs@<domain>)  controlling function of video-remote and
     video-remotechat, the participating function of probe-y; its own requests go straight to mcvideo-server:5060
     ("direct"), so mcvideo-server takes them as the peer's;
  Y  probe-ctl2 (slot 18, SIP 5089, PSI sip:mcvideo-xs2@<domain>) controlling function of video-remote2, the
     participating function of probe-x; it only answers (peer_at would take its requests as probe-ctl's).
The probe users A (probe-a), B (probe-b), C (probe-c) are local users of mcvideo-server as in the other families.

Specifications: TS 24.281 V19.6.0 (Rel-19), TS 24.581 V19.2.0 (Rel-19).
"""

import re
import time

from mcv_probe import (LISTS, PIDF, SDP, VIDEO_INFO, S, case, header, headers, mc_warnings, part, parts, ref,
                       warnings, xml_all, xml_text)

V = '24.281@19.6.0:'
REGROUP = 'application/vnd.3gpp.mcvideo-regroup+xml'
AC = ['*;+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mcvideo";require;explicit',
      '*;+g.3gpp.mcvideo;require;explicit']


def RV(*items):
    return ref(*(V + i for i in items))


def D(t):
    return t.lab.domain


def G(t, name):
    return f'sip:{name}@{t.lab.domain}'


def xpsi(t, which='X'):
    return f'sip:{"mcvideo-xs" if which == "X" else "mcvideo-xs2"}@{t.lab.domain}'


def peer_ua(which='X'):
    """A crafted peer function: X (probe-ctl, sends straight to mcvideo-server) or Y (probe-ctl2, answers only)."""
    spec = dict(user='probe-c', token=False, register=False, authorize=False)
    if which == 'X':
        spec.update(slot=19, direct='mcvideo-server:5060')
    else:
        spec.update(slot=18)
    return spec


def outcome(r, step):
    final = r.final(step)
    if final is None:
        return 'no final response'
    return f'{final.get("status")} {warnings(final)}'


def vinfo(target, session_type='prearranged', extra='', **flags):
    """mcvideo-info of a group request: flags emergency_ind / alert_ind / imminentperil_ind = 'true'|'false'."""
    return S.info(session_type, target, extra=extra,
                  **{k: f'<mcvideoBoolean>{v}</mcvideoBoolean>' for k, v in flags.items()})


def focus_contact(session='xs-session'):
    return f'<sip:{session}@{{{{ip}}}}:{{{{port}}}};transport=tcp>;isfocus;+g.3gpp.mcvideo'


def x_invite(t, name, target, session_type='prearranged', group='video-remote', isfocus=True, extra_parts=(),
             headers=None, **kw):
    """X's INVITE to mcvideo-server's PSI as the controlling function of a group call (TS 24.281 clause 9.2.1.4.1.1):
    the member in <mcvideo-request-uri>, the group in <mcvideo-calling-group-id>, its PSI asserted, Contact with
    isfocus (the session identity)."""
    info = S.info(session_type, target, client_id=None,
                  mcvideo_calling_user_id=f'<mcvideoURI>{t.lab.mcvideo_id("probe-a")}</mcvideoURI>',
                  mcvideo_calling_group_id=f'<mcvideoURI>{G(t, group)}</mcvideoURI>')
    h = {'P-Asserted-Identity': f'<{xpsi(t)}>', 'Contact': focus_contact() if isfocus else
         '<sip:xs-session@{{ip}}:{{port}};transport=tcp>;+g.3gpp.mcvideo', 'P-Asserted-Service':
         'urn:urn-7:3gpp-service.ims.icsi.mcvideo', 'Answer-Mode': 'Auto'}
    h.update(headers or {})
    return S.invite(name, info, ua='X', extra_parts=extra_parts, headers=h, **{'from': xpsi(t)}, **kw)


def regroup_xml(action, uri, preconfigured=None, groups=(), users=()):
    out = ('<?xml version="1.0"?><mcvideoregroup xmlns="urn:3gpp:ns:preconfiguredRegroup:1.0"><mcvideoregroup-Params>'
           '<preconfig-group-id>' + (f'<preconfigured-group>{preconfigured}</preconfigured-group>' if preconfigured
                                     else '') + '</preconfig-group-id>'
           f'<mcvideo-regroup-uri><mcvideo-regroup-uri>{uri}</mcvideo-regroup-uri></mcvideo-regroup-uri>')
    if groups:
        out += '<groups-for-regroup>' + ''.join(f'<group>{g}</group>' for g in groups) + '</groups-for-regroup>'
    if users:
        out += '<users-for-regroup>' + ''.join(f'<user>{u}</user>' for u in users) + '</users-for-regroup>'
    return out + f'<regroup-action>{action}</regroup-action></mcvideoregroup-Params></mcvideoregroup>'


def rg(name, body, ua='A', uri_info=None, **kw):
    """A regroup MESSAGE of a probe user (TS 24.281 clauses 21.2.1.1, 21.3.1.1) with the MCVideo Accept-Contact."""
    headers = dict(kw.pop('headers', {}) or {})
    headers.setdefault('Accept-Contact', AC)
    return S.message(name, [[VIDEO_INFO, S.info(None, uri_info)], [REGROUP, body]], ua=ua, headers=headers, **kw)


def x_message(t, name, parts_, uri=None, **kw):
    """A MESSAGE of X (probe-ctl) to mcvideo-server's PSI, asserting X's PSI."""
    headers = {'P-Asserted-Identity': f'<{xpsi(t)}>', 'P-Asserted-Service': 'urn:urn-7:3gpp-service.ims.icsi.mcvideo',
               'Accept-Contact': AC}
    headers.update(kw.pop('headers', {}) or {})
    return S.message(name, parts_, ua='X', uri=uri or f'sip:mcvideo@{t.lab.domain}', headers=headers,
                     **{'from': xpsi(t)}, **kw)


def status(t, service='mcvideo-server'):
    import json
    try:
        return json.loads((t.lab.directory / 'artifacts' / service / 'status.json').read_text())
    except (FileNotFoundError, ValueError):
        return {}


def server_command(t, text):
    import subprocess
    return subprocess.run(t.lab.cli + ['exec', '-T', 'mcvideo-server', 'openmcx-mcvideo-server', '--config',
                                       '/config/mcvideo-server.json', '--command', text],
                          capture_output=True, text=True, timeout=20)


def y_call(t, name, group, emergency=False, client='urn:uuid:00000000-0000-0000-0000-0000000000aa', user='probe-y',
           session_type='prearranged', **kw):
    """X, the participating function of probe-y, passes on probe-y's group call INVITE to mcvideo-server's PSI (the
    controlling function): the group in <mcvideo-request-uri>, probe-y in <mcvideo-calling-user-id>, X's PSI asserted."""
    flags = dict(emergency_ind='<mcvideoBoolean>true</mcvideoBoolean>',
                 alert_ind='<mcvideoBoolean>false</mcvideoBoolean>') if emergency else {}
    info = S.info(session_type, group, client_id=client,
                  mcvideo_calling_user_id=f'<mcvideoURI>{t.lab.mcvideo_id(user)}</mcvideoURI>', **flags)
    headers = {'P-Asserted-Identity': f'<{xpsi(t)}>', 'P-Asserted-Service': 'urn:urn-7:3gpp-service.ims.icsi.mcvideo'}
    if emergency:
        headers['Resource-Priority'] = 'mcpttp.15'
    headers.update(kw.pop('headers', {}) or {})
    return S.invite(name, info, ua='X', headers=headers, **{'from': xpsi(t)}, **kw)


def y_affiliation(t, name, group, affiliate=True, client='urn:uuid:00000000-0000-0000-0000-0000000000aa',
                  user='probe-y'):
    """X's per-group affiliation PUBLISH for probe-y (TS 24.281 clause 8.2.2.2.6) to mcvideo-server's PSI."""
    uid = t.lab.mcvideo_id(user)
    info = S.info(None, group, client_id=None, mcvideo_calling_user_id=f'<mcvideoURI>{uid}</mcvideoURI>')
    pidf = ('<?xml version="1.0"?><presence xmlns="urn:ietf:params:xml:ns:pidf" '
            f'xmlns:mc="urn:3gpp:ns:mcvideoPresInfo:1.0" entity="{group}"><tuple id="{uid}"><status>'
            + (f'<mc:affiliation client="{client}"/>' if affiliate else '')
            + f'</status></tuple><mc:p-id>{name}-{int(time.time() * 1000)}</mc:p-id></presence>')
    return S.publish(name, 'presence', [[VIDEO_INFO, info], [PIDF, pidf]], ua='X', uri=f'sip:mcvideo@{t.lab.domain}',
                     expires='4294967295' if affiliate else '0',
                     headers={'P-Asserted-Identity': f'<{xpsi(t)}>',
                              'P-Asserted-Service': 'urn:urn-7:3gpp-service.ims.icsi.mcvideo'}, **{'from': xpsi(t)})




def later(delay, fn):
    """Run fn on the host after delay seconds, while the crafted UAs run (e.g. an operator command): a thread."""
    import threading
    out = {}

    def go():
        time.sleep(delay)
        try:
            out['result'] = fn()
        except Exception as error:  # reported by the case
            out['error'] = error
    thread = threading.Thread(target=go, daemon=True)
    thread.start()
    out['thread'] = thread
    return out


def mc_codes(m):
    return [c for c, _ in mc_warnings(m)] if m else []


def warned_text(m, text):
    """Whether a message carries a Warning whose text contains text."""
    return any(text in w for w in headers(m or {}, 'warning'))


def incoming(r, ua, method, match=None):
    return [m for m in r.incoming(ua=ua, method=method) if match is None or re.search(match, m['raw'], re.S)]


def request_uri(m):
    return (m or {}).get('line', '').split(' ')[1] if m else None


def bare(value):
    found = re.search(r'<([^>]+)>', value or '')
    return found[1] if found else (value or '').split(';')[0].strip()


def regroup_of(m):
    """(action, regroup URI, preconfigured group, [groups], [users]) of the regroup body of a message."""
    body = part(m, REGROUP) if m else None
    if not body:
        return None
    return (xml_text(body, 'regroup-action'), xml_text(body, 'mcvideo-regroup-uri'),
            xml_text(body, 'preconfigured-group'), [e.text for e in xml_all(body, 'group')],
            [e.text for e in xml_all(body, 'user')])


def elements(text):
    """The leaf elements of an XML body as a sorted list of (local tag, text), for comparing copies."""
    if not text:
        return []
    out = []
    import xml.etree.ElementTree as ET
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return [('unparsed', text)]
    for e in root.iter():
        if len(e) == 0:
            out.append((e.tag.split('}')[-1], (e.text or '').strip()))
    return sorted(out)


# TS 24.281 clause 6.3.2.3.1: <MKFC-GKTPs> with one <GKTP> (TS 24.481 clause 7.7.2, hex): not a valid I_MESSAGE, so the
# participating function's processing (clause 6.3.2.3.2) ends at the signature check of step 1)/2).
GKTP = ('<?xml version="1.0"?><mcvideoinfo xmlns="urn:3gpp:ns:mcvideoInfo:1.0"><mcvideo-Params>'
        '<MKFC-GKTPs><GKTP id="xs1">01020304</GKTP></MKFC-GKTPs></mcvideo-Params></mcvideoinfo>')


def server_events(t, since, service='mcvideo-server'):
    """The JSON events mcvideo-server logged since the time (seconds since the epoch)."""
    import json
    stamp = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(since))
    try:
        text = t.lab.compose('logs', '--no-log-prefix', '--since', stamp, service, timeout=30)
    except Exception:  # noqa: BLE001 - no events then
        return []
    out = []
    for line in text.splitlines():
        if line.startswith('{') and '"event"' in line:
            try:
                out.append(json.loads(line))
            except ValueError:
                pass
    return out


# ==============================================================================
# The originating participating function towards a controlling function elsewhere (X controls video-remote and
# video-remotechat).
@case('MV.xs.1', 'Prearranged group call controlled elsewhere: the controlling function\'s 200 (OK) with Warning and '
                 '<MKFC-GKTPs>, its 403 to a re-INVITE, then transmission control still relayed')
def _(t):
    remote = G(t, 'video-remote')
    began = time.time() - 2
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[remote]), 'X': peer_ua('X')}, steps=[
        S.rules('X', dict(method='INVITE', status=200, warning='399 mcvideo-xs "xs1 call accepted"', count=1,
                          parts=[[VIDEO_INFO, GKTP]]),
                dict(method='INVITE', status=403, warning='399 mcvideo-xs "xs1 re-INVITE refused"',
                     parts=[[VIDEO_INFO, S.info(None, remote, client_id=None, extra='<anyExt>xs1</anyExt>')]])),
        S.group_call('call', remote),
        S.wait(1),
        S.reinvite('re', 'call', parts=[[VIDEO_INFO, vinfo(remote, imminentperil_ind='true')]],
                   headers={'Accept-Contact': AC, 'Resource-Priority': 'mcpttp.10'}),
        S.wait(0.5),
        S.tc('req', 'call', 'Transmission Request', [('Transmission Priority', 1)]),
        S.wait(1.5),
    ])
    invite = next(iter(incoming(r, 'X', 'INVITE')), None)
    final = r.final('call')
    t.check('probe-a calls video-remote; X, its controlling function, answers 200 (OK) with Warning 399 "xs1 call '
            'accepted"', 'the 200 (OK) to probe-a carries that Warning', RV('9.2.1.3.1.1/p4/4)'),
            invite is not None and r.status('call') == 200 and warned_text(final, 'xs1 call accepted'),
            'Warning "xs1 call accepted"', f'{outcome(r, "call")} (X got the INVITE: {invite is not None})')
    mkfc = [e for e in server_events(t, began) if e.get('event') == 'mkfc_processed' and e.get('group_id') == remote]
    t.check('the 200 (OK) of X carries <MKFC-GKTPs> in its mcvideo-info (one <GKTP>, not a valid I_MESSAGE)',
            'the participating function processes the I_MESSAGE (clause 6.3.2.3.2: the signature checked with the '
            'IDRi, the IDRr, the MKFC to the media plane); an invalid one ends the procedure (step 2))',
            RV('9.2.1.3.1.1/p4/1)'), bool(mkfc) and mkfc[0].get('outcome') == 'invalid',
            'mkfc_processed, outcome invalid',
            f'{[(e.get("outcome"), e.get("reason")) for e in mkfc]}' if mkfc else 'no mkfc_processed event',
            'the server log shows the processing; a valid MKFC I_MESSAGE (signed by the controlling function\'s KMS '
            'identity) is not crafted by the probe')
    final = r.final('re')
    t.check('probe-a re-INVITEs (imminent peril); X answers 403 with Warning and an mcvideo-info body',
            '403 to probe-a with the Warning', 'TS 24.281 9.2.1.3.1.3 p4 1) to 4)',
            r.status('re') == 403 and warned_text(final, 'xs1 re-INVITE refused'), '403 "xs1 re-INVITE refused"',
            outcome(r, 're'))
    got = r.tc(ua='X', msg='Transmission Request', after=(final or {}).get('time', 0))
    t.check('after the refused re-INVITE probe-a sends a Transmission Request in the call',
            'the participating function keeps the media plane of the call: the request reaches X',
            RV('9.2.1.3.1.3/p4/5)'), r.status('re') == 403 and bool(got), 'Transmission Request at X',
            f'{len(got)} at X')


@case('MV.xs.2', 'Prearranged group call controlled elsewhere: the controlling function\'s 486 with Warning reaches '
                 'the client')
def _(t):
    remote = G(t, 'video-remote')
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[remote]), 'X': peer_ua('X')}, steps=[
        S.rules('X', dict(method='INVITE', status=486, warning='399 mcvideo-xs "xs2 busy"')),
        S.group_call('call', remote),
        S.wait(0.5),
    ])
    final, x = r.final('call'), next(iter(incoming(r, 'X', 'INVITE')), None)
    t.check('probe-a calls video-remote; X answers 486 with Warning 399 "xs2 busy"',
            'probe-a gets a 486 generated by the participating function, with that Warning',
            RV('9.2.1.3.1.1/p5/1)', '9.2.1.3.1.1/p5/2)', '9.2.1.3.1.1/p5/3)'),
            x is not None and r.status('call') == 486 and warned_text(final, 'xs2 busy'), '486 "xs2 busy"',
            outcome(r, 'call'))


@case('MV.xs.3', 'Chat group call controlled elsewhere: 200 (OK) with Warning, re-INVITE 200 (OK) with Warning, '
                 '403 with Warning, 302 (Moved Temporarily)')
def _(t):
    chat = G(t, 'video-remotechat')
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[chat]), 'X': peer_ua('X'), 'Y': peer_ua('Y')}, steps=[
        S.rules('Y', dict(method='INVITE', status=486, warning='399 mcvideo-xs2 "xs3 redirected busy"')),
        S.rules('X', dict(method='INVITE', status=200, warning='399 mcvideo-xs "xs3 chat joined"', count=1),
                dict(method='INVITE', status=200, warning='399 mcvideo-xs "xs3 re-INVITE accepted"', count=1),
                dict(method='INVITE', status=403, warning='399 mcvideo-xs "xs3 refused"', count=1),
                dict(method='INVITE', status=302, headers={'Contact': f'<{xpsi(t, "Y")}>'}, count=1)),
        S.group_call('join', chat, session_type='chat'),
        S.wait(0.5),
        S.reinvite('re', 'join', parts=[[VIDEO_INFO, vinfo(chat, 'chat', imminentperil_ind='true')]],
                   headers={'Accept-Contact': AC, 'Resource-Priority': 'mcpttp.10'}),
        S.wait(0.5),
        S.bye('leave', 'join'),
        S.wait(0.5),
        S.group_call('refused', chat, session_type='chat'),
        S.wait(0.5),
        S.group_call('moved', chat, session_type='chat'),
        S.wait(2),
    ])
    t.check('probe-a joins video-remotechat; X answers 200 (OK) with Warning 399 "xs3 chat joined"',
            'the 200 (OK) to probe-a carries that Warning', RV('9.2.2.3.1.1/p4/4)'),
            r.status('join') == 200 and warned_text(r.final('join'), 'xs3 chat joined'), 'Warning "xs3 chat joined"',
            outcome(r, 'join'))
    reinvites = [m for m in incoming(r, 'X', 'INVITE') if m['call_id'] == (incoming(r, 'X', 'INVITE') or [{}])[0].get('call_id')]
    t.check('probe-a re-INVITEs the chat call (imminent peril); X answers 200 (OK) with Warning', 'the 200 (OK) to '
            'probe-a carries that Warning', RV('9.2.2.3.1.2/p3/3)'),
            len(reinvites) >= 2 and r.status('re') == 200 and warned_text(r.final('re'), 'xs3 re-INVITE accepted'),
            'Warning "xs3 re-INVITE accepted"', f'{outcome(r, "re")} (INVITEs in the dialog at X: {len(reinvites)})')
    t.check('probe-a joins again; X answers 403 with Warning 399 "xs3 refused"', 'probe-a gets a 403 generated by '
            'the participating function with that Warning',
            RV('9.2.2.3.1.1/p5/1)', '9.2.2.3.1.1/p5/2)', '9.2.2.3.1.1/p5/3)'),
            r.status('refused') == 403 and warned_text(r.final('refused'), 'xs3 refused'), '403 "xs3 refused"',
            outcome(r, 'refused'))
    moved_at = (r.final('moved') or {}).get('time', 0)
    sent = [m for m in r.incoming(method='INVITE') if m['ua'] in ('X', 'Y') and m['time'] >= moved_at - 1.5]
    redirect = [m for m in sent if xpsi(t, 'Y') in request_uri(m)]
    t.check('probe-a joins again; X answers 302 (Moved Temporarily) with Contact sip:mcvideo-xs2',
            'the participating function generates a new INVITE (SDP offer from probe-a\'s) towards the Contact and '
            'forwards it, instead of passing the 302 to probe-a',
            RV('9.2.2.3.1.1/p3/1)', '9.2.2.3.1.1/p3/2)', '9.2.2.3.1.1/p3/3)'),
            bool(redirect) and r.status('moved') != 302, 'an INVITE to sip:mcvideo-xs2',
            f'probe-a got {outcome(r, "moved")}; INVITEs to mcvideo-xs2: {len(redirect)}',
            'p3/1) cites clause 6.3.2.1.10, which TS 24.281 V19.6.0 does not have')


# ==============================================================================
# The terminating participating function: X, the controlling function of video-remote, invites the members served
# by mcvideo-server.
@case('MV.xs.4', 'Controlling function\'s INVITE to the participating function: isfocus missing (prearranged and '
                 'chat), MCVideo ID without binding, resource list and BYE body copied to the client')
def _(t):
    b, e = t.lab.mcvideo_id('probe-b'), t.lab.mcvideo_id('probe-e')
    lists = S.lists([b, t.lab.mcvideo_id('probe-c')])
    r = t.run(uas={'B': dict(user='probe-b'), 'X': peer_ua('X')}, steps=[
        x_invite(t, 'nofocus', b, isfocus=False),
        x_invite(t, 'nofocus-chat', b, session_type='chat', group='video-remotechat', isfocus=False),
        x_invite(t, 'unbound', e),
        x_invite(t, 'lists', b, extra_parts=[[LISTS, lists]]),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5),
        S.wait(0.5),
        S.bye('xbye', 'lists', ua='X', parts=[[VIDEO_INFO, S.info(None, None, client_id=None,
                                                                    extra='<anyExt>xs4-release</anyExt>')]]),
        S.expect('b-bye', 'BYE', ua='B', timeout=5),
        S.wait(0.5),
    ])
    for step, text, rows in (('nofocus', 'a prearranged group call', ('9.2.1.3.2/p2/2)',)),
                             ('nofocus-chat', 'a chat group call', ('9.2.2.3.1.3/p2/2)',))):
        t.check(f'X invites probe-b to {text} with a Contact without isfocus', '403 (Forbidden) with warning 104 '
                '"isfocus not assigned"', RV(*rows), r.status(step) == 403 and 104 in mc_codes(r.final(step)),
                '403 104', outcome(r, step))
    t.check('X invites probe-e (no service authorisation: no binding)', '404 (Not Found)', RV('9.2.1.3.2/p2/5)'),
            r.status('unbound') == 404, 404, outcome(r, 'unbound'))
    if r.status('unbound') == 404 and 163 in mc_codes(r.final('unbound')):
        t.check('X invites probe-e (no binding): the reason of the 404', 'remark', 'TS 24.281 9.2.1.3.2',
                'remark', '404', outcome(r, 'unbound'), 'the 404 carries warning 163 (group unknown): the '
                'request is handled as one for the controlling function, as an INVITE for no served user '
                '(McServer::terminating_request finds no served user, src/server/sip_dispatch.cpp:306)')
    got = r.received('b-inv')
    t.check('X invites probe-b with an application/resource-lists+xml body', 'the INVITE to probe-b carries a copy '
            'of the resource list', RV('6.3.2.2.9/p4/1)'), got is not None and elements(part(got, LISTS)) ==
            elements(lists), 'the resource list', (part(got, LISTS) or 'no resource list')[:200] if got
            else f'no INVITE at probe-b ({outcome(r, "lists")})')
    bye = r.received('b-bye')
    t.check('X ends the call with a BYE carrying an mcvideo-info body', 'the BYE to probe-b carries a copy of it',
            RV('6.3.2.2.8.1/p1/4)'), bye is not None and 'xs4-release' in (part(bye, VIDEO_INFO) or ''),
            'mcvideo-info with <anyExt>xs4-release', (part(bye, VIDEO_INFO) or 'no mcvideo-info')[:200] if bye
            else 'no BYE at probe-b')


@case('MV.xs.5', 'Imminent peril state change MESSAGE of the controlling function for an MCVideo ID without binding: '
                 '404')
def _(t):
    e = t.lab.mcvideo_id('probe-e')
    r = t.run(uas={'X': peer_ua('X')}, steps=[
        x_message(t, 'peril', [[VIDEO_INFO, vinfo(e, None, imminentperil_ind='true', extra=(
            f'<mcvideo-calling-group-id><mcvideoURI>{G(t, "video-remote")}</mcvideoURI></mcvideo-calling-group-id>'))]]),
    ])
    t.check('X sends an imminent peril notification MESSAGE for probe-e (not authorised: no binding) to '
            'mcvideo-server\'s PSI', '404 (Not Found)', RV('9.2.5.3.2.1/p1/3)'), r.status('peril') == 404, 404,
            outcome(r, 'peril'))


@case('MV.xs.6', 'Group requests answered with an error by the function elsewhere: imminent peril state cancel '
                 '(group controlled by X) and group selection change (target user served by X)')
def _(t):
    remote = G(t, 'video-remote')
    y = t.lab.mcvideo_id('probe-y')
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[remote]), 'E': dict(user='probe-e', slot=4),
                   'X': peer_ua('X')}, steps=[
        S.rules('X', dict(method='MESSAGE', status=403, warning='399 mcvideo-xs "xs6 cancel refused"',
                          match='imminentperil-ind', count=1),
                dict(method='MESSAGE', status=404, warning='399 mcvideo-xs "xs6 selection refused"',
                     match='group-selection-change')),
        S.message('cancel', [[VIDEO_INFO, vinfo(remote, None, imminentperil_ind='false')]],
                  headers={'Accept-Contact': AC}),
        S.message('select', [[VIDEO_INFO, S.info(None, G(t, 'video-ext'), extra=(
            '<anyExt><request-type>group-selection-change-request</request-type></anyExt>'))], [LISTS, S.lists([y])]],
            ua='E', headers={'Accept-Contact': AC}),
        S.wait(0.5),
    ])
    at_x = incoming(r, 'X', 'MESSAGE', 'imminentperil-ind')
    t.check('probe-a cancels the in-progress imminent peril state of video-remote; X answers 403 with Warning',
            'the error response is forwarded to probe-a', RV('9.2.5.3.1.1/p3'),
            bool(at_x) and r.status('cancel') == 403 and warned_text(r.final('cancel'), 'xs6 cancel refused'),
            '403 "xs6 cancel refused"', f'{outcome(r, "cancel")} (at X: {len(at_x)})')
    at_x = incoming(r, 'X', 'MESSAGE', 'group-selection-change')
    t.check('probe-e asks to change the selected group of probe-y (served by X); X answers 404 with Warning',
            'the error response is forwarded to probe-e', RV('9.2.4.3.1/p3'),
            bool(at_x) and r.status('select') == 404 and warned_text(r.final('select'), 'xs6 selection refused'),
            '404 "xs6 selection refused"', f'{outcome(r, "select")} (at X: {len(at_x)})')


# ==============================================================================
# TS 24.281 clause 21 across functions.
def regroup_message_checks(t, r, ua, m, request, rows, what, action='create'):
    """The checks of a regroup MESSAGE mcvideo-server (controlling function of the regroup) sent a non-controlling
    function (ua X or Y): Request-URI its PSI, Accept-Contact copied, mcvideo-info and regroup bodies copied,
    P-Asserted-Identity mcvideo-server's PSI."""
    psi = xpsi(t, ua)
    sent = r.sent(request) if request else None
    rows = dict(rows)
    if 'exists' in rows:
        t.check(f'{what}: a MESSAGE to the non-controlling function {ua}', 'sent (one per non-controlling function)',
                RV(*rows['exists']), m is not None, 'a MESSAGE', 'none' if m is None else request_uri(m))
    if m is None:
        return
    if 'uri' in rows:
        t.check(f'{what}: the Request-URI', f'the PSI of the non-controlling function {psi}', RV(*rows['uri']),
                bare(request_uri(m)) == psi, psi, request_uri(m))
    if 'contact' in rows:
        t.check(f'{what}: Accept-Contact', 'the Accept-Contact header fields of probe-a\'s request',
                RV(*rows['contact']), sorted(headers(m, 'accept-contact')) == sorted(AC), AC,
                headers(m, 'accept-contact'))
    if 'info' in rows:
        t.check(f'{what}: mcvideo-info', 'a copy of the mcvideo-info of probe-a\'s request', RV(*rows['info']),
                sent is not None and elements(part(m, VIDEO_INFO)) == elements(part(sent, VIDEO_INFO)),
                elements(part(sent, VIDEO_INFO)) if sent else '', elements(part(m, VIDEO_INFO)))
    if 'regroup' in rows:
        t.check(f'{what}: regroup body', 'a copy of the regroup body of probe-a\'s request', RV(*rows['regroup']),
                sent is not None and regroup_of(m) == regroup_of(sent), regroup_of(sent) if sent else '',
                regroup_of(m))
    if 'remove' in rows:
        found = regroup_of(m)
        t.check(f'{what}: regroup body', '<mcvideo-regroup-uri> the regroup, <regroup-action> "remove"',
                RV(*rows['remove'][1:]), found is not None and found[0] == 'remove' and found[1] == rows['remove'][0],
                f'remove {rows["remove"][0]}', found)
    if 'pai' in rows:
        t.check(f'{what}: P-Asserted-Identity', 'the PSI of the controlling function (mcvideo-server)',
                RV(*rows['pai']), bare(header(m, 'p-asserted-identity')) == f'sip:mcvideo@{t.lab.domain}',
                f'sip:mcvideo@{t.lab.domain}', header(m, 'p-asserted-identity'))


@case('MV.xs.7', 'Group regroup whose constituent groups are controlled by other functions: the MESSAGE to each, all '
                 'answers awaited, 480 when one refuses and the removal sent to the one that accepted')
def _(t):
    d = t.lab.domain
    pre, ext2, remote, remote2 = (G(t, g) for g in ('video-regroup', 'video-ext2', 'video-remote', 'video-remote2'))
    uri = f'sip:xs-rg7-{int(time.time())}@{d}'
    r = t.run(uas={'A': 'probe-a', 'X': peer_ua('X'), 'Y': peer_ua('Y')}, steps=[
        S.rules('X', dict(method='MESSAGE', status=200, delay=1.0, match='<regroup-action>create')),
        S.rules('Y', dict(method='MESSAGE', status=403, warning='399 mcvideo-xs2 "xs7 refused"', delay=0.5)),
        rg('create', regroup_xml('create', uri, pre, groups=[ext2, remote, remote2])),
        S.wait(1.5),
    ])
    x = incoming(r, 'X', 'MESSAGE', '<regroup-action>create')
    y = incoming(r, 'Y', 'MESSAGE', '<regroup-action>create')
    for ua, m in (('X', x[0] if x else None), ('Y', y[0] if y else None)):
        regroup_message_checks(t, r, ua, m, 'create', dict(
            exists=('21.2.3.1/p1/4)a)', '21.2.3.1/p1/4)b)', '21.2.3.1/p1/4)h)'), uri=('21.2.3.1/p1/4)d)',),
            contact=('21.2.3.1/p1/4)c)',), info=('21.2.3.1/p1/4)e)',), regroup=('21.2.3.1/p1/4)f)',),
            pai=('21.2.3.1/p1/4)g)',)), 'creation of a regroup of video-ext2, video-remote (X), video-remote2 (Y)')
    final = r.final('create')
    def answer_time(m):
        found = r.answer(m)
        found = found[-1] if isinstance(found, list) and found else found
        return (found or {}).get('time') if found else None
    answered = [answer_time(m) for m in x + y]
    last = max(answered) if len(answered) == 2 and all(answered) else None
    t.check('X answers 200 (OK) after 1 s, Y answers 403 after 0.5 s', 'mcvideo-server answers probe-a only after '
            'both have answered', RV('21.2.3.1/p1/5)'),
            final is not None and last is not None and final['time'] >= last, 'final after both answers',
            f'final {final and final["time"]:.3f}, last answer {last}')
    t.check('Y refused (not a 2xx)', 'probe-a gets 480 (Temporarily Unavailable)', RV('21.2.3.1/p1/7)a)'),
            r.status('create') == 480, 480, outcome(r, 'create'))
    removal = incoming(r, 'X', 'MESSAGE', '<regroup-action>remove')
    m = removal[0] if removal else None
    t.check('X accepted the creation', 'X is sent a MESSAGE removing the regroup', RV('21.2.3.1/p1/7)b)i)',
                                                                                    '21.2.3.1/p1/7)b)iv)'),
            m is not None, 'a removal MESSAGE at X', f'{len(removal)}; at Y: '
            f'{len(incoming(r, "Y", "MESSAGE", "<regroup-action>remove"))} (Y refused: none expected)')
    regroup_message_checks(t, r, 'X', m, None, dict(uri=('21.2.3.1/p1/7)b)ii)',),
                                                     remove=(uri, '21.2.3.1/p1/7)b)iii)')),
                           'the removal after the refused creation')


@case('MV.xs.8', 'Group regroup with a constituent group controlled by X: created, then removed on request and '
                 'decided by the controlling function (operator command): the removal MESSAGE to X')
def _(t):
    d = t.lab.domain
    pre, ext3, ext2, remote = (G(t, g) for g in ('video-regroup', 'video-ext3', 'video-ext2', 'video-remote'))
    stamp = int(time.time())
    one, two = f'sip:xs-rg8a-{stamp}@{d}', f'sip:xs-rg8b-{stamp}@{d}'
    job = later(6.0, lambda: server_command(t, f'regroup-remove {two}'))
    r = t.run(uas={'A': 'probe-a', 'X': peer_ua('X')}, steps=[
        rg('create', regroup_xml('create', one, pre, groups=[ext3, remote])),
        S.wait(0.5),
        rg('remove', regroup_xml('remove', one)),
        S.wait(0.5),
        rg('create2', regroup_xml('create', two, pre, groups=[ext2, remote])),
        S.wait(7),
    ])
    job['thread'].join(10)
    t.check('probe-a creates a regroup of video-ext3 and video-remote; X accepts', '200 (OK) to probe-a',
            'TS 24.281 21.2.3.1 p1 6)', r.status('create') == 200, 200, outcome(r, 'create'))
    removal = [m for m in incoming(r, 'X', 'MESSAGE', '<regroup-action>remove') if one in m['raw']]
    m = removal[0] if removal else None
    # the removal MESSAGE's regroup body: McServer::regroup_teardown (src/server/regroup.cpp:507-508) writes the
    # preconfigured group and the constituent groups of the stored regroup into it
    regroup_message_checks(t, r, 'X', m, 'remove', dict(
        exists=('21.2.3.2/p1/4)a)i)', '21.2.3.2/p1/4)a)ii)', '21.2.3.2/p1/4)a)viii)'), uri=('21.2.3.2/p1/4)a)iv)',),
        contact=('21.2.3.2/p1/4)a)iii)',), info=('21.2.3.2/p1/4)a)v)',), regroup=('21.2.3.2/p1/4)a)vi)',),
        pai=('21.2.3.2/p1/4)a)vii)',)), 'probe-a removes the regroup')
    t.check('probe-a removes the regroup', '200 (OK)', 'TS 24.281 21.2.3.2', r.status('remove') == 200, 200,
            outcome(r, 'remove'))
    decided = [m for m in incoming(r, 'X', 'MESSAGE', '<regroup-action>remove') if two in m['raw']]
    m = decided[0] if decided else None
    t.check('the operator removes the second regroup (video-ext2, video-remote) at mcvideo-server (regroup-remove)',
            'X, the non-controlling function of video-remote, is sent a MESSAGE', RV('21.2.3.3/p1/1)a)i)',
                                                                                    '21.2.3.3/p1/1)a)ii)',
                                                                                    '21.2.3.3/p1/1)a)v)'),
            r.status('create2') == 200 and m is not None, 'a removal MESSAGE at X',
            f'create {outcome(r, "create2")}; {len(decided)} at X; command {job.get("result") or job.get("error")}')
    regroup_message_checks(t, r, 'X', m, None, dict(uri=('21.2.3.3/p1/1)a)iii)',),
                                                     remove=(two, '21.2.3.3/p1/1)a)iv)A)', '21.2.3.3/p1/1)a)iv)B)')),
                           'the removal decided by the controlling function')


@case('MV.xs.9', 'User regroup with a member served by X: X refuses (480 to the requester); X accepts, then the '
                 'controlling function removes the regroup on its own (operator command)')
def _(t):
    d = t.lab.domain
    pre, y = G(t, 'video-regroup'), t.lab.mcvideo_id('probe-y')
    stamp = int(time.time())
    one, two = f'sip:xs-rg9a-{stamp}@{d}', f'sip:xs-rg9b-{stamp}@{d}'
    job = later(5.0, lambda: server_command(t, f'regroup-remove {two}'))
    r = t.run(uas={'A': 'probe-a', 'X': peer_ua('X')}, steps=[
        S.rules('X', dict(method='MESSAGE', status=486, warning='399 mcvideo-xs "xs9 busy"', match=one)),
        rg('refused', regroup_xml('create', one, pre, users=[y])),
        S.wait(0.5),
        rg('create', regroup_xml('create', two, pre, users=[y])),
        S.wait(6),
    ])
    job['thread'].join(10)
    at_x = incoming(r, 'X', 'MESSAGE', one)
    t.check('probe-a asks for a user regroup of probe-y (served by X); X answers 486', '480 (Temporarily '
            'Unavailable) to probe-a: no 200 (OK) to the MESSAGE sent to X', RV('21.3.3.1/p1/7)'),
            bool(at_x) and r.status('refused') == 480, 480, f'{outcome(r, "refused")} (at X: {len(at_x)})')
    removal = [m for m in incoming(r, 'X', 'MESSAGE', '<regroup-action>remove') if two in m['raw']]
    m = removal[0] if removal else None
    t.check('the operator removes the user regroup of probe-y that X accepted', 'X, the terminating participating '
            'function of probe-y, is sent a MESSAGE', RV('21.2.3.3/p1/2)', '21.2.3.3/p1/2)a)', '21.2.3.3/p1/2)d)'),
            r.status('create') == 200 and m is not None, 'a removal MESSAGE at X',
            f'create {outcome(r, "create")}; {len(removal)} at X; command {job.get("result") or job.get("error")}')
    if m is not None:
        found = regroup_of(m)
        t.check('the removal decided by the controlling function: Request-URI', f'the PSI of X {xpsi(t)}',
                RV('21.2.3.3/p1/2)b)'), bare(request_uri(m)) == xpsi(t), xpsi(t), request_uri(m))
        t.check('the removal decided by the controlling function: regroup body', '<mcvideo-regroup-uri> the regroup, '
                '<regroup-action> "remove", <users-for-regroup> probe-y (the members X serves affiliated to it)',
                RV('21.2.3.3/p1/2)c)i)', '21.2.3.3/p1/2)c)ii)', '21.2.3.3/p1/2)c)iii)'),
                found is not None and found[0] == 'remove' and found[1] == two and found[4] == [y],
                f'remove {two} users [{y}]', found)


@case('MV.xs.10', 'Regroup requests the controlling function refuses itself: preconfigured group it cannot handle '
                  '(480), regroup identity in use (403, 165), removal of an unknown regroup (403, 163)')
def _(t):
    d = t.lab.domain
    pre, ext3 = G(t, 'video-regroup'), G(t, 'video-ext3')
    b = t.lab.mcvideo_id('probe-b')
    nopre = f'sip:xs-no-such-preconfigured@{d}'
    r = t.run(uas={'A': 'probe-a'}, steps=[
        rg('group-nopre', regroup_xml('create', f'sip:xs-rg10a@{d}', nopre, groups=[ext3])),
        rg('user-nopre', regroup_xml('create', f'sip:xs-rg10b@{d}', nopre, users=[b])),
        rg('group-taken', regroup_xml('create', G(t, 'video-ext'), pre, groups=[ext3])),
        rg('user-taken', regroup_xml('create', G(t, 'video-ext2'), pre, users=[b])),
        rg('remove-unknown', regroup_xml('remove', f'sip:xs-rg10-unknown@{d}')),
    ])
    t.check('group regroup request whose preconfigured group the GMS does not have', '480 (Temporarily Unavailable)',
            RV('21.2.3.1/p1/2)a)', '21.2.3.1/p1/2)b)'), r.status('group-nopre') == 480, 480,
            outcome(r, 'group-nopre'))
    t.check('user regroup request whose preconfigured group the GMS does not have', '480 (Temporarily Unavailable)',
            RV('21.3.3.1/p1/2)'), r.status('user-nopre') == 480, 480, outcome(r, 'user-nopre'))
    t.check('group regroup request whose regroup identity is a group (video-ext)', '403 with warning 165',
            RV('21.2.3.1/p1/3)'), r.status('group-taken') == 403 and 165 in mc_codes(r.final('group-taken')),
            '403 165', outcome(r, 'group-taken'))
    t.check('user regroup request whose regroup identity is a group (video-ext2)', '403 with warning 165',
            RV('21.3.3.1/p1/3)'), r.status('user-taken') == 403 and 165 in mc_codes(r.final('user-taken')),
            '403 165', outcome(r, 'user-taken'))
    t.check('removal of a regroup that does not exist', '403 with warning 163', RV('21.2.3.2/p1/2)'),
            r.status('remove-unknown') == 403 and 163 in mc_codes(r.final('remove-unknown')), '403 163',
            outcome(r, 'remove-unknown'))


@case('MV.xs.11', 'Regroup requests whose preconfigured group X controls: X\'s 480 (another controlling function '
                  'selected), X\'s 200 (OK) with Warning to a removal and to a user regroup')
def _(t):
    d = t.lab.domain
    remote, ext3 = G(t, 'video-remote'), G(t, 'video-ext3')
    b = t.lab.mcvideo_id('probe-b')
    stamp = int(time.time())
    r = t.run(uas={'A': 'probe-a', 'X': peer_ua('X'), 'Y': peer_ua('Y')}, steps=[
        S.rules('X', dict(method='MESSAGE', status=480, match='xs-rg11a|xs-rg11b'),
                dict(method='MESSAGE', status=200, warning='399 mcvideo-xs "xs11 removed"', match='xs-rg11c'),
                dict(method='MESSAGE', status=200, warning='399 mcvideo-xs "xs11 user regroup"', match='xs-rg11d')),
        rg('group', regroup_xml('create', f'sip:xs-rg11a-{stamp}@{d}', remote, groups=[ext3])),
        rg('user', regroup_xml('create', f'sip:xs-rg11b-{stamp}@{d}', remote, users=[b])),
        rg('remove', regroup_xml('remove', f'sip:xs-rg11c-{stamp}@{d}', remote)),
        rg('user-ok', regroup_xml('create', f'sip:xs-rg11d-{stamp}@{d}', remote, users=[b])),
        S.wait(1),
        rg('cleanup', regroup_xml('remove', f'sip:xs-rg11d-{stamp}@{d}', remote)),
    ])
    for step, kind, rows in (('group', 'group', ('21.2.2.2/p2/1)', '21.2.2.2/p2/2)', '21.2.2.2/p2/3)')),
                             ('user', 'user', ('21.3.2.2/p2/1)', '21.3.2.2/p2/2)', '21.3.2.2/p2/3)'))):
        mark = f'xs-rg11{"a" if kind == "group" else "b"}'
        tries = incoming(r, 'X', 'MESSAGE', mark)
        # Y (probe-ctl2) is the lab's other controlling function (xs_lab: mcvideo.regroup_controllers)
        other = [m for m in r.incoming(method='MESSAGE') if m['ua'] == 'Y' and mark in m['raw']]
        t.check(f'{kind} regroup request on video-remote: X, its controlling function, answers 480', 'the '
                'participating function selects another controlling function and sends the request there (not '
                'the 480 to probe-a)', RV(*rows), bool(tries) and (len(tries) > 1 or bool(other))
                and r.status(step) != 480, 'a second MESSAGE to another controlling function',
                f'{outcome(r, step)}; MESSAGEs at X {len(tries)}, at another function {len(other)}')
    t.check('removal request of a regroup on video-remote; X answers 200 (OK) with Warning 399 "xs11 removed"',
            'the 200 (OK) to probe-a carries that Warning', RV('21.2.2.3/p2/2)'),
            r.status('remove') == 200 and warned_text(r.final('remove'), 'xs11 removed'), '200 "xs11 removed"',
            outcome(r, 'remove'))
    t.check('user regroup request on video-remote; X answers 200 (OK) with Warning 399 "xs11 user regroup"',
            'the 200 (OK) to probe-a carries that Warning', RV('21.3.2.2/p3/2)'),
            r.status('user-ok') == 200 and warned_text(r.final('user-ok'), 'xs11 user regroup'),
            '200 "xs11 user regroup"', outcome(r, 'user-ok'))


@case('MV.xs.12', 'mcvideo-server as the non-controlling function of a regroup X controls: creation 200 (OK), group '
                  'already regrouped 403 (148), late affiliation notice to the participating function, removal')
def _(t):
    d = t.lab.domain
    pre, ext, ext2, remote = (G(t, g) for g in ('video-regroup', 'video-ext', 'video-ext2', 'video-remote'))
    y = t.lab.mcvideo_id('probe-y')
    stamp = int(time.time())
    local, mine = f'sip:xs-rg12a-{stamp}@{d}', f'sip:xs-rg12b-{stamp}@{d}'
    info = [VIDEO_INFO, S.info(None, None, client_id=None, extra='<anyExt>xs12</anyExt>')]
    r = t.run(uas={'A': 'probe-a', 'X': peer_ua('X')}, steps=[
        y_affiliation(t, 'y-clear', ext, affiliate=False),
        rg('local', regroup_xml('create', local, pre, groups=[ext2])),
        S.wait(0.5),
        x_message(t, 'taken', [info, [REGROUP, regroup_xml('create', f'sip:xs-rg12c-{stamp}@{d}', remote,
                                                           groups=[ext2])]]),
        S.wait(0.5),
        x_message(t, 'create', [info, [REGROUP, regroup_xml('create', mine, remote, groups=[ext])]]),
        S.wait(0.5),
        y_affiliation(t, 'y-aff', ext),
        S.wait(2),
        y_affiliation(t, 'y-deaff', ext, affiliate=False),
        x_message(t, 'remove', [[REGROUP, regroup_xml('remove', mine)]]),
        S.wait(0.5),
        rg('local-rm', regroup_xml('remove', local)),
        S.wait(0.5),
    ])
    st = status(t)
    t.check('probe-a regroups video-ext2 (local regroup, 200)', 'X\'s creation of a regroup of video-ext2 is refused '
            '403 with warning 148 "group is regrouped"', RV('21.2.4.1/p1/2)a)', '21.2.4.1/p1/2)a)i)'),
            r.status('local') == 200 and r.status('taken') == 403 and 148 in mc_codes(r.final('taken')), '403 148',
            f'local {r.status("local")}; {outcome(r, "taken")}')
    t.check('after the refusal', 'video-ext2 stays in probe-a\'s regroup only (the remaining steps not processed: '
            'no regroup of X stored)', RV('21.2.4.1/p1/2)a)ii)'),
            r.status('taken') == 403 and f'sip:xs-rg12c-{stamp}@{d}' not in str(st.get('regroups', {})),
            'no xs-rg12c', sorted(k for k in st.get('regroups', {}) if 'xs-rg12' in k))
    t.check('X asks mcvideo-server, controlling function of video-ext, to take part in its regroup of video-ext',
            '200 (OK)', RV('21.2.4.1/p1/4)'), r.status('create') == 200, 200, outcome(r, 'create'))
    t.check('X removes its regroup', '200 (OK)', RV('21.2.4.2/p1/2)'), r.status('remove') == 200, 200,
            outcome(r, 'remove'))
    aff_at = (r.final('y-aff') or {}).get('time', 0)
    notices = [m for m in incoming(r, 'X', 'MESSAGE', '<regroup-action>create') if m['time'] >= aff_at - 0.2
               and mine in m['raw']]
    m = notices[0] if notices else None
    created = r.sent('create')
    t.check('X (participating function of probe-y) affiliates probe-y to video-ext while video-ext is in X\'s regroup',
            'mcvideo-server sends a regroup notice MESSAGE towards probe-y\'s participating function X',
            RV('21.2.4.3/p1/2)', '21.2.4.3/p1/9)'), r.status('y-aff') == 200 and m is not None, 'a MESSAGE at X',
            f'affiliation {outcome(r, "y-aff")}; {len(notices)} notices at X')
    if m is None:
        return
    found = regroup_of(m)
    t.check('the late notice: Request-URI', f'the PSI of the terminating participating function {xpsi(t)}',
            RV('21.2.4.3/p1/4)'), bare(request_uri(m)) == xpsi(t), xpsi(t), request_uri(m))
    t.check('the late notice: Accept-Contact', 'copies of those of X\'s creation request', RV('21.2.4.3/p1/3)'),
            sorted(headers(m, 'accept-contact')) == sorted(headers(created, 'accept-contact')),
            headers(created, 'accept-contact') if created else '', headers(m, 'accept-contact'))
    t.check('the late notice: mcvideo-info', 'from the mcvideo-info of X\'s creation request', RV('21.2.4.3/p1/5)'),
            created is not None and elements(part(m, VIDEO_INFO)) == elements(part(created, VIDEO_INFO)),
            elements(part(created, VIDEO_INFO)) if created else '', elements(part(m, VIDEO_INFO)))
    t.check('the late notice: regroup body', 'from the regroup body of X\'s creation request (identity, '
            'preconfigured group, groups, action create)', RV('21.2.4.3/p1/6)'),
            found is not None and created is not None and found[:4] == regroup_of(created)[:4],
            regroup_of(created) if created else '', found)
    t.check('the late notice: <users-for-regroup>', 'probe-y, the affiliated member of video-ext served by X',
            RV('21.2.4.3/p1/1)', '21.2.4.3/p1/7)'), found is not None and found[4] == [y], [y],
            found[4] if found else None)
    t.check('the late notice: P-Asserted-Identity', 'the PSI of the non-controlling function (mcvideo-server)',
            RV('21.2.4.3/p1/8)'), bare(header(m, 'p-asserted-identity')) == f'sip:mcvideo@{d}', f'sip:mcvideo@{d}',
            header(m, 'p-asserted-identity'))


# ==============================================================================
# The controlling function of a group call (mcvideo-server).
def own_affiliation(name, groups, ua='A'):
    """A probe user's affiliation PUBLISH (TS 24.281 clause 8.2.1.2) to the groups."""
    info = S.info(None, '{{mcvideo_id}}')
    pidf = ('<?xml version="1.0"?><presence xmlns="urn:ietf:params:xml:ns:pidf" '
            'xmlns:mc="urn:3gpp:ns:mcvideoPresInfo:1.0" entity="{{mcvideo_id}}"><tuple id="{{client_id}}"><status>'
            + ''.join(f'<mc:affiliation group="{g}"/>' for g in groups)
            + f'</status></tuple><mc:p-id>{name}-{int(time.time() * 1000)}</mc:p-id></presence>')
    return S.publish(name, 'presence', [[VIDEO_INFO, info], [PIDF, pidf]], ua=ua)


@case('MV.xs.13', 'Group call on a group in a group regroup: the copy of the regroup notice; a call on the regroup '
                  'with and without <mcvideo-calling-group-id>')
def _(t):
    d = t.lab.domain
    pre, ext3 = G(t, 'video-regroup'), G(t, 'video-ext3')
    uri = f'sip:xs-rg13-{int(time.time())}@{d}'
    r = t.run(uas={'A': 'probe-a', 'B': dict(user='probe-b', affiliate=[ext3]),
                   'C': dict(user='probe-c', affiliate=[ext3])}, steps=[
        rg('create', regroup_xml('create', uri, pre, groups=[ext3])),
        S.expect('b-notice', 'MESSAGE', ua='B', match='<regroup-action>create', timeout=5),
        S.wait(0.5),
        S.expect('c-notice', 'MESSAGE', ua='C', match='<regroup-action>create', timeout=5),
        S.group_call('on-constituent', ext3, ua='B'),
        S.expect('b-copy', 'MESSAGE', ua='B', match='<regroup-action>create', timeout=5),
        S.wait(0.5),
        S.group_call('no-calling-group', uri, ua='B'),
        S.invite('with-calling-group', S.info('prearranged', uri, extra=(
            f'<mcvideo-calling-group-id><mcvideoURI>{ext3}</mcvideoURI></mcvideo-calling-group-id>')), ua='B'),
        S.wait(1),
        S.bye('bye', 'with-calling-group', ua='B'),
        S.wait(0.5),
        rg('remove', regroup_xml('remove', uri)),
    ])
    copy, notice = r.received('b-copy'), r.received('b-notice')
    t.check('probe-a regroups video-ext3 (probe-b affiliated, told of the regroup); probe-b then calls video-ext3',
            'the controlling function sends probe-b\'s participating function a copy of the regroup notice MESSAGE '
            '(clause 21.2.4.1) and goes no further', RV('9.2.1.4.2/p2/5)c)iii)'),
            r.status('create') == 200 and notice is not None and copy is not None
            and regroup_of(copy) == regroup_of(notice) and r.status('on-constituent') != 200,
            'a copy of the notice, no call', f'create {r.status("create")}; notice {notice is not None}; copy '
            f'{regroup_of(copy) if copy else None}; call {outcome(r, "on-constituent")}')
    t.check('probe-b calls the regroup without <mcvideo-calling-group-id>', '403 (Forbidden)', 'req 24.281:9.2.1.4.2/p2/6a)',
            r.status('no-calling-group') == 403, 403, outcome(r, 'no-calling-group'))
    t.check('probe-b calls the regroup with <mcvideo-calling-group-id> video-ext3', 'the stored regroup (preconfigured '
            'group document, constituent groups) is used: the call is set up with probe-c',
            RV('9.2.1.4.2/p2/6)a)'), r.status('with-calling-group') == 200, 200, outcome(r, 'with-calling-group'),
            'the dashboard reads "p2 6)a)" as 9.2.1.4.2 p2 6a) (canon()); see the evidence note')


@case('MV.xs.14', 'Implicit affiliation at the controlling function: an emergency group call passed on by X for '
                  'probe-y (not affiliated): eligible member affiliated with its client, ineligible users refused')
def _(t):
    d = t.lab.domain
    ext, closed, remote = G(t, 'video-ext'), G(t, 'video-closed'), G(t, 'video-remote')
    y = t.lab.mcvideo_id('probe-y')
    client = f'urn:uuid:00000000-0000-0000-0000-{int(time.time()) % 10 ** 12:012d}'
    gdd = ('<?xml version="1.0"?><filter-set xmlns="urn:ietf:params:xml:ns:simple-filter"><ns-bindings>'
           '<ns-binding prefix="pidf" urn="urn:ietf:params:xml:ns:pidf"/>'
           '<ns-binding prefix="mcvideoPI10" urn="urn:3gpp:ns:mcvideoPresInfo:1.0"/></ns-bindings><filter id="gdd">'
           '<what><include>//pidf:presence/pidf:tuple/pidf:status/pidf:affiliation/@pidf:client'
           '[@pidf:status="affiliated"]</include></what></filter></filter-set>')
    before = (status(t).get('affiliations') or {}).get(y) or []
    r = t.run(uas={'A': 'probe-a', 'B': dict(user='probe-b', affiliate=[ext]), 'X': peer_ua('X')}, steps=[
        y_affiliation(t, 'y-clear', ext, affiliate=False),
        S.subscribe('gdd', 'presence', f'sip:mcvideo@{d}', parts=[[VIDEO_INFO, S.info(None, ext)],
                                                                   ['application/simple-filter+xml', gdd]],
                    expires='4294967295'),
        S.wait(1),
        y_call(t, 'nogroup', f'sip:xs-no-group@{d}', emergency=True, client=client),
        y_call(t, 'closed', closed, emergency=True, client=client),
        y_call(t, 'remote', remote, emergency=True, client=client),
        y_call(t, 'remotechat', G(t, 'video-remotechat'), client=client, session_type='chat'),
        y_call(t, 'em', ext, emergency=True, client=client),
        S.wait(3),
        S.bye('bye', 'em', ua='X'),
        S.wait(0.5),
        S.request('unsub', 'SUBSCRIBE', dialog='gdd', headers={'Event': 'presence', 'Expires': '0'}),
    ])
    time.sleep(1)
    after = (status(t).get('affiliations') or {}).get(y) or []
    t.run(uas={'X': peer_ua('X')}, steps=[y_affiliation(t, 'y-end', ext, affiliate=False),
                                          y_affiliation(t, 'y-end-remote', remote, affiliate=False)])
    call_at = (r.sent('em') or {}).get('time', 0)
    seen = [m for m in r.incoming(ua='A', method='NOTIFY') if m['time'] >= call_at and y in m['body']]
    note = seen[-1]['body'] if seen else ''
    tup = re.search(r'<tuple id="' + re.escape(y) + r'".*?</tuple>', note, re.S)
    t.check('X passes on an emergency group call of probe-y (a member of video-ext, not affiliated)', 'eligible: '
            'probe-y is implicitly affiliated and the call proceeds (200)',
            RV('8.2.2.3.6/p2/1)', '8.2.2.3.6/p2/2)', '8.2.2.3.8/p2', '8.2.2.3.8/p2/1)', '8.2.2.3.8/p2/2)',
               '8.2.2.3.8/p2/6)', '8.2.2.3.7/p2/1)', '8.2.2.3.7/p2/2)', '8.2.2.3.7/p2/3)a)', '8.2.2.3.7/p2/3)b)',
               '8.2.2.3.7/p2/4)a)', '8.2.2.3.7/p2/4)b)', '8.2.2.3.7/p2/4)c)', '8.2.2.3.7/p2/4)c)i)',
               '8.2.2.3.7/p2/4)c)ii)'),
            r.status('em') == 200 and ext not in before and ext in after, 'call 200; probe-y affiliated to video-ext',
            f'{outcome(r, "em")}; affiliations of probe-y before {before}, during/after {after}')
    t.check('the implicit affiliation: the affiliation status change procedure (clause 8.2.2.3.5)', 'probe-a, '
            'subscribed to the dynamic data of video-ext, is sent a NOTIFY with probe-y affiliated, its client the '
            'MCVideo client ID of the request', RV('8.2.2.3.7/p2/5)', '8.2.2.3.7/p2/4)d)i)'),
            tup is not None and client in tup[0], f'tuple {y} with client {client}',
            (tup[0] if tup else note)[:400] or 'no NOTIFY naming probe-y')
    t.check('the implicit affiliation: the expiration time of probe-y\'s entry', 'set by local policy', 
            RV('8.2.2.3.7/p2/4)d)ii)'), 'expires' in (tup[0] if tup else ''), 'an expires in the entry',
            (tup[0] if tup else note)[:400] or 'no NOTIFY naming probe-y',
            'the expiration of the entry shows only in the NOTIFY (no status field)')
    # TS 24.281 clause 9.2.1.4.2 p2 5)a) with clause 6.3.5.2 p3 5)b): the group document's membership check (116)
    # comes before the affiliation check, so a non-member is refused there; 120 is the refusal once it is reached.
    t.check('X passes on an emergency group call of probe-y for video-closed (probe-y not a member)', 'ineligible: '
            '403 (116, the membership check of clause 6.3.5.2 first, or 120), probe-y not affiliated',
            RV('8.2.2.3.8/p2/4)'), r.status('closed') == 403 and bool({116, 120} & set(mc_codes(r.final('closed'))))
            and closed not in after, '403 116/120', outcome(r, 'closed'))
    t.check('X passes on an emergency group call of probe-y for a group the GMS does not have', 'ineligible: refused, '
            'probe-y not affiliated', RV('8.2.2.3.8/p2/3)'),
            (r.status('nogroup') or 0) >= 400 and f'sip:xs-no-group@{d}' not in after, 'refused',
            outcome(r, 'nogroup'))
    t.check('X passes on an emergency group call of probe-y for video-remote (a group not served here: no group '
            'information entry)', 'ineligible: refused, probe-y not affiliated', RV('8.2.2.3.8/p2/5)'),
            (r.status('remote') or 0) >= 400 and remote not in after, 'refused',
            f'{outcome(r, "remote")}; probe-y affiliated to {after}')
    t.check('X passes on a chat group call of probe-y (a member, not affiliated) for video-remotechat (controlled by '
            'probe-ctl: no group information entry here)', 'not eligible for implicit affiliation: 403 with warning 120',
            RV('9.2.2.4.1.1/p2/5)a)', '9.2.2.4.1.1/p2/5)b)'),
            r.status('remotechat') == 403 and 120 in mc_codes(r.final('remotechat')), '403 120',
            outcome(r, 'remotechat'))


@case('MV.xs.15', 'Group call passed on by X for a group without a document (404, 113) and for a user who is not a '
                  'member (403, 116); the GMS unreachable (114)')
def _(t):
    d = t.lab.domain
    r = t.run(uas={'X': peer_ua('X')}, steps=[
        y_call(t, 'nodoc', f'sip:xs-no-document@{d}'),
        y_call(t, 'closed', G(t, 'video-closed')),
    ])
    t.check('X passes on probe-y\'s group call for a group the GMS has no document of', '404 (Not Found) with warning '
            '113 "group document does not exist"', RV('6.3.5.2/p3/2)'),
            r.status('nodoc') == 404 and 113 in mc_codes(r.final('nodoc')), '404 113', outcome(r, 'nodoc'))
    t.check('X passes on probe-y\'s group call for video-closed (probe-y not a member)', '403 with warning 116 "user is '
            'not part of the MCVideo group"', RV('6.3.5.2/p3/5)b)'),
            r.status('closed') == 403 and 116 in mc_codes(r.final('closed')), '403 116', outcome(r, 'closed'))
    t.lab.compose('stop', 'gms', timeout=60)
    try:
        r = t.run(uas={'X': peer_ua('X')}, steps=[y_call(t, 'gms-down', G(t, 'video-ext2'))])
    finally:
        t.lab.compose('start', 'gms', timeout=120)
        time.sleep(3)
    t.check('the GMS is stopped; X passes on probe-y\'s group call for video-ext2', 'the final response with warning '
            '114 "unable to retrieve group document"', RV('6.3.5.2/p3/3)'),
            (r.status('gms-down') or 0) >= 400 and 114 in mc_codes(r.final('gms-down')), '4xx-6xx 114',
            outcome(r, 'gms-down'))
