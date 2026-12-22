#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Active MCPTT server probe, family peerctl (lab "pctl": mcv_lab.py prepare --service mcptt --split
--peer-controller): the participating MCPTT function mcptt-part-2 (probe-b, probe-c) facing a scripted controlling
function, the crafted UA K (slot PCTL_SLOT, PSI sip:mcptt-pctl@<domain>, sending straight to mcptt-part-2:5060) that
sends what this system's own controlling function never sends: a Warning and an mcptt-info body in a 180 (Ringing),
a P-Answer-State and a Warning in its 200 (OK), an mcptt-info body in its BYE, an alert MESSAGE for a user without
a binding. Ports of MV.peerctl.1 and MV.peerctl.2, and the terminating side (6.3.2.2.x). On another lab the cases
record one 'na' check and are not written.

Specifications: TS 24.379 V19.7.0 (Rel-19).
"""

import json
import re

import mcp_ext as X
from mcv_lab import PCTL_SLOT
from mcv_probe import LISTS, MCPTT_INFO, S, case, header, mc_warnings, part, warnings

R = X.R
ICSI = 'urn:urn-7:3gpp-service.ims.icsi.mcptt'
K = dict(user='probe-n', slot=PCTL_SLOT, token=False, register=False, authorize=False, direct='mcptt-part-2:5060')


def on_pctl(t):
    path = t.lab.directory / 'generated/mcptt-part-2.json'
    ok = path.exists() and json.loads(path.read_text())['mcptt'].get('controller') == 'probe-pctl'
    if not ok:
        t.check('lab', 'the case runs on the pctl lab (prepare --service mcptt --split --peer-controller)', '', 'na',
                'pctl', 'another lab', 'not this lab')
    return ok


def mid(t, user):
    return t.lab.mcptt_id(user)


def pctl_psi(t):
    return f'sip:mcptt-pctl@{t.lab.domain}'


def marker_info(mark, **elements):
    """An mcptt-info body of the controlling function, marked so that its copy can be recognised."""
    return S.info(None, None, client_id=None, extra=f'<anyExt><probe-marker>{mark}</probe-marker></anyExt>',
                  **elements)


def has_marker(m, mark):
    return bool(m) and mark in (part(m, MCPTT_INFO) or '')


# ------------------------------------------------------------------------------
@case('MP.peerctl.1', 'Private call controlled by a scripted controlling function: its 180 (Ringing) with a Warning '
                      'and an mcptt-info body, and its BYE with an mcptt-info body, copied to the calling client')
def _(t):
    if not on_pctl(t):
        return
    c = mid(t, 'probe-c')
    ringing = {'status': 180, 'headers': {'Warning': '399 mcptt-pctl "peerctl1 ringing"'},
               'parts': [[MCPTT_INFO, marker_info('peerctl1')]]}
    r = t.run(uas={'B': dict(user='probe-b'), 'K': K}, steps=[
        S.rules('K', dict(method='INVITE', match=X.INITIAL, count=1, provisional=[ringing], delay=1)),
        S.private_call('private', c, ua='B', automatic=False, timeout=10),
        S.expect('k-inv', 'INVITE', ua='K', timeout=5, match=X.INITIAL),
        S.wait(0.5),
        S.bye('k-bye', 'k-inv', ua='K', parts=[[MCPTT_INFO, marker_info('peerctl1bye')]]),
        S.expect('b-bye', 'BYE', ua='B', timeout=5),
        S.wait(1),
    ])
    inv = r.received('k-inv')
    b180 = [m for m in r.responses('private') if m['status'] == 180]
    t.check('probe-b\'s private call INVITE at mcptt-part-2 (participating function, controller K)',
            'mcptt-part-2 sends the INVITE on to its controlling function K', 'TS 24.379 11.1.1.3.1.1',
            inv is not None and r.status('private') == 200, 'INVITE at K; 200 (OK) at probe-b',
            f'INVITE at K {inv is not None}; probe-b final {r.status("private")}; responses '
            f'{[m["status"] for m in r.responses("private")]}')
    got = [w for m in b180 for w in warnings(m)]
    t.check('K answers 180 (Ringing) with Warning: 399 mcptt-pctl "peerctl1 ringing"',
            'mcptt-part-2\'s 180 (Ringing) to probe-b carries the Warning header field received from K',
            R('11.1.1.3.1.1/p2/3)'), any('peerctl1 ringing' in w[2] for w in got),
            '399 mcptt-pctl "peerctl1 ringing"', f'{len(b180)} 180 at probe-b; warnings {got}')
    t.check('K answers 180 (Ringing) with an application/vnd.3gpp.mcptt-info+xml body (<anyExt> peerctl1)',
            'mcptt-part-2\'s 180 (Ringing) to probe-b carries a copy of the mcptt-info body', R('6.3.2.1.5.1/p1/4)'),
            any(has_marker(m, 'peerctl1') for m in b180), 'mcptt-info with peerctl1',
            f'{len(b180)} 180 at probe-b; content types {[header(m, "content-type") for m in b180]}')
    bye = r.received('b-bye')
    t.check('K releases the call: a BYE with an mcptt-info body (<anyExt> peerctl1bye)',
            'mcptt-part-2\'s BYE to probe-b carries a copy of the mcptt-info body', R('6.3.2.1.6/p1/5)'),
            has_marker(bye, 'peerctl1bye'), 'BYE at probe-b with peerctl1bye',
            f'BYE at probe-b {bye is not None}; {header(bye, "content-type") if bye else None}')


# ------------------------------------------------------------------------------
@case('MP.peerctl.2', 'Ad hoc group call controlled by a scripted controlling function: P-Answer-State and Warning of '
                      'its 200 (OK), and the Warning of its 200 (OK) to a re-INVITE, copied to the client')
def _(t):
    if not on_pctl(t):
        return
    a, c = mid(t, 'probe-a'), mid(t, 'probe-c')
    r = t.run(uas={'B': dict(user='probe-b'), 'K': K}, steps=[
        S.rules('K', dict(method='INVITE', match=X.INITIAL, count=1,
                          headers={'P-Answer-State': 'Unconfirmed', 'Warning': '399 mcptt-pctl "peerctl2 setup"'}),
                dict(method='INVITE', match=X.REINVITE, count=1,
                     headers={'Warning': '399 mcptt-pctl "peerctl2 modified"'})),
        S.adhoc_call('adhoc', [c], ua='B'),
        S.expect('k-inv', 'INVITE', ua='K', timeout=5, match=X.INITIAL),
        S.wait(0.5),
        S.reinvite('modify', 'adhoc', ua='B', parts=[[MCPTT_INFO, S.info('adhoc')], [LISTS, S.lists([c, a])]]),
        S.expect('k-reinv', 'INVITE', ua='K', timeout=5, match=X.REINVITE),
        S.wait(0.5),
        S.bye('adhoc-bye', 'adhoc', ua='B'),
        S.wait(1),
    ])
    inv, reinv = r.received('k-inv'), r.received('k-reinv')
    final = r.final('adhoc')
    t.check('probe-b\'s ad hoc group call INVITE at mcptt-part-2 (participating function, controller K)',
            'mcptt-part-2 sends the INVITE on to K; 200 (OK) to probe-b', 'TS 24.379 17.3.2.1.1',
            inv is not None and r.status('adhoc') == 200, 'INVITE at K; 200 (OK)',
            f'INVITE at K {inv is not None}; probe-b final {r.status("adhoc")}')
    t.check('K answers the ad hoc INVITE 200 (OK) with P-Answer-State: Unconfirmed',
            'mcptt-part-2\'s 200 (OK) to probe-b carries P-Answer-State: Unconfirmed', R('17.3.2.1.1/p3/6)'),
            final is not None and header(final, 'P-Answer-State').strip().lower() == 'unconfirmed', 'Unconfirmed',
            f'{header(final, "P-Answer-State")!r}' if final else 'no final response')
    got = warnings(final) if final else []
    t.check('K answers the ad hoc INVITE 200 (OK) with Warning: 399 mcptt-pctl "peerctl2 setup"',
            'mcptt-part-2\'s 200 (OK) to probe-b carries the Warning header field received from K',
            R('17.3.2.1.1/p3/3)'), any('peerctl2 setup' in w[2] for w in got), '399 mcptt-pctl "peerctl2 setup"',
            got)
    rfinal = r.final('modify')
    got = warnings(rfinal) if rfinal else []
    t.check('probe-b re-INVITEs the ad hoc call; K answers 200 (OK) with Warning: 399 mcptt-pctl "peerctl2 modified"',
            'mcptt-part-2\'s 200 (OK) to probe-b\'s re-INVITE carries the Warning header field received from K',
            R('17.3.5.1.1/p2/3)'),
            reinv is not None and r.status('modify') == 200 and any('peerctl2 modified' in w[2] for w in got),
            '200 with 399 mcptt-pctl "peerctl2 modified"',
            f're-INVITE at K {reinv is not None}; probe-b re-INVITE {r.status("modify")}; warnings {got}')


# ------------------------------------------------------------------------------
def k_invite(t, name, target, mark, manual=True, **kw):
    """K's private call INVITE for probe-c (the terminating participating function mcptt-part-2): Request-URI the
    PSI, <mcptt-request-uri> the callee, isfocus Contact, P-Asserted-Identity K's PSI."""
    info = S.info('private', target, client_id=None,
                  mcptt_calling_user_id=f'<mcpttURI>{mid(t, "probe-b")}</mcpttURI>',
                  extra=f'<anyExt><probe-marker>{mark}</probe-marker></anyExt>')
    headers = {'P-Asserted-Identity': f'<{pctl_psi(t)}>',
               'Contact': f'<sip:pctl-{name}@{{{{ip}}}}:{{{{port}}}};transport=tcp>;isfocus;+g.3gpp.mcptt',
               'P-Asserted-Service': ICSI, 'Answer-Mode': 'Manual' if manual else 'Auto',
               'Accept-Contact': [X.ICSI_AC, X.PTT_AC]}
    return S.invite(name, info, ua='K', headers=headers, **{'from': pctl_psi(t)}, **kw)


@case('MP.peerctl.3', 'Terminating side: K\'s private call to probe-c through mcptt-part-2: the mcptt-info bodies of '
                      'probe-c\'s 180 (Ringing) and 200 (OK) copied to K, the mcptt-info body of K\'s BYE copied to '
                      'probe-c')
def _(t):
    if not on_pctl(t):
        return
    c = mid(t, 'probe-c')
    ringing = {'status': 180, 'parts': [[MCPTT_INFO, marker_info('peerctl3ring')]]}
    r = t.run(uas={'C': dict(user='probe-c', answer_mode='manual'), 'K': K}, steps=[
        S.rules('C', dict(method='INVITE', match=X.INITIAL, count=1, provisional=[ringing], delay=1,
                          parts=[[MCPTT_INFO, marker_info('peerctl3ok')]])),
        k_invite(t, 'k-call', c, 'peerctl3'),
        S.expect('c-inv', 'INVITE', ua='C', timeout=5, match=X.INITIAL),
        S.wait(0.5),
        S.bye('k-bye', 'k-call', ua='K', parts=[[MCPTT_INFO, marker_info('peerctl3bye')]]),
        S.expect('c-bye', 'BYE', ua='C', timeout=5),
        S.wait(1),
    ])
    inv = r.received('c-inv')
    k180 = [m for m in r.responses('k-call') if m['status'] == 180]
    final = r.final('k-call')
    t.check('K\'s INVITE at mcptt-part-2 for probe-c', 'mcptt-part-2 invites probe-c; 200 (OK) back to K',
            'TS 24.379 11.1.1.4.1', inv is not None and r.status('k-call') == 200, 'INVITE at probe-c; 200 at K',
            f'INVITE at probe-c {inv is not None}; K final {r.status("k-call")}; '
            f'{[m["status"] for m in r.responses("k-call")]}')
    t.check('probe-c answers 180 (Ringing) with an mcptt-info body (<anyExt> peerctl3ring)',
            'mcptt-part-2\'s 180 (Ringing) to K carries a copy of the mcptt-info body', R('6.3.2.2.4.1/p2/2)'),
            any(has_marker(m, 'peerctl3ring') for m in k180), 'mcptt-info with peerctl3ring',
            f'{len(k180)} 180 at K; {[header(m, "content-type") for m in k180]}')
    t.check('probe-c answers 200 (OK) with an mcptt-info body (<anyExt> peerctl3ok)',
            'mcptt-part-2\'s 200 (OK) to K carries a copy of the mcptt-info body', R('6.3.2.2.4.2/p2/5)'),
            has_marker(final, 'peerctl3ok'), 'mcptt-info with peerctl3ok',
            header(final, 'content-type') if final else 'no final response')
    bye = r.received('c-bye')
    t.check('K releases the call: a BYE with an mcptt-info body (<anyExt> peerctl3bye)',
            'mcptt-part-2\'s BYE to probe-c carries a copy of the mcptt-info body', R('6.3.2.2.8.1/p1/4)'),
            has_marker(bye, 'peerctl3bye'), 'BYE at probe-c with peerctl3bye',
            f'BYE at probe-c {bye is not None}; {header(bye, "content-type") if bye else None}')


# ------------------------------------------------------------------------------
@case('MP.peerctl.4', 'Alert MESSAGEs from K (controlling function) for a user without a binding at mcptt-part-2: '
                      '404 (Not Found)')
def _(t):
    if not on_pctl(t):
        return
    nobody = f'sip:pctl-nobody@{t.lab.domain}'
    g = f'sip:ptt-field@{t.lab.domain}'
    kinds = [
        # <alert-ind> wraps an <mcpttBoolean> (annex F.1), after <mcptt-calling-group-id>: S.info's extra
        ('notice', '12.1.2.2/p2/3)', dict(alert=True, mcptt_calling_group_id=f'<mcpttURI>{g}</mcpttURI>')),
        ('receipt', '12.1.2.3/p1/3)', dict(alert=False, mcptt_calling_group_id=f'<mcpttURI>{g}</mcpttURI>')),
        ('adhoc-notice', '12.1A.2.2/p2/3)', dict(alert=True)),
        ('adhoc-receipt', '12.1A.2.3/p1/3)', dict(alert=False)),
        ('criteria', '12.1A.2.8/p1/3)', dict()),
    ]
    steps = []
    for name, _, elements in kinds:
        session = 'adhoc' if name.startswith('adhoc') or name == 'criteria' else None
        elements = dict(elements)
        alert = elements.pop('alert', None)
        info = S.info(session, nobody, client_id=None, extra='' if alert is None else S.flag('alert-ind', alert),
                      mcptt_calling_user_id=f'<mcpttURI>{mid(t, "probe-b")}</mcpttURI>', **elements)
        steps += [S.message(name, [[MCPTT_INFO, info]], ua='K',
                            headers={'P-Asserted-Identity': f'<{pctl_psi(t)}>', 'P-Asserted-Service': ICSI},
                            **{'from': pctl_psi(t)}), S.wait(0.3)]
    r = t.run(uas={'K': K}, steps=steps)
    for name, row, _ in kinds:
        t.check(f'K\'s {name} MESSAGE, <mcptt-request-uri> {nobody} (no binding at mcptt-part-2)',
                'refused 404 (Not Found)', R(row), r.status(name) == 404, 404, r.status(name))


# ------------------------------------------------------------------------------
@case('MP.peerctl.5', 'K\'s INVITEs refused by the terminating participating function mcptt-part-2: without isfocus '
                      '(403, warning 104), for an MCPTT ID without a binding (404)')
def _(t):
    if not on_pctl(t):
        return
    c = mid(t, 'probe-c')
    nobody = f'sip:pctl-nobody@{t.lab.domain}'
    no_focus = k_invite(t, 'no-focus', c, 'peerctl5a', manual=False, timeout=6)
    no_focus['headers']['Contact'] = '<sip:pctl-no-focus@{{ip}}:{{port}};transport=tcp>;+g.3gpp.mcptt'
    r = t.run(uas={'C': dict(user='probe-c'), 'K': K}, steps=[
        no_focus,
        S.expect('c-inv', 'INVITE', ua='C', timeout=2, match=X.INITIAL, absent=True),
        k_invite(t, 'unbound', nobody, 'peerctl5b', manual=False, timeout=6),
        S.wait(0.5),
    ])
    w = [code for code, _ in mc_warnings(r.final('no-focus'))] if r.final('no-focus') else []
    t.check('K\'s INVITE for probe-c with a Contact without isfocus', '403 (Forbidden) with warning "104 isfocus not '
            'assigned"; probe-c not invited', R('10.1.1.3.2/p3/2)'),
            r.status('no-focus') == 403 and 104 in w and r.received('c-inv') is None, '403, 104',
            f'{r.status("no-focus")} {w}; probe-c invited {r.received("c-inv") is not None}')
    t.check(f'K\'s INVITE for {nobody} (no binding at mcptt-part-2)', '404 (Not Found)', R('10.1.1.3.2/p3/5)'),
            r.status('unbound') == 404, 404, r.status('unbound'))


# ------------------------------------------------------------------------------
@case('MP.peerctl.6', 'K\'s 200 (OK) with P-Answer-State: Unconfirmed to probe-b\'s private, group and ambient '
                      'listening calls: copied into mcptt-part-2\'s 200 (OK) to probe-b')
def _(t):
    if not on_pctl(t):
        return
    from mcp_cases_calls import ambient_call
    c = mid(t, 'probe-c')
    g = f'sip:ptt-field@{t.lab.domain}'
    unconfirmed = {'P-Answer-State': 'Unconfirmed'}
    r = t.run(uas={'B': dict(user='probe-b', affiliate=[g]), 'K': K}, steps=[
        S.rules('K', dict(method='INVITE', match=X.INITIAL, headers=unconfirmed)),
        S.private_call('private', c, ua='B', timeout=8),
        S.wait(0.5), S.bye('private-bye', 'private', ua='B'), S.wait(0.5),
        S.group_call('group', g, ua='B', timeout=8),
        S.wait(0.5), S.bye('group-bye', 'group', ua='B'), S.wait(0.5),
        ambient_call('ambient', c, ua='B', timeout=8),
        S.wait(0.5), S.bye('ambient-bye', 'ambient', ua='B'), S.wait(0.5),
    ])
    for name, row in (('private', '11.1.1.3.1.1/p3/5A)'), ('group', '10.1.1.3.1.1/p5/6A)'),
                      ('ambient', '11.1.6.3.1.1/p2/6)')):
        final = r.final(name)
        state = header(final, 'P-Answer-State') if final else None
        t.check(f'probe-b\'s {name} call, K answers 200 (OK) with P-Answer-State: Unconfirmed',
                'mcptt-part-2\'s 200 (OK) to probe-b carries P-Answer-State: Unconfirmed', R(row),
                r.status(name) == 200 and (state or '').strip().lower() == 'unconfirmed', '200, Unconfirmed',
                f'{r.status(name)} {state!r}')


# ------------------------------------------------------------------------------
# Port of MV.peerctl.3 and of the isfocus / resource-list parts of MV.xs.4: K's automatic commencement INVITEs for
# probe-c at mcptt-part-2.
REL = {'Require': '100rel', 'Supported': '100rel'}


def k_responses(r, call_id, method='INVITE'):
    return [m for m in r.messages if m['ua'] == 'K' and m['dir'] == 'in' and not m['request']
            and m['call_id'] == call_id and m['cseq_method'] == method]


def k_trace(r, name):
    """K's view of its INVITE: the 183, whether reliable, K's PRACK, its 200, the INVITE's 200; probe-c's 200."""
    call = r.step(name).get('call_id')
    resp = k_responses(r, call)
    progress = next((m for m in resp if m['status'] == 183), None)
    reliable = progress is not None and '100rel' in header(progress, 'Require') and bool(header(progress, 'RSeq'))
    prack = next((m for m in r.messages if m['ua'] == 'K' and m['dir'] == 'out' and m['request']
                  and m['method'] == 'PRACK' and m['call_id'] == call), None)
    prack_ok = next((m for m in k_responses(r, call, 'PRACK') if m['status'] == 200), None)
    ok = next((m for m in resp if m['status'] == 200), None)
    c_ok = next((m for m in r.messages if m['ua'] == 'C' and m['dir'] == 'out' and not m['request']
                 and m['status'] == 200 and m['cseq_method'] == 'INVITE'), None)
    times = {k: round(v['time'] - r.sent(name)['time'], 2) if v and r.sent(name) else None
             for k, v in (('183', progress), ('PRACK', prack), ('200 PRACK', prack_ok), ('200 INVITE', ok),
                          ('C 200', c_ok))}
    return progress, reliable, prack, prack_ok, ok, c_ok, times


def k_auto(t, name, k_spec, c_rule, headers, hold=0.5):
    c = mid(t, 'probe-c')
    call = k_invite(t, name, c, name, manual=False, timeout=15)
    call['headers'].update(headers)
    return t.run(uas={'C': dict(user='probe-c'), 'K': k_spec}, steps=[
        S.rules('C', c_rule), call, S.wait(hold), S.bye(f'{name}-bye', name, ua='K'), S.wait(0.5)])


@case('MP.peerctl.7', 'K\'s automatic commencement private call for probe-c: the reliable 183 (Session Progress) and '
                      'its PRACK, the 200 (OK) timing (PRACK before or after probe-c\'s answer, an unreliable 183); a '
                      'chat INVITE without isfocus; a resource list copied to probe-c')
def _(t):
    if not on_pctl(t):
        return
    c = mid(t, 'probe-c')
    # a) probe-c answers 2 s late, K PRACKs at once; b) probe-c answers at once, K PRACKs 3 s after the 183
    ra = k_auto(t, 'early', K, dict(method='INVITE', match=X.INITIAL, count=1, delay=2), REL)
    p_a, rel_a, prack_a, pok_a, ok_a, cok_a, times_a = k_trace(ra, 'early')
    rb = k_auto(t, 'late', dict(K, prack_delay=3), dict(method='INVITE', match=X.INITIAL, count=1), REL, hold=4)
    p_b, rel_b, prack_b, pok_b, ok_b, cok_b, times_b = k_trace(rb, 'late')
    t.check('K PRACKs the reliable 183 (Session Progress) (Require: 100rel in K\'s INVITE)',
            'mcptt-part-2 answers the PRACK 200 (OK)', R('6.3.2.2.5.2/p2'),
            rel_a and pok_a is not None and rel_b and pok_b is not None, '200 (OK) to the PRACK',
            f'a) 183 reliable {rel_a}, PRACK {prack_a is not None}, 200 {pok_a is not None}; b) 183 reliable {rel_b}, '
            f'PRACK {prack_b is not None}, 200 {pok_b is not None}')
    ok2a = (rel_a and pok_a is not None and ok_a is not None and cok_a is not None and pok_a['time'] < cok_a['time']
            and ok_a['time'] - cok_a['time'] < 1.0)
    t.check('the PRACK answered before probe-c answers (2 s late)', 'mcptt-part-2\'s 200 (OK) to K at once on '
            'probe-c\'s 200 (OK)', R('6.3.2.2.5.2/p3/2)a)'), ok2a,
            '200 (PRACK) < probe-c 200, 200 (INVITE) within 1 s', f'seconds after the INVITE: {times_a}')
    ok2b = (rel_b and prack_b is not None and pok_b is not None and ok_b is not None and cok_b is not None
            and cok_b['time'] < prack_b['time'] and pok_b['time'] <= ok_b['time'])
    t.check('probe-c answers before K\'s PRACK (sent 3 s after the 183)', 'mcptt-part-2 answers the PRACK 200 (OK) '
            'first, then sends its 200 (OK) to the INVITE', R('6.3.2.2.5.2/p3/2)b)'), ok2b,
            'probe-c 200 < PRACK < 200 (PRACK) <= 200 (INVITE)', f'seconds after the INVITE: {times_b}')
    # c) no 100rel: the 183 unreliable, the 200 (OK) at once
    rc = k_auto(t, 'plain', K, dict(method='INVITE', match=X.INITIAL, count=1, delay=1.5), {})
    p_c, rel_c, _, _, ok_c, cok_c, times_c = k_trace(rc, 'plain')
    t.check('K\'s INVITE without 100rel: an unreliable 183 (Session Progress)', 'mcptt-part-2 sends its 200 (OK) to K '
            'at once on probe-c\'s 200 (OK)', R('6.3.2.2.5.2/p3/1)'),
            p_c is not None and not rel_c and ok_c is not None and cok_c is not None
            and 0 <= ok_c['time'] - cok_c['time'] < 1.0, 'unreliable 183; 200 within 1 s', f'{times_c}')
    # d) a chat group call INVITE without isfocus; e) a resource list
    g = f'sip:ptt-chat@{t.lab.domain}'
    chat = S.info('chat', c, client_id=None, mcptt_calling_user_id=f'<mcpttURI>{mid(t, "probe-b")}</mcpttURI>',
                  mcptt_calling_group_id=f'<mcpttURI>{g}</mcpttURI>')
    nofocus = S.invite('nofocus-chat', chat, ua='K', timeout=6, **{'from': pctl_psi(t)}, headers={
        'P-Asserted-Identity': f'<{pctl_psi(t)}>', 'P-Asserted-Service': ICSI, 'Answer-Mode': 'Auto',
        'Contact': '<sip:pctl-nofocus@{{ip}}:{{port}};transport=tcp>;+g.3gpp.mcptt', 'Accept-Contact': [X.ICSI_AC, X.PTT_AC]})
    lists = S.lists([mid(t, 'probe-b'), mid(t, 'probe-a')])
    with_lists = k_invite(t, 'lists', c, 'peerctl7l', manual=False, timeout=8, extra_parts=[[LISTS, lists]])
    r = t.run(uas={'C': dict(user='probe-c', affiliate=[g]), 'K': K}, steps=[
        nofocus, S.wait(0.5),
        with_lists, S.expect('c-lists', 'INVITE', ua='C', timeout=5, match=X.INITIAL),
        S.wait(0.5), S.bye('lists-bye', 'lists', ua='K'), S.wait(0.5),
    ])
    w = [code for code, _ in mc_warnings(r.final('nofocus-chat'))] if r.final('nofocus-chat') else []
    t.check('K\'s chat group call INVITE for probe-c with a Contact without isfocus',
            '403 (Forbidden) with warning "104 isfocus not assigned"', R('10.1.2.3.1.3/p2/2)'),
            r.status('nofocus-chat') == 403 and 104 in w, '403, 104', f'{r.status("nofocus-chat")} {w}')
    got = r.received('c-lists')
    norm = lambda body: sorted(re.findall(r'uri="([^"]+)"', body or ''))  # noqa: E731
    t.check('K\'s INVITE with an application/resource-lists+xml body', 'the INVITE to probe-c carries a copy of the '
            'resource list', R('6.3.2.2.9/p4/1)'), got is not None and norm(part(got, LISTS)) == norm(lists),
            norm(lists), norm(part(got, LISTS)) if got else 'no INVITE at probe-c', f'K final {r.status("lists")}')
