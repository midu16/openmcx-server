#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Active MCVideo server probe, family ncg: the group call procedures of the non-controlling MCVideo function of a
constituent group of a temporary group (TS 24.281 clauses 9.2.1.5.x), the controlling function's INVITE to it (clause
9.2.1.4.1.2) and the relay of the conference event package between the two functions (clauses 9.2.3.4.x, 9.2.3.5.x).
The lab and the helpers are those of family nc (mcv_cases_nc.py): mcvideo-server controls north (probe-a) and the
temporary groups, mcvideo-south controls south (probe-b, probe-c, probe-n; the real clients client-c and client-d are
de-affiliated from south by each case, so that only the probes answer for south).

Two labs:
    lab-j      mcv_lab.py prepare <lab> --project fxj --mcvideo-temporary-merge          MV.ncg.1 to 7, 9 to 12
    lab-j-pol  the same with --south-policy '{"required_members": ["probe-c"], "acknowledgement_timeout_ms": 6000,
               "conference_members": ["probe-b"], "initiate_members": ["probe-b"],
               "priority_policy_from": "operations"}'                                  MV.ncg.8, MV.ncg.101 to 103
The refusals no client can provoke at the non-controlling function (the INVITE reaching it is always built by the
controlling or the participating function) are unit tested: tests/test_mcvideo_server.cpp NonControllingRefusals.
Each case checks the lab it needs (south's call_policy in the lab's site.json) and records `na` on the other.

Specifications: TS 24.281 V19.6.0 (Rel-19), TS 24.581 V19.2.0 (Rel-19).
"""

import json
import re
import time

from mcv_probe import SDP, S, VIDEO_INFO, case, header, headers, mc_warnings, part, sdp_fmtp, sdp_media, warnings, \
    xml_all
from mcv_cases_nc import (ICSI_AC, SOUTH_SERVER, VIDEO_AC, RV, R, Temporary, View, aff_publish, assoc, call_on,
                          connection, fields_of, formed, gid, info_elements, psi, quiet_south, south_affiliation, status, until,
                          xcap)

CONF = 'application/conference-info+xml'
ICSI = 'urn:urn-7:3gpp-service.ims.icsi.mcvideo'


# ------------------------------------------------------------------------------
def south_policy(t):
    """south's MCVideo call_policy in the lab's site.json."""
    site = json.loads((t.lab.directory / 'generated' / 'site.json').read_text())
    south = next((g for g in site['groups'] if g['id'] == gid(t, 'south')), {})
    return (south.get('mcvideo') or {}).get('call_policy') or {}


def policy_lab(t):
    return bool(south_policy(t).get('required_members'))


def wrong_lab(t, want_policy):
    """True (and an `na` check) when the case runs on the other lab."""
    if policy_lab(t) == want_policy:
        return False
    t.check('lab', 'the case needs the ' + ('lab-j-pol' if want_policy else 'lab-j') + ' lab', '', 'na',
            'south call_policy ' + ('with' if want_policy else 'without') + ' required_members', south_policy(t))
    return True


def real_clients_off(t):
    """client-c and client-d (real clients, members of south) leave south, so that only probes answer for it."""
    for role in ('client-c', 'client-d'):
        t.client(role, f'mcvideo-deaffiliate {gid(t, "south")}')
    time.sleep(1.5)


def responses(v, request):
    """Every response to a request in the capture at mcvideo-south, in order."""
    if request is None:
        return []
    return [m for m in v.sip if not m['request'] and header(m, 'call-id') == header(request, 'call-id')
            and header(m, 'cseq') == header(request, 'cseq')]


def code(m):
    return int(m['line'].split()[1]) if m else None


def in_call(v, request, method, sender=None):
    """Requests of a method in the dialog of `request` (its Call-ID), sent by `sender` (a Via host) if given."""
    if request is None:
        return []
    return [m for m in v.requests(method) if header(m, 'call-id') == header(request, 'call-id')
            and (sender is None or sender in header(m, 'via'))]


def from_south(v, method):
    return [m for m in v.requests(method) if 'mcvideo-south' in header(m, 'via')]


def dump_sip(t, v, name='sip-south.txt'):
    """The SIP at mcvideo-south, one line per message, beside the verdict."""
    lines = []
    for m in v.sip:
        first = m['line'][:100]
        lines.append(f"{m['time']:.3f} {first} | via {header(m, 'via')[:40]} | call-id {header(m, 'call-id')[:20]} "
                     f"| cseq {header(m, 'cseq')}")
    directory = t.probe.out_dir / t.case.id
    directory.mkdir(parents=True, exist_ok=True)
    (directory / name).write_text('\n'.join(lines) + '\n')


def conf_users(m):
    return [u.get('entity') for u in xml_all(part(m, CONF), 'user')] if m else []


def sub_conf(name, ua, target, group, **kw):
    """A client's SUBSCRIBE to the conference event package of its session (TS 24.281 clause 9.2.3.2)."""
    return S.subscribe(name, 'conference', target, ua=ua, parts=[[VIDEO_INFO, S.info(None, group)]], accept=CONF,
                       headers={'Accept-Contact': [ICSI_AC, VIDEO_AC]}, **kw)


def notifies(r, ua, dialog):
    """The NOTIFYs a UA received in the dialog of its subscription step."""
    sub = r.final(dialog)
    if not sub:
        return []
    return [m for m in r.incoming(ua=ua, method='NOTIFY') if m.get('call_id') == sub.get('call_id')]


def setup(t):
    quiet_south(t, 90)
    real_clients_off(t)


# ------------------------------------------------------------------------------
@case('MV.ncg.1', 'A call on a temporary group through the non-controlling function: the controlling function\'s '
                  'INVITE, the reliable 183 of a client acknowledged, the 183 and 200 to the controlling function after '
                  'the first client answers, NOTIFYs to the subscribers on a later answer, the conference subscription '
                  'relay in both directions, the release')
def _(t):
    if wrong_lab(t, False):
        return
    setup(t)
    south = gid(t, 'south')
    with Temporary(t, 'temp-new') as tgi:
        r = t.run(uas={'A': dict(user='probe-a', affiliate=[gid(t, 'north'), tgi]), 'B': dict(user='probe-b'),
                       'C': dict(user='probe-c')}, steps=south_affiliation(t) + [
            # probe-b: a reliable 183 (RFC 3262), then 200 after 2.5 s; probe-c answers after 6 s.
            S.rules('B', dict(method='INVITE', provisional=[dict(status=183, headers={'Require': '100rel',
                                                                                      'RSeq': '1'})], delay=2.5)),
            S.rules('C', dict(method='INVITE', delay=6)),
            S.group_call('call', tgi, info_extra=assoc(t)),
            S.expect('b-inv', 'INVITE', ua='B', timeout=10),
            S.expect('c-inv', 'INVITE', ua='C', timeout=10),
            S.wait(0.5),
            sub_conf('b-sub', 'B', '{{target:b-inv}}', south),
            S.wait(1),
            # probe-a subscribes at the controlling function (TS 24.281 clause 9.2.3.4.1 step 5).
            sub_conf('a-sub', 'A', '{{target:call}}', tgi),
            S.wait(7),
            sub_conf('c-sub', 'C', '{{target:c-inv}}', south),
            S.wait(3),
            S.bye('a-bye', 'call'),
            S.wait(3),
        ], timeout=200)
        v = View(t)
        dump_sip(t, v)
    north = gid(t, 'north')
    a_id, b_id, c_id = (t.lab.mcvideo_id(u) for u in ('probe-a', 'probe-b', 'probe-c'))
    ctl_psi, south_psi = psi(t, 'mcvideo-server'), psi(t, SOUTH_SERVER)
    link = v.link_invite(tgi)
    lres = responses(v, link)
    l183 = [m for m in lres if code(m) == 183]
    l200 = next((m for m in lres if code(m) == 200), None)
    li = info_elements(link)

    step = 'the controlling function invites south through its non-controlling function (TS 24.281 clause 9.2.1.4.1.2)'
    contact = header(link, 'contact') if link else ''
    accepts = headers(link, 'accept-contact') if link else []
    t.check(step, 'an INVITE of clause 6.3.3.1.2: Contact a session identity with g.3gpp.mcvideo, isfocus and the '
            'ICSI; Accept-Contact g.3gpp.mcvideo and the ICSI (require, explicit); the ICSI asserted; Supported timer',
            RV('9.2.1.4.1.2/p1/1)'), link is not None and '+g.3gpp.mcvideo' in contact and 'isfocus' in contact
            and 'icsi-ref' in contact and any('+g.3gpp.mcvideo' in a and 'require' in a and 'explicit' in a
                                              for a in accepts)
            and any('icsi-ref' in a and 'require' in a and 'explicit' in a for a in accepts)
            and ICSI in (header(link, 'p-asserted-service') or '')
            and 'timer' in ','.join(headers(link, 'supported')),
            'the header fields of clause 6.3.3.1.2', f'Contact {contact}; Accept-Contact {accepts}; '
            f'P-Asserted-Service {header(link, "p-asserted-service") if link else None}; '
            f'Supported {headers(link, "supported") if link else None}')
    pai = (header(link, 'p-asserted-identity') or '').strip('<>') if link else ''
    t.check(step, 'P-Asserted-Identity: the PSI of the controlling function', RV('9.2.1.4.1.2/p1/3)'),
            pai == ctl_psi, ctl_psi, pai, 'both MCVideo servers of the lab have the PSI sip:mcvideo@mcx.test')
    t.check(step, '<mcvideo-calling-group-id> the temporary group the controlling function serves',
            RV('9.2.1.4.1.2/p1/4)b)'), li.get('mcvideo-calling-group-id') == tgi, tgi, li.get('mcvideo-calling-group-id'))
    t.check(step, 'Recv-Info: g.3gpp.mcvideo-transmission-request', RV('9.2.1.4.1.2/p1/5)'),
            'g.3gpp.mcvideo-transmission-request' in (header(link, 'recv-info') or '') if link else False,
            'g.3gpp.mcvideo-transmission-request', header(link, 'recv-info') if link else None)
    a_inv = r.sent('call')
    lm = {x['media'] for x in sdp_media(part(link, SDP))} if link else set()
    am = {x['media'] for x in sdp_media(part(a_inv, SDP))} if a_inv else set()
    lf = sdp_fmtp(part(link, SDP)) if link else {}
    t.check(step, 'an SDP offer of clause 6.3.3.1.1 from the originator\'s offer: its media types, the controlling '
            'function\'s address, the transmission control fmtp of its own', RV('9.2.1.4.1.2/p1/7)'),
            bool(lm) and lm == am and connection(link) == t.probe.server_ip and bool(lf.get('mc_transmission_ssrc')),
            f'media {sorted(am)}, c= {t.probe.server_ip}, mc_transmission_ssrc',
            f'media {sorted(lm)}, c= {connection(link)}, fmtp {lf}')
    lport = v.link_port(tgi)
    from_ctl = v.received_from(lport) if lport else []
    t.check(step, 'the controlling function interacts with the media plane: transmission control over the link',
            RV('9.2.1.4.1.2/p4/1)'), bool(from_ctl), 'transmission control from the controlling function',
            sorted({e['msg'].name for e in from_ctl}))

    step = 'mcvideo-south starts the call of south for the temporary group session (TS 24.281 clause 9.2.1.5.2.2)'
    sess = call_on(t, SOUTH_SERVER, south)
    inv_b, inv_c = v.invite_to(b_id), v.invite_to(c_id)
    invited = [info_elements(m).get('mcvideo-request-uri') for m in from_south(v, 'INVITE')
               if tgi in (m.get('body') or '') and m is not link]
    t.check(step, 'no call of south was ongoing: a new call is started (the steps of clause 9.2.1.5.2.2)',
            RV('9.2.1.5.2.1/p2'), inv_b is not None and inv_c is not None and l200 is not None,
            'south\'s members invited, the controlling function answered', f'invited {invited}; 200 {bool(l200)}')
    t.check(step, 'the group document of south (<mcvideo-request-uri>) is used: its members are invited, not '
            'north\'s', RV('9.2.1.5.2.2/p1/6)'), b_id in invited and c_id in invited and a_id not in invited,
            f'{b_id}, {c_id} and not {a_id}', invited)
    t.check(step, 'each member determined is invited (clause 9.2.1.5.1)', RV('9.2.1.5.2.2/p1/12)', '9.2.1.5.1/p2/1)'),
            inv_b is not None and inv_c is not None, 'INVITEs to probe-b and probe-c', invited,
            'the INVITE of clause 6.3.4.1.2 itself is checked by MV.nc.1')
    in_media = sorted(x['media'] for x in sdp_media(part(link, SDP))) if link else []
    out_media = sorted(x['media'] for x in sdp_media(part(inv_b, SDP))) if inv_b else []
    t.check(step, 'each INVITE has an SDP offer from the controlling function\'s (clause 6.3.4.1.1): the same media, '
            'mcvideo-south\'s address', RV('9.2.1.5.1/p2/2)'), bool(out_media) and out_media == in_media
            and connection(inv_b) == v.ip, f'{in_media} at {v.ip}', f'{out_media} at {connection(inv_b)}')
    b_ok = r.received('b-inv')
    t.check(step, 'each INVITE is sent towards the terminating network (24.229): it reaches the client through its '
            'participating function', RV('9.2.1.5.1/p2/3)'), b_ok is not None and r.received('c-inv') is not None,
            'the INVITEs at probe-b and probe-c', (b_ok is not None, r.received('c-inv') is not None))
    tc_b = v.sent_to(v.client_port(b_id)) if v.client_port(b_id) else []
    t.check(step, 'the media plane is engaged for the call (TS 24.581 clause 6.3): transmission control to the '
            'clients', RV('9.2.1.5.2.2/p1/13)'), bool(tc_b), 'transmission control to probe-b',
            sorted({e['msg'].name for e in tc_b}))

    step = 'probe-b answers 183 with 100rel, then 200 after 2.5 s; probe-c 200 after 6 s'
    rel = [m for m in responses(v, inv_b) if code(m) == 183 and '100rel' in ','.join(headers(m, 'require'))]
    prack_b = [m for m in r.incoming(ua='B', method='PRACK')]
    prack_s = in_call(v, inv_b, 'PRACK', 'mcvideo-south')
    t.check(step, 'a 183 with the option tag "100rel" reaching mcvideo-south is acknowledged with a PRACK',
            RV('9.2.1.5.1/p3/1)'), (bool(prack_s) if rel else 'na'), 'PRACK from mcvideo-south',
            f'{len(rel)} reliable 183 at mcvideo-south, {len(prack_s)} PRACK from it; {len(prack_b)} PRACK at probe-b',
            '' if rel else 'probe-b\'s reliable 183 is acknowledged by its participating function (mcvideo-server), '
            'whose 183s to mcvideo-south are not reliable (mcvideo-south offers no 100rel): no lab makes the '
            'non-controlling function receive one')
    b183 = [m for m in responses(v, inv_b) if code(m) == 183]
    b200 = next((m for m in responses(v, inv_b) if code(m) == 200), None)
    first_client = min([m['time'] for m in b183] + ([b200['time']] if b200 else []), default=None)
    first_link = min([m['time'] for m in lres if code(m) and code(m) > 100], default=None)
    t.check(step, 'no response (other than 100) to the controlling function before the first provisional or 200 '
            'response of a client', RV('9.2.1.5.2.2/p2'), first_client is not None and first_link is not None
            and first_link >= first_client - 0.01, 'first response on the link after the first client answer',
            f'client first {first_client}, link first {first_link}')
    s183 = l183[0] if l183 else None
    s_contact = header(s183, 'contact') if s183 else ''
    t.check(step, 'on the first 18x (no P-Answer-State) a 183 of clause 6.3.4.2.2.1 goes to the controlling function: '
            'Contact with g.3gpp.mcvideo and the ICSI, P-Asserted-Identity the PSI of mcvideo-south, Supported '
            'tdialog', RV('9.2.1.5.2.2/p3/1)', '9.2.1.5.2.2/p3/2)'),
            s183 is not None and '+g.3gpp.mcvideo' in s_contact and 'icsi-ref' in s_contact
            and (header(s183, 'p-asserted-identity') or '').strip('<>') == south_psi
            and 'tdialog' in ','.join(headers(s183, 'supported')),
            '183 with those header fields', f'{len(l183)} 183; Contact {s_contact}; '
            f'PAI {header(s183, "p-asserted-identity") if s183 else None}; Supported {headers(s183, "supported") if s183 else None}')
    l200_sdp = sdp_media(part(l200, SDP)) if l200 else []
    t.check(step, 'on the first 200 of a client (south has no required members) a 200 (OK) with the SDP answer goes '
            'to the controlling function', RV('9.2.1.5.2.2/p5/1)', '9.2.1.5.2.2/p5/2)', '9.2.1.5.2.2/p5/4)'),
            l200 is not None and b200 is not None and l200['time'] >= b200['time'] - 0.01 and bool(l200_sdp)
            ,
            '200 with an SDP answer, after probe-b\'s 200', f'link 200 {l200["time"] if l200 else None}, '
            f'probe-b 200 {b200["time"] if b200 else None}, SDP media {[x["media"] for x in l200_sdp]}')
    idle_c = v.sent_to(v.client_port(c_id)) if v.client_port(c_id) else []
    t.check(step, 'the media plane interaction (TS 24.581 clause 6.3.5): the link and the clients get transmission '
            'control once answered', RV('9.2.1.5.2.2/p5/3)'), bool(from_ctl) and bool(tc_b) and bool(idle_c),
            'transmission control on the link and to probe-b and probe-c', (len(from_ctl), len(tc_b), len(idle_c)))
    c200 = next((m for m in responses(v, inv_c) if code(m) == 200), None)
    b_notes = notifies(r, 'B', 'b-sub')
    after_c = [m for m in b_notes if c200 and m['time'] >= c200['time'] - 0.05 and c_id in conf_users(m)]
    t.check(step, 'probe-c\'s later 200 brings a NOTIFY to the subscribed probe-b naming probe-c',
            RV('9.2.1.5.1/p4/3)', '9.2.3.5.2/p2/1)', '9.2.3.5.2/p2/2)'), r.status('b-sub') == 200 and bool(after_c),
            'a NOTIFY to probe-b after probe-c\'s 200, with probe-c', f'b-sub {r.status("b-sub")}; '
            f'{len(b_notes)} NOTIFY, {len(after_c)} after probe-c answered')

    step = 'probe-b subscribes to the conference event package at mcvideo-south (TS 24.281 clause 9.2.3.5.1)'
    t.check(step, 'the subscription is kept: the NOTIFYs of the call go on to probe-b in its dialog',
            RV('9.2.3.5.1/p2/3)'), len(b_notes) >= 2, 'more than one NOTIFY in the dialog', len(b_notes))
    first_note = b_notes[0] if b_notes else None
    t.check(step, 'a NOTIFY of clause 6.3.3.4 to probe-b follows its SUBSCRIBE', RV('9.2.3.5.1/p2/4)'),
            first_note is not None and bool(part(first_note, CONF)), 'a NOTIFY with conference-info',
            f'{len(b_notes)} NOTIFY')
    up = [m for m in from_south(v, 'SUBSCRIBE') if header(m, 'event') == 'conference']
    t.check(step, 'the first client subscription brings mcvideo-south\'s own SUBSCRIBE to the controlling function; '
            'probe-c\'s later one none more', RV('9.2.3.5.1/p2/5)'), len(up) == 1,
            'one SUBSCRIBE from mcvideo-south', f'{len(up)} SUBSCRIBE (c-sub {r.status("c-sub")})')
    u = up[0] if up else None
    step = 'mcvideo-south\'s SUBSCRIBE to the controlling function (TS 24.281 clause 9.2.3.5.3)'
    t.check(step, 'the ICSI in P-Asserted-Service', RV('9.2.3.5.3/p1/3)'),
            (header(u, 'p-asserted-service') or '') == ICSI if u else False, ICSI,
            header(u, 'p-asserted-service') if u else None)
    acs = headers(u, 'accept-contact') if u else []
    t.check(step, 'Accept-Contact g.3gpp.icsi-ref with the MCVideo ICSI, require, explicit', RV('9.2.3.5.3/p1/4)'),
            any('icsi-ref' in a and 'mcvideo' in a and 'require' in a and 'explicit' in a for a in acs), ICSI_AC, acs)
    t.check(step, 'Expires 4294967295', RV('9.2.3.5.3/p1/5)'), (header(u, 'expires') if u else None) == '4294967295',
            '4294967295', header(u, 'expires') if u else None)
    t.check(step, 'Accept application/conference-info+xml', RV('9.2.3.5.3/p1/6)'),
            CONF in (header(u, 'accept') or '') if u else False, CONF, header(u, 'accept') if u else None)
    dialogs = {header(m, 'call-id') for m in v.sip if m['request'] and m['line'].split()[0] in ('INVITE', 'SUBSCRIBE')
               and m is not u}
    t.check(step, 'a new SIP dialog (initial SUBSCRIBE, a Call-ID of its own, no To tag)', RV('9.2.3.5.3/p1/8)'),
            u is not None and header(u, 'call-id') not in dialogs and ';tag=' not in (header(u, 'to') or ''),
            'a new Call-ID, no To tag', f'{header(u, "call-id") if u else None} To {header(u, "to") if u else None}')
    u_ok = next((m for m in responses(v, u) if code(m) and 200 <= code(m) < 300), None)
    link_contact = re.search(r'<([^>]+)>', header(link, 'contact') if link else '')
    t.check(step, 'the Request-URI is the session identity cached from the Contact of the controlling function\'s '
            'INVITE (NOTE 1 of clause 9.2.3.5.3), and the controlling function accepts it', RV('9.2.1.5.2.2/p1/7)'),
            u is not None and link_contact is not None and u['line'].split()[1] == link_contact[1] and u_ok is not None,
            link_contact[1] if link_contact else 'the INVITE\'s Contact', f'{u["line"].split()[1] if u else None}, '
            f'answered {code(u_ok) if u_ok else None}')
    up_notes = [m for m in v.requests('NOTIFY') if u and header(m, 'call-id') == header(u, 'call-id')]
    up_ans = [code(m) for n in up_notes for m in responses(v, n)]
    t.check(step, 'the 2xx is taken (RFC 6665): the dialog goes on with the controlling function\'s NOTIFYs',
            RV('9.2.3.5.3/p2'), u_ok is not None and bool(up_notes), '2xx, then NOTIFYs in the dialog',
            f'{code(u_ok) if u_ok else None}; {len(up_notes)} NOTIFY')
    t.check(step, 'each NOTIFY of the controlling function is answered 200 (RFC 6665)', RV('9.2.3.5.3/p3/1)'),
            bool(up_notes) and up_ans.count(200) >= len(up_notes), '200 to each', up_ans)
    merged = [m for m in b_notes if a_id in conf_users(m)]
    t.check(step, 'the conference information of the controlling function is stored and passed on: probe-b\'s '
            'NOTIFYs name probe-a of north', RV('9.2.3.5.3/p3/2)'), bool(merged), f'{a_id} in a NOTIFY to probe-b',
            [conf_users(m) for m in b_notes])
    mn = merged[-1] if merged else None
    t.check(step, 'the NOTIFY to the client is mcvideo-south\'s own (clause 6.3.3.4 modification): its PSI asserted, '
            '<mcvideo-calling-group-id> south, the controlling function not a user', RV('9.2.3.5.3/p3/3)'),
            mn is not None and info_elements(mn).get('mcvideo-calling-group-id') == south
            and not any((x or '').startswith('sip:mcvideo@') or x == tgi for x in conf_users(mn)),
            f'calling group {south}, no user for the controlling function',
            f'{info_elements(mn) if mn else None} {conf_users(mn)}')

    step = ('probe-a subscribes to the conference event package at the controlling function (TS 24.281 clauses '
            '9.2.3.4.1, 9.2.1.4.1.2 and 9.2.3.4.3)')
    # the controlling function's own SUBSCRIBE: no <mcvideo-calling-user-id> (a client's, relayed by its participating
    # function mcvideo-server, has one)
    down = [m for m in v.requests('SUBSCRIBE') if 'mcvideo-server' in header(m, 'via') and header(m, 'event') == 'conference'
            and not info_elements(m).get('mcvideo-calling-user-id')]
    d = down[0] if down else None
    di = info_elements(d)
    t.check(step, 'probe-a\'s subscription is accepted', 'TS 24.281 9.2.3.4.1', r.status('a-sub') == 200, 200,
            r.status('a-sub'))
    gap_note = ('src/server/sip_dispatch.cpp conference_subscribe (and group_call.cpp) has no subscription of the '
                'controlling function to the non-controlling functions; only the reverse direction '
                '(non_controlling.cpp nc_conference_subscribe) exists')
    t.check(step, 'the first subscription of a participant of a temporary group session brings a SUBSCRIBE of the '
            'controlling function to each non-controlling function (mcvideo-south)',
            RV('9.2.3.4.1/p2/5)', '9.2.1.4.1.2/p4/2)', '9.2.3.4.3/p2/1)', '9.2.3.4.3/p2/9)'), d is not None,
            'a SUBSCRIBE from mcvideo-server to mcvideo-south', f'{len(down)} SUBSCRIBE', '' if d else gap_note)
    t.check(step, 'its P-Asserted-Identity the controlling function\'s PSI, P-Preferred-Service the ICSI, '
            'Accept-Contact g.3gpp.mcvideo require explicit, Expires 4294967295, Accept conference-info',
            RV('9.2.3.4.3/p2/3)', '9.2.3.4.3/p2/4)', '9.2.3.4.3/p2/5)', '9.2.3.4.3/p2/6)', '9.2.3.4.3/p2/7)'),
            d is not None and (header(d, 'p-asserted-identity') or '').strip('<>') == ctl_psi
            and header(d, 'p-preferred-service') == ICSI and header(d, 'expires') == '4294967295'
            and CONF in (header(d, 'accept') or ''), 'those header fields', 'no SUBSCRIBE' if d is None else
            {k: header(d, k) for k in ('p-asserted-identity', 'p-preferred-service', 'expires', 'accept')},
            '' if d else gap_note)
    t.check(step, '<mcvideo-request-uri> south, <mcvideo-calling-group-id> the temporary group',
            RV('9.2.3.4.3/p2/8)a)', '9.2.3.4.3/p2/8)b)'), di.get('mcvideo-request-uri') == south
            and di.get('mcvideo-calling-group-id') == tgi, f'{south}, {tgi}', di or 'no SUBSCRIBE', '' if d else gap_note)
    d_ok = next((m for m in responses(v, d) if code(m) and 200 <= code(m) < 300), None)
    d_notes = [m for m in from_south(v, 'NOTIFY') if d and header(m, 'call-id') == header(d, 'call-id')]
    d_ans = [code(m) for n in d_notes for m in responses(v, n)]
    t.check(step, 'the 2xx of mcvideo-south is taken (RFC 6665): the dialog goes on with its NOTIFYs',
            RV('9.2.3.4.3/p3'), d_ok is not None and bool(d_notes), '2xx, then NOTIFYs in the dialog',
            f'{code(d_ok) if d_ok else None}; {len(d_notes)} NOTIFY', '' if d else gap_note)
    t.check(step, 'each NOTIFY of mcvideo-south is answered 200 (OK) (RFC 6665)', RV('9.2.3.4.3/p4/1)'),
            bool(d_notes) and d_ans.count(200) >= len(d_notes), '200 to each', d_ans, '' if d else gap_note)
    a_notes = notifies(r, 'A', 'a-sub')
    a_south = [m for m in a_notes if b_id in conf_users(m)]
    an = a_south[-1] if a_south else None
    t.check(step, 'the NOTIFYs of mcvideo-south are modified (clause 6.3.3.4: the controlling function\'s own, '
            '<mcvideo-calling-group-id> the temporary group, its PSI asserted) and sent to the other subscribers: '
            'probe-a\'s NOTIFYs name probe-b of south', RV('9.2.3.4.3/p4/2)', '9.2.3.4.3/p4/3)'),
            an is not None and info_elements(an).get('mcvideo-calling-group-id') == tgi
            and (header(an, 'p-asserted-identity') or '').strip('<>') == ctl_psi,
            f'{b_id} in a NOTIFY to probe-a, calling group {tgi}', [conf_users(m) for m in a_notes],
            '' if d else gap_note)

    step = 'probe-a releases the call: the controlling function\'s BYE to mcvideo-south (TS 24.281 clause 9.2.1.5.2.4)'
    lbye = in_call(v, link, 'BYE', 'mcvideo-server')
    lbye_ok = [code(m) for m in responses(v, lbye[0])] if lbye else []
    t.check(step, 'the BYE of the controlling function is answered 200 (OK)', RV('9.2.1.5.2.4/p1/2)'),
            200 in lbye_ok, 200, f'{len(lbye)} BYE, answers {lbye_ok}')
    byes = from_south(v, 'BYE')
    t.check(step, 'a BYE from the controlling function ends the non-controlling mode (clause 9.2.1.5.2.4): the call '
            'started for the temporary group session is not kept (release policy) and its clients are released',
            RV('9.2.1.5.2.1/p4'), bool(lbye) and len([m for m in byes if lbye and m['time'] >= lbye[0]['time']]) >= 2
            and not call_on(t, SOUTH_SERVER, south).get('non_controlling'),
            'BYEs to probe-b and probe-c after the link\'s BYE', f'{len(byes)} BYE from mcvideo-south; status '
            f'{call_on(t, SOUTH_SERVER, south)}', f'session at start {sess}')


# ------------------------------------------------------------------------------
@case('MV.ncg.2', 'The non-controlling function starts the RFC 4028 session timer on a client\'s 200 (OK): it '
                  'refreshes the session as the refresher the client named')
def _(t):
    if wrong_lab(t, False):
        return
    setup(t)
    with Temporary(t, 'temp-new') as tgi:
        r = t.run(uas={'A': dict(user='probe-a', affiliate=[gid(t, 'north'), tgi]), 'B': dict(user='probe-b'),
                       'C': dict(user='probe-c')}, steps=south_affiliation(t) + [
            S.rules('C', dict(method='INVITE', headers={'Session-Expires': '30;refresher=uac', 'Require': 'timer'})),
            S.group_call('call', tgi, info_extra=assoc(t)),
            S.expect('b-inv', 'INVITE', ua='B', timeout=10),
            S.expect('c-inv', 'INVITE', ua='C', timeout=10),
            S.wait(24),
            S.bye('a-bye', 'call'),
            S.wait(2),
        ], timeout=200)
        v = View(t)
        dump_sip(t, v)
    c_inv = r.received('c-inv')
    t0 = c_inv['time'] if c_inv else None
    refresh = [m for m in r.incoming(ua='C') if m.get('method') in ('INVITE', 'UPDATE') and c_inv
               and m.get('call_id') == c_inv.get('call_id') and m['time'] > t0 + 1]
    t.check('probe-c answers 200 with Session-Expires: 30;refresher=uac (mcvideo-south refreshes)',
            'the session timer runs: mcvideo-south refreshes the session before it expires (about half way)',
            RV('9.2.1.5.1/p4/2)'), bool(refresh) and refresh[0]['time'] - t0 < 30,
            'a re-INVITE or UPDATE to probe-c within 30 s', [(m.get('method'), round(m['time'] - t0, 1))
                                                             for m in refresh] or 'none in 24 s')


# ------------------------------------------------------------------------------
@case('MV.ncg.3', 'A client\'s first 18x with P-Answer-State "Unconfirmed": the non-controlling function answers '
                  'the controlling function as its policy on media buffering says')
def _(t):
    if wrong_lab(t, False):
        return
    setup(t)
    with Temporary(t, 'temp-new') as tgi:
        r = t.run(uas={'A': dict(user='probe-a', affiliate=[gid(t, 'north'), tgi]), 'B': dict(user='probe-b'),
                       'C': dict(user='probe-c')}, steps=south_affiliation(t) + [
            S.rules('B', dict(method='INVITE', provisional=[dict(status=183, headers={'P-Answer-State': 'Unconfirmed'})],
                              delay=3)),
            S.rules('C', dict(method='INVITE', delay=5)),
            S.group_call('call', tgi, info_extra=assoc(t)),
            S.expect('b-inv', 'INVITE', ua='B', timeout=10),
            S.wait(5),
            S.bye('a-bye', 'call'),
            S.wait(2),
        ], timeout=200)
        v = View(t)
        dump_sip(t, v)
    b_id = t.lab.mcvideo_id('probe-b')
    inv_b = v.invite_to(b_id)
    b183 = next((m for m in responses(v, inv_b) if code(m) == 183), None)
    b200 = next((m for m in responses(v, inv_b) if code(m) == 200), None)
    lres = responses(v, v.link_invite(tgi))
    l200 = next((m for m in lres if code(m) == 200), None)
    l183 = next((m for m in lres if code(m) == 183), None)
    early = l200 is not None and b200 is not None and l200['time'] < b200['time'] - 0.5
    t.check('probe-b answers 183 with P-Answer-State: Unconfirmed, then 200 after 3 s',
            'with media buffering: a 200 (OK) to the controlling function at once; without it (the condition of the '
            'paragraph): the 183 of the first 18x and the 200 (OK) after the client\'s 200',
            RV('9.2.1.5.2.2/p4/1)', '9.2.1.5.2.2/p4/2)', '9.2.1.5.2.2/p4/3)', '9.2.1.5.2.2/p4/4)'),
            'pass' if early else ('na' if l200 is not None and b200 is not None else 'fail'),
            'a 200 (OK) on the link before probe-b\'s 200 (media buffering supported)',
            f'183 {l183["time"] if l183 else None}, 200 {l200["time"] if l200 else None}, probe-b 183 '
            f'{b183["time"] if b183 else None} 200 {b200["time"] if b200 else None}',
            '' if early else 'mcvideo-south does not buffer media (the paragraph applies "if [it] supports media '
            'buffering"): it treats the Unconfirmed 183 as any 18x')


# ------------------------------------------------------------------------------
@case('MV.ncg.4', 'Every invited client refuses: the non-controlling function acknowledges each refusal and refuses '
                  'the controlling function\'s INVITE with the highest prioritised cached response (RFC 3261)')
def _(t):
    if wrong_lab(t, False):
        return
    setup(t)
    with Temporary(t, 'temp-new') as tgi:
        r = t.run(uas={'A': dict(user='probe-a', affiliate=[gid(t, 'north'), tgi]), 'B': dict(user='probe-b'),
                       'C': dict(user='probe-c')}, steps=south_affiliation(t) + [
            S.rules('B', dict(method='INVITE', status=486, provisional=[180])),
            S.rules('C', dict(method='INVITE', status=603, delay=1)),
            S.group_call('call', tgi, info_extra=assoc(t)),
            S.wait(6),
        ], timeout=200)
        v = View(t)
        dump_sip(t, v)
    b_id, c_id = t.lab.mcvideo_id('probe-b'), t.lab.mcvideo_id('probe-c')
    inv_b, inv_c = v.invite_to(b_id), v.invite_to(c_id)
    acks = {u: [m for m in in_call(v, inv, 'ACK', 'mcvideo-south')] for u, inv in (('B', inv_b), ('C', inv_c))}
    t.check('probe-b refuses 486 (after a 180), probe-c 603', 'each refusal is acknowledged with an ACK',
            RV('9.2.1.5.1/p5/1)'), all(acks.values()), 'ACK to both', {u: len(x) for u, x in acks.items()})
    lres = responses(v, v.link_invite(tgi))
    final = next((m for m in lres if code(m) and code(m) >= 300), None)
    ok = next((m for m in lres if code(m) == 200), None)
    step = 'the non-controlling function answers the controlling function'
    t.check(step, 'a reject response (no 200) to the controlling function, sent once every invited client refused',
            RV('9.2.1.5.2.2/p7/1)', '9.2.1.5.2.2/p7/3)'), final is not None and ok is None, 'a 3xx-6xx',
            [code(m) for m in lres], '' if final else 'src/server/non_controlling.cpp non_controlling_invite: the '
            'link waits in complete_setup like an originator; see the failing actual for what it gets instead')
    t.check(step, 'the response is the highest prioritised of the cached refusals (RFC 3261 16.7: a 6xx first): 603',
            RV('9.2.1.5.2.2/p7/2)', '9.2.1.5.1/p5/3)'), code(final) == 603, 603, code(final))
    t.check(step, 'the cached provisional response of probe-b (180) is not forwarded after its refusal',
            RV('9.2.1.5.1/p5/2)'), not [m for m in lres if code(m) == 180], 'no 180 on the link',
            [code(m) for m in lres])


# ------------------------------------------------------------------------------
@case('MV.ncg.5', 'A member of south calls the temporary group through the non-controlling function (TS 24.281 '
                  'clause 9.2.1.5.5): its refusal of a user not affiliated to south, the INVITE to the '
                  'controlling function, the answer to the client, the other members invited')
def _(t):
    if wrong_lab(t, False):
        return
    setup(t)
    south = gid(t, 'south')
    assoc_south = f'<associated-group-id>{south}</associated-group-id>'
    # client-c (a real client) answers for south, probe-c refuses
    t.client('client-c', f'mcvideo-affiliate {south}')
    time.sleep(1.5)
    with Temporary(t, 'temp-new') as tgi:
        r = t.run(uas={'A': dict(user='probe-a', affiliate=[gid(t, 'north'), tgi]), 'B': dict(user='probe-b'),
                       'C': dict(user='probe-c')}, steps=[
            S.subscribe('b-own', 'presence', 'sip:mcvideo@mcx.test', ua='B'),
            aff_publish('b-aff', 'B', [south, tgi], f'ncg5-b-{int(time.time())}'),
            S.subscribe('c-own', 'presence', 'sip:mcvideo@mcx.test', ua='C'),
            aff_publish('c-aff', 'C', [tgi], f'ncg5-c-{int(time.time())}'),
            S.wait(1.5),
            # probe-c, not affiliated to south
            S.group_call('c-noaff', tgi, ua='C', info_extra=assoc_south),
            aff_publish('c-aff2', 'C', [south, tgi], f'ncg5-c2-{int(time.time())}'),
            S.rules('C', dict(method='INVITE', status=486)),
            S.wait(0.5),
            S.wait(1.5),
            S.group_call('bcall', tgi, ua='B', info_extra=assoc_south),
            S.wait(3),
            S.bye('b-bye', 'bcall', ua='B'),
            S.wait(2),
        ], timeout=200)
        v = View(t)
        dump_sip(t, v)
    a_id, b_id, c_id = (t.lab.mcvideo_id(u) for u in ('probe-a', 'probe-b', 'probe-c'))
    south_psi = psi(t, SOUTH_SERVER)
    real_clients_off(t)

    def at_south(step):
        sent = r.sent(step)
        cid = sent.get('call_id') if sent else None
        # the participating function's INVITE to mcvideo-south for this call: the user and the request
        found = [m for m in v.requests('INVITE') if 'mcvideo-server' in header(m, 'via')
                 and info_elements(m).get('mcvideo-request-uri') == tgi
                 and sent and abs(m['time'] - sent['time']) < 2 and m['time'] >= sent['time'] - 0.05]
        return found[0] if found else None

    def answer_at_south(m):
        return next((x for x in responses(v, m) if code(x) and code(x) >= 200), None)

    step = 'probe-c, not affiliated to south, calls the temporary group from south'
    m = at_south('c-noaff')
    ans = answer_at_south(m)
    w = mc_warnings(r.final('c-noaff')) if r.final('c-noaff') else []
    t.check(step, 'mcvideo-south refuses 403 with warning 120 (not affiliated, no emergency indication)',
            RV('9.2.1.5.5/p1/8)', '9.2.1.5.5/p1/8)*1', '9.2.1.5.5/p1/8)a)', '9.2.1.5.5/p1/8)b)'),
            r.status('c-noaff') == 403 and any(c == 120 for c, _ in w) and code(ans) == 403,
            '403, warning 120, from mcvideo-south', f'{r.status("c-noaff")} {w}; at mcvideo-south {code(ans)}')

    step = 'probe-b, a member of south affiliated to it, calls the temporary group from south'
    inv_up = next((x for x in from_south(v, 'INVITE') if info_elements(x).get('mcvideo-request-uri') == tgi
                   and info_elements(x).get('mcvideo-calling-user-id') == b_id), None)
    up_ans = [code(x) for x in responses(v, inv_up)]
    ui = info_elements(inv_up)
    t.check(step, 'mcvideo-south sends an INVITE of clause 6.3.4.1.4 to the controlling function: isfocus, '
            '<mcvideo-request-uri> the temporary group, <mcvideo-calling-group-id> south, the calling user',
            RV('9.2.1.5.5/p1/9)', '9.2.1.5.5/p1/10)'), inv_up is not None and 'isfocus' in header(inv_up, 'contact')
            and ui.get('mcvideo-calling-group-id') == south and 200 in up_ans,
            'INVITE to mcvideo-server answered 200', f'{ui}; answers {up_ans}')
    t.check(step, 'the user\'s group document and the checks of clause 6.3.5.2 for <associated-group-id> south pass',
            RV('9.2.1.5.5/p1/4)'), inv_up is not None, 'the call goes on', r.status('bcall'))
    ack = in_call(v, inv_up, 'ACK', 'mcvideo-south')
    t.check(step, 'the controlling function\'s 200 (OK) is acknowledged', RV('9.2.1.5.5/p2/1)'), bool(ack), 'ACK',
            len(ack))
    b_in = [x for x in v.requests('INVITE') if 'mcvideo-server' in header(x, 'via')
            and info_elements(x).get('mcvideo-calling-user-id') == b_id and info_elements(x).get('mcvideo-request-uri') == tgi]
    b_ok = next((x for x in responses(v, b_in[-1]) if code(x) == 200), None) if b_in else None
    t.check(step, 'probe-b gets a 200 (OK) with an SDP answer', RV('9.2.1.5.5/p2/2)', '9.2.1.5.5/p2/2)a)'),
            r.status('bcall') == 200 and b_ok is not None and bool(sdp_media(part(b_ok, SDP))), '200 with SDP',
            f'{r.status("bcall")}; at mcvideo-south {b_ok is not None}')
    # TS 24.281 9.2.1.5.5 p1 5): the content of probe-b's INVITE is cached until the controlling function answers
    # (p2 2)): the 200 (OK) comes after the link's 200 (OK) and its SDP answers probe-b's offer, m-line by m-line.
    up_ok = next((x for x in responses(v, inv_up) if code(x) == 200), None) if inv_up else None
    offer = sdp_media(part(b_in[-1], SDP)) if b_in else []
    answer = sdp_media(part(b_ok, SDP)) if b_ok else []
    answers_offer = bool(offer) and [m['media'] for m in answer] == [m['media'] for m in offer] and all(
        a['port'] == 0 or set(a['formats']) <= set(o['formats']) for a, o in zip(answer, offer))
    t.check(step, 'mcvideo-south kept probe-b\'s INVITE: after the controlling function\'s 200 (OK) it answers probe-b '
            'with an SDP answer to that INVITE\'s offer', 'req 24.281:9.2.1.5.5/p1/5)',
            up_ok is not None and b_ok is not None and b_ok['time'] >= up_ok['time'] and answers_offer,
            '200 (OK) to probe-b after the link\'s 200 (OK), its m-lines those of the offer',
            f'link 200 at {up_ok["time"] if up_ok else None}, 200 to probe-b at {b_ok["time"] if b_ok else None}; '
            f'offer {[(m["media"], m["formats"]) for m in offer]}; answer {[(m["media"], m["formats"]) for m in answer]}')
    t.check(step, 'its P-Asserted-Identity the PSI of mcvideo-south', RV('9.2.1.5.5/p2/2)b)'),
            b_ok is not None and (header(b_ok, 'p-asserted-identity') or '').strip('<>') == south_psi, south_psi,
            header(b_ok, 'p-asserted-identity') if b_ok else None,
            'both MCVideo servers of the lab have the PSI sip:mcvideo@mcx.test')
    bw = [c for c, _ in mc_warnings(r.final('bcall'))] if r.final('bcall') else []
    sw = [c for c, _, _ in warnings(b_ok)] if b_ok else []
    t.check(step, 'warning 148 (group is regrouped)', RV('9.2.1.5.5/p2/2)c)'), 148 in bw or 148 in [
        int(x) if str(x).isdigit() else x for x in sw], '148', f'at probe-b {bw}; at mcvideo-south {sw}')
    inv_c = v.invite_to(c_id)
    t.check(step, 'the other members of south are determined and invited (clause 9.2.1.5.1): probe-c',
            RV('9.2.1.5.5/p2/4)', '9.2.1.5.5/p2/5)'), inv_c is not None and info_elements(inv_c).get(
                'mcvideo-calling-group-id') == tgi, 'INVITE to probe-c', inv_c is not None)
    c_ack = in_call(v, inv_c, 'ACK', 'mcvideo-south')
    t.check(step, 'probe-c\'s refusal (486) is handled per TS 24.229: acknowledged, the call goes on',
            RV('9.2.1.5.5/p4'), bool(c_ack) and r.status('bcall') == 200, 'ACK to the 486', len(c_ack))
    cc_id = t.lab.mcvideo_id('client-c')
    inv_cc = v.invite_to(cc_id)
    cc_ok = next((x for x in responses(v, inv_cc) if code(x) == 200), None)
    cc_ack = in_call(v, inv_cc, 'ACK', 'mcvideo-south')
    to_cc = v.sent_to(v.port(cc_ok, 'application')) if cc_ok and v.port(cc_ok, 'application') else []
    t.check(step, 'client-c\'s 200 (OK) is acknowledged and its leg gets transmission control', RV('9.2.1.5.5/p5/1)'),
            cc_ok is not None and bool(cc_ack) and bool(to_cc), 'ACK, control to client-c',
            f'200 {cc_ok is not None}, ACK {len(cc_ack)}, control {sorted({e["msg"].name for e in to_cc})}')
    lport = v.port(inv_up, 'application')
    from_ctl = v.received_from(lport) if lport else []
    to_b = v.sent_to(v.port(b_ok, 'application')) if b_ok and v.port(b_ok, 'application') else []
    t.check(step, 'mcvideo-south acts as the non-controlling function on the media plane (TS 24.581 clause 6.5): '
            'transmission control from the controlling function relayed to probe-b',
            RV('9.2.1.5.5/p2/3)', '9.2.1.5.5/p5/2)'), bool(from_ctl) and bool(to_b),
            'control on the link and to probe-b', (sorted({e['msg'].name for e in from_ctl}),
                                                   sorted({e['msg'].name for e in to_b})))
    a_inv = r.incoming(ua='A', method='INVITE')
    back = [x for x in v.requests('INVITE') if 'mcvideo-server' in header(x, 'via')
            and info_elements(x).get('mcvideo-request-uri') == south and info_elements(x).get('mcvideo-calling-group-id') == tgi]
    t.check(step, 'the controlling function invites the constituent groups but the calling one: north\'s members '
            'directly (probe-a), no INVITE back to south\'s non-controlling function', RV('9.2.1.4.2/p2/13)f)i)'),
            bool(a_inv) and not back, 'probe-a invited, no INVITE for south from mcvideo-server',
            f'probe-a INVITEs {len(a_inv)}, to south {len(back)}',
            'the lab has no third server: the INVITE to another non-controlling function is the code path of '
            'MV.ncg.1 (invite_non_controlling, which skips a group with a leg: the calling one)')


# ------------------------------------------------------------------------------
@case('MV.ncg.6', 'A call of south joined to a temporary group session while probe-b transmits and has subscribed '
                  'to the conference event package, then split again: the 200 to the controlling function, the SIP '
                  'INFO with the transmitter, the conference subscription to the controlling function, the split')
def _(t):
    # either lab: south's policy of lab-j-pol (probe-c required, probe-b the initiator and subscriber) fits
    from mcv_cases_nc import Regroup
    setup(t)
    south = gid(t, 'south')
    name = 'temp-merge'
    tgi = gid(t, name)
    rg = Regroup(t, name, 8, t.lab.mcvideo_id('probe-b'))
    rg.start()
    b = lambda n, msg, fields=(): S.tc(n, 'bcall', msg, list(fields), ua='B')
    b_rtp = lambda n: S.rtp('bcall', ua='B', count=50, ssrc='granted', name=n)
    steps = south_affiliation(t) + [
        S.group_call('bcall', south, ua='B'),
        S.expect('c-inv', 'INVITE', ua='C', timeout=10),
        S.wait(1),
        sub_conf('b-sub', 'B', '{{target:bcall}}', south),
        b('b-req', 'Transmission Request', [('Transmission Priority', 1)]),
        S.tc_wait('b-granted', 'bcall', 'Transmission Granted', ua='B', timeout=4),
    ] + [b_rtp(f'b-pre-{k}') for k in range(4)] + [
        aff_publish('a-aff', 'A', [gid(t, 'north'), tgi], f'ncg6-a-{int(time.time())}'), S.wait(1),
        S.group_call('call', tgi, info_extra=assoc(t)),
    ] + [b_rtp(f'b-merge-{k}') for k in range(2)] + [
        S.tc('c-req', 'c-inv', 'Transmission Request', [('Transmission Priority', 1)], ua='C'),
        S.wait(1),
    ] + [b_rtp(f'b-merge-{k}') for k in range(2, 8)] + [
        S.tc('b-rel', 'bcall', 'Transmission Release', ua='B'),
        S.wait(1.5),
        S.bye('b-bye', 'bcall', ua='B', optional=True),
        S.wait(1),
    ]
    try:
        r = t.run(uas={'A': dict(user='probe-a', affiliate=[gid(t, 'north')]), 'B': dict(user='probe-b'),
                       'C': dict(user='probe-c')}, steps=steps, timeout=400)
    finally:
        rg.join(40)
        if formed(t, tgi):
            xcap(t, f'temporary-delete {name}')
    v = View(t)
    dump_sip(t, v)
    b_id = t.lab.mcvideo_id('probe-b')
    south_psi = psi(t, SOUTH_SERVER)
    link = v.link_invite(tgi)
    lres = responses(v, link)
    l200 = next((m for m in lres if code(m) == 200), None)
    t.check('setup', 'the call of south is joined and split again', 'TS 24.281 9.2.1.5.2.3',
            link is not None and l200 is not None and not rg.error, 'joined (200 on the link)',
            f'link {link is not None}, 200 {l200 is not None}, {rg.error}')
    step = 'the controlling function\'s INVITE meets the ongoing call of south (TS 24.281 clause 9.2.1.5.2.3)'
    t.check(step, 'answered 200 (OK) at once (no client invited again): Contact with the mcvideo feature tags and '
            'isfocus, mcvideo-south\'s PSI asserted', RV('9.2.1.5.2.3/p1/6)', '9.2.1.5.2.3/p1/8)'),
            l200 is not None and not [m for m in lres if code(m) == 183] and 'isfocus' in header(l200, 'contact')
            and (header(l200, 'p-asserted-identity') or '').strip('<>') == south_psi,
            '200 with those header fields', f'{[code(m) for m in lres]}; Contact {header(l200, "contact") if l200 else None}')
    lm = sorted(x['media'] for x in sdp_media(part(l200, SDP))) if l200 else []
    om = sorted(x['media'] for x in sdp_media(part(link, SDP))) if link else []
    t.check(step, 'the 200 (OK) has an SDP answer to the controlling function\'s offer (clause 6.3.4.2.1)',
            RV('9.2.1.5.2.3/p1/7)'), bool(lm) and lm == om, om, lm)
    info = [m for m in in_call(v, link, 'INFO', 'mcvideo-south')]
    i0 = info[0] if info else None
    ack = in_call(v, link, 'ACK', 'mcvideo-server')
    body = (i0.get('body') or '') if i0 else ''
    t.check('after the ACK', 'a SIP INFO of clause 6.3.4.1.3 reports the current transmitter probe-b: Info-Package '
            'g.3gpp.mcvideo-transmission-request, the user in the body', RV('9.2.1.5.2.3/p2/1)a)', '9.2.1.5.2.3/p2/1)b)'),
            i0 is not None and bool(ack) and i0['time'] >= ack[0]['time'] - 0.01 and b_id in body
            and 'g.3gpp.mcvideo-transmission-request' in (header(i0, 'info-package') or ''),
            'INFO after the ACK naming probe-b', f'{len(info)} INFO; ACK {len(ack)}; Info-Package '
            f'{header(i0, "info-package") if i0 else None}; {b_id in body}')
    up = [m for m in from_south(v, 'SUBSCRIBE') if header(m, 'event') == 'conference'
          and info_elements(m).get('mcvideo-request-uri') == tgi]
    t.check('after the ACK', 'probe-b subscribed before the join: mcvideo-south subscribes to the controlling '
            'function\'s conference event package', RV('9.2.1.5.2.3/p1/9)', '9.2.1.5.2.3/p2/3)'),
            r.status('b-sub') == 200 and bool(up) and up[0]['time'] >= (l200 or {}).get('time', 1e12) - 0.01,
            'a SUBSCRIBE after the 200 (OK)', f'b-sub {r.status("b-sub")}; {len(up)} SUBSCRIBE')
    link_contact = re.search(r'<([^>]+)>', header(link, 'contact') if link else '')
    u_ok = next((m for m in responses(v, up[0]) if code(m) and 200 <= code(m) < 300), None) if up else None
    t.check('after the ACK', 'the SUBSCRIBE goes to the session identity cached from the Contact of the controlling '
            'function\'s INVITE and is accepted', RV('9.2.1.5.2.3/p1/4)'), bool(up) and link_contact is not None
            and up[0]['line'].split()[1] == link_contact[1] and u_ok is not None,
            link_contact[1] if link_contact else 'the INVITE\'s Contact',
            f'{up[0]["line"].split()[1] if up else None}, answered {code(u_ok) if u_ok else None}')
    c_reqs = r.tc(ua='C', direction='out', msg='Transmission Request')
    c_t = c_reqs[0]['t'] if c_reqs else None
    ups = [e for e in v.sent_to(v.link_port(tgi), 'Transmission Request', after=c_t - 0.1)
           if fields_of(e).get('User ID') == t.lab.mcvideo_id('probe-c')] if c_t else []
    t.check('after the ACK', 'the switch to the non-controlling mode is finalised (TS 24.581 clause 6.3.5.3): '
            'probe-c\'s request goes to the controlling function', RV('9.2.1.5.2.3/p2/2)'), bool(ups),
            'its Transmission Request on the link', f'{len(ups)} (request at {c_t}, link 200 at '
            f'{l200["time"] if l200 else None}, BYE at {[m["time"] for m in in_call(v, link, "BYE")]})')
    step = 'the temporary group is torn down: the controlling function\'s BYE (TS 24.281 clause 9.2.1.5.2.4)'
    lbye = in_call(v, link, 'BYE', 'mcvideo-server')
    lbye_ok = [code(m) for m in responses(v, lbye[0])] if lbye else []
    t.check(step, 'the BYE is answered 200 (OK)', RV('9.2.1.5.2.4/p1/2)'), 200 in lbye_ok, 200,
            f'{len(lbye)} BYE {lbye_ok}')
    kept = lbye and not [m for m in from_south(v, 'BYE') if m['time'] >= lbye[0]['time'] and m['time'] <=
                         lbye[0]['time'] + 1 and header(m, 'call-id') != header(link, 'call-id')]
    t.check(step, 'the call of south is kept (release policy) and its transmission control is mcvideo-south\'s own '
            'again (TS 24.581 clause 6.3.5): nothing more on the link, the call goes on',
            RV('9.2.1.5.2.4/p1/1)'), bool(kept) and not v.sent_to(v.link_port(tgi), after=lbye[0]['time'] + 0.1)
            if lbye else False, 'no BYE to the clients, no control on the link after the split',
            f'kept {bool(kept)}', 'MV.nc.5/6 check the transmission control after the split in detail')
    b_notes = notifies(r, 'B', 'b-sub')
    after = [m for m in b_notes if lbye and m['time'] >= lbye[0]['time']]
    a_id = t.lab.mcvideo_id('probe-a')
    t.check(step, 'probe-b (subscribed) gets a NOTIFY after the split, without the participants of the temporary '
            'group session', RV('9.2.1.5.2.4/p1/3)'), bool(after) and a_id not in conf_users(after[-1]),
            'a NOTIFY without probe-a', [conf_users(m) for m in after])


# ------------------------------------------------------------------------------
@case('MV.ncg.7', 'Late call entry and rejoin at the non-controlling function: a member of south affiliating during '
                  'the temporary group session is invited; a client re-joining at the session identity gets '
                  'mcvideo-south\'s session identity; the subscribers are notified')
def _(t):
    if wrong_lab(t, False):
        return
    setup(t)
    south = gid(t, 'south')
    with Temporary(t, 'temp-new') as tgi:
        r = t.run(uas={'A': dict(user='probe-a', affiliate=[gid(t, 'north'), tgi]), 'B': dict(user='probe-b'),
                       'C': dict(user='probe-c')}, steps=south_affiliation(t, ('B',)) + [
            S.group_call('call', tgi, info_extra=assoc(t)),
            S.expect('b-inv', 'INVITE', ua='B', timeout=10),
            S.wait(1),
            sub_conf('b-sub', 'B', '{{target:b-inv}}', south),
            S.wait(1),
        ] + south_affiliation(t, ('C',)) + [
            S.expect('c-inv', 'INVITE', ua='C', timeout=10),
            S.wait(1.5),
            S.bye('c-bye', 'c-inv', ua='C'),
            S.wait(1.5),
            # the client re-joins naming the group of its session: the temporary group it was invited with
            S.invite('c-rejoin', S.info('prearranged', tgi), ua='C', uri='{{target:c-inv}}'),
            S.wait(2),
            S.bye('c-bye2', 'c-rejoin', ua='C', optional=True),
            S.wait(1),
            # ... or the constituent group
            S.invite('c-rejoin2', S.info('prearranged', south), ua='C', uri='{{target:c-inv}}'),
            S.wait(2),
            S.bye('a-bye', 'call'),
            S.wait(2),
        ], timeout=200)
        v = View(t)
        dump_sip(t, v)
    c_id = t.lab.mcvideo_id('probe-c')
    aff = r.final('c-aff')
    inv_c = r.received('c-inv')
    t.check('probe-c affiliates to south during the session', 'mcvideo-south invites it to the ongoing call (late '
            'call entry, clause 9.2.1.5.1)', RV('9.2.1.5.3.2/p1'), inv_c is not None and aff is not None
            and inv_c['time'] > aff['time'], 'an INVITE to probe-c after its PUBLISH',
            f'PUBLISH {aff["time"] if aff else None}, INVITE {inv_c["time"] if inv_c else None}')
    ok = r.final('c-rejoin') if r.status('c-rejoin') == 200 else r.final('c-rejoin2')
    nc_uri = None
    m = v.invite_to(c_id)
    contact = re.search(r'<([^>]+)>', header(m, 'contact') if m else '')
    nc_uri = contact[1] if contact else None
    got = re.search(r'<([^>]+)>', header(ok, 'contact') if ok else '')
    link = v.link_invite(tgi)
    ctl = re.search(r'<([^>]+)>', header(link, 'contact') if link else '')
    step = 'probe-c leaves and re-joins with an INVITE to the session identity (TS 24.281 clause 9.2.1.5.3.1)'
    t.check(step, 'the 200 (OK) has mcvideo-south\'s own session identity in its Contact, not the controlling '
            'function\'s', RV('9.2.1.5.3.1/p1/1)'), 200 in (r.status('c-rejoin'), r.status('c-rejoin2')) and got is not None
            and got[1] == nc_uri and (ctl is None or got[1] != ctl[1]), nc_uri,
            f'naming the temporary group {r.status("c-rejoin")} '
            f'{mc_warnings(r.final("c-rejoin")) if r.final("c-rejoin") else ""}, naming south {r.status("c-rejoin2")} '
            f'{mc_warnings(r.final("c-rejoin2")) if r.final("c-rejoin2") else ""}; '
            f'Contact {got[1] if got else None} (controlling {ctl[1] if ctl else None})',
            '' if got else 'src/server/sip_dispatch.cpp:2001 (the group checks of a call: is_regrouped -> 403 warning '
            '148) refuse the INVITE to the non-controlling function\'s own session identity')
    b_notes = notifies(r, 'B', 'b-sub')
    after = [n for n in b_notes if ok and n['time'] >= ok['time'] - 0.05 and c_id in conf_users(n)]
    t.check(step, 'probe-b (subscribed) is notified of the re-joined probe-c by mcvideo-south (clause 9.2.3.5.2)',
            RV('9.2.1.5.3.1/p1/2)'), bool(after), 'a NOTIFY naming probe-c after the re-join',
            f'{len(b_notes)} NOTIFY, {len(after)} after')


# ------------------------------------------------------------------------------
@case('MV.ncg.8', 'An emergency call on the temporary group: the Resource-Priority of the controlling function\'s '
                  'INVITE is taken by the non-controlling function (its invitations carry it)')
def _(t):
    if wrong_lab(t, True):
        return
    setup(t)
    with Temporary(t, 'temp-new') as tgi:
        r = t.run(uas={'A': dict(user='probe-a', affiliate=[gid(t, 'north'), tgi]), 'B': dict(user='probe-b'),
                       'C': dict(user='probe-c')}, steps=south_affiliation(t) + [
            S.group_call('call', tgi, info_extra=assoc(t) + '<emergency-ind><mcvideoBoolean>true</mcvideoBoolean>'
                         '</emergency-ind><alert-ind><mcvideoBoolean>false</mcvideoBoolean></alert-ind>',
                         headers={'Resource-Priority': 'mcpttp.15'}),
            S.expect('b-inv', 'INVITE', ua='B', timeout=10),
            S.wait(2),
            S.bye('a-bye', 'call'),
            S.wait(2),
        ], timeout=200)
        v = View(t)
        dump_sip(t, v)
    link = v.link_invite(tgi)
    inv_b = v.invite_to(t.lab.mcvideo_id('probe-b'))
    rp_in = header(link, 'resource-priority') if link else None
    rp_out = header(inv_b, 'resource-priority') if inv_b else None
    t.check('probe-a makes an emergency call on the temporary group', 'mcvideo-south checks the Resource-Priority of '
            'the controlling function\'s INVITE and applies it (its INVITE to probe-b carries the same)',
            RV('9.2.1.5.2.2/p1/8)'), bool(rp_in) and rp_out == rp_in, rp_in, f'received {rp_in}, sent {rp_out}; '
            f'call {r.status("call")}')


# ------------------------------------------------------------------------------
@case('MV.ncg.9', 'A broadcast group call on the temporary group: a client\'s subscription to the conference event '
                  'package at the non-controlling function is refused 480 with warning 105')
def _(t):
    if wrong_lab(t, False):
        return
    setup(t)
    south = gid(t, 'south')
    with Temporary(t, 'temp-new') as tgi:
        r = t.run(uas={'A': dict(user='probe-a', affiliate=[gid(t, 'north'), tgi]), 'B': dict(user='probe-b'),
                       'C': dict(user='probe-c')}, steps=south_affiliation(t) + [
            S.group_call('call', tgi, info_extra=assoc(t) + '<broadcast-ind>true</broadcast-ind>'),
            S.expect('b-inv', 'INVITE', ua='B', timeout=10),
            S.wait(1),
            sub_conf('a-sub', 'A', '{{target:call}}', tgi),
            sub_conf('b-sub', 'B', '{{target:b-inv}}', south),
            S.wait(1),
            S.bye('a-bye', 'call'),
            S.wait(2),
        ], timeout=200)
        v = View(t)
        dump_sip(t, v)
    link = v.link_invite(tgi)
    li = info_elements(link)
    w = mc_warnings(r.final('b-sub')) if r.final('b-sub') else []
    t.check('probe-a makes a broadcast group call on the temporary group', 'plumbing: the call is set up and the '
            'controlling function refuses its own participant\'s subscription (480/105)', 'TS 24.281 9.2.3.4.1',
            r.status('call') == 200 and r.status('a-sub') == 480, '200; a-sub 480',
            f'{r.status("call")}; a-sub {r.status("a-sub")} {mc_warnings(r.final("a-sub")) if r.final("a-sub") else ""}; '
            f'link <broadcast-ind> {li.get("broadcast-ind")}')
    t.check('probe-b (south) subscribes at mcvideo-south', 'refused 480 (Temporarily Unavailable) with warning 105',
            RV('9.2.3.5.1/p3/1)', '9.2.3.5.1/p3/2)'), r.status('b-sub') == 480 and any(c == 105 for c, _ in w),
            '480, 105', f'{r.status("b-sub")} {w}',
            '' if r.status('b-sub') == 480 else 'src/server/non_controlling.cpp invite_non_controlling: the INVITE '
            'to the non-controlling function carries no <broadcast-ind> (McpttInfo.broadcast not set), and '
            'non_controlling_invite sets no Session::broadcast; sip_dispatch.cpp conference_subscribe refuses only a '
            'broadcast session')


# ------------------------------------------------------------------------------
@case('MV.ncg.10', 'The controlling function ends its subscriptions to the non-controlling functions when no '
                   'subscription to the conference event package is left: ended in its dialog, or run out')
def _(t):
    if wrong_lab(t, False):
        return
    setup(t)
    from mcv_cases_calls import in_background
    with Temporary(t, 'temp-new') as tgi:
        join = in_background(t, uas={'A': dict(user='probe-a', affiliate=[gid(t, 'north'), tgi]),
                                     'B': dict(user='probe-b'), 'C': dict(user='probe-c')},
                             steps=south_affiliation(t) + [
            S.group_call('call', tgi, info_extra=assoc(t)),
            S.expect('b-inv', 'INVITE', ua='B', timeout=10),
            S.wait(7),
            sub_conf('a-sub', 'A', '{{target:call}}', tgi),
            S.wait(2),
            S.request('a-unsub', 'SUBSCRIBE', dialog='a-sub', headers={'Event': 'conference', 'Expires': '0'}),
            S.wait(2),
            # a subscription of 6 s that is not refreshed: it runs out (the controlling function checks every 2 s)
            sub_conf('a-sub2', 'A', '{{target:call}}', tgi, expires='6'),
            S.wait(12),
            S.bye('a-bye', 'call'),
            S.wait(2),
        ], timeout=200)
        # the real clients of north (client-a, client-b) leave the call once it is set up: their own conference
        # subscriptions would remain (and keep the controlling function's subscriptions)
        until(lambda: bool(call_on(t, 'mcvideo-server', tgi)), 40)
        time.sleep(2)
        for role in ('client-a', 'client-b'):
            t.client(role, 'mcvideo-hangup')
        r = join()
        v = View(t)
        dump_sip(t, v)
    south = gid(t, 'south')
    ups = [m for m in v.requests('SUBSCRIBE') if 'mcvideo-server' in header(m, 'via')
           and header(m, 'event') == 'conference' and not info_elements(m).get('mcvideo-calling-user-id')]
    initial = [m for m in ups if ';tag=' not in (header(m, 'to') or '')]
    ending = [m for m in ups if header(m, 'expires') == '0']

    def ended(sub):
        return next((m for m in ending if header(m, 'call-id') == header(sub, 'call-id')), None) if sub else None

    # The downstream SUBSCRIBE each of probe-a's subscriptions brings is the first one sent after probe-a's own
    # SUBSCRIBE (by time: the real clients' subscriptions, made before they leave, may bring earlier ones).
    def after(step):
        m = r.sent(step)
        return next((s for s in initial if s['time'] >= m['time'] - 0.5), None) if m else None

    first = after('a-sub')
    second = after('a-sub2')
    t.check('probe-a subscribes at the controlling function, then ends its subscription (Expires 0)',
            'the SUBSCRIBE that ends the only subscription is answered 200 (OK), and the controlling function '
            'terminates its subscription to mcvideo-south (a SUBSCRIBE with Expires 0 in its dialog)',
            RV('9.2.3.4.4/p1/2)'), r.status('a-unsub') == 200 and first is not None and ended(first) is not None
            and info_elements(first).get('mcvideo-request-uri') == south,
            'a-unsub 200; SUBSCRIBE Expires 0 in the dialog of the first SUBSCRIBE to mcvideo-south',
            f'a-sub {r.status("a-sub")}, a-unsub {r.status("a-unsub")}; {len(initial)} initial SUBSCRIBE, '
            f'{len(ending)} with Expires 0')
    late = ended(second)
    a2 = r.final('a-sub2')
    t.check('probe-a subscribes again for 6 s and does not refresh it',
            'the subscription runs out: the controlling function terminates its new subscription to mcvideo-south',
            RV('9.2.3.4.4/p2'), r.status('a-sub2') == 200 and second is not None and late is not None
            and a2 is not None and late['time'] >= second['time'] + 5, 'SUBSCRIBE Expires 0 about 6 s later',
            f'a-sub2 {r.status("a-sub2")}; second SUBSCRIBE {second["time"] if second else None}, its end '
            f'{late["time"] if late else None}')


# ------------------------------------------------------------------------------
@case('MV.ncg.11', 'A client refuses after a provisional response with a Warning: the non-controlling function '
                   'removes that cached response, its Warning does not reach the 200 (OK) to the controlling function')
def _(t):
    if wrong_lab(t, False):
        return
    setup(t)
    # probe-b and probe-n answer manually (their am-settings): mcvideo-server, their participating function, then
    # sends no 183 of its own (TS 24.281 6.3.2.2.5.2, automatic commencement only), so the client's 183 is the first
    # provisional response mcvideo-south gets on the leg (its SIP layer reports only the first one to the call).
    b_warn = '399 probe-b "199 ncg11-refused-client-183"'
    n_warn = '399 probe-n "199 ncg11-accepting-client-183"'
    c_warn = '399 probe-c "199 ncg11-client-200"'
    with Temporary(t, 'temp-new') as tgi:
        r = t.run(uas={'A': dict(user='probe-a', affiliate=[gid(t, 'north'), tgi]),
                       'B': dict(user='probe-b', answer_mode='manual'), 'C': dict(user='probe-c'),
                       'N': dict(user='probe-n', answer_mode='manual')},
                  steps=south_affiliation(t, ('B', 'C', 'N')) + [
            # probe-b: a 183 with a Warning, then 486 after 1 s; probe-n (the control): a 183 with a Warning, then
            # 200 after 3 s; probe-c: 200 after 2 s, with a Warning (the cached 200 (OK), TS 24.281 9.2.1.5.1 p4 1);
            # before probe-n's 200, so that it is in the cache whichever 200 (OK) completes the setup).
            S.rules('B', dict(method='INVITE', status=486, delay=1,
                              provisional=[dict(status=183, headers={'Warning': b_warn})])),
            S.rules('N', dict(method='INVITE', delay=3, provisional=[dict(status=183, headers={'Warning': n_warn})])),
            S.rules('C', dict(method='INVITE', delay=2, warning=c_warn)),
            S.group_call('call', tgi, info_extra=assoc(t)),
            S.expect('b-inv', 'INVITE', ua='B', timeout=10),
            S.expect('n-inv', 'INVITE', ua='N', timeout=10),
            S.wait(4),
            S.bye('a-bye', 'call'),
            S.wait(2),
        ], timeout=200)
        v = View(t)
        dump_sip(t, v)
    b_id, n_id = t.lab.mcvideo_id('probe-b'), t.lab.mcvideo_id('probe-n')
    c_id = t.lab.mcvideo_id('probe-c')
    bres, nres = responses(v, v.invite_to(b_id)), responses(v, v.invite_to(n_id))

    def first_18x(res):
        return next((m for m in res if code(m) and 100 < code(m) < 200), None)

    b18, n18 = first_18x(bres), first_18x(nres)
    b486 = next((m for m in bres if code(m) == 486), None)
    n200 = next((m for m in nres if code(m) == 200), None)
    lres = responses(v, v.link_invite(tgi))
    l200 = next((m for m in lres if code(m) == 200), None)
    lw = headers(l200, 'warning') if l200 else []
    b_first = b18 is not None and any('ncg11-refused-client-183' in w for w in headers(b18, 'warning'))
    n_first = n18 is not None and any('ncg11-accepting-client-183' in w for w in headers(n18, 'warning'))
    b_in, n_in = (any(x in w for w in lw) for x in ('ncg11-refused-client-183', 'ncg11-accepting-client-183'))
    setup_ok = b_first and b486 is not None and n_first and n200 is not None and l200 is not None
    actual = (f'link 200 Warning {lw}; at mcvideo-south: probe-b first 18x {code(b18)} with its Warning {b_first}, '
              f'486 {b486 is not None}; probe-n first 18x {code(n18)} with its Warning {n_first}, 200 {n200 is not None}')
    t.check('control: probe-n answers 183 with a Warning, then 200',
            'the Warning of an accepting client\'s cached provisional response reaches the 200 (OK) to the controlling '
            'function (TS 24.281 6.3.3.2.3.2 step 7 as the non-controlling function applies it)',
            'TS 24.281 6.3.3.2.3.2', n_in if setup_ok else 'fail', f'"{n_warn}" on the link\'s 200', actual,
            '' if setup_ok else 'the setup did not happen as scripted (see sip-south.txt)')
    t.check('probe-b answers 183 with a Warning, then refuses 486',
            'the non-controlling function removed probe-b\'s cached provisional response on its refusal: the 200 (OK) '
            'to the controlling function carries no Warning of probe-b\'s 183', RV('9.2.1.5.1/p5/2)'),
            (not b_in) if setup_ok else 'fail', f'no "{b_warn}" on the link\'s 200', actual,
            '' if not b_in else 'src/server/group_call.cpp invite_member: append_received_warnings keeps the 18x '
            'Warning in Session::received_warnings (per session); a refusal (leg_disconnected) does not remove it; '
            'complete_setup (src/server/group_call.cpp ~637) adds all of them to the 200 (OK)')
    c200 = next((m for m in responses(v, v.invite_to(c_id)) if code(m) == 200), None)
    c_sent = c200 is not None and any('ncg11-client-200' in w for w in headers(c200, 'warning'))
    t.check('probe-c answers 200 (OK) with a Warning',
            'the non-controlling function cached probe-c\'s 200 (OK): its Warning reaches the 200 (OK) to the '
            'controlling function (TS 24.281 6.3.3.2.3.2 step 7, sent once every client answered)',
            'req 24.281:9.2.1.5.1/p4/1)', any('ncg11-client-200' in w for w in lw) if (c_sent and l200) else 'fail',
            f'"{c_warn}" on the link\'s 200', f'link 200 Warning {lw}; probe-c 200 at mcvideo-south with its Warning '
            f'{c_sent}', '' if c_sent and l200 else 'the setup did not happen as scripted (see sip-south.txt)')


# ------------------------------------------------------------------------------
@case('MV.ncg.12', 'A client\'s Warning in a later provisional response (180 then 183 with a Warning; 183 then 183 with '
                   'a Warning): the participating function forwards each 183, the non-controlling function caches it and '
                   'its Warning reaches the 200 (OK) to the controlling function')
def _(t):
    # TS 24.281 6.3.2.2.6.2 p3 (manual commencement): "Upon receiving a SIP 183 (Session Progress) response [...] 4)
    # shall forward the SIP 183 (Session Progress) response"; 9.2.1.5.1 p3 2): "For each SIP 183 (Session Progress)
    # response received to each SIP INVITE request sent to an MCVideo client, the non-controlling MCVideo function [...]
    # shall cache the received response"; 6.3.3.2.3.2 step 7: the 200 (OK) "shall include Warning header field(s)
    # received in incoming responses to the SIP INVITE request". Nothing limits these to the first provisional response.
    if wrong_lab(t, False):
        return
    setup(t)
    b_warn = '399 probe-b "199 ncg12-second-18x-after-180"'
    n_warn = '399 probe-n "199 ncg12-second-18x-after-183"'
    with Temporary(t, 'temp-new') as tgi:
        r = t.run(uas={'A': dict(user='probe-a', affiliate=[gid(t, 'north'), tgi]),
                       'B': dict(user='probe-b', answer_mode='manual'), 'C': dict(user='probe-c'),
                       'N': dict(user='probe-n', answer_mode='manual')},
                  steps=south_affiliation(t, ('B', 'C', 'N')) + [
            # probe-b: 180, then 183 with a Warning, 200 after 3 s; probe-n: 183, then 183 with a Warning, 200 after
            # 3 s (both manual answer: their participating function sends no 183 of its own, see MV.ncg.11).
            S.rules('B', dict(method='INVITE', delay=3,
                              provisional=[180, dict(status=183, headers={'Warning': b_warn})])),
            S.rules('N', dict(method='INVITE', delay=3,
                              provisional=[183, dict(status=183, headers={'Warning': n_warn})])),
            S.rules('C', dict(method='INVITE', delay=3)),
            S.group_call('call', tgi, info_extra=assoc(t)),
            S.expect('b-inv', 'INVITE', ua='B', timeout=10),
            S.expect('n-inv', 'INVITE', ua='N', timeout=10),
            S.wait(4),
            S.bye('a-bye', 'call'),
            S.wait(2),
        ], timeout=200)
        v = View(t)
        dump_sip(t, v)
    lres = responses(v, v.link_invite(tgi))
    l200 = next((m for m in lres if code(m) == 200), None)
    lw = headers(l200, 'warning') if l200 else []
    for name, uid, warn, tag in (('probe-b (180, then 183 with a Warning)', 'probe-b', b_warn, 'ncg12-second-18x-after-180'),
                                 ('probe-n (183, then 183 with a Warning)', 'probe-n', n_warn, 'ncg12-second-18x-after-183')):
        res = responses(v, v.invite_to(t.lab.mcvideo_id(uid)))
        prov = [code(m) for m in res if code(m) and 100 < code(m) < 200]
        arrived = any(tag in w for m in res if code(m) and 100 < code(m) < 200 for w in headers(m, 'warning'))
        ok200 = any(code(m) == 200 for m in res)
        actual = (f'at mcvideo-south, the 18x of {uid} from its participating function: {prov}, the Warning in one: '
                  f'{arrived}, 200 {ok200}; the link 200 Warning {lw}')
        setup_ok = ok200 and l200 is not None
        t.check(f'{name}: forwarded by the participating function',
                'the participating function forwards each 183 (Session Progress) of the client with its Warning '
                '(TS 24.281 6.3.2.2.6.2 p3)', 'TS 24.281 6.3.2.2.6.2', arrived if setup_ok else 'fail',
                f'a 183 with "{warn}" reaches mcvideo-south', actual,
                '' if arrived else 'src/sip/dialogs.cpp SipEngine::Impl::invite_response (~422): only the first '
                'provisional response of a leg reaches the call handler (provisional_reported, state calling)')
        t.check(f'{name}: Warning in the 200 (OK) to the controlling function',
                'the non-controlling function caches each 183 of the client (9.2.1.5.1 p3 2)) and the 200 (OK) to the '
                'controlling function carries its Warning (6.3.3.2.3.2 step 7)', RV('9.2.1.5.1/p3/2)'),
                any(tag in w for w in lw) if setup_ok else 'fail', f'"{warn}" on the link\'s 200', actual,
                '' if any(tag in w for w in lw) else 'only the first provisional response of a leg reaches the call '
                '(src/sip/dialogs.cpp invite_response ~422, provisional_reported)' + ('' if arrived else
                '; here the Warning did not reach mcvideo-south already (participating function)'))


# ------------------------------------------------------------------------------
# lab-j-pol: south's call_policy required_members [probe-c], conference_members [probe-b], initiate_members [probe-b]
@case('MV.ncg.101', 'south with a required member (probe-c): the non-controlling function sends a 183 with '
                    '<required> "true" and answers the controlling function once probe-c answered')
def _(t):
    if wrong_lab(t, True):
        return
    setup(t)
    with Temporary(t, 'temp-new') as tgi:
        r = t.run(uas={'A': dict(user='probe-a', affiliate=[gid(t, 'north'), tgi]), 'B': dict(user='probe-b'),
                       'C': dict(user='probe-c')}, steps=south_affiliation(t) + [
            S.rules('C', dict(method='INVITE', delay=3)),
            S.group_call('call', tgi, info_extra=assoc(t)),
            S.expect('c-inv', 'INVITE', ua='C', timeout=10),
            S.wait(4),
            S.bye('a-bye', 'call'),
            S.wait(2),
        ], timeout=200)
        v = View(t)
        dump_sip(t, v)
    lres = responses(v, v.link_invite(tgi))
    l183 = next((m for m in lres if code(m) == 183), None)
    l200 = next((m for m in lres if code(m) == 200), None)
    c200 = next((m for m in responses(v, v.invite_to(t.lab.mcvideo_id('probe-c'))) if code(m) == 200), None)
    b200 = next((m for m in responses(v, v.invite_to(t.lab.mcvideo_id('probe-b'))) if code(m) == 200), None)
    t.check('the controlling function invites south', 'a 183 of clause 6.3.4.2.2.1 with <required> "true"',
            RV('9.2.1.5.2.2/p1/10)'), l183 is not None and info_elements(l183).get('required') == 'true',
            '183, <required>true', f'{[code(m) for m in lres]} {info_elements(l183) if l183 else None}')
    t.check('probe-b answers at once, probe-c (required) after 3 s', 'the 200 (OK) to the controlling function waits '
            'for the required member\'s 200', RV('9.2.1.5.2.2/p6'), l200 is not None and c200 is not None
            and b200 is not None and l200['time'] >= c200['time'] - 0.01 and b200['time'] < c200['time'] - 1,
            'link 200 after probe-c\'s 200', f'probe-b {b200["time"] if b200 else None}, probe-c '
            f'{c200["time"] if c200 else None}, link {l200["time"] if l200 else None}')


@case('MV.ncg.102', 'south with a required member (probe-c) who refuses with warning 195 (participates under another '
                    'constituent group): the non-controlling function answers the controlling function 200 (OK)')
def _(t):
    if wrong_lab(t, True):
        return
    setup(t)
    with Temporary(t, 'temp-new') as tgi:
        r = t.run(uas={'A': dict(user='probe-a', affiliate=[gid(t, 'north'), tgi]), 'B': dict(user='probe-b'),
                       'C': dict(user='probe-c')}, steps=south_affiliation(t) + [
            S.rules('C', dict(method='INVITE', status=486, delay=1,
                              warning='399 mcx.test "195 user participates under another constituent group"')),
            S.group_call('call', tgi, info_extra=assoc(t)),
            S.wait(9),
            S.bye('a-bye', 'call', optional=True),
            S.wait(2),
        ], timeout=200)
        v = View(t)
        dump_sip(t, v)
    lres = responses(v, v.link_invite(tgi))
    final = next((m for m in lres if code(m) and code(m) >= 200), None)
    t.check('probe-c (required) refuses 486 with warning 195', 'counted as answered: the controlling function gets a '
            '200 (OK)', RV('9.2.1.5.2.2/p6'), code(final) == 200, 200,
            f'{code(final)} {warnings(final) if final else ""}',
            '' if code(final) == 200 else 'docs/LIMITATIONS.md "Group call options": a required member\'s refusal '
            'with warning 195/196 counts as a refusal (src/server/group_call.cpp complete_setup)')


@case('MV.ncg.103', 'south\'s group document rules at the non-controlling function: the conference subscription of a '
                    'user not allowed (403/138), a call on the temporary group by a user not allowed to initiate '
                    '(403/119)')
def _(t):
    if wrong_lab(t, True):
        return
    setup(t)
    south = gid(t, 'south')
    assoc_south = f'<associated-group-id>{south}</associated-group-id>'
    with Temporary(t, 'temp-new') as tgi:
        r = t.run(uas={'A': dict(user='probe-a', affiliate=[gid(t, 'north'), tgi]), 'B': dict(user='probe-b'),
                       'C': dict(user='probe-c')}, steps=south_affiliation(t) + [
            S.subscribe('c-own2', 'presence', 'sip:mcvideo@mcx.test', ua='C'),
            aff_publish('c-aff2', 'C', [south, tgi], f'ncg103-c-{int(time.time())}'),
            S.wait(1),
            S.group_call('c-call', tgi, ua='C', info_extra=assoc_south),
            S.wait(1),
            S.group_call('call', tgi, info_extra=assoc(t)),
            S.expect('b-inv', 'INVITE', ua='B', timeout=10),
            S.expect('c-inv', 'INVITE', ua='C', timeout=10),
            S.wait(1),
            sub_conf('c-sub', 'C', '{{target:c-inv}}', south),
            sub_conf('b-sub', 'B', '{{target:b-inv}}', south),
            S.wait(2),
            S.bye('a-bye', 'call'),
            S.wait(2),
        ], timeout=200)
        v = View(t)
        dump_sip(t, v)
    w = mc_warnings(r.final('c-call')) if r.final('c-call') else []
    at_south = [m for m in v.requests('INVITE') if 'mcvideo-server' in header(m, 'via')
                and info_elements(m).get('mcvideo-calling-user-id') == t.lab.mcvideo_id('probe-c')
                and info_elements(m).get('mcvideo-request-uri') == tgi]
    t.check('probe-c (not in south\'s initiate list) calls the temporary group from south',
            'mcvideo-south refuses 403 with warning 119 (not authorised to initiate)', RV('9.2.1.5.5/p1/7)'),
            r.status('c-call') == 403 and any(c == 119 for c, _ in w) and bool(at_south), '403 119 from mcvideo-south',
            f'{r.status("c-call")} {w}; INVITE at mcvideo-south {len(at_south)}')
    wc = mc_warnings(r.final('c-sub')) if r.final('c-sub') else []
    step = 'probe-c (not in south\'s conference list) and probe-b subscribe to the conference event package'
    t.check(step, 'probe-c refused 403 with warning 138', RV('9.2.3.5.1/p2/1)', '9.2.3.5.1/p2/1)a)'),
            r.status('c-sub') == 403 and any(c == 138 for c, _ in wc), '403 138', f'{r.status("c-sub")} {wc}')
    up = [m for m in from_south(v, 'SUBSCRIBE') if header(m, 'event') == 'conference']
    c_notes = [m for m in r.incoming(ua='C', method='NOTIFY') if 'conference' in (header(m, 'event') or '')]
    t.check(step, 'nothing more for probe-c\'s subscription: no NOTIFY to it, no SUBSCRIBE of mcvideo-south before '
            'probe-b\'s', RV('9.2.3.5.1/p2/1)b)'), not c_notes and all(
                m['time'] >= (r.sent('b-sub') or {}).get('time', 0) - 0.05 for m in up),
            'none', f'{len(c_notes)} NOTIFY to probe-c; SUBSCRIBE times {[m["time"] for m in up]}')
    t.check(step, 'probe-b (allowed) is accepted', 'TS 24.281 9.2.3.5.1', r.status('b-sub') == 200, 200,
            r.status('b-sub'))
