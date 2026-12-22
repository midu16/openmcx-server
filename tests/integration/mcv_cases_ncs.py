#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Active MCVideo server probe, family ncs: the non-controlling MCVideo function of a constituent group in session
handling (TS 24.281 clauses 6.3.2.1.8, 6.3.4.1.3, 6.3.4.1.4, 6.3.4.2) and in transmission control (TS 24.581 clause
6.5: the switch to non-controlling mode, the transmission control server interface, the transmission participant
interface), judged from crafted UAs and the traffic at mcvideo-south. Needs the required-member variant of the
two-server lab:

    mcv_lab.py prepare <lab> --project fxk --mcvideo-temporary-merge --south-required probe-b

as family nc (mcv_cases_nc.py, whose helpers are used here): mcvideo-server controls north (probe-a) and the temporary
groups and is the participating function of every probe; mcvideo-south controls south (probe-b, probe-c, probe-n),
whose group document names probe-b <on-network-required>. mcvideo-server's lab command tc-ack (src/mcvideo/
lab_commands.cpp) has the controlling function ask mcvideo-south for Transmission control Acks (the link leg's user
is the constituent group south).

Specifications: TS 24.281 V19.6.0 (Rel-19), TS 24.581 V19.2.0 (Rel-19).
"""

import re
import time

from mcv_cases_nc import (CRAFTED, ICSI_AC, SOUTH_SERVER, VIDEO_AC, Regroup, Temporary, View, aff_publish, assoc,
                          connection, fields_of, first, formed, gid, info_elements, media_attrs, psi, quiet_south,
                          refs_of, sent_rtp, south_affiliation, status, track_refs, uas, xcap)
from mcv_probe import SDP, S, VIDEO_INFO, case, header, headers, mc_warnings, part, ref, sdp_fmtp, sdp_media, warnings, \
    xml_root

T = '24.581@19.2.0:'
V = '24.281@19.6.0:'
TR_MIME = 'application/vnd.3gpp.mcvideo-transmission-request+xml'
TR_PACKAGE = 'g.3gpp.mcvideo-transmission-request'
ICSI = 'urn:urn-7:3gpp-service.ims.icsi.mcvideo'
ICSI_TAG = 'urn%3Aurn-7%3A3gpp-service.ims.icsi.mcvideo'
CRAFTED_FIELD = ('Track Info', {'hex': CRAFTED})


def R(*items):
    return ref(*(T + i for i in items))


def RV(*items):
    return ref(*(V + i for i in items))


def server_command(t, command, service='mcvideo-server'):
    """A lab command to an MCVideo server (openmcx-mcvideo-server --command, e.g. tc-ack)."""
    try:
        t.lab.compose('exec', '-T', service, 'openmcx-mcvideo-server', '--config', f'/config/{service}.json',
                      '--disable-tls', '--command', command, timeout=30)
    except Exception as error:  # the checks say what is missing
        print(f'  server command {command!r} failed: {error}', flush=True)
    time.sleep(0.5)


def track(entry):
    """(queueing capability, participant type, [references]) of a capture entry's Track Info field, or None."""
    f = entry['msg'].field('Track Info') if entry else None
    if f is None or f.raw is None or len(f.raw) < 2:
        return None
    raw = f.raw
    return raw[0], raw[2:2 + raw[1]].decode('ascii', 'replace'), track_refs(raw)


def tc(name, ua, dialog, msg, fields=(), **kw):
    return S.tc(name, dialog, msg, list(fields), ua=ua, **kw)


def tcw(name, ua, dialog, msg, timeout=4, **kw):
    return S.tc_wait(name, dialog, msg, ua=ua, timeout=timeout, **kw)


def ack(name, ua, dialog, acked_type, extra=()):
    """A client's Transmission control Ack (TS 24.581 clause 9.2.31): Source '0' (the transmission participant), the
    acknowledged MCV1 message's subtype in Message Type and its name in Message Name."""
    return tc(name, ua, dialog, 'Transmission Control Ack',
              [('Source', 0), ('Message Name', 'MCV1'), ('Message Type', acked_type)] + list(extra))


def sent_at(r, ua, msg, k=0):
    found = r.tc(ua=ua, direction='out', msg=msg)
    return found[k]['t'] if len(found) > k else None


def contact_tags(m):
    c = header(m, 'contact') if m else ''
    return c, '+g.3gpp.mcvideo' in c, f'+g.3gpp.icsi-ref="{ICSI_TAG}"' in c


def tokens(m, name):
    return [x.strip() for x in ','.join(headers(m, name) if m else []).split(',') if x.strip()]


def xml_elements(text):
    """{local name: text} of an XML body (first occurrence of each element)."""
    root = xml_root(text) if text else None
    out = {}
    if root is not None:
        for e in root.iter():
            out.setdefault(e.tag.rsplit('}', 1)[-1], ''.join(e.itertext()).strip())
    return out


def xml_all_local(text, name):
    root = xml_root(text) if text else None
    return [''.join(e.itertext()).strip() for e in root.iter() if e.tag.rsplit('}', 1)[-1] == name] if root is not None else []


def part_headers(m, content_type):
    """The MIME part headers (lower-case names) of a body part of a multipart message."""
    body = (m or {}).get('body') or ''
    for chunk in re.split(r'\r?\n--[^\r\n]+', '\n' + body):
        head, _, _ = chunk.partition('\r\n\r\n') if '\r\n\r\n' in chunk else chunk.partition('\n\n')
        if content_type.lower() in head.lower():
            return {k.strip().lower(): v.strip() for k, v in
                    (line.split(':', 1) for line in head.strip().splitlines() if ':' in line)}
    return {}


# ------------------------------------------------------------------------------
@case('MV.ncs.1', 'A temporary group call reaching south: mcvideo-south\'s SIP 183 and 200 (OK) with its SDP answer, '
                  'and its transmission control server interface (requests, releases, queue position requests, '
                  'acknowledgements of clients and of its own)')
def _(t):
    south, south_psi = gid(t, 'south'), psi(t, SOUTH_SERVER)
    b_id, c_id = t.lab.mcvideo_id('probe-b'), t.lab.mcvideo_id('probe-c')
    # A call of south left by an earlier case (its hang time) would be joined (200 at once, no SIP 183).
    quiet_south(t)
    # The controlling function asks the link for acknowledgements: its first Transmission Granted (probe-b's),
    # Queue Position Info (probe-c's), Transmission Idle (the first, to every client) and Media Transmission
    # Notification (probe-a's transmission).
    server_command(t, 'tc-reset x')
    server_command(t, f'tc-ack {south} granted,queue-info,idle,notification')
    warn_b = '399 probe-b "ncs answer of probe-b"'
    with Temporary(t, 'temp-new') as tgi:
        r = t.run(uas=uas(t, tgi), steps=[
            S.rules('B', dict(method='INVITE', status=200, warning=warn_b)),
            S.rules('C', dict(method='INVITE', status=200, provisional=[180])),
        ] + south_affiliation(t) + [
            S.group_call('call', tgi, info_extra=assoc(t)),
            S.expect('b-inv', 'INVITE', ua='B', timeout=10),
            S.expect('c-inv', 'INVITE', ua='C', timeout=10),
            S.wait(1.5),
            # probe-b: granted (asked to acknowledge), its video, its release asking for an ack
            tc('b-req', 'B', 'b-inv', 'Transmission Request', [('Transmission Priority', 1)]),
            tcw('b-granted', 'B', 'b-inv', 'Transmission Granted'),
            ack('b-ack', 'B', 'b-inv', 0),
            S.rtp('b-inv', ua='B', count=25, ssrc='granted', name='b-rtp'),
            tc('b-rel', 'B', 'b-inv', 'Transmission Release', ack=True),
            tcw('b-idle', 'B', 'b-inv', 'Transmission Idle'),
            S.wait(0.5),
            # probe-b with a Track Info of its own
            tc('b-req2', 'B', 'b-inv', 'Transmission Request', [('Transmission Priority', 1), CRAFTED_FIELD]),
            tcw('b-granted2', 'B', 'b-inv', 'Transmission Granted'),
            S.rtp('b-inv', ua='B', count=10, ssrc='granted', name='b-rtp2'),
            tc('b-rel2', 'B', 'b-inv', 'Transmission Release', [CRAFTED_FIELD]),
            tcw('b-idle2', 'B', 'b-inv', 'Transmission Idle'),
            S.wait(0.5),
            # probe-a (north) transmits; probe-c queued (asked to acknowledge), asks its position, releases
            S.tc('a-req', 'call', 'Transmission Request', [('Transmission Priority', 1)]),
            S.tc_wait('a-granted', 'call', 'Transmission Granted', timeout=4),
            S.rtp('call', count=25, ssrc='granted', name='a-rtp'),
            tc('c-req', 'C', 'c-inv', 'Transmission Request', [('Transmission Priority', 1)]),
            tcw('c-qpi', 'C', 'c-inv', 'Queue Position Info', timeout=2),
            ack('c-ack', 'C', 'c-inv', 5, [CRAFTED_FIELD]),
            S.rtp('call', count=10, ssrc='granted', name='a-rtp2'),
            tc('c-qpr', 'C', 'c-inv', 'Queue Position Request'),
            tcw('c-qpi2', 'C', 'c-inv', 'Queue Position Info', timeout=2, since='step'),
            tc('c-qpr2', 'C', 'c-inv', 'Queue Position Request', [CRAFTED_FIELD]),
            tcw('c-qpi3', 'C', 'c-inv', 'Queue Position Info', timeout=2, since='step'),
            S.rtp('call', count=10, ssrc='granted', name='a-rtp3'),
            tc('c-rel', 'C', 'c-inv', 'Transmission Release'),
            S.wait(0.5),
            S.rtp('call', count=10, ssrc='granted', name='a-rtp4'),
            S.tc('a-rel', 'call', 'Transmission Release'),
            S.wait(1.5),
        ], timeout=400)
        v = View(t)
        from mcv_cases_nc import dump_tc
        dump_tc(t, v)
    server_command(t, 'tc-reset x')
    link = v.link_invite(tgi)
    p183, ok = v.response(link, 183), v.response(link, 200)
    lport = v.link_port(tgi)
    bport, cport = v.client_port(b_id), v.client_port(c_id)
    bvideo = v.port(v.link_invite(tgi), 'video')

    step = 'mcvideo-south answers the controlling function\'s INVITE with a SIP 183 (probe-b is <on-network-required>)'
    t.check(step, 'a SIP 183 (Session Progress) response is sent', RV('6.3.4.2.2.1/p1/1)'), p183 is not None,
            '183 to the INVITE from mcvideo-server', 'present' if p183 else 'none',
            'clause 9.2.1.5.2.2 step 10 (required members) and the first 18x of a client (probe-c answers 180)')
    c, has_video, has_icsi = contact_tags(p183)
    t.check(step, 'Contact with the g.3gpp.mcvideo media feature tag', RV('6.3.4.2.2.1/p1/2)a)'),
            p183 is not None and has_video, '+g.3gpp.mcvideo', c)
    t.check(step, 'Contact with g.3gpp.icsi-ref the MCVideo ICSI', RV('6.3.4.2.2.1/p1/2)b)'),
            p183 is not None and has_icsi, f'+g.3gpp.icsi-ref="{ICSI_TAG}"', c)
    t.check(step, 'P-Asserted-Identity: the PSI of the non-controlling function', RV('6.3.4.2.2.1/p1/3)'),
            p183 is not None and header(p183, 'p-asserted-identity').strip('<>') == south_psi, south_psi,
            header(p183, 'p-asserted-identity') if p183 else None,
            'both MCVideo servers of the lab have the PSI sip:mcvideo@mcx.test')
    t.check(step, 'Supported with the option tag "tdialog"', RV('6.3.4.2.2.1/p1/4)'),
            p183 is not None and 'tdialog' in tokens(p183, 'supported'), 'tdialog', tokens(p183, 'supported'))

    step = 'mcvideo-south\'s SIP 200 (OK) to the controlling function'
    t.check(step, 'a SIP 200 (OK) response is sent', RV('6.3.4.2.2.2/p1/1)'), ok is not None, '200', bool(ok))
    se = header(ok, 'session-expires') if ok else ''
    t.check(step, 'Session-Expires with refresher=uac', RV('6.3.4.2.2.2/p1/2)', '6.3.4.2.2.2/p1/2)#2'),
            bool(re.search(r'refresher\s*=\s*uac', se)), 'Session-Expires: <delta>;refresher=uac', se or 'none')
    t.check(step, 'Require with the option tag "timer"', RV('6.3.4.2.2.2/p1/3)'), 'timer' in tokens(ok, 'require'),
            'Require: timer', tokens(ok, 'require'))
    t.check(step, 'P-Asserted-Identity: the PSI of the non-controlling function', RV('6.3.4.2.2.2/p1/4)'),
            ok is not None and header(ok, 'p-asserted-identity').strip('<>') == south_psi, south_psi,
            header(ok, 'p-asserted-identity') if ok else None)
    c, has_video, has_icsi = contact_tags(ok)
    session = re.search(r'<([^>]+)>', c)
    t.check(step, 'Contact: a SIP URI of the MCVideo session identity at the non-controlling function',
            RV('6.3.4.2.2.2/p1/5)'), bool(session) and session[1].startswith('sip:') and 'mcvideo-session=' in
            session[1] or bool(session) and session[1] != south_psi and session[1].startswith('sip:'),
            'sip:<PSI>;<session> (not the bare PSI)', session[1] if session else c)
    t.check(step, 'Contact with the g.3gpp.mcvideo media feature tag', RV('6.3.4.2.2.2/p1/6)a)'), has_video,
            '+g.3gpp.mcvideo', c)
    t.check(step, 'Contact with g.3gpp.icsi-ref the MCVideo ICSI', RV('6.3.4.2.2.2/p1/6)b)'), has_icsi,
            f'+g.3gpp.icsi-ref="{ICSI_TAG}"', c)
    b_ok = v.response(v.invite_to(b_id))
    got_w = warnings(ok) if ok else []
    t.check(step, 'the Warning header field of probe-b\'s answer (to the INVITE of clause 6.3.4.1.2) is included '
            '(local policy allowing)', RV('6.3.4.2.2.2/p1/7)'), ok is not None and any('ncs answer of probe-b' in str(w)
                                                                                   for w in got_w),
            warn_b, f'{got_w}; probe-b\'s 200 at mcvideo-south: {warnings(b_ok) if b_ok else "none"}')
    t.check(step, 'Supported with the option tag "tdialog"', RV('6.3.4.2.2.2/p1/8)'), 'tdialog' in tokens(ok, 'supported'),
            'tdialog', tokens(ok, 'supported'))
    oi = info_elements(ok)
    t.check(step, 'mcvideo-info with <mcvideo-called-party-id> south and <transmission-state>', RV('6.3.4.2.2.2/p1/9)'),
            oi.get('mcvideo-called-party-id') == south and oi.get('transmission-state') in ('transmit-idle',
                                                                                             'transmit-taken'),
            f'{south}; transmit-idle', {k: oi.get(k) for k in ('mcvideo-called-party-id', 'transmission-state')})
    idles = v.sent_to(bport, 'Transmission Idle') if bport else []
    t.check(step, 'it interacts with the media plane: the clients get the controlling function\'s Transmission Idle',
            RV('6.3.4.2.2.2/p1/10)'), bool(v.received_from(lport, 'Transmission Idle')) and bool(idles),
            'Transmission Idle from the link, then to probe-b',
            f'{len(v.received_from(lport, "Transmission Idle"))} from the link, {len(idles)} to probe-b')

    step = 'the SDP answer of mcvideo-south to the controlling function\'s offer (TS 24.281 clause 6.3.4.2.1)'
    south_ip = v.ip
    for item, kind in (('p1/1)a)', 'audio'), ('p1/2)a)', 'video'), ('p1/3)a)', 'application')):
        mine, theirs = v.port(ok, kind), v.port(link, kind)
        t.check(step, f'the {kind} address and port are mcvideo-south\'s', RV('6.3.4.2.1/' + item),
                connection(ok) == south_ip and mine is not None and connection(link) != south_ip,
                f'c= {south_ip}, a port of its own (offer {connection(link)}:{theirs})', f'{connection(ok)}:{mine}')
    fin, fout = (sdp_fmtp(part(link, SDP)) if link else {}), (sdp_fmtp(part(ok, SDP)) if ok else {})
    t.check(step, 'mc_transmission_ssrc replaced by the RTCP SSRC mcvideo-south selected', RV('6.3.4.2.1/p1/3)b)'),
            bool(fout.get('mc_transmission_ssrc')) and fout.get('mc_transmission_ssrc') != fin.get('mc_transmission_ssrc'),
            f'a value other than the offer\'s {fin.get("mc_transmission_ssrc")}', fout.get('mc_transmission_ssrc'))
    t.check(step, 'the other fmtp attributes of TS 24.581 (mc_queueing, mc_priority as negotiated)',
            RV('6.3.4.2.1/p1/3)c)'), 'mc_queueing' in fout and 'mc_priority' in fout, 'mc_queueing;mc_priority=<n>',
            fout)

    # ---- transmission control
    step = 'probe-b (no permission) asks without a Track Info: the Transmission Request to the controlling function'
    t0 = sent_at(r, 'B', 'Transmission Request') or 1e12
    up = first(v.sent_to(lport, 'Transmission Request', after=t0 - 0.05))
    tb = track(up)
    t.check(step, 'probe-b\'s request goes to the transmission control server interface and on to the controlling '
            'function', R('6.5.5.3.4/p1/1.', '6.5.4.2/p1/1.'), up is not None, 'a Transmission Request on the link',
            fields_of(up) if up else 'none')
    t.check(step, 'the fields of probe-b are included (Transmission Priority 1)', R('6.5.4.2/p1/1.a.'),
            fields_of(up).get('Transmission Priority') == 1, 1, fields_of(up).get('Transmission Priority'))
    t.check(step, 'a Track Info field is added', R('6.5.4.2/p1/1.c.'), tb is not None, 'Track Info', tb)
    t.check(step, '<Queueing Capability> the negotiated mc_queueing (1)', R('6.5.4.2/p1/1.c.i.'),
            tb is not None and tb[0] == 1, 1, tb[0] if tb else None)
    t.check(step, '<Participant Type> "unknown" (no <participant-type> in the lab\'s group documents)',
            R('6.5.4.2/p1/1.c.ii.'), tb is not None and tb[1] == 'unknown', 'unknown', tb[1] if tb else None,
            'the lab has no <participant-type> for probe-b; the server always puts "unknown" (src/server/'
            'non_controlling.cpp:889 and :336)')
    t.check(step, 'the temporary identifier is the first (only) <Transmission Participant Reference>',
            R('6.5.4.2/p1/1.c.iii.'), tb is not None and len(tb[2] or []) == 1, 'one reference', tb[2] if tb else None)
    t.check(step, 'User ID: probe-b\'s MCVideo ID (TS 24.281 has no privacy request for MCVideo: never requested)',
            R('6.5.4.2/p1/1.d.'), fields_of(up).get('User ID') == b_id, b_id, fields_of(up).get('User ID'))
    ref_b = tb[2][0] if tb and tb[2] else None
    t2 = sent_at(r, 'B', 'Transmission Request', 1) or 1e12
    up2 = first(v.sent_to(lport, 'Transmission Request', after=t2 - 0.05))
    t.check('probe-b asks with a Track Info of its own', 'the temporary identifier is put at the end of its '
            '<Transmission Participant Reference> values', R('6.5.4.2/p1/1.b.'),
            track(up2) is not None and track(up2)[2] == [42, ref_b] and track(up2)[1] == 'PROB',
            f'[42, {ref_b}], participant type PROB kept', track(up2))

    step = 'probe-b is granted with an acknowledgement asked, acknowledges, sends video'
    g_out = first(v.sent_to(bport, 'Transmission Granted', after=t0 - 0.05))
    g_in = first(v.received_from(lport, 'Transmission Granted', after=t0 - 0.05))
    ta = sent_at(r, 'B', 'Transmission Control Ack') or 1e12
    ack_up = first(v.sent_to(lport, 'Transmission Control Ack', after=ta - 0.2, before=ta + 1))
    fa = fields_of(ack_up)
    t.check(step, 'plumbing: the controlling function asked for the ack, mcvideo-south passed the ask to probe-b',
            'TS 24.581 6.5.4.6', g_in is not None and g_in['msg'].ack_requested and g_out is not None
            and g_out['msg'].ack_requested, 'ack bit on the link and to probe-b',
            f'{g_in["msg"].ack_requested if g_in else None} / {g_out["msg"].ack_requested if g_out else None}')
    t.check(step, 'probe-b\'s Transmission control Ack (expected) is forwarded to the controlling function',
            R('6.5.5.5.2/p1/1.a.', '6.5.4.5/p1/1.'), ack_up is not None, 'a Transmission control Ack on the link',
            fa or 'none')
    t.check(step, 'with probe-b\'s fields (Source 0, Message Name MCV1, Message Type 0)', R('6.5.4.5/p1/1.a.'),
            fa.get('Source') == 0 and fa.get('Message Name') == 'MCV1' and fa.get('Message Type') == 0,
            'Source 0, MCV1, 0', fa)
    t.check(step, 'a Track Info with the temporary identifier as the first <Transmission Participant Reference>',
            R('6.5.4.5/p1/1.c.'), track(ack_up) is not None and track(ack_up)[2] == [ref_b], [ref_b], track(ack_up))
    s0, s1, ssrc = sent_rtp(r, 'b-rtp')
    upv = v.rtp(v.ip, v.server_ip, dport=bvideo, after=(s0 or 0) - 0.2, before=(s1 or 0) + 0.5)
    t.check(step, 'probe-b\'s video is forwarded towards the controlling function', R('6.5.4.13/p1/1.'),
            s0 is not None and len(upv) >= 20 and all(x == ssrc for _, x in upv), f'25 packets, SSRC {ssrc}',
            f'{len(upv)} packets {sorted({x for _, x in upv})}')

    step = 'probe-b (permitted) releases'
    t3 = sent_at(r, 'B', 'Transmission Release') or 1e12
    rel = first(v.sent_to(lport, 'Transmission Release', after=t3 - 0.05))
    tr = track(rel)
    t.check(step, 'the Transmission Release goes to the transmission control server interface and on to the '
            'controlling function', R('6.5.5.4.3/p1/1.', '6.5.4.3/p1/1.'), rel is not None, 'on the link',
            fields_of(rel) if rel else 'none')
    t.check(step, 'the fields of probe-b are included (none but the Track Info added)', R('6.5.4.3/p1/1.a.'),
            rel is not None and set(fields_of(rel)) <= {'Track Info'}, 'only Track Info', sorted(fields_of(rel)))
    t.check(step, 'a Track Info field is added', R('6.5.4.3/p1/1.c.'), tr is not None, 'Track Info', tr)
    t.check(step, '<Queueing Capability> the negotiated mc_queueing (1)', R('6.5.4.3/p1/1.c.i.'),
            tr is not None and tr[0] == 1, 1, tr[0] if tr else None)
    t.check(step, 'the temporary identifier as the first <Transmission Participant Reference>', R('6.5.4.3/p1/1.c.ii.'),
            tr is not None and tr[2] == [ref_b], [ref_b], tr[2] if tr else None)
    t4 = sent_at(r, 'B', 'Transmission Release', 1) or 1e12
    rel2 = first(v.sent_to(lport, 'Transmission Release', after=t4 - 0.05))
    t.check('probe-b releases with a Track Info of its own', 'the temporary identifier is put at the end of its '
            '<Transmission Participant Reference> values', R('6.5.4.3/p1/1.b.'),
            track(rel2) is not None and track(rel2)[2] == [42, ref_b], f'[42, {ref_b}]', track(rel2))

    step = 'probe-c (no permission) queued while probe-a transmits: its acknowledgement, queue position requests, release'
    c0 = sent_at(r, 'C', 'Transmission Request') or 1e12
    creq = first(v.sent_to(lport, 'Transmission Request', after=c0 - 0.05))
    ref_c = (track(creq) or (0, '', [None]))[2][0] if track(creq) and track(creq)[2] else None
    t.check(step, 'probe-c\'s request (\'P: has no permission\') goes to the controlling function',
            R('6.5.5.3.4/p1/1.'), creq is not None and fields_of(creq).get('User ID') == c_id, f'User ID {c_id}',
            fields_of(creq) if creq else 'none')
    q_in = first(v.received_from(lport, 'Queue Position Info', after=c0 - 0.05))
    ca = sent_at(r, 'C', 'Transmission Control Ack') or 1e12
    cack = first(v.sent_to(lport, 'Transmission Control Ack', after=ca - 0.2, before=ca + 1))
    t.check(step, 'probe-c\'s Transmission control Ack with a Track Info of its own: the temporary identifier at the '
            'end', R('6.5.4.5/p1/1.b.'), q_in is not None and q_in['msg'].ack_requested and cack is not None
            and track(cack) is not None and track(cack)[2] == [42, ref_c], f'[42, {ref_c}]',
            f'QPI ack bit {q_in["msg"].ack_requested if q_in else None}; {track(cack) if cack else "no ack upstream"}')
    q1 = sent_at(r, 'C', 'Queue Position Request') or 1e12
    qpr = first(v.sent_to(lport, 'Queue Position Request', after=q1 - 0.05))
    tq = track(qpr)
    t.check(step, 'the Queue Position Request is sent to the transmission control server interface and forwarded to '
            'the controlling function', R('6.5.5.3.8/p1/1.', '6.5.4.4/p1/1.'), qpr is not None, 'on the link',
            fields_of(qpr) if qpr else 'none')
    t.check(step, 'the fields of probe-c are included (none but the Track Info added)', R('6.5.4.4/p1/1.a.'),
            qpr is not None and set(fields_of(qpr)) <= {'Track Info'}, 'only Track Info', sorted(fields_of(qpr)))
    t.check(step, 'a Track Info field is added', R('6.5.4.4/p1/1.c.'), tq is not None, 'Track Info', tq)
    t.check(step, '<Queueing Capability> the negotiated mc_queueing (1)', R('6.5.4.4/p1/1.c.i.'),
            tq is not None and tq[0] == 1, 1, tq[0] if tq else None)
    t.check(step, 'the temporary identifier as the first <Transmission Participant Reference>', R('6.5.4.4/p1/1.c.ii.'),
            tq is not None and tq[2] == [ref_c], [ref_c], tq[2] if tq else None)
    # The two Queue Position Requests of probe-c follow each other within some 20 ms: the second one on the link.
    qprs = v.sent_to(lport, 'Queue Position Request', after=q1 - 0.05)
    qpr2 = qprs[1] if len(qprs) > 1 else None
    t.check(step, 'a Queue Position Request with a Track Info of its own: the temporary identifier at the end',
            R('6.5.4.4/p1/1.b.'), track(qpr2) is not None and track(qpr2)[2] == [42, ref_c], f'[42, {ref_c}]',
            track(qpr2))
    cr = sent_at(r, 'C', 'Transmission Release') or 1e12
    crel = first(v.sent_to(lport, 'Transmission Release', after=cr - 0.05))
    t.check(step, 'probe-c\'s release (\'P: has no permission\', not expected) is forwarded to the transmission control '
            'server interface', R('6.5.5.3.10/p1/1.b.'), crel is not None and track(crel) is not None
            and track(crel)[2] == [ref_c], f'a Transmission Release with [{ref_c}] on the link',
            track(crel) if crel else 'none')

    step = 'the controlling function asks mcvideo-south to acknowledge a Transmission Idle and a Media Transmission ' \
           'Notification'
    idle_ack = first(v.received_from(lport, 'Transmission Idle'))
    idle_ack = next((e for e in v.received_from(lport, 'Transmission Idle') if e['msg'].ack_requested), None)
    acks = v.sent_to(lport, 'Transmission Control Ack')
    own = lambda e: fields_of(e).get('Source') == 3
    ai = first([e for e in acks if own(e) and idle_ack and idle_ack['time'] - 0.05 <= e['time'] <= idle_ack['time'] + 1])
    t.check(step, 'a Transmission control Ack goes to the controlling function for the Transmission Idle asking for one',
            R('6.5.4.8/p1/2.c.'), idle_ack is not None and ai is not None, 'an Ack on the link after the Idle',
            f'Idle with ack bit {bool(idle_ack)}; ack {fields_of(ai) if ai else "none"}')
    t.check(step, 'with the Source field 3 (the non-controlling function)', R('6.5.4.8/p1/2.c.i.'),
            ai is not None and fields_of(ai).get('Source') == 3, 3, fields_of(ai).get('Source'))
    t.check(step, 'with the Message Type of the Transmission Idle', R('6.5.4.8/p1/2.c.ii.'),
            ai is not None and fields_of(ai).get('Message Type') in (5, 15), '5 (the clause) or 15 (its subtype)',
            fields_of(ai).get('Message Type'),
            'the clause says \'5\' (the MCPTT Floor Idle subtype of TS 24.380); the Message Type field is the 5-bit '
            'subtype of the acknowledged message (TS 24.581 clause 9.2.3.10), Transmission Idle x1111 = 15 (table '
            '9.1.2-1)')
    mtn_ack = next((e for e in v.received_from(lport, 'Media Transmission Notification') if e['msg'].ack_requested), None)
    am = first([e for e in acks if own(e) and mtn_ack and mtn_ack['time'] - 0.05 <= e['time'] <= mtn_ack['time'] + 1
                and e is not ai])
    t.check(step, 'a Transmission control Ack goes to the controlling function for the Media Transmission '
            'Notification asking for one', R('6.5.4.9/p1/3.'), mtn_ack is not None and am is not None,
            'an Ack on the link after the notification',
            f'notification with ack bit {bool(mtn_ack)}; ack {fields_of(am) if am else "none"}')
    t.check(step, 'with the Source field 3 (the non-controlling function)', R('6.5.4.9/p1/3.i.'),
            am is not None and fields_of(am).get('Source') == 3, 3, fields_of(am).get('Source'))
    t.check(step, 'with the Message Type 6 (Media Transmission Notification)', R('6.5.4.9/p1/3.ii.'),
            am is not None and fields_of(am).get('Message Type') == 6, 6, fields_of(am).get('Message Type'))


# ------------------------------------------------------------------------------
@case('MV.ncs.2', 'probe-b (south) calls the temporary group: the participating function\'s INVITE to the '
                  'non-controlling function of south and that function\'s INVITE to the controlling function')
def _(t):
    quiet_south(t, 60)
    south = gid(t, 'south')
    alias = 'sip:incident-camera.alias@mcx.test'
    extra = (f'<associated-group-id>{south}</associated-group-id><anyExt><functional-alias-URI type="Normal">'
             f'<mcvideoURI>{alias}</mcvideoURI></functional-alias-URI></anyExt>')
    nowhere = 'sip:operations-nowhere@mcx.test'
    reject = '*;+g.3gpp.mcdata'
    with Temporary(t, 'temp-new') as tgi:
        r = t.run(uas={'A': dict(user='probe-a', affiliate=[gid(t, 'north'), tgi]), 'B': dict(user='probe-b'),
                       'C': dict(user='probe-c')}, steps=south_affiliation(t, ('C',)) + [
            S.subscribe('b-own', 'presence', 'sip:mcvideo@mcx.test', ua='B'),
            aff_publish('b-aff', 'B', [south, tgi], f'ncs2-b-{int(time.time())}'),
            S.wait(1.5),
            S.group_call('bcall', tgi, ua='B', info_extra=extra, headers={'Reject-Contact': reject}),
            S.wait(3),
            S.bye('b-bye', 'bcall', ua='B', optional=True),
            S.wait(2),
            S.group_call('bad', tgi, ua='B', info_extra=f'<associated-group-id>{nowhere}</associated-group-id>'),
            S.bye('bad-bye', 'bad', ua='B', optional=True),
            S.wait(1),
        ], timeout=300)
        v = View(t)
    b_id = t.lab.mcvideo_id('probe-b')
    part_psi, south_psi = psi(t, 'mcvideo-server'), psi(t, SOUTH_SERVER)
    sent = r.sent('bcall')
    into = next((m for m in v.requests('INVITE') if 'mcvideo-server' in header(m, 'via')
                 and info_elements(m).get('mcvideo-calling-user-id') == b_id
                 and info_elements(m).get('mcvideo-request-uri') == tgi), None)
    out = next((m for m in v.requests('INVITE') if 'mcvideo-south' in header(m, 'via')
                and info_elements(m).get('mcvideo-calling-user-id') == b_id
                and info_elements(m).get('mcvideo-request-uri') == tgi), None)

    step = 'mcvideo-server (participating function of probe-b) sends the INVITE to mcvideo-south (TS 24.281 6.3.2.1.8)'
    t.check(step, 'a SIP INVITE reaches the non-controlling function of south', RV('6.3.2.1.8/p2'),
            into is not None and r.status('bcall') == 200, 'INVITE at mcvideo-south; 200 to probe-b',
            f'{bool(into)}; {r.status("bcall")}')
    t.check(step, 'the non-controlling function is the one of <associated-group-id> south (the group\'s server)',
            RV('6.3.2.1.8/p3/1)'), into is not None, 'INVITE at mcvideo-south (controller of south)',
            'at mcvideo-south' if into else 'not seen')
    t.check(step, 'Request-URI: the public service identity of that function', RV('6.3.2.1.8/p3/2)'),
            into is not None and into['line'].split()[1].split(';')[0] == south_psi, south_psi,
            into['line'].split()[1] if into else None, 'both MCVideo servers of the lab have the PSI '
            'sip:mcvideo@mcx.test; the route goes to mcvideo-south')
    acs = headers(into, 'accept-contact') if into else []
    rcs = headers(into, 'reject-contact') if into else []
    t.check(step, 'the Accept-Contact and Reject-Contact header fields of probe-b\'s INVITE are included',
            RV('6.3.2.1.8/p3/3)'), any('+g.3gpp.mcvideo' in a and 'icsi-ref' not in a for a in acs)
            and any('icsi-ref' in a for a in acs) and any('g.3gpp.mcdata' in x for x in rcs),
            f'{ICSI_AC}, {VIDEO_AC}; Reject-Contact {reject}', f'{acs}; {rcs}',
            'src/server/split.cpp:283 relayed_headers passes Accept-Contact but not Reject-Contact' if not rcs else '')
    se = header(into, 'session-expires') if into else ''
    t.check(step, 'Session-Expires without refresher or with refresher=uac', RV('6.3.2.1.8/p3/4)'),
            bool(se) and ('refresher' not in se or re.search(r'refresher\s*=\s*uac', se) is not None),
            '<delta>[;refresher=uac]', se or 'none')
    t.check(step, 'Supported with "timer"', RV('6.3.2.1.8/p3/5)'), 'timer' in tokens(into, 'supported'), 'timer',
            tokens(into, 'supported'))
    t.check(step, 'P-Asserted-Identity: the PSI of the participating function', RV('6.3.2.1.8/p3/6)'),
            into is not None and header(into, 'p-asserted-identity').strip('<>') == part_psi, part_psi,
            header(into, 'p-asserted-identity') if into else None)
    c, has_video, has_icsi = contact_tags(into)
    t.check(step, 'Contact with g.3gpp.mcvideo', RV('6.3.2.1.8/p3/7)'), has_video, '+g.3gpp.mcvideo', c)
    t.check(step, 'Contact with g.3gpp.icsi-ref the MCVideo ICSI', RV('6.3.2.1.8/p3/8)'), has_icsi,
            f'+g.3gpp.icsi-ref="{ICSI_TAG}"', c)
    t.check(step, 'P-Asserted-Service: the MCVideo ICSI', RV('6.3.2.1.8/p3/9)'),
            into is not None and header(into, 'p-asserted-service') == ICSI, ICSI,
            header(into, 'p-asserted-service') if into else None)
    sent_info = info_elements(sent)
    got = info_elements(into)
    kept = {k: x for k, x in sent_info.items() if k not in ('mcvideo-calling-user-id',)}
    missing = {k: (x, got.get(k)) for k, x in kept.items() if got.get(k) != x}
    t.check(step, 'the mcvideo-info of probe-b\'s INVITE is copied', RV('6.3.2.1.8/p3/10)'),
            bool(sent_info) and into is not None and not missing, f'every element of {sorted(kept)}',
            f'differing {missing}')
    t.check(step, '<mcvideo-calling-user-id> probe-b\'s MCVideo ID', RV('6.3.2.1.8/p3/11)'),
            got.get('mcvideo-calling-user-id') == b_id, b_id, got.get('mcvideo-calling-user-id'))

    step = 'mcvideo-south (non-controlling function of south) sends the INVITE to the controlling function (6.3.4.1.4)'
    t.check(step, 'a SIP INVITE goes to the controlling function of the temporary group', RV('6.3.4.1.4/p2'),
            out is not None, 'INVITE from mcvideo-south', bool(out))
    c, has_video, has_icsi = contact_tags(out)
    t.check(step, 'Contact with g.3gpp.mcvideo, g.3gpp.icsi-ref the MCVideo ICSI and isfocus', RV('6.3.4.1.4/p3/1)'),
            has_video and has_icsi and 'isfocus' in c, 'the three media feature tags', c)
    t.check(step, 'the MCVideo ICSI in the P-Asserted-Service header field (RFC 6050)', RV('6.3.4.1.4/p3/2)'),
            out is not None and header(out, 'p-asserted-service') == ICSI, ICSI,
            header(out, 'p-asserted-service') if out else None,
            'RFC 6050 names the header field P-Asserted-Service (the clause says P-Asserted-Service-Id)')
    ruri = out['line'].split()[1] if out else None
    t.check(step, 'Request-URI: the PSI of the controlling function of the temporary group', RV('6.3.4.1.4/p3/3)'),
            ruri is not None and ruri.split(';')[0] == part_psi, part_psi, ruri)
    oi = info_elements(out)
    t.check(step, '<session-type> prearranged', RV('6.3.4.1.4/p3/4)a)'), oi.get('session-type') == 'prearranged',
            'prearranged', oi.get('session-type'))
    t.check(step, '<mcvideo-request-uri> the TGI', RV('6.3.4.1.4/p3/4)b)'), oi.get('mcvideo-request-uri') == tgi, tgi,
            oi.get('mcvideo-request-uri'))
    t.check(step, '<mcvideo-calling-group-id> the constituent group of <associated-group-id> (south)',
            RV('6.3.4.1.4/p3/4)c)'), oi.get('mcvideo-calling-group-id') == south, south,
            oi.get('mcvideo-calling-group-id'))
    t.check(step, '<mcvideo-calling-user-id> probe-b', RV('6.3.4.1.4/p3/4)d)'), oi.get('mcvideo-calling-user-id') == b_id,
            b_id, oi.get('mcvideo-calling-user-id'))
    t.check(step, '<functional-alias-URI> the functional alias of the received INVITE', RV('6.3.4.1.4/p3/4)e)'),
            got.get('functional-alias-URI') == alias and oi.get('functional-alias-URI') == alias,
            f'{alias} (received from the participating function: {got.get("functional-alias-URI")})',
            oi.get('functional-alias-URI'),
            'src/server/non_controlling.cpp:539 copies it only when the alias is active for the user at the '
            'non-controlling function; probe-b has not activated it' if got.get('functional-alias-URI') == alias
            and oi.get('functional-alias-URI') != alias else '')
    t.check(step, '<required> true: the group document of south has an <on-network-required> member (probe-b)',
            RV('6.3.4.1.4/p3/4)f)'), oi.get('required') == 'true', 'true', oi.get('required'))
    t.check(step, 'P-Asserted-Identity: the PSI of the non-controlling function', RV('6.3.4.1.4/p3/5)'),
            out is not None and header(out, 'p-asserted-identity').strip('<>') == south_psi, south_psi,
            header(out, 'p-asserted-identity') if out else None)
    se = header(out, 'session-expires') if out else ''
    t.check(step, 'Session-Expires without the refresher parameter', RV('6.3.4.1.4/p3/6)'),
            bool(se) and 'refresher' not in se, '<delta>', se or 'none')
    t.check(step, 'Supported: timer', RV('6.3.4.1.4/p3/7)'), 'timer' in tokens(out, 'supported'), 'timer',
            tokens(out, 'supported'))

    step = 'probe-b calls the temporary group with an <associated-group-id> no MCVideo function is known for'
    bad = r.final('bad')
    into_bad = [m for m in v.requests('INVITE') if info_elements(m).get('associated-group-id') == nowhere]
    t.check(step, 'the participating function, unable to determine the non-controlling function, answers 404 (Not '
            'Found) with warning 142', RV('6.3.2.1.8/p3/1)#2'), r.status('bad') == 404 and any(
                code == 142 for code, _ in (mc_warnings(bad) if bad else [])),
            '404, warning 142 unable to determine the controlling function',
            f'{r.status("bad")} {warnings(bad) if bad else ""}; INVITE at mcvideo-south {len(into_bad)}',
            'src/server/sip_dispatch.cpp:1736: with no non-controlling function found (constituent_function empty) the '
            'request goes to the controlling function of the temporary group as if no <associated-group-id> were '
            'there' if r.status('bad') != 404 else '')


# ------------------------------------------------------------------------------
@case('MV.ncs.3', 'A call of south joined to a temporary group session while probe-b transmits and probe-c and '
                  'probe-n are queued: the SIP INFO with the current transmitter and the queued requests sent to '
                  'the controlling function')
def _(t):
    name = 'temp-merge'
    tgi = gid(t, name)
    south = gid(t, 'south')
    quiet_south(t)
    b_id, c_id, n_id = (t.lab.mcvideo_id(u) for u in ('probe-b', 'probe-c', 'probe-n'))
    rg = Regroup(t, name, 8, b_id)
    rg.start()
    b_rtp = lambda n: S.rtp('bcall', ua='B', count=50, ssrc='granted', name=n)
    steps = south_affiliation(t, ('B', 'C', 'N')) + [
        S.group_call('bcall', south, ua='B'),
        S.expect('c-inv', 'INVITE', ua='C', timeout=10),
        S.expect('n-inv', 'INVITE', ua='N', timeout=10),
        S.wait(1),
        S.tc('b-req', 'bcall', 'Transmission Request', [('Transmission Priority', 1)], ua='B'),
        S.tc_wait('b-granted', 'bcall', 'Transmission Granted', ua='B', timeout=4),
        tc('c-req', 'C', 'c-inv', 'Transmission Request', [('Transmission Priority', 1)]),
        tcw('c-qpi', 'C', 'c-inv', 'Queue Position Info', timeout=2),
        tc('n-req', 'N', 'n-inv', 'Transmission Request', [('Transmission Priority', 1), CRAFTED_FIELD]),
        tcw('n-qpi', 'N', 'n-inv', 'Queue Position Info', timeout=2),
    ] + [b_rtp(f'b-pre-{k}') for k in range(4)] + [
        aff_publish('a-aff', 'A', [gid(t, 'north'), tgi], f'ncs3-a-{int(time.time())}'), S.wait(1),
        S.group_call('call', tgi, info_extra=assoc(t)),
    ] + [b_rtp(f'b-merge-{k}') for k in range(4)] + [
        S.tc('b-rel', 'bcall', 'Transmission Release', ua='B'),
        S.wait(2),
        tc('c-rel', 'C', 'c-inv', 'Transmission Release'),
        tc('n-rel', 'N', 'n-inv', 'Transmission Release'),
        S.wait(1),
        S.bye('b-bye', 'bcall', ua='B'),
    ]
    try:
        r = t.run(uas={'A': dict(user='probe-a', affiliate=[gid(t, 'north')]), 'B': dict(user='probe-b'),
                       'C': dict(user='probe-c'), 'N': dict(user='probe-n')}, steps=steps, timeout=400)
    finally:
        rg.join(60)
        if formed(t, tgi):
            xcap(t, f'temporary-delete {name}')
    v = View(t)
    from mcv_cases_nc import dump_merge
    dump_merge(t, v, tgi)
    link = v.link_invite(tgi)
    lport = v.link_port(tgi)
    link_ok = v.response(link)
    merged_at = link_ok['time'] if link_ok else None
    t.check('setup', 'the call of south (probe-b transmitting, probe-c and probe-n queued) is joined to the temporary '
            'group session', 'TS 24.281 9.2.1.5.2.3', merged_at is not None and not rg.error
            and r.tc_of('c-qpi') is not None and r.tc_of('n-qpi') is not None,
            'queued (Queue Position Info to probe-c and probe-n), then 200 (OK) on the link',
            f'merged {merged_at}; {rg.error}; QPI c {bool(r.tc_of("c-qpi"))} n {bool(r.tc_of("n-qpi"))}')
    info = next((m for m in v.requests('INFO') if 'mcvideo-south' in header(m, 'via') and link
                 and header(m, 'call-id') == header(link, 'call-id')), None)
    step = 'mcvideo-south reports the current transmitter in a SIP INFO request (TS 24.281 clause 6.3.4.1.3)'
    t.check(step, 'a SIP INFO request in the dialog of the controlling function\'s INVITE', RV('6.3.4.1.3/p2'),
            info is not None, 'INFO', info['line'][:60] if info else 'none')
    t.check(step, 'the transmission control server provides the current transmitter (probe-b, \'G: transmit taken\') '
            'to the signalling plane, which sends it to the controlling function', R('6.5.2.3.2/p1/1.'),
            info is not None and b_id in (info.get('body') or ''), f'{b_id} in the INFO',
            'present' if info is not None and b_id in (info.get('body') or '') else 'absent',
            'the NOTE of the clause says SIP MESSAGE; TS 24.281 clause 6.3.4.1.3 (cited by 9.2.1.5.2.3) says SIP INFO')
    t.check(step, 'Info-Package: g.3gpp.mcvideo-transmission-request', RV('6.3.4.1.3/p3/1)'),
            info is not None and header(info, 'info-package') == TR_PACKAGE, TR_PACKAGE,
            header(info, 'info-package') if info else None)
    ii = info_elements(info)
    t.check(step, 'mcvideo-info with <mcvideo-request-uri> the TGI and <mcvideo-calling-group-id> south',
            RV('6.3.4.1.3/p3/2)'), ii.get('mcvideo-request-uri') == tgi and ii.get('mcvideo-calling-group-id') == south,
            f'{tgi}, {south}', {k: ii.get(k) for k in ('mcvideo-request-uri', 'mcvideo-calling-group-id')})
    body = part(info, TR_MIME) if info else ''
    ph = part_headers(info, TR_MIME)
    t.check(step, f'a {TR_MIME} body with Content-Disposition "Info-Package"', RV('6.3.4.1.3/p3/3)'),
            bool(body) and 'info-package' in ph.get('content-disposition', '').lower(), 'Content-Disposition: Info-Package',
            ph or ('no such part' if info else 'no INFO'))
    x = xml_elements(body)
    grant = r.tc_of('b-granted') or {}
    gf = {f[0]: f[1] for f in (grant.get('fields') or []) if len(f) > 1}
    ssrcs = {gf.get('Audio SSRC of the Transmitting User'), gf.get('Video SSRC of the Transmitting User')} - {None}
    _, _, b_ssrc = sent_rtp(r, 'b-pre-0')
    t.check(step, '<ssrc> the SSRC of probe-b, which has the permission', RV('6.3.4.1.3/p3/3)a)'),
            x.get('ssrc') is not None and x.get('ssrc').isdigit() and (int(x['ssrc']) in ssrcs or int(x['ssrc']) == b_ssrc),
            f'one of {sorted(ssrcs)} (its video {b_ssrc})', x.get('ssrc'))
    t.check(step, '<transmission-priority> the actual transmission priority', RV('6.3.4.1.3/p3/3)b)'),
            x.get('transmission-priority') not in (None, '') and str(gf.get('Transmission Priority', '')) in
            (x.get('transmission-priority'), ''), f'{gf.get("Transmission Priority")} (of the grant)',
            x.get('transmission-priority'))
    t.check(step, '<user-id> probe-b', RV('6.3.4.1.3/p3/3)c)'), x.get('user-id') == b_id, b_id, x.get('user-id'))
    t.check(step, '<queueing-capability> in <track-info>', RV('6.3.4.1.3/p3/3)d)'),
            'track-info' in x and x.get('queueing-capability') in ('0', '1', 'true', 'false'), '0 or 1',
            x.get('queueing-capability'))
    t.check(step, '<participant-type> in <track-info>', RV('6.3.4.1.3/p3/3)e)'), 'participant-type' in x, 'unknown',
            x.get('participant-type'))
    refs = xml_all_local(body, 'transmission-participant-reference')
    t.check(step, '<transmission-participant-reference> in <track-info>', RV('6.3.4.1.3/p3/3)f)'),
            len(refs) >= 1 and all(r_.isdigit() for r_ in refs), 'the temporary identifier of probe-b', refs)
    t.check(step, '<transmission-indicator> (available: a normal call)', RV('6.3.4.1.3/p3/3)g)'),
            'transmission-indicator' in x, 'present', x.get('transmission-indicator'))

    step = 'the queued requests of probe-c and probe-n go to the controlling function (TS 24.581 clause 6.5.2.3.3)'
    after = merged_at or 1e12
    ups = v.sent_to(lport, 'Transmission Request', after=after - 0.5) if lport else []
    c_up = first([e for e in ups if fields_of(e).get('User ID') == c_id])
    n_up = first([e for e in ups if fields_of(e).get('User ID') == n_id])
    c_rel = sent_at(r, 'C', 'Transmission Release') or 1e12
    lim = ('not done for MCVideo: src/server/non_controlling.cpp:296 keeps the active queue at the switch for MCPTT only '
           '(docs/LIMITATIONS.md: "Not done: ... the MCVideo transmission request queue at the switch")')
    t.check(step, 'a Transmission Request for each queued request, in their order, before any new request of the '
            'clients', R('6.5.2.3.3/p1/2.a.'), c_up is not None and n_up is not None and c_up['time'] <= n_up['time']
            and n_up['time'] < c_rel, 'probe-c\'s, then probe-n\'s', [fields_of(e).get('User ID') for e in ups],
            lim if c_up is None and n_up is None else '')
    t.check(step, 'the fields the client included (Transmission Priority 1)', R('6.5.2.3.3/p1/2.a.i.'),
            fields_of(c_up).get('Transmission Priority') == 1 and fields_of(n_up).get('Transmission Priority') == 1,
            '1 and 1', (fields_of(c_up).get('Transmission Priority'), fields_of(n_up).get('Transmission Priority')),
            lim if c_up is None and n_up is None else '')
    tn = track(n_up)
    t.check(step, 'probe-n\'s Track Info: the temporary identifier at the end of its references', R('6.5.2.3.3/p1/2.a.ii.'),
            tn is not None and len(tn[2] or []) == 2 and tn[2][0] == 42 and tn[1] == 'PROB', '[42, <id>], PROB kept', tn,
            lim if c_up is None and n_up is None else '')
    tcx = track(c_up)
    t.check(step, 'probe-c\'s request had no Track Info: one is added', R('6.5.2.3.3/p1/2.a.iii.'), tcx is not None,
            'Track Info', tcx,
            lim if c_up is None and n_up is None else '')
    t.check(step, '<Queueing Capability> the negotiated mc_queueing (1)', R('6.5.2.3.3/p1/2.a.iii.A.'),
            tcx is not None and tcx[0] == 1, 1, tcx[0] if tcx else None,
            lim if c_up is None and n_up is None else '')
    t.check(step, '<Participant Type> "unknown" (no <participant-type> in the lab\'s group documents)',
            R('6.5.2.3.3/p1/2.a.iii.B.'), tcx is not None and tcx[1] == 'unknown', 'unknown', tcx[1] if tcx else None,
            lim if c_up is None and n_up is None else '')
    t.check(step, 'the temporary identifier as the first <Transmission Participant Reference>',
            R('6.5.2.3.3/p1/2.a.iii.C.'), tcx is not None and len(tcx[2] or []) == 1, 'one reference',
            tcx[2] if tcx else None,
            lim if c_up is None and n_up is None else '')
