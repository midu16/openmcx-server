#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Active MCPTT server probe, family floor, the multi-talker cases (MP.floor.mt1-mt12): TS 24.380 multi-talker floor
control at the controlling MCPTT function (clauses 6.3.4.4.7a, 6.3.4.4.2 step 6, the Floor Release Multi Talker of
clauses 6.3.4.4.3, 6.3.4.4.6, 6.3.4.4.11, 6.3.4.5.4, 6.3.4.5.5 and its forwarding in clauses 6.3.5.4.11, 6.3.5.5.10,
message 8.2.14), crafted with mcp_fc.py as the other floor cases (mcp_cases_floor.py, whose helpers are used here).

They run on the base lab with the multi-talker extra (`mcv_lab.py multi-talker <lab> --service mcptt`): the group
ptt-mt (sip:ptt-mt@<domain>), a copy of ptt-field with <multi-talker-control> "true", <max-number-simultaneous-talkers>
2, <audio-mixing-entity> "UE", <multi-talker-allowed> for probe-a, probe-b and probe-c, not for probe-n. Floor
priorities (ptt-field): probe-a cap 90 and floor pre-emptive from 75 (it offers mc_priority 99 as the caller),
probe-b cap 50, probe-c and probe-n cap 10. Elsewhere each case records one 'na' check.

Decisions (openmcx-conformance-tests PLAN_MULTI_TALKER.md, user 2026-12-21): D1 the clients mix (the server forwards
each talker's RTP unchanged, with the Audio SSRC its Floor Granted assigned); D2 every other participant gets the
Floor Taken and the media ("floor participants ... that will listen ... according to local policy", 6.3.4.4.7a 3.c);
D3 a member without <multi-talker-allowed> is arbitrated as in a single-talker group (6.3.5.4.4 p2 forwards only
the requests of allowed members below the maximum).

Timers: the lab's (mcp_cases_floor.py): T1 4 s, T3 3 s; site.json <fc-timers-counters> when the lab sets them.

Specifications: TS 24.380 V19.2.0 (Rel-19).
"""

import json

from mcv_probe import S, case, pcap_udp, tc_field
from mcp_cases_floor import (R, ack, at, bit, cause, fl, fw, got, lab_kind, mcptt_id, members, names, qinfo, req, rtp,
                             sent_rtp, setup)

G = 'ptt-mt'
FRMT = 'Floor Release Multi Talker'
SSRC = 'Audio SSRC of Granted Participant'
USERS_FIELD, SSRCS_FIELD = 'List of Granted Users', 'List of SSRCs'
A_SDP = {'fmtp': 'mc_floor_ssrc={{tc_ssrc}};mc_queueing;mc_priority=99'}   # probe-a calls: granted priority up to 90


# ------------------------------------------------------------------------------
def mt_lab(t):
    """Whether the case runs: the base lab with the multi-talker extra (ptt-mt with "multi_talker"); else one 'na'."""
    found = lab_kind(t)
    if found == 'base':
        site = json.loads((t.lab.directory / 'generated/site.json').read_text())
        mt = next((g.get('multi_talker') for g in site.get('groups', []) if g['id'] == f'sip:{G}@{t.lab.domain}'),
                  None)
        if mt and mt.get('max_talkers') == 2:
            return True
        found = 'base without the multi-talker extra'
    t.check('lab', 'the case needs the base lab with the multi-talker extra (mcv_lab.py multi-talker)', '', 'na',
            f'base, {G} max 2 talkers', found)
    return False


def timers(t):
    site = json.loads((t.lab.directory / 'generated/site.json').read_text())
    found = site.get('service_config', {}).get('mcptt', {}).get('fc_timers_counters', {})
    return found.get('t1', 4000) / 1000, found.get('t3', 3000) / 1000


def call(t, invited='BCN'):
    """probe-a calls ptt-mt (mc_priority 99); probe-b, probe-c and probe-n take the server's INVITE."""
    return setup(t, invited=invited, grp=G, sdp=A_SDP)


def uas(t):
    return members(t, 'ABCN', grp=G)


def two_talkers():
    """probe-b (50) then probe-c (10) granted, each acknowledging; probe-c's grant is the multi-talker one."""
    return [req('b-req', 'B', priority=50), fw('b-granted', 'B', 'Floor Granted'), ack('b-ack', 'B', 1),
            rtp('b-rtp0', 'B', count=5),
            req('c-req', 'C', priority=10), fw('c-granted', 'C', 'Floor Granted'), ack('c-ack', 'C', 1),
            rtp('c-rtp0', 'C', count=5), S.wait(0.3)]


def mt(entry):
    return bit(entry, 'multi-talker')


def ssrc_of(r, step):
    return tc_field(r.tc_of(step), SSRC)


def sent_ssrc(r, name):
    """The RTP SSRC an rtp step sent with."""
    return next((e.get('ssrc') for e in r.log if e.get('kind') == 'media' and e.get('dir') == 'out'
                 and e.get('step') == name), None)


def rtp_ssrcs(t, r, ua, start, end):
    """The SSRCs of the RTP packets the MCPTT server sent to a UA's audio port in [start, end], one per packet."""
    from mcp_cases_floor import audio_port
    port, ip = audio_port(r, ua), r.ua(ua).get('ip')
    out = []
    for stamp, src, _, dst, dport, payload in pcap_udp(t.probe.media_pcap):
        if src != t.probe.server_ip or dst != ip or dport != port or not start <= stamp <= end:
            continue
        if len(payload) < 12 or payload[0] >> 6 != 2 or 200 <= payload[1] <= 204:
            continue
        out.append(int.from_bytes(payload[8:12], 'big'))
    return out


def window(r, name, pad=0.4):
    first, last = sent_rtp(r, name)
    return (first - 0.05, last + pad) if first else (None, None)


def frmts(r, start, end, ua_names='ABCN'):
    """{ua: [Floor Release Multi Talker entries]} received in [start, end]."""
    return {u: got(r, u, start, end, FRMT) for u in ua_names}


def frmt_ok(entry, t, ua, ssrc):
    return (entry is not None and tc_field(entry, 'User ID') == mcptt_id(t, ua) and ssrc is not None
            and tc_field(entry, SSRC) == ssrc)


def first(entries):
    return entries[0] if entries else None


def show(entry):
    return entry and (tc_field(entry, 'User ID'), tc_field(entry, SSRC))


# ------------------------------------------------------------------------------
@case('MP.floor.mt1', 'Multi-talker group (ptt-mt, max 2): a second Floor Request while another talks is granted with '
                      'the I-bit and its own Audio SSRC; every other participant gets Floor Taken with the I-bit, the '
                      'new talker, the List of Granted Users and the List of SSRCs')
def _(t):
    if not mt_lab(t):
        return
    steps = call(t) + two_talkers() + [
        fl('c-rel', 'C', 'Floor Release'), S.wait(0.5), fl('b-rel', 'B', 'Floor Release'), S.wait(0.5),
        S.bye('bye', 'call')]
    r = t.run(uas=uas(t), steps=steps)
    b_g, c_g = r.tc_of('b-granted'), r.tc_of('c-granted')
    t.check('probe-b asks for the idle floor', 'plumbing: Floor Granted, single talker (no I-bit)', R('6.3.4.4.2/p1/1.'),
            b_g is not None and not mt(b_g), 'Floor Granted without I', b_g and tc_field(b_g, 'Floor Indicator'))
    step = 'probe-c (allowed, below the maximum) asks while probe-b talks'
    t.check(step, 'media of both allowed: Floor Granted to probe-c', R('6.3.4.4.7a/p1/1.', '6.3.4.4.7a/p1/3.',
                                                                         '6.3.5.4.4/p2/1.'),
            c_g is not None, 'Floor Granted', c_g and c_g.get('msg'))
    t.check(step, 'the Floor Granted has the Duration (T2), the granted Floor Priority (10), the I-bit and an Audio '
            'SSRC other than probe-b\'s', R('6.3.4.4.7a/p1/3.#2'),
            c_g is not None and tc_field(c_g, 'Duration') is not None and tc_field(c_g, 'Floor Priority') == 10
            and mt(c_g) and isinstance(ssrc_of(r, 'c-granted'), int) and ssrc_of(r, 'c-granted') != ssrc_of(r, 'b-granted'),
            'Duration, 10, I, SSRC != probe-b\'s',
            c_g and (tc_field(c_g, 'Duration'), tc_field(c_g, 'Floor Priority'), tc_field(c_g, 'Floor Indicator'),
                     ssrc_of(r, 'c-granted'), ssrc_of(r, 'b-granted')))
    start, end = at(r, 'c-req') or 0, (at(r, 'c-rel') or float('inf'))
    talkers = [mcptt_id(t, 'B'), mcptt_id(t, 'C')]
    ssrcs = [ssrc_of(r, 'b-granted'), ssrc_of(r, 'c-granted')]
    for u, row in (('A', '6.3.5.4.10/p2/1.'), ('N', '6.3.5.4.10/p2/1.'), ('B', '6.3.5.5.9/p3/1.')):
        taken = first(got(r, u, start, end, 'Floor Taken'))
        before = [tc_field(e, 'Message Sequence Number') for e in r.tc(ua=u)
                  if e['t'] < start and e.get('msg') in ('Floor Taken', 'Floor Idle')]
        msn = [before[-1] if before else None, tc_field(taken, 'Message Sequence Number')]
        who = 'probe-b, the other talker' if u == 'B' else f'the listener probe-{u.lower()}'
        t.check(f'{step}: {who}', 'Floor Taken with the I-bit', R('6.3.4.4.7a/p1/3.#3', row),
                taken is not None and mt(taken), 'Floor Taken, I', taken and tc_field(taken, 'Floor Indicator'))
        t.check(f'{step}: {who}', "the Floor Taken: Granted Party's Identity probe-c, Message Sequence Number + 1 (the "
                'last Floor Idle / Taken to it; present to the talker probe-b), List of Granted Users probe-b and '
                'probe-c, List of SSRCs their Audio SSRCs',
                R('6.3.4.4.7a/p1/3.#3', '6.3.4.4.2/p1/6.'),
                taken is not None and tc_field(taken, "Granted Party's Identity") == mcptt_id(t, 'C')
                and isinstance(msn[1], int)
                and (u == 'B' or isinstance(msn[0], int) and msn[1] == (msn[0] + 1) % 65536)
                and sorted(tc_field(taken, USERS_FIELD) or []) == sorted(talkers)
                and sorted(tc_field(taken, SSRCS_FIELD) or []) == sorted(s for s in ssrcs if s is not None)
                and None not in ssrcs,
                f'C, msn+1, {talkers}, {ssrcs}',
                taken and (tc_field(taken, "Granted Party's Identity"), msn, tc_field(taken, USERS_FIELD),
                           tc_field(taken, SSRCS_FIELD)))


# ------------------------------------------------------------------------------
@case('MP.floor.mt2', "Multi-talker media: each talker's RTP (with its Audio SSRC) reaches the other participants "
                      "unchanged, also the other talker; a talker's own RTP is not echoed; RTP of a participant "
                      "without permission is still dropped")
def _(t):
    if not mt_lab(t):
        return
    steps = call(t) + two_talkers() + [
        rtp('b-rtp', 'B', count=25), S.wait(0.3), rtp('c-rtp', 'C', count=25), S.wait(0.3),
        rtp('n-rtp', 'N', count=25, ssrc=None), S.wait(0.5),
        fl('c-rel', 'C', 'Floor Release'), S.wait(0.3), fl('b-rel', 'B', 'Floor Release'), S.wait(0.5),
        S.bye('bye', 'call')]
    r = t.run(uas=uas(t), steps=steps)
    for talker, other, name in (('B', 'C', 'b-rtp'), ('C', 'B', 'c-rtp')):
        ssrc = sent_ssrc(r, name)
        granted = ssrc_of(r, f'{talker.lower()}-granted')
        s, e = window(r, name)
        to = {u: rtp_ssrcs(t, r, u, s, e) if s else [] for u in 'ABCN'}
        listeners = [u for u in 'AN' + other]
        step = f"probe-{talker.lower()}'s RTP with the Audio SSRC of its Floor Granted ({granted})"
        t.check(step, 'forwarded to probe-a, probe-n and the other talker, with that SSRC (mixing in the UE: D1)',
                R('6.3.4.4.7a/p1/3.', '6.3.5.5.9/p3/3.'),
                ssrc is not None and ssrc == granted and all(to[u].count(ssrc) >= 15 for u in listeners),
                '>= 15 packets each with the SSRC', {u: to[u].count(ssrc) if ssrc else 0 for u in listeners})
        t.check(step, 'not sent back to the talker', R('6.3.4.4.7a/p1/3.'), s is not None and ssrc not in to[talker],
                0, to[talker].count(ssrc) if s else None)
    s, e = window(r, 'n-rtp')
    leaked = sum(len(rtp_ssrcs(t, r, u, s, e)) for u in 'ABC') if s else None
    t.check('RTP of probe-n (no permission) while probe-b and probe-c have it', 'not forwarded',
            R('6.3.5.4.6/p1/1.', '6.3.5.4.10/p2/3.'), leaked == 0, 0, leaked)


# ------------------------------------------------------------------------------
@case('MP.floor.mt3', 'Floor Release of one of two talkers: Floor Release Multi Talker (its User ID and SSRC) to the '
                      'others, the floor stays taken (another allowed request is a multi-talker grant); its later RTP '
                      'is not forwarded; the last talker\'s release: Floor Idle')
def _(t):
    if not mt_lab(t):
        return
    steps = call(t) + two_talkers() + [
        fl('b-rel', 'B', 'Floor Release'), fw('c-frmt', 'C', FRMT), S.wait(0.5),
        rtp('b-late', 'B', count=20), rtp('c-rtp', 'C', count=20), S.wait(0.3),
        req('a-req', 'A', priority=40), fw('a-granted', 'A', 'Floor Granted'), ack('a-ack', 'A', 1),
        rtp('a-rtp', 'A', count=5),
        fl('a-rel', 'A', 'Floor Release'), S.wait(0.5),
        fl('c-rel', 'C', 'Floor Release'), fw('b-idle', 'B', 'Floor Idle'), S.wait(0.5),
        S.bye('bye', 'call')]
    r = t.run(uas=uas(t), steps=steps)
    rel = at(r, 'b-rel') or 0
    b_ssrc = ssrc_of(r, 'b-granted')
    seen = frmts(r, rel, rel + 1.5)
    step = 'probe-b (one of the two talkers) sends Floor Release'
    t.check(step, 'Floor Release Multi Talker to the others: probe-a, probe-n (not permitted, Floor Taken) and probe-c '
            '(permitted); none to probe-b', R('6.3.4.4.6/p1/5.', '6.3.5.4.11/p1/1.', '6.3.5.5.10/p1/1.'),
            all(seen[u] for u in 'ACN') and not seen['B'], 'A, C, N; not B', {u: len(v) for u, v in seen.items()})
    t.check(step, 'the Floor Release Multi Talker has the User ID probe-b and its Audio SSRC',
            R('6.3.4.4.6/p1/5.#2'), all(frmt_ok(first(seen[u]), t, 'B', b_ssrc) for u in 'ACN'),
            (mcptt_id(t, 'B'), b_ssrc), {u: show(first(seen[u])) for u in 'ACN'})
    idle = [e for u in 'ACN' for e in got(r, u, rel, at(r, 'a-req') or rel + 1, 'Floor Idle')]
    a_g = r.tc_of('a-granted')
    t.check(step, "the floor stays 'G: Floor Taken' (probe-c still talks): no Floor Idle; probe-a's request is a "
            'multi-talker grant (I-bit)', R('6.3.4.4.6/p1/5.', '6.3.5.4.11/p1/2.', '6.3.5.5.10/p1/2.'),
            not idle and a_g is not None and mt(a_g), 'no Floor Idle, Floor Granted I',
            (names(idle), a_g and tc_field(a_g, 'Floor Indicator')))
    s, e = window(r, 'b-late')
    late = sum(rtp_ssrcs(t, r, u, s, e).count(b_ssrc) for u in 'ACN') if s else None
    t.check("probe-b's RTP after its Floor Release", 'not forwarded', R('6.3.4.4.6/p1/1.'), late == 0, 0, late)
    c_ssrc = ssrc_of(r, 'c-granted')
    s, e = window(r, 'c-rtp')
    kept = rtp_ssrcs(t, r, 'A', s, e).count(c_ssrc) if s else 0
    t.check("probe-c's RTP after probe-b's release", 'still forwarded', R('6.3.4.4.6/p1/5.'), kept >= 15, '>= 15', kept)
    last = at(r, 'c-rel') or 0
    idles = {u: got(r, u, last, last + 1.5, 'Floor Idle') for u in 'ABN'}
    t.check('probe-c, the last talker, sends Floor Release', "the talker list is empty: 'G: Floor Idle' (Floor Idle to "
            'the others)', R('6.3.4.4.6/p1/5.'), all(idles.values()), 'Floor Idle to A, B, N',
            {u: len(v) for u, v in idles.items()},
            f"Floor Release Multi Talker as well: {names([x for u in 'ABN' for x in got(r, u, last, last + 1.5, FRMT)])}")


# ------------------------------------------------------------------------------
@case('MP.floor.mt4', 'Multi-talker group at the maximum (2 talkers): a Floor Request without pre-emptive priority is '
                      'handled as in a single-talker group: queued (Floor Queue Position Info), not granted')
def _(t):
    if not mt_lab(t):
        return
    steps = call(t) + two_talkers() + [
        req('a-req', 'A', priority=40), fw('a-queued', 'A', 'Floor Queue Position Info'),
        S.wait(0.5),
        fl('a-rel', 'A', 'Floor Release'), S.wait(0.3),
        fl('c-rel', 'C', 'Floor Release'), S.wait(0.3), fl('b-rel', 'B', 'Floor Release'), S.wait(0.5),
        S.bye('bye', 'call')]
    r = t.run(uas=uas(t), steps=steps)
    s = at(r, 'a-req') or 0
    q = r.tc_of('a-queued')
    grants = got(r, 'A', s, at(r, 'a-rel') or s + 1, 'Floor Granted')
    revokes = [e for u in 'BC' for e in got(r, u, s, at(r, 'a-rel') or s + 1, 'Floor Revoke')]
    step = 'probe-a (priority 40, not pre-emptive, queueing) asks while probe-b and probe-c talk'
    t.check(step, 'not granted and nobody revoked: queued with Floor Queue Position Info',
            R('6.3.4.4.7a/p1/1.', '6.3.5.4.4/p5/8.'), q is not None and not grants and not revokes,
            'Floor Queue Position Info, no grant, no revoke', (q and q.get('msg'), names(grants), names(revokes)))
    info = qinfo(q)
    t.check(step, 'the Queue Info has the queue position and the floor priority (40)', R('6.3.5.4.4/p5/8.#2'),
            info is not None and info.get('priority') == 40 and isinstance(info.get('position'), int), '40', info)


# ------------------------------------------------------------------------------
@case('MP.floor.mt5', 'Multi-talker group at the maximum: a pre-emptive Floor Request revokes the lowest-priority '
                      'talker (#4) and is queued first; the revoked talker\'s Floor Release: Floor Release Multi Talker '
                      'and the queued request granted (I-bit)')
def _(t):
    if not mt_lab(t):
        return
    steps = call(t) + two_talkers() + [
        req('a-req', 'A', priority=90), fw('c-revoke', 'C', 'Floor Revoke'),
        fw('a-queued', 'A', 'Floor Queue Position Info', since='dialog'),
        fl('c-rel', 'C', 'Floor Release'), fw('a-granted', 'A', 'Floor Granted', timeout=3), ack('a-ack', 'A', 1),
        rtp('a-rtp', 'A', count=5),
        fl('a-rel', 'A', 'Floor Release'), S.wait(0.3), fl('b-rel', 'B', 'Floor Release'), S.wait(0.5),
        S.bye('bye', 'call')]
    r = t.run(uas=uas(t), steps=steps)
    s = at(r, 'a-req') or 0
    revoke = r.tc_of('c-revoke')
    b_revoked = got(r, 'B', s, at(r, 'c-rel') or s + 1, 'Floor Revoke')
    step = 'probe-a (90, pre-emptive) asks while probe-b (50) and probe-c (10) talk'
    t.check(step, 'the floor revoked from the lowest-priority talker probe-c, not from probe-b',
            R('6.3.4.4.7a/p1/1.', '6.3.4.4.7a/p1/2.'), revoke is not None and not b_revoked,
            'Floor Revoke to C only', (revoke and revoke.get('msg'), names(b_revoked)))
    t.check(step, 'the Floor Revoke has cause #4 (Media Burst pre-empted)', R('6.3.4.4.7a/p1/2.'), cause(revoke) == 4,
            4, cause(revoke))
    q = r.tc_of('a-queued')
    info = qinfo(q)
    t.check(step, 'probe-a queued in front: Floor Queue Position Info with position 1 and its priority (90)',
            R('6.3.4.4.7a/p1/2.', '6.3.4.4.7a/p1/2.#2'), info is not None and info.get('position') == 1
            and info.get('priority') == 90, 'position 1, priority 90', info)
    rel = at(r, 'c-rel') or 0
    c_ssrc = ssrc_of(r, 'c-granted')
    seen = frmts(r, rel, rel + 1.5)
    step = "probe-c releases in 'G: pending Floor Revoke'"
    t.check(step, 'Floor Release Multi Talker to the others with probe-c\'s User ID and Audio SSRC',
            R('6.3.4.5.4/p1/4.', '6.3.4.5.4/p1/5.', '6.3.4.5.4/p1/5.#2'),
            # none about probe-c to probe-c itself (a later one about another talker may follow in the window)
            all(frmt_ok(first(seen[u]), t, 'C', c_ssrc) for u in 'ABN')
            and not any(tc_field(e, 'User ID') == mcptt_id(t, 'C') for e in seen['C']),
            (mcptt_id(t, 'C'), c_ssrc), {u: show(first(seen[u])) for u in 'ABCN'})
    a_g = r.tc_of('a-granted')
    t.check(step, 'the queue is not empty: the queued probe-a is granted, with the I-bit (probe-b still talks)',
            R('6.3.4.5.4/p1/6.', '6.3.4.4.7a/p1/3.#2'), a_g is not None and mt(a_g), 'Floor Granted I',
            a_g and tc_field(a_g, 'Floor Indicator'))


# ------------------------------------------------------------------------------
@case('MP.floor.mt6', 'T1 (End of RTP media) of one of two talkers: Floor Release Multi Talker for it, the other '
                      'talker keeps the floor and its media is forwarded; the silent talker\'s later RTP is not')
def _(t):
    if not mt_lab(t):
        return
    t1, _ = timers(t)
    keep = int((t1 + 2.5) / 0.04)
    steps = call(t) + two_talkers() + [
        rtp('b-rtp', 'B', count=10),
        rtp('c-keep', 'C', count=keep, interval=0.04),        # probe-c talks on past probe-b's T1
        rtp('b-late', 'B', count=20), S.wait(0.3),
        fl('c-rel', 'C', 'Floor Release'), S.wait(0.5),
        S.bye('bye', 'call')]
    r = t.run(uas=uas(t), steps=steps)
    _, last = sent_rtp(r, 'b-rtp')
    b_ssrc = ssrc_of(r, 'b-granted')
    seen = frmts(r, last or 0, (last or 0) + t1 + 2.0) if last else {u: [] for u in 'ABCN'}
    f = first(seen['A'])
    delay = round(f['t'] - last, 2) if f and last else None
    step = f'probe-b sends no RTP for T1 ({t1:g} s) while probe-c talks'
    t.check(step, 'Floor Release Multi Talker to the others (probe-a, probe-c, probe-n), none to probe-b, at T1',
            R('6.3.4.4.3/p1/5.'), all(seen[u] for u in 'ACN') and not seen['B'] and delay is not None
            and t1 - 0.7 <= delay <= t1 + 1.5, f'A, C, N after ~{t1:g} s', ({u: len(v) for u, v in seen.items()}, delay))
    t.check(step, 'the Floor Release Multi Talker has the User ID probe-b and its Audio SSRC', R('6.3.4.4.3/p1/5.#2'),
            all(frmt_ok(first(seen[u]), t, 'B', b_ssrc) for u in 'ACN'), (mcptt_id(t, 'B'), b_ssrc),
            {u: show(first(seen[u])) for u in 'ACN'})
    c_ssrc = ssrc_of(r, 'c-granted')
    s, e = window(r, 'c-keep')
    tail = rtp_ssrcs(t, r, 'A', (f['t'] if f else e) + 0.2, e).count(c_ssrc) if s else 0
    idle = [x for u in 'AN' for x in got(r, u, last or 0, at(r, 'c-rel') or float('inf'), 'Floor Idle')]
    t.check(step, "probe-c keeps the floor ('G: Floor Taken', no Floor Idle) and its RTP is forwarded after it",
            R('6.3.4.4.3/p1/5.'), not idle and tail >= 10, 'no Floor Idle, >= 10 packets', (names(idle), tail))
    s, e = window(r, 'b-late')
    late = sum(rtp_ssrcs(t, r, u, s, e).count(b_ssrc) for u in 'ACN') if s else None
    t.check("probe-b's RTP after its T1 expired", 'not distributed to the others', R('6.3.4.4.3/p1/3.'), late == 0, 0,
            late)


# ------------------------------------------------------------------------------
@case('MP.floor.mt7', 'One of two talkers leaves the call (BYE): Floor Release Multi Talker for it to the others, the '
                      'other talker keeps the floor')
def _(t):
    if not mt_lab(t):
        return
    steps = call(t) + two_talkers() + [
        S.bye('b-leaves', 'b-inv', ua='B'), S.wait(1.5),
        rtp('c-rtp', 'C', count=20), S.wait(0.3),
        fl('c-rel', 'C', 'Floor Release'), S.wait(0.5),
        S.bye('bye', 'call')]
    r = t.run(uas=uas(t), steps=steps)
    left = (r.sent('b-leaves') or {}).get('time')
    b_ssrc = ssrc_of(r, 'b-granted')
    seen = frmts(r, left, left + 1.5, 'ACN') if left else {u: [] for u in 'ACN'}
    step = 'probe-b, one of the two talkers, sends BYE'
    t.check(step, 'Floor Release Multi Talker to probe-a, probe-c, probe-n with probe-b\'s User ID and Audio SSRC',
            R('6.3.4.4.11/p1/2.', '6.3.4.4.11/p1/2.#2'),
            all(frmt_ok(first(seen[u]), t, 'B', b_ssrc) for u in 'ACN'), (mcptt_id(t, 'B'), b_ssrc),
            {u: show(first(seen[u])) for u in 'ACN'})
    c_ssrc = ssrc_of(r, 'c-granted')
    s, e = window(r, 'c-rtp')
    kept = rtp_ssrcs(t, r, 'A', s, e).count(c_ssrc) if s else 0
    idle = [x for u in 'AN' for x in got(r, u, left or 0, at(r, 'c-rel') or float('inf'), 'Floor Idle')] if left else []
    t.check(step, "the floor stays 'G: Floor Taken': no Floor Idle, probe-c's RTP still forwarded",
            R('6.3.4.4.11/p1/2.'), left is not None and not idle and kept >= 15, 'no Floor Idle, >= 15 packets',
            (names(idle), kept))


# ------------------------------------------------------------------------------
@case('MP.floor.mt8', 'T3 (Stop talking grace) of a talker revoked by a pre-emptive request in a full multi-talker '
                      'group: Floor Release Multi Talker for it, the queued request granted')
def _(t):
    if not mt_lab(t):
        return
    t1, t3 = timers(t)
    if t3 >= t1:
        t.check('lab', 'the case needs T3 shorter than T1', '', 'na', 'T3 < T1', (t3, t1))
        return
    steps = call(t) + two_talkers() + [
        req('a-req', 'A', priority=90), fw('c-revoke', 'C', 'Floor Revoke'),
        # probe-c sends neither RTP nor a Floor Release: T3 expires before T1
        fw('a-granted', 'A', 'Floor Granted', timeout=t3 + 2), ack('a-ack', 'A', 1),
        fl('a-rel', 'A', 'Floor Release'), S.wait(0.3), fl('b-rel', 'B', 'Floor Release'), S.wait(0.5),
        S.bye('bye', 'call')]
    r = t.run(uas=uas(t), steps=steps)
    revoke = r.tc_of('c-revoke')
    c_ssrc = ssrc_of(r, 'c-granted')
    s = revoke['t'] if revoke else 0
    seen = frmts(r, s, s + t3 + 1.5)
    f = first(seen['B'])
    delay = round(f['t'] - s, 2) if f and revoke else None
    step = f'probe-c revoked (#4) sends nothing for T3 ({t3:g} s)'
    t.check(step, 'Floor Release Multi Talker to the others with probe-c\'s User ID and Audio SSRC, at T3',
            R('6.3.4.5.5/p1/2.', '6.3.4.5.5/p1/3.', '6.3.4.5.5/p1/3.#2'),
            revoke is not None and cause(revoke) == 4 and all(frmt_ok(first(seen[u]), t, 'C', c_ssrc) for u in 'ABN')
            and delay is not None and t3 - 0.7 <= delay <= t3 + 1.0, f'after ~{t3:g} s',
            ({u: show(first(seen[u])) for u in 'ABN'}, delay))
    a_g = r.tc_of('a-granted')
    t.check(step, 'the queue is not empty: probe-a granted (I-bit: probe-b still talks)', R('6.3.4.5.5/p1/4.'),
            a_g is not None and mt(a_g), 'Floor Granted I', a_g and tc_field(a_g, 'Floor Indicator'))


# ------------------------------------------------------------------------------
@case('MP.floor.mt9', 'A member without <multi-talker-allowed> (probe-n) asks while another talks, below the maximum: '
                      'not granted (single-talker arbitration, D3: queued), no multi-talker indication')
def _(t):
    if not mt_lab(t):
        return
    steps = call(t) + [
        req('b-req', 'B', priority=50), fw('b-granted', 'B', 'Floor Granted'), ack('b-ack', 'B', 1),
        rtp('b-rtp', 'B', count=10),
        req('n-req', 'N', priority=10), fw('n-answer', 'N', 'Floor Queue Position Info'), S.wait(0.5),
        fl('n-rel', 'N', 'Floor Release'), S.wait(0.3),
        fl('b-rel', 'B', 'Floor Release'), S.wait(0.5),
        S.bye('bye', 'call')]
    r = t.run(uas=uas(t), steps=steps)
    s, e = at(r, 'n-req') or 0, at(r, 'n-rel') or float('inf')
    grants = got(r, 'N', s, e, 'Floor Granted')
    answer = [x for x in got(r, 'N', s, e) if x.get('msg') in ('Floor Queue Position Info', 'Floor Deny')]
    multi = [x for u in 'ABCN' for x in got(r, u, s, e) if mt(x) or x.get('msg') == FRMT]
    step = 'probe-n (no <multi-talker-allowed>, priority 10, queueing) asks while probe-b talks alone'
    t.check(step, 'not forwarded as a multi-talker request: no Floor Granted; queued or denied as in a single-talker '
            'group', R('6.3.5.4.4/p2/1.', '6.3.5.4.4/p5/8.'), not grants and bool(answer),
            'Floor Queue Position Info (or Floor Deny), no grant', (names(answer), names(grants)))
    t.check(step, 'no message with the I-bit and no Floor Release Multi Talker (still one talker)', R('6.3.5.4.4/p2/1.'),
            not multi, 'none', names(multi))


# ------------------------------------------------------------------------------
@case('MP.floor.mt10', "Multi-talker group, 'G: pending Floor Revoke': the other talker's Floor Release sends Floor "
                       'Release Multi Talker (also to the revoked talker) and leaves the revoke pending: the queued '
                       'pre-emptive request is granted only after the revoked talker releases')
def _(t):
    if not mt_lab(t):
        return
    steps = call(t) + two_talkers() + [
        req('a-req', 'A', priority=90), fw('c-revoke', 'C', 'Floor Revoke'),
        fw('a-queued', 'A', 'Floor Queue Position Info', since='dialog'), S.wait(0.3),
        fl('b-rel', 'B', 'Floor Release'), S.wait(0.2), rtp('b-late', 'B', count=5), S.wait(0.8),
        fl('c-rel', 'C', 'Floor Release'), fw('a-granted', 'A', 'Floor Granted', timeout=3), ack('a-ack', 'A', 1),
        S.wait(0.3), fl('a-rel', 'A', 'Floor Release'), S.wait(0.5),
        S.bye('bye', 'call')]
    r = t.run(uas=uas(t), steps=steps)
    b_rel, c_rel = at(r, 'b-rel') or 0, at(r, 'c-rel') or float('inf')
    b_ssrc = ssrc_of(r, 'b-granted')
    seen = frmts(r, b_rel, c_rel)
    step = "probe-b (not revoked) releases while the Floor Revoke to probe-c is pending"
    t.check(step, "Floor Release Multi Talker with probe-b's User ID and Audio SSRC to probe-a, probe-n and the revoked "
            "probe-c ('U: pending Floor Revoke'), not to probe-b",
            R('6.3.4.5.4/p2/4.', '6.3.4.5.4/p2/4.#2', '6.3.5.6.8/p1/1.'),
            all(frmt_ok(first(seen[u]), t, 'B', b_ssrc) for u in 'ACN') and not seen['B'],
            (mcptt_id(t, 'B'), b_ssrc), {u: show(first(seen[u])) for u in 'ABCN'})
    early = got(r, 'A', b_rel, c_rel, 'Floor Granted')
    t.check(step, 'probe-b removed, the revoke still pending: the queued probe-a is not granted before probe-c releases',
            R('6.3.4.5.4/p2/5.', '6.3.4.5.6/p2/5.'), not early, 'no Floor Granted to A', names(early))
    # a Floor Revoke #3 is the answer to probe-b's own RTP after its release ('U: not permitted but sends media')
    again = [x for x in got(r, 'B', b_rel + 0.05, c_rel)
             if x.get('msg') == 'Floor Granted' or (x.get('msg') == 'Floor Revoke' and cause(x) != 3)]
    t.check(step, 'no Floor Granted resent (T20 stopped) and no Floor Revoke but #3 (T2 stopped) to probe-b',
            R('6.3.4.5.4/p2/2.', '6.3.4.5.4/p2/3.'), not again, 'none', names(again))
    late_ssrc = sent_ssrc(r, 'b-late')
    start, end = window(r, 'b-late')
    leaked = 0 if start is None else sum(1 for u in 'ACN' for x in rtp_ssrcs(t, r, u, start, end) if x == late_ssrc)
    t.check(step, "probe-b's RTP after its Floor Release is not forwarded", R('6.3.4.5.4/p2/1.'),
            start is not None and leaked == 0, 0, leaked)
    a_g = r.tc_of('a-granted')
    t.check("probe-c, still 'U: pending Floor Revoke', releases", 'the queued probe-a is granted',
            R('6.3.5.6.8/p1/2.', '6.3.4.5.4/p1/6.'), a_g is not None, 'Floor Granted', a_g and a_g.get('msg'))


# ------------------------------------------------------------------------------
@case('MP.floor.mt11', "Multi-talker group, 'U: not permitted but sends media': a participant that sends RTP without "
                       'permission (Floor Revoke #3) gets the multi-talker Floor Taken of a second grant and the Floor '
                       'Release Multi Talker of a talker, and stays in that state until its Floor Release')
def _(t):
    if not mt_lab(t):
        return
    steps = call(t) + [
        req('b-req', 'B', priority=50), fw('b-granted', 'B', 'Floor Granted'), ack('b-ack', 'B', 1),
        rtp('b-rtp', 'B', count=5),
        rtp('n-rtp', 'N', count=3), fw('n-revoke', 'N', 'Floor Revoke'),
        req('c-req', 'C', priority=10), fw('c-granted', 'C', 'Floor Granted'), ack('c-ack', 'C', 1),
        rtp('c-rtp', 'C', count=5), S.wait(0.3),
        fl('c-rel', 'C', 'Floor Release'), S.wait(0.5),
        rtp('n-rtp2', 'N', count=3), S.wait(0.3),
        fl('n-rel', 'N', 'Floor Release'), S.wait(0.5),
        fl('b-rel', 'B', 'Floor Release'), S.wait(0.5),
        S.bye('bye', 'call')]
    r = t.run(uas=uas(t), steps=steps)
    revoke = r.tc_of('n-revoke')
    t.check("probe-n sends RTP while probe-b talks", "Floor Revoke #3: 'U: not permitted but sends media'",
            R('6.3.5.4.6/p1/1.'), cause(revoke) == 3, 3, cause(revoke))
    g, rel, n_rel = at(r, 'c-granted') or 0, at(r, 'c-rel') or 0, at(r, 'n-rel') or float('inf')
    # the Floor Taken of probe-c's grant (an earlier one, naming probe-b, may be repeated for want of a Floor Ack)
    taken = [x for x in got(r, 'N', g - 0.2, rel) if x.get('msg') == 'Floor Taken'
             and tc_field(x, "Granted Party's Identity") == mcptt_id(t, 'C')]
    step = "probe-c granted as second talker while probe-n is in 'U: not permitted but sends media'"
    t.check(step, 'Floor Taken with the I-bit to probe-n', R('6.3.5.7.5/p1/1.'), bool(taken) and mt(taken[0]),
            'Floor Taken I', taken and tc_field(taken[0], 'Floor Indicator'))
    c_ssrc = ssrc_of(r, 'c-granted')
    seen = got(r, 'N', rel, rel + 1.0, FRMT)
    t.check("probe-c releases, probe-n still in that state", "Floor Release Multi Talker with probe-c's identity to "
            'probe-n', R('6.3.5.7.6/p1/1.'), frmt_ok(first(seen), t, 'C', c_ssrc), (mcptt_id(t, 'C'), c_ssrc),
            show(first(seen)))
    start, end = window(r, 'n-rtp2')
    n_ssrc = sent_ssrc(r, 'n-rtp2')
    leaked = 0 if start is None else sum(1 for u in 'ABC' for x in rtp_ssrcs(t, r, u, start, end) if x == n_ssrc)
    revokes = got(r, 'N', rel, n_rel, 'Floor Revoke')
    granted = got(r, 'N', g - 0.2, n_rel, 'Floor Granted')
    t.check("probe-n sends RTP again before its Floor Release", "still 'U: not permitted but sends media': its RTP not "
            'forwarded, no Floor Granted', R('6.3.5.7.5/p1/3.', '6.3.5.7.6/p1/2.'),
            start is not None and leaked == 0 and not granted, 'not forwarded, no grant',
            {'leaked': leaked, 'revokes': len(revokes), 'granted': names(granted)})


# ------------------------------------------------------------------------------
@case('MP.floor.mt12', 'Floor Ack retransmission of a multi-talker Floor Taken (TS 24.380 8.2.13): once a talker\'s '
                       'Floor Release Multi Talker is sent, a Floor Taken naming that talker is not repeated; one naming '
                       'a talker who still talks is')
def _(t):
    if not mt_lab(t):
        return
    # probe-a and probe-n never send a Floor Ack: the server repeats its Floor Taken to them (1 s apart, the lab's
    # default) until a later message to them ends that.
    steps = call(t) + [
        req('b-req', 'B', priority=50), fw('b-granted', 'B', 'Floor Granted'), ack('b-ack', 'B', 1),
        rtp('b-rtp0', 'B', count=5),
        req('c-req', 'C', priority=10), fw('c-granted', 'C', 'Floor Granted'), ack('c-ack', 'C', 1),
        rtp('c-rtp0', 'C', count=3),
        fl('c-rel', 'C', 'Floor Release'), fw('a-frmt', 'A', FRMT), S.wait(2.8),
        req('c-req2', 'C', priority=10), fw('c-granted2', 'C', 'Floor Granted'), ack('c-ack2', 'C', 1),
        rtp('c-rtp1', 'C', count=3),
        fl('b-rel', 'B', 'Floor Release'), fw('a-frmt2', 'A', FRMT), S.wait(2.8),
        fl('c-rel2', 'C', 'Floor Release'), fw('a-idle', 'A', 'Floor Idle'), S.wait(0.5),
        S.bye('bye', 'call')]
    r = t.run(uas=uas(t), steps=steps)

    def taken_naming(ua, who, start, end):
        return [x for x in got(r, ua, start, end, 'Floor Taken')
                if tc_field(x, "Granted Party's Identity") == mcptt_id(t, who)]

    g, rel = at(r, 'c-granted') or 0, at(r, 'c-rel') or 0
    before = {u: len(taken_naming(u, 'C', g - 0.2, rel)) for u in 'AN'}
    seen = frmts(r, rel, rel + 1.0, 'AN')
    stale = {u: len(taken_naming(u, 'C', rel + 0.01, rel + 2.8)) for u in 'AN'}
    step = 'probe-c, the second talker, releases before probe-a and probe-n acknowledge its Floor Taken'
    t.check(step, "the Floor Taken naming probe-c had reached probe-a and probe-n, and its Floor Release Multi Talker "
            'follows', R('6.3.4.4.6/p1/5.'), all(before.values()) and all(seen.values()),
            'Floor Taken, then Floor Release Multi Talker',
            {'taken': before, 'frmt': {u: len(v) for u, v in seen.items()}})
    t.check(step, 'no Floor Taken naming probe-c after its Floor Release Multi Talker (not repeated for the missing '
            'Floor Ack)', R('6.3.4.4.6/p1/5.'), all(before.values()) and not any(stale.values()), 0, stale)
    g2, rel_b = at(r, 'c-granted2') or 0, at(r, 'b-rel') or 0
    kept = {u: len(taken_naming(u, 'C', rel_b + 0.01, rel_b + 2.8)) for u in 'AN'}
    step = "probe-c granted again, then probe-b releases before probe-a and probe-n acknowledge probe-c's Floor Taken"
    t.check(step, 'the Floor Taken naming probe-c (still talking) is repeated after the Floor Release Multi Talker of '
            'probe-b', R('6.3.4.4.6/p1/5.'), g2 > 0 and all(kept.values()), '>= 1 to each', kept)
