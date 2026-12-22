#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Active MCVideo server probe, family tc (rows2/probe-tc.csv): TS 24.581 transmission control server procedures
(controlling function, clause 6.3), crafted with mcv_tc.py. Edited by the tc family only; API in mcv_probe.py and
MCV_PROBE.md.

The calls are group calls between the probe users on video-field (no real client is affiliated to it) or video-chat.
What the server forwards is read from the UDP capture at the MCVideo server (RTP from the server to each probe's video
port, by SSRC); the lab-only transmission control commands of src/mcvideo/lab_commands.cpp (tc-reject-receive,
tc-reception-end, tc-end) stand for decisions TS 24.581 leaves to the server's arbitration logic. They are sent
through the server's control FIFO when its event log shows the state they need (Cue).

Specifications: TS 24.581 V19.2.0 (Rel-19), TS 24.281 V19.6.0 (Rel-19).
"""

import json
import re
import struct
import threading
import time

from mcv_probe import S, VIDEO_INFO, case, pcap_udp, ref, tc_field, tc_fields

T = '24.581@19.2.0:'
DLG = {'A': 'call', 'B': 'b-inv', 'C': 'c-inv'}
USERS = {'A': 'probe-a', 'B': 'probe-b', 'C': 'probe-c'}
EMERGENCY = ('<emergency-ind><mcvideoBoolean>true</mcvideoBoolean></emergency-ind>'
             '<alert-ind><mcvideoBoolean>false</mcvideoBoolean></alert-ind>')
EMERGENCY_CANCEL = '<emergency-ind><mcvideoBoolean>false</mcvideoBoolean></emergency-ind>'
IMMINENT = '<imminentperil-ind><mcvideoBoolean>true</mcvideoBoolean></imminentperil-ind>'
IMMINENT_CANCEL = '<imminentperil-ind><mcvideoBoolean>false</mcvideoBoolean></imminentperil-ind>'
QUEUE = 'mc_transmission_ssrc={{tc_ssrc}};mc_queueing'
NO_QUEUE = 'mc_transmission_ssrc={{tc_ssrc}}'
IMPLICIT = 'mc_transmission_ssrc={{tc_ssrc}};mc_queueing;mc_implicit_request'
# A crafted Track Info field (TS 24.581 clause 9.2.3.13): Queueing Capability 1, Participant Type "PROB" (4 octets, no
# padding), one Transmission Participant Reference 0x0000002a.
TRACK_INFO = (bytes([1, 4]) + b'PROB' + struct.pack('>I', 42)).hex()


NO_BROADCAST = 'src/mcvideo/transmission_control.cpp:281-315: no broadcast check (only the initiator may transmit)'


def R(*items):
    """The refs of TS 24.581 items given as '6.3.4.3.3/p1/1.a.'."""
    return ref(*(T + i for i in items))


def group(t, name='video-field'):
    return f'sip:{name}@{t.lab.domain}'


def members(t, names='ABC', grp='video-field', **extra):
    """The crafted UAs of a call on a group: A, B, C (probe-a, -b, -c), each affiliated to it."""
    return {n: dict(user=USERS[n], affiliate=[group(t, grp)], **extra.get(n, {})) for n in names}


def setup(t, invited='BC', grp='video-field', **kw):
    """A calls the group; the others take the server's INVITE (auto answer, 200)."""
    steps = [S.group_call('call', group(t, grp), **kw)]
    for n in invited:
        steps.append(S.expect(DLG[n], 'INVITE', ua=n, timeout=6))
    steps.append(S.wait(0.5))
    return steps


def tc(name, ua, msg, fields=(), **kw):
    return S.tc(name, DLG[ua], msg, fields, ua=ua, **kw)


def tc_wait(name, ua, msg, timeout=4, **kw):
    return S.tc_wait(name, DLG[ua], msg, ua=ua, timeout=timeout, **kw)


def rtp(name, ua, count=25, ssrc='granted', **kw):
    """Video RTP from a UA (1 s at 25 packets per second), with the SSRC its last Transmission Granted assigned (its
    own a=ssrc when it was granted nothing)."""
    if ssrc is not None:
        kw['ssrc'] = ssrc
    return S.rtp(DLG[ua], ua=ua, count=count, name=name, **kw)


def prio(rp=None):
    """The headers of a priority re-INVITE: the MCVideo Accept-Contact (the server requires it, as in an initial
    INVITE) and the Resource-Priority of an upgrade."""
    h = {'Accept-Contact': '*;+g.3gpp.mcvideo;+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mcvideo";require;explicit'}
    if rp:
        h['Resource-Priority'] = rp
    return h


def info(t, extra, grp='video-field'):
    """The mcvideo-info of a re-INVITE in a group call: the group (the server finds the call by it) and extra."""
    kind = 'chat' if grp == 'video-chat' else 'prearranged'
    return [[VIDEO_INFO, S.info(kind, group(t, grp), extra=extra)]]


# ------------------------------------------------------------------------------
# Reading the outcome
def at(r, step):
    """The time of a tc / tc_wait step's packet (None when it did not come)."""
    e = r.tc_of(step)
    return e['t'] if e else None


def sent_rtp(r, name):
    """(first, last) send time of an rtp step and its SSRC (the UA records the step when its last packet is out)."""
    for e in r.log:
        if e.get('kind') == 'media' and e.get('dir') == 'out' and e.get('step') == name:
            count = e.get('count', 25)
            return e['t'] - count * 0.042, e['t'], e.get('ssrc')
    return None, None, None


def video_port(r, ua):
    u = r.ua(ua)
    key = (u.get('names') or {}).get(DLG[ua], DLG[ua])
    media = ((u.get('dialogs') or {}).get(key) or {}).get('media') or {}
    return media.get('video')


def rtp_to(t, r, ua, start=0.0, end=float('inf'), ssrc=None):
    """The RTP packets the MCVideo server sent to a UA's video port in [start, end] (capture at the server): [(time,
    SSRC)], only those of one SSRC when given."""
    port, ip = video_port(r, ua), r.ua(ua).get('ip')
    out = []
    for stamp, src, _, dst, dport, payload in pcap_udp(t.probe.media_pcap):
        if src != t.probe.server_ip or dst != ip or dport != port or not start <= stamp <= end:
            continue
        if len(payload) < 12 or payload[0] >> 6 != 2 or 200 <= payload[1] <= 204:
            continue
        found = struct.unpack('>I', payload[8:12])[0]
        if ssrc is None or found == ssrc:
            out.append((stamp, found))
    return out


def tc_in(r, ua, start, end, msg=None):
    """The transmission control messages a UA received in [start, end]."""
    return [e.get('msg') for e in r.tc(ua=ua) if start <= e['t'] <= end and (msg is None or e.get('msg') == msg)]


def result(entry):
    """The <Result> value of a Result field (TS 24.581 clause 9.2.3.17: length 2, the value and spare bits): its first
    octet."""
    for f in (entry or {}).get('fields', []):
        if f[0] == 'Result' and len(f) > 2 and f[2]:
            return int(f[2][:2], 16)
    return None


def tc_after(r, ua, step, window=1.5, msg=None):
    """The transmission control messages a UA received within `window` s after a tc / tc_wait step's packet."""
    x = r.tc_of(step)
    return [e for e in r.tc(ua=ua) if x and x['t'] <= e['t'] <= x['t'] + window and (msg is None or e.get('msg') == msg)]


def since(r, ua, message, window=1.5, msg=None):
    """The transmission control messages a UA received within `window` s after a SIP message (e.g. the 200 (OK) of a
    re-INVITE)."""
    t0 = (message or {}).get('time')
    return [e for e in r.tc(ua=ua) if t0 and t0 - 0.2 <= e['t'] <= t0 + window and (msg is None or e.get('msg') == msg)]


def cause(entry):
    value = tc_field(entry, 'Reject Cause')
    return value.get('cause') if isinstance(value, dict) else None


def indicator_bit(entry, bit):
    """Is a bit of a message's Transmission Indicator (TS 24.581 clause 9.2.3.11, as a 16-character bit string: A
    normal, B broadcast, C system, D emergency, E imminent peril) set?"""
    ind = tc_field(entry, 'Transmission Indicator') if entry else None
    return isinstance(ind, str) and len(ind) > bit and ind[bit] == '1'


def broadcast_bit(entry):
    return indicator_bit(entry, 1)


def emergency_bit(entry):
    return indicator_bit(entry, 3)


def queue_info(entry):
    value = tc_field(entry, 'Queue Info')
    return value if isinstance(value, dict) else None


def fmtp_of(m):
    """The MCVideo fmtp parameters of a SIP message's SDP: {name: value or True}."""
    found = re.search(r'a=fmtp:MCVideo ([^\r\n]*)', (m or {}).get('body') or '')
    out = {}
    for item in (found[1].split(';') if found else []):
        k, _, v = item.strip().partition('=')
        if k:
            out[k] = v or True
    return out


# ------------------------------------------------------------------------------
class Cue(threading.Thread):
    """Lab-only commands to the MCVideo server (src/mcvideo/lab_commands.cpp, its control FIFO) sent while a crafted
    UA job runs: each cue (event, match, nth, command, retry) waits until the server's event log since the case began
    shows the nth event of that kind whose fields match, then sends the command; retry: again until the server logs
    it applied. done: [(command, sent time, applied)]."""

    def __init__(self, t, cues, timeout=90):
        super().__init__(daemon=True)
        self.t, self.cues, self.timeout = t, list(cues), timeout
        self.since = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(time.time() - 2))
        self.done, self.stop = [], False
        self.start()

    def events(self):
        try:
            text = self.t.lab.compose('logs', '--no-log-prefix', '--since', self.since, 'mcvideo-server', timeout=30)
        except Exception:  # noqa: BLE001 - try again at the next poll
            return []
        out = []
        for line in text.splitlines():
            if line.startswith('{') and '"event"' in line:
                try:
                    out.append(json.loads(line))
                except ValueError:
                    pass
        return out

    def command(self, text):
        self.t.lab.compose('exec', '-T', 'mcvideo-server', 'openmcx-mcvideo-server', '--config',
                           '/config/mcvideo-server.json', '--command', text, timeout=30)

    def run(self):
        end = time.time() + self.timeout
        for kind, match, nth, text, retry in self.cues:
            applied = False
            while time.time() < end and not self.stop:
                seen = [e for e in self.events() if e.get('event') == kind
                        and all(e.get(k) == v for k, v in match.items())]
                if len(seen) >= nth:
                    break
                time.sleep(0.3)
            for _ in range(15 if retry else 1):
                if self.stop or time.time() >= end:
                    break
                sent = time.time()
                self.command(text)
                time.sleep(0.3)
                applied = any(e.get('event') == 'lab_command' and e.get('command') == text and e.get('applied')
                              for e in self.events())
                if applied or not retry:
                    break
            self.done.append((text, sent if 'sent' in locals() else None, applied))

    def finish(self):
        self.stop = True
        self.join(timeout=5)
        try:
            self.command('tc-reset')
        except Exception:  # noqa: BLE001
            pass
        return self.done


def mcvideo_id(t, ua):
    return t.lab.mcvideo_id(USERS[ua])


# ------------------------------------------------------------------------------
@case('MV.tc.1', "Chat group call with one participant: Transmission Request and implicit request rejected (#3)")
def _(t):
    # video-chat is a chat group: a probe joins it alone (no real client joins it), so the call has one participant.
    chat = group(t, 'video-chat')
    r = t.run(uas={'A': dict(user='probe-a', affiliate=[chat])}, steps=[
        S.group_call('call', chat, session_type='chat'),
        S.tc('req', 'call', 'Transmission Request', [('Transmission Priority', 1)]),
        S.wait(1.0),
        S.tc('rmr', 'call', 'Receive Media Request'),
        S.wait(1.0),
        # A granted (a deviation) is released before the implicit request of the upgrade.
        S.tc('end', 'call', 'Transmission End Request'),
        S.wait(1.0),
        S.reinvite('upgrade', 'call', sdp={'fmtp': IMPLICIT}, parts=info(t, IMMINENT, 'video-chat'), headers=prio('mcpttp.10')),
        S.wait(2.0),
        S.reinvite('cancel', 'call', sdp={'fmtp': QUEUE}, parts=info(t, IMMINENT_CANCEL, 'video-chat'), headers=prio()),
    ])
    t.check('A joins the chat group call alone', 'the INVITE is answered 200', 'TS 24.281 9.2.2.2.1',
            r.status('call') == 200, 200, r.status('call'))
    req = r.tc_of('req')
    after_req = [e for e in r.tc(ua='A') if req and req['t'] <= e['t'] <= req['t'] + 1.0]
    names = [e.get('msg') for e in after_req]
    t.check('Transmission Request right after the 200 (OK)', 'the transmission control server answers it',
            R('6.3.5.1/p18/3.'), bool({'Transmission Granted', 'Transmission Rejected'} & set(names)),
            'a Transmission Granted or Rejected', names,
            'the basic transmission control state machine exists once the 200 (OK) to the chat INVITE is sent')
    rejected = next((e for e in after_req if e.get('msg') == 'Transmission Rejected'), None)
    t.check('Transmission Request of the only participant', 'it is rejected (Transmission Reject)',
            R('6.3.4.3.3/p1/1.a.', '6.3.4.3.3/p1/2.a.'), rejected is not None, 'Transmission Rejected', names)
    t.check('Transmission Request of the only participant', 'its Reject Cause is #3 (Only one participant)',
            R('6.3.4.3.3/p1/2.a.i.A.'), cause(rejected) == 3, 3, cause(rejected) if rejected else names)
    rmr = r.tc_of('rmr')
    got = tc_in(r, 'A', rmr['t'], rmr['t'] + 1.0) if rmr else []
    t.check('Receive Media Request right after the 200 (OK)', 'the reception control answers it (Receive Media '
            'Response)', R('6.3.7.1/p12/3.'), 'Receive Media Response' in got, 'Receive Media Response', got,
            'the basic reception control state machine exists once the 200 (OK) to the chat INVITE is sent')
    up = r.final('upgrade')
    t.check('imminent peril upgrade with mc_implicit_request', 'the re-INVITE is answered 200',
            'TS 24.281 9.2.2.2.4', r.status('upgrade') == 200, 200, r.status('upgrade'))
    after = [e for e in r.tc(ua='A') if up and up['time'] - 0.2 <= e['t'] <= up['time'] + 2.0]
    names = [e.get('msg') for e in after]
    rejected = next((e for e in after if e.get('msg') == 'Transmission Rejected'), None)
    t.check('implicit Transmission request of the only participant', 'it is rejected with a Transmission Reject',
            R('6.3.4.3.6/p1/1.', '6.3.4.3.6/p1/2.a.'), rejected is not None, 'Transmission Rejected', names)
    t.check('implicit Transmission request of the only participant', 'its Reject Cause is #3 (Only one participant)',
            R('6.3.4.3.6/p1/2.a.i.'), cause(rejected) == 3, 3, cause(rejected) if rejected else names)


# ------------------------------------------------------------------------------
@case('MV.tc.2', 'Media forwarding by reception state; Receive Media Request rejected while others receive')
def _(t):
    a, b, c = (mcvideo_id(t, x) for x in 'ABC')
    # C's first Receive Media Request is rejected (cause #1) while B receives: the reception control arbitration
    # logic's decision (TS 24.581 clause 6.3.6.4.3 1.), on cue from the lab command.
    Cue(t, []).command(f'tc-reject-receive {c} 1')
    cue = Cue(t, [('reception_requested', dict(user_id=b, accepted=True), 1, f'tc-reject-receive {b} 0', False),
                  ('reception_requested', dict(user_id=c, accepted=True), 1, f'tc-reject-receive {c} 1', False)])
    try:
        r = t.run(uas=members(t), steps=setup(t) + [
            tc('req', 'A', 'Transmission Request', [('Transmission Priority', 1)]),
            tc_wait('granted', 'A', 'Transmission Granted'),
            tc_wait('b-mtn', 'B', 'Media Transmission Notification', since='dialog'),
            tc_wait('c-mtn', 'C', 'Media Transmission Notification', since='dialog'),
            rtp('rtp-none', 'A'),
            tc('b-rmr', 'B', 'Receive Media Request'),
            tc_wait('b-rmr-ok', 'B', 'Receive Media Response'),
            rtp('rtp-b', 'A'),
            tc('c-rmr', 'C', 'Receive Media Request'),
            tc_wait('c-rmr-no', 'C', 'Receive Media Response'),
            rtp('rtp-wait1', 'A', count=40),  # the cue arms B's rejection meanwhile
            tc('b-rmr2', 'B', 'Receive Media Request'),
            tc_wait('b-rmr2-no', 'B', 'Receive Media Response'),
            tc('c-rmr2', 'C', 'Receive Media Request'),
            tc_wait('c-rmr2-ok', 'C', 'Receive Media Response'),
            rtp('rtp-wait2', 'A', count=40),  # the cue arms C's rejection meanwhile
            tc('c-rmr3', 'C', 'Receive Media Request'),
            tc_wait('c-rmr3-no', 'C', 'Receive Media Response'),
            rtp('rtp-c', 'A'),
            tc('end', 'A', 'Transmission End Request'),
            tc_wait('end-ok', 'A', 'Transmission End Response'),
            S.wait(1.5),
        ])
    finally:
        cue.finish()
    granted = r.tc_of('granted')
    vssrc = tc_field(granted, 'Video SSRC of the Transmitting User')
    t.check('A requests', 'Transmission Granted with a Video SSRC', 'TS 24.581 6.3.4.4.2', vssrc is not None,
            'Transmission Granted', [e.get('msg') for e in r.tc(ua='A')])
    s0, e0, _ = sent_rtp(r, 'rtp-none')
    # until B's Receive Media Request (sent right after the burst)
    e0 = min((e0 or 0) + 0.3, (r.tc_of('b-rmr') or {}).get('t', 0)) if e0 else None
    none = rtp_to(t, r, 'B', s0 or 0, e0 or 0) + rtp_to(t, r, 'C', s0 or 0, e0 or 0)
    t.check("A's video while no participant receives (manual reception, nobody asked)",
            'no RTP is forwarded to anybody (local policy: discard)', R('6.3.6.3.7/p1/1.', '6.3.6.3.7/p1/1.a.'),
            s0 is not None and not none, 'no packet to B or C', f'{len(none)} packets',
            'reception_control is on: the Media Transmission Notification has Reception Mode 1 (manual)')
    ok = r.tc_of('b-rmr-ok')
    t.check('B asks to receive', 'Receive Media Response with Result 1 (granted)', 'TS 24.581 6.3.7.3.4',
            result(ok) == 1, 1, result(ok))
    s1, e1, ssrc1 = sent_rtp(r, 'rtp-b')
    to_b = rtp_to(t, r, 'B', s1 or 0, (e1 or 0) + 0.3)
    to_c = rtp_to(t, r, 'C', s1 or 0, (e1 or 0) + 0.3)
    t.check("A's video while B receives", "B, permitted to receive, gets A's video with A's granted Video SSRC",
            R('6.3.4.4.5/p1/2.', '6.3.5.5.6/p1/1.', '6.3.6.4.7/p1/1.', '6.3.7.4.2/p1/1.', '6.3.7.4.3/p1/1.'),
            len(to_b) >= 20 and {x[1] for x in to_b} == {vssrc}, f'about 25 packets, SSRC {vssrc}',
            f'{len(to_b)} packets, SSRCs {sorted({x[1] for x in to_b})}')
    s2, e2, _ = sent_rtp(r, 'rtp-wait1')
    e2 = min((e2 or 0) + 0.3, (r.tc_of('b-rmr2') or {}).get('t', 0)) if e2 else None
    later = rtp_to(t, r, 'B', s2 or 0, e2 or 0, vssrc)
    t.check("A's next burst (B asked nothing more)", "B stays in 'U: permitted to receive': it still gets A's video",
            R('6.3.7.4.3/p1/3.'), len(later) >= 30, 'about 40 packets', f'{len(later)} packets')
    t.check("A's video while B receives", 'C, which did not ask to receive (manual reception), gets none',
            R('6.3.4.4.5/p1/2.'), s1 is not None and not to_c, 'no packet to C', f'{len(to_c)} packets')
    no = r.tc_of('c-rmr-no')
    t.check('C asks to receive while B receives; the reception control logic refuses (lab cue)',
            'Receive Media Response (Rejected) is sent', R('6.3.6.4.3/p1/1.a.'), no is not None,
            'Receive Media Response', [e.get('msg') for e in r.tc(ua='C')])
    t.check('C asks to receive while B receives; the reception control logic refuses (lab cue)',
            'its Result field is 0 (Receive media rejected)', R('6.3.6.4.3/p1/1.a.ii.'), result(no) == 0, 0,
            result(no))
    no2 = r.tc_of('b-rmr2-no')
    t.check('B, permitted to receive, asks again; the reception control logic refuses (lab cue, cause #0)',
            'Receive Media Response (Rejected) with Result 0', R('6.3.7.4.10/p1/3.', '6.3.7.4.10/p1/3.a.'),
            no2 is not None and result(no2) == 0, 0, no2 and result(no2),
            f'cues: {cue.done}')
    t.check('B, permitted to receive, asks again; the reception control logic refuses (lab cue, cause #0)',
            'its Reject Cause is #0 (Insufficient downlink bandwidth)', R('6.3.7.4.10/p1/3.b.i.'), cause(no2) == 0, 0,
            cause(no2))
    no3 = r.tc_of('c-rmr3-no')
    ok2 = r.tc_of('c-rmr2-ok')
    t.check('C, permitted to receive (granted on its second request), asks again; refused (lab cue, cause #1)',
            'Receive Media Response (Rejected), Result 0, Reject Cause #1 (No permission to receive)',
            R('6.3.7.4.10/p1/3.b.ii.'), result(ok2) == 1 and result(no3) == 0
            and cause(no3) == 1, 'granted 1, then rejected 0 with #1', (result(ok2), result(no3), cause(no3)), f'cues: {cue.done}')
    end = r.tc_of('end')
    got = [e.get('msg') for e in tc_after(r, 'A', 'end', 1.5)]
    t.check('A ends its transmission (Transmission End Request)',
            "the Transmission Idle of the arbitration is forwarded to A, now in 'U: not permitted and Transmit Idle'",
            R('6.3.5.3.10/p1/1.'), end is not None and 'Transmission End Response' in got and
            'Transmission Idle' in got[got.index('Transmission End Response'):], 'Transmission End Response, then '
            'Transmission Idle', got)


# ------------------------------------------------------------------------------
@case('MV.tc.3', 'Media Reception End: the server stops sending the media to that participant')
def _(t):
    c = mcvideo_id(t, 'C')
    b = mcvideo_id(t, 'B')
    cue = Cue(t, [('reception_ended', dict(user_id=b), 1, f'tc-reception-end {c}', True)])
    try:
        r = t.run(uas=members(t), steps=setup(t) + [
            tc('req', 'A', 'Transmission Request', [('Transmission Priority', 1)]),
            tc_wait('granted', 'A', 'Transmission Granted'),
            tc('b-rmr', 'B', 'Receive Media Request'),
            tc_wait('b-rmr-ok', 'B', 'Receive Media Response'),
            tc('c-rmr', 'C', 'Receive Media Request'),
            tc_wait('c-rmr-ok', 'C', 'Receive Media Response'),
            rtp('rtp-both', 'A'),
            tc('b-mre', 'B', 'Media Reception End Request'),
            tc_wait('b-mre-ok', 'B', 'Media Reception End Response'),
            rtp('rtp-after-b', 'A', count=50),  # the cue ends C's reception meanwhile
            tc_wait('c-mre', 'C', 'Media Reception End Request', since='dialog', timeout=3),
            rtp('rtp-after-c', 'A'),
            tc('end', 'A', 'Transmission End Request'),
            tc_wait('end-ok', 'A', 'Transmission End Response'),
        ])
    finally:
        cue.finish()
    vssrc = tc_field(r.tc_of('granted'), 'Video SSRC of the Transmitting User')
    s, e, _ = sent_rtp(r, 'rtp-both')
    both = (rtp_to(t, r, 'B', s or 0, (e or 0) + 0.3, vssrc), rtp_to(t, r, 'C', s or 0, (e or 0) + 0.3, vssrc))
    t.check('B and C receive (Receive Media Request granted)', "both get A's video",
            'TS 24.581 6.3.7.4.3', all(len(x) >= 20 for x in both), 'about 25 packets each',
            [len(x) for x in both])
    mre = r.tc_of('b-mre-ok')
    s, e, _ = sent_rtp(r, 'rtp-after-b')
    after_b = rtp_to(t, r, 'B', (mre or {}).get('t', 0) + 0.1, (e or 0) + 0.3, vssrc)
    t.check("B's Media Reception End Request answered", "no RTP to B after the Media Reception End Response",
            R('6.3.7.4.9/p1/1.'), mre is not None and s is not None and not after_b,
            'Media Reception End Response, then no packet', f'{len(after_b)} packets',
            'TS 24.581 clause 6.3.7.4.9 step 1 stops sending before the response')
    creq = r.tc_of('c-mre')
    s2, e2, _ = sent_rtp(r, 'rtp-after-c')
    after_c = rtp_to(t, r, 'C', (creq or {}).get('t', 0) + 0.1, (e2 or 0) + 0.3, vssrc)
    t.check("the server ends C's reception (Media Reception End Request, lab cue tc-reception-end)",
            'no RTP to C after the Media Reception End Request', R('6.3.7.4.8/p1/1.'),
            creq is not None and s2 is not None and not after_c, 'Media Reception End Request, then no packet',
            f'{len(after_c)} packets' if creq else f'no Media Reception End Request; cues {cue.done}')


# ------------------------------------------------------------------------------
@case('MV.tc.4', 'Media without permission after the end of a transmission: revoked (#3), not forwarded, T3, Idle')
def _(t):
    r = t.run(uas=members(t, 'AB'), steps=setup(t, 'B') + [
        # Idle call: B, never permitted, sends video; A answers nothing and asks nothing yet.
        rtp('b-rtp-idle', 'B', ssrc=None),
        S.wait(0.5),
        tc('a-end-response', 'A', 'Transmission End Response'),
        S.wait(1.5),
        tc('b-mre', 'B', 'Media Reception End Request'),
        S.wait(1.5),
        tc('req', 'A', 'Transmission Request', [('Transmission Priority', 1)]),
        tc_wait('granted', 'A', 'Transmission Granted'),
        tc('b-rmr', 'B', 'Receive Media Request'),
        tc_wait('b-rmr-ok', 'B', 'Receive Media Response'),
        rtp('rtp-granted', 'A'),
        tc('end', 'A', 'Transmission End Request'),
        tc_wait('end-ok', 'A', 'Transmission End Response'),
        S.wait(0.5),
        rtp('rtp-unpermitted', 'A', count=90),
        tc('end2', 'A', 'Transmission End Request'),
        S.wait(1.5),
        rtp('rtp-again', 'A', count=30),
        S.wait(1.5),
    ])
    s, e, _ = sent_rtp(r, 'b-rtp-idle')
    to_a = rtp_to(t, r, 'A', s or 0, (e or 0) + 0.5)
    b_tc = tc_in(r, 'B', s or 0, (e or 0) + 0.5)
    t.check("idle call: video from B, which never had the permission ('U: not permitted and Transmit Idle', no "
            "procedure)", 'discarded: not forwarded to A, no Transmission Revoke to B',
            R('6.3.4.1/p15/2.', '6.3.5.1/p21/2.', '6.3.6.1/p13/2.', '6.3.7.1/p15/2.'),
            s is not None and not to_a and 'Transmission Revoked' not in b_tc, 'nothing',
            f'{len(to_a)} packets to A; to B: {b_tc}')
    x = r.tc_of('a-end-response')
    got = tc_in(r, 'A', x['t'], x['t'] + 1.5) if x else None
    t.check("idle call: a Transmission End Response from A (no procedure in 'G: Transmit Idle' nor in 'U: not "
            "permitted and Transmit Idle')", 'discarded: no transmission control message back',
            R('6.3.4.1/p15/1.', '6.3.5.1/p21/1.'), got == [], 'nothing within 1.5 s', got)
    x = r.tc_of('b-mre')
    got = tc_in(r, 'B', x['t'], x['t'] + 1.5) if x else None
    t.check("idle call: a Media Reception End Request from B, which receives nothing ('Gr: Reception Idle', 'U: "
            "not permitted to receive': no procedure)", 'discarded: no transmission control message back',
            R('6.3.6.1/p13/1.', '6.3.7.1/p15/1.'), got == [], 'nothing within 1.5 s', got)
    vssrc = tc_field(r.tc_of('granted'), 'Video SSRC of the Transmitting User')
    s, e, _ = sent_rtp(r, 'rtp-granted')
    t.check("A granted, B receives", "B gets A's video", 'TS 24.581 6.3.7.4.3',
            len(rtp_to(t, r, 'B', s or 0, (e or 0) + 0.3, vssrc)) >= 20, 'about 25 packets',
            len(rtp_to(t, r, 'B', s or 0, (e or 0) + 0.3, vssrc)))
    end_ok = r.tc_of('end-ok')
    s, e, _ = sent_rtp(r, 'rtp-unpermitted')
    after = rtp_to(t, r, 'B', (end_ok or {}).get('t', 0) + 0.1, (e or 0) + 0.5)
    t.check("A keeps sending video after its Transmission End Request", 'none of it is forwarded to B',
            R('6.3.4.4.6/p1/2.', '6.3.5.3.8/p1/1.', '6.3.5.7.2/p2/1.'), end_ok is not None and s is not None
            and not after, 'no packet to B', f'{len(after)} packets')
    revokes = [x for x in r.tc(ua='A', msg='Transmission Revoked') if s and s - 0.1 <= x['t'] <= (e or 0) + 0.3]
    first = revokes[0] if revokes else None
    t.check("A's video after its Transmission End Request (call idle)", 'Transmission Revoke to A',
            R('6.3.5.3.8/p1/2.'), first is not None, 'Transmission Revoked', tc_in(r, 'A', s or 0, (e or 0) + 0.3))
    t.check("A's video after its Transmission End Request (call idle)",
            'its Reject Cause is #3 (No permission to send a Media Transmission)', R('6.3.5.3.8/p1/2.a.'),
            cause(first) == 3, 3, cause(first))
    gaps = [round(b2['t'] - b1['t'], 2) for b1, b2 in zip(revokes, revokes[1:])]
    t.check("A keeps sending without permission ('U: not permitted but sends media', T3 started)",
            'the Transmission Revoke (#3) is sent again on each T3 expiry while it sends',
            R('6.3.5.3.8/p1/3.', '6.3.5.7.2/p1/1.', '6.3.5.7.2/p1/2.', '6.3.5.7.3/p1/2.', '6.3.5.7.3/p1/3.'),
            len(revokes) >= 2 and all(cause(x) == 3 for x in revokes) and all(g >= 0.5 for g in gaps),
            'two or more Revoked #3, T3 apart (the lab: revoke_retry_ms 1000)',
            f'{len(revokes)} revokes, causes {[cause(x) for x in revokes]}, intervals {gaps}')
    idles1 = tc_after(r, 'A', 'end', 1.5, 'Transmission Idle')
    idles2 = tc_after(r, 'A', 'end2', 1.5, 'Transmission Idle')
    idle1, idle2 = (idles1 or [None])[-1], (idles2 or [None])[0]
    n1 = tc_field(idle1, 'Message Sequence Number')
    n2 = tc_field(idle2, 'Message Sequence Number')
    t.check("A's Transmission End Request in 'U: not permitted but sends media' (call idle)",
            'Transmission Idle is sent', R('6.3.5.7.4/p1/2.a.'), idle2 is not None, 'Transmission Idle',
            [e.get('msg') for e in tc_after(r, 'A', 'end2', 1.5)])
    t.check("A's Transmission End Request in 'U: not permitted but sends media' (call idle)",
            'its Message Sequence Number is the previous one increased by 1', R('6.3.5.7.4/p1/2.a.i.'),
            isinstance(n1, int) and n2 == n1 + 1, f'{n1} + 1', n2)
    s, e, _ = sent_rtp(r, 'rtp-again')
    again = tc_in(r, 'A', s or 0, (e or 0) + 1.5, 'Transmission Revoked')
    t.check("then A sends video again ('U: not permitted and Transmit Idle' without an End Request in 'U: "
            "permitted': no procedure)", 'no Transmission Revoke (it left the sends-media state)',
            R('6.3.5.7.4/p1/2.b.'), s is not None and idle2 is not None and not again, 'no Revoked', again)


# ------------------------------------------------------------------------------
@case('MV.tc.5', 'Media without permission while another transmits: revoked (#3), not forwarded; End Request')
def _(t):
    b = mcvideo_id(t, 'B')
    r = t.run(uas=members(t), steps=setup(t) + [
        tc('req', 'B', 'Transmission Request', [('Transmission Priority', 1)]),
        tc_wait('granted', 'B', 'Transmission Granted'),
        tc('c-rmr', 'C', 'Receive Media Request'),
        tc_wait('c-rmr-ok', 'C', 'Receive Media Response'),
        rtp('b-rtp1', 'B'),
        rtp('a-rtp', 'A', count=60, ssrc=None),
        rtp('b-rtp2', 'B', count=15),
        tc('a-end', 'A', 'Transmission End Request'),
        tc_wait('a-mtn', 'A', 'Media Transmission Notification', timeout=3),
        rtp('b-rtp3', 'B', count=15),
        tc('end', 'B', 'Transmission End Request'),
        tc_wait('end-ok', 'B', 'Transmission End Response'),
    ])
    granted = r.tc_of('granted')
    vssrc = tc_field(granted, 'Video SSRC of the Transmitting User')
    assrc = tc_field(granted, 'Audio SSRC of the Transmitting User')
    s, e, own = sent_rtp(r, 'a-rtp')
    revokes = [x for x in r.tc(ua='A', msg='Transmission Revoked') if s and s - 0.1 <= x['t'] <= (e or 0) + 0.3]
    first = revokes[0] if revokes else None
    t.check("B transmits; A, not permitted, sends video", 'Transmission Revoke to A', R('6.3.5.4.6/p1/2.'),
            first is not None, 'Transmission Revoked', tc_in(r, 'A', s or 0, (e or 0) + 0.3))
    t.check("B transmits; A, not permitted, sends video",
            'its Reject Cause is #3 (No permission to send a Media Transmission)', R('6.3.5.4.6/p1/2.a.'),
            cause(first) == 3, 3, cause(first))
    gaps = [round(b2['t'] - b1['t'], 2) for b1, b2 in zip(revokes, revokes[1:])]
    t.check("A keeps sending ('U: not permitted but sends media')", 'the Revoke (#3) is repeated on T3 expiry',
            R('6.3.5.4.6/p1/3.'), len(revokes) >= 2 and all(cause(x) == 3 for x in revokes),
            'two or more Revoked #3', f'{len(revokes)}, intervals {gaps}')
    to_c = rtp_to(t, r, 'C', s or 0, (e or 0) + 0.5, own)
    t.check("B transmits; A, not permitted, sends video", "none of A's packets reach C (which receives B)",
            R('6.3.5.4.6/p1/1.', '6.3.5.7.2/p2/1.'), s is not None and not to_c, 'no packet with SSRC '
            f'{own}', f'{len(to_c)} packets')
    s1, e1, _ = sent_rtp(r, 'b-rtp1')
    t.check('B transmits, C receives', "C gets B's video", 'TS 24.581 6.3.7.4.3',
            len(rtp_to(t, r, 'C', s1 or 0, (e1 or 0) + 0.3, vssrc)) >= 20, 'about 25 packets',
            len(rtp_to(t, r, 'C', s1 or 0, (e1 or 0) + 0.3, vssrc)))
    mtn = r.tc_of('a-mtn')
    t.check("A's Transmission End Request in 'U: not permitted but sends media' while B transmits",
            'a Media Transmission Notification is sent to A', R('6.3.5.7.4/p1/3.a.', '6.3.5.7.4/p1/3.c.'),
            mtn is not None, 'Media Transmission Notification',
            tc_in(r, 'A', (r.tc_of('a-end') or {}).get('t', 0), (r.tc_of('a-end') or {}).get('t', 0) + 3))
    t.check("A's Transmission End Request in 'U: not permitted but sends media' while B transmits",
            "its User ID of the Transmitting User is B's MCVideo ID", R('6.3.5.7.4/p1/3.a.i.'),
            tc_field(mtn, 'User Id of the Transmitting User') == b, b, tc_field(mtn, 'User Id of the Transmitting User'))
    got = (tc_field(mtn, 'Audio SSRC of the Transmitting User'), tc_field(mtn, 'Video SSRC of the Transmitting User'))
    t.check("A's Transmission End Request in 'U: not permitted but sends media' while B transmits",
            "its Audio and Video SSRC of the Transmitting User are B's stored (granted) SSRCs",
            R('6.3.5.7.4/p1/3.a.ii.'), got == (assrc, vssrc) and vssrc is not None, (assrc, vssrc), got)


# ------------------------------------------------------------------------------
@case('MV.tc.6', "Pending revoke: the revoked participant's media still forwarded until its End Request")
def _(t):
    # B's media starts in one long burst: T2 (Stop transmitting, the lab's max_talk_ms 15 s) expires inside it, the
    # Transmission Revoke (#2) puts the call in 'G: pending Transmission Revoke' (T3: revoke_grace_ms 3 s), and the
    # burst goes on for about 2 s before B's Transmission End Request.
    r = t.run(uas=members(t), steps=setup(t) + [
        tc('req', 'B', 'Transmission Request', [('Transmission Priority', 1)]),
        tc_wait('granted', 'B', 'Transmission Granted'),
        tc('c-rmr', 'C', 'Receive Media Request'),
        tc_wait('c-rmr-ok', 'C', 'Receive Media Response'),
        rtp('b-long', 'B', count=405),
        tc('end', 'B', 'Transmission End Request'),
        tc_wait('end-ok', 'B', 'Transmission End Response'),
        rtp('b-after', 'B', count=30),
    ], timeout=400)
    vssrc = tc_field(r.tc_of('granted'), 'Video SSRC of the Transmitting User')
    s, e, _ = sent_rtp(r, 'b-long')
    revoke = next((x for x in r.tc(ua='B', msg='Transmission Revoked') if s and x['t'] >= s), None)
    end_ok = r.tc_of('end-ok')
    pending = rtp_to(t, r, 'C', revoke['t'] + 0.1, e) if revoke and e and revoke['t'] + 0.3 < e else []
    t.check('B transmits; its permission is revoked (T2, Transmission Revoke #2); B goes on sending',
            "C still gets B's video after the Revoke ('G: pending Transmission Revoke', 'U: pending Transmit "
            "Revoke')", R('6.3.4.5.3/p1/1.', '6.3.5.6.4/p1/1.'),
            revoke is not None and len(pending) >= 10 and {x[1] for x in pending} == {vssrc},
            f'packets with SSRC {vssrc} between the Revoke and the end of the burst',
            f'revoke {"at +%.1f s" % (revoke["t"] - s) if revoke else "none"} (cause {cause(revoke)}), '
            f'burst ends +{(e or 0) - (s or 0):.1f} s, {len(pending)} packets')
    s2, e2, _ = sent_rtp(r, 'b-after')
    after = rtp_to(t, r, 'C', (end_ok or {}).get('t', 0) + 0.1, (e2 or 0) + 0.5)
    t.check("B's Transmission End Request in 'G: pending Transmission Revoke'; B goes on sending",
            "none of B's later video reaches C", R('6.3.4.5.4/p1/1.'), end_ok is not None and s2 is not None and
            not after, 'no packet', f'{len(after)} packets')


# ------------------------------------------------------------------------------
@case('MV.tc.7', 'Transmission Request while another transmits: queued (Queue Info, priority) or rejected (#1)')
def _(t):
    # Run 1: A (originator) offers queueing without mc_priority; B and C answer the server's offer (its mc_priority and
    # mc_queueing kept). B transmits; A and C ask.
    r = t.run(uas=members(t), steps=setup(t) + [
        tc('req', 'B', 'Transmission Request', [('Transmission Priority', 1)]),
        tc_wait('granted', 'B', 'Transmission Granted'),
        rtp('b-rtp1', 'B'),
        tc('a-req', 'A', 'Transmission Request', [('Transmission Priority', 7)]),
        tc_wait('a-qpi', 'A', 'Queue Position Info'),
        tc('c-req', 'C', 'Transmission Request', [('Transmission Priority', 200)]),
        tc_wait('c-qpi', 'C', 'Queue Position Info'),
        rtp('b-rtp2', 'B'),
        tc('c-req2', 'C', 'Transmission Request'),
        tc_wait('c-qpi2', 'C', 'Queue Position Info'),
        tc('a-req3', 'A', 'Transmission Request', [('Transmission Priority', 1), ('Track Info', {'hex': TRACK_INFO})]),
        tc_wait('a-qpi3', 'A', 'Queue Position Info'),
        rtp('b-rtp3', 'B'),
        tc('end', 'B', 'Transmission End Request'),
        tc_wait('end-ok', 'B', 'Transmission End Response'),
    ])
    a_answer = fmtp_of(r.final('call'))
    c_offer = fmtp_of(r.received('c-inv'))
    negotiated = c_offer.get('mc_priority')
    negotiated = int(negotiated) if isinstance(negotiated, str) and negotiated.isdigit() else None
    q = queue_info(r.tc_of('a-qpi'))
    t.check('A (no mc_priority negotiated, queueing) asks with priority 7 while B transmits',
            'it is queued: Queue Position Info with the default priority (0), not the requested one',
            R('6.3.5.4.4/p3/1.', '6.3.5.4.4/p3/1.a.iv.'), 'mc_priority' not in a_answer and q is not None
            and q.get('priority') == 0, 'priority 0', f'{q}; answer to A {a_answer}')
    q = queue_info(r.tc_of('c-qpi'))
    t.check(f'C (mc_priority={negotiated} negotiated: the server\'s offer, kept in the answer) asks with priority 200',
            'Queue Position Info with the lower of 200 and the negotiated maximum',
            R('6.3.5.4.4/p3/1.a.i.'), negotiated is not None and q is not None and q.get('priority') == min(200, negotiated),
            f'priority {negotiated}', q, 'the lab negotiates mc_priority 0 with the probe users (no <user-priority>)')
    q = queue_info(r.tc_of('c-qpi2'))
    t.check('C (mc_priority negotiated) asks again without a Transmission Priority field',
            'Queue Position Info with the default priority (0)', R('6.3.5.4.4/p3/1.a.iii.'),
            q is not None and q.get('priority') == 0, 'priority 0', q,
            'with mc_priority 0 negotiated the default and the negotiated maximum are both 0')
    qpi = r.tc_of('a-qpi3')
    track = tc_field(qpi, 'Track Info')
    t.check('A asks again with a Track Info field (its queued request updated)',
            'the Queue Position Info includes the received Track Info field', R('6.3.5.4.4/p6/1.b.ii.'),
            qpi is not None and track == TRACK_INFO, TRACK_INFO, track if qpi else 'no Queue Position Info')
    # Run 2: A (originator) offers no mc_queueing; B transmits; A asks.
    r = t.run(uas=members(t), steps=setup(t, sdp={'fmtp': NO_QUEUE}) + [
        tc('req', 'B', 'Transmission Request', [('Transmission Priority', 1)]),
        tc_wait('granted', 'B', 'Transmission Granted'),
        rtp('b-rtp1', 'B'),
        tc('a-req', 'A', 'Transmission Request', [('Transmission Priority', 1)]),
        tc_wait('a-rej', 'A', 'Transmission Rejected'),
        rtp('b-rtp2', 'B', count=10),
        tc('end', 'B', 'Transmission End Request'),
        tc_wait('end-ok', 'B', 'Transmission End Response'),
    ])
    a_answer = fmtp_of(r.final('call'))
    rej = r.tc_of('a-rej')
    got = [e.get('msg') for e in tc_after(r, 'A', 'a-req', 3)]
    t.check('A (no queueing negotiated, normal priority) asks while B transmits (Cx at its limit)',
            'the request is rejected (Transmission Reject)', R('6.3.4.4.7A/p1/1.a.', '6.3.4.4.7A/p1/2.a.',
                                                               '6.3.5.4.4/p5/1.a.'),
            rej is not None and 'mc_queueing' not in a_answer, 'Transmission Rejected', f'{got}; answer {a_answer}')
    t.check('A (no queueing negotiated, normal priority) asks while B transmits (Cx at its limit)',
            'its Reject Cause is #1 (Another MCVideo client has permission)', R('6.3.5.4.4/p5/1.a.i.'),
            cause(rej) == 1, 1, cause(rej))


# ------------------------------------------------------------------------------
@case('MV.tc.8', 'Pre-emptive (emergency) request: transmitter revoked (#4), requester queued in front; #1 when equal')
def _(t):
    # Run 1: B transmits, C is queued (normal), A upgrades the call to an emergency call and asks with the emergency
    # indication (pre-emptive).
    r = t.run(uas=members(t), steps=setup(t) + [
        tc('req', 'B', 'Transmission Request', [('Transmission Priority', 1)]),
        tc_wait('granted', 'B', 'Transmission Granted'),
        rtp('b-rtp1', 'B'),
        tc('c-req', 'C', 'Transmission Request', [('Transmission Priority', 1)]),
        tc_wait('c-qpi', 'C', 'Queue Position Info'),
        S.reinvite('upgrade', 'call', sdp={'fmtp': QUEUE}, parts=info(t, EMERGENCY), headers=prio('mcpttp.15')),
        rtp('b-rtp2', 'B', count=10),
        tc('a-req', 'A', 'Transmission Request', [('Transmission Priority', 1),
                                                  ('Transmission Indicator', '0001000000000000')]),
        S.wait(1.0),
        rtp('b-rtp3', 'B', count=10),
        tc('b-end', 'B', 'Transmission End Request'),
        tc_wait('b-end-ok', 'B', 'Transmission End Response'),
        S.wait(1.0),
        rtp('a-rtp1', 'A'),
        # C sends video without permission, then ends: Media Transmission Notification of A's emergency transmission.
        rtp('c-rtp', 'C', count=30, ssrc=None),
        tc('c-end', 'C', 'Transmission End Request'),
        S.wait(1.0),
        rtp('a-rtp2', 'A', count=10),
        tc('a-end', 'A', 'Transmission End Request'),
        tc_wait('a-end-ok', 'A', 'Transmission End Response'),
        S.reinvite('cancel', 'call', sdp={'fmtp': QUEUE}, parts=info(t, EMERGENCY_CANCEL), headers=prio()),
    ])
    t.check('A upgrades the call to an emergency call (re-INVITE)', 'answered 200', 'TS 24.281 9.2.2.2.4',
            r.status('upgrade') == 200, 200, r.status('upgrade'))
    rv = next(iter(tc_after(r, 'B', 'a-req', 1.0, 'Transmission Revoked')), None)
    t.check("A's pre-emptive Transmission Request while B (not pre-emptive) transmits",
            'forwarded to the arbitration as pre-emptive: B is revoked', R('6.3.5.4.4/p3/5.a.'), rv is not None,
            'Transmission Revoked to B', [e.get('msg') for e in tc_after(r, 'B', 'a-req', 1.0)])
    t.check("A's pre-emptive Transmission Request while B transmits",
            "the Transmission Revoke's Reject Cause is #4 (Media Transmission pre-empted)", R('6.3.4.4.7A/p2/2.c.'),
            cause(rv) == 4, 4, cause(rv))
    q = next(iter(tc_after(r, 'A', 'a-req', 1.0, 'Queue Position Info')), None)
    t.check("A's pre-emptive Transmission Request while B transmits (A negotiated queueing)",
            'Queue Position Info to A', R('6.3.4.4.7A/p2/2.f.'), q is not None, 'Queue Position Info',
            [e.get('msg') for e in tc_after(r, 'A', 'a-req', 1.0)])
    qi = queue_info(q)
    t.check("A's pre-emptive Transmission Request while B transmits (A negotiated queueing)",
            'its Queue Info has the queue position (1: in front of C) and the transmission priority',
            R('6.3.4.4.7A/p2/2.f.i.'), qi is not None and qi.get('position') == 1 and 'priority' in qi,
            'position 1, a priority', qi)
    ag = next(iter(tc_after(r, 'A', 'b-end', 2.0, 'Transmission Granted')), None)
    cg = tc_after(r, 'C', 'b-end', 2.0, 'Transmission Granted')
    t.check("B ends; A's pre-emptive request (queued after C's normal one) is in front of the queue",
            'A, not C, is granted next', R('6.3.4.4.7A/p2/2.e.'), ag is not None and not cg,
            'Transmission Granted to A, none to C', (bool(ag), [e.get('msg') for e in tc_after(r, 'C', 'b-end', 2.0)]))
    mtn = next(iter(tc_after(r, 'C', 'b-end', 2.0, 'Media Transmission Notification')), None)
    vssrc = tc_field(ag, 'Video SSRC of the Transmitting User')
    s, e, _ = sent_rtp(r, 'a-rtp1')
    to_c = rtp_to(t, r, 'C', s or 0, (e or 0) + 0.3, vssrc)
    t.check("A's emergency transmission: C told with Reception Mode 0 (automatic), asks nothing",
            "C, now permitted to receive, gets A's video", R('6.3.7.3.3/p1/5.c.'),
            mtn is not None and tc_field(mtn, 'Reception Mode') == 0 and len(to_c) >= 20,
            'Reception Mode 0, about 25 packets', (tc_field(mtn, 'Reception Mode'), len(to_c)))
    m2 = next(iter(tc_after(r, 'C', 'c-end', 1.0, 'Media Transmission Notification')), None)
    ind = tc_field(m2, 'Transmission Indicator')
    t.check("C's Transmission End Request in 'U: not permitted but sends media' during A's emergency transmission",
            'the Media Transmission Notification includes the Transmission Indicator with the D-bit (emergency)',
            R('6.3.5.7.4/p1/3.a.vi.'), m2 is not None and isinstance(ind, str) and ind[3] == '1',
            'Transmission Indicator 0001...', ind if m2 else [e.get('msg') for e in tc_after(r, 'C', 'c-end', 1.0)])
    # Run 2: A offers no mc_queueing. B upgrades to emergency and transmits (pre-emptive); A upgrades too and asks.
    r = t.run(uas=members(t, 'AB'), steps=setup(t, 'B', sdp={'fmtp': NO_QUEUE}) + [
        S.reinvite('b-upgrade', 'b-inv', ua='B', sdp={'fmtp': QUEUE}, parts=info(t, EMERGENCY), headers=prio('mcpttp.15')),
        tc('b-req', 'B', 'Transmission Request', [('Transmission Priority', 1),
                                                  ('Transmission Indicator', '0001000000000000')]),
        tc_wait('b-granted', 'B', 'Transmission Granted', since='dialog'),
        rtp('b-rtp1', 'B'),
        S.reinvite('upgrade', 'call', sdp={'fmtp': NO_QUEUE}, parts=info(t, EMERGENCY), headers=prio('mcpttp.15')),
        rtp('b-rtp2', 'B', count=10),
        tc('a-req', 'A', 'Transmission Request', [('Transmission Priority', 1),
                                                  ('Transmission Indicator', '0001000000000000')]),
        S.wait(1.0),
        rtp('b-rtp3', 'B', count=10),
        tc('b-end', 'B', 'Transmission End Request'),
        tc_wait('b-end-ok', 'B', 'Transmission End Response'),
        S.reinvite('cancel', 'call', sdp={'fmtp': NO_QUEUE}, parts=info(t, EMERGENCY_CANCEL), headers=prio()),
    ])
    rej = next(iter(tc_after(r, 'A', 'a-req', 1.0, 'Transmission Rejected')), None)
    got = [e.get('msg') for e in tc_after(r, 'A', 'a-req', 1.0)]
    t.check("A (emergency: pre-emptive, no queueing) asks while B's pre-emptive (emergency) transmission goes on",
            'Transmission Reject', R('6.3.5.4.4/p4/1.a.'), rej is not None and r.status('upgrade') == 200
            and r.status('b-upgrade') == 200 and r.tc_of('b-granted') is not None, 'Transmission Rejected',
            (r.status('b-upgrade'), r.status('upgrade'), got))
    t.check("A (emergency: pre-emptive, no queueing) asks while B's pre-emptive (emergency) transmission goes on",
            'its Reject Cause is #1 (Another MCVideo client has permission)', R('6.3.5.4.4/p4/1.a.i.'),
            cause(rej) == 1, 1, cause(rej))


# ------------------------------------------------------------------------------
@case('MV.tc.9', 'Implicit Transmission request of an emergency upgrade: granted (SSRCs), or revoke #4 and queue')
def _(t):
    # Run 1: idle call; A upgrades to emergency with mc_implicit_request.
    r = t.run(uas=members(t), steps=setup(t) + [
        S.reinvite('upgrade', 'call', sdp={'fmtp': IMPLICIT}, parts=info(t, EMERGENCY), headers=prio('mcpttp.15')),
        S.wait(1.0),
        rtp('a-rtp', 'A', count=10),
        tc('a-end', 'A', 'Transmission End Request'),
        tc_wait('a-end-ok', 'A', 'Transmission End Response'),
        S.reinvite('cancel', 'call', sdp={'fmtp': QUEUE}, parts=info(t, EMERGENCY_CANCEL), headers=prio()),
    ])
    up = r.final('upgrade')
    g = next(iter(since(r, 'A', up, 1.0, 'Transmission Granted')), None)
    assrc = tc_field(g, 'Audio SSRC of the Transmitting User')
    vssrc = tc_field(g, 'Video SSRC of the Transmitting User')
    t.check('A upgrades the idle call to an emergency call with mc_implicit_request',
            "the implicit request reaches the arbitration: A is granted", R('6.3.5.3.9/p1/1.'),
            r.status('upgrade') == 200 and g is not None, '200, Transmission Granted',
            (r.status('upgrade'), [e.get('msg') for e in since(r, 'A', up, 1.0)]))
    others = set()
    for n in 'BC':
        for d in (r.ua(n).get('dialogs') or {}).values():
            others |= {v for k, v in (d.get('ssrc') or {}).items() if k in ('audio', 'video')}
    t.check('the implicit request granted', 'an Audio SSRC and a Video SSRC are allocated: both present, different, '
            "and none of another participant's", R('6.3.4.3.6/p1/3.d.'),
            isinstance(assrc, int) and isinstance(vssrc, int) and assrc != vssrc and not {assrc, vssrc} & others,
            'two distinct SSRCs', (assrc, vssrc))
    # Run 2: B transmits, C queued; A upgrades with mc_implicit_request.
    r = t.run(uas=members(t), steps=setup(t) + [
        tc('req', 'B', 'Transmission Request', [('Transmission Priority', 1)]),
        tc_wait('b-granted', 'B', 'Transmission Granted'),
        rtp('b-rtp1', 'B'),
        tc('c-req', 'C', 'Transmission Request', [('Transmission Priority', 1)]),
        tc_wait('c-qpi', 'C', 'Queue Position Info'),
        S.reinvite('upgrade', 'call', sdp={'fmtp': IMPLICIT}, parts=info(t, EMERGENCY), headers=prio('mcpttp.15')),
        S.wait(1.0),
        rtp('b-rtp2', 'B', count=10),
        tc('b-end', 'B', 'Transmission End Request'),
        tc_wait('b-end-ok', 'B', 'Transmission End Response'),
        S.wait(1.0),
        rtp('a-rtp', 'A', count=10),
        tc('a-end', 'A', 'Transmission End Request'),
        tc_wait('a-end-ok', 'A', 'Transmission End Response'),
        S.reinvite('cancel', 'call', sdp={'fmtp': QUEUE}, parts=info(t, EMERGENCY_CANCEL), headers=prio()),
    ])
    up = r.final('upgrade')
    rv = next(iter(since(r, 'B', up, 1.0, 'Transmission Revoked')), None)
    t.check("A's implicit request (emergency upgrade) while B transmits",
            'indicated to the arbitration: B is revoked', R('6.3.5.4.8/p1/1.'), r.status('upgrade') == 200 and
            rv is not None, 'Transmission Revoked to B', (r.status('upgrade'),
                                                          [e.get('msg') for e in since(r, 'B', up, 1.0)]))
    t.check("A's implicit request (emergency upgrade) while B transmits (Cx at its limit)",
            "the Transmission Revoke's Reject Cause is #4 (Media Transmission pre-empted)", R('6.3.4.4.12/p1/2.c.'),
            cause(rv) == 4, 4, cause(rv))
    q = next(iter(since(r, 'A', up, 1.0, 'Queue Position Info')), None)
    t.check("A's implicit request while B transmits (A negotiated queueing)", 'Queue Position Info to A',
            R('6.3.4.4.12/p1/2.f.'), q is not None, 'Queue Position Info',
            [e.get('msg') for e in since(r, 'A', up, 1.0)])
    qi = queue_info(q)
    t.check("A's implicit request while B transmits (A negotiated queueing)",
            'its Queue Info has the queue position (1: in front of C) and the transmission priority',
            R('6.3.4.4.12/p1/2.f.i.'), qi is not None and qi.get('position') == 1 and 'priority' in qi,
            'position 1, a priority', qi)
    # TS 24.581 clause 9.2.3.11 (transmission::transmission_indicator): an emergency call sets bit D (the fourth).
    t.check("A's implicit request (emergency upgrade) while B transmits: the call is now an emergency call",
            "the Transmission Revoke to B (entering 'G: pending Transmission Revoke') has the Transmission Indicator "
            'with the D-bit (emergency)', R('6.3.4.5.2/p1/1.b.'), emergency_bit(rv), '0001...',
            tc_field(rv, 'Transmission Indicator') if rv else None)
    t.check("A's implicit request (emergency upgrade) while B transmits (Cx at its limit, A negotiated queueing)",
            'the Queue Position Info to A has the Transmission Indicator with the D-bit (emergency)',
            R('6.3.4.4.12/p1/2.f.ii.'), emergency_bit(q), '0001...',
            tc_field(q, 'Transmission Indicator') if q else None)
    ag = tc_after(r, 'A', 'b-end', 0.9, 'Transmission Granted')
    cg = tc_after(r, 'C', 'b-end', 0.9, 'Transmission Granted')
    t.check("B ends; A's implicit request was put in front of C's queued one", 'A, not C, is granted next',
            R('6.3.4.4.12/p1/2.e.'), bool(ag) and not cg, 'Transmission Granted to A',
            ([e.get('msg') for e in tc_after(r, 'A', 'b-end', 0.9)], [e.get('msg') for e in tc_after(r, 'C', 'b-end', 0.9)]))


# ------------------------------------------------------------------------------
@case('MV.tc.10', 'Broadcast group call: a request of a non-initiator is rejected (#5); Permission to Request 0')
def _(t):
    r = t.run(uas=members(t), steps=setup(t, info_extra='<broadcast-ind>true</broadcast-ind>') + [
        tc('b-req-idle', 'B', 'Transmission Request', [('Transmission Priority', 1)]),
        S.wait(1.0),
        tc('b-end-idle', 'B', 'Transmission End Request'),  # in case B was granted (a deviation)
        S.wait(1.0),
        tc('a-req', 'A', 'Transmission Request', [('Transmission Priority', 1)]),
        tc_wait('a-granted', 'A', 'Transmission Granted', since='dialog'),
        rtp('a-rtp1', 'A'),
        tc('b-req', 'B', 'Transmission Request', [('Transmission Priority', 1)]),
        S.wait(1.0),
        rtp('a-rtp2', 'A', count=10),
        rtp('c-rtp', 'C', count=30, ssrc=None),
        tc('c-end', 'C', 'Transmission End Request'),
        tc_wait('c-mtn', 'C', 'Media Transmission Notification', timeout=3),
        rtp('a-rtp3', 'A', count=10),
        tc('a-end', 'A', 'Transmission End Request'),
        tc_wait('a-end-ok', 'A', 'Transmission End Response'),
    ])
    t.check('A starts a broadcast group call', 'answered 200', 'TS 24.281 9.2.1', r.status('call') == 200, 200,
            r.status('call'))
    x = r.tc_of('b-req-idle')
    got = [e for e in r.tc(ua='B') if x and x['t'] <= e['t'] <= x['t'] + 1.0]
    rej = next((e for e in got if e.get('msg') == 'Transmission Rejected'), None)
    t.check('idle broadcast call: B (not the initiator) asks', 'Transmission Reject', R('6.3.5.3.4/p1/2.'),
            rej is not None, 'Transmission Rejected', [e.get('msg') for e in got], NO_BROADCAST)
    t.check('idle broadcast call: B (not the initiator) asks', 'its Reject Cause is #5 (Receive only)',
            R('6.3.5.3.4/p1/2.a.'), cause(rej) == 5, 5, cause(rej), NO_BROADCAST)
    x = r.tc_of('b-req')
    got = [e for e in r.tc(ua='B') if x and x['t'] <= e['t'] <= x['t'] + 1.0]
    rej = next((e for e in got if e.get('msg') == 'Transmission Rejected'), None)
    t.check('broadcast call, A (initiator) transmits: B asks', 'Transmission Reject', R('6.3.5.4.4/p2/1.'),
            rej is not None, 'Transmission Rejected', [e.get('msg') for e in got], NO_BROADCAST)
    t.check('broadcast call, A (initiator) transmits: B asks', 'its Reject Cause is #5 (Receive only)',
            R('6.3.5.4.4/p2/1.a.'), cause(rej) == 5, 5, cause(rej), NO_BROADCAST)
    mtn = r.tc_of('c-mtn')
    t.check("broadcast call: C's Transmission End Request in 'U: not permitted but sends media' while A transmits",
            "the Media Transmission Notification's Permission to Request the Transmission is 0",
            R('6.3.5.7.4/p1/3.a.iii.'), mtn is not None and tc_field(mtn, 'Permission to Request the Transmission') == 0,
            0, tc_field(mtn, 'Permission to Request the Transmission') if mtn else
            [e.get('msg') for e in r.tc(ua='C', after=(r.tc_of('c-end') or {}).get('t', 0))])
    ind = tc_field(mtn, 'Transmission Indicator')
    t.check("broadcast call: C's Transmission End Request in 'U: not permitted but sends media' while A transmits",
            'the Media Transmission Notification includes the Transmission Indicator with the B-bit (broadcast)',
            R('6.3.5.7.4/p1/3.a.vi.'), isinstance(ind, str) and ind[1] == '1', '01...', ind)


# ------------------------------------------------------------------------------
@case('MV.tc.11', 'Joining a call with an implicit request while another transmits: queued, Queue Position Info')
def _(t):
    # C declines the call's INVITE, then joins it itself with mc_implicit_request and mc_queueing while A transmits and
    # B is queued (the lab negotiates mc_priority 0 with every probe user: all requests have the same priority).
    r = t.run(uas=members(t), steps=[S.rules('C', dict(method='INVITE', status=480, count=1))] + setup(t, 'B') + [
        S.wait(1.0),
        tc('a-req', 'A', 'Transmission Request', [('Transmission Priority', 1)]),
        tc_wait('a-granted', 'A', 'Transmission Granted'),
        rtp('a-rtp1', 'A'),
        tc('b-req', 'B', 'Transmission Request'),
        tc_wait('b-qpi', 'B', 'Queue Position Info'),
        S.group_call('join', group(t), ua='C', sdp={'fmtp': IMPLICIT}),
        S.wait(1.5),
        rtp('a-rtp2', 'A', count=10),
        tc('a-end', 'A', 'Transmission End Request'),
        tc_wait('a-end-ok', 'A', 'Transmission End Response'),
        S.wait(1.0),
    ])
    t.check('C joins the call in progress with mc_implicit_request and queueing while A transmits',
            'answered 200', 'TS 24.281 9.2.1.3', r.status('join') == 200, 200, r.status('join'))
    join = r.final('join')
    q = next(iter(since(r, 'C', join, 1.5, 'Queue Position Info')), None)
    seen = [e.get('msg') for e in since(r, 'C', join, 1.5)]
    t.check("C's implicit request (A transmits, Cx at its limit, C negotiated queueing)",
            'C is queued and sent a Queue Position Info', R('6.3.5.2.2/p1/3.c.iii.'), q is not None,
            'Queue Position Info', seen, 'unit-tc gap 6.3.5.2.2/p1/3.c.i: src/mcvideo/mcvideo_server.cpp:67 '
            '(an implicit request into a call with a transmitter is not arbitrated)')
    qi = queue_info(q)
    t.check("C's implicit request (A transmits, C negotiated queueing)",
            'its Queue Info has the queue position and the transmission priority', R('6.3.5.2.2/p1/3.c.iii.A.'),
            qi is not None and 'position' in qi and 'priority' in qi, 'position and priority', qi,
            'src/mcvideo/mcvideo_server.cpp:67: an implicit request into a call with a transmitter is not arbitrated')
    t.check("C's implicit request queued after the requests of the same priority (B's, queued before)",
            'C is at position 2, behind B', R('6.3.5.2.2/p1/3.c.ii.'), qi is not None and qi.get('position') == 2,
            'position 2', f'{qi}; negotiated mc_priority {fmtp_of(join).get("mc_priority")}',
            'src/mcvideo/mcvideo_server.cpp:67: an implicit request into a call with a transmitter is not arbitrated')
    grants = [e.get('msg') for e in tc_after(r, 'B', 'a-end', 2.0, 'Transmission Granted')]
    t.check('A ends', "B's request (queued first) is granted next", 'TS 24.581 6.3.4.4.6', bool(grants),
            'Transmission Granted to B', [e.get('msg') for e in tc_after(r, 'B', 'a-end', 2.0)])


# ------------------------------------------------------------------------------
@case('MV.tc.12', 'After a release or a Transmission End Response: the client\'s messages and media are not taken')
def _(t):
    # Run 1: A transmits, B receives; A leaves the call (BYE), then sends a Transmission Request and video.
    r = t.run(uas=members(t), steps=setup(t) + [
        tc('req', 'A', 'Transmission Request', [('Transmission Priority', 1)]),
        tc_wait('granted', 'A', 'Transmission Granted'),
        tc('b-rmr', 'B', 'Receive Media Request'),
        tc_wait('b-rmr-ok', 'B', 'Receive Media Response'),
        rtp('a-rtp1', 'A'),
        S.bye('a-bye', 'call'),
        S.wait(0.5),
        rtp('a-rtp2', 'A'),
        tc('a-req2', 'A', 'Transmission Request', [('Transmission Priority', 1)]),
        S.wait(1.5),
    ])
    vssrc = tc_field(r.tc_of('granted'), 'Video SSRC of the Transmitting User')
    s, e, _ = sent_rtp(r, 'a-rtp1')
    t.check('A transmits, B receives', "B gets A's video", 'TS 24.581 6.3.7.4.3',
            len(rtp_to(t, r, 'B', s or 0, (e or 0) + 0.3, vssrc)) >= 20, 'about 25 packets',
            len(rtp_to(t, r, 'B', s or 0, (e or 0) + 0.3, vssrc)))
    bye = r.final('a-bye')
    s, e, _ = sent_rtp(r, 'a-rtp2')
    after = rtp_to(t, r, 'B', (bye or {}).get('time', 0), (e or 0) + 0.5) + \
        rtp_to(t, r, 'C', (bye or {}).get('time', 0), (e or 0) + 0.5)
    t.check("A left the call (BYE answered); A sends video on the call's media port",
            'none of it is forwarded to B or C', R('6.3.5.8.2/p1/4.'), r.status('a-bye') == 200 and s is not None
            and not [x for x in after if x[1] == vssrc], 'no packet with A\'s SSRC', f'{len(after)} packets')
    x = r.tc_of('a-req2')
    got = tc_in(r, 'A', x['t'], x['t'] + 1.5) if x else None
    t.check("A left the call; A sends a Transmission Request on the call's transmission control port",
            'ignored: no transmission control message back', R('6.3.5.8.2/p1/3.'), got == [], 'nothing', got)
    # Run 2: the server ends A's transmission (Transmission End Request, lab cue tc-end); A answers with the
    # Transmission End Response and goes on sending.
    a = mcvideo_id(t, 'A')
    cue = Cue(t, [('transmission_requested', dict(user_id=a), 1, f'tc-end {a}', True)])
    try:
        r = t.run(uas=members(t, 'AB'), steps=setup(t, 'B') + [
            tc('req', 'A', 'Transmission Request', [('Transmission Priority', 1)]),
            tc_wait('granted', 'A', 'Transmission Granted'),
            tc('b-rmr', 'B', 'Receive Media Request'),
            tc_wait('b-rmr-ok', 'B', 'Receive Media Response'),
            rtp('a-rtp1', 'A', count=60),  # the cue sends tc-end meanwhile
            tc_wait('end-req', 'A', 'Transmission End Request', since='dialog', timeout=3),
            tc('end-resp', 'A', 'Transmission End Response'),
            rtp('a-rtp2', 'A', count=30),
            S.wait(1.0),
        ])
    finally:
        cue.finish()
    vssrc = tc_field(r.tc_of('granted'), 'Video SSRC of the Transmitting User')
    x = r.tc_of('end-resp')
    s, e, _ = sent_rtp(r, 'a-rtp2')
    after = rtp_to(t, r, 'B', (x or {}).get('t', 0) + 0.1, (e or 0) + 0.5, vssrc)
    t.check("the server's Transmission End Request answered by A's Transmission End Response; A goes on sending",
            "none of A's later video reaches B", R('6.3.4.5.7/p1/1.'),
            r.tc_of('end-req') is not None and x is not None and s is not None and not after, 'no packet',
            f'{len(after)} packets' if r.tc_of('end-req') else f'no Transmission End Request; cues {cue.done}')


# ------------------------------------------------------------------------------
# The session timer of the crafted UA's call (RFC 4028, Session-Expires 90 by default: the dialog expires 60 s after
# the setup without a refresh) longer than the runs of MV.tc.13, so that only T1 (Inactivity) can end the call.
LONG_SESSION = {'Session-Expires': '600'}


@case('MV.tc.13', 'T1 (Inactivity): started in Transmit Idle (call released on expiry), stopped while granted',
      slow=True)
def _(t):
    # Run 1: A transmits briefly and ends; the idle call is released when T1 (the group's inactivity_timeout_ms,
    # 60 s by default in the lab) expires.
    r = t.run(uas=members(t, 'AB'), steps=setup(t, 'B', headers=LONG_SESSION) + [
        S.wait(5.0),  # T1 runs from the Transmission Idle, not from the call setup
        tc('req', 'A', 'Transmission Request', [('Transmission Priority', 1)]),
        tc_wait('granted', 'A', 'Transmission Granted'),
        rtp('a-rtp', 'A'),
        tc('end', 'A', 'Transmission End Request'),
        tc_wait('idle', 'A', 'Transmission Idle', since='dialog', timeout=3),
        S.expect('a-bye', 'BYE', ua='A', timeout=80),
    ], timeout=200)
    idle, bye = r.tc_of('idle'), r.received('a-bye')
    gap = bye['time'] - idle['t'] if idle and bye else None
    t.check("the call enters 'G: Transmit Idle' (A's Transmission End Request) and stays idle",
            'T1 (Inactivity) runs from the Transmission Idle; on its expiry the call is released (BYE)',
            R('6.3.4.3.2/p1/1.c.', '6.3.4.3.5/p1/1.', '6.3.4.3.5/p1/2.'), gap is not None and 50 <= gap <= 75,
            'BYE about 60 s after the Transmission Idle', f'{gap:.1f} s' if gap is not None else (bool(idle), bool(bye)))
    # Run 2: A is granted again and again (no media, each grant ended by A within 2 s) for 75 s: T1 is stopped while
    # A has the permission and restarted at each Transmission Idle, so it never runs out.
    steps = setup(t, 'B', headers=LONG_SESSION)
    for n in range(32):
        steps += [tc(f'req{n}', 'A', 'Transmission Request', [('Transmission Priority', 1)]),
                  tc_wait(f'granted{n}', 'A', 'Transmission Granted', timeout=2),
                  S.wait(1.6),
                  tc(f'end{n}', 'A', 'Transmission End Request'),
                  S.wait(0.4)]
    r = t.run(uas=members(t, 'AB'), steps=steps, timeout=300)
    start = (r.final('call') or {}).get('time')
    byes = r.incoming(ua='A', method='BYE')
    last = (r.tc_of('end31') or {}).get('t')
    grants = sum(1 for n in range(32) if r.tc_of(f'granted{n}'))
    first_bye = byes[0]['time'] - start if byes and start else None
    t.check('A granted every 2 s for over 70 s (each idle period under 1 s), no media',
            'the call is not released: T1 is stopped by each grant', R('6.3.4.3.3/p1/3.a.'),
            grants >= 30 and last is not None and (not byes or byes[0]['time'] > last),
            'no BYE before the last grant ended', f'{grants} grants; BYE at +{first_bye:.1f} s' if first_bye
            else f'{grants} grants; no BYE', 'unit-tc: src/server/server.cpp:472 releases at inactivity_timeout_ms after '
            'the last RTP media, whatever the transmission state')


# ------------------------------------------------------------------------------
@case('MV.tc.14', 'Transmission control state machines created at the call setup (implicit request granted, an '
                  'invitee\'s request arbitrated) and released with the call (nothing answered or forwarded after)')
def _(t):
    r = t.run(uas=members(t), steps=setup(t, sdp={'fmtp': IMPLICIT}) + [
        tc_wait('granted', 'A', 'Transmission Granted', since='dialog'),
        tc('b-req', 'B', 'Transmission Request', [('Transmission Priority', 1)]),
        S.wait(1.0),
        S.bye('b-bye', 'b-inv', ua='B'),
        S.bye('c-bye', 'c-inv', ua='C'),
        S.bye('a-bye', 'call'),
        S.wait(1.0),
        tc('a-req2', 'A', 'Transmission Request', [('Transmission Priority', 1)]),
        tc('b-req2', 'B', 'Transmission Request', [('Transmission Priority', 1)]),
        S.wait(1.5),
    ])
    step = 'A calls video-field with an implicit Transmission request; B and C invited without one'
    t.check(step, 'A is granted at once: the general state machine and A\'s basic one are created at the setup',
            R('6.3.5.2.2/p1/1.a.', '6.3.4.2.2/p2/1.', '6.3.4.2.2/p2/2.'), r.tc_of('granted') is not None,
            'Transmission Granted', [e.get('msg') for e in r.tc(ua='A')])
    x = r.tc_of('b-req')
    got = tc_in(r, 'B', x['t'], x['t'] + 1.0) if x else None
    t.check(step, 'B\'s Transmission Request while A transmits is arbitrated (B\'s machine linked to the general one)',
            R('6.3.5.2.2/p1/2.b.ii.'), bool(got), 'a transmission control answer', got)
    step = 'every participant left (BYE): the call is released'
    # a BYE may be answered 481 when the server already ended that leg (the call released as the others left)
    released = all(r.status(n) in (200, 481) for n in ('a-bye', 'b-bye', 'c-bye'))
    answers = []
    for name, ua in (('a-req2', 'A'), ('b-req2', 'B')):
        x = r.tc_of(name)
        answers += tc_in(r, ua, x['t'], x['t'] + 1.5) if x else ['(not sent)']
    t.check(step, 'Transmission Requests on the released call\'s ports are not answered (the state machines are gone, '
            'the media plane resources released)', R('6.3.4.2.1/p1', '6.3.5.2.1/p1', '6.3.4.7.2/p1/1.',
                                                      '6.3.4.7.2/p1/2.', '6.3.5.9.2/p1/1.', '6.3.5.9.2/p1/2.',
                                                      '6.4.4/p2/2.'),
            released and answers == [], 'BYEs 200, no answer', f'{[r.status(n) for n in ("a-bye", "b-bye", "c-bye")]} '
            f'{answers}')


# ------------------------------------------------------------------------------
def acks_after(r, ua, step, window=1.5):
    """The Transmission control Acks a UA received within `window` s after a tc step's packet."""
    return tc_after(r, ua, step, window, 'Transmission Control Ack')


def ack_ok(entry, subtype, app='MCV2'):
    """A Transmission control Ack of the controlling function (Source '2') naming the acknowledged message: Message
    Type its 5-bit subtype (TS 24.581 clause 9.2.3.10) and Message Name its APP name."""
    return (entry is not None and tc_field(entry, 'Source') == 2 and tc_field(entry, 'Message Type') == subtype
            and tc_field(entry, 'Message Name') == app)


def ack_seen(entry):
    if entry is None:
        return None
    return {k: tc_field(entry, k) for k in ('Source', 'Message Type', 'Message Name')}


# TS 24.581 clause 9.2.3.10: the Message Type of a Transmission End Request is its subtype 0 (table 9.2.2.1-3); the
# items' "set to '4' (Transmission End Request)" is the subtype of the MCPTT Floor Release (TS 24.380), a spec defect
# candidate.
FA = 'sip:fa-probe@mcx.test'
END_REQ_TYPE = 'the Message Type is the subtype of the Transmission End Request (0, clause 9.2.3.10; the item\'s ' \
               '\'4\' is a spec defect candidate) and the Source is 2'


@case('MV.tc.15', 'Transmission control Ack (x bit) of the controlling function in each participant state; '
                  'a Transmission End Request of a participant without the permission')
def _(t):
    # Run 1: B ends in 'U: not permitted and Transmit Idle'; A transmits; B (queued) and C (after media without
    # permission) end; A ends: each End Request with the x bit.
    r = t.run(uas=members(t), steps=setup(t) + [
        tc('b-end-idle', 'B', 'Transmission End Request', ack=True),
        S.wait(1.0),
        tc('a-req', 'A', 'Transmission Request', [('Transmission Priority', 1), ('Functional Alias', FA)]),
        tc_wait('a-granted', 'A', 'Transmission Granted'),
        rtp('a-rtp1', 'A'),
        tc('b-req', 'B', 'Transmission Request'),
        tc_wait('b-qpi', 'B', 'Queue Position Info'),
        tc('b-end-queued', 'B', 'Transmission End Request', ack=True),
        S.wait(1.0),
        rtp('a-rtp2', 'A', count=10),
        rtp('c-rtp', 'C', count=30, ssrc=None),
        tc('c-end', 'C', 'Transmission End Request', ack=True),
        S.wait(1.0),
        rtp('a-rtp3', 'A', count=10),
        tc('a-end', 'A', 'Transmission End Request', ack=True),
        tc_wait('a-end-ok', 'A', 'Transmission End Response'),
        S.wait(1.0),
    ])
    mtn = next(iter(tc_after(r, 'C', 'a-req', 1.5, 'Media Transmission Notification')), None)
    t.check("A's Transmission Request has a Functional Alias field; A is granted",
            "the others' Media Transmission Notification carries A's functional alias",
            R('6.3.4.4.2/p1/3.g.', '6.3.7.3.3/p1/3.', '6.3.7.4.5/p1/5.'),
            mtn is not None and tc_field(mtn, 'Functional Alias') == FA, FA,
            tc_field(mtn, 'Functional Alias') if mtn else [e.get('msg') for e in tc_after(r, 'C', 'a-req')])
    ack = next(iter(acks_after(r, 'B', 'b-end-idle')), None)
    step = "B's Transmission End Request with the x bit in 'U: not permitted and Transmit Idle'"
    t.check(step, 'a Transmission control Ack', R('6.3.5.3.7/p1/1.'), ack is not None, 'Transmission Control Ack',
            [e.get('msg') for e in tc_after(r, 'B', 'b-end-idle')])
    t.check(step, END_REQ_TYPE, R('6.3.5.3.7/p1/1.a.', '6.3.5.3.7/p1/1.b.'), ack_ok(ack, 0), 'Source 2, Type 0, MCV2',
            ack_seen(ack))
    idle = next(iter(tc_after(r, 'B', 'b-end-idle', 1.5, 'Transmission Idle')), None)
    t.check(step, 'a Transmission Idle with a Message Sequence Number', R('6.3.5.3.7/p1/2.', '6.3.5.3.7/p1/2.a.'),
            idle is not None and isinstance(tc_field(idle, 'Message Sequence Number'), int), 'Transmission Idle, MSN',
            tc_fields(idle) if idle else [e.get('msg') for e in tc_after(r, 'B', 'b-end-idle')])

    step = "B (queued, queueing negotiated) withdraws with a Transmission End Request with the x bit while A transmits"
    ack = next(iter(acks_after(r, 'B', 'b-end-queued')), None)
    t.check(step, 'a Transmission control Ack', R('6.3.5.4.5/p2/1.'), ack is not None, 'Transmission Control Ack',
            [e.get('msg') for e in tc_after(r, 'B', 'b-end-queued')])
    t.check(step, END_REQ_TYPE, R('6.3.5.4.5/p2/1.a.', '6.3.5.4.5/p2/1.b.'), ack_ok(ack, 0), 'Source 2, Type 0, MCV2',
            ack_seen(ack))
    mtn = next(iter(tc_after(r, 'B', 'b-end-queued', 1.5, 'Media Transmission Notification')), None)
    a_id = mcvideo_id(t, 'A')
    vssrc = tc_field(r.tc_of('a-granted'), 'Video SSRC of the Transmitting User')
    t.check(step, "removed from the queue and sent a Media Transmission Notification of A's transmission (A's ID and "
            'SSRCs, a Message Sequence Number)',
            R('6.3.5.4.5/p2/4.', '6.3.5.4.5/p2/4.a.', '6.3.5.4.5/p2/4.b.', '6.3.5.4.5/p2/4.e.'),
            mtn is not None and tc_field(mtn, 'User Id of the Transmitting User') == a_id
            and tc_field(mtn, 'Video SSRC of the Transmitting User') == vssrc
            and isinstance(tc_field(mtn, 'Message Sequence Number'), int), f'MTN of {a_id}, SSRC {vssrc}, MSN',
            {k: tc_field(mtn, k) for k in ('User Id of the Transmitting User', 'Video SSRC of the Transmitting User',
                                          'Message Sequence Number')} if mtn else
            [e.get('msg') for e in tc_after(r, 'B', 'b-end-queued')])
    grants = tc_after(r, 'B', 'a-end', 2.0, 'Transmission Granted')
    t.check(step, "B's request is gone from the queue: A's end grants nobody", R('6.3.5.4.5/p2/3.'), not grants,
            'no Transmission Granted to B', [e.get('msg') for e in tc_after(r, 'B', 'a-end', 2.0)])

    step = "C (sent media without the permission) ends with a Transmission End Request with the x bit while A transmits"
    ack = next(iter(acks_after(r, 'C', 'c-end')), None)
    t.check(step, 'a Transmission control Ack', R('6.3.5.7.4/p1/1.'), ack is not None, 'Transmission Control Ack',
            [e.get('msg') for e in tc_after(r, 'C', 'c-end')])
    t.check(step, END_REQ_TYPE, R('6.3.5.7.4/p1/1.a.', '6.3.5.7.4/p1/1.b.'), ack_ok(ack, 0), 'Source 2, Type 0, MCV2',
            ack_seen(ack))
    mtn = next(iter(tc_after(r, 'C', 'c-end', 1.5, 'Media Transmission Notification')), None)
    t.check(step, "a Media Transmission Notification of A's transmission", R('6.3.5.7.4/p1/3.', '6.3.5.7.4/p1/3.a.i.'),
            mtn is not None and tc_field(mtn, 'User Id of the Transmitting User') == a_id, f'MTN of {a_id}',
            [e.get('msg') for e in tc_after(r, 'C', 'c-end')])

    step = "A (permitted) ends with a Transmission End Request with the x bit"
    ack = next(iter(acks_after(r, 'A', 'a-end')), None)
    t.check(step, 'a Transmission control Ack', R('6.3.5.5.3/p1/1.'), ack is not None, 'Transmission Control Ack',
            [e.get('msg') for e in tc_after(r, 'A', 'a-end')])
    t.check(step, END_REQ_TYPE, R('6.3.5.5.3/p1/1.a.', '6.3.5.5.3/p1/1.b.'), ack_ok(ack, 0), 'Source 2, Type 0, MCV2',
            ack_seen(ack))

    # Runs 2 and 3: the server ends A's transmission (lab cue tc-end: TS 24.581 clause 6.3.4.4.13); A answers with a
    # Transmission End Request (run 2) or the Transmission End Response (run 3), with the x bit.
    a = mcvideo_id(t, 'A')
    for run, (msg, sub, items) in enumerate((
            ('Transmission End Request', 0, ('6.3.5.6.5/p1/1.', '6.3.5.6.5/p1/1.a.', '6.3.5.6.5/p1/1.b.')),
            ('Transmission End Response', 1, ('6.3.5.6.8/p1/1.', '6.3.5.6.8/p1/1.a.', '6.3.5.6.8/p1/1.b.'))), 2):
        cue = Cue(t, [('transmission_requested', dict(user_id=a), 1, f'tc-end {a}', True)])
        try:
            r = t.run(uas=members(t, 'AB'), steps=setup(t, 'B') + [
                tc('req', 'A', 'Transmission Request', [('Transmission Priority', 1)]),
                tc_wait('granted', 'A', 'Transmission Granted'),
                rtp('a-rtp1', 'A', count=40),
                tc_wait('end-req', 'A', 'Transmission End Request', since='dialog', timeout=3),
                tc('answer', 'A', msg, ack=True),
                S.wait(1.0),
            ])
        finally:
            cue.finish()
        end = r.tc_of('end-req')
        if run == 2:
            t.check("the server ends A's transmission (Transmission End Request, lab tc-end)",
                    "A's Transmission End Request is forwarded to A with Reject Cause #8; 'U pending Transmit Revoke'",
                    R('6.3.4.4.13/p1/1.', '6.3.4.4.13/p1/3.', '6.3.5.5.10/p1/2.'),
                    end is not None and cause(end) == 8, 'End Request, cause 8',
                    cause(end) if end else f'no Transmission End Request; cues {cue.done}')
        step = f"A in 'U pending Transmit Revoke' (the server's End Request) sends a {msg} with the x bit"
        ack = next(iter(acks_after(r, 'A', 'answer')), None)
        t.check(step, 'a Transmission control Ack naming it (Message Type its subtype, Source 2)', R(*items),
                ack_ok(ack, sub), f'Source 2, Type {sub}, MCV2', ack_seen(ack) if end else 'no End Request')


# ------------------------------------------------------------------------------
@case('MV.tc.16', 'Transmission Indicator and Message Sequence Number in the messages of a broadcast group call')
def _(t):
    r = t.run(uas=members(t), steps=setup(t, info_extra='<broadcast-ind>true</broadcast-ind>') + [
        tc('b-req-idle', 'B', 'Transmission Request', [('Transmission Priority', 1)]),
        S.wait(1.0),
        tc('c-end-idle', 'C', 'Transmission End Request'),
        S.wait(1.0),
        tc('a-req', 'A', 'Transmission Request', [('Transmission Priority', 1)]),
        tc_wait('a-granted', 'A', 'Transmission Granted', since='dialog'),
        rtp('a-rtp1', 'A'),
        tc('b-req', 'B', 'Transmission Request', [('Transmission Priority', 1)]),
        S.wait(1.0),
        rtp('a-rtp2', 'A', count=10),
        tc('a-end', 'A', 'Transmission End Request'),
        tc_wait('a-end-ok', 'A', 'Transmission End Response'),
        S.wait(1.0),
    ])
    def broadcast(entry):
        ind = tc_field(entry, 'Transmission Indicator')
        return isinstance(ind, str) and ind[1] == '1'

    def seen(entry):
        return tc_field(entry, 'Transmission Indicator') if entry else None
    rej = next(iter(tc_after(r, 'B', 'b-req-idle', 1.0, 'Transmission Rejected')), None)
    t.check('broadcast call, idle: B (not the initiator) asks and is rejected (#5)',
            'the Transmission Rejected has the Transmission Indicator (B-bit)', R('6.3.5.3.4/p1/2.d.'), broadcast(rej),
            '01...', seen(rej))
    idle = next(iter(tc_after(r, 'C', 'c-end-idle', 1.5, 'Transmission Idle')), None)
    t.check("broadcast call, idle: C's Transmission End Request", 'the Transmission Idle has the Transmission '
            'Indicator (B-bit)', R('6.3.5.3.7/p1/2.c.'), broadcast(idle), '01...', seen(idle))
    granted = r.tc_of('a-granted')
    t.check('broadcast call: A (initiator) asks', 'the Transmission Granted has the Transmission Indicator (B-bit)',
            R('6.3.4.4.2/p1/1.c.'), broadcast(granted), '01...', seen(granted))
    mtns = [e for e in r.tc(ua='C') if e.get('msg') == 'Media Transmission Notification']
    first = mtns[0] if mtns else None
    t.check('broadcast call: A granted', "the others' Media Transmission Notification has a Message Sequence Number",
            R('6.3.4.4.2/p1/3.c.'), first is not None and isinstance(tc_field(first, 'Message Sequence Number'), int),
            'an MSN', tc_fields(first) if first else 'no MTN')
    rej = next(iter(tc_after(r, 'B', 'b-req', 1.0, 'Transmission Rejected')), None)
    t.check('broadcast call, A transmits: B asks and is rejected (#5)', 'the Transmission Rejected has the '
            'Transmission Indicator (B-bit)', R('6.3.5.4.4/p2/1.c.'), broadcast(rej), '01...', seen(rej))
    idles = tc_after(r, 'C', 'a-end', 1.5, 'Transmission Idle')
    idle = idles[0] if idles else None
    msn_mtn = tc_field(first, 'Message Sequence Number') if first else None
    msn_idle = tc_field(idle, 'Message Sequence Number') if idle else None
    t.check('broadcast call: A ends', "the others' Transmission Idle has the Transmission Indicator (B-bit) and the "
            'next Message Sequence Number', R('6.3.4.3.2/p1/1.a.i.', '6.3.4.3.2/p1/1.a.ii.'),
            broadcast(idle) and isinstance(msn_idle, int) and isinstance(msn_mtn, int) and msn_idle > msn_mtn,
            f'01..., MSN > {msn_mtn}', (seen(idle), msn_idle))


# ------------------------------------------------------------------------------
@case('MV.tc.17', "Private call with the originator's implicit Transmission request: accepted in the answer, granted")
def _(t):
    b = t.lab.mcvideo_id('probe-b')
    r = t.run(uas={'A': 'probe-a', 'B': 'probe-b'}, steps=[
        S.private_call('call', b, sdp={'fmtp': IMPLICIT}),
        S.expect('b-inv', 'INVITE', ua='B', timeout=5),
        tc_wait('granted', 'A', 'Transmission Granted', since='dialog', timeout=3),
        S.wait(0.5),
        S.bye('bye', 'call'),
    ])
    answer = fmtp_of(r.final('call'))
    step = "A calls B privately (automatic commencement) with mc_implicit_request"
    t.check(step, 'answered 200; the answer keeps "mc_implicit_request" (the implicit request accepted)',
            ref('24.281@19.6.0:6.4/p1/1)', T + '14.3.5/p1'), r.status('call') == 200 and 'mc_implicit_request' in answer,
            '200 with mc_implicit_request', f'{r.status("call")} {answer}')
    granted = r.tc_of('granted')
    t.check(step, "A gets the Transmission Granted of its implicit request (with the SSRCs it may send with)",
            ref('24.281@19.6.0:6.4/p1/1)', '24.281@19.6.0:6.4/p1/2)'), granted is not None
            and tc_field(granted, 'Video SSRC of the Transmitting User') is not None, 'Transmission Granted',
            [e.get('msg') for e in r.tc(ua='A')])


# ------------------------------------------------------------------------------
@case('MV.tc.18', 'Pre-emptive request without queueing while another pre-emptive request is queued (the transmitter '
                  'not pre-emptive, its revoke pending): rejected (#1)')
def _(t):
    # A (originator) offers no mc_queueing; B and C answer the server's offer (mc_queueing kept). B transmits (normal).
    # A and C upgrade the call to an emergency call (both in its emergency state: pre-emptive). C asks first: B is
    # revoked (#4, its permission kept until its End Request or T3) and C queued. A asks while C's pre-emptive request
    # is queued and B (not pre-emptive) still has the permission.
    r = t.run(uas=members(t), steps=setup(t, sdp={'fmtp': NO_QUEUE}) + [
        tc('req', 'B', 'Transmission Request', [('Transmission Priority', 1)]),
        tc_wait('granted', 'B', 'Transmission Granted'),
        rtp('b-rtp1', 'B'),
        S.reinvite('c-upgrade', 'c-inv', ua='C', sdp={'fmtp': QUEUE}, parts=info(t, EMERGENCY), headers=prio('mcpttp.15')),
        S.reinvite('upgrade', 'call', sdp={'fmtp': NO_QUEUE}, parts=info(t, EMERGENCY), headers=prio('mcpttp.15')),
        rtp('b-rtp2', 'B', count=10),
        tc('c-req', 'C', 'Transmission Request', [('Transmission Priority', 1),
                                                  ('Transmission Indicator', '0001000000000000')]),
        tc_wait('c-qpi', 'C', 'Queue Position Info', timeout=2),
        tc('a-req', 'A', 'Transmission Request', [('Transmission Priority', 1),
                                                  ('Transmission Indicator', '0001000000000000')]),
        S.wait(1.0),
        tc('b-end', 'B', 'Transmission End Request'),
        tc_wait('b-end-ok', 'B', 'Transmission End Response'),
        tc_wait('c-granted', 'C', 'Transmission Granted', timeout=3),
        rtp('c-rtp', 'C', count=10),
        tc('c-end', 'C', 'Transmission End Request'),
        tc_wait('c-end-ok', 'C', 'Transmission End Response'),
        S.wait(1.5),
        S.reinvite('cancel', 'call', sdp={'fmtp': NO_QUEUE}, parts=info(t, EMERGENCY_CANCEL), headers=prio()),
    ])
    a_answer = fmtp_of(r.final('call'))
    rv = next(iter(tc_after(r, 'B', 'c-req', 1.0, 'Transmission Revoked')), None)
    pre = (r.status('upgrade') == 200 and r.status('c-upgrade') == 200 and r.tc_of('granted') is not None
           and rv is not None and r.tc_of('c-qpi') is not None and 'mc_queueing' not in a_answer)
    t.check("C's pre-emptive (emergency) request while B (normal priority) transmits",
            'B revoked (#4), C queued (Queue Position Info): a pre-emptive request is queued, the transmitter (B, '
            'its revoke pending) not pre-emptive', R('6.3.5.4.4/p3/5.a.', '6.3.4.4.7A/p2/2.c.'), pre,
            'upgrades 200, Transmission Revoked to B, Queue Position Info to C',
            f'upgrade {r.status("upgrade")}, c-upgrade {r.status("c-upgrade")}, revoke cause {cause(rv)}, C QPI '
            f'{r.tc_of("c-qpi") is not None}; answer to A {a_answer}')
    got = [e.get('msg') for e in tc_after(r, 'A', 'a-req', 1.0)]
    rej = next(iter(tc_after(r, 'A', 'a-req', 1.0, 'Transmission Rejected')), None)
    later = [e.get('msg') for e in tc_after(r, 'A', 'a-req', 12.0) if e.get('msg') == 'Transmission Granted']
    where = ('src/media/floor.cpp FloorArbitrator::request: a request with preemptive > owner_preemptive_ is queued '
             '(no Queue Position Info without queueing) whatever else is queued and whether the requester queues')
    step = "A (emergency: pre-emptive, no queueing negotiated) asks while C's pre-emptive request is queued"
    t.check(step, 'Transmission Reject (Cx at its upper limit: B still has the permission)', R('6.3.5.4.4/p4/1.a.'),
            (rej is not None) if pre else 'fail', 'Transmission Rejected',
            f'{got} within 1 s; Transmission Granted to A later: {later}', '' if rej else where)
    t.check(step, 'its Reject Cause is #1 (Another MCVideo client has permission)', R('6.3.5.4.4/p4/1.a.i.'),
            (cause(rej) == 1) if pre else 'fail', 1, cause(rej), '' if rej else where)
# Reception control (TS 24.581 clauses 6.3.6 and 6.3.7, src/mcvideo/reception_control.cpp): the server logs each state
# change of its machines as the event "reception_state" (machine "general" with "t5", or "participant" with
# "user_id", "c9" and "active_ssrcs"), and "reception_requested" / "reception_ended" with the participant's state.
def reception_events(events, users, user):
    """The reception control events of the case's call (the last call in which user's machine was created): the
    reception_state events of that call and, from its first one on, the other reception events of the participants
    (users: MCVideo IDs)."""
    joins = [e for e in events if e.get('event') == 'reception_state' and e.get('user_id') == user
             and e.get('state') == 'U: not permitted to receive' and e.get('c9') == 0 and e.get('session_uri')]
    if not joins:
        return []
    uri = joins[-1]['session_uri']
    start = next(i for i, e in enumerate(events) if e.get('session_uri') == uri)
    return [e for i, e in enumerate(events) if i >= start and (
        e.get('session_uri') == uri if e.get('event') == 'reception_state' else
        e.get('user_id') in users and e.get('event', '').startswith(('reception_', 'transmission_control_discarded')))]


def states(events, user=None):
    """The reception_state events of a participant (or the general ones when user is None)."""
    if user is None:
        return [e for e in events if e.get('event') == 'reception_state' and e.get('machine') == 'general']
    return [e for e in events if e.get('event') == 'reception_state' and e.get('user_id') == user]


def between(events, first, last):
    """The events after the index of first and before last (events of the list, or None for the ends)."""
    lo = events.index(first) + 1 if first in events else 0
    hi = events.index(last) if last in events else len(events)
    return events[lo:hi]


def ev(events, kind, nth=1, **match):
    found = [e for e in events if e.get('event') == kind and all(e.get(k) == v for k, v in match.items())]
    return found[nth - 1] if len(found) >= nth else None


NOT_PERMITTED, PERMITTED = 'U: not permitted to receive', 'U: permitted to receive'
GR_IDLE, GR_ACCEPTED = 'Gr: Reception Idle', 'Gr: Reception accepted'


@case('MV.tc.50', 'Reception control state machines: states, C9, Active SSRC List and reception priority through '
                  'Receive Media Request, Media Reception End and Transmission End Notify')
def _(t):
    a, b, c = (mcvideo_id(t, x) for x in 'ABC')
    log = Cue(t, [('reception_requested', dict(user_id=c, accepted=True), 1, f'tc-override {c}', True),
                  ('reception_ended', dict(user_id=a), 1, f'tc-reception-end {c}', True)])
    try:
        r = t.run(uas=members(t), steps=setup(t, sdp={'fmtp': QUEUE + ';mc_reception_priority=5'}) + [
            tc('a-mre0', 'A', 'Media Reception End Request'),
            S.wait(1.0),
            tc('b-req', 'B', 'Transmission Request', [('Transmission Priority', 1)]),
            tc_wait('b-granted', 'B', 'Transmission Granted'),
            tc_wait('a-mtn', 'A', 'Media Transmission Notification', since='dialog'),
            tc_wait('c-mtn', 'C', 'Media Transmission Notification', since='dialog'),
            rtp('rtp-0', 'B'),
            tc('a-rmr', 'A', 'Receive Media Request', [('Reception Priority', 9)]),
            tc_wait('a-rmr-ok', 'A', 'Receive Media Response'),
            rtp('rtp-1', 'B'),
            tc('a-rmr2', 'A', 'Receive Media Request', [('Reception Priority', 2)]),
            tc_wait('a-rmr2-ok', 'A', 'Receive Media Response'),
            tc('c-rmr', 'C', 'Receive Media Request', [('Reception Priority', 3)]),
            tc_wait('c-rmr-ok', 'C', 'Receive Media Response'),
            rtp('rtp-2', 'B', count=40),  # the cue sends C the Media Reception Override Notify meanwhile
            tc('a-mre', 'A', 'Media Reception End Request'),
            tc_wait('a-mre-ok', 'A', 'Media Reception End Response'),
            rtp('rtp-3', 'B', count=40),  # the cue ends C's reception meanwhile
            tc_wait('c-mre-req', 'C', 'Media Reception End Request', since='dialog', timeout=4),
            tc('c-mre-resp', 'C', 'Media Reception End Response'),
            rtp('rtp-4', 'B'),
            tc('c-rmr2', 'C', 'Receive Media Request'),
            tc_wait('c-rmr2-ok', 'C', 'Receive Media Response'),
            S.wait(0.5),
            tc('b-end', 'B', 'Transmission End Request'),
            tc_wait('b-end-ok', 'B', 'Transmission End Response'),
            S.wait(1.5),
        ])
        time.sleep(1.0)
        events = reception_events(log.events(), {a, b, c}, a)
    finally:
        cue = log.finish()
    vssrc = tc_field(r.tc_of('b-granted'), 'Video SSRC of the Transmitting User')
    general = states(events)
    first_general = general[0] if general else None

    step = 'A calls video-field; B and C are invited (each SIP session established)'
    joins = {u: next((e for e in states(events, u)), None) for u in (a, b, c)}
    t.check(step, "each participant's reception machine is created and enters 'U: not permitted to receive', C9 0, "
            'the Active SSRC List empty', R('6.3.7.2.2/p1/1.a.', '6.3.7.2.2/p1/1.b.', '6.3.7.2.2/p1/2.+2i.',
                                             '6.3.7.2.2/p1/2.i.', '6.3.7.3.2/p1/1.', '6.3.7.3.2/p1/2.',
                                             '6.3.7.3.2/p1/3.'),
            all(e and e.get('state') == NOT_PERMITTED and e.get('c9') == 0 and e.get('active_ssrcs') == []
                for e in joins.values()), 'three reception_state events, U: not permitted to receive, c9 0, []',
            {u: e and (e.get('state'), e.get('c9'), e.get('active_ssrcs')) for u, e in joins.items()})
    t.check(step, "one general reception machine for the call, created with the first participant's and in 'Gr: "
            "Reception Idle' (T5 not started from 'Start-stop')",
            R('6.3.6.1/p12', '6.3.6.2.2/p2/1.', '6.3.6.2.2/p2/2.', '6.3.6.2.2/p2/3.a.', '6.3.4.4.2/p1/3.h.'),
            first_general is not None and first_general.get('state') == GR_IDLE and not first_general.get('t5')
            and len({e.get('session_uri') for e in general}) == 1,
            "one call's general machine; its first state Gr: Reception Idle, t5 false",
            [(e.get('state'), e.get('t5'), e.get('session_uri')) for e in general])

    x = r.tc_of('a-mre0')
    got = tc_in(r, 'A', x['t'], x['t'] + 1.0) if x else None
    disc = ev(events, 'transmission_control_discarded', user_id=a)
    t.check("idle call: A, not permitted to receive, sends a Media Reception End Request",
            "no procedure: discarded, nothing back, the states kept ('U: not permitted to receive', 'Gr: Reception "
            "Idle')", R('6.3.6.1/p13/1.', '6.3.6.1/p13/3.', '6.3.7.1/p15/1.', '6.3.7.1/p15/3.'),
            got == [] and disc is not None and disc.get('state') == NOT_PERMITTED, 'no answer; discarded event',
            (got, disc))

    step = "B transmits; A and C get the Media Transmission Notification with manual reception"
    a_permitted = next((e for e in states(events, a) if e.get('state') == PERMITTED), None)
    a_before = between(events, joins[a], a_permitted)
    t.check(step, "A stays in 'U: not permitted to receive' and the general state in 'Gr: Reception Idle'",
            R('6.3.7.3.3/p1/6.a.', '6.3.6.3.3/p1/1.b.iii.', '6.3.5.4.5/p1/2.f.', '6.3.5.4.5/p2/4.f.'),
            r.tc_of('a-mtn') is not None and not [e for e in a_before if e.get('event') == 'reception_state'],
            'no reception_state event between the join and the request',
            [(e.get('event'), e.get('user_id'), e.get('state')) for e in a_before])
    s, e_, _ = sent_rtp(r, 'rtp-0')
    e_ = min((e_ or 0) + 0.3, (r.tc_of('a-rmr') or {}).get('t', 0)) if e_ else None
    none = rtp_to(t, r, 'A', s or 0, e_ or 0) + rtp_to(t, r, 'C', s or 0, e_ or 0)
    t.check(step, "B's video before anybody asks to receive is forwarded to nobody ('Gr: Reception Idle', local "
            'policy discard), the state kept', R('6.3.6.3.7/p1/2.'),
            s is not None and not none and a_permitted is not None
            and not [e for e in between(events, None, a_permitted) if e.get('state') == GR_ACCEPTED],
            'no packet to A or C, still Gr: Reception Idle', len(none))

    step = 'A asks to receive (Reception Priority 9, negotiated mc_reception_priority 5)'
    req = ev(events, 'reception_requested', user_id=a)
    perm = next((e for e in states(events, a) if e.get('state') == PERMITTED), None)
    acc = next((e for e in general if e.get('state') == GR_ACCEPTED), None)
    t.check(step, 'the reception priority is the lower one: 5', R('6.3.7.3.4/p2'),
            req is not None and req.get('reception_priority') == 5, 5, req and req.get('reception_priority'))
    t.check(step, "granted: C9 1, B's audio and video SSRCs in A's Active SSRC List, 'U: permitted to receive'",
            R('6.3.7.3.6/p1/3.', '6.3.7.3.6/p1/4.', '6.3.7.3.6/p1/5.', '6.3.6.3.6/p1/2.d.'),
            perm is not None and perm.get('c9') == 1 and vssrc in (perm.get('active_ssrcs') or []),
            f'U: permitted to receive, c9 1, {vssrc} listed', perm)
    t.check(step, "the general state enters 'Gr: Reception accepted', T5 stopped",
            R('6.3.6.3.6/p1/2.a.', '6.3.6.3.6/p1/2.g.', '6.3.6.4.2/p1/1.', '6.3.6.4.2/p1/2.'),
            acc is not None and acc.get('t5') is False, 'Gr: Reception accepted, t5 false', acc)
    req2 = ev(events, 'reception_requested', 2, user_id=a)
    t.check('A, receiving, asks again (Reception Priority 2)', "granted, 'U: permitted to receive' kept, priority 2, "
            'C9 within its limit', R('6.3.7.4.10/p2', '6.3.7.4.11/p1/5.'),
            req2 is not None and req2.get('accepted') and req2.get('state') == PERMITTED
            and req2.get('reception_priority') == 2 and not [e for e in between(events, req, req2)
                                                             if e.get('event') == 'reception_state' and e.get('user_id') == a],
            'accepted, U: permitted to receive, 2, no state change', req2)
    reqc = ev(events, 'reception_requested', user_id=c)
    t.check('C asks to receive (Reception Priority 3, no mc_reception_priority negotiated) while A receives',
            "granted at priority 0; 'Gr: Reception accepted' kept", R('6.3.6.4.3/p1/2.a.', '6.3.6.4.3/p1/2.d.',
                                                                     '6.3.6.4.3/p1/2.h.', '6.3.7.3.4/p2'),
            reqc is not None and reqc.get('accepted') and reqc.get('reception_priority') == 0
            and not [e for e in between(events, req2, reqc) if e in general],
            'accepted, 0, no general state change', reqc)
    s, e_, _ = sent_rtp(r, 'rtp-2')
    to_c = rtp_to(t, r, 'C', s or 0, (e_ or 0) + 0.3, vssrc)
    ovr = [x for x in r.tc(ua='C', msg='Media Reception Override Notification')]
    t.check("the server sends C a Media Reception Override Notify (lab cue tc-override)",
            "C stays in 'U: permitted to receive' (it still gets B's video)", R('6.3.7.4.6/p1/3.'),
            bool(ovr) and len(to_c) >= 30, 'override, then about 40 packets', (len(ovr), len(to_c), cue))

    step = 'A ends its reception (Media Reception End Request)'
    end_a = ev(events, 'reception_ended', user_id=a)
    t.check(step, "the request has a procedure in 'U: permitted to receive' and is answered",
            R('6.3.7.4.4/p1/2.'), r.tc_of('a-mre-ok') is not None and end_a is not None, 'Media Reception End '
            'Response', [x.get('msg') for x in tc_after(r, 'A', 'a-mre', 1.5)])
    t.check(step, "B's SSRCs leave A's Active SSRC List, C9 falls to 0: 'U: not permitted to receive'",
            R('6.3.7.4.9/p1/3.', '6.3.7.4.9/p1/4.', '6.3.7.4.9/p1/6.'),
            end_a is not None and end_a.get('c9') == 0 and end_a.get('state') == NOT_PERMITTED,
            'c9 0, U: not permitted to receive', end_a)
    s, e_, _ = sent_rtp(r, 'rtp-3')
    t0 = (r.tc_of('a-mre-ok') or {}).get('t', 0)
    to_a = rtp_to(t, r, 'A', t0 + 0.1, (e_ or 0) + 0.3)
    c_end = r.tc_of('c-mre-req')
    to_c = rtp_to(t, r, 'C', s or 0, min((e_ or 0) + 0.3, (c_end or {}).get('t', 1e12)), vssrc)
    t.check(step, 'A gets no more video; C (still permitted) does; the general state stays accepted',
            R('6.3.7.4.9/p1/5.'), s is not None and not to_a and len(to_c) >= 3
            and not [e for e in between(events, req2, end_a) if e in general],
            'none to A, video to C', (len(to_a), len(to_c)))

    step = "the server ends C's reception (Media Reception End Request, lab cue tc-reception-end); C answers"
    c_np = next((e for e in states(events, c) if e.get('state') == NOT_PERMITTED and e is not joins[c]), None)
    answered = ev(events, 'reception_end_answered', user_id=c)
    t.check(step, "C enters 'U: not permitted to receive' with the request", R('6.3.7.4.8/p1/4.'),
            c_end is not None and c_np is not None and c_np.get('c9') == 0, 'U: not permitted to receive, c9 0', c_np)
    t.check(step, "C's Media Reception End Response: the downlink resources released, 'U: not permitted to receive' "
            'kept', R('6.3.7.3.5/p1/1.', '6.3.7.3.5/p1/2.'),
            answered is not None and answered.get('state') == NOT_PERMITTED, 'U: not permitted to receive', answered)
    idle = next((e for e in general if e.get('state') == GR_IDLE and e is not first_general), None)
    t.check(step, "nobody receives any more: 'Gr: Reception Idle' entered from 'Gr: Reception accepted', T5 started",
            R('6.3.6.3.2/p1/1.', '6.3.6.3.2/p1/3.'), idle is not None and idle.get('t5') is True,
            'Gr: Reception Idle, t5 true', [(e.get('state'), e.get('t5')) for e in general])
    s, e_, _ = sent_rtp(r, 'rtp-4')
    none = rtp_to(t, r, 'A', s or 0, (e_ or 0) + 0.3) + rtp_to(t, r, 'C', s or 0, (e_ or 0) + 0.3)
    t.check(step, "B's video then goes to nobody", 'TS 24.581 6.3.7.4.8', s is not None and not none, 'no packet',
            len(none))

    step = 'C asks to receive again, then B ends its transmission (Transmission End Notify to A and C)'
    perm_c = [e for e in states(events, c) if e.get('state') == PERMITTED]
    live_c = [e for e in states(events, c) if e.get('state') != 'Start-stop']
    last_c = live_c[-1] if live_c else None
    a_after = between(events, end_a, None)
    gi = [e for e in general if e.get('state') in (GR_IDLE, GR_ACCEPTED)]
    t.check(step, "C, permitted to receive: B's SSRCs leave its list, C9 0: 'U: not permitted to receive'",
            R('6.3.7.4.7/p1/3.', '6.3.7.4.7/p1/4.', '6.3.7.4.7/p1/6.'),
            len(perm_c) >= 2 and last_c is not None and last_c.get('state') == NOT_PERMITTED
            and last_c.get('c9') == 0 and last_c.get('active_ssrcs') == [], 'U: not permitted to receive, c9 0, []',
            [(e.get('state'), e.get('c9')) for e in states(events, c)])
    t.check(step, "A, not permitted to receive, stays so", R('6.3.7.3.7/p1/3.'),
            not [e for e in a_after if e.get('event') == 'reception_state' and e.get('user_id') == a
                 and e.get('state') != 'Start-stop'],
            'no state change of A', [(e.get('event'), e.get('state')) for e in a_after if e.get('user_id') == a])
    t.check(step, "the general state: accepted with C's second grant, then 'Gr: Reception Idle' again (T5)",
            R('6.3.6.3.8/p1/3.'), [e.get('state') for e in gi][-2:] == [GR_ACCEPTED, GR_IDLE] and gi[-1].get('t5') is True,
            'accepted, idle', [(e.get('state'), e.get('t5')) for e in general])


@case('MV.tc.51', 'T5 (Reception Inactivity): started when nobody receives any more; the call released on expiry',
      slow=True)
def _(t):
    a, b = mcvideo_id(t, 'A'), mcvideo_id(t, 'B')
    log = Cue(t, [])
    burst = []
    for n in range(3):  # B keeps transmitting (T1 does not run), granted again after each release
        burst += [tc(f'b-req{n}', 'B', 'Transmission Request', [('Transmission Priority', 1)]),
                  tc_wait(f'b-granted{n}', 'B', 'Transmission Granted'),
                  rtp(f'b-rtp{n}', 'B', count=250),
                  tc(f'b-rel{n}', 'B', 'Transmission End Request'),
                  tc_wait(f'b-rel-ok{n}', 'B', 'Transmission End Response')]
    try:
        r = t.run(uas=members(t, 'AB'), steps=setup(t, 'B') + [
            tc('b-req', 'B', 'Transmission Request', [('Transmission Priority', 1)]),
            tc_wait('b-granted', 'B', 'Transmission Granted'),
            tc_wait('a-mtn', 'A', 'Media Transmission Notification', since='dialog'),
            tc('a-rmr', 'A', 'Receive Media Request'),
            tc_wait('a-rmr-ok', 'A', 'Receive Media Response'),
            rtp('b-rtp', 'B'),
            tc('a-mre', 'A', 'Media Reception End Request'),
            tc_wait('a-mre-ok', 'A', 'Media Reception End Response'),
            rtp('b-rtp-more', 'B', count=100),
            tc('b-rel', 'B', 'Transmission End Request'),
            tc_wait('b-rel-ok', 'B', 'Transmission End Response'),
        ] + burst + [
            S.expect('a-bye', 'BYE', ua='A', timeout=25),
        ], timeout=240)
        time.sleep(1.0)
        events = reception_events(log.events(), {a, b}, a)
        expired = [e for e in log.events() if e.get('event') == 'reception_inactivity_expired']
    finally:
        log.finish()
    general = states(events)
    idle = next((e for e in general if e.get('state') == GR_IDLE and e.get('t5')), None)
    x = r.tc_of('a-mre-ok')
    byes = r.incoming(ua='A', method='BYE')
    after = round(byes[0]['time'] - x['t'], 1) if byes and x else None
    step = "A ends the only reception; B keeps transmitting for more than 30 s (T5 default) without receivers"
    t.check(step, "'Gr: Reception Idle' with T5 started", R('6.3.6.3.2/p1/1.'), idle is not None, 't5 true',
            [(e.get('state'), e.get('t5')) for e in general])
    t.check(step, 'T5 expires: the application and signalling plane is told', R('6.3.6.3.5/p1/1.'),
            bool(expired) and expired[0].get('released') is True, 'reception_inactivity_expired, released', expired)
    t.check(step, "the call is released ('Releasing', BYE) about 30 s after the last reception ended",
            R('6.3.6.3.5/p1/2.'), any(e.get('state') == 'Releasing' for e in general) and after is not None
            and 29 <= after <= 34, 'Releasing; BYE after 30 s', (after, [e.get('state') for e in general]))
    t.check(step, "the call's reception machines are released: 'Start-stop'", R('6.3.6.6.1/p2/1.', '6.3.6.6.1/p2/2.',
                                                                              '6.3.6.2.1/p1', '6.3.7.2.1/p1'),
            general[-1:] and general[-1].get('state') == 'Start-stop'
            and states(events, a)[-1:] and states(events, a)[-1].get('state') == 'Start-stop',
            'general and A: Start-stop', ([e.get('state') for e in general], [e.get('state') for e in states(events, a)]))


# ------------------------------------------------------------------------------
# 'Releasing' (TS 24.581 clauses 6.3.4.6.2, 6.3.5.8.2 and 6.3.6.5.2, MCVideo call release - 1): the server enters it
# and leaves it (call release - 2) in one handling of the BYE (user decision 2026-12-17: verified by probe). The
# evidence is what the state means: after the BYE nothing more goes to the departed client (no media, no transmission
# control) and nothing it sends is taken; after the BYE that releases the call, no client gets media or an answer
# any more, and the general reception machine logs 'Releasing' then 'Start-stop'.
@case('MV.tc.52', "'Releasing' on a BYE: a leaving participant gets no media and no answer any more; after the "
                  "call's release no client does")
def _(t):
    a, b, c = mcvideo_id(t, 'A'), mcvideo_id(t, 'B'), mcvideo_id(t, 'C')
    log = Cue(t, [])
    try:
        r = t.run(uas=members(t), steps=setup(t) + [
            tc('req', 'A', 'Transmission Request', [('Transmission Priority', 1)]),
            tc_wait('granted', 'A', 'Transmission Granted'),
            tc('b-rmr', 'B', 'Receive Media Request'),
            tc_wait('b-rmr-ok', 'B', 'Receive Media Response'),
            tc('c-rmr', 'C', 'Receive Media Request'),
            tc_wait('c-rmr-ok', 'C', 'Receive Media Response'),
            rtp('a-rtp1', 'A'),
            # B leaves; the call goes on between A and C.
            S.bye('b-bye', 'b-inv', ua='B'),
            S.wait(0.5),
            rtp('a-rtp2', 'A'),
            tc('b-req', 'B', 'Transmission Request', [('Transmission Priority', 1)]),
            S.wait(1.0),
            tc('a-end', 'A', 'Transmission End Request'),
            tc_wait('a-end-ok', 'A', 'Transmission End Response'),
            S.wait(1.0),
            # A, the initiator, leaves: the server releases the call (BYE to C).
            S.bye('a-bye', 'call'),
            S.expect('c-bye', 'BYE', ua='C', timeout=5),
            S.wait(0.5),
            rtp('a-rtp3', 'A'),
            tc('c-req', 'C', 'Transmission Request', [('Transmission Priority', 1)]),
            tc('a-req2', 'A', 'Transmission Request', [('Transmission Priority', 1)]),
            S.wait(1.5),
        ])
        time.sleep(1.0)
        events = reception_events(log.events(), {a, b, c}, a)
    finally:
        log.finish()
    vssrc = tc_field(r.tc_of('granted'), 'Video SSRC of the Transmitting User')
    s, e, _ = sent_rtp(r, 'a-rtp1')
    before = {n: len(rtp_to(t, r, n, s or 0, (e or 0) + 0.3, vssrc)) for n in 'BC'}
    t.check('A transmits, B and C receive', "B and C get A's video", 'TS 24.581 6.3.7.4.3',
            all(x >= 20 for x in before.values()), 'about 25 packets each', before)

    step = 'B leaves the call (BYE answered); the call goes on between A and C'
    bye = r.final('b-bye')
    bt = (bye or {}).get('time')
    s, e, _ = sent_rtp(r, 'a-rtp2')
    to_b = rtp_to(t, r, 'B', bt or 1e12, (e or 0) + 0.5)
    to_c = rtp_to(t, r, 'C', s or 0, (e or 0) + 0.3, vssrc)
    tc_b = tc_in(r, 'B', (bt or 1e12) + 0.05, 1e12)
    tc_c = tc_in(r, 'C', (bt or 1e12) + 0.05, ((r.final('a-bye') or {}).get('time') or 1e12))
    t.check(step, "B's transmission control interface is in 'Releasing': no media and no transmission control to B "
            "any more, nothing B sends is answered, while C still gets A's video", R('6.3.5.8.2/p1/6.'),
            r.status('b-bye') == 200 and s is not None and not to_b and not tc_b and len(to_c) >= 20,
            'B: no RTP, no transmission control (its Transmission Request unanswered); C: about 25 packets',
            f'B: {len(to_b)} RTP, control {tc_b}; C: {len(to_c)} RTP, control {tc_c}',
            'the interface is released at once (call release - 2 in the same BYE handling); the state shows only '
            'in what the server no longer does')

    step = 'A, the initiator, leaves: the server releases the call (BYE to C)'
    abye = r.final('a-bye')
    cbye = r.received('c-bye')
    t0 = (abye or {}).get('time')
    s, e, _ = sent_rtp(r, 'a-rtp3')
    media_after = rtp_to(t, r, 'C', t0 or 1e12, (e or 0) + 0.5) + rtp_to(t, r, 'B', t0 or 1e12, (e or 0) + 0.5)
    tc_after = tc_in(r, 'A', (t0 or 1e12) + 0.05, 1e12) + tc_in(r, 'C', (t0 or 1e12) + 0.05, 1e12)
    released = r.status('a-bye') == 200 and cbye is not None
    t.check(step, "the arbitration logic is in 'Releasing': no RTP media to any client after the release, no "
            "Transmission Request (A's, C's) answered", R('6.3.4.6.2/p2/2.'),
            released and s is not None and not media_after and not tc_after,
            'BYE to C; no RTP, no transmission control to A or C',
            f'BYE to C {cbye is not None}; {len(media_after)} RTP; control {tc_after}')
    general = [x.get('state') for x in states(events)]
    k = len(general) - 1 - general[::-1].index('Releasing') if 'Releasing' in general else None
    t.check(step, "the general reception machine enters 'Releasing' (event reception_state), then 'Start-stop'; no "
            "media to any client", R('6.3.6.5.2/p2/2.'),
            released and k is not None and general[k + 1:] == ['Start-stop'] and not media_after,
            "... 'Releasing', 'Start-stop'; no RTP", (general, len(media_after)),
            'also tests/test_reception_control.cpp t5_and_release (release_begin: Releasing, no media)')


# ------------------------------------------------------------------------------
# Wave 9 (exact items of 'U: not permitted and Transmit Taken' and 'U: not permitted but sends media'): the
# Transmission Indicator of the answers in an emergency or broadcast group call, the Transmission End Request of a
# participant without the permission (with and without queueing), a receive-only member's request.
EMERGENCY_TI = '0001000000000000'  # TS 24.581 clause 9.2.3.11: the D-bit (Emergency call) set


def bit(entry, n):
    """Whether bit n of the Transmission Indicator field of a message is set (0 A Normal, 1 B Broadcast, 3 D
    Emergency; TS 24.581 clause 9.2.3.11)."""
    ind = tc_field(entry, 'Transmission Indicator') if entry else None
    return isinstance(ind, str) and len(ind) > n and ind[n] == '1'


def ti_of(entry):
    return tc_field(entry, 'Transmission Indicator') if entry else None


def msn_before(r, ua, step):
    """The Message Sequence Number of the last message with one that a UA received before a tc step's packet."""
    x = r.tc_of(step)
    found = [tc_field(e, 'Message Sequence Number') for e in r.tc(ua=ua) if x and e['t'] < x['t']]
    found = [n for n in found if isinstance(n, int)]
    return found[-1] if found else None


def near(r, ua, step, window=1.5, msg=None):
    """tc_after with 50 ms of slack before the step: an answer can be logged a few microseconds before the request's
    own step entry."""
    x = r.tc_of(step)
    return [e for e in r.tc(ua=ua) if x and x['t'] - 0.05 <= e['t'] <= x['t'] + window and (msg is None or e.get('msg') == msg)]


def msgs(entries):
    return [e.get('msg') for e in entries]


@case('MV.tc.40', "Emergency group call, 'U: not permitted and Transmit Taken' with queueing: Queue Position Info, "
                  'Media Transmission Notification and Transmission Revoke carry the Transmission Indicator (D-bit)')
def _(t):
    # A upgrades the call to an emergency call and transmits (pre-emptive); B (queueing negotiated) asks, asks again,
    # asks for its queue position and withdraws; C sends video without the permission while A transmits and again
    # after A's end, then ends.
    r = t.run(uas=members(t), steps=setup(t) + [
        S.reinvite('upgrade', 'call', sdp={'fmtp': QUEUE}, parts=info(t, EMERGENCY), headers=prio('mcpttp.15')),
        S.wait(0.5),
        tc('a-req', 'A', 'Transmission Request', [('Transmission Priority', 1), ('Transmission Indicator', EMERGENCY_TI)]),
        tc_wait('a-granted', 'A', 'Transmission Granted', since='dialog'),
        rtp('a-rtp1', 'A'),
        tc('b-req', 'B', 'Transmission Request', [('Transmission Priority', 1)]),
        tc_wait('b-qpi', 'B', 'Queue Position Info'),
        tc('b-req2', 'B', 'Transmission Request', [('Transmission Priority', 1)]),
        tc_wait('b-qpi2', 'B', 'Queue Position Info'),
        tc('b-qpr', 'B', 'Queue Position Request'),
        tc_wait('b-qpi3', 'B', 'Queue Position Info'),
        tc('b-end', 'B', 'Transmission End Request', ack=True),
        S.wait(1.0),
        rtp('a-rtp2', 'A', count=10),
        rtp('c-rtp', 'C', count=60, ssrc=None),
        tc('c-end', 'C', 'Transmission End Request'),
        S.wait(1.0),
        rtp('a-rtp3', 'A', count=10),
        tc('a-end', 'A', 'Transmission End Request'),
        tc_wait('a-end-ok', 'A', 'Transmission End Response'),
        S.wait(1.0),
        rtp('c-rtp2', 'C', count=60, ssrc=None),
        tc('c-end2', 'C', 'Transmission End Request'),
        S.wait(1.5),
        S.reinvite('cancel', 'call', sdp={'fmtp': QUEUE}, parts=info(t, EMERGENCY_CANCEL), headers=prio()),
    ])
    t.check('A upgrades the call to an emergency call and asks with the D-bit', 'answered 200; A is granted',
            'TS 24.281 9.2.2.2.4', r.status('upgrade') == 200 and r.tc_of('a-granted') is not None,
            '200, Transmission Granted', (r.status('upgrade'), r.tc_of('a-granted') is not None))
    step = "emergency call, A transmits: B (queueing negotiated, normal priority) asks"
    q = r.tc_of('b-qpi')
    t.check(step, 'queued: the Transmission Queue Position Info includes the Transmission Indicator with the D-bit',
            R('6.3.5.4.4/p6/1.b.', '6.3.5.4.4/p6/1.b.iii.'), bit(q, 3), 'Queue Position Info, TI 0001...',
            ti_of(q) if q else msgs(near(r, 'B', 'b-req')))
    q2 = r.tc_of('b-qpi2')
    step = 'emergency call, A transmits: B, already queued, asks again with the same priority'
    t.check(step, 'a Transmission Queue Position Info (same position) with the Transmission Indicator (D-bit)',
            R('6.3.5.4.4/p3/4.a.', '6.3.5.4.4/p3/4.a.ii.'),
            bit(q2, 3) and queue_info(q2) is not None and queue_info(q2) == queue_info(q),
            f'Queue Position Info {queue_info(q)}, TI 0001...',
            (queue_info(q2), ti_of(q2)) if q2 else msgs(near(r, 'B', 'b-req2')))
    q3 = r.tc_of('b-qpi3')
    t.check('emergency call, A transmits: B (queued) sends a Transmission Queue Position Request',
            'the Transmission Queue Position Info includes the queue position and the Transmission Indicator (D-bit)',
            R('6.3.5.4.7/p1/1.', '6.3.5.4.7/p1/1.a.', '6.3.5.4.7/p1/1.c.'),
            bit(q3, 3) and (queue_info(q3) or {}).get('position') is not None, 'Queue Info, TI 0001...',
            (queue_info(q3), ti_of(q3)) if q3 else msgs(near(r, 'B', 'b-qpr')))
    mtn = next(iter(near(r, 'B', 'b-end', 1.5, 'Media Transmission Notification')), None)
    t.check('emergency call, A transmits: B (queued, queueing negotiated) withdraws with a Transmission End Request',
            'the Media Transmission Notification includes the Transmission Indicator with the D-bit',
            R('6.3.5.4.5/p2/4.g.'), bit(mtn, 3), 'MTN, TI 0001...',
            ti_of(mtn) if mtn else msgs(near(r, 'B', 'b-end')))
    s, e, _ = sent_rtp(r, 'c-rtp')
    revokes = [x for x in r.tc(ua='C', msg='Transmission Revoked') if s and s - 0.1 <= x['t'] <= (e or 0) + 0.3]
    first = revokes[0] if revokes else None
    step = "emergency call, A transmits: C, not permitted, sends video ('U: not permitted and Transmit Taken')"
    t.check(step, 'the Transmission Revoke (#3) includes the Transmission Indicator with the D-bit',
            R('6.3.5.4.6/p1/2.', '6.3.5.4.6/p1/2.a.', '6.3.5.4.6/p1/2.b.'), cause(first) == 3 and bit(first, 3),
            'Revoked #3, TI 0001...', (cause(first), ti_of(first)) if first else tc_in(r, 'C', s or 0, (e or 0) + 0.3))
    s2, e2, _ = sent_rtp(r, 'c-rtp2')
    later = revokes[1:] + [x for x in r.tc(ua='C', msg='Transmission Revoked')
                           if s2 and s2 + 0.9 <= x['t'] <= (e2 or 0) + 0.3]
    t.check("C keeps sending ('U: not permitted but sends media'): T3 expiries, while A transmits and after A's end",
            'each repeated Transmission Revoke (#3) includes the Transmission Indicator with the D-bit',
            R('6.3.5.7.3/p1/1.', '6.3.5.7.3/p1/1.a.', '6.3.5.7.3/p1/1.b.'),
            len(later) >= 2 and all(cause(x) == 3 and bit(x, 3) for x in later), 'two or more, #3, TI 0001...',
            [(cause(x), ti_of(x)) for x in later])
    idle = next(iter(near(r, 'C', 'c-end2', 1.5, 'Transmission Idle')), None)
    t.check("emergency call idle: C's Transmission End Request in 'U: not permitted but sends media'",
            'the Transmission Idle includes the Transmission Indicator with the D-bit',
            R('6.3.5.7.4/p1/2.a.', '6.3.5.7.4/p1/2.a.ii.'), bit(idle, 3), 'Transmission Idle, TI 0001...',
            ti_of(idle) if idle else msgs(near(r, 'C', 'c-end2')))


@case('MV.tc.41', "Emergency group call, 'U: not permitted and Transmit Taken' without queueing: Transmission "
                  'Reject (#1) with the Transmission Indicator, the Transmission End Request (x bit) of a participant '
                  'without the permission')
def _(t):
    # A (the originator) negotiates no queueing, also in its answers to the server's re-INVITEs; B upgrades the call to
    # an emergency call and transmits (pre-emptive). A asks (normal: no Transmission Indicator), then ends its request
    # with the x bit; A upgrades too and asks with the D-bit (pre-emptive against a pre-emptive transmitter).
    r = t.run(uas=members(t, 'AB'), steps=[
        S.rules('A', dict(method='INVITE', status=200, sdp_options={'fmtp': NO_QUEUE})),
    ] + setup(t, 'B', sdp={'fmtp': NO_QUEUE}) + [
        S.reinvite('b-upgrade', 'b-inv', ua='B', sdp={'fmtp': QUEUE}, parts=info(t, EMERGENCY),
                   headers=prio('mcpttp.15')),
        tc('b-req', 'B', 'Transmission Request', [('Transmission Priority', 1), ('Transmission Indicator', EMERGENCY_TI)]),
        tc_wait('b-granted', 'B', 'Transmission Granted', since='dialog'),
        rtp('b-rtp1', 'B'),
        tc('a-req', 'A', 'Transmission Request', [('Transmission Priority', 1)]),
        tc_wait('a-rej', 'A', 'Transmission Rejected'),
        S.wait(0.5),
        tc('a-end', 'A', 'Transmission End Request', ack=True),
        S.wait(1.0),
        rtp('b-rtp2', 'B', count=10),
        S.reinvite('upgrade', 'call', sdp={'fmtp': NO_QUEUE}, parts=info(t, EMERGENCY), headers=prio('mcpttp.15')),
        rtp('b-rtp3', 'B', count=10),
        tc('a-req2', 'A', 'Transmission Request', [('Transmission Priority', 1),
                                                   ('Transmission Indicator', EMERGENCY_TI)]),
        tc_wait('a-rej2', 'A', 'Transmission Rejected'),
        rtp('b-rtp4', 'B', count=10),
        tc('b-end', 'B', 'Transmission End Request'),
        tc_wait('b-end-ok', 'B', 'Transmission End Response'),
        S.reinvite('cancel', 'call', sdp={'fmtp': NO_QUEUE}, parts=info(t, EMERGENCY_CANCEL), headers=prio()),
    ])
    a_answer = fmtp_of(r.final('call'))
    b_id = mcvideo_id(t, 'B')
    granted = r.tc_of('b-granted')
    t.check('B upgrades the call to an emergency call and asks with the D-bit', 'answered 200; B is granted',
            'TS 24.281 9.2.2.2.4', r.status('b-upgrade') == 200 and granted is not None, '200, Transmission Granted',
            (r.status('b-upgrade'), granted is not None))
    rej = r.tc_of('a-rej')
    step = ("emergency call, B transmits: A (no queueing negotiated) asks without a Transmission Indicator (a normal "
            "request: not pre-emptive; Cx at its upper limit)")
    t.check(step, 'Transmission Reject #1 (Another MCVideo client has permission) with the Transmission Indicator '
            '(D-bit: the call is an emergency call)',
            R('6.3.5.4.4/p1/1.a.', '6.3.5.4.4/p1/1.a.i.', '6.3.5.4.4/p1/1.a.iii.', '6.3.5.4.4/p5/1.a.',
              '6.3.5.4.4/p5/1.a.i.', '6.3.5.4.4/p5/1.a.iii.'),
            'mc_queueing' not in a_answer and cause(rej) == 1 and bit(rej, 3), 'Rejected #1, TI 0001...',
            f'{(cause(rej), ti_of(rej)) if rej else msgs(near(r, "A", "a-req"))}; answer to A {a_answer}')
    step = "emergency call, B transmits: A (no queueing negotiated, not permitted) sends a Transmission End Request " \
           "with the x bit"
    ack = next(iter(near(r, 'A', 'a-end', 1.5, 'Transmission Control Ack')), None)
    t.check(step, 'a Transmission control Ack', R('6.3.5.4.5/p1/1.'), ack is not None, 'Transmission Control Ack',
            msgs(near(r, 'A', 'a-end')))
    t.check(step, END_REQ_TYPE, R('6.3.5.4.5/p1/1.a.', '6.3.5.4.5/p1/1.b.'), ack_ok(ack, 0),
            'Source 2, Type 0, MCV2', ack_seen(ack))
    mtn = next(iter(near(r, 'A', 'a-end', 1.5, 'Media Transmission Notification')), None)
    vssrc = tc_field(granted, 'Video SSRC of the Transmitting User')
    assrc = tc_field(granted, 'Audio SSRC of the Transmitting User')
    t.check(step, "a Media Transmission Notification of B's transmission: B's MCVideo ID and stored SSRCs",
            R('6.3.5.4.5/p1/2.', '6.3.5.4.5/p1/2.a.', '6.3.5.4.5/p1/2.b.'),
            mtn is not None and tc_field(mtn, 'User Id of the Transmitting User') == b_id
            and tc_field(mtn, 'Video SSRC of the Transmitting User') == vssrc
            and tc_field(mtn, 'Audio SSRC of the Transmitting User') == assrc and vssrc is not None,
            f'{b_id}, SSRCs {assrc}/{vssrc}',
            {k: tc_field(mtn, k) for k in ('User Id of the Transmitting User', 'Audio SSRC of the Transmitting User',
                                          'Video SSRC of the Transmitting User')} if mtn else msgs(near(r, 'A', 'a-end')))
    before = msn_before(r, 'A', 'a-end')
    got = tc_field(mtn, 'Message Sequence Number') if mtn else None
    t.check(step, "the Media Transmission Notification's Message Sequence Number is A's previous one increased by 1",
            R('6.3.5.4.5/p1/2.c.'), isinstance(before, int) and got == before + 1, f'{before} + 1', got)
    t.check(step, 'the Media Transmission Notification includes the Transmission Indicator with the D-bit',
            R('6.3.5.4.5/p1/2.g.'), bit(mtn, 3), 'TI 0001...', ti_of(mtn))
    rej2 = r.tc_of('a-rej2')
    t.check("A (emergency: pre-emptive, no queueing) asks while B's pre-emptive transmission goes on",
            'Transmission Reject #1 with the Transmission Indicator (D-bit)',
            R('6.3.5.4.4/p4/1.a.', '6.3.5.4.4/p4/1.a.i.', '6.3.5.4.4/p4/1.a.iii.'),
            r.status('upgrade') == 200 and cause(rej2) == 1 and bit(rej2, 3), 'Rejected #1, TI 0001...',
            (r.status('upgrade'), (cause(rej2), ti_of(rej2)) if rej2 else msgs(near(r, 'A', 'a-req2'))))


@case('MV.tc.42', "Broadcast group call, 'U: not permitted and Transmit Taken': a non-initiator stays there after "
                  'its rejected request; Transmission End Request with and without queueing (Permission to Request 0)')
def _(t):
    # B answers the server's INVITE without mc_queueing (no queueing negotiated), its mc_priority returned as offered
    # (TS 24.581 clause 14.3.3, last paragraph: the server refuses an answer that changes it); C keeps the offer's
    # mc_queueing.
    r = t.run(uas=members(t), steps=[
        S.rules('B', dict(method='INVITE', status=200, sdp_options={'fmtp': NO_QUEUE + ';mc_priority=0'})),
    ] + setup(t, info_extra='<broadcast-ind>true</broadcast-ind>') + [
        tc('a-req', 'A', 'Transmission Request', [('Transmission Priority', 1)]),
        tc_wait('a-granted', 'A', 'Transmission Granted', since='dialog'),
        rtp('a-rtp1', 'A'),
        tc('b-req', 'B', 'Transmission Request', [('Transmission Priority', 1)]),
        tc_wait('b-rej', 'B', 'Transmission Rejected'),
        rtp('a-rtp2', 'A', count=10),
        tc('b-req2', 'B', 'Transmission Request', [('Transmission Priority', 1)]),
        tc_wait('b-rej2', 'B', 'Transmission Rejected'),
        S.wait(0.5),
        tc('b-end', 'B', 'Transmission End Request', ack=True),
        S.wait(1.0),
        tc('c-end', 'C', 'Transmission End Request', ack=True),
        S.wait(1.0),
        rtp('a-rtp3', 'A', count=10),
        tc('a-end', 'A', 'Transmission End Request'),
        tc_wait('a-end-ok', 'A', 'Transmission End Response'),
        S.wait(1.0),
    ])
    a_id = mcvideo_id(t, 'A')
    granted = r.tc_of('a-granted')
    b_answer = next((fmtp_of(m) for m in r.messages if m.get('ua') == 'B' and m.get('dir') == 'out'
                     and m.get('line', '').startswith('SIP/2.0 200') and 'm=application' in (m.get('body') or '')), None)
    t.check('A starts a broadcast group call and asks; B answers the INVITE without mc_queueing',
            "answered 200; A (the initiator) is granted; B's answer has no mc_queueing", 'TS 24.281 9.2.1',
            r.status('call') == 200 and granted is not None and b_answer is not None and 'mc_queueing' not in b_answer,
            '200, Transmission Granted, no mc_queueing', (r.status('call'), granted is not None, b_answer))
    rej, rej2 = r.tc_of('b-rej'), r.tc_of('b-rej2')
    mtn = next(iter(near(r, 'B', 'b-end', 1.5, 'Media Transmission Notification')), None)
    idle_b = near(r, 'B', 'b-end', 1.5, 'Transmission Idle')
    idle_end = near(r, 'B', 'a-end', 1.5, 'Transmission Idle')
    t.check("broadcast call, A transmits: B (not the initiator) asks and is rejected (#5)",
            "B stays in 'U: not permitted and Transmit Taken': asked again, rejected #5 again; its End Request answered "
            "by that state's Media Transmission Notification (no Transmission Idle); A's end gives it the "
            "Transmission Idle", R('6.3.5.4.4/p2/3.'),
            cause(rej) == 5 and cause(rej2) == 5 and mtn is not None and not idle_b and bool(idle_end),
            '#5, #5, MTN, Idle at the end',
            (cause(rej), cause(rej2), mtn is not None, len(idle_b), len(idle_end)))
    step = "broadcast call, A transmits: B (no queueing negotiated, not permitted) sends a Transmission End Request " \
           "with the x bit"
    ack = next(iter(near(r, 'B', 'b-end', 1.5, 'Transmission Control Ack')), None)
    t.check(step, 'a Transmission control Ack', R('6.3.5.4.5/p1/1.'), ack is not None, 'Transmission Control Ack',
            msgs(near(r, 'B', 'b-end')))
    t.check(step, END_REQ_TYPE, R('6.3.5.4.5/p1/1.a.', '6.3.5.4.5/p1/1.b.'), ack_ok(ack, 0),
            'Source 2, Type 0, MCV2', ack_seen(ack))
    vssrc = tc_field(granted, 'Video SSRC of the Transmitting User')
    assrc = tc_field(granted, 'Audio SSRC of the Transmitting User')
    t.check(step, "a Media Transmission Notification of A's transmission: A's MCVideo ID and stored SSRCs",
            R('6.3.5.4.5/p1/2.', '6.3.5.4.5/p1/2.a.', '6.3.5.4.5/p1/2.b.'),
            mtn is not None and tc_field(mtn, 'User Id of the Transmitting User') == a_id
            and tc_field(mtn, 'Video SSRC of the Transmitting User') == vssrc
            and tc_field(mtn, 'Audio SSRC of the Transmitting User') == assrc and vssrc is not None,
            f'{a_id}, SSRCs {assrc}/{vssrc}',
            {k: tc_field(mtn, k) for k in ('User Id of the Transmitting User', 'Audio SSRC of the Transmitting User',
                                          'Video SSRC of the Transmitting User')} if mtn else msgs(near(r, 'B', 'b-end')))
    before = msn_before(r, 'B', 'b-end')
    got = tc_field(mtn, 'Message Sequence Number') if mtn else None
    t.check(step, "its Message Sequence Number is B's previous one increased by 1", R('6.3.5.4.5/p1/2.c.'),
            isinstance(before, int) and got == before + 1, f'{before} + 1', got)
    t.check(step, 'its Permission to Request the Transmission is 0 (only the initiator may transmit)',
            R('6.3.5.4.5/p1/2.d.'), mtn is not None and tc_field(mtn, 'Permission to Request the Transmission') == 0,
            0, tc_field(mtn, 'Permission to Request the Transmission') if mtn else None)
    t.check(step, 'it includes the Transmission Indicator with the B-bit (broadcast)', R('6.3.5.4.5/p1/2.g.'),
            bit(mtn, 1), '01...', ti_of(mtn))
    step = "broadcast call, A transmits: C (queueing negotiated, not permitted) sends a Transmission End Request"
    mtn = next(iter(near(r, 'C', 'c-end', 1.5, 'Media Transmission Notification')), None)
    t.check(step, "the Media Transmission Notification's Permission to Request the Transmission is 0",
            R('6.3.5.4.5/p2/4.', '6.3.5.4.5/p2/4.c.'),
            mtn is not None and tc_field(mtn, 'Permission to Request the Transmission') == 0, 0,
            tc_field(mtn, 'Permission to Request the Transmission') if mtn else msgs(near(r, 'C', 'c-end')))
    t.check(step, 'the Media Transmission Notification includes the Transmission Indicator with the B-bit',
            R('6.3.5.4.5/p2/4.g.'), bit(mtn, 1), '01...', ti_of(mtn))


@case('MV.tc.43', "Receive-only member (<on-network-recvonly>, video-recv) in an emergency call: its Transmission "
                  "Request rejected #5 with its Track Info and the Transmission Indicator; 'U: not permitted and "
                  "Transmit Taken' kept")
def _(t):
    from mcv_ext import INITIAL
    g = group(t, 'video-recv')
    offer = 'mc_transmission_ssrc={{tc_ssrc}};mc_queueing;mc_priority=5'
    # C takes the server's INVITE (the call needs one invited member that accepts); B declines it and joins later.
    r = t.run(uas=members(t, 'ABC', grp='video-recv'), steps=[
        S.rules('B', dict(method='INVITE', match=INITIAL, status=486)),
        S.group_call('call', g, sdp={'fmtp': QUEUE}),
        S.expect('c-inv', 'INVITE', ua='C', timeout=6),
        S.wait(1.0),
        S.reinvite('upgrade', 'call', sdp={'fmtp': QUEUE}, parts=info(t, EMERGENCY, 'video-recv'),
                   headers=prio('mcpttp.15')),
        S.wait(0.5),
        S.group_call('b-join', g, ua='B', sdp={'fmtp': offer}),
        S.wait(0.5),
        tc('a-req', 'A', 'Transmission Request', [('Transmission Priority', 3), ('Transmission Indicator', EMERGENCY_TI)]),
        tc_wait('a-granted', 'A', 'Transmission Granted', since='dialog'),
        rtp('a-rtp1', 'A'),
        S.tc('b-req', 'b-join', 'Transmission Request', [('Transmission Priority', 5), ('Track Info', {'hex': TRACK_INFO})],
             ua='B'),
        S.tc_wait('b-rej', 'b-join', 'Transmission Rejected', ua='B'),
        rtp('a-rtp2', 'A', count=10),
        S.tc('b-end', 'b-join', 'Transmission End Request', ua='B'),
        S.wait(1.0),
        rtp('a-rtp3', 'A', count=10),
        tc('a-end', 'A', 'Transmission End Request'),
        tc_wait('a-end-ok', 'A', 'Transmission End Response'),
        S.wait(1.0),
        S.reinvite('cancel', 'call', sdp={'fmtp': QUEUE}, parts=info(t, EMERGENCY_CANCEL, 'video-recv'), headers=prio()),
    ])
    answer = fmtp_of(r.final('b-join'))
    t.check('A calls video-recv (C answers), upgrades it to an emergency call and is granted; B (<on-network-recvonly>) joins '
            'offering mc_queueing and mc_priority 5',
            "answered 200; B's answer keeps mc_queueing and has no mc_priority (its maximum transmission priority is "
            "'receive only': TS 24.581 clause 14.3.3 step 1)", 'TS 24.581 14.3.3',
            r.status('upgrade') == 200 and r.tc_of('a-granted') is not None and r.status('b-join') == 200
            and 'mc_queueing' in answer and 'mc_priority' not in answer, '200, granted, 200 without mc_priority',
            (r.status('upgrade'), r.tc_of('a-granted') is not None, r.status('b-join'), answer))
    rej = r.tc_of('b-rej')
    step = "emergency call, A transmits: B (receive only, queueing negotiated) asks with priority 5 and a Track Info"
    t.check(step, "its effective priority is 'receive only': Transmission Reject with Reject Cause #5 (Receive only)",
            R('6.3.5.4.4/p3/1.a.ii.', '6.3.5.4.4/p3/2.a.', '6.3.5.4.4/p3/2.a.i.'), cause(rej) == 5, 5,
            cause(rej) if rej else msgs(near(r, 'B', 'b-req')),
            "the server's answer to B omits mc_priority for the receive-only member (clause 14.3.3 step 1); the "
            "item's \"negotiated ... in the mc_priority fmtp attribute\" is the offer's")
    track = tc_field(rej, 'Track Info') if rej else None
    t.check(step, 'the Transmission Reject includes the received Track Info field', R('6.3.5.4.4/p3/2.a.iii.'),
            track == TRACK_INFO, TRACK_INFO, track)
    t.check(step, 'the Transmission Reject includes the Transmission Indicator with the D-bit (emergency call)',
            R('6.3.5.4.4/p3/2.a.iv.'), bit(rej, 3), 'TI 0001...', ti_of(rej))
    # The answers to B's End Request can be logged a few microseconds before the request's own step entry.
    x = r.tc_of('b-end')
    got_b = [e for e in r.tc(ua='B') if x and x['t'] - 0.05 <= e['t'] <= x['t'] + 1.0]
    mtn = next((e for e in got_b if e.get('msg') == 'Media Transmission Notification'), None)
    idle_b = [e for e in got_b if e.get('msg') == 'Transmission Idle']
    idle_end = near(r, 'B', 'a-end', 1.5, 'Transmission Idle')
    t.check(step, "B stays in 'U: not permitted and Transmit Taken': its End Request is answered by that state's "
            "Media Transmission Notification (no Transmission Idle); A's end gives it the Transmission Idle",
            R('6.3.5.4.4/p3/2.b.'), rej is not None and mtn is not None and not idle_b and bool(idle_end),
            'MTN, then Idle at the end', (mtn is not None, len(idle_b), len(idle_end)))


# ------------------------------------------------------------------------------
# Wave 9 (agent s2): the exact items of rows the cases above showed only by their neighbours.
@case('MV.tc.60', "Receive-only member (<on-network-recvonly>, video-recv): Transmission Request rejected #5 in "
                  "'G: Transmit Idle' and 'G: Transmit Taken'; an implicit request joining an emergency call is "
                  'queued at the negotiated priority, Queue Position Info with the Transmission Indicator')
def _(t):
    import mcv_ext as X
    recv = X.G(t, 'video-recv')
    # Run 1: A (<user-priority> 3) calls video-recv; B, whose <entry> has <on-network-recvonly>, asks to transmit while
    # the call is idle, then while A transmits.
    r = t.run(uas={'A': X.U('probe-a', affiliate=[recv]), 'B': X.U('probe-b', affiliate=[recv])}, steps=[
        S.group_call('call', recv, sdp={'fmtp': QUEUE}),
        S.expect('b-inv', 'INVITE', ua='B', timeout=6),
        S.wait(1.0),
        tc('b-req-idle', 'B', 'Transmission Request', [('Transmission Priority', 1)]),
        S.wait(1.0),
        tc('a-req', 'A', 'Transmission Request', [('Transmission Priority', 1)]),
        tc_wait('a-granted', 'A', 'Transmission Granted'),
        rtp('a-rtp1', 'A'),
        tc('b-req-taken', 'B', 'Transmission Request', [('Transmission Priority', 1)]),
        S.wait(1.0),
        rtp('a-rtp2', 'A', count=10),
        tc('a-end', 'A', 'Transmission End Request'),
        tc_wait('a-end-ok', 'A', 'Transmission End Response'),
        S.wait(0.5),
    ])
    for step, ok_state, refs_rej, refs_cause in (
            ('b-req-idle', "'G: Transmit Idle'", ('6.3.4.3.3/p1/1.b.',), ('6.3.4.3.3/p1/2.a.i.B.',)),
            ('b-req-taken', "'G: Transmit Taken' (A transmits)", ('6.3.4.4.7A/p1/1.b.',), ('6.3.4.4.7A/p1/2.a.i.',))):
        got = tc_after(r, 'B', step, 1.0)
        rej = next((e for e in got if e.get('msg') == 'Transmission Rejected'), None)
        granted = [e for e in got if e.get('msg') == 'Transmission Granted']
        title = f"B (<on-network-recvonly> in its <entry> of video-recv) sends a Transmission Request in {ok_state}"
        pre = r.status('call') == 200 and r.tc_of(step) is not None and (step == 'b-req-idle' or
                                                                          r.tc_of('a-granted') is not None)
        t.check(title, 'the request is rejected: Transmission Reject, no Transmission Granted', R(*refs_rej),
                pre and rej is not None and not granted, 'Transmission Rejected',
                (r.status('call'), [e.get('msg') for e in got]))
        t.check(title, 'its Reject Cause is #5 (Receive only)', R(*refs_cause), pre and cause(rej) == 5, 5,
                cause(rej))

    # Run 2: A makes an emergency call on video-recv and transmits; probe-e (no <user-priority>: priority 0) is queued
    # and asked for its queue status; C (<user-priority> 2, offers mc_priority 5) declined the call's INVITE and joins
    # with mc_implicit_request and mc_queueing (TS 24.581 clause 6.3.5.2.2 step 3c).
    r = t.run(uas={'A': X.U('probe-a', affiliate=[recv]), 'E': X.U('probe-e', affiliate=[recv]),
                   'C': X.U('probe-c', affiliate=[recv])}, steps=[
        S.rules('C', dict(method='INVITE', status=480, count=1)),
        X.call('call', recv, emergency=True, rp=X.RP_EMERGENCY, sdp={'fmtp': QUEUE}),
        S.expect('e-call', 'INVITE', ua='E', timeout=6),
        S.wait(1.0),
        S.tc('a-req', 'call', 'Transmission Request', [('Transmission Priority', 3)]),
        S.tc_wait('a-granted', 'call', 'Transmission Granted'),
        S.rtp('call', count=10, name='a-rtp1', ssrc='granted'),
        S.tc('e-req', 'e-call', 'Transmission Request', [('Transmission Priority', 1)], ua='E'),
        S.tc_wait('e-qpi', 'e-call', 'Queue Position Info', ua='E'),
        S.tc('e-qpr', 'e-call', 'Queue Position Request', ua='E'),
        S.tc_wait('e-qpi2', 'e-call', 'Queue Position Info', ua='E'),
        S.group_call('c-join', recv, ua='C', sdp={'fmtp': IMPLICIT + ';mc_priority=5'}),
        S.wait(2.0),
        S.tc('a-end', 'call', 'Transmission End Request'),
        S.tc_wait('a-end-ok', 'call', 'Transmission End Response'),
        S.wait(1.0),
        X.reinvite('cancel', 'call', group=recv, emergency=False, sdp={'fmtp': QUEUE}),
        S.wait(0.5),
    ])
    join = r.final('c-join')
    negotiated = fmtp_of(join).get('mc_priority')
    q_c = next(iter(since(r, 'C', join, 2.0, 'Queue Position Info')), None)
    qi_c = queue_info(q_c)
    q_e2 = r.tc_of('e-qpi2')
    before = queue_info(q_e2)
    # the Queue Position Info probe-e gets after the answer to its own Queue Position Request (which may come within
    # a few ms of C's join)
    after = [e for e in r.tc(ua='E', msg='Queue Position Info') if q_e2 and e['t'] > q_e2['t']]
    q_e = after[0] if after else None
    qi_e = queue_info(q_e)
    pre = r.status('call') == 200 and r.tc_of('a-granted') is not None and r.status('c-join') == 200
    step = ("emergency call on video-recv, A transmits, probe-e queued (priority 0); C (<user-priority> 2) joins "
            'with mc_implicit_request and mc_queueing offering mc_priority 5')
    t.check(step, "C's implicit request is queued at the negotiated maximum priority (the answer's mc_priority 2): its "
            'Queue Position Info gives priority 2', R('6.3.5.2.2/p1/3.c.i.'),
            pre and negotiated == '2' and qi_c is not None and qi_c.get('priority') == 2,
            'mc_priority 2 in the answer; Queue Info priority 2',
            f"call {r.status('call')}, join {r.status('c-join')}; answer mc_priority {negotiated}; C's Queue Info {qi_c}")
    t.check(step, "the Queue Position Info to C has the Transmission Indicator with the D-bit (emergency call)",
            R('6.3.5.2.2/p1/3.c.iii.B.'), pre and emergency_bit(q_c), '0001...',
            tc_field(q_c, 'Transmission Indicator') if q_c else [e.get('msg') for e in since(r, 'C', join, 2.0)])
    t.check(step, "probe-e (asked for its queue status) is moved back behind C: its updated Queue Position Info has "
            'the Transmission Indicator with the D-bit (emergency call)', R('6.3.5.2.2/p1/3.c.iv.B.'),
            pre and qi_e is not None and before is not None and qi_e.get('position') != before.get('position')
            and emergency_bit(q_e), 'position changed; 0001...',
            f"before {before}; after the join {qi_e} {tc_field(q_e, 'Transmission Indicator') if q_e else None}",
            'C is queued in front of probe-e (granted first when A ends); FloorArbitrator::moved_positions sends the '
            'update (wave 10, agent w2)')


# ------------------------------------------------------------------------------
@case('MV.tc.61', 'Transmission Indicator of a broadcast group call: Transmission Granted again, the server\'s '
                  'Transmission End Request, the Transmission Revoke of media sent after a Transmission End Request, '
                  'Receive Media Response (Rejected) in both reception states')
def _(t):
    a, b, c = (mcvideo_id(t, x) for x in 'ABC')
    log = Cue(t, [('reception_requested', dict(user_id=c, accepted=False), 1, f'tc-end {a}', True)])
    try:
        # one-shot, applied at the next Receive Media Request made while somebody transmits
        log.command(f'tc-reject-receive {b} 0')
        log.command(f'tc-reject-receive {c} 1')
        r = t.run(uas=members(t), steps=setup(t, info_extra='<broadcast-ind>true</broadcast-ind>') + [
            tc('a-req', 'A', 'Transmission Request', [('Transmission Priority', 1)]),
            tc_wait('a-granted', 'A', 'Transmission Granted', since='dialog'),
            rtp('a-rtp1', 'A'),
            tc('a-req2', 'A', 'Transmission Request', [('Transmission Priority', 1)]),
            tc_wait('a-granted2', 'A', 'Transmission Granted'),
            rtp('a-rtp2', 'A', count=10),
            tc('b-mre', 'B', 'Media Reception End Request'),
            S.wait(0.5),
            tc('b-rmr', 'B', 'Receive Media Request'),
            tc_wait('b-rmr-no', 'B', 'Receive Media Response'),
            tc('c-rmr', 'C', 'Receive Media Request'),
            tc_wait('c-rmr-no', 'C', 'Receive Media Response'),
            rtp('a-rtp3', 'A', count=40),  # the cue sends tc-end meanwhile
            tc_wait('a-end-req', 'A', 'Transmission End Request', since='dialog', timeout=3),
            tc('a-end-resp', 'A', 'Transmission End Response'),
            S.wait(1.0),
            tc('a-req3', 'A', 'Transmission Request', [('Transmission Priority', 1)]),
            tc_wait('a-granted3', 'A', 'Transmission Granted'),
            rtp('a-rtp4', 'A', count=10),
            tc('a-end', 'A', 'Transmission End Request'),
            tc_wait('a-end-ok', 'A', 'Transmission End Response'),
            S.wait(0.5),
            rtp('a-rtp5', 'A', count=25),  # in 'U: not permitted and Transmit Idle', after its Transmission End Request
            tc('a-end2', 'A', 'Transmission End Request'),
            S.wait(1.0),
        ])
        time.sleep(1.0)
        events = log.events()
    finally:
        log.finish()
    pre = r.status('call') == 200 and r.tc_of('a-granted') is not None
    g2 = r.tc_of('a-granted2')
    t.check('broadcast call: A (the initiator, granted) sends a Transmission Request again',
            'Transmission Granted again, with the Transmission Indicator (B-bit)', R('6.3.4.4.8/p1/1.b.'),
            pre and broadcast_bit(g2), '01...', tc_field(g2, 'Transmission Indicator') if g2 else
            [e.get('msg') for e in tc_after(r, 'A', 'a-req2', 1.5)])
    rejected = {e.get('user_id'): e for e in events if e.get('event') == 'reception_requested'
                and e.get('accepted') is False and e.get('lab')}
    for ua, user, step, state, item in (('B', b, 'b-rmr-no', NOT_PERMITTED, '6.3.7.3.4/p1/2.e.'),
                                        ('C', c, 'c-rmr-no', PERMITTED, '6.3.7.4.10/p1/3.e.')):
        resp = r.tc_of(step)
        ev_ = rejected.get(user)
        how = 'after its Media Reception End Request' if ua == 'B' else 'receiving A (automatic reception)'
        t.check(f"broadcast call, A transmits: {ua} ({how}) asks to receive in '{state}'; the reception control logic "
                'refuses (lab tc-reject-receive)', 'Receive Media Response (Rejected) with the Transmission '
                'Indicator (B-bit)', R(item),
                pre and resp is not None and result(resp) == 0 and ev_ is not None and ev_.get('state') == state
                and broadcast_bit(resp), f"Result 0 in '{state}', 01...",
                (result(resp), ev_ and ev_.get('state'), tc_field(resp, 'Transmission Indicator') if resp else None))
    er = r.tc_of('a-end-req')
    t.check("broadcast call: the server ends A's transmission (lab tc-end: 'G: pending Transmission Revoke')",
            'its Transmission End Request has the Transmission Indicator (B-bit)', R('6.3.4.5.2/p1/1.b.'),
            pre and broadcast_bit(er), '01...', tc_field(er, 'Transmission Indicator') if er else f'cues {log.done}')
    s, e, _ = sent_rtp(r, 'a-rtp5')
    revokes = [x for x in r.tc(ua='A', msg='Transmission Revoked') if s and s - 0.1 <= x['t'] <= (e or 0) + 0.3]
    first = revokes[0] if revokes else None
    t.check("broadcast call: A sends video after its own Transmission End Request ('U: not permitted and Transmit "
            "Idle')", 'Transmission Revoke (#3) with the Transmission Indicator (B-bit)', R('6.3.5.3.8/p1/2.b.'),
            r.tc_of('a-end-ok') is not None and first is not None and cause(first) == 3 and broadcast_bit(first),
            'Revoked #3, 01...', (cause(first), tc_field(first, 'Transmission Indicator')) if first else
            tc_in(r, 'A', s or 0, (e or 0) + 0.3))


# ------------------------------------------------------------------------------
@case('MV.tc.62', "T1 (Inactivity) stopped when the implicit Transmission request of an emergency upgrade is granted "
                  "in 'G: Transmit Idle'", slow=True)
def _(t):
    # The idle call (T1, the group's inactivity_timeout_ms: 60 s in the lab) is upgraded to an emergency call with
    # mc_implicit_request 45 s after its Transmission Idle; A is granted (TS 24.581 clause 6.3.4.3.6 step 3a: T1
    # stopped) and ends 2 s later (Transmission Idle: T1 started again, clause 6.3.4.3.2 step 1c). The emergency call
    # has automatic reception: B receives during the grant, so T5 (Reception Inactivity, 30 s in the lab) starts when
    # the grant ends and releases the call about 30 s later (logged reception_inactivity_expired), before the
    # restarted T1 would. Had the grant not stopped T1, T1 would release the call 60 s after the first Transmission
    # Idle (MV.tc.13: 60-67 s), before T5.
    log = Cue(t, [])
    try:
        r = t.run(uas=members(t, 'AB'), steps=setup(t, 'B', headers=LONG_SESSION) + [
            tc('req', 'A', 'Transmission Request', [('Transmission Priority', 1)]),
            tc_wait('granted', 'A', 'Transmission Granted'),
            tc('end', 'A', 'Transmission End Request'),
            tc_wait('idle', 'A', 'Transmission Idle', since='dialog', timeout=3),
            S.wait(45.0),
            S.reinvite('upgrade', 'call', sdp={'fmtp': IMPLICIT}, parts=info(t, EMERGENCY), headers=prio('mcpttp.15')),
            S.wait(2.0),
            tc('end2', 'A', 'Transmission End Request'),
            tc_wait('idle2', 'A', 'Transmission Idle', timeout=3),
            S.reinvite('cancel', 'call', sdp={'fmtp': QUEUE}, parts=info(t, EMERGENCY_CANCEL), headers=prio()),
            S.expect('a-bye', 'BYE', ua='A', timeout=80),
        ], timeout=240)
        time.sleep(1.0)
        expired = [e for e in log.events() if e.get('event') == 'reception_inactivity_expired']
    finally:
        log.finish()
    idle, idle2, bye = r.tc_of('idle'), r.tc_of('idle2'), r.received('a-bye')
    up = next(iter(since(r, 'A', r.final('upgrade'), 2.0, 'Transmission Granted')), None)
    from_first = bye['time'] - idle['t'] if idle and bye else None
    from_second = bye['time'] - idle2['t'] if idle2 and bye else None
    t.check("idle call upgraded to an emergency call with mc_implicit_request 45 s after the Transmission Idle; "
            "A's implicit request granted, A ends 2 s later",
            'T1 (Inactivity) is stopped by the grant: no release 60 s after the first Transmission Idle; the call is '
            'released by T5 about 30 s after the grant ended', R('6.3.4.3.6/p1/3.a.'),
            r.status('upgrade') == 200 and up is not None and from_first is not None and from_first >= 72
            and from_second is not None and 25 <= from_second <= 40 and bool(expired),
            'BYE about 77 s after the first Transmission Idle, 30 s after the second (T5, reception_inactivity_expired)',
            (f'upgrade {r.status("upgrade")}, granted {up is not None}; BYE +{from_first:.1f} s after the first idle, '
             f'+{from_second:.1f} s after the second; T5 expired {len(expired)}') if from_second is not None and
            from_first is not None else (r.status('upgrade'), up is not None, bool(idle), bool(idle2), bool(bye)))
