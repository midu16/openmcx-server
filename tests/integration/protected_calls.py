#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""The calls of a lab capture with their decrypted media: SIP dialogs, their endpoints, and every SRTP and SRTCP packet
between them opened with the key that its MKI names (key_holder.py).

Specifications: TS 33.180 V19.4.0 (Rel-19) clauses 7.4, 7.5, 9.4 and annex E; RFC 3261, RFC 3711, RFC 4566, RFC 7714.
"""

import base64
import bisect
import json
import re
import struct
from pathlib import Path

import capture
import key_holder
import mikey_wire

CS_IDS = range(10)
SPK = 3  # the purpose tag of a Signalling Protection Key


# ------------------------------------------------------------------------------
def frames(path):
    """(time, source, source port, destination, destination port, protocol, TCP sequence number, payload) of the IPv4 frames."""
    data, at = Path(path).read_bytes(), 24
    while at + 16 <= len(data):
        seconds, fraction, length = struct.unpack('<III', data[at : at + 12])
        frame, at = data[at + 16 : at + 16 + length], at + 16 + length
        if len(frame) < 34 or frame[12:14] != b'\x08\x00':
            continue
        ip = frame[14:]
        body = ip[(ip[0] & 15) * 4 : struct.unpack('!H', ip[2:4])[0]]
        if ip[9] not in (6, 17) or len(body) < 8:
            continue
        sport, dport = struct.unpack('!HH', body[:4])
        source, target = ('.'.join(map(str, ip[i : i + 4])) for i in (12, 16))
        tcp = ip[9] == 6
        payload = body[(body[12] >> 4) * 4 :] if tcp else body[8:]
        if payload:
            yield seconds + fraction / 1e6, source, sport, target, dport, ip[9], struct.unpack('!I', body[4:8])[0] if tcp else 0, payload


# ------------------------------------------------------------------------------
def read(path):
    """The UDP packets, as (time, source, sport, destination, dport, payload), and the SIP messages, as (time, source,
    destination, text with surrogate escapes), each in time order."""
    udp, streams = [], {}
    for time, source, sport, target, dport, protocol, sequence, payload in frames(path):
        if protocol == 17:
            udp.append((time, source, sport, target, dport, payload))
        else:
            streams.setdefault((source, sport, target, dport), []).append((time, sequence, payload))
    sip = []
    for (source, _, target, _), segments in streams.items():
        first = segments[0][1]
        starts = sorted(((sequence - first) % 2**32, time) for time, sequence, _ in segments)
        text = capture.stream([(sequence, payload) for _, sequence, payload in segments]).decode('utf-8', 'surrogateescape')
        at = 0
        for message in capture.split(text):
            at = text.index(message, at)
            octet = len(text[:at].encode('utf-8', 'surrogateescape')) if len(text) < 200000 else at
            place = bisect.bisect_right(starts, (octet, float('inf'))) - 1
            sip.append((starts[max(place, 0)][1], source, target, message))
            at += len(message)
    return udp, sorted(sip, key=lambda m: m[0])


# ------------------------------------------------------------------------------
def key_messages(text):
    """(raw key message, where) of a SIP message."""
    for body in re.findall(r'(?i)content-type:\s*application/mikey.*?\r\n\r\n([A-Za-z0-9+/=\s]+)', text, re.S):
        yield base64.b64decode(''.join(body.split()) + '=='), 'body'
    for body in re.findall(r'a=key-mgmt:\s*mikey\s+(\S+)', text):
        yield base64.b64decode(body + '=='), 'sdp'
    for body in re.findall(r'<(?:\w+:)?GKTP[^>]*>([0-9A-Fa-f\s]+)<', text):
        yield bytes.fromhex(''.join(body.split())), 'gktp'


# ------------------------------------------------------------------------------
def media(text):
    """The media of a SIP message's SDP: (media, protocol, address, port, rtcp port, SSRC, floor SSRC) each."""
    out, session, current = [], None, None
    sdp = re.search(r'(?m)^v=0\r?$.*?(?=^--|\Z)', text, re.S)
    for line in sdp.group(0).splitlines() if sdp else ():
        if line.startswith('c=IN IP4 '):
            if current:
                current['address'] = line.split()[2]
            else:
                session = line.split()[2]
        elif line.startswith('m='):
            kind, port, protocol = line[2:].split()[:3]
            current = dict(kind=kind, protocol=protocol, address=session, port=int(port), rtcp=int(port) + 1, ssrc=None, control_ssrc=None, format=line.split()[-1])
            out.append(current)
        elif current and (found := re.match(r'a=rtcp:(\d+)', line)):
            current['rtcp'] = int(found.group(1))
        elif current and (found := re.match(r'a=ssrc:(\d+)', line)):
            current['ssrc'] = int(found.group(1))
        elif current and (found := re.search(r'mc_\w*ssrc=(\d+)', line)):
            current['control_ssrc'] = int(found.group(1))
    return [m for m in out if m['port']]


# ------------------------------------------------------------------------------
def protection_keys(messages, lab):
    """key ID -> [(kind, key, identity P0)]: the CSKs, PCKs and GMKs of the captures, and the SPKs of the configuration."""
    out = {}
    for held in messages:
        tag, uri = held['csb_id'] >> 28, held['uri']
        if tag == SPK or not held['key']:
            continue  # an SPK is taken from the configuration below, once for each service
        if tag == 2:
            user = uri['IDRr'] if re.match(r'sip:mc(ptt|video|data)@', uri['IDRi']) else uri['IDRi']
            out.setdefault(held['csb_id'], []).append(('CSK', held['key'], user))
        elif tag == 1:
            out.setdefault(held['csb_id'], []).append(('PCK', held['key'], uri['IDRi']))
        else:
            out.setdefault(held['k_id'], []).append(('GMK', held['key'], ''))
    for path in (lab / 'generated').glob('*.json'):
        for peer in re.findall(r'"spk":\s*(\{[^}]*\})', path.read_text()):
            entry = json.loads(peer)
            for service in ('mcptt', 'mcvideo', 'mcdata'):
                out.setdefault(entry['id'], []).append(('SPK', bytes.fromhex(entry['key']), f'sip:{service}@mcx.test'))
    return out


# ------------------------------------------------------------------------------
def derived(entry, key_id, fc):
    """The confidentiality (FC 0x51) or integrity (0x52) key of annex F.1.4 for a 128-bit XPK."""
    return key_holder.kdf(entry[1], fc, entry[2].encode(), key_holder.octets(key_id, 4))[-16:]


# ------------------------------------------------------------------------------
def clear_xml(text, keys):
    """A SIP message with every EncryptedData that keys (protection_keys) open replaced by its clear content."""

    # ------------------------------------------------------------------------------
    def opened(element):
        value = re.search(r'<(?:\w+:)?CipherValue>([^<]+)<', element.group(0))
        name = re.search(r'<(?:\w+:)?KeyName>([^<]+)<', element.group(0))
        if value and name:
            key_id, sealed = key_holder.number(base64.b64decode(name.group(1))), base64.b64decode(value.group(1))
            for entry in keys.get(key_id, []):
                plain = key_holder.gcm_open(derived(entry, key_id, 0x51), sealed[:12], sealed[12:], b'')
                if plain is not None:
                    return plain.decode('utf-8', 'surrogateescape')
        return element.group(0)

    return re.sub(r'<(?:\w+:)?EncryptedData\b.*?</(?:\w+:)?EncryptedData>', opened, text, flags=re.S)


# ------------------------------------------------------------------------------
def indications(text):
    """The boolean indications of a request in clear XML: name -> whether it is true."""
    found = {name: value == 'true' for name, value in re.findall(r'<(\w[\w-]*)(?: [^>]*)?>\s*<mc\w+Boolean>(true|false)<', text)}
    return found | {name: value == 'true' for name, value in re.findall(r'<(broadcast-ind)>(true|false)<', text)}


# ------------------------------------------------------------------------------
def flags(state):
    """The indications that hold: an emergency supersedes imminent peril, and an alert counts with an emergency only."""
    held = {name for name, value in state.items() if value}
    if 'emergency-ind' in held:
        held.discard('imminentperil-ind')
    else:
        held.discard('alert-ind')
    return sorted(held)


# ------------------------------------------------------------------------------
def calls(sip, keys=None):
    """The INVITE dialogs: Call-ID, service, session type, indications, offer, answer, start, end, offerer and answerer.

    "changes" has the indications in force from each accepted INVITE and re-INVITE on: (time, flags). The offer and the
    answer are the media of the two sides, whichever of them sent the INVITE.
    """
    found, pending = {}, {}
    for time, source, target, text in sip:
        head = text.split('\r\n\r\n', 1)[0]
        call_id = re.search(r'(?im)^(?:call-id|i)\s*:\s*(\S+)', head)
        method = re.search(r'(?im)^cseq\s*:\s*(\d+)\s+(\w+)', head)
        tag = re.search(r'(?im)^(?:from|f)\s*:[^\r\n]*;\s*tag=([^;\s]+)', head)
        if not call_id or not method:
            continue
        key, request = call_id.group(1), (call_id.group(1), tag and tag.group(1), method.group(1))
        if method.group(2) == 'INVITE' and text.startswith('INVITE ') and media(text) and key not in found:
            clear = clear_xml(text, keys or {})
            kinds = re.findall(r'<session-type>([^<]+)<', clear)
            service = next((m['format'].lower() for m in media(text) if m['kind'] == 'application'), '')
            if not service:  # no control stream: the service that the request asks for
                service = next((v for v in ('mcvideo', 'mcptt', 'mcdata') if f'3gpp-service.ims.icsi.{v}' in text), '')
            state = indications(clear)
            found[key] = dict(id=key, type=kinds[0] if kinds else '', flags=flags(state), service=service, state=state, tag=tag and tag.group(1),
                              from_server=bool(re.search(r'(?im)^(?:from|f)\s*:[^\r\n]*sip:mc(?:ptt|video|data)@', head)),
                              offer=media(text), answer=[], start=time, end=float('inf'), invite=text, changes=[(time, flags(state))])  # fmt: skip
        elif method.group(2) == 'INVITE' and key in found:
            call = found[key]
            caller = tag is None or tag.group(1) == call['tag']  # a response has the From of its request
            if text.startswith('INVITE '):
                call['offer' if caller else 'answer'] += media(text)
                pending[request] = indications(clear_xml(text, keys or {}))
            elif text.startswith('SIP/2.0 200'):
                call['answer' if caller else 'offer'] += media(text)
                if request in pending:
                    call['state'] = call['state'] | pending.pop(request)
                    call['changes'].append((time, flags(call['state'])))
        elif method.group(2) == 'BYE' and text.startswith('SIP/2.0 200') and key in found:
            found[key]['end'] = min(found[key]['end'], time)
    return [c for c in found.values() if c['answer']]


# ------------------------------------------------------------------------------
def regroups(sip, keys):
    """Regroup URI -> (preconfigured group, 'group' or 'user'): the regroups created in the SIP messages."""
    out = {}
    for _, _, _, text in sip:
        if not text.startswith('MESSAGE ') or 'regroup+xml' not in text:
            continue
        clear = clear_xml(text, keys)
        uri = re.search(r'<mc\w+-regroup-uri>\s*(sips?:[^<\s]+)', clear)
        group = re.search(r'<preconfigured-group>\s*(sips?:[^<\s]+)', clear)
        if uri and group and '<regroup-action>create<' in clear:
            out[uri.group(1)] = group.group(1), 'user' if '<users-for-regroup>' in clear else 'group'
    return out


# ------------------------------------------------------------------------------
def parties(text, keys):
    """(group or None, invited user or None) of an INVITE: a server's has the calling group and the user it invites."""
    clear = clear_xml(text, keys)
    found = {name: uri for name, uri in re.findall(r'<(mc\w+-request-uri|mc\w+-calling-group-id)\b[^>]*>\s*<mc\w+URI>\s*(sips?:[^<\s]+)', clear)}
    asked = next((v for k, v in found.items() if k.endswith('request-uri')), None)
    group = next((v for k, v in found.items() if k.endswith('calling-group-id')), None)
    return (group, asked) if group else (asked, None)


# ------------------------------------------------------------------------------
def flags_at(call, time):
    """The indications in force in a call at a time."""
    return next((held for since, held in reversed(call['changes']) if since <= time), call['flags'])


# ------------------------------------------------------------------------------
class Opened:
    """A capture with everything in it that its KMS's secrets open."""

    def __init__(self, path, kms, media=True, shared=(), lab=None):
        self.path, self.packets, self.keys, self.failed = Path(path), [], {}, []
        udp, self.sip = read(path)
        raws = {}
        for time, source, _, text in self.sip:
            for raw, where in key_messages(text):
                raws.setdefault(raw, (time, source, where, text))
        for raw, (time, source, where, text) in raws.items():
            message = mikey_wire.decode(raw)
            held = kms.open(raw, message) | dict(time=time, source=source, where=where, message=message, sip=text, raw=raw)
            (self.keys.setdefault(held['csb_id'], []) if held['key'] else self.failed).append(held)
        for held in shared:  # keys of the lab that this capture does not have: other captures', the servers' SPKs
            self.keys.setdefault(held['csb_id'], []).append(held)
        # A GMK reaches each member with its own GUK-ID; the packets name GMK-ID || GUK-ID (clause 7.4.2).
        self.guk = {}
        for held in [h for group in self.keys.values() for h in group]:
            if held['csb_id'] >> 28 == 0:
                user = held['uri']['IDRr']
                salt = key_holder.number(key_holder.kdf(held['key'], 0x50, user.encode())) & 0x0FFFFFFF
                held['k_id'] = held['csb_id'] ^ salt
                self.guk.setdefault(held['k_id'], []).append(held)
        everything = [h for group in self.keys.values() for h in group]
        self.calls, self.sessions, self.counts = calls(self.sip, protection_keys(everything, Path(lab)) if lab else None), {}, {}
        for time, source, sport, target, dport, payload in udp if media else ():
            if len(payload) < 12 or payload[0] >> 6 != 2:
                continue
            packet = dict(time=time, source=source, sport=sport, target=target, dport=dport, data=payload, rtcp=192 <= payload[1] <= 223,
                          key=None, cs_id=None, plain=None, mki=b'')  # fmt: skip
            packet['call'] = self.call_of(packet)
            self.open_packet(packet)
            self.packets.append(packet)

    # ------------------------------------------------------------------------------
    def call_of(self, packet):
        """The call whose negotiated endpoints the packet travels between: the newest, as endpoints are used again."""
        ends = {(packet['source'], packet['sport']), (packet['target'], packet['dport'])}
        for call in sorted(self.calls, key=lambda c: -c['start']):
            if not call['start'] <= packet['time'] <= call['end'] + 0.5:
                continue
            for a in call['offer']:
                for b in call['answer']:
                    if a['kind'] == b['kind'] and any(ends == {(a['address'], a[p]), (b['address'], b[q])} for p in ('port', 'rtcp') for q in ('port', 'rtcp')):
                        packet['media'] = a
                        return call
        return None

    # ------------------------------------------------------------------------------
    def candidates(self, packet):
        """(MKI length, held key, MIKEY CSB ID) that the end of the packet can name."""
        data = packet['data']
        if packet['rtcp']:
            for held in self.keys.get(key_holder.number(data[-4:]), []):
                yield 4, held, held['csb_id']
            return
        gmk_id, guk_id, single = key_holder.number(data[-12:-8]), key_holder.number(data[-8:-4]), key_holder.number(data[-4:])
        for held in self.guk.get(gmk_id, []):
            yield 8, held, guk_id
        for held in self.keys.get(single, []):
            yield 4, held, single

    # ------------------------------------------------------------------------------
    def unknown_key(self, packet):
        """Whether the end of an unopened packet names only keys that the lab's captures do not have."""
        data = packet['data']
        if packet['plain'] is not None or data[8:11] in (b'MCP', b'MCV'):
            return False
        ids = [key_holder.number(data[-4:])] if packet['rtcp'] else [key_holder.number(data[-12:-8]), key_holder.number(data[-4:])]
        return not any(i in self.keys or i in self.guk for i in ids)

    # ------------------------------------------------------------------------------
    def open_packet(self, packet):
        """Opens the packet with the key that its MKI names, finding the crypto session (CS-ID) under which it opens."""
        for size, held, csb_id in self.candidates(packet):
            usual = self.sessions.get((held['csb_id'], packet['rtcp'], packet['source']))
            for cs_id in ([usual] if usual is not None else []) + [c for c in CS_IDS if c != usual]:
                name = (held['key'], csb_id, cs_id, held['rand'], packet['rtcp'])
                keys = SESSIONS.get(name) or SESSIONS.setdefault(name, key_holder.session(*name))
                data = packet['data']
                private, stream = held['csb_id'] >> 28 == 1, (held['csb_id'], data[8:12])
                if packet['rtcp']:
                    plain = key_holder.open_srtcp(data, keys)
                elif private:
                    last, roc = self.counts.get(stream, (0, 0))
                    sequence = key_holder.number(data[2:4])
                    roc += (sequence < 0x4000 and last > 0xC000) - (sequence > 0xC000 and last < 0x4000 and roc > 0)
                    plain = key_holder.open_srtp(data, keys, size, roc)
                else:
                    plain = key_holder.open_srtp(data, keys, size)
                if plain is not None:
                    self.sessions[held['csb_id'], packet['rtcp'], packet['source']] = cs_id
                    if private and not packet['rtcp']:
                        self.counts[stream] = sequence, roc
                    end = len(data) if packet['rtcp'] or private else len(data) - 4
                    packet['roc'] = None if packet['rtcp'] else roc if private else key_holder.number(data[-4:])
                    packet.update(key=held, cs_id=cs_id, plain=plain, mki=data[end - size : end], csb_id=csb_id)
                    return


SESSIONS = {}


# ------------------------------------------------------------------------------
def spks(lab):
    """The Signalling Protection Keys (TS 33.180 clause 5.5) in the generated configuration of a lab's servers."""
    out = {}
    for path in (Path(lab) / 'generated').glob('*.json'):
        for text in re.findall(r'"spk":\s*(\{[^}]*\})', path.read_text()):
            entry = json.loads(text)
            out[entry['id']] = dict(csb_id=entry['id'], key=bytes.fromhex(entry['key']), rand=bytes.fromhex(entry['rand']), time=0.0, uri=dict(IDRi='', IDRr=''))
    return list(out.values())


# ------------------------------------------------------------------------------
def lab_keys(path, lab, kms):
    """The keys of a lab that the capture path may lack: those of its other captures and the servers' SPKs."""
    others = [Opened(p, kms, media=False) for p in sorted(Path(lab).rglob('*.pcap')) if p != path]
    return spks(lab) + [h for o in others for group in o.keys.values() for h in group]
