#!/usr/bin/env python3
#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""A private call with another vendor's speech formats, as the lab client of --config; run inside its container.

The probe is a raw SIP user agent (nomux_probe.Dialog), digest-authenticated as the client. It sends to --target
  - refused: a private call INVITE whose only speech formats are EVS and AMR-WB with CRCs (RFC 4867 section 8.1);
  - answer: one whose list is EVS (98), AMR-WB octet-aligned with "mode-set" 0,1,2 (97) and telephone-event (101), with
    "a=ptime:40" (TS 26.179 clause 4.1.3; RFC 4566 section 6): the answer's audio section.
In the call it prints "READY", records the speech packets the target then sends (received: payload type, frame types,
RTP timestamp of each) until Floor Idle, takes the floor and sends the same packets back at their times, one of them
left out (sent: packets, frames of speech and of silence, the frames of the lost one, the duration), and ends the call.
Prints one JSON line.

Specifications: TS 26.179 V19.0.0 (Rel-19), TS 24.380 V19.2.0 (Rel-19), RFC 4867, RFC 3264.
"""

import argparse
import json
import pathlib
import secrets
import socket
import struct
import sys
import time
from xml.sax.saxutils import escape, quoteattr

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from nomux_probe import (  # noqa: E402
    GRANTED,
    ICSI,
    IDLE,
    RELEASE,
    REQUEST,
    Dialog,
    floor_ack,
    floor_message,
    parse_floor,
)
from sip_negative import SipProbe  # noqa: E402

AUDIO_SSRC = 14  # TS 24.380 table 8.2.3.1-2
# RFC 4867 section 4.4.2 with TS 26.201 table 2: the octets of each octet-aligned AMR-WB frame type.
FRAME_OCTETS = {0: 17, 1: 23, 2: 32, 3: 37, 4: 40, 5: 46, 6: 50, 7: 58, 8: 60, 9: 5, 15: 0}
SID, NO_DATA = 9, 15


# ------------------------------------------------------------------------------
def frame_types(payload):
    """The frame types of an octet-aligned AMR-WB payload (RFC 4867 section 4.4); its length is checked."""
    types, at = [], 1
    while True:
        entry = payload[at]
        types.append(entry >> 3 & 15)
        at += 1
        if not entry & 0x80:
            break
    if len(payload) != at + sum(FRAME_OCTETS[kind] for kind in types):
        raise ValueError(f'{len(payload)} octets for the frames {types}')
    return types


# ------------------------------------------------------------------------------
def audio_ssrc(packet):
    """The Audio SSRC field of a floor control message, or None."""
    at = 12
    while at + 2 <= len(packet):
        field, length = packet[at], packet[at + 1]
        if field == AUDIO_SSRC:
            return struct.unpack('!I', packet[at + 2 : at + 6])[0]
        at += (2 + length + 3) // 4 * 4
    return None


# ------------------------------------------------------------------------------
def main():
    """Run the calls and print the outcomes."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', default='/config/client-a.json')
    parser.add_argument('--disable-tls', action='store_true')
    parser.add_argument('--target', required=True, help='the MCPTT ID the private call is to')
    args = parser.parse_args()
    cfg = json.loads(pathlib.Path(args.config).read_text())
    sip = SipProbe(cfg, args.disable_tls)
    address = sip.sock.getsockname()[0]
    floor, audio = (socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(2))
    for sock in (floor, audio):
        sock.bind((address, 0))
    audio_port, own_ssrc = audio.getsockname()[1], 0x5EED0002
    outcomes = {}

    # ------------------------------------------------------------------------------
    def invite(formats, attributes):
        """The dialog of a private call INVITE with these speech formats, its final status, headers and SDP."""
        sdp = (
            f'v=0\r\no=- 1 1 IN IP4 {address}\r\ns=MCPTT\r\nc=IN IP4 {address}\r\nt=0 0\r\n'
            f'm=audio {audio_port} RTP/AVP {formats}\r\n'
            + ''.join(f'a={line}\r\n' for line in attributes)
            + f'a=ptime:40\r\na=maxptime:80\r\na=sendrecv\r\na=rtcp:{audio_port + 1}\r\n'
            f'm=application {floor.getsockname()[1]} udp MCPTT\r\na=fmtp:MCPTT mc_floor_ssrc={own_ssrc}\r\n'
        )
        info = (
            '<?xml version="1.0"?><mcpttinfo xmlns="urn:3gpp:ns:mcpttInfo:1.0"><mcptt-Params>'
            '<session-type>private</session-type><mcptt-client-id type="Normal"><mcpttString>'
            f"{escape(cfg['mcptt']['client_id'])}</mcpttString></mcptt-client-id></mcptt-Params></mcpttinfo>"
        )
        resources = (
            '<?xml version="1.0" encoding="UTF-8"?><resource-lists '
            f'xmlns="urn:ietf:params:xml:ns:resource-lists"><list><entry uri={quoteattr(args.target)}/></list>'
            '</resource-lists>'
        )
        boundary = 'codec-' + secrets.token_hex(12)
        body = (
            ''.join(
                f'--{boundary}\r\nContent-Type: {mime}\r\n\r\n{part}\r\n'
                for mime, part in [
                    ('application/sdp', sdp),
                    ('application/vnd.3gpp.mcptt-info+xml', info),
                    ('application/resource-lists+xml', resources),
                ]
            )
            + f'--{boundary}--\r\n'
        )
        dialog = Dialog(sip, cfg)
        fields = [
            ('Accept-Contact', f'*;+g.3gpp.icsi-ref="{ICSI.replace(":", "%3A")}";+g.3gpp.mcptt;require;explicit'),
            ('P-Preferred-Service', ICSI),
            ('Answer-Mode', 'Auto'),
            ('Content-Type', 'multipart/mixed;boundary=' + boundary),
        ]
        return dialog, *dialog.request('INVITE', cfg['mcptt']['service_uri'], fields, body)

    _, code, _, _ = invite('98 96', ['rtpmap:98 EVS/16000', 'rtpmap:96 AMR-WB/16000/1', 'fmtp:96 octet-align=1;crc=1'])
    outcomes['refused'] = code
    dialog, code, headers, answer = invite(
        '98 97 101',
        [
            'rtpmap:98 EVS/16000',
            'rtpmap:97 AMR-WB/16000',
            'fmtp:97 octet-align=1;mode-set=0,1,2',
            'rtpmap:101 telephone-event/16000',
            'fmtp:101 0-15',
        ],
    )
    speech = answer[answer.find('m=audio') : answer.find('m=application')].split('\r\n') if code == 200 else []
    outcomes['answer'] = {'status': code, 'audio': [line for line in speech if line]}
    if code != 200:
        print(json.dumps(outcomes))
        return 0
    dialog.established(headers)
    dialog.send('ACK', dialog.target, [], cseq=dialog.cseq)
    host = next(line.split()[2] for line in answer.split('\r\n') if line.startswith('c=IN IP4 '))
    ports = {line.split()[0]: int(line.split()[1]) for line in answer.split('\r\n') if line.startswith('m=')}
    server_audio, server_floor = (host, ports['m=audio']), (host, ports['m=application'])
    server_ssrc = int(answer.split('mc_floor_ssrc=')[1].split(';')[0].split()[0])

    # ------------------------------------------------------------------------------
    def floor_messages():
        """The floor control messages waiting: [(type, packet)], acknowledged when they ask for it."""
        found = []
        floor.setblocking(False)
        while True:
            try:
                packet, source = floor.recvfrom(2048)
            except BlockingIOError:
                return found
            if source == server_floor:
                kind, ack, _ = parse_floor(packet)
                if ack:
                    floor.sendto(floor_ack(server_ssrc, kind), server_floor)
                found.append((kind, packet))

    try:
        print('READY', flush=True)
        packets, deadline, idle = [], time.monotonic() + 40, False
        audio.settimeout(0.05)
        while time.monotonic() < deadline and not (idle and packets):
            try:
                packet, source = audio.recvfrom(2048)
                if source == server_audio:
                    packets.append(packet)
            except TimeoutError:
                idle = any(kind == IDLE for kind, _ in floor_messages())
        received = []
        for packet in packets:
            sequence, timestamp = struct.unpack('!HI', packet[2:8])
            received.append(
                {
                    'payload_type': packet[1] & 127,
                    'sequence': sequence,
                    'timestamp': timestamp,
                    'marker': packet[1] >> 7,
                    'types': frame_types(packet[12:]),
                }
            )
        outcomes['received'] = received
        if not received:
            raise RuntimeError('no speech received')
        floor.sendto(floor_message(REQUEST, server_ssrc), server_floor)
        ssrc, deadline = None, time.monotonic() + 5
        while ssrc is None and time.monotonic() < deadline:
            ssrc = next((audio_ssrc(packet) for kind, packet in floor_messages() if kind == GRANTED), None)
            time.sleep(0.02)
        outcomes['granted'] = ssrc is not None
        if ssrc is None:
            raise RuntimeError('no Floor Granted')
        # The lost packet: one of speech with speech on both sides.
        full = [all(kind <= 8 for kind in packet['types']) for packet in received]
        lost = next(index for index in range(20, len(full) - 1) if all(full[index - 1 : index + 2]))
        start, first = time.monotonic(), received[0]['timestamp']
        for index, (packet, about) in enumerate(zip(packets, received)):
            offset = (about['timestamp'] - first) & 0xFFFFFFFF
            time.sleep(max(0.0, start + offset / 16000 - time.monotonic()))
            if index != lost:
                audio.sendto(
                    struct.pack('!BBHII', 0x80, 97 | about['marker'] << 7, 1000 + index, 5000 + offset, ssrc)
                    + packet[12:],
                    server_audio,
                )
            floor_messages()
        floor.sendto(floor_message(RELEASE, server_ssrc), server_floor)
        last = received[-1]
        outcomes['sent'] = {
            'packets': len(packets) - 1,
            'lost_frames': len(received[lost]['types']),
            'frames': ((last['timestamp'] - first) & 0xFFFFFFFF) // 320 + len(last['types']),
        }
        time.sleep(1)
        floor_messages()
    except (RuntimeError, ValueError, StopIteration) as error:
        outcomes['error'] = repr(error)
    finally:
        outcomes['bye'], _, _ = dialog.request('BYE', dialog.target, [])
        sip.sock.close()
    print(json.dumps(outcomes))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
