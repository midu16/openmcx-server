#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""MCPTT media plane control messages (TS 24.380 V19.2.0 clause 8): decode and encode. Vendored from the conformance
suite (openmcx-conformance-tests mcvc/fcmsg.py) for the active MCPTT server probe, as mcv_tc.py is for MCVideo: stdlib
only, so that mcv_sip.py embeds this file in the crafted UA that runs in the probe container (the codec of a UA whose
service is mcptt; mcv_probe.capture_tc reads the server-side capture with it).

An RTCP APP packet (PT 204, RFC 3550 section 6.7) whose 4-octet name selects the message set (8.1.2) and whose 5-bit
subtype is the message type:

  MCPT  floor control                                 (TS 24.380 table 8.2.2.1-1)
  MCPC  pre-established session call control          (table 8.3.2-1)
  MCMC  MBMS subchannel control                       (table 8.4.2-1)

For the messages of table 8.2.2.1-1 marked "x" the most significant bit of the subtype asks for a Floor Ack (8.2.2.1);
for MCPC it asks for an Acknowledge (8.3.2). The other messages have a fixed 5-bit subtype.

Fields (clause 8.1.3): <Field ID (1)> <Length (1, or 2 when the ID >= 192)> <Value> padded to a multiple of 4 octets.
Decoding is tolerant (clause 8.1.4): unknown fields are kept, a short or odd length does not stop the decoding of the
fields before it.

The messages have the interface of mcv_tc.TcMsg (kind 'tc', .name, .app, .ack_requested, .type_code, .get(),
.has()), so the probe reads floor control as it reads MCVideo transmission control (a lab has one service only).
Field values may also be lists (List of Granted Users, List of SSRCs, ...).

Spec inconsistency handled here: the figure of TS 24.380 table 8.2.3.24-1 (List of Queued Users) draws a two-octet
length, but the field ID (22) is below 192, so clause 8.1.3 gives a one-octet length. The decoder follows 8.1.3; a
value that does not parse as a list under it is kept raw (gap P-QUEUED-USERS-LEN).
"""

import struct
from dataclasses import dataclass, field

NAMES = ('MCPT', 'MCPC', 'MCMC')

# message type (the subtype's lower four bits for the "x" messages, the whole subtype otherwise) -> name
TYPES = {
    'MCPT': {0: 'Floor Request', 1: 'Floor Granted', 2: 'Floor Taken', 3: 'Floor Deny', 4: 'Floor Release',
             5: 'Floor Idle', 6: 'Floor Revoke', 7: 'Floor Revoke Request', 8: 'Floor Queue Position Request',
             9: 'Floor Queue Position Info', 10: 'Floor Ack', 11: 'Unicast Media Flow Control',
             14: 'Queued Floor Requests', 15: 'Floor Release Multi Talker'},
    'MCPC': {0: 'Connect', 1: 'Disconnect', 2: 'Acknowledge'},
    'MCMC': {0: 'Map Group To Bearer', 1: 'Unmap Group To Bearer', 2: 'Application Paging', 3: 'Bearer Announcement'},
}
# TS 24.380 table 8.2.2.1-1 / 8.3.2-1: the messages whose first subtype bit asks for an acknowledgement
ACKABLE = {'MCPT': {1, 2, 3, 4, 5, 9, 11, 14}, 'MCPC': {0, 1}}
BY_NAME = {n: (app, st) for app, d in TYPES.items() for st, n in d.items()}
# the floor participant and the floor control server (TS 24.380 table 8.2.2.1-1, "Direction")
FROM_CLIENT = {'Floor Request', 'Floor Release', 'Floor Queue Position Request', 'Floor Ack', 'Unicast Media Flow Control',
               'Queued Floor Requests', 'Floor Revoke Request', 'Acknowledge'}
FROM_SERVER = {'Floor Granted', 'Floor Deny', 'Floor Idle', 'Floor Taken', 'Floor Revoke', 'Floor Queue Position Info',
               'Floor Ack', 'Queued Floor Requests', 'Floor Release Multi Talker', 'Connect', 'Disconnect'}

# TS 24.380 table 8.2.3.1-2 (floor control fields)
FIELDS = {0: 'Floor Priority', 1: 'Duration', 2: 'Reject Cause', 3: 'Queue Info', 4: "Granted Party's Identity",
          5: 'Permission to Request the Floor', 6: 'User ID', 7: 'Queue Size', 8: 'Message Sequence Number',
          9: 'Queued User ID', 10: 'Source', 11: 'Track Info', 12: 'Message Type', 13: 'Floor Indicator',
          14: 'Audio SSRC of Granted Participant', 15: 'List of Granted Users', 16: 'List of SSRCs',
          17: 'Functional Alias', 18: 'List of Functional Aliases', 19: 'Location', 20: 'List of Locations',
          21: 'Queued Floor Requests Purpose', 22: 'List of Queued Users', 23: 'Response State',
          24: 'Media Flow Control Indicator', 25: 'Floor Revoke Request User ID'}
FIELD_ID = {v: k for k, v in FIELDS.items()}
# Rel-17 names (TS 37.579-1 V18 still uses some): "SSRC of Granted Party" -> the Rel-18 "Audio SSRC ..."
FIELD_ALIASES = {'SSRC of Granted Party': 'Audio SSRC of Granted Participant', 'SSRC': 'Audio SSRC of Granted Participant',
                 'Floor Revoke Request User Identity': 'Floor Revoke Request User ID',
                 'Media Flow Control': 'Media Flow Control Indicator'}
# TS 24.380 table 8.3.3.1-2 (pre-established session call control fields)
PC_FIELDS = {0: 'Media Streams', 1: 'MCPTT Session Identity', 2: 'Warning Text', 3: 'MCPTT Group Identity',
             4: 'Answer State', 5: 'Inviting MCPTT User Identity', 6: 'Reason Code', 7: 'Reason Cause',
             8: 'Invited MCPTT User Identity', 192: 'PCK I_MESSAGE'}
PC_FIELD_ID = {v: k for k, v in PC_FIELDS.items()}

URI_FIELDS = {4, 6, 9, 17, 25}
U16_FIELDS = {1, 5, 7, 8, 10, 21, 23}
LIST_URI_FIELDS = {15, 18, 22}
PC_URI_FIELDS = {1, 3, 5, 8}

# TS 24.380 table 8.2.3.15-2: the Floor Indicator bits A..I
INDICATOR_BITS = ['A normal', 'B broadcast', 'C system', 'D emergency', 'E imminent peril', 'F queueing supported',
                  'G dual floor', 'H temporary group', 'I multi-talker']
INDICATOR_BIT = {'normal': 0, 'broadcast': 1, 'system': 2, 'emergency': 3, 'imminent-peril': 4, 'queueing': 5,
                 'dual-floor': 6, 'temporary-group': 7, 'multi-talker': 8}

# TS 24.380 table 8.2.3.21-3: location types and the length of their value
LOCATION_TYPES = {0: ('Not provided', 0), 1: ('ECGI', 7), 2: ('Tracking Area', 5), 3: ('PLMN ID', 3),
                  4: ('MBMS Service Area', 2), 5: ('MBSFN Area ID', 1), 6: ('Geographic coordinates', 6),
                  7: ('Altitude', 2)}


def indicator(*bits):
    """A Floor Indicator bit string from names of INDICATOR_BIT: indicator('normal', 'queueing')."""
    v = ['0'] * 16
    for b in bits:
        v[INDICATOR_BIT[b]] = '1'
    return ''.join(v)


def _uri_list(r, count_octets=1):
    """[<No>, (<len>, <URI>)...] of a list field (8.2.3.17, 8.2.3.20, 8.2.3.24): the URIs, or None if it does not parse."""
    if len(r) < count_octets:
        return None
    n = r[0] if count_octets == 1 else struct.unpack('>H', r[:2])[0]
    i, out = count_octets, []
    for _ in range(n):
        if i >= len(r):
            return None
        ln = r[i]
        if i + 1 + ln > len(r):
            return None
        out.append(r[i + 1:i + 1 + ln].rstrip(b'\x00').decode('utf-8', 'replace'))
        i += 1 + ln
    return out


def _location(r):
    if not r:
        return None
    t = r[0]
    name, ln = LOCATION_TYPES.get(t, (f'type {t}', len(r) - 1))
    return {'type': t, 'type_name': name, 'value': r[1:1 + ln].hex()}


@dataclass
class Field:
    fid: int
    raw: bytes
    app: str = 'MCPT'

    @property
    def name(self):
        table = PC_FIELDS if self.app == 'MCPC' else FIELDS
        return table.get(self.fid, f'field {self.fid}')

    @property
    def value(self):
        """A decoded value: str for URIs, int for 8/16/32-bit values, a bit string for the Floor Indicator, a list for
        the list fields, a dict for compound values."""
        r = self.raw
        if self.app == 'MCPC':
            if self.fid == 1 and len(r) >= 1:
                # TS 24.380 8.3.3.3: the session type octet (0 none, 1 private, 3 prearranged, 4 chat), then the URI
                return {'session_type': r[0], 'uri': r[1:].rstrip(b'\x00').decode('utf-8', 'replace')}
            if self.fid == 0 and len(r) >= 1:
                # TS 24.380 8.3.3.2: the numbers of the m=audio and the m=application lines (0: no floor control); the
                # <Control Channel> item "is only needed when floor control applies": a 1-octet field has none (None)
                return {'media_stream': r[0], 'control_channel': r[1] if len(r) >= 2 else None}
            if self.fid in PC_URI_FIELDS or self.fid == 2:
                return r.rstrip(b'\x00').decode('utf-8', 'replace')
            if self.fid in (4, 6, 7) and len(r) >= 2:
                return struct.unpack('>H', r[:2])[0]
            return r.hex()
        if self.fid in URI_FIELDS:
            return r.rstrip(b'\x00').decode('utf-8', 'replace')
        if self.fid == 13 and len(r) >= 2:
            return format(struct.unpack('>H', r[:2])[0], '016b')
        if self.fid == 14 and len(r) >= 4:
            return struct.unpack('>I', r[:4])[0]
        if self.fid in (0, 12, 24) and len(r) >= 1:         # 8-bit value + spare
            return r[0]
        if self.fid in U16_FIELDS and len(r) >= 2:
            return struct.unpack('>H', r[:2])[0]
        if self.fid == 3 and len(r) >= 2:
            return {'position': r[0], 'priority': r[1]}
        if self.fid == 2 and len(r) >= 2:
            return {'cause': struct.unpack('>H', r[:2])[0], 'phrase': r[2:].rstrip(b'\x00').decode('utf-8', 'replace')}
        if self.fid in LIST_URI_FIELDS:
            lst = _uri_list(r)
            return lst if lst is not None else r.hex()
        if self.fid == 16 and len(r) >= 2:
            n = r[0]
            return [struct.unpack('>I', r[2 + 4 * k:6 + 4 * k])[0] for k in range(n) if 6 + 4 * k <= len(r)]
        if self.fid == 19:
            return _location(r)
        if self.fid == 20 and r:
            n, i, out = r[0], 1, []
            for _ in range(n):
                if i >= len(r):
                    break
                ln = LOCATION_TYPES.get(r[i], ('', 0))[1]
                out.append(_location(r[i:i + 1 + ln]))
                i += 1 + ln
            return out
        return r.hex()


@dataclass
class FcMsg:
    app: str                       # MCPT, MCPC, MCMC
    subtype: int                   # 5 bits, ack bit included
    ssrc: int
    fields: list = field(default_factory=list)
    time: float = 0.0
    frame: int = None
    src: str = ''
    dst: str = ''
    direction: str = ''            # 'UL' (from the UE) / 'DL' (to the UE)
    protected: bool = False        # opened from SRTCP
    length_ok: bool = True         # the RTCP length matched the packet
    csk_id: int = None             # the MKI (CSK-ID) when opened from SRTCP
    raw: bytes = b''
    sport: int = None              # the UDP ports (from a capture): the media plane control channel used
    dport: int = None

    kind = 'tc'                    # found by Verifier.tc() like the MCVideo transmission control messages

    @property
    def type_code(self):
        low = self.subtype & 0x0f
        if low in ACKABLE.get(self.app, ()):
            return low
        return self.subtype & 0x1f

    @property
    def ack_requested(self):
        return (self.subtype & 0x0f) in ACKABLE.get(self.app, ()) and bool(self.subtype & 0x10)

    @property
    def name(self):
        return TYPES.get(self.app, {}).get(self.type_code, f'{self.app} subtype {self.subtype:05b}')

    def field(self, name):
        if isinstance(name, str):
            name = FIELD_ALIASES.get(name, name)
            table = PC_FIELDS if self.app == 'MCPC' else FIELDS
            ids = [i for i, n in table.items() if n == name]
        else:
            ids = [name]
        return next((f for f in self.fields if f.fid in ids), None)

    def get(self, name):
        """The decoded value of the first field called `name` (or a field ID), None when absent."""
        f = self.field(name)
        return f.value if f else None

    def has(self, name):
        return self.field(name) is not None

    def names(self):
        return [f.name for f in self.fields]

    def indicator(self, bit):
        """True when the Floor Indicator is present with `bit` (a name of INDICATOR_BIT) set; None without one."""
        v = self.get('Floor Indicator')
        return None if v is None else v[INDICATOR_BIT[bit]] == '1'

    def __str__(self):
        f = f'#{self.frame} ' if self.frame is not None else ''
        return f'{f}{self.direction} {self.app} {self.name}{" (ack requested)" if self.ack_requested else ""}'


def decode_fields(data, app='MCPT'):
    out, i = [], 0
    while i + 2 <= len(data):
        fid = data[i]
        if fid >= 192:
            if i + 3 > len(data):
                break
            ln, hdr = struct.unpack('>H', data[i + 1:i + 3])[0], 3
        else:
            ln, hdr = data[i + 1], 2
        if fid == 0 and ln == 0 and not any(data[i:]):   # trailing zero padding
            break
        out.append(Field(fid, data[i + hdr:i + hdr + ln], app))
        total = hdr + ln
        i += total + (-total % 4)
    return out


def decode(data, **kw):
    """All MCPT/MCPC/MCMC APP packets in an RTCP (compound) packet: [FcMsg]. An APP of the MCP form that names no set
    of TS 24.380 is kept too (a receiver ignores it, 8.1.4; a test that sends one needs it in the trace)."""
    out, i = [], 0
    while i + 12 <= len(data):
        b0, pt, ln = data[i], data[i + 1], struct.unpack('>H', data[i + 2:i + 4])[0]
        size = 4 * (ln + 1)
        if b0 >> 6 != 2:
            break
        if pt == 204:
            name = data[i + 8:i + 12].decode('ascii', 'replace')
            if name in NAMES or (name.startswith('MC') and name not in ('MCV0', 'MCV1', 'MCV2', 'MCV3', 'MCV4', 'MCV5')
                                 and len(name) == 4 and not name.startswith('MCV')):
                body = data[i + 12:i + size]
                try:
                    fields = decode_fields(body, name)
                except Exception:  # noqa: BLE001 - application-dependent data of an unknown set
                    if name in NAMES:
                        raise
                    fields = []
                out.append(FcMsg(name, b0 & 0x1f, struct.unpack('>I', data[i + 4:i + 8])[0], fields,
                                 length_ok=i + size <= len(data), raw=data[i:i + size], **kw))
        i += size
    return out


def raw_fields(raw):
    """[(field ID, length, value bytes, padding bytes)] of an APP packet's application-dependent data, read as 8.1.3
    says; None when the data does not parse (a length beyond the packet)."""
    out, i, body = [], 12, raw
    end = len(body)
    while i + 2 <= end:
        fid = body[i]
        if fid >= 192:
            if i + 3 > end:
                return None
            ln, hdr = struct.unpack('>H', body[i + 1:i + 3])[0], 3
        else:
            ln, hdr = body[i + 1], 2
        if fid == 0 and ln == 0 and not any(body[i:]):
            break
        total = hdr + ln
        pad = -total % 4
        if i + total > end:
            return None
        out.append((fid, ln, body[i + hdr:i + total], body[i + total:i + total + pad]))
        i += total + pad
    return out


def looks_like(data):
    """An RTCP packet that may hold a TS 24.380 APP message (the crafted UA's test of a datagram on an RTCP port)."""
    return len(data) >= 12 and data[0] >> 6 == 2 and data[1] in (200, 201, 202, 203, 204) and (
        b'MCP' in data[:64] or b'MCM' in data[:64])


def is_mcptt_app(data):
    """An RTCP APP whose name is of TS 24.380 (clear), as opposed to MCVideo's MCVx."""
    return len(data) >= 12 and data[0] >> 6 == 2 and data[1] == 204 and data[8:11] in (b'MCP', b'MCM')


# -- encoding (used by tests, the synthetic traces and the SS emulator) ---------------------------------------------
def _pad_list(items):
    blob = bytes([len(items)]) + b''.join(bytes([len(u.encode())]) + u.encode() for u in items)
    return blob


def enc_field(fid, value, app='MCPT'):
    if isinstance(value, bytes):
        raw = value
    elif app == 'MCPC':
        if fid == 1:                                     # 8.3.3.3: session type octet + URI
            v = value if isinstance(value, dict) else {'session_type': 0, 'uri': value}
            raw = bytes([int(v.get('session_type', 0))]) + v['uri'].encode()
        elif fid == 0:                                   # 8.3.3.2: media stream, control channel
            if isinstance(value, dict):
                v = value
            elif isinstance(value, int):
                v = {'media_stream': value}
            else:
                v = {'media_stream': value[0], 'control_channel': value[1] if len(value) > 1 else None}
            cc = v.get('control_channel')
            # the Control Channel octet is left out (None) when no floor control applies (8.3.3.2)
            raw = bytes([int(v['media_stream'])] + ([] if cc is None else [int(cc)]))
        elif fid in PC_URI_FIELDS or fid == 2:
            raw = value.encode()
        else:
            raw = struct.pack('>H', value)
    elif fid in URI_FIELDS:
        raw = value.encode()
    elif fid == 13:
        raw = struct.pack('>H', int(value, 2) if isinstance(value, str) else value)
    elif fid == 14:
        raw = struct.pack('>I', value) + b'\x00\x00'
    elif fid in (0, 12, 24):
        raw = bytes([value, 0])
    elif fid == 3:
        raw = bytes([value['position'], value['priority']])
    elif fid == 2:
        raw = struct.pack('>H', value['cause']) + value.get('phrase', '').encode()
    elif fid in LIST_URI_FIELDS:
        raw = _pad_list(value)
    elif fid == 16:
        raw = bytes([len(value), 0]) + b''.join(struct.pack('>I', s) for s in value)
    elif fid == 19:
        raw = bytes([value.get('type', 0)]) + bytes.fromhex(value.get('value', ''))
    elif fid == 20:
        raw = bytes([len(value)]) + b''.join(bytes([x.get('type', 0)]) + bytes.fromhex(x.get('value', ''))
                                             for x in value)
    else:
        raw = struct.pack('>H', value)
    hdr = bytes([fid, len(raw)]) if fid < 192 else bytes([fid]) + struct.pack('>H', len(raw))
    blob = hdr + raw
    return blob + b'\x00' * (-len(blob) % 4)


def encode(name, fields=(), ssrc=0x11223344, ack=False):
    """An MCPT/MCPC APP packet: name is a message name of TYPES; fields [(field name or ID, value)]."""
    app, st = BY_NAME[name]
    if ack:
        st |= 0x10
    ids = PC_FIELD_ID if app == 'MCPC' else FIELD_ID

    def fid(k):
        return k if not isinstance(k, str) else ids[FIELD_ALIASES.get(k, k)]
    body = b''.join(enc_field(fid(k), v, app) for k, v in fields)
    ln = (12 + len(body)) // 4 - 1
    return bytes([0x80 | st, 204]) + struct.pack('>HI', ln, ssrc) + app.encode() + body
