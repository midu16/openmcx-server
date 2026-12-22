#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""MCVideo media plane control messages (TS 24.581 V19.2.0 clause 9): decode and encode. Vendored from the
conformance suite (openmcx-conformance-tests mcvc/tcmsg.py) for the active MCVideo server probe: stdlib only, so that
mcv_sip.py embeds this file in the crafted UA that runs in the probe container.

An RTCP APP packet (PT 204, RFC 3550 section 6.7) whose 4-octet name selects the message set and whose 5-bit subtype
is the message type:

  MCV0  transmission control, client -> server       (TS 24.581 table 9.2.2.1-1)
  MCV1  transmission control, server -> client       (table 9.2.2.1-2)
  MCV2  transmission control, both directions        (table 9.2.2.1-3)
  MCV3  MBMS subchannel control                      (table 9.3.2-1)
  MCV4  MBMS notifications                           (table 9.4.2-1)
  MCV5  MBS subchannel control                       (table 9.5.2-1)

For MCV0/1/2 the most significant bit of the subtype asks for a Transmission Control Ack (clause 9.2.2.1: "x"), except
for the Transmission Control Ack itself (00100).

Fields (clause 9.1.3): <Field ID (1)> <Length (1, or 2 when the ID >= 192)> <Value> padded to a multiple of 4 octets.
Decoding is tolerant (clause 9.1.4): unknown fields are kept, a short or odd length does not stop the decoding of the
fields before it, and the alignment padding is accepted whether or not a sender pads the "(2 + multiple of 4)" way.

Spec inconsistency handled here: TS 24.581 table 9.2.3.1-1 gives the Video SSRC of the Transmitting User field the
decimal ID 024 but the binary 00010111 (23). Both 23 and 24 decode as that field (the suite's GAPS.md G-VSSRC).
"""

import struct
from dataclasses import dataclass, field

NAMES = ('MCV0', 'MCV1', 'MCV2', 'MCV3', 'MCV4', 'MCV5')

TYPES = {
    'MCV0': {0: 'Transmission Request', 2: 'Transmission Release', 3: 'Queue Position Request',
             4: 'Receive Media Request', 7: 'Remote Transmission Request', 8: 'Remote Transmission Cancel Request'},
    'MCV1': {0: 'Transmission Granted', 1: 'Transmission Rejected', 2: 'Transmission Arbitration Taken',
             3: 'Transmission Arbitration Release', 4: 'Transmission Revoked', 5: 'Queue Position Info',
             6: 'Media Transmission Notification', 7: 'Receive Media Response', 8: 'Media Reception Notification',
             10: 'Transmission Cancel Request Notify', 11: 'Remote Transmission Response',
             12: 'Remote Transmission Cancel Response', 13: 'Media Reception Override Notification',
             14: 'Transmission End Notify', 15: 'Transmission Idle'},
    'MCV2': {0: 'Transmission End Request', 1: 'Transmission End Response', 2: 'Media Reception End Request',
             3: 'Media Reception End Response', 4: 'Transmission Control Ack'},
    'MCV3': {0: 'Map Group To Bearer', 1: 'Unmap Group To Bearer', 2: 'Application Paging', 3: 'Bearer Announcement'},
    'MCV4': {0: 'Group Dynamic Data Notify'},
    'MCV5': {0: 'MapGroupToSessionStream', 1: 'UnMapGroupFromSessionStream', 2: 'MBS Application Paging',
             3: 'Session Announcement'},
}
# Reverse: message name -> (APP name, subtype without the ack bit)
BY_NAME = {n: (app, st) for app, d in TYPES.items() for st, n in d.items()}
ALIASES = {'Transmission Arbitration Released': 'Transmission Arbitration Release',
           'Transmission Ack': 'Transmission Control Ack', 'Media Transmission Notify': 'Media Transmission Notification'}

# TS 24.581 table 9.2.3.1-1 (transmission control fields)
FIELDS = {0: 'Transmission Priority', 1: 'Duration', 2: 'Reject Cause', 3: 'Queue Info',
          4: 'User Id of the Transmitting User', 5: 'Permission to Request the Transmission', 6: 'User ID',
          7: 'Queue Size', 8: 'Message Sequence Number', 9: 'Queued User ID', 10: 'Source', 11: 'Track Info',
          12: 'Message Type', 13: 'Transmission Indicator', 14: 'Audio SSRC of the Transmitting User', 15: 'Result',
          16: 'Message Name', 17: 'Overriding ID', 18: 'Overridden ID', 19: 'Reception Priority',
          20: 'MCVideo Group Identity', 21: 'Functional Alias', 22: 'Reception Mode',
          23: 'Video SSRC of the Transmitting User', 24: 'Video SSRC of the Transmitting User'}
FIELD_ID = {}
for _k, _v in FIELDS.items():
    FIELD_ID.setdefault(_v, _k)
FIELD_ID['Video SSRC of the Transmitting User'] = 23
# Rel-14..17 name of the Audio SSRC field
FIELD_ALIASES = {'SSRC': 'Audio SSRC of the Transmitting User', 'Media SSRC': 'Audio SSRC of the Transmitting User',
                 'Audio SSRC': 'Audio SSRC of the Transmitting User', 'Video SSRC': 'Video SSRC of the Transmitting User'}
# TS 24.581 tables 9.3.3.1-1 and 9.5.3.1-1 (MBMS / MBS subchannel control). 'b' (Monitoring State) has no number in
# the specification; 3 is used here, as the next free ID.
SUB_FIELDS = {0: 'Subchannel', 1: 'TMGI/MBS Session ID', 2: 'MCVideo Group ID', 3: 'Monitoring State'}

URI_FIELDS = {4, 6, 9, 17, 18, 20, 21}
U16_FIELDS = {1, 5, 7, 8, 10, 13, 15, 22}
SSRC_FIELDS = {14, 23, 24}

# TS 24.581 table 9.2.3.11-2
INDICATOR_BITS = ['A normal', 'B broadcast', 'C system', 'D emergency', 'E imminent peril']
INDICATOR = {'normal': '1000000000000000', 'broadcast': '0100000000000000', 'system': '0010000000000000',
             'emergency': '0001000000000000', 'imminent-peril': '0000100000000000'}


@dataclass
class Field:
    fid: int
    raw: bytes
    sub: bool = False      # an MBMS/MBS subchannel control field (MCV3/MCV5: SUB_FIELDS)

    @property
    def name(self):
        if self.sub:
            return SUB_FIELDS.get(self.fid, f'field {self.fid}')
        return FIELDS.get(self.fid, f'field {self.fid}')

    @property
    def value(self):
        """A decoded value: str for URIs and names, int for 8/16/32-bit values, bits for the indicator."""
        r = self.raw
        if self.sub:
            if self.fid == 2:
                return r.rstrip(b'\x00').decode('utf-8', 'replace')
            return r.hex()
        if self.fid in URI_FIELDS:
            return r.rstrip(b'\x00').decode('utf-8', 'replace')
        if self.fid == 13 and len(r) >= 2:
            return format(struct.unpack('>H', r[:2])[0], '016b')
        if self.fid in SSRC_FIELDS and len(r) >= 4:
            return struct.unpack('>I', r[:4])[0]
        if self.fid in (0, 19, 12) and len(r) >= 1:            # 8-bit value + spare
            return r[0]
        if self.fid in U16_FIELDS and len(r) >= 2:
            return struct.unpack('>H', r[:2])[0]
        if self.fid == 16:
            return r[:4].decode('ascii', 'replace')
        if self.fid == 3 and len(r) >= 2:
            return {'position': r[0], 'priority': r[1]}
        if self.fid == 2 and len(r) >= 2:
            return {'cause': struct.unpack('>H', r[:2])[0], 'phrase': r[2:].rstrip(b'\x00').decode('utf-8', 'replace')}
        return r.hex()


@dataclass
class TcMsg:
    app: str                       # MCV0..MCV5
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
    sport: int = None              # the UDP ports (from a capture)
    dport: int = None

    kind = 'tc'

    @property
    def type_code(self):
        if self.app in ('MCV0', 'MCV1', 'MCV2') and not (self.app == 'MCV2' and self.subtype == 4):
            return self.subtype & 0x0f
        return self.subtype & 0x1f

    @property
    def ack_requested(self):
        if self.app not in ('MCV0', 'MCV1', 'MCV2') or (self.app == 'MCV2' and self.subtype & 0x0f == 4):
            return False
        return bool(self.subtype & 0x10)

    @property
    def name(self):
        return TYPES.get(self.app, {}).get(self.type_code, f'{self.app} subtype {self.subtype:05b}')

    def get(self, name):
        """The decoded value of the first field called `name` (or a field ID), None when absent."""
        f = self.field(name)
        return f.value if f else None

    def field(self, name):
        if isinstance(name, str):
            name = FIELD_ALIASES.get(name, name)
            table = SUB_FIELDS if self.app in ('MCV3', 'MCV5') else FIELDS
            ids = [i for i, n in table.items() if n == name or (table is SUB_FIELDS and name in n.split('/'))]
        else:
            ids = [name]
        return next((f for f in self.fields if f.fid in ids), None)

    def has(self, name):
        return self.field(name) is not None

    def names(self):
        return [f.name for f in self.fields]

    def __str__(self):
        f = f'#{self.frame} ' if self.frame is not None else ''
        return f'{f}{self.direction} {self.app} {self.name}{" (ack requested)" if self.ack_requested else ""}'


def decode_fields(data, sub=False):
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
        val = data[i + hdr:i + hdr + ln]
        out.append(Field(fid, val, sub))
        total = hdr + ln
        i += total + (-total % 4)
    return out


def decode(data, **kw):
    """All MCVx APP packets in an RTCP (compound) packet: [TcMsg] (also an MCV-named APP of no MCVideo set)."""
    out, i = [], 0
    while i + 12 <= len(data):
        b0, pt, ln = data[i], data[i + 1], struct.unpack('>H', data[i + 2:i + 4])[0]
        size = 4 * (ln + 1)
        if b0 >> 6 != 2:
            break
        if pt == 204:
            name = data[i + 8:i + 12].decode('ascii', 'replace')
            # An APP name of the MCVideo form that names no MCVideo message set (e.g. "MCV9") is kept too: TS 24.581
            # 9.1.2 makes the name identify the message set, so a receiver must ignore it, and a test that sends one
            # (S.15.1) needs it in the trace. Its fields are decoded where they parse; name: "<APP> subtype <bits>".
            if name in NAMES or (name.startswith('MCV') and len(name) == 4):
                body = data[i + 12:i + size]
                ok = i + size <= len(data)
                try:
                    fields = decode_fields(body, sub=name in ('MCV3', 'MCV5'))
                except Exception:  # noqa: BLE001 - application-dependent data of an unknown set
                    if name in NAMES:
                        raise
                    fields = []
                m = TcMsg(name, b0 & 0x1f, struct.unpack('>I', data[i + 4:i + 8])[0],
                          fields, length_ok=ok, raw=data[i:i + size], **kw)
                out.append(m)
        i += size
    return out


def looks_like(data):
    return len(data) >= 12 and data[0] >> 6 == 2 and data[1] in (200, 201, 202, 203, 204) and b'MCV' in data[:64]


# -- encoding (used by tests and by an SS injector) ---------------------------------------------------------------
def enc_field(fid, value):
    if isinstance(value, bytes):
        raw = value
    elif fid in URI_FIELDS:
        raw = value.encode()
    elif fid == 13:
        raw = struct.pack('>H', int(value, 2) if isinstance(value, str) else value)
    elif fid in SSRC_FIELDS:
        raw = struct.pack('>I', value) + b'\x00\x00'
    elif fid in (0, 19, 12):
        raw = bytes([value, 0])
    elif fid == 16:
        raw = value.encode()[:4] + b'\x00\x00'
    elif fid == 3:
        raw = bytes([value['position'], value['priority']])
    elif fid == 2:
        raw = struct.pack('>H', value['cause']) + value.get('phrase', '').encode()
    else:
        raw = struct.pack('>H', value)
    hdr = bytes([fid, len(raw)]) if fid < 192 else bytes([fid]) + struct.pack('>H', len(raw))
    blob = hdr + raw
    return blob + b'\x00' * (-len(blob) % 4)


def encode(name, fields=(), ssrc=0x11223344, ack=False):
    """An MCVx APP packet: name is a message name of TYPES; fields [(field name or ID, value)]."""
    name = ALIASES.get(name, name)
    app, st = BY_NAME[name]
    if ack:
        st |= 0x10
    sub_ids = {n: i for i, full in SUB_FIELDS.items() for n in [full] + full.split('/')}
    def fid(k):
        if not isinstance(k, str):
            return k
        if app in ('MCV3', 'MCV5'):
            return sub_ids[k]
        return FIELD_ID[FIELD_ALIASES.get(k, k)]
    body = b''.join(enc_field(fid(k), v.encode() if app in ('MCV3', 'MCV5') and isinstance(v, str) and fid(k) == 2
                              else v) for k, v in fields)
    ln = (12 + len(body)) // 4 - 1
    return bytes([0x80 | st, 204]) + struct.pack('>HI', ln, ssrc) + app.encode() + body
