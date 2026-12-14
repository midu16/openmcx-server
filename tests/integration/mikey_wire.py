#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""A decoder of MIKEY-SAKKE I_MESSAGEs (RFC 3830, RFC 6043, RFC 6509), independent of the OpenMCS implementation.

Specifications: TS 33.180 V19.4.0 (Rel-19).
"""

import struct

HDR, SIGN, TS, IDR, RAND, SP, SAKKE, GENERAL = 'HDR', 4, 5, 14, 11, 10, 26, 21
ROLES = {1: 'IDRi', 2: 'IDRr', 3: 'IDRkms', 6: 'IDRkmsi', 7: 'IDRkmsr'}


# ------------------------------------------------------------------------------
def decode(raw):
    """The fields of the message; ValueError when it does not parse to its last octet."""
    try:
        return _decode(raw)
    except (IndexError, struct.error) as error:
        raise ValueError(f'truncated MIKEY message: {error}') from None


# ------------------------------------------------------------------------------
def _decode(raw):
    version, data_type, kind, prf, csb, sessions, map_type = struct.unpack('!BBBBIBB', raw[:10])
    out = dict(version=version, data_type=data_type, v=prf >> 7, prf=prf & 0x7F, csb_id=csb, cs=sessions)
    out |= dict(map_type=map_type, order=[HDR], idr={}, general=[], sp=[], extra_sakke=[], map=[])
    at = 10
    for _ in range(sessions):
        if map_type != 2:
            raise ValueError(f'CS ID map type {map_type} with {sessions} crypto sessions')
        # RFC 6043 section 6.1.1: CS ID, Prot Type, S | #P, policies, Session Data length, data, SPI length, SPI
        cs_id, protocol, policies = raw[at], raw[at + 1], raw[at + 2] & 0x7F
        at += 3 + policies
        (length,) = struct.unpack('!H', raw[at : at + 2])
        at += 2 + length
        spi = raw[at]
        at += 1 + spi
        out['map'].append(dict(cs_id=cs_id, protocol=protocol, policies=policies, data_length=length, spi=spi))
    while kind:
        out['order'].append(kind)
        start = at
        if kind == SIGN:
            head = struct.unpack('!H', raw[at : at + 2])[0]
            size = head & 0xFFF
            out['sign'] = dict(type=head >> 12, length=size, data=raw[at + 2 : at + 2 + size], at=start)
            at += 2 + size
            kind = 0
            break
        following = raw[at]
        if kind == TS:
            out['ts'] = dict(type=raw[at + 1], value=raw[at + 2 : at + 10])
            at += 10
        elif kind == RAND:
            size = raw[at + 1]
            out['rand'] = raw[at + 2 : at + 2 + size]
            at += 2 + size
        elif kind == IDR:
            role, id_type, size = struct.unpack('!BBH', raw[at + 1 : at + 5])
            out['idr'][ROLES.get(role, role)] = dict(type=id_type, data=raw[at + 5 : at + 5 + size])
            at += 5 + size
        elif kind == SAKKE:
            params, scheme, size = struct.unpack('!BBH', raw[at + 1 : at + 5])
            out.setdefault('sakke', dict(params=params, scheme=scheme, length=size, data=raw[at + 5 : at + 5 + size]))
            at += 5 + size
        elif kind == GENERAL:
            ext, size = struct.unpack('!BH', raw[at + 1 : at + 4])
            out['general'].append(dict(type=ext, data=raw[at + 4 : at + 4 + size]))
            at += 4 + size
        elif kind == SP:
            number, protocol, size = struct.unpack('!BBH', raw[at + 1 : at + 5])
            out['sp'].append(dict(number=number, protocol=protocol, data=raw[at + 5 : at + 5 + size]))
            at += 5 + size
        else:
            raise ValueError(f'payload type {kind} at octet {start}')
        kind = following
    if at != len(raw):
        raise ValueError(f'{len(raw) - at} octets after the last payload')
    return out
