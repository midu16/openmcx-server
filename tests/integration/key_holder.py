#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Opens the key messages and the protected media of a lab capture with the lab's own KMS secrets.

Written from the texts, sharing no code with the servers or the client: SAKKE (RFC 6508, RFC 6509), ECCSI (RFC 6507),
the MIKEY key derivation (RFC 3830 section 4.1.3 with PRF-HMAC-SHA-256, RFC 6043 section 6.1), SRTP and SRTCP
(RFC 3711, RFC 7714, RFC 4771) and the key parameters (TS 33.180 annex E.6). For test keys only: nothing here is
constant time.

Specifications: TS 33.180 V19.4.0 (Rel-19).
"""

import base64
import hashlib
import hmac
import json
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

# RFC 6509 appendix A, parameter set 1: p and the point P of order q = (p + 1) / 4 on y^2 = x^3 - 3x
SAKKE_P = int(
    '997ABB1F0A563FDA65C61198DAD0657A416C0CE19CB48261BE9AE358B3E01A2EF40AAB27E2FC0F1B228730D531A59CB0E791B39F'
    'F7C88A19356D27F4A666A6D0E26C6487326B4CD4512AC5CD65681CE1B6AFF4A831852A82A7CF3C521C3C09AA9F94D6AF56971F1F'
    'FCE3E82389857DB080C5DF10AC7ACE87666D807AFEA85FEB', 16)  # fmt: skip
BASE_X = int(
    '53FC09EE332C29AD0A7990053ED9B52A2B1A2FD60AEC69C698B2F204B6FF7CBFB5EDB6C0F6CE2308AB10DB9030B09E1043D5F22C'
    'DB9DFA55718BD9E7406CE8909760AF765DD5BCCB337C86548B72F2E1A702C3397A60DE74A7C1514DBA66910DD5CFB4CC80728D87'
    'EE9163A5B63F73EC80EC46C4967E0979880DC8ABEAE63895', 16)  # fmt: skip
BASE_Y = int(
    '0A8249063F6009F1F9F1F0533634A135D3E82016029906963D778D821E141178F5EA69F4654EC2B9E7F7F5E5F0DE55F66B598CCF'
    '9A140B2E416CFF0CA9E032B970DAE117AD547C6CCAD696B5B7652FE0AC6F1E80164AA989492D979FC5A4D5F213515AD7E9CB99A9'
    '80BDAD5AD5BB4636ADB9B5706A67DCDE75573FD71BEF16D7', 16)  # fmt: skip
SAKKE_Q = (SAKKE_P + 1) // 4
# NIST P-256 (FIPS 186-4 D.1.2.3), the curve of ECCSI in RFC 6509
EC_P = 2**256 - 2**224 + 2**192 + 2**96 - 1
EC_Q = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
EC_G = (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
        0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)  # fmt: skip
TEK, SALT = 0x2AD01C64, 0x39A2C14B  # RFC 3830 section 4.1.4

octets = lambda value, size: value.to_bytes(size, 'big')  # noqa: E731
number = lambda data: int.from_bytes(data, 'big')  # noqa: E731
sha256 = lambda *parts: hashlib.sha256(b''.join(parts)).digest()  # noqa: E731


# ------------------------------------------------------------------------------
def add(a, b, p):
    """The sum of two affine points of a curve with the coefficient a = -3; None is the point at infinity."""
    if a is None or b is None:
        return a or b
    if a[0] == b[0]:
        if (a[1] + b[1]) % p == 0:
            return None
        slope = 3 * (a[0] * a[0] - 1) * pow(2 * a[1], -1, p) % p
    else:
        slope = (b[1] - a[1]) * pow(b[0] - a[0], -1, p) % p
    x = (slope * slope - a[0] - b[0]) % p
    return x, (slope * (a[0] - x) - a[1]) % p


# ------------------------------------------------------------------------------
def times(k, point, p):
    """[k]point."""
    out = None
    while k:
        if k & 1:
            out = add(out, point, p)
        point, k = add(point, point, p), k >> 1
    return out


# ------------------------------------------------------------------------------
def point_of(data, size):
    """An uncompressed point."""
    if len(data) != 2 * size + 1 or data[0] != 4:
        raise ValueError('not an uncompressed point')
    return number(data[1 : 1 + size]), number(data[1 + size :])


# ------------------------------------------------------------------------------
def pairing(r, q_point):
    """<R, Q> of RFC 6508 section 3.2 in F_p^2 = F_p[i], as the representative in F_p."""
    p, c, real, imag = SAKKE_P, r, 1, 0

    # ------------------------------------------------------------------------------
    def line(slope, real, imag):
        """The value times the line through c, at the distorted Q: slope * (Qx + cx) - cy + i * Qy."""
        a, b = (slope * (q_point[0] + c[0]) - c[1]) % p, q_point[1]
        return (real * a - imag * b) % p, (real * b + imag * a) % p

    for bit in bin(SAKKE_Q - 1)[3:]:
        real, imag = (real * real - imag * imag) % p, 2 * real * imag % p
        real, imag = line(3 * (c[0] * c[0] - 1) * pow(2 * c[1], -1, p) % p, real, imag)
        c = add(c, c, p)
        if bit == '1':
            real, imag = line((c[1] - r[1]) * pow(c[0] - r[0], -1, p) % p, real, imag)
            c = add(c, r, p)
    for _ in range(2):  # the power c = (p + 1) / q = 4
        real, imag = (real * real - imag * imag) % p, 2 * real * imag % p
    return imag * pow(real, -1, p) % p


# ------------------------------------------------------------------------------
def hash_to_range(data, n, blocks):
    """HashToIntegerRange of RFC 6508 section 5.1 with SHA-256."""
    a, h, out = sha256(data), bytes(32), b''
    for _ in range(blocks):
        h = sha256(h)
        out += sha256(h, a)
    return number(out) % n


# ------------------------------------------------------------------------------
def s_string(fc, *parameters):
    """The string S of TS 33.220 annex B.2: FC, then each parameter and its length."""
    return bytes([fc]) + b''.join(p + octets(len(p), 2) for p in parameters)


# ------------------------------------------------------------------------------
def kdf(key, fc, *parameters):
    """The KDF of TS 33.220 annex B.2."""
    return hmac.new(key, s_string(fc, *parameters), 'sha256').digest()


# ------------------------------------------------------------------------------
def uid(identifier, kms, ntp, period=2592000, offset=0):
    """The MIKEY-SAKKE UID of TS 33.180 annex F.2.1.1; ntp in seconds since 1900."""
    whole = lambda v: octets(v, max(1, (v.bit_length() + 7) // 8))  # noqa: E731
    return sha256(s_string(0, b'MIKEY-SAKKE-UID', identifier.encode(), kms.encode(), whole(period), whole(offset),
                           whole((ntp - offset) // period)))  # fmt: skip


# ------------------------------------------------------------------------------
def prf(key, label, size):
    """PRF-HMAC-SHA-256 of MIKEY (RFC 3830 section 4.1.2 with 256-bit blocks, RFC 6043 section 6.1)."""
    out = bytes(size)
    for at in range(0, len(key), 32):
        a, stream = label, b''
        while len(stream) < size:
            a = hmac.new(key[at : at + 32], a, 'sha256').digest()
            stream += hmac.new(key[at : at + 32], a + label, 'sha256').digest()
        out = bytes(x ^ y for x, y in zip(out, stream))
    return out


# ------------------------------------------------------------------------------
def session(tgk, csb_id, cs_id, rand, rtcp):
    """The SRTP or SRTCP session key and salt: the master key and salt (RFC 3830 section 4.1.3), then the AES-CM PRF
    with the key derivation rate 0 (RFC 3711 section 4.3; the 12-octet salt of RFC 7714 section 11 is padded on the right)."""
    master, salt = (prf(tgk, octets(c, 4) + bytes([cs_id]) + octets(csb_id, 4) + rand, n) for c, n in ((TEK, 16), (SALT, 12)))
    out = []
    for label, size in ((3, 16), (5, 12)) if rtcp else ((0, 16), (2, 12)):
        x = number(salt + bytes(2)) ^ (label << 48)
        cipher = Cipher(algorithms.AES(master), modes.CTR(octets(x << 16, 16))).encryptor()
        out.append(cipher.update(bytes(size)))
    return tuple(out)


# ------------------------------------------------------------------------------
def gcm_open(key, iv, sealed, aad):
    """The plain text of an AES-GCM text with its 16-octet tag at the end, or None when the tag does not verify."""
    try:
        cipher = Cipher(algorithms.AES(key), modes.GCM(iv, sealed[-16:])).decryptor()
        cipher.authenticate_additional_data(aad)
        return cipher.update(sealed[:-16]) + cipher.finalize()
    except InvalidTag:
        return None


# ------------------------------------------------------------------------------
def open_srtp(packet, keys, mki_size, roc=None):
    """The RTP payload of an SRTP packet: header, GCM text and tag, MKI and, with the GMK profile, 4 octets of ROC (TS
    33.180 table E.2.2-1). The PCK profile (table E.3.2-1) sends no ROC: the receiver's count is given as roc."""
    header = 12 + 4 * (packet[0] & 15)
    if packet[0] & 16:
        header += 4 + 4 * number(packet[header + 2 : header + 4])
    sent = packet[-4:] if roc is None else octets(roc, 4)
    end = len(packet) - mki_size - (4 if roc is None else 0)
    iv = bytes(2) + packet[8:12] + sent + packet[2:4]
    return gcm_open(keys[0], bytes(a ^ b for a, b in zip(iv, keys[1])), packet[header:end], packet[:header])


# ------------------------------------------------------------------------------
def open_srtcp(packet, keys):
    """The RTCP content of an SRTCP packet: 8 octets of header, GCM text and tag, E and index, 4 octets of MKI."""
    index = octets(number(packet[-8:-4]) & 0x7FFFFFFF, 4)
    iv = bytes(2) + packet[4:8] + bytes(2) + index
    return gcm_open(keys[0], bytes(a ^ b for a, b in zip(iv, keys[1])), packet[8:-8], packet[:8] + packet[-8:-4])


# ------------------------------------------------------------------------------
def open_payload(data, key, payload_iei=0x78):
    """(clear fields, plain text) of an MCData Protected Payload of TS 33.180 clause 8.5.4; the text is None when the tag
    does not verify. Whether the optional signalling algorithm is there shows in where the payload's IEI stands."""
    for extra in (0, 1):
        end = 32 + extra
        if len(data) < end + 3 or data[end] != payload_iei or number(data[end + 1 : end + 3]) != len(data) - end - 3:
            continue
        fields = dict(type=data[0], date=data[1:6], payload_id=number(data[6:10]), sequence=data[10], algorithm=data[11],
                      iv=data[12 + extra : 28 + extra], key_id=number(data[28 + extra : end]))  # fmt: skip
        dpck = kdf(key, 0x53, octets(fields['key_id'], 4))[-16:]
        return fields, gcm_open(dpck, fields['iv'], data[end + 3 :], data[:end])
    return None, None


# ------------------------------------------------------------------------------
def key_parameters(data):
    """The fields of the Key Parameters payload (TS 33.180 table E.6.1-1), after its IEI and length."""
    if number(data[1:3]) != len(data) - 3:
        raise ValueError('Key Parameters length')
    body = data[3:]
    out = dict(iei=data[0], type=body[0], status=number(body[1:5]), activation=number(body[5:10]), expiry=number(body[10:15]))
    size = number(body[15:17])
    out['text'], at = body[17 : 17 + size], 17 + size
    if out['type'] in (0, 4, 6):
        size = number(body[at : at + 2])
        groups, at = body[at + 2 : at + 2 + size], at + 2 + size
        out['groups'], g = [], 1
        for _ in range(groups[0]):
            length = number(groups[g + 1 : g + 3])
            out['groups'].append(groups[g + 3 : g + 3 + length].decode())
            g += 3 + length
        if g != len(groups):
            raise ValueError('MC group IDs length')
    out['rest'] = body[at:]
    return out


# ------------------------------------------------------------------------------
class Kms:
    """The holder of a lab KMS's secrets (its kms-authority.json)."""

    def __init__(self, path):
        stored = json.loads(Path(path).read_text())
        self.z = number(bytes.fromhex(stored['encryption_secret'])[:128])
        self.kpak = bytes.fromhex(stored['public_parameters']['authentication_key'])
        self.public = point_of(bytes.fromhex(stored['public_parameters']['encryption_key']), 128)
        period = stored['public_parameters']['period']
        self.period = (period['seconds'], period['offset'])
        self.known = {}
        if times(self.z, (BASE_X, BASE_Y), SAKKE_P) != self.public:
            raise ValueError('the KMS secret does not give the public key')

    # ------------------------------------------------------------------------------
    def decapsulate(self, data, identity):
        """The key that a SAKKE payload's data carries for a UID; None when it is for another one (RFC 6508 6.2.2)."""
        b = number(identity)
        if b not in self.known:
            self.known[b] = times(pow(b + self.z, -1, SAKKE_Q), (BASE_X, BASE_Y), SAKKE_P)
        r_point = point_of(data[:257], 128)
        w = pairing(r_point, self.known[b])
        ssv = octets(number(data[257:]) ^ hash_to_range(octets(w, 128), 2**128, 1), 16)
        r = hash_to_range(ssv + identity, SAKKE_Q, 4)
        return ssv if times(r * (b + self.z) % SAKKE_Q, (BASE_X, BASE_Y), SAKKE_P) == r_point else None

    # ------------------------------------------------------------------------------
    def signed_by(self, message, signature, identity):
        """The ECCSI signature (r, s, PVT) of the message verifies with this UID (RFC 6507 section 5.2.2)."""
        g = b'\4' + octets(EC_G[0], 32) + octets(EC_G[1], 32)
        r, s, pvt = signature[:32], number(signature[32:64]), signature[64:]
        hs = sha256(g, self.kpak, identity, pvt)
        he = number(sha256(hs, r, message)) % EC_Q
        y = add(times(number(hs) % EC_Q, point_of(pvt, 32), EC_P), point_of(self.kpak, 32), EC_P)
        j = times(s, add(times(he, EC_G, EC_P), times(number(r), y, EC_P), EC_P), EC_P)
        return j is not None and j[0] % EC_P == number(r)

    # ------------------------------------------------------------------------------
    def open(self, raw, message):
        """What a key message (decoded by mikey_wire) holds: the key for IDRr, whether IDRi signed it, its parameters."""
        uri = {role: entry['data'].decode() for role, entry in message['idr'].items()}
        ntp = number(message['ts']['value'][:4])
        to, by = uid(uri['IDRr'], uri['IDRkmsr'], ntp, *self.period), uid(uri['IDRi'], uri['IDRkmsi'], ntp, *self.period)
        # Annex F.2.1.1 leaves open whether the identifier is the 32 octets or their base64 text: whichever opens.
        for form in ('octets', 'base64'):
            key = self.decapsulate(message['sakke']['data'], to)
            if key or form == 'base64':
                break
            to, by = base64.b64encode(to), base64.b64encode(by)
        size = message['sign']['length']
        out = dict(uri=uri, uid_form=form, key=key, signed=self.signed_by(raw[:-size], raw[-size:], by), rand=message['rand'],
                   csb_id=message['csb_id'], unix=ntp - 2208988800, to_self=None, parameters=None)  # fmt: skip
        for extension in message['general']:
            if extension['type'] == 7 and key:
                out['parameters_header'], plain = open_payload(extension['data'], key)
                out['parameters'] = key_parameters(plain) if plain else None
            elif extension['type'] == 6:
                inner = extension['data']
                out['to_self'] = dict(next=inner[0], scheme=inner[2], key=self.decapsulate(inner[5:], by))
        return out
