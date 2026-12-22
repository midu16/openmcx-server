#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Key material of the crafted UA on the protected probe lab (mcv_lab.py prepare --protected): what an MCVideo client
holds and makes, computed on the host from the lab KMS's secrets (its kms-authority file in the kms container's /data),
written from the texts and sharing no code with the servers or the client (the arithmetic of key_holder.py).

- the user's KMS key set (TS 33.180 clause 5.3.6): the ECCSI SSK and PVT (RFC 6507 section 5.1.1) of the user's UID
  (annex F.2.1.1, the base64 text form the lab KMS issues keys for), as the KMS's KeyProvision response gives them;
- the CSK upload I_MESSAGE (TS 33.180 clause 9.2.1.3, annex E.4; RFC 6509): HDR, T, RAND, IDRi (the MCVideo ID),
  IDRr (the MCVideo server's PSI), IDRkmsi, IDRkmsr, SAKKE (RFC 6508 section 6.2.1, to the server's UID), the general
  extension with the Key Parameters (annex E.6: type CSK, sealed as a Protected Payload of clause 8.5.4 under the CSK)
  and SIGN (ECCSI by the user);
- XML content encryption under the CSK (TS 24.281 clause 6.6.2.3.3, TS 33.180 clause 9.3.4.2 and annex F.1.4:
  AES-128-GCM under the XPK derived with FC 0x51 from the CSK, the CSK-ID and the user's MCVideo ID) and decryption;
- opening a key download I_MESSAGE the server sends to the user (key_holder.Kms.open).

For test keys only: nothing here is constant time.

Specifications: TS 33.180 V19.4.0 (Rel-19), TS 24.281 V19.6.0 (Rel-19), RFC 6507, RFC 6508, RFC 6509, RFC 3830.
"""

import base64
import json
import re
import secrets
import struct
import subprocess
import time
from pathlib import Path

import key_holder as kh
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

NTP_EPOCH = 2208988800
GCM = 'http://www.w3.org/2009/xmlenc11#aes128-gcm'
G_BYTES = b'\4' + kh.octets(kh.EC_G[0], 32) + kh.octets(kh.EC_G[1], 32)
_PAIRING_BASE = {}


# ------------------------------------------------------------------------------
def authority_text(lab):
    """The lab KMS's authority (JSON text), read from the kms container's data directory."""
    names = lab.compose('exec', '-T', 'kms', 'sh', '-c', 'ls /data').split()
    found = [n for n in names if 'authority' in n and n.endswith('.json')]
    if not found:
        raise RuntimeError(f'no KMS authority in the kms container /data: {names}')
    return lab.compose('exec', '-T', 'kms', 'cat', f'/data/{found[0]}')


# ------------------------------------------------------------------------------
def g_power(r):
    """g^r of RFC 6508 section 6.2.1 in PF_p: g = <P, P> as its representative t (key_holder.pairing), the class of
    1 + t i raised to r in F_p^2 (i^2 = -1), returned as its representative imag / real."""
    p = kh.SAKKE_P
    if 't' not in _PAIRING_BASE:
        _PAIRING_BASE['t'] = kh.pairing((kh.BASE_X, kh.BASE_Y), (kh.BASE_X, kh.BASE_Y))
    base, out = (1, _PAIRING_BASE['t']), (1, 0)
    while r:
        if r & 1:
            out = ((out[0] * base[0] - out[1] * base[1]) % p, (out[0] * base[1] + out[1] * base[0]) % p)
        base = ((base[0] * base[0] - base[1] * base[1]) % p, 2 * base[0] * base[1] % p)
        r >>= 1
    return out[1] * pow(out[0], -1, p) % p


# ------------------------------------------------------------------------------
class Kms:
    """The lab KMS (its authority JSON): issues key sets, signs and encapsulates as its users do."""

    def __init__(self, text):
        stored = json.loads(text)
        self.stored = stored
        public = stored['public_parameters']
        self.ksak = kh.number(bytes.fromhex(stored['authentication_secret'])[:32])  # KSAK || KPAK x || y
        self.kpak = bytes.fromhex(public['authentication_key'])
        self.z_point = kh.point_of(bytes.fromhex(public['encryption_key']), 128)
        self.uri = public['period']['kms_uri']
        self.period = (public['period']['seconds'], public['period']['offset'])

    def holder(self, directory):
        """key_holder.Kms over the same authority (it reads a file)."""
        path = Path(directory) / 'kms-authority.json'
        path.write_text(json.dumps(self.stored))
        return kh.Kms(path)

    def identifier(self, uri, ntp):
        """The UID of a URI for the key period of an NTP time, in the base64 text form (TS 33.180 annex F.2.1.1)."""
        return base64.b64encode(kh.uid(uri, self.uri, ntp, *self.period))

    def issue(self, uri, ntp):
        """(SSK, PVT octets) of RFC 6507 section 5.1.1 for the UID of the URI."""
        identity = self.identifier(uri, ntp)
        while True:
            v = secrets.randbelow(kh.EC_Q - 1) + 1
            pvt_point = kh.times(v, kh.EC_G, kh.EC_P)
            pvt = b'\4' + kh.octets(pvt_point[0], 32) + kh.octets(pvt_point[1], 32)
            hs = kh.number(kh.sha256(G_BYTES, self.kpak, identity, pvt)) % kh.EC_Q
            ssk = (self.ksak + hs * v) % kh.EC_Q
            if ssk:
                return ssk, pvt

    def sign(self, uri, ntp, keys, message):
        """An ECCSI signature r || s || PVT (RFC 6507 section 5.2.1) of the message by the URI's UID."""
        ssk, pvt = keys
        identity = self.identifier(uri, ntp)
        hs = kh.sha256(G_BYTES, self.kpak, identity, pvt)
        while True:
            j = secrets.randbelow(kh.EC_Q - 1) + 1
            r = kh.times(j, kh.EC_G, kh.EC_P)[0]
            he = kh.number(kh.sha256(hs, kh.octets(r, 32), message)) % kh.EC_Q
            total = (he + r * ssk) % kh.EC_Q
            if total:
                s = pow(total, -1, kh.EC_Q) * j % kh.EC_Q
                return kh.octets(r, 32) + kh.octets(s, 32) + pvt

    def encapsulate(self, uri, ntp, ssv):
        """SAKKE Encapsulated Data R_(b,S) || H (RFC 6508 section 6.2.1) of the 16-octet SSV to the URI's UID."""
        identity = self.identifier(uri, ntp)
        b = kh.number(identity)
        r = kh.hash_to_range(ssv + identity, kh.SAKKE_Q, 4)
        point = kh.times(r, kh.add(kh.times(b, (kh.BASE_X, kh.BASE_Y), kh.SAKKE_P), self.z_point, kh.SAKKE_P), kh.SAKKE_P)
        mask = kh.hash_to_range(kh.octets(g_power(r), 128), 2**128, 1)
        return b'\4' + kh.octets(point[0], 128) + kh.octets(point[1], 128) + kh.octets(kh.number(ssv) ^ mask, 16)


# ------------------------------------------------------------------------------
def seal_payload(key, csb_id, plain, unix, message_type=10, algorithm=1, payload_iei=0x78):
    """A Protected Payload message (TS 33.180 clause 8.5.4, table 8.5.4.1-1) under the DPCK of the key (annex F.1.5):
    type, Date and Time (5), Payload ID (4), sequence (1), algorithm (1), IV (16), DPPK-ID (4), then the GCM text in a
    TLV-E; the associated data is every field before it (key_holder.open_payload reads the same)."""
    iv = secrets.token_bytes(16)
    head = (bytes([message_type]) + kh.octets(unix, 5) + bytes(4) + bytes([0, algorithm]) + iv + kh.octets(csb_id, 4))
    dpck = kh.kdf(key, 0x53, kh.octets(csb_id, 4))[-16:]
    sealed = AESGCM(dpck).encrypt(iv, plain, head)
    return head + bytes([payload_iei]) + kh.octets(len(sealed), 2) + sealed


# ------------------------------------------------------------------------------
def key_parameters(key_type, unix, expiry=0, iei=0x79):
    """The Key Parameters payload of TS 33.180 table E.6.1-1 (a CSK carries no MC group IDs)."""
    content = bytes([key_type]) + kh.octets(1, 4) + kh.octets(unix, 5) + kh.octets(expiry, 5) + kh.octets(0, 2)
    return bytes([iei]) + kh.octets(len(content), 2) + content


# ------------------------------------------------------------------------------
def i_message(kms, sender, sender_keys, recipient, key, csb_id, ntp, parameters_iei=0x79):
    """A MIKEY-SAKKE I_MESSAGE as TS 33.180 annex E.1.2 and RFC 6509 lay it out (the server's create_mikey order)."""
    rand = secrets.token_bytes(16)
    out = bytes([1, 26, 5, 1]) + kh.octets(csb_id, 4) + bytes([0, 1])
    out += bytes([11, 0]) + kh.octets(ntp & 0xFFFFFFFF, 4) + bytes(4)
    out += bytes([14, len(rand)]) + rand

    def idr(nxt, role, text):
        return bytes([nxt, role, 1]) + kh.octets(len(text), 2) + text.encode()

    out += idr(14, 1, sender) + idr(14, 2, recipient) + idr(14, 6, kms.uri) + idr(26, 7, kms.uri)
    encapsulated = kms.encapsulate(recipient, ntp, key)
    out += bytes([21, 1, 2]) + kh.octets(len(encapsulated), 2) + encapsulated
    unix = ntp - NTP_EPOCH
    sealed = seal_payload(key, csb_id, key_parameters(csb_id >> 28, unix, iei=parameters_iei), unix)
    out += bytes([4, 7]) + kh.octets(len(sealed), 2) + sealed
    out += struct.pack('!H', 0x2081)
    return out + kms.sign(sender, ntp, sender_keys, out)


# ------------------------------------------------------------------------------
class Csk:
    """A CSK the crafted UA uploads (TS 33.180 clause 9.2.1.3): the key, its CSK-ID, the user, the I_MESSAGE (base64)."""

    def __init__(self, kms, user, server, keys=None):
        ntp = int(time.time()) + NTP_EPOCH
        self.user, self.server = user, server
        self.key = secrets.token_bytes(16)
        self.csb_id = (2 << 28) | (secrets.randbits(28) or 1)
        self.keys = keys or kms.issue(user, ntp)
        self.raw = i_message(kms, user, self.keys, server, self.key, self.csb_id, ntp)
        self.upload = base64.b64encode(self.raw).decode()

    def xpk(self):
        """The confidentiality key of TS 33.180 annex F.1.4 (FC 0x51, P0 the user's MCVideo ID, P1 the CSK-ID)."""
        return kh.kdf(self.key, 0x51, self.user.encode(), kh.octets(self.csb_id, 4))[-16:]

    def key_name(self):
        return base64.b64encode(kh.octets(self.csb_id, 4)).decode()

    def encrypted_data(self, content, key_name=None):
        """<xenc:EncryptedData> of an element's content (TS 24.281 clause 6.6.2.3.3) under this CSK."""
        iv = secrets.token_bytes(12)
        value = base64.b64encode(iv + AESGCM(self.xpk()).encrypt(iv, content.encode(), b'')).decode()
        return ('<xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#" '
                'Type="http://www.w3.org/2001/04/xmlenc#Content">'
                f'<xenc:EncryptionMethod Algorithm="{GCM}"/>'
                '<ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">'
                f'<ds:KeyName>{key_name or self.key_name()}</ds:KeyName></ds:KeyInfo>'
                f'<xenc:CipherData><xenc:CipherValue>{value}</xenc:CipherValue></xenc:CipherData>'
                '</xenc:EncryptedData>')

    def open_xml(self, text):
        """(clear text, [(element, key name, opened)]): every EncryptedData of a body replaced by its content when it
        opens under this CSK (wrong key name or tag: left as it is, opened False)."""
        found = []

        def opened(match):
            element = match.group(0)
            name = re.search(r'<(?:\w+:)?KeyName>([^<]+)<', element)
            value = re.search(r'<(?:\w+:)?CipherValue>([^<]+)<', element)
            plain = None
            if value:
                sealed = base64.b64decode(value.group(1))
                plain = kh.gcm_open(self.xpk(), sealed[:12], sealed[12:], b'')
            found.append((element[:60], name.group(1) if name else None, plain is not None))
            return plain.decode() if plain is not None else element

        clear = re.sub(r'<(?:\w+:)?EncryptedData\b.*?</(?:\w+:)?EncryptedData>', opened, text, flags=re.S)
        return clear, found


# ------------------------------------------------------------------------------
def lab_kms(lab):
    """The lab's Kms when the lab is the protected variant (its MCVideo server protects XML content), else None;
    kept on the Lab object. The lab's service (Lab.service): mcvideo-server.json, or mcptt-server.json of an MCPTT
    lab (the same keys: CSK upload to the MCPTT server's PSI, TS 33.180 clause 9.2.1.3; TS 24.379 clause 6.6.2)."""
    if not hasattr(lab, '_mcv_kms'):
        service = getattr(lab, 'service', 'mcvideo')
        server = json.loads((lab.directory / f'generated/{service}-server.json').read_text())
        security = server.get('security') or {}
        lab._mcv_kms = Kms(authority_text(lab)) if security.get('confidentiality_protection') else None
        lab._mcv_service = server[service]['service_uri']
    return lab._mcv_kms


# ------------------------------------------------------------------------------
def csk_for(lab, user):
    """A fresh CSK of a probe user (its MCVideo ID; MCPTT lab: its MCPTT ID) for the lab's server."""
    kms = lab_kms(lab)
    user_id = lab.user_id(user) if hasattr(lab, 'user_id') else lab.mcvideo_id(user)
    return Csk(kms, user_id, lab._mcv_service)


# ------------------------------------------------------------------------------
def server_command(lab, text):
    """An operator command to the MCVideo server (its control FIFO, e.g. 'csk-download <MCVideo ID>'); on an MCPTT
    lab to the MCPTT server."""
    server = f"{getattr(lab, 'service', 'mcvideo')}-server"
    return subprocess.run(lab.cli + ['exec', '-T', server, f'openmcx-{server}', '--config',
                                     f'/config/{server}.json', '--command', text],
                          capture_output=True, text=True, timeout=20)


# ------------------------------------------------------------------------------
def self_test():
    """Encapsulation and signature against key_holder's decapsulation and verification, with a fresh authority."""
    import tempfile
    z = secrets.randbelow(kh.SAKKE_Q - 2) + 1
    zp = kh.times(z, (kh.BASE_X, kh.BASE_Y), kh.SAKKE_P)
    ksak = secrets.randbelow(kh.EC_Q - 2) + 1
    kpak = kh.times(ksak, kh.EC_G, kh.EC_P)
    stored = dict(authentication_secret=kh.octets(ksak, 32).hex(), encryption_secret=kh.octets(z, 128).hex(),
                  public_parameters=dict(authentication_key=(b'\4' + kh.octets(kpak[0], 32) + kh.octets(kpak[1], 32)).hex(),
                                         encryption_key=(b'\4' + kh.octets(zp[0], 128) + kh.octets(zp[1], 128)).hex(),
                                         period=dict(kms_uri='https://kms:8443', seconds=2592000, offset=0)))
    kms = Kms(json.dumps(stored))
    csk = Csk(kms, 'sip:probe-a.mcvideo@mcx.test', 'sip:mcvideo@mcx.test')
    import mikey_wire
    with tempfile.TemporaryDirectory() as directory:
        opened = kms.holder(directory).open(csk.raw, mikey_wire.decode(csk.raw))
    assert opened['key'] == csk.key, 'SAKKE'
    assert opened['signed'], 'ECCSI'
    assert opened['parameters'] and opened['parameters']['type'] == 2, opened['parameters']
    clear, found = csk.open_xml('<a type="Encrypted">' + csk.encrypted_data('<b>x</b>') + '</a>')
    assert clear == '<a type="Encrypted"><b>x</b></a>' and found[0][2], clear
    print('mcv_keys self test passed')


if __name__ == '__main__':
    self_test()
