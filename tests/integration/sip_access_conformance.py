#!/usr/bin/env python3
#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""SIP core access of the IMS AKA clients against TS 33.180 clause 6.2, from a capture at the P-CSCF.

usage: sip_access_conformance.py --capture <pcap> --sip-db <sip-db.sql> --pcscf <address> --verdicts <results>/sec-<yyyymmdd-hhmmss>
           [--client-dut <name>] [--client-prefix <prefix>]

The capture holds the registration of one or more IMS AKA clients and the signalling after it. With the subscriber keys
of the SIP database (K, OPc, AMF), and nothing else, the authentication of TS 33.203 clause 6.1 is made again: the
network's AUTN, the UE's response, CK and IK; from these the ESP keys of annex I, with which every ESP packet between the
UE and the P-CSCF must open. Written from the texts, sharing no code with the servers or the clients: MILENAGE (TS 35.206,
checked with test set 1 of TS 35.208), the digests of RFC 3310 and RFC 4169 and ESP (RFC 4303, RFC 4106). Verdicts of the
P-CSCF and SIP core go to <verdicts>, those of the clients to the same with the prefix "secc-".

Specifications: TS 33.180 V19.4.0, TS 33.203 V19.1.0 (Rel-19); TS 35.206; RFC 3310, RFC 4169, RFC 4106.
"""

import argparse
import base64
import hashlib
import hmac
import re
import sys
from collections import Counter
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

sys.path.insert(0, str(Path(__file__).resolve().parent))
import capture  # noqa: E402
from mikey_conformance import names  # noqa: E402
from verdicts import Verdicts  # noqa: E402

CASES = {'SEC.S1': 'IMS AKA authentication for SIP core access', 'SEC.S2': 'Protection of SIP-1 (Gm interface)'}


# ------------------------------------------------------------------------------
def xor(a, b):
    """The exclusive or of two octet strings of one length."""
    return bytes(x ^ y for x, y in zip(a, b, strict=True))


# ------------------------------------------------------------------------------
def milenage(k, opc, rand, sqn, amf):
    """TS 35.206 clause 4.1: MAC-A, RES, CK, IK and AK. sqn None: MAC-A is not made."""
    aes = lambda block: (lambda e: e.update(block) + e.finalize())(Cipher(algorithms.AES(k), modes.ECB()).encryptor())  # noqa: E731
    temp = aes(xor(rand, opc))

    def out(rotate, constant, value=temp):
        block = xor(value, opc)
        turned = block[rotate // 8 :] + block[: rotate // 8]
        return xor(aes(xor(turned, bytes(15) + bytes([constant]))), opc)

    two, three, four = out(0, 1), out(32, 2), out(64, 4)
    mac = None
    if sqn is not None:
        block = xor((sqn + amf) * 2, opc)
        turned = block[8:] + block[:8]
        mac = xor(aes(xor(temp, turned)), opc)[:8]
    return mac, two[8:], three, four, two[:6]


# ------------------------------------------------------------------------------
def self_test():
    """TS 35.208 clause 4.3, test set 1."""
    h = bytes.fromhex
    got = milenage(h('465b5ce8b199b49faa5f0a2ee238a6bc'), h('cd63cb71954a9f4e48a5994e37a02baf'),
                   h('23553cbe9637a89d218ae64dae47bf35'), h('ff9bb4d0b607'), h('b9b9'))  # fmt: skip
    want = ('4a9ffac354dfafb3', 'a54211d5e3ba50bf', 'b40ba9a3c58b2a05bbf0d987b21bf8cb',
            'f769bcd751044604127672711c6d3441', 'aa689c648370')  # fmt: skip
    assert got == tuple(map(h, want)), 'MILENAGE does not give test set 1 of TS 35.208'


# ------------------------------------------------------------------------------
def subscribers(path):
    """The IMS AKA subscriptions of the SIP database: IMPI -> (K, OPc, AMF)."""
    row = re.compile(r"VALUES \('([^']+)'.*?'aka',UNHEX\('(\w+)'\),UNHEX\('(\w+)'\),UNHEX\('(\w+)'\)")
    return {m[1]: tuple(map(bytes.fromhex, m.groups()[1:])) for m in row.finditer(Path(path).read_text())}


# ------------------------------------------------------------------------------
def packets(path):
    """The IPv4 packets of a classic pcap (Ethernet): (number, source, destination, protocol, payload)."""
    data = Path(path).read_bytes()
    assert data[:4] in (b'\xd4\xc3\xb2\xa1', b'\x4d\x3c\xb2\xa1'), f'{path} is not a little-endian pcap file'
    offset, number = 24, 0
    while offset + 16 <= len(data):
        length = int.from_bytes(data[offset + 8 : offset + 12], 'little')
        frame = data[offset + 16 : offset + 16 + length]
        offset, number = offset + 16 + length, number + 1
        if len(frame) < 34 or frame[12:14] != b'\x08\x00':
            continue
        ip = frame[14:]
        address = lambda b: '.'.join(map(str, b))  # noqa: E731
        yield number, address(ip[12:16]), address(ip[16:20]), ip[9], ip[(ip[0] & 15) * 4 : int.from_bytes(ip[2:4], 'big')]


# ------------------------------------------------------------------------------
class Flows:
    """SIP messages out of TCP segments and UDP datagrams, in order of capture of their connection."""

    def __init__(self):
        self.tcp, self.udp = {}, []

    def add(self, number, src, dst, protocol, body):
        ports = (int.from_bytes(body[:2], 'big'), int.from_bytes(body[2:4], 'big'))
        if protocol == 17:
            if body[8:].strip():
                self.udp.append((number, src, dst, *ports, body[8:].decode('utf-8', 'surrogateescape')))
        elif protocol == 6 and body[(body[12] >> 4) * 4 :]:
            segment = (int.from_bytes(body[4:8], 'big'), body[(body[12] >> 4) * 4 :])
            self.tcp.setdefault((src, dst, *ports), []).append((number, segment))

    def messages(self):
        """(number, source, destination, source port, destination port, message), sorted by number."""
        found = list(self.udp)
        for (src, dst, sport, dport), segments in self.tcp.items():
            text = capture.stream([s for _, s in segments]).decode('utf-8', 'surrogateescape')
            number = segments[0][0]
            for n, message in enumerate(capture.split(text)):
                found.append((number + n / 1000, src, dst, sport, dport, message))
        return sorted(found, key=lambda m: m[0])


# ------------------------------------------------------------------------------
def headers(message, name):
    """The values of a SIP header field."""
    return re.findall(rf'(?im)^{name}[ \t]*:[ \t]*(.*?)\r?$', message.split('\r\n\r\n')[0])


# ------------------------------------------------------------------------------
def parameters(value):
    """The name=value parameters of a Digest or security mechanism value."""
    return {n.lower(): q or v for n, q, v in re.findall(r'([\w-]+)\s*=\s*(?:"([^"]*)"|([^\s;,"]+))', value)}


# ------------------------------------------------------------------------------
def challenge_vector(nonce, keys):
    """RAND and AUTN of a nonce (RFC 3310 section 3.2) against the subscriber's keys: RES, CK, IK, and whether the MAC is right."""
    raw = base64.b64decode(nonce)
    rand, autn = raw[:16], raw[16:32]
    k, opc, amf = keys
    ak = milenage(k, opc, rand, None, amf)[4]
    sqn = xor(autn[:6], ak)
    mac, res, ck, ik, _ = milenage(k, opc, rand, sqn, autn[6:8])
    return dict(res=res, ck=ck, ik=ik, sqn=int.from_bytes(sqn, 'big'), right=mac == autn[8:16])


# ------------------------------------------------------------------------------
def expected_response(p, vector, method='REGISTER'):
    """The digest response for the credentials [p]: AKAv1-MD5 (RFC 3310 section 3.3), AKAv2-SHA-256 (RFC 4169 section 3)."""
    if p['algorithm'].lower() == 'akav1-md5':
        digest, password = hashlib.md5, vector['res']
    else:
        digest = hashlib.sha256
        secret = vector['res'] + vector['ik'] + vector['ck']
        password = base64.b64encode(hmac.new(secret, b'http-digest-akav2-password', hashlib.sha256).digest())
    h = lambda data: digest(data).hexdigest()  # noqa: E731
    one = h(f'{p["username"]}:{p["realm"]}:'.encode() + password)
    two = h(f'{method}:{p["uri"]}'.encode())
    return h(':'.join((one, p['nonce'], p['nc'], p['cnonce'], p['qop'], two)).encode())


# ------------------------------------------------------------------------------
def associations(ue, pcscf, client, server, vector):
    """The four SAs of TS 33.203 clause 7.1 with aes-gcm(-us) and the keys of annex I: (src, dst, SPI) -> (key, salt, ports)."""
    algorithm = server['ealg'].lower()
    if algorithm not in ('aes-gcm', 'aes-gcm-us'):
        return {}
    label = b'AES_GCM_SALT'
    derived = hmac.new(vector['ck'] + vector['ik'], b'\x59' + label + len(label).to_bytes(2, 'big'), hashlib.sha256).digest()

    def salt(direction, role):
        return derived[-4:-1] + bytes([derived[-1] ^ (direction | role << 1 if algorithm.endswith('us') else 0)])

    c, s = ({n: int(d[n]) for n in ('spi-c', 'spi-s', 'port-c', 'port-s')} for d in (client, server))
    up, down = (ue, pcscf), (pcscf, ue)
    return {
        (*up, s['spi-s']): (vector['ck'], salt(0, 0), (c['port-c'], s['port-s'])),
        (*up, s['spi-c']): (vector['ck'], salt(0, 1), (c['port-s'], s['port-c'])),
        (*down, c['spi-s']): (vector['ck'], salt(1, 0), (s['port-c'], c['port-s'])),
        (*down, c['spi-c']): (vector['ck'], salt(1, 1), (s['port-s'], c['port-c'])),
    }


# ------------------------------------------------------------------------------
def open_esp(body, sa):
    """RFC 4303 and RFC 4106: the protocol and payload an ESP packet carries. Raises InvalidTag."""
    plain = AESGCM(sa[0]).decrypt(sa[1] + body[8:16], body[16:], body[:8])
    return plain[-1], plain[: len(plain) - 2 - plain[-2]]


# ------------------------------------------------------------------------------
def analyse(path, pcscf, keys):
    """The registrations of the capture and its packets between UEs and the P-CSCF."""
    clear, esp, protected = Flows(), [], Flows()
    for packet in packets(path):
        number, src, dst, protocol, body = packet
        if pcscf not in (src, dst):
            continue
        if protocol == 50:
            esp.append(packet)
        elif protocol in (6, 17):
            clear.add(*packet)
    asked, registrations, sas = {}, [], {}
    for number, src, dst, _, _, message in clear.messages():
        call = (headers(message, 'Call-ID') or [''])[0]
        if message.startswith('REGISTER') and dst == pcscf and headers(message, 'Security-Client'):
            offers = [parameters(v) for line in headers(message, 'Security-Client') for v in re.split(r',(?=\s*ipsec)', line)]
            who = parameters((headers(message, 'Authorization') or [''])[0]).get('username')
            asked[(src, call)] = (who, offers)
        elif message.startswith('SIP/2.0 401') and src == pcscf and (dst, call) in asked:
            who, offers = asked[(dst, call)]
            if who not in keys:
                continue
            challenges = [parameters(v) for v in headers(message, 'WWW-Authenticate')]
            lists = [parameters(v) for line in headers(message, 'Security-Server') for v in re.split(r',(?=\s*ipsec)', line)]
            vector = challenge_vector(challenges[0]['nonce'], keys[who])
            made = {}
            # The UE selects the first combination of the P-CSCF's list that it offered (RFC 3329 section 2.3.1).
            both = [(s, c) for s in sorted(lists, key=lambda v: -float(v.get('q', 1))) for c in offers
                    if (s.get('alg'), s.get('ealg')) == (c.get('alg'), c.get('ealg'))]
            if both:
                made = associations(dst, pcscf, both[0][1], both[0][0], vector)
            sas |= made
            registrations.append(dict(number=number, ue=dst, impi=who, challenges=challenges, vector=vector, text=message,
                                      selected=both[0][0] if both else None, sas=made))  # fmt: skip
    rows = []
    for number, src, dst, _, body in esp:
        sa = sas.get((src, dst, int.from_bytes(body[:4], 'big')))
        row = dict(number=number, src=src, dst=dst, known=sa is not None, opened=False)
        if sa:
            try:
                protocol, inner = open_esp(body, sa)
                row |= dict(opened=True, protocol=protocol, sequence=int.from_bytes(body[4:8], 'big'), spi=body[:4],
                            right_ports=(int.from_bytes(inner[:2], 'big'), int.from_bytes(inner[2:4], 'big')) == sa[2])
                protected.add(number, src, dst, protocol, inner)
            except InvalidTag:
                pass
        rows.append(row)
    return registrations, rows, clear.messages(), protected.messages()


# ------------------------------------------------------------------------------
def judge(registrations, rows, clear, protected, outs):
    """The verdicts of both sides."""
    ref = {n: names(n) for n in ('6.2.1/p2', '6.2.1/p2#2', '6.2.1/p3', '6.2.2/p1')}
    both = lambda *a, **k: [out.check(*a, **k) for out in outs.values()]  # noqa: E731
    if not registrations:
        both('SEC.S1', 'registration', 'an IMS AKA registration in the capture', ref['6.2.1/p2'], 'unchecked', note='none found')
        return
    for r in registrations:
        name = f'{r["impi"]}, challenge at packet {int(r["number"])}'
        algorithms_ = [c.get('algorithm') for c in r['challenges']]
        v = r['vector']
        outs['server'].check('SEC.S1', 'challenge', f'{name}: AKAv2-SHA-256 offered first, then AKAv1-MD5 (TS 33.203 6.1.1)',
                             ref['6.2.1/p2'], algorithms_ == ['AKAv2-SHA-256', 'AKAv1-MD5'], 'both', algorithms_)
        outs['server'].check('SEC.S1', 'challenge', f'{name}: the network authenticates itself: AUTN is right under K and OPc',
                             ref['6.2.1/p2'], v['right'], 'MAC = XMAC', v['right'])
        outs['server'].check('SEC.S1', 'challenge', f'{name}: the vector is made of the keys in the SIP database',
                             ref['6.2.1/p3'], v['right'], 'MAC = XMAC with K, OPc of the database', v['right'])
        outs['server'].check('SEC.S1', 'challenge', f'{name}: CK and IK do not reach the UE',
                             ref['6.2.1/p2'], not re.search(r'\b[ci]k="', r['text']), 'absent', 'absent' if not re.search(r'\b[ci]k="', r['text']) else 'present')
        answers = [(n, parameters(headers(m, 'Authorization')[0])) for n, src, _, _, _, m in protected
                   if src == r['ue'] and m.startswith('REGISTER') and headers(m, 'Authorization')
                   and parameters(headers(m, 'Authorization')[0]).get('nonce') == r['challenges'][0]['nonce']]
        if not answers:
            plain = [m for _, src, _, _, _, m in clear if src == r['ue'] and r['challenges'][0]['nonce'] in m and m.startswith('REGISTER')]
            outs['client'].check('SEC.S1', 'response', f'{name}: the answer is sent over the security associations', ref['6.2.1/p2'],
                                 'fail' if plain else 'unchecked', 'protected REGISTER', 'in the clear' if plain else 'none in the capture')
            continue
        _, p = answers[0]
        for number in ('6.2.1/p2', '6.2.1/p2#2'):
            outs['client'].check('SEC.S1', 'response', f'{name}: the response is the one of the subscriber keys ({p["algorithm"]})', ref[number],
                                 p['response'] == expected_response(p, v), expected_response(p, v)[:16], p['response'][:16])
        outs['client'].check('SEC.S1', 'response', f'{name}: the first algorithm offered is answered', ref['6.2.1/p2'],
                             p['algorithm'] == algorithms_[0], algorithms_[0], p['algorithm'])
        good = [m for _, _, dst, _, _, m in protected if dst == r['ue'] and m.startswith('SIP/2.0 200') and 'REGISTER' in (headers(m, 'CSeq') or [''])[0]]
        for number in ('6.2.1/p2', '6.2.1/p2#2'):
            outs['server'].check('SEC.S1', 'response', f'{name}: registered after the right response', ref[number], bool(good), '200 (OK)', len(good))
    numbers = [r['vector']['sqn'] for r in registrations]
    by = {i: [r['vector']['sqn'] for r in registrations if r['impi'] == i] for i in {r['impi'] for r in registrations}}
    outs['server'].check('SEC.S1', 'challenge', 'no authentication vector is used twice (TS 33.203 6.1.1)', ref['6.2.1/p2'],
                         all(len(set(v)) == len(v) for v in by.values()), 'distinct SQN', len(set(numbers)))
    ues = {r['ue'] for r in registrations}
    for side, sender in (('client', lambda row: row['src'] in ues), ('server', lambda row: row['dst'] in ues)):
        out = outs[side]
        mine = [row for row in rows if sender(row)]
        known = [row for row in mine if row['known']]
        out.check('SEC.S2', 'ESP', 'every ESP packet of the associations opens with the keys of TS 33.203 annex I (confidentiality and integrity)',
                  ref['6.2.2/p1'], bool(known) and all(row['opened'] for row in known), f'all of {len(known)}', sum(row['opened'] for row in known),
                  note=f'{len(mine) - len(known)} ESP packets of associations set up before the capture are not judged')
        opened = [row for row in known if row['opened']]
        out.check('SEC.S2', 'ESP', 'each association carries the ports agreed for it (TS 33.203 7.1)', ref['6.2.2/p1'],
                  all(row['right_ports'] for row in opened), 'all', sum(row['right_ports'] for row in opened))
        repeated = Counter((row['spi'], row['sequence']) for row in opened)
        out.check('SEC.S2', 'ESP', 'no sequence number is sent twice (anti-replay, TS 33.203 6.3)', ref['6.2.2/p1'],
                  max(repeated.values(), default=0) == 1, 'distinct', f'{len(repeated)} of {len(opened)}')
        out.check('SEC.S2', 'ESP', 'no dummy packets (TS 33.203 6.2)', ref['6.2.2/p1'], all(row['protocol'] != 59 for row in opened), 'none',
                  sum(row['protocol'] == 59 for row in opened))
        # Only the first REGISTER and its challenge may go in the clear (TS 33.203 clause 7.2, SM1 and SM6).
        wrong = []
        for number, src, dst, _, _, m in clear:
            if (src if side == 'client' else dst) not in ues:
                continue
            first = m.split('\r\n')[0]
            start = m.startswith('REGISTER') and not parameters((headers(m, 'Authorization') or [''])[0]).get('response')
            answer = m.startswith(('SIP/2.0 401', 'SIP/2.0 100', 'SIP/2.0 421')) and 'REGISTER' in (headers(m, 'CSeq') or [''])[0]
            if not start and not answer:
                wrong.append(first)
        sip = [m for _, src, dst, _, _, m in protected if (src if side == 'client' else dst) in ues]
        out.check('SEC.S2', 'signalling', 'all SIP but the first REGISTER and its challenge goes inside ESP', ref['6.2.2/p1'],
                  bool(sip) and not wrong, f'0 in the clear, {len(sip)} protected', wrong[:3] or 0)
        print(side, 'protected SIP:', dict(Counter(m.split(' ')[0] if not m.startswith('SIP/') else m[8:11] for m in sip)))


# ------------------------------------------------------------------------------
def main():
    """Judge the capture and write the verdicts of both sides."""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--capture', type=Path, required=True)
    parser.add_argument('--sip-db', type=Path, required=True)
    parser.add_argument('--pcscf', required=True)
    parser.add_argument('--verdicts', type=Path, required=True)
    parser.add_argument('--client-dut', default='openmcs-client (Linux)')
    parser.add_argument('--client-prefix', default='secc', help='of the directory of the client verdicts (Android: seca)')
    args = parser.parse_args()
    self_test()
    run = args.verdicts.name.split('-', 1)[1]
    outs = {
        'server': Verdicts(args.verdicts.parent / f'sec-{run}', f'sec-{run}', 'openmcs-server'),
        'client': Verdicts(args.verdicts.parent / f'{args.client_prefix}-{run}', f'{args.client_prefix}-{run}', args.client_dut, 'Client'),
    }
    registrations, rows, clear, protected = analyse(args.capture, args.pcscf, subscribers(args.sip_db))
    for r in registrations:
        s = r['selected'] or {}
        print(f'{r["impi"]} at {r["ue"]}: {s.get("alg")}/{s.get("ealg")}, SQN {r["vector"]["sqn"]}, {len(r["sas"])} associations')
    judge(registrations, rows, clear, protected, outs)
    for side, out in outs.items():
        print(side, out.write(CASES), out.directory)
    return any(c['result'] == 'fail' for out in outs.values() for s in out.cases.values() for cs in s.values() for c in cs)


if __name__ == '__main__':
    sys.exit(main())
