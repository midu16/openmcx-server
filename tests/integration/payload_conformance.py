#!/usr/bin/env python3
#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""XML protection and MCData payloads in the SIP of lab captures against TS 33.180 clauses 8.5 and 9.3, everything opened.

usage: payload_conformance.py --captures <directory> --kms-state <directory> --verdicts <results>/sec-<yyyymmdd-hhmmss>

Inputs and outputs as for call_conformance.py; the Signalling Protection Keys between servers are read from the lab's
generated configuration. Every EncryptedData, encrypted URI, XML signature and protected or authenticated MCData payload
must open or verify under the key that it names (key_holder.py, no code of the servers or the client). What names a key
that no capture of the lab has (a GMK comes from the GMS over HTTPS; a PCK whose message the scenario damages, DP-05 of
mcdata_protected_scenario.py) is counted as 'no key' and not judged. The message whose signature the scenario alters
(DA-02, its text starts with "forged") must fail.

Specifications: TS 33.180 V19.4.0 (Rel-19) clauses 8.2 to 8.5, 9.3 and 9.5, annex F; TS 24.282 V19.7.0 (Rel-19) clause 15.
"""

import argparse
import base64
import hashlib
import hmac
import html
import multiprocessing
import re
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import key_holder  # noqa: E402
import protected_calls  # noqa: E402
from mikey_conformance import names  # noqa: E402
from verdicts import Verdicts  # noqa: E402

CASES = {'SEC.X1': 'XML content encryption', 'SEC.X2': 'XML URI attribute encryption', 'SEC.X3': 'XML signatures',
         'SEC.D1': 'Protected MCData payloads', 'SEC.D2': 'Authenticated MCData payloads'}  # fmt: skip
number = key_holder.number
protection_keys, derived = protected_calls.protection_keys, protected_calls.derived
# A signalling payload is for the server, a data payload for the other client or the group.
SIGNALLING, DATA = 'mcdata-signalling', 'mcdata-payload'


# ------------------------------------------------------------------------------
def parts(text):
    """(content type, Content-ID, octets) of every body of a SIP message."""
    head, _, body = text.partition('\r\n\r\n')
    kind = re.search(r'(?im)^(?:content-type|c)[ \t]*:[ \t]*([^\r\n]+)', head)
    if not kind or not body:
        return
    boundary = re.search(r'(?i)boundary="?([^";\s]+)', kind.group(1))
    if not boundary:
        yield kind.group(1).split(';')[0].strip().lower(), None, body.encode('utf-8', 'surrogateescape')
        return
    for piece in body.split('--' + boundary.group(1))[1:-1]:
        part_head, _, content = piece.removeprefix('\r\n').partition('\r\n\r\n')
        part_kind = re.search(r'(?im)^content-type[ \t]*:[ \t]*([^;\r\n]+)', part_head)
        content_id = re.search(r'(?im)^content-id[ \t]*:[ \t]*<([^>]+)>', part_head)
        yield part_kind.group(1).strip().lower() if part_kind else '', content_id and content_id.group(1), content.removesuffix('\r\n').encode('utf-8', 'surrogateescape')


# ------------------------------------------------------------------------------
def canonical(tag_text):
    """SignedInfo in Exclusive C14N: its prefix declared on it, empty elements as two tags (no other case occurs)."""
    prefix = re.match(r'<(?:(\w+):)?SignedInfo', tag_text).group(1)
    space = f' xmlns{":" + prefix if prefix else ""}="http://www.w3.org/2000/09/xmldsig#"'
    text = re.sub(r'<([\w:]+)((?: [^<>]*?)?)\s*/>', r'<\1\2></\1>', tag_text)
    return re.sub(r'^<([\w:]+)[^>]*>', lambda m: f'<{m.group(1)}{space}>', text).encode()


# ------------------------------------------------------------------------------
def xml_findings(message, keys):
    """The findings of one SIP message's XML bodies: (check, key kind, passed, detail)."""
    bodies = list(parts(message))
    xml = [(kind, content_id, data) for kind, content_id, data in bodies if re.search(r'[+/]xml$', kind)]
    for kind, _, data in xml:
        text = data.decode('utf-8', 'replace')
        for element in re.findall(r'<(?:\w+:)?EncryptedData\b.*?</(?:\w+:)?EncryptedData>', text, re.S):
            value = re.search(r'<(?:\w+:)?CipherData>\s*<(?:\w+:)?CipherValue>([^<]+)<', element)
            name = re.search(r'<(?:\w+:)?KeyName>([^<]+)<', element)
            algorithm = 'http://www.w3.org/2009/xmlenc11#aes128-gcm' in element
            key_id = number(base64.b64decode(name.group(1))) if name else None
            sealed, plain, used = base64.b64decode(value.group(1)) if value else b'', None, None
            for entry in keys.get(key_id, []):
                plain = key_holder.gcm_open(derived(entry, key_id, 0x51), sealed[:12], sealed[12:], b'')
                if plain is not None:
                    used = entry[0]
                    break
            if key_id is not None and key_id not in keys:
                yield 'no key', None, True, ('content', hex(key_id))
                continue
            yield 'content', used, bool(value) and algorithm and plain is not None, (kind, hex(key_id or 0), sealed[:12].hex(), hashlib.sha256(sealed[12:]).hexdigest()[:16])
        for uri in re.findall(r'"(sip:[^"]*;alg=[^"]*)"', text):
            uri = html.unescape(uri)
            found = re.fullmatch(r'sip:([^;]+);iv=([^;]+);key-id=([^;]+);alg=128-aes-gcm@(\S+)', uri)
            used = plain = None
            if found:
                cipher, iv, key_id = (base64.b64decode(v) for v in found.groups()[:3])
                if number(key_id) not in keys:
                    yield 'no key', None, True, ('uri', hex(number(key_id)))
                    continue
                for entry in keys.get(number(key_id), []):
                    plain = key_holder.gcm_open(derived(entry, number(key_id), 0x51), iv, cipher, b'')
                    if plain is not None:
                        used = entry[0]
                        break
                yield 'uri', used, plain is not None and len(iv) == 12 and plain.startswith(b'sip:'), (kind, found.group(4), iv.hex(), hashlib.sha256(cipher).hexdigest()[:16])
            else:
                yield 'uri', None, False, (kind, uri[:80])
    signed = [data.decode('utf-8', 'replace') for kind, _, data in bodies if '<ds:Signature' in data.decode('utf-8', 'replace')[:400]]
    for text in signed:
        covered = set()
        for element in re.findall(r'<(?:\w+:)?Signature [^>]*>.*?</(?:\w+:)?Signature>', text, re.S):
            info = re.search(r'<(?:\w+:)?SignedInfo\b.*?</(?:\w+:)?SignedInfo>', element, re.S).group(0)
            target = re.search(r'URI="cid:([^"]+)"', info)
            digest, value, name = (re.search(rf'<(?:\w+:)?{n}>([^<]+)<', element) for n in ('DigestValue', 'SignatureValue', 'KeyName'))
            key_id = number(base64.b64decode(name.group(1))) if name else None
            target = target and re.sub('%([0-9A-Fa-f]{2})', lambda m: chr(int(m.group(1), 16)), target.group(1))
            body = next((data for _, content_id, data in bodies if target and content_id == target), None)
            same = body is not None and base64.b64encode(hashlib.sha256(body).digest()).decode() == digest.group(1)
            used = next((e[0] for e in keys.get(key_id, []) if value and hmac.compare_digest(
                hmac.new(derived(e, key_id, 0x52), canonical(info), 'sha256').digest(), base64.b64decode(value.group(1)))), None)  # fmt: skip
            covered.add(target)
            if key_id is not None and key_id not in keys:
                yield 'no key', None, True, ('signature', hex(key_id))
                continue
            methods = 'xmldsig-more#hmac-sha256' in info and 'xmlenc#sha256' in info
            yield 'signature', used, same and bool(used) and methods, (hex(key_id or 0), 'digest' if not same else '', 'mac' if not used else '')
        rest = [kind for kind, content_id, data in xml if '<ds:Signature' not in data.decode('utf-8', 'replace')[:400] and content_id not in covered]
        yield 'every body signed', None, not rest, rest


# ------------------------------------------------------------------------------
def authenticated(data, uris, kms):
    """(protected inside, passed, detail) of an MCData Authenticated Payload (table 8.5.5-1)."""
    size = number(data[2:4])
    original, at = data[4 : 4 + size], 4 + size
    algorithm, size = data[at], number(data[at + 2 : at + 4])
    signing, at = data[at + 4 : at + 4 + size], at + 4 + size
    end, size = at + 3, number(data[at + 1 : at + 3])
    signature = data[end : end + size]
    uid = signing[2 : 2 + signing[1]]
    place = signing[2 + signing[1] :]
    kms_uri = place[2 : 2 + place[1]].decode('utf-8', 'replace')
    verified = len(signature) == 129 and kms.signed_by(data[:end], signature, uid)
    when = number(original[1:6]) + 2208988800
    signer = next((u for u in uris if uid in (key_holder.uid(u, kms_uri, when, *kms.period), base64.b64encode(key_holder.uid(u, kms_uri, when, *kms.period)))), None)
    whole = end + size == len(data) and 4 + signing[1] + place[1] == len(signing)
    return original, dict(verified=verified, signer=signer, whole=whole, algorithm=algorithm, kms=kms_uri, uid=len(uid))


# ------------------------------------------------------------------------------
def summary(job):
    """One capture's findings: (check, sender, key kind, passed, detail)."""
    path, state, lab = job
    kms = key_holder.Kms(state)
    opened = protected_calls.Opened(path, kms, media=False)
    others = [protected_calls.Opened(p, kms, media=False) for p in lab.rglob('*.pcap') if p != path]
    messages = [h for o in (opened, *others) for group in o.keys.values() for h in group]
    keys, out = protection_keys(messages, lab), []
    uris = {u for h in messages for u in h['uri'].values()}
    seen = set()
    for _, _, _, text in opened.sip:
        via = re.findall(r'(?im)^(?:via|v)\s*:\s*SIP/2\.0/\w+\s+([\w.-]+)', text)
        request = not text.startswith('SIP/2.0')
        sender = 'client' if via and via[-1].startswith('client') == request else 'server'
        body = text.partition('\r\n\r\n')[2]
        if not body or (sender, body) in seen:
            continue  # the same message on its next hop
        seen.add((sender, body))
        found = list(xml_findings(text, keys))
        if any(used == 'SPK' for _, used, _, _ in found):
            sender = 'server'  # a server's answer to a server
        out += [(check, sender, used, passed, detail) for check, used, passed, detail in found]
        xml_keys = {detail[1] for check, used, _, detail in found if check == 'content' and used}
        asked = re.search(r'<request-type>([^<]+)<', protected_calls.clear_xml(text, keys))
        for kind, _, data in parts(text):
            kind = kind.removeprefix('application/vnd.3gpp.')
            if kind not in (SIGNALLING, DATA) or not data:
                continue
            if data[0] & 0x80:
                data, found = authenticated(data, uris, kms)
                inner = [key_holder.open_payload(data, e[1])[1] for e in keys.get(number(data[28:32]), [])] if data[0] & 0x40 else [data]
                forged = any(b'forged' in (text or b'') for text in inner)
                out.append(('forged' if forged else 'authenticated', sender, None, all((found['verified'], found['signer'], found['whole'])) != forged, found))
            if not data[0] & 0x40:
                out.append(('clear ' + kind, sender, None, True, hex(data[0])))
                continue
            key_id, used, plain, fields = number(data[28:32]), None, None, {}
            for entry in keys.get(key_id, keys.get(number(data[29:33]), [])):
                fields, plain = key_holder.open_payload(data, entry[1])
                if plain is not None:
                    used = entry[0]
                    break
            if key_id not in keys and number(data[29:33]) not in keys:
                out.append(('no key', sender, None, True, (kind, hex(key_id))))
                continue
            detail = dict(type=hex(data[0]), key_id=hex(key_id), algorithm=(fields or {}).get('algorithm'), plain=plain[:12].hex() if plain else None)
            out.append((kind, sender, used, plain is not None, detail))
            if kind == SIGNALLING and xml_keys:
                out.append(('one key', sender, used, xml_keys == {hex(key_id)}, (sorted(xml_keys), hex(key_id))))
            if kind == DATA and asked:
                out.append(('circumstance', sender, used, used == ('GMK' if 'group' in asked.group(1) else 'PCK'), asked.group(1)))
    return path, out


# ------------------------------------------------------------------------------
def judge(out, side, rows):
    """The checks of what one side sends; rows: (file, check, key kind, passed, detail)."""

    # ------------------------------------------------------------------------------
    def every(case, name, ref, check, test=lambda used, passed, detail: passed, note=''):
        chosen = [r for r in rows if r[1] in check]
        bad = [(r[0], r[2], r[4]) for r in chosen if not test(*r[2:])]
        if chosen:
            shown = bad[:3] or f'{len(chosen)}, keys {dict(Counter(r[2] for r in chosen))}, e.g. {chosen[0][4]}'
            out.check(case, side, name, names(ref) if '/' in ref else ref, not bad, f'all of {len(chosen)}', shown, note)

    every('SEC.X1', 'EncryptedData with CipherData and CipherValue, opened with AES-128-GCM',
          '9.3.4.2/p2 9.3.4.2/p2#2 9.3.4.2/p2#3 9.3.4.2/p3/-3', ('content',))
    every('SEC.X1', 'the key is that of F.1.4: KDF of the XPK with FC 0x51, the user and the XPK-ID, the last 128 bits',
          '9.3.3/p5 F.1.4/p2 F.1.4/p2/-1 F.1.4/p2/-3 F.1.4/p2/-4 F.1.4/p2/-5 F.1.4/p2/-6 F.1.4/p4', ('content', 'uri'))
    own = {'client': ('CSK',), 'server': ('CSK', 'SPK')}[side]
    every('SEC.X1', 'the XPK is the CSK between client and server, named by the CSK-ID', '9.3.3/p2 9.3.3/p2#2', ('content', 'uri', 'signature'), lambda u, p, d: u in own)
    if any(r[2] == 'SPK' and r[1] in ('content', 'uri', 'signature') for r in rows):
        between = [r for r in rows if r[2] == 'SPK' and r[1] in ('content', 'uri', 'signature')]
        out.check('SEC.X1', side, 'the XPK between servers is the configured SPK, named by the SPK-ID', names('9.3.3/p3 9.3.3/p3#2 5.5/p2 5.5/p3'),
                  all(r[3] for r in between) and all(int(r[4][1], 16) >> 28 == 3 for r in between if r[1] == 'content'), 'all', f'{len(between)}, e.g. {between[0][4]}')
    every('SEC.X2', 'the URI is encrypted with AES-128-GCM and a 96-bit IV and put in a new URI', '9.3.4.3/p1 9.3.4.3/p1#2', ('uri',))
    ivs = {}
    for row in rows:
        if row[1] in ('content', 'uri') and row[3]:
            ivs.setdefault((row[0].split('/')[0], row[4][2]), set()).add(row[4][3])
    if ivs:
        twice = [k for k, texts in ivs.items() if len(texts) > 1]
        out.check('SEC.X1', side, 'no IV encrypts two different texts', 'TS 33.180 9.3.4.3', not twice, 'none', twice[:3] or f'{len(ivs)} IVs')
    every('SEC.X3', 'HMAC-SHA256 under the key of F.1.4 (FC 0x52) over each body, hashed with SHA-256',
          '9.3.5/p2 9.3.5/p7/-1 9.3.5/p8/-2 9.3.5/p8/-4 F.1.4/p2/-2', ('signature',))
    every('SEC.X3', 'each XML body has a Content-ID and a signature that refers to it', '9.3.5/p4', ('every body signed',))
    every('SEC.D1', 'a protected payload has the format of table 8.5.4.1-1, the message type bit 7, and opens with AEAD_AES_GCM',
          '8.5.4.1/p1 8.5.4.2/p6 8.5.4.2/p6#2 5.8.1/p6#3', (SIGNALLING, DATA))
    every('SEC.D1', 'the payload key is the KDF of the DPPK with FC 0x53 and the DPPK-ID (F.1.5), the last 128 bits for DP_AES_128_GCM',
          'F.1.5/p1 F.1.5/p1/-1 F.1.5/p1/-2 F.1.5/p1/-3 F.1.5/p3 F.1.5/p4 5.8.1/p6#2', (SIGNALLING, DATA))
    every('SEC.D1', 'the DPPK of signalling is the CSK, the SPK between servers', '8.5.2.1/p1 8.5.2.1/p1#2', (SIGNALLING,), lambda u, p, d: u in own)
    for kind, refs in (('PCK', '8.3/p1 8.3/p6'), ('GMK', '8.4/p1 8.4/p2')):
        some = [r for r in rows if r[1] == DATA and r[2] == kind]
        if some:
            out.check('SEC.D1', side, f'a data payload is protected with the {kind}', names(refs), all(r[3] for r in some), 'all', f'{len(some)}, e.g. {some[0][4]}')
    every('SEC.D1', 'the XML and the signalling payload of one MCData message are under one key: the XPK is the DPPK', '9.5.2/p1', ('one key',))
    if any(r[1] == 'circumstance' and r[2] == 'GMK' for r in rows) and any(r[1] == SIGNALLING for r in rows):
        every('SEC.D1', 'MCData uses the key type that a call uses in the same case: the PCK one to one, the GMK in a group (the CSK or SPK for signalling: above)', '8.2/p1',
              ('circumstance',))
    every('SEC.D2', 'an authenticated payload has the format of table 8.5.5-1 and the message type bit 8', '8.5.5/p1 8.5.1/p1', ('authenticated',), lambda u, p, d: d['whole'])
    every('SEC.D2', 'its ECCSI signature covers everything before the value of the signature element',
          '8.5.5/p4 8.5.5/p4#2 8.5.5/p4#3 8.5.5/p5', ('authenticated',), lambda u, p, d: d['verified'])
    every('SEC.D2', 'the message whose signature the scenario altered does not verify', 'TS 33.180 8.5.5', ('forged',))
    every('SEC.D2', "the Signing Data has the signer's UID and KMS URI", '8.5.5/p6', ('authenticated',), lambda u, p, d: d['signer'] and d['kms'].startswith('http'))


# ------------------------------------------------------------------------------
def main():
    """Judge the captures and write the verdicts of both sides."""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--captures', type=Path, required=True)
    parser.add_argument('--kms-state', type=Path, required=True)
    parser.add_argument('--verdicts', type=Path, required=True)
    args = parser.parse_args()
    jobs = []
    for path in sorted(args.captures.rglob('*.pcap')):
        lab = path.relative_to(args.captures).parts[0]
        state = args.kms_state / f'{lab}.json'
        if state.exists():
            jobs.append((path, state, args.captures / lab))
    rows = []
    with multiprocessing.Pool(8) as pool:
        for path, found in pool.imap_unordered(summary, jobs):
            name = '/'.join((path.relative_to(args.captures).parts[0], path.name))
            rows += [(sender, name, check, used, passed, detail) for check, sender, used, passed, detail in found]
    for key, count in sorted(Counter((r[0], r[2], r[3], r[4]) for r in rows).items(), key=str):
        print(count, *key)
    run = args.verdicts.name.split('-', 1)[1]
    outs = {
        'server': Verdicts(args.verdicts.parent / f'sec-{run}', f'sec-{run}', 'openmcs-server'),
        'client': Verdicts(args.verdicts.parent / f'secc-{run}', f'secc-{run}', 'openmcs-client (Linux)', 'Client'),
    }
    for side, out in outs.items():
        judge(out, side, [r[1:] for r in rows if r[0] == side])
        print(side, out.write(CASES), out.directory)
    return any(c['result'] == 'fail' for out in outs.values() for s in out.cases.values() for _, cs in s.items() for c in cs)


if __name__ == '__main__':
    sys.exit(main())
