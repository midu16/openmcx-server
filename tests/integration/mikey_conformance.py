#!/usr/bin/env python3
#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""The MIKEY-SAKKE messages of lab captures against TS 33.180: header, payloads, identities and key identifiers.

usage: mikey_conformance.py --captures <directory> --verdicts <results>/<prefix>-<yyyymmdd-hhmmss> [--kms-state <directory>]

Reads every *.pcap below the directory and decodes the key messages with mikey_wire.py, which shares no code with the
servers or the client. A check passes when every message of its kind meets it and there is one. What only the holder of
a key can see (the encapsulated key, the key parameters, the signature's identity) is "unchecked", unless --kms-state has
the lab's KMS secrets (<lab>.json, its kms-authority.json): then key_holder.py opens the message. The messages of the
servers go to <verdicts>, those of the client to <verdicts> with the prefix "secc-" in place of "sec-".

Specifications: TS 33.180 V19.4.0 (Rel-19), RFC 3830, RFC 6043, RFC 6507, RFC 6509.
"""

import argparse
import base64
import multiprocessing
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import capture  # noqa: E402
import key_holder  # noqa: E402
import mikey_wire  # noqa: E402
from verdicts import Verdicts  # noqa: E402

NEEDED = [mikey_wire.TS, mikey_wire.RAND, mikey_wire.IDR, mikey_wire.SAKKE, mikey_wire.SIGN]
USER, MDSI, HTTPS = r'sip:[^@]+\.mc(ptt|video|data)@', r'sip:mc(ptt|video|data)@', r'https://'
# kind -> (test case, title, side, purpose tag, IDRi, IDRr, exact names by meaning)
KINDS = {
    'csk-upload': ('SEC.M1', 'CSK upload by the client', 'client', 2, USER, MDSI, dict(
        profile='E.4.1', idr='E.4.1/p4', initiator='5.4/p2 5.4/p2#2 E.4.1/p5', responder='E.4.1/p5#2',
        kms='E.4.1/p5#3', purpose='5.4/p2#3 E.4.1/p2 5.2.2/p4')),
    'pck': ('SEC.M2', 'PCK of a private call', 'client', 1, USER, USER, dict(
        profile='E.3.1', idr='E.3.1/p3', initiator='5.6/p3 5.6/p3#2 E.3.1/p3#2', responder='5.6/p3#3 5.6/p3#4 E.3.1/p3#3',
        kms='E.3.1/p3#4', purpose='5.6/p3#5 E.3.1/p1 7.4.1/p7', scheme='E.3.1/p4#2')),
    'pck-first-to-answer': ('SEC.M3', 'PCK in the answer of a first-to-answer call', 'client', 1, USER, USER, dict(
        profile='E.3.1', initiator='7.2.4.2/p3 7.2.4.2/p3#2', responder='7.2.4.2/p3#3 7.2.4.2/p3#4', purpose='7.4.1/p7')),
    'pck-server-video': ('SEC.M2', 'PCK of a video push to or pull from the MCVideo server', 'client', 1, USER, r'sip:mcvideo@', dict(
        profile='E.3.1', idr='E.3.1/p3', initiator='5.6/p3#2 E.3.1/p3#2', responder='7.2.7.2/p3 7.2.8.2/p3 E.3.1/p3#3',
        kms='E.3.1/p3#4', purpose='E.3.1/p1 7.4.1/p7', scheme='E.3.1/p4#2')),
    'gmk': ('SEC.M4', 'GMK from the GMS', 'server', 0, HTTPS, USER, dict(
        profile='E.2.1', idr='E.2.1/p3', initiator='5.7.1/p5 5.7.1/p5#2 E.2.1/p3#2', responder='5.7.1/p5#3 5.7.1/p5#4 E.2.1/p3#3',
        kms='E.2.1/p3#4', purpose='7.4.2/p9')),
    'csk-download': ('SEC.M5', 'CSK download by the server', 'server', 2, MDSI, USER, dict(
        profile='E.4.1', idr='E.4.1/p4', initiator='5.8.1/p4 5.8.1/p4#2 E.4.1/p6', responder='E.4.1/p6#2',
        kms='E.4.1/p6#3', purpose='5.8.1/p4#3 E.4.1/p2 9.2.1.4/p2')),
    'pck-mcdata': ('SEC.M6', 'PCK of a one-to-one MCData message', 'client', 1, USER, USER, dict(
        profile='E.3.1', idr='E.3.1/p3', initiator='5.6/p3 5.6/p3#2 E.3.1/p3#2', responder='5.6/p3#3 5.6/p3#4 E.3.1/p3#3',
        kms='E.3.1/p3#4', purpose='5.6/p3#5 E.3.1/p1', scheme='E.3.1/p4#2')),
}  # fmt: skip
HIDDEN = {
    'csk-upload': 'E.4.1/p7 E.4.1/p9', 'pck': 'E.3.1/p4 E.3.1/p6',
    'gmk': 'E.2.1/p1 E.2.1/p4 E.2.1/p4#2 E.2.1/p4#3 E.2.1/p7', 'csk-download': 'E.4.1/p7#2 E.4.1/p9#2',
    'pck-first-to-answer': '', 'pck-mcdata': 'E.3.1/p4 E.3.1/p6', 'pck-server-video': 'E.3.1/p4 E.3.1/p6',
}  # fmt: skip


# ------------------------------------------------------------------------------
def names(text):
    """Exact requirement names for a check's ref."""
    return '; '.join(f'req 33.180:{name}' for name in text.split())


# ------------------------------------------------------------------------------
def messages(directory):
    """(kind, capture path, raw MIKEY) of every distinct key message of the captures."""
    seen = set()
    for path in sorted(Path(directory).rglob('*.pcap')):
        for message in capture.split(capture.sip_text(path, 'surrogateescape')):
            method = message.split(None, 1)[0]
            found = []
            for text in re.findall(r'(?i)content-type:\s*application/mikey.*?\r\n\r\n([A-Za-z0-9+/=\s]+)', message, re.S):
                # A MESSAGE with MCData signalling carries the PCK of a one-to-one SDS or file, any other one a CSK.
                kind = 'pck-mcdata' if 'application/vnd.3gpp.mcdata-signalling' in message.lower() else 'csk-download'
                found.append((dict(PUBLISH='csk-upload', REGISTER='csk-upload', MESSAGE=kind).get(method, method), text))
            for text in re.findall(r'a=key-mgmt:\s*mikey\s+(\S+)', message):
                server = re.search(r'<session-type>one-(to|from)-server[ -]video', message)
                offered = 'pck-server-video' if server else 'pck'
                found.append((offered if method == 'INVITE' else 'pck-first-to-answer', text))
            for text in re.findall(r'<(?:\w+:)?GKTP[^>]*>([0-9A-Fa-f\s]+)<', message):
                found.append(('gmk', text))
            for kind, text in found:
                text = ''.join(text.split())
                raw = bytes.fromhex(text) if kind == 'gmk' else base64.b64decode(text + '=' * (-len(text) % 4))
                if raw not in seen:
                    seen.add(raw)
                    yield kind, path, raw


# ------------------------------------------------------------------------------
def judge(out, kind, decoded):
    """The checks of one kind of key message."""
    case, _, _, purpose, initiator, responder, rows = KINDS[kind]
    total = len(decoded)

    # ------------------------------------------------------------------------------
    def every(name, ref, test, show, note=''):
        bad = [(source, show(m)) for source, m in decoded if not test(m)]
        if ref:
            out.check(case, kind, name, names(ref), not bad, f'all of {total}', bad[:3] or f'{total} messages, e.g. {show(decoded[0][1])}', note)

    uri = lambda m, role: m['idr'].get(role, {}).get('data', b'').decode('utf-8', 'replace')  # noqa: E731
    every('the payloads a MIKEY-SAKKE message must have', 'E.1.2/p1',
          lambda m: all(p in m['order'] for p in NEEDED) and {'IDRi', 'IDRr', 'IDRkmsi', 'IDRkmsr'} <= set(m['idr']), lambda m: m['order'])
    every("data type '26'", 'E.1.2/p3', lambda m: m['data_type'] == 26, lambda m: m['data_type'])
    every("the 'V' bit is '0'", 'E.1.2/p3#2', lambda m: m['v'] == 0, lambda m: m['v'])
    empty = [(s, m) for s, m in decoded if m['cs'] == 0]
    if empty:
        every("CS# '0' has the empty map, type '1', of length '0'", 'E.1.2/p3/-1', lambda m: m['cs'] or m['map_type'] == 1 and not m['map'],
              lambda m: (m['cs'], m['map_type']))
        # That the default profile is then used shows in the SRTP packets, not here: the clause only, no item.
        out.check(case, kind, 'without crypto sessions there is no Security Properties payload', f"TS 33.180 {rows['profile']}",
                  not any(m['sp'] for _, m in empty), 'none', sum(bool(m['sp']) for _, m in empty))
    if len(empty) < total:
        every("CS# above '0' has the GENERIC-ID map", 'E.1.2/p3/-2', lambda m: not m['cs'] or m['map_type'] == 2, lambda m: (m['cs'], m['map_type']))
    every('the timestamp is NTP-UTC, 64 bits', 'E.1.2/p4', lambda m: m['ts']['type'] == 0 and len(m['ts']['value']) == 8, lambda m: m['ts']['type'])
    every("the SAKKE ID scheme is '3GPP MCX hashed UID' (2)", 'E.1.2/p5 ' + rows.get('scheme', ''), lambda m: m['sakke']['scheme'] == 2, lambda m: m['sakke']['scheme'])
    every('the signature payload is the last one, of type ECCSI', 'E.1.2/p7', lambda m: m['order'][-1] == mikey_wire.SIGN and m['sign']['type'] == 2, lambda m: m['sign']['type'])
    size = {m['sign']['length'] for _, m in decoded}
    out.check(case, kind, 'the signature length', names('E.1.2/p7#2'), 'remark' if size == {129} else 'fail', 32, size,
              'spec defect: an ECCSI signature is 129 octets (RFC 6507 section 3.3 and 5.2.1); 32 octets cannot hold it')
    every(f"the key identifier has the purpose tag '{purpose}'", rows['purpose'], lambda m: m['csb_id'] >> 28 == purpose, lambda m: hex(m['csb_id']))
    every('the identities are IDR payloads of URI type', rows.get('idr', ''), lambda m: all(i['type'] == 1 for i in m['idr'].values()), lambda m: sorted(m['idr']))
    every('IDRi names the initiator', rows['initiator'], lambda m: re.match(initiator, uri(m, 'IDRi')), lambda m: uri(m, 'IDRi'))
    every('IDRr names the receiver, not the initiator', rows['responder'], lambda m: re.match(responder, uri(m, 'IDRr')) and uri(m, 'IDRr') != uri(m, 'IDRi'), lambda m: uri(m, 'IDRr'))
    every('IDRkmsi and IDRkmsr name a KMS', rows.get('kms', ''), lambda m: re.match(HTTPS, uri(m, 'IDRkmsi')) and re.match(HTTPS, uri(m, 'IDRkmsr')), lambda m: uri(m, 'IDRkmsi'))
    if all('held' in m for _, m in decoded):
        judge_opened(every, kind, decoded)
    elif HIDDEN[kind]:
        out.check(case, kind, 'what only a key holder sees', names(HIDDEN[kind]), 'unchecked', note='needs the receiver key material')
    if kind in ('gmk', 'csk-upload', 'csk-download'):
        every('the key parameters are in a general extension payload', 'E.6.1/p4',
              lambda m: [g['type'] for g in m['general']] == [7], lambda m: [(g['type'], len(g['data'])) for g in m['general']])
        every('the protected payload names the CSB-ID as its DPPK-ID', 'E.6.1/p5#3',
              lambda m: m['csb_id'].to_bytes(4, 'big') in m['general'][0]['data'], lambda m: m['general'][0]['data'][:40].hex())


# What the holder of the keys sees of one kind: the rows of the key's and the signature's identity, and more.
OPENED = {
    'csk-upload': ('E.4.1/p7', 'E.4.1/p9'), 'pck': ('E.3.1/p4', 'E.3.1/p6'), 'pck-mcdata': ('E.3.1/p4', 'E.3.1/p6'),
    'pck-first-to-answer': ('E.3.1/p4', 'E.3.1/p6'), 'pck-server-video': ('E.3.1/p4', 'E.3.1/p6'), 'csk-download': ('E.4.1/p7#2', 'E.4.1/p9#2'),
    'gmk': ('E.2.1/p4 5.7.2/p4+2/1)#2 5.7.2/p4+2/1)#3', 'E.2.1/p7'),
}  # fmt: skip
TYPES = {'csk-upload': 2, 'csk-download': 2, 'gmk': 0}


# ------------------------------------------------------------------------------
def judge_opened(every, kind, decoded):
    """The checks of one kind of key message that need the lab's KMS secrets."""
    to, by = OPENED[kind]
    held = lambda m: m['held']  # noqa: E731
    every('the key opens with the UID of IDRr in the key period of the timestamp', to, lambda m: held(m)['key'], lambda m: held(m)['uri']['IDRr'])
    every('the key has 16 octets', 'E.1.1/p3', lambda m: len(held(m)['key'] or b'') == 16, lambda m: len(held(m)['key'] or b''))
    every('the signature over the whole message verifies with the UID of IDRi', by + ' E.1.2/p7#3',
          lambda m: held(m)['signed'], lambda m: held(m)['uri']['IDRi'])
    every('the UID is the SHA-256 of the string S of TS 33.220 B.2, in base64', 'F.2.1.1/p3 F.2.1.1/p3#2 F.2.1.1/p3#3 F.2.1.1/p3#4 F.2.1.1/p17 D.3.2.3/p1',
          lambda m: held(m)['key'] and held(m)['signed'], lambda m: held(m)['uid_form'],
          'OpenMCS gives ECCSI and SAKKE the base64 text, not the 32 octets (docs/LIMITATIONS.md, MIKEY-SAKKE UID form)')
    if any(held(m)['to_self'] for _, m in decoded):
        some = lambda test: lambda m: not held(m)['to_self'] or test(held(m)['to_self'], held(m))  # noqa: E731
        every("SAKKE-to-self holds the same key for the initiator's UID", 'E.5/p2', some(lambda t, h: t['key'] == h['key']), lambda m: bool(held(m)['to_self']))
        every("SAKKE-to-self has the ID scheme '3GPP MCX hashed UID'", 'E.5/p2#2', some(lambda t, h: t['scheme'] == 2), lambda m: held(m)['to_self'])
        every("SAKKE-to-self has an inner 'next payload' of zero", 'E.5/p11', some(lambda t, h: t['next'] == 0), lambda m: held(m)['to_self'])
    if kind == 'gmk':
        every('the GMS gives no SSRC: no crypto session, so the CS ID map names none', '7.5.1/p14#2', lambda m: m['cs'] == 0 and not m['map'], lambda m: (m['cs'], m['map']),
              'that each sender then takes a random SSRC: SEC.C5 of call_conformance.py')
        every('one GMK in one SAKKE payload', 'E.2.1/p4#2', lambda m: m['order'].count(mikey_wire.SAKKE) == 1, lambda m: m['order'])
        salt = lambda m: key_holder.number(key_holder.kdf(held(m)['key'], 0x50, held(m)['uri']['IDRr'].encode())) & 0x0FFFFFFF  # noqa: E731
        ids, members = {}, {}
        for source, m in decoded:
            ids.setdefault(held(m)['key'], set()).add(m['csb_id'] ^ salt(m))
            members.setdefault(held(m)['key'], set()).add(held(m)['uri']['IDRr'])
        shared = {k for k, v in members.items() if len(v) > 1}
        every('the members of a group get the same GMK', 'E.2.1/p4#3', lambda m: shared, lambda m: f'{len(shared)} GMKs of several members')
        every("each member's CSB ID is its own GUK-ID: without the User Salt of F.1.3 all give the one GMK-ID",
              'E.2.1/p1 5.7.1/p5#5 5.7.2/p4+2/1)#4 F.1.3/p1/-1 F.1.3/p1/-2 F.1.3/p1/-3 F.1.3/p2',
              lambda m: shared and len(ids[held(m)['key']]) == 1, lambda m: {hex(i) for i in ids[held(m)['key']]})
    if kind not in TYPES:
        return
    parameters, header = lambda m: held(m)['parameters'] or {}, lambda m: held(m).get('parameters_header') or {}  # noqa: E731
    every('the Key Parameters are the payload of a Protected Payload, opened with the key of the message',
          'E.6.1/p5 E.6.1/p5#4 E.6.1/p1 ' + ('5.7.2/p4+2/1)#5' if kind == 'gmk' else ''), parameters, parameters)
    every("its Payload ID and sequence number are '0'", 'E.6.1/p5#2', lambda m: (header(m).get('payload_id'), header(m).get('sequence')) == (0, 0),
          lambda m: (header(m).get('payload_id'), header(m).get('sequence')))
    every('its key is the KDF of F.1.5 (FC 0x53, DPPK-ID), 128 bits, and its associated data the fields before the payload',
          'F.1.5/p1 F.1.5/p1/-1 F.1.5/p1/-2 F.1.5/p1/-3 F.1.5/p3 8.5.4.2/p6 8.5.4.2/p6#2', parameters, lambda m: hex(header(m).get('key_id', 0)))
    every('the Key Parameters have the fields of table E.6.1-1 to the last octet', 'E.6.1/p6',
          lambda m: parameters(m) and not parameters(m)['rest'] and parameters(m)['type'] == TYPES[kind], parameters)
    every('the status says not revoked, in 4 octets', 'E.6.9/p1 E.6.9/p1#2', lambda m: parameters(m).get('status', 0) & 1, lambda m: parameters(m).get('status'))
    near = lambda m: abs(parameters(m).get('activation', 0) - held(m)['unix'])  # noqa: E731
    every('the activation time is in seconds since 1970, 5 octets', 'E.6.4/p1 E.6.4/p1#2', lambda m: not parameters(m).get('activation', 1) or near(m) < 86400, near)
    later = lambda m: parameters(m).get('expiry', -1) == 0 or parameters(m).get('expiry', -1) > parameters(m).get('activation', 0)  # noqa: E731
    every('the expiry time is 0 or after the activation, 5 octets', 'E.6.10/p1 E.6.10/p1#2', later, lambda m: parameters(m).get('expiry'))
    if any(not parameters(m).get('text') for _, m in decoded):
        every("a key without text has the length '0'", 'E.6.5/p2', lambda m: parameters(m).get('text') is not None, lambda m: parameters(m).get('text'))
    if kind == 'gmk':
        every('the MC group IDs of the key, in the format of table E.6.3-1', 'E.6.3/p2 5.7.1/p3', lambda m: parameters(m).get('groups'), lambda m: parameters(m).get('groups'))


# ------------------------------------------------------------------------------
def opened(job):
    """Decodes one key message and, with the lab's KMS secrets, opens it."""
    kind, path, raw, state = job
    try:
        message = mikey_wire.decode(raw)
    except ValueError as error:
        return kind, path.name, str(error)
    if state:
        message['held'] = key_holder.Kms(state).open(raw, message)
        message['lab'] = state.stem
    return kind, path.name, message


# ------------------------------------------------------------------------------
def damaged(captures, found):
    """Takes out of found the messages that a scenario damaged on purpose and recorded in its lab's results: PP-04 of
    protected_private_scenario.py (one offer) and DP-05 of mcdata_protected_scenario.py (one SDS). They must be exactly
    the messages that neither open nor verify: any other number stays in, and fails."""
    out = {}
    for kind, mark in (('pck', 'PP-04 tampered I_MESSAGE'), ('pck-mcdata', '"tampered-')):
        for lab in {m['lab'] for _, m in found.get(kind, []) if 'lab' in m}:
            sent = any(mark in p.read_text() for p in Path(captures, lab).rglob('*-results.json'))
            shut = [e for e in found[kind] if e[1].get('lab') == lab and not e[1]['held']['key'] and not e[1]['held']['signed']]
            if sent and len(shut) == 1:
                out.setdefault(kind, []).extend(shut)
                found[kind] = [e for e in found[kind] if e[1] is not shut[0][1]]
    return out


# ------------------------------------------------------------------------------
def main():
    """Judge the captures and write the verdicts of both sides."""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--captures', required=True)
    parser.add_argument('--verdicts', type=Path, required=True)
    parser.add_argument('--kms-state', type=Path, help='a directory with <lab>.json, the kms-authority.json of each lab')
    args = parser.parse_args()
    run = args.verdicts.name.split('-', 1)[1]
    outs = {
        'server': Verdicts(args.verdicts.parent / f'sec-{run}', f'sec-{run}', 'openmcs-server'),
        'client': Verdicts(args.verdicts.parent / f'secc-{run}', f'secc-{run}', 'openmcs-client (Linux)', 'Client'),
    }
    found, broken = {}, []
    jobs = []
    for kind, path, raw in messages(args.captures):
        state = args.kms_state and args.kms_state / (path.relative_to(args.captures).parts[0] + '.json')
        jobs.append((kind, path, raw, state if state and state.exists() else None))
    with multiprocessing.Pool() as pool:
        for kind, source, message in pool.map(opened, jobs, 4):
            if isinstance(message, str):
                broken.append((kind, source, message))
            else:
                found.setdefault(kind, []).append((source, message))
    for kind, shut in damaged(args.captures, found).items():
        case, _, side, *_ = KINDS[kind]
        outs[side].check(case, kind, 'the message that the scenario damages neither opens nor verifies', 'TS 33.180 E.3.1', True, 'refused', len(shut))
    for kind, (case, _, side, *_) in KINDS.items():
        bad = [b for b in broken if b[0] == kind]
        outs[side].check(case, kind, 'every message decodes to its last octet', 'RFC 3830 section 6', not bad and kind in found, 'decoded', bad or len(found.get(kind, [])))
        if kind in found:
            judge(outs[side], kind, found[kind])
    for side, out in outs.items():
        print(side, out.write({k[0]: k[1] for k in KINDS.values()}), out.directory)
    print({kind: len(v) for kind, v in found.items()}, 'other', [b for b in broken if b[0] not in KINDS])
    return any(c['result'] == 'fail' for out in outs.values() for s in out.cases.values() for _, cs in s.items() for c in cs)


if __name__ == '__main__':
    sys.exit(main())
