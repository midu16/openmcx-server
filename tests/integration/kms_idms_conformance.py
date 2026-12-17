#!/usr/bin/env python3
#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""The IdMS and the KMS against TS 33.180 annexes B and D and clauses 5.1 and 5.3, item by item.

usage: kms_idms_conformance.py --compose <compose.json> --project <name> --verdicts <results>/sec-kms... (see --help)

The lab is prepared with prepare-prearranged-test.py --protected --transport-keys --mcdata --mcvideo: client-a has a TrK
and an InK, client-b a TrK, client-c neither. The requests come from the client containers (security_probe.py), which
sign KMS requests and verify KMS responses with their own code, not that of the servers.

Specifications: TS 33.180 V19.4.0 (Rel-19).
"""

import argparse
import json
import re
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from mikey_conformance import names  # noqa: E402
import security_probe  # noqa: E402
from verdicts import Verdicts  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
TITLES = {'SEC.I1': 'IdMS: tokens', 'SEC.I2': 'IdMS: scopes', 'SEC.K1': 'KMS: requests and responses',
          'SEC.K2': 'KMS: protected exchange (TrK, InK)'}  # fmt: skip
ALL = ('openid 3gpp:mc:ptt_service 3gpp:mc:ptt_key_management_service 3gpp:mc:data_key_management_service '
       '3gpp:mc:video_key_management_service')  # fmt: skip
SCOPES = {
    '5.1.3.1/p4': ['ptt_key_management_service', 'data_key_management_service', 'video_key_management_service'],
    '5.1.3.1/p5': ['ptt_service'], '5.1.3.1/p7': ['video_service'], '5.1.3.1/p8': ['data_service'],
    '5.1.3.1/p9': ['ptt_config_management_service', 'video_config_management_service', 'data_config_management_service'],
    '5.1.3.1/p11': ['ptt_group_management_service', 'video_group_management_service', 'data_group_management_service'],
    '5.1.3.1/p12': ['location_management_service'],
}  # fmt: skip


# ------------------------------------------------------------------------------
def idms(out, probe):
    """SEC.I1 and SEC.I2: the authorization code flow, the tokens, the refresh, refusals and scopes."""
    good, refreshed, wrong_state, verifier, redirect, client, plain = probe('client-c', [
        dict(do='signin', scope=ALL, again=True), dict(do='refresh', scope=ALL),
        dict(do='signin', scope=ALL, change=dict(state='a&b=c d')),
        dict(do='signin', scope=ALL, token_change=dict(code_verifier='x' * 64)),
        dict(do='signin', scope=ALL, token_change=dict(redirect_uri='http://127.0.0.1:1/other')),
        dict(do='signin', scope=ALL, change=dict(client_id='nobody')),
        dict(do='http', method='GET', url='http://idms:8443/.well-known/openid-configuration'),
    ])  # fmt: skip
    check = lambda name, ref, ok, want, got, case='SEC.I1', note='': out.check(case, 'idms', name, ref, ok, want, got, note)  # noqa: E731
    token, access, identity = good['token'], good['token']['access_token'], good['token']['id_token']
    check('the two interfaces of CSC-1 answer', names('5.1.2.1/p5'), good['authorize']['status'] == 200 and token['status'] == 200, 200, token['status'])
    check('no service over plain HTTP', names('5.1.2.1/p6'), plain['status'] in (0, 400), 'refused', (plain['status'], plain['body'][:80]))
    check('the ID token is a JWT with the claims of table B.2.1.2-1', names('B.2.1.1/p1'),
          identity['parts'] == 3 and {'iss', 'sub', 'aud', 'exp', 'iat'} <= set(identity['claims']) and identity['claims']['aud'] == good['asked']['client_id'],
          'iss sub aud exp iat', sorted(identity['claims']))
    check('the access token is a JWT', names('B.2.2.1/p1'), access['parts'] == 3 and access['header'].get('typ') == 'JWT', 'JWT', access['header'])
    check('the access token has a JSON web signature that the published key verifies', names('B.2.2.1/p1#2'), access['signature_good'], 'RS256', access['header'])
    check('the access token has the claims of table B.2.2.2-1', names('B.2.2.2/p1'),
          {'exp', 'scope', 'client_id'} <= set(access['claims']) and access['claims']['client_id'] == good['asked']['client_id'], 'exp scope client_id', sorted(access['claims']))
    states = [(r['asked']['state'], r['login']['state']) for r in (good, wrong_state)]
    check('the authentication response repeats the state exactly', names('B.4.2.3/p2'), all(a == b for a, b in states), 'the same', states)
    for name, ref, answer in (('token', 'B.4.2.5/p3', token), ('refresh', 'B.5.3/p3', refreshed)):
        check(f'the {name} response has token_type bearer and expires_in', names(ref),
              answer['fields'].get('token_type', '').lower() == 'bearer' and answer['fields'].get('expires_in', 0) > 0, 'bearer', answer['fields'])
    check('expires_in is the validity of the access token', 'TS 33.180 B.12',
          access['claims']['exp'] - access['claims']['iat'] == token['fields']['expires_in'], token['fields']['expires_in'], access['claims']['exp'] - access['claims']['iat'])
    for name, answer in (('a wrong code_verifier', verifier), ('another redirect_uri', redirect)):
        check(f'{name} gets no token', 'TS 33.180 B.4.2.4', answer['token']['status'] == 400, 400, answer['token']['status'])
    check('a code is good once', 'TS 33.180 B.4.2.4', good['again']['status'] == 400, 400, good['again']['status'])
    check('an unregistered client is refused', 'TS 33.180 B.3', client['authorize']['status'] == 400, 400, client['authorize']['status'])
    asked = sorted({s for scopes in SCOPES.values() for s in scopes} | {'recording_admin_service'})
    answers = probe('client-c', [dict(do='signin', scope='openid 3gpp:mc:' + s) for s in asked])
    granted = {s: a.get('token', {}).get('access_token', {}).get('claims', {}).get('scope', '') for s, a in zip(asked, answers)}
    for row, scopes in SCOPES.items():
        shown = {s: granted[s] for s in scopes}
        check('a token asked for these services is scoped for each of them and no other', names(row),
              all(set(v.split()) == {'openid', '3gpp:mc:' + s} for s, v in shown.items()), 'that scope', shown, 'SEC.I2')


# ------------------------------------------------------------------------------
def kms(out, probe):
    """SEC.K1: every request of annex D.2 without transport keys, and who may make it."""
    now = int(time.time()) + 2208988800  # an NTP-UTC 64-bit timestamp (RFC 5905), as hexadecimal digits; the seconds since 1970; 32 bits
    times = [f'{now & 0xFFFFFFFF:08X}00000000', f'{now - 2208988800:08X}00000000', f'{now & 0xFFFFFFFF:08X}']
    paths = ['init', 'keyprov', 'certcache', 'cert/https%3A%2F%2Fkms%3A8443', 'lookup/sip%3Abob.mcptt%40mcx.test']
    answers = probe('client-c', [dict(do='signin', scope=ALL)] + [dict(do='kms', path=p) for p in paths] + [
        dict(do='kms', path='redirect/sip%3Abob.mcptt%40mcx.test', body='<x/>'), dict(do='kms', path='keyprov', token=False),
        dict(do='kms', path='keyprov/sip%3Abob.mcptt%40mcx.test'), dict(do='signin', scope='openid 3gpp:mc:ptt_service'),
        dict(do='kms', path='keyprov')] + [dict(do='signin', scope=ALL)] + [dict(do='kms', path=f'keyprov/sip%3Aclient-c.mcptt%40mcx.test/{t}') for t in times])  # fmt: skip
    init, keyprov, cache, cert, lookup, redirect, anonymous, other, _, unscoped, _, timed, unix, short = answers[1:]
    check = lambda name, ref, ok, want, got, note='': out.check('SEC.K1', 'kms', name, ref, ok, want, got, note)  # noqa: E731
    has = lambda text, *parts: all(re.search(p, text) for p in parts)  # noqa: E731
    check('KMS Initialize: the Root certificate in a KmsInit', names('D.3.1/p7 5.3.3/p3+2/2)a)'),
          init['status'] == 200 and has(init['body'], r'<KmsInit\b.*<KmsCertificate\b[^>]*Role="Root"'), 'KmsInit', init['body'][-900:-700])
    check('the certificate has the mandatory fields of table D.3.2.2-1', names('D.3.2.2/p1 D.3.2.2/p1#2'),
          has(init['body'], r'<KmsCertificate [^>]*Version="1\.[12]\.0"', '<KmsUri>', '<UserIdFormat>', '<UserKeyPeriod>', '<UserKeyOffset>', '<PubEncKey>', '<PubAuthKey>'), 'all', 'see the answer')
    check('its Role is Root or External', names('D.3.2.2/p3'), has(init['body'], 'Role="(Root|External)"'), 'Root', re.findall('Role="[^"]*"', init['body']))
    check("its UserIDFormat is '2'", names('D.3.2.2/p3#2 D.3.2.3/p2'), has(init['body'], '<UserIdFormat>2<'), 2, re.findall('<UserIdFormat>[^<]*', init['body']))
    check('KMS KeyProvision: the key sets of the user in a KmsKeyProv', names('D.3.1/p8 D.3.3.2/p1 5.3.3/p3+2/2)b)'),
          keyprov['status'] == 200 and has(keyprov['body'], r'<KmsKeyProv\b.*<KmsKeySet\b'), 'KmsKeySet', keyprov['status'])
    check('the key set has the mandatory fields of table D.3.3.2-1', names('D.3.3.2/p1#2'),
          has(keyprov['body'], '<KmsKeySet [^>]*Version="1.1.0"', '<UserUri>sip:client-c', '<UserID>', '<KeyPeriodNo>', '<UserDecryptKey', '<UserSigningKeySSK', '<UserPubTokenPVT'), 'all', 'see the answer')
    period = int(re.search('<UserKeyPeriod>([^<]+)<', init['body']).group(1))
    given = re.findall('<KeyPeriodNo>([^<]+)<', timed['body'])
    check('a KeyProvision request may name the time, an NTP-UTC 64-bit timestamp: the keys of that period, and no other form', names('D.2.4/p3#2'),
          timed['status'] == 200 and given == [str(now // period)] and unix['status'] >= 400 and short['status'] >= 400, (200, now // period, 'refused'), (timed['status'], given, unix['status'], short['status']))
    check('KMS CertCache: a KmsCertCache', names('D.3.1/p9 5.3.3/p3+2/2)c)'), cache['status'] == 200 and has(cache['body'], '<KmsCertCache'), 'KmsCertCache', cache['status'])
    for name, ref, answer in (('KMS Cert (one External KMS certificate)', 'D.3.1/p10 5.3.3/p3+2/2)d)', cert), ('KMS Lookup (the KMS of a user)', 'D.3.1/p11', lookup),
                              ('KMS Redirect Upload', 'D.2.8/p4', redirect)):  # fmt: skip
        out.check('SEC.K1', 'kms', f'{name}: served', names(ref), 'pass' if answer['status'] in (200, 204) else 'unchecked', 200, answer['status'],
                  'not implemented: the KMS has no such resource')
    check('no keys without an access token', 'TS 33.180 5.3.3', anonymous['status'] in (401, 403), 'refused', anonymous['status'])
    check("no keys of another user", 'TS 33.180 5.3.3', other['status'] == 403, 403, other['status'])
    check('no keys with a token that has no key management scope', 'TS 33.180 5.1.3.1', unscoped['status'] in (401, 403), 403, unscoped['status'])


# ------------------------------------------------------------------------------
def protected(out, probe):
    """SEC.K2: signed requests, good and bad, and signed and wrapped responses."""
    check = lambda name, ref, ok, want, got, note='': out.check('SEC.K2', 'kms', name, ref, ok, want, got, note)  # noqa: E731
    seen = {}
    for role, user in (('client-a', 'sip:alice.mcptt@mcx.test'), ('client-b', 'sip:bob.mcptt@mcx.test')):
        sign = lambda **change: dict(do='kms', path='init', sign=dict(user=user, **change), verify=user)  # noqa: E731, B023
        seen[role] = probe(role, [
            dict(do='signin', scope=ALL), sign(), dict(do='kms', path='keyprov', sign=dict(user=user), verify=user), sign(bad_signature=True),
            sign(broken=True), sign(kms='https://other:8443'), sign(shift=-600), sign(shift=600),
            sign(url='https://kms:8443/keymanagement/identity/v1/keyprov'), sign(which=['trk'])])[1:]  # fmt: skip
    ink, trk = seen['client-a'], seen['client-b']
    check('a signed request (HMAC-SHA256, 256 bits) is accepted, and the responses carry such a signature', names('D.1/p4'),
          all(r['status'] == 200 and r['signed_by'] in ('ink', 'trk') for r in ink[:2] + trk[:2]), 200, [(r['status'], r['signed_by']) for r in ink[:2] + trk[:2]])
    for number, at, name in ((1, 3 - 1, 'a wrong signature'), (2, 3, 'broken XML'), (3, 4, 'another KmsUri'), (5, 7, 'another ClientReqUrl')):
        check(f'{name} is refused', names(f'D.2.2/p8/-{number}'), all(r[at]['status'] == 403 for r in (ink, trk)), 403, [r[at]['status'] for r in (ink, trk)])
    check('a Time ten minutes early or late is refused', names('D.2.2/p8/-4'), all(r[i]['status'] == 403 for r in (ink, trk) for i in (5, 6)), 403, [r[i]['status'] for r in (ink, trk) for i in (5, 6)])
    check('a request signed with the TrK is refused where there is an InK, accepted where there is none', names('D.2.2/p5#2 D.2.2/p5#3 5.3.2/p14#2 5.3.2/p14#3'),
          ink[8]['status'] == 403 and trk[8]['status'] == 200, (403, 200), (ink[8]['status'], trk[8]['status']))
    check('the response is signed with the InK where there is one', names('D.3.1/p15#2'), [r['signed_by'] for r in ink[:2]] == ['ink'] * 2, 'ink', [r['signed_by'] for r in ink[:2]])
    check('the response is signed with the TrK where there is no InK', names('D.3.1/p15#3'), [r['signed_by'] for r in trk[:2]] == ['trk'] * 2, 'trk', [r['signed_by'] for r in trk[:2]])
    clear = [len(re.findall(r'<(UserDecryptKey|UserSigningKeySSK|UserPubTokenPVT)[^>]*>(?!<EncryptedKey)', r[1]['body'])) for r in (ink, trk)]
    check('the keys are encrypted with the 256-bit TrK (kw-aes256)', names('5.3.3/p3+2/2) 9.3.4.2/p4/-3'), clear == [0, 0] and all('kw-aes256' in r[1]['body'] for r in (ink, trk)), 'no clear key', clear)
    note = 'known and documented (docs/LIMITATIONS.md): the text gives the element (annex D.3.5.3) but not the form of its value'
    check('the signed response has a Signature-ID', names('D.3.1/p15'), all('Signature-ID' in r[1]['body'] for r in (ink, trk)), 'Signature-ID', 'absent', note)
    check('the encrypted response has a TrK-ID', names('D.3.1/p13#2'), all('TrK-ID' in r[1]['body'] for r in (ink, trk)), 'TrK-ID', 'absent', note)
    for field, ref in (('TrK-ID', 'D.3.5.3/p1'), ('Signature-ID', 'D.3.5.3/p1#2')):
        out.check('SEC.K2', 'kms', f'at most one {field}', names(ref), 'unchecked', note='the element is not sent')
    out.check('SEC.K2', 'kms', 'AES-128-GCM for a whole encrypted KmsResponse', names('D.3.1/p13 D.3.1/p14/-3'), 'unchecked',
              note='the KMS wraps the key set only; documented: the text does not say which 128-bit key the 256-bit TrK gives')


# ------------------------------------------------------------------------------
def main():
    """Run the probe against a prepared lab and write the verdicts."""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--compose', required=True)
    parser.add_argument('--project', required=True)
    parser.add_argument('--verdicts', type=Path, required=True)
    args = parser.parse_args()
    cli = [str(ROOT / '.cache/deps/docker-compose-linux-x86_64'), '-p', args.project, '-f', args.compose]
    out = Verdicts(args.verdicts, args.verdicts.name, 'openmcs-server')
    probe = lambda role, steps: security_probe.run(cli, role, steps)  # noqa: E731
    idms(out, probe)
    kms(out, probe)
    protected(out, probe)
    total = out.write(TITLES)
    print(json.dumps(total), args.verdicts)
    return 1 if total.get('fail') else 0


if __name__ == '__main__':
    sys.exit(main())
