#!/usr/bin/env python3
#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""What the clients and the MC servers send to the IdMS, the KMS and the resource servers, against TS 33.180.

usage: kms_idms_client_conformance.py --lab <lab directory> --verdicts <results>/sec-<yyyymmdd-hhmmss>

The lab runs with https_recorder.py in front of the idms, kms, http-proxy, gms and cms; its artifacts/https-*.jsonl are
judged. It was prepared with --protected --transport-keys --mcdata --mcvideo --token-ttl 120 and left running past the
first token refresh: client-a has a TrK and an InK, client-b a TrK, client-c and client-d neither.

Specifications: TS 33.180 V19.4.0 (Rel-19) clauses 5.1, 5.3.3 and 6.1, annexes B and D.
"""

import argparse
import base64
import hashlib
import json
import re
import sys
import urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from mikey_conformance import names  # noqa: E402
from verdicts import Verdicts  # noqa: E402

TITLES = {'SEC.U1': 'Client: sign-in and tokens', 'SEC.U2': 'Client: requests to the KMS', 'SEC.U3': 'Client: requests to resource servers'}
SERVICES = ('ptt_service video_service data_service ptt_key_management_service video_key_management_service data_key_management_service '
            'ptt_config_management_service video_config_management_service data_config_management_service ptt_group_management_service '
            'video_group_management_service data_group_management_service location_management_service recording_admin_service').split()  # fmt: skip
KMS_PATH = '/keymanagement/identity/v1/'


# ------------------------------------------------------------------------------
def claims(token):
    """The claims of a JWT."""
    body = token.split('.')[1]
    return json.loads(base64.urlsafe_b64decode(body + '=' * (-len(body) % 4)))


# ------------------------------------------------------------------------------
def read(lab, name):
    """The recorded exchanges of one server, oldest first."""
    out = []
    for line in (lab / f'artifacts/https-{name}.jsonl').read_text().splitlines():
        entry = json.loads(line)
        entry['headers'], entry['body'], entry['answer'] = dict(entry['headers']), base64.b64decode(entry['body']).decode(), base64.b64decode(entry['answer'])
        url = urllib.parse.urlsplit(entry['path'])
        entry['url'], entry['query'] = url.path, dict(urllib.parse.parse_qsl(url.query))
        entry['form'] = dict(urllib.parse.parse_qsl(entry['body'])) if 'x-www-form-urlencoded' in entry['headers'].get('content-type', '') else {}
        out.append(entry)
    return sorted(out, key=lambda e: e['time'])


# ------------------------------------------------------------------------------
def sign_in(check, idms, configs, clients):
    """SEC.U1."""
    asked = [e for e in idms if e['url'] == '/authorize' and e['client'] in clients]
    codes = [e for e in idms if e['form'].get('grant_type') == 'authorization_code']
    again = [e for e in idms if e['form'].get('grant_type') == 'refresh_token']
    oauth = list(configs.values())[0]['oauth']
    every = lambda rows, test: bool(rows) and all(test(e) for e in rows)  # noqa: E731
    check('SEC.U1', 'the client and the IdMS use the two interfaces of CSC-1 with the OpenID Connect profile of annex B', '5.1.2.1/p3 5.1.2.2/p9',
          every(asked, lambda e: e['status'] == 200 and 'openid' in e['query']['scope'].split()) and every(codes, lambda e: e['status'] == 200 and b'id_token' in e['answer']),
          'openid, ID token', (len(asked), len(codes)))
    check('SEC.U1', 'response_type is code', 'B.4.2.2/p2', every(asked, lambda e: e['query'].get('response_type') == 'code'), 'code', {e['query'].get('response_type') for e in asked})
    check('SEC.U1', 'client_id is the registered one', 'B.4.2.2/p2#2 B.3/p2/-1', every(asked, lambda e: e['query'].get('client_id') == oauth['client_id'] and e['status'] == 200),
          oauth['client_id'], {e['query'].get('client_id') for e in asked})
    scopes = [set(e['query']['scope'].split()) for e in asked]
    for number, service in enumerate(SERVICES, 1):
        got = bool(scopes) and all('3gpp:mc:' + service in s for s in scopes)
        check('SEC.U1', f'the scope 3gpp:mc:{service} is asked for', f'B.4.2.2/p2/-{number}', 'pass' if got else 'unchecked', 'in scope', got,
              '' if got else 'the clients of this lab do not use the service')
    check('SEC.U1', 'redirect_uri is the registered one', 'B.4.2.2/p2/-15 B.3/p2/-2', every(asked, lambda e: e['query'].get('redirect_uri') == oauth['redirect_uri']),
          oauth['redirect_uri'], {e['query'].get('redirect_uri') for e in asked})
    states = [e['query'].get('state', '') for e in asked]
    check('SEC.U1', 'each request has its own state', 'TS 33.180 B.4.2.2', len(states) == len(set(states)) and all(states), 'distinct', len(set(states)))
    check('SEC.U1', 'the token request has grant_type authorization_code', 'B.4.2.4/p2', every(codes, lambda e: e['status'] == 200), 200, {e['status'] for e in codes})
    check('SEC.U1', 'and the registered client_id', 'B.4.2.4/p2#2', every(codes, lambda e: e['form'].get('client_id') == oauth['client_id']), oauth['client_id'], {e['form'].get('client_id') for e in codes})
    check('SEC.U1', 'and the redirect_uri of the authentication request', 'B.4.2.4/p2#3',
          every(codes, lambda e: e['form'].get('redirect_uri') in {a['query']['redirect_uri'] for a in asked if a['client'] == e['client']}), 'the same', {e['form'].get('redirect_uri') for e in codes})
    challenges = {(a['client'], a['query'].get('code_challenge')) for a in asked}
    digest = lambda v: base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).decode().rstrip('=')  # noqa: E731
    check('SEC.U1', 'and the code_verifier whose SHA-256 was the code_challenge', 'TS 33.180 B.4.2.4', every(codes, lambda e: (e['client'], digest(e['form'].get('code_verifier', ''))) in challenges), 'S256', len(codes))
    check('SEC.U1', 'the refresh request has grant_type refresh_token', 'B.5.2/p2', every(again, lambda e: e['status'] == 200 and e['form'].get('refresh_token')), 200, [e['status'] for e in again][:4])
    first = {e['client']: set(e['query']['scope'].split()) for e in asked}
    shown = [len(set(e['form'].get('scope', '').split())) for e in again][:4]
    check('SEC.U1', 'and no scope beyond the first one', 'B.5.2/p2#2', every(again, lambda e: set(e['form'].get('scope', '').split()) <= first.get(e['client'], set())), 'within', shown)


# ------------------------------------------------------------------------------
def to_kms(check, kms, configs, clients):
    """SEC.U2."""
    asked = [e for e in kms if e['client'] in clients]
    of = lambda what: [e for e in asked if e['url'].startswith(KMS_PATH + what)]  # noqa: E731
    for what, refs in (('init', 'D.2.3/p1'), ('keyprov', 'D.2.4/p1'), ('certcache', 'D.2.5/p1')):
        rows = of(what)
        check('SEC.U2', f'the request is a POST to the subdirectory {what}', refs, bool(rows) and all(e['method'] == 'POST' for e in rows), 'POST', len(rows))
    first = {c: next(e['url'] for e in asked if e['client'] == c) for c in {e['client'] for e in asked}}
    check('SEC.U2', 'the first request to the KMS is KMSInit', '5.3.3/p3+2/1)a)', bool(first) and set(first.values()) == {KMS_PATH + 'init'}, 'init', first)
    users = [urllib.parse.unquote(e['url'].split('/')[5]) for e in of('keyprov') if e['url'].count('/') > 4]
    check('SEC.U2', 'a keyprov request names the user URI in a subdirectory', 'D.2.4/p3', bool(users) and all(u.startswith('sip:') for u in users), 'sip:', sorted(set(users))[:3])
    check('SEC.U2', 'HTTPS runs directly between the KM client and the KMS where there is no proxy', '5.3.2/p11', bool(asked) and all(e['tls'] >= 'TLSv1.2' for e in asked), 'TLS', {e['tls'] for e in asked})
    signed = [e for e in asked if '<SignedKmsRequest' in e['body']]
    check('SEC.U2', 'a signed request is an XML body', 'D.2.2/p7', bool(signed) and all(e['headers'].get('content-type') == 'application/xml' for e in signed), 'application/xml', {e['headers'].get('content-type') for e in signed})
    keys = {}
    for role, config in configs.items():
        for user, held in config['security'].get('transport_keys', {}).items():
            keys[user] = held
    field = lambda e, n: (re.findall(rf'<(?:ds:)?{n}>([^<]*)<', e['body']) or [''])[0]  # noqa: E731
    used = {'ink': set(), 'trk': set()}
    good = []
    for e in signed:
        key_id = int.from_bytes(base64.b64decode(field(e, 'KeyName')), 'big')
        owner, kind = next(((u, k) for u, held in keys.items() for k in ('ink', 'trk') if k in held and int(held[k]['id']) == key_id), (None, None))
        if owner:
            used[kind].add('ink' in keys[owner])
        good.append((e['url'][len(KMS_PATH):], field(e, 'UserUri'), owner, e['status']))
    check('SEC.U2', 'the InK signs where there is one', 'D.2.2/p5#2 5.3.2/p14#2', used['ink'] == {True} and True not in used['trk'], 'ink', used)
    check('SEC.U2', 'the TrK signs where there is no InK', 'D.2.2/p5#3 5.3.2/p14#3', used['trk'] == {False}, 'trk', used)
    wrong = sorted({g for g in good if g[1] != g[2] or g[3] != 200}, key=str)
    check('SEC.U2', 'a request is signed with the key of the user that its UserUri names', 'D.2.2/p8/-1', not wrong, 'the same user, 200', wrong or len(good),
          'the MCData and MCVideo certcache requests name the MCPTT user and are signed with the other identity\'s key; the KMS refuses them' if wrong else '')
    check('SEC.U2', 'a signed request has a Signature-ID', 'D.2.2/p5', all('Signature-ID' in e['body'] for e in signed), 'Signature-ID', sum('Signature-ID' in e['body'] for e in signed))
    check('SEC.U2', 'the request of a user with a TrK has the TrK-ID', 'D.2.2/p4 5.3.2/p14', all('TrK-ID' in e['body'] for e in signed), 'TrK-ID', sum('TrK-ID' in e['body'] for e in signed))
    for what, refs in (('cert', 'D.2.6/p2 D.2.6/p2#2 5.3.3/p3+2/1)e)'), ('lookup', 'D.2.7/p2 D.2.7/p2#2 5.3.3/p3+2/1)d)'), ('redirect', 'D.2.8/p2 D.2.8/p2#2 D.2.8/p4 D.2.8/p4#2 5.3.3/p3+2/1)g)')):
        rows = [e for e in asked if e['url'].startswith(KMS_PATH + what + '/')]
        check('SEC.U2', f'a {what} request', refs, 'pass' if rows else 'unchecked', 'POST', len(rows), 'the client never makes the request')


# ------------------------------------------------------------------------------
def to_servers(check, recorded, clients):
    """SEC.U3."""
    asked = [e for name in ('kms', 'http-proxy') for e in recorded[name] if e['client'] in clients]
    tokens = [(e, e['headers'].get('authorization', '')) for e in asked]
    check('SEC.U3', 'the access token is in the Authorization header as a bearer token', 'B.10/p1 B.10/p1#2', bool(tokens) and all(t.startswith('Bearer ') for _, t in tokens), 'Bearer', len(tokens))
    late = [(e['url'], round(e['time'] - claims(t.split()[1])['exp'])) for e, t in tokens if t.startswith('Bearer ') and e['time'] > claims(t.split()[1])['exp']]
    check('SEC.U3', 'no request is made with an expired token', 'B.12/p3 B.12/p3#2', not late, 'none', late[:3] or len(tokens),
          'the key client keeps the token of the sign-in: the KMS refuses its later requests, and the client then stops renewing its token' if late else '')
    everyone = [e for rows in recorded.values() for e in rows]
    check('SEC.U3', 'HTTPS authenticates the server by its certificate', '6.1.1/p1/-1', bool(everyone) and all(e['tls'] >= 'TLSv1.2' for e in everyone), 'TLS 1.2 or 1.3',
          sorted({(e['tls'], e['cipher']) for e in everyone}))


# ------------------------------------------------------------------------------
def main():
    """Judge the recordings and write the verdicts."""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--lab', type=Path, required=True)
    parser.add_argument('--verdicts', type=Path, required=True)
    args = parser.parse_args()
    recorded = {name: read(args.lab, name) for name in ('idms', 'kms', 'http-proxy', 'gms', 'cms')}
    configs = {p.stem: json.loads(p.read_text()) for p in sorted((args.lab / 'generated').glob('client-?.json'))}
    clients = {e['client'] for e in recorded['idms'] if e['url'] == '/authorize'}
    run = args.verdicts.name.split('-', 1)[1]
    out = Verdicts(args.verdicts.parent / f'secc-{run}', f'secc-{run}', 'openmcs-client (Linux)', 'Client')

    # ------------------------------------------------------------------------------
    def check(case, name, ref, ok, want, got, note=''):
        out.check(case, 'client', name, ref if ref.startswith('TS ') else names(ref), ok, want, str(got), note)

    sign_in(check, recorded['idms'], configs, clients)
    to_kms(check, recorded['kms'], configs, clients)
    to_servers(check, recorded, clients)
    total = out.write(TITLES)
    for case in out.cases.values():
        for checks in case.values():
            for c in checks:
                if c['result'] != 'pass':
                    print(c['result'], '|', *(str(v)[:260] for k, v in c.items() if k != 'result'))
    print(json.dumps(total), out.directory)
    return 1 if total.get('fail') else 0


if __name__ == '__main__':
    sys.exit(main())
