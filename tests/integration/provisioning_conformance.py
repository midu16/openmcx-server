#!/usr/bin/env python3
#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""What the KMS gives its key management clients, against TS 33.180 clauses 5.3.1.2, 5.3.2 and 7.3.3.1.

usage: provisioning_conformance.py --lab <lab directory> --proxy-lab <lab directory> --verdicts <results>/sec-<yyyymmdd-hhmmss>

--lab is a lab that access_key_scenario.py drove: its artifacts/https-kms.jsonl (https_recorder.py) has every exchange of
the MC clients, the MC servers and the GMS with the KMS. --proxy-lab is one prepared with --kms-via-proxy, after
kms_transport_keys_scenario.py: its artifacts/kms-transport-keys.json has the requests that passed the HTTP proxy.

Specifications: TS 33.180 V19.4.0 (Rel-19).
"""

import argparse
import base64
import json
import re
import sys
from pathlib import Path
from urllib.parse import unquote

sys.path.insert(0, str(Path(__file__).resolve().parent))
from mikey_conformance import names  # noqa: E402
from verdicts import Verdicts  # noqa: E402

TITLES = {'SEC.K3': 'KMS: what each key management client is given', 'SEC.K4': 'KMS behind the HTTP proxy'}
PATH = '/keymanagement/identity/v1/'


# ------------------------------------------------------------------------------
def exchanges(path):
    """(operation, client address, the answer's identity, its XML) of every answered KMS request."""
    for line in path.read_text().splitlines():
        entry = json.loads(line)
        if entry['status'] != 200 or PATH not in entry['path']:
            continue
        xml = base64.b64decode(entry['answer']).decode('utf-8', 'replace')
        named = unquote(entry['path'].split(PATH)[1]).partition('/')
        user = re.search(r'<KmsResponse[^>]*>.*?<UserUri>([^<]+)<', xml, re.S)
        yield named[0], entry['client'], named[2] or user and user.group(1), xml


# ------------------------------------------------------------------------------
def shape(xml, within):
    """The names of the elements inside the first element of a name: the kind of information given, without its values.
    Wrapped keys (an EncryptedKey) count as the key they hold."""
    found = re.search(rf'<{within}\b.*</{within}>', xml, re.S)
    text = re.sub(r'<EncryptedKey\b.*?</EncryptedKey>', '', found.group(0), flags=re.S) if found else ''
    return set(re.findall(r'<(\w+)\b', text))


# ------------------------------------------------------------------------------
def given(out, lab):
    """SEC.K3."""
    seen = {'init': {}, 'keyprov': {}, 'certcache': {}}
    by_client = {}
    for operation, client, user, xml in exchanges(lab / 'artifacts/https-kms.jsonl'):
        seen[operation][user] = xml
        by_client.setdefault(client, {}).setdefault(operation, []).append(xml)
    check = lambda name, ref, ok, want, got, note='': out.check('SEC.K3', 'kms', name, names(ref), ok, want, got, note)  # noqa: E731
    site = json.loads((lab / 'generated/site.json').read_text())
    users = {u[k] for u in site['users'] for k in ('mcptt_id', 'mcdata_id', 'mcvideo_id')}
    keyed = {u: x for u, x in seen['keyprov'].items() if u in users}
    roots = [x for c in by_client.values() for x in c.get('init', [])]
    check('every key management client gets the Root certificate of its Home KMS', '5.3.1.2/p2/-1',
          all('init' in c for c in by_client.values()) and all(re.search(r'<KmsCertificate [^>]*Role="Root"', x) for x in roots), 'Root', f'{len(roots)} answers to {len(by_client)} clients')
    check('each user gets key material for its own identity', '5.3.1.2/p2/-3',
          set(keyed) == users and all(re.search(rf'<KmsKeySet\b.*<UserUri>{re.escape(u)}<', x, re.S) and {'UserDecryptKey', 'UserSigningKeySSK', 'UserPubTokenPVT'} <= shape(x, 'KmsKeySet') for u, x in keyed.items()),
          sorted(users), len(keyed))
    periods = [(re.findall('<UserKeyPeriod>([^<]+)<', x), re.findall('<UserKeyOffset>([^<]+)<', x)) for x in roots]
    limits = [re.findall(r'<Valid(?:From|To)>([^<]+)<', x) for x in keyed.values()]
    check('it tells how long key material may be used: the key period and offset of the certificate, the validity of each key set', '5.3.1.2/p2/-2',
          all(p and o for p, o in periods) and all(len(v) == 2 and v[0] < v[1] for v in limits), 'period, offset, validity', (periods[0], limits[0]),
          'the clause does not say what the policy is; these are the fields of annex D.3 that limit the use')
    gms = next((u for u in seen['keyprov'] if u.startswith('https://')), None)
    asked = next((c for c in by_client.values() if any(gms and f'<UserUri>{gms}<' in x for x in c.get('keyprov', []))), {})
    ue = next(iter(keyed.values()))
    own = seen['keyprov'].get(gms, '')
    check('the GMS gets the same information as a UE, for a Server URI', '7.3.3.1/p1',
          bool(gms) and shape(own, 'KmsKeySet') == shape(ue, 'KmsKeySet') and shape(asked['init'][0], 'KmsCertificate') == shape(roots[0], 'KmsCertificate'),
          sorted(shape(ue, 'KmsKeySet')), (gms, sorted(shape(own, 'KmsKeySet'))))


# ------------------------------------------------------------------------------
def behind_proxy(outs, lab):
    """SEC.K4."""
    result = json.loads((lab / 'artifacts/kms-transport-keys.json').read_text())
    seen = result['observations'].get('kms_via_proxy', {})
    events = result['observations']['kms_events']
    signed = sum(e['event'] == 'kms_signed_request' for e in events)
    wrapped = sum(e['event'] == 'kms_protected_response' for e in events)
    asked = seen.get('requests', [])
    for side, out in outs.items():
        out.check('SEC.K4', side, 'through the HTTP proxy every request is signed and every key set comes wrapped under the TrK', names('5.3.2/p13'),
                  result['passed'] and len(asked) >= 4 and signed >= len(asked) and wrapped >= len(asked),
                  'as many as requests', dict(requests=len(asked), signed=signed, wrapped=wrapped, clients=seen.get('clients')),
                  'the client refuses to start without a TrK for each of its identities (unit test transport_key_config)')


# ------------------------------------------------------------------------------
def main():
    """Judge the two labs and write the verdicts."""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--lab', type=Path, required=True)
    parser.add_argument('--proxy-lab', type=Path, required=True)
    parser.add_argument('--verdicts', type=Path, required=True)
    args = parser.parse_args()
    run = args.verdicts.name.split('-', 1)[1]
    outs = {
        'kms': Verdicts(args.verdicts, args.verdicts.name, 'openmcs-server'),
        'client': Verdicts(args.verdicts.parent / f'secc-{run}', f'secc-{run}', 'openmcs-client (Linux)', 'Client'),
    }
    given(outs['kms'], args.lab)
    behind_proxy(outs, args.proxy_lab)
    totals = [out.write(TITLES) for out in outs.values()]
    print(*totals)
    return 1 if any(t.get('fail') for t in totals) else 0


if __name__ == '__main__':
    sys.exit(main())
