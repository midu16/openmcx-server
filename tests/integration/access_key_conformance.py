#!/usr/bin/env python3
#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Sign-in, message store access and key handling of a lab that access_key_scenario.py drove, against TS 33.180.

usage: access_key_conformance.py --lab <lab directory> --tls-lab <lab directory> --renewal <capture>
                                 --unit <output of test_group_key_receipt> --verdicts <results>/sec-<yyyymmdd-hhmmss>

Reads the lab's artifacts: access-key.json (what the scenario saw), access-key.pcap (the SIP at the SIP core), https-*.jsonl
(https_recorder.py) and message-store-data. --lab was prepared with --debug-sip, so that its SIP can be read; --tls-lab
is the same without it, where every SIP connection must be TLS, as it is outside of tests. --renewal is the capture of a csk_renewal_scenario.py lab with confidentiality protection; --unit what the client's unit test of
that name printed, a result per sentence of clause 5.7.2 step 2. The checks of the servers go to <verdicts>,
those of the Linux client to <verdicts> with the prefix "secc-".

Specifications: TS 33.180 V19.4.0 (Rel-19) clauses 5.1, 5.2, 5.4 to 5.8, 8.6 and 9.2.1.4, annex B.
"""

import argparse
import base64
import json
import re
import sys
import urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import capture  # noqa: E402
import mikey_wire  # noqa: E402
from mikey_conformance import names  # noqa: E402
from verdicts import Verdicts  # noqa: E402

TITLES = {'SEC.A1': 'Sign-in: registration, state, identities', 'SEC.A2': 'Message store and content server: access',
          'SEC.A3': 'Keys before use', 'SEC.A4': 'Group keys on a change of membership', 'SEC.A5': 'A renewed CSK'}  # fmt: skip
ROLES = ['client-a', 'client-b', 'client-c', 'client-d']
SERVICES = ('mcptt', 'mcvideo', 'mcdata')
KEYPROV = '/keymanagement/identity/v1/keyprov/'
MC_ID = re.compile(r'\.mc(?:ptt|video|data)@')


# ------------------------------------------------------------------------------
def segments(path):
    """(time, source, destination, ports, sequence number, payload) of every TCP segment with data."""
    data, offset = Path(path).read_bytes(), 24
    while offset + 16 <= len(data):
        seconds, micro, length = (int.from_bytes(data[offset + i : offset + i + 4], 'little') for i in (0, 4, 8))
        frame = data[offset + 16 : offset + 16 + length]
        offset += 16 + length
        if len(frame) < 54 or frame[12:14] != b'\x08\x00' or frame[23] != 6:
            continue
        ip = frame[14:]
        body = ip[(ip[0] & 15) * 4 : int.from_bytes(ip[2:4], 'big')]
        payload = body[(body[12] >> 4) * 4 :]
        if payload:
            yield seconds + micro / 1e6, '.'.join(map(str, ip[12:16])), '.'.join(map(str, ip[16:20])), body[:4], int.from_bytes(body[4:8], 'big'), payload


# ------------------------------------------------------------------------------
def sip(path):
    """(time, source, destination, message) of the SIP in the clear, by time; the time is that of its first segment."""
    streams, out = {}, []
    for time, source, target, ports, number, payload in segments(path):
        streams.setdefault((source, target, ports), []).append((number, payload, time))
    for (source, target, _), parts in streams.items():
        first, marks, data, reached = parts[0][0], [], bytearray(), 0
        for at, payload, time in sorted(((number - first) % 2**32, payload, time) for number, payload, time in parts):
            if at + len(payload) > reached:  # as capture.stream(), with the time of each piece
                marks.append((len(data), time))
                data += payload[max(0, reached - at) :]
                reached = at + len(payload)
        text, position = data.decode('latin-1'), 0
        for message in capture.split(text):
            position = text.index(message, position)
            out.append(([t for at, t in marks if at <= position][-1], source, target, message))
            position += len(message)
    return sorted(out, key=lambda m: m[0])


# ------------------------------------------------------------------------------
def exchanges(lab, name):
    """The recorded exchanges of one server, oldest first."""
    rows = [json.loads(line) for line in (lab / f'artifacts/https-{name}.jsonl').read_text().splitlines()]
    for row in rows:
        row['headers'], row['answer_headers'] = dict(row['headers']), dict(row['answer_headers'])
        row['answer'], row['url'] = base64.b64decode(row['answer']), urllib.parse.unquote(row['path'])
    return sorted(rows, key=lambda r: r['time'])


# ------------------------------------------------------------------------------
class Seen:
    """Everything read of one lab."""

    # ------------------------------------------------------------------------------
    def __init__(self, lab):
        self.lab, self.note = lab, json.loads((lab / 'artifacts/access-key.json').read_text())
        if not self.note.get('complete'):
            raise SystemExit('the scenario did not run to its end')
        self.who = self.note['addresses']
        self.http = {n: [r for r in exchanges(lab, n) if r['time'] > self.note['started']] for n in ('idms', 'kms', 'gms', 'cms', 'http-proxy', 'message-store')}
        self.sip = sip(lab / 'artifacts/access-key.pcap')
        self.configs = {r: json.loads((lab / f'generated/{r}.json').read_text()) for r in ROLES}
        self.ids = {r: {s: c[s]['user_id'] for s in SERVICES} for r, c in self.configs.items()}
        self.impu = {c['sip']['identity']: r for r, c in self.configs.items()}

    # ------------------------------------------------------------------------------
    def client_of(self, address):
        """The service behind an address."""
        return self.who.get(address, address)

    # ------------------------------------------------------------------------------
    def party(self, message, field):
        """The client whose IMPU is in the From or To of a message, or None."""
        found = re.search(rf'(?im)^{field}[ \t]*:[^\r\n]*?<?(sips?:[^>;\s]+)', message.split('\r\n\r\n')[0])
        return self.impu.get(found.group(1)) if found else None

    # ------------------------------------------------------------------------------
    def provisioned(self, role, when):
        """The services whose keys a client got between its last restart before `when` and then."""
        since = max([t for t in self.note['restarts'][role] if t <= when] or [0])
        return {s for s in SERVICES for r in self.http['kms'] if self.client_of(r['client']) == role and since <= r['time'] <= when
                and r['status'] == 200 and r['url'].endswith(KEYPROV + self.ids[role][s])}  # fmt: skip


# ------------------------------------------------------------------------------
def signing_in(seen, server, client):
    """SEC.A1."""
    note, probe = seen.note, seen.note['probes']
    quiet, other = note['no idms'], note['other state']
    look = quiet['looks'][-1]
    inner = [(t, m) for t, source, _, m in seen.sip if m.startswith('REGISTER') and seen.client_of(source) == 'client-c' and note['restarts']['client-c'][-1] < t < quiet['until']]  # fmt: skip
    token = [r['time'] for r in seen.http['idms'] if seen.client_of(r['client']) == 'client-c' and r['path'].startswith('/token') and r['status'] == 200 and r['time'] > quiet['since']]
    client('SEC.A1', 'without an answer of the IdMS the client registers with the SIP core all the same', '5.1.3.2.1/p2',
           bool(inner) and look['registered'] is True and look['authorized'] is False, 'registered before any token', (len(inner), look))
    client('SEC.A1', 'and the REGISTER has no access token', '5.1.3.2.1/p2#2',
           bool(inner) and not any('access-token' in m for _, m in inner) and bool(token) and quiet['after']['authorized'] is True,
           'no token in it; authorised after the token came', (len(inner), quiet['after']['service_state']))
    client('SEC.A1', "registered but not authorised, the client is in the 'limited service' state", '5.1.1/p11', look['service_state'] == 'limited', 'limited', look['service_state'])
    client('SEC.A1', 'limited services (an anonymous emergency communication) in that state', '5.1.1/p11#2', 'unchecked', note='the client offers none; no stage 3 specification of MCX has a procedure for it')
    after = [r['path'].split('?')[0] for r in seen.http['idms'] if seen.client_of(r['client']) == 'client-b' and note['restarts']['client-b'][-1] < r['time'] < other['until']]
    client('SEC.A1', 'a code that comes with another state is not exchanged for a token', 'B.4.2.3/p2#2', '/userauth' in after and '/token' not in after and not other['seen']['authorized'],
           'no token request', (after, other['seen']['sign_in_error']))
    server('SEC.A1', 'idms', 'a state changed on the way gets no token request from the client', 'B.4.2.3/p2#2', '/userauth' in after and '/token' not in after, 'no token request', after)

    site = json.loads((seen.lab / 'generated/site.json').read_text())
    asked = {urllib.parse.parse_qs(urllib.parse.urlsplit(r['path']).query).get('client_id', [''])[0] for r in seen.http['idms'] if r['path'].startswith('/authorize')}
    client('SEC.A1', 'the client is registered with the IdMS', 'B.3/p1', asked == {site['oauth_client_id']}, site['oauth_client_id'], asked)
    scopes = [urllib.parse.parse_qs(urllib.parse.urlsplit(r['path']).query)['scope'][0].split() for r in seen.http['idms'] if r['path'].startswith('/authorize') and seen.client_of(r['client']) in ROLES]
    located = [s for s in scopes if '3gpp:mc:location_management_service' in s]
    client('SEC.A1', 'a client that uses the location management server asks for its scope', 'B.4.2.2/p2/-13', 'pass' if located else 'unchecked', 'in scope', f'{len(located)} of {len(scopes)} requests',
           '' if located else 'the clients of this lab do not use the server')
    client('SEC.A1', 'the recording scope', 'B.4.2.2/p2/-14', 'unchecked', note='recording is not in the present edition')
    server('SEC.A1', 'idms', 'a token scoped for recording services', '5.1.3.1/p6', 'unchecked', note='recording is not in the present edition')

    basic = [r for r in seen.http['idms'] if r['path'].startswith('/token') and r['headers'].get('authorization', '').startswith('Basic ') and seen.client_of(r['client']) not in ROLES]
    pairs = [base64.b64decode(r['headers']['authorization'][6:]).decode().partition(':') for r in basic]
    wrong = probe['wrong secret']
    client('SEC.A1', 'HTTP Basic at the token endpoint as RFC 6749: ID and secret form-encoded, and a wrong one answered 401 with a challenge', 'B.4.2.1/p3',
           bool(pairs) and all(i and s and urllib.parse.quote(urllib.parse.unquote_plus(i), safe='') == i.replace('+', '%20') for i, _, s in pairs) and all(r['status'] == 200 for r in basic)
           and wrong['status'] == 401 and wrong['headers'].get('www-authenticate', '').startswith('Basic'),
           'well-formed, 200; 401', (sorted({i for i, _, _ in pairs}), wrong['status']), 'the key management clients of the GMS and the MC servers: the MCX client has no secret')
    client('SEC.A1', 'a client with credentials uses them at the token endpoint', 'B.5.2/p6', 'unchecked', note='the IdMS gives the MCX client none (a public client with PKCE)')

    found = json.loads(probe['discovery']['body'])
    first = probe['signin']
    claims = first['token']['access_token']['claims']
    need = {'issuer', 'authorization_endpoint', 'token_endpoint', 'jwks_uri', 'response_types_supported', 'subject_types_supported', 'id_token_signing_alg_values_supported'}
    identity = first['token']['id_token']
    server('SEC.A1', 'idms', 'OpenID Connect 1.0: discovery with its required fields, the code flow, an ID token signed by the published key', '5.1.2.2/p9 5.1.2.1/p4',
           need <= set(found) and first['token']['status'] == 200 and identity['signature_good'] and identity['claims']['iss'] == found['issuer'] and identity['claims'].get('nonce') == first['asked']['nonce'],
           'all', sorted(need - set(found)) or identity['header'])
    server('SEC.A1', 'idms', 'exp and expires_in limit the validity of a token: past it the resource servers refuse it', 'B.12/p1',
           claims['exp'] - claims['iat'] == first['token']['fields']['expires_in'] and all(probe[f'{n} expired']['status'] == 401 and probe[f'{n} held']['status'] in (200, 404) for n in ('store', 'content', 'group')),
           401, [probe[f'{n} expired']['status'] for n in ('store', 'content', 'group')])
    mine = seen.ids['client-a']
    server('SEC.A1', 'idms', "the IdMS has the user's MC ID and MC service IDs and puts those of the user in the token", '5.1.2.1/p11 5.1.2.1/p11#2 5.1.2.1/p22/-1',
           bool(claims.get('mc_id')) and all(claims.get(f'{s}_id') == mine[s] for s in SERVICES), mine, {k: v for k, v in claims.items() if k.endswith('_id')})
    keys = {s: probe[f'keys {s}'] for s in SERVICES}
    server('SEC.A1', 'kms', 'the KMS has a key set for each MC service ID', '5.1.2.1/p22/-2',
           all(a['status'] == 200 and f'<UserUri>{mine[s]}</UserUri>' in a['body'] for s, a in keys.items()), 200, {s: a['status'] for s, a in keys.items()})
    profiles = {s: probe[f'profile {s}'] for s in SERVICES}
    server('SEC.A1', 'cms', 'each MC service ID has its user profile', '5.1.2.1/p22/-3', all(a['status'] == 200 and mine[s] in a['body'] for s, a in profiles.items()), 200, {s: a['status'] for s, a in profiles.items()})
    server('SEC.A1', 'gms', 'the group document lists the MC service IDs of its members', '5.1.2.1/p22/-4', probe['group held']['status'] == 200 and mine['mcptt'] in probe['group held']['body'], mine['mcptt'], probe['group held']['status'])

    heads = [(seen.client_of(s), m.split(None, 1)[0], line) for _, s, _, m in seen.sip for line in m.split('\r\n\r\n')[0].split('\r\n') if MC_ID.search(line)]
    setup = [n for n in ('sip-db.sql', 'kamailio.cfg') if MC_ID.search((seen.lab / f'generated/{n}').read_text())]
    shown = {service: set() for service in SERVICES}  # a message to or from a client that shows the service ID of that user
    for _, source, target, message in seen.sip:
        for role in {seen.client_of(source), seen.client_of(target)} & set(ROLES):
            for service in SERVICES:
                if seen.ids[role][service] in message:
                    kind = re.search(r'(?im)^cseq[ \t]*:[ \t]*\d+[ \t]+(\w+)', message)
                    bodies = [t for t, body in re.findall(r'(?is)content-type:[ \t]*([^\r\n;]+).*?\r\n\r\n(.*?)(?=\r\n--|\Z)', message) if seen.ids[role][service] in body]
                    shown[service].add((role, kind and kind[1], bodies[-1] if bodies else 'header'))
    for service, ref in zip(SERVICES, ('5.1.3.1/p5#2', '5.1.3.1/p7#2', '5.1.3.1/p8#2')):
        server('SEC.A1', 'sip', f'with XML confidentiality protection on, the SIP core cannot see which {service} ID belongs to an IMPU: not in its user data or routing, a header field or a body', ref,
               bool(seen.sip) and not heads and not setup and not shown[service], 'none', (heads[:3], setup, sorted(shown[service], key=str)))
    server('SEC.A1', 'kms', 'an InterKMRec is given with the keys', '5.1.3.1/p4#2', 'unchecked', note='no InterKMRec exists: interworking is not in the present edition')
    bad = {k: v for k, v in note['tls'].items() if ('RSA key' in k or 'CBC' in k or k.endswith(' 1.1')) == isinstance(v, list)}
    server('SEC.A1', 'tls', 'the TLS profile: 1.3 and 1.2 with ECDHE and GCM; no RSA key exchange, CBC or 1.1', 'B.12/p4', not bad, 'accepted, refused', bad or len(note['tls']))
    server('SEC.A1', 'tls', 'PSK TLS', 'B.12/p5', 'unchecked', note='not supported, which the text allows')


# ------------------------------------------------------------------------------
def storing(seen, secure, server, client):
    """SEC.A2."""
    probe = seen.note['probes']
    store = [r for r in seen.http['http-proxy'] if r['path'].startswith('/msgstore/') and seen.client_of(r['client']) in ROLES]
    claims = lambda r: json.loads(base64.urlsafe_b64decode(r['headers']['authorization'].split('.')[1] + '=='))  # noqa: E731
    own = [r for r in store if r['status'] == 200]
    client('SEC.A2', 'a request of the message store client has a token scoped for MCData', '8.6.0/p10', bool(own) and all('3gpp:mc:data_service' in claims(r)['scope'].split() for r in own), 'data_service', len(own))
    codes = lambda name: [probe[f'{name} {how}']['status'] for how in ('held', 'none', 'forged', 'unsigned', 'expired', 'narrow')]  # noqa: E731
    refused = lambda name: codes(name)[1:] == [403, 401, 401, 401, 403]  # noqa: E731
    server('SEC.A2', 'message store', 'a token with the MCData scope is taken, one without it refused', '8.6.0/p10', codes('store')[0] == 200 and probe['store narrow']['status'] == 403, (200, 403), codes('store'))
    server('SEC.A2', 'message store', 'no token, a forged, unsigned or expired one: refused', '8.6.0/p10#2', codes('store')[0] == 200 and refused('store'), '200 403 401 401 401 403', codes('store'))
    server('SEC.A2', 'message store', 'the signature is validated', '8.6.0/p10#3', probe['store held']['status'] == 200 and probe['store forged']['status'] == 401 and probe['store unsigned']['status'] == 401, '200 401 401', codes('store'))
    server('SEC.A2', 'message store', "another user's box is refused", 'TS 33.180 8.6.0', probe['other box']['status'] == 403, 403, probe['other box']['status'])
    server('SEC.A2', 'content server', 'the HTTP capability of the MCData server takes a token with the MCData scope, not one without it', '8.6.0/p12', codes('content')[0] == 404 and probe['content narrow']['status'] == 403,
           'no such file; 403', codes('content'))
    server('SEC.A2', 'content server', 'no token, a forged, unsigned or expired one: refused', '8.6.0/p12#2', codes('content')[0] == 404 and refused('content'), '404 403 401 401 401 403', codes('content'))
    files = [p.read_bytes() for p in sorted((seen.lab / 'artifacts/message-store-data').rglob('*')) if p.is_file()]
    raw = b'\n'.join(files)
    words = b'words-kept-secret'
    coded = [base64.b64encode(b' ' * i + words)[(4 if i else 0) : -4] for i in range(3)]
    held = [f for f in files if f[:1] == b'\x43' and len(f) > len(words)]  # DATA PAYLOAD (3) with the 'protected' bit
    server('SEC.A2', 'message store', 'the stored payload of a protected message is protected', '8.6.0/p13', b'alice.mcdata' in raw and bool(held) and words not in raw and not any(c in raw for c in coded),
           'a protected payload, no clear text', (len(files), len(held)), 'under the PCK of the two users: the store cannot read it; the attributes (From, To, Date) are in the clear')
    direct = [r for r in seen.http['message-store'] if seen.client_of(r['client']) == 'mcdata-server']
    around = [r for r in seen.http['http-proxy'] if seen.client_of(r['client']) == 'mcdata-server' and r['path'].startswith('/msgstore')]
    tls = lambda rows: bool(rows) and all(r['tls'] in ('TLSv1.2', 'TLSv1.3') for r in rows)  # noqa: E731
    server('SEC.A2', 'MCData-7', 'the client reaches the message store over HTTPS', '8.6.1.1/p2', tls(store), 'TLS', len(store))
    server('SEC.A2', 'MCData-8', 'the MCData server reaches the message store directly, not over the HTTP proxy', '8.6.1.2/p1', bool(direct) and not around, 'direct', (len(direct), len(around)))
    server('SEC.A2', 'MCData-8', 'and over HTTPS', '8.6.1.2/p2', tls(direct), 'TLS', len(direct))
    server('SEC.A2', 'MCData-7', 'SIP on MCData-7', '8.6.1.1/p3', 'unchecked', note='the message store has no SIP interface')
    server('SEC.A2', 'MCData-8', 'SIP on MCData-8', '8.6.1.2/p3', 'unchecked', note='the message store has no SIP interface')
    proxied = seen.http['http-proxy']
    server('SEC.A2', 'MCData-cap', 'HTTP on MCData-cap-n is HTTPS', '8.6.1.3/p2', tls(proxied) and all(isinstance(seen.note['tls'][f'http-proxy-real {v}'], list) for v in ('1.3', '1.2 ECDHE-GCM')), 'TLS', len(proxied))
    sent = [payload for _, _, _, _, _, payload in segments(secure / 'artifacts/access-key.pcap')]
    clear = [p[:30] for p in sent if capture.START.search(p[:200].decode('latin-1'))]
    data = [m for _, _, _, m in seen.sip if 'mcdata-signalling' in m.lower()]
    server('SEC.A2', 'MCData-cap', 'SIP on MCData-cap-n (an SDS) is inside TLS on every hop', '8.6.1.3/p3', bool(sent) and not clear and bool(data), 'no SIP in the clear', (len(sent), clear[:2], len(data)))


# ------------------------------------------------------------------------------
def keyed(seen, server, client):
    """SEC.A3."""
    events = dict(csk=[], call=[], gmk=[])
    for time, source, target, message in seen.sip:
        method, lower = message.split(None, 1)[0], message.lower()
        if method == 'PUBLISH' and 'application/mikey' in lower and seen.party(message, 'From'):
            service = next((s for s in SERVICES if f'{s}-info' in lower), 'mcptt')
            events['csk'].append((time, seen.party(message, 'From'), service))
        if method == 'INVITE' and 'a=key-mgmt' in lower and seen.client_of(target).endswith('-server') and seen.party(message, 'From'):
            events['call'].append((time, seen.party(message, 'From'), 'mcptt'))
            events['call'].append((time, 'client-b', 'mcptt'))  # the callee of the scenario's call
        if method == 'NOTIFY' and re.search(r'<(?:\w+:)?GKTP', message) and seen.party(message, 'To'):
            events['gmk'].append((time, seen.party(message, 'To'), 'mcptt' if seen.client_of(source) == 'mcptt-server' else 'mcvideo'))
    late = {k: [e for e in rows if e[2] not in seen.provisioned(e[1], e[0])] for k, rows in events.items()}
    good = lambda k: bool(events[k]) and not late[k]  # noqa: E731
    count = lambda k: late[k][:3] or f'{len(events[k])} after the keys of their user'  # noqa: E731
    everyone = {e[1] for e in events['csk']} == set(ROLES)
    for out in (client, lambda case, *rest: server(case, 'kms', *rest)):
        out('SEC.A3', 'a CSK is uploaded only by a client that the KMS has given the keys of that identity', '5.4/p4', good('csk') and everyone, 'keys first', count('csk'))
        out('SEC.A3', 'a private call starts only after the KMS has given both users their keys', '5.2.2/p2', good('call'), 'keys first', count('call'))
    client('SEC.A3', 'both clients of a private call have their keys before the PCK is sent', '5.6/p1', good('call'), 'keys first', count('call'))
    client('SEC.A3', 'the CSK goes to the server in the SIP PUBLISH', '5.4/p1', good('csk'), 'application/mikey in PUBLISH', len(events['csk']))
    client('SEC.A3', 'each client has its keys before a GMK is sent to it', '5.7.1/p1 5.7.2/p4/0)', good('gmk') and {e[1] for e in events['gmk']} == set(ROLES), 'keys first', count('gmk'))
    client('SEC.A3', 'each client has its keys before the server may send it a group key or CSK', '5.8.1/p2', good('csk'), 'keys first', count('csk'))
    lines = lambda who, rows: [r['time'] for r in rows if seen.client_of(r['client']) == who and KEYPROV in r['url'] and r['status'] == 200]  # noqa: E731
    everything = exchanges(seen.lab, 'kms')
    first_gmk = min(r['time'] for r in exchanges(seen.lab, 'gms') if r['url'].startswith('/internal/gktp') and r['status'] == 200)
    own = lines('gms-real', [r for r in everything if '/org.openmobilealliance.groups' in r['url']])
    server('SEC.A3', 'gms', 'the GMS gets the keys of its Server URI from the KMS before it gives out a GMK', '5.7.1/p1#2 5.7.2/p4/0)#2', bool(own) and own[0] < first_gmk, 'keys first', (len(own), round(first_gmk - own[0], 2) if own else None))
    served = {s: [r for r in everything if seen.client_of(r['client']) == f'{s}-server' and r['url'].endswith(f'{KEYPROV}sip:{s}@mcx.test') and r['status'] == 200] for s in SERVICES}
    server('SEC.A3', 'kms', 'each MC server has got the keys of its own identity (MDSI) from the KMS', '5.8.1/p2#2', all(served.values()), 'one or more each', {s: len(r) for s, r in served.items()})
    told = {(r, s) for _, r, s in events['gmk']}
    server('SEC.A3', 'gms', 'the GMK reaches every client of the group in a notification with the MIKEY payload', '5.7.2/p4+2/1)', {r for r, s in told if s == 'mcptt'} == set(ROLES), ROLES, sorted(told))


# ------------------------------------------------------------------------------
def identity_of(message):
    """What a response has in common with its request: Call-ID and CSeq."""
    head = message.split('\r\n\r\n')[0]
    return tuple(re.search(rf'(?im)^{field}[ \t]*:[ \t]*([^\r\n]+)', head).group(1).strip() for field in ('call-id', 'cseq'))


# ------------------------------------------------------------------------------
def membership(seen, unit, server, client):
    """SEC.A4."""
    note, gone = seen.note['removal'], 'client-d'
    asked = [(r['time'], r['status'], r['url']) for r in seen.http['gms'] if r['url'].startswith('/internal/gktp') and note['group'] in r['url']]
    denied = [a for a in asked if a[0] > note['time'] and seen.ids[gone]['mcptt'] in a[2]]
    server('SEC.A4', 'gms', 'the group document and its GMK need a token for group management and membership', '5.7.3/p2#2',
           seen.note['probes']['group narrow']['status'] == 403 and note['document'] == 403 and any(a[1] == 403 for a in denied[:40]), '403 403 403',
           (seen.note['probes']['group narrow']['status'], note['document'], [a[1] for a in denied][:3]))
    joined = {r: min((t for t, s, _, m in seen.sip if m.startswith('NOTIFY') and seen.party(m, 'To') == r and re.search(r'<(?:\w+:)?GKTP', m)), default=0) for r in ROLES}
    asks = {r: min((t for t, _, target, m in seen.sip if m.startswith('SUBSCRIBE') and seen.party(m, 'From') == r and 'xcap-diff' in m and seen.client_of(target).endswith('-server')), default=0) for r in ROLES}
    signed = {r: min((x['time'] for x in seen.http['idms'] if x['path'].startswith('/token') and x['status'] == 200 and seen.client_of(x['client']) == r), default=0) for r in ROLES}
    server('SEC.A4', 'gms', 'a user signs in, subscribes to the group, and only then gets the GMK', '5.7.3/p2', all(0 < signed[r] < asks[r] < joined[r] for r in ROLES), 'that order',
           {r: (round(asks[r] - signed[r], 2), round(joined[r] - asks[r], 2)) for r in ROLES})
    old, new = note['before'][gone]['group_key_id'], note['after']
    server('SEC.A4', 'gms', 'the members that stay get a new GMK, the removed one does not', 'TS 33.180 5.7.3', all(new[r]['group_key_id'] not in (None, old) for r in ROLES[:3]) and new[gone]['group_key_id'] == old, 'new, old', {r: new[r]['group_key_id'] for r in ROLES})
    kept = (note['before'][gone]['held_group_keys'], new[gone]['held_group_keys'])
    client('SEC.A4', 'a client removed from a group deletes its GMK at once', '5.7.3/p3 5.7.3/p3#2', kept[1] is not None and kept[1] < kept[0], 'one GMK less', f'{kept[0]} before, {kept[1]} after {note["until"] - note["time"]:.0f} s',
           'a GMK kept still opens MCData payloads until it expires')
    server('SEC.A4', 'gms', 'the GMS says that a GMK is shared with an MC Security Gateway', '5.7.2/p7', 'unchecked', note='no security gateway can be in a group: interworking is not in the present edition')

    spoilt = seen.note['spoilt']
    sent = {}
    for time, _, target, message in seen.sip:
        if spoilt['time'] < time < spoilt['until'] and message.startswith('NOTIFY') and re.search(r'<(?:\w+:)?GKTP', message) and seen.client_of(target) in ROLES:
            sent[identity_of(message)] = seen.client_of(target)
    codes = {}
    for time, source, _, message in seen.sip:
        if message.startswith('SIP/2.0') and identity_of(message) in sent and seen.client_of(source) == sent[identity_of(message)]:
            codes.setdefault(seen.client_of(source), set()).add(int(message.split()[1]))
    members = ROLES[:3]
    refused = all(codes.get(r) and min(codes[r] - {100}, default=0) >= 400 for r in members)
    same = all(spoilt['after'][r]['group_key_id'] == new[r]['group_key_id'] for r in members)
    server('SEC.A4', 'gms', 'a GMK whose signature fails is answered with an error to the notifier of the GMS, and not taken', '5.7.2/p4+2/2)#4', refused and same, '4xx or 5xx; the GMK before', (codes, same),
           'the Linux client')
    again = {r: spoilt['again'][r]['group_key_id'] for r in members}
    client('SEC.A4', 'after a refused GMK the client subscribes again and gets a good one', 'TS 33.180 5.7.2', all(k not in (None, new[r]['group_key_id']) for r, k in again.items()), 'a new GMK', again)
    back = spoilt['again']['client-d']['group_key_id']
    client('SEC.A4', 'a client added back to the group while it runs gets the GMK of the members', 'TS 33.180 5.7.2', back is not None and back in again.values(), 'the GMK of the members', back)
    for name in ('', '#2', '#5'):
        lines = re.findall(rf'(?m)^req 33\.180:5\.7\.2/p4\+2/2\){name} (pass|fail): (.*)$', unit)
        for result, what in lines or [('unchecked', 'not in the unit test output')]:
            client('SEC.A4', f'unit test group_key_receipt: {what}', f'5.7.2/p4+2/2){name}', result, 'pass', result)


# ------------------------------------------------------------------------------
def renewed(path, server, client):
    """SEC.A5: after a CSK download the client's signalling is under the new CSK, and the old one is gone."""
    rows, held = [], {}
    number = lambda text: int.from_bytes(base64.b64decode(text), 'big')  # noqa: E731
    for _, _, _, message in sip(path):
        head = message.split('\r\n\r\n')[0]
        party = lambda field: re.search(rf'(?im)^{field}[ \t]*:[^\r\n]*?<?(sips?:[^>;\s]+)', head).group(1)  # noqa: E731, B023
        mikey = re.search(r'(?is)content-type:\s*application/mikey.*?\r\n\r\n([A-Za-z0-9+/=\s]+)', message)
        if message.startswith('MESSAGE') and mikey:
            user = party('To')
            rows.append(dict(user=user, earlier=[r['new'] for r in rows if r['user'] == user] + [held.get(user)], new=mikey_wire.decode(base64.b64decode(''.join(mikey.group(1).split())))['csb_id'], used=[]))
        elif message.split(None, 1)[0] in ('PUBLISH', 'SUBSCRIBE', 'INVITE', 'BYE', 'MESSAGE', 'INFO'):
            for name in re.findall(r'<(?:\w+:)?KeyName>([^<]+)<', message):
                user, key = party('From'), number(name)
                held[user] = key
                for row in [r for r in rows if r['user'] == user][-1:]:
                    row['used'].append(key)
    shown = [(r['user'], hex(r['new']), sorted({hex(k) for k in r['used']})) for r in rows]
    with_traffic = [r for r in rows if r['used']]
    for out in (client, lambda case, *rest: server(case, 'mcptt', *rest)):
        out('SEC.A5', 'after the key download the uplink signalling is under the new CSK', '9.2.1.4/p2/-2', bool(with_traffic) and all(set(r['used']) == {r['new']} for r in with_traffic), 'the CSK-ID of the download', shown)
        out('SEC.A5', 'and no more under an earlier one', '9.2.1.4/p2/-1', bool(with_traffic) and not any(set(r['earlier']) & set(r['used']) for r in with_traffic), 'never again', [([hex(k) for k in r['earlier'] if k], shown[rows.index(r)]) for r in with_traffic])


# ------------------------------------------------------------------------------
def main():
    """Judge the lab and write the verdicts of the servers and of the client."""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--lab', type=Path, required=True)
    parser.add_argument('--tls-lab', type=Path, required=True)
    parser.add_argument('--renewal', type=Path, required=True)
    parser.add_argument('--unit', type=Path, required=True)
    parser.add_argument('--verdicts', type=Path, required=True)
    args = parser.parse_args()
    run = args.verdicts.name.split('-', 1)[1]
    servers = Verdicts(args.verdicts, args.verdicts.name, 'openmcs-server')
    clients = Verdicts(args.verdicts.parent / f'secc-{run}', f'secc-{run}', 'openmcs-client (Linux)', 'Client')
    exact = lambda ref: ref if ref.startswith('TS ') else names(ref)  # noqa: E731

    # ------------------------------------------------------------------------------
    def server(case, step, name, ref, ok, want='', got='', note=''):
        servers.check(case, step, name, exact(ref), ok, want, got, note)

    # ------------------------------------------------------------------------------
    def client(case, name, ref, ok, want='', got='', note=''):
        clients.check(case, 'client', name, exact(ref), ok, want, got, note)

    seen = Seen(args.lab)
    signing_in(seen, server, client)
    storing(seen, args.tls_lab, server, client)
    keyed(seen, server, client)
    membership(seen, args.unit.read_text(), server, client)
    renewed(args.renewal, server, client)
    totals = servers.write(TITLES), clients.write(TITLES)
    print(json.dumps(dict(servers=totals[0], client=totals[1])), args.verdicts)
    return 1 if any(t.get('fail') for t in totals) else 0


if __name__ == '__main__':
    sys.exit(main())
