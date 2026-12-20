#!/usr/bin/env python3
#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Drives a recorded lab through sign-in, message store access and group key changes; access_key_conformance.py judges it.

usage: access_key_scenario.py --compose <compose.json> --project <name>

The lab is prepared with prepare-prearranged-test.py --private-call --mcdata --mcvideo --msgstore --location
--group-management --protected --transport-keys, with https_recorder.py in front of the idms, kms, http-proxy, gms, cms
and message-store. The steps:
  1. tcpdump at the SIP core; the four clients are restarted, sign in and take their keys;
  2. a private call, a one-to-one SDS stored in the message store, and its synchronisation;
  3. the IdMS does not answer while client-c restarts; then it does;
  4. the IdMS answers with another state while client-b restarts; then with the right one;
  5. requests with good and bad tokens, from the client containers (security_probe.py);
  6. client-d is removed from the group, and added again while it runs (each run needs a fresh lab);
     the GMK that this change makes reaches the members with a spoilt signature.
Nothing is judged here: what was seen goes to artifacts/access-key.json and artifacts/access-key.pcap.

Specifications: TS 33.180 V19.4.0 (Rel-19) clauses 5.1, 5.7 and 8.6, annex B.
"""

import argparse
import json
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import security_probe  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
ROLES = ['client-a', 'client-b', 'client-c', 'client-d']
SERVICES = ('mcptt', 'mcvideo', 'mcdata')
KEYS = '3gpp:mc:ptt_key_management_service 3gpp:mc:video_key_management_service 3gpp:mc:data_key_management_service'
EVERY = ('openid 3gpp:mc:ptt_service 3gpp:mc:video_service 3gpp:mc:data_service 3gpp:mc:ptt_config_management_service '
         '3gpp:mc:video_config_management_service 3gpp:mc:data_config_management_service 3gpp:mc:ptt_group_management_service '
         '3gpp:mc:video_group_management_service 3gpp:mc:data_group_management_service ' + KEYS)  # fmt: skip
# Offers one TLS profile to each server; prints the version and suite agreed on, or the refusal.
TLS = r'''
import json, socket, ssl, sys
out = {}
for host in sys.argv[2:]:
    for name, low, high, suites in (("1.3", "TLSv1_3", "TLSv1_3", None), ("1.2 ECDHE-GCM", "TLSv1_2", "TLSv1_2", "ECDHE+AESGCM"),
            ("1.2 RSA key exchange", "TLSv1_2", "TLSv1_2", "AES128-GCM-SHA256:AES128-SHA"), ("1.2 CBC", "TLSv1_2", "TLSv1_2", "ECDHE-RSA-AES128-SHA256:ECDHE-ECDSA-AES128-SHA256"),
            ("1.1", "TLSv1_1", "TLSv1_1", "ALL:@SECLEVEL=0")):
        try:
            c = ssl.create_default_context(cafile=json.load(open(sys.argv[1]))["tls"]["ca_file"])
            c.minimum_version, c.maximum_version = ssl.TLSVersion[low], ssl.TLSVersion[high]
            if suites: c.set_ciphers(suites)
            with c.wrap_socket(socket.create_connection((host, 8443), 5), server_hostname=host.removesuffix("-real")) as s: got = [s.version(), s.cipher()[0]]
        except Exception as e: got = type(e).__name__ + ": " + str(e)[:90]
        out[host + " " + name] = got
print(json.dumps(out))
'''


# ------------------------------------------------------------------------------
class Lab:
    """The running lab."""

    # ------------------------------------------------------------------------------
    def __init__(self, compose, project):
        self.directory, self.project = Path(compose).resolve().parent, project
        self.artifacts = self.directory / 'artifacts'
        self.cli = [str(ROOT / '.cache/deps/docker-compose-linux-x86_64'), '-p', project, '-f', str(Path(compose).resolve())]
        self.configs = {r: json.loads((self.directory / f'generated/{r}.json').read_text()) for r in ROLES}
        self.seen = dict(restarts={r: [] for r in ROLES}, addresses={}, started=time.time())

    # ------------------------------------------------------------------------------
    def compose(self, *words):
        """One compose command; its output."""
        return subprocess.run(self.cli + list(words), check=True, capture_output=True, text=True, timeout=180).stdout

    # ------------------------------------------------------------------------------
    def status(self, role):
        """The role's status.json, or {} while it is missing, half written or of the run before its restart."""
        path = self.artifacts / role / 'status.json'
        try:
            restarted = (self.seen['restarts'].get(role) or [0])[-1]
            return json.loads(path.read_text()) if path.stat().st_mtime > restarted + 1 else {}
        except (FileNotFoundError, json.JSONDecodeError):
            return {}

    # ------------------------------------------------------------------------------
    def command(self, role, text):
        """One mcx-client console command."""
        self.compose('exec', '-T', role, 'mcx-client', '--config', f'/config/{role}.json', '--command', text)

    # ------------------------------------------------------------------------------
    def restart(self, *roles):
        """Restarts clients and notes when."""
        for role in roles:
            self.seen['restarts'][role].append(time.time())
        self.compose('restart', '-t', '2', *roles)
        self.addresses()

    # ------------------------------------------------------------------------------
    def addresses(self):
        """Notes which service has which address."""
        for cid in self.compose('ps', '-q').split():
            text = subprocess.run(['docker', 'inspect', '-f', '{{index .Config.Labels "com.docker.compose.service"}} {{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}', cid],
                                  check=True, capture_output=True, text=True).stdout.split()  # fmt: skip
            if len(text) == 2:
                self.seen['addresses'][text[1]] = text[0]

    # ------------------------------------------------------------------------------
    def wait(self, what, predicate, timeout=60):
        """Waits for a state the next step needs; the scenario cannot go on without it."""
        deadline = time.monotonic() + timeout
        while not predicate():
            if time.monotonic() > deadline:
                raise RuntimeError(f'{what}: not within {timeout} s')
            time.sleep(0.3)
        print('reached:', what, flush=True)

    # ------------------------------------------------------------------------------
    def ready(self, *roles):
        """Whether the clients are authorised for the three services and hold the group's GMK."""
        return all(s.get('authorized') and s.get('mcdata_authorized') and s.get('protected_ready') and s.get('mcvideo_group_key_id') for s in map(self.status, roles))

    # ------------------------------------------------------------------------------
    def brief(self, role):
        """What a client shows of its sign-in and keys."""
        s = self.status(role)
        return {k: s.get(k) for k in ('service_state', 'registered', 'signed_in', 'authorized', 'sign_in_error', 'protected_ready', 'group_key_id', 'mcvideo_group_key_id')} | dict(
            held_group_keys=(s.get('mcdata_protection') or {}).get('group_keys'), time=time.time())


# ------------------------------------------------------------------------------
def probes(lab):
    """Step 5: requests to the resource servers with good and bad tokens."""
    config = lab.configs['client-a']
    ends, user = config['endpoints'], config['mcdata']['user_id']
    group, oauth = config['mcptt']['group_id'], config['oauth']
    box = f"{ends['msgstore']}/nms/v1/mcdata/{urllib.parse.quote(user, safe='')}/objects/operations/search"
    search = dict(do='http', method='POST', url=box, headers={'Content-Type': 'application/json'}, body=json.dumps(dict(selectionCriteria=dict(maxEntries=5))))
    upload = dict(do='http', method='GET', url=ends['content'] + '/mcdata/files/none/none')
    document = dict(do='http', method='GET', url=f"{ends['gms']}/org.openmobilealliance.groups/global/byGroupID/{group}")
    steps = dict(signin=dict(do='signin', scope=EVERY))
    for name, request in (('store', search), ('content', upload), ('group', document)):
        steps[name + ' none'] = request
        for how in ('held', 'forged', 'unsigned'):
            steps[f'{name} {how}'] = dict(request, bearer=how)
    steps['other box'] = dict(search, url=box.replace('alice', 'bob'), bearer='held')
    for service in SERVICES:
        identity = config[service]['user_id']
        steps[f'keys {service}'] = dict(do='http', method='POST', url=f"{config['security']['kms_uri']}/keymanagement/identity/v1/keyprov/{urllib.parse.quote(identity, safe='')}", bearer='held')
        steps[f'profile {service}'] = dict(do='http', method='GET', bearer='held',
            url=f"{ends['cms']}/org.3gpp.{service}.user-profile/users/{identity}/{service}-user-profile-1.xml")  # fmt: skip
    steps['discovery'] = dict(do='http', method='GET', url=oauth['issuer'] + '/.well-known/openid-configuration')
    steps['wrong secret'] = dict(do='http', method='POST', url=oauth['idms_token_endpoint'], body='grant_type=client_credentials',
                                 headers={'Content-Type': 'application/x-www-form-urlencoded', 'Authorization': 'Basic bm9ib2R5Om5vdGhpbmc='})  # fmt: skip
    steps['narrow'] = dict(do='signin', scope='openid 3gpp:mc:ptt_service')
    steps['store narrow'], steps['content narrow'], steps['group narrow'] = (dict(r, bearer='held') for r in (search, upload, document))
    steps['again'] = dict(do='signin', scope=EVERY)
    steps['expire'] = dict(do='expire')
    steps['store expired'], steps['content expired'], steps['group expired'] = (dict(r, bearer='held') for r in (search, upload, document))
    answers = security_probe.run(lab.cli, 'client-a', list(steps.values()))
    for answer in answers:
        if 'body' in answer:
            answer['body'] = answer['body'][:6000]
    lab.seen['probes'] = dict(zip(steps, answers))
    lab.seen['tls'] = json.loads(lab.compose('exec', '-T', 'client-a', 'python3', '-c', TLS, '/config/client-a.json', 'idms-real', 'message-store-real', 'http-proxy-real'))


# ------------------------------------------------------------------------------
def drive(lab):
    """Steps 1 to 6."""
    ids = {r: {s: lab.configs[r][s]['user_id'] for s in SERVICES} for r in ROLES}
    group = lab.configs['client-a']['mcptt']['group_id']
    lab.restart(*ROLES)
    lab.wait('four clients authorised with their keys', lambda: lab.ready(*ROLES), 120)

    lab.command('client-a', f"private {ids['client-b']['mcptt']} auto")
    lab.wait('a private call', lambda: all(lab.status(r).get('call_state') == 'active' for r in ('client-a', 'client-b')))
    lab.command('client-a', 'hangup')
    lab.command('client-a', 'mcdata-msgstore-ctrl enable all-private')
    time.sleep(2)
    lab.command('client-b', f"mcdata-msgstore-ctrl enable private={ids['client-a']['mcdata']}")
    time.sleep(2)
    lab.command('client-a', f"sds {ids['client-b']['mcdata']} words-kept-secret")
    time.sleep(4)
    for role in ('client-a', 'client-b'):
        lab.command(role, 'mcdata-msgstore sync')
    lab.wait('client-a holds the stored message', lambda: (lab.status('client-a').get('msgstore') or {}).get('objects'), 20)
    # What the message store keeps, as it lies in its data directory.
    lab.compose('cp', 'message-store-real:/data', str(lab.artifacts / 'message-store-data'))

    idms = lab.compose('ps', '-q', 'idms').strip()
    subprocess.run(['docker', 'pause', idms], check=True, capture_output=True)
    try:
        lab.restart('client-c')
        lab.seen['no idms'] = dict(since=time.time(), looks=[])
        for _ in range(20):
            time.sleep(1)
            lab.seen['no idms']['looks'].append(lab.brief('client-c'))
    finally:
        subprocess.run(['docker', 'unpause', idms], check=True, capture_output=True)
    lab.seen['no idms']['until'] = time.time()
    lab.wait('client-c authorised once the IdMS answers', lambda: lab.ready('client-c'), 150)
    lab.seen['no idms']['after'] = lab.brief('client-c')

    flag = lab.artifacts / 'alter-state-idms'
    flag.touch()
    try:
        lab.restart('client-b')
        lab.seen['other state'] = dict(since=time.time())
        time.sleep(12)
        lab.seen['other state'] |= dict(until=time.time(), seen=lab.brief('client-b'))
    finally:
        flag.unlink()
    lab.wait('client-b authorised with the right state', lambda: lab.ready('client-b'), 120)

    probes(lab)

    before = {r: lab.brief(r) for r in ROLES}
    lab.seen['removal'] = dict(time=time.time(), before=before, group=group, user=ids['client-d']['mcptt'])
    lab.command('client-b', f"group-member remove {group} {ids['client-d']['mcptt']}")
    lab.wait('the members hold a new GMK', lambda: all(lab.status(r).get('group_key_id') not in (None, before[r]['group_key_id']) for r in ROLES[:3]), 40)
    time.sleep(10)
    document = dict(do='http', method='GET', url=f"{lab.configs['client-d']['endpoints']['gms']}/org.openmobilealliance.groups/global/byGroupID/{group}", bearer='held')
    answer = security_probe.run(lab.cli, 'client-d', [dict(do='signin', scope=EVERY), document])[1]
    lab.seen['removal'] |= dict(after={r: lab.brief(r) for r in ROLES}, document=answer['status'], until=time.time())
    flag = lab.artifacts / 'spoil-key-gms'
    flag.touch()
    try:
        lab.seen['spoilt'] = dict(time=time.time())
        # With the IDs of all three services, as in the provisioned document.
        who = ids['client-d']
        entry = f"""<entry xmlns="urn:oma:xml:poc:list-service" uri="{who['mcptt']}">""" + ''.join(
            f'<{s}-{s}-id xmlns="urn:3gpp:ns:mcpttGroupInfo:1.0" uri="{who[s]}"/>' for s in ('mcvideo', 'mcdata')) + '</entry>'  # fmt: skip
        selector = urllib.parse.quote(f"""group/list-service/list/entry[@uri="{who['mcptt']}"]""", safe='')
        put = dict(do='http', method='PUT', url=f"{document['url']}/~~/{selector}", body=entry, headers={'Content-Type': 'application/xcap-el+xml'}, bearer='held')
        status = security_probe.run(lab.cli, 'client-b', [dict(do='signin', scope=EVERY), put])[1]['status']
        if status != 201:
            raise RuntimeError(f'client-d not added back: {status}')
        time.sleep(10)
        lab.seen['spoilt'] |= dict(until=time.time(), after={r: lab.brief(r) for r in ROLES})
    finally:
        flag.unlink()
    held = lab.seen['spoilt']['after']
    lab.wait('the members subscribed again and hold the new GMK', lambda: all(lab.status(r).get('group_key_id') != held[r]['group_key_id'] for r in ROLES[:3]), 75)
    lab.wait('the client added back while it runs holds the GMK of the members', lambda: lab.status('client-d').get('group_key_id') == lab.status('client-a').get('group_key_id') and lab.status('client-d').get('mcvideo_group_key_id') == lab.status('client-a').get('mcvideo_group_key_id'), 60)
    lab.seen['spoilt']['again'] = {r: lab.brief(r) for r in ROLES}


# ------------------------------------------------------------------------------
def main():
    """Run the steps with a capture at the SIP core and write what was seen."""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--compose', required=True)
    parser.add_argument('--project', required=True)
    args = parser.parse_args()
    if args.project == 'openmcx':
        parser.error('this scenario requires a separate test project')
    lab = Lab(args.compose, args.project)
    lab.addresses()
    name = f'{args.project}-capture'
    core = lab.compose('ps', '-q', 'sip-core').strip()
    log = lab.artifacts / 'access-key-capture.log'
    with open(lab.artifacts / 'access-key.pcap', 'wb') as out, open(log, 'wb') as err:
        tcpdump = subprocess.Popen(['docker', 'run', '--rm', '--name', name, '--network', f'container:{core}', '--cap-drop', 'ALL', '--cap-add', 'NET_RAW',
                                    'openmcx-dev:0.7', 'tcpdump', '-Z', 'root', '-i', 'eth0', '-U', '-s', '0', '-w', '-', 'tcp port 5060 or tcp port 5061'], stdout=out, stderr=err)  # fmt: skip
    try:
        lab.wait('the capture runs', lambda: b'listening on' in log.read_bytes(), 20)
        drive(lab)
        lab.seen['complete'] = True
    finally:
        subprocess.run(['docker', 'stop', '-t', '3', name], capture_output=True)
        tcpdump.wait(20)
        (lab.artifacts / 'access-key.json').write_text(json.dumps(lab.seen, indent=1))
    print('complete:', lab.artifacts / 'access-key.json')
    return 0


if __name__ == '__main__':
    sys.exit(main())
