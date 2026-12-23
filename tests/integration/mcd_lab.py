#!/usr/bin/env python3
#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""The lab of the active MCData server probe (mcd_conformance.py): a debug-SIP MCData lab (SIP over TCP, MCData bodies
in clear, MSRP over TCP) with probe users and groups for every refusal of TS 24.282 clauses 9 to 25.

usage: mcd_lab.py prepare <lab dir> --project mcdp --images <server tag> --client-images <client tag> --suite <suite>
                  [--split [--scripted-peers]] [--protected]
       (--protected: XML and signalling payloads protected, with the CSK each crafted UA uploads and, with --split, the
       SPKs of the servers: mcd_cases_prot.py, probe lab mcdpx)
       mcd_lab.py probe-users <lab dir>     (only the users and groups, on a lab prepared otherwise; run again to change)

The users (USERS; one idle container "probe" serves them, mcv_sip.py runs in it):
  probe-a, probe-b, probe-c  every MCData right, one-to-one with every probe user
  probe-n   may not transmit data, no right at all (may take part in ad hoc group communications)
  probe-l   may transmit data to probe-a only, at most 100 octets, takes one-to-one data from probe-a only, no
            emergency, alert, cancel, ad hoc, affiliation, regroup or store right
  probe-k   may start emergencies, imminent peril and alerts but cancel none; implicitly affiliated to data-implicit
  probe-m   every right, at most 2 affiliations (N2), but may cancel no alert, and of one-to-one alerts may send them to probe-b only
The groups (GROUPS): see there. Nobody is affiliated at the start.
"""

import argparse
import copy
import hashlib
import json
import os
import secrets
import subprocess
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FLAGS = ['--mcdata', '--debug-sip', '--log-level', 'debug', '--msgstore', '--functional-alias', '--group-management',
         '--location', '--mcdata-pre-established', '--regroup']
PROTECTED_FLAGS = ['--protected', '--xml-protection', '--key-parameters-iei', '0x79']
CONTAINER = 'probe'
NAMES = ('probe-a', 'probe-b', 'probe-c', 'probe-n', 'probe-l', 'probe-k', 'probe-m')
SLOTS = {name: slot for slot, name in enumerate(NAMES)}      # mcv_sip.py: SIP port 5071 + slot, media 20000 + 1000 * slot
FULL = dict(transmit_data=True, targets='*', incoming_any=True, max_data_1to1=8192, functional_alias_takeover=True, functional_alias_query=True,
            functional_alias_binding=True, emergency_alert=True, alert_cancel=True, alert_cancel_any_user=True,
            organization='Probe', adhoc=True, adhoc_participation=True, request_affiliated_groups=True,
            affiliate_others=True, release_any_user=True, emergency_private=True, emergency_private_cancel=True,
            emergency_private_any=True, emergency_group=True, emergency_group_cancel=True, imminent_peril=True,
            imminent_peril_cancel=True, store_comms=True, store_private_comms=True, store_group_comms=['data-field'],
            adhoc_alert=True, adhoc_alert_cancel=True)
USERS = {
    'probe-a': FULL, 'probe-b': FULL, 'probe-c': FULL,
    'probe-n': dict(transmit_data=False, adhoc_participation=True),
    'probe-l': dict(transmit_data=True, targets=['probe-a'], incoming_from=['probe-a'], max_data_1to1=100,
                    adhoc_participation=True),
    'probe-k': dict(FULL, alert_cancel=False, alert_cancel_any_user=False, emergency_private_cancel=False,
                    emergency_group_cancel=False, imminent_peril_cancel=False, adhoc_alert_cancel=False,
                    store_private_comms=False, store_group_comms=[], release_any_user=False, affiliate_others=False,
                    implicit_affiliations=['data-implicit'], emergency_private_any=False,
                    emergency_private_recipients=['probe-a'], alert_groups=['data-open']),
    'probe-m': dict(FULL, max_affiliations=2, adhoc_alert_participants=True, alert_cancel=False, alert_cancel_any_user=False, private_alert_recipients=['probe-b']),
}
RIGHTS = ('probe-a', 'probe-b', 'probe-c')                   # regroup, group management, location rights
OPEN = dict(sds_supported=True, allow_sds=True, fd_supported=True, allow_fd=True, transmit_all=True,
            allow_emergency_alert=True, allow_emergency_call=True, allow_imminent_peril=True)
# group: (MCData part, group document changes, members: default every probe user)
GROUPS = {
    'data-field': (dict(OPEN, max_sds_bytes=400, max_request_bytes=800, max_fd_bytes=2000, max_auto_recv_bytes=64,
                        allow_enhanced_status=True, enhanced_status_values=[dict(id='1', value='On scene')]), {}, None),
    'data-fdlimit': (dict(OPEN, max_fd_bytes=1000), {}, None),                   # 219
    'data-open': (OPEN, {}, None),                                               # no limit of its own
    'data-tx': (dict(OPEN, transmit_all=False, transmit_members=['probe-a']), {}, None),       # warning 201
    'data-closed': (OPEN, {}, ['alice', 'bob']),                                 # no probe user is a member: 116
    'data-nosds': (dict(OPEN, allow_sds=False, allow_fd=False), {}, None),       # 206, 213
    'data-noenabler': (dict(OPEN, sds_supported=False, fd_supported=False), {}, None),         # 207, 214
    'data-preconf': (OPEN, dict(preconfigured_use_only=True), None),             # 167
    'data-off': (OPEN, dict(disabled=True), None),                               # 115
    'data-regrouped': (OPEN, dict(regrouped=True), None),                        # 148
    'data-noprio': (dict(OPEN, allow_emergency_alert=False, allow_emergency_call=False, allow_imminent_peril=False), {},
                    None),
    'data-noalert': (dict(OPEN, allow_emergency_alert=False), {}, None),          # 149: the call without its alert
    'data-conf': (dict(OPEN, conference_state_members=['probe-b']), {}, None),      # 25.4.1 step 1: only probe-b
    'data-implicit': (OPEN, {}, None),
    'data-min': (OPEN, dict(call_policy=dict(minimum_affiliated_members=3)), ['probe-a', 'probe-b', 'probe-c']),   # 13.2.2.2.4.1 5)
    'data-one': (OPEN, {}, ['probe-a', 'probe-b']),                              # the constituents of regroups
    'data-two': (OPEN, {}, ['probe-a', 'probe-c']),
}
# alias: (users, simultaneous activations, takeover)
ALIASES = {'probe-desk.fa': (['probe-a', 'probe-b'], 1, True), 'probe-car.fa': (['probe-a', 'probe-b', 'probe-c'], 2, False),
           'probe-idle.fa': (['probe-a'], 1, False)}


def load(path):
    return json.loads(Path(path).read_text())


def save(path, data):
    Path(path).write_text(json.dumps(data, indent=2) + '\n')


def probe_users(lab):
    lab = Path(lab).resolve()
    gen = lab / 'generated'
    site, client = load(gen / 'site.json'), load(gen / 'client-c.json')
    domain = site['domain']
    template = next(u for u in site['users'] if u['username'] == 'client-c')
    old = {u['username']: u for u in site['users'] if u['username'] in NAMES}
    site['users'] = [u for u in site['users'] if u['username'] not in NAMES]
    uid = lambda name, kind='mcdata': f'sip:{name}.{kind}@{domain}'  # noqa: E731
    gid = lambda name: f'sip:{name}@{domain}'  # noqa: E731
    sql = (gen / 'sip-db.sql').read_text()
    sql = '\n'.join(line for line in sql.splitlines() if not any(f"VALUES ('{p}'" in line for p in NAMES)) + '\n'
    # Without the protected profile the common servers refuse to start with lab-provision's protected ad hoc security group
    # (its GMK), so neither the site nor the MCData server has it; with it the probe users are members too.
    server = load(gen / 'mcdata-server.json')
    security = gid('adhoc-security')
    site['groups'] = [g for g in site['groups'] if g['id'] not in {gid(n) for n in GROUPS} | (set() if server.get('security') else {security})]
    for group in site['groups']:
        if group['id'] == security:
            group['members'] = [m for m in group['members'] if m not in {uid(n, 'mcptt') for n in NAMES}] + [uid(n, 'mcptt') for n in NAMES]
            group['mcdata']['members'] = [m for m in group['mcdata']['members'] if m not in {uid(n) for n in NAMES}] + [uid(n) for n in NAMES]
    if not server.get('security'):
        for user in site['users']:
            user['groups'] = [g for g in user.get('groups', []) if g != security]
        server['mcdata'].get('adhoc', {}).pop('security_groups', None)
        save(gen / 'mcdata-server.json', server)
    for name, (data, changes, members) in GROUPS.items():
        members = members or list(NAMES)
        data = copy.deepcopy(data)
        for key in ('transmit_members', 'conference_state_members'):
            if key in data:
                data[key] = [uid(m) for m in data[key]]
        site['groups'].append(dict(id=gid(name), members=[uid(m, 'mcptt') for m in members], protect_media=False,
                                   protect_floor=False, mcdata=dict(data, members=[uid(m) for m in members]), **changes))
    for name, rights in USERS.items():
        ids = {kind: uid(name, kind) for kind in ('mc', 'mcptt', 'mcdata', 'mcvideo')}
        password = old.get(name, {}).get('password') or secrets.token_hex(20)
        sip_password = old.get(name, {}).get('sip_password') or secrets.token_hex(20)
        policy = copy.deepcopy(rights)
        if policy.get('targets') == '*':
            del policy['targets']                        # no list: every user, and a functional alias (11.1 step 1A)
        for key in ('targets', 'incoming_from', 'emergency_private_recipients', 'private_alert_recipients'):
            if key in policy:
                policy[key] = [x if x.startswith('sip:') else uid(x) for x in policy[key]]
        for key in ('store_group_comms', 'implicit_affiliations', 'alert_groups'):
            if key in policy:
                policy[key] = [gid(x) for x in policy[key]]
        user = {k: v for k, v in copy.deepcopy(template).items() if k not in (
            'mcvideo', 'mcvideo_id', 'functional_alias_query', 'functional_alias_takeover', 'location', 'regroup',
            'group_management', 'config_management', 'adhoc_call', 'private_call')}
        user.update(username=name, password=password, sip_password=sip_password, mc_id=ids['mc'], mcptt_id=ids['mcptt'],
                    mcdata_id=ids['mcdata'], sip_uri=f'sip:{name}@{domain}',
                    client_id=old.get(name, {}).get('client_id') or f'urn:uuid:{uuid.uuid4()}',
                    ues=[f'urn:uuid:{uuid.uuid4()}'], mcdata=policy,
                    groups=[g['id'] for g in site['groups'] if ids['mcptt'] in g['members']])
        if policy.get('adhoc'):
            user['adhoc_call'] = dict(allow=True, participation=True, alert=True, alert_cancel=name in RIGHTS,
                                      modify=name in RIGHTS)
        if name in RIGHTS:
            user.update(regroup=True, functional_alias_query=True, functional_alias_binding=True,
                        location=dict(request=True, configure=True, share_with=['*'] if name != 'probe-c' else [uid('probe-b')]))
        site['users'].append(user)
        # RFC 7616 section 3.4.2 hashes, as tools/provision.py writes them
        plain, full = f'{name}:{domain}:{sip_password}'.encode(), f'{name}@{domain}:{domain}:{sip_password}'.encode()
        values = "','".join(h.hexdigest() for h in (hashlib.md5(plain), hashlib.md5(full), hashlib.sha256(plain),
                                                     hashlib.sha256(full)))
        sql += (f"INSERT INTO subscriber(username,domain,password,ha1,ha1b,ha1_sha256,ha1b_sha256) VALUES "
                f"('{name}','{domain}','','{values}');\n")
        cfg = copy.deepcopy(client)
        cfg['sip'].update(advertise=CONTAINER, identity=f'sip:{name}@{domain}', username=name, password=sip_password)
        cfg['oauth'].update(username=name, password=password)
        cfg['mcptt'].update(user_id=ids['mcptt'], client_id=user['client_id'])
        cfg['mcdata']['user_id'] = ids['mcdata']
        cfg['status_file'] = f'/artifacts/{name}/status.json'
        cfg['tls'] = dict(ca_file='/config/tls/ca.crt')
        save(gen / f'{name}.json', cfg)
        (lab / 'artifacts' / name).mkdir(parents=True, exist_ok=True)
    aliases = [a for a in site.get('functional_aliases', []) if a['id'] not in {gid(n) for n in ALIASES}]
    site['functional_aliases'] = aliases + [
        dict(id=gid(n), users=[], mcdata_users=[uid(u) for u in users], max_simultaneous_activations=limit,
             allow_takeover=takeover) for n, (users, limit, takeover) in ALIASES.items()]
    save(gen / 'site.json', site)
    # Split servers: probe-b is served by the second participating server, the others by the first (the core's default).
    core = (gen / 'kamailio.cfg').read_text()
    if '"mcdata-part-2' in core or 'sip:mcdata-part-2:' in core:
        lines = []
        for line in core.splitlines():
            if '$fU == "probe-b"' in line:
                continue
            lines.append(line)
            if '$fU == "client-d"' in line and 'mcdata-part-2' in line:
                lines.append(line.replace('"client-d"', '"probe-b"'))
        (gen / 'kamailio.cfg').write_text('\n'.join(lines) + '\n')
        # 17.2.2A step 7) b): the participating server of a user another one serves (<service>.location.peers).
        other = load(gen / 'mcdata-part-1.json')
        other['mcdata'].setdefault('location', {})['peers'] = {uid('probe-b'): 'mcdata-part-2'}
        save(gen / 'mcdata-part-1.json', other)
    (gen / 'sip-db.sql').write_text(sql)
    compose = load(lab / 'compose.json')
    base = copy.deepcopy(compose['services']['client-d'])
    volumes = [v for v in base['volumes'] if v['target'] in ('/artifacts', '/config/tls/ca.crt')]
    volumes += [dict(type='bind', source=str(gen / f'{name}.json'), target=f'/config/{name}.json', read_only=True,
                     bind=dict(create_host_path=True)) for name in NAMES]
    # the TLS end of a crafted MSRP media (mcd_msrp.py, SDP option "tls")
    volumes += [dict(type='bind', source=str(gen / f'tls/client-d.{x}'), target=f'/config/tls/probe.{x}', read_only=True,
                     bind=dict(create_host_path=True)) for x in ('crt', 'key')]
    base.update(entrypoint=['sleep'], command=['infinity'], volumes=volumes, environment={})
    base.pop('healthcheck', None)
    base['depends_on'] = {n: {'condition': 'service_healthy'} for n in ('sip-core', 'mcdata-server')}
    compose['services'][CONTAINER] = base
    # 4.13: the mock PCF of the N5 lab; only the case that gives the server a "pcf" block uses it
    compose['services']['mock-pcf'] = dict(
        image='openmcx-dev:0.6', entrypoint=['go', 'run', '/mock/mock_pcf.go'], environment=dict(GOCACHE='/tmp/go-cache', GOPATH='/tmp/go', HOME='/tmp'),
        command=['-listen', ':8080', '-record', '/artifacts/mock-pcf/requests.jsonl'], working_dir='/tmp', user=base.get('user', f'{os.getuid()}:{os.getgid()}'),
        volumes=[dict(type='bind', source=str(ROOT / 'tests/integration/mock_pcf.go'), target='/mock/mock_pcf.go', read_only=True),
                 dict(type='bind', source=str(lab / 'artifacts'), target='/artifacts')], networks=copy.deepcopy(base['networks']))
    save(lab / 'compose.json', compose)
    print(f'MCData probe users {", ".join(NAMES)} and groups {", ".join(GROUPS)} in {lab}')


# The scripted-peers variant of the split lab (prepare --split --scripted-peers; mcd_cases_peerctl.py): the probe container
# also plays two MCData servers, crafted UAs with "direct" connections (mcv_sip.py) listening on their own ports:
#   probe-pctl  (slot PCTL_SLOT, PSI sip:mcdata-pctl@<domain>) the controlling function of mcdata-part-2 (probe-b): its
#               answers and requests carry what this system's controlling function never sends;
#   probe-ppart (slot PPART_SLOT, PSI sip:mcdata-ppart@<domain>) a participating function known to mcdata-server.
PCTL_NAME, PCTL_SLOT = 'probe-pctl', 15
PPART_NAME, PPART_SLOT = 'probe-ppart', 16


def scripted_peers(lab):
    gen = Path(lab).resolve() / 'generated'
    if not (gen / 'mcdata-part-2.json').exists():
        raise SystemExit('--scripted-peers needs --split')
    domain = load(gen / 'site.json')['domain']
    for file, name, slot, controlling in (('mcdata-part-2.json', PCTL_NAME, PCTL_SLOT, True),
                                          ('mcdata-server.json', PPART_NAME, PPART_SLOT, False)):
        config = load(gen / file)
        config['mcdata'].setdefault('servers', {})[name] = dict(
            host=CONTAINER, debug_port=5071 + slot, service_uri=f'sip:mcdata-{name.split("-")[1]}@{domain}',
            controlling=controlling)
        if controlling:
            config['mcdata']['controller'] = name
        save(gen / file, config)
    print(f'mcdata-part-2 controlled by {PCTL_NAME}, mcdata-server with the participating peer {PPART_NAME} in {lab}')


def prepare(args):
    lab = Path(args.lab).resolve()
    subprocess.run([sys.executable, str(ROOT / 'tools/prepare-prearranged-test.py'), '--directory', str(lab), '--project',
                    args.project, '--image', f'openmcx-all:{args.images}', '--client-image',
                    f'openmcx-client:{args.client_images}'] + FLAGS + (['--split-mcdata'] if args.split else []) + (PROTECTED_FLAGS if args.protected else []),
                   check=True, cwd=ROOT)
    python = Path(args.suite) / '.venv/bin/python'
    subprocess.run([str(python), 'tools/lab-provision.py', str(lab), '--service', 'mcdata', '--images', args.images,
                    '--kms-images', args.images], check=True, cwd=args.suite)
    probe_users(lab)
    if args.scripted_peers:
        scripted_peers(lab)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('command', choices=('prepare', 'probe-users'))
    parser.add_argument('lab')
    parser.add_argument('--project', default='mcdp')
    parser.add_argument('--images', default='latest')
    parser.add_argument('--client-images', default='latest')
    parser.add_argument('--suite', default=str(ROOT.parent / 'openmcx-conformance-tests'))
    parser.add_argument('--split', action='store_true')
    parser.add_argument('--scripted-peers', action='store_true')
    parser.add_argument('--protected', action='store_true')
    args = parser.parse_args()
    prepare(args) if args.command == 'prepare' else probe_users(args.lab)


if __name__ == '__main__':
    main()
