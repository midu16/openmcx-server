#!/usr/bin/env python3
#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""The lab of the active MCVideo server probe (mcv_conformance.py): a debug-SIP MCVideo lab with probe-only users;
with --service mcptt the lab of the active MCPTT server probe (mcp_conformance.py; "The MCPTT lab" below).

usage: mcv_lab.py prepare <lab dir> [--project mcvp] [--images mcvchecks] [--suite <openmcx-conformance-tests>]
                  [--protected] [--service mcvideo|mcptt] [--split] [--temporary-merge] [--pre-established]
       mcv_lab.py probe-users <lab dir>          (only the probe users, on a lab prepared otherwise)
       mcv_lab.py ext <lab dir>                  (only the extra users and groups of EXT_USERS / EXT_GROUPS)
       mcv_lab.py xs <lab dir>                   (only the cross-server variant of xs_lab; prepare --cross-server)
       mcv_lab.py ptt-ext <lab dir> --service mcptt  (the extra MCPTT probe users PTT_EXT_USERS, calls family)
       mcv_lab.py ext-group <lab dir> --service mcptt (the extra users and groups GRP_EXT_USERS / GRP_EXT_GROUPS of
                                                 the group and chat families, on a prepared MCPTT lab; mcp_ext.py)
       The family extras (ptt-ext, ext-group, ext-emadhoc, session-extras, the mgmt MCPTT_EXT_USERS of prepare) reuse
       user names, groups and crafted-UA slots: apply one family's extras per lab, never two.

prepare runs, in this order:
 1. tools/prepare-prearranged-test.py --directory <lab> --project <project> --images <tag>
    --client-image openmcx-client:<tag> --mcvideo --debug-sip --log-level debug --private-call --group-management
    --location --remote-affiliation --functional-alias --regroup --adhoc --priority
    (no --protected / --xml-protection: the crafted UA has no keys, so SIP bodies, media and transmission control are
    in the clear; see MCV_PROBE.md "Protected rows" for a second lab);
    with --protected (the protected variant, e.g. lab-mcvp-prot, project mcvpp) also PROTECTED_FLAGS
    (--protected --xml-protection --key-parameters-iei 0x79, as the phase-1 lab mcvx): the crafted UA then uploads a
    CSK made by mcv_keys.py from the lab KMS's secrets (its user's keys as the KMS issues them);
 2. the suite's tools/lab-provision.py <lab> --images <tag> (the MCVideo rights of alice and bob that the client test
    cases use: emergency and imminent peril, ad hoc alerts, regroup, location configure/request, functional alias
    binding, affiliate others; ad hoc MCVideo group calls allowed in the service configuration);
 3. probe-users: four users with credentials and MCVideo profiles but no client container, served by one container
    "probe" (image openmcx-client:<tag>, idle: `sleep infinity`) from which the crafted UA runs (mcv_sip.py):
      probe-a, probe-b, probe-c  every MCVideo right (as alice and bob together), callable by anyone, members of every
                                 MCVideo group but video-closed, emergency/imminent peril/alert users of the groups'
                                 priority policies, users of the three functional aliases;
      probe-n                    no MCVideo right (as client-d: may neither call nor be called, no ad hoc call), a
                                 member of the same groups (for the refusals of an unauthorised user).
    Each gets: an IdMS account and MCVideo ID in site.json (the CMS builds its user profile from it), a SIP digest
    subscriber in sip-db.sql, a client configuration generated/probe-<x>.json (identities, passwords, TLS CA: the
    crafted UA reads it as cm_sip.py reads a client's), and an entry in mcvideo-server.json "peers" naming the probe
    container as its device host (the server checks the SDP address of a user's media against it).
 4. ext_lab: the extra probe users of EXT_USERS (probe-e, -x, -y, -l, -m, -v, -d, -i: rights combinations and limits)
    and the extra groups of EXT_GROUPS (video-ext, -ack, -tng3, -max, -policy, -disabled, ...: group document
    elements), and a 20 s private call timer (mcvideo.private_call.maximum_duration_ms).
    The real clients client-a to client-d stay as they are: the probe can call them and they call the probe users.

The MCPTT lab (--service mcptt, mcptt_prepare; lab-mcpp.sh, project mcpp):
 1. tools/prepare-prearranged-test.py ... MCPTT_FLAGS (--debug-sip --log-level debug --private-call --private-services
    --broadcast --regroup --chat --adhoc --functional-alias --group-management --floor-queue --priority --location
    --remote-affiliation; no --mcvideo), with --protected also PROTECTED_FLAGS, and the variant flags --split,
    --temporary-merge (a second controlling MCPTT server mcptt-south: the non-controlling function of south),
    --pre-established;
 2. the suite's tools/lab-provision.py <lab> --service mcptt --images <tag> --server <openmcx-server with
    artifacts/speech>;
 3. mcptt_probe_users: probe-a, probe-b, probe-c (MCPTT_FULL: every MCPTT right of the user profile, as alice and bob
    together; broadcast initiators) and probe-n (MCPTT_NONE: no private, ad hoc or priority call right, not callable)
    with credentials, MCPTT IDs sip:probe-x.mcptt@<domain>, members of every MCPTT group (with --temporary-merge: north
    probe-a, south probe-b, probe-c, probe-n), in the priority lists of the groups' priority policies, users of the
    functional aliases; peers entries in mcptt-server.json (and mcptt-south.json, mcptt-part-*.json) naming the probe
    container; the container "probe" (depends on mcptt-server);
 4. mcptt_groups: the probe groups PTT_GROUPS: ptt-field (prearranged, probes only: nobody affiliated at the start;
    floor priority caps probe-a 90, probe-b 50, probe-c 10, probe-n 10, probe-a floor pre-emptive at 75), ptt-chat
    (chat, probes only, max 3 participants), ptt-closed (the probes are not members: alice and bob only), ptt-floor
    (ptt-field with probe-a a dispatcher, probe-n receive-only, probe-a and probe-b pre-emptive).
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
SUITE = Path('/home/ab/openmcx/worktrees/mcp-checks/openmcx-conformance-tests')
# The openmcx-server checkout whose artifacts/speech lab-provision.py --service mcptt copies (tools/mcx speech).
SPEECH_SERVER = Path('/home/ab/openmcx/worktrees/mcp-checks/openmcx-server')
FLAGS = ['--mcvideo', '--debug-sip', '--log-level', 'debug', '--private-call', '--group-management', '--location',
         '--remote-affiliation', '--functional-alias', '--regroup', '--adhoc', '--priority']
FULL = ('probe-a', 'probe-b', 'probe-c')
NONE = ('probe-n',)
PROBES = FULL + NONE
PROTECTED_FLAGS = ['--protected', '--xml-protection', '--key-parameters-iei', '0x79']
# The XML variant (prepare --xml-only, mcv_cases_misc.py): the protected lab's keys (CSK upload, SPK between servers;
# prepare-prearranged-test.py takes --xml-protection only with --protected), then signalling_clear: XML confidentiality
# disabled in the service configuration toward clients and between servers.
XML_ONLY_FLAGS = PROTECTED_FLAGS
CONTAINER = 'probe'

# The MCVideo rights of a full probe user (site.json users[].mcvideo; the CMS renders the MCVideo user profile of
# TS 24.484 clause 9.3 from them, the server reads the same).
FULL_RIGHTS = dict(
    private_call=dict(allow=True, automatic_commencement=True, manual_commencement=True, force_auto_answer=True,
                      any_target=True, callable=True, emergency=True, emergency_any=True, emergency_cancel=True,
                      alert=True, alert_any=True, alert_cancel=True, ambient_remote=True, ambient_local=True),
    allow_remote_transmit=True, allow_revoke_transmit=True, allow_video_push_to_server=True,
    allow_video_pull_from_server=True,
    adhoc_call=dict(allow=True, modify=True, alert=True, alert_cancel=True, participation=True, emergency=True,
                    imminent=True),
    regroup=True,
    group_call=dict(emergency=True, imminent=True, imminent_cancel=True, alert=True, alert_cancel=True,
                    emergency_cancel=True),
    functional_alias_binding=True, functional_alias_takeover=True, functional_alias_query=True,
    location=dict(configure=True, request=True),
    request_affiliated_groups=True, affiliate_others=True,
)
NO_RIGHTS = dict(private_call=dict(allow=False, callable=False), adhoc_call=dict(allow=False, participation=True))


def load(path):
    return json.loads(Path(path).read_text())


def save(path, data):
    Path(path).write_text(json.dumps(data, indent=2) + '\n')


# ------------------------------------------------------------------------------
def probe_users(lab):
    lab = Path(lab).resolve()
    gen = lab / 'generated'
    site = load(gen / 'site.json')
    domain = site['domain']
    template = next(u for u in site['users'] if u['username'] == 'client-c')
    site['users'] = [u for u in site['users'] if u['username'] not in PROBES]
    sql = (gen / 'sip-db.sql').read_text()
    sql = '\n'.join(line for line in sql.splitlines() if not any(f"VALUES ('{p}'" in line for p in PROBES)) + '\n'
    server = load(gen / 'mcvideo-server.json')
    # The other MCVideo servers of a variant lab (mcvideo-south of --mcvideo-temporary-merge): the probe container is
    # the device host of the probe users there too.
    others = {path: load(path) for path in sorted(gen.glob('mcvideo-*.json')) if path.name != 'mcvideo-server.json'
              and 'mcvideo' in load(path)}
    client = load(gen / 'client-c.json')
    for name in PROBES:
        ids = {kind: f'sip:{name}.{kind}@{domain}' for kind in ('mc', 'mcptt', 'mcdata', 'mcvideo')}
        password, sip_password = secrets.token_hex(20), secrets.token_hex(20)
        user = copy.deepcopy(template)
        user.update(username=name, password=password, mc_id=ids['mc'], mcptt_id=ids['mcptt'],
                    sip_uri=f'sip:{name}@{domain}', sip_password=sip_password, client_id=f'urn:uuid:{uuid.uuid4()}',
                    mcdata_id=ids['mcdata'], mcvideo_id=ids['mcvideo'], ues=[f'urn:uuid:{uuid.uuid4()}'])
        user['mcvideo'] = copy.deepcopy(FULL_RIGHTS if name in FULL else NO_RIGHTS)
        user['private_call'] = dict(allow=name in FULL, callable=name in FULL)
        user['adhoc_call'] = dict(allow=name in FULL, participation=True)
        site['users'].append(user)
        # RFC 7616 section 3.4.2 hashes, as tools/provision.py writes them.
        plain = f'{name}:{domain}:{sip_password}'.encode()
        full = f'{name}@{domain}:{domain}:{sip_password}'.encode()
        values = "','".join(h.hexdigest() for h in (hashlib.md5(plain), hashlib.md5(full), hashlib.sha256(plain),
                                                     hashlib.sha256(full)))
        sql += (f"INSERT INTO subscriber(username,domain,password,ha1,ha1b,ha1_sha256,ha1b_sha256) VALUES "
                f"('{name}','{domain}','','{values}');\n")
        server['peers'][ids['mcvideo']] = CONTAINER
        server['peers'][ids['mcptt']] = CONTAINER
        for other in others.values():
            other.setdefault('peers', {})[ids['mcvideo']] = CONTAINER
            other['peers'][ids['mcptt']] = CONTAINER
        cfg = copy.deepcopy(client)
        cfg['sip'].update(advertise=CONTAINER, identity=f'sip:{name}@{domain}', username=name, password=sip_password)
        cfg['media']['advertise'] = CONTAINER
        cfg['oauth'].update(username=name, password=password)
        cfg['mcptt'].update(user_id=ids['mcptt'], client_id=user['client_id'])
        cfg['mcdata']['user_id'] = ids['mcdata']
        cfg['mcvideo']['user_id'] = ids['mcvideo']
        cfg['status_file'] = f'/artifacts/{name}/status.json'
        cfg['tls'] = dict(ca_file='/config/tls/ca.crt')
        save(gen / f'{name}.json', cfg)
    probes = {kind: [f'sip:{p}.{kind}@{domain}' for p in PROBES] for kind in ('mcptt', 'mcvideo', 'mcdata')}
    full = {kind: [f'sip:{p}.{kind}@{domain}' for p in FULL] for kind in ('mcptt', 'mcvideo')}
    for group in site['groups']:
        video = group.get('mcvideo')
        if not video or group['id'].startswith('sip:video-closed@'):
            continue
        group['members'] = [m for m in group['members'] if m not in probes['mcptt']] + probes['mcptt']
        video['members'] = [m for m in video['members'] if m not in probes['mcvideo']] + probes['mcvideo']
        if 'mcdata' in group:
            group['mcdata']['members'] = [m for m in group['mcdata']['members'] if m not in probes['mcdata']] + probes['mcdata']
        policy = video.get('priority_policy') or {}
        for key in ('emergency_users', 'emergency_cancel_users', 'imminent_users', 'imminent_cancel_users',
                    'alert_users', 'alert_cancel_users'):
            if key in policy:
                policy[key] = [m for m in policy[key] if m not in full['mcvideo']] + full['mcvideo']
    # The two-server variant (--mcvideo-temporary-merge): the constituent groups north (mcvideo-server) and south
    # (mcvideo-south) of a temporary group each get their own probes, so that a call on the temporary group reaches
    # probe-b and probe-c through the non-controlling function of south (a member of north is invited by the
    # controlling function directly, McServer::via_non_controlling): north probe-a, south probe-b, probe-c, probe-n.
    split = {'-north@': ('probe-a',), '-south@': ('probe-b', 'probe-c', 'probe-n')}
    for group in site['groups']:
        side = next((key for key in split if key in group['id']), None)
        if not side or not group.get('mcvideo') or not any('-south@' in g['id'] and g.get('mcvideo')
                                                         for g in site['groups']):
            continue
        drop = [p for p in PROBES if p not in split[side]]
        for kind, where in (('mcptt', group), ('mcvideo', group['mcvideo']), ('mcdata', group.get('mcdata'))):
            if where is not None:
                where['members'] = [m for m in where['members'] if m not in {f'sip:{p}.{kind}@{domain}' for p in drop}]
    for user in site['users']:
        if user['username'] in PROBES:
            user['groups'] = [g['id'] for g in site['groups'] if g.get('mcvideo') and not g['id'].startswith('sip:video-closed@')
                              and user['mcvideo_id'] in g['mcvideo']['members']]
    for alias in site.get('functional_aliases', []):
        if 'mcvideo_users' in alias:
            alias['mcvideo_users'] = [m for m in alias['mcvideo_users'] if m not in full['mcvideo']] + full['mcvideo']
    save(gen / 'site.json', site)
    (gen / 'sip-db.sql').write_text(sql)
    save(gen / 'mcvideo-server.json', server)
    for path, other in others.items():
        save(path, other)
    # The probe container: the client image, idle; the crafted UA runs in it (docker compose exec probe python3 -c).
    compose = load(lab / 'compose.json')
    base = copy.deepcopy(compose['services']['client-d'])
    volumes = [v for v in base['volumes'] if v['target'] in ('/artifacts', '/config/tls/ca.crt')]
    for name in PROBES:
        volumes.append(dict(type='bind', source=str(gen / f'{name}.json'), target=f'/config/{name}.json',
                            read_only=True, bind=dict(create_host_path=True)))
    base.update(entrypoint=['sleep'], command=['infinity'], volumes=volumes, environment={})
    base.pop('healthcheck', None)
    base['depends_on'] = {'sip-core': {'condition': 'service_healthy'}, 'mcvideo-server': {'condition': 'service_healthy'}}
    compose['services'][CONTAINER] = base
    save(lab / 'compose.json', compose)
    for name in PROBES:
        (lab / 'artifacts' / name).mkdir(parents=True, exist_ok=True)
    print(f'probe users {", ".join(PROBES)} in {lab}; container "{CONTAINER}"')


# ------------------------------------------------------------------------------
# Extra probe users and groups (the "ext" set: rights combinations, limits and group document elements the four probe
# users and the client test groups do not have). Added after probe_users, without changing the users and groups above:
# the extra users are members of the extra groups only, the extra groups have the four probe users and the extra
# users as members. Slots (mcv_sip.py SIP port 5071 + slot, media 20000 + 1000 * slot) follow probe-n's (3).
def _rights(**changes):
    """FULL_RIGHTS with changes: a key 'a.b' sets a nested right, a key 'a' a top-level one."""
    rights = copy.deepcopy(FULL_RIGHTS)
    for key, value in changes.items():
        top, _, sub = key.partition('__')
        if sub:
            rights.setdefault(top, {})[sub] = value
        else:
            rights[top] = value
    return rights


EXT_USERS = {
    # emergency (group, private, ad hoc) without the emergency alert rights; first-to-answer calls; remote group
    # selection for probe-b and probe-c
    'probe-e': (4, _rights(private_call__alert=False, private_call__alert_any=False, private_call__alert_cancel=False,
                           group_call__alert=False, group_call__alert_cancel=False, adhoc_call__alert=False,
                           adhoc_call__alert_cancel=False, private_call__first_to_answer=True)),
    # emergency and alerts, but neither the emergency cancellation nor the alert cancellation right
    'probe-x': (5, _rights(private_call__emergency_cancel=False, group_call__emergency_cancel=False,
                           private_call__alert_cancel=False, group_call__alert_cancel=False,
                           adhoc_call__alert_cancel=False)),
    # emergency and alerts with the alert cancellation right but not the emergency cancellation right; receives the
    # participant lists of ad hoc group emergency alerts
    'probe-y': (6, _rights(private_call__emergency_cancel=False, group_call__emergency_cancel=False,
                           adhoc_call__alert_participants=True)),
    # every right, at most 1 simultaneous group call (N6) and 3 affiliations (N2)
    'probe-l': (7, _rights(group_call__max_calls=1, max_affiliations=3)),
    # private calls with manual commencement only, no emergency private call; may not take part in ad hoc calls
    'probe-m': (8, _rights(private_call__automatic_commencement=False, private_call__emergency=False,
                           private_call__emergency_any=False, private_call__emergency_cancel=False,
                           adhoc_call__participation=False)),
    # no private calls, but ambient viewing and video push and pull
    'probe-v': (9, dict(private_call=dict(allow=False, callable=False, ambient_remote=True, ambient_local=True),
                        allow_video_push_to_server=True, allow_video_pull_from_server=True,
                        adhoc_call=dict(allow=False, participation=True))),
    # every right, with dedicated groups ("DedicatedGroup") for emergency, imminent peril and the emergency alert and
    # preconfigured ("UsePreConfigured") private emergency call and alert recipients (filled in below)
    'probe-d': (10, _rights(group_call__emergency_group='{ext}', group_call__imminent_group='{ext}',
                            group_call__alert_group='{ext}', private_call__emergency_any=False,
                            private_call__alert_any=False)),
    # every right, <ImplicitAffiliations> video-ext, video-ext2, video-ext3 (filled in below) and MaxAffiliationsN2 2
    'probe-i': (11, _rights(max_affiliations=2)),
    # every right but <allow-force-auto-answer> and the ad hoc emergency and imminent peril group calls
    'probe-f': (12, _rights(private_call__force_auto_answer=False, adhoc_call__emergency=False,
                            adhoc_call__imminent=False)),
}
EXT_SLOTS = {name: slot for name, (slot, _) in EXT_USERS.items()}

# The extra groups (all @<domain>); each a prearranged MCVideo group like video-field with these changes. The lists of
# the MCVideo priority policy (MCVideo IDs by user name) are the same in every extra group:
EXT_POLICY = dict(
    emergency_users=['probe-a', 'probe-b', 'probe-c', 'probe-e', 'probe-x', 'probe-y', 'probe-l', 'probe-d'],
    emergency_cancel_users=['probe-a', 'probe-b', 'probe-c', 'probe-e', 'probe-l', 'probe-d'],
    imminent_users=['probe-a', 'probe-b', 'probe-c', 'probe-e', 'probe-x', 'probe-y', 'probe-l', 'probe-d'],
    imminent_cancel_users=['probe-a', 'probe-b', 'probe-c', 'probe-e', 'probe-x', 'probe-y', 'probe-l', 'probe-d'],
    alert_users=['probe-a', 'probe-b', 'probe-c', 'probe-x', 'probe-y', 'probe-l', 'probe-d'],
    alert_cancel_users=['probe-a', 'probe-b', 'probe-c', 'probe-y', 'probe-l', 'probe-d'],
)
EXT_GROUPS = {
    'video-ext': {},                                                    # the plain extra group
    'video-ext2': {},                                                   # a second one (N2, N6)
    'video-ext3': {},                                                   # a third one (N2)
    'video-ack': dict(call_policy=dict(required_members=['probe-b'], acknowledgement_timeout_ms=3000)),   # TNG1
    'video-tng3': dict(call_policy=dict(maximum_duration_ms=8000), emergency_timeout_ms=5000),            # TNG3, TNG2
    'video-max': dict(call_policy=dict(max_participants=2)),            # <on-network-max-participant-count> 2
    'video-policy': dict(call_policy=dict(initiate_members=['probe-a'], join_members=['probe-a', 'probe-c'],
                                          conference_members=['probe-a'])),                               # 6.3.5.3/4
    'video-disabled': dict(disabled=True),                              # <on-network-disabled>
    'video-regrouped': dict(regrouped=True),                            # regrouped (warning 148)
    'video-noperil': dict(no_imminent=True),                            # nobody may make imminent peril calls
    'video-recv': dict(receive_only=['probe-b'], user_priorities={'probe-a': 3, 'probe-c': 2},
                       user_reception_priorities={'probe-a': 1, 'probe-c': 2}),                            # 14.3.3/14.3.6
    'video-extchat': dict(type='chat'),                                 # a chat group (N2, N6, emergency)
    'video-maxchat': dict(type='chat', call_policy=dict(max_participants=2)),                              # chat limit
    'video-min': dict(call_policy=dict(minimum_participants=3)),        # <on-network-minimum-number-to-start> 2
    'video-gms': {},                                                    # used by one case only (GMS subscription)
    'video-ackmax': dict(call_policy=dict(required_members=['probe-b'], acknowledgement_timeout_ms=3000,
                                          max_participants=2)),  # TNG1 and <on-network-max-participant-count> 2
}
EXT_TIMERS = dict(private_call_maximum_duration_ms=20000)   # mcvideo-server.json mcvideo.private_call


def ext_lab(lab):
    lab = Path(lab).resolve()
    gen = lab / 'generated'
    site = load(gen / 'site.json')
    domain = site['domain']
    template = next(u for u in site['users'] if u['username'] == 'probe-a')
    names = list(EXT_USERS)
    site['users'] = [u for u in site['users'] if u['username'] not in names]
    site['groups'] = [g for g in site['groups'] if g['id'].split('@')[0][4:] not in EXT_GROUPS]
    sql = (gen / 'sip-db.sql').read_text()
    sql = '\n'.join(line for line in sql.splitlines() if not any(f"VALUES ('{p}'" in line for p in names)) + '\n'
    server = load(gen / 'mcvideo-server.json')
    client = load(gen / 'probe-a.json')
    video = lambda name: f'sip:{name}.mcvideo@{domain}'
    ext_group = f'sip:video-ext@{domain}'
    for name, (slot, rights) in EXT_USERS.items():
        ids = {kind: f'sip:{name}.{kind}@{domain}' for kind in ('mc', 'mcptt', 'mcdata', 'mcvideo')}
        password, sip_password = secrets.token_hex(20), secrets.token_hex(20)
        user = copy.deepcopy(template)
        user.update(username=name, password=password, mc_id=ids['mc'], mcptt_id=ids['mcptt'],
                    sip_uri=f'sip:{name}@{domain}', sip_password=sip_password, client_id=f'urn:uuid:{uuid.uuid4()}',
                    mcdata_id=ids['mcdata'], mcvideo_id=ids['mcvideo'], ues=[f'urn:uuid:{uuid.uuid4()}'])
        rights = json.loads(json.dumps(rights).replace('{ext}', ext_group))
        if name == 'probe-e':
            rights['remote_group_selection'] = [video('probe-b'), video('probe-c')]
        if name == 'probe-d':
            rights['private_call'].update(emergency_recipients=[video('probe-b')], alert_recipients=[video('probe-b')])
        if name == 'probe-i':
            rights['implicit_affiliations'] = [f'sip:{g}@{domain}' for g in ('video-ext', 'video-ext2', 'video-ext3')]
        user['mcvideo'] = rights
        private = rights.get('private_call', {})
        user['private_call'] = dict(allow=private.get('allow', False), callable=private.get('callable', False))
        user['adhoc_call'] = dict(allow=rights.get('adhoc_call', {}).get('allow', False), participation=True)
        user['groups'] = [f'sip:{g}@{domain}' for g in EXT_GROUPS]
        site['users'].append(user)
        plain = f'{name}:{domain}:{sip_password}'.encode()
        full = f'{name}@{domain}:{domain}:{sip_password}'.encode()
        values = "','".join(h.hexdigest() for h in (hashlib.md5(plain), hashlib.md5(full), hashlib.sha256(plain),
                                                     hashlib.sha256(full)))
        sql += (f"INSERT INTO subscriber(username,domain,password,ha1,ha1b,ha1_sha256,ha1b_sha256) VALUES "
                f"('{name}','{domain}','','{values}');\n")
        server['peers'][ids['mcvideo']] = CONTAINER
        server['peers'][ids['mcptt']] = CONTAINER
        cfg = copy.deepcopy(client)
        cfg['sip'].update(identity=f'sip:{name}@{domain}', username=name, password=sip_password)
        cfg['oauth'].update(username=name, password=password)
        cfg['mcptt'].update(user_id=ids['mcptt'], client_id=user['client_id'])
        cfg['mcdata']['user_id'] = ids['mcdata']
        cfg['mcvideo']['user_id'] = ids['mcvideo']
        cfg['status_file'] = f'/artifacts/{name}/status.json'
        save(gen / f'{name}.json', cfg)
    members = list(PROBES) + names
    base = next(g for g in site['groups'] if g['id'] == f'sip:video-field@{domain}')
    for short, spec in EXT_GROUPS.items():
        group = copy.deepcopy(base)
        group['id'] = f'sip:{short}@{domain}'
        group['members'] = [f'sip:{m}.mcptt@{domain}' for m in members]
        group['mcdata']['members'] = [f'sip:{m}.mcdata@{domain}' for m in members]
        group.pop('floor_priority_caps', None)
        group['priority_policy'] = {k: [f'sip:{m}.mcptt@{domain}' for m in v] for k, v in EXT_POLICY.items()}
        policy = {k: [video(m) for m in v] for k, v in EXT_POLICY.items()}
        policy['emergency_timeout_ms'] = spec.get('emergency_timeout_ms', 300000)
        group['mcvideo'] = dict(members=[video(m) for m in members], priority_policy=policy)
        if 'call_policy' in spec:
            group['mcvideo']['call_policy'] = {k: ([video(m) for m in v] if isinstance(v, list) else v)
                                               for k, v in spec['call_policy'].items()}
        if spec.get('type'):
            group['type'] = spec['type']
        if spec.get('disabled'):
            group['disabled'] = True
        if spec.get('regrouped'):
            group['regrouped'] = True
        if spec.get('no_imminent'):
            for key in ('imminent_users', 'imminent_cancel_users'):
                group['priority_policy'][key] = []
                policy[key] = []
        if spec.get('receive_only'):
            group['priority_policy']['receive_only_users'] = [f'sip:{m}.mcptt@{domain}' for m in spec['receive_only']]
            policy['receive_only_users'] = [video(m) for m in spec['receive_only']]
        if spec.get('user_priorities'):
            group['mcvideo']['user_priorities'] = {video(m): v for m, v in spec['user_priorities'].items()}
        if spec.get('user_reception_priorities'):
            group['mcvideo']['user_reception_priorities'] = {video(m): v for m, v in
                                                             spec['user_reception_priorities'].items()}
        site['groups'].append(group)
    for user in site['users']:
        if user['username'] in PROBES:
            user['groups'] = [g for g in user['groups'] if g.split('@')[0][4:] not in EXT_GROUPS]
            user['groups'] += [f'sip:{g}@{domain}' for g in EXT_GROUPS]
    server['mcvideo'].setdefault('private_call', {})['maximum_duration_ms'] = EXT_TIMERS['private_call_maximum_duration_ms']
    # TS 24.281 clauses 9.2.1.3.1.1 step 3 and 9.2.2.3.1.1 step 3: local policy forbids probe-v group calls (109, 108).
    server['mcvideo']['local_policy'] = dict(no_prearranged_group_calls=[video('probe-v')],
                                             no_chat_group_calls=[video('probe-v')])
    save(gen / 'site.json', site)
    (gen / 'sip-db.sql').write_text(sql)
    save(gen / 'mcvideo-server.json', server)
    compose = load(lab / 'compose.json')
    service = compose['services'][CONTAINER]
    service['volumes'] = [v for v in service['volumes'] if v['target'] not in [f'/config/{n}.json' for n in names]]
    for name in names:
        service['volumes'].append(dict(type='bind', source=str(gen / f'{name}.json'), target=f'/config/{name}.json',
                                       read_only=True, bind=dict(create_host_path=True)))
        (lab / 'artifacts' / name).mkdir(parents=True, exist_ok=True)
    save(lab / 'compose.json', compose)
    print(f'extra probe users {", ".join(names)} and groups {", ".join(EXT_GROUPS)} in {lab}')


# ------------------------------------------------------------------------------
# The probe-peer variant (prepare --probe-peer; mcv_cases_misc.py): the probe container is also a configured peer
# server of mcvideo-server ("probe-peer", not controlling), so that a crafted UA in slot PEER_SLOT, sending straight to
# mcvideo-server (mcv_sip "direct") and listening on PEER_PORT, plays another participating server of the system:
# location requests and reports between participating functions (TS 24.281 clauses 18.2.2B, 18.2.3.3, 18.2.4.2),
# affiliation and functional alias PUBLISH and SUBSCRIBE of a participating server (clauses 8.2.2.3.3, 20.2.2.3.3,
# 20.2.2.3.4). The users PEER_USERS are served by probe-peer for location (<service>.location.peers).
PEER_SLOT = 13
PEER_PORT = 5071 + PEER_SLOT
PEER_NAME = 'probe-peer'
PEER_USERS = ('remote-x',)


def probe_peer(lab):
    lab = Path(lab).resolve()
    gen = lab / 'generated'
    server = load(gen / 'mcvideo-server.json')
    domain = load(gen / 'site.json')['domain']
    video = server['mcvideo']
    video.setdefault('servers', {})[PEER_NAME] = dict(host=CONTAINER, port=PEER_PORT, debug_port=PEER_PORT,
                                                      service_uri=f'sip:mcvideo-peer@{domain}', controlling=False)
    peers = video.setdefault('location', {}).setdefault('peers', {})
    for name in PEER_USERS:
        peers[f'sip:{name}.mcvideo@{domain}'] = PEER_NAME
    save(gen / 'mcvideo-server.json', server)
    print(f'peer server {PEER_NAME} (the probe container, port {PEER_PORT}) in {lab}')


# The split variant (prepare --split; mcv_cases_misc.py): separate participating (mcvideo-part-1, mcvideo-part-2) and
# controlling (mcvideo-server) MCVideo servers (prepare-prearranged-test.py --split, which takes no --location): the
# probe users are served by mcvideo-part-1 (the SIP core's default), probe-b and probe-c by mcvideo-part-2.
SPLIT_PART2 = ('probe-b', 'probe-c')


def split_routes(lab):
    path = Path(lab).resolve() / 'generated' / 'kamailio.cfg'
    text = path.read_text()
    lines = []
    for line in text.splitlines():
        if '$rU == "mcvideo") { $du = "sip:mcvideo-part-1:' in line and not any(f'"{p}"' in text for p in SPLIT_PART2):
            indent = line[:len(line) - len(line.lstrip())]
            port, transport = ('5060', 'tcp') if ':5060;' in line else ('5061', 'tls')
            for name in SPLIT_PART2:
                lines.append(f'{indent}if ($rU == "mcvideo" && $fU == "{name}") {{ $du = "sip:mcvideo-part-2:{port};'
                             f'transport={transport}"; $var(service_as) = 1; return; }}')
        lines.append(line)
    path.write_text('\n'.join(lines) + '\n')


# The peer-controller variant of the split lab (prepare --split --peer-controller; mcv_cases_peerctl.py): the
# participating function mcvideo-part-2 (probe-b, probe-c) takes the probe container as its controlling function
# ("probe-pctl", PSI sip:mcvideo-pctl@<domain>, SIP 5071 + PCTL_SLOT): its private, ad hoc and group calls go to a
# crafted UA in slot PCTL_SLOT that answers as a controlling MCVideo function would (Warning, P-Answer-State,
# mcvideo-info in its responses), which this system's controlling function does not send. mcvideo-part-1 and
# mcvideo-server stay as in the split lab.
PCTL_SLOT = 15
PCTL_NAME = 'probe-pctl'


def peer_controller(lab, service='mcvideo'):
    """service mcptt (mcv_lab.py prepare --service mcptt --split --peer-controller, mcp_cases_peerctl.py): the same
    for mcptt-part-2, PSI sip:mcptt-pctl@<domain>."""
    gen = Path(lab).resolve() / 'generated'
    path = gen / f'{service}-part-2.json'
    if not path.exists():
        raise SystemExit(f'--peer-controller needs --split ({service}-part-2)')
    domain = load(gen / 'site.json')['domain']
    part = load(path)
    video = part[service]
    video.setdefault('servers', {})[PCTL_NAME] = dict(host=CONTAINER, debug_port=5071 + PCTL_SLOT,
                                                      service_uri=f'sip:{service}-pctl@{domain}', controlling=True)
    video['controller'] = PCTL_NAME
    save(path, part)
    print(f'{service}-part-2 controlled by {PCTL_NAME} (the probe container, port {5071 + PCTL_SLOT}) in {lab}')


# The cross-server variant (--cross-server, family xs, mcv_cases_xs.py): the probe container also plays two peer
# MCVideo functions of mcvideo-server, crafted UAs with "direct" connections (mcv_sip.py) listening on their own ports:
#   probe-ctl  (UA slot 19, SIP 5090, PSI sip:mcvideo-xs@<domain>)   controlling function of video-remote and
#              video-remotechat, participating function of probe-y (participating_servers);
#   probe-ctl2 (UA slot 18, SIP 5089, PSI sip:mcvideo-xs2@<domain>)  controlling function of video-remote2,
#              participating function of probe-x.
# probe-e's <RemoteGroupSelectionURIList> also names probe-y (a group selection change towards probe-ctl).
# Both are configured peers of mcvideo-server ("servers", controlling: true) on the probe container's address, so the
# requests probe-ctl sends straight to mcvideo-server:5060 are a peer's (peer_at takes the first peer by name, so
# probe-ctl2 only answers). The groups video-remote, video-remote2 (prearranged) and video-remotechat (chat) are copies
# of video-ext (members: the probe users and the extra users).
XS_PEERS = {'probe-ctl': (19, 'mcvideo-xs'), 'probe-ctl2': (18, 'mcvideo-xs2')}
XS_GROUPS = {'video-remote': ('probe-ctl', None), 'video-remotechat': ('probe-ctl', 'chat'),
             'video-remote2': ('probe-ctl2', None)}
XS_SERVED = {'probe-y': 'probe-ctl', 'probe-x': 'probe-ctl2'}


def xs_lab(lab):
    lab = Path(lab).resolve()
    gen = lab / 'generated'
    site = load(gen / 'site.json')
    domain = site['domain']
    server = load(gen / 'mcvideo-server.json')
    video = server['mcvideo']
    servers = video.setdefault('servers', {})
    for name, (slot, user) in XS_PEERS.items():
        servers[name] = dict(host=CONTAINER, debug_port=5071 + slot, service_uri=f'sip:{user}@{domain}',
                             controlling=True)
    controllers = video.setdefault('group_controllers', {})
    # TS 24.281 clauses 21.2.2.2 and 21.3.2.2 p2: probe-ctl2 is the controlling function tried after a 480 to a regroup
    # creation (MV.xs.11).
    video['regroup_controllers'] = ['probe-ctl2']
    base = next(g for g in site['groups'] if g['id'] == f'sip:video-ext@{domain}')
    site['groups'] = [g for g in site['groups'] if g['id'].split('@')[0][4:] not in XS_GROUPS]
    for short, (peer, kind) in XS_GROUPS.items():
        group = copy.deepcopy(base)
        group['id'] = f'sip:{short}@{domain}'
        if kind:
            group['type'] = kind
        site['groups'].append(group)
        controllers[group['id']] = peer
        for user in site['users']:
            if group['mcvideo'] and user.get('mcvideo_id') in group['mcvideo']['members'] and group['id'] not in user.get('groups', []):
                user.setdefault('groups', []).append(group['id'])
    # TS 24.281 clause 9.2.4.3.1: probe-e may change the selected group of probe-y too (a user served by probe-ctl).
    for site_user in site['users']:
        if site_user['username'] == 'probe-e':
            selection = site_user['mcvideo'].setdefault('remote_group_selection', [])
            yid = next(u['mcvideo_id'] for u in site['users'] if u['username'] == 'probe-y')
            if yid not in selection:
                selection.append(yid)
    video['participating_servers'] = {site_user['mcvideo_id']: XS_SERVED[site_user['username']]
                                      for site_user in site['users'] if site_user['username'] in XS_SERVED}
    save(gen / 'site.json', site)
    save(gen / 'mcvideo-server.json', server)
    print(f'cross-server peers {", ".join(XS_PEERS)} and groups {", ".join(XS_GROUPS)} in {lab}')


# The ad hoc-off variant (prepare --adhoc-off, mcv_cases_misc.py): the MCVideo service configuration document (CMS,
# site.json service_config) says ad hoc group calls are not supported (<allow-adhoc-group-call-support> false, TS 24.484
# clause 9.4.2.6); the server's own configuration is left as it is.
def adhoc_unsupported(lab):
    gen = Path(lab).resolve() / 'generated'
    site = load(gen / 'site.json')
    site['service_config']['mcvideo'].setdefault('adhoc_group_call', {})['allow'] = False
    save(gen / 'site.json', site)
    print(f'MCVideo service configuration without ad hoc group call support in {lab}')


def signalling_clear(lab):
    """The MCVideo service configuration with XML confidentiality toward clients and between servers disabled (the
    keys stay: a client may still send encrypted content, which the server decrypts, TS 24.281 clause 6.6.2.5)."""
    gen = Path(lab).resolve() / 'generated'
    site = load(gen / 'site.json')
    video = site['service_config']['mcvideo']
    video.setdefault('signalling_protection', {})['confidentiality'] = False
    video.setdefault('protection_between_servers', {})['allow_signalling'] = False
    save(gen / 'site.json', site)
    print(f'MCVideo signalling confidentiality disabled in {lab}')


# ------------------------------------------------------------------------------
# The required-member variant of the two-server lab (--south-required <probe user>, family ncs): the group document of
# south names the user <on-network-required> (call_policy required_members, TS 24.481), so that mcvideo-south, the
# non-controlling function of south, answers the controlling function's INVITE with a SIP 183 (Session Progress)
# (TS 24.281 clause 9.2.1.5.2.2 step 10) and sets <required> in its own INVITE to the controlling function (clause
# 6.3.4.1.4 step 4 f)). TNG1 8 s, then the call proceeds.
def south_required(lab, user):
    gen = Path(lab).resolve() / 'generated'
    site = load(gen / 'site.json')
    south = next((g for g in site['groups'] if g['id'].split('@')[0].endswith('-south') and g.get('mcvideo')), None)
    if south is None:
        raise SystemExit('--south-required: no MCVideo group south (prepare with --mcvideo-temporary-merge)')
    member = f'sip:{user}.mcvideo@{site["domain"]}'
    south['mcvideo']['call_policy'] = dict(south['mcvideo'].get('call_policy', {}), required_members=[member],
                                           acknowledgement_timeout_ms=8000, acknowledgement_action='proceed',
                                           setup_timeout_ms=20000)
    save(gen / 'site.json', site)
    print(f'{member} is the <on-network-required> member of {south["id"]} in {lab}')


# ------------------------------------------------------------------------------
def south_policy(lab, policy):
    """The two-server variant with a group document of south of its own (mcv_cases_ncg.py, lab-j-pol): `policy` (JSON)
    is merged into south's MCVideo call_policy; user names (probe-b, client-c, ...) in its lists become their MCVideo
    IDs. E.g. {"required_members": ["probe-c"], "acknowledgement_timeout_ms": 6000, "conference_members": ["probe-b"],
    "initiate_members": ["probe-b"], "priority_policy_from": "operations"}."""
    gen = Path(lab).resolve() / 'generated'
    site = load(gen / 'site.json')
    ids = {u['username']: u['mcvideo_id'] for u in site['users'] if u.get('mcvideo_id')}
    south = next(g for g in site['groups'] if g['id'].endswith('-south@' + site['domain']) and g.get('mcvideo'))
    changes = {k: [ids.get(x, x) for x in v] if isinstance(v, list) else v for k, v in json.loads(policy).items()}
    # "priority_policy_from": "<group user part>": south takes that group's MCVideo priority policy (the temporary
    # groups of north and south then take it too, McServer::group_profile).
    source = changes.pop('priority_policy_from', None)
    if source:
        other = next(g for g in site['groups'] if g['id'] == f'sip:{source}@{site["domain"]}')
        south['mcvideo']['priority_policy'] = copy.deepcopy(other['mcvideo']['priority_policy'])
    south['mcvideo'].setdefault('call_policy', {}).update(changes)
    save(gen / 'site.json', site)
    print(f'south call_policy {south["mcvideo"]["call_policy"]}')


# ------------------------------------------------------------------------------
def mcptt_sip_core(lab):
    """The pre-established variant with resource sharing by the SIP core (mcv_lab.py sip-core <lab> --service mcptt
    after prepare --pre-established; mcp_cases_session_pre.py MP.session.160): mcptt.resource_sharing "sip-core" (TS
    24.379 clause 8.1A; TS 24.229 clause 7.2.13). The lab's SIP core gives no registration token in its third-party
    REGISTER: the case's crafted "core" UA sends one of its own straight to mcptt-server."""
    path = Path(lab).resolve() / 'generated/mcptt-server.json'
    server = load(path)
    server['mcptt']['resource_sharing'] = 'sip-core'
    save(path, server)
    # The SIP core's side (TS 24.229 clauses 5.4.1.7 and 7.2.13): its third-party REGISTER names the UE's
    # registration token in its Contact (tok-<user>, which the UE's INVITEs name in Feature-Caps) and the UE's
    # REGISTER in its body says "Resource-Share: supported".
    cfg = Path(lab).resolve() / 'generated/kamailio.cfg'
    text = cfg.read_text()
    contact = '$uac_req(hdrs) = "Contact: <sip:sip-core@'
    body = '+ "\\r\\nContact: " + $hdr(Contact) + "\\r\\nExpires: " + $var(tpr_expires);'
    if 'registration-token' not in text:
        assert text.count(contact) == 1 and text.count(body) == 1, 'kamailio.cfg: third-party REGISTER not found'
        start = text.index(contact)
        end = text.index('>', start) + 1
        text = (text[:end] + ';+g.3gpp.registration-token=\\"tok-" + $var(client_user) + "\\"' + text[end:])
        text = text.replace(body, body[:-1] + ' + "\\r\\nResource-Share: supported";')
        # every MCPTT registration (the MCPTT feature tag in its Contact, the S-CSCF's initial filter criteria)
        # reaches the server, also the probe's, which authorise by PUBLISH and register without an mcptt-info body
        trigger = '{ $var(tpr_mcptt) = 1; }\n'
        start = text.index('if ($cT =~ "mcptt-info"')
        end = text.index(trigger, start) + len(trigger)
        indent = '    '
        text = (text[:end] + indent + 'if ($(hdr(Contact)) =~ "[+]g[.]3gpp[.]mcptt") { $var(tpr_mcptt) = 1; }\n'
                + text[end:])
        cfg.write_text(text)
    print(f'mcptt-server: resource sharing "sip-core" in {lab}, the SIP core gives registration tokens')


def mcptt_adhoc_off(lab):
    """The MCPTT service configuration without ad hoc group call support (mcv_lab.py adhoc-off <lab> --service mcptt;
    mcp_cases_emadhoc.py MP.emadhoc.21): <allow-adhoc-group-call-support> "false" (TS 24.379 clause 17.4.2.2 step 5)."""
    gen = Path(lab).resolve() / 'generated'
    site = load(gen / 'site.json')
    site['service_config']['mcptt'].setdefault('adhoc_group_call', {})['allow'] = False
    save(gen / 'site.json', site)
    print(f'MCPTT service configuration without ad hoc group call support in {lab}')


def mcptt_talking_location(lab, users=('probe-a',)):
    """<allow-location-info-when-talking> "true" in the profiles of the given probe users (mcv_lab.py talking-location
    <lab> --service mcptt; TS 24.484 clause 8.3.2.7, TS 24.379 clauses 6.3.2.1.3 step 9, 11.1.1.3.1.2 step 19b,
    11.1.6.3.1.4 step 18a): the participating function passes their location on with an implicit floor request."""
    gen = Path(lab).resolve() / 'generated'
    site = load(gen / 'site.json')
    for user in site['users']:
        if user.get('username') in users:
            user['location_when_talking'] = True
    save(gen / 'site.json', site)
    print(f'<allow-location-info-when-talking> "true" for {", ".join(users)} in {lab}')


def mcptt_dual_floor(lab):
    """Dual floor control (mcv_lab.py dual-floor <lab> --service mcptt; mcp_cases_floor.py MP.floor.18): the server's
    local policy mcptt.dual_floor lets a pre-emptive Floor Request on ptt-floor override without revoke (TS 24.380
    clause 6.3.4.4.7 step 1 b, clause 6.3.6); every participant listens to both talkers."""
    path = Path(lab).resolve() / 'generated/mcptt-server.json'
    server = load(path)
    domain = load(Path(lab).resolve() / 'generated/site.json')['domain']
    server['mcptt']['dual_floor'] = {'groups': [f'sip:ptt-floor@{domain}']}
    save(path, server)
    print(f'mcptt-server: dual floor control on ptt-floor in {lab}')


MT_GROUP = 'ptt-mt'


def mcptt_multi_talker(lab, name=MT_GROUP, allowed=('probe-a', 'probe-b', 'probe-c'), max_talkers=2):
    """Multi-talker floor control (mcv_lab.py multi-talker <lab> --service mcptt, after probe-users;
    mcp_cases_floor_mt.py MP.floor.mt*): the group <name> (sip:ptt-mt@<domain>), a copy of ptt-field (probe-a cap 90
    and floor pre-emptive from 75, probe-b cap 50, probe-c and probe-n cap 10; members probe-a, -b, -c, -n) with
    <multi-talker-control> "true", <max-number-simultaneous-talkers> 2, <audio-mixing-entity> "UE" (TS 24.481 clause
    7.2.4.2; the clients mix, TS 23.379 7.4.2.3.6) and <multi-talker-allowed> in the <entry> of probe-a, probe-b and
    probe-c only: probe-n requests the floor as in a single-talker group (PLAN_MULTI_TALKER.md D3). The GMS renders the
    group document from site.json (services/internal/common/group_document.go); src/protocol/group_document.cpp reads
    it back as the group's "multi_talker"."""
    gen = Path(lab).resolve() / 'generated'
    site = load(gen / 'site.json')
    domain = site['domain']
    ptt = lambda user: f'sip:{user}.mcptt@{domain}'  # noqa: E731
    group_id = f'sip:{name}@{domain}'
    base = next((g for g in site['groups'] if g['id'] == f'sip:ptt-field@{domain}'), None)
    if base is None:
        raise SystemExit(f'multi-talker: no ptt-field group in {lab} (run probe-users first)')
    site['groups'] = [g for g in site['groups'] if g['id'] != group_id]
    group = copy.deepcopy(base)
    group['id'] = group_id
    group.pop('audio_cut_in', None)
    group['multi_talker'] = dict(max_talkers=max_talkers, audio_mixing_entity='UE',
                                 allowed=[ptt(u) for u in allowed if ptt(u) in group['members']])
    site['groups'].append(group)
    for user in site['users']:
        if user.get('mcptt_id') in group['members'] and group_id not in user.setdefault('groups', []):
            user['groups'].append(group_id)
    save(gen / 'site.json', site)
    print(f'multi-talker group {group_id} (max {max_talkers} talkers, allowed {", ".join(allowed)}) in {lab}')


def mcptt_overload(lab):
    """Overload limits (mcv_lab.py overload <lab> --service mcptt; mcp_cases_session.py MP.session.120): the
    server's local policy mcptt.overload, one call in progress, 4 new requests a second, Retry-After 7 s (TS 24.379
    step 1 of the procedures of a new request: 500 for lack of resources or a risk of congestion)."""
    path = Path(lab).resolve() / 'generated/mcptt-server.json'
    server = load(path)
    server['mcptt']['overload'] = {'max_sessions': 1, 'max_requests_per_s': 4, 'retry_after_s': 7}
    save(path, server)
    print(f'mcptt-server: overload limits {server["mcptt"]["overload"]} in {lab}')


def mcptt_short_t1(lab, t1_ms=2000, t3_ms=8000):
    """Floor control timers T1 (End of RTP media) 2 s and T3 (Stop talking grace) 8 s in the MCPTT service
    configuration's <fc-timers-counters> (mcv_lab.py short-t1 <lab> --service mcptt; TS 24.484 clause 8.4.2.7;
    mcp_cases_floor.py MP.floor.40): T1 can expire in 'G: pending Floor Revoke' before T3 (TS 24.380 6.3.4.5.6)."""
    gen = Path(lab).resolve() / 'generated'
    site = load(gen / 'site.json')
    timers = site['service_config']['mcptt'].setdefault('fc_timers_counters', {})
    timers.update(t1=t1_ms, t3=t3_ms)
    save(gen / 'site.json', site)
    print(f'MCPTT <fc-timers-counters> T1 {t1_ms} ms, T3 {t3_ms} ms in {lab}')


def mcptt_adhoc_initiators(lab, initiators=('probe-b',)):
    """The participating function's local policy of who may initiate ad hoc group calls (mcv_lab.py adhoc-initiators
    <lab> --service mcptt; TS 24.379 clause 17.3.2.2.1 step 4, mcptt.adhoc_call.initiators of every MCPTT server of
    the lab: include/mcx/adhoc_call.hpp adhoc_locally_authorised): only the given probe users."""
    gen = Path(lab).resolve() / 'generated'
    domain = load(gen / 'site.json')['domain']
    for path in sorted(gen.glob('mcptt-*.json')):
        server = load(path)
        if 'mcptt' not in server:
            continue
        server['mcptt'].setdefault('adhoc_call', {})['initiators'] = [f'sip:{u}.mcptt@{domain}' for u in initiators]
        save(path, server)
        print(f'{path.stem}: ad hoc group call initiators {", ".join(initiators)} in {lab}')


def mcptt_south_policy(lab, policy):
    """The MCPTT two-server variant with a group document of south of its own (--service mcptt --temporary-merge
    --south-policy JSON, lab-mcpp-ncpol; mcp_cases_group_nc.py MP.group.214): `policy` is merged into the call_policy
    of operations-south; user names (probe-b, client-c, ...) in its lists become their MCPTT IDs."""
    gen = Path(lab).resolve() / 'generated'
    site = load(gen / 'site.json')
    domain = site['domain']
    south = next(g for g in site['groups'] if g['id'] == f'sip:operations-south@{domain}')
    changes = {k: [x if x.startswith('sip:') else f'sip:{x}.mcptt@{domain}' for x in v] if isinstance(v, list) else v
               for k, v in json.loads(policy).items()}
    south.setdefault('call_policy', {}).update(changes)
    save(gen / 'site.json', site)
    print(f'south call_policy {south["call_policy"]}')


# ------------------------------------------------------------------------------
# The MCPTT lab (--service mcptt).
MCPTT_FLAGS = ['--debug-sip', '--log-level', 'debug', '--private-call', '--private-services', '--broadcast', '--regroup',
               '--chat', '--adhoc', '--functional-alias', '--group-management', '--floor-queue', '--priority',
               '--location', '--remote-affiliation']
# The MCPTT rights of a full probe user (site.json users[]: the CMS renders the MCPTT user profile of TS 24.484 clause
# 8.3 from them, the server reads the same; services/internal/common/config.go User). {probes}: the four probe MCPTT IDs.
MCPTT_FULL = dict(
    private_call=dict(allow=True, automatic_commencement=True, manual_commencement=True, force_auto_answer=True,
                      any_target=True, callable=True, incoming_any=True, first_to_answer=True, emergency=True,
                      emergency_any=True, emergency_cancel=True, alert=True, alert_any=True, alert_cancel=True,
                      ambient_remote=True, ambient_local=True, callback=True, callback_cancel=True, remote_init=True,
                      transfer=True, transfer_any=True, forward_manual=True, allow_forwarding=True),
    adhoc_call=dict(allow=True, participation=True, emergency=True, imminent=True, modify=True, alert=True,
                    alert_cancel=True, alert_participants=True),
    group_call=dict(remote_init=True, emergency=True, emergency_cancel=True, imminent=True, imminent_cancel=True,
                    alert=True, alert_cancel=True, non_acknowledged_users=True),
    regroup=True, functional_alias_binding=True, functional_alias_takeover=True, functional_alias_query=True,
    group_management=dict(temporary=True, create=True, manage=['*']),
    location=dict(request=True, configure=True, share_with=['*']),
    trigger_remote_floor_request=True, request_affiliated_groups=True, affiliate_others=True,
    remote_group_selection='{probes}',
)
MCPTT_NONE = dict(private_call=dict(allow=False, callable=False), adhoc_call=dict(allow=False, participation=True))
MCPTT_KEYS = ('private_call', 'adhoc_call', 'group_call', 'regroup', 'functional_alias_binding',
              'functional_alias_takeover', 'functional_alias_query', 'group_management', 'location',
              'trigger_remote_floor_request', 'request_affiliated_groups', 'affiliate_others', 'remote_group_selection',
              'config_management', 'alias_management', 'mcvideo', 'mcvideo_id', 'mcvideo_groups')
# The probe groups (all @<domain>): (base group of the lab, type, members: 'probes' or user names, changes).
PTT_GROUPS = {
    'ptt-field': ('operations', None, 'probes', dict(floor_priority_caps={'probe-a': 90, 'probe-b': 50, 'probe-c': 10,
                                                                         'probe-n': 10},
                                                     preemptive=['probe-a'])),
    'ptt-chat': ('operations-chat', 'chat', 'probes', {}),
    'ptt-closed': ('operations', None, ['alice', 'bob'], {}),
    # The floor family's group (mcp_cases_floor.py): ptt-field with a dispatcher (probe-a: <participant-type>, may
    # cancel queued floor requests and ask for a Floor Revoke, TS 24.380 clauses 6.3.5.4.12 and 6.3.5.4.15), a
    # receive-only member (probe-n: <on-network-recvonly>, clauses 6.3.4.3.3 and 14.3.3) and two floor pre-emptive
    # users (probe-a cap 90, probe-b cap 80, pre-emptive from 75: clause 6.3.5.4.4 p5 6.).
    'ptt-floor': ('operations', None, 'probes', dict(floor_priority_caps={'probe-a': 90, 'probe-b': 80, 'probe-c': 10,
                                                                         'probe-n': 10},
                                                     preemptive=['probe-a', 'probe-b'],
                                                     participant_types={'probe-a': 'dispatcher'},
                                                     receive_only=['probe-n'])),
    # Audio cut-in floor control (<mcptt-on-network-audio-cut-in>, TS 24.380 clause 6.3.2.2): ptt-floor's priorities,
    # which a cut-in group ignores (mcp_cases_floor.py MP.floor.19).
    'ptt-cutin': ('operations', None, 'probes', dict(floor_priority_caps={'probe-a': 90, 'probe-b': 80, 'probe-c': 10,
                                                                         'probe-n': 10},
                                                     preemptive=['probe-a', 'probe-b'], audio_cut_in=True)),
    # Pre-emption of a participant at the participant limit by <user-priority> (TS 24.379 clause 10.1.1.4.4.3, local
    # policy group_call.cpp preempt_lower_priority_participant): two participants at most, probe-c the lowest
    # (mcp_cases_group.py MP.group.26).
    'ptt-maxprio': ('operations', None, 'probes', dict(call_policy=dict(max_participants=2),
                                                       user_priorities={'probe-a': 3, 'probe-b': 2, 'probe-c': 1})),
}


def mcptt_probe_users(lab):
    lab = Path(lab).resolve()
    gen = lab / 'generated'
    site = load(gen / 'site.json')
    domain = site['domain']
    template = next(u for u in site['users'] if u['username'] == 'client-c')
    site['users'] = [u for u in site['users'] if u['username'] not in PROBES]
    sql = (gen / 'sip-db.sql').read_text()
    sql = '\n'.join(line for line in sql.splitlines() if not any(f"VALUES ('{p}'" in line for p in PROBES)) + '\n'
    # every MCPTT server of the lab: mcptt-server, and the variants' mcptt-south, mcptt-part-1, mcptt-part-2
    servers = {path: load(path) for path in sorted(gen.glob('mcptt-*.json')) if 'mcptt' in load(path)}
    client = load(gen / 'client-c.json')
    ptt = lambda name: f'sip:{name}.mcptt@{domain}'  # noqa: E731
    probes = [ptt(p) for p in PROBES]
    for name in PROBES:
        ids = {kind: f'sip:{name}.{kind}@{domain}' for kind in ('mc', 'mcptt', 'mcdata', 'mcvideo')}
        password, sip_password = secrets.token_hex(20), secrets.token_hex(20)
        user = {k: v for k, v in copy.deepcopy(template).items() if k not in MCPTT_KEYS}
        user.update(username=name, password=password, mc_id=ids['mc'], mcptt_id=ids['mcptt'],
                    sip_uri=f'sip:{name}@{domain}', sip_password=sip_password, client_id=f'urn:uuid:{uuid.uuid4()}',
                    mcdata_id=ids['mcdata'], mcvideo_id=ids['mcvideo'], ues=[f'urn:uuid:{uuid.uuid4()}'])
        rights = copy.deepcopy(MCPTT_FULL if name in FULL else MCPTT_NONE)
        if rights.get('remote_group_selection') == '{probes}':
            rights['remote_group_selection'] = [p for p in probes if p != ids['mcptt']]
        user.update(rights)
        site['users'].append(user)
        plain = f'{name}:{domain}:{sip_password}'.encode()
        full = f'{name}@{domain}:{domain}:{sip_password}'.encode()
        values = "','".join(h.hexdigest() for h in (hashlib.md5(plain), hashlib.md5(full), hashlib.sha256(plain),
                                                     hashlib.sha256(full)))
        sql += (f"INSERT INTO subscriber(username,domain,password,ha1,ha1b,ha1_sha256,ha1b_sha256) VALUES "
                f"('{name}','{domain}','','{values}');\n")
        for server in servers.values():
            server.setdefault('peers', {})[ids['mcptt']] = CONTAINER
        cfg = copy.deepcopy(client)
        cfg['sip'].update(advertise=CONTAINER, identity=f'sip:{name}@{domain}', username=name, password=sip_password)
        cfg['media']['advertise'] = CONTAINER
        cfg['oauth'].update(username=name, password=password)
        cfg['mcptt'].update(user_id=ids['mcptt'], client_id=user['client_id'])
        if 'mcdata' in cfg:
            cfg['mcdata']['user_id'] = ids['mcdata']
        if 'mcvideo' in cfg:
            cfg['mcvideo']['user_id'] = ids['mcvideo']
        cfg['status_file'] = f'/artifacts/{name}/status.json'
        cfg['tls'] = dict(ca_file='/config/tls/ca.crt')
        save(gen / f'{name}.json', cfg)
    full_ids = [ptt(p) for p in FULL]
    # The suite's lab-provision.py --service mcptt makes operations-preconf protected for the real client of a protected
    # lab (test 6.1.1.22); on a clear lab the CMS refuses a protected group without the key parameter profile: the groups
    # stay clear there.
    clear = not next((server for path, server in servers.items() if path.name == 'mcptt-server.json'), {}).get('security')
    for group in site['groups']:
        group['members'] = [m for m in group['members'] if m not in probes] + probes
        if clear and (group.get('protect_media') or group.get('protect_floor')):
            group['protect_media'] = group['protect_floor'] = False
        policy = group.get('priority_policy') or {}
        for key in ('emergency_users', 'emergency_cancel_users', 'imminent_users', 'imminent_cancel_users',
                    'alert_users', 'alert_cancel_users'):
            if key in policy:
                policy[key] = [m for m in policy[key] if m not in full_ids] + full_ids
    # The two-server variant (--temporary-merge): north (mcptt-server) probe-a, south (mcptt-south) probe-b, probe-c,
    # probe-n, as the MCVideo lab's (probe_users).
    split = {'-north@': ('probe-a',), '-south@': ('probe-b', 'probe-c', 'probe-n')}
    if any(path.name == 'mcptt-south.json' for path in servers):
        for group in site['groups']:
            side = next((key for key in split if key in group['id']), None)
            if side:
                group['members'] = [m for m in group['members'] if m not in probes or
                                    m in [ptt(p) for p in split[side]]]
    broadcast = next((server for path, server in servers.items() if path.name == 'mcptt-server.json'), {})
    policy = broadcast.get('mcptt', {}).get('call_policy', {})
    if 'broadcast_members' in policy:
        policy['broadcast_members'] = [m for m in policy['broadcast_members'] if m not in full_ids] + full_ids
    for alias in site.get('functional_aliases', []):
        if 'users' in alias:
            alias['users'] = [m for m in alias['users'] if m not in full_ids] + full_ids
    mcptt_groups(site, domain)
    for user in site['users']:
        if user['username'] in PROBES:
            user['groups'] = [g['id'] for g in site['groups'] if user['mcptt_id'] in g.get('members', [])]
    save(gen / 'site.json', site)
    (gen / 'sip-db.sql').write_text(sql)
    for path, server in servers.items():
        save(path, server)
    compose = load(lab / 'compose.json')
    base = copy.deepcopy(compose['services']['client-d'])
    volumes = [v for v in base['volumes'] if v['target'] in ('/artifacts', '/config/tls/ca.crt')]
    for name in PROBES:
        volumes.append(dict(type='bind', source=str(gen / f'{name}.json'), target=f'/config/{name}.json',
                            read_only=True, bind=dict(create_host_path=True)))
    base.update(entrypoint=['sleep'], command=['infinity'], volumes=volumes, environment={})
    base.pop('healthcheck', None)
    base['depends_on'] = {'sip-core': {'condition': 'service_healthy'}, 'mcptt-server': {'condition': 'service_healthy'}}
    compose['services'][CONTAINER] = base
    save(lab / 'compose.json', compose)
    for name in PROBES:
        (lab / 'artifacts' / name).mkdir(parents=True, exist_ok=True)
    print(f'MCPTT probe users {", ".join(PROBES)} and groups {", ".join(PTT_GROUPS)} in {lab}; container "{CONTAINER}"')


# The extra MCPTT probe users of the calls family (mcp_cases_calls.py; `mcv_lab.py ptt-ext <lab> --service mcptt` on a
# prepared MCPTT lab): (slot of the crafted UA, private call rights), the rights in the form of MCPTT_FULL, the
# targets given by user name. Not members of any group. PTT_EXT_TIMERS: the lab's maximum private call duration made
# short enough for a probe (mcptt-server.json mcptt.private_call.maximum_duration_ms).
PTT_EXT_USERS = {
    # manual commencement only, <PrivateCall> list probe-a and probe-b, private calls accepted from probe-b only (an
    # <IncomingPrivateCallList>), no first-to-answer, force auto answer,
    # emergency, alert, call-back, remote init, transfer, manual forwarding or ambient listening right
    'probe-m': (4, dict(allow=True, manual_commencement=True, callable=True, incoming_from=['probe-b'],
                        targets=['probe-a', 'probe-b'])),
    # automatic commencement only, <PrivateCall> list probe-a and probe-b, first-to-answer, remote ambient listening,
    # emergency and alert without their cancellations, transfer to probe-a only
    'probe-o': (5, dict(allow=True, automatic_commencement=True, first_to_answer=True, callable=True,
                        incoming_any=True, targets=['probe-a', 'probe-b'], ambient_remote=True, ambient_local=True,
                        emergency=True, emergency_any=True, alert=True, alert_any=True, transfer=True,
                        transfer_targets=['probe-a'])),
    # every private call right but the emergency alert ones
    'probe-e': (6, {**MCPTT_FULL['private_call'], 'alert': False, 'alert_any': False, 'alert_cancel': False}),
    # no private call right, but ambient listening
    'probe-v': (7, dict(allow=False, callable=False, ambient_remote=True, ambient_local=True)),
    # every private call right but the emergency alert cancellation (TS 24.379 clause 11.1.1.4.4 p3 3), p4:
    # mcp_cases_calls.py MP.calls.37)
    'probe-q': (8, {**MCPTT_FULL['private_call'], 'alert_cancel': False}),
}
PTT_EXT_SLOTS = {name: slot for name, (slot, _) in PTT_EXT_USERS.items()}
PTT_EXT_ALIAS_USERS = ('probe-e',)  # may activate patrol-car-12 as well
PTT_EXT_TIMERS = dict(maximum_duration_ms=20000)


def mcptt_ext_users(lab):
    """The PTT_EXT_USERS on a prepared MCPTT lab (as mcptt_probe_users makes the probe users) and PTT_EXT_TIMERS."""
    lab = Path(lab).resolve()
    gen = lab / 'generated'
    site = load(gen / 'site.json')
    domain = site['domain']
    template = next(u for u in site['users'] if u['username'] == 'probe-a')
    names = list(PTT_EXT_USERS)
    site['users'] = [u for u in site['users'] if u['username'] not in names]
    sql = (gen / 'sip-db.sql').read_text()
    sql = '\n'.join(line for line in sql.splitlines() if not any(f"VALUES ('{p}'" in line for p in names)) + '\n'
    servers = {path: load(path) for path in sorted(gen.glob('mcptt-*.json')) if 'mcptt' in load(path)}
    client = load(gen / 'probe-a.json')
    ptt = lambda name: f'sip:{name}.mcptt@{domain}'  # noqa: E731
    for name, (_, rights) in PTT_EXT_USERS.items():
        ids = {kind: f'sip:{name}.{kind}@{domain}' for kind in ('mc', 'mcptt', 'mcdata', 'mcvideo')}
        password, sip_password = secrets.token_hex(20), secrets.token_hex(20)
        user = {k: v for k, v in copy.deepcopy(template).items() if k not in MCPTT_KEYS}
        user.update(username=name, password=password, mc_id=ids['mc'], mcptt_id=ids['mcptt'],
                    sip_uri=f'sip:{name}@{domain}', sip_password=sip_password, client_id=f'urn:uuid:{uuid.uuid4()}',
                    mcdata_id=ids['mcdata'], mcvideo_id=ids['mcvideo'], ues=[f'urn:uuid:{uuid.uuid4()}'], groups=[])
        private = copy.deepcopy(rights)
        for key in ('targets', 'transfer_targets', 'incoming_from'):
            if key in private:
                private[key] = [ptt(m) for m in private[key]]
        user['private_call'] = private
        user['adhoc_call'] = dict(allow=False, participation=True)
        if name in PTT_EXT_ALIAS_USERS:
            # a second user that may activate patrol-car-12 (two simultaneous activations): MP.calls.35
            user['functional_alias_binding'] = True
            for alias in site.get('functional_aliases', []):
                if alias.get('id', '').startswith('sip:patrol-car-12.') and 'users' in alias:
                    alias['users'] = [m for m in alias['users'] if m != ids['mcptt']] + [ids['mcptt']]
        site['users'].append(user)
        plain = f'{name}:{domain}:{sip_password}'.encode()
        full = f'{name}@{domain}:{domain}:{sip_password}'.encode()
        values = "','".join(h.hexdigest() for h in (hashlib.md5(plain), hashlib.md5(full), hashlib.sha256(plain),
                                                     hashlib.sha256(full)))
        sql += (f"INSERT INTO subscriber(username,domain,password,ha1,ha1b,ha1_sha256,ha1b_sha256) VALUES "
                f"('{name}','{domain}','','{values}');\n")
        for server in servers.values():
            server.setdefault('peers', {})[ids['mcptt']] = CONTAINER
        cfg = copy.deepcopy(client)
        cfg['sip'].update(identity=f'sip:{name}@{domain}', username=name, password=sip_password)
        cfg['oauth'].update(username=name, password=password)
        cfg['mcptt'].update(user_id=ids['mcptt'], client_id=user['client_id'])
        if 'mcdata' in cfg:
            cfg['mcdata']['user_id'] = ids['mcdata']
        if 'mcvideo' in cfg:
            cfg['mcvideo']['user_id'] = ids['mcvideo']
        cfg['status_file'] = f'/artifacts/{name}/status.json'
        save(gen / f'{name}.json', cfg)
    for path, server in servers.items():
        if path.name == 'mcptt-server.json':
            server['mcptt'].setdefault('private_call', {}).update(PTT_EXT_TIMERS)
        save(path, server)
    save(gen / 'site.json', site)
    (gen / 'sip-db.sql').write_text(sql)
    compose = load(lab / 'compose.json')
    service = compose['services'][CONTAINER]
    service['volumes'] = [v for v in service['volumes'] if v['target'] not in [f'/config/{n}.json' for n in names]]
    for name in names:
        service['volumes'].append(dict(type='bind', source=str(gen / f'{name}.json'), target=f'/config/{name}.json',
                                       read_only=True, bind=dict(create_host_path=True)))
        (lab / 'artifacts' / name).mkdir(parents=True, exist_ok=True)
    save(lab / 'compose.json', compose)
    print(f'extra MCPTT probe users {", ".join(names)} in {lab}; private call timer {PTT_EXT_TIMERS}')


def mcptt_split(lab):
    """The split variant (--split): probe-a and probe-n are served by mcptt-part-1, probe-b and probe-c by
    mcptt-part-2 (SPLIT_PART2), as alice/client-c and bob/client-d: the SIP core's route[PARTICIPATING] by From user and
    the controlling server's participating_servers."""
    gen = Path(lab).resolve() / 'generated'
    path = gen / 'kamailio.cfg'
    lines, inside = [], False
    for line in path.read_text().splitlines():
        if line.startswith('route[PARTICIPATING]'):
            inside = True
        elif inside and line.startswith('}'):
            inside = False
        if inside and line.strip().startswith('$du = "sip:mcptt-part-1:'):
            indent = line[:len(line) - len(line.lstrip())]
            port, transport = ('5060', 'tcp') if ':5060;' in line else ('5061', 'tls')
            for name in PROBES:
                part = 'mcptt-part-2' if name in SPLIT_PART2 else 'mcptt-part-1'
                lines.append(f'{indent}if ($fU == "{name}") {{ $du = "sip:{part}:{port};transport={transport}"; return; }}')
        lines.append(line)
    path.write_text('\n'.join(lines) + '\n')
    server = load(gen / 'mcptt-server.json')
    domain = load(gen / 'site.json')['domain']
    served = server['mcptt'].setdefault('participating_servers', {})
    for name in PROBES:
        served[f'sip:{name}.mcptt@{domain}'] = 'mcptt-part-2' if name in SPLIT_PART2 else 'mcptt-part-1'
    save(gen / 'mcptt-server.json', server)
    print(f'split: {", ".join(SPLIT_PART2)} served by mcptt-part-2, the other probes by mcptt-part-1 in {lab}')


def mcptt_groups(site, domain):
    """The probe groups of PTT_GROUPS, copies of lab groups with their own members (site.json, in place)."""
    ptt = lambda name: f'sip:{name}.mcptt@{domain}'  # noqa: E731
    ids = [f'sip:{g}@{domain}' for g in PTT_GROUPS]
    site['groups'] = [g for g in site['groups'] if g['id'] not in ids]
    full_ids = [ptt(p) for p in FULL]
    for short, (source, kind, members, changes) in PTT_GROUPS.items():
        base = next((g for g in site['groups'] if g['id'] == f'sip:{source}@{domain}'), None)
        if base is None:
            continue
        group = copy.deepcopy(base)
        group['id'] = f'sip:{short}@{domain}'
        group['members'] = [ptt(m) for m in (PROBES if members == 'probes' else members)]
        for key in ('mcdata', 'mcvideo', 'participant_types', 'user_priorities', 'floor_priority_caps'):
            group.pop(key, None)
        if kind:
            group['type'] = kind
        policy = group.get('priority_policy')
        if policy is not None:
            for key, value in list(policy.items()):
                if isinstance(value, list):
                    policy[key] = [m for m in full_ids if members == 'probes'] if key != 'floor_preemptive_users' else []
        if changes.get('floor_priority_caps'):
            group['floor_priority_caps'] = {ptt(m): v for m, v in changes['floor_priority_caps'].items()}
        if changes.get('preemptive') and policy is not None:
            policy['floor_preemptive_users'] = [ptt(m) for m in changes['preemptive']]
            policy.setdefault('preemptive_priority', 75)
            policy.setdefault('num_levels', 99)
        if changes.get('participant_types'):
            group['participant_types'] = {ptt(m): v for m, v in changes['participant_types'].items()}
        if changes.get('audio_cut_in'):
            group['audio_cut_in'] = True
        if changes.get('call_policy'):
            group['call_policy'] = {**group.get('call_policy', {}), **changes['call_policy']}
        if changes.get('user_priorities'):
            group['user_priorities'] = {ptt(m): v for m, v in changes['user_priorities'].items()}
        if changes.get('receive_only') and policy is not None:
            policy['receive_only_users'] = [ptt(m) for m in changes['receive_only']]
        site['groups'].append(group)


# The MCPTT extra users and groups (mcptt_ext, after mcptt_probe_users; MCP_PROBE.md "Extra users"): a user is a copy
# of probe-a (MCPTT_FULL) with the changes given, in its own crafted-UA slot (SIP 5071 + slot, media 20000 + 1000 x
# slot); slots of mcv_lab.EXT_USERS, so a user keeps the same slot in both services. {ext}: the extra groups' IDs.
MCPTT_EXT_USERS = {
    'probe-l': (7, dict(max_affiliations=3)),                                       # MaxAffiliationsN2 3
    'probe-i': (11, dict(max_affiliations=2, implicit_affiliations=['ptt-ext', 'ptt-ext2', 'ptt-ext3'])),
}
# The extra groups: copies of a probe group (PTT_GROUPS), members the probes and the extra users.
MCPTT_EXT_GROUPS = {'ptt-ext': 'ptt-field', 'ptt-ext2': 'ptt-field', 'ptt-ext3': 'ptt-field', 'ptt-extchat': 'ptt-chat'}
# A preconfigured group document for regroups with the priority policy of ptt-field (emergency calls on a regroup:
# mcp_cases_mgmt.py MP.mgmt.19); not in the extra users' profiles.
MCPTT_PRECONF_GROUPS = {'ptt-preconf': 'ptt-field'}


def mcptt_ext(lab):
    """The MCPTT extra users (MCPTT_EXT_USERS) and groups (MCPTT_EXT_GROUPS) on a lab prepared by mcptt_probe_users."""
    lab = Path(lab).resolve()
    gen = lab / 'generated'
    site = load(gen / 'site.json')
    domain = site['domain']
    names = list(MCPTT_EXT_USERS)
    template = next(u for u in site['users'] if u['username'] == 'probe-a')
    site['users'] = [u for u in site['users'] if u['username'] not in names]
    sql = (gen / 'sip-db.sql').read_text()
    sql = '\n'.join(line for line in sql.splitlines() if not any(f"VALUES ('{p}'" in line for p in names)) + '\n'
    servers = {path: load(path) for path in sorted(gen.glob('mcptt-*.json')) if 'mcptt' in load(path)}
    client = load(gen / 'probe-a.json')
    ptt = lambda name: f'sip:{name}.mcptt@{domain}'  # noqa: E731
    group_id = lambda name: f'sip:{name}@{domain}'  # noqa: E731
    site['groups'] = [g for g in site['groups']
                      if g['id'] not in [group_id(n) for n in {**MCPTT_EXT_GROUPS, **MCPTT_PRECONF_GROUPS}]]
    members = [ptt(p) for p in PROBES + tuple(names)]
    for short, source in {**MCPTT_EXT_GROUPS, **MCPTT_PRECONF_GROUPS}.items():
        base = next((g for g in site['groups'] if g['id'] == group_id(source)), None)
        if base is None:
            continue
        group = copy.deepcopy(base)
        group.update(id=group_id(short), members=members)
        group.pop('floor_priority_caps', None)
        if short in MCPTT_PRECONF_GROUPS:
            group['preconfigured_use_only'] = True
        # the extra users have the probes' priority rights on the copies (MP.mgmt.33: probe-l's emergency call)
        for key, users in (group.get('priority_policy') or {}).items():
            if key.endswith('_users') and isinstance(users, list):
                users.extend(ptt(n) for n in names if ptt(n) not in users)
        site['groups'].append(group)
    for name, (slot, changes) in MCPTT_EXT_USERS.items():
        ids = {kind: f'sip:{name}.{kind}@{domain}' for kind in ('mc', 'mcptt', 'mcdata', 'mcvideo')}
        password, sip_password = secrets.token_hex(20), secrets.token_hex(20)
        user = copy.deepcopy(template)
        user.update(username=name, password=password, mc_id=ids['mc'], mcptt_id=ids['mcptt'],
                    sip_uri=f'sip:{name}@{domain}', sip_password=sip_password, client_id=f'urn:uuid:{uuid.uuid4()}',
                    mcdata_id=ids['mcdata'], mcvideo_id=ids['mcvideo'], ues=[f'urn:uuid:{uuid.uuid4()}'])
        for key, value in changes.items():
            user[key] = [group_id(g) for g in value] if key == 'implicit_affiliations' else value
        user['groups'] = [group_id(g) for g in MCPTT_EXT_GROUPS]
        site['users'].append(user)
        plain = f'{name}:{domain}:{sip_password}'.encode()
        full = f'{name}@{domain}:{domain}:{sip_password}'.encode()
        values = "','".join(h.hexdigest() for h in (hashlib.md5(plain), hashlib.md5(full), hashlib.sha256(plain),
                                                     hashlib.sha256(full)))
        sql += (f"INSERT INTO subscriber(username,domain,password,ha1,ha1b,ha1_sha256,ha1b_sha256) VALUES "
                f"('{name}','{domain}','','{values}');\n")
        for server in servers.values():
            server.setdefault('peers', {})[ids['mcptt']] = CONTAINER
        cfg = copy.deepcopy(client)
        cfg['sip'].update(identity=f'sip:{name}@{domain}', username=name, password=sip_password)
        cfg['oauth'].update(username=name, password=password)
        cfg['mcptt'].update(user_id=ids['mcptt'], client_id=user['client_id'])
        if 'mcdata' in cfg:
            cfg['mcdata']['user_id'] = ids['mcdata']
        if 'mcvideo' in cfg:
            cfg['mcvideo']['user_id'] = ids['mcvideo']
        cfg['status_file'] = f'/artifacts/{name}/status.json'
        save(gen / f'{name}.json', cfg)
        (lab / 'artifacts' / name).mkdir(parents=True, exist_ok=True)
    save(gen / 'site.json', site)
    (gen / 'sip-db.sql').write_text(sql)
    for path, server in servers.items():
        save(path, server)
    compose = load(lab / 'compose.json')
    volumes = compose['services'][CONTAINER]['volumes']
    targets = {v['target'] for v in volumes}
    for name in names:
        if f'/config/{name}.json' not in targets:
            volumes.append(dict(type='bind', source=str(gen / f'{name}.json'), target=f'/config/{name}.json',
                                read_only=True, bind=dict(create_host_path=True)))
    save(lab / 'compose.json', compose)
    print(f'MCPTT extra users {", ".join(names)} and groups {", ".join(MCPTT_EXT_GROUPS)} in {lab}')


# Extra MCPTT probe users (the emadhoc family's rights combinations and limits; mcptt_ema_users): name -> (slot,
# changes of MCPTT_FULL as 'right__sub': value, or a top-level 'right': value). Slots as the MCVideo EXT_USERS' (SIP
# 5071 + slot, media 20000 + 1000 * slot); probe-k slot 13. On request only (`mcv_lab.py ext-emadhoc <lab> --service
# mcptt`, after the preparation, whose mcptt_ext they leave as it is). They are members of ptt-field and of the extra groups PTT_EMA_GROUPS (copies
# of ptt-field), in the priority lists of PTT_EMA_POLICY only.
MCPTT_EMA_USERS = {
    # group / private / ad hoc emergency and its cancellation, without the emergency alert rights
    'probe-e': (4, dict(group_call__alert=False, group_call__alert_cancel=False, private_call__alert=False,
                        private_call__alert_cancel=False, adhoc_call__alert=False, adhoc_call__alert_cancel=False)),
    # emergency and alerts with the alert cancellation right, without the emergency cancellation right
    'probe-y': (6, dict(group_call__emergency_cancel=False, private_call__emergency_cancel=False)),
    # every right, MaxSimultaneousCallsN6 1 and MaxAffiliationsN2 2
    'probe-k': (13, dict(group_call__max_calls=1, max_affiliations=2)),
    # every right but <allow-adhoc-group-call-participation>
    'probe-m': (8, dict(adhoc_call__participation=False)),
    # every right but the emergency and imminent peril ad hoc group calls
    'probe-f': (12, dict(adhoc_call__emergency=False, adhoc_call__imminent=False)),
}
MCPTT_EMA_SLOTS = {name: slot for name, (slot, _) in MCPTT_EMA_USERS.items()}
PTT_EMA_GROUPS = ('ptt-ema2', 'ptt-ema3')
# The priority lists of ptt-field and the extra groups for the extra users (the probes a, b, c stay in all of them).
PTT_EMA_POLICY = dict(
    emergency_users=['probe-e', 'probe-y', 'probe-k', 'probe-m', 'probe-f'],
    emergency_cancel_users=['probe-e', 'probe-k', 'probe-m', 'probe-f'],
    imminent_users=['probe-e', 'probe-y', 'probe-k', 'probe-m', 'probe-f'],
    imminent_cancel_users=['probe-e', 'probe-y', 'probe-k', 'probe-m', 'probe-f'],
    alert_users=['probe-y', 'probe-k', 'probe-m', 'probe-f'],
    alert_cancel_users=['probe-y', 'probe-k', 'probe-m', 'probe-f'],
)


def mcptt_ema_users(lab):
    """The emadhoc MCPTT probe users (MCPTT_EMA_USERS) and groups (PTT_EMA_GROUPS) on a prepared MCPTT lab, after
    mcptt_probe_users (again on each call: the earlier ones replaced)."""
    lab = Path(lab).resolve()
    gen = lab / 'generated'
    site = load(gen / 'site.json')
    domain = site['domain']
    names = list(MCPTT_EMA_USERS)
    ptt = lambda name: f'sip:{name}.mcptt@{domain}'  # noqa: E731
    template = next(u for u in site['users'] if u['username'] == 'probe-a')
    site['users'] = [u for u in site['users'] if u['username'] not in names]
    sql = (gen / 'sip-db.sql').read_text()
    sql = '\n'.join(line for line in sql.splitlines() if not any(f"VALUES ('{p}'" in line for p in names)) + '\n'
    servers = {path: load(path) for path in sorted(gen.glob('mcptt-*.json')) if 'mcptt' in load(path)}
    client = load(gen / 'probe-a.json')
    for name, (slot, changes) in MCPTT_EMA_USERS.items():
        ids = {kind: f'sip:{name}.{kind}@{domain}' for kind in ('mc', 'mcptt', 'mcdata', 'mcvideo')}
        password, sip_password = secrets.token_hex(20), secrets.token_hex(20)
        user = copy.deepcopy(template)
        user.update(username=name, password=password, mc_id=ids['mc'], mcptt_id=ids['mcptt'],
                    sip_uri=f'sip:{name}@{domain}', sip_password=sip_password, client_id=f'urn:uuid:{uuid.uuid4()}',
                    mcdata_id=ids['mcdata'], mcvideo_id=ids['mcvideo'], ues=[f'urn:uuid:{uuid.uuid4()}'])
        for key in MCPTT_KEYS:
            user.pop(key, None)
        rights = copy.deepcopy(MCPTT_FULL)
        rights['remote_group_selection'] = []
        for key, value in changes.items():
            top, _, sub = key.partition('__')
            if sub:
                rights.setdefault(top, {})[sub] = value
            else:
                rights[top] = value
        user.update(rights)
        site['users'].append(user)
        plain = f'{name}:{domain}:{sip_password}'.encode()
        full = f'{name}@{domain}:{domain}:{sip_password}'.encode()
        values = "','".join(h.hexdigest() for h in (hashlib.md5(plain), hashlib.md5(full), hashlib.sha256(plain),
                                                     hashlib.sha256(full)))
        sql += (f"INSERT INTO subscriber(username,domain,password,ha1,ha1b,ha1_sha256,ha1b_sha256) VALUES "
                f"('{name}','{domain}','','{values}');\n")
        for server in servers.values():
            server.setdefault('peers', {})[ids['mcptt']] = CONTAINER
        cfg = copy.deepcopy(client)
        cfg['sip'].update(identity=f'sip:{name}@{domain}', username=name, password=sip_password)
        cfg['oauth'].update(username=name, password=password)
        cfg['mcptt'].update(user_id=ids['mcptt'], client_id=user['client_id'])
        if 'mcdata' in cfg:
            cfg['mcdata']['user_id'] = ids['mcdata']
        if 'mcvideo' in cfg:
            cfg['mcvideo']['user_id'] = ids['mcvideo']
        cfg['status_file'] = f'/artifacts/{name}/status.json'
        save(gen / f'{name}.json', cfg)
    ext_ids = [ptt(n) for n in names]
    field_id = f'sip:ptt-field@{domain}'
    site['groups'] = [g for g in site['groups'] if g['id'] not in [f'sip:{g}@{domain}' for g in PTT_EMA_GROUPS]]
    field = next((g for g in site['groups'] if g['id'] == field_id), None)
    if field is not None:
        field['members'] = [m for m in field['members'] if m not in ext_ids] + ext_ids
        policy = field.setdefault('priority_policy', {})
        for key, users in PTT_EMA_POLICY.items():
            policy[key] = [m for m in policy.get(key, []) if m not in ext_ids] + [ptt(u) for u in users]
        for short in PTT_EMA_GROUPS:
            group = copy.deepcopy(field)
            group['id'] = f'sip:{short}@{domain}'
            group.pop('floor_priority_caps', None)
            site['groups'].append(group)
    ext_groups = [field_id] + [f'sip:{g}@{domain}' for g in PTT_EMA_GROUPS]
    for user in site['users']:
        if user['username'] in names:
            user['groups'] = list(ext_groups)
        elif user['username'] in PROBES:
            user['groups'] = [g for g in user.get('groups', []) if g not in ext_groups[1:]] + ext_groups[1:]
    save(gen / 'site.json', site)
    (gen / 'sip-db.sql').write_text(sql)
    for path, server in servers.items():
        save(path, server)
    compose = load(lab / 'compose.json')
    service = compose['services'][CONTAINER]
    service['volumes'] = [v for v in service['volumes'] if v['target'] not in [f'/config/{n}.json' for n in names]]
    for name in names:
        service['volumes'].append(dict(type='bind', source=str(gen / f'{name}.json'), target=f'/config/{name}.json',
                                       read_only=True, bind=dict(create_host_path=True)))
        (lab / 'artifacts' / name).mkdir(parents=True, exist_ok=True)
    save(lab / 'compose.json', compose)
    print(f'emadhoc MCPTT probe users {", ".join(names)} and groups {", ".join(PTT_EMA_GROUPS)} in {lab}')


def mcptt_probe_peer(lab):
    """The probe-peer variant for MCPTT (prepare --service mcptt --probe-peer; mcp_cases_mgmt.py): as probe_peer, the
    probe container is also a configured peer server of mcptt-server ("probe-peer", PSI sip:mcptt-peer@<domain>, not
    controlling) played by a crafted UA in slot PEER_SLOT sending straight to mcptt-server; remote-x (PEER_USERS) is
    a user of probe-peer for location. The probe users' requests still come through the SIP core."""
    lab = Path(lab).resolve()
    gen = lab / 'generated'
    server = load(gen / 'mcptt-server.json')
    domain = load(gen / 'site.json')['domain']
    ptt = server['mcptt']
    ptt.setdefault('servers', {})[PEER_NAME] = dict(host=CONTAINER, port=PEER_PORT, debug_port=PEER_PORT,
                                                    service_uri=f'sip:mcptt-peer@{domain}', controlling=False)
    peers = ptt.setdefault('location', {}).setdefault('peers', {})
    for name in PEER_USERS:
        peers[f'sip:{name}.mcptt@{domain}'] = PEER_NAME
    save(gen / 'mcptt-server.json', server)
    print(f'MCPTT peer server {PEER_NAME} (the probe container, port {PEER_PORT}) in {lab}')


# The cross-server variant for MCPTT (prepare --service mcptt --cross-server; mcp_cases_mgmt.py MP.mgmt.27-33): as
# xs_lab, the probe container plays two peer MCPTT functions of mcptt-server with "direct" crafted UAs:
#   probe-ctl  (slot 19, SIP 5090, PSI sip:mcptt-xs@<domain>)   controlling function of ptt-remote and
#              ptt-remotechat, participating function of probe-l (participating_servers);
#   probe-ctl2 (slot 18, SIP 5089, PSI sip:mcptt-xs2@<domain>)  controlling function of ptt-remote2 and the
#              regroup_controllers entry, participating function of probe-i.
# The groups are copies of ptt-ext (members: the probes and the extra users).
MCPTT_XS_PEERS = {'probe-ctl': (19, 'mcptt-xs'), 'probe-ctl2': (18, 'mcptt-xs2')}
MCPTT_XS_GROUPS = {'ptt-remote': ('probe-ctl', None), 'ptt-remotechat': ('probe-ctl', 'chat'),
                   'ptt-remote2': ('probe-ctl2', None)}
MCPTT_XS_SERVED = {'probe-l': 'probe-ctl', 'probe-i': 'probe-ctl2'}


def mcptt_xs_lab(lab):
    lab = Path(lab).resolve()
    gen = lab / 'generated'
    site = load(gen / 'site.json')
    domain = site['domain']
    server = load(gen / 'mcptt-server.json')
    ptt = server['mcptt']
    servers = ptt.setdefault('servers', {})
    for name, (slot, user) in MCPTT_XS_PEERS.items():
        servers[name] = dict(host=CONTAINER, debug_port=5071 + slot, service_uri=f'sip:{user}@{domain}',
                             controlling=True)
    controllers = ptt.setdefault('group_controllers', {})
    ptt['regroup_controllers'] = ['probe-ctl2']
    base = next(g for g in site['groups'] if g['id'] == f'sip:ptt-ext@{domain}')
    ids = [f'sip:{short}@{domain}' for short in MCPTT_XS_GROUPS]
    site['groups'] = [g for g in site['groups'] if g['id'] not in ids]
    for short, (peer, kind) in MCPTT_XS_GROUPS.items():
        group = copy.deepcopy(base)
        group['id'] = f'sip:{short}@{domain}'
        if kind:
            group['type'] = kind
        site['groups'].append(group)
        controllers[group['id']] = peer
        for user in site['users']:
            if user.get('mcptt_id') in group['members'] and group['id'] not in user.get('groups', []):
                user.setdefault('groups', []).append(group['id'])
    ptt['participating_servers'] = {u['mcptt_id']: MCPTT_XS_SERVED[u['username']] for u in site['users']
                                    if u['username'] in MCPTT_XS_SERVED}
    save(gen / 'site.json', site)
    save(gen / 'mcptt-server.json', server)
    print(f'MCPTT cross-server peers {", ".join(MCPTT_XS_PEERS)} and groups {", ".join(MCPTT_XS_GROUPS)} in {lab}')


def mcptt_prepare(lab, project, images, suite, protected=False, variants=()):
    lab = Path(lab).resolve()
    flags = list(MCPTT_FLAGS) + (PROTECTED_FLAGS if protected else []) + list(variants)
    if '--split' in variants:
        flags.remove('--location')  # prepare-prearranged-test.py --split takes no --location
    flags = [f for f in flags if f not in ('--probe-peer', '--cross-server', '--peer-controller')]  # mcv_lab.py's own
    subprocess.run([sys.executable, str(ROOT / 'tools/prepare-prearranged-test.py'), '--directory', str(lab),
                    '--project', project, '--images', images, '--client-image', f'openmcx-client:{images}'] + flags,
                   check=True, cwd=ROOT)
    subprocess.run([sys.executable, str(Path(suite) / 'tools/lab-provision.py'), str(lab), '--service', 'mcptt',
                    '--images', images, '--server', str(SPEECH_SERVER)], check=True, cwd=suite)
    mcptt_probe_users(lab)
    mcptt_ext(lab)
    if '--split' in variants:
        mcptt_split(lab)
    if '--probe-peer' in variants:
        mcptt_probe_peer(lab)
    if '--cross-server' in variants:
        mcptt_xs_lab(lab)
    if '--peer-controller' in variants:
        peer_controller(lab, 'mcptt')


# The session family's extras on an MCPTT lab of its own (mcv_lab.py session-extras <lab>, after prepare --service
# mcptt; lab-mcpp-ses): groups copied from ptt-field with one group document element each, and probe-c's profile with
# dedicated priority groups (and no alert cancellation right), preconfigured private emergency recipients and
# forwarding on no answer (no <call-forwarding-no-answer-timeout>: TNP1 20 s, TS 24.379 clause B.2.2; the private
# call setup timeout raised to 40 s). Cases: mcp_cases_session_probe.py.
SESSION_GROUPS = {
    # acknowledged group calls (TS 24.379 clause 6.3.3.3): probe-b required, TNG1 3 s, proceed / abandon
    'ptt-ack': dict(call_policy=dict(required_members=['probe-b'], minimum_participants=2,
                                     acknowledgement_timeout_ms=3000, acknowledgement_action='proceed',
                                     setup_timeout_ms=20000)),
    'ptt-ackab': dict(call_policy=dict(required_members=['probe-b'], minimum_participants=2,
                                       acknowledgement_timeout_ms=3000, acknowledgement_action='abandon',
                                       setup_timeout_ms=20000)),
    # TNG3 8 s (<on-network-maximum-duration>) and TNG2 5 s (clause 6.3.3.5)
    'ptt-tng3': dict(call_policy=dict(maximum_duration_ms=8000), emergency_timeout_ms=5000),
    # nobody may make imminent peril calls (clause 6.3.3.1.13.5 step 1 b))
    'ptt-noperil': dict(no_imminent=True),
    # probe-c's dedicated group for emergency, imminent peril and the emergency alert
    'ptt-ded': {},
    'ptt-gms': {},                                                       # used by one case only (GMS stopped)
    'ptt-disabled': dict(disabled=True),                                 # <on-network-disabled> (warning 115)
    'ptt-regrouped': dict(regrouped=True),                               # regrouped (warning 148)
    'ptt-max': dict(call_policy=dict(max_participants=2)),              # <on-network-max-participant-count> 2
    'ptt-policy': dict(call_policy=dict(initiate_members=['probe-a'], join_members=['probe-a', 'probe-c'],
                                        conference_members=['probe-a'])),                          # 6.3.5.3, 6.3.5.4
    'ptt-noalert': dict(lists=dict(alert_users=[], alert_cancel_users=[])),         # nobody may raise an alert
}


def mcptt_session_extras(lab):
    lab = Path(lab).resolve()
    gen = lab / 'generated'
    site = load(gen / 'site.json')
    domain = site['domain']
    ptt = lambda name: f'sip:{name}.mcptt@{domain}'  # noqa: E731
    base = next(g for g in site['groups'] if g['id'] == f'sip:ptt-field@{domain}')
    ids = [f'sip:{g}@{domain}' for g in SESSION_GROUPS]
    site['groups'] = [g for g in site['groups'] if g['id'] not in ids]
    for short, spec in SESSION_GROUPS.items():
        group = copy.deepcopy(base)
        group['id'] = f'sip:{short}@{domain}'
        group.pop('floor_priority_caps', None)
        policy = group.setdefault('priority_policy', {})
        policy.pop('floor_preemptive_users', None)
        if 'emergency_timeout_ms' in spec:
            policy['emergency_timeout_ms'] = spec['emergency_timeout_ms']
        if spec.get('no_imminent'):
            policy['imminent_users'] = policy['imminent_cancel_users'] = []
        policy.update(spec.get('lists', {}))
        for key in ('disabled', 'regrouped'):
            if spec.get(key):
                group[key] = True
        if 'call_policy' in spec:
            group['call_policy'] = {k: ([ptt(m) for m in v] if isinstance(v, list) else v)
                                    for k, v in spec['call_policy'].items()}
        site['groups'].append(group)
    dedicated = f'sip:ptt-ded@{domain}'
    for user in site['users']:
        if user['username'] in PROBES:
            user['groups'] = [g for g in user['groups'] if g not in ids] + ids
        if user['username'] == 'probe-c':
            # no <allow-cancel-emergency-alert> (an unauthorised alert cancellation, TS 24.379 6.3.3.1.18 step 3 b))
            user['group_call'].update(emergency_group=dedicated, imminent_group=dedicated, alert_group=dedicated,
                                      alert_cancel=False)
            user['private_call'].update(emergency_any=False, alert_any=False, emergency_recipients=[ptt('probe-b')],
                                        alert_recipients=[ptt('probe-b')], allow_forwarding=True, forwarding_on=True,
                                        forwarding_condition='no-answer', forwarding_target=ptt('probe-b'),
                                        alert_cancel=False)
            user['private_call'].pop('forward_no_answer_timeout_ms', None)
        if user['username'] == 'probe-n':  # <ImplicitAffiliations> (TS 24.379 clauses 7.3.3 step 13, 7.3.4 step 13)
            user['implicit_affiliations'] = [f'sip:ptt-tng3@{domain}']
    save(gen / 'site.json', site)
    # The lab's private call setup timeout (5 s) would end an unanswered call before TNP1 (20 s, TS 24.379 B.2.2).
    server = load(gen / 'mcptt-server.json')
    server['mcptt'].setdefault('private_call', {})['setup_timeout_ms'] = 40000
    save(gen / 'mcptt-server.json', server)
    print(f'session extras: groups {", ".join(SESSION_GROUPS)}; probe-c dedicated groups, recipients, forwarding '
          f'on no answer in {lab}')


# ------------------------------------------------------------------------------
# The MCPTT extra users and groups (mcv_lab.py ext-group <lab> --service mcptt, on a prepared MCPTT lab; mcp_ext.py has
# the helpers of their cases): the MCPTT counterpart of EXT_USERS / EXT_GROUPS for the group and chat families (rights
# combinations, limits, group document elements). Users: (crafted UA slot, changes of MCPTT_FULL as 'a__b' keys).
GRP_EXT_USERS = {
    # every right, at most 1 simultaneous group call (N6) and 3 affiliations (N2)
    'probe-l': (4, dict(group_call__max_calls=1, max_affiliations=3)),
    # emergency (group, private, ad hoc) without the emergency alert rights; <RemoteGroupSelectionURIList> b, c
    'probe-e': (5, dict(group_call__alert=False, group_call__alert_cancel=False, private_call__alert=False,
                        private_call__alert_any=False, private_call__alert_cancel=False, adhoc_call__alert=False,
                        adhoc_call__alert_cancel=False)),
    # emergency and alerts, but neither the emergency cancellation nor the alert cancellation right
    'probe-x': (6, dict(group_call__emergency_cancel=False, group_call__alert_cancel=False,
                        private_call__emergency_cancel=False, private_call__alert_cancel=False,
                        adhoc_call__alert_cancel=False)),
    # every right; local policy of the participating function: no prearranged and no chat group calls (109, 108)
    'probe-v': (7, {}),
}
GRP_EXT_SLOTS = {name: slot for name, (slot, _) in GRP_EXT_USERS.items()}
# The priority lists of every extra group (user names; the user profile rights apply as well).
GRP_EXT_POLICY = dict(
    emergency_users=['probe-a', 'probe-b', 'probe-c', 'probe-l', 'probe-e', 'probe-x', 'probe-v'],
    emergency_cancel_users=['probe-a', 'probe-b', 'probe-c', 'probe-l', 'probe-e', 'probe-v'],
    imminent_users=['probe-a', 'probe-b', 'probe-c', 'probe-l', 'probe-e', 'probe-x', 'probe-v'],
    imminent_cancel_users=['probe-a', 'probe-b', 'probe-c', 'probe-l', 'probe-e', 'probe-x', 'probe-v'],
    alert_users=['probe-a', 'probe-b', 'probe-c', 'probe-l', 'probe-x', 'probe-v'],
    alert_cancel_users=['probe-a', 'probe-b', 'probe-c', 'probe-l', 'probe-v'],
)
# The extra groups: copies of ptt-field (no floor priority caps) with these changes; call_policy lists are user names.
GRP_EXT_GROUPS = {
    'ptt-ext': {}, 'ptt-ext2': {}, 'ptt-ext3': {},
    'ptt-ack': dict(call_policy=dict(required_members=['probe-b'], acknowledgement_timeout_ms=3000)),   # TNG1
    'ptt-ackmax': dict(call_policy=dict(required_members=['probe-b'], acknowledgement_timeout_ms=3000,
                                        max_participants=2)),
    'ptt-max': dict(call_policy=dict(max_participants=2)),             # <on-network-max-participant-count> 2
    'ptt-policy': dict(call_policy=dict(initiate_members=['probe-a'], join_members=['probe-a', 'probe-c'],
                                        conference_members=['probe-a'])),
    'ptt-min': dict(call_policy=dict(minimum_participants=3)),         # <on-network-minimum-number-to-start> 2
    'ptt-minaff': dict(call_policy=dict(minimum_affiliated_members=3)),  # <on-network-minimum-number-of-affiliated-members>
    'ptt-reqaff': dict(call_policy=dict(required_affiliated_members=['probe-c'])),  # <on-network-affiliation-to-group-required>
    'ptt-disabled': dict(disabled=True),                               # <on-network-disabled>
    'ptt-regrouped': dict(regrouped=True),                             # regrouped (warning 148)
    'ptt-noperil': dict(no_imminent=True),                             # nobody may make imminent peril calls
    'ptt-extchat': dict(type='chat', call_policy=dict(inactivity_timeout_ms=300000)),
    'ptt-maxchat': dict(type='chat', call_policy=dict(max_participants=2, inactivity_timeout_ms=300000)),
}


def mcptt_grp_ext(lab):
    lab = Path(lab).resolve()
    gen = lab / 'generated'
    site = load(gen / 'site.json')
    domain = site['domain']
    ptt = lambda name: f'sip:{name}.mcptt@{domain}'  # noqa: E731
    names = list(GRP_EXT_USERS)
    template = next(u for u in site['users'] if u['username'] == 'probe-a')
    site['users'] = [u for u in site['users'] if u['username'] not in names]
    site['groups'] = [g for g in site['groups'] if g['id'] not in [f'sip:{g}@{domain}' for g in GRP_EXT_GROUPS]]
    sql = (gen / 'sip-db.sql').read_text()
    sql = '\n'.join(line for line in sql.splitlines() if not any(f"VALUES ('{p}'" in line for p in names)) + '\n'
    servers = {path: load(path) for path in sorted(gen.glob('mcptt-*.json')) if 'mcptt' in load(path)}
    client = load(gen / 'probe-a.json')
    groups = [f'sip:{g}@{domain}' for g in GRP_EXT_GROUPS]
    for name, (slot, changes) in GRP_EXT_USERS.items():
        ids = {kind: f'sip:{name}.{kind}@{domain}' for kind in ('mc', 'mcptt', 'mcdata', 'mcvideo')}
        password, sip_password = secrets.token_hex(20), secrets.token_hex(20)
        user = copy.deepcopy(template)
        user.update(username=name, password=password, mc_id=ids['mc'], mcptt_id=ids['mcptt'],
                    sip_uri=f'sip:{name}@{domain}', sip_password=sip_password, client_id=f'urn:uuid:{uuid.uuid4()}',
                    mcdata_id=ids['mcdata'], mcvideo_id=ids['mcvideo'], ues=[f'urn:uuid:{uuid.uuid4()}'])
        for key, value in changes.items():
            top, _, sub = key.partition('__')
            if sub:
                user.setdefault(top, {})[sub] = value
            else:
                user[top] = value
        user['remote_group_selection'] = [ptt('probe-b'), ptt('probe-c')] if name == 'probe-e' else []
        user['groups'] = list(groups)
        site['users'].append(user)
        plain = f'{name}:{domain}:{sip_password}'.encode()
        full = f'{name}@{domain}:{domain}:{sip_password}'.encode()
        values = "','".join(h.hexdigest() for h in (hashlib.md5(plain), hashlib.md5(full), hashlib.sha256(plain),
                                                     hashlib.sha256(full)))
        sql += (f"INSERT INTO subscriber(username,domain,password,ha1,ha1b,ha1_sha256,ha1b_sha256) VALUES "
                f"('{name}','{domain}','','{values}');\n")
        for server in servers.values():
            server.setdefault('peers', {})[ids['mcptt']] = CONTAINER
        cfg = copy.deepcopy(client)
        cfg['sip'].update(identity=f'sip:{name}@{domain}', username=name, password=sip_password)
        cfg['oauth'].update(username=name, password=password)
        cfg['mcptt'].update(user_id=ids['mcptt'], client_id=user['client_id'])
        if 'mcdata' in cfg:
            cfg['mcdata']['user_id'] = ids['mcdata']
        if 'mcvideo' in cfg:
            cfg['mcvideo']['user_id'] = ids['mcvideo']
        cfg['status_file'] = f'/artifacts/{name}/status.json'
        save(gen / f'{name}.json', cfg)
    members = list(PROBES) + names
    base = next(g for g in site['groups'] if g['id'] == f'sip:ptt-field@{domain}')
    for short, spec in GRP_EXT_GROUPS.items():
        group = copy.deepcopy(base)
        group['id'] = f'sip:{short}@{domain}'
        group['members'] = [ptt(m) for m in members]
        group.pop('floor_priority_caps', None)
        policy = group.setdefault('priority_policy', {})
        policy.update({k: [ptt(m) for m in v] for k, v in GRP_EXT_POLICY.items()})
        policy['floor_preemptive_users'] = []
        if 'call_policy' in spec:
            group['call_policy'] = {**group.get('call_policy', {}),
                                    **{k: ([ptt(m) for m in v] if isinstance(v, list) else v)
                                       for k, v in spec['call_policy'].items()}}
        for key in ('type', 'disabled', 'regrouped'):
            if spec.get(key):
                group[key] = spec[key]
        if spec.get('no_imminent'):
            policy['imminent_users'] = policy['imminent_cancel_users'] = []
        site['groups'].append(group)
    for user in site['users']:
        if user['username'] in PROBES:
            user['groups'] = [g for g in user['groups'] if g not in groups] + groups
    # TS 24.379 clauses 10.1.1.3.1.1 and 10.1.2.3.1.1 step 3: local policy forbids probe-v group calls (109, 108).
    for path, server in servers.items():
        if path.name == 'mcptt-server.json':
            server['mcptt']['local_policy'] = dict(no_prearranged_group_calls=[ptt('probe-v')],
                                                   no_chat_group_calls=[ptt('probe-v')])
        save(path, server)
    save(gen / 'site.json', site)
    (gen / 'sip-db.sql').write_text(sql)
    compose = load(lab / 'compose.json')
    service = compose['services'][CONTAINER]
    service['volumes'] = [v for v in service['volumes'] if v['target'] not in [f'/config/{n}.json' for n in names]]
    for name in names:
        service['volumes'].append(dict(type='bind', source=str(gen / f'{name}.json'), target=f'/config/{name}.json',
                                       read_only=True, bind=dict(create_host_path=True)))
        (lab / 'artifacts' / name).mkdir(parents=True, exist_ok=True)
    save(lab / 'compose.json', compose)
    print(f'MCPTT extra probe users {", ".join(names)} and groups {", ".join(GRP_EXT_GROUPS)} in {lab}')


# ------------------------------------------------------------------------------
def prepare(lab, project, images, suite, protected=False, extra=(), peer=False, split=False,
            cross_server=False, xml_only=False, adhoc_off=False, required=None, south=None, peer_ctl=False):
    lab = Path(lab).resolve()
    flags = [f for f in FLAGS if not (split and f == '--location')] + (['--split'] if split else [])
    subprocess.run([sys.executable, str(ROOT / 'tools/prepare-prearranged-test.py'), '--directory', str(lab),
                    '--project', project, '--images', images, '--client-image', f'openmcx-client:{images}'] + flags
                   + (PROTECTED_FLAGS if protected else []) + (XML_ONLY_FLAGS if xml_only and not protected else []) + list(extra),
                   check=True, cwd=ROOT)
    subprocess.run([sys.executable, str(Path(suite) / 'tools/lab-provision.py'), str(lab), '--images', images],
                   check=True, cwd=suite)
    probe_users(lab)
    ext_lab(lab)
    if peer:
        probe_peer(lab)
    if split:
        split_routes(lab)
    if peer_ctl:
        peer_controller(lab)
    if cross_server:
        xs_lab(lab)
    if xml_only:
        signalling_clear(lab)
    if adhoc_off:
        adhoc_unsupported(lab)
    if required:
        south_required(lab, required)
    if south:
        south_policy(lab, south)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('action', choices=('prepare', 'probe-users', 'ext', 'xs', 'session-extras', 'ptt-ext',
                                           'ext-emadhoc', 'ext-group', 'sip-core', 'adhoc-off',
                                           'talking-location', 'dual-floor', 'overload', 'adhoc-initiators',
                                           'short-t1', 'multi-talker'))
    parser.add_argument('--service', choices=('mcvideo', 'mcptt'), default='mcvideo',
                        help='mcptt: the MCPTT probe lab (mcptt_prepare; probe-users: mcptt_probe_users)')
    parser.add_argument('--temporary-merge', action='store_true',
                        help='--service mcptt: a second controlling MCPTT server mcptt-south (the non-controlling '
                        'function of south; prepare-prearranged-test.py --temporary-merge)')
    parser.add_argument('--pre-established', action='store_true',
                        help='--service mcptt: pre-established sessions (prepare-prearranged-test.py --pre-established)')
    parser.add_argument('lab')
    parser.add_argument('--project', default='mcvp')
    parser.add_argument('--images', default='mcvchecks')
    parser.add_argument('--suite', default=str(SUITE))
    parser.add_argument('--protected', action='store_true', help='the protected variant (PROTECTED_FLAGS)')
    parser.add_argument('--mcvideo-temporary-merge', action='store_true',
                        help='the two-server variant (mcv_cases_nc.py): a second controlling MCVideo server, '
                        'mcvideo-south, controls the group south (prepare-prearranged-test.py --mcvideo-temporary-merge)')
    parser.add_argument('--probe-peer', action='store_true',
                        help='the probe container as a peer server of mcvideo-server (probe_peer, mcv_cases_misc.py)')
    parser.add_argument('--split', action='store_true',
                        help='separate participating and controlling MCVideo servers (split_routes, mcv_cases_misc.py)')
    parser.add_argument('--peer-controller', action='store_true',
                        help='with --split: mcvideo-part-2 controlled by a crafted UA in the probe container '
                        '(peer_controller, mcv_cases_peerctl.py)')
    parser.add_argument('--cross-server', action='store_true',
                        help='the cross-server variant (mcv_cases_xs.py): crafted peer functions probe-ctl and '
                        'probe-ctl2 in the probe container control video-remote, video-remotechat and video-remote2 '
                        '(xs_lab); or MCVP_CROSS_SERVER=1')
    parser.add_argument('--xml-only', action='store_true',
                        help='the protected keys with XML confidentiality disabled (XML_ONLY_FLAGS, signalling_clear)')
    parser.add_argument('--adhoc-off', action='store_true',
                        help='the MCVideo service configuration without ad hoc group call support (adhoc_unsupported)')
    parser.add_argument('--south-required', metavar='USER', default=os.environ.get('MCVP_SOUTH_REQUIRED') or None,
                        help='with --mcvideo-temporary-merge: the probe user is the <on-network-required> member of '
                        'south (family ncs; env MCVP_SOUTH_REQUIRED)')
    parser.add_argument('--south-policy', default=os.environ.get('MCVP_SOUTH_POLICY'),
                        help='with --mcvideo-temporary-merge: JSON merged into the call_policy of south (south_policy)')
    args = parser.parse_args()
    if os.environ.get('MCVP_CROSS_SERVER') == '1':
        args.cross_server = True
    if args.mcvideo_temporary_merge or os.environ.get('MCVP_TEMPORARY_MERGE') == '1':
        args.mcvideo_temporary_merge = True
    if args.service == 'mcptt':
        if args.action == 'prepare':
            variants = [f for f, on in (('--split', args.split), ('--temporary-merge', args.temporary_merge),
                                        ('--pre-established', args.pre_established),
                                        ('--probe-peer', args.probe_peer),
                                        ('--cross-server', args.cross_server),
                                        ('--peer-controller', args.peer_controller)) if on]
            mcptt_prepare(args.lab, args.project, args.images, args.suite, args.protected, variants)
            if args.south_policy:
                mcptt_south_policy(args.lab, args.south_policy)
        elif args.action == 'probe-users':
            mcptt_probe_users(args.lab)
        elif args.action == 'session-extras':
            mcptt_session_extras(args.lab)
        elif args.action == 'ptt-ext':
            mcptt_ext_users(args.lab)
        elif args.action == 'ext-emadhoc':
            mcptt_ema_users(args.lab)
        elif args.action == 'adhoc-off':
            mcptt_adhoc_off(args.lab)
        elif args.action == 'talking-location':
            mcptt_talking_location(args.lab)
        elif args.action == 'dual-floor':
            mcptt_dual_floor(args.lab)
        elif args.action == 'overload':
            mcptt_overload(args.lab)
        elif args.action == 'adhoc-initiators':
            mcptt_adhoc_initiators(args.lab)
        elif args.action == 'short-t1':
            mcptt_short_t1(args.lab)
        elif args.action == 'multi-talker':
            mcptt_multi_talker(args.lab)
        elif args.action == 'sip-core':
            mcptt_sip_core(args.lab)
        elif args.action == 'ext-group':
            mcptt_grp_ext(args.lab)
        else:
            parser.error(f'{args.action} is an MCVideo lab action')
        return
    if args.action == 'prepare':
        prepare(args.lab, args.project, args.images, args.suite, args.protected,
                ['--mcvideo-temporary-merge'] if args.mcvideo_temporary_merge else [], args.probe_peer, args.split,
                args.cross_server, args.xml_only, args.adhoc_off,
                args.south_required, args.south_policy, args.peer_controller)
    elif args.action == 'xs':
        xs_lab(args.lab)
    elif args.action == 'ext':
        ext_lab(args.lab)
    else:
        probe_users(args.lab)


if __name__ == '__main__':
    main()
