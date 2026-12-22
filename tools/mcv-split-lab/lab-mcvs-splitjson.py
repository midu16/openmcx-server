#!/usr/bin/env python3
"""lab-mcvs-splitjson.py <lab dir> <run dir>: the split lab's description for mcvx (split-lab.json in the run dir):
per MCVideo server its role, PSI, the clients and MCVideo IDs it serves; the users' public user identities and MC
service IDs (identities: IMPU -> MCVideo ID, client service -> MCVideo ID), the SPK-ID shared with each peer. Its address comes from
capture-server-run.json."""
import json, sys
lab, run = sys.argv[1], sys.argv[2]
L = json.load(open(f'{lab}/lab.json'))
site = json.load(open(f'{lab}/generated/site.json'))
by_name = {u['username']: u for u in site['users']}
client_user = {u['role']: by_name[u['username']] for u in L['users'] if u['username'] in by_name}
out = {'servers': {}, 'identities': {}, 'clients': {}}
for s in L.get('mcvideo_servers', []):
    cfg = json.load(open(f"{lab}/generated/{s['name']}.json"))
    clients = s.get('users', [])
    out['servers'][s['name']] = dict(role=s['role'], psi=cfg['mcvideo'].get('service_uri') or cfg['sip']['identity'],
                                     clients=clients, users=[client_user[c]['mcvideo_id'] for c in clients],
                                     # the SPK-ID shared with each peer server (TS 33.180 5.5; the key stays in the lab)
                                     spk_ids={peer: e['spk']['id'] for peer, e in (cfg['mcvideo'].get('servers') or {}).items()
                                              if e.get('spk')})
for role, u in client_user.items():
    out['clients'][role] = u['mcvideo_id']
    out['identities'][u['sip_uri']] = u['mcvideo_id']
json.dump(out, open(f'{run}/split-lab.json', 'w'), indent=1)
print(f'{run}/split-lab.json')
