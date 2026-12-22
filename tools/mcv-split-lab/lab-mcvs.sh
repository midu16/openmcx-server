#!/bin/bash
# The split MCVideo lab (project mcvs, dir lab-mcvs): the controlling MCVideo server mcvideo-server and the
# participating mcvideo-part-1 (client-a, client-c) and mcvideo-part-2 (client-b, client-d) apart, for the server rows
# only visible between them (rows3/split.csv). Same flags as lab-mcvx plus --split.
#   lab-mcvs.sh prepare          generate + provision lab-mcvs/ (the lab must not exist), add the TLS key log shim
#   lab-mcvs.sh keylog           (part of prepare) LD_PRELOAD tools/lab-sslkeylog.so into the three MCVideo servers:
#                                each writes its TLS secrets to artifacts/<server>/tls-keylog.txt (SIP core and peer
#                                server hops); idempotent
#   lab-mcvs.sh up <holder>      take the long lab slot (res lab-acquire), start, kms2 link, recording
#   lab-mcvs.sh down <holder>    stop and remove containers and volumes, release the slot
#   lab-mcvs.sh compose ...      the docker compose command of the lab
set -e
W=/home/ab/openmcx/worktrees/mcv-checks
LAB=$W/lab-mcvs
SERVER=$W/probe-split/server
SUITE=$W/split/suite
DC="$SERVER/.cache/deps/docker-compose-linux-x86_64 -p mcvs -f $LAB/compose.json"
SERVERS="mcvideo-server mcvideo-part-1 mcvideo-part-2"
case "$1" in
  prepare)
    [ ! -e "$LAB" ] || { echo "$LAB exists"; exit 2; }
    python3 "$SERVER/tools/prepare-prearranged-test.py" --directory "$LAB" --project mcvs --image openmcx-all:mcvchecks \
      --client-image openmcx-client:mcvchecks --mcvideo --protected --key-parameters-iei 0x79 --xml-protection \
      --private-call --group-management --tls-keylog --log-level debug --split
    "$SUITE/.venv/bin/python" "$SUITE/tools/lab-provision.py" "$LAB" --server "$SERVER" --images mcvchecks
    "$SUITE/.venv/bin/python" "$SUITE/tools/lab-provision.py" "$LAB" --kms2 add
    "$0" keylog ;;
  keylog)
    mkdir -p "$LAB/keylog"
    [ -e "$LAB/keylog/lab-sslkeylog.so" ] || docker run --rm --cpus 2 -v "$SERVER/tools":/src:ro -v "$LAB/keylog":/out \
      openmcx-dev:0.6 sh -c "gcc -shared -fPIC -O2 -Wall -o /out/lab-sslkeylog.so /src/lab-sslkeylog.c -ldl && chown $(id -u):$(id -g) /out/lab-sslkeylog.so"
    python3 - "$LAB" $SERVERS <<'EOF'
import json, sys
lab, names = sys.argv[1], sys.argv[2:]
p = f'{lab}/compose.json'
c = json.load(open(p))
for n in names:
    s = c['services'][n]
    env = s.setdefault('environment', {})
    env['LD_PRELOAD'] = '/lab/lab-sslkeylog.so'
    env['SSLKEYLOGFILE'] = f'/artifacts/{n}/tls-keylog.txt'
    vols = s.setdefault('volumes', [])
    if not any(v.get('target') == '/lab/lab-sslkeylog.so' for v in vols if isinstance(v, dict)):
        vols.append({'type': 'bind', 'source': f'{lab}/keylog/lab-sslkeylog.so', 'target': '/lab/lab-sslkeylog.so',
                     'read_only': True})
json.dump(c, open(p, 'w'), indent=2)
print('compose.json: TLS key log shim in', ', '.join(names))
EOF
    ;;
  up)
    [ -n "$2" ] || { echo "usage: lab-mcvs.sh up <holder>"; exit 2; }
    "$W/res" lab-acquire "$2"
    $DC up -d --wait --wait-timeout 900
    MCVC_COMPOSE="$DC" "$SUITE/.venv/bin/python" "$SUITE/tools/lab-provision.py" "$LAB" --kms2 link
    MCVC_COMPOSE="$DC" "$SUITE/.venv/bin/python" "$SUITE/tools/lab-provision.py" "$LAB" --mcvideo-recording
    echo "lab mcvs up (slot held by $2)" ;;
  down)
    [ -n "$2" ] || { echo "usage: lab-mcvs.sh down <holder>"; exit 2; }
    docker rm -f mcvs-run-capture >/dev/null 2>&1 || true
    $DC down -v --timeout 20 || true
    "$W/res" lab-release "$2" ;;
  compose) shift; exec $DC "$@" ;;
  *) sed -n 2,11p "$0"; exit 2 ;;
esac
