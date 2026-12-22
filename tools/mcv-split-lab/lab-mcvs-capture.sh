#!/bin/bash
# usage: lab-mcvs-capture.sh start <run-id> | stop <run-id>
# One capture of the three MCVideo servers of the split lab (mcvs) for a whole run: results/<run-id>/
# capture-server-run.pcap, every packet to or from mcvideo-server (controlling), mcvideo-part-1 and mcvideo-part-2
# (SIP to the SIP core and between the servers, transmission control, media, HTTP), their addresses in
# capture-server-run.json. Started before the servers are restarted, so that every TLS connection is on it from its
# handshake; the servers' own TLS secrets (LD_PRELOAD lab-sslkeylog.so, lab-mcvs.sh keylog) and the SIP core's are
# copied into the run dir at stop (tls-keylog.servers.txt), the SPKs between the servers as CSK lines
# (spk-keylog.txt: XML and SRTCP under the SPK, TS 33.180 9.3.3, 9.4.5). The clients are restarted after the servers
# (a restarted server has lost their service authorizations).
L=/home/ab/openmcx/worktrees/mcv-checks/lab-mcvs
R=/home/ab/openmcx/worktrees/mcv-checks/openmcx-conformance-tests/results
DC="/home/ab/openmcx/worktrees/mcv-checks/probe-split/server/.cache/deps/docker-compose-linux-x86_64 -p mcvs -f $L/compose.json"
SERVERS="mcvideo-server mcvideo-part-1 mcvideo-part-2"
ip_of() { docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' mcvs-$1-1; }
health() { until [ "$(docker inspect -f '{{.State.Health.Status}}' mcvs-$1-1)" = healthy ]; do sleep 2; done; }
case "$1" in
  start)
    out=$R/$2; mkdir -p "$out"
    br=br-$(docker network inspect -f '{{.Id}}' mcvs_mcx | cut -c1-12)
    flt=""
    for s in $SERVERS; do flt="$flt${flt:+ or }host $(ip_of $s)"; done
    python3 -c "import json,sys; n=sys.argv[1::2]; i=sys.argv[2::2]; print(json.dumps(dict(zip(n,i))))" \
      $(for s in $SERVERS; do echo $s $(ip_of $s); done) > "$out/capture-server-run.json"
    # every lab container's address (the peers of the servers' traffic: sip-core, client-a, ...)
    docker ps --filter label=com.docker.compose.project=mcvs --format '{{.Label "com.docker.compose.service"}} {{.ID}}' |
      while read svc id; do echo "$svc $(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $id)"; done |
      python3 -c "import json,sys; print(json.dumps(dict(l.split() for l in sys.stdin if len(l.split()) == 2), sort_keys=True))" > "$out/lab-hosts.json"
    python3 /home/ab/openmcx/worktrees/mcv-checks/lab-mcvs-splitjson.py "$L" "$out" >/dev/null   # split-lab.json for mcvx
    docker rm -f mcvs-run-capture >/dev/null 2>&1
    docker run -d --name mcvs-run-capture --network host --cap-drop ALL --cap-add NET_RAW --cap-add DAC_OVERRIDE -v "$out":/out \
      openmcx-dev:0.4 tcpdump -Z root -i $br -U -s 0 -w /out/capture-server-run.pcap "($flt) and not port 53" >/dev/null
    sleep 2
    docker restart mcvs-mcvideo-server-1 mcvs-mcvideo-part-1-1 mcvs-mcvideo-part-2-1 >/dev/null
    for s in $SERVERS; do health $s; done
    docker restart mcvs-client-a-1 mcvs-client-b-1 mcvs-client-c-1 mcvs-client-d-1 >/dev/null
    for c in a b c d; do health client-$c; done
    for s in $SERVERS; do
      now=$(ip_of $s); grep -q "\"$s\": \"$now\"" "$out/capture-server-run.json" || { echo "$s address changed to $now"; exit 1; }
    done
    echo "capturing ($flt) on $br into $out/capture-server-run.pcap" ;;
  stop)
    out=$R/$2
    docker kill --signal INT mcvs-run-capture >/dev/null 2>&1; sleep 2; docker rm -f mcvs-run-capture >/dev/null 2>&1
    [ -n "$2" ] && [ -d "$out" ] || { echo stopped; exit 0; }
    { for s in $SERVERS; do cat "$L/artifacts/$s/tls-keylog.txt" 2>/dev/null; done
      $DC exec -T sip-core cat /tmp/kamailio-tls-keylog.txt 2>/dev/null; } | awk 'NF && !seen[$0]++' > "$out/tls-keylog.servers.txt"
    python3 - "$L" "$out/spk-keylog.txt" <<'PY'
import json, sys
lab, dst = sys.argv[1], sys.argv[2]
lines = set()
for n in ('mcvideo-server', 'mcvideo-part-1', 'mcvideo-part-2'):
    c = json.load(open(f'{lab}/generated/{n}.json'))
    me = c['mcvideo'].get('service_uri') or c['sip']['identity']
    for peer, e in (c['mcvideo'].get('servers') or {}).items():
        k = e.get('spk')
        if k:   # the CSK key log line form (mcvc.xmlbody.load_csks): user = the sending server's PSI (TS 33.180 9.3.3)
            lines.add(f"CSK {me} {k['id']} {k['key']} {k['rand']}")
            lines.add(f"CSK {e['service_uri']} {k['id']} {k['key']} {k['rand']}")
open(dst, 'w').write(''.join(sorted(l + '\n' for l in lines)))
PY
    echo "stopped; key logs: $(wc -l < "$out/tls-keylog.servers.txt") TLS lines, $(wc -l < "$out/spk-keylog.txt") SPK lines" ;;
  *) sed -n 2,10p "$0"; exit 2 ;;
esac
