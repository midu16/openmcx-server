#!/bin/bash
# usage: lab-mcvs-run.sh <run-id> <test ids...> — MCVideo client test cases on the split lab mcvs, with the three MCVideo
# servers' own capture per test case (MCVC_SERVER_CAPTURE: capture-server.pcap, the clock of the whole-run capture of
# lab-mcvs-capture.sh), under an exclusive lock. PIXIT=... overrides the real-lab PIXIT.
# Name the run mcvideo-split-mcvs-<yyyymmdd> (never mcvideo-real-*: the dashboard takes mcvideo-(real|pre)-* runs as the
# client's own evidence).
L=/home/ab/openmcx/worktrees/mcv-checks/lab-mcvs
W=/home/ab/openmcx/worktrees/mcv-checks/split/suite
rid=$1; shift
case "$rid" in mcvideo-real-*|mcvideo-pre-*) echo "run id $rid would count as the client's evidence"; exit 2;; esac
PIXIT=${PIXIT:-bench/openmcx-lab-mcvideo-real.toml}
cd "$W" || exit 2
export MCVC_COMPOSE="/home/ab/openmcx/worktrees/mcv-checks/probe-split/server/.cache/deps/docker-compose-linux-x86_64 -p mcvs -f $L/compose.json"
export MCVC_SERVER_CAPTURE=mcvideo-server,mcvideo-part-1,mcvideo-part-2
exec flock /home/ab/openmcx/worktrees/mcv-checks/mcvs.lock \
  .venv/bin/python -m mcvc run "$@" --service mcvideo --pixit $PIXIT --dut openmcx --dut-service client-a --ss openmcx --bench $L --yes --run-id $rid
