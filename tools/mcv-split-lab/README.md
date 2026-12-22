# Split MCVideo lab (mcv-checks phase 3, lab mcvs)

Copies of the lab scripts kept in `worktrees/mcv-checks/` (paths there are absolute to that layout):

- `lab-mcvs.sh prepare|keylog|up|down|compose`: the lab of `prepare-prearranged-test.py --split --mcvideo` with the
  lab-mcvx flags; `keylog` preloads `tools/lab-sslkeylog.c` (built into `lab-mcvs/keylog/`) into mcvideo-server,
  mcvideo-part-1 and mcvideo-part-2, each writing its TLS secrets to `artifacts/<server>/tls-keylog.txt`.
- `lab-mcvs-capture.sh start|stop <run-id>`: one capture of the three servers for a whole run, servers and clients
  restarted after it starts; at stop the TLS key logs (servers and SIP core) and the SPKs between the servers (as CSK
  key log lines) go into the run dir, with `split-lab.json` (`lab-mcvs-splitjson.py`) and `lab-hosts.json`.
- `lab-mcvs-run.sh <run-id> <test ids>`: the MCVideo client suite on the lab (`MCVC_SERVER_CAPTURE` of all three).

Replay (suite branch mcv-split): `python -m mcvx replay results/<run> --out results/mcvsrv-<yyyymmdd-hhmmss>` reads
the run in the split view (cases MVS.<family>).
