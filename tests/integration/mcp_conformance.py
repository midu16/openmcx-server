#!/usr/bin/env python3
#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""The active MCPTT server probe: TS 24.379 and TS 24.380 server requirements that need a stimulus no client test
case makes (refusals, warnings, malformed or unusual requests, rare call variants, crafted floor control), judged from
crafted SIP and floor control (mcv_sip.py with service mcptt, mcp_fc.py) and the captures at the SIP core and at the
MCPTT server. The MCVideo probe's driver (mcv_conformance.main) with the MCPTT settings; MCP_PROBE.md explains it.

usage: mcp_conformance.py --compose <lab>/compose.json --project mcpp --verdicts <results>/mcpsrv-probe-<yyyymmdd-hhmmss>
                          [--family F ...] [--case MP.x.n ...] [--list] [--slow]

The lab (/home/ab/openmcx/worktrees/mcp-checks/lab-mcpp.sh up, or mcv_lab.py prepare --service mcptt): an MCPTT lab of
tools/prepare-prearranged-test.py with --debug-sip (clear SIP over TCP 5060) and the MCPTT features (private call and
its services, broadcast, regroup, chat, ad hoc, functional alias, group management, floor queue, priority, location,
remote affiliation), the suite's tools/lab-provision.py --service mcptt, and the probe users probe-a, probe-b, probe-c
(every MCPTT right) and probe-n (none) served by the idle container "probe". No --protected: SIP bodies, media and
floor control are in the clear (the protected variant, project mcppp, is prepared with --protected).

The run: a tcpdump at the SIP core (TCP 5060, mcpp-sip.pcap) and one at the MCPTT server (UDP, mcpp-media.pcap) in the
lab's artifacts; then each case of the families asked (cases live in mcp_cases_<family>.py, families session, group,
chat, calls, mgmt, emadhoc, floor; a family without its file yet is skipped); one verdict.json per case below
--verdicts (origin Server, dut 'OpenMCX MCPTT server'; refs 'TS 24.379 <clause> p<n> <item>' / 'TS 24.380 ...'),
with the crafted UA's output beside it (ua-<n>.json, ua-<n>.txt; tokens redacted).

Specifications: TS 24.379 V19.7.0 (Rel-19), TS 24.380 V19.2.0 (Rel-19).
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import mcv_conformance

# The families of the MCPTT server checks (CONFORMANCE_24379_24380_CHECKS_PLAN.md: one agent each). split, nc, pre and
# prot are the variant labs' (lab-mcpp.sh with --split, --temporary-merge, --pre-established, the protected lab):
# only when asked.
FAMILIES = ('session', 'group', 'chat', 'calls', 'mgmt', 'emadhoc', 'floor', 'split', 'nc', 'pre', 'prot', 'peerctl')
DEFAULT_FAMILIES = ('session', 'group', 'chat', 'calls', 'mgmt', 'emadhoc', 'floor')
MCPTT = dict(service='mcptt', families=FAMILIES, defaults=DEFAULT_FAMILIES, modules='mcp_cases_', prefix='MP',
             runs='mcpsrv-probe-', dut='OpenMCX MCPTT server', project='mcpp', optional=True,
             skip_off_lab=True)   # a case run off its lab variant writes no verdict (it would hide its real run)

if __name__ == '__main__':
    raise SystemExit(mcv_conformance.main(MCPTT, __doc__))
