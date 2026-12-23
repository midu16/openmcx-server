#!/usr/bin/env python3
#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""The active MCData server probe: TS 24.282 and TS 24.582 server requirements that need a stimulus no client test case
makes (refusals, warnings, malformed or unusual requests, HTTP to the content server and the message store), judged from
crafted SIP, MSRP and HTTPS (mcv_sip.py service mcdata, mcd_msrp.py, mcd_lib.py). The driver of the MCVideo and MCPTT
probes (mcv_conformance.main) with the MCData settings.

usage: mcd_conformance.py --compose <lab>/compose.json --project mcdp --verdicts <results>/mcdsrv-probe-<yyyymmdd-hhmmss>
                          [--family F ...] [--case MD.x.n ...] [--list] [--slow]

The lab: mcd_lab.py prepare (users, groups and their rights are described there), then compose up --wait. Families:
session, sds, fd, comms, mgmt, emadhoc, store, gaps, priority, ends, on a --split lab split, and on a
--split --scripted-peers lab peerctl, a --split --protected lab prot (mcd_cases_<family>.py). MCX_SUITE names the openmcx-conformance-tests
checkout whose MCData message codec (mcvc/mcdatamsg.py) the cases use; by default the one beside this repository.

Specifications: TS 24.282 V19.7.0 (Rel-19), TS 24.582 V19.0.0 (Rel-19).
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import mcv_conformance

FAMILIES = ('session', 'sds', 'fd', 'comms', 'mgmt', 'emadhoc', 'store', 'gaps', 'priority', 'ends', 'split', 'peerctl', 'prot')
MCDATA = dict(service='mcdata', families=FAMILIES, defaults=FAMILIES[:-3], modules='mcd_cases_', prefix='MD',
              runs='mcdsrv-probe-', dut='OpenMCX MCData server', project='mcdp', optional=True, skip_off_lab=True)

if __name__ == '__main__':
    raise SystemExit(mcv_conformance.main(MCDATA, __doc__))
