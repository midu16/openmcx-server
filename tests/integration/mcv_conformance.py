#!/usr/bin/env python3
#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""The active MCVideo server probe: TS 24.281 and TS 24.581 server requirements that need a stimulus no client test
case makes (refusals, warnings, malformed or unusual requests, rare call variants), judged from crafted SIP and
transmission control (mcv_sip.py, mcv_tc.py) and the captures at the SIP core and at the MCVideo server.

usage: mcv_conformance.py --compose <lab>/compose.json --project mcvp --verdicts <results>/mcvsrv-probe-<yyyymmdd-hhmmss>
                          [--family F ...] [--case MV.x.n ...] [--list] [--slow]

The lab (mcv_lab.py prepare, or /home/ab/openmcx/worktrees/mcv-checks/lab-mcvp.sh up): tools/prepare-prearranged-test.py
--mcvideo --debug-sip --log-level debug --private-call --group-management --location --remote-affiliation
--functional-alias --regroup --adhoc --priority, the suite's tools/lab-provision.py, and the probe users probe-a,
probe-b, probe-c (every MCVideo right) and probe-n (none) served by the idle container "probe". No --protected: SIP
bodies, media and transmission control are in the clear.

The run: a tcpdump at the SIP core (TCP 5060, mcvp-sip.pcap) and one at the MCVideo server (UDP, mcvp-media.pcap) in
the lab's artifacts for the whole run; then each case of the families asked (cases live in mcv_cases_<family>.py,
families session, group, calls, adhoc, mgmt, tc; registered with mcv_probe.case); a case that raises gets an
'unchecked' check naming the error, the others go on. One verdict.json per case below --verdicts (origin Server, dut
'OpenMCX MCVideo server'), with the crafted UA's output beside it (ua-<n>.json, ua-<n>.txt; tokens redacted).

Specifications: TS 24.281 V19.6.0 (Rel-19), TS 24.581 V19.2.0 (Rel-19).
"""

import argparse
import importlib
import json
import sys
import time
import traceback
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import mcv_probe
from mcv_probe import CASES, Context, Lab, Probe
from verdicts import Verdicts

FAMILIES = ('session', 'group', 'calls', 'adhoc', 'mgmt', 'tc', 'nc', 'ncg', 'ncs', 'xs', 'misc', 'emp', 'emc', 'mix',
            'peerctl')
# nc and ncg (mcv_cases_nc.py, mcv_cases_ncg.py) need the two-server lab (mcv_lab.py prepare --mcvideo-temporary-merge;
# ncg also its --south-policy variant), ncs its required-member variant (also --south-required probe-b); xs
# (mcv_cases_xs.py) the cross-server lab (mcv_lab.py prepare --cross-server); misc (mcv_cases_misc.py) its own labs
# (--probe-peer, --split, --xml-only --adhoc-off, --cross-server; mcv_cases_misc.py LABS). Only when asked.
# emp, emc and mix (mcv_cases_emp.py, mcv_cases_emc.py, mcv_cases_mix.py, wave 6: emergency / imminent peril
# notices, warning 149, alert cancel, functional alias users, transmission and reception control) run on the clear
# lab with the extra users and groups (lab-mcvp-ext).
# peerctl (mcv_cases_peerctl.py, wave 8: a scripted controlling function) its own labs (--split --peer-controller,
# --cross-server; mcv_cases_peerctl.py LABS). Only when asked.
DEFAULT_FAMILIES = ('session', 'group', 'calls', 'adhoc', 'mgmt', 'tc', 'emp', 'emc', 'mix')
DUT = 'OpenMCX MCVideo server'
# The probe of one service (mcp_conformance.py gives the MCPTT one): the families, the case modules
# (<modules><family>.py), the case id prefix, the verdict directory prefix, the DUT name, the default compose project.
MCVIDEO = dict(service='mcvideo', families=FAMILIES, defaults=DEFAULT_FAMILIES, modules='mcv_cases_', prefix='MV',
               runs='mcvsrv-probe-', dut=DUT, project='mcvp', optional=False)


def load(families, config=MCVIDEO):
    """Import the case modules of the families; a family without its module yet is skipped when the config says so
    (optional: the MCPTT families are written by their own agents)."""
    loaded = []
    for family in families:
        try:
            importlib.import_module(f"{config['modules']}{family}")
            loaded.append(family)
        except ModuleNotFoundError as error:
            if not config.get('optional') or error.name != f"{config['modules']}{family}":
                raise
            print(f"(no {config['modules']}{family}.py: family {family} has no cases yet)", flush=True)
    return loaded


def main(config=MCVIDEO, doc=__doc__):
    mcv_probe.use_service(config['service'])
    FAMILIES, DEFAULT_FAMILIES, DUT = config['families'], config['defaults'], config['dut']  # noqa: N806
    parser = argparse.ArgumentParser(description=doc, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--compose')
    parser.add_argument('--project', default=config['project'])
    parser.add_argument('--verdicts', type=Path)
    parser.add_argument('--family', action='append', choices=FAMILIES)
    parser.add_argument('--case', action='append', help=f"a case id ({config['prefix']}.<family>.<n>); repeatable")
    parser.add_argument('--slow', action='store_true', help='also the cases registered slow=True (long timers)')
    parser.add_argument('--list', action='store_true', help='list the cases and exit')
    args = parser.parse_args()
    families = args.family or sorted({c.split('.')[1] for c in args.case or []}) or list(DEFAULT_FAMILIES)
    families = load(families, config)
    chosen = [c for c in CASES.values() if c.family in families and (not args.case or c.id in args.case)
              and (args.slow or c.slow is False or args.case)]
    chosen.sort(key=lambda c: (FAMILIES.index(c.family), int(c.id.split('.')[2]) if c.id.split('.')[2].isdigit() else 0, c.id))
    if args.list:
        for c in chosen:
            print(f'{c.id:16} {c.title}{"  (slow)" if c.slow else ""}')
        return 0
    if not args.compose or not args.verdicts:
        parser.error('--compose and --verdicts are needed to run')
    if not args.verdicts.name.startswith(config['runs']):
        parser.error(f"--verdicts must be <results>/{config['runs']}<yyyymmdd-hhmmss>")
    lab = Lab(args.compose, args.project, config['service'])
    verdicts = Verdicts(args.verdicts, args.verdicts.name, DUT, 'Server', skip_off_lab=config.get('skip_off_lab', False))
    probe = Probe(lab, verdicts, args.verdicts)
    probe.start_captures()
    started = time.time()
    timing = {}
    try:
        for c in chosen:
            print(f'== {c.id} {c.title}', flush=True)
            t = Context(probe, c)
            begun = time.time()
            try:
                c.fn(t)
            except Exception as error:  # the other cases still run
                trace = traceback.format_exc()
                print(trace[-2000:], flush=True)
                t.check('case', 'the case ran to its end', '', 'unchecked', 'no error',
                        f'{type(error).__name__}: {error}', trace[-600:])
            if c.id not in verdicts.cases:
                t.check('case', 'the case made a check', '', 'unchecked', 'at least one check', 'none')
            timing[c.id] = round(time.time() - begun, 1)
    finally:
        probe.stop_captures()
    titles = {c.id: c.title for c in chosen}
    totals = verdicts.write(titles)
    if verdicts.skipped:
        print(f'(no verdict for {len(verdicts.skipped)} cases of another lab variant: {" ".join(verdicts.skipped)})', flush=True)
    for c in chosen:
        path = args.verdicts / c.id / 'verdict.json'
        if path.exists():
            doc = json.loads(path.read_text())
            doc['seconds'] = timing.get(c.id)
            path.write_text(json.dumps(doc, indent=1) + '\n')
    print(json.dumps(dict(totals=totals, cases=len(chosen), seconds=round(time.time() - started), timing=timing)))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
