#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Server conformance checks as verdict.json files, in the layout of the openmcx-conformance-tests suite.

One directory per test case: {"clause", "title", "verdict", "steps": [{"step", "title", "ref", "checks": [{"name",
"result", "expected", "actual", "ref", "note"}]}]}. A check's result is pass, fail, remark (it meets the aim by another
way than the text), unchecked (it could not be made; the note says why) or na. A failed check does not stop the run.
"""

import json


class Verdicts:
    """The test cases of one run, written below a directory."""

    # ------------------------------------------------------------------------------
    def __init__(self, directory, run_id, dut, origin='Server', skip_off_lab=False):
        """skip_off_lab: a case whose only checks are 'na' checks of step 'lab' (the case runs on another lab variant)
        writes no verdict.json, so that it does not hide the case's run on its own lab (the dashboard takes the newest
        run of each case)."""
        self.directory, self.run_id, self.dut, self.origin, self.cases = directory, run_id, dut, origin, {}
        self.skip_off_lab, self.skipped = skip_off_lab, []

    # ------------------------------------------------------------------------------
    def check(self, case, step, name, ref, result, expected='', actual='', note=''):
        """Record one check; result may be a bool (pass or fail). Returns whether it passed."""
        if isinstance(result, bool):
            result = 'pass' if result else 'fail'
        steps = self.cases.setdefault(case, {})
        entry = dict(name=name, result=result, expected=str(expected), actual=str(actual)[:300], ref=ref, note=note)
        steps.setdefault(step, []).append(entry)
        if result != 'pass':
            print(f'{result:9} {case} {name}: expected {expected}; got {str(actual)[:140]} [{ref}]', flush=True)
        return result == 'pass'

    # ------------------------------------------------------------------------------
    def write(self, titles):
        """Write the verdict.json files; the totals by result."""
        total = {}
        for case, steps in self.cases.items():
            results = [entry['result'] for checks in steps.values() for entry in checks]
            if self.skip_off_lab and list(steps) == ['lab'] and set(results) == {'na'}:
                self.skipped.append(case)
                continue
            for result in results:
                total[result] = total.get(result, 0) + 1
            verdict = 'Fail' if 'fail' in results else 'Pass' if 'pass' in results else 'Inconclusive'
            out = dict(clause=case, title=titles.get(case, case), run_id=self.run_id, dut=self.dut, origin=self.origin)
            out |= dict(verdict=verdict, strict_verdict=verdict, tbi_reason='', applicable=True)
            out['steps'] = [
                dict(step=str(number), title=title, ref='', checks=checks)
                for number, (title, checks) in enumerate(steps.items(), 1)
            ]
            path = self.directory / case
            path.mkdir(parents=True, exist_ok=True)
            (path / 'verdict.json').write_text(json.dumps(out, indent=1) + '\n')
        return total
