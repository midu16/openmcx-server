#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""The four clients of a protected group call lab, as protected_regroup_scenario.py and designated_group_scenario.py
drive them: commands, status, checks and the results file.

Specifications: none; the scenarios name theirs.
"""

import argparse
import json
from pathlib import Path
import subprocess
import time

ROOT = Path(__file__).resolve().parents[2]
ROLES = ['client-a', 'client-b', 'client-c', 'client-d']
SHOWN = ('group_id', 'affiliated', 'call_state', 'call_group', 'call_type', 'priority', 'protected_media', 'protected_ready', 'received_packets',
         'media_rejected_packets', 'regroups', 'regroup_result', 'last_call_failure', 'last_error')  # fmt: skip


# ------------------------------------------------------------------------------
class GroupLab:
    """A running lab and the checks made on it."""

    def __init__(self, name, description):
        parser = argparse.ArgumentParser(description=description)
        parser.add_argument('--compose', type=Path, required=True)
        parser.add_argument('--artifacts', type=Path, required=True)
        parser.add_argument('--project', default=f'openmcx-{name}')
        args = parser.parse_args()
        self.name, self.artifacts = name, args.artifacts
        self.cli = [str(ROOT / '.cache/deps/docker-compose-linux-x86_64'), '-p', args.project, '-f', str(args.compose.resolve())]
        generated = args.compose.resolve().parent / 'generated'
        self.site = json.loads((generated / 'site.json').read_text())
        self.configs = {role: json.loads((generated / f'{role}.json').read_text()) for role in ROLES}
        self.ids = {role: config['mcptt']['user_id'] for role, config in self.configs.items()}
        self.checks = []

    # ------------------------------------------------------------------------------
    def status(self, role):
        """The role's status.json, or {} while it is missing or half written."""
        try:
            return json.loads((self.artifacts / role / 'status.json').read_text())
        except (FileNotFoundError, json.JSONDecodeError):
            return {}

    # ------------------------------------------------------------------------------
    def snapshot(self):
        """What a failed check shows of every client."""
        return {role: {key: self.status(role).get(key) for key in SHOWN} for role in ROLES}

    # ------------------------------------------------------------------------------
    def command(self, role, text, refused=False):
        """Runs one mcx-client command in the role's container; with refused, the command must fail: its message."""
        run = subprocess.run(
            self.cli + ['exec', '-T', role, 'mcx-client', '--config', f'/config/{role}.json', '--command', text],
            capture_output=True, text=True, timeout=20)  # fmt: skip
        message = run.stderr.strip() or run.stdout.strip()
        if bool(run.returncode) != refused:
            raise RuntimeError(f'{role} {text}: {message or "not refused"}')
        return message

    # ------------------------------------------------------------------------------
    def check(self, label, condition):
        """Records the label when the condition holds, or fails."""
        if not condition:
            raise AssertionError(label + ': ' + json.dumps(self.snapshot()))
        self.checks.append(label)
        print(label, flush=True)

    # ------------------------------------------------------------------------------
    def wait(self, label, predicate, timeout=30):
        """Records the label once the predicate holds, or fails after timeout seconds."""
        deadline = time.monotonic() + timeout
        while not (held := predicate()) and time.monotonic() < deadline:
            time.sleep(0.1)
        self.check(label, held)

    # ------------------------------------------------------------------------------
    def all(self, roles=ROLES, **values):
        """Whether the status of every role has these values."""
        return all(self.status(role).get(key) == value for role in roles for key, value in values.items())

    # ------------------------------------------------------------------------------
    def select(self, label, group, roles=ROLES):
        """The roles select a group and hold its GMK."""
        for role in roles:
            if self.status(role).get('group_id') != group:
                self.command(role, 'group ' + group)
        self.wait(label, lambda: self.all(roles, group_id=group, affiliated=True, protected_ready=True), 40)

    # ------------------------------------------------------------------------------
    def talk(self, label, talker, listeners):
        """The listeners decrypt the talker's speech, and reject no packet of it."""
        before = {role: self.status(role) for role in listeners}
        self.command(talker, 'ptt /artifacts/speech/alpha.wav')
        self.wait(f'{label}: {", ".join(listeners)} decrypt the speech of {talker}',
                  lambda: all(self.status(r).get('received_packets', 0) >= before[r].get('received_packets', 0) + 50 for r in listeners))  # fmt: skip
        self.check(f'{label}: no media packet was rejected',
                   all(self.status(r).get('media_rejected_packets', 0) == before[r].get('media_rejected_packets', 0) for r in listeners))  # fmt: skip
        self.command(talker, 'release')
        self.wait(f'{label}: {talker} stops talking', lambda: not self.status(talker).get('talking'))

    # ------------------------------------------------------------------------------
    def authorised(self):
        """The four clients are authorised for protected media and hold their group's GMK."""
        self.wait('four clients authorised and affiliated with the GMK of their group',
                  lambda: self.all(authorized=True, affiliated=True, protected_media=True, protected_ready=True), 120)  # fmt: skip

    # ------------------------------------------------------------------------------
    def run(self, scenario):
        """Runs scenario(self), writes integration/<name>-results.json and returns the exit status."""
        result = dict(scenario=self.name, passed=False, checks=self.checks)
        try:
            scenario(self)
            result['passed'] = True
        except (AssertionError, KeyError, OSError, RuntimeError, subprocess.SubprocessError) as error:
            result['error'] = str(error)
        result['status'] = self.snapshot()
        output = self.artifacts / f'integration/{self.name}-results.json'
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(result, indent=2) + '\n')
        print(json.dumps({key: value for key, value in result.items() if key != 'status'}))
        return 0 if result['passed'] else 1
