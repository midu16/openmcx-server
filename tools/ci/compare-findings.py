#!/usr/bin/env python3
#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Compare the lint findings of a pull request with those of its base (CI stage 2, docs/CI.md).

  tools/ci/compare-findings.py [--warn-only] HEAD_DIR BASE_DIR

Each directory holds the artifacts/lint/ output of tools/lint (cpp.txt, go.txt, py.txt, py-names.txt), the first
for the pull request, the second for its base, both over the same files. A finding is its file, check and message,
without the line and column, so that moving code does not count as new. clang-tidy reports a finding in a header once
for every file that includes it, so C++ findings count once each. Prints the findings the pull request adds (as
GitHub annotations inside a workflow) and the counts per tool, and exits 1 if there is any; with --warn-only the
annotations are warnings and the exit status 0. OpenMCS build tooling, no 3GPP behaviour.
"""

import os
import re
import sys
from collections import Counter
from pathlib import Path

# tool name, output file, pattern: group 1 the file, group 2 the line, group 3 the message with its check
TOOLS = (
    ('C++ (clang-tidy)', 'cpp.txt', re.compile(r'^(?:/src/)?(\S+?):(\d+):\d+: warning: (.*)$')),
    ('Go (golangci-lint)', 'go.txt', re.compile(r'^(\S+?\.go):(\d+):\d+: (.*)$')),
    ('Python (ruff)', 'py.txt', re.compile(r'^(\S+?\.py):(\d+):\d+: (.*)$')),
    ('Python (names)', 'py-names.txt', re.compile(r'^(\S+?):(\d+): (single-letter name .*)$')),
)


def findings(directory, name, pattern):
    """The findings of one tool: a Counter of (file, message) and the first (line, message) of each, by key."""
    counts, first = Counter(), {}
    path = Path(directory) / name
    if not path.exists():
        return counts, first
    for text in path.read_text(errors='replace').splitlines():
        match = pattern.match(text)
        if match:
            file = match.group(1)
            if name == 'go.txt' and not file.startswith('services/'):
                file = 'services/' + file  # golangci-lint runs in services/
            key = (file, match.group(3))
            if name == 'cpp.txt':
                counts[key] = 1
            else:
                counts[key] += 1
            first.setdefault(key, match.group(2))
    return counts, first


def main():
    arguments = sys.argv[1:]
    warn_only = '--warn-only' in arguments
    head_dir, base_dir = [argument for argument in arguments if argument != '--warn-only']
    level = 'warning' if warn_only else 'error'
    in_workflow = bool(os.environ.get('GITHUB_ACTIONS'))
    total_new = 0
    lines = []
    for title, name, pattern in TOOLS:
        head, first = findings(head_dir, name, pattern)
        base, _ = findings(base_dir, name, pattern)
        new = head - base
        fixed = base - head
        total_new += sum(new.values())
        lines.append(
            f'{title}: {sum(head.values())} findings in the checked files, {sum(new.values())} new, '
            f'{sum(fixed.values())} fixed'
        )
        for (file, message), count in sorted(new.items()):
            line = first[(file, message)]
            if in_workflow:
                print(f'::{level} file={file},line={line}::{message}')
            else:
                print(f'new: {file}:{line}: {message}' + (f' (x{count})' if count > 1 else ''))
    print('\n'.join(lines))
    return 1 if total_new and not warn_only else 0


if __name__ == '__main__':
    sys.exit(main())
