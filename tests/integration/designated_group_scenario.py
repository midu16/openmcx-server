#!/usr/bin/env python3
#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Protected emergency and imminent peril calls on a group designated for them: the user's profile names the group, and
the call has the security context of that group, its own GMK (TS 33.180 clauses 7.3.6 to 7.3.8).

Run against a fixture prepared with --priority --floor-queue --designated-group --protected. Check IDs DG-01 to DG-05
match tests/mcptt/EMERGENCY_PROTECTED_TEST.md; call_conformance.py judges the keys in the capture.

Specifications: TS 33.180 V19.4.0 (Rel-19), TS 23.379 V19.11.0 (Rel-19) clause 10.6.2.6, TS 24.379 V19.7.0 (Rel-19).
"""

import json

from group_lab import ROLES, GroupLab


# ------------------------------------------------------------------------------
def scenario(lab):
    """The checks DG-01 to DG-05."""
    others = ROLES[1:]
    usual = lab.configs['client-a']['mcptt']['group_id']
    designated = next(u['group_call']['emergency_group'] for u in lab.site['users'] if u['mcptt_id'] == lab.ids['client-a'])
    lab.authorised()
    lab.select('DG-01 the four clients are on their usual group', usual)
    for role in others:
        lab.command(role, 'monitor ' + designated)
    lab.command('client-a', 'call')
    lab.wait('DG-01 a protected call on the usual group', lambda: lab.all(call_state='active'))
    lab.talk('DG-01', 'client-a', others)
    lab.command('client-a', 'hangup')
    lab.wait('DG-01 the call is over', lambda: lab.all(call_state='idle'))

    # DG-02: the profile designates another group, so an emergency call on the usual one is refused.
    lab.command('client-a', 'call emergency')
    lab.wait('DG-02 an emergency call on a group that is not the designated one is refused (403)',
             lambda: '403' in json.dumps([lab.status('client-a').get(k) for k in ('last_call_failure', 'last_error')]) and lab.all(call_state='idle'))  # fmt: skip

    lab.select('DG-03 client-a selects the designated group and gets its GMK', designated, ['client-a'])
    for number, call, priority, ending in (('DG-03', 'call emergency', 'emergency', 'emergency off'), ('DG-04', 'call imminent', 'imminent', None),
                                           ('DG-05', 'call emergency alert', 'emergency', 'emergency off')):  # fmt: skip
        lab.command('client-a', call)
        lab.wait(f'{number} "{call}" brings the four clients into a call on the designated group',
                 lambda priority=priority: lab.all(call_state='active', priority=priority) and lab.all(others, call_group=designated), 40)  # fmt: skip
        lab.talk(number, 'client-a', others)
        lab.talk(number, 'client-d', ['client-a', 'client-b', 'client-c'])
        if not ending:
            lab.command('client-a', 'imminent off')
            lab.wait(f'{number} the imminent peril is cancelled', lambda: lab.all(priority='normal'))
        lab.command('client-a', 'hangup')
        lab.wait(f'{number} the call is over', lambda: lab.all(call_state='idle'))
        if ending:
            lab.command('client-a', ending)
            lab.wait(f'{number} the emergency state of the group is cancelled', lambda: lab.status('mcptt-server').get(
                'group_priority', {}).get(designated, {}).get('priority') == 'normal')  # fmt: skip


if __name__ == '__main__':
    raise SystemExit(GroupLab('designated-group', __doc__).run(scenario))
