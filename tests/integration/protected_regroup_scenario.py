#!/usr/bin/env python3
#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Protected calls on a group regroup and on a user regroup using a preconfigured group: every invited user holds the
GMK of the preconfigured group, and the speech is SRTP under it (TS 33.180 clauses 7.3.11 and 7.3.12).

Run against a fixture prepared with --regroup --protected. Check IDs PR-01 to PR-03 match tests/mcptt/REGROUP_TEST.md;
call_conformance.py judges the keys in the capture.

Specifications: TS 33.180 V19.4.0 (Rel-19), TS 24.379 V19.7.0 (Rel-19) clause 16.
"""

from group_lab import ROLES, GroupLab


# ------------------------------------------------------------------------------
def scenario(lab):
    """The checks PR-01 to PR-03."""
    north, south = lab.configs['client-a']['mcptt']['group_id'], lab.configs['client-c']['mcptt']['group_id']
    preconf = north.replace('-north@', '-preconf@')
    groups, users = north.replace('-north@', '-regroup-p1@'), north.replace('-north@', '-regroup-p2@')
    lab.authorised()

    # PR-01 clause 7.3.11: a group regroup; every member uses it with the preconfigured group's GMK.
    lab.command('client-a', f'regroup create {groups} {preconf} {north},{south}')
    lab.wait('PR-01 the members of both groups are told of the regroup', lambda: all(groups in (lab.status(r).get('regroups') or {}) for r in ROLES))
    lab.select('PR-01 every member uses the regroup and holds the GMK of its preconfigured group', groups)
    lab.command('client-a', 'call')
    lab.wait('PR-01 the four members are in the protected call on the regroup', lambda: lab.all(call_state='active'), 40)
    lab.talk('PR-01', 'client-a', ['client-b', 'client-c', 'client-d'])
    lab.talk('PR-01', 'client-c', ['client-a', 'client-b', 'client-d'])
    lab.command('client-a', f'regroup remove {groups}')
    lab.wait('PR-01 the regroup and its call are gone',
             lambda: lab.all(call_state='idle') and all(groups not in (lab.status(r).get('regroups') or {}) for r in ROLES), 40)  # fmt: skip

    # PR-02 clause 7.3.12: a user regroup of client-a and client-c; client-c takes the call without selecting it.
    lab.select('PR-02 client-a and client-b are back on their group', north, ['client-a', 'client-b'])
    lab.select('PR-02 client-c and client-d are back on theirs', south, ['client-c', 'client-d'])
    lab.command('client-a', f'regroup users {users} {preconf} {lab.ids["client-a"]},{lab.ids["client-c"]}')
    lab.wait('PR-02 both users are told of the user regroup', lambda: all(users in (lab.status(r).get('regroups') or {}) for r in ('client-a', 'client-c')))
    lab.select('PR-02 client-a uses the user regroup with the GMK of its preconfigured group', users, ['client-a'])
    lab.command('client-a', 'call')
    lab.wait('PR-02 client-a and client-c are in the protected call', lambda: lab.all(['client-a', 'client-c'], call_state='active'), 40)
    lab.talk('PR-02', 'client-a', ['client-c'])
    lab.talk('PR-02', 'client-c', ['client-a'])
    lab.check('PR-02 nobody else is in the call', lab.all(['client-b', 'client-d'], call_state='idle'))
    lab.command('client-a', f'regroup remove {users}')
    lab.wait('PR-02 the user regroup and its call are gone', lambda: lab.all(call_state='idle'), 40)

    # PR-03: a constituent group is keyed with its own GMK again.
    lab.select('PR-03 client-a and client-b are back on their group', north, ['client-a', 'client-b'])
    lab.command('client-a', 'call')
    lab.wait('PR-03 a protected call on the constituent group', lambda: lab.all(['client-a', 'client-b'], call_state='active'), 40)
    lab.talk('PR-03', 'client-a', ['client-b'])
    lab.command('client-a', 'hangup')
    lab.wait('PR-03 the call is over', lambda: lab.all(call_state='idle'))


if __name__ == '__main__':
    raise SystemExit(GroupLab('protected-regroup', __doc__).run(scenario))
