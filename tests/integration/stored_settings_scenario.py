#!/usr/bin/env python3
#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""The settings an administrator stores in the CMS and the GMS change what the servers and the Linux client do.

Run against a fixture prepared with --private-call --priority --protected --mcdata --mcvideo --group-management. Each
check stores a document with one setting changed (PUT as client-a, an administrator), makes the call it concerns and
measures the effect; the document is put back afterwards:

  - ST-01 to ST-04 the MCPTT service configuration (TS 24.484 clause 8.4.2.7): the maximum duration and the hang time of
    a private call, the end of its emergency state, and the maximum duration without floor control, which the client
    keeps (TS 24.379 clause 11.1.4.1 NOTE);
  - ST-05 the <private-call-hang-timer> of the MCVideo service configuration (clause 9.4.2.7);
  - ST-06 the rights of the MCPTT user profile to protect the media and the floor control of a private call
    (clause 8.3.2.7);
  - ST-07 the <MaxTime1To1> of the MCData user profile (clause 10.3.2.7);
  - ST-08 the <on-network-hang-timer> and the emergency state's cancellation timeout of a group document (TS 24.481
    clause 7.2.8);
  - ST-09 the MCPTT UE configuration in the client (clause 8.2.2.7);
  - ST-10 the event that names the settings nothing applies;
  - ST-11 to ST-13 a second MCPTT, MCVideo and MCData user profile the client selects (TS 24.379 clauses 7.2.3 and 7.3.4
    step 11, TS 24.281 and TS 24.282 likewise): its rights and limits apply until the first one is selected again;
  - ST-14 the selected MCPTT user profile deleted: the client takes the one of its activation again.

Specifications: TS 24.484 V19.6.0 (Rel-19), TS 24.481 (Rel-19), TS 24.379 V19.7.0 (Rel-19).
"""

import argparse
import json
from pathlib import Path
import re
import subprocess
import time

from cms_conformance_scenario import Run as Base
from gms_conformance_scenario import GROUP, quote

# The time a server or a client takes to read a document again after its change.
READ_AGAIN_S = 6
# How much later than its limit a call may end (the servers' supervision period, the poll and the container start).
LATE_S = 5


# ------------------------------------------------------------------------------
class Run(Base):
    """The documents, the calls and the checks."""

    # ------------------------------------------------------------------------------
    def __init__(self, args):
        super().__init__(args)
        self.passed, self.failed = [], []
        self.generated = args.compose.resolve().parent / 'generated'
        self.docs = self.documents()
        self.me = {role: ids['mcptt'] for role, ids in self.ids.items()}

    # ------------------------------------------------------------------------------
    def result(self, name, good, detail=''):
        """Record and print one check."""
        (self.passed if good else self.failed).append(name)
        print('pass' if good else 'FAIL', name, detail, flush=True)

    # ------------------------------------------------------------------------------
    def events(self, service, name):
        """The service's log events of the name."""
        out = subprocess.run(self.cli + ['logs', '--no-log-prefix', service], capture_output=True, text=True).stdout
        return [line for line in out.splitlines() if f'"event":"{name}"' in line]

    # ------------------------------------------------------------------------------
    def idle(self):
        """End every call of client-a and client-b."""
        for role in ('client-a', 'client-b'):
            if self.status(role).get('call_state') != 'idle':
                self.command(role, 'hangup')
        self.until(lambda: all(self.status(r).get('call_state') == 'idle' for r in ('client-a', 'client-b')), 15)

    # ------------------------------------------------------------------------------
    def active(self, *roles):
        """Every role is in an active call."""
        return all(self.status(role).get('call_state') == 'active' for role in roles)

    # ------------------------------------------------------------------------------
    def changed(self, key, change):
        """The document of the key stored with change(body); its first version. The readers have it after the wait."""
        doc = self.docs[key]
        url = doc['urls']['client-a']
        before = self.send([('GET', url)])[0]['body']
        after = change(before)
        assert after != before, f'{key}: the change has no place in the document'
        reply = self.send([('PUT', url, doc['mime'], after)])[0]
        assert reply['status'] in (200, 201), f'{key}: {reply["status"]} {reply["body"][-300:]}'
        time.sleep(READ_AGAIN_S)
        return url, doc['mime'], before

    # ------------------------------------------------------------------------------
    def restore(self, stored):
        """Put a document's first version back."""
        self.idle()
        reply = self.send([('PUT', *stored)])[0]
        assert reply['status'] == 200, reply

    # ------------------------------------------------------------------------------
    def private_settings(self, **values):
        """A change of the MCPTT service configuration: the values of <private-call> and <emergency-call>."""
        def change(body):
            on = re.search(r'<on-network>.*</on-network>', body, re.S).group(0)
            rest = re.sub(r'<(emergency-call|private-call)>.*?</\1>', '', on, flags=re.S)
            call = ''.join(f'<{name}>{values[key]}</{name}>' for key, name in (
                ('hang', 'hang-time'), ('floor', 'max-duration-with-floor-control'),
                ('no_floor', 'max-duration-without-floor-control')) if key in values)
            urgent = f'<emergency-call><private-cancel-timeout>{values["cancel"]}</private-cancel-timeout></emergency-call>' if 'cancel' in values else ''
            return body.replace(on, rest.replace('<on-network>', f'<on-network>{urgent}<private-call>{call}</private-call>', 1))
        return self.changed('mcptt.service-config', change)

    # ------------------------------------------------------------------------------
    def private_call(self, name, words, limit):
        """A private call of client-a to client-b that ends by itself limit seconds after it is active."""
        error = self.command('client-a', f"private {self.me['client-b']} auto{words}")
        if error or self.until(lambda: self.active('client-a', 'client-b')) is None:
            return self.result(name, False, error or 'the call is not established')
        took = self.until(lambda: self.status('client-a').get('call_state') == 'idle', limit + 25)
        self.result(name, took is not None and limit - 2 <= took <= limit + LATE_S, f'ended after {took and round(took, 1)} s, limit {limit} s')

    # ------------------------------------------------------------------------------
    def service_configuration(self):
        """ST-01 to ST-05."""
        for name, words, limit, values in (
            ('ST-01 a private call ends at <max-duration-with-floor-control>', '', 9, dict(hang='PT50S', floor='PT9S')),
            ('ST-02 a silent private call ends at <hang-time>', '', 8, dict(hang='PT8S', floor='PT60S')),
            ('ST-03 the client ends a call without floor control at its maximum duration', ' no-floor', 12, dict(floor='PT60S', no_floor='PT12S')),
        ):
            stored = self.private_settings(**values)
            # The client reads the service configuration on the NOTIFY of its configuration subscription.
            self.private_call(name, words, limit)
            self.restore(stored)
        stored = self.private_settings(hang='PT60S', floor='PT60S', cancel='PT8S')
        error = self.command('client-a', f"private {self.me['client-b']} auto emergency")
        in_progress = lambda role: self.status(role).get('private_priority_state', '').startswith('MEPP 2')
        begun = self.until(lambda: self.active('client-a', 'client-b') and in_progress('client-a') and in_progress('client-b'))
        took = self.until(lambda: not in_progress('client-a') and not in_progress('client-b'), 30)
        self.result('ST-04 the emergency state of a private call ends at <private-cancel-timeout>, the call goes on',
                    not error and begun is not None and took is not None and 5 <= took <= 8 + LATE_S and self.active('client-a', 'client-b'),
                    error or f'after {took and round(took, 1)} s')
        self.restore(stored)
        timers = re.sub(r'\s+', '', (
            '<tc-timers-counters-R14>' + ''.join(
                f'<{name}>{"PT8S" if name == "private-call-hang-timer" else "PT3S" if kind == "xs:duration" else 3}</{name}>'
                for name, kind in re.findall(r'<xs:element name="([^"]+)" type="(xs:duration|xs:unsignedByte)"/>', self.r14())
            ) + '</tc-timers-counters-R14>'))

        def video(body):
            return re.sub(r'<tc-timers-counters-R14>.*?</tc-timers-counters-R14>', timers, body, flags=re.S) if '<tc-timers-counters-R14>' in body else (
                body.replace('<anyExt>', '<anyExt>' + timers, 1) if re.search(r'<anyExt>(?=.*</on-network>)', body, re.S) else body.replace('</on-network>', f'<anyExt>{timers}</anyExt></on-network>', 1))
        stored = self.changed('mcvideo.service-config', video)
        call = lambda role: self.status(role).get('mcvideo_call_state')
        error = self.command('client-a', f"mcvideo-private {self.ids['client-b']['mcvideo']} auto")
        begun = self.until(lambda: call('client-a') == 'active')
        took = self.until(lambda: call('client-a') in (None, 'idle'), 40)
        self.result('ST-05 a silent MCVideo private call ends at <private-call-hang-timer>',
                    not error and begun is not None and took is not None and 5 <= took <= 8 + LATE_S,
                    error or f'after {took and round(took, 1)} s')
        self.restore(stored)

    # ------------------------------------------------------------------------------
    @staticmethod
    def r14():
        """The schema's timer type."""
        schema = (Path(__file__).resolve().parents[2] / 'services/internal/common/schemas/mcvideo-service-config.xsd').read_text()
        return re.search(r'name="tc-timers-counters-R14Type".*?</xs:complexType>', schema, re.S).group(0)

    # ------------------------------------------------------------------------------
    def profiles(self):
        """ST-06 and ST-07."""
        right = '<allow-private-call-media-protection xmlns="urn:3gpp:mcptt:user-profile:1.0">false</allow-private-call-media-protection>'

        def deny(body):
            body = re.sub(r'<allow-private-call-media-protection[^>]*>[^<]*</allow-private-call-media-protection>', '', body)
            return re.sub(r'(<allow-private-call\b[^>]*>true</allow-private-call>)', lambda m: m.group(1) + right, body, count=1)
        stored = self.changed('mcptt.user-profile', deny)
        self.command('client-a', f"private {self.me['client-b']} auto")
        refused = self.until(lambda: '403' in json.dumps(self.status('client-a').get('last_call_failure')) or self.active('client-a'))
        self.result('ST-06 a protected private call is refused without the right to protect it',
                    refused is not None and not self.active('client-a'), json.dumps(self.status('client-a').get('last_call_failure')))
        self.restore(stored)
        time.sleep(READ_AGAIN_S)
        self.command('client-a', f"private {self.me['client-b']} auto")
        self.result('ST-06 with the right it is accepted', self.until(lambda: self.active('client-a', 'client-b')) is not None)
        self.idle()

        stored = self.changed('mcdata.user-profile', lambda body: re.sub(r'(<MaxTime1To1>)[^<]*', r'\g<1>PT8S', body))
        error = self.command('client-a', f"sds-session {self.ids['client-b']['mcdata']}")
        begun = self.until(lambda: self.status('client-a').get('mcdata_media_session') and self.status('client-b').get('mcdata_media_session'))
        took = self.until(lambda: not self.status('client-a').get('mcdata_media_session') and not self.status('client-b').get('mcdata_media_session'), 40)
        self.result('ST-07 a one-to-one SDS session ends at <MaxTime1To1>',
                    not error and begun is not None and took is not None and 5 <= took <= 8 + LATE_S, error or f'after {took and round(took, 1)} s')
        self.restore(stored)

    # ------------------------------------------------------------------------------
    def group_document(self):
        """ST-08: a group as another vendor's group management client would write it, without this project's own element."""
        uri = f'sip:settings@{self.domain}'
        tree = f"{self.cfg['client-a']['endpoints']['gms']}/org.openmobilealliance.groups"
        url = f"{tree}/users/{quote(self.me['client-a'])}/settings"
        rights = ''.join(f'<g:{name}>true</g:{name}>' for name in ('allow-MCPTT-emergency-call', 'on-network-allow-getting-member-list'))
        body = (
            '<group xmlns="urn:oma:xml:poc:list-service" xmlns:g="urn:3gpp:ns:mcpttGroupInfo:1.0"'
            ' xmlns:cp="urn:ietf:params:xml:ns:common-policy" xmlns:oxe="urn:oma:xml:xdm:extensions">'
            f'<list-service uri="{uri}"><list>' + ''.join(f'<entry uri="{self.me[role]}"/>' for role in ('client-a', 'client-b'))
            + f'</list><cp:ruleset><cp:rule id="m"><cp:conditions><is-list-member/></cp:conditions><cp:actions>{rights}</cp:actions>'
            '</cp:rule></cp:ruleset><oxe:supported-services><oxe:service enabler="urn:urn-7:3gpp-service.ims.icsi.mcptt">'
            '<oxe:group-media><g:mcptt-speech/></oxe:group-media></oxe:service></oxe:supported-services>'
            '<g:on-network-invite-members>true</g:on-network-invite-members><g:on-network-hang-timer>PT7S</g:on-network-hang-timer>'
            '<g:on-network-maximum-duration>PT5M</g:on-network-maximum-duration><g:on-network-minimum-number-to-start>1</g:on-network-minimum-number-to-start>'
            '<g:on-network-in-progress-emergency-state-cancellation-timeout>PT12S</g:on-network-in-progress-emergency-state-cancellation-timeout>'
            '</list-service></group>'
        )
        reply = self.send([('PUT', url, GROUP, body)])[0]
        if reply['status'] not in (200, 201):
            return self.result('ST-08 the group document is stored', False, f"{reply['status']} {reply['body'][-300:]}")
        try:
            self.group_timers(uri)
        finally:
            for role in ('client-a', 'client-b'):
                self.command(role, f"group {self.cfg[role]['mcptt']['group_id']}")
            self.send([('DELETE', url)])

    # ------------------------------------------------------------------------------
    def group_timers(self, uri):
        """The two timers of the group, measured on calls of client-a with client-b, whose configurations allow it."""
        for role in ('client-a', 'client-b'):
            path = self.generated / f'{role}.json'
            config = json.loads(path.read_text())
            config['mcptt']['allowed_groups'] = sorted({*config['mcptt'].get('allowed_groups', []), config['mcptt']['group_id'], uri})
            path.write_text(json.dumps(config, indent=2))
        subprocess.run(self.cli + ['restart', 'client-a', 'client-b'], check=True, capture_output=True)
        time.sleep(READ_AGAIN_S)
        self.until(lambda: all(self.status(role).get('affiliated') for role in ('client-a', 'client-b')), 60)
        for role in ('client-a', 'client-b'):
            error = self.command(role, f'group {uri}')
            joined = self.until(lambda: self.status(role).get('group_id') == uri and self.status(role).get('affiliated'), 30)
            if error or joined is None:
                return self.result(f'ST-08 {role} selects the group', False, error or 'not affiliated')
        time.sleep(READ_AGAIN_S)
        error = self.command('client-a', 'call')
        begun = self.until(lambda: self.active('client-a'))
        took = self.until(lambda: self.status('client-a').get('call_state') == 'idle', 40)
        self.result('ST-08 a silent group call ends at <on-network-hang-timer>',
                    not error and begun is not None and took is not None and 4 <= took <= 7 + LATE_S, error or f'after {took and round(took, 1)} s')
        expired = len(self.events('mcptt-server', 'emergency_timer_expired'))
        error = self.command('client-a', 'call emergency')
        self.until(lambda: self.status('client-a').get('priority') == 'emergency')
        took = self.until(lambda: len(self.events('mcptt-server', 'emergency_timer_expired')) > expired, 40)
        self.result('ST-08 the in-progress emergency state ends at its cancellation timeout',
                    not error and took is not None and 8 <= took <= 12 + LATE_S, error or f'after {took and round(took, 1)} s')
        self.idle()

    # ------------------------------------------------------------------------------
    def ue_configuration(self):
        """ST-09."""
        shown = self.status('client-a').get('ue_configuration') or {}
        settings = shown.get('settings') or {}
        served = self.send([('GET', self.docs['mcptt.ue-config']['urls']['client-a'])])[0]['body']
        limits = {key: int(re.search(rf'<{name}>(\d+)<', served).group(1)) for key, name in (
            ('max_private_calls', 'Max-Simul-Call-N10'), ('max_group_calls', 'Max-Simul-Call-N4'), ('max_transmissions', 'Max-Simul-Trans-N5'))}
        self.result('ST-09 the client applies its UE configuration', shown.get('valid') is True and bool(settings.get('group_priorities'))
                    and all(settings.get(key) == value for key, value in limits.items()), json.dumps(settings)[:300])

    # ------------------------------------------------------------------------------
    def second_profile(self, service, change):
        """Store a second user profile of client-a with change(body) applied; its URL."""
        doc = self.docs[f'{service}.user-profile']
        first = doc['urls']['client-a']
        body = self.send([('GET', first)])[0]['body'].replace('user-profile-index="1"', 'user-profile-index="2"', 1)
        after = change(re.sub(r'<Pre-selected-indication[^>]*>(</Pre-selected-indication>)?', '', body))
        assert after != body, f'{service}: the change has no place in the profile'
        url = first.replace('-profile-1.xml', '-profile-2.xml')
        reply = self.send([('PUT', url, doc['mime'], after)])[0]
        assert reply['status'] == 201, f'{service}: {reply["status"]} {reply["body"][-300:]}'
        return url

    # ------------------------------------------------------------------------------
    def selected(self, service, index):
        """Select the profile of client-a; whether the server has its index within the wait."""
        seen = len(self.events(f'{service}-server', 'mcdata_service_settings' if service == 'mcdata' else 'service_settings'))
        error = self.command('client-a', f'{"" if service == "mcptt" else service + "-"}profile {index}')
        if service == 'mcdata':
            error = error or self.command('client-a', 'mcdata-settings-publish')
        name = 'mcdata_service_settings' if service == 'mcdata' else 'service_settings'
        told = self.until(lambda: any(f'"profile_index":{index}' in line for line in self.events(f'{service}-server', name)[seen:]))
        return '' if told is not None and not error else error or f'the {service} server does not have the index'

    # ------------------------------------------------------------------------------
    def several_profiles(self):
        """ST-11 to ST-14."""
        refuse = lambda body: re.sub(r'(<allow-private-call\b[^>]*>)true<', r'\g<1>false<', body)
        url = self.second_profile('mcptt', refuse)
        error = self.selected('mcptt', 2)
        failed = json.dumps(self.status('client-a').get('last_call_failure'))
        self.command('client-a', f"private {self.me['client-b']} auto")
        begun = self.until(lambda: self.active('client-a'), 5)
        self.result('ST-11 no private call with the second MCPTT profile, which does not allow it', not error and begun is None,
                    error or failed + ' -> ' + json.dumps(self.status('client-a').get('last_call_failure')))
        self.idle()
        error = self.selected('mcptt', 1)
        self.command('client-a', f"private {self.me['client-b']} auto")
        self.result('ST-11 with the first one selected again it is accepted',
                    not error and self.until(lambda: self.active('client-a', 'client-b')) is not None, error)
        self.idle()

        video = self.second_profile('mcvideo', refuse)
        call = lambda role: self.status(role).get('mcvideo_call_state')
        ask = f"mcvideo-private {self.ids['client-b']['mcvideo']} auto"
        error = self.selected('mcvideo', 2)
        self.command('client-a', ask)
        self.result('ST-12 no MCVideo private call with the second MCVideo profile',
                    not error and self.until(lambda: call('client-a') == 'active', 5) is None, error)
        error = self.selected('mcvideo', 1)
        self.command('client-a', ask)
        self.result('ST-12 with the first one selected again it is accepted',
                    not error and self.until(lambda: call('client-a') == 'active') is not None, error)
        self.command('client-a', 'mcvideo-hangup')
        self.until(lambda: call('client-a') in (None, 'idle') and call('client-b') in (None, 'idle'))

        data = self.second_profile('mcdata', lambda body: re.sub(r'(<MaxTime1To1>)[^<]*', r'\g<1>PT8S', body))
        session = lambda role: self.status(role).get('mcdata_media_session')
        error = self.selected('mcdata', 2) or self.command('client-a', f"sds-session {self.ids['client-b']['mcdata']}")
        begun = self.until(lambda: session('client-a') and session('client-b'))
        took = self.until(lambda: not session('client-a') and not session('client-b'), 40)
        self.result('ST-13 a one-to-one SDS session ends at the <MaxTime1To1> of the second MCData profile',
                    not error and begun is not None and took is not None and 5 <= took <= 8 + LATE_S, error or f'after {took and round(took, 1)} s')
        error = self.selected('mcdata', 1)

        error = error or self.selected('mcptt', 2)
        gone = self.send([('DELETE', each) for each in (url, video, data)])
        back = self.until(lambda: (self.status('client-a').get('configuration') or {}).get('profile_index') == 1, 60)
        self.command('client-a', f"private {self.me['client-b']} auto")
        self.result('ST-14 the selected profile deleted: the first one is in use again',
                    not error and back is not None and all(reply['status'] == 200 for reply in gone)
                    and self.until(lambda: self.active('client-a', 'client-b')) is not None, error or f'after {back and round(back, 1)} s')
        self.idle()

    # ------------------------------------------------------------------------------
    def without_effect(self):
        """ST-10."""
        right = '<allow-presence-status xmlns="urn:3gpp:mcptt:user-profile:1.0">true</allow-presence-status>'
        stored = self.changed('mcptt.user-profile', lambda body: re.sub(
            r'(<allow-private-call\b[^>]*>true</allow-private-call>)', lambda m: m.group(1) + right, body, count=1))
        found = [line for line in self.events('cms', 'settings_without_effect') if 'allow-presence-status' in line]
        self.result('ST-10 the CMS names a stored setting that nothing applies', bool(found), (found or [''])[-1][:250])
        self.restore(stored)


# ------------------------------------------------------------------------------
def main():
    """Run the checks and write integration/stored-settings-results.json."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compose', type=Path, required=True)
    parser.add_argument('--artifacts', type=Path, required=True)
    parser.add_argument('--project', default='openmcx-settings')
    args = parser.parse_args()
    if args.project == 'openmcx':
        parser.error('this scenario requires a separate test project')
    args.verdicts, args.dut = args.artifacts / 'stored-settings-verdicts', 'OpenMCX'
    run = Run(args)
    ready = run.until(lambda: all(run.status(role).get('affiliated') and run.status(role).get('mcvideo_authorized')
                                  and run.status(role).get('mcdata_authorized') for role in ('client-a', 'client-b')), 120)
    assert ready is not None, 'the clients are not ready'
    for part in (run.ue_configuration, run.service_configuration, run.profiles, run.group_document, run.several_profiles, run.without_effect):
        try:
            part()
        except Exception as error:  # the other parts still run
            run.result(f'{part.__name__} broken', False, f'{type(error).__name__}: {error}'[:600])
    out = dict(scenario='stored-settings', passed=not run.failed, checks=run.passed, failed=run.failed)
    (args.artifacts / 'integration').mkdir(exist_ok=True)
    (args.artifacts / 'integration/stored-settings-results.json').write_text(json.dumps(out, indent=1) + '\n')
    print(json.dumps(dict(scenario='stored-settings', passed=len(run.passed), failed=run.failed)))
    return 1 if run.failed else 0


if __name__ == '__main__':
    raise SystemExit(main())
