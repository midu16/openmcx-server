#!/usr/bin/env python3
#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""The CMS against TS 24.484: every configuration document with every operation, error case and access rule.

client-a (an administrator: config_management) and client-c (an ordinary user) send the XCAP requests through the
HTTP proxy, as a CMC does. Run against a fixture prepared with --private-call --mcdata --mcvideo --group-management
--location. A check that fails is recorded and the run goes on; each document changed is put back at once. The result
is one verdict.json per test case below --verdicts (verdicts.py); the exit status is 1 only when the run itself broke.

Specifications: TS 24.484 V19.6.0 (Rel-19), RFC 4825, TS 24.482 V19 annex A.2.
"""

import argparse
import json
import re
import subprocess
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import quote, unquote

from verdicts import Verdicts
from xcap_probe import xcap

ROOT = Path(__file__).resolve().parents[2]
TS = 'TS 24.484 '
SERVICES = {'mcptt': ('8', 'MCPTT'), 'mcvideo': ('9', 'MCVideo'), 'mcdata': ('10', 'MCData')}
TITLES = {
    'CMS.1': 'Configuration documents: retrieval, type, namespace, name and access (6.3.3, x.2.2 to x.2.12)',
    'CMS.2': 'Structure of the served documents (x.2.1)',
    'CMS.3': 'Creation, replacement and deletion of documents (6.3.2, 6.3.4, 6.3.5)',
    'CMS.4': 'Elements, attributes and namespace bindings (6.3.6 to 6.3.12)',
    'CMS.5': 'Validation constraints of the user profiles (x.3.2.6)',
    'CMS.6': 'Validation constraints of the service configurations (x.4.2.6)',
    'CMS.7': 'Validation constraints of the UE configurations (7.2.2.6, x.2.2.6)',
    'CMS.8': 'Subscription to configuration documents (6.3.13)',
}
# The Linux client's own requests are a run of their own, cmc-... beside cms-...: the client is tested there.
CLIENT_TITLES = {
    'CMC.1': 'The client fetches elements and attributes of configuration documents (6.3.8.2.2, 6.3.11.2.2)',
    'CMC.2': 'The client reads and follows its UE configuration documents (x.2.1A, x.2.2.7, x.2.2.12)',
}
# TS 24.484 x.2.1: what a document contains: item, parent (elements by local name from the root), child or @attribute.
TIMERS = 'T1-end-of-rtp-media T3-stop-talking-grace T7-floor-idle T8-floor-revoke T11-end-of-RTP-dual '
TIMERS += 'T12-stop-talking-dual T15-conversation T16-map-group-to-bearer T17-unmap-group-to-bearer T20-floor-granted '
TIMERS += 'T55-connect T56-disconnect C7-floor-idle C17-unmap-group-to-bearer C20-floor-granted C55-connect C56-disconnect'
ONN = 'service-configuration-params/on-network'
XSD = ROOT / 'services/internal/common/schemas/mcvideo-service-config.xsd'
R14 = XSD.read_text().split('name="tc-timers-counters-R14Type"', 1)[1].split('</xs:complexType>', 1)[0]
# the dash of clause 5.2 that asks for a procedure, by the clause of the procedure
ROLES = {'6.2.4.1': 3, '6.3.1.2': 4, '6.3.2.3': 5, '6.3.3.3': 6, '6.3.4.3': 7, '6.3.5.3': 8, '6.3.6.3': 9, '6.3.7.3': 10}
ROLES |= {'6.3.8.3': 11, '6.3.9.3': 12, '6.3.10.3': 13, '6.3.11.3': 14, '6.3.12.3': 15, '6.3.13.3.2.2': 16}


# ------------------------------------------------------------------------------
def service_config_name(service):
    """The name of the service configuration document (8.4.2.8, 9.4.2.8, 10.4.2.8)."""
    return 'service-config.xml' if service == 'mcptt' else f'{service}-service-config.xml'


# ------------------------------------------------------------------------------
def with_role(ref):
    """The ref with the row of clause 5.2 that asks for its procedure, named by the requirement's id."""
    more = {f'req 24.484:5.2/p1/-{ROLES[c]}' for c in re.findall(r'TS 24\.484 ([\d.]+)', ref) if c in ROLES}
    return '; '.join([ref, *sorted(more)])


# ------------------------------------------------------------------------------
def priorities(first, base):
    """The rows of the three resource priority elements, items first) to first+2)."""
    out = []
    for offset, kind in enumerate(('emergency', 'imminent-peril', 'normal')):
        parent = f'{base}/{kind}-resource-priority'
        out.append((f'p4 {first + offset})a)', parent, 'resource-priority-namespace'))
        out.append((f'p4 {first + offset})b)', parent, 'resource-priority-priority'))
    return out


# ------------------------------------------------------------------------------
def profile_rows(name):
    """The rows of clauses 8.3.2.1 and 9.3.2.1 the two user profiles share."""
    call, ext = f'Common/{name}-group-call', 'Common/PrivateCall'
    rows = [('p2 1)', '', '@XUI-URI'), ('p2 3)', '', 'Status'), ('p2 4)', '', '@user-profile-index')]
    rows += [('p2 8)', '', 'Common'), ('p2 8)a)', 'Common', '@index'), ('p2 8)b)', 'Common', 'UserAlias/alias-entry')]
    rows += [('p2 8)c)', 'Common', f'{name}UserID/uri-entry'), ('p2 8)d)', 'Common', 'PrivateCall')]
    rows += [('p2 8)d)i)', ext, 'PrivateCallList'), ('p2 8)d)ii)', ext, f'EmergencyCall/{name}PrivateRecipient')]
    rows += [('p2 8)d)ii)A)', f'{ext}/EmergencyCall/{name}PrivateRecipient', 'entry')]
    rows += [('p2 8)e)i)', call, 'MaxSimultaneousCallsN6')]
    rows += [('p2 8)e)ii)', call, f'EmergencyCall/{name}GroupInitiation/entry')]
    rows += [('p2 8)e)iii)', call, f'ImminentPerilCall/{name}GroupInitiation/entry')]
    rows += [('p2 8)e)iv)', call, 'EmergencyAlert/entry'), ('p2 8)e)v)', call, 'Priority')]
    rows += [('p2 8)g)', 'Common', 'MissionCriticalOrganization')]
    return rows


# The rows of clauses 9.2.2.1 and 10.2.2.1 the MCVideo and MCData UE configurations share.
UE_ROWS = [('p2 1)', '', '@domain'), ('p2 4)', '', 'common'), ('p2 5)', '', 'on-network'), ('p4 1)', 'on-network', 'IPv6Preferred')]
# The documents of a UE, which the CMS generates when none is provisioned.
UE_DOCUMENTS = ('ue-config', 'ue-init-config')
# The elements of <on-network> of the MCS UE initial configuration document in the order of 7.2.2.1.
INIT_TIMERS = ('T100', 'T101', 'T103', 'T104', 'T132')
INIT_SERVERS = ('idms-auth-endpoint', 'idms-token-endpoint', 'http-proxy', 'gms', 'cms', 'kms', 'tls-tunnel-auth-method')
INIT_VALUES = ('GMS-URI', 'group-creation-XUI', 'GMS-XCAP-root-URI', 'CMS-XCAP-root-URI', 'integrity-protection-enabled',
               'confidentiality-protection-enabled')
INIT_REFERENCES = ('MCPTT-to-con-ref', 'MC-common-core-to-con-ref', 'MC-ID-to-con-ref')
STRUCTURE = {
    'mcptt.user-profile': profile_rows('MCPTT')
    + [
        ('p2 8)d)i)A)', 'Common/PrivateCall/PrivateCallList', 'PrivateCallURI/uri-entry'),
        ('p2 10)', '', 'OnNetwork'),
        ('p2 10)a)', 'OnNetwork', '@index'),
        ('p2 10)b)', 'OnNetwork', 'MCPTTGroupInfo/entry'),
        ('p2 10)c)', 'OnNetwork', 'MaxAffiliationsN2'),
        ('p2 10)e)', 'OnNetwork', 'MaxSimultaneousTransmissionsN7'),
        ('p2 10)f)', 'OnNetwork', 'PrivateEmergencyAlert/entry'),
        ('p3 1)', './/entry', 'uri-entry'),
        ('p3 2)', './/entry', '@index'),
    ],
    'mcvideo.user-profile': profile_rows('MCVideo')
    + [
        ('p2 8)d)i)A)I)', './/PrivateCallOnNetwork', 'PrivateCallURI'),
        ('p2 8)d)i)A)II)', './/PrivateCallOnNetwork', 'PrivateCallKMSURI'),
        ('p2 9)a)', 'OnNetwork', '@index'),
        ('p2 9)b)', 'OnNetwork', 'MCVideoGroupInfo'),
        ('p2 9)b)i)', 'OnNetwork/MCVideoGroupInfo', 'MCVideo-Group-ID'),
        ('p2 9)c)', 'OnNetwork', 'MaxAffiliationsN2'),
        ('p2 9)f)', 'OnNetwork', 'PrivateEmergencyAlert/entry'),
        ('p2 9)g)', 'OnNetwork', 'RemoteGroupSelectionURIList/entry'),
        ('p2 11)', '', 'ruleset'),
        ('p3 1)', './/entry', 'uri-entry'),
        ('p3 2)', './/entry', '@index'),
    ],
    'mcdata.user-profile': [
        ('p2 1)', '', '@XUI-URI'),
        ('p2 3)', '', 'Status'),
        ('p2 4)', '', '@user-profile-index'),
        ('p2 8)a)', 'Common', '@index'),
        ('p2 8)b)', 'Common', 'UserAlias/alias-entry'),
        ('p2 8)c)', 'Common', 'MCDataUserID'),
        ('p2 8)f)', 'Common', 'MissionCriticalOrganization'),
        ('p2 8)g)', 'Common', 'FileDistribution'),
        ('p2 8)g)i)', 'Common/FileDistribution', 'FD-Cancel-List-Entry'),
        ('p2 8)h)', 'Common', 'TxRxControl'),
        ('p2 8)i)', 'Common/TxRxControl', 'MaxData1To1'),
        ('p2 8)i)ii)', 'Common/TxRxControl', 'MaxTime1To1'),
        ('p2 8)i)iii)', 'Common/TxRxControl', 'TxReleaseList'),
        ('p2 8)i)+2i)', 'Common', 'GroupEmergencyAlert/entry'),
        ('p2 9)', '', 'OnNetwork'),
        ('p2 9)a)', 'OnNetwork', '@index'),
        ('p2 9)b)i)', 'OnNetwork/MCDataGroupInfo', 'MCData-Group-ID'),
        ('p2 9)c)', 'OnNetwork', 'MaxAffiliationsN2'),
        ('p2 9)h)', 'OnNetwork', 'One-To-One-EmergencyAlert/entry'),
        ('p2 9)i)', 'OnNetwork', 'anyExt'),
        ('p2 9)i)i)', 'OnNetwork/anyExt', 'MCDataContentServerURI'),
        ('p2 9)i)iii)', 'OnNetwork/anyExt', 'MessageStoreHostname'),
        ('p3 1)', './/entry', 'uri-entry'),
        ('p3 2)', './/entry', '@index'),
    ],
    'mcptt.service-config': [('p2 1)', 'service-configuration-params', '@domain')]
    + [(f'p4 7){chr(97 + n)})', f'{ONN}/fc-timers-counters', timer) for n, timer in enumerate(TIMERS.split())]
    + priorities(9, ONN),
    'mcvideo.service-config': [('p2 1)', 'service-configuration-params', '@domain')] + priorities(3, ONN),
    'mcdata.service-config': [('p2 1)', 'service-configuration-params', '@domain')],
    'mcptt.ue-init-config': [
        ('p2 1)', '', '@domain'),
        ('p3 1)', 'Default-user-profile', '@User-ID'),
        ('p3 2)', 'Default-user-profile', '@user-profile-index'),
    ]
    + [(f'p4 1){letter})', 'on-network/Timers', name) for letter, name in zip('abcde', INIT_TIMERS)]
    + [('p4 2)a)', 'on-network/HPLMN', '@PLMN'), ('p4 2)b)', 'on-network/HPLMN', 'service')]
    + [(f'p4 3){letter})', 'on-network/App-Server-Info', name) for letter, name in zip('abcdefg', INIT_SERVERS)]
    + [
        ('p4 3)g)i)', 'on-network/App-Server-Info/tls-tunnel-auth-method', 'mutual-authentication'),
        ('p4 3)i)', 'on-network/App-Server-Info', 'anyExt/lms'),
    ]
    + [(f'p4 {number})', 'on-network', name) for number, name in enumerate(INIT_VALUES, 4)]
    + [(f'p7 {number})', './/service', name) for number, name in enumerate(INIT_REFERENCES, 1)],
    'mcptt.ue-config': [
        ('p2 1)', '', '@domain'),
        ('p2 4)', '', 'common'),
        ('p2 5)', '', 'on-network'),
        ('p3 1)a)', 'common/private-call', 'Max-Simul-Call-N10'),
        ('p3 2)a)', 'common/MCPTT-Group-Call', 'Max-Simul-Call-N4'),
        ('p3 2)b)', 'common/MCPTT-Group-Call', 'Max-Simul-Trans-N5'),
        ('p3 2)c)', 'common/MCPTT-Group-Call', 'Prioritized-MCPTT-Group'),
        ('p3 2)c)i)', 'common/MCPTT-Group-Call/Prioritized-MCPTT-Group', 'MCPTT-Group-Priority'),
        ('p4 1)', 'on-network', 'IPv6Preferred'),
    ],
    # The names of the schemas (9.2.2.3, 10.2.2.3): "MCVIDEO" where the text has "MCVideo", "Reception" for "Receptions".
    'mcvideo.ue-config': UE_ROWS
    + [
        ('p3 1)a)', 'common/MCVIDEO-Private-Call', 'Max-Simul-Call-Nc10'),
        ('p3 2)a)', 'common/MCVIDEO-Group-Call', 'Max-Simul-Call-Nc4'),
        ('p3 2)b)', 'common/MCVIDEO-Group-Call', 'Max-Simul-Trans-Nc5'),
        ('p3 2)c)', 'common/MCVIDEO-Group-Call', 'Prioritized-MCVIDEO-Group'),
        ('p3 2)c)i)', 'common/MCVIDEO-Group-Call/Prioritized-MCVIDEO-Group', 'MCVIDEO-Group-Priority'),
    ],
    'mcdata.ue-config': UE_ROWS
    + [
        ('p3 1)a)', 'common/short-data-service', 'Max-Simul-SDS-Txns-Nc4'),
        ('p3 1)b)', 'common/short-data-service', 'SDS-Presentation-Priority'),
        ('p3 1)b)i)', 'common/short-data-service/SDS-Presentation-Priority', 'MCData-Group-Priority'),
        ('p3 1)b)i)A)', './/SDS-Presentation-Priority/MCData-Group-Priority', 'MCData-Group-ID'),
        ('p3 1)b)i)B)', './/SDS-Presentation-Priority/MCData-Group-Priority', 'group-priority-hierarchy'),
        ('p3 2)a)', 'common/file-distribution', 'Max-Simul-FD-Txns-Nc4'),
        ('p3 2)b)', 'common/file-distribution', 'FD-Presentation-Priority'),
        ('p3 2)b)i)', 'common/file-distribution/FD-Presentation-Priority', 'MCData-Group-Priority'),
        ('p3+2 3)a)', 'common/conversation-management', 'Conversation-Presentation-Priority'),
        ('p3+2 3)a)i)', 'common/conversation-management/Conversation-Presentation-Priority', 'MCData-Group-Priority'),
        ('p3+2+2 4)a)', 'common/transmission-control', 'Max-Simul-Data-Transmissions-Nc4'),
        ('p3+2+2 4)b)', 'common/transmission-control', 'Max-Data-Transmissions-In-Group-Nc5'),
        ('p3+2+2 4)c)', 'common/transmission-control', 'Data-Presentation-Priority'),
        ('p3+2+2 4)c)i)', 'common/transmission-control/Data-Presentation-Priority', 'MCData-Group-Priority'),
        ('p3+2+2+2 5)a)', 'common/reception-control', 'Max-Simul-Data-Reception-Nc4'),
        ('p3+2+2+2 5)b)', 'common/reception-control', 'Max-Data-Receptions-In-Group-Nc5'),
    ],
    'mcs.location-user-config': [('p2 1)', '', '@domain'), ('p2 2)', '', 'mc-service-id')],
}


# ------------------------------------------------------------------------------
def tree_of(text):
    """The document's root with local names only (no namespace), or None when it is not well-formed."""
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return None
    for node in root.iter():
        node.tag = node.tag.rsplit('}', 1)[-1]
    return root


# ------------------------------------------------------------------------------
def present(root, parent, child):
    """None when the document has no such parent, else the number of parents that lack the child (0: all have it)."""
    parents = root.findall(parent) if parent else [root]
    if not parents:
        return None
    if child.startswith('@'):
        return sum(child[1:] not in node.attrib for node in parents)
    return sum(node.find(child) is None for node in parents)


# ------------------------------------------------------------------------------
def show(reply):
    """A reply in one line: status and the XCAP error element, if any."""
    found = re.search(r'<(?:\w+:)?(not-well-formed|schema-validation-error|constraint-failure|uniqueness-failure|no-parent'
                      r'|cannot-insert|cannot-delete|not-xml-frag|not-xml-att-value|not-utf-8)', reply['body'])
    return f"{reply['status']}" + (f' <{found.group(1)}>' if found else '')


class Run:
    """The documents, the two users and the checks of one run."""

    # ------------------------------------------------------------------------------
    def __init__(self, args):
        self.cli = [str(ROOT / '.cache/deps/docker-compose-linux-x86_64'), '-p', args.project, '-f', str(args.compose.resolve())]
        self.artifacts = args.artifacts
        generated = args.compose.resolve().parent / 'generated'
        self.cfg = {role: json.loads((generated / f'{role}.json').read_text()) for role in ('client-a', 'client-b', 'client-c')}
        self.site = json.loads((generated / 'site.json').read_text())
        self.domain = self.site['domain']
        self.cms = self.cfg['client-a']['endpoints']['cms']
        self.out = Verdicts(args.verdicts, args.verdicts.name, args.dut)
        client = re.sub(r'^(cm|gm)s-', r'\1c-', args.verdicts.name)
        client = client if client != args.verdicts.name else client + '-client'
        self.client_out = Verdicts(args.verdicts.with_name(client), client, 'OpenMCX Linux client', 'Client')
        record = self.out.check
        self.out.check = lambda case, step, name, ref, *rest, **more: record(case, step, name, with_role(ref), *rest, **more)
        self.ids = {
            role: {service: cfg[service]['user_id'] for service in SERVICES} for role, cfg in self.cfg.items()
        }

    # ------------------------------------------------------------------------------
    def send(self, requests, role='client-a'):
        """The replies to (method, URL[, content type, body[, further header fields]]) sent as the role's user."""
        jobs = []
        for method, url, *rest in requests:
            kind, body, more = (list(rest) + [None, None, None])[:3]
            jobs.append(dict(method=method, url=url, body=body, headers=({'Content-Type': kind} if kind else {}) | (more or {})))
        return xcap(self.cli, role, jobs)

    # ------------------------------------------------------------------------------
    def status(self, role):
        """The role's status.json, or {}."""
        try:
            return json.loads((self.artifacts / role / 'status.json').read_text())
        except (FileNotFoundError, json.JSONDecodeError):
            return {}

    # ------------------------------------------------------------------------------
    def until(self, condition, timeout=20):
        """The seconds until condition holds, or None after timeout."""
        start = time.monotonic()
        while time.monotonic() < start + timeout:
            if condition():
                return time.monotonic() - start
            time.sleep(0.1)
        return None

    # ------------------------------------------------------------------------------
    def command(self, role, text):
        """Run one client command; its error text, or ''."""
        run = subprocess.run(
            self.cli + ['exec', '-T', role, 'mcx-client', '--config', f'/config/{role}.json', '--command', text],
            capture_output=True, text=True, timeout=20,
        )
        return (run.stderr or run.stdout).strip() or 'failed' if run.returncode else ''

    # ------------------------------------------------------------------------------
    def documents(self):
        """The configuration documents: key, clause of the application usage, URL (client-a's), MIME type, root
        element, namespace, and the URL of client-b's one."""
        out = {}
        for service, (clause, name) in SERVICES.items():
            base = f'{self.cms}/org.3gpp.{service}'
            for role in ('client-a', 'client-b'):
                xui = quote(self.ids[role][service], safe='')
                out.setdefault(f'{service}.user-profile', dict(clause=f'{clause}.3.2', urls={}))['urls'][role] = (
                    f'{base}.user-profile/users/{xui}/{service}-user-profile-1.xml'
                )
                ue = next((user.get('ues') or ['urn:uuid:277e3711-2baa-49d0-afc5-d941ad318056']) for user in self.site['users'] if user[f'{service}_id'] == self.ids[role][service])
                out.setdefault(f'{service}.ue-config', dict(clause=f'{clause}.2.2', urls={}))['urls'][role] = (
                    f'{base}.ue-config/users/{xui}/{quote(ue[0], safe="")}'
                )
            out[f'{service}.service-config'] = dict(clause=f'{clause}.4.2', urls={'client-a': f'{base}.service-config/global/{service_config_name(service)}'})
        xui = quote(self.ids['client-a']['mcptt'], safe='')
        out['mcs.location-user-config'] = dict(clause='7.4.2', urls={'client-a': f'{self.cms}/org.3gpp.mcs.location-user-config/users/{xui}/location-user-config-1.xml'})
        devices = {
            role: next(user['ues'][0] for user in self.site['users'] if user['mcptt_id'] == self.ids[role]['mcptt'])
            for role in ('client-a', 'client-b')
        }
        out['mcptt.ue-init-config'] = dict(
            clause='7.2.2',
            urls={role: f'{self.cms}/org.3gpp.mcptt.ue-init-config/users/{quote("sip:" + ue, safe="")}/{quote(ue, safe="")}'
                  for role, ue in devices.items()},
        )
        for key, doc in out.items():
            doc['mime'] = f'application/vnd.3gpp.{key.replace(".", "-", 1)}+xml'
        return out

    # ------------------------------------------------------------------------------
    def retrieval(self):
        """CMS.1 and CMS.2: GET of each document; the documents served are kept in self.docs."""
        self.docs = self.documents()
        replies = self.send([('GET', doc['urls']['client-a']) for doc in self.docs.values()])
        for (key, doc), reply in zip(self.docs.items(), replies):
            check = lambda name, ref, *rest, step=key, **more: self.out.check('CMS.1', step, name, ref, *rest, **more)
            clause = TS + doc['clause']
            doc['reply'] = reply if reply['status'] == 200 else None
            extra = f'; {TS}{key_owner(doc["clause"])}' if key.endswith(UE_DOCUMENTS) else ''
            # A document that is not served says nothing about GET itself (6.3.3.3).
            general = f'{TS}6.3.3.3 p1; ' if doc['reply'] else ''
            check(f'{key}: GET of the document', f'{general}{clause}.2 p1{extra}', reply['status'] == 200, 200, show(reply))
            if not doc['reply']:
                continue
            root = tree_of(reply['body'])
            space = re.match(r'\{([^}]*)\}', ET.fromstring(reply['body']).tag)
            check(f'{key}: Content-Type', f'{clause}.5 p1', reply['headers'].get('content-type', '').split(';')[0] == doc['mime'], doc['mime'], reply['headers'].get('content-type'))
            want = self.namespace(key)
            got = space and space.group(1)
            # 8.2.2.4 says urn:3gpp:ns:mcpttUEConfig:1.0 and the schema of 8.2.2.3 urn:3gpp:mcptt:mcpttUEConfig:1.0; the
            # MCVideo and MCData clauses likewise.
            service = key.split('.', 1)[0]
            other = key.endswith('.ue-config') and got == f'urn:3gpp:{service}:{service}UEConfig:1.0'
            note = f'the namespace of the schema of {doc["clause"]}.3, which differs from {doc["clause"]}.4 (spec defect)' if other else ''
            check(f'{key}: default document namespace', f'{clause}.4 p1', 'unchecked' if other else got == want, want, got, note=note)
            etag = reply['headers'].get('etag', '')
            again = self.send([('GET', doc['urls']['client-a'], None, None, {'If-None-Match': etag})])[0]
            check(f'{key}: entity tag, conditional GET', f'{TS}6.3.3.3 p1', bool(etag) and again['status'] == 304, 'ETag; 304', f'{bool(etag)}; {again["status"]}')
            for item, parent, child in STRUCTURE.get(key, []):
                lacking = present(root, parent, child)
                what = f'<{parent.lstrip("./") or root.tag}> contains {child}'
                result = 'na' if lacking is None else lacking == 0
                if result != 'na':
                    self.out.check('CMS.2', key, f'{key}: {what}', f'{clause}.1 {item}', result, 'present', 'present' if lacking == 0 else f'missing in {lacking}')
            if key.endswith(UE_DOCUMENTS):
                name = reply['body'].find(doc['urls']['client-a'].rsplit('/', 1)[-1].replace('%3A', ':')) >= 0
                check(f'{key}: the UE ID of the document name is in <UE-id>', f'{TS}{key_owner(doc["clause"])} p1' if doc['clause'] != '7.2.2' else 'req 24.484:7.2.1.1/p2#2', name, 'the UE ID', name)

        # Names of the service configuration documents (8.4.2.8, 9.4.2.8, 10.4.2.8).
        for service, (clause, _) in SERVICES.items():
            name = service_config_name(service)
            reply = self.send([('GET', f'{self.cms}/org.3gpp.{service}.service-config/global/{name}')])[0]
            self.out.check('CMS.1', 'document names', f'{service}: the service configuration document is {name}', f'{TS}{clause}.4.2.8 p1', reply['status'] == 200, 200, show(reply))
            name = f'{service}-user-profile-1.xml'
            served = self.docs[f'{service}.user-profile']['reply']
            self.out.check('CMS.1', 'document names', f'{service}: the user profile document is {name}', f'{TS}{clause}.3.2.8 p1', bool(served), 200, served and 200)
        self.out.check('CMS.1', 'document names', 'the location document is location-user-config-<index>.xml', f'{TS}7.4.2.8 p1', bool(self.docs['mcs.location-user-config']['reply']), 200, show(self.docs['mcs.location-user-config']['reply'] or dict(status='none', body='')))
        self.access()

    # ------------------------------------------------------------------------------
    @staticmethod
    def namespace(key):
        """The default document namespace of clause x.2.4."""
        service, kind = key.split('.', 1)
        return {
            'mcptt.user-profile': 'urn:3gpp:mcptt:user-profile:1.0',
            'mcvideo.user-profile': 'urn:3gpp:ns:mcvideo:user-profile:1.0',
            'mcdata.user-profile': 'urn:3gpp:ns:mcdata:user-profile:1.0',
            f'{service}.ue-config': f'urn:3gpp:ns:{service}UEConfig:1.0',
            'mcs.location-user-config': 'urn:3gpp:mcs:location-user-config:1.0',
            'mcptt.ue-init-config': 'urn:3gpp:mcptt:mcpttUEinitConfig:1.0',
        }.get(key, f'urn:3gpp:ns:{service}ServiceConfig:1.0' if kind == 'service-config' else '')

    # ------------------------------------------------------------------------------
    def access(self):
        """CMS.1: the identity of the sender and the access rules (6.2.4.1, x.2.11)."""
        profile = self.docs['mcptt.user-profile']['urls']['client-a']
        for label, token, want in (('no access token', False, 403), ('an invalid access token', 'a.b.c', 401)):
            reply = xcap(self.cli, 'client-a', [dict(method='GET', url=profile, token=token)])[0]
            self.out.check('CMS.1', 'access', f'GET with {label}', f'{TS}6.2.4.1 p1', reply['status'] == want, want, show(reply))
        for key, doc in self.docs.items():
            if not doc['reply']:
                continue
            clause, body = TS + doc['clause'], doc['reply']['body']
            shared = key.endswith('service-config')
            read, write = self.send([('GET', doc['urls']['client-a']), ('PUT', doc['urls']['client-a'], doc['mime'], body)], 'client-c')
            refs = f'{clause}.11 p1; {TS}6.2.4.1 p3'
            want = 200 if shared else 403
            self.out.check('CMS.1', 'access', f'{key}: an ordinary user reads {"the global document" if shared else "the document of another user"}', refs, read['status'] == want, want, show(read))
            self.out.check('CMS.1', 'access', f'{key}: an ordinary user cannot replace it', refs, write['status'] in (403, 405), 403, show(write))
        body = self.docs['mcs.location-user-config']
        self.out.check('CMS.1', 'access', 'the user of a location document reads it', f'{TS}7.4.2.11 p2', bool(body['reply']), 200, body['reply'] and 200)

    # ------------------------------------------------------------------------------
    def put_back(self, key, role='client-a'):
        """Put the document served at the start back."""
        doc = self.docs[key]
        return self.send([('PUT', doc['urls'][role], doc['mime'], doc['originals'][role])])[0]

    # ------------------------------------------------------------------------------
    def operations(self):
        """CMS.3 and CMS.4: the operations of 6.3.2 and 6.3.4 to 6.3.12 on each document served."""
        for key, doc in self.docs.items():
            if not doc['reply']:
                for ref in ('6.3.2.3 p1', '6.3.4.3 p1', '6.3.5.3 p1'):
                    self.out.check('CMS.3', key, f'{key}: not served', TS + ref, 'unchecked', '', '', 'the CMS does not serve this document (CMS.1)')
                continue
            role = 'client-b' if 'client-b' in doc['urls'] else 'client-a'
            url, mime = doc['urls'][role], doc['mime']
            body = self.send([('GET', url)])[0]['body']
            doc['originals'] = {role: body}
            check = lambda name, ref, want, reply, case='CMS.3', good=None, note='': self.out.check(
                case, key, f'{key}: {name}', TS + ref, reply['status'] in want if good is None else good,
                '/'.join(map(str, want)), show(reply), note)
            same = self.send([('PUT', url, mime, body)])[0]
            writable = check('PUT replaces the document', '6.3.4.3 p1', (200, 201), same)
            if writable:
                stale, kind, broken, unknown = self.send([
                    ('PUT', url, mime, body, {'If-Match': '"stale"'}), ('PUT', url, 'text/xml', body),
                    ('PUT', url, mime, body[: len(body) // 2]),
                    ('PUT', url, mime, re.sub(r'(<[\w:-]+[^>]*>)(<)', r'\1<undefined-element/>\2', body.split('?>', 1)[-1], count=1)),
                ])
                check('PUT with a stale If-Match', '6.3.4.3 p1', (412,), stale)
                check('PUT with another media type', '6.3.4.3 p1', (415,), kind)
                check('PUT of a body that is not well-formed', '6.3.4.3 p1', (409,), broken, good='not-well-formed' in broken['body'])
                schema = {'8.4.2': 'p2'}.get(doc['clause'], 'p1' if doc['clause'].endswith('.3.2') else 'p3')
                check('PUT of a document outside the schema', f'{doc["clause"]}.6 {schema}', (409,), unknown, good=unknown['status'] == 409 and 'schema-validation-error' in unknown['body'])
            # A further document of the same application usage (6.3.2): another profile index.
            if 'user-profile' in key:
                more = url.replace('-profile-1.xml', '-profile-2.xml')
                second = body.replace('user-profile-index="1"', 'user-profile-index="2"').replace('-profile-1.xml<', '-profile-2.xml<')
                made = self.send([('PUT', more, mime, second)])[0]
                check('PUT creates a second profile document of the user', '6.3.2.3 p1', (201, 200), made)
                if made['status'] in (200, 201):
                    self.send([('DELETE', more)])
            self.nodes(key, doc, url, mime, body, check)
            gone = self.send([('DELETE', url)])[0]
            check('DELETE of the document', '6.3.5.3 p1', (200,), gone)
            # The CMS generates a UE configuration (8.2.1A) and a service configuration again; the others are gone.
            again = not key.endswith((*UE_DOCUMENTS, 'service-config'))
            if gone['status'] == 200:
                after = self.send([('GET', url)])[0]
                check('GET after the DELETE: ' + ('no document' if again else 'the generated document'), '6.3.5.3 p1', (404,) if again else (200,), after)
            if writable:
                back = self.put_back(key, role)
                if again and gone['status'] == 200:
                    check('PUT creates the document', '6.3.2.3 p1', (201,), back)
                else:
                    check('the original document is back', '6.3.4.3 p1', (200, 201), back)

    # ------------------------------------------------------------------------------
    def nodes(self, key, doc, url, mime, body, check):
        """CMS.4: one element, one attribute and the namespace bindings of the document."""
        root = tree_of(body)
        element = next(node.tag for node in root if len(node) or node.text)
        attribute = next((name for name in root.attrib if ':' not in name and '}' not in name), None)
        at, path = url + '/~~/', quote(root.tag)
        holder = path
        if attribute is None:
            holder, attribute = f'{path}/{quote(element)}', next(iter(root.find(element).attrib))
        text = re.search(rf'<{re.escape(element)}[ >].*?</{re.escape(element)}>', body, re.S)
        space = re.match(r'\{([^}]*)\}', ET.fromstring(body).tag).group(1)  # the document's (see retrieval)
        xml = text.group(0).replace(f'<{element}', f'<{element} xmlns="{space}"', 1) if text else f'<{element}/>'
        value = (root if holder == path else root.find(element)).attrib[attribute]
        # A node selector selects one element (RFC 4825 section 6.3): the first of several.
        several = quote('[1]') if len(root.findall(element)) > 1 else ''
        node, attr = f'{at}{path}/{quote(element)}{several}', f'{at}{holder}/@{attribute}'
        for name, ref, want, request, kind in (
            (f'GET of the element <{element}>', '6.3.8.3 p1', (200,), ('GET', node), 'application/xcap-el+xml'),
            (f'GET of the attribute {attribute}', '6.3.11.3 p1', (200,), ('GET', attr), 'application/xcap-att+xml'),
            ('GET of the namespace bindings', '6.3.12.3 p1', (200,), ('GET', f'{at}{path}/namespace::*'), 'application/xcap-ns+xml'),
            (f'PUT of the element <{element}>', '6.3.6.3 p1', (200, 201), ('PUT', node, 'application/xcap-el+xml', xml), None),
            (f'PUT of the attribute {attribute}', '6.3.9.3 p1', (200, 201), ('PUT', attr, 'application/xcap-att+xml', value), None),
        ):
            reply = self.send([request])[0]
            good = reply['status'] in want and (kind is None or reply['headers'].get('content-type', '').split(';')[0] == kind)
            check(name, ref, want, reply, case='CMS.4', good=good)
        # Deletion of an element the document can do without: 409 is right for the others (RFC 4825 section 8.4).
        optional, reply, after = None, None, None
        for optional in self.single_elements(body):
            target = at + optional
            reply = self.send([('DELETE', target)])[0]
            if reply['status'] != 409:
                after = self.send([('GET', target)])[0]
                break
        if reply:
            good = reply['status'] == 200 and after and after['status'] == 404
            check(f'DELETE of the element {unquote(optional.split("?")[0])}', '6.3.7.3 p1', (200,), reply, case='CMS.4', good=good)
        reply = self.send([('DELETE', attr)])[0]
        check(f'DELETE of the attribute {attribute}', '6.3.10.3 p1', (200, 409), reply, case='CMS.4', note='a mandatory attribute: 409 is right (RFC 4825 section 8.2.5)')

    # ------------------------------------------------------------------------------
    @staticmethod
    def single_elements(body):
        """The node selectors, with the query that binds their prefixes, of the elements whose path selects one."""
        root = ET.fromstring(body)
        own, prefixes, selectors = root.tag.split('}')[0] + '}', {}, []

        def step(tag):
            space, name = tag[1:].split('}')
            return name if tag.startswith(own) else f'{prefixes.setdefault(space, f"p{len(prefixes)}")}:{name}'

        def walk(node, path):
            for child in node:
                if len(node.findall(child.tag)) == 1:
                    selectors.append(f'{path}/{step(child.tag)}')
                    walk(child, selectors[-1])

        walk(root, step(root.tag))
        query = ''.join(f'xmlns({prefix}={space})' for space, prefix in prefixes.items())
        return [quote(selector) + (f'?{quote(query)}' if query else '') for selector in selectors]

    # ------------------------------------------------------------------------------
    def own_aliases(self):
        """CMS.4: the user of a profile, no administrator, changes its <alias-entry> elements (x.3.2.11 1)) and nothing else."""
        for service, (clause, _) in SERVICES.items():
            key, root = f'{service}.user-profile', f'{service}-user-profile'
            url = self.docs[key]['urls'].get('client-b')
            entry = f'{url}/~~/{root}/Common/UserAlias/alias-entry' + quote('[@index="9"]')
            kind = 'application/xcap-el+xml'
            made, changed, read, gone, other = self.send(
                [
                    ('PUT', entry, kind, '<alias-entry index="9">Falcon</alias-entry>'),
                    ('PUT', entry, kind, '<alias-entry index="9">Night Falcon</alias-entry>'),
                    ('GET', entry),
                    ('DELETE', entry),
                    ('PUT', f'{url}/~~/{root}/ProfileName', kind, '<ProfileName>other</ProfileName>'),
                ],
                role='client-b',
            )
            good = (made['status'], changed['status'], gone['status']) == (201, 200, 200) and '>Night Falcon<' in read['body']
            got = '; '.join(show(reply) for reply in (made, changed, read, gone))
            self.out.check('CMS.4', key, f'{key}: the user creates, changes and deletes its own <alias-entry>', f'{TS}{clause}.3.2.11 p1 1)', good, '201; 200; 200; 200', got)
            self.out.check('CMS.4', key, f'{key}: the user changes no other element', f'{TS}{clause}.3.2.11 p1', other['status'] == 403, 403, show(other))

    # ------------------------------------------------------------------------------
    def client_nodes(self):
        """CMC.1: the Linux client (client-a) fetches an element and an attribute of its configuration documents."""
        for word, key in (('profile', 'mcptt.user-profile'), ('mcvideo-profile', 'mcvideo.user-profile'), ('mcdata-profile', 'mcdata.user-profile'),
                          ('ue-config', 'mcptt.ue-config'), ('service-config', 'mcptt.service-config')):
            body = self.send([('GET', self.docs[key]['urls']['client-a'])])[0]['body']
            root = tree_of(body)
            element = next(node.tag for node in root if len(node) or node.text)
            holder, attributes = root.tag, [name for name in root.attrib if ':' not in name and '}' not in name]
            if not attributes:
                holder, attributes = f'{root.tag}/{element}', list(root.find(element).attrib)
            value = (root if holder == root.tag else root.find(element)).attrib[attributes[0]]
            for kind, selector, clause, want in (('element', f'{root.tag}/{element}', '6.3.8.2.2', f'<{element}'),
                                                 ('attribute', f'{holder}/@{attributes[0]}', '6.3.11.2.2', value)):
                error = self.command('client-a', f'config-fetch {word} {selector}')
                got = lambda: (self.status('client-a').get('configuration_nodes') or {}).get(f'{word} {selector}') or {}
                self.until(lambda: got().get('status'), 10)
                found, last = got(), self.status('client-a').get('xcap_last') or {}
                good = not error and found.get('status') == 200 and found.get('kind') == kind and want in found.get('value', '')
                url = last.get('url', '')
                good = good and last.get('method') == 'GET' and url.startswith(self.docs[key]['urls']['client-a'].split('/users/')[0].split('/global/')[0]) and '/~~/' in url
                self.client_out.check('CMC.1', word, f'the client fetches the {kind} {selector} of its {key}', f'{TS}{clause} p1', good,
                               f'a GET of the node, {want[:40]}', f'{last.get("method")} {url}: {found or error}'[:400])

    # ------------------------------------------------------------------------------
    def refused(self, case, key, name, ref, body, url=None, error='constraint-failure', role='client-a', note=''):
        """A PUT the CMS has to refuse with 409 and the error element; an accepted one is undone."""
        doc = self.docs[key]
        reply = self.send([('PUT', url or doc['urls'][role], doc['mime'], body)])[0]
        good = reply['status'] == 409 and error in reply['body']
        result = 'pass' if good else 'fail'
        if not good and reply['status'] == 409 and 'schema-validation-error' in reply['body']:
            # RFC 4825 section 8.2.5 has the schema checked first: a value the schema already excludes.
            result, note = 'remark', 'refused by the schema check (RFC 4825 8.2.5) before this rule'
        self.out.check(case, key, f'{key}: {name}', f'{TS}{ref}', result, f'409 <{error}>', show(reply), note)
        if reply['status'] in (200, 201):
            self.put_back(key, role)

    # ------------------------------------------------------------------------------
    def wrong_auid(self, case, key, ref):
        """A request whose AUID is not the one of the application usage (x.2.6, first rule)."""
        url = self.docs[key]['urls']['client-a'].replace('/org.3gpp.', '/org.3gpp.other-')
        reply = self.send([('GET', url)])[0]
        self.out.check(case, key, f'{key}: another AUID', f'{TS}{ref}', reply['status'] == 409 and 'constraint-failure' in reply['body'], '409 <constraint-failure>', show(reply))

    # ------------------------------------------------------------------------------
    def profiles(self):
        """CMS.5: clauses 8.3.2.6, 9.3.2.6 and 10.3.2.6."""
        rows = {'mcptt': dict(prio='p4', call='p6', group='p7', info='p8', pre='p9'), 'mcvideo': dict(prio='p4', info='p5', pre='p6'),
                'mcdata': dict(prio='p4', group='p5', layer='p6', info='p7', pre='p8')}
        self.wrong_auid('CMS.5', 'mcs.location-user-config', '7.4.2.6 p1')
        for service, (clause, name) in SERVICES.items():
            key, ref = f'{service}.user-profile', f'{clause}.3.2.6'
            doc, items = self.docs[key], rows[service]
            body = doc['reply'] and doc.get('originals', {}).get('client-b')
            cases = []
            if body:
                mine, other = (f'XUI-URI="{self.ids[role][service]}"' for role in ('client-b', 'client-a'))
                cases.append(('the XUI-URI of another user', 'p2', body.replace(mine, other)))
                prio = '<RelativePresentationPriority>300</RelativePresentationPriority>'
                if service == 'mcptt':
                    entry = re.search(r'<MCPTTGroupInfo><entry[^>]*>.*?</entry>', body).group(0)
                    cases.append(('<RelativePresentationPriority> 300', items['prio'], body.replace(entry, entry.replace('</entry>', f'<anyExt>{prio}</anyExt></entry>'))))
                    cases.append(('<Priority> 300', items['call'], re.sub(r'<Priority>\d+</Priority>', '<Priority>300</Priority>', body, count=1)))
                    cases.append(('<DiscoveryGroupID> of 2 octets', items['group'], re.sub(r'(<ProSeUserID-entry>)(<User-Info-ID>)', r'\1<DiscoveryGroupID>0000</DiscoveryGroupID>\2', body, count=1)))
                elif service == 'mcvideo':
                    cases.append(('<RelativePresentationPriority> 300', items['prio'], body.replace('</MCVideo-Group-ID></MCVideoGroupInfo>', f'</MCVideo-Group-ID>{prio}</MCVideoGroupInfo>', 1)))
                else:
                    cases.append(('<RelativePresentationPriority> 300', items['prio'], re.sub(r'<RelativePresentationPriority>\d+</RelativePresentationPriority>', prio, body, count=1)))
                    cases.append(('<DiscoveryGroupID> of 2 octets', items['group'], re.sub(r'(<ProSeUserID-entry[^>]*>)(<User-Info-ID)', r'\1<DiscoveryGroupID>0000</DiscoveryGroupID>\2', body, count=1)))
                cases.append(('<User-Info-ID> of 2 octets', items['info'], re.sub(r'(<User-Info-ID[^>]*>)\w+(</User-Info-ID>)', r'\g<1>0000\2', body, count=1)))
            for label, item, changed in cases:
                if changed == body:
                    self.out.check('CMS.5', key, f'{key}: {label}', f'{TS}{ref} {item}', 'unchecked', '', '', 'the document served has no such element to change')
                else:
                    self.refused('CMS.5', key, label, f'{ref} {item}', changed, role='client-b')
            if body:
                wrong = doc['urls']['client-b'].replace('-user-profile-1.xml', '-profile.xml')
                self.refused('CMS.5', key, 'a document name outside the naming convention', f'{ref} p3', body, url=wrong, role='client-b')
            if body:
                self.preselected(key, doc, body, f'{TS}{ref} {items["pre"]}')

    # ------------------------------------------------------------------------------
    def preselected(self, key, doc, body, ref):
        """CMS.5: only one profile document of a user has the <Pre-selected-indication> element."""
        mark = '<Pre-selected-indication/>'
        first = doc['urls']['client-b']
        urls = {index: first.replace('-profile-1.xml', f'-profile-{index}.xml') for index in (1, 2, 3)}

        def marked(index, mine):
            text = mine.replace('user-profile-index="1"', f'user-profile-index="{index}"', 1)
            return re.sub(r'(<Status>[^<]*</Status>)', lambda m: m.group(1) + mark, text, count=1)
        one, two, again, clash, served = self.send([
            ('PUT', urls[2], doc['mime'], marked(2, body)), ('PUT', urls[3], doc['mime'], marked(3, body)), ('PUT', urls[2], doc['mime'], marked(2, body)),
            ('PUT', urls[1], doc['mime'], marked(1, body)), ('GET', urls[1])])
        phrase = 'Pre-selected User Profile Indication already exists in:'
        self.out.check('CMS.5', key, f'{key}: a second profile with the <Pre-selected-indication>', ref, one['status'] == 201, '201', show(one))
        for label, reply in (('a third profile with it too', two), ('the first profile with it too', clash)):
            self.out.check('CMS.5', key, f'{key}: {label}', ref, reply['status'] == 409 and 'constraint-failure' in reply['body'] and phrase in reply['body'],
                           f'409 <constraint-failure> "{phrase} ..."', show(reply))
        self.out.check('CMS.5', key, f'{key}: the profile that has it is replaced', ref, again['status'] == 200, '200', show(again))
        self.out.check('CMS.5', key, f'{key}: the first profile is without it', ref, served['status'] == 200 and 'Pre-selected-indication' not in served['body'], 'no element', show(served))
        gone = self.send([('DELETE', urls[2])])[0]
        self.out.check('CMS.5', key, f'{key}: the second profile is deleted', TS + '6.3.5.3 p1', gone['status'] == 200, '200', show(gone))

    # ------------------------------------------------------------------------------
    def service_configs(self):
        """CMS.6: clauses 8.4.2.6, 9.4.2.6 and 10.4.2.6."""
        refs = {  # rule: paragraph per service
            'auid': ('p1', 'p1', 'p1'), 'params': ('p5', 'p6', 'p6'), 'empty': ('p6', 'p7', 'p7'), 'choice': ('p8', 'p9', 'p9'),
            'domain': ('p9', 'p10', 'p10'), 'unknown': ('p10', 'p11', 'p11'), 'alias': ('p12', 'p13', None), 'levels': ('p15', 'p16', None),
            'pqi': ('p19', 'p18', 'p23'), 'prose': ('p17', 'p17', 'p22'), 'ens': ('p20', 'p19', 'p24'), 'elevel': ('p21', 'p20', 'p25'), 'ins': ('p22', 'p21', 'p26'),
            'ilevel': ('p23', 'p22', 'p27'), 'nns': ('p24', 'p23', 'p28'), 'nlevel': ('p25', 'p24', None), 'form': ('p28', 'p33', 'p14'),
            'value': ('p29', 'p34', 'p15'), 'twice': ('p35', 'p30', 'p34'), 'files': (None, None, 'p20'),
            'form2': (None, 'p39', 'p37'), 'value2': (None, None, 'p38'), 'timer': (None, 'p36', None),
        }
        for index, (service, (clause, name)) in enumerate(SERVICES.items()):
            key, ref = f'{service}.service-config', f'{clause}.4.2.6'
            doc = self.docs[key]
            body = doc['originals']['client-a']
            start, params = re.match(r'(.*?<service-configuration-info[^>]*>)(.*)</service-configuration-info>', body, re.S).groups()
            end = '</service-configuration-info>'
            on = re.search(r'<on-network>.*</on-network>', params, re.S).group(0)
            opened = re.match(r'<service-configuration-params[^>]*>', params).group(0)
            closed = '</service-configuration-params>'

            def priority(kind, namespace=None, level=None):
                """The document with the resource priority of one kind changed."""
                pattern = rf'(<{kind}-resource-priority><resource-priority-namespace>)([^<]*)(</resource-priority-namespace><resource-priority-priority>)([^<]*)'
                return re.sub(pattern, lambda m: m.group(1) + (namespace or m.group(2)) + m.group(3) + (level or m.group(4)), body, count=1)

            common = lambda inner: body.replace('<on-network>', f'<common>{inner}</common><on-network>', 1)
            pqi = f'<off-network><default-pqi><{"mcdata-one-to-one-call" if service == "mcdata" else service + "-private-call"}-signalling>99</{"mcdata-one-to-one-call" if service == "mcdata" else service + "-private-call"}-signalling></default-pqi></off-network>'
            prose = pqi.replace('default-pqi', 'default-prose-per-packet-priority').replace('>99<', '>9<')
            wait = '<tx-and-rx-control><time-temp-data-waiting>{}</time-temp-data-waiting></tx-and-rx-control>'
            hang = lambda value: body.replace('</max-no-participants>', f'</max-no-participants><hang-time>{value}</hang-time>', 1)

            def duration(value):
                """The document with one duration of the value."""
                if service == 'mcdata':
                    return common(wait.format(value))
                return body.replace('PT30S', value, 1) if service == 'mcptt' else hang(value)

            timers = ''.join(
                f'<{name}>{"PT3S" if kind == "xs:duration" else 300 if name.startswith("T100") else 3}</{name}>'
                for name, kind in re.findall(r'<xs:element name="([^"]+)" type="(xs:duration|xs:unsignedByte)"/>', R14)
            )
            timers = f'<tc-timers-counters-R14>{timers}</tc-timers-counters-R14>'
            cases = {
                'params': ('no <service-configuration-params>', start + end),
                'empty': ('neither <common>, <on-network> nor <off-network>', start + opened + closed + end),
                'choice': ('two <on-network> elements', body.replace(on, on + on)),
                'twice': ('a duplicate element', re.sub(r'(<normal-resource-priority>.*?</normal-resource-priority>)', r'\1\1', body, count=1)),
                'domain': ('a domain that is not a domain name', body.replace(f'domain="{self.domain}"', 'domain="not..a-domain-"')),
                'unknown': ('an unknown domain', body.replace(f'domain="{self.domain}"', 'domain="unknown.example"')),
                'alias': ('<min-length-alias> 300', common('<min-length-alias>300</min-length-alias>')),
                'levels': ('<num-levels-group-hierarchy> 60000', common('<broadcast-group><num-levels-group-hierarchy>60000</num-levels-group-hierarchy></broadcast-group>')),
                'pqi': ('a <default-pqi> of 99', body.replace(on, on + pqi)),
                'prose': ('a <default-prose-per-packet-priority> of 9', body.replace(on, on + prose)),
                'ens': ('an emergency namespace that is none of RFC 8101', priority('emergency', namespace='dsn')),
                'ins': ('an imminent peril namespace that is none of RFC 8101', priority('imminent-peril', namespace='dsn')),
                'nns': ('a normal namespace that is none of RFC 8101', priority('normal', namespace='dsn')),
                'elevel': ('an emergency priority below the imminent peril one', priority('emergency', level='1')),
                'ilevel': ('an imminent peril priority below the normal one', priority('normal', level='12')),
                'nlevel': ('a normal priority level of 99', priority('normal', level='99')),
                'form': ('a duration that is not PT<n>S', duration('P1M')),
                'value': ('a negative duration', duration('-PT30S')),
                'form2': ('a <private-call-hang-timer> that is not PT<n>S', body.replace('<anyExt>', '<anyExt>' + timers.replace('>300<', '>3<').replace('PT3S', 'P1M', 1), 1)) if service == 'mcvideo' else ('a <hang-time> that is not PT<n>S', hang('P1M')),
                'value2': ('a negative <hang-time>', hang('-PT30S')),
                'timer': ('a <T100-transmission-request> of 300', body.replace('<anyExt>', f'<anyExt>{timers}', 1)),
                'files': ('no <default-file-availability>', re.sub(r'<default-file-availability>.*?</default-file-availability>', '', body)),
            }
            self.wrong_auid('CMS.6', key, f'{ref} p1')
            if service != 'mcptt':
                xui = quote(self.ids['client-a'][service], safe='')
                reply = self.send([('GET', doc['urls']['client-a'].replace('/global/', f'/users/{xui}/'))])[0]
                self.out.check('CMS.6', key, f'{key}: another XUI', f'{TS}{ref} p2', reply['status'] == 409 and 'constraint-failure' in reply['body'], '409 <constraint-failure>', show(reply))
            for rule, (label, changed) in cases.items():
                item = refs[rule][index]
                if item and rule == 'levels':
                    self.out.check('CMS.6', key, f'{key}: {label}', f'{TS}{ref} {item}', 'unchecked', '', '', 'the text says "semantically valid" and gives no range')
                    continue
                if item and changed != body:
                    note = 'the text limits the value and does not name the answer' if rule in ('ens', 'ins', 'nns', 'elevel', 'ilevel', 'nlevel') else ''
                    self.refused('CMS.6', key, label, f'{ref} {item}', changed, note=note)
                elif item:
                    self.out.check('CMS.6', key, f'{key}: {label}', f'{TS}{ref} {item}', 'unchecked', '', '', 'the document served has no such element to change')
            choices = 'p7' if service == 'mcptt' else 'p8'
            offnet = '<off-network/>'
            files = '<common/>'
            for number, parts in enumerate(((files,), (files, on), (files, offnet), (on,), (offnet,), (on, offnet), (files, on, offnet)), 1):
                if offnet in parts:
                    continue  # off-network is outside the scope
                reply = self.send([('PUT', doc['urls']['client-a'], doc['mime'], start + opened + ''.join(parts) + closed + end)])[0]
                self.out.check('CMS.6', key, f'{key}: the form {number}) is accepted', f'{TS}{ref} {choices} {number})', reply['status'] in (200, 201), 200, show(reply))
                self.put_back(key)

    # ------------------------------------------------------------------------------
    def ue_configs(self):
        """CMS.7: the rules of the UE initial configuration and the UE configuration documents."""
        last = {'7.2.2.6': 40, '8.2.2.6': 19, '9.2.2.6': 19, '10.2.2.6': 17}
        for key, clause in (('mcptt.ue-init-config', '7.2.2'), ('mcptt.ue-config', '8.2.2'), ('mcvideo.ue-config', '9.2.2'), ('mcdata.ue-config', '10.2.2')):
            doc = self.docs[key]
            self.wrong_auid('CMS.7', key, f'{clause}.6 p1')
            body = doc['reply']['body'] if doc['reply'] else f'<{key.replace(".", "-")}/>'
            reply = self.send([('PUT', doc['urls']['client-a'], doc['mime'], body)])[0]
            if reply['status'] in (404, 405, 501):
                self.out.check('CMS.7', key, f'{key}: PUT of the document', f'{TS}6.3.4.3 p1', False, '200/201', show(reply))
                for number in range(2, last[f'{clause}.6'] + 1):
                    self.out.check('CMS.7', key, f'{key}: rule of paragraph {number}', f'{TS}{clause}.6 p{number}', 'unchecked', '', '', 'the CMS takes no PUT of this document')
            elif key == 'mcptt.ue-init-config':
                self.put_back(key) if 'client-a' in doc.get('originals', {}) else self.send([('DELETE', doc['urls']['client-a'])])
                self.initial_rules(key, doc['originals']['client-b'])
                self.put_back(key, 'client-b')
            elif key == 'mcptt.ue-config':
                self.mcptt_ue_rules(key, doc['originals']['client-b'])
                self.put_back(key, 'client-b')
            else:
                self.put_back(key) if 'client-a' in doc.get('originals', {}) else self.send([('DELETE', doc['urls']['client-a'])])
                self.service_ue_rules(key, doc['originals']['client-b'])
                self.put_back(key, 'client-b')

    # ------------------------------------------------------------------------------
    def initial_rules(self, key, body):
        """CMS.7: the paragraphs of clause 7.2.2.6 with one changed value each, and the optional parts of 7.2.2.1."""
        ref, url, mime = '7.2.2.6', self.docs[key]['urls']['client-b'], self.docs[key]['mime']
        value = lambda name, new: re.sub(rf'<{name}>[^<]*</{name}>', f'<{name}>{new}</{name}>', body, count=1)
        swap = lambda old, new: re.sub(old, lambda _: new, body, count=1, flags=re.S)
        ident = lambda inner: swap(r'<mcptt-UE-id>.*?</mcptt-UE-id>', f'<mcptt-UE-id>{inner}</mcptt-UE-id>')
        imei = lambda inner: ident(f'<IMEI-range>{inner}</IMEI-range>')
        profile = lambda user, index: swap(r'<Default-user-profile[^>]*>', f'<Default-user-profile User-ID="{user}" user-profile-index="{index}">')
        mutual = lambda parts: swap('<mutual-authentication>false</mutual-authentication>', f'<mutual-authentication>true</mutual-authentication>{parts}')
        details = lambda service, name, new: swap(
            rf'(?<=<{service}-Service-Details>).*?(?=</{service}-Service-Details>)',
            re.sub(rf'<{name}>[^<]*<', f'<{name}>{new}<', re.search(rf'<{service}-Service-Details>(.*?)</{service}-Service-Details>', body, re.S).group(1)))
        service = re.search(r'<service>.*?</service>', body, re.S).group(0)
        vplmn = lambda plmn: swap('</service>', f'</service><VPLMN PLMN="{plmn}">{service}</VPLMN>')
        slice_ = lambda snssai: swap('</HPLMN>', f'<anyExt><SNSSAI SNSSAI="{snssai}"/></anyExt></HPLMN>')
        network = lambda dnn: swap('<MCPTT-Service-Details>', f'<DN-Info DNN="{dnn}"/><MCPTT-Service-Details>')
        on = re.search(r'<on-network>.*</on-network>', body, re.S).group(0)
        tac = '<TAC>12345678</TAC>'
        user = self.ids['client-b']['mcptt']
        bad = 'not a uri'
        cases = [
            ('p2', 'an XUI that is not the one of the UE', body, url.replace('/users/sip%3A', '/users/sip%3Aother')),
            ('p6; {}p5', 'neither <on-network> nor <off-network>', body.replace(on, ''), None),
            ('p6', 'two <on-network>', body.replace(on, on + on), None),
            ('p7', 'a domain that is not a domain name', body.replace(f'domain="{self.domain}"', 'domain="not..a-domain-"'), None),
            ('p8', 'an unknown domain', body.replace(f'domain="{self.domain}"', 'domain="unknown.example"'), None),
            ('p9', 'an <Instance-ID-URN> that is no instance ID', ident('<Instance-ID-URN>urn:gsma:imei:12</Instance-ID-URN>'), None),
            ('p10', 'a <TAC> of 7 digits', imei('<TAC>1234567</TAC>'), None),
            ('p11', 'an <SNR> of 5 digits', imei(f'{tac}<SNR>12345</SNR>'), None),
            ('p12', 'a <Low-SNR> of 5 digits', imei(f'{tac}<SNR-range><Low-SNR>12345</Low-SNR><High-SNR>123456</High-SNR></SNR-range>'), None),
            ('p12', 'a <High-SNR> of 5 digits', imei(f'{tac}<SNR-range><Low-SNR>123456</Low-SNR><High-SNR>12345</High-SNR></SNR-range>'), None),
            ('p13', 'a "User-ID" that is no URI', profile(bad, 1), None),
            ('p14', 'a "User-ID" of nobody', profile('sip:nobody@unknown.example', 1), None),
            ('p15', 'a "user-profile-index" without a user profile', profile(user, 77), None),
        ]
        cases += [('p17', f'<{name}> 256', value(name, 256), None) for name in INIT_TIMERS]
        cases += [
            ('p18', 'an <idms-auth-endpoint> that is no URI', value('idms-auth-endpoint', bad), None),
            ('p19', 'an <idms-token-endpoint> that is no URI', value('idms-token-endpoint', bad), None),
            ('p20', 'a <gms> that is no URI', value('gms', bad), None),
            ('p21', 'mutual authentication without <x509> and <key>', mutual(''), None),
            ('p22', 'mutual authentication with <x509> and <key>', mutual('<x509>MII</x509><key>k</key>'), None),
            ('p24', 'a <cms> that is no URI', value('cms', bad), None),
            ('p25', 'a <kms> that is no URI', value('kms', bad), None),
            ('p26', 'a <GMS-URI> that is no URI', value('GMS-URI', bad), None),
            ('p27', 'a <group-creation-XUI> that is no URI', value('group-creation-XUI', bad), None),
            ('p28', 'a <GMS-XCAP-root-URI> that is no URI', value('GMS-XCAP-root-URI', bad), None),
            ('p29', 'a <CMS-XCAP-root-URI> that is no URI', value('CMS-XCAP-root-URI', bad), None),
        ]
        for number, name in ((30, 'MCPTT'), (32, 'MCVideo'), (34, 'MCData')):
            cases.append((f'p{number}', f'<IPv6-Required> "maybe" of {name}', details(name, 'IPv6-Required', 'maybe'), None))
            cases.append((f'p{number + 1}', f'a <Server-URI> of {name} that is no URI', details(name, 'Server-URI', bad), None))
        cases += [
            ('p36', 'a "PLMN" of <HPLMN> that is no PLMN code', swap('<HPLMN PLMN="[^"]*"', '<HPLMN PLMN="1-1"'), None),
            ('p37', 'a "PLMN" of <VPLMN> that is no PLMN code', vplmn('1-1'), None),
            ('p38', 'a "DNN" that is no DNN', network('a..b'), None),
            ('p39', 'an <SNSSAI> that is no S-NSSAI', slice_('256-000001'), None),
            ('p40', 'an <lms> that is no URI', value('lms', bad), None),
        ]
        for item, label, changed, other in cases:
            if changed == body and not other:
                self.out.check('CMS.7', key, f'{key}: {label}', f'{TS}{ref} {item.split(";")[0]}', 'unchecked', '', '', 'the document served has no such element to change')
            else:
                self.refused('CMS.7', key, label, f'{ref} {item.format(TS + ref + " ")}', changed, url=other, role='client-b')

        # The optional parts: accepted whole, refused without a mandatory part of theirs.
        parts = '<SNR>123456</SNR><SNR-range><Low-SNR>000001</Low-SNR><High-SNR>000009</High-SNR></SNR-range>'
        full = imei(tac + parts).replace('</service></HPLMN>', f'</service><VPLMN PLMN="001-02">{service}</VPLMN><anyExt><SNSSAI SNSSAI="1-000001"/></anyExt></HPLMN>', 1)
        full = full.replace('<MCPTT-Service-Details>', '<DN-Info DNN="mcptt.example"/><MCPTT-Service-Details>', 1)
        reply = self.send([('PUT', url, mime, full)])[0]
        good = reply['status'] in (200, 201) and full != body and all(part in full for part in ('<VPLMN', '<SNSSAI', '<DN-Info', '<TAC>'))
        self.out.check('CMS.7', key, f'{key}: a range of IMEIs, a <VPLMN>, an <SNSSAI> and a <DN-Info> are accepted', f'{TS}{ref} p3; {TS}7.2.2.1 p4 2)c)', good, 200, show(reply))
        for item, old, new in (
            ('p6 1)', '<VPLMN PLMN="001-02">', '<VPLMN>'), ('p6 2)', f'<VPLMN PLMN="001-02">{service}', '<VPLMN PLMN="001-02">'),
            ('p9 1)', tac, ''), ('p10 1)', '<Low-SNR>000001</Low-SNR>', ''), ('p10 2)', '<High-SNR>000009</High-SNR>', ''),
            ('p11 1)', '<DN-Info DNN="mcptt.example"/>', '<DN-Info/>'), ('p12 1)', '<SNSSAI SNSSAI="1-000001"/>', '<SNSSAI/>'),
        ):
            changed = full.replace(old, new, 1)
            reply = self.send([('PUT', url, mime, changed)])[0]
            self.out.check('CMS.7', key, f'{key}: {old.split(">")[0]}> is mandatory', f'{TS}7.2.2.1 {item}', changed != full and reply['status'] == 409, 409, show(reply))

    # ------------------------------------------------------------------------------
    def client_initial_configuration(self):
        """CMC.2: client-b's MCS UE initial configuration document: the URI, the values and a change notified."""
        key, clause = 'mcptt.ue-init-config', f'{TS}7.2'
        check = lambda name, ref, *rest: self.client_out.check('CMC.2', key, f'{key}: {name}', ref, *rest)
        state = lambda: self.status('client-b').get('ue_initial_configuration') or {}
        settings = lambda: state().get('settings') or {}
        url, mime = self.docs[key]['urls']['client-b'], self.docs[key]['mime']
        want = unquote(url.split('/xcap-root/', 1)[-1])
        ok = unquote(state().get('document', '')) == want and state().get('status') == 200
        check('the client reads the document at its URI', f'{clause}.1.1 p3; req 24.484:7.2.1.1/p2#3; {clause}.2.2 p1', ok, want, f'{state().get("document")} {state().get("status")}')
        check('the addresses of the document are those the client uses', f'{clause}.2.4 p1', settings().get('other_addresses') == {} and bool(settings().get('addresses')), {}, settings().get('other_addresses'))
        changed = re.sub(r'<T101>[^<]*<', '<T101>7<', self.docs[key]['originals']['client-b'])
        put = self.send([('PUT', url, mime, changed)])[0]
        timer = lambda: (settings().get('timers') or {}).get('T101')
        took = self.until(lambda: timer() == 7, 30)
        check('a change of the document is notified and the client takes the new values', f'{clause}.2.12 p1', put['status'] in (200, 201) and took is not None, 7, timer())
        self.put_back(key, 'client-b')

    # ------------------------------------------------------------------------------
    def mcptt_ue_rules(self, key, body):
        """CMS.7: the paragraphs of clause 8.2.2.6 that can be checked with one changed value each."""
        ref = '8.2.2.6'
        ident = lambda inner: body.replace('<common>', f'<mcptt-UE-id>{inner}</mcptt-UE-id><common>', 1)
        imei = lambda inner: ident(f'<IMEI-range>{inner}</IMEI-range>')
        value = lambda name, new: re.sub(rf'<{name}>[^<]*</{name}>', f'<{name}>{new}</{name}>', body, count=1)
        cases = (
            ('p2', 'an XUI that is none of a user', body, self.docs[key]['urls']['client-b'].replace(quote(self.ids['client-b']['mcptt'], safe=''), 'sip:nobody@unknown.example')),
            ('p5', 'no <on-network>', re.sub(r'<on-network>.*</on-network>', '', body, flags=re.S), None),
            ('p7', 'a domain that is not a domain name', body.replace(f'domain="{self.domain}"', 'domain="not..a-domain-"'), None),
            ('p8', 'an unknown domain', body.replace(f'domain="{self.domain}"', 'domain="unknown.example"'), None),
            ('p9', 'an <Instance-ID-URN> that is no instance ID', ident('<Instance-ID-URN>urn:gsma:imei:12</Instance-ID-URN>'), None),
            ('p10', 'a <TAC> of 7 digits', imei('<TAC>1234567</TAC>'), None),
            ('p11', 'an <SNR> of 5 digits', imei('<TAC>12345678</TAC><SNR>12345</SNR>'), None),
            ('p12', 'a <Low-SNR> of 5 digits', imei('<TAC>12345678</TAC><SNR-range><Low-SNR>12345</Low-SNR><High-SNR>123456</High-SNR></SNR-range>'), None),
            ('p12', 'a <High-SNR> of 5 digits', imei('<TAC>12345678</TAC><SNR-range><Low-SNR>123456</Low-SNR><High-SNR>12345</High-SNR></SNR-range>'), None),
            ('p14', '<Max-Simul-Call-N4> 0', value('Max-Simul-Call-N4', 0), None),
            ('p14', '<Max-Simul-Trans-N5> 0', value('Max-Simul-Trans-N5', 0), None),
            ('p15', 'an <MCPTT-Group-ID> that is no URI', value('MCPTT-Group-ID', 'not a uri'), None),
            ('p17', '<Relay-Service> "maybe"', value('Relay-Service', 'maybe'), None),
            ('p19', '<IPv6Preferred> "maybe"', value('IPv6Preferred', 'maybe'), None),
        )
        for item, label, changed, url in cases:
            if changed == body and not url:
                self.out.check('CMS.7', key, f'{key}: {label}', f'{TS}{ref} {item}', 'unchecked', '', '', 'the document served has no such element to change')
            else:
                self.refused('CMS.7', key, label, f'{ref} {item}', changed, url=url, role='client-b')

    # ------------------------------------------------------------------------------
    def service_ue_rules(self, key, body):
        """CMS.7: the paragraphs of clauses 9.2.2.6 and 10.2.2.6 that can be checked with one changed value each."""
        service = key.split('.', 1)[0]
        video = service == 'mcvideo'
        ref, ident = f'{SERVICES[service][0]}.2.2.6', f'{service}-UE-id'
        bare = re.sub(rf'<{ident}>.*?</{ident}>', '', body, flags=re.S)
        with_id = lambda inner: bare.replace('<common>', f'<{ident}>{inner}</{ident}><common>', 1)
        imei = lambda inner: with_id(f'<IMEI-range>{inner}</IMEI-range>')
        value = lambda name, new: re.sub(rf'<{name}>[^<]*</{name}>', f'<{name}>{new}</{name}>', body, count=1)
        url = self.docs[key]['urls']['client-b']
        cases = [
            ('p2', 'an XUI that is none of a user', body, url.replace(quote(self.ids['client-b'][service], safe=''), 'sip:nobody@unknown.example')),
            ('p6', 'neither <common> nor <on-network>', re.sub(r'<common>.*</on-network>', '', body, flags=re.S), None),
            ('p7', 'a domain that is not a domain name', body.replace(f'domain="{self.domain}"', 'domain="not..a-domain-"'), None),
            ('p8', 'an unknown domain', body.replace(f'domain="{self.domain}"', 'domain="unknown.example"'), None),
            ('p9', 'an <Instance-ID-URN> that is no instance ID', with_id('<Instance-ID-URN>urn:gsma:imei:12</Instance-ID-URN>'), None),
            ('p10', 'a <TAC> of 7 digits', imei('<TAC>1234567</TAC>'), None),
            ('p11', 'an <SNR> of 5 digits', imei('<TAC>12345678</TAC><SNR>12345</SNR>'), None),
            ('p12', 'a <Low-SNR> of 5 digits', imei('<TAC>12345678</TAC><SNR-range><Low-SNR>12345</Low-SNR><High-SNR>123456</High-SNR></SNR-range>'), None),
            ('p12', 'a <High-SNR> of 5 digits', imei('<TAC>12345678</TAC><SNR-range><Low-SNR>123456</Low-SNR><High-SNR>12345</High-SNR></SNR-range>'), None),
        ]
        cases += [
            ('p13', '<Max-Simul-Call-Nc10> 0', value('Max-Simul-Call-Nc10', 0), None),
            ('p14', '<Max-Simul-Call-Nc4> 0', value('Max-Simul-Call-Nc4', 0), None),
            ('p14', '<Max-Simul-Trans-Nc5> 0', value('Max-Simul-Trans-Nc5', 0), None),
            ('p15', 'an <MCVIDEO-Group-ID> that is no URI', value('MCVIDEO-Group-ID', 'not a uri'), None),
            ('p19', '<IPv6Preferred> "maybe"', value('IPv6Preferred', 'maybe'), None),
        ] if video else [
            ('p13', 'an <MCData-Group-ID> that is no URI', value('MCData-Group-ID', 'not a uri'), None),
            ('p14', 'a <group-priority-hierarchy> of 256', value('group-priority-hierarchy', 256), None),
            ('p17', '<IPv6Preferred> "maybe"', value('IPv6Preferred', 'maybe'), None),
        ]
        for item, label, changed, other in cases:
            self.refused('CMS.7', key, label, f'{ref} {item}', changed, url=other, role='client-b')
        range_, mime = imei('<TAC>12345678</TAC><SNR>123456</SNR><SNR-range><Low-SNR>000001</Low-SNR><High-SNR>000009</High-SNR></SNR-range>'), self.docs[key]['mime']
        reply = self.send([('PUT', url, mime, range_)])[0]
        self.out.check('CMS.7', key, f'{key}: <common> and <on-network>, with a range of IMEIs, is accepted', f'{TS}{ref} p5 2); {TS}{ref} p3', reply['status'] in (200, 201), 200, show(reply))
        for item, element in (('p6 1)', 'TAC'), ('p7 1)', 'Low-SNR'), ('p7 2)', 'High-SNR')):
            without = re.sub(rf'<{element}>[^<]*</{element}>', '', range_, count=1)
            reply = self.send([('PUT', url, mime, without)])[0]
            self.out.check('CMS.7', key, f'{key}: a range of IMEIs without <{element}> is refused', f'{TS}{ref[:-1]}1 {item}', reply['status'] == 409, 409, show(reply))

    # ------------------------------------------------------------------------------
    def client_ue_configurations(self):
        """CMC.2: client-b's own UE configuration documents: the URI, the values in use, and a change notified."""
        for service, (clause, _) in SERVICES.items():
            key, clause = f'{service}.ue-config', f'{TS}{clause}.2'
            check = lambda name, ref, *rest: self.client_out.check('CMC.2', key, f'{key}: {name}', ref, *rest)
            label = 'ue_configuration' if service == 'mcptt' else f'{service}_ue_configuration'
            state = lambda: self.status('client-b').get(label) or {}
            settings = lambda: state().get('settings') or {}
            url, mime = self.docs[key]['urls']['client-b'], self.docs[key]['mime']
            want = unquote(url.split('/xcap-root/', 1)[-1])
            check('the client reads the document at its URI', f'{clause}.1A p2; {clause}.1A p1', unquote(state().get('document', '')) == want and state().get('status') == 200, want, f'{state().get("document")} {state().get("status")}')
            body = self.docs[key]['originals']['client-b']
            element, new = {'mcptt': ('Max-Simul-Trans-N5', 4), 'mcvideo': ('Max-Simul-Trans-Nc5', 4), 'mcdata': ('Max-Simul-SDS-Txns-Nc4', 4)}[service]
            changed = re.sub(rf'<{element}>[^<]*<', f'<{element}>{new}<', body)
            changed = re.sub(r'(<IPv6Preferred>)[^<]*', r'\1true', changed)
            put = self.send([('PUT', url, mime, changed)])[0]
            got = lambda: settings().get('max_transmissions') if service == 'mcptt' else (settings().get('limits') or {}).get(element)
            took = self.until(lambda: got() == new, 30)
            check('a change of the document is notified and the client takes the new values', f'{clause}.2.12 p1', put['status'] in (200, 201) and took is not None, new, got())
            preferred = settings().get('ipv6_preferred')
            # The host has IPv4 only: with <IPv6Preferred> "true" the client still gets the next NOTIFY and reads the document.
            self.put_back(key, 'client-b')
            back = self.until(lambda: got() not in (None, new) and settings().get('ipv6_preferred') is False, 30)
            hosts = json.loads(subprocess.run(['docker', 'inspect', '-f', '{{json .NetworkSettings.Networks}}', *subprocess.run(self.cli + ['ps', '-q', 'client-b'], capture_output=True, text=True, timeout=60).stdout.split()], capture_output=True, text=True, timeout=60).stdout)
            only = all(net['IPAddress'] and not net.get('GlobalIPv6Address') for net in hosts.values())
            result = 'unchecked' if not only or preferred is not True else back is not None
            check('with IPv6 preferred the client of an IPv4-only host goes on over IPv4', f'{clause}.2.7 p13 2)b)', result, 'the next change is taken', f'IPv6Preferred {preferred}; next change after {back} s')

    # ------------------------------------------------------------------------------
    def subscriptions(self):
        """CMS.8: a client's subscription to its profile: accepted, first notified, notified of a change (6.3.13.3)."""
        conf = lambda: self.status('client-b').get('configuration') or {}
        step = 'client-b follows its user profile'
        first = conf()
        self.out.check('CMS.8', step, 'the SUBSCRIBE is accepted', f'{TS}6.3.13.3.2.2 p2 c); {TS}6.3.1.2 p1; {TS}8.3.2.12 p1', first.get('subscription_status') == 200, 200, first.get('subscription_status'))
        self.out.check('CMS.8', step, 'the first NOTIFY came', f'{TS}6.3.13.3.2.2', first.get('notifies', 0) >= 1, 'at least 1', first.get('notifies'))
        doc = self.docs['mcptt.user-profile']
        body = doc['originals']['client-b']
        changed = body.replace('<Status>true</Status>', '<Status>true</Status><!-- changed -->') if '<Status>' in body else body
        before = conf().get('notifies', 0)
        self.send([('PUT', doc['urls']['client-b'], doc['mime'], changed)])
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline and conf().get('notifies', 0) <= before:
            time.sleep(0.5)
        self.out.check('CMS.8', step, 'a change of the document is notified', f'{TS}6.3.13.3.2.2; {TS}8.3.2.12 p1', conf().get('notifies', 0) > before, f'more than {before}', conf().get('notifies'))
        self.put_back('mcptt.user-profile', 'client-b')
        time.sleep(6)  # past the next poll of the subscription function, so that the change below is one of its own
        before = conf().get('notifies', 0)
        self.send([('DELETE', doc['urls']['client-b'])])
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline and conf().get('notifies', 0) <= before:
            time.sleep(0.5)
        self.out.check('CMS.8', step, 'the deletion of the document is notified', f'{TS}6.3.13.3.2.2; {TS}6.3.5.3 p1', conf().get('notifies', 0) > before, f'more than {before}', conf().get('notifies'))
        self.put_back('mcptt.user-profile', 'client-b')


# ------------------------------------------------------------------------------
def key_owner(clause):
    """The clause that says which UE configuration document the CMS generates: 8.2.1A for 8.2.2, 7.2.1.1 for 7.2.2."""
    return '7.2.1.1' if clause == '7.2.2' else clause.rsplit('.', 1)[0] + '.1A'


# ------------------------------------------------------------------------------
def main():
    """Run the test cases CMS.1 to CMS.8 and write their verdicts."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compose', type=Path, required=True)
    parser.add_argument('--artifacts', type=Path, required=True)
    parser.add_argument('--project', default='openmcx-cms')
    parser.add_argument('--verdicts', type=Path, help='directory of the run (default: <artifacts>/cms-verdicts)')
    parser.add_argument('--dut', default='OpenMCX CMS')
    args = parser.parse_args()
    if args.project == 'openmcx':
        parser.error('this scenario requires a separate test project')
    args.verdicts = args.verdicts or args.artifacts / 'cms-verdicts'
    run = Run(args)
    broken = None
    for part in (run.retrieval, run.operations, run.client_nodes, run.own_aliases, run.profiles, run.service_configs, run.ue_configs, run.client_initial_configuration, run.client_ue_configurations, run.subscriptions):
        try:
            part()
        except Exception as error:  # the other parts still run
            broken = f'{part.__name__}: {type(error).__name__}: {error}'
            print('BROKEN', broken[:1500], flush=True)
    total, client = run.out.write(TITLES), run.client_out.write(CLIENT_TITLES)
    print(json.dumps(dict(scenario='cms-conformance', broken=broken, checks=total, client_checks=client)))
    return 1 if broken else 0


if __name__ == '__main__':
    raise SystemExit(main())
