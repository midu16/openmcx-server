#!/usr/bin/env python3
#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""The GMS against TS 24.481: group documents with every XCAP operation, error case and access rule, temporary groups
and the retrieval without members.

client-a (may create groups and form temporary groups), client-b and client-d (ordinary members) send the requests
through the HTTP proxy, as a GMC does. Run against a fixture prepared with --private-call --mcdata --mcvideo
--group-management --location --regroup. A check that fails is recorded and the run goes on; the groups made are
deleted at the end. The result is one verdict.json per test case below --verdicts (verdicts.py); the exit status is 1
only when the run itself broke.

Specifications: TS 24.481 V19.3.0 (Rel-19), OMA-TS-XDM_Group-V1_1_1, RFC 4825.
"""

import argparse
import json
import re
import subprocess
import time
from pathlib import Path
from urllib.parse import quote as url_quote, unquote

from cms_conformance_scenario import Run as Base, show, tree_of
from xcap_probe import xcap

TS = 'TS 24.481 '
GROUP, GMOP = 'application/vnd.oma.poc.groups+xml', 'application/vnd.3gpp.GMOP+xml'
ELEMENT, ATTRIBUTE, BINDINGS = (f'application/xcap-{kind}+xml' for kind in ('el', 'att', 'ns'))
ICSI = 'urn:urn-7:3gpp-service.ims.icsi.'
TITLES = {
    'GMS.1': 'Group documents: creation, retrieval, update and deletion (6.3.2 to 6.3.5)',
    'GMS.2': 'Elements, attributes and namespace bindings of a group document (6.3.6 to 6.3.12)',
    'GMS.3': 'Structure, validation constraints and semantics of a group document (7.2.2 to 7.2.8)',
    'GMS.4': 'Group documents addressed by a group ID and authorisation (7.2.11.2, 7.2.12.1)',
    'GMS.5': 'Temporary groups: formation and tear down (6.3.14, 6.3.15)',
    'GMS.6': 'Retrieval of a group document without its members (6.3.16)',
    'GMS.9': 'The MCS servers retrieve group documents (6.3.3.2.3)',
    'GMS.10': 'What the MC service servers get from a group document with standard elements only (7.2.2, 7.2.8)',
    'GMS.11': 'The MC service servers read group documents by XCAP as authorized MCS servers (6.2.5.1, 7.2.12.1)',
}
CLIENT_TITLES = {'GMC.1': 'The client retrieves a group document without its members (6.3.16.2)'}

# Runs in the MCPTT server's container: requests to the GMS as that server sends them, with the credentials of the
# server's own configuration, which are not printed. Prints each status and body.
INTERNAL = r'''
import base64, json, ssl, sys, urllib.error, urllib.request
cfg = json.load(open("/config/mcptt-server.json"))["common"]
basic = "Basic " + base64.b64encode((cfg["client_id"] + ":" + cfg["secret"]).encode()).decode()
context = ssl.create_default_context(cafile="/config/tls/ca.crt")
out = []
job = json.load(sys.stdin)
headers = {"Authorization": basic} if job["credentials"] else {}
if job["identity"]:
    headers["X-3GPP-Asserted-Identity"] = '"' + job["identity"] + '"'
for path in job["paths"]:
    try:
        with urllib.request.urlopen(urllib.request.Request(cfg["gms"] + path, headers=headers), context=context, timeout=15) as r:
            out.append({"status": r.status, "headers": {}, "body": r.read().decode("utf-8", "replace")})
    except urllib.error.HTTPError as error:
        out.append({"status": error.code, "headers": {}, "body": error.read().decode("utf-8", "replace")})
print(json.dumps(out))
'''


# ------------------------------------------------------------------------------
def quote(text):
    """Percent-encode text for one path segment."""
    return url_quote(text, safe='')


class Run(Base):
    """The groups, the users and the checks of one run."""

    # ------------------------------------------------------------------------------
    def __init__(self, args):
        super().__init__(args)
        self.gms = self.cfg['client-a']['endpoints']['gms'] + '/org.openmobilealliance.groups'
        self.me = {role: ids['mcptt'] for role, ids in self.ids.items()}
        stamp = int(time.time()) % 100000
        self.name, self.uri = f'conf-{stamp}', f'sip:conf-{stamp}@{self.domain}'
        self.temporary = f'sip:conf-{stamp}-temp@{self.domain}'
        self.tree = f"{self.gms}/users/{quote(self.me['client-a'])}/"
        self.north = next(g['id'] for g in self.site['groups'] if '-north@' in g['id'])
        self.south = next(g['id'] for g in self.site['groups'] if '-south@' in g['id'])

    # ------------------------------------------------------------------------------
    def by_id(self, uri):
        """The URL of the group document addressed by a group ID (7.2.10.2)."""
        return f'{self.gms}/global/byGroupID/{quote(uri)}'

    # ------------------------------------------------------------------------------
    def check(self, case, step, name, ref, want, reply, good=None, note=''):
        """One check of a reply's status (want: the statuses allowed) or of good. A ref "=clause/path" names a requirement
        by its id, for a dash of a list."""
        result = reply['status'] in want if good is None else good
        return self.out.check(case, step, name, '; '.join('req 24.481:' + r[1:] if r[0] == '=' else r[1:] if r[0] == '*' else TS + r for r in ref.split('; ')), result, '/'.join(map(str, want)), show(reply), note)

    # ------------------------------------------------------------------------------
    def document(self, uri=None, members=('client-a', 'client-b'), extra='', services=True, entries=None, rule=True):
        """A group document with the three MC services."""
        if entries is None:
            entries = ''.join(f'<entry uri="{self.me[role]}"><gi:user-priority>3</gi:user-priority></entry>' for role in members)
        rules = (
            '<cp:ruleset><cp:rule id="members"><cp:conditions><is-list-member/></cp:conditions><cp:actions>'
            '<gi:on-network-allow-getting-member-list>true</gi:on-network-allow-getting-member-list>'
            '</cp:actions></cp:rule></cp:ruleset>'
        )
        served = (
            f'<oxe:supported-services><oxe:service enabler="{ICSI}mcptt"><oxe:group-media><gi:mcptt-speech/>'
            '</oxe:group-media></oxe:service></oxe:supported-services>'
        )
        return (
            '<?xml version="1.0" encoding="UTF-8"?><group xmlns="urn:oma:xml:poc:list-service"'
            ' xmlns:gi="urn:3gpp:ns:mcpttGroupInfo:1.0" xmlns:cp="urn:ietf:params:xml:ns:common-policy"'
            f' xmlns:oxe="urn:oma:xml:xdm:extensions"><list-service uri="{uri or self.uri}">'
            f'<display-name>conformance</display-name><list>{entries}</list>{rules if rule else ""}'
            f'{served if services else ""}<gi:protect-media>false</gi:protect-media>{extra}</list-service></group>'
        )

    # ------------------------------------------------------------------------------
    def documents(self):
        """GMS.1: create, retrieve, update; the group stays for the next parts."""
        case, url, body = 'GMS.1', self.tree + self.name, self.document()
        denied = self.send([('PUT', f"{self.gms}/users/{quote(self.me['client-b'])}/{self.name}", GROUP, body)], 'client-b')[0]
        self.check(case, 'create', 'a user without the right creates a group', '6.3.2.3 p2 a); 6.3.2.3 p2 b)', (403,), denied)
        self.check(case, 'create', 'nothing was created', '6.3.2.3 p2 b)', (404,), self.send([('GET', self.by_id(self.uri))])[0])
        for label, uri in (('of another domain', 'sip:conf@other.example'), ('already taken', self.north)):
            reply = self.send([('PUT', self.tree + 'taken', GROUP, self.document(uri))])[0]
            self.check(case, 'create', f'a group ID {label}', '6.3.2.3 p2 c)', (409,), reply, good=reply['status'] == 409 and 'uniqueness-failure' in reply['body'])
            found = re.search(r'alt-value[^>]*>([^<]+)<', reply['body'])
            self.check(case, 'create', f'a group ID {label}: an <alt-value> is offered', '6.3.2.3 p2 c)', ('alt-value',), reply, good=bool(found))
        made, again = self.send([('PUT', url, GROUP, body), ('GET', url)])
        self.check(case, 'create', 'PUT of a new document', '6.3.2.3 p2 d); =5.2/p1/-4', (201,), made)
        self.check(case, 'retrieve', 'GET of the document', '6.3.3.3 p1; =5.2/p1/-5', (200,), again)
        kind = again['headers'].get('content-type', '')
        self.out.check(case, 'retrieve', 'Content-Type', TS + '7.2.6', kind.split(';')[0] == GROUP, GROUP, kind)
        etag = again['headers'].get('etag', '')
        unchanged, stale, wrong, broken, updated = self.send([
            ('GET', url, None, None, {'If-None-Match': etag}), ('PUT', url, GROUP, body, {'If-Match': '"stale"'}),
            ('PUT', url, 'text/xml', body), ('PUT', url, GROUP, body[: len(body) // 2]),
            ('PUT', url, GROUP, body.replace('conformance', 'conformance 2'), {'If-Match': etag}),
        ])
        self.check(case, 'retrieve', 'conditional GET', '6.3.3.3 p1', (304,), unchanged)
        self.check(case, 'update', 'PUT with a stale If-Match', '6.3.4.3 p1', (412,), stale)
        self.check(case, 'update', 'PUT with another media type', '6.3.4.3 p1', (415,), wrong)
        self.check(case, 'update', 'PUT that is not well-formed', '6.3.4.3 p1', (409,), broken, good='not-well-formed' in broken['body'])
        self.check(case, 'update', 'PUT replaces the document', '6.3.4.3 p1; =5.2/p1/-6', (200,), updated)
        after = self.send([('GET', url)])[0]
        self.check(case, 'update', 'the new content is served with a new ETag', '6.3.4.3 p1', (200,), after, good='conformance 2' in after['body'] and after['headers'].get('etag') != etag)

    # ------------------------------------------------------------------------------
    def nodes(self):
        """GMS.2: elements, attributes and namespace bindings."""
        case, at = 'GMS.2', self.tree + self.name + '/~~/group/list-service'
        entry = at + '/list/' + quote(f'entry[@uri="{self.me["client-c"]}"]')
        xml = f'<entry xmlns="urn:oma:xml:poc:list-service" uri="{self.me["client-c"]}"><display-name>c</display-name></entry>'
        steps = (
            ('PUT creates an element', '6.3.6.3 p1; =5.2/p1/-8', (201,), ('PUT', entry, ELEMENT, xml), None, None),
            ('PUT replaces an element', '6.3.6.3 p1', (200,), ('PUT', entry, ELEMENT, xml.replace('>c<', '>cc<')), None, None),
            ('GET of an element', '6.3.8.3 p1; =5.2/p1/-10', (200,), ('GET', entry), ELEMENT, '>cc<'),
            ('PUT of an element outside the schema', '6.3.6.3 p1', (409,), ('PUT', entry, ELEMENT, xml.replace('display-name', 'nonsense')), None, 'schema-validation-error'),
            ('PUT of an element without a parent', '6.3.6.3 p1', (409,), ('PUT', at + '/nothing/here', ELEMENT, '<here xmlns="urn:oma:xml:poc:list-service"/>'), None, 'no-parent'),
            ('GET of an attribute', '6.3.11.3 p1; =5.2/p1/-13', (200,), ('GET', entry + '/@uri'), ATTRIBUTE, self.me['client-c']),
            ('PUT of an attribute', '6.3.9.3 p1; =5.2/p1/-11', (200, 201), ('PUT', at + '/@uri', ATTRIBUTE, self.uri), None, None),
            ('DELETE of a mandatory attribute', '6.3.10.3 p1; =5.2/p1/-12', (409,), ('DELETE', at + '/@uri'), None, None),
            ('GET of the namespace bindings', '6.3.12.3 p1', (200,), ('GET', at + '/namespace::*'), BINDINGS, 'urn:oma:xml:poc:list-service'),
            ('DELETE of an element', '6.3.7.3 p1; =5.2/p1/-9', (200,), ('DELETE', entry), None, None),
            ('GET of the deleted element', '6.3.7.3 p1', (404,), ('GET', entry), None, None),
            ('DELETE of an element that does not exist', '6.3.7.3 p1', (404,), ('DELETE', entry), None, None),
        )
        for (name, ref, want, _, kind, text), reply in zip(steps, self.send([step[3] for step in steps])):
            good = reply['status'] in want and (not kind or reply['headers'].get('content-type', '').split(';')[0] == kind)
            self.check(case, 'nodes', name, ref, want, reply, good=good and (not text or text in reply['body']))
        # An attribute of another namespace (the schema allows those on <list-service>), with its prefix bound in the query.
        more = self.document().replace('<list-service ', '<list-service xmlns:x="urn:example:new" x:new="1" ', 1)
        attr = at + '/@x:new?xmlns(x=urn:example:new)'
        put, got, gone, after = self.send([('PUT', self.tree + self.name, GROUP, more), ('GET', attr), ('DELETE', attr), ('GET', self.tree + self.name)])
        note = f'the PUT that added it: {put["status"]}'
        self.check(case, 'nodes', 'GET of an attribute with a prefix', '6.3.11.3 p1', (200,), got, note=note)
        good = gone['status'] == 200 and 'new="1"' not in after['body']
        self.check(case, 'nodes', 'DELETE of an optional attribute (with a prefix)', '6.3.10.3 p1', (200,), gone, good=good, note=note)
        self.send([('PUT', self.tree + self.name, GROUP, self.document())])

    # ------------------------------------------------------------------------------
    def structure(self):
        """GMS.3: the documents the GMS serves, then documents it has to refuse or to accept."""
        case = 'GMS.3'
        for group in self.site['groups']:
            # A member that does not manage the document, else the one that does: the members' view.
            role = next((r for r in ('client-c', 'client-b', 'client-a') if self.me[r] in group['members']), 'client-a')
            reply = self.send([('GET', self.by_id(group['id']))], role)[0]
            root = tree_of(reply['body']) if reply['status'] == 200 else None
            if root is None:
                self.check(case, group['id'], f'{group["id"]}: served', '6.3.3.3 p1', (200,), reply)
                continue
            listed, entries = root.find('list-service'), root.findall('list-service/list/entry')
            services = {s.get('enabler'): s for s in root.findall('list-service/supported-services/service')}
            video = any(ICSI + 'mcvideo' in (key or '') for key in services)
            data = [key for key in services if key and '.mcdata' in key]
            # A user's <entry> has the ID of that user in each part of the group the user is a member of, and no other.
            users = {ids['mcptt']: ids for ids in self.ids.values()}

            def right_ids(service, element):
                """Whether every <entry> names its user's ID of the service exactly when the user is a member there."""
                members = (group.get(service) or {}).get('members') or []
                want = {uri: ids[service] if ids[service] in members else None for uri, ids in users.items()}
                got = {e.get('uri'): e.find(element).get('uri') if e.find(element) is not None else None for e in entries}
                return all(uri in want and want[uri] == value for uri, value in got.items())
            rows = [
                ('p2 a)', '<list-service> has "uri"', listed.get('uri') == group['id']),
                ('p2 e)', '<list-service> has <supported-services>', listed.find('supported-services') is not None),
                ('p8 a)', 'each <entry> has "uri"', all(e.get('uri') for e in entries) if entries else None),
                ('p19 a)', '<supported-services> has a <service>', bool(services)),
                ('p20 a)', 'the MCPTT <service> has the enabler', ICSI + 'mcptt' in services),
                ('p20 b)', 'the MCPTT <service> has <group-media>', ICSI + 'mcptt' in services and services[ICSI + 'mcptt'].find('group-media') is not None),
                ('p23 a)', 'its <group-media> has <mcptt-speech>', root.find('.//group-media/mcptt-speech') is not None),
            ]
            if video and entries:
                rows += [('p10 b)', 'each <entry> of an MCVideo member has its <mcvideo-mcvideo-id>', right_ids('mcvideo', 'mcvideo-mcvideo-id')),
                         ('p21 b)', 'the MCVideo <service> has <group-media>', services[ICSI + 'mcvideo'].find('group-media') is not None),
                         ('p24 a)', 'its <group-media> has <mcvideo-video-media>', root.find('.//group-media/mcvideo-video-media') is not None),
                         ('p37 a)', '<mcvideo-mcvideo-id> has "uri"', all(n.get('uri') for n in root.iter('mcvideo-mcvideo-id')))]
            if data and entries:
                rows += [('p11 c)', 'each <entry> of an MCData member has its <mcdata-mcdata-id>', right_ids('mcdata', 'mcdata-mcdata-id')),
                         ('p22 a)', 'the MCData <service> has an enabler of SDS, FD or ES', any(k.rsplit('.', 1)[-1] in ('sds', 'fd', 'es') for k in data)),
                         ('p38 a)', '<mcdata-mcdata-id> has "uri"', all(n.get('uri') for n in root.iter('mcdata-mcdata-id')))]
            for item, name, good in rows:
                if good is not None:
                    self.out.check(case, 'served documents', f'{group["id"]}: {name}', f'{TS}7.2.2 {item}', good, 'present', 'present' if good else 'missing')
        bad, two = self.tree + self.name, f'<entry uri="{self.me["client-a"]}"/>' * 2
        invite = '<gi:on-network-invite-members>true</gi:on-network-invite-members>'
        most = '<gi:on-network-maximum-duration>PT60S</gi:on-network-maximum-duration>'
        for name, ref, want, text, body in (
            ('no "uri" on <list-service>', '7.2.2 p2 a)', (409,), '', self.document().replace(f' uri="{self.uri}"', '', 1)),
            ('no "uri" on an <entry>', '7.2.2 p8 a)', (409,), '', self.document(entries='<entry/>')),
            ('no <supported-services>', '7.2.2 p2 e)', (409,), '', self.document(services=False)),
            ('a duplicate <entry>', '*OMA-TS-XDM_Group-V1_1_1 5.1.6', (409,), 'constraint-failure', self.document(entries=two)),
            ('members invited without a maximum duration', '7.2.7 p2', (409,), 'constraint-failure', self.document(extra=invite)),
            ('an unknown element', '7.2.8 p8', (200, 201), '', self.document(extra='<x:new xmlns:x="urn:example:new">1</x:new>')),
            ('an unknown attribute', '7.2.8 p11', (200, 201), '', self.document().replace('<list-service ', '<list-service xmlns:x="urn:example:new" x:new="1" ', 1)),
            ('members invited with a maximum duration', '7.2.7 p2', (200, 201), '', self.document(extra=most + invite)),
        ):
            reply = self.send([('PUT', bad, GROUP, body)])[0]
            good, note = reply['status'] in want and text in reply['body'], ''
            if 'supported-services' in name and not good:
                good, note = 'unchecked', 'accepted; the structure rule is on the document and no rule of 7.2.7 tells the GMS to refuse it'
            self.check(case, 'validation', name, ref, want, reply, good=good, note=note)
        self.send([('PUT', bad, GROUP, self.document())])

    # ------------------------------------------------------------------------------
    def access(self):
        """GMS.4: the two addresses of one document, and who may read and change it."""
        case, users, shared = 'GMS.4', self.tree + self.name, self.by_id(self.uri)
        one, two = self.send([('GET', users), ('GET', shared)])
        self.check(case, 'addresses', 'the document exists under its group ID', '7.2.11.2 p1 a); 7.2.11.2 p1 b); 7.2.11.2 p1 d)', (200,), two)
        self.check(case, 'addresses', 'both have the same content', '7.2.11.2 p1 c)', ('equal',), two, good=one['body'] == two['body'])
        changed = self.document().replace('conformance', 'by id')
        self.send([('PUT', shared, GROUP, changed)])
        one = self.send([('GET', users)])[0]
        self.check(case, 'addresses', 'a change by group ID changes the user\'s document', '7.2.11.2 p1 e)', ('changed',), one, good='by id' in one['body'])
        for label, token, want in (('no access token', False, 403), ('an invalid token', 'a.b.c', 401)):
            reply = xcap(self.cli, 'client-a', [dict(method='GET', url=shared, token=token)])[0]
            self.check(case, 'access', f'GET with {label}', '6.2.5.4 p1', (want,), reply)
        member, write, gone = self.send([('GET', shared), ('PUT', shared, GROUP, changed), ('DELETE', shared)], 'client-b')
        self.check(case, 'access', 'a member reads the document with the list', '7.2.12.1 p4', (200,), member, good=member['status'] == 200 and '<list' in member['body'])
        self.check(case, 'access', 'a member cannot replace it', '7.2.12.1 p7', (403,), write)
        self.check(case, 'access', 'a member cannot delete it', '7.2.12.1 p7', (403,), gone)
        self.send([('PUT', shared, GROUP, self.document(rule=False))])
        hidden = self.send([('GET', shared)], 'client-b')[0]
        listed = self.me['client-a'] in hidden['body']
        self.check(case, 'access', 'without the rule a member does not read the others', '7.2.12.1 p4', ('no other member',), hidden, good=hidden['status'] == 200 and not listed)
        self.check(case, 'access', 'and reads its own entry', '7.2.12.1 p5', ('own entry',), hidden, good=self.me['client-b'] in hidden['body'])
        self.send([('PUT', shared, GROUP, self.document())])
        outsider = self.send([('GET', shared)], 'client-c')[0]
        self.check(case, 'access', 'a user outside the group does not read <list-service>', '7.2.12.1 p3', (403,), outsider)
        key = f'{self.gms.rsplit("/", 1)[0]}/org.3gpp.MCPTT-GKTP/global/byGroupID/{quote(self.uri)}'
        self.check(case, 'access', 'the GKTP document is not managed with XCAP', '7.7.12 p1', (403, 404, 405), self.send([('PUT', key, GROUP, self.document())])[0])

    # ------------------------------------------------------------------------------
    def without_members(self):
        """GMS.6: the POST of a GMOP document that asks for the group without <list>."""
        ask = '<document xmlns="urn:3gpp:ns:mcpttGMOP:1.0"><request><get-excluding-memberlist/></request></document>'
        for label, url in (('group ID', self.by_id(self.uri)), ('users tree', self.tree + self.name)):
            reply = self.send([('POST', url, GMOP, ask)])[0]
            root = tree_of(reply['body']) if reply['status'] == 200 else None
            self.check('GMS.6', label, f'POST at the {label} address', '6.3.16.3 p2', (200,), reply)
            if root is not None:
                self.check('GMS.6', label, f'{label}: the group document', '6.3.16.3 p2 a)', ('the document',), reply, good=root.find('list-service').get('uri') == self.uri and reply['headers'].get('content-type', '').startswith(GROUP))
                self.check('GMS.6', label, f'{label}: no <list>', '6.3.16.3 p2 b)', ('no list',), reply, good=root.find('list-service/list') is None)

    # ------------------------------------------------------------------------------
    def client_without_members(self):
        """GMC.1: the Linux client (client-a) retrieves the group without its members."""
        error = self.command('client-a', f'group-fetch {self.uri}')
        url = self.by_id(self.uri)
        last = lambda: self.status('client-a').get('xcap_last') or {}
        self.until(lambda: last().get('method') == 'POST' and unquote(last().get('url', '')) == unquote(url), 10)
        found = last()
        reply = dict(status=found.get('status', 0), body=found.get('body', error), headers={})
        check = lambda name, ref, want, good: self.client_out.check('GMC.1', 'group ID', name, TS + ref, good, want, show(reply))
        check('the client sends a POST', '6.3.16.2 p1', 'POST', found.get('method') == 'POST')
        check('at the URI of the group ID', '6.3.16.2 p1 a)', url, unquote(found.get('url', '')) == unquote(url))
        check('with a GMOP document that asks for the group without members: the answer has no <list>', '6.3.16.2 p1 b)', '200, no <list>',
              found.get('status') == 200 and '<list-service' in found.get('body', '') and '<list>' not in found.get('body', ''))
        kept = self.until(lambda: self.uri in (self.status('client-a').get('group_floor_settings') or {}), 10)
        check('and takes the answer as the group document', '6.3.16.2 p2', 'the settings of the group kept', kept is not None)

    # ------------------------------------------------------------------------------
    def temporary_groups(self):
        """GMS.5: formation, its effects and the tear down."""
        case = 'GMS.5'

        def ask(uri, groups):
            """A GMOP group regroup creation request."""
            ids = ''.join(f'<gi:constituent-MCPTT-group-ID>{g}</gi:constituent-MCPTT-group-ID>' for g in groups)
            extra = f'<gi:on-network-group-priority>5</gi:on-network-group-priority><gi:on-network-temporary><gi:constituent-MCPTT-group-IDs>{ids}</gi:constituent-MCPTT-group-IDs></gi:on-network-temporary>'
            group = self.document(uri, entries='', extra=extra, rule=False).split('?>', 1)[1].replace('<list></list>', '')
            return f'<document xmlns="urn:3gpp:ns:mcpttGMOP:1.0"><request><group-regroup-creation>{group}</group-regroup-creation></request></document>'

        url, both = self.tree + self.name + '-temp', (self.north, self.south)
        refused = self.send([('POST', f"{self.gms}/users/{quote(self.me['client-b'])}/x-temp", GMOP, ask(self.temporary, both))], 'client-b')[0]
        self.check(case, 'formation', 'a user without the right', '6.3.14.3.1 p2 a); 6.3.14.3.1 p2 b)', (403,), refused)
        taken = self.send([('POST', url, GMOP, ask(self.site['groups'][0]['id'], both))])[0]
        self.check(case, 'formation', 'an identity that is taken', '6.3.14.3.1 p2 c)', (409,), taken, good='uniqueness-failure' in taken['body'] and 'alt-value' in taken['body'])
        unknown = self.send([('POST', url, GMOP, ask(self.temporary, (self.north, f'sip:none@{self.domain}')))])[0]
        self.check(case, 'formation', 'a constituent group that does not exist', '6.3.14.3.1 p3', (403,), unknown)
        clean = self.send([('GET', self.by_id(self.north))])[0]
        self.check(case, 'formation', 'the other constituent group stays unmarked', '6.3.14.3.1 p3', ('unmarked',), clean, good='on-network-regrouped' not in clean['body'])
        made = self.send([('POST', url, GMOP, ask(self.temporary, both))])[0]
        self.check(case, 'formation', 'the temporary group is formed', '6.3.14.3.1 p5; =5.2/p1/-16', (200, 201), made)
        if made['status'] not in (200, 201):
            return
        tag = re.search(r'temporary-group-document-ETag[^>]*>([^<]+)<', made['body'])
        document, north = self.send([('GET', url), ('GET', self.by_id(self.north))])
        south = self.send([('GET', self.by_id(self.south))], 'client-c')[0]
        kind = made['headers'].get('content-type', '')
        self.out.check(case, 'formation', 'the response is a GMOP document', TS + '6.3.14.3.1 p5', kind.startswith(GMOP), GMOP, kind)
        same = bool(tag) and tag.group(1).replace('&#34;', '"').replace('&quot;', '"').strip('"') == document['headers'].get('etag', '').strip('"')
        self.check(case, 'formation', 'the response has the root <document> with a <response>', '7.3.4.1 p2; =7.3.4.1/p3/b)', ('document/response',), made, good=bool(re.search(r'^(<\?xml[^>]*>)?\s*<(\w+:)?document[\s>]', made['body'])) and bool(re.search(r'<(\w+:)?response[\s>]', made['body'])))
        self.out.check(case, 'formation', 'with the ETag of the document', f'{TS}6.3.14.3.1 p5; {TS}7.3.4.6 p2 a)', same, document['headers'].get('etag'), tag and tag.group(1))
        self.check(case, 'formation', 'the document has <on-network-temporary>', '7.2.2 p25 a)', ('both groups',), document, good=all(f'>{g}<' in document['body'] for g in both))
        for name, reply in (('north', north), ('south', south)):
            mark = tree_of(reply['body']).find('list-service/on-network-regrouped') if reply['status'] == 200 else None
            if not self.check(case, 'formation', f'{name} is marked regrouped', '6.3.14.3.2 p4 b); 6.3.14.3.2 p4 c); =6.3.14.3.1/p4/a)1)C)i)', ('marked',), reply, good=mark is not None, note='' if reply['status'] == 200 else 'the document could not be read'):
                continue
            self.check(case, 'formation', f'{name}: the temporary group ID', '7.2.2 p27 a); =6.3.14.3.1/p4/a)1)C)i)-1', (self.temporary,), reply, good=mark.get('temporary-MCPTT-group-ID') == self.temporary)
            self.check(case, 'formation', f'{name}: the requestor', '7.2.2 p27 b); =6.3.14.3.1/p4/a)1)C)i)-2', (self.me['client-a'],), reply, good=mark.get('temporary-MCPTT-group-requestor') == self.me['client-a'])
            self.check(case, 'formation', f'{name}: the constituent groups', '7.2.2 p27 c); =6.3.14.3.1/p4/a)1)C)i)-3', both, reply, good=sorted(n.text for n in mark.iter('constituent-MCPTT-group-ID')) == sorted(both))
            self.check(case, 'formation', f'{name}: <protect-media>', '=6.3.14.3.1/p4/a)1)C)i)-5', ('false',), reply, good=mark.findtext('protect-media') == 'false')
            self.check(case, 'formation', f'{name}: the group priority', '=6.3.14.3.1/p4/a)1)C)i)-4', (5,), reply, good=mark.findtext('on-network-group-priority') == '5')
        # The marks follow a change of the temporary group's document.
        element = url + '/~~/group/list-service/g:on-network-group-priority?xmlns(g=urn:3gpp:ns:mcpttGroupInfo:1.0)'
        put, north = self.send([('PUT', element, 'application/xcap-el+xml', '<on-network-group-priority xmlns="urn:3gpp:ns:mcpttGroupInfo:1.0">9</on-network-group-priority>'),
                                ('GET', self.by_id(self.north))])
        south = self.send([('GET', self.by_id(self.south))], 'client-c')[0]
        for name, reply in (('north', north), ('south', south)):
            good = put['status'] == 200 and reply['status'] == 200 and tree_of(reply['body']).findtext('list-service/on-network-regrouped/on-network-group-priority') == '9'
            self.check(case, 'formation', f'{name}: a changed group priority', '7.2.11.1', (9,), reply, good=good, note=f'the PUT: {put["status"]}')
        twice = self.send([('POST', url + '2', GMOP, ask(self.temporary.replace('-temp@', '-temp2@'), (self.north,)))])[0]
        self.check(case, 'formation', 'a group already combined', '6.3.14.3.2 p2 a); 6.3.14.3.1 p3', (403,), twice)
        for name, target, ref in (('a regrouped group is not deleted', self.by_id(self.north), '7.2.12.1 p9'),
                                  ('its mark is not deleted by a user', self.by_id(self.north) + '/~~/group/list-service/' + quote('gi:on-network-regrouped') + '?xmlns(gi=urn:3gpp:ns:mcpttGroupInfo:1.0)', '6.3.15.3.2 p1 a); 7.2.12.1 p10'),
                                  ('<on-network-temporary> is not deleted', url + '/~~/group/list-service/' + quote('gi:on-network-temporary') + '?xmlns(gi=urn:3gpp:ns:mcpttGroupInfo:1.0)', '7.2.12.1 p8')):
            reply = self.send([('DELETE', target)])[0]
            self.check(case, 'protection', name, ref, (403, 409), reply)
        other = self.send([('DELETE', self.by_id(self.temporary))], 'client-b')[0]
        self.check(case, 'tear down', 'another user does not tear it down', '7.2.12.1 p7', (403,), other)
        down = self.send([('DELETE', url)])[0]
        self.check(case, 'tear down', 'the requestor tears it down', '6.3.15.3.1 p2; =5.2/p1/-17', (200,), down)
        gone, north = self.send([('GET', url), ('GET', self.by_id(self.north))])
        south = self.send([('GET', self.by_id(self.south))], 'client-c')[0]
        self.check(case, 'tear down', 'the document is gone', '6.3.15.3.1 p2', (404,), gone)
        for name, reply in (('north', north), ('south', south)):
            result = 'unchecked' if reply['status'] != 200 else 'on-network-regrouped' not in reply['body']
            self.check(case, 'tear down', f'{name} is free again', '6.3.15.3.2 p1 b)', ('unmarked',), reply, good=result)

    # ------------------------------------------------------------------------------
    def servers(self):
        """GMS.11: the MCS servers at the GMS: who is taken for one, and what it reads."""
        path = '/xcap-root/org.openmobilealliance.groups/global/byGroupID/' + quote(self.uri)
        psi = self.site['service_uri']
        for name, ref, want, identity, credentials in (
            ('an MCS server of the list reads the document', '7.2.12.1; 6.3.3.3 p1; 6.2.5.1', 200, psi, True),
            ('an identity that is not in the list', '7.2.12.1; 6.2.5.1', 403, 'sip:mcptt@other.example', True),
            ('an identity without the credentials of the servers', '6.2.5.1', 403, psi, False),
        ):
            reply = self.internal(path, identity=identity, credentials=credentials)[0]
            whole = all(self.me[role] in reply['body'] for role in ('client-a', 'client-b'))
            self.check('GMS.11', 'MCS servers', name, ref, (want,), reply, good=reply['status'] == want and whole == (want == 200))
        private = self.internal(f'/internal/group?id={quote(self.uri)}')[0]
        self.check('GMS.11', 'MCS servers', 'there is no other way to a group document', '6.3.3.2.3 p1', (404,), private)

    # ------------------------------------------------------------------------------
    def retrievals(self):
        """GMS.9: how the MCS servers fetched group documents since the start of the lab, from the GMS's request log and the
        log of the HTTP proxy for trusted entities, through which they send them (TS 24.482 annex A.2.1.3)."""
        log = subprocess.run(self.cli + ['logs', '--no-log-prefix', 'gms'], capture_output=True, text=True, timeout=60).stdout
        rows = [m.groups() for m in map(re.compile(r' HTTP GET (\S+) \| (\d+) \| .* \| ([\d.]+):\d+$').search, log.splitlines()) if m]
        log = subprocess.run(self.cli + ['logs', '--no-log-prefix', 'http-proxy'], capture_output=True, text=True, timeout=60).stdout
        rows += [m.groups() for m in map(re.compile(r'\[http-proxy-trusted\] HTTP GET https://gms(?::\d+)?(/\S*) \| (\d+) \| .* \| ([\d.]+):\d+$').search, log.splitlines()) if m]
        if not rows:
            raise RuntimeError('no request in the log of the GMS (log level debug)')
        for name in ('mcptt', 'mcvideo', 'mcdata'):
            box = subprocess.run(self.cli + ['ps', '-q', f'{name}-server'], capture_output=True, text=True, timeout=60).stdout.split()[0]
            networks = json.loads(subprocess.run(['docker', 'inspect', '-f', '{{json .NetworkSettings.Networks}}', box], capture_output=True, text=True, timeout=60).stdout)
            addresses = {network['IPAddress'] for network in networks.values()}
            mine = [(path, code) for path, code, peer in rows if peer in addresses]
            tree = '/xcap-root/org.openmobilealliance.groups/'
            good = any(path.startswith(tree) and code == '200' for path, code in mine)
            self.out.check('GMS.9', name, 'HTTP GET of a group document with its XCAP URI', f'{TS}6.3.3.2.3 p1; {TS}6.2.4; req 24.481:5.2A/p1/-4', good if mine else 'unchecked', tree, sorted({path for path, _ in mine})[:8])

    # ------------------------------------------------------------------------------
    def internal(self, *paths, identity='', credentials=True):
        """The GMS's replies to the MCPTT server's internal requests."""
        run = subprocess.run(self.cli + ['exec', '-T', 'mcptt-server', 'python3', '-c', INTERNAL], input=json.dumps(dict(paths=paths, identity=identity, credentials=credentials)), capture_output=True, text=True, timeout=120)
        if run.returncode:
            raise RuntimeError('internal request: ' + run.stderr.strip()[-2000:])
        return json.loads(run.stdout.strip().splitlines()[-1])

    # ------------------------------------------------------------------------------
    def server_group(self, uri):
        """What the MCPTT server takes from the group's document, which it fetches from the GMS; {} when it cannot."""
        def read():
            out = subprocess.run(self.cli + ['logs', '--no-log-prefix', 'mcptt-server'], capture_output=True, text=True, timeout=60).stdout
            return [json.loads(line) for line in out.splitlines() if '"event":"group_document_read"' in line]
        before = len(read())
        command = ['openmcx-mcptt-server', '--config', '/config/mcptt-server.json', '--command', f'group-document {uri}']
        subprocess.run(self.cli + ['exec', '-T', 'mcptt-server', *command], check=True, capture_output=True, timeout=60)
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if len(events := read()) > before:
                return events[-1].get('group') or {}
            time.sleep(0.3)
        raise RuntimeError('the MCPTT server did not answer the group-document command')

    # ------------------------------------------------------------------------------
    def standard_services(self):
        """GMS.10: a document without the project's own element, as another vendor's GMC writes it, at the servers."""
        case, url = 'GMS.10', self.tree + self.name
        silent = '<gi:protect-media>false</gi:protect-media>'
        plain = self.document().replace(silent, '')
        video = ''.join(f'<gi:mcvideo-protect-{name}>false</gi:mcvideo-protect-{name}>' for name in ('media', 'transmission-control'))
        floor = '<gi:protect-floor-control-signalling>false</gi:protect-floor-control-signalling>'
        for label, body, want in (
            ('no protection element', plain, (True, True)),
            ('<protect-media> "false" alone', self.document(), (False, True)),
            ('both elements "false"', self.document(extra=floor), (False, False)),
            ('the MCVideo elements "false"', plain.replace('</list-service>', video + '</list-service>'), (False, False)),
        ):
            made = self.send([('PUT', url, GROUP, body)])[0]
            seen = self.server_group(self.uri)
            self.out.check(case, 'protection', label, TS + '7.2.8', made['status'] in (200, 201) and (seen.get('protect_media'), seen.get('protect_floor')) == want,
                           f'media {want[0]}, floor control {want[1]}', f'PUT {made["status"]}: media {seen.get("protect_media")}, floor control {seen.get("protect_floor")}')
        self.send([('PUT', url, GROUP, plain)])
        key = self.internal(f'/internal/gktp?group_id={quote(self.uri)}&user_id={quote(self.me["client-b"])}', identity=self.site['service_uri'])[0]
        if self.site.get('security'):
            self.check(case, 'protection', 'no protection element: a member gets the group\'s key', '7.2.8', (200,), {**key, 'body': ''})
        else:
            self.out.check(case, 'protection', 'no protection element: a member gets the group\'s key', TS + '7.2.8', 'unchecked', '', '', 'the lab has no KMS')

        roles = ('client-a', 'client-b')
        entries = ''.join(f'<entry uri="{self.me[r]}"><gi:mcvideo-mcvideo-id uri="{self.ids[r]["mcvideo"]}"/><gi:mcdata-mcdata-id uri="{self.ids[r]["mcdata"]}"/></entry>' for r in roles)
        served = f'<oxe:service enabler="{ICSI}mcvideo"><oxe:group-media><gi:mcvideo-video-media/></oxe:group-media></oxe:service>' + ''.join(
            f'<oxe:service enabler="{ICSI}mcdata.{kind}"/>' for kind in ('sds', 'fd'))
        extra = ('<gi:on-network-maximum-duration>PT120S</gi:on-network-maximum-duration><gi:mcvideo-on-network-maximum-duration>PT90S</gi:mcvideo-on-network-maximum-duration>'
                 '<gi:mcdata-on-network-max-data-size-for-SDS>1000</gi:mcdata-on-network-max-data-size-for-SDS>')
        made = self.send([('PUT', url, GROUP, self.document(entries=entries, extra=extra).replace('</oxe:supported-services>', served + '</oxe:supported-services>'))])[0]
        self.check(case, 'services', 'a document of the three MC services is stored', '6.3.4.3 p1', (200,), made)
        seen = self.server_group(self.uri)
        part = lambda name: seen.get(name) or {}
        for name, ref, want, got in (
            ('the maximum duration of a group call', '7.2.8', 120000, (seen.get('call_policy') or {}).get('maximum_duration_ms')),
            ('the MCVideo members', '7.2.2', [self.ids[r]['mcvideo'] for r in roles], part('mcvideo').get('members')),
            ('the maximum duration of an MCVideo group call', '7.2.8', 90000, (part('mcvideo').get('call_policy') or {}).get('maximum_duration_ms')),
            ('the MCData members', '7.2.2', [self.ids[r]['mcdata'] for r in roles], part('mcdata').get('members')),
            ('SDS is supported and, by default, allowed', '7.2.8', [True, True], [part('mcdata').get(k) for k in ('sds_supported', 'allow_sds')]),
            ('FD is supported and, by default, allowed', '7.2.8', [True, True], [part('mcdata').get(k) for k in ('fd_supported', 'allow_fd')]),
            ('the size limit of an SDS', '7.2.8', 1000, part('mcdata').get('max_sds_bytes')),
        ):
            self.out.check(case, 'services', name, TS + ref, got == want, want, got)
        self.send([('PUT', url, GROUP, self.document())])

    # ------------------------------------------------------------------------------
    def removal(self):
        """GMS.1 and GMS.4: deletion, by the group ID, removes both."""
        shared, users = self.by_id(self.uri), self.tree + self.name
        gone, one, two = self.send([('DELETE', shared), ('GET', users), ('GET', shared)])
        self.check('GMS.1', 'delete', 'DELETE of the document', '6.3.5.3 p1; =5.2/p1/-7', (200,), gone)
        self.check('GMS.4', 'addresses', 'the deletion by group ID removes the user\'s document', '7.2.11.2 p1 f)', (404,), one)
        self.check('GMS.1', 'delete', 'GET of the deleted document', '6.3.5.3 p1', (404,), two)

    # ------------------------------------------------------------------------------
    def run(self):
        """All parts in order; the text of the first one that broke, or None."""
        broken = None
        for part in (self.documents, self.nodes, self.structure, self.access, self.without_members, self.client_without_members, self.temporary_groups, self.standard_services, self.servers, self.retrievals, self.removal):
            try:
                part()
            except Exception as error:  # the other parts still run
                broken = broken or f'{part.__name__}: {type(error).__name__}: {error}'
                print('BROKEN', f'{part.__name__}: {type(error).__name__}: {error}'[:1500], flush=True)
        # Clean-up, when a part broke before its own.
        self.send([('DELETE', self.by_id(self.temporary)), ('DELETE', self.by_id(self.uri))])
        return broken


# ------------------------------------------------------------------------------
def main():
    """Run the test cases GMS.1 to GMS.6 and GMS.9 to GMS.11 and write their verdicts."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compose', type=Path, required=True)
    parser.add_argument('--artifacts', type=Path, required=True)
    parser.add_argument('--project', default='openmcx-gms')
    parser.add_argument('--verdicts', type=Path, help='directory of the run (default: <artifacts>/gms-verdicts)')
    parser.add_argument('--dut', default='OpenMCX GMS')
    args = parser.parse_args()
    if args.project == 'openmcx':
        parser.error('this scenario requires a separate test project')
    args.verdicts = args.verdicts or args.artifacts / 'gms-verdicts'
    run = Run(args)
    broken = run.run()
    total, client = run.out.write(TITLES), run.client_out.write(CLIENT_TITLES)
    print(json.dumps(dict(scenario='gms-conformance', broken=broken, checks=total, client_checks=client)))
    return 1 if broken else 0


if __name__ == '__main__':
    raise SystemExit(main())
