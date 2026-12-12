#!/usr/bin/env python3
#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""The subscriptions to configuration and group documents in a clear-SIP capture at the MCPTT server (the SIP front of
the CMS and the GMS), as verdict.json files (verdicts.py): test cases CMS.9 and GMS.7.

The capture (Ethernet framing, e.g. tcpdump -i eth0 in the network namespace of mcptt-server) holds the start of the
MCVideo and MCData servers and of a client, then a change of both service configurations.

Specifications: TS 24.484 V19.6.0 clause 6.3.13, TS 24.481 V19.3.0 clause 6.3.13, RFC 5875, RFC 6665.
"""

import argparse
import json
import re
from pathlib import Path

from verdicts import Verdicts
from verify_private_call import header, timed_messages
from verify_service_config_subscription import auid, bare

ICSI = 'urn:urn-7:3gpp-service.ims.icsi.mcptt'
CFG, GRP = 'TS 24.484 6.3.13.2.3 ', 'TS 24.481 6.3.13.2.2 '
TITLES = {
    'CMS.9': 'The MCS servers subscribe to their service configuration documents (6.3.13.2.3, 6.3.13.3.2.4)',
    'GMS.7': 'The MCS servers and the clients subscribe to group documents (6.3.13)',
}


# ------------------------------------------------------------------------------
def main():
    """Decode the capture and write the verdicts."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('capture', type=Path)
    parser.add_argument('--service', default='sip:mcptt@mcx.test', help='the PSI of the CMS and GMS subscription proxy')
    parser.add_argument('--verdicts', type=Path, action='append', required=True, help='directories: of the CMS run, of the GMS run')
    parser.add_argument('--dut', default='OpenMCX')
    args = parser.parse_args()
    messages, seen = [], set()
    for message in timed_messages(args.capture):
        key = (message['call_id'], header(message, 'cseq'), message['line'])
        if key not in seen:
            seen.add(key)
            messages.append(message)
    domain = args.service.split('@')[1]
    outs = [Verdicts(path, path.name, args.dut) for path in (args.verdicts * 2)[:2]]

    def answers(call, method):
        """The status codes of the final responses to a dialog's requests."""
        return [m['status'] for m in messages if not m['request'] and m['call_id'] == call and m['status'] >= 200
                and header(m, 'cseq').split()[-1] == method]

    def notifies(call):
        """The NOTIFY requests of a dialog."""
        return [m for m in messages if m['request'] and m['method'] == 'NOTIFY' and m['call_id'] == call]

    def common(check, step, message, refs):
        """The header fields an MCS server's initial SUBSCRIBE has: refs of the PSI, ICSI and Contact items."""
        check(step, 'P-Asserted-Identity: the PSI of the server', refs[0], bare(header(message, 'p-asserted-identity')) == step, step, header(message, 'p-asserted-identity'))
        check(step, 'P-Asserted-Service: the MCPTT ICSI', refs[1], header(message, 'p-asserted-service').strip() == ICSI, ICSI, header(message, 'p-asserted-service'))
        contact = header(message, 'contact')
        check(step, 'Contact: g.3gpp.icsi-ref with the MCPTT ICSI', refs[2], 'g.3gpp.icsi-ref' in contact and ICSI in contact.replace('%3A', ':'), ICSI, contact)

    def notified(check, step, call, wanted, accepted, handled):
        """The dialog was accepted, notified of the document, and the NOTIFYs were answered 200."""
        got = [m for m in notifies(call) if wanted in m['body']]
        codes = answers(call, 'SUBSCRIBE')
        check(step, 'the notifier accepts and notifies the document', accepted, 200 in codes and bool(got), '200; NOTIFY', f'{codes}; {len(got)} NOTIFYs')
        replies = answers(call, 'NOTIFY')
        check(step, 'the subscriber answers each NOTIFY 200', handled, bool(replies) and set(replies) == {200}, 200, sorted(set(replies)))

    initial = [m for m in messages if m['request'] and m['method'] == 'SUBSCRIBE' and 'tag=' not in header(m, 'to')
               and header(m, 'event').split(';')[0].strip() == 'xcap-diff']
    cms = lambda *rest, **more: outs[0].check('CMS.9', *rest, **more)
    gms = lambda *rest, **more: outs[1].check('GMS.7', *rest, **more)

    for service, clause in (('mcvideo', '9.4.2'), ('mcdata', '10.4.2')):
        psi, document = f'sip:{service}@{domain}', f'org.3gpp.{service}.service-config'
        mine = [m for m in initial if bare(header(m, 'p-asserted-identity')) == psi and auid(m['line'].split()[1]) == document]
        cms(psi, 'an initial SUBSCRIBE with Event xcap-diff for its service configuration', CFG + 'p1', bool(mine), 'a SUBSCRIBE', len(mine))
        if not mine:
            continue
        uri = mine[0]['line'].split()[1]
        cms(psi, 'Request-URI: the PSI of the CMS', 'req 24.484:6.3.13.2.3/p1/a)1)', bare(uri) == args.service, args.service, uri)
        cms(psi, 'Request-URI: the auid parameter', 'req 24.484:6.3.13.2.3/p1/a)2)', auid(uri) == document, document, uri)
        common(cms, psi, mine[0], [CFG + item for item in ('p1 b)', 'p1 c)', 'p1 d)')])
        notified(cms, psi, mine[0]['call_id'], document, f'TS 24.484 6.3.13.3.2.4 p2; TS 24.484 {clause}.12 p1', CFG + 'p2')
        tags = {tag for m in notifies(mine[0]['call_id']) for tag in re.findall(r' new-etag="([^"]*)"', m['body'])}
        cms(psi, 'a change of the document is notified', f'TS 24.484 6.3.13.3.2.4 p2; TS 24.484 {clause}.12 p1', len(tags) >= 2, 'a new entity tag', len(tags))

    # The client's subscription to its MCPTT documents: each is in a NOTIFY of the accepted dialog.
    mine = [m for m in initial if 'org.3gpp.mcptt.' in m['body'] and not header(m, 'p-asserted-service')]
    for message in mine:
        step, call = bare(header(message, 'p-asserted-identity')), message['call_id']
        sent = ''.join(m['body'] for m in notifies(call))
        for document, clause in (('ue-config', '8.2.2'), ('user-profile', '8.3.2'), ('service-config', '8.4.2')):
            good = f'org.3gpp.mcptt.{document}/' in sent and 200 in answers(call, 'SUBSCRIBE')
            cms(step, f'a client is notified of its {document} document', f'TS 24.484 {clause}.12 p1', good, 'NOTIFY', f'{len(notifies(call))} NOTIFYs')

    groups = [m for m in initial if 'org.openmobilealliance.groups/' in m['body']]
    servers = [m for m in groups if header(m, 'p-asserted-service')]
    for message in servers:
        psi = bare(header(message, 'p-asserted-identity'))
        entries = re.findall(r'<entry uri="([^"]*)"', message['body'])
        good = bool(entries) and all(e.startswith('org.openmobilealliance.groups/global/byGroupID/') for e in entries)
        gms(psi, 'an initial SUBSCRIBE with Event xcap-diff for group documents', GRP + 'p2', True, 'a SUBSCRIBE', message['line'])
        gms(psi, 'a resource-lists body', GRP + 'p2 a)', 'application/resource-lists+xml' in header(message, 'content-type'), 'application/resource-lists+xml', header(message, 'content-type'))
        gms(psi, 'each <entry> is a relative reference to a document addressed by group ID', '; '.join(f'req 24.481:6.3.13.2.2/p2/a)1){x}' for x in ('', 'A)', 'B)')), good, 'global/byGroupID/<group>', entries)
        gms(psi, 'Request-URI: the PSI of the GMS', GRP + 'p2 b)', bare(message['line'].split()[1]) == args.service, args.service, message['line'])
        common(gms, psi, message, [GRP + item for item in ('p2 c)', 'p2 e)', 'p2 f)')])
        notified(gms, psi, message['call_id'], 'org.openmobilealliance.groups/', 'TS 24.481 6.3.13.3.2.3 p2', GRP + 'p3')
    for message in groups:
        if message not in servers:
            token = '<mcptt-access-token' in message['body']
            step = bare(header(message, 'p-asserted-identity'))
            gms(step, 'the client is identified by its access token', 'TS 24.481 6.3.13.3.2.2 p2 c)', token and 200 in answers(message['call_id'], 'SUBSCRIBE'), 'token; 200', f'{token}; {answers(message["call_id"], "SUBSCRIBE")}')
    totals = [out.write(TITLES) for out in (outs if len(args.verdicts) > 1 else outs[:1])]
    print(json.dumps(dict(check='subscription-conformance', checks=totals)))


if __name__ == '__main__':
    main()
