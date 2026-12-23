#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Step builders, decoders and check helpers of the MCData probe cases (mcd_cases_<family>.py), on the case API of
mcv_probe.py (case, S, ref, Run, Context) with service "mcdata".

    from mcd_lib import case, D, S, refused, req

    @case('MD.sds.1', 'One-to-one SDS of a user without <allow-transmit-data>')
    def _(t):
        r = t.run(uas={'N': 'probe-n', 'B': 'probe-b'}, steps=[D.sds('sds', to='probe-b', ua='N'), S.wait(1)])
        refused(t, r, 'sds', 403, 200, req('9.2.2.3.1/p1/7)a)'), nobody='B')

The codec of the binary MCData bodies (TS 24.282 clause 15) is mcvc/mcdatamsg.py of the openmcx-conformance-tests
checkout named by MCX_SUITE (default: beside this repository).

Specifications: TS 24.282 V19.7.0 (Rel-19), TS 24.582 V19.0.0 (Rel-19), RFC 4975.
"""

import contextlib
import json
import os
import re
import struct
import sys
import uuid
from pathlib import Path
from xml.sax.saxutils import escape

SUITE = Path(os.environ.get('MCX_SUITE') or Path(__file__).resolve().parents[3] / 'openmcx-conformance-tests')
sys.path.append(str(SUITE))

from mcvc import mcdatamsg as M  # noqa: E402
from mcv_probe import (DOMAIN, LISTS, S, case, header, headers, mc_warnings, part, parts, ref, warnings,  # noqa: E402,F401
                       xml_all, xml_attr, xml_text)
from mcd_lab import SLOTS  # noqa: E402

PSI = f'sip:mcdata@{DOMAIN}'
INFO = 'application/vnd.3gpp.mcdata-info+xml'
SIGNALLING = 'application/vnd.3gpp.mcdata-signalling'
PAYLOAD = 'application/vnd.3gpp.mcdata-payload'
LOCATION = 'application/vnd.3gpp.mcdata-location-info+xml'
ICSI = 'urn:urn-7:3gpp-service.ims.icsi.mcdata'
# elements of <mcdata-Params> itself; every other one belongs in its <anyExt> (TS 24.282 annex D.1.2)
TOP = {'mcdata-request-uri': 'URI', 'mcdata-calling-user-id': 'URI', 'mcdata-called-party-id': 'URI',
       'mcdata-calling-group-id': 'URI', 'alert-ind': 'Boolean', 'originated-by': 'URI', 'mcdata-client-id': 'String',
       'mcdata-controller-psi': 'URI', 'mcdata-access-token': 'String'}
WRAPPED_EXT = {'functional-alias-URI': 'URI', 'called-functional-alias-URI': 'URI', 'multiple-devices-ind': 'Boolean',
               'location-of-functional-alias-URI': 'URI'}


def req(*items):
    """The refs of TS 24.282 requirement ids without their document: req('9.2.2.3.1/p1/3)'); '582:7.2.2/p1/2.' for TS
    24.582. An item the dashboard's citation grammar cannot name (a dash, "2.+2a)", "9.)") is cited by its exact name."""
    out = []
    for i in items:
        spec, name = ('24.582@19.0.0', i[4:]) if i.startswith('582:') else ('24.282@19.7.0', i)
        path = name.split('/', 2)
        odd = len(path) == 3 and (path[2].startswith('-') or '+' in path[2] or path[2].endswith('.)'))
        out.append(f'TS {spec[:6]} req {spec[:6]}:{name}' if odd else ref(f'{spec}:{name}'))
    return '; '.join(out)


def user(name):
    """The MCData ID of a user name ('probe-b'); a URI passes unchanged."""
    return name if name.startswith('sip:') else f'sip:{name}.mcdata@{DOMAIN}'


def group(name):
    """The URI of a group or functional alias name ('data-field', 'probe-desk.fa')."""
    return name if name.startswith('sip:') else f'sip:{name}@{DOMAIN}'


def info(request_type=None, **elements):
    """An application/vnd.3gpp.mcdata-info+xml body: info('group-sds', mcdata_request_uri=..., emergency_ind=True). With
    <emergency-ind> true and nothing said about it, <alert-ind> false (clause 6.3.7.1.9: valid only with one; None leaves it out)."""
    if elements.get('emergency_ind') is True:
        elements.setdefault('alert_ind', False)
    top, ext = '', ''
    for name, value in elements.items():
        if value is None:
            continue
        tag = name.replace('_', '-').replace('-uri', '-URI') if 'functional_alias' in name else name.replace('_', '-')
        text = ('true' if value else 'false') if isinstance(value, bool) else escape(str(value))
        kind = TOP.get(tag) or WRAPPED_EXT.get(tag)
        xml = f'<{tag} type="Normal"><mcdata{kind}>{text}</mcdata{kind}></{tag}>' if kind else f'<{tag}>{text}</{tag}>'
        if tag in TOP or tag == 'gw-mcdata-usage':  # the latter without a type wrapper
            top += xml
        else:
            ext += xml
    return ('<?xml version="1.0" encoding="UTF-8"?><mcdatainfo xmlns="urn:3gpp:ns:mcdataInfo:1.0"><mcdata-Params>'
            + (f'<request-type>{request_type}</request-type>' if request_type else '') + top
            + (f'<anyExt>{ext}</anyExt>' if ext else '') + '</mcdata-Params></mcdatainfo>')


def octets(data):
    return {'hex': bytes(data).hex()}


def tags(kind):
    """The header fields of an MCData request of a kind (sds, fd, ipconn; '' the plain MCData ones): TS 24.282 clauses
    6.2.4.1 (SIP MESSAGE), 9.2.3.2.1, 10.2.5.2.1 (INVITE)."""
    dot = f'.{kind}' if kind else ''
    enc = (ICSI + dot).replace(':', '%3A')
    return {'Accept-Contact': [f'*;+g.3gpp.mcdata{dot};require;explicit',
                               f'*;+g.3gpp.icsi-ref="{enc}";require;explicit'],
            'P-Preferred-Service': ICSI + dot,
            'Contact': f'<sip:{{{{user}}}}@{{{{ip}}}}:{{{{port}}}};transport=tcp>;+g.3gpp.mcdata{dot};'
                       f'+g.3gpp.icsi-ref="{enc}"'}


class D:
    """Builders of MCData steps (mcv_sip.py steps; any key can be added or overridden with **kw)."""

    @staticmethod
    def message(name, bodies, kind='sds', ua='A', headers=None, **kw):
        """A SIP MESSAGE to the PSI with the feature tag and ICSI of the kind."""
        return S.message(name, bodies, ua=ua, uri=kw.pop('uri', PSI), headers={**tags(kind), **(headers or {})}, **kw)

    @staticmethod
    def sds(name, to=None, group_=None, text='probe', ua='A', request_type=None, disposition=None, conversation=None,
            message=None, lists=None, signalling=True, payload=True, info_=None, application=None, **kw):
        """A standalone SDS over the signalling control plane (TS 24.282 clause 9.2.2.2.1): to one user (a name, an MCData
        ID), to a group (group_), or as lists / request_type say. info_: more MCData-Info elements."""
        extra = dict(info_ or {})
        if (request_type or '').startswith(('ad-hoc-group', 'adhoc-group')):
            extra = {'mcdata_client_id': '{{client_id}}', **extra}
        if group_:
            extra = {'mcdata_request_uri': group(group_), 'mcdata_client_id': '{{client_id}}', **extra}
        if to and lists is None:
            lists = [user(to)]
        bodies = [[INFO, info(request_type or ('group-sds' if group_ else 'one-to-one-sds'), **extra)]]
        if lists:
            bodies.append([LISTS, S.lists(lists)])
        if signalling:
            bodies.append([SIGNALLING, octets(signalling) if isinstance(signalling, bytes) else octets(M.sds_signalling(
                conversation or uuid.uuid4(), message or uuid.uuid4(), disposition, application))])
        if payload:
            bodies.append([PAYLOAD, octets(payload if isinstance(payload, bytes) else M.data_payload((text, 'TEXT')))])
        return D.message(name, bodies, ua=ua, **kw)

    @staticmethod
    def fd(name, url='https://http-proxy:8443/content/mcdata/files/none', to=None, group_=None, ua='A', request_type=None,
           lists=None, signalling=True, info_=None, conversation=None, message=None, disposition=None, metadata=None,
           mandatory=False, application=None, **kw):
        """An FD request using HTTP (TS 24.282 clause 10.2.4.2.1). url: the Location an earlier run's D.upload got
        (uploaded(t, ...)): the URL is inside a binary body with lengths, so no placeholder can stand for it."""
        extra = dict(info_ or {})
        if (request_type or '').startswith(('ad-hoc-group', 'adhoc-group')):
            extra = {'mcdata_client_id': '{{client_id}}', **extra}
        if group_:
            extra = {'mcdata_request_uri': group(group_), 'mcdata_client_id': '{{client_id}}', **extra}
        if to and lists is None:
            lists = [user(to)]
        bodies = [[INFO, info(request_type or ('group-fd' if group_ else 'one-to-one-fd'), **extra)]]
        if lists:
            bodies.append([LISTS, S.lists(lists)])
        if signalling:
            bodies.append([SIGNALLING, octets(signalling if isinstance(signalling, bytes) else M.fd_signalling(
                conversation or uuid.uuid4(), message or uuid.uuid4(), url, disposition, mandatory, metadata, application))])
        return D.message(name, bodies, kind='fd', ua=ua, **kw)

    @staticmethod
    def invite(name, request_type, to=None, group_=None, ua='A', kind='sds', lists=None, info_=None, sdp=None,
               signalling=None, bodies=(), info_part=True, headers=None, **kw):
        """An INVITE for a media plane communication (clauses 9.2.3.2.1, 9.2.4.2.1, 10.2.5.2.1, 20.2.1)."""
        extra = dict(info_ or {})
        if (request_type or '').startswith(('ad-hoc-group', 'adhoc-group')):
            extra = {'mcdata_client_id': '{{client_id}}', **extra}
        if group_:
            extra = {'mcdata_request_uri': group(group_), 'mcdata_client_id': '{{client_id}}', **extra}
        if to and lists is None:
            lists = [user(to)]
        body = [[INFO, info(request_type, **extra)]] if info_part else []
        if lists:
            body.append([LISTS, S.lists(lists)])
        if signalling:
            body.append([SIGNALLING, octets(signalling)])
        options = {} if sdp is None else sdp
        if kind == 'fd' and 'raw' not in options:
            options = {'direction': 'sendonly', 'file_selector': 'name:"probe.txt" type:text/plain size:12', **options}
        return dict(do='request', ua=ua, name=name, method='INVITE', uri=kw.pop('uri', PSI), sdp=options,
                    parts=body + [list(b) for b in bodies], headers={**tags(kind), 'Accept': None, **(headers or {})}, **kw)

    @staticmethod
    def upload(name, content=b'probe file\n', to=None, group_=None, ua='A', file_name='probe.txt', **kw):
        """The upload of a file to the content server (TS 24.282 clause 10.2.2.1); later steps: {{http:<name>:location}}."""
        extra = {'mcdata_calling_user_id': '{{mcdata_id}}'}
        if group_:
            extra['mcdata_request_uri'] = group(group_)
        head = (f'--probe-file\r\nContent-Type: {INFO}\r\n\r\n{info("group-fd" if group_ else "one-to-one-fd", **extra)}\r\n'
                '--probe-file\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; '
                f'filename="{file_name}"\r\nContent-Length: {len(content)}\r\n\r\n').encode()
        return dict(do='http', ua=ua, name=name, method='POST', url='content:/mcdata/files',
                    body=octets(head + content + b'\r\n--probe-file--\r\n'),
                    content_type='multipart/mixed; boundary=probe-file', **kw)

    @staticmethod
    def http(name, method, url, ua='A', json_=None, **kw):
        if json_ is not None:
            kw.update(body=json.dumps(json_), content_type='application/json')
        return dict(do='http', ua=ua, name=name, method=method, url=url, **kw)

    @staticmethod
    def msrp_send(name, dialog, ua='A', data=None, content_type=None, signalling=None, payload=None, **kw):
        """An MSRP SEND: octets (data) of a type, or a multipart of the encoded signalling and payload."""
        step = dict(do='msrp_send', ua=ua, name=name, dialog=dialog, **kw)
        if data is not None:
            step.update(body=octets(data), content_type=content_type)
        else:
            step['parts'] = ([[SIGNALLING, octets(signalling)]] if signalling else []) + (
                [[PAYLOAD, octets(payload)]] if payload else [])
        return step

    @staticmethod
    def msrp_sds(name, dialog, text='probe', ua='A', **kw):
        """An SDS over MSRP (TS 24.582 clause 6.1.1.2.2 / 6.1.2.x): the signalling and payload bodies."""
        return D.msrp_send(name, dialog, ua=ua, signalling=M.sds_signalling(), payload=M.data_payload((text, 'TEXT')), **kw)

    @staticmethod
    def msrp_wait(name, dialog, ua='B', timeout=5, **kw):
        return dict(do='msrp_wait', ua=ua, name=name, dialog=dialog, timeout=timeout, **kw)

    @staticmethod
    def affiliate(name, groups, ua='A', target='{{mcdata_id}}', expires='4294967295', client='{{client_id}}', **kw):
        """An affiliation PUBLISH (clause 8.3.2.1.2) for target: groups [] de-affiliates from all."""
        pidf = ('<?xml version="1.0"?><presence xmlns="urn:ietf:params:xml:ns:pidf" '
                f'xmlns:mc="urn:3gpp:ns:mcdataPresInfo:1.0" entity="{target}"><tuple id="{client}"><status>'
                + ''.join(f'<mc:affiliation group="{group(g)}"/>' for g in groups)
                + f'</status></tuple><mc:p-id>{uuid.uuid4().hex}</mc:p-id></presence>')
        return S.publish(name, 'presence', [[INFO, info(mcdata_request_uri=target)], ['application/pidf+xml', pidf]],
                         ua=ua, uri=PSI, expires=expires, **kw)


FA_NS = 'urn:3gpp:ns:mcdataPresInfoFA:1.0'
REGROUP = 'application/vnd.3gpp.mcdata-regroup+xml'
COMMAND = 'application/vnd.3gpp.mcdata-affiliation-command+xml'
FILTER = 'application/simple-filter+xml'
FOREVER = '4294967295'
LOCATED = ('<location-info xmlns="urn:3gpp:ns:mcdataLocationInfo:1.0">{}</location-info>').format
POSITION = LOCATED('<Report ReportType="Emergency"><CurrentLocation><CurrentCoordinate>'
                   '<longitude type="Normal"><threebytes>93206</threebytes></longitude>'
                   '<latitude type="Normal"><threebytes>4473924</threebytes></latitude>'
                   '</CurrentCoordinate></CurrentLocation></Report>')


def activate(name, aliases, ua='A', target='{{mcdata_id}}', expires=FOREVER, takeover=False, **kw):
    """A functional alias status change PUBLISH (TS 24.282 clause 22.2.1.2): the aliases active afterwards."""
    pidf = (f'<?xml version="1.0"?><presence xmlns="urn:ietf:params:xml:ns:pidf" xmlns:fa="{FA_NS}" entity="{target}">'
            '<tuple id="{{client_id}}"><status>'
            + ''.join(f'<fa:functionalAlias functionalAliasID="{group(a)}"/>' for a in aliases)
            + ('<fa:take-over>true</fa:take-over>' if takeover else '')
            + f'</status></tuple><fa:p-id-fa>{uuid.uuid4().hex}</fa:p-id-fa></presence>')
    return S.publish(name, 'presence', [[INFO, info(mcdata_request_uri=target)], ['application/pidf+xml', pidf]], ua=ua,
                     uri=PSI, expires=expires, **kw)


def watch(name, target='{{mcdata_id}}', ua='A', expires=FOREVER, request_type=None, bodies=(), **kw):
    """A presence SUBSCRIBE: to a user's affiliations (clause 8.2.3), with request_type
    functional-alias-status-determination to its aliases (22.2.1.3), with a filter to group dynamic data (8.2.7)."""
    return S.subscribe(name, 'presence', PSI, [[INFO, info(request_type, mcdata_request_uri=target,
                                                           mcdata_client_id='{{client_id}}')]] + [list(b) for b in bodies],
                       ua=ua, expires=expires, accept='application/pidf+xml', headers={'P-Preferred-Service': ICSI}, **kw)


def group_filter(name):
    """The per-group dynamic data filter of clause 8.3.2.2 / 8.4.2.2: the affiliated users of a group."""
    return [FILTER, '<?xml version="1.0"?><filter-set xmlns="urn:ietf:params:xml:ns:simple-filter"><ns-bindings>'
            '<ns-binding prefix="pidf" urn="urn:ietf:params:xml:ns:pidf"/><ns-binding prefix="mcdataPI10" '
            'urn="urn:3gpp:ns:mcdataPresInfo:1.0"/></ns-bindings><filter id="f1"><what><include>'
            f'//pidf:presence[@entity="{group(name)}"]</include></what></filter></filter-set>'.replace('="s', '=&quot;s')
            .replace('t"]', 't&quot;]')]


def alert(name, group_, on=True, ua='A', originated_by=None, kind='', location=True, **kw):
    """The emergency alert MESSAGE of clause 16.2.1.1 (on) or its cancellation (16.2.1.2)."""
    bodies = [[INFO, info(mcdata_request_uri=group(group_), alert_ind=on, originated_by=originated_by,
                          mcdata_client_id=kw.pop('client', '{{client_id}}'))]]
    return D.message(name, bodies + ([[LOCATION, POSITION]] if on and location else []), kind=kind, ua=ua, **kw)


def adhoc_alert(name, on=True, group_=None, criteria=None, ua='A', originated_by=None, modify=False, alias=None, **kw):
    """The ad hoc group emergency alert MESSAGE of clauses 16.2A.1.1, 16.2A.1.2 (on False) and 16.2A.1.4 (modify)."""
    body = info('ad-hoc-emergency-alert-participant-criteria-modification' if modify else None, mcdata_request_uri=group_,
                adhoc_alert_ind=on, originated_by=originated_by, mcdata_client_id='{{client_id}}',
                comn_participants_criteria=criteria, functional_alias_uri=alias and group(alias))
    return D.message(name, [[INFO, body]] + ([[LOCATION, POSITION]] if on else []), kind='', ua=ua, **kw)


def regroup(name, uri, groups=(), users=(), preconfigured='data-preconf', action='create', ua='A', **kw):
    """The regroup MESSAGE of clauses 23.2.1.1, 23.3.1.1 (create) and 23.2.1.2 (remove)."""
    lists = ''.join(f'<{tag}s-for-regroup>' + ''.join(f'<{tag}>{x}</{tag}>' for x in ids) + f'</{tag}s-for-regroup>'
                    for tag, ids in (('group', [group(g) for g in groups]), ('user', [user(u) for u in users])) if ids)
    pre = f'<preconfigured-group>{group(preconfigured)}</preconfigured-group>' if action == 'create' else ''
    xml = ('<?xml version="1.0"?><mcdataregroup xmlns="urn:3gpp:ns:preconfiguredRegroup:1.0"><mcdataregroup-Params>'
           f'<preconfig-group-id>{pre}</preconfig-group-id><mcdata-regroup-uri><mcdata-regroup-uri>{group(uri)}'
           f'</mcdata-regroup-uri></mcdata-regroup-uri>{lists}<regroup-action>{action}</regroup-action>'
           '</mcdataregroup-Params></mcdataregroup>')
    return D.message(name, [[INFO, info(mcdata_client_id='{{client_id}}')], [REGROUP, xml]], kind='', ua=ua, **kw)


def groups_of(m):
    """The groups an affiliation NOTIFY lists as affiliated (or affiliating), by name."""
    return sorted(x.split(':')[1].split('@')[0] for tag in re.findall(r'<(?:[\w.-]+:)?affiliation\b[^>]*>', m['body'])
                  for x in re.findall(r'group="([^"]+)"', tag) if 'deaffiliat' not in tag) if m else None


def aliases_of(m):
    return sorted(set(re.findall(r'functionalAliasID="sip:([^"@]+)', m['body']))) if m else None


def notified(r, ua, content='application/pidf+xml', after=None):
    """The NOTIFY requests with a body (or body part) of a type that a UA got before the clean-up of the run, whose log-off
    is notified too; oldest first."""
    end = next((e['t'] for e in r.log if e.get('kind') == 'note' and e.get('text') == 'teardown'), float('inf'))
    return [m for m in r.incoming(ua, 'NOTIFY', after=after) if m['time'] < end and content in header(m, 'content-type') + m['body']]


def agent(name, **kw):
    """A crafted UA of a probe user in its slot; affiliate: group names."""
    if 'affiliate' in kw:
        kw['affiliate'] = [group(g) for g in kw['affiliate']]
    return dict(user=name, slot=kw.pop('slot', SLOTS[name]), **kw)


def uas(**names):
    """uas(A='probe-a', B=agent('probe-b', affiliate=['data-field'])): the UAs of a run with their slots."""
    return {k: agent(v) if isinstance(v, str) else v for k, v in names.items()}


def uploaded(t, content=b'probe file\n', to=None, group_=None, user_='probe-a'):
    """Upload a file in a run of its own; its URL ('' when the content server refused it)."""
    r = t.run(uas(A=user_), [D.upload('up', content, to=to, group_=group_)], settle=0.1)
    return r.http('up').get('response_headers', {}).get('location', '')


def events(t, name, service='mcdata-server'):
    """The events of a name the server logged since the case began (its JSON log lines)."""
    services = [service]
    if service == 'mcdata-server' and split_servers(t):
        services += ['mcdata-part-1', 'mcdata-part-2']
    out = t.lab.compose('logs', '--no-log-prefix', '--since', str(int(t.started)), *services)
    found = []
    for line in out.split('\n'):
        if line.startswith('{') and f'"{name}"' in line:
            with contextlib.suppress(ValueError):
                found.append(json.loads(line))
    return [e for e in found if e.get('event') == name]


def split_servers(t):
    """Whether the lab has participating servers apart from the controlling one."""
    return (t.lab.directory / 'generated/mcdata-part-1.json').exists()


def msrp_capture(t, server):
    """The MSRP at a server of the split lab since the case began, in time order: src, dst (addresses), method or status, tid,
    to_path and from_path (lists of MSRP URIs), message_id, range, flag, type, body (octets), time."""
    path, _ = t.probe.extra_media[server]
    raw = path.read_bytes() if path.exists() else b''
    order = '<' if raw[:4] in (b'\xd4\xc3\xb2\xa1', b'\x4d\x3c\xb2\xa1') else '>'
    flows, at = {}, 24
    while at + 16 <= len(raw):
        seconds, micro, size, _ = struct.unpack_from(order + 'IIII', raw, at)
        ip, at = raw[at + 30:at + 16 + size], at + 16 + size
        if len(ip) < 40 or ip[0] >> 4 != 4 or ip[9] != 6 or seconds + micro / 1e6 < t.started - 0.5:
            continue
        tcp = ip[(ip[0] & 15) * 4:struct.unpack_from('!H', ip, 2)[0]]
        sport, dport, seq = struct.unpack_from('!HHI', tcp, 0)
        data = tcp[(tcp[12] >> 4) * 4:]
        if data:
            flows.setdefault((ip[12:16], sport, ip[16:20], dport), {}).setdefault(seq, (data, seconds + micro / 1e6))
    out = []
    for (src, _, dst, _), parts in flows.items():
        stream, starts = b'', []
        for seq in sorted(parts):
            starts.append((len(stream), parts[seq][1]))
            stream += parts[seq][0]
        for m in re.finditer(rb'MSRP (\S+) ([^\r\n]+)\r\n(.*?)-------\1([$+#])\r\n', stream, re.S):
            head, blank, body = m[3].partition(b'\r\n\r\n')
            fields = dict(line.split(': ', 1) for line in head.decode('utf-8', 'replace').split('\r\n') if ': ' in line)
            status = int(m[2][:3]) if m[2][:3].isdigit() else None
            out.append(dict(src='.'.join(map(str, src)), dst='.'.join(map(str, dst)), tid=m[1].decode(), status=status,
                            method=None if status else m[2].decode(), to_path=fields.get('To-Path', '').split(),
                            from_path=fields.get('From-Path', '').split(), message_id=fields.get('Message-ID'),
                            range=fields.get('Byte-Range'), flag=m[4].decode(), type=fields.get('Content-Type', ''),
                            body=body[:-2] if blank else b'', time=max(x for start, x in starts if start <= m.start())))
    return sorted(out, key=lambda x: x['time'])


@contextlib.contextmanager
def server_config(t, changes, file='mcdata-server.json', services=('mcdata-server',)):
    """A server configuration of the lab changed for a case and put back after it: {'mcdata.adhoc.allow': False}; the
    services are restarted with it (about 5 s each time)."""
    path = t.lab.directory / 'generated' / file
    before = path.read_text()
    data = json.loads(before)
    for key, value in changes.items():
        node, names = data, key.split('.')
        for name in names[:-1]:
            node = node.setdefault(name, {})
        node[names[-1]] = value

    def restart():
        t.lab.compose('restart', *services)
        t.lab.compose('up', '-d', '--wait', '--no-recreate', *services)
        if split_servers(t):
            # a controlling server learns which server serves a user from the user's affiliations (LIMITATIONS "Split MCData servers")
            t.run(uas(**{x[-1].upper(): agent(x, affiliate=['data-open']) for x in ('probe-a', 'probe-b', 'probe-c', 'probe-k')}), [S.wait(0.5)])
    path.write_text(json.dumps(data, indent=2) + '\n')
    try:
        restart()
        yield
    finally:
        path.write_text(before)
        restart()


# ------------------------------------------------------------------------------
def body_octets(m, content_type):
    """The octets of a body part (binary, only the CRLF before the boundary removed), None when absent."""
    if m is None:
        return None
    raw, kind = m.get('body', ''), header(m, 'content-type')
    if not kind.lower().startswith('multipart/'):
        return raw.encode('utf-8', 'surrogateescape') if kind.split(';')[0].strip().lower() == content_type else None
    boundary = re.search(r'boundary="?([^";]+)', kind)[1]
    for chunk in raw.split('--' + boundary)[1:]:
        head, blank, data = chunk.partition('\r\n\r\n')
        if blank and re.search(r'(?im)^content-type:\s*' + re.escape(content_type), head):
            return (data[:-2] if data.endswith('\r\n') else data).encode('utf-8', 'surrogateescape')
    return None


def signalling(m):
    """The decoded MCData signalling body of a SIP message (mcdatamsg.Message), None without one."""
    data = body_octets(m, SIGNALLING)
    return M.decode(data) if data else None


def payload(m):
    data = body_octets(m, PAYLOAD)
    return M.decode(data) if data else None


def element(m, name, default=None):
    """An element's text in a message's MCData-Info."""
    return xml_text(part(m, INFO), name, default)


def codes(m):
    """The MC warning codes of a message (TS 24.282 clause 4.9)."""
    return [c for c, _ in mc_warnings(m)] if m else []


def told(r, ua, method=None):
    """What reached a UA of a communication: MESSAGE and INVITE requests with an MCData signalling body, an MCData-Info
    with a <request-type>, or an SDP offer (affiliation, settings and location traffic left out)."""
    return [m for m in r.incoming(ua, method) if m['method'] in ('MESSAGE', 'INVITE')
            and (body_octets(m, SIGNALLING) or element(m, 'request-type') or m['method'] == 'INVITE')]


def answered(r, *steps):
    """Whether the requests of the steps got a final response (of all named steps with a request when none is given): what
    makes the absence of a message evidence."""
    steps = steps or [n for n, s in r.steps.items() if s.get('sent')]
    return bool(steps) and all(r.final(s) for s in steps)


def refused(t, r, step, status, code, refs, nobody=(), title=None):
    """The request of a step is refused with a status and (code) an MC warning, and no named UA got anything of it."""
    m = r.final(step)
    got = f"{m['status'] if m else 'no answer'} {codes(m) or ''}".strip()
    ok = bool(m) and m['status'] == status and (code is None or code in codes(m))
    t.check(title or step, f'refused with {status}' + (f' and warning {code}' if code else ''), refs, ok,
            f'{status}' + (f' [{code}]' if code else ''), got)
    for ua in [nobody] if isinstance(nobody, str) else nobody:
        n = [x['line'] for x in told(r, ua)]
        # without an answer to the request, its absence at the recipient proves nothing
        t.check(title or step, f'nothing reaches {ua}', refs, bool(m) and not n, 'nothing', n or ('nothing' if m else 'no answer'))
    return m


def accepted(t, r, step, refs, status=200, title=None):
    """The request of a step is accepted; a standalone SDS or FD request (MESSAGE) with 200 or 202 (RFC 3428 clause 7)."""
    m = r.final(step)
    if status == 200 and m and m['status'] == 202 and (r.sent(step) or {}).get('method') == 'MESSAGE':
        status = 202
    t.check(title or step, f'answered {status}', refs, bool(m) and m['status'] == status, status,
            f"{m['status']} {codes(m) or ''}".strip() if m else 'no answer')
    return m
