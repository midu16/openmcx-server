#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""The case API of the active MCVideo and MCPTT server probes (mcv_conformance.py and mcp_conformance.py run the
cases; MCV_PROBE.md and MCP_PROBE.md explain them).

Service: one lab serves one MC service. The driver sets it with use_service('mcvideo' | 'mcptt') before the cases load
(mcvideo by default); the step builders, the Lab, the captures and the crafted UA's job then use that service's PSI,
info body (VIDEO_INFO or MCPTT_INFO), MC service IDs, server container and media plane control codec (mcv_tc for TS
24.581 transmission control, mcp_fc for TS 24.380 floor control). MCVideo cases keep the MCVideo names (PSI,
VIDEO_INFO, LOCATION_INFO); MCPTT cases use MCPTT_PSI, MCPTT_INFO, MCPTT_LOCATION_INFO or SERVICE / info_type().

A case is a function registered with @case; it runs crafted UAs (mcv_sip.py) in the lab's probe container with
t.run(...), real clients with t.client(...), and records checks with t.check(...):

    from mcv_probe import case, S, ref, warnings, part, xml_text

    @case('MV.group.1', 'An INVITE for a group that does not exist is refused')
    def _(t):
        r = t.run(uas={'A': 'probe-a'}, steps=[S.group_call('inv', 'sip:nogroup@mcx.test')])
        t.check('INVITE for an unknown group', 'refused with 404', ref('24.281@19.6.0:9.2.1.4.2/p2/6)b)'),
                r.status('inv') == 404, 404, r.status('inv'))

Everything here is stdlib; the message dicts are those of Run.messages (see Run.message).
"""

import json
import re
import struct
import subprocess
import time
import xml.etree.ElementTree as ET
from pathlib import Path

from mcv_sip import SCRIPT
import mcp_fc
import mcv_tc

DOMAIN = 'mcx.test'
PSI = f'sip:mcvideo@{DOMAIN}'
VIDEO_INFO = 'application/vnd.3gpp.mcvideo-info+xml'
LISTS = 'application/resource-lists+xml'
SDP = 'application/sdp'
PIDF = 'application/pidf+xml'
CONFERENCE = 'application/conference-info+xml'
LOCATION_INFO = 'application/vnd.3gpp.mcvideo-location-info+xml'
NS = 'urn:3gpp:ns:mcvideoInfo:1.0'
MCPTT_PSI = f'sip:mcptt@{DOMAIN}'
MCPTT_INFO = 'application/vnd.3gpp.mcptt-info+xml'
MCPTT_LOCATION_INFO = 'application/vnd.3gpp.mcptt-location-info+xml'
MCPTT_NS = 'urn:3gpp:ns:mcpttInfo:1.0'

# The service settings (TS 24.281 / TS 24.379 annex F.1 info bodies, the server container, the codec of the media plane
# control channel and its SDP format name, the verdict prefix of the runs).
SERVICES = {
    'mcvideo': dict(name='mcvideo', psi=PSI, info=VIDEO_INFO, ns=NS, x='mcvideo', server='mcvideo-server',
                    codec=mcv_tc, control='MCVideo', location=LOCATION_INFO, pcap='mcvp', runs='mcvsrv-probe-',
                    dut='OpenMCX MCVideo server',
                    others=('mcvideo-south', 'mcvideo-part-1', 'mcvideo-part-2')),
    'mcptt': dict(name='mcptt', psi=MCPTT_PSI, info=MCPTT_INFO, ns=MCPTT_NS, x='mcptt', server='mcptt-server',
                  codec=mcp_fc, control='MCPTT', location=MCPTT_LOCATION_INFO, pcap='mcpp', runs='mcpsrv-probe-',
                  dut='OpenMCX MCPTT server', others=('mcptt-south', 'mcptt-part-1', 'mcptt-part-2')),
    # no UDP control channel: the "media" capture is the server's TCP but SIP (MSRP, HTTPS); mcd_lib.py has the MCData
    # step builders and decoders
    'mcdata': dict(name='mcdata', psi=f'sip:mcdata@{DOMAIN}', info='application/vnd.3gpp.mcdata-info+xml',
                   ns='urn:3gpp:ns:mcdataInfo:1.0', x='mcdata', server='mcdata-server', codec=None, control='MCData',
                   location='application/vnd.3gpp.mcdata-location-info+xml', pcap='mcdp', runs='mcdsrv-probe-',
                   dut='OpenMCX MCData server', others=('mcdata-part-1', 'mcdata-part-2'),
                   media_filter='tcp and not port 5060'),
}
SERVICE = SERVICES['mcvideo']


def use_service(name):
    """The MC service of the run (the driver, before the cases load): 'mcvideo' or 'mcptt'."""
    global SERVICE
    SERVICE = SERVICES[name]
    return SERVICE


def info_type():
    """The content type of the run's service info body (VIDEO_INFO or MCPTT_INFO)."""
    return SERVICE['info']

CASES = {}
JWT = re.compile(r'eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+')


class Case:
    def __init__(self, case_id, title, fn, family, slow):
        self.id, self.title, self.fn, self.family, self.slow = case_id, title, fn, family, slow


def case(case_id, title, slow=False):
    """Register a case: case_id 'MV.<family>.<n>' (the verdict directory), title (the verdict's title)."""
    family = case_id.split('.')[1]

    def wrap(fn):
        if case_id in CASES:
            raise RuntimeError(f'case {case_id} registered twice')
        CASES[case_id] = Case(case_id, title, fn, family, slow)
        return fn

    return wrap


def ref(*req_ids):
    """The dashboard ref of rows: '24.281@19.6.0:9.2.1.4.1.1/p2/3)' -> 'TS 24.281 9.2.1.4.1.1 p2 3)'; several
    joined with '; '. A ref already in the 'TS ...' form passes unchanged."""
    out = []
    for r in req_ids:
        if r.startswith('TS '):
            out.append(r)
            continue
        spec, _, path = r.partition(':')
        spec = spec.split('@')[0]
        words = path.split('/')
        out.append(' '.join([f'TS {spec}', words[0]] + words[1:]))
    return '; '.join(out)


# ------------------------------------------------------------------------------
# Message helpers (a message: Run.message's dict, or a capture message of verify_private_call.timed_messages)
def header(m, name, default=''):
    """The first value of a header field (case-insensitive name), default when absent."""
    values = (m or {}).get('headers', {}).get(name.lower()) or []
    return values[0] if values else default


def headers(m, name):
    """Every value of a header field, each comma-separated value apart for the fields RFC 3261 allows to combine."""
    values = (m or {}).get('headers', {}).get(name.lower()) or []
    if name.lower() in ('warning', 'record-route', 'route', 'via', 'accept-contact', 'supported', 'require', 'allow'):
        return [x.strip() for v in values for x in split_commas(v)]
    return list(values)


def split_commas(value):
    out, depth, quoted, current = [], 0, False, ''
    for ch in value:
        if ch == '"':
            quoted = not quoted
        elif not quoted and ch == '<':
            depth += 1
        elif not quoted and ch == '>':
            depth -= 1
        if ch == ',' and not quoted and depth == 0:
            out.append(current)
            current = ''
        else:
            current += ch
    if current.strip():
        out.append(current)
    return out


def warnings(m):
    """The Warning header field values of a message: [(code: int, agent, text)] (RFC 3261 section 20.43). The MC
    warning code of TS 24.281 clause 4.4 is the text's leading number (399 <agent> "<mc code> <text>")."""
    out = []
    for v in headers(m, 'warning'):
        found = re.match(r'\s*(\d{3})\s+(\S+)\s+"(.*)"\s*$', v)
        if found:
            out.append((int(found[1]), found[2], found[3]))
    return out


def mc_warnings(m):
    """The MCVideo warning codes and texts of a message: [(mc code: int, text)] from 399 warnings."""
    out = []
    for code, _, text in warnings(m):
        found = re.match(r'(\d{3})\s+(.*)', text)
        if code == 399 and found:
            out.append((int(found[1]), found[2]))
    return out


def parts(m):
    """The body parts of a message: [(content type, text)] (multipart/mixed split; content types lower case)."""
    if m is None:
        return []
    kind = header(m, 'content-type')
    body = m.get('body', '')
    if not kind.lower().startswith('multipart/'):
        return [(kind.split(';')[0].strip().lower(), body)] if body else []
    found = re.search(r'boundary="?([^";]+)', kind)
    if not found:
        return []
    out = []
    for chunk in body.split('--' + found[1])[1:]:
        if chunk.startswith('--'):
            break
        head, _, text = chunk.lstrip('\r\n').partition('\r\n\r\n')
        kind_found = re.search(r'(?im)^content-type:\s*([^;\r\n]+)', head)
        out.append(((kind_found[1] if kind_found else '').strip().lower(), text.rstrip('\r\n')))
    return out


def part(m, content_type):
    """The text of the first body part of that content type, '' when absent."""
    return next((text for kind, text in parts(m) if kind == content_type.lower()), '')


def _local(tag):
    return tag.rsplit('}', 1)[-1]


def xml_root(text):
    try:
        return ET.fromstring(text.encode()) if text and text.strip() else None
    except ET.ParseError:
        return None


def xml_all(text, tag):
    """Every element of that local name (any namespace) in an XML text."""
    root = xml_root(text)
    return [] if root is None else [e for e in root.iter() if _local(e.tag) == tag]


def xml_text(text, tag, default=None):
    """The text of the first element of that local name, with its child text (e.g. <mcvideo-request-uri> gives the
    <mcvideoURI> inside); default when the element is absent."""
    found = xml_all(text, tag)
    if not found:
        return default
    return ''.join(found[0].itertext()).strip()


def xml_attr(text, tag, attribute, default=None):
    found = xml_all(text, tag)
    return found[0].get(attribute, default) if found else default


def sdp(m):
    return part(m, SDP)


def sdp_fmtp(text, fmt='MCVideo'):
    """The a=fmtp parameters of a format: {name: value or True} (e.g. mc_queueing: True, mc_priority: '5')."""
    found = re.search(rf'(?m)^a=fmtp:{re.escape(fmt)} ?(.*?)\r?$', text or '')
    out = {}
    if found:
        for item in found[1].split(';'):
            item = item.strip()
            if item:
                k, eq, v = item.partition('=')
                out[k.strip()] = v.strip() if eq else True
    return out


def sdp_media(text):
    """The m-lines of an SDP: [{"media", "port", "proto", "formats", "attributes": [...]}]."""
    out = []
    for line in (text or '').replace('\r\n', '\n').split('\n'):
        if line.startswith('m='):
            words = line[2:].split()
            out.append(dict(media=words[0], port=int(words[1]), proto=words[2], formats=words[3:], attributes=[]))
        elif line.startswith('a=') and out:
            out[-1]['attributes'].append(line[2:])
    return out


def tc_field(entry, name):
    """The decoded value of a transmission control field (by name of mcv_tc.FIELDS) of a Run.tc entry, None when absent."""
    for f in (entry or {}).get('fields', []):
        if f[0] == name:
            return f[1]
    return None


def tc_fields(entry):
    return [f[0] for f in (entry or {}).get('fields', [])]


# ------------------------------------------------------------------------------
def parse_message(text):
    head, _, body = text.partition('\r\n\r\n')
    lines = head.split('\r\n')
    fields = {}
    compact = {'i': 'call-id', 'f': 'from', 't': 'to', 'v': 'via', 'm': 'contact', 'l': 'content-length',
               'c': 'content-type', 'k': 'supported', 'o': 'event', 'r': 'refer-to', 'b': 'referred-by',
               'x': 'session-expires'}
    for line in lines[1:]:
        if ':' in line:
            k, v = line.split(':', 1)
            k = k.strip().lower()
            fields.setdefault(compact.get(k, k), []).append(v.strip())
    request = not lines[0].startswith('SIP/2.0')
    m = dict(line=lines[0], request=request, headers=fields, body=body, raw=text)
    if request:
        m['method'], m['uri'], m['status'] = lines[0].split()[0], lines[0].split()[1], None
    else:
        m['method'], m['uri'], m['status'] = None, None, int(lines[0].split()[1])
    m['call_id'] = (fields.get('call-id') or [''])[0]
    m['cseq'] = (fields.get('cseq') or [''])[0]
    m['cseq_method'] = m['cseq'].split()[-1] if m['cseq'] else ''
    return m


class Run:
    """The outcome of one crafted-UA job: every message and transmission control packet, each step's transaction."""

    def __init__(self, out, job):
        self.job, self.ok, self.errors = job, out.get('ok', False), out.get('errors', [])
        self.steps, self.uas = out.get('steps', {}), out.get('uas', {})
        self.log = out.get('log', [])
        self.by_id = {}
        self.messages = []
        for e in self.log:
            if e['kind'] == 'sip':
                m = parse_message(e['text'])
                m.update(id=e['id'], time=e['t'], ua=e['ua'], dir=e['dir'], step=e.get('step'), conn=e.get('conn'))
                self.messages.append(m)
                self.by_id[e['id']] = m
            elif e['kind'] in ('tc', 'media', 'http', 'msrp'):
                self.by_id[e['id']] = e
        self.tc_entries = [e for e in self.log if e['kind'] == 'tc']

    # Steps
    def step(self, name):
        return self.steps.get(name) or {}

    def sent(self, name):
        """The request a step sent last (the one with credentials after a challenge)."""
        ids = self.step(name).get('sent') or []
        return self.by_id.get(ids[-1]) if ids else None

    def final(self, name):
        """The final response to a step's request (None when none came in its timeout)."""
        return self.by_id.get(self.step(name).get('final'))

    def status(self, name):
        """The status code of a step's final response, None when none came."""
        m = self.final(name)
        return m['status'] if m else None

    def responses(self, name):
        """Every response to a step's request (provisional and final, after the challenge's)."""
        return [self.by_id[i] for i in self.step(name).get('responses') or [] if i in self.by_id]

    def received(self, name):
        """The request an expect step claimed (None when none came)."""
        return self.by_id.get(self.step(name).get('received'))

    def answer(self, request):
        """The responses this UA sent to a received request (same Call-ID and CSeq)."""
        return [m for m in self.messages if m['dir'] == 'out' and not m['request'] and m['call_id'] == request['call_id']
                and m['cseq'] == request['cseq']]

    def incoming(self, ua=None, method=None, after=None, call_id=None):
        """The requests the UAs received (ua: the UA name), in time order."""
        return [m for m in self.messages if m['dir'] == 'in' and m['request'] and (ua is None or m['ua'] == ua)
                and (method is None or m['method'] == method) and (after is None or m['time'] >= after)
                and (call_id is None or m['call_id'] == call_id)]

    def in_dialog(self, name, ua=None):
        """Every message of the dialog of a step (its Call-ID), both directions, in time order."""
        call_id = self.step(name).get('call_id') or (self.received(name) or {}).get('call_id')
        return [m for m in self.messages if m['call_id'] == call_id and (ua is None or m['ua'] == ua)]

    def tc(self, ua=None, direction='in', msg=None, after=None):
        """The transmission control packets (entries: msg, app, subtype, ssrc, fields [[name, value, hex]], source/dest,
        t) a UA received (direction 'in') or sent ('out')."""
        return [e for e in self.tc_entries if (ua is None or e['ua'] == ua) and e['dir'] == direction
                and (msg is None or e.get('msg') == msg) and (after is None or e['t'] >= after)]

    def tc_of(self, name):
        """The transmission control entry of a tc or tc_wait step (None when the awaited message did not come)."""
        return self.by_id.get(self.step(name).get('tc'))

    def http(self, name):
        """The entry of an http step: method, url, status, response_headers, response_hex (MCData)."""
        return self.by_id.get(self.step(name).get('http')) or {}

    def msrp(self, name):
        """The complete MSRP message an msrp_wait step got: type, hex, message_id, method, t; None when none came."""
        return self.step(name).get('message')

    def msrp_status(self, name):
        """The status code the server answered to the last SEND of an msrp_send step, None without an answer."""
        return self.step(name).get('status')

    def ua(self, name):
        """A UA's identities: user, ip, port, identity, mcvideo_id, mcptt_id, client_id."""
        return self.uas.get(name, {})

    def summary(self):
        lines = []
        for m in self.messages:
            w = ' '.join(f'[{c} {t}]' for c, _, t in warnings(m))
            lines.append(f"{m['time']:.3f} {m['ua']} {m['dir']:3} {m['line'][:90]} {w}")
        return '\n'.join(lines)


# ------------------------------------------------------------------------------
class S:
    """Step builders: each returns a step dict of mcv_sip.py (any key can be added or overridden with **kw)."""

    @staticmethod
    def info(session_type=None, request_uri=None, client_id='{{client_id}}', extra='', **elements):
        """An application/vnd.3gpp.mcvideo-info+xml body (TS 24.281 annex F.1): <mcvideo-Params> with
        <session-type>, <mcvideo-request-uri>, <mcvideo-client-id>, then elements given as name=value (a plain text
        element, e.g. emergency_ind='true' -> <emergency-ind>true</emergency-ind>; a value '<...>' is put in as XML),
        then extra (raw XML inside <mcvideo-Params>). For MCPTT the application/vnd.3gpp.mcptt-info+xml body (TS
        24.379 annex F.1: <mcpttinfo>, <mcptt-Params>, <mcptt-request-uri>, <mcpttURI> ...)."""
        x, ns = SERVICE['x'], SERVICE['ns']
        out = [f'<?xml version="1.0"?><{x}info xmlns="{ns}"><{x}-Params>']
        if session_type:
            out.append(f'<session-type>{session_type}</session-type>')
        if request_uri:
            out.append(f'<{x}-request-uri type="Normal"><{x}URI>{request_uri}</{x}URI></{x}-request-uri>')
        if client_id:
            out.append(f'<{x}-client-id type="Normal"><{x}String>{client_id}</{x}String></{x}-client-id>')
        for name, value in elements.items():
            tag = name.replace('_', '-')
            out.append(f'<{tag}>{value}</{tag}>')
        out.append(extra)
        out.append(f'</{x}-Params></{x}info>')
        return ''.join(out)

    @staticmethod
    def flag(tag, value):
        """A wrapped info boolean (annex F.1: <tag type="Normal"><mcpttBoolean>v</mcpttBoolean></tag>, or
        mcvideoBoolean), e.g. S.flag('emergency-ind', True), for S.info's extra."""
        x = SERVICE['x']
        return f'<{tag} type="Normal"><{x}Boolean>{"true" if value else "false"}</{x}Boolean></{tag}>'

    @staticmethod
    def uri(tag, value):
        """A wrapped info URI (<tag type="Normal"><mcpttURI>v</mcpttURI></tag>), e.g. <mcptt-calling-user-id>."""
        x = SERVICE['x']
        return f'<{tag} type="Normal"><{x}URI>{value}</{x}URI></{tag}>'

    @staticmethod
    def string(tag, value):
        """A wrapped info string (<tag type="Normal"><mcpttString>v</mcpttString></tag>)."""
        x = SERVICE['x']
        return f'<{tag} type="Normal"><{x}String>{value}</{x}String></{tag}>'

    @staticmethod
    def lists(uris):
        """An application/resource-lists+xml body (RFC 4826) with one <entry> per URI."""
        return ('<?xml version="1.0" encoding="UTF-8"?><resource-lists xmlns="urn:ietf:params:xml:ns:resource-lists">'
                '<list>' + ''.join(f'<entry uri="{u}"/>' for u in uris) + '</list></resource-lists>')

    @staticmethod
    def invite(name, info, lists=None, ua='A', uri=None, sdp=None, extra_parts=(), **kw):
        """An initial INVITE to the service's PSI: SDP offer (sdp: options of mcv_sip Media.sdp: fmtp, omit_media,
        raw, extra, audio_direction, video_direction, video (MCPTT: add a video section); {} = the default offer),
        the service's info body (mcvideo-info, mcptt-info), a resource list."""
        uri = uri or SERVICE['psi']
        parts = [[SERVICE['info'], info]]
        if lists is not None:
            parts.append([LISTS, S.lists(lists)])
        parts += [list(p) for p in extra_parts]
        return dict(do='request', ua=ua, name=name, method='INVITE', uri=uri, sdp={} if sdp is None else sdp,
                    parts=parts, **kw)

    @staticmethod
    def group_call(name, group, ua='A', session_type='prearranged', info_extra='', **kw):
        """A group call INVITE (TS 24.281 clause 9.2.1.2.1.1): session type prearranged (or chat), the group in
        <mcvideo-request-uri>."""
        return S.invite(name, S.info(session_type, group, extra=info_extra), ua=ua, **kw)

    @staticmethod
    def private_call(name, target, ua='A', automatic=True, info_extra='', **kw):
        """A private call INVITE (TS 24.281 clause 10.2.1.1.1): session type private, the callee's MCVideo ID in a
        resource list, Answer-Mode Auto or Manual (RFC 5373)."""
        headers = dict(kw.pop('headers', {}) or {})
        headers.setdefault('Answer-Mode', 'Auto' if automatic else 'Manual')
        return S.invite(name, S.info('private', extra=info_extra), lists=[target], ua=ua, headers=headers, **kw)

    @staticmethod
    def adhoc_call(name, invitees, ua='A', info_extra='', **kw):
        """An ad hoc group call INVITE (TS 24.281 clause 22.2.1.1): session type adhoc, the invitees in a resource
        list."""
        return S.invite(name, S.info('adhoc', extra=info_extra), lists=list(invitees), ua=ua, **kw)

    @staticmethod
    def request(name, method, ua='A', uri=None, dialog=None, parts=None, **kw):
        step = dict(do='request', ua=ua, name=name, method=method, parts=parts or [], **kw)
        if dialog:
            step['dialog'] = dialog
        else:
            step['uri'] = uri or SERVICE['psi']
        return step

    @staticmethod
    def reinvite(name, dialog, ua='A', sdp=None, parts=(), **kw):
        """A re-INVITE in a dialog (sdp: the offer's options, {} for the same media)."""
        return dict(do='request', ua=ua, name=name, method='INVITE', dialog=dialog, sdp={} if sdp is None else sdp,
                    parts=[list(p) for p in parts], **kw)

    @staticmethod
    def bye(name, dialog, ua='A', **kw):
        return dict(do='request', ua=ua, name=name, method='BYE', dialog=dialog, **kw)

    @staticmethod
    def info_request(name, dialog, parts=(), ua='A', **kw):
        return dict(do='request', ua=ua, name=name, method='INFO', dialog=dialog, parts=[list(p) for p in parts], **kw)

    @staticmethod
    def message(name, parts, ua='A', uri=None, **kw):
        """A SIP MESSAGE (e.g. an emergency alert or a location report, TS 24.281 clauses 6.2.8.3, 18)."""
        return dict(do='request', ua=ua, name=name, method='MESSAGE', uri=uri or SERVICE['psi'],
                    parts=[list(p) for p in parts], **kw)

    @staticmethod
    def publish(name, event, parts, ua='A', uri=None, expires='4294967295', **kw):
        headers = dict(kw.pop('headers', {}) or {})
        headers.setdefault('Event', event)
        headers.setdefault('Expires', expires)
        return dict(do='request', ua=ua, name=name, method='PUBLISH', uri=uri or SERVICE['psi'],
                    parts=[list(p) for p in parts], headers=headers, **kw)

    @staticmethod
    def subscribe(name, event, uri, parts=(), ua='A', expires='3600', accept=None, **kw):
        headers = dict(kw.pop('headers', {}) or {})
        headers.setdefault('Event', event)
        headers.setdefault('Expires', expires)
        if accept:
            headers.setdefault('Accept', accept)
        return dict(do='request', ua=ua, name=name, method='SUBSCRIBE', uri=uri, parts=[list(p) for p in parts],
                    headers=headers, **kw)

    @staticmethod
    def refer(name, refer_to, dialog=None, uri=None, ua='A', parts=(), **kw):
        headers = dict(kw.pop('headers', {}) or {})
        headers.setdefault('Refer-To', refer_to)
        step = dict(do='request', ua=ua, name=name, method='REFER', parts=[list(p) for p in parts], headers=headers,
                    **kw)
        if dialog:
            step['dialog'] = dialog
        else:
            step['uri'] = uri or SERVICE['psi']
        return step

    @staticmethod
    def cancel(of, ua='A', name=None, **kw):
        return dict(do='cancel', ua=ua, of=of, name=name or f'cancel-{of}', **kw)

    @staticmethod
    def expect(name, method='INVITE', ua='B', timeout=10, match=None, **kw):
        step = dict(do='expect', ua=ua, name=name, method=method, timeout=timeout, **kw)
        if match:
            step['match'] = match
        return step

    @staticmethod
    def rules(ua, *rules):
        """How a UA answers what it receives from now on; a rule: dict(method=..., status=..., warning=...,
        delay=..., provisional=[...], headers={...}, parts=[...], match=regex, count=n); status None: no answer."""
        return dict(do='rules', ua=ua, rules=list(rules))

    @staticmethod
    def tc(name, dialog, msg, fields=(), ua='A', **kw):
        """A transmission control message (TS 24.581 clause 9.2) to the server's media plane control port of a
        dialog: fields [(field name of mcv_tc.FIELDS or ID, value)]."""
        return dict(do='tc', ua=ua, name=name, dialog=dialog, msg=msg, fields=[list(f) for f in fields], **kw)

    @staticmethod
    def tc_wait(name, dialog, msg, ua='A', timeout=5, **kw):
        return dict(do='tc_wait', ua=ua, name=name, dialog=dialog, msg=msg, timeout=timeout, **kw)

    @staticmethod
    def floor(name, dialog, msg, fields=(), ua='A', ack=False, **kw):
        """An MCPTT floor control message (TS 24.380 clause 8.2, mcp_fc.TYPES, e.g. 'Floor Request') to the server's
        floor control port of a dialog (its m=application MCPTT): fields [(field name of mcp_fc.FIELDS or ID,
        value)], e.g. [('Floor Priority', 5), ('Floor Indicator', mcp_fc.indicator('normal'))]; ack=True sets the
        first subtype bit (a Floor Ack asked for, clause 8.2.2.1). The step 'tc' of an MCPTT lab."""
        return S.tc(name, dialog, msg, fields, ua=ua, ack=ack, **kw)

    @staticmethod
    def floor_wait(name, dialog, msg, ua='A', timeout=5, **kw):
        """Wait for a floor control message from the server on a dialog (since the step began, or since='dialog':
        also one that came before); r.tc_of(name) gives it, None when it did not come. A timer of the server (T1,
        T2, T20 ...) is the time between two entries' 't' (a case over ~30 s is slow=True)."""
        return S.tc_wait(name, dialog, msg, ua=ua, timeout=timeout, **kw)

    @staticmethod
    def rtp(dialog, ua='A', kind='video', count=25, interval=0.04, **kw):
        return dict(do='rtp', ua=ua, dialog=dialog, kind=kind, count=count, interval=interval, **kw)

    @staticmethod
    def wait(seconds):
        return dict(do='wait', seconds=seconds)


# ------------------------------------------------------------------------------
def pcap_udp(path):
    """The UDP datagrams of a pcap file: [(time, src ip, src port, dst ip, dst port, payload)]."""
    raw = Path(path).read_bytes() if Path(path).exists() else b''
    if len(raw) < 24:
        return []
    endian = '<' if raw[:4] in (b'\xd4\xc3\xb2\xa1', b'\x4d\x3c\xb2\xa1') else '>'
    nano = raw[:4] in (b'\x4d\x3c\xb2\xa1', b'\xa1\xb2\x3c\x4d')
    out, offset = [], 24
    while offset + 16 <= len(raw):
        seconds, fraction, captured, _ = struct.unpack_from(endian + 'IIII', raw, offset)
        offset += 16
        packet = raw[offset: offset + captured]
        offset += captured
        if len(packet) < 42 or packet[12:14] != b'\x08\x00':
            continue
        ip = packet[14:]
        ihl = (ip[0] & 15) * 4
        if ip[9] != 17:
            continue
        udp = ip[ihl:]
        sport, dport = struct.unpack_from('!HH', udp, 0)
        address = lambda b: '.'.join(str(x) for x in b)
        out.append((seconds + fraction / (1e9 if nano else 1e6), address(ip[12:16]), sport, address(ip[16:20]), dport,
                    udp[8:]))
    return out


def capture_tc(path, server_ip, since=0.0, until=float('inf'), codec=None):
    """The transmission control packets of the media capture at the MCVideo server: [{"time", "direction" ('to
    server' / 'from server'), "peer", "msg" (mcv_tc.TcMsg)}]. codec: mcv_tc or mcp_fc (MCPTT floor control:
    mcp_fc.FcMsg), by default the run's service's."""
    codec = codec or SERVICE['codec']
    out = []
    for stamp, src, sport, dst, dport, payload in pcap_udp(path):
        if not since <= stamp <= until or not codec.looks_like(payload):
            continue
        for msg in codec.decode(payload):
            direction = 'from server' if src == server_ip else 'to server'
            out.append(dict(time=stamp, direction=direction, peer=f'{dst}:{dport}' if src == server_ip else f'{src}:{sport}',
                            msg=msg))
    return out


class Lab:
    """The running probe lab: compose command, identities, captures. service: 'mcvideo' or 'mcptt' (default the
    run's, use_service); server: its server container (mcvideo-server, mcptt-server)."""

    def __init__(self, compose, project, service=None):
        self.service = service or SERVICE['name']
        self.server = SERVICES[self.service]['server']
        self.compose_file = Path(compose).resolve()
        self.directory = self.compose_file.parent
        self.project = project
        root = Path(__file__).resolve().parents[2]
        self.cli = [str(root / '.cache/deps/docker-compose-linux-x86_64'), '-p', project, '-f', str(self.compose_file)]
        self.site = json.loads((self.directory / 'generated/site.json').read_text())
        self.domain = self.site['domain']
        self.users = {u['username']: u for u in self.site['users']}
        self.groups = {g['id']: g for g in self.site['groups']}
        self.clients = {}
        for role in ('client-a', 'client-b', 'client-c', 'client-d'):
            path = self.directory / f'generated/{role}.json'
            if path.exists():
                self.clients[role] = json.loads(path.read_text())

    def mcvideo_id(self, who):
        """The MCVideo ID of a probe user (probe-a) or a client role (client-b) or a user name (bob)."""
        if who in self.clients:
            return self.clients[who]['mcvideo']['user_id']
        return self.users[who]['mcvideo_id']

    def mcptt_id(self, who):
        """The MCPTT ID of a probe user (probe-a) or a client role (client-b) or a user name (bob)."""
        if who in self.clients:
            return self.clients[who]['mcptt']['user_id']
        return self.users[who]['mcptt_id']

    def user_id(self, who):
        """The MC service ID of the lab's service (mcvideo_id or mcptt_id)."""
        if self.service == 'mcdata':
            return (self.clients[who]['mcdata']['user_id'] if who in self.clients else self.users[who]['mcdata_id'])
        return self.mcptt_id(who) if self.service == 'mcptt' else self.mcvideo_id(who)

    def resource_priority(self, kind='normal'):
        """The Resource-Priority value of the service configuration (site.json service_config <service>
        resource_priority: 'emergency', 'imminent', 'normal'; TS 24.379 clause 6.2.8.1.15), e.g. 'mcpttp.15'."""
        return ((self.site.get('service_config') or {}).get(self.service) or {}).get('resource_priority', {}).get(kind)

    def compose(self, *words, timeout=180):
        return subprocess.run(self.cli + list(words), check=True, capture_output=True, text=True, timeout=timeout).stdout

    def address(self, service):
        cid = self.compose('ps', '-q', service).split()
        if not cid:
            return None
        return subprocess.run(['docker', 'inspect', '-f', '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}', cid[0]],
                              capture_output=True, text=True).stdout.split()[0]


# ------------------------------------------------------------------------------
class Context:
    """What a case function gets (t): run crafted UAs, command real clients, read the captures, record checks."""

    def __init__(self, probe, case_):
        self.probe, self.case, self.lab = probe, case_, probe.lab
        self.started = time.time()
        self.runs = []

    def run(self, uas, steps, teardown=True, settle=1.0, timeout=300):
        """Run crafted UAs: uas {name: 'probe-a' | {"user": "probe-a", "affiliate": [groups], "authorize": bool,
        "register": bool, "answer_mode": "automatic" | "manual"}}; steps of S. Returns a Run (also kept in
        the case's directory as ua-<n>.json)."""
        spec = {name: (dict(user=v) if isinstance(v, str) else dict(v)) for name, v in uas.items()}
        for slot, (name, v) in enumerate(spec.items()):
            v.setdefault('slot', ['probe-a', 'probe-b', 'probe-c', 'probe-n'].index(v['user'])
                         if v['user'] in ('probe-a', 'probe-b', 'probe-c', 'probe-n') else slot)
        job = dict(uas=spec, steps=steps, teardown=teardown, settle=settle, service=self.lab.service)
        done = subprocess.run(self.lab.cli + ['exec', '-T', 'probe', 'python3', '-c', SCRIPT], input=json.dumps(job),
                              capture_output=True, text=True, timeout=timeout)
        line = next((l for l in done.stdout.split('\n') if l.startswith('MCVP-RESULT ')), None)
        if line is None:
            raise RuntimeError('crafted UA: ' + (done.stderr or done.stdout)[-2000:])
        out = json.loads(line[len('MCVP-RESULT '):])
        run = Run(out, job)
        self.runs.append(run)
        self.probe.save(self.case, len(self.runs), out, run)
        if run.errors:
            print(f'  {self.case.id} crafted UA errors: ' + ' | '.join(e.splitlines()[-1] for e in run.errors), flush=True)
        return run

    def client(self, role, text):
        """A command line to a real client (mcx-client --command, e.g. 'mcvideo-call', 'mcvideo-private <id> auto';
        MCPTT: the client's MCPTT commands, e.g. 'call', 'ptt');
        the error text, '' when it was accepted."""
        done = subprocess.run(self.lab.cli + ['exec', '-T', role, 'mcx-client', '--config', f'/config/{role}.json',
                                              '--command', text], capture_output=True, text=True, timeout=30)
        return (done.stderr or done.stdout).strip() if done.returncode else ''

    def check(self, step, name, ref_, result, expected='', actual='', note=''):
        """Record a check of this case: step (the step title its checks are grouped under), name (what is checked),
        ref_ (ref(...) of the rows), result (bool, or 'pass' / 'fail' / 'remark' / 'unchecked' / 'na')."""
        return self.probe.verdicts.check(self.case.id, step, name, ref_, result, expected, actual, note)

    def sip_capture(self, server=None):
        """The SIP messages at the SIP core since the case began (verify_private_call.timed_messages: each message
        once per leg, both legs; keys request, method, status, headers, body, call_id, time). server: the SIP at
        another MCVideo server of a variant lab instead (Probe.extra_sip, e.g. 'mcvideo-south': its requests to and
        from the other MCVideo server do not pass the SIP core)."""
        found = self.probe.extra_sip_messages(server) if server else self.probe.sip_messages()
        return [m for m in found if m['time'] >= self.started - 0.5]

    def tc_capture(self, server=None):
        """The transmission control packets at the MCVideo server since the case began (capture_tc; MCPTT: the floor
        control packets at mcptt-server, mcp_fc.FcMsg). server: another server of a variant lab with its own media
        capture (Probe.extra_media, e.g. 'mcvideo-south', 'mcptt-part-1')."""
        codec = SERVICES[self.lab.service]['codec']
        if server and server != self.lab.server:
            path, ip = self.probe.extra_media[server]
            return capture_tc(path, ip, since=self.started - 0.5, codec=codec)
        return capture_tc(self.probe.media_pcap, self.probe.server_ip, since=self.started - 0.5, codec=codec)

    floor_capture = tc_capture


class Probe:
    """One probe run: the lab, the captures, the verdicts."""

    def __init__(self, lab, verdicts, out_dir):
        self.lab, self.verdicts, self.out_dir = lab, verdicts, Path(out_dir)
        self.artifacts = lab.directory / 'artifacts'
        settings = SERVICES[lab.service]
        self.sip_pcap = self.artifacts / f"{settings['pcap']}-sip.pcap"
        self.media_pcap = self.artifacts / f"{settings['pcap']}-media.pcap"
        self.server_ip = lab.address(lab.server)
        self._sip = (0, [])
        # Variant labs: the media of the other MCVideo servers (mcvideo-south of --mcvideo-temporary-merge) is captured
        # too, {service: (pcap, address)}.
        self.extra_media = {}
        # The split variant (mcv_lab.py prepare --split): the participating servers mcvideo-part-1 and -2.
        for service in settings['others']:
            if service in json.loads(lab.compose_file.read_text()).get('services', {}):
                ip = lab.address(service)
                if ip:
                    self.extra_media[service] = (self.artifacts / f"{settings['pcap']}-media-{service}.pcap", ip)
        # ... and their SIP (the requests between two MCVideo servers go from server to server, not through the SIP
        # core): {service: pcap}.
        self.extra_sip = {service: self.artifacts / f"{settings['pcap']}-sip-{service}.pcap"
                          for service in self.extra_media}
        self._extra_sip = {}

    def start_captures(self):
        """tcpdump at the SIP core (clear SIP over TCP 5060 of the debug-SIP lab) and at the MCVideo (MCPTT) server
        (UDP: media and transmission (floor) control), into the lab's artifacts."""
        media = SERVICES[self.lab.service].get('media_filter', 'udp')
        extra = [(f'media-{service}', service, path, media) for service, (path, _) in self.extra_media.items()]
        extra += [(f'sip-{service}', service, path, 'tcp port 5060') for service, path in self.extra_sip.items()]
        for kind, service, path, flt in [('sip', 'sip-core', self.sip_pcap, 'tcp port 5060'),
                                         ('media', self.lab.server, self.media_pcap, media)] + extra:
            path.unlink(missing_ok=True)
            name = f'{self.lab.project}-mcvcap-{kind}'
            subprocess.run(['docker', 'rm', '-f', name], capture_output=True)
            subprocess.run(['docker', 'run', '-d', '--name', name, '--network', f'container:{self.lab.project}-{service}-1',
                            '--cap-drop', 'ALL', '--cap-add', 'NET_RAW', '--cap-add', 'DAC_OVERRIDE', '-v',
                            f'{self.artifacts}:/out', 'openmcx-dev:0.6', 'tcpdump', '-Z', 'root', '-i', 'eth0', '-U',
                            '-s', '0', '-w', f'/out/{path.name}', flt], check=True, capture_output=True)
        end = time.time() + 30
        while time.time() < end and not (self.sip_pcap.exists() and self.media_pcap.exists()
                                         and all(path.exists() for path, _ in self.extra_media.values())
                                         and all(path.exists() for path in self.extra_sip.values())):
            time.sleep(0.5)
        time.sleep(1.5)

    def stop_captures(self):
        for kind in ['sip', 'media'] + [f'{k}-{service}' for service in self.extra_media for k in ('media', 'sip')]:
            name = f'{self.lab.project}-mcvcap-{kind}'
            subprocess.run(['docker', 'stop', name], capture_output=True, timeout=60)
            subprocess.run(['docker', 'rm', '-f', name], capture_output=True)

    def sip_messages(self):
        from verify_private_call import timed_messages
        size = self.sip_pcap.stat().st_size if self.sip_pcap.exists() else 0
        if size != self._sip[0]:
            self._sip = (size, timed_messages(self.sip_pcap) if size > 24 else [])
        return self._sip[1]

    def extra_sip_messages(self, service):
        """The SIP messages captured at another MCVideo server of a variant lab (extra_sip), as sip_messages."""
        from verify_private_call import timed_messages
        path = self.extra_sip[service]
        size = path.stat().st_size if path.exists() else 0
        if size != self._extra_sip.get(service, (0, []))[0]:
            self._extra_sip[service] = (size, timed_messages(path, errors='surrogateescape' if self.lab.service == 'mcdata' else 'replace') if size > 24 else [])
        return self._extra_sip.get(service, (0, []))[1]

    def save(self, case_, number, out, run):
        """The crafted UA's output beside the case's verdict.json, access tokens redacted."""
        directory = self.out_dir / case_.id
        directory.mkdir(parents=True, exist_ok=True)
        text = JWT.sub('<access token>', json.dumps(out, indent=0))
        (directory / f'ua-{number}.json').write_text(text + '\n')
        (directory / f'ua-{number}.txt').write_text(run.summary() + '\n')
