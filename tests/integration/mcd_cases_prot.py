#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Active MCData server probe, family prot, the protected lab with separate servers (mcd_lab.py prepare --split --protected,
project mcdpx): each crafted UA uploads a CSK made from the lab KMS's secrets (mcv_keys.py) at its service authorisation, the
servers share SPKs. The protected content is made and opened with the conformance suite's own code (mcvc.xmlenc, mcvc.xmlsig,
mcvc.mcdatamsg), which shares none with the servers. On a lab without keys the cases record one 'unchecked' and end."""

import contextlib
import json
import re
import uuid

import mcv_keys
from mcd_cases_emadhoc import adhoc
from mcd_lib import (D, INFO, LISTS, M, PAYLOAD, PSI, S, SIGNALLING, accepted, agent, case, header, info, octets, refused, req, uas, user)
from mcvc import xmlenc, xmlsig
from mcvc.xmlbody import confidentiality_key

SIGNED = 'application/vnd.3gpp.mcptt-signed+xml'
POC = 'application/poc-settings+xml'
ATTRIBUTES = xmlenc.URI_ATTRIBUTES[LISTS]


class Keys:
    """The keys of a run: a CSK for each user named, and the SPKs of the lab's servers."""

    def __init__(self, t, *names):
        generated = t.lab.directory / 'generated'
        self.ok = bool(json.loads((generated / 'mcdata-server.json').read_text()).get('security'))
        if not self.ok:
            t.check('lab', 'a protected lab (prepare --split --protected)', '', 'unchecked', 'security configured', 'none')
            return
        kms = mcv_keys.Kms(mcv_keys.authority_text(t.lab))
        self.csk = {n: mcv_keys.Csk(kms, user(n), PSI) for n in names}
        self.fresh = lambda n: mcv_keys.Csk(kms, user(n), PSI)
        self.spks = {}
        for file in generated.glob('mcdata-*.json'):
            for peer in (json.loads(file.read_text())['mcdata'].get('servers') or {}).values():
                if 'spk' in peer:
                    self.spks[peer['spk']['id']] = (bytes.fromhex(peer['spk']['key']), peer['service_uri'], b'')

    def agent(self, name, **kw):
        return agent(name, csk=self.csk[name].upload, **kw)

    def xml(self, csk, text, elements=xmlenc.MCDATA_INFO_ELEMENTS, fault=None):
        """An XML body with its sensitive elements and URI attributes encrypted under a user's CSK."""
        return xmlenc.protect(text, csk.key, csk.csb_id, csk.user, elements, ATTRIBUTES, fault)

    def sealed(self, name, clear):
        return octets(M.seal(clear, self.csk[name].key, self.csk[name].csb_id))

    def of(self, name):
        c = self.csk[name]
        return {c.csb_id: (c.key, c.user, b'')}


def raw_parts(m):
    """[(content type, Content-ID, octets)] of a message (parts() of mcv_probe.py is for text)."""
    body = (m or {}).get('body', '')
    found = re.search(r'boundary="?([^";]+)', header(m, 'content-type') or '') if m else None
    if not found:
        return []
    out = []
    for chunk in body.split('--' + found[1])[1:-1]:
        head, _, text = chunk.partition('\r\n\r\n')
        kind, cid = (re.search(rf'(?im)^{n}:\s*<?([^;>\r\n]+)', head) for n in ('content-type', 'content-id'))
        out.append(((kind[1] if kind else '').strip().lower(), cid[1] if cid else None, text[:-2]))
    return out


def body_of(m, kind):
    return next((text for k, _, text in raw_parts(m) if k == kind), '')


def bytes_of(text):
    return text.encode('utf-8', 'surrogateescape') if any(0xD800 <= ord(c) for c in text) else text.encode('latin-1')


def open_element(text, name, keys):
    """(clear content, key id) of an encrypted element; (its text, None) of a clear one."""
    found = re.search(rf'<{name}\b[^>]*>(.*?)</{name}>', text, re.S)
    if not found:
        return None, None
    if 'EncryptedData' not in found[1]:
        return re.sub(r'<[^>]+>', '', found[1]), None
    kid = xmlenc.key_id_of(re.search(r'KeyName>([^<]+)<', found[1])[1])
    if kid not in keys:
        return None, kid
    key, who, _ = keys[kid]
    plain = xmlenc._open(confidentiality_key(key, kid, who), xmlenc._b64(re.search(r'CipherValue>([^<]+)<', found[1])[1]))
    return plain and re.sub(r'<[^>]+>', '', plain), kid


def open_attribute(text, keys):
    """(clear URI, key id) of the <entry uri> of a resource list; the key id None when it is in the clear."""
    found = re.search(r'<entry\b[^>]*\buri="([^"]+)"', text)
    if not found:
        return None, None
    m = xmlenc.URI_RX.fullmatch(found[1])
    if not m:
        return found[1], None
    kid = xmlenc.key_id_of(m[3])
    if kid not in keys:
        return None, kid
    key, who, _ = keys[kid]
    return xmlenc._open(confidentiality_key(key, kid, who), xmlenc._b64(m[2]) + xmlenc._b64(m[1])), kid


def open_signalling(m, keys):
    """(MCData message, DPPK-ID) of the signalling part of a message; the DPPK-ID None when it is in the clear."""
    data = bytes_of(body_of(m, SIGNALLING))
    if not data or not data[0] & 0x40:
        return (M.decode(data) if data else None), None
    opened = M.open_protected(data, {k: v[0] for k, v in keys.items()})
    return (M.decode(opened.plain) if opened else None), M.protected_key_id(data)


def leg(t, server, text, to_controller):
    """The first MESSAGE between the servers, at a participating one, naming the request type."""
    for m in t.sip_capture(server):
        if m['request'] and m['method'] == 'MESSAGE' and 'sip:mcdata@' in (header(m, 'from') or '') and 'sip:mcdata@' in (header(m, 'to') or '') \
                and text in m['body'] and ('mcdata-part' in (header(m, 'via') or '')) == to_controller:
            return m
    return None


def poc():
    return [POC, '<?xml version="1.0"?><poc-settings xmlns="urn:oma:params:xml:ns:poc:poc-settings" xmlns:mc="urn:3gpp:mcsSettings:1.0"><entity id="{{client_id}}">'
            '<mc:selected-user-profile-index><mc:user-profile-index>1</mc:user-profile-index></mc:selected-user-profile-index></entity></poc-settings>']


@case('MD.prot.1', 'Service authorisation and settings whose encrypted elements cannot be decrypted, or with only one of the two encrypted')
def _(t):
    k = Keys(t, 'probe-a')
    if not k.ok:
        return
    # encrypted on this host, so with the values the UA's placeholders stand for but for the token, which stays clear or a wrong text
    client_id = next(u['client_id'] for u in json.loads((t.lab.directory / 'generated/site.json').read_text())['users'] if u['username'] == 'probe-a')
    login = lambda token: info(None, mcdata_access_token=token, mcdata_client_id=client_id)  # noqa: E731
    settings = info(None, mcdata_request_uri=user('probe-a'), mcdata_client_id=client_id)
    c = [k.fresh('probe-a') for _ in range(4)]
    mikey = lambda x: ['application/mikey', x.upload]  # noqa: E731
    r = t.run(uas(A=agent('probe-a', authorize=False)), [
        S.publish('undecryptable', 'poc-settings', [[INFO, k.xml(c[0], login('x'), fault='tag')], poc(), mikey(c[0])]),
        S.publish('client ID only', 'poc-settings', [[INFO, k.xml(c[1], login('{{token}}'), ('mcdata-client-id',))], poc(), mikey(c[1])]),
        S.publish('clear', 'poc-settings', [[INFO, login('{{token}}')], poc(), mikey(c[2])])])
    refused(t, r, 'undecryptable', 403, 140, req('7.3.1A/p5/2)c)', '7.3.3/p3/3)'))
    refused(t, r, 'client ID only', 403, 140, req('7.3.1A/p5/3)a)', '7.3.3/p3/3)'))
    accepted(t, r, 'clear', req('7.3.3/p3/3)'))
    a = k.csk['probe-a']
    r = t.run(uas(A=k.agent('probe-a')), [
        S.publish('undecryptable', 'poc-settings', [[INFO, k.xml(a, settings, fault='tag')], poc()]),
        S.publish('client ID only', 'poc-settings', [[INFO, k.xml(a, settings, ('mcdata-client-id',))], poc()]),
        S.publish('both', 'poc-settings', [[INFO, k.xml(a, settings)], poc()], headers={'SIP-If-Match': '{{etag}}'})])
    refused(t, r, 'undecryptable', 403, 140, req('7.3.1A/p6/2)c)', '7.3.4/p2/3)'))
    refused(t, r, 'client ID only', 403, 140, req('7.3.1A/p6/3)a)', '7.3.4/p2/3)'))
    accepted(t, r, 'both', req('7.3.4/p2/3)'))


def protected_sds(k, name, message):
    """An SDS of probe-a to probe-b with every sensitive content protected under probe-a's CSK."""
    a = k.csk['probe-a']
    return D.message(name, [[INFO, k.xml(a, info('one-to-one-sds', mcdata_client_id='urn:uuid:' + str(uuid.uuid4())))], [LISTS, k.xml(a, S.lists([user('probe-b')]))],
                            [SIGNALLING, k.sealed('probe-a', M.sds_signalling(uuid.uuid4(), message, None, None))], [PAYLOAD, octets(M.data_payload(('protected', 'TEXT')))]])


@case('MD.prot.2', 'An SDS between protected clients of two servers: opened and protected again on each leg, signed between the servers')
def _(t):
    k = Keys(t, 'probe-a', 'probe-b')
    if not k.ok:
        return
    mid = uuid.uuid4()
    r = t.run(uas(A=k.agent('probe-a', affiliate=['data-open']), B=k.agent('probe-b', affiliate=['data-open'])), [protected_sds(k, 'sds', mid), S.expect('got', 'MESSAGE', ua='B', timeout=5, match='one-to-one-sds'), S.wait(0.5)])
    accepted(t, r, 'sds', req('6.6.3.3/p2', '6.5.2.5/p2/3)a)'))
    up, down, got = leg(t, 'mcdata-part-1', 'one-to-one-sds', True), leg(t, 'mcdata-part-2', 'one-to-one-sds', False), r.received('got')
    same = lambda x: x is not None and x.get('Message ID') == mid.bytes  # noqa: E731
    # the signalling message
    m, kid = open_signalling(up, k.spks)
    t.check('sds', 'to the controlling server: the signalling message under the SPK', req('6.6.3.3/p2', '6.6.3.3/p2#2'), same(m) and kid in k.spks, 'opens, under an SPK', (bool(up), kid, m and m.name))
    m, kid = open_signalling(down, k.spks)
    t.check('sds', 'from the controlling server: opened there and sent under the SPK of the other server', req('6.6.3.4/p2', '6.6.3.4/p2#2'), same(m) and kid in k.spks, 'opens, under an SPK', (bool(down), kid, m and m.name))
    m, kid = open_signalling(got, k.of('probe-b'))
    t.check('got', "to the client: under the called client's CSK", req('6.6.3.3/p3', '6.6.3.3/p3#2'), same(m) and kid == k.csk['probe-b'].csb_id, 'opens, under its CSK', (bool(got), kid, m and m.name))
    # the URI attribute of the resource list
    uri, kid = open_attribute(body_of(up, LISTS), k.spks)
    t.check('sds', "the resource list's URI, decrypted from the client's and encrypted again under the SPK in the same body", req('6.5.2.5/p2/3)a)', '6.5.2.5/p2/3)b)i)', '6.5.2.5/p2/3)b)ii)'),
            uri == user('probe-b') and kid in k.spks, user('probe-b'), (uri, kid))
    # signatures
    for name, x in (('to', up), ('from', down)):
        bodies = {cid: text for kind, cid, text in raw_parts(x) if cid and kind != SIGNED}
        check = xmlsig.verify(body_of(x, SIGNED), bodies, k.spks) if body_of(x, SIGNED) else {}
        ids = {s['key_id'] for s in check.get('signatures', [])}
        xml = {cid for kind, cid, _ in raw_parts(x) if kind.endswith('+xml') and kind != SIGNED}
        t.check('sds', f'{name} the controlling server: every XML body signed under the SPK, the SPK-ID named', req('6.5.3.2/p3'),
                bool(ids) and ids <= set(k.spks) and check['signed'] == xml and None not in xml, 'signed, SPK-ID', (ids, check.get('problems'), len(xml)))


@contextlib.contextmanager
def unprotected_servers(t):
    """The MCData service configuration with <allow-signalling-protection> false between servers (CMS), then put back."""
    path = t.lab.directory / 'generated/site.json'
    before = path.read_text()
    services = ('cms', 'mcdata-server', 'mcdata-part-1', 'mcdata-part-2')

    def restart():
        for names in (services[:1], services[1:]):
            t.lab.compose('restart', '-t', '2', *names)
            t.lab.compose('up', '-d', '--wait', '--no-recreate', *names)
    site = json.loads(before)
    site['service_config']['mcdata']['protection_between_servers'] = dict(allow_signalling=False)
    path.write_text(json.dumps(site, indent=2) + '\n')
    try:
        restart()
        t.probe.stop_captures()     # the captures at the restarted servers end with them
        t.probe.start_captures()
        yield
    finally:
        path.write_text(before)
        restart()
        t.probe.stop_captures()
        t.probe.start_captures()


@case('MD.prot.3', 'Protected clients of two servers without protection between them: decrypted content goes in the clear, encrypted again for the client')
def _(t):
    k = Keys(t, 'probe-a', 'probe-b')
    if not k.ok:
        return
    with unprotected_servers(t):
        r = t.run(uas(A=k.agent('probe-a', affiliate=['data-open']), B=k.agent('probe-b', affiliate=['data-open'])), [
            protected_sds(k, 'sds', uuid.uuid4()), S.expect('got', 'MESSAGE', ua='B', timeout=5, match='one-to-one-sds'), S.wait(0.5)])
        up = leg(t, 'mcdata-part-1', 'one-to-one-sds', True)
    accepted(t, r, 'sds', req('6.5.2.5/p2/2)c)', '6.5.2.5/p2/3)c)'))
    uri, kid = open_attribute(body_of(up, LISTS), k.spks)
    t.check('sds', "the client's encrypted URI goes in the clear in the same body", req('6.5.2.5/p2/3)c)'), uri == user('probe-b') and kid is None, user('probe-b'), (bool(up), uri, kid))
    text = body_of(up, INFO)
    seen = {n: open_element(text, n, k.spks) for n in ('mcdata-client-id', 'mcdata-calling-user-id')}
    t.check('sds', "the client's encrypted elements go in the clear in the same body", req('6.5.2.5/p2/2)c)'), bool(text) and 'EncryptedData' not in text and any(x[0] for x in seen.values()), 'clear', seen)
    caller, kid = open_element(body_of(r.received('got'), INFO), 'mcdata-calling-user-id', k.of('probe-b'))
    t.check('got', 'the called client gets it under its CSK', req('6.5.2.5/p2/2)c)'), caller == user('probe-a') and kid == k.csk['probe-b'].csb_id, user('probe-a'), (caller, kid))


@case('MD.prot.4', 'End-to-end protected ad hoc group: the preconfigured group in the 200 (OK) to the INVITE and to a determination')
def _(t):
    k = Keys(t, 'probe-a', 'probe-b')
    if not k.ok:
        return
    a = k.csk['probe-a']
    ask = D.message('ask', [[INFO, info('ad-hoc-group-determination', mcdata_client_id='{{client_id}}', end_to_end_security=True)], [LISTS, S.lists([user('probe-b')])]], kind='')
    r = t.run(uas(A=k.agent('probe-a', affiliate=['data-open']), B=k.agent('probe-b', affiliate=['data-open'])), [
        adhoc('session', 'probe-b', info_=dict(end_to_end_security=True)), S.wait(0.7), S.bye('bye', 'session'), S.wait(0.5), adhoc('plain', 'probe-b'), S.wait(0.7), S.bye('bye 2', 'plain'), S.wait(0.5), ask, S.wait(0.5)])
    keys = {a.csb_id: (a.key, a.user, b'')}
    for step, item in (('session', '24.4.2.2/p4/1)a)ii)'), ('ask', '24.4.7.2/p1/6)ii)')):
        m = accepted(t, r, step, req(item))
        got = open_element(m['body'] if m else '', 'preconfigured-group-id', keys)[0]
        t.check(step, 'the preconfigured group whose security the ad hoc group uses', req(item), got == 'sip:adhoc-security@mcx.test', 'sip:adhoc-security@mcx.test', got)
    m = accepted(t, r, 'plain', req('24.4.2.2/p4/1)a)ii)'))
    t.check('plain', 'none without <end-to-end-security>', req('24.4.2.2/p4/1)a)ii)'), bool(m) and 'preconfigured-group' not in m['body'], 'none', bool(m) and 'preconfigured-group' in m['body'])
