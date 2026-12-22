#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Active MCPTT server probe, family session, the protected lab (lab-mcpp.sh --protected: prepare --protected
--xml-protection, project mcppp): MP.session.300-399. The crafted UA uploads a CSK made by mcv_keys.py from the lab
KMS's secrets (TS 33.180 clause 9.2.1.3) at its service authorisation; ports of MV.session.101-103. On another lab
these cases record one 'na' check and are not written.
"""

import base64
import json
import re
import tempfile
import threading
import time

from mcp_cases_session import R, field_group, needs_lab
from mcv_probe import MCPTT_INFO, S, case, mc_warnings, part, xml_text

ICSI = 'urn:urn-7:3gpp-service.ims.icsi.mcptt'


def show(m):
    if not m:
        return None
    return f'{m.get("status")} {mc_warnings(m)}'


def protected(t):
    if not needs_lab(t, 'prot'):
        return None
    import mcv_keys
    if mcv_keys.lab_kms(t.lab) is None:
        t.check('lab', 'a protected lab (--protected --xml-protection)', 'TS 24.379 6.6.2', 'na',
                'confidentiality protection on', 'off', 'run on lab-mcpp.sh --protected')
        return None
    return mcv_keys


def encrypted(element, inner, csk, garbage=False):
    """<element type="Encrypted"> with its content encrypted under the CSK (garbage: a cipher value that does not open
    under it, the CSK's KeyName kept)."""
    data = csk.encrypted_data(inner)
    if garbage:
        data = re.sub(r'<xenc:CipherValue>[^<]+<', '<xenc:CipherValue>' + 'A' * 40 + '<', data)
    return f'<{element} type="Encrypted">{data}</{element}>'


def clear(element, inner):
    return f'<{element} type="Normal">{inner}</{element}>'


def info(*elements):
    return ('<?xml version="1.0"?><mcpttinfo xmlns="urn:3gpp:ns:mcpttInfo:1.0"><mcptt-Params>'
            + ''.join(elements) + '</mcptt-Params></mcpttinfo>')


def poc(client_id):
    return ['application/poc-settings+xml',
            '<?xml version="1.0"?><poc-settings xmlns="urn:oma:params:xml:ns:poc:poc-settings" '
            f'xmlns:mc="urn:3gpp:mcsSettings:1.0"><entity id="{client_id}"><am-settings><answer-mode>automatic'
            '</answer-mode></am-settings><mc:selected-user-profile-index><mc:user-profile-index>1'
            '</mc:user-profile-index></mc:selected-user-profile-index><mc:multiplex-support>false'
            '</mc:multiplex-support></entity></poc-settings>']


# ------------------------------------------------------------------------------
@case('MP.session.300', 'CSK key download (TS 24.379 clause 7.3.7): the server\'s SIP MESSAGE with the new CSK in an '
                        'application/mikey body (protected lab)')
def _(t):
    keys = protected(t)
    if not keys:
        return
    import mikey_wire
    a = t.lab.mcptt_id('probe-a')
    csk = keys.csk_for(t.lab, 'probe-a')
    fired = {}

    def trigger():
        time.sleep(6)  # sign-in, REGISTER and the authorisation with the CSK upload come first
        done = keys.server_command(t.lab, f'csk-download {a}')
        fired.update(code=done.returncode, out=(done.stderr or done.stdout)[-300:])

    threading.Thread(target=trigger, daemon=True).start()
    r = t.run(uas={'A': dict(user='probe-a', csk=csk.upload)}, steps=[
        S.expect('dl', 'MESSAGE', ua='A', timeout=25, match='application/mikey'),
        S.wait(1),
    ])
    t.check('authorisation with a CSK upload', 'the PUBLISH carrying the CSK I_MESSAGE is answered 200 (OK)',
            'TS 24.379 7.3.3; TS 33.180 9.2.1.3', r.status('A:authorize') == 200, 200, show(r.final('A:authorize')))
    got = r.received('dl')
    sent = [m for m in t.sip_capture() if m['request'] and m['line'].startswith('MESSAGE ')
            and 'application/mikey' in json.dumps(m['headers']).lower()]
    out = next((m for m in sent if re.match(r'MESSAGE sip:probe-a@[^:;>]*mcx\.test', m['line'])), None)
    out = out or (sent[0] if sent else None)
    step = 'operator command csk-download for probe-a (the server decides to update the CSK)'
    body = (part(got, 'application/mikey') if got else None) or (out or {}).get('body', '')
    opened = None
    try:
        raw = base64.b64decode(re.sub(r'\s', '', body)) if body else b''
        with tempfile.TemporaryDirectory() as directory:
            opened = keys.lab_kms(t.lab).holder(directory).open(raw, mikey_wire.decode(raw)) if raw else None
    except Exception as error:  # noqa: BLE001
        opened = dict(error=str(error))
    good = bool(opened and opened.get('key') and opened.get('signed') and (opened.get('csb_id', 0) >> 28) == 2
                and opened.get('parameters') and opened['parameters'].get('type') == 2
                and opened.get('uri', {}).get('IDRr') == a)
    brief = opened and {k: (v.hex() if isinstance(v, bytes) else v) for k, v in opened.items()
                        if k in ('csb_id', 'signed', 'uri', 'uid_form', 'error')}
    t.check(step, 'a key download procedure for the CSK is performed (a new CSK sent to the client)', R('7.3.7/p1'),
            got is not None and good and opened.get('key') != csk.key, 'a MESSAGE with a new CSK for probe-a',
            f'received {bool(got)}, opened {brief}', f'command: {fired}')
    t.check(step, 'a SIP MESSAGE request', R('7.3.7/p1/1)'), bool(out) and out['line'].startswith('MESSAGE '),
            'MESSAGE', out and out['line'][:80])
    t.check(step, 'Request-URI: the To URI of the third-party REGISTER (the public user identity)', R('7.3.7/p1/2)'),
            bool(out) and out['line'].split()[1].split(';')[0] == f'sip:probe-a@{t.lab.domain}',
            f'sip:probe-a@{t.lab.domain}', out and out['line'][:80], 'the server-to-core leg at the SIP core')
    accept = (out or {}).get('headers', {}).get('accept-contact', [])
    t.check(step, f'Accept-Contact with g.3gpp.icsi-ref "{ICSI}", require, explicit', R('7.3.7/p1/3)'),
            any('g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mcptt"' in v and 'require' in v
                and 'explicit' in v for v in accept), 'icsi-ref mcptt;require;explicit', accept)
    pas = (out or {}).get('headers', {}).get('p-asserted-service', [])
    t.check(step, f'P-Asserted-Service "{ICSI}"', R('7.3.7/p1/4)'), pas == [ICSI], ICSI, pas)
    t.check(step, 'an application/mikey body: the CSK-ID and the CSK in a MIKEY-SAKKE I_MESSAGE to the client '
            '(TS 33.180 clause 9.2.1)', R('7.3.7/p1/5)'), good,
            'opens with probe-a\'s RSK, signed by the server, CSB-ID and key type CSK', brief)
    t.check(step, 'sent towards the client (received by probe-a)', R('7.3.7/p1/6)'), got is not None,
            'the MESSAGE at probe-a', got and got['line'][:80])


# ------------------------------------------------------------------------------
@case('MP.session.301', 'Encrypted access token, client ID or MCPTT ID that cannot be decrypted, or only one of the '
                        'two encrypted: 403 with warning 140 (protected lab)')
def _(t):
    keys = protected(t)
    if not keys:
        return
    token = '<mcpttString>{{token}}</mcpttString>'
    client_id = json.loads((t.lab.directory / 'generated/probe-a.json').read_text())['mcptt']['client_id']
    cid = f'<mcpttString>{client_id}</mcpttString>'
    a = t.lab.mcptt_id('probe-a')
    c1, c2, c3 = (keys.csk_for(t.lab, 'probe-a') for _ in range(3))
    mikey = lambda c: ['application/mikey', c.upload]  # noqa: E731
    bad = info(encrypted('mcptt-access-token', token, c1, garbage=True), encrypted('mcptt-client-id', cid, c1))
    one = info(clear('mcptt-access-token', token), encrypted('mcptt-client-id', cid, c2))
    good = info(clear('mcptt-access-token', token), clear('mcptt-client-id', cid))
    r = t.run(uas={'A': dict(user='probe-a', authorize=False)}, steps=[
        S.publish('auth-bad', 'poc-settings', [[MCPTT_INFO, bad], poc(client_id), mikey(c1)]),
        S.publish('auth-one', 'poc-settings', [[MCPTT_INFO, one], poc(client_id), mikey(c2)]),
        S.publish('auth-clear-control', 'poc-settings', [[MCPTT_INFO, good], poc(client_id), mikey(c3)]),
    ])
    step = 'service authorisation PUBLISH with a CSK upload (clause 7.3.3)'

    def refused(run, name):
        return run.status(name) == 403 and any(code == 140 for code, _ in mc_warnings(run.final(name)))

    t.check(step, 'access token encrypted under the uploaded CSK but not decryptable: 403 with warning '
            '"140 unable to decrypt XML content"', R('7.3.3/p3/3)'), refused(r, 'auth-bad'), '403, 140',
            show(r.final('auth-bad')))
    t.check(step, 'only the <mcptt-client-id> encrypted (correctly), the access token in the clear: confidentiality '
            'protection not successful (403 with warning 140)', R('7.3.1A/p5/3)a)'), refused(r, 'auth-one'),
            '403, 140', show(r.final('auth-one')))
    t.check(step, 'control: both in the clear with a CSK upload: 200 (OK)', '', r.status('auth-clear-control') == 200,
            200, show(r.final('auth-clear-control')))

    # Clause 7.3.4: service settings only, from a user authorised with a CSK.
    c4 = keys.csk_for(t.lab, 'probe-a')
    uri = f'<mcpttURI>{a}</mcpttURI>'
    s_bad = info(encrypted('mcptt-request-uri', uri, c4, garbage=True),
                 encrypted('mcptt-client-id', cid, c4, garbage=True))
    s_one = info(clear('mcptt-request-uri', '<mcpttURI>{{user_id}}</mcpttURI>'), encrypted('mcptt-client-id', cid, c4))
    s_good = info(encrypted('mcptt-request-uri', uri, c4), encrypted('mcptt-client-id', cid, c4))
    r2 = t.run(uas={'A': dict(user='probe-a', csk=c4.upload)}, steps=[
        S.publish('set-bad', 'poc-settings', [[MCPTT_INFO, s_bad], poc(client_id)]),
        S.publish('set-one', 'poc-settings', [[MCPTT_INFO, s_one], poc(client_id)]),
        S.publish('set-good', 'poc-settings', [[MCPTT_INFO, s_good], poc(client_id)]),
    ])
    step = 'service settings PUBLISH (clause 7.3.4) by a user authorised with a CSK'
    t.check(step, 'authorised with the CSK upload (200)', 'TS 24.379 7.3.3', r2.status('A:authorize') == 200, 200,
            show(r2.final('A:authorize')))
    t.check(step, 'MCPTT ID and client ID encrypted but not decryptable under the CSK: 403 with warning '
            '"140 unable to decrypt XML content"', R('7.3.4/p2/3)'), refused(r2, 'set-bad'), '403, 140',
            show(r2.final('set-bad')))
    t.check(step, 'only the <mcptt-client-id> encrypted (correctly), <mcptt-request-uri> in the clear: '
            'confidentiality protection not successful (403 with warning 140)', R('7.3.1A/p6/3)a)'),
            refused(r2, 'set-one'), '403, 140', show(r2.final('set-one')))
    t.check(step, 'control: both encrypted under the CSK: 200 (OK)', '', r2.status('set-good') == 200, 200,
            show(r2.final('set-good')))


# ------------------------------------------------------------------------------
@case('MP.session.302', 'Confidentiality protected content from the server: the INVITE of a group call to probe-b '
                        'under the CSK probe-b uploaded (protected lab)')
def _(t):
    keys = protected(t)
    if not keys:
        return
    g = field_group(t)
    cb = keys.csk_for(t.lab, 'probe-b')
    ca = keys.csk_for(t.lab, 'probe-a')
    r = t.run(uas={'A': dict(user='probe-a', csk=ca.upload, affiliate=[g]),
                   'B': dict(user='probe-b', csk=cb.upload, affiliate=[g])}, steps=[
        # the protected lab's group media is SRTP: RTP/SAVP offers and answers
        S.rules('B', dict(method='INVITE', status=200, sdp=True, sdp_options={'profile': 'RTP/SAVP'})),
        S.group_call('call', g, sdp={'profile': 'RTP/SAVP'}),
        S.expect('b-inv', 'INVITE', ua='B', timeout=8),
        S.wait(0.5),
        S.bye('bye', 'call'),
        S.wait(0.5),
    ])
    m = r.received('b-inv')
    body = part(m, MCPTT_INFO) if m else None
    opened, found = cb.open_xml(body or '')
    caller = xml_text(opened, 'mcpttURI') if found else None
    t.check('the server\'s INVITE of probe-a\'s group call to probe-b', 'the sensitive elements (<mcptt-calling-user-id>'
            ', ...) are encrypted with the keying information of clause 6.6.2.2: the CSK probe-b uploaded (its CSK-ID '
            'as KeyName, opens under the XPK of TS 33.180 annex F.1.4)', R('6.6.2.3.2/p2/1)'),
            bool(found) and all(f[1] == cb.key_name() and f[2] for f in found) and caller is not None,
            f'EncryptedData, KeyName {cb.key_name()}, opens', f'{found} -> {caller}' if m else 'no INVITE at probe-b')


# ------------------------------------------------------------------------------
@case('MP.session.303', 'End-to-end protected ad hoc group call (protected lab): <end-to-end-security> "true" with '
                        'protected media; the controlling function determines the preconfigured group whose security '
                        'material the participants use (TS 24.379 clause 17.4.2.2 step 11)')
def _(t):
    keys = protected(t)
    if not keys:
        return
    b, c = t.lab.mcptt_id('probe-b'), t.lab.mcptt_id('probe-c')
    ca, cb, cc = (keys.csk_for(t.lab, u) for u in ('probe-a', 'probe-b', 'probe-c'))
    savp = {'profile': 'RTP/SAVP'}
    e2e = '<anyExt><end-to-end-security>true</end-to-end-security></anyExt>'
    r = t.run(uas={'A': dict(user='probe-a', csk=ca.upload), 'B': dict(user='probe-b', csk=cb.upload),
                   'C': dict(user='probe-c', csk=cc.upload)}, steps=[
        S.rules('B', dict(method='INVITE', status=200, sdp=True, sdp_options=savp)),
        S.rules('C', dict(method='INVITE', status=200, sdp=True, sdp_options=savp)),
        S.adhoc_call('call', [b, c], info_extra=e2e, sdp=savp),
        S.expect('b-inv', 'INVITE', ua='B', timeout=8),
        S.wait(0.5),
        S.bye('bye', 'call'),
        S.wait(0.5),
    ])
    m = r.received('b-inv')
    opened, _ = cb.open_xml(part(m, MCPTT_INFO) or '') if m else ('', [])
    group = xml_text(opened, 'preconfigured-group-id') if opened else None
    from mcp_cases_session_pre import server_events
    events = [e for e in server_events(t) if e.get('event') == 'adhoc_security_group']
    t.check('probe-a\'s ad hoc group call to probe-b and probe-c with <end-to-end-security> "true" and RTP/SAVP',
            'the controlling function determines the preconfigured group of the call\'s security material: the INVITE '
            'to probe-b names it in <preconfigured-group-id>', R('17.4.2.2/p2/11)', '17.4.2.1.1/p2/4)d)'),
            r.status('call') == 200 and bool(group), 'a preconfigured group in the INVITE',
            f'call {r.status("call")} {mc_warnings(r.final("call")) if r.final("call") else ""}; group {group}',
            f'server event {events[-1] if events else None}')

