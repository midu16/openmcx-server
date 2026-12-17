#!/usr/bin/env python3
#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""TS 24.482 item by item: the IdM server, the HTTP proxy and the HTTP servers (requests from a client container), and
what the Linux clients and the MC servers sent (the lab's HTTPS recordings).

usage: idm_conformance.py --compose <compose.json> --project <name> --verdicts <results>/idm-<yyyymmdd-hhmmss>
                          [--mutations]

The lab is prepared with prepare-prearranged-test.py --http-proxy-mode forward --log-level debug --group-management
--protected --key-parameters-iei 0x79 --transport-keys --kms-via-proxy --mcdata --mcvideo --msgstore --private-call
--location, with https_recorder.py in front of the idms, kms, http-proxy, gms, cms and lms, and left running until the
four clients have signed in. Verdicts: idm-<run> (servers) and idmc-<run> (Linux client), beside each other.

--mutations also restarts client-c twice with a configuration that names its home HTTP proxy, then its IdMS, by a name
their certificates do not carry (annex A.2.1.2: the client checks the name), then with an ID token whose signature
https_recorder.py spoils, and restores it; then runs mcx-client in client-c under a pseudo-terminal, with no password
configured, and answers its sign-in prompt (clause 6.2.1).

Specifications: TS 24.482 V19.1.0 (Rel-19) clauses 5, 6.2.1, 6.3.1 and annex A; TS 33.180 V19.4.0 (Rel-19) annex B.
"""

import argparse
import base64
import json
import re
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verdicts import Verdicts  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
TITLES = {
    'IDM.S1': 'IdM server: user authentication (6.3.1, 5.2)',
    'IDM.S2': 'HTTP proxy (A.2.2)',
    'IDM.S3': 'HTTP servers (A.2.3)',
    'IDM.S4': 'HTTP client in a network entity: the MC servers (A.2.1.3)',
    'IDM.U1': 'IdM client: user authentication (6.2.1, 5.1, 5.3)',
    'IDM.U2': 'HTTP client in the UE (A.2.1.1, A.2.1.2)',
}
SCOPE = 'openid 3gpp:mc:ptt_service 3gpp:mc:ptt_config_management_service 3gpp:mc:ptt_group_management_service 3gpp:mc:location_management_service'
# The servers of annex A.2.3, the recorded ones by their real container (<name>-real), with a resource that needs a sender.
SERVERS = {
    'cms': ('cms-real', 'GET', '/xcap-root/org.3gpp.mcptt.service-config/global/service-config.xml'),
    'gms': ('gms-real', 'GET', '/xcap-root/org.openmobilealliance.groups/global/byGroupID/sip:operations@mcx.test'),
    'lms': ('lms-real', 'GET', '/location/sip:client-c.mcptt@mcx.test'),
    'kms': ('kms-real', 'POST', '/keymanagement/identity/v1/init'),
    'content-server': ('content-server', 'POST', '/mcdata/files'),
    'message-store': ('message-store', 'GET', '/nms/v1/sip:client-c.mcdata@mcx.test/inbox/objects/none'),
    'notification-server': ('notification-server', 'GET', '/notificationchannel/v1/sip:client-c.mcdata@mcx.test/channels'),
}

# Runs in a client container. Stdin: {"steps": [...]}; first a sign-in of the container's user (the JSON variant of the
# IdMS's sign-in), whose access token "bearer": true adds. Steps:
#   {"do": "http", target, connect: host:port, sni, method, headers, body, bearer, accept}   one HTTP/1.1 request over TLS,
#                                                             with the request-target as given (absolute-form included)
#   {"do": "tls", connect, sni, version, alpn}                a handshake: version, ALPN, the server certificate's names
#   {"do": "curl", url, connect_to, http2, bearer, headers}   curl (nghttp2) with --http2 or --http1.1
#   {"do": "signin", change, token_change, password}          the authorization code flow, as security_probe.py
# Answers: one object per step; tokens decoded, never whole.
PROBE = r'''
import base64, hashlib, json, secrets, socket, ssl, subprocess, sys, urllib.parse
cfg = json.load(open(sys.argv[1])); job = json.load(sys.stdin); oauth = cfg["oauth"]; ca = cfg["tls"]["ca_file"]
held = {}
def context(version=None, alpn=None):
    c = ssl.create_default_context(cafile=ca)
    if version: c.minimum_version = c.maximum_version = ssl.TLSVersion[version]
    if version == "TLSv1_1": c.set_ciphers("ALL:@SECLEVEL=0")
    if alpn: c.set_alpn_protocols(alpn)
    return c
def names(cert):
    return sorted(v for k, v in cert.get("subjectAltName", ()) if k == "DNS")
def raw(step):
    host, port = step["connect"].rsplit(":", 1)
    try:
        s = context(alpn=["http/1.1"]).wrap_socket(socket.create_connection((host, int(port)), 10), server_hostname=step.get("sni", host))
    except Exception as e:
        return {"status": 0, "error": type(e).__name__ + ": " + str(e)[:200]}
    headers = {"Host": step.get("host", step.get("sni", host) + ":" + port), "Connection": "close", "Accept": step.get("accept", "*/*"), "X-Probe": "idm"}
    headers.update(step.get("headers") or {})
    if step.get("bearer"): headers["Authorization"] = "Bearer " + held.get("access_token", "")
    if step.get("forged"):
        h, c, g = held["access_token"].split("."); headers["Authorization"] = "Bearer " + ".".join((h, c, ("A" if g[0] != "A" else "B") + g[1:]))
    body = (step.get("body") or "").encode()
    if body or step.get("method") in ("POST", "PUT"): headers["Content-Length"] = str(len(body))
    s.sendall((f'{step.get("method", "GET")} {step["target"]} HTTP/1.1\r\n' + "".join(f"{k}: {v}\r\n" for k, v in headers.items()) + "\r\n").encode() + body)
    data = b""
    while True:
        try: chunk = s.recv(65536)
        except Exception: break
        if not chunk: break
        data += chunk
    s.close()
    head, _, rest = data.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    first = lines[0].split(" ", 2)
    return {"version": first[0], "status": int(first[1]) if len(first) > 1 and first[1].isdigit() else 0,
            "headers": {k.strip().lower(): v.strip() for k, v in (l.split(":", 1) for l in lines[1:] if ":" in l)}, "body": rest[:3000].decode("utf-8", "replace")}
def handshake(step):
    host, port = step["connect"].rsplit(":", 1)
    try:
        with context(step.get("version"), step.get("alpn")).wrap_socket(socket.create_connection((host, int(port)), 10), server_hostname=step.get("sni", host)) as s:
            return {"ok": True, "version": s.version(), "alpn": s.selected_alpn_protocol(), "names": names(s.getpeercert())}
    except Exception as e:
        return {"ok": False, "error": type(e).__name__ + ": " + str(e)[:160]}
def curl(step):
    command = ["curl", "-s", "-o", "/dev/null", "-D", "-", "-w", "\n%{http_version} %{http_code}", "--cacert", ca, "--max-time", "15",
               "--http2" if step.get("http2") else "--http1.1", "-H", "X-Probe: idm"]
    if step.get("connect_to"): command += ["--connect-to", step["connect_to"]]
    if step.get("bearer"): command += ["-H", "Authorization: Bearer " + held.get("access_token", "")]
    for k, v in (step.get("headers") or {}).items(): command += ["-H", f"{k}: {v}"]
    done = subprocess.run(command + [step["url"]], capture_output=True, text=True, timeout=30)
    lines = done.stdout.strip().splitlines()
    version, _, code = (lines[-1] if lines else "").partition(" ")
    return {"version": version, "status": int(code) if code.isdigit() else 0, "head": lines[:-1][:12], "error": done.stderr[-200:]}
def call(method, url, body=None, headers=None):
    u = urllib.parse.urlsplit(url)
    return raw({"method": method, "target": u.path + ("?" + u.query if u.query else ""), "connect": f"{u.hostname}:{u.port or 443}", "sni": u.hostname,
                "host": u.netloc, "body": body, "headers": headers or {}, "accept": (headers or {}).get("Accept", "*/*")})
def claims(token):
    try: return json.loads(base64.urlsafe_b64decode(token.split(".")[1] + "==="))
    except Exception: return None
form = {"Content-Type": "application/x-www-form-urlencoded"}
def signin(step):
    verifier = secrets.token_urlsafe(48)
    ask = {"response_type": "code", "client_id": oauth["client_id"], "redirect_uri": oauth["redirect_uri"], "scope": step["scope"], "state": secrets.token_hex(8),
           "nonce": secrets.token_hex(8), "acr_values": "3gpp:acr:password", "code_challenge_method": "S256",
           "code_challenge": base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()}
    for k, v in (step.get("change") or {}).items():
        if v is None: ask.pop(k)
        else: ask[k] = v
    url = oauth["idms_auth_endpoint"] + "?" + urllib.parse.urlencode(ask)
    out = {"asked": {k: ask.get(k) for k in ("state", "client_id", "redirect_uri")}, "html": call("GET", url, headers={"Accept": "text/html"})}
    first = call("GET", url, headers={"Accept": "application/json"}); out["authorize"] = {"status": first["status"], "type": first["headers"].get("content-type", "")}
    try: rid = json.loads(first["body"])["request_id"]
    except Exception: return out
    login = call("POST", oauth["issuer"] + "/login", urllib.parse.urlencode({"request_id": rid, "username": oauth["username"],
                 "password": step.get("password", oauth["password"])}), form)
    where = urllib.parse.urlsplit(login["headers"].get("location", "")); back = {k: v[0] for k, v in urllib.parse.parse_qs(where.query).items()}
    out["login"] = {"status": login["status"], "to": login["headers"].get("location", "").split("?")[0], "state": back.get("state"), "code": "code" in back}
    if "code" not in back: return out
    grant = {"grant_type": "authorization_code", "client_id": oauth["client_id"], "redirect_uri": oauth["redirect_uri"], "code": back["code"], "code_verifier": verifier}
    grant.update(step.get("token_change") or {})
    answer = call("POST", oauth["idms_token_endpoint"], urllib.parse.urlencode(grant), form)
    try: body = json.loads(answer["body"])
    except ValueError: body = {}
    out["token"] = {"status": answer["status"], "type": answer["headers"].get("content-type", ""), "fields": {k: v for k, v in body.items() if not k.endswith("_token")},
                    "has": sorted(k for k in body if k.endswith("_token")), "id": claims(body.get("id_token", "")), "access": claims(body.get("access_token", ""))}
    if not step.get("change") and not step.get("token_change") and "access_token" in body: held["access_token"] = body["access_token"]
    if step.get("again"):
        again = call("POST", oauth["idms_token_endpoint"], urllib.parse.urlencode(grant), form); out["again"] = {"status": again["status"], "body": again["body"][:200]}
    return out
results = []
for s in job["steps"]:
    do = s["do"]
    results.append(signin(s) if do == "signin" else raw(s) if do == "http" else handshake(s) if do == "tls" else curl(s) if do == "curl" else None)
print(json.dumps(results))
'''


# ------------------------------------------------------------------------------
def names(text):
    """Exact requirement names of TS 24.482 for a check's ref."""
    return '; '.join(f'req 24.482:{name}' for name in text.split())


# ------------------------------------------------------------------------------
class Lab:
    """The running lab."""

    def __init__(self, compose, project):
        self.directory = Path(compose).resolve().parent
        self.project = project
        self.cli = [str(ROOT / '.cache/deps/docker-compose-linux-x86_64'), '-p', project, '-f', str(Path(compose).resolve())]
        # The recordings judged as the clients' own requests end where this probe's requests begin.
        self.until = float('inf')

    def compose(self, *words, timeout=180):
        return subprocess.run(self.cli + list(words), check=True, capture_output=True, text=True, timeout=timeout).stdout

    def probe(self, role, steps):
        done = subprocess.run(self.cli + ['exec', '-T', role, 'python3', '-c', PROBE, f'/config/{role}.json'], input=json.dumps(dict(steps=steps)),
                              capture_output=True, text=True, timeout=600)  # fmt: skip
        if done.returncode:
            raise RuntimeError('probe: ' + (done.stderr.strip() or done.stdout.strip())[-2000:])
        return json.loads(done.stdout.strip().splitlines()[-1])

    def addresses(self):
        """Container address -> compose service."""
        out = {}
        for name in self.compose('ps', '--format', '{{.Service}}').split():
            ids = self.compose('ps', '-q', name).split()
            if ids:
                for ip in subprocess.run(['docker', 'inspect', '-f', '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}', ids[0]],
                                         capture_output=True, text=True).stdout.split():  # fmt: skip
                    out[ip] = name
        return out

    def recorded(self, name, own=False):
        """The recorded exchanges of one server, oldest first; own: only those before this probe's requests."""
        path = self.directory / f'artifacts/https-{name}.jsonl'
        out = []
        for line in path.read_text().splitlines() if path.exists() else []:
            e = json.loads(line)
            e['headers'], e['answer_headers'] = {k.lower(): v for k, v in e['headers']}, {k.lower(): v for k, v in e['answer_headers']}
            e['body'], e['answer'] = base64.b64decode(e['body']).decode('utf-8', 'replace'), base64.b64decode(e['answer'])
            url = urllib.parse.urlsplit(e['path'])
            e['url'], e['query'] = url.path, dict(urllib.parse.parse_qsl(url.query))
            e['form'] = dict(urllib.parse.parse_qsl(e['body'])) if 'x-www-form-urlencoded' in e['headers'].get('content-type', '') else {}
            if not own or (e['time'] < self.until and 'x-probe' not in e['headers']):
                out.append(e)
        return sorted(out, key=lambda e: e['time'])


# ------------------------------------------------------------------------------
def idms(check, lab):
    """IDM.S1: the IdM server's procedures of clause 6.3.1, from client-c."""
    good, html_only, client, redirect, response_type, password, verifier = lab.probe('client-c', [
        dict(do='signin', scope=SCOPE, again=True),
        dict(do='http', connect='idms-real:8443', sni='idms', host='idms:8443', accept='text/html',
             target='/authorize?' + urllib.parse.urlencode(dict(response_type='code', client_id='mcx-lab-client', redirect_uri='http://127.0.0.1:8900/callback',
                                                                  scope=SCOPE, state='s1', nonce='n1', acr_values='3gpp:acr:password',
                                                                  code_challenge='x' * 43, code_challenge_method='S256'))),
        dict(do='signin', scope=SCOPE, change=dict(client_id='nobody')),
        dict(do='signin', scope=SCOPE, change=dict(redirect_uri='http://127.0.0.1:1/elsewhere')),
        dict(do='signin', scope=SCOPE, change=dict(response_type=None)),
        dict(do='signin', scope=SCOPE, password='not-the-password'),
        dict(do='signin', scope=SCOPE, token_change=dict(code_verifier='y' * 64)),
    ])  # fmt: skip
    form = html_only
    page = form['body']
    has_form = bool(re.search(r'<form[^>]*method="post"', page, re.I)) and bool(re.search(r'type="password"', page)) and bool(re.search(r'name="(user|username)"', page))
    check('IDM.S1', 'an OIDC Authentication Request of a browser is answered 200 with a form for the user name and password',
          '6.3.1/p1/2) 6.3.1/p1/3)', form['status'] == 200 and form['headers'].get('content-type', '').startswith('text/html') and has_form,
          '200 text/html, <form method="post">, user and password inputs', (form['status'], form['headers'].get('content-type'), has_form))
    refused = {name: (r['authorize']['status'], 'login' in r) for name, r in (('unknown client_id', client), ('unregistered redirect_uri', redirect))}
    error = response_type['html']['headers'].get('location', '')
    check('IDM.S1', 'the Authentication Request is validated: an unknown client or redirect URI refused with 400, no sign-in', '6.3.1/p1/1)',
          all(status == 400 and not went_on for status, went_on in refused.values()), '400, no sign-in', refused)
    check('IDM.S1', 'a request without response_type: the error goes to the redirect URI (RFC 6749 section 4.1.2.1), no sign-in', '6.3.1/p1/1)',
          response_type['authorize']['status'] == 302 and 'error=invalid_request' in error and 'login' not in response_type, '302 error=invalid_request',
          (response_type['authorize']['status'], error.split('?')[-1][:80]))
    check('IDM.S1', 'only a registered IdM client is served (identity management registration of the IdM client)', '5.2/p1/-1',
          good['authorize']['status'] == 200 and client['authorize']['status'] >= 400, 'registered 200, other 4xx', (good['authorize']['status'], client['authorize']['status']))
    login = good.get('login', {})
    check('IDM.S1', 'after the user name and password, an OIDC Authentication Response: 302 (Found)', '6.3.1/p2/1) 6.3.1/p2/1)a) 6.3.1/p2/2)',
          login.get('status') == 302, 302, login.get('status'))
    check('IDM.S1', 'whose redirection URI carries the authorization code and the state of the request', '6.3.1/p2/1)b)',
          login.get('code') is True and login.get('state') == good['asked']['state'] and login.get('to') == good['asked']['redirect_uri'],
          'code, same state, registered redirect URI', login)
    check('IDM.S1', 'a wrong password gives no authorization code', '5.2/p1/-3', password.get('login', {}).get('code') is False and login.get('code') is True,
          'no code', password.get('login'))
    token = good.get('token', {})
    check('IDM.S1', 'a valid OIDC Token Request is answered 200 (OK), JSON', '6.3.1/p3/1) 6.3.1/p3/1)a) 6.3.1/p3/2)',
          token.get('status') == 200 and token.get('type', '').startswith('application/json'), '200 application/json', (token.get('status'), token.get('type')))
    check('IDM.S1', 'with an ID token, an access token and a refresh token', '6.3.1/p3/1)c)', {'id_token', 'access_token', 'refresh_token'} <= set(token.get('has', [])),
          'id_token access_token refresh_token', token.get('has'))
    mc = {k: (token.get('id') or {}).get(k) for k in ('mc_id', 'mcptt_id')}
    check('IDM.S1', 'the MC service ID of the user, determined from the user\'s MC ID, is in the tokens', '6.3.1/p3/1)b) 6.3.1/p3/1)c)',
          mc['mcptt_id'] == 'sip:client-c.mcptt@mcx.test' and mc['mc_id'] == 'sip:client-c.mc@mcx.test' and (token.get('access') or {}).get('mcptt_id') == mc['mcptt_id'],
          'mcptt_id sip:client-c.mcptt@mcx.test for mc_id sip:client-c.mc@mcx.test', mc)
    fields = token.get('fields', {})
    check('IDM.S1', 'and the other required parameters of RFC 6749 section 5.1 (token_type, expires_in)', '6.3.1/p3/1)d)',
          fields.get('token_type', '').lower() == 'bearer' and isinstance(fields.get('expires_in'), int), 'Bearer, expires_in', fields)
    again = good.get('again', {})
    wrong = verifier.get('token', {})
    check('IDM.S1', 'the Token Request is validated: a used code, a wrong code_verifier refused', '6.3.1/p3/1)',
          again.get('status') == 400 and wrong.get('status') == 400, '400, 400', (again.get('status'), wrong.get('status')))
    check('IDM.S1', 'the MC services user authentication framework of TS 33.180 (OIDC authorization code flow, openid scope, ID token)', '5.2/p1/-2',
          token.get('status') == 200 and (token.get('id') or {}).get('aud') == 'mcx-lab-client' and (token.get('id') or {}).get('nonce') is not None,
          'ID token for the IdM client', (token.get('id') or {}).get('aud'))
    check('IDM.S1', 'the username and password method of authentication', '5.2/p1/-3', login.get('code') is True and has_form, 'form, then code', has_form)


# ------------------------------------------------------------------------------
def proxy(check, lab):
    """IDM.S2: the HTTP proxy, from client-c; and IDM.S3: the HTTP servers."""
    group = SERVERS['gms'][2]
    steps = [dict(do='signin', scope=SCOPE)]
    steps += [dict(do='tls', connect='http-proxy-real:8443', sni='http-proxy', version=v) for v in ('TLSv1_3', 'TLSv1_2', 'TLSv1_1')]
    steps += [dict(do='tls', connect='http-proxy-real:8443', sni='http-proxy', alpn=['h2', 'http/1.1']),
              dict(do='tls', connect='http-proxy-real:8443', sni='http-proxy', alpn=['http/1.1']),
              dict(do='http', connect='http-proxy-real:8443', sni='http-proxy', target='https://gms:8443' + group, bearer=True, host='gms:8443'),
              dict(do='http', connect='http-proxy-real:8443', sni='http-proxy', target='https://gms:8443' + group, bearer=True, host='gms:8443',
                   headers={'X-3GPP-Asserted-Identity': '"sip:mcptt@mcx.test"'}),
              dict(do='curl', url='https://http-proxy:8443/gms' + group, connect_to='http-proxy:8443:http-proxy-real:8443', http2=True, bearer=True),
              dict(do='curl', url='https://http-proxy:8443/gms' + group, connect_to='http-proxy:8443:http-proxy-real:8443', http2=False, bearer=True)]
    for name, (real, method, path) in SERVERS.items():
        steps += [dict(do='http', connect=f'{real}:8443', sni=name, host=f'{name}:8443', method=method, target=path),
                  dict(do='http', connect=f'{real}:8443', sni=name, host=f'{name}:8443', method=method, target=path, forged=True),
                  dict(do='tls', connect=f'{real}:8443', sni=name, alpn=['h2', 'http/1.1'])]
    steps += [dict(do='curl', url=f'https://{name}:8443{path}', connect_to=f'{name}:8443:{real}:8443', http2=True, bearer=True)
              for name, (real, method, path) in SERVERS.items() if method == 'GET']
    own = '/xcap-root/org.3gpp.mcptt.user-profile/users/sip:client-c.mcptt@mcx.test/mcptt-user-profile-1.xml'
    other = '/xcap-root/org.3gpp.mcptt.user-profile/users/sip:client-d.mcptt@mcx.test/mcptt-user-profile-1.xml'
    steps += [dict(do='http', connect='cms-real:8443', sni='cms', host='cms:8443', target=own, bearer=True),
              dict(do='http', connect='cms-real:8443', sni='cms', host='cms:8443', target=other, bearer=True),
              dict(do='http', connect='lms-real:8443', sni='lms', host='lms:8443', target='/location/sip:client-c.mcptt@mcx.test', bearer=True),
              dict(do='http', connect='lms-real:8443', sni='lms', host='lms:8443', target='/location/sip:client-d.mcptt@mcx.test', bearer=True)]
    answers = lab.probe('client-c', steps)
    signed, t13, t12, t11, alpn2, alpn1, absolute, asserted, h2, h1 = answers[:10]
    rest = answers[10:]
    per = {name: rest[3 * i:3 * i + 3] for i, name in enumerate(SERVERS)}
    rest = rest[3 * len(SERVERS):]
    gets = [name for name, (_, method, _) in SERVERS.items() if method == 'GET']
    h2s = dict(zip(gets, rest[:len(gets)]))
    own_answer, other_answer, own_location, other_location = rest[len(gets):]
    if signed.get('token', {}).get('status') != 200:
        raise RuntimeError(f'client-c could not sign in: {signed}')

    def s2(name, refs, ok, want, got, note=''):
        check('IDM.S2', name, refs, ok, want, got, note)

    s2('the HTTP proxy is a TLS server for the UEs, on its FQDN and port, with a certificate for that FQDN',
       'A.2.2.2/p4 A.2.2.2/p4#2 A.2.2.2/p4#3 A.2.2.2/p1', t13.get('ok') and 'http-proxy' in t13.get('names', []), 'handshake, DNS name http-proxy', t13)
    s2('TLS as TS 33.180 specifies: TLS 1.2 and 1.3 taken, TLS 1.1 refused', 'A.2.2.2/p2',
       t13.get('ok') and t12.get('ok') and not t11.get('ok'), '1.3 yes, 1.2 yes, 1.1 no', (t13.get('version'), t12.get('version'), t11.get('ok')))
    s2('the server role of RFC 9113 (HTTP/2 offered by ALPN) and of RFC 9112 (HTTP/1.1)', 'A.2.2.2/p1',
       alpn2.get('alpn') == 'h2' and alpn1.get('alpn') == 'http/1.1' and h2.get('version') == '2' and h1.get('version') == '1.1', 'h2, http/1.1',
       (alpn2.get('alpn'), alpn1.get('alpn'), h2.get('version'), h1.get('version')))
    s2('the proxy role of RFC 9112 and RFC 9110: a request in absolute-form is forwarded', 'A.2.2.1/p1',
       absolute.get('status') == 200 and '<list-service' in absolute.get('body', ''), '200, the group document', absolute.get('status'))
    s2('a request for a resource of the own MC service provider is passed on as a reverse proxy, the GMS answering', 'A.2.2.2/p5/3)',
       absolute.get('status') == 200 and absolute.get('headers', {}).get('content-type', '').startswith('application/vnd.oma.poc.groups+xml'),
       'the GMS\'s document', absolute.get('headers', {}).get('content-type'))
    s2('a request with X-3GPP-Asserted-Identity is rejected with 403 (Forbidden)', 'A.2.2.2/p5/1)', asserted.get('status') == 403, 403, asserted.get('status'))
    s2('an HTTP/2 request: the header fields keep their meaning (the bearer token reaches the GMS)', 'A.2.2.2/p6',
       h2.get('version') == '2' and h2.get('status') == 200, 'HTTP/2 200', (h2.get('version'), h2.get('status'), h2.get('error')))

    def s3(name, refs, ok, want, got, note=''):
        check('IDM.S3', name, refs, ok, want, got, note)

    for name, (plain, forged, hello) in per.items():
        s3(f'{name}: a request with neither a bearer access token nor X-3GPP-Asserted-Identity is rejected with 403 (Forbidden)', 'A.2.3/p3/1)',
           plain.get('status') == 403, 403, (plain.get('status'), plain.get('body', '')[:80]))
        s3(f'{name}: a bearer access token is validated (a forged signature is refused)', 'A.2.3/p3/2)a)', forged.get('status') in (401, 403), '401', forged.get('status'))
        s3(f'{name}: the server role of RFC 9112 and RFC 9110 (HTTP/1.1)', 'A.2.3/p1', plain.get('version') == 'HTTP/1.1', 'HTTP/1.1', plain.get('version'))
        if name == 'lms':
            s3('lms: the server role of RFC 9113 (HTTP/2)', 'A.2.3/p2', hello.get('alpn') == 'h2' and h2s['lms'].get('version') == '2', 'h2',
               (hello.get('alpn'), h2s['lms'].get('version')))
    for name, answer in h2s.items():
        good = answer.get('version') == '2' and answer.get('status') not in (0, 400, 431, 505)
        s3(f'{name}: an HTTP/2 request is processed (binary header encoding, lower-case field names)', 'A.2.3/p4', good, 'HTTP/2 answer', (answer.get('version'), answer.get('status')))
    s3('cms: the MC service ID of the bearer access token is the sender: its own profile 200, another user\'s refused', 'A.2.3/p3/2)b)',
       own_answer.get('status') == 200 and other_answer.get('status') in (403, 404), '200, 403', (own_answer.get('status'), other_answer.get('status')))
    s3('lms: the same for a user\'s location', 'A.2.3/p3/2)b)', own_location.get('status') in (200, 404) and other_location.get('status') == 403, '200 or 404, 403',
       (own_location.get('status'), other_location.get('status')))


# ------------------------------------------------------------------------------
def asserted(check, lab):
    """IDM.S3 continued: X-3GPP-Asserted-Identity as the sender (step 3), sent from the MCPTT server's container."""
    config = json.loads((lab.directory / 'generated/mcptt-server.json').read_text())
    site = json.loads((lab.directory / 'generated/site.json').read_text())
    psi = site['service_uri']
    basic = 'Basic ' + base64.b64encode(f'{config["common"]["client_id"]}:{config["common"]["secret"]}'.encode()).decode()
    with_id = {'X-3GPP-Asserted-Identity': f'"{psi}"'}
    steps = [dict(do='http', connect=f'{SERVERS[name][0]}:8443', sni=name, host=f'{name}:8443', target=SERVERS[name][2], headers=with_id)
             for name in ('gms', 'cms')]
    steps += [dict(do='http', connect=f'{SERVERS[name][0]}:8443', sni=name, host=f'{name}:8443', target=SERVERS[name][2], headers={**with_id, 'Authorization': basic})
              for name in ('gms', 'cms')]
    steps += [dict(do='http', connect=f'{SERVERS[name][0]}:8443', sni=name, host=f'{name}:8443', target=SERVERS[name][2], headers={'Authorization': basic})
              for name in ('gms', 'cms')]
    # The HTTP proxy for trusted entities (A.2.2.3, with D-166 on its FQDN and port: http-proxy:9443): the request of a
    # network entity (its credentials in Proxy-Authorization), and the same without them.
    trusted = dict(do='http', connect='http-proxy-real:9443', sni='http-proxy', host='gms:8443', target='https://gms:8443' + SERVERS['gms'][2])
    steps += [dict(trusted, headers={**with_id, 'Authorization': basic, 'Proxy-Authorization': basic}), dict(trusted, headers={**with_id, 'Authorization': basic})]
    # The client container has the lab CA and python; the identity is the MCPTT server's, as its own requests carry it.
    answers = lab.probe('client-c', [dict(do='signin', scope=SCOPE)] + steps)[1:]
    (gms_bare, cms_bare, gms_basic, cms_basic, gms_only, cms_only, via_trusted, untrusted) = answers
    check('IDM.S2', 'a network entity of the trusted domain sends its requests through the proxy, on the FQDN and port for trusted entities',
          'A.2.2.3/p2/2)', via_trusted.get('status') == 200 and '<list-service' in via_trusted.get('body', '') and untrusted.get('status') == 407,
          'forwarded to the GMS; 407 without the trusted entities\' credentials', (via_trusted.get('status'), untrusted.get('status')))
    for name, answer in (('gms', gms_only), ('cms', cms_only)):
        check('IDM.S3', f'{name}: a request with HTTP Basic credentials only (no bearer token, no X-3GPP-Asserted-Identity) is rejected with 403', 'A.2.3/p3/1)',
              answer.get('status') == 403, 403, answer.get('status'),
              'the server takes the credentials of the system\'s servers alone as a sender (the internal interface)' if answer.get('status') != 403 else '')
    check('IDM.S3', 'gms: with X-3GPP-Asserted-Identity (and no bearer token) the URI it names is the sender', 'A.2.3/p3/3)',
          gms_basic.get('status') == 200, 200, (gms_basic.get('status'), gms_bare.get('status')),
          'the GMS takes the header only with the credentials of the system\'s servers (HTTP Basic); without them 403' if gms_bare.get('status') == 403 else '')
    check('IDM.S3', 'cms: the same', 'A.2.3/p3/3)', cms_basic.get('status') == 200 or cms_bare.get('status') == 200, 200, (cms_basic.get('status'), cms_bare.get('status')),
          'the CMS takes X-3GPP-Asserted-Identity only with the credentials of the system\'s servers (HTTP Basic)' if cms_basic.get('status') == 200 and cms_bare.get('status') != 200 else '')


# ------------------------------------------------------------------------------
def network_entities(check, lab, ips):
    """IDM.S4: what the MC servers sent to the GMS, CMS, KMS and LMS (A.2.1.3)."""
    servers = {'mcptt-server', 'mcvideo-server', 'mcdata-server'}
    seen = [(name, e) for name in ('gms', 'cms', 'kms', 'lms', 'http-proxy') for e in lab.recorded(name) if ips.get(e['client']) in servers]
    direct = [(name, ips[e['client']], e['url']) for name, e in seen if name != 'http-proxy']
    via = [e for name, e in seen if name == 'http-proxy']
    check('IDM.S4', 'the MC servers send and receive all HTTP messages via the home HTTP proxy', 'A.2.1.3/p2', bool(seen) and not direct,
          'via http-proxy', f'{len(direct)} direct, {len(via)} via the proxy; e.g. {sorted(set((n, s) for n, s, _ in direct))[:6]}')
    asserted = [(n, ips[e['client']], e['url'].split('/')[1]) for n, e in seen if n != 'http-proxy' and 'x-3gpp-asserted-identity' in e['headers']]
    without = sorted({(n, ips[e['client']], '/'.join(e['url'].split('/')[:3])) for n, e in seen if 'x-3gpp-asserted-identity' not in e['headers']})
    check('IDM.S4', 'they insert X-3GPP-Asserted-Identity with their own identity in each HTTP request', 'A.2.1.3/p3', bool(seen) and not without,
          'in every request', f'{len(asserted)} with, {len(seen) - len(asserted)} without; without: {without[:6]}')
    psis = {e['headers']['x-3gpp-asserted-identity'].strip('"') for _, e in seen if 'x-3gpp-asserted-identity' in e['headers']}
    check('IDM.S4', 'where present, X-3GPP-Asserted-Identity names the server\'s public service identity', 'A.2.1.3/p3',
          bool(psis) and all(p.startswith('sip:') for p in psis), 'sip: PSI', sorted(psis))


# ------------------------------------------------------------------------------
def client_side(check, lab, ips):
    """IDM.U1 and IDM.U2: the Linux clients' requests, as recorded."""
    configs = {p.stem: json.loads(p.read_text()) for p in sorted((lab.directory / 'generated').glob('client-?.json'))}
    clients = {ip: name for ip, name in ips.items() if name.startswith('client-')}
    idms = [e for e in lab.recorded('idms', own=True) if e['client'] in clients]
    every = lambda rows, test: bool(rows) and all(test(e) for e in rows)  # noqa: E731
    asked = [e for e in idms if e['url'] == '/authorize']
    posts = [e for e in idms if e['method'] == 'POST' and e['url'] != '/token']
    codes = [e for e in idms if e['url'] == '/token' and e['form'].get('grant_type') == 'authorization_code']
    oauth = {clients[e['client']]: configs[clients[e['client']]]['oauth'] for e in asked}
    endpoint = {name: urllib.parse.urlsplit(o['idms_auth_endpoint']) for name, o in oauth.items()}
    tokens_at = {name: urllib.parse.urlsplit(o['idms_token_endpoint']) for name, o in oauth.items()}

    def u1(name, refs, ok, want, got, note=''):
        check('IDM.U1', name, refs, ok, want, got, note)

    order = {}
    for e in idms:
        order.setdefault(clients[e['client']], []).append(e['url'])
    u1('on its sign-in the IdM client runs the user authentication procedure: authorization, credentials, token', '6.2.1/p1 5.3/p1/-1',
       bool(order) and all(urls[:3] == ['/authorize', urls[1], '/token'] and urls[1] != '/authorize' for urls in order.values()), 'authorize, POST, token',
       {k: v[:3] for k, v in order.items()})
    u1('over TLS to the configured authorization endpoint of the IdM server', '6.2.1/p1/1)',
       every(asked, lambda e: e['tls'] >= 'TLSv1.2' and e['headers'].get('host') == endpoint[clients[e['client']]].netloc and e['url'] == endpoint[clients[e['client']]].path),
       'TLS, the configured URL', sorted({(e['tls'], e['headers'].get('host'), e['url']) for e in asked}))
    u1('the OIDC Authentication Request is an HTTP GET', '6.2.1/p1/2) 6.2.1/p1/2)a) 6.2.1/p1/3)', every(asked, lambda e: e['method'] == 'GET'), 'GET',
       {e['method'] for e in asked})
    u1('with the configured IdM client id as client_id in the query component', '6.2.1/p1/2)b) 5.1/p1/-1',
       every(asked, lambda e: e['query'].get('client_id') == oauth[clients[e['client']]]['client_id'] and e['status'] == 200), 'the configured one',
       {e['query'].get('client_id') for e in asked})
    required = {'response_type', 'scope', 'redirect_uri', 'state', 'code_challenge', 'code_challenge_method'}
    u1('and the other required parameters of TS 33.180 annex B.4.2.2 in the query component', '6.2.1/p1/2)c)',
       every(asked, lambda e: required <= set(e['query']) and 'openid' in e['query']['scope'].split() and e['query']['response_type'] == 'code'),
       sorted(required), sorted({k for e in asked for k in e['query']}))
    fields = [(e['form'].get('user') or e['form'].get('username'), bool(e['form'].get('password'))) for e in posts]
    u1('the user name and password go in an HTTP POST to the IdM server', '6.2.1/p2/2) 6.2.1/p2/3) 5.1/p1/-3',
       every(posts, lambda e: (e['form'].get('user') or e['form'].get('username')) and e['form'].get('password') and e['status'] == 302), 'user, password; 302',
       [(u, p) for u, p in fields])
    u1('the OIDC Token Request goes over TLS to the configured token endpoint', '6.2.1/p3/1)',
       every(codes, lambda e: e['tls'] >= 'TLSv1.2' and e['headers'].get('host') == tokens_at[clients[e['client']]].netloc and e['url'] == tokens_at[clients[e['client']]].path),
       'TLS, the configured URL', sorted({(e['tls'], e['url']) for e in codes}))
    u1('it is an HTTP POST', '6.2.1/p3/2) 6.2.1/p3/2)a) 6.2.1/p3/3)', every(codes, lambda e: e['method'] == 'POST'), 'POST', {e['method'] for e in codes})
    u1('with grant_type "authorization_code" and the other required parameters in the entity body', '6.2.1/p3/2)b)',
       every(codes, lambda e: {'code', 'redirect_uri', 'client_id', 'code_verifier'} <= set(e['form']) and e['status'] == 200),
       'code redirect_uri client_id code_verifier', sorted({k for e in codes for k in e['form']}))
    issued = {}
    for e in lab.recorded('idms', own=True):
        if e['client'] in clients and e['url'] == '/token' and e['status'] == 200:
            try:
                issued.setdefault(clients[e['client']], set()).add(json.loads(e['answer'])['access_token'])
            except (ValueError, KeyError):
                pass
    used = {}
    for name in ('http-proxy', 'kms', 'gms', 'cms', 'lms'):
        for e in lab.recorded(name, own=True):
            auth = e['headers'].get('authorization', '')
            if e['client'] in clients and auth.startswith('Bearer '):
                used.setdefault(clients[e['client']], set()).add(auth.split(' ', 1)[1])
    u1('the access token of the Token Response is given to the MC service client, which uses it', '6.2.1/p4/2) 5.3/p1/-2',
       bool(used) and all(tokens <= issued.get(name, set()) for name, tokens in used.items()), 'only tokens issued to that client',
       {name: (len(tokens), len(tokens & issued.get(name, set()))) for name, tokens in used.items()})
    u1('the MC services user authentication framework of TS 33.180', '5.1/p1/-2', bool(codes) and every(codes, lambda e: b'id_token' in e['answer']),
       'ID token', len(codes))

    def u2(name, refs, ok, want, got, note=''):
        check('IDM.U2', name, refs, ok, want, got, note)

    through = [e for e in lab.recorded('http-proxy', own=True) if e['client'] in clients]
    everyone = [e for name in ('idms', 'kms', 'http-proxy', 'gms', 'cms', 'lms') for e in lab.recorded(name, own=True) if e['client'] in clients]
    u2('the client role of RFC 9112 and RFC 9110: HTTP/1.1 requests (Host, absolute-form to the proxy)', 'A.2.1.1/p1',
       every(through, lambda e: '://' in e['path'] and e['headers'].get('host')), 'absolute-form, Host', len(through))
    u2('HTTP over TLS (RFC 2818), TLS 1.2 or 1.3', 'A.2.1.2/p1 A.2.1.2/p2 A.2.1.2/p7', every(everyone, lambda e: e['tls'] in ('TLSv1.2', 'TLSv1.3')), 'TLS',
       sorted({e['tls'] for e in everyone}))
    to_proxy = {c: configs[c]['http']['proxy'] for c in configs if configs[c].get('http', {}).get('proxy')}
    skipped = sorted({(clients[e['client']], name) for name in ('gms', 'cms', 'lms') for e in lab.recorded(name, own=True) if e['client'] in clients})
    kms_direct = sorted({clients[e['client']] for e in lab.recorded('kms', own=True) if e['client'] in clients})
    kms_set = {c for c in configs if configs[c]['security'].get('kms_via_proxy')}
    u2('every HTTP request but the IdM client\'s goes to the home HTTP proxy (GMS, CMS, LMS, content server, message store)', 'A.2.1.2/p4 A.2.1.2/p7',
       bool(through) and not skipped and all(clients[e['client']] in to_proxy for e in through), 'via http-proxy', f'{len(through)} via the proxy; direct: {skipped}')
    u2('the requests to the KMS too, with security.kms_via_proxy', 'A.2.1.2/p4', not (kms_set & set(kms_direct)), 'via the proxy', f'set for {sorted(kms_set)}; KMS direct: {kms_direct}',
       'the clients without the setting (by default) send their KMS requests directly to the KMS (Known limitations: TS 33.180 clause 5.3.2)' if kms_direct else '')
    u2('the IdM client\'s connections go to the IdM server itself', 'A.2.1.2/p4', bool(asked) and not any('idms' in e['path'] for e in through), 'direct', len(asked))
    tunnel = {c: configs[c].get('http', {}).get('tunnel_auth') for c in configs}
    u2('a TLS tunnel to the proxy with the configured TLS tunnel authentication method (one-way: the proxy\'s certificate)', 'A.2.1.2/p5 A.2.1.2/p5#2',
       bool(through) and set(tunnel.values()) == {'one-way'}, 'one-way', tunnel)
    u2('the dereferenced URL is not checked against the proxy\'s certificate (it names http-proxy, the requests other servers)', 'A.2.1.2/p6#2',
       every(through, lambda e: e['status'] < 500) and len({urllib.parse.urlsplit(e['path']).hostname for e in through}) > 1, 'answered',
       sorted({urllib.parse.urlsplit(e['path']).hostname for e in through}))
    u2('HTTP semantics are kept through the tunnel (methods, status codes, bodies)', 'A.2.1.2/p7#2', every(through, lambda e: e['status'] in (200, 201, 204, 304, 404, 409)),
       'normal answers', sorted({e['status'] for e in through}))
    bearer = [e for e in through if e['headers'].get('authorization', '').startswith('Bearer ')]
    u2('with an access token, every request carries Authorization: Bearer', 'A.2.1.2/p8', bool(through) and len(bearer) == len(through), 'all', f'{len(bearer)} of {len(through)}')


# ------------------------------------------------------------------------------
def mutations(check, lab):
    """IDM.U2: client-c with a proxy, then an IdMS, named otherwise than its certificate."""
    path = lab.directory / 'generated/client-c.json'
    saved = path.read_text()
    out = {}
    try:
        spoil = lab.directory / 'artifacts/spoil-id-token-idms'
        for label, change in (('proxy', lambda c: c['http'].__setitem__('proxy', 'https://http-proxy-real:8443')),
                              ('idms', lambda c: c['oauth'].update({k: v.replace('idms:8443', 'idms-real:8443') for k, v in c['oauth'].items() if isinstance(v, str)})),
                              ('id_token', None)):
            config = json.loads(saved)
            if change:
                change(config)
            path.write_text(json.dumps(config, indent=2) + '\n')
            if not change:
                spoil.touch()
            begun = time.time()
            lab.compose('restart', 'client-c')
            time.sleep(25)
            spoil.unlink(missing_ok=True)
            logs = lab.compose('logs', '--no-color', '--since', f'{int(time.time() - begun) + 1}s', 'client-c')
            if not change:
                client_c = {ip for ip, name in lab.addresses().items() if name == 'client-c'}
                issued = [e for e in lab.recorded('idms') if e['time'] > begun and e['client'] in client_c and e['url'] == '/token']
                used = [e for name in ('http-proxy', 'kms') for e in lab.recorded(name) if e['time'] > begun and e['client'] in client_c]
                out['id_token_use'] = (len(issued), len(used))
            out[label] = sorted({json.loads(line.split('|', 1)[-1])['reason'][:160] for line in logs.splitlines() if '"client_error"' in line})
    finally:
        (lab.directory / 'artifacts/spoil-id-token-idms').unlink(missing_ok=True)
        path.write_text(saved)
        lab.compose('restart', 'client-c')
    # The certificates are valid and of the lab's CA: only their names differ from the configured ones, so libcurl's
    # CURLE_PEER_FAILED_VERIFICATION ("SSL peer certificate or SSH remote key was not OK") is the name check.
    name_error = lambda lines: any('peer certificate' in x for x in lines)  # noqa: E731
    note = 'the certificate is the lab CA\'s and valid; only its name differs from the configured one'
    check('IDM.U2', 'the client checks the home HTTP proxy FQDN against the proxy\'s certificate (another name: refused)', 'A.2.1.2/p6', name_error(out['proxy']),
          'refused', out['proxy'], note)
    check('IDM.U2', 'and, connecting to the IdM server, the IdM server\'s name', 'A.2.1.2/p6#2', name_error(out['idms']), 'refused', out['idms'], note)
    issued, used = out['id_token_use']
    check('IDM.U1', 'the ID token of the Token Response is validated: one with a forged signature is refused, its tokens not used', '6.2.1/p4/1)',
          issued > 0 and used == 0 and bool(out['id_token']), 'error, no request with its tokens', f'{out["id_token"]}; token responses {issued}, requests after {used}')


def terminal_signin(lab, config_path, user, attempts):
    """Runs mcx-client in client-c under a pseudo-terminal and answers its sign-in prompts with user and each password
    of attempts in turn; returns the events of each attempt (prompts seen, the user name offered, the outcome, the
    time the prompt came) and the terminal's text with the passwords masked."""
    import os
    import pty
    import select

    command = ['docker', 'exec', '-it', f'{lab.project}-client-c-1', '/usr/local/bin/mcx-client', '--config', config_path, '--disable-tls']
    pid, fd = pty.fork()
    if pid == 0:
        os.execvp(command[0], command)
    seen, pending = [], b''

    def until(pattern, timeout):
        nonlocal pending
        end = time.time() + timeout
        while time.time() < end:
            if select.select([fd], [], [], 0.5)[0]:
                try:
                    data = os.read(fd, 4096)
                except OSError:
                    return None
                pending += data
                seen.append(data)
                found = re.search(pattern, pending)
                if found:
                    pending = pending[found.end():]
                    return found
        return None

    out = []
    try:
        for secret in attempts:
            asked = until(rb'User name(?: \[([^\]]*)\])?: ', 120)
            at = time.time()
            os.write(fd, user.encode() + b'\r')
            password = until(rb'Password: ', 30)
            os.write(fd, secret.encode() + b'\r')
            outcome = until(rb'"event":"signed_in"|sign-in: [^"]*', 90)
            out.append(dict(asked=bool(asked), offered=(asked[1] or b'').decode() if asked else None, password_asked=bool(password),
                            at=at, outcome=outcome[0].decode(errors='replace')[:120] if outcome else None))
    finally:
        os.kill(pid, 9)
        os.waitpid(pid, 0)
        subprocess.run(['docker', 'exec', f'{lab.project}-client-c-1', 'pkill', 'mcx-client'], capture_output=True)
    text = b''.join(seen).decode(errors='replace')
    for secret in attempts:
        text = text.replace(secret, '<password>') if secret else text
    return out, text, any(secret and secret in b''.join(seen).decode(errors='replace') for secret in attempts)


def prompt(check, lab):
    """IDM.U1: client-c with no password configured asks its user on the terminal (TS 24.482 clause 6.2.1 step 1) of
    the HTTP 200 (OK)): a wrong password first, then the right one."""
    saved = json.loads((lab.directory / 'generated/client-c.json').read_text())
    password, user = saved['oauth']['password'], saved['oauth']['username']
    config = json.loads(json.dumps(saved))
    del config['oauth']['password']
    config['oauth']['username'] = 'someone-else'
    path = lab.directory / 'artifacts/client-c-prompt.json'
    override = lab.directory / 'artifacts/client-c-prompt.override.json'
    path.write_text(json.dumps(config, indent=2) + '\n')
    path.chmod(0o644)
    override.write_text(json.dumps({'services': {'client-c': {'entrypoint': ['sleep', 'infinity'], 'command': [], 'healthcheck': {'disable': True}}}}))
    begun = time.time()
    try:
        subprocess.run(lab.cli + ['-f', str(override), 'up', '-d', '--no-deps', '--force-recreate', 'client-c'], check=True, capture_output=True, timeout=180)
        client_c = {ip for ip, name in lab.addresses().items() if name == 'client-c'}
        attempts, text, echoed = terminal_signin(lab, '/artifacts/client-c-prompt.json', user, ['not-the-password', password])
    finally:
        subprocess.run(lab.cli + ['up', '-d', '--no-deps', '--force-recreate', 'client-c'], capture_output=True, timeout=180)
        path.unlink(missing_ok=True)
        override.unlink(missing_ok=True)
    idms = [e for e in lab.recorded('idms') if e['time'] > begun and e['client'] in client_c]
    pages = [e for e in idms if e['method'] == 'GET' and e['url'].endswith('/authorize') and e['status'] == 200]
    first, second = (attempts + [{}, {}])[:2]
    # Only the posts that follow the first prompt: the restored client-c of the previous case signs in with its
    # configured password meanwhile, from the same address.
    posts = [e for e in idms if e['method'] == 'POST' and 'password' in e['form'] and e['time'] > first.get('at', float('inf'))]
    page_before = bool(first.get('at')) and any(e['time'] < first['at'] for e in pages)
    check('IDM.U1', 'on the IdM server\'s HTTP 200 (OK) with the user authentication form, the client prompts the MC service user for user name and password '
          '(no password configured: on the terminal, the configured user name offered)', '6.2.1/p2/1)',
          first.get('asked') and first.get('password_asked') and page_before and first.get('offered') == 'someone-else',
          'prompt after the IdMS page', f'prompts {first.get("asked")}/{first.get("password_asked")}, IdMS page before the prompt {page_before}, offered {first.get("offered")!r}')
    # The form's own field names (the IdMS's page names them): the user name is the field other than the password.
    typed = [(next((v for k, v in e['form'].items() if k != 'password' and v == user), None), e['form'].get('password') == password) for e in posts]
    check('IDM.U1', 'the user name and password entered are those posted to the IdM server (not echoed); a wrong one is refused and the user asked again',
          '6.2.1/p2/2)', typed == [(user, False), (user, True)] and not echoed and 'access_denied' in (first.get('outcome') or '')
          and second.get('asked') and 'signed_in' in (second.get('outcome') or ''),
          'posted as typed, then signed in', f'posts (user, right password) {typed}; echoed {echoed}; outcomes {first.get("outcome")!r}, {second.get("outcome")!r}')


# ------------------------------------------------------------------------------
def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--compose', required=True)
    parser.add_argument('--project', required=True)
    parser.add_argument('--verdicts', type=Path, required=True)
    parser.add_argument('--mutations', action='store_true')
    args = parser.parse_args()
    lab = Lab(args.compose, args.project)
    run = args.verdicts.name.split('-', 1)[1]
    servers = Verdicts(args.verdicts.parent / f'idm-{run}', f'idm-{run}', 'openmcs-server (IdMS, HTTP proxy, HTTP servers, MC servers)')
    client = Verdicts(args.verdicts.parent / f'idmc-{run}', f'idmc-{run}', 'openmcs-client (Linux)', 'Client')

    def server_check(case, name, ref, ok, want, got, note=''):
        servers.check(case, 'server', name, ref if ref.startswith('TS ') else names(ref), ok, want, str(got), note)

    def client_check(case, name, ref, ok, want, got, note=''):
        client.check(case, 'client', name, ref if ref.startswith('TS ') else names(ref), ok, want, str(got), note)

    ips = lab.addresses()
    lab.until = time.time()
    idms(server_check, lab)
    proxy(server_check, lab)
    asserted(server_check, lab)
    network_entities(server_check, lab, ips)
    client_side(client_check, lab, ips)
    if args.mutations:
        mutations(client_check, lab)
        prompt(client_check, lab)
    totals = {}
    for out in (servers, client):
        total = out.write(TITLES)
        totals[out.directory.name] = total
    print(json.dumps(totals))
    return 1 if any(t.get('fail') for t in totals.values()) else 0


if __name__ == '__main__':
    sys.exit(main())
