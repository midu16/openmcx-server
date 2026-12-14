#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""XCAP requests from a client container, signed in as the configured user (used by cms_conformance_scenario.py and
gms_conformance_scenario.py).

Specifications: TS 24.482 V19 annex A.2, RFC 4825, RFC 6750.
"""

import json
import subprocess

# Runs in the client container: OIDC sign-in as the configured user (PKCE, as the client does), then the requests
# given on stdin, a list of {method, url, headers, body, token}; token false leaves the Authorization header field
# out, a string replaces the token. Prints each status, header fields and body. No token or password is printed.
PROBE = r'''
import base64, hashlib, http.client, json, secrets, ssl, sys, urllib.parse
cfg = json.load(open(sys.argv[1]))
job = json.load(sys.stdin)
context = ssl.create_default_context(cafile=cfg["tls"]["ca_file"])
def call(method, url, body=None, headers=None):
    u = urllib.parse.urlsplit(url)
    c = http.client.HTTPSConnection(u.hostname, u.port or 443, context=context, timeout=15)
    c.request(method, u.path + ("?" + u.query if u.query else ""), body=body, headers=headers or {})
    r = c.getresponse()
    out = (r.status, {k.lower(): v for k, v in r.getheaders()}, r.read())
    c.close()
    return out
oauth = cfg["oauth"]
verifier = secrets.token_urlsafe(48)
challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
query = urllib.parse.urlencode({"response_type": "code", "client_id": oauth["client_id"],
    "redirect_uri": oauth["redirect_uri"], "scope": job["scope"], "state": secrets.token_hex(8),
    "nonce": secrets.token_hex(8), "code_challenge": challenge, "acr_values": "3gpp:acr:password",
    "code_challenge_method": "S256"})
answer = call("GET", oauth["issuer"] + "/authorize?" + query, headers={"Accept": "application/json"})
request_id = json.loads(answer[2])["request_id"]
form = {"Content-Type": "application/x-www-form-urlencoded"}
location = call("POST", oauth["issuer"] + "/login", urllib.parse.urlencode({"request_id": request_id,
    "username": oauth["username"], "password": oauth["password"]}), form)[1]["location"]
code = urllib.parse.parse_qs(urllib.parse.urlsplit(location).query)["code"][0]
token = json.loads(call("POST", oauth["issuer"] + "/token", urllib.parse.urlencode({
    "grant_type": "authorization_code", "client_id": oauth["client_id"], "redirect_uri": oauth["redirect_uri"],
    "code": code, "code_verifier": verifier}), form)[2])["access_token"]
results, tags = [], {}
for r in job["requests"]:
    headers = dict(r.get("headers") or {})
    use = r.get("token", True)
    if use:
        headers["Authorization"] = "Bearer " + (token if use is True else use)
    body = r.get("body")
    status, got, raw = call(r["method"], r["url"], body.encode() if body is not None else None, headers)
    results.append({"status": status, "headers": got, "body": raw.decode("utf-8", "replace")})
print(json.dumps(results))
'''

CONFIG_SCOPES = (
    'openid 3gpp:mc:ptt_service 3gpp:mc:ptt_config_management_service 3gpp:mc:video_config_management_service '
    '3gpp:mc:data_config_management_service 3gpp:mc:ptt_group_management_service '
    '3gpp:mc:video_group_management_service 3gpp:mc:data_group_management_service'
)


# ------------------------------------------------------------------------------
def xcap(cli, role, requests, scope=CONFIG_SCOPES):
    """The answers (status, headers with lower-case names, body) to the requests sent from the role's container."""
    run = subprocess.run(
        cli + ['exec', '-T', role, 'python3', '-c', PROBE, f'/config/{role}.json'],
        input=json.dumps(dict(scope=scope, requests=requests)),
        capture_output=True,
        text=True,
        timeout=300,
    )
    if run.returncode:
        raise RuntimeError('XCAP probe: ' + (run.stderr.strip() or run.stdout.strip())[-2000:])
    return json.loads(run.stdout.strip().splitlines()[-1])
