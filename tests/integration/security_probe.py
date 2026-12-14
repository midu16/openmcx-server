#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Sign-in and KMS exchanges from a client container, with every answer kept (used by kms_idms_conformance.py).

Specifications: TS 33.180 V19.4.0 (Rel-19) annexes B and D.
"""

import json
import subprocess

# Runs in the client container. Stdin: {"steps": [...]}, run in order on one sign-in session:
#   {"do": "http", method, url, headers, body, bearer}     any request; bearer: the last access token as it is ("held"),
#                                                   with another signature ("forged"), or with "alg": "none" ("unsigned")
#   {"do": "expire"}                                waits until the last access token is past its exp
#   {"do": "signin", scope, change: {...}, token_change: {...}}   the authorization code flow, each stage changeable
#   {"do": "refresh", scope}                        with the last refresh token
#   {"do": "kms", path, token: true|false, body}    a KMS request with the last access token
# Answers: one object per step. Tokens are returned decoded (header, claims), never whole; passwords never.
PROBE = r'''
import base64, hashlib, hmac, http.client, json, re, secrets, ssl, sys, time, urllib.parse
cfg = json.load(open(sys.argv[1])); job = json.load(sys.stdin); oauth = cfg["oauth"]
context = ssl.create_default_context(cafile=cfg["tls"]["ca_file"])
held = {}
def call(method, url, body=None, headers=None):
    u = urllib.parse.urlsplit(url)
    c = (http.client.HTTPSConnection(u.hostname, u.port or 443, context=context, timeout=15) if u.scheme == "https"
         else http.client.HTTPConnection(u.hostname, u.port or 80, timeout=15))
    try:
        c.request(method, u.path + ("?" + u.query if u.query else ""), body=body, headers=headers or {})
        r = c.getresponse()
        return {"status": r.status, "headers": {k.lower(): v for k, v in r.getheaders()}, "body": r.read().decode("utf-8", "replace")}
    except Exception as e:
        return {"status": 0, "headers": {}, "body": type(e).__name__ + ": " + str(e)}
    finally:
        c.close()
part = lambda x: base64.urlsafe_b64decode(x + "=" * (-len(x) % 4))
def look(token):
    """Header, claims, and whether the RS256 signature verifies with the IdMS's published key (RFC 7518 3.3)."""
    if not token: return None
    pieces = token.split(".")
    if len(pieces) != 3: return {"parts": len(pieces)}
    head, claims = json.loads(part(pieces[0])), json.loads(part(pieces[1]))
    good = False
    for key in json.loads(call("GET", oauth["jwks_uri"])["body"])["keys"]:
        if key.get("kty") != "RSA": continue
        n, e = (int.from_bytes(part(key[k]), "big") for k in "ne"); size = (n.bit_length() + 7) // 8
        em = pow(int.from_bytes(part(pieces[2]), "big"), e, n).to_bytes(size, "big")
        digest = bytes.fromhex("3031300d060960864801650304020105000420") + hashlib.sha256((pieces[0] + "." + pieces[1]).encode()).digest()
        good = good or em == b"\0\1" + b"\xff" * (size - 3 - len(digest)) + b"\0" + digest
    return {"parts": 3, "header": head, "claims": claims, "signature_good": good}
def tokens(answer):
    try: body = json.loads(answer["body"])
    except ValueError: return answer
    out = {"status": answer["status"], "headers": answer["headers"], "fields": {k: v for k, v in body.items() if not k.endswith("_token")}}
    for k in ("id_token", "access_token", "refresh_token"):
        if k in body: held[k] = body[k]
        out[k] = look(body.get(k)) if k != "refresh_token" else (k in body)
    return out
form = {"Content-Type": "application/x-www-form-urlencoded"}
def signin(step):
    verifier = secrets.token_urlsafe(48)
    ask = {"response_type": "code", "client_id": oauth["client_id"], "redirect_uri": oauth["redirect_uri"], "scope": step["scope"],
        "state": secrets.token_hex(8), "nonce": secrets.token_hex(8), "acr_values": "3gpp:acr:password", "code_challenge_method": "S256",
        "code_challenge": base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()}
    for k, v in (step.get("change") or {}).items():
        if v is None: ask.pop(k)
        else: ask[k] = v
    first = call("GET", oauth["idms_auth_endpoint"] + "?" + urllib.parse.urlencode(ask), headers={"Accept": "application/json"})
    out = {"authorize": first, "asked": {k: ask.get(k) for k in ("state", "nonce", "scope", "client_id", "redirect_uri")}}
    try: rid = json.loads(first["body"])["request_id"]
    except Exception: return out
    login = call("POST", oauth["issuer"] + "/login", urllib.parse.urlencode({"request_id": rid, "username": oauth["username"],
        "password": step.get("password", oauth["password"])}), form)
    where = urllib.parse.urlsplit(login["headers"].get("location", "")); back = {k: v[0] for k, v in urllib.parse.parse_qs(where.query).items()}
    out["login"] = {"status": login["status"], "to": login["headers"].get("location", "").split("?")[0], "state": back.get("state"), "code": "code" in back}
    if "code" not in back: return out
    grant = {"grant_type": "authorization_code", "client_id": oauth["client_id"], "redirect_uri": oauth["redirect_uri"], "code": back["code"], "code_verifier": verifier}
    grant.update(step.get("token_change") or {})
    out["token"] = tokens(call("POST", oauth["idms_token_endpoint"], urllib.parse.urlencode(grant), form))
    if step.get("again"): out["again"] = tokens(call("POST", oauth["idms_token_endpoint"], urllib.parse.urlencode(grant), form))
    return out
KMS, DS = "urn:3gpp:ns:mcsecKMSInterface:1.0", "http://www.w3.org/2000/09/xmldsig#"
def integrity(user, which=("ink", "trk")):
    """(name, key) of the user's integrity key: TS 33.180 annex F.1.4 with FC 0x52 (annex B of TS 33.220)."""
    keys = cfg["security"]["transport_keys"][user]
    for k in which:
        if k in keys:
            name, p0 = keys[k]["id"].to_bytes(4, "big"), user.encode()
            xpk = open(keys[k]["file"], "rb").read()
            if len(xpk) != 32:
                text = xpk.decode().strip(); xpk = bytes.fromhex(text) if len(text) == 64 else base64.b64decode(text)
            text = b"\x52" + p0 + len(p0).to_bytes(2, "big") + name + b"\0\4"
            return base64.b64encode(name).decode(), hmac.new(xpk, text, "sha256").digest()
b64 = lambda x: base64.b64encode(x).decode()
def signed_info(reference, digest, namespace):
    """The canonical form (C14N 1.0) of the ds:SignedInfo."""
    return (f'<ds:SignedInfo{namespace}><ds:CanonicalizationMethod Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315"></ds:CanonicalizationMethod>'
        '<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#hmac-sha256"></ds:SignatureMethod>'
        f'<ds:Reference URI="#{reference}"><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></ds:DigestMethod>'
        f'<ds:DigestValue>{digest}</ds:DigestValue></ds:Reference></ds:SignedInfo>')
SPACES = f' xmlns="{KMS}" xmlns:ds="{DS}"'
def sign(s, url):
    """A SignedKmsRequest (annex D.2.2), with what s names changed."""
    user = s["user"]; when = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + s.get("shift", 0)))
    inner = (f'<KmsRequest xmlns="{KMS}" Id="xmldoc" Version="1.1.0"><UserUri>{s.get("user_uri", user)}</UserUri><KmsUri>{s.get("kms", cfg["security"]["kms_uri"])}</KmsUri>'
        f'<Time>{when}</Time><ClientReqUrl>{s.get("url", url)}</ClientReqUrl></KmsRequest>')
    name, key = integrity(user, tuple(s.get("which", ("ink", "trk"))))
    digest = b64(hashlib.sha256(inner.encode()).digest())
    value = b64(hmac.new(key, signed_info("xmldoc", digest, SPACES).encode(), "sha256").digest())
    if s.get("bad_signature"): value = b64(bytes(32))
    if s.get("broken"): inner = inner.replace("</Time>", "")
    return (f'<?xml version="1.0" encoding="UTF-8"?><SignedKmsRequest xmlns="{KMS}">{inner}<ds:Signature xmlns:ds="{DS}">' + signed_info("xmldoc", digest, "")
        + f'<ds:SignatureValue>{value}</ds:SignatureValue><ds:KeyInfo><ds:KeyName>{name}</ds:KeyName></ds:KeyInfo></ds:Signature></SignedKmsRequest>')
def ordered(tag):
    """A start tag as C14N writes it: namespaces first, then the attributes by name; an empty element as two tags."""
    name, attributes, empty = re.fullmatch(r"<([\w:]+)(.*?)(/?)>", tag.group(0), re.S).groups()
    found = sorted(re.findall(r'([\w:-]+)="([^"]*)"', attributes), key=lambda a: (not a[0].startswith("xmlns"), ":" in a[0], a[0]))
    return "<" + name + "".join(f' {k}="{v}"' for k, v in found) + ">" + (f"</{name}>" if empty else "")
def verified(text, user):
    """Which of the user's keys signed the SignedKmsResponse: the key whose MAC matches, or None."""
    inner = re.search(r"<KmsResponse .*</KmsResponse>", text, re.S); value = re.search(r"<ds:SignatureValue>([^<]+)<", text)
    if not inner or not value: return None
    digest = b64(hashlib.sha256(re.sub(r"<[\w:][^<>]*>", ordered, inner.group(0)).encode()).digest())
    if f"<ds:DigestValue>{digest}<" not in text: return "digest"
    for k in cfg["security"]["transport_keys"][user]:
        if b64(hmac.new(integrity(user, (k,))[1], signed_info("kmsResponse", digest, SPACES).encode(), "sha256").digest()) == value.group(1): return k
    return None
def bearer(how):
    """The last access token, as it is or spoilt."""
    head, claims, signature = held["access_token"].split(".")
    if how == "forged": signature = ("A" if signature[0] != "A" else "B") + signature[1:]
    if how == "unsigned": head, signature = base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').rstrip(b"=").decode(), ""
    return {"Authorization": "Bearer " + ".".join((head, claims, signature))}
results = []
for s in job["steps"]:
    if s["do"] == "http":
        results.append(call(s["method"], s["url"], s.get("body"), {**(s.get("headers") or {}), **(bearer(s["bearer"]) if s.get("bearer") else {})}))
    elif s["do"] == "expire":
        left = json.loads(part(held["access_token"].split(".")[1]))["exp"] + 2 - time.time(); time.sleep(max(0, left)); results.append({"waited": left})
    elif s["do"] == "signin": results.append(signin(s))
    elif s["do"] == "refresh":
        results.append(tokens(call("POST", oauth["idms_token_endpoint"], urllib.parse.urlencode({"grant_type": "refresh_token",
            "client_id": oauth["client_id"], "refresh_token": held.get("refresh_token", ""), "scope": s["scope"]}), form)))
    elif s["do"] == "kms":
        h = dict(s.get("headers") or {})
        if s.get("token", True): h["Authorization"] = "Bearer " + (s["token"] if isinstance(s.get("token"), str) else held.get("access_token", ""))
        url = cfg["security"]["kms_uri"] + "/keymanagement/identity/v1/" + s["path"]; body = s.get("body")
        if s.get("sign"): body = sign(s["sign"], url); h["Content-Type"] = "application/xml"
        answer = call("POST", url, body, h)
        if s.get("verify"): answer["signed_by"] = verified(answer["body"], s["verify"])
        results.append(answer)
print(json.dumps(results))
'''


# ------------------------------------------------------------------------------
def run(cli, role, steps):
    """The answers to the steps, run in the role's container."""
    done = subprocess.run(cli + ['exec', '-T', role, 'python3', '-c', PROBE, f'/config/{role}.json'], input=json.dumps(dict(steps=steps)),
                          capture_output=True, text=True, timeout=300)  # fmt: skip
    if done.returncode:
        raise RuntimeError('security probe: ' + (done.stderr.strip() or done.stdout.strip())[-2000:])
    return json.loads(done.stdout.strip().splitlines()[-1])
