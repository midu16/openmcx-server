#!/usr/bin/env python3
#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""A client deletes its keys when its access token expires without a new one, and gets keys again with its access.

TS 33.180 clause 5.11.2: "When an access token expires because the IdMS cannot or will not refresh the existing access
token for technical or authentication reasons, the following [...] keys shall be securely deleted from the UE; CSK(s),
GMK(s), MuSiK, MKFC, MSCCK, KFC, DPPK, PCK, and identity based tokens". In a lab with short access tokens (--token-ttl
120) the scenario checks that
  - AE-01 client-a and client-b are authorised for MCPTT, MCVideo and MCData, hold keys, and a protected private call
    and an SDS message pass between them;
  - AE-02 once client-a's user is suspended (IdMS no longer knows the login), client-a keeps its services while its access
    token is valid, then reports the end of its access and has no CSK or GMK and no service; client-b keeps its own;
  - AE-03 once the user is back, client-a signs in by itself, has new CSKs and its GMK again, and the call and the
    message pass again;
  - AE-04 the same for both clients when IdMS cannot be reached until their tokens have expired.
It takes up to ten minutes. Run against a fixture prepared with --private-call --mcvideo --mcdata --protected
--key-parameters-iei N --xml-protection --token-ttl 120.

Specifications: TS 33.180 V19.4.0 (Rel-19), TS 24.379 V19.7.0 (Rel-19), TS 24.282 V19.7.0 (Rel-19).
"""

import argparse
import json
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A, B = "client-a", "client-b"
AUTHORISED = ["authorized", "mcvideo_authorized", "mcdata_authorized"]
CSKS = ["csk_id", "mcvideo_csk_id", "mcdata_csk_id"]
KEYS = CSKS + ["group_key_id"]


# ------------------------------------------------------------------------------
def main():
    """Run AE-01 to AE-04 against the lab of --compose; print the result and write
    integration/access-ended-results.json."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compose", type=Path, required=True)
    parser.add_argument("--artifacts", type=Path, required=True)
    parser.add_argument("--project", default="openmcx-access-ended")
    args = parser.parse_args()
    cli = [str(ROOT / ".cache/deps/docker-compose-linux-x86_64"), "-p", args.project, "-f", str(args.compose.resolve())]
    generated = args.compose.resolve().parent / "generated"
    configs = {role: json.loads((generated / f"{role}.json").read_text()) for role in (A, B)}
    site_file = generated / "site.json"
    original = site_file.read_text()
    ttl = json.loads(original)["token_ttl_seconds"]
    if ttl > 300:
        parser.error("the fixture must be prepared with --token-ttl 120")
    checks, observations = [], dict(token_ttl=ttl)
    result = dict(scenario="access-ended", passed=False, checks=checks, observations=observations)

    # ------------------------------------------------------------------------------
    def status(role):
        """The role's status.json; {} while it is missing or half written."""
        try:
            return json.loads((args.artifacts / role / "status.json").read_text())
        except (FileNotFoundError, json.JSONDecodeError):
            return {}

    # ------------------------------------------------------------------------------
    def wait(label, predicate, timeout=30):
        """Record label once predicate() holds; fail on timeout."""
        deadline = time.monotonic() + timeout
        while not predicate():
            if time.monotonic() > deadline:
                shown = AUTHORISED + KEYS + ["call_state", "last_error"]
                raise AssertionError(f"{label}: " + json.dumps({r: {k: status(r).get(k) for k in shown} for r in (A, B)}))
            time.sleep(0.2)
        checks.append(label)
        print(label, flush=True)

    # ------------------------------------------------------------------------------
    def command(role, text):
        """Run one command in the role's mcx-client."""
        run = subprocess.run(
            cli + ["exec", "-T", role, "mcx-client", "--config", f"/config/{role}.json", "--command", text],
            capture_output=True, text=True, timeout=20,
        )
        if run.returncode:
            raise RuntimeError(f"{role} {text}: {run.stderr.strip() or run.stdout.strip()}")

    # ------------------------------------------------------------------------------
    def compose(*words):
        """Run one docker compose command of the lab."""
        subprocess.run(cli + list(words), check=True, capture_output=True, timeout=120)

    # ------------------------------------------------------------------------------
    def ended(role):
        """How often the client reported the end of its access, from its log."""
        run = subprocess.run(cli + ["logs", "--no-color", "--no-log-prefix", role], capture_output=True, text=True, timeout=60)
        return sum('"access_token_expired"' in line for line in run.stdout.splitlines())

    # ------------------------------------------------------------------------------
    def served(role):
        """Authorised for every service, with every CSK and a GMK."""
        state = status(role)
        return all(state.get(key) for key in AUTHORISED + KEYS) and state.get("affiliated")

    # ------------------------------------------------------------------------------
    def bare(role):
        """No service and no key."""
        state = status(role)
        return bool(state) and not any(state.get(key) for key in AUTHORISED + KEYS)

    # ------------------------------------------------------------------------------
    def protected_exchange(case):
        """A protected private call and an SDS message from client-a to client-b."""
        command(A, f"private {configs[B]['mcptt']['user_id']} auto")
        wait(f"{case} protected private call between {A} and {B}",
             lambda: all(status(role).get("call_state") == "active" for role in (A, B)))
        command(A, "hangup")
        wait(f"{case} call released", lambda: all(status(role).get("call_state") == "idle" for role in (A, B)))
        text = f"access-ended-{case}-{int(time.time())}"
        command(A, f"sds {configs[B]['mcdata']['user_id']} {text}")
        wait(f"{case} {B} receives the SDS message of {A}",
             lambda: text in json.dumps(status(B).get("mcdata_inbox") or []))

    try:
        wait(f"AE-01 {A} and {B} authorised for every service with CSKs and a GMK", lambda: served(A) and served(B), 120)
        protected_exchange("AE-01")

        # TS 33.180 clause 5.11.2, "will not": the user is suspended.
        before = {key: status(A).get(key) for key in CSKS}
        site = json.loads(original)
        login = configs[A]["oauth"]["username"]
        # The other users name this one's identities, so that only the sign-in goes: IdMS knows no such login any more.
        suspended = [user for user in site["users"] if user["username"] == login]
        assert len(suspended) == 1, f"{login} is not in the site"
        suspended[0]["username"] = f"suspended-{login}"
        site_file.write_text(json.dumps(site, indent=2) + "\n")  # in place: the containers mount this file
        compose("restart", "idms")
        valid_until = status(A)["token_expires_at"]
        lost = False
        while time.time() < valid_until - 2 and not lost:
            # A renewal that IdMS answered before the restart moves the end.
            valid_until = status(A).get("token_expires_at") or valid_until
            lost = bare(A)
            time.sleep(0.5)
        assert not lost, "the keys went before the access token expired"
        checks.append(f"AE-02 {A} kept its keys while its access token was valid")
        wait(f"AE-02 {A} has no CSK, no GMK and no service once its access token has expired", lambda: bare(A), 20)
        assert ended(A) == 1, f"{A} reported the end of its access {ended(A)} times"
        checks.append(f"AE-02 {A} reported the end of its access")
        time.sleep(20)
        assert bare(A) and served(B), "suspended: only the suspended user is without keys"
        checks.append(f"AE-02 {A} stays without keys while the user is suspended, {B} keeps its own")

        site_file.write_text(original)
        compose("restart", "idms")
        wait(f"AE-03 {A} signs in again by itself and has its services and keys", lambda: served(A), 120)
        assert all(status(A).get(key) != before[key] for key in CSKS), "the CSKs of before are in use again"
        checks.append(f"AE-03 the CSKs of {A} are new")
        protected_exchange("AE-03")

        # "cannot": IdMS is not there.
        compose("stop", "idms")
        wait(f"AE-04 {A} and {B} have no CSK, no GMK and no service once their access tokens have expired without IdMS",
             lambda: bare(A) and bare(B), 2 * ttl)
        compose("start", "idms")
        wait(f"AE-04 {A} and {B} have their services and keys again once IdMS is back", lambda: served(A) and served(B), 120)
        protected_exchange("AE-04")
        result["passed"] = True
    except Exception as error:  # noqa: BLE001 - the result records any failure
        result["error"] = str(error)
    finally:
        site_file.write_text(original)
        subprocess.run(cli + ["start", "idms"], capture_output=True, timeout=120)
    out = args.artifacts / "integration" / "access-ended-results.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({key: result.get(key) for key in ("scenario", "passed", "error")}), flush=True)
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
