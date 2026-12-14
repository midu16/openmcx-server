#!/usr/bin/env python3
#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""The clients keep their services when the KMS key period ends after their first access tokens have expired.

In a lab with short access tokens and a short KMS key period that outlasts them (--token-ttl 120 --kms-key-period 180)
and with transport keys (--transport-keys), the scenario checks that
  - KR-01 the four clients are authorised for MCPTT, MCVideo and MCData;
  - KR-02 after the first key period end at which the sign-in's tokens have expired, every client holds new CSKs, made
    with identity keys fetched with a renewed token (TS 33.180 annex B.12: "no client requests shall be made using the
    expired token"; annex F.2.1.1: the identity keys are those of the key period);
  - KR-03 for longer than a token's lifetime after it, every client stays authorised for all three services;
  - KR-04 the KMS refused no signed request (annex D.2.2), and answered a signed certcache request of client-a and
    client-b for each of their MC service IDs; no client went without the External KMS list;
  - KR-05 a protected MCPTT private call and an SDS message pass between client-a and client-b.
It takes up to eight minutes. Run against a fixture prepared with --private-call --mcvideo --mcdata --protected
--key-parameters-iei N --xml-protection --transport-keys --token-ttl 120 --kms-key-period 180.

Specifications: TS 33.180 V19.4.0 (Rel-19), TS 24.379 V19.7.0 (Rel-19), TS 24.282 V19.7.0 (Rel-19).
"""

import argparse
import json
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ROLES = ["client-a", "client-b", "client-c", "client-d"]
AUTHORISED = ["authorized", "mcvideo_authorized", "mcdata_authorized"]
CSKS = ["csk_id", "mcvideo_csk_id", "mcdata_csk_id"]
NTP_EPOCH = 2208988800


# ------------------------------------------------------------------------------
def main():
    """Run KR-01 to KR-05 against the lab of --compose; print the result and write
    integration/token-key-renewal-results.json."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compose", type=Path, required=True)
    parser.add_argument("--artifacts", type=Path, required=True)
    parser.add_argument("--project", default="openmcx-token-key-renewal")
    args = parser.parse_args()
    cli = [
        str(ROOT / ".cache/deps/docker-compose-linux-x86_64"),
        "-p",
        args.project,
        "-f",
        str(args.compose.resolve()),
    ]
    generated = args.compose.resolve().parent / "generated"
    configs = {
        role: json.loads((generated / f"{role}.json").read_text()) for role in ROLES
    }
    site = json.loads((generated / "site.json").read_text())
    ttl, period = (
        site["token_ttl_seconds"],
        site.get("security", {}).get("kms_key_period_seconds"),
    )
    if (
        not period
        or period > 600
        or ttl >= period
        or not site["security"].get("transport_keys")
    ):
        parser.error(
            "the fixture must be prepared with --transport-keys --token-ttl 120 --kms-key-period 180"
        )
    checks, observations = [], dict(token_ttl=ttl, key_period=period)
    result = dict(
        scenario="token-key-renewal",
        passed=False,
        checks=checks,
        observations=observations,
    )

    # ------------------------------------------------------------------------------
    def status(role):
        """The role's status.json; {} while it is missing or half written."""
        try:
            return json.loads((args.artifacts / role / "status.json").read_text())
        except (FileNotFoundError, json.JSONDecodeError):
            return {}

    # ------------------------------------------------------------------------------
    def snapshot():
        """The authorisations, CSKs and last error of the clients, for failure messages."""
        keys = AUTHORISED + CSKS + ["call_state", "last_error"]
        return {
            role: {key: status(role).get(key) for key in keys} for role in ROLES
        } | {"now": int(time.time())}

    # ------------------------------------------------------------------------------
    def check(label, condition, detail=None):
        """Record label if condition holds, else fail with detail."""
        if not condition:
            raise AssertionError(
                f"{label}: "
                + json.dumps(snapshot() if detail is None else detail)[:4000]
            )
        checks.append(label)
        print(label, flush=True)

    # ------------------------------------------------------------------------------
    def wait(label, predicate, timeout=30):
        """Record label once predicate() holds; fail on timeout."""
        deadline = time.monotonic() + timeout
        while not predicate() and time.monotonic() < deadline:
            time.sleep(0.2)
        check(label, predicate())

    # ------------------------------------------------------------------------------
    def command(role, text):
        """Run one command in the role's mcx-client."""
        run = subprocess.run(
            cli
            + [
                "exec",
                "-T",
                role,
                "mcx-client",
                "--config",
                f"/config/{role}.json",
                "--command",
                text,
            ],
            capture_output=True,
            text=True,
            timeout=20,
        )
        if run.returncode:
            raise RuntimeError(
                f"{role} {text}: {run.stderr.strip() or run.stdout.strip()}"
            )

    # ------------------------------------------------------------------------------
    def events(service):
        """The JSON log events of a container."""
        run = subprocess.run(
            cli + ["logs", "--no-color", "--no-log-prefix", service],
            capture_output=True,
            text=True,
            timeout=60,
        )
        found = []
        for line in run.stdout.splitlines():
            try:
                found.append(json.loads(line[line.index("{") :]))
            except ValueError:
                continue
        return found

    # ------------------------------------------------------------------------------
    def authorised(role):
        """Whether the role is authorised for every service; a status.json being written counts as no change."""
        state = status(role)
        return not state or all(state.get(key) for key in AUTHORISED)

    try:
        wait(
            "KR-01 four clients authorised for MCPTT, MCVideo and MCData",
            lambda: all(
                status(role) and authorised(role) and status(role).get("csk_id")
                for role in ROLES
            ),
            120,
        )
        expired = time.time() + ttl
        turn = int((expired + NTP_EPOCH) // period + 1) * period - NTP_EPOCH
        observations.update(first_tokens_expired_by=int(expired), key_period_end=turn)
        while time.time() < turn:
            time.sleep(1)
        before = {role: [status(role).get(key) for key in CSKS] for role in ROLES}
        # The tokens are renewed halfway through their lifetime, each time with new CSKs (TS 24.379 clause 7.2.2 step 3).
        wait(
            f"KR-02 new CSKs of every client after the key period ended, {turn - int(expired)} s or more after the "
            "first tokens expired",
            lambda: all(
                all(
                    new and new != old
                    for new, old in zip(
                        [status(role).get(key) for key in CSKS], before[role]
                    )
                )
                for role in ROLES
            ),
            ttl,
        )
        lost = None
        while time.time() < turn + ttl + 45 and not lost:
            lost = [role for role in ROLES if not authorised(role)]
            time.sleep(0.5)
        check(
            f"KR-03 every client authorised for every service until {ttl + 45} s after the key period end",
            not lost,
        )

        kms = [
            event
            for event in events("kms")
            if str(event.get("event", "")).startswith("kms_signed_request")
        ]
        refused = [
            event for event in kms if event["event"] == "kms_signed_request_refused"
        ]
        check("KR-04 the KMS refused no signed request", not refused, refused[:4])
        for role in ("client-a", "client-b"):
            user = configs[role]["mcptt"]["user_id"]
            count = sum(
                1
                for event in kms
                if event.get("user") == user and event.get("operation") == "certcache"
            )
            check(
                f"KR-04 {role}: a signed certcache request for each of its three IDs, twice or more",
                count >= 6,
                count,
            )
        without = [
            (role, event)
            for role in ROLES
            for event in events(role)
            if event.get("event") == "key_warning"
            and "External KMS" in str(event.get("reason"))
        ]
        check(
            "KR-04 no client went without the External KMS list",
            not without,
            without[:4],
        )

        command("client-a", f"private {configs['client-b']['mcptt']['user_id']} auto")
        wait(
            "KR-05 protected MCPTT private call between client-a and client-b",
            lambda: all(
                status(role).get("call_state") == "active"
                for role in ("client-a", "client-b")
            ),
        )
        command("client-a", "hangup")
        wait(
            "KR-05 call released",
            lambda: all(status(role).get("call_state") == "idle" for role in ROLES),
        )
        text = f"token-key-renewal-{int(time.time())}"
        command("client-a", f"sds {configs['client-b']['mcdata']['user_id']} {text}")
        wait(
            "KR-05 client-b receives the SDS message of client-a",
            lambda: text in json.dumps(status("client-b").get("mcdata_inbox") or []),
        )
        result["passed"] = True
    except Exception as error:  # noqa: BLE001 - the result records any failure
        result["error"] = str(error)
        observations["clients"] = snapshot()
    out = args.artifacts / "integration" / "token-key-renewal-results.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2) + "\n")
    print(
        json.dumps({key: result.get(key) for key in ("scenario", "passed", "error")}),
        flush=True,
    )
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
