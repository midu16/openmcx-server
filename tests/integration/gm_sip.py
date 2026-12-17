#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Crafted xcap-diff subscriptions from an MC service server's container, for gm_conformance.py: the subscriptions of
cm_sip.py (the same steps, re-SUBSCRIBEs in the dialog of an earlier step, NOTIFYs answered on port 5070), sent as the
server sends its own: no sign-in and no digest, over TCP to the SIP core of a debug-SIP lab, which asserts the
server's PSI by its address (route[AS_CHECK] of the generated kamailio.cfg). A step's "calling" names the
<mcptt-calling-user-id> of an application/vnd.3gpp.mcptt-info+xml body without an access token.

Specifications: TS 24.481 V19.3.0 (Rel-19) clauses 6.3.13.2.2 and 6.3.13.3.2.3, RFC 5875, RFC 6665, RFC 3261.
"""

from cm_sip import SCRIPT as CLIENT_SCRIPT, SIGN_IN

ACCESS = "f'<mcptt-access-token type=\"Normal\"><mcpttString>{access}</mcpttString></mcptt-access-token>{more}'"
if ACCESS not in CLIENT_SCRIPT:
    raise RuntimeError(
        "cm_sip.py changed: the mcptt-info body of its steps is not found"
    )

SERVER_SCRIPT = r"""
import json, secrets, socket, sys
cfg = json.load(open(sys.argv[1]))
job = json.load(sys.stdin)
token = None
cfg["sip"]["advertise"] = socket.gethostbyname(socket.gethostname())
oauth = {"username": cfg["sip"]["identity"]}
""" + CLIENT_SCRIPT[len(SIGN_IN) :].replace(
    ACCESS,
    "+ (f'<mcptt-access-token type=\"Normal\"><mcpttString>{access}</mcpttString></mcptt-access-token>' if access else '') + more +",
)
