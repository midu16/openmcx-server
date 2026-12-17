#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""The calls that protected_calls.py reads from SIP: python3 -m unittest tests/integration/protected_calls_test.py"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import protected_calls  # noqa: E402


# ------------------------------------------------------------------------------
def message(line, cseq, tag='client', address=None, **indications):
    """A SIP message of one dialog, with an SDP body at an address and MCPTT indications."""
    body = f'v=0\r\nc=IN IP4 {address}\r\nm=audio 4000 RTP/SAVP 96\r\n' if address else ''
    body += ''.join(f'<{k.replace("_", "-")} type="Normal"><mcpttBoolean>{str(v).lower()}</mcpttBoolean>' for k, v in indications.items())
    return f'{line}\r\nFrom: <sip:a@x>;tag={tag}\r\nCall-ID: one\r\nCSeq: {cseq} INVITE\r\n\r\n{body}'


INVITE, OK, REFUSED = 'INVITE sip:x SIP/2.0', 'SIP/2.0 200 OK', 'SIP/2.0 403 Forbidden'


# ------------------------------------------------------------------------------
class Calls(unittest.TestCase):
    """Indications and endpoints over the life of a call."""

    # ------------------------------------------------------------------------------
    def call(self, *messages):
        """The call of a client at 10.0.0.1 with a server at 10.0.0.2, then the messages at 10 s, 11 s and so on."""
        start = [message(INVITE, 1, address='10.0.0.1'), message(OK, 1, address='10.0.0.2')]
        sip = [(at, '', '', text) for at, text in enumerate(start)] + [(10 + at, '', '', text) for at, text in enumerate(messages)]
        return protected_calls.calls(sip)[0]

    # ------------------------------------------------------------------------------
    def test_upgrade_counts_from_its_acceptance(self):
        call = self.call(message(INVITE, 2, imminentperil_ind=True), message(OK, 2), message(INVITE, 3, emergency_ind=True), message(OK, 3))
        self.assertEqual([protected_calls.flags_at(call, at) for at in (5, 10.5, 11.5, 13.5)],
                         [[], [], ['imminentperil-ind'], ['emergency-ind']])  # fmt: skip

    # ------------------------------------------------------------------------------
    def test_refused_upgrade_does_not_count(self):
        call = self.call(message(INVITE, 2, emergency_ind=True), message(REFUSED, 2))
        self.assertEqual(protected_calls.flags_at(call, 20), [])

    # ------------------------------------------------------------------------------
    def test_request_of_the_server_keeps_the_sides(self):
        call = self.call(message(INVITE, 1, tag='server', address='10.0.0.2', emergency_ind=True), message(OK, 1, tag='server', address='10.0.0.1'))
        self.assertEqual({m['address'] for m in call['offer']}, {'10.0.0.1'})
        self.assertEqual({m['address'] for m in call['answer']}, {'10.0.0.2'})
        self.assertEqual(protected_calls.flags_at(call, 20), ['emergency-ind'])


if __name__ == '__main__':
    unittest.main()
