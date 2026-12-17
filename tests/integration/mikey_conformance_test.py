#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""The MIKEY checks fail on a damaged message: python3 -m unittest tests/integration/mikey_conformance_test.py"""

import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import mikey_conformance  # noqa: E402
import mikey_wire  # noqa: E402
from verdicts import Verdicts  # noqa: E402


def message(data_type=26, v=0, map_type=1, ts=0, scheme=2, sign_type=2, purpose=1, caller=b'sip:a.mcptt@x', called=b'sip:b.mcptt@x'):
    """A PCK I_MESSAGE, with one field wrong where asked."""
    idr = lambda following, role, uri: struct.pack('!BBBH', following, role, 1, len(uri)) + uri  # noqa: E731
    raw = struct.pack('!BBBBIBB', 1, data_type, 5, v << 7 | 1, purpose << 28 | 7, 0, map_type)
    raw += bytes([11, ts]) + bytes(8) + bytes([14, 16]) + bytes(16)
    raw += idr(14, 1, caller) + idr(14, 2, called) + idr(14, 6, b'https://kms') + idr(26, 7, b'https://kms')
    raw += struct.pack('!BBBH', 4, 1, scheme, 3) + b'abc' + struct.pack('!H', sign_type << 12 | 129) + bytes(129)
    return raw


class MikeyChecks(unittest.TestCase):
    def failures(self, **wrong):
        out = Verdicts(Path('/nonexistent'), 'run', 'dut')
        mikey_conformance.judge(out, 'pck', [('test', mikey_wire.decode(message(**wrong)))])
        return [c['name'] for step in out.cases['SEC.M2'].values() for c in step if c['result'] == 'fail']

    def test_good(self):
        self.assertEqual(self.failures(), [])

    def test_each_fault_is_found(self):
        for wrong in (dict(data_type=25), dict(v=1), dict(map_type=0), dict(ts=1), dict(scheme=1), dict(sign_type=0), dict(purpose=2),
                      dict(caller=b'https://x'), dict(called=b'sip:a.mcptt@x')):
            self.assertEqual(len(self.failures(**wrong)), 1, wrong)

    def test_truncated(self):
        for size in range(10, len(message())):
            with self.assertRaises(ValueError):
                mikey_wire.decode(message()[:size])


if __name__ == '__main__':
    unittest.main()
