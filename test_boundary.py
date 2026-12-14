import unittest
import test_evidence
from evidence import verify

class BoundaryTests(unittest.TestCase):
    def setUp(self):
        self.fixture = test_evidence.EvidenceTests()
        self.fixture.setUp()
    def test_exact_expiry(self):
        f = self.fixture
        f.reports['sast']['payload']['issued_at'] = 700
        f.sign('sast')
        self.assertTrue(f.allowed())
    def test_boolean_timestamp(self):
        f = self.fixture
        f.reports['sast']['payload']['issued_at'] = True
        f.sign('sast')
        self.assertFalse(f.allowed())
    def test_malformed_envelopes(self):
        f = self.fixture
        for value in (None, [], {}, {'payload': None}, {'payload': 42}, {'payload': {}, 'mac': 42}):
            with self.subTest(value=value):
                f.reports['sast'] = value
                self.assertFalse(f.allowed())
    def test_invalid_clock(self):
        f = self.fixture
        for now, age in [(True,300),(1000,0),(1000,True),(1000,-1)]:
            with self.subTest(now=now,age=age), self.assertRaises(ValueError):
                verify(f.reports,f.digest,f.keys,now,age)
    def test_nonstring_mac(self):
        f = self.fixture
        f.reports['sast']['mac'] = 42
        self.assertFalse(f.allowed())
