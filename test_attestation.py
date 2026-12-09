import unittest
from attestation import validate
class AttestationTests(unittest.TestCase):
    def test_gate(self):
        d="a"*64
        e=dict(digest=d,issued=10,expires=20,signature="fixture")
        self.assertTrue(validate(e,d,15,lambda _:True))
        self.assertFalse(validate(e,d,20,lambda _:True))
        self.assertFalse(validate(e,"b"*64,15,lambda _:True))
        self.assertFalse(validate(e,d,15,lambda _:False))
