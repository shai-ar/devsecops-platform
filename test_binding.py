import unittest
from unittest.mock import patch
import hashlib
from binding import issue, allowed

class BindingTests(unittest.TestCase):
    def test_contract(self):
        a, r, k = b'x=1', b'synthetic report', b'k'*32
        d = lambda x: hashlib.sha256(x).hexdigest()
        result = dict(payload=dict(scanner='sast',digest=d(a),status='passed',critical=0,high=0,issued_at=100),report_sha256=d(r),scanner_version='1.8.6',configuration='bandit-default-json')
        with patch('binding.scan', return_value=(result,r)):
            e, retained = issue(a,d(a),100,'run-1',k)
            self.assertEqual(retained,r)
        self.assertTrue(allowed(e,a,r,100,'run-1',k))
        for args in [(e,b'other',r,100,'run-1',k),(e,a,b'other',100,'run-1',k),(e,a,r,401,'run-1',k),(e,a,r,99,'run-1',k),(e,a,r,100,'run-2',k),(e,a,r,100,'run-1',b'z'*32),(result,a,r,100,'run-1',k)]:
            with self.subTest(args=args): self.assertFalse(allowed(*args))
        e['body']['configuration']='other'
        self.assertFalse(allowed(e,a,r,100,'run-1',k))
    def test_scanner_failure(self):
        with patch('binding.scan', side_effect=ValueError('scanner failure')):
            with self.assertRaises(ValueError): issue(b'x','bad',100,'run-1',b'k'*32)

    def test_short_key_even_with_valid_mac(self):
        import hmac
        from binding import canonical
        a, r, k = b'x=1', b'synthetic report', b'k'*32
        d = lambda x: hashlib.sha256(x).hexdigest()
        metadata = dict(payload=dict(scanner='sast',digest=d(a),status='passed',critical=0,high=0,issued_at=100),report_sha256=d(r),scanner_version='1.8.6',configuration='bandit-default-json')
        with patch('binding.scan', return_value=(metadata,r)):
            e, _ = issue(a,d(a),100,'run-1',k)
        self.assertTrue(allowed(e,a,r,100,'run-1',k))
        for short in (b'', b'k', b'k'*31):
            e['mac'] = hmac.digest(short, canonical(e['body']), 'sha256').hex()
            self.assertFalse(allowed(e,a,r,100,'run-1',short))
