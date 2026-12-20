import unittest
from unittest.mock import patch
import copy
import hashlib
import hmac
from binding import issue, allowed, canonical

def clean_report():
    return canonical(dict(errors=[], results=[], metrics={'_totals': dict(
        loc=1, **{'SEVERITY.' + level: 0 for level in ('LOW', 'MEDIUM', 'HIGH')})}))

class BindingTests(unittest.TestCase):
    def test_contract(self):
        a, r, k = b'x=1', clean_report(), b'k'*32
        d = lambda x: hashlib.sha256(x).hexdigest()
        result = dict(payload=dict(scanner='sast',digest=d(a),status='passed',critical=0,high=0,issued_at=100),report_sha256=d(r),exit_code=0,scanner_version='1.8.6',configuration='bandit-default-json')
        with patch('binding.scan', return_value=(result,r)):
            e, retained = issue(a,d(a),100,'run-1',k)
            self.assertEqual(retained,r)
            self.assertEqual(e["body"]["schema"],2)
            self.assertEqual(e["body"]["exit_code"],0)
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
        a, r, k = b'x=1', clean_report(), b'k'*32
        d = lambda x: hashlib.sha256(x).hexdigest()
        metadata = dict(payload=dict(scanner='sast',digest=d(a),status='passed',critical=0,high=0,issued_at=100),report_sha256=d(r),exit_code=0,scanner_version='1.8.6',configuration='bandit-default-json')
        with patch('binding.scan', return_value=(metadata,r)):
            e, _ = issue(a,d(a),100,'run-1',k)
        self.assertTrue(allowed(e,a,r,100,'run-1',k))
        for short in (b'', b'k', b'k'*31):
            e['mac'] = hmac.digest(short, canonical(e['body']), 'sha256').hex()
            self.assertFalse(allowed(e,a,r,100,'run-1',short))

    def test_schema2_authenticated_exit_status_and_normalization(self):
        a, k = b'x=1', bytes(range(32))
        digest = hashlib.sha256(a).hexdigest()
        report = clean_report()
        metadata = dict(payload=dict(scanner='sast',digest=digest,status='passed',
                                     critical=0,high=0,issued_at=100),
                        report_sha256=hashlib.sha256(report).hexdigest(),exit_code=0,
                        scanner_version='1.8.6',configuration='bandit-default-json')
        with patch('binding.scan', return_value=(metadata,report)):
            e, _ = issue(a,digest,100,'run',k)
        self.assertTrue(allowed(e,a,report,100,'run',k))

        def verify(body):
            signed = dict(body=body,mac=hmac.digest(k,canonical(body),'sha256').hex())
            return allowed(signed,a,report,100,'run',k)

        tampered = copy.deepcopy(e)
        tampered['body']['exit_code'] = 1
        self.assertFalse(allowed(tampered,a,report,100,'run',k))
        for value in (1, -1, 2, False, True, 0.0, '0', None):
            with self.subTest(exit_code=value):
                self.assertFalse(verify(dict(e['body'],exit_code=value)))
        missing = dict(e['body'])
        del missing['exit_code']
        extra = dict(e['body'],extra=0)
        for body in (missing,extra,dict(e['body'],schema=1),
                     dict(e['body'],schema=3),dict(e['body'],schema=True),
                     dict(e['body'],schema=2.0)):
            with self.subTest(body=body):
                self.assertFalse(verify(body))
        for value in (False, 1, '0'):
            body = copy.deepcopy(e['body'])
            body['payload']['high'] = value
            self.assertFalse(verify(body))
        # Existing callers may still verify a correctly authenticated v1 body.
        self.assertTrue(verify(dict(missing,schema=1)))

    def test_issuer_rejects_missing_or_inconsistent_status(self):
        a, r, k = b'x=1', clean_report(), bytes(range(32))
        digest = hashlib.sha256(a).hexdigest()
        metadata = dict(payload=dict(scanner='sast',digest=digest,status='passed',
                                     critical=0,high=0,issued_at=100),
                        report_sha256=hashlib.sha256(r).hexdigest(),
                        scanner_version='1.8.6',configuration='bandit-default-json')
        for result in (metadata, *(dict(metadata,exit_code=v) for v in (1,2,-1,False,'0',None))):
            with self.subTest(result=result), patch('binding.scan',return_value=(result,r)):
                with self.assertRaises(ValueError):
                    issue(a,digest,100,'run',k)
