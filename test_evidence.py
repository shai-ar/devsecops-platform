import unittest
import hashlib
import hmac
from evidence import verify, canonical
from gate import evaluate, REQUIRED

class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.digest = 'a'*64
        self.keys = {n: bytes([i])*32 for i,n in enumerate(sorted(REQUIRED),1)}
        self.reports = {n: {'payload': dict(scanner=n,digest=self.digest,status='passed',critical=0,high=0,issued_at=1000)} for n in REQUIRED}
        for n in REQUIRED: self.sign(n)
    def sign(self,n):
        self.reports[n]['mac']=hmac.new(self.keys[n],canonical(self.reports[n]['payload']),hashlib.sha256).hexdigest()
    def allowed(self): return verify(self.reports,self.digest,self.keys,1000)['allowed']
    def test_valid(self): self.assertTrue(self.allowed())
    def test_baseline_accepts_unsigned(self): self.assertTrue(evaluate({n:r['payload'] for n,r in self.reports.items()},self.digest)['allowed'])
    def test_expired(self):
        self.reports['sast']['payload']['issued_at']=699; self.sign('sast'); self.assertFalse(self.allowed())
    def test_future(self):
        self.reports['sast']['payload']['issued_at']=1001; self.sign('sast'); self.assertFalse(self.allowed())
    def test_wrong_identity(self):
        self.reports['sast']['payload']['scanner']='sca'; self.sign('sast'); self.assertFalse(self.allowed())
    def test_tampered(self):
        self.reports['sast']['payload']['issued_at']=999; self.assertFalse(self.allowed())
    def test_missing_mac(self):
        del self.reports['sast']['mac']; self.assertFalse(self.allowed())
    def test_wrong_key(self):
        self.keys['sast']=b'x'*32; self.assertFalse(self.allowed())
    def test_signed_wrong_digest(self):
        self.reports['sast']['payload']['digest']='b'*64; self.sign('sast'); self.assertFalse(self.allowed())
    def test_signed_findings(self):
        self.reports['sast']['payload']['high']=1; self.sign('sast'); self.assertFalse(self.allowed())
