import unittest, hashlib, hmac, copy
from binding import canonical
from combined import decide

class CombinedTests(unittest.TestCase):
    def setUp(self):
        self.a=b'x=1'; self.r=b'synthetic'; self.k=b'p'*32
        self.trust={n:bytes([i])*32 for i,n in enumerate(('sast','sca','secrets'),1)}
        self.reports={}
        for n,k in self.trust.items():
            p=dict(scanner=n,digest=hashlib.sha256(self.a).hexdigest(),status='passed',critical=0,high=0,issued_at=100)
            self.reports[n]=dict(payload=p,mac=hmac.digest(k,canonical(p),'sha256').hex())
        b=dict(schema=1,execution_id='run',payload=copy.deepcopy(self.reports['sast']['payload']),report_sha256=hashlib.sha256(self.r).hexdigest(),scanner_version='1.8.6',configuration='bandit-default-json')
        self.e=dict(body=b,mac=hmac.digest(self.k,canonical(b),'sha256').hex())
    def check(self, **kw):
        args=dict(reports=self.reports,trust=self.trust,envelope=self.e,candidate=self.a,report=self.r,now=100,execution_id='run',key=self.k);args.update(kw)
        return decide(**args)['allowed']
    def test_valid(self): self.assertTrue(self.check())
    def test_missing_sca(self):
        del self.reports['sca']; self.assertFalse(self.check())
    def test_missing_provenance(self): self.assertFalse(self.check(envelope=None))
    def test_report_swap(self): self.assertFalse(self.check(report=b'other'))
    def test_stale(self): self.assertFalse(self.check(now=401))
    def test_bad_key(self): self.assertFalse(self.check(key=b'x'))
    def test_failed_sast(self):
        p=self.reports['sast']['payload'];p['status']='failed';self.reports['sast']['mac']=hmac.digest(self.trust['sast'],canonical(p),'sha256').hex();self.assertFalse(self.check())
    def test_bad_legacy_mac(self):
        self.reports['secrets']['mac']='0'*64;self.assertFalse(self.check())
    def test_payload_mismatch(self):
        p=self.reports['sast']['payload'];p['issued_at']=99;self.reports['sast']['mac']=hmac.digest(self.trust['sast'],canonical(p),'sha256').hex();self.assertFalse(self.check())
