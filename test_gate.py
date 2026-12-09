import unittest
from gate import evaluate,REQUIRED
class GateTests(unittest.TestCase):
    def setUp(self):
        self.digest="a"*64
        self.reports={k:{"digest":self.digest,"status":"passed","critical":0,"high":0} for k in REQUIRED}
    def test_pass(self):
        self.assertTrue(evaluate(self.reports,self.digest)["allowed"])
    def test_missing(self):
        del self.reports["secrets"]
        self.assertFalse(evaluate(self.reports,self.digest)["allowed"])
    def test_wrong_artifact(self):
        self.reports["sast"]["digest"]="b"*64
        self.assertFalse(evaluate(self.reports,self.digest)["allowed"])
    def test_findings(self):
        self.reports["sca"]["high"]=1
        self.assertFalse(evaluate(self.reports,self.digest)["allowed"])
    def test_invalid_counts(self):
        self.reports["sca"]["high"]=False
        self.assertFalse(evaluate(self.reports,self.digest)["allowed"])
    def test_invalid_digest(self):
        with self.assertRaises(ValueError): evaluate({},"bad")
