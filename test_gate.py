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
    def test_invalid_report_containers(self):
        for reports in (None, [], (), "reports", 1, True):
            with self.subTest(reports=reports):
                self.assertEqual(evaluate(reports,self.digest),
                                 {"allowed":False,"reasons":["invalid reports container"]})
    def test_invalid_nested_report(self):
        for report in (None, [], "passed", True):
            with self.subTest(report=report):
                reports=dict(self.reports,sast=report)
                self.assertFalse(evaluate(reports,self.digest)["allowed"])
