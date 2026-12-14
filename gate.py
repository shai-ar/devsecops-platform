"""Evaluate normalized security evidence; no deployment side effects."""
REQUIRED=frozenset({"sast","sca","secrets"})
def evaluate(reports,artifact_digest):
    if not isinstance(artifact_digest,str) or len(artifact_digest)!=64 or any(c not in "0123456789abcdef" for c in artifact_digest):
        raise ValueError("invalid SHA256 digest")
    if type(reports) is not dict:
        return {"allowed": False, "reasons": ["invalid reports container"]}
    reasons=[]
    for name in sorted(REQUIRED):
        report=reports.get(name)
        if type(report) is not dict or report.get("digest")!=artifact_digest or report.get("status")!="passed":
            reasons.append(name+": missing, failed or mismatched evidence")
        elif type(report.get("critical")) is not int or report["critical"]!=0 or type(report.get("high")) is not int or report["high"]!=0:
            reasons.append(name+": unresolved findings or invalid counts")
    return {"allowed":not reasons,"reasons":reasons}
