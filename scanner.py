"""Normalize trusted Bandit execution evidence; not a provenance verifier."""
import hashlib
import json

def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result

def normalize(scanned_bytes, candidate_digest, report, exit_code, issued_at):
    if type(scanned_bytes) is not bytes or hashlib.sha256(scanned_bytes).hexdigest() != candidate_digest:
        raise ValueError("artifact mismatch")
    if type(exit_code) is not int or exit_code not in (0, 1) or type(issued_at) is not int:
        raise ValueError("invalid execution evidence")
    if type(report) is not bytes or len(report) > 4_000_000:
        raise ValueError("invalid report size/type")
    data = json.loads(report, object_pairs_hook=unique)
    if type(data) is not dict or data.get("errors") != [] or type(data.get("results")) is not list:
        raise ValueError("incomplete scan")
    metrics = data.get("metrics")
    if type(metrics) is not dict or type(metrics.get("_totals")) is not dict:
        raise ValueError("missing metrics")
    totals = metrics["_totals"]
    if type(totals.get("loc")) is not int or totals["loc"] <= 0:
        raise ValueError("empty scan")
    counts = dict(LOW=0, MEDIUM=0, HIGH=0)
    for finding in data["results"]:
        if type(finding) is not dict or type(finding.get("issue_severity")) is not str or finding["issue_severity"] not in counts:
            raise ValueError("invalid finding")
        counts[finding["issue_severity"]] += 1
    for severity, count in counts.items():
        actual = totals.get("SEVERITY." + severity)
        if type(actual) is not int or actual != count:
            raise ValueError("inconsistent metrics")
    if exit_code != int(bool(sum(counts.values()))):
        raise ValueError("exit status inconsistent with findings")
    return dict(scanner="sast", digest=candidate_digest, status="passed" if not (counts["MEDIUM"] or counts["HIGH"]) else "failed", critical=0, high=counts["HIGH"], issued_at=issued_at)
