"""Synthetic evidence portability lab; not a production attestation verifier."""
import hashlib
import hmac
import json
import re
from pathlib import Path
from binding import issue, canonical, OBSERVED_FIELDS, PAYLOAD
from combined import decide
from scanner import normalize, unique
from labs.bandit_contract import FIXTURES

FILE_LIMITS = {"candidate.py": 1_000_000, "report.json": 4_000_000,
               "envelope.json": 65536, "modeled.json": 65536}

def identity(revision, run, attempt, name):
    if (type(revision) is not str or not re.fullmatch(r"[0-9a-f]{40}", revision)
            or not all(type(x) is str and re.fullmatch(r"[1-9][0-9]{0,19}", x)
                       for x in (run, attempt))
            or type(name) is not str or name not in FIXTURES):
        raise ValueError("invalid expected identity")
    return ":".join((revision, run, attempt, name))

def lab_keys():
    return bytes(range(32)), {n: bytes([i])*32 for i,n in
                              enumerate(("sast","sca","secrets"),1)}

def read(path, limit):
    with path.open("rb") as stream:
        raw = stream.read(limit+1)
    if len(raw) > limit:
        raise ValueError("oversized evidence")
    return raw

def reject_constant(value):
    raise ValueError("nonfinite JSON value: " + value)

def parse(raw):
    try:
        return json.loads(raw, object_pairs_hook=unique, parse_constant=reject_constant)
    except (UnicodeError, RecursionError) as exc:
        raise ValueError("invalid JSON evidence") from exc

def verify_fixture(directory, revision, run, attempt, name):
    """Verify a trusted extracted fixture directory (not an archive extractor)."""
    identity(revision, run, attempt, name)
    files = {filename: read(directory/filename, limit)
             for filename, limit in FILE_LIMITS.items()}
    return verify_fixture_bytes(files, revision, run, attempt, name)

def verify_fixture_bytes(files, revision, run, attempt, name):
    """Raise on invalid evidence; return historical policy decision, not approval."""
    execution = identity(revision, run, attempt, name)
    key, trust = lab_keys()
    if (type(files) is not dict or set(files) != set(FILE_LIMITS)
            or any(type(files[f]) is not bytes or len(files[f]) > limit
                   for f, limit in FILE_LIMITS.items())):
        raise ValueError("invalid fixture files")
    candidate = files["candidate.py"]
    report = files["report.json"]
    envelope = parse(files["envelope.json"])
    reports = parse(files["modeled.json"])
    if candidate != FIXTURES[name].encode():
        raise ValueError("fixture mismatch")
    digest = hashlib.sha256(candidate).hexdigest()
    if type(envelope) is not dict or set(envelope) != {"body","mac"}:
        raise ValueError("invalid envelope")
    body = envelope["body"]
    if (type(body) is not dict or set(body) != OBSERVED_FIELDS or
        type(body["schema"]) is not int or body["schema"] != 2 or
        body["execution_id"] != execution or
        body["scanner_version"] != "1.8.6" or
        body["configuration"] != "bandit-default-json" or
        body["report_sha256"] != hashlib.sha256(report).hexdigest() or
        type(envelope["mac"]) is not str or
        not re.fullmatch(r"[0-9a-f]{64}", envelope["mac"]) or
        not hmac.compare_digest(envelope["mac"], hmac.digest(key,canonical(body),"sha256").hex())):
        raise ValueError("invalid binding")
    payload = body["payload"]
    if type(payload) is not dict or set(payload) != PAYLOAD:
        raise ValueError("invalid payload")
    # Schema 2 authenticates the observed process return code; never infer it.
    parse(report)  # Reject nonfinite JSON, including ignored report fields.
    normalized = normalize(candidate,digest,report,body["exit_code"],100)
    if canonical(payload) != canonical(normalized):
        raise ValueError("normalization mismatch")
    if type(reports) is not dict or set(reports) != set(trust):
        raise ValueError("missing modeled evidence")
    for kind, secret in trust.items():
        p = payload if kind == "sast" else dict(scanner=kind,digest=digest,
                status="passed",critical=0,high=0,issued_at=100)
        expected = dict(payload=p,mac=hmac.digest(secret,canonical(p),"sha256").hex())
        if canonical(reports[kind]) != canonical(expected):
            raise ValueError("modeled evidence mismatch")
    allowed = decide(reports,trust,envelope,candidate,report,100,execution,key)["allowed"]
    if allowed != (name in ("clean","low")):
        raise ValueError("unexpected policy decision")
    return allowed

def retain(output, revision, run, attempt):
    key, trust = lab_keys()
    output.mkdir(exist_ok=False)
    for name, source in FIXTURES.items():
        execution = identity(revision,run,attempt,name)
        candidate = source.encode()
        digest = hashlib.sha256(candidate).hexdigest()
        envelope, report = issue(candidate,digest,100,execution,key)
        reports = {}
        for kind, secret in trust.items():
            p = envelope["body"]["payload"] if kind == "sast" else dict(
                scanner=kind,digest=digest,status="passed",critical=0,high=0,issued_at=100)
            reports[kind] = dict(payload=p,mac=hmac.digest(secret,canonical(p),"sha256").hex())
        directory = output/name
        directory.mkdir()
        for filename, raw in (("candidate.py",candidate),("report.json",report),
                              ("envelope.json",canonical(envelope)),("modeled.json",canonical(reports))):
            (directory/filename).write_bytes(raw)
        verify_fixture(directory,revision,run,attempt,name)

if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode",choices=("retain","verify","verify-archive"))
    parser.add_argument("output",type=Path)
    parser.add_argument("revision")
    parser.add_argument("run")
    parser.add_argument("attempt")
    parser.add_argument("--sha256", help="expected archive digest from trusted metadata")
    args = parser.parse_args()
    if args.mode == "verify-archive":
        # Import here to avoid a module cycle: the archive adapter calls the
        # exact same byte verifier as the existing directory verifier.
        from labs.portable_archive import verify_archive
        if args.sha256 is None:
            parser.error("verify-archive requires --sha256")
        try:
            decisions = verify_archive(args.output,args.revision,args.run,args.attempt,args.sha256)
        except (ValueError, OSError) as exc:
            parser.exit(1, f"invalid archive evidence: {exc}\n")
        for name, allowed in decisions.items():
            print(name, "historical allowed =", allowed)
    elif args.sha256 is not None:
        parser.error("--sha256 is only valid with verify-archive")
    elif args.mode == "retain":
        retain(args.output,args.revision,args.run,args.attempt)
    else:
        for name in FIXTURES:
            print(name, "historical allowed =", verify_fixture(
                args.output/name,args.revision,args.run,args.attempt,name))
