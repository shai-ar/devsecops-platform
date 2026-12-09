"""Validate artifact-bound evidence using an injected trusted verifier."""
import re

def validate(evidence,digest,now,verify):
    if type(evidence) is not dict or set(evidence)!={"digest","issued","expires","signature"}:
        return False
    if type(digest) is not str or not re.fullmatch(r"[a-f0-9]{64}",digest) or evidence["digest"]!=digest:
        return False
    issued,expires=evidence["issued"],evidence["expires"]
    if any(type(x) is not int for x in (issued,expires,now)) or not issued<=now<expires or expires-issued>86400:
        return False
    if type(evidence["signature"]) is not str or not evidence["signature"]:
        return False
    try:
        return verify(dict(evidence)) is True
    except Exception:
        return False
