"""Experimental mandatory provenance gate; trusted signer only."""
import hashlib
import hmac
import json
from trusted_scan import scan
from scanner import normalize

FIELDS = {'schema', 'execution_id', 'payload', 'report_sha256', 'scanner_version', 'configuration'}
OBSERVED_FIELDS = FIELDS | {'exit_code'}
PAYLOAD = {'scanner', 'digest', 'status', 'critical', 'high', 'issued_at'}

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()

def matches_observed(body, candidate, report):
    # Compare canonical encodings, not Python equality (True == 1).
    payload = body['payload']
    if type(payload) is not dict or set(payload) != PAYLOAD:
        return False
    expected = normalize(candidate, payload['digest'], report,
                         body['exit_code'], payload['issued_at'])
    return canonical(payload) == canonical(expected)

def issue(candidate, digest, now, execution_id, key):
    if type(key) is not bytes or len(key) < 32 or type(execution_id) is not str or not execution_id:
        raise ValueError('invalid issuer configuration')
    metadata, report = scan(candidate, digest, now)
    body = dict(metadata, schema=2, execution_id=execution_id)
    if set(body) != OBSERVED_FIELDS or not matches_observed(body, candidate, report):
        raise ValueError('invalid observed scanner evidence')
    return {'body': body, 'mac': hmac.digest(key, canonical(body), 'sha256').hex()}, report

def allowed(envelope, candidate, report, now, execution_id, key):
    try:
        if type(key) is not bytes or len(key) < 32:
            return False
        if type(envelope) is not dict or set(envelope) != {'body', 'mac'}:
            return False
        b = envelope['body']
        if type(b) is not dict or type(b.get('schema')) is not int:
            return False
        fields = {1: FIELDS, 2: OBSERVED_FIELDS}.get(b['schema'])
        if fields is None or set(b) != fields:
            return False
        if not hmac.compare_digest(envelope['mac'], hmac.digest(key, canonical(b), 'sha256').hex()):
            return False
        if b['schema'] == 2 and not matches_observed(b, candidate, report):
            return False
        p = b['payload']
        return (type(p) is dict and set(p) == PAYLOAD and type(now) is int
                and type(p['issued_at']) is int and 0 <= now-p['issued_at'] <= 300
                and bool(execution_id) and b['execution_id'] == execution_id
                and b['scanner_version'] == '1.8.6' and b['configuration'] == 'bandit-default-json'
                and b['report_sha256'] == hashlib.sha256(report).hexdigest()
                and p['digest'] == hashlib.sha256(candidate).hexdigest()
                and p['scanner'] == 'sast' and p['status'] == 'passed'
                and type(p['critical']) is int and p['critical'] == 0
                and type(p['high']) is int and p['high'] == 0)
    except (TypeError, ValueError, KeyError, OverflowError, RecursionError):
        return False
