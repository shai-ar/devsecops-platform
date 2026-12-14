"""Synthetic HMAC evidence adapter; not a production attestation system."""
import hashlib
import hmac
import json
from gate import evaluate, REQUIRED

FIELDS = {'scanner', 'digest', 'status', 'critical', 'high', 'issued_at'}

def canonical(payload):
    return json.dumps(payload, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()

def verify(reports, digest, trust, now, max_age=300):
    if type(now) is not int or type(max_age) is not int or max_age <= 0:
        raise ValueError('invalid clock policy')
    normalized = {}
    for name in REQUIRED:
        try:
            envelope = reports[name]
            payload = dict(envelope['payload'])
            if set(payload) != FIELDS or payload['scanner'] != name:
                continue
            if type(payload['issued_at']) is not int or not 0 <= now-payload['issued_at'] <= max_age:
                continue
            key = trust[name]
            if not isinstance(key, bytes) or len(key) < 32:
                continue
            expected = hmac.new(key, canonical(payload), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expected, envelope['mac']):
                continue
            normalized[name] = payload
        except (KeyError, TypeError, ValueError, UnicodeError):
            continue
    return evaluate(normalized, digest)
