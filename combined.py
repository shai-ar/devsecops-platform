"""Experimental release predicate: provenance AND existing authenticated policy."""
import hashlib
from binding import allowed
from evidence import verify

def decide(reports, trust, envelope, candidate, report, now, execution_id, key):
    try:
        if type(key) is not bytes or len(key) < 32:
            return {'allowed': False, 'reasons': ['invalid provenance key']}
        if not allowed(envelope, candidate, report, now, execution_id, key):
            return {'allowed': False, 'reasons': ['invalid provenance']}
        if envelope['body']['payload'] != reports['sast']['payload']:
            return {'allowed': False, 'reasons': ['SAST payload mismatch']}
        return verify(reports, hashlib.sha256(candidate).hexdigest(), trust, now)
    except (TypeError, ValueError, KeyError, AttributeError, OverflowError):
        return {'allowed': False, 'reasons': ['invalid evidence']}
