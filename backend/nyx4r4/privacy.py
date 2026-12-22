"""Bounded secret checks. The caller may supply an offline hash range."""

from collections import Counter
import math
import re
import hashlib


def scan(text, entries):
    if len(text) > 65536 or not isinstance(entries, str) or len(entries) > 100000:
        raise ValueError("Text or offline range too large")
    ranges = {}
    for line in entries.splitlines():
        if not re.fullmatch("[a-fA-F0-9]{35}:[0-9]{1,12}", line):
            raise ValueError("Expected SHA-1 suffix:count lines")
        ranges[line[:35].upper()] = int(line[36:])
    results = []

    def test(m):
        token = m[0]
        h = -sum(n / len(token) * math.log2(n / len(token)) for n in Counter(token).values())
        # Only the offline range protocol requires a legacy digest.
        breached = False
        if ranges:
            sha = hashlib.sha1(token.encode(), usedforsecurity=False).hexdigest().upper()
            breached = ranges.get(sha[5:], 0) > 0
        if h < 4 or len(token) < 20:
            if not breached:
                return token
        if len(results) < 100:
            results.append(
                {
                    "ruleId": "known-secret" if breached else "entropy",
                    "level": "warning",
                    "message": {
                        "text": "Present in supplied range"
                        if breached
                        else "High entropy token. Verify before rotating."
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": "input.txt"},
                                "region": {"startLine": text.count("\n", 0, m.start()) + 1},
                            }
                        }
                    ],
                }
            )
        return "[REDACTED]"

    preview = re.sub(r"[a-zA-Z0-9+/=_-]{8,256}", test, text)
    return preview, {
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "NYXARA DLP"}}, "results": results}],
    }
