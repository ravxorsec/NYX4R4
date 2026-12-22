"""Passive fingerprints from decoded TLS ClientHello vectors, never active probes."""

import hashlib
import re

PATTERNS = {"ja3": r"[0-9a-f]{32}", "ja4": r"[tq][a-z0-9]{2}[di]\d{4}[a-z0-9]{2}_[0-9a-f]{12}_[0-9a-f]{12}"}
VERSIONS = {768: "s3", 769: "10", 770: "11", 771: "12", 772: "13"}


def _codes(values, maximum=65535):
    if not isinstance(values, list) or len(values) > 512:
        raise ValueError
    if any(type(v) is not int or not 0 <= v <= maximum for v in values):
        raise ValueError
    return [v for v in values if not (v >> 8 == v % 256 and v % 16 == 10)]


def _short(values, suffix=""):
    if not values:
        return "000000000000"
    encoded = ",".join(f"{v:04x}" for v in sorted(values)) + suffix
    return hashlib.sha256(encoded.encode()).hexdigest()[:12]


def identify(raw):
    supplied = {}
    for kind, regex in PATTERNS.items():
        value = raw.get(kind)
        if isinstance(value, str) and re.fullmatch(regex, value.lower()):
            supplied[kind] = value.lower()
    hello = raw.get("client_hello")
    if not isinstance(hello, dict):
        return supplied
    try:
        version = hello["version"]
        if type(version) is not int or version not in VERSIONS:
            return supplied
        cipher = _codes(hello["ciphers"])
        ext = _codes(hello["extensions"])
        groups = _codes(hello["groups"] if 10 in ext else [])
        formats = _codes(hello["point_formats"] if 11 in ext else [], 255)
        if not cipher:
            return supplied
        ja3 = ",".join("-".join(map(str, vec)) for vec in ([version], cipher, ext, groups, formats))
        supplied["ja3"] = hashlib.md5(ja3.encode(), usedforsecurity=False).hexdigest()
        versions = _codes(hello["supported_versions"]) if 43 in ext else [version]
        sigs = _codes(hello["signature_algorithms"]) if 13 in ext else []
        alpn = hello["alpn"][0] if 16 in ext else "00"
        if 16 in ext and not isinstance(hello["alpn"], list):
            return supplied
        if not isinstance(alpn, str) or not alpn.isascii() or not alpn or len(alpn) > 255:
            return supplied
        code = alpn[0] + alpn[-1]
        if not code.isalnum():
            h = alpn.encode().hex()
            code = h[0] + h[-1]
        protocol = "q" if hello.get("transport") == "quic" else "t"
        prefix = protocol + VERSIONS[max(versions)] + ("d" if 0 in ext else "i")
        prefix += f"{min(99, len(cipher)):02}{min(99, len(ext)):02}" + code
        suffix = ("_" + ",".join(f"{s:04x}" for s in sigs)) if sigs else ""
        supplied["ja4"] = "_".join(
            (prefix, _short(cipher), _short([e for e in ext if e not in (0, 16)], suffix))
        )
    except (ValueError, IndexError, KeyError, TypeError):
        pass
    return supplied
