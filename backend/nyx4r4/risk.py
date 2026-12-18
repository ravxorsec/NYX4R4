"""Explainable risk fusion.

The score is a transparent product of independent factors. Every alert keeps
its full breakdown so an analyst can see exactly why it ranked where it did.
No opaque model sits in this path.
"""
from __future__ import annotations

from typing import Any

from .models import LEVEL_WEIGHT

ASSET_MULT = {"critical": 1.25, "high": 1.12, "medium": 1.0, "low": 0.88, "unknown": 0.95}
PRIV_MULT = {"privileged": 1.18, "admin": 1.18, "standard": 1.0, "service": 1.08, "unknown": 1.0}
EXPOSURE_MULT = {"internet": 1.15, "dmz": 1.08, "internal": 1.0, "isolated": 0.9, "unknown": 1.0}


def compute(
    *,
    level: str,
    confidence: float,
    asset_criticality: str = "unknown",
    identity_privilege: str = "unknown",
    threat_intel_match: bool = False,
    exposure: str = "unknown",
    corroborating_signals: int = 1,
    recency_seconds: int = 0,
    count: int = 1,
) -> dict[str, Any]:
    base = float(LEVEL_WEIGHT.get(level, 50))
    confidence = max(0.0, min(1.0, float(confidence)))
    asset = ASSET_MULT.get(asset_criticality, 1.0)
    privilege = PRIV_MULT.get(identity_privilege, 1.0)
    exposure_mult = EXPOSURE_MULT.get(exposure, 1.0)
    ti = 1.2 if threat_intel_match else 1.0
    recency = 1.0 if recency_seconds < 3600 else 0.98 if recency_seconds < 86400 else 0.95
    signals = max(1, min(5, corroborating_signals))
    corroboration = 1.0 + 0.02 * (signals - 1)
    repeat = 1.0 + min(0.1, 0.02 * max(0, min(5, count - 1)))

    raw = base * confidence * asset * privilege * exposure_mult * ti * recency * corroboration * repeat
    score = round(max(0.0, min(100.0, raw)), 1)

    factors = [
        f"base severity {level} = {base:.0f}",
        f"confidence {confidence:.2f}",
        f"asset criticality {asset_criticality} ×{asset:.2f}",
        f"identity privilege {identity_privilege} ×{privilege:.2f}",
        f"exposure {exposure} ×{exposure_mult:.2f}",
        f"threat-intel match {'yes ×1.20' if threat_intel_match else 'no'}",
        f"corroborating signals {signals} ×{corroboration:.2f}",
        f"repeat count {count} ×{repeat:.2f}",
        f"recency ×{recency:.2f}",
    ]
    if score >= 80:
        band = "critical"
    elif score >= 60:
        band = "high"
    elif score >= 35:
        band = "medium"
    else:
        band = "low"
    explanation = (
        f"Risk {score:.1f}/100 ({band}). This score combines {', '.join(factors[:4])}. "
        f"Full breakdown: {'; '.join(factors)}."
    )
    return {
        "score": score,
        "band": band,
        "factors": factors,
        "inputs": {
            "level": level,
            "confidence": confidence,
            "asset_criticality": asset_criticality,
            "identity_privilege": identity_privilege,
            "threat_intel_match": threat_intel_match,
            "exposure": exposure,
            "corroborating_signals": signals,
            "count": count,
            "recency_seconds": recency_seconds,
        },
        "explanation": explanation,
    }


def severity_from_score(score: float) -> str:
    if score >= 80:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 35:
        return "medium"
    if score >= 15:
        return "low"
    return "informational"
