"""
Research Engine package for the AAVISHKAR project:
"Attack-Resilient Automated Defence: Preventing Unintended Network Disruption in Enterprise Security Systems".

Currently contains Phase E1: Evidence Reliability Engine.
"""

from .evidence_reliability import (
    CheckStatus,
    ContradictionFinding,
    DuplicateFinding,
    EvidenceObservation,
    EvidenceReliabilityAssessment,
    EvidenceReliabilityEngine,
    ObservationCheckResult,
    ReasonCode,
    ReliabilityTier,
    TrustedSensorRecord,
    TrustedValidationContext,
    compute_hmac_signature,
    compute_payload_digest,
    evaluate_evidence_reliability,
)

__all__ = [
    "CheckStatus",
    "ContradictionFinding",
    "DuplicateFinding",
    "EvidenceObservation",
    "EvidenceReliabilityAssessment",
    "EvidenceReliabilityEngine",
    "ObservationCheckResult",
    "ReasonCode",
    "ReliabilityTier",
    "TrustedSensorRecord",
    "TrustedValidationContext",
    "compute_hmac_signature",
    "compute_payload_digest",
    "evaluate_evidence_reliability",
]
