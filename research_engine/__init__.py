"""
Research Engine package for the AAVISHKAR project:
"Attack-Resilient Automated Defence: Preventing Unintended Network Disruption in Enterprise Security Systems".

Contains the E1 Evidence Reliability Engine and E2 Source Attribution Engine.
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

from .source_attribution import (
    AddressRole,
    AssetAssociation,
    AttributionReason,
    AttributionTier,
    AttributionValidationContext,
    ProtectionStatus,
    ProxyResolution,
    SourceAttributionAssessment,
    evaluate_source_attribution,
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
    "AddressRole",
    "AssetAssociation",
    "AttributionReason",
    "AttributionTier",
    "AttributionValidationContext",
    "ProtectionStatus",
    "ProxyResolution",
    "SourceAttributionAssessment",
    "evaluate_source_attribution",
]
