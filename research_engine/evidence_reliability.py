"""
Phase E1: Evidence Reliability Engine.

Evaluates security alert and telemetry evidence across six defensive dimensions
before downstream attribution, policy, or authorization stages may act:
1. Authenticity (cryptographic HMAC verification & trusted sensor registry)
2. Integrity (canonical SHA-256 payload digest & structural validation)
3. Freshness (strict UTC timestamp parsing, staleness & future-skew guards)
4. Provenance (collector/host lineage & rejection of self-reported trust claims)
5. Deduplication (event_id & canonical content fingerprint deduplication)
6. Independent Corroboration & Contradiction Detection (multi-domain verification)

Design principles:
- Standard-library Python only (compatible with Python 3.12 and 3.13).
- Deterministic, rule-based conservative grading (no arbitrary numeric weights).
- Reported detection confidence is explicitly excluded from reliability grading.
- Self-reported independence or authenticity claims are rejected without a
  TrustedValidationContext.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import math
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple, Union


class ReliabilityTier(str, Enum):
    """Conservative categorical reliability grade assigned to an evidence bundle."""

    HIGH = "HIGH"
    MODERATE = "MODERATE"
    LOW = "LOW"
    UNRELIABLE = "UNRELIABLE"


class CheckStatus(str, Enum):
    """Outcome of an individual verification dimension."""

    PASS = "PASS"
    WARN = "WARN"
    FAIL = "FAIL"
    UNVERIFIED = "UNVERIFIED"


class ReasonCode(str, Enum):
    """Stable, machine-readable reason codes explaining reliability outcomes."""

    # Input & structure
    EMPTY_EVIDENCE_BUNDLE = "EMPTY_EVIDENCE_BUNDLE"
    MALFORMED_INPUT = "MALFORMED_INPUT"
    MISSING_REQUIRED_FIELD = "MISSING_REQUIRED_FIELD"
    INVALID_TIMESTAMP = "INVALID_TIMESTAMP"
    INVALID_IP_ADDRESS = "INVALID_IP_ADDRESS"

    # Authenticity & provenance
    AUTH_VERIFIED_HMAC = "AUTH_VERIFIED_HMAC"
    AUTH_CRYPTOGRAPHY_UNAVAILABLE = "AUTH_CRYPTOGRAPHY_UNAVAILABLE"
    INVALID_REFERENCE_TIME = "INVALID_REFERENCE_TIME"
    INVALID_VALIDATION_CONTEXT = "INVALID_VALIDATION_CONTEXT"
    CONTRADICTION_EVENT_ID_REUSE = "CONTRADICTION_EVENT_ID_REUSE"
    AUTH_NO_VALIDATION_CONTEXT = "AUTH_NO_VALIDATION_CONTEXT"
    AUTH_UNTRUSTED_SENSOR = "AUTH_UNTRUSTED_SENSOR"
    AUTH_DISABLED_SENSOR = "AUTH_DISABLED_SENSOR"
    AUTH_SIGNATURE_MISSING = "AUTH_SIGNATURE_MISSING"
    AUTH_SIGNATURE_INVALID = "AUTH_SIGNATURE_INVALID"
    AUTH_SELF_REPORTED_IGNORED = "AUTH_SELF_REPORTED_IGNORED"
    PROVENANCE_VERIFIED = "PROVENANCE_VERIFIED"
    PROVENANCE_MISSING = "PROVENANCE_MISSING"
    PROVENANCE_MISMATCH = "PROVENANCE_MISMATCH"

    # Integrity
    INTEGRITY_HASH_VERIFIED = "INTEGRITY_HASH_VERIFIED"
    INTEGRITY_HASH_MISSING = "INTEGRITY_HASH_MISSING"
    INTEGRITY_HASH_MISMATCH = "INTEGRITY_HASH_MISMATCH"

    # Freshness
    FRESHNESS_VALID = "FRESHNESS_VALID"
    FRESHNESS_STALE = "FRESHNESS_STALE"
    FRESHNESS_EXPIRED = "FRESHNESS_EXPIRED"
    FRESHNESS_FUTURE_SKEW = "FRESHNESS_FUTURE_SKEW"
    FRESHNESS_MISSING_TIMESTAMP = "FRESHNESS_MISSING_TIMESTAMP"

    # Deduplication
    DUPLICATE_EVENT_ID = "DUPLICATE_EVENT_ID"
    DUPLICATE_CONTENT_FINGERPRINT = "DUPLICATE_CONTENT_FINGERPRINT"
    UNIQUE_OBSERVATIONS_CONFIRMED = "UNIQUE_OBSERVATIONS_CONFIRMED"

    # Corroboration
    CORROBORATION_INDEPENDENT_MULTI_SENSOR = "CORROBORATION_INDEPENDENT_MULTI_SENSOR"
    CORROBORATION_SINGLE_SENSOR_ONLY = "CORROBORATION_SINGLE_SENSOR_ONLY"
    CORROBORATION_SAME_TRUST_DOMAIN = "CORROBORATION_SAME_TRUST_DOMAIN"
    CORROBORATION_SHARED_COLLECTOR = "CORROBORATION_SHARED_COLLECTOR"
    CORROBORATION_SELF_REPORTED_UNTRUSTED = "CORROBORATION_SELF_REPORTED_UNTRUSTED"
    CORROBORATION_NONE = "CORROBORATION_NONE"

    # Contradictions
    CONTRADICTION_CONFLICTING_VERDICTS = "CONTRADICTION_CONFLICTING_VERDICTS"
    CONTRADICTION_TARGET_IP_MISMATCH = "CONTRADICTION_TARGET_IP_MISMATCH"
    CONTRADICTION_SIGNATURE_MISMATCH = "CONTRADICTION_SIGNATURE_MISMATCH"
    CONTRADICTION_TELEMETRY_SEMANTICS = "CONTRADICTION_TELEMETRY_SEMANTICS"
    CONTRADICTION_PROVENANCE_CONFLICT = "CONTRADICTION_PROVENANCE_CONFLICT"
    NO_CONTRADICTIONS_DETECTED = "NO_CONTRADICTIONS_DETECTED"

    # Confidence handling
    REPORTED_CONFIDENCE_DISCOUNTED = "REPORTED_CONFIDENCE_DISCOUNTED"


_MALICIOUS_VERDICTS = frozenset({"MALICIOUS", "ATTACK", "THREAT", "CONFIRMED_MALICIOUS", "BLOCK"})
_BENIGN_VERDICTS = frozenset({"BENIGN", "ALLOW", "CLEAN", "AUTHORIZED_TESTING", "BENIGN_AUTHORIZED_TESTING", "HEALTHY", "FALSE_POSITIVE"})
_SUSPICIOUS_VERDICTS = frozenset({"SUSPICIOUS", "ANOMALY", "SUSPICIOUS_ANOMALY"})
_ALL_KNOWN_VERDICTS = _MALICIOUS_VERDICTS | _BENIGN_VERDICTS | _SUSPICIOUS_VERDICTS | frozenset({"UNKNOWN", "INCONCLUSIVE"})


def _canonical_json(obj: Mapping[str, Any]) -> str:
    """Serialize a mapping deterministically for hashing and HMAC computation."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def _extract_canonical_core(obs_mapping: Mapping[str, Any]) -> Dict[str, Any]:
    """
    Extract canonical core fields used for integrity digest and HMAC verification.

    Wrapper authentication/transport fields and untrusted self-assertions are
    excluded so digests and HMACs bind strictly to the evidentiary content.
    """
    telemetry_val = obs_mapping.get("telemetry")
    if not isinstance(telemetry_val, Mapping):
        telemetry_val = {}

    return {
        "observation_id": obs_mapping.get("observation_id") or obs_mapping.get("event_id") or "",
        "sensor_id": obs_mapping.get("sensor_id") or "",
        "collector_id": obs_mapping.get("collector_id") or "",
        "provenance_host": obs_mapping.get("provenance_host") or "",
        "source_ip": obs_mapping.get("source_ip") or "",
        "target_ip": obs_mapping.get("target_ip") or "",
        "signature": obs_mapping.get("signature") or "",
        "verdict": obs_mapping.get("verdict") or "",
        "timestamp": obs_mapping.get("timestamp") or "",
        "telemetry": dict(telemetry_val),
    }


def compute_payload_digest(observation: Union["EvidenceObservation", Mapping[str, Any]]) -> str:
    """Compute canonical SHA-256 hex digest of an observation's evidentiary core."""
    if isinstance(observation, EvidenceObservation):
        raw: Mapping[str, Any] = {
            "observation_id": observation.observation_id,
            "sensor_id": observation.sensor_id,
            "collector_id": observation.collector_id,
            "provenance_host": observation.provenance_host,
            "source_ip": observation.source_ip,
            "target_ip": observation.target_ip,
            "signature": observation.signature,
            "verdict": observation.verdict,
            "timestamp": observation.timestamp,
            "telemetry": observation.telemetry,
        }
    else:
        return compute_payload_digest(EvidenceObservation.from_mapping(observation))
    core = _extract_canonical_core(raw)
    return hashlib.sha256(_canonical_json(core).encode("utf-8")).hexdigest()


def compute_hmac_signature(
    observation: Union["EvidenceObservation", Mapping[str, Any]],
    shared_secret: str,
) -> str:
    """Compute HMAC-SHA256 hex signature over the observation's canonical core."""
    if not shared_secret:
        raise ValueError("shared_secret must be a non-empty string")
    if isinstance(observation, EvidenceObservation):
        raw: Mapping[str, Any] = {
            "observation_id": observation.observation_id,
            "sensor_id": observation.sensor_id,
            "collector_id": observation.collector_id,
            "provenance_host": observation.provenance_host,
            "source_ip": observation.source_ip,
            "target_ip": observation.target_ip,
            "signature": observation.signature,
            "verdict": observation.verdict,
            "timestamp": observation.timestamp,
            "telemetry": observation.telemetry,
        }
    else:
        return compute_hmac_signature(EvidenceObservation.from_mapping(observation), shared_secret)
    core = _extract_canonical_core(raw)
    return hmac.new(
        shared_secret.encode("utf-8"),
        _canonical_json(core).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def _validate_json_value(value: Any) -> None:
    """Require JSON-shaped telemetry, including string keys at every level."""
    if isinstance(value, dict):
        for key, child in value.items():
            if not isinstance(key, str):
                raise ValueError("telemetry key must be a string")
            _validate_json_value(child)
    elif isinstance(value, list):
        for child in value:
            _validate_json_value(child)
    elif value is not None and type(value) not in (str, bool, int, float):
        raise ValueError("unsupported telemetry value")


def _content_fingerprint(obs: "EvidenceObservation", timestamp: datetime) -> str:
    """
    Compute a content-based deduplication fingerprint ignoring observation_id.

    Detects replayed/duplicated observations that alter only event_id or
    transport wrappers while repeating the exact same sensor observation.
    """
    fingerprint_core = {
        "sensor_id": (obs.sensor_id or "").strip(),
        "collector_id": (obs.collector_id or "").strip().casefold(),
        "provenance_host": (obs.provenance_host or "").strip().casefold(),
        "source_ip": (obs.source_ip or "").strip(),
        "target_ip": (obs.target_ip or "").strip(),
        "signature": (obs.signature or "").strip().upper(),
        "verdict": (obs.verdict or "").strip().upper(),
        "timestamp": timestamp.isoformat(),
        "telemetry": obs.telemetry,
    }
    return hashlib.sha256(_canonical_json(fingerprint_core).encode("utf-8")).hexdigest()


def _parse_utc_timestamp(ts_value: Any) -> Tuple[Optional[datetime], Optional[str]]:
    """
    Parse an ISO-8601 timestamp string or numeric epoch into timezone-aware UTC datetime.

    Rejects naive timestamps without explicit timezone unless formatted cleanly as
    ISO-8601 with 'Z' or offset, or numeric epoch seconds, to avoid silent local-TZ bugs.
    """
    if ts_value is None:
        return None, "missing"
    if isinstance(ts_value, bool):
        return None, "boolean is not a valid timestamp"
    if isinstance(ts_value, (int, float)):
        try:
            ts_float = float(ts_value)
            if not math.isfinite(ts_float) or ts_float < 0:
                return None, "invalid or negative epoch timestamp"
            return datetime.fromtimestamp(ts_float, tz=timezone.utc), None
        except (OverflowError, OSError, ValueError) as exc:
            return None, f"invalid epoch timestamp: {exc}"
    if not isinstance(ts_value, str):
        return None, f"unsupported timestamp type {type(ts_value).__name__}"

    cleaned = ts_value.strip()
    if not cleaned:
        return None, "empty timestamp string"

    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(cleaned)
    except ValueError as exc:
        return None, f"malformed ISO-8601 timestamp: {exc}"

    if dt.tzinfo is None:
        return None, "timestamp lacks explicit timezone offset or 'Z' UTC designator"

    try:
        return dt.astimezone(timezone.utc), None
    except (OverflowError, ValueError):
        return None, "timestamp outside UTC datetime range"


def _validate_ip_literal(value: Any) -> Tuple[Optional[str], Optional[str]]:
    """Validate an IPv4/IPv6 string without DNS resolution."""
    if value is None:
        return None, "missing"
    if not isinstance(value, str):
        return None, f"expected string IP, got {type(value).__name__}"
    stripped = value.strip()
    if not stripped:
        return None, "empty IP string"
    try:
        parsed = ipaddress.ip_address(stripped)
        return str(parsed), None
    except ValueError as exc:
        return None, f"malformed IP address '{stripped}': {exc}"


@dataclass(frozen=True)
class TrustedSensorRecord:
    """Trusted sensor registration inside a validation context."""

    sensor_id: str
    trust_domain: str
    sensor_type: str = "generic"
    shared_secret: Optional[str] = field(default=None, repr=False)
    expected_host: Optional[str] = None
    enabled: bool = True
    expected_collector_id: Optional[str] = None


@dataclass(frozen=True)
class TrustedValidationContext:
    """
    Authoritative validation context supplied by the trusted control plane.

    Without this context, sensors cannot self-certify authenticity or
    independence.
    """

    trusted_sensors: Dict[str, TrustedSensorRecord] = field(default_factory=dict)
    require_hmac_when_secret_configured: bool = True
    require_integrity_digest: bool = False
    max_age_seconds: int = 300
    hard_expiry_seconds: int = 3600
    max_future_skew_seconds: int = 60
    min_independent_sensors: int = 2


def _valid_context(context: TrustedValidationContext) -> bool:
    if not isinstance(context, TrustedValidationContext):
        return False
    limits = (context.max_age_seconds, context.hard_expiry_seconds,
              context.max_future_skew_seconds, context.min_independent_sensors)
    if any(type(value) is not int or value < 0 for value in limits):
        return False
    if context.max_age_seconds > context.hard_expiry_seconds or context.min_independent_sensors < 2:
        return False
    if (type(context.require_hmac_when_secret_configured) is not bool
            or type(context.require_integrity_digest) is not bool
            or not isinstance(context.trusted_sensors, Mapping)):
        return False
    for key, record in context.trusted_sensors.items():
        if not isinstance(record, TrustedSensorRecord) or not isinstance(key, str):
            return False
        if not key or key.strip() != key or record.sensor_id != key or type(record.enabled) is not bool:
            return False
        required = (record.trust_domain, record.sensor_type)
        optional = (record.expected_host, record.expected_collector_id, record.shared_secret)
        for value in (*required, *(item for item in optional if item is not None)):
            if not isinstance(value, str) or not value.strip():
                return False
            try:
                value.encode("utf-8")
            except UnicodeError:
                return False
    return True


@dataclass
class EvidenceObservation:
    """Normalized evidentiary observation submitted to the reliability engine."""

    observation_id: str = ""
    sensor_id: Optional[str] = None
    collector_id: Optional[str] = None
    provenance_host: Optional[str] = None
    source_ip: Optional[str] = None
    target_ip: Optional[str] = None
    signature: Optional[str] = None
    verdict: Optional[str] = None
    timestamp: Optional[Union[str, int, float]] = None
    reported_confidence: Optional[float] = None
    payload_sha256: Optional[str] = None
    hmac_signature: Optional[str] = None
    telemetry: Dict[str, Any] = field(default_factory=dict)
    claimed_authentic: Optional[bool] = None
    claimed_independent: Optional[bool] = None

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> "EvidenceObservation":
        """Construct an EvidenceObservation from a raw dictionary payload."""
        if not isinstance(raw, Mapping):
            raise TypeError(f"Observation must be a mapping, got {type(raw).__name__}")

        for key in ("observation_id", "event_id", "sensor_id", "collector_id",
                    "provenance_host", "enforcement_host", "host"):
            if raw.get(key) is not None and not isinstance(raw[key], str):
                raise ValueError(key)

        telemetry_raw = raw.get("telemetry")
        if telemetry_raw is not None and not isinstance(telemetry_raw, Mapping):
            raise ValueError("telemetry")
        telemetry_dict = dict(telemetry_raw) if isinstance(telemetry_raw, Mapping) else {}

        # Preserve common top-level HTTP/flow telemetry fields if provided outside 'telemetry'
        for key in (
            "http_method",
            "method",
            "requested_path",
            "path",
            "response_status",
            "status_code",
            "distinct_ports",
            "packet_count",
            "syn_ratio",
            "protocol",
            "destination_port",
            "canary_token",
        ):
            if key in raw and key not in telemetry_dict:
                telemetry_dict[key] = raw[key]

        raw_conf = raw.get("reported_confidence")
        if raw_conf is None:
            raw_conf = raw.get("confidence")
        obs_id = raw.get("observation_id") or raw.get("event_id") or ""

        return cls(
            observation_id=str(obs_id).strip() if obs_id is not None else "",
            sensor_id=raw.get("sensor_id"),
            collector_id=raw.get("collector_id"),
            provenance_host=raw.get("provenance_host") or raw.get("enforcement_host") or raw.get("host"),
            source_ip=raw.get("source_ip"),
            target_ip=raw.get("target_ip"),
            signature=raw.get("signature"),
            verdict=raw.get("verdict"),
            timestamp=raw.get("timestamp"),
            reported_confidence=raw_conf,
            payload_sha256=raw.get("payload_sha256"),
            hmac_signature=raw.get("hmac_signature"),
            telemetry=telemetry_dict,
            claimed_authentic=raw.get("claimed_authentic") if "claimed_authentic" in raw else raw.get("self_reported_authentic"),
            claimed_independent=raw.get("claimed_independent") if "claimed_independent" in raw else raw.get("self_reported_independent"),
        )


@dataclass(frozen=True)
class DuplicateFinding:
    """Details of a duplicate observation filtered from corroboration."""

    observation_id: str
    duplicate_of: str
    duplicate_type: str  # "EVENT_ID" or "CONTENT_FINGERPRINT"
    sensor_id: Optional[str]


@dataclass(frozen=True)
class ContradictionFinding:
    """Details of a detected contradiction within or across observations."""

    contradiction_type: str
    reason_code: str
    description: str
    observation_ids: List[str] = field(default_factory=list)


@dataclass(frozen=True)
class ObservationCheckResult:
    """Per-observation reliability evaluation output."""

    observation_id: str
    sensor_id: Optional[str]
    trust_domain: Optional[str]
    authenticity_status: CheckStatus
    integrity_status: CheckStatus
    freshness_status: CheckStatus
    provenance_status: CheckStatus
    is_duplicate: bool
    duplicate_of: Optional[str]
    eligible_for_corroboration: bool
    missing_fields: List[str]
    malformed_fields: List[str]
    reason_codes: List[str]
    age_seconds: Optional[float]

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["authenticity_status"] = self.authenticity_status.value
        data["integrity_status"] = self.integrity_status.value
        data["freshness_status"] = self.freshness_status.value
        data["provenance_status"] = self.provenance_status.value
        return data


@dataclass(frozen=True)
class EvidenceReliabilityAssessment:
    """Complete structured assessment produced by the Evidence Reliability Engine."""

    overall_reliability: ReliabilityTier
    authenticity_status: CheckStatus
    integrity_status: CheckStatus
    freshness_status: CheckStatus
    provenance_status: CheckStatus
    corroboration_status: CheckStatus
    contradiction_detected: bool
    total_observations_received: int
    valid_unique_observations: int
    duplicate_count: int
    duplicate_details: List[DuplicateFinding]
    independent_sensor_count: int
    independent_trust_domains: List[str]
    contradictions: List[ContradictionFinding]
    missing_fields: List[str]
    malformed_fields: List[str]
    reason_codes: List[str]
    explanation: str
    reported_confidence_ignored: bool
    self_reported_claims_rejected: List[str]
    observation_assessments: List[ObservationCheckResult]
    evaluated_at: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "overall_reliability": self.overall_reliability.value,
            "authenticity_status": self.authenticity_status.value,
            "integrity_status": self.integrity_status.value,
            "freshness_status": self.freshness_status.value,
            "provenance_status": self.provenance_status.value,
            "corroboration_status": self.corroboration_status.value,
            "contradiction_detected": self.contradiction_detected,
            "total_observations_received": self.total_observations_received,
            "valid_unique_observations": self.valid_unique_observations,
            "duplicate_count": self.duplicate_count,
            "duplicate_details": [asdict(d) for d in self.duplicate_details],
            "independent_sensor_count": self.independent_sensor_count,
            "independent_trust_domains": list(self.independent_trust_domains),
            "contradictions": [asdict(c) for c in self.contradictions],
            "missing_fields": list(self.missing_fields),
            "malformed_fields": list(self.malformed_fields),
            "reason_codes": list(self.reason_codes),
            "explanation": self.explanation,
            "reported_confidence_ignored": self.reported_confidence_ignored,
            "self_reported_claims_rejected": list(self.self_reported_claims_rejected),
            "observation_assessments": [o.to_dict() for o in self.observation_assessments],
            "evaluated_at": self.evaluated_at,
        }


class EvidenceReliabilityEngine:
    """
    Deterministic, conservative Evidence Reliability Engine (Phase E1).

    Evaluates authenticity, integrity, freshness, provenance, deduplication,
    independent corroboration, and contradictions without relying on arbitrary
    numeric weights or untrusted confidence claims.
    """

    def evaluate(
        self,
        observations: Union[
            Sequence[Union[EvidenceObservation, Mapping[str, Any]]],
            EvidenceObservation,
            Mapping[str, Any],
            None,
        ],
        validation_context: Optional[TrustedValidationContext] = None,
        reference_time: Optional[datetime] = None,
    ) -> EvidenceReliabilityAssessment:
        """Evaluate an observation or bundle of observations for evidentiary reliability."""
        try:
            if reference_time is None:
                now_utc = datetime.now(timezone.utc)
            elif not isinstance(reference_time, datetime):
                raise ValueError("reference time must be a datetime")
            elif reference_time.utcoffset() is None:
                now_utc = reference_time.replace(tzinfo=timezone.utc)
            else:
                now_utc = reference_time.astimezone(timezone.utc)
        except (ValueError, TypeError, OverflowError):
            return self._empty_assessment(
                datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                [ReasonCode.INVALID_REFERENCE_TIME.value], "Reference time is invalid.",
            )
        evaluated_at_iso = now_utc.strftime("%Y-%m-%dT%H:%M:%SZ")

        if validation_context is not None and not _valid_context(validation_context):
            return self._empty_assessment(
                evaluated_at_iso, [ReasonCode.INVALID_VALIDATION_CONTEXT.value],
                "Trusted validation configuration is invalid.",
            )

        reason_codes: List[str] = []

        def _add_code(code: ReasonCode) -> None:
            val = code.value
            if val not in reason_codes:
                reason_codes.append(val)

        if observations is None:
            _add_code(ReasonCode.EMPTY_EVIDENCE_BUNDLE)
            return self._empty_assessment(evaluated_at_iso, reason_codes, "No evidence observations provided.")

        if isinstance(observations, (EvidenceObservation, Mapping)):
            obs_list: List[Any] = [observations]
        elif isinstance(observations, (list, tuple)):
            obs_list = list(observations)
        else:
            _add_code(ReasonCode.MALFORMED_INPUT)
            return self._empty_assessment(
                evaluated_at_iso,
                reason_codes,
                f"Malformed evidence container type '{type(observations).__name__}'; expected sequence or mapping.",
            )

        if len(obs_list) == 0:
            _add_code(ReasonCode.EMPTY_EVIDENCE_BUNDLE)
            return self._empty_assessment(evaluated_at_iso, reason_codes, "Evidence bundle is empty.")

        all_missing: List[str] = []
        all_malformed: List[str] = []
        self_reported_rejected: List[str] = []
        reported_conf_ignored = False

        parsed_observations: List[Tuple[int, EvidenceObservation]] = []
        obs_results: List[ObservationCheckResult] = []

        seen_event_ids: Dict[str, str] = {}
        seen_fingerprints: Dict[str, str] = {}
        valid_fingerprints: Set[str] = set()
        duplicate_findings: List[DuplicateFinding] = []
        contradictions: List[ContradictionFinding] = []

        if validation_context is None:
            _add_code(ReasonCode.AUTH_NO_VALIDATION_CONTEXT)

        # First pass: normalize & evaluate each observation individually
        for idx, raw_item in enumerate(obs_list):
            try:
                obs = raw_item if isinstance(raw_item, EvidenceObservation) else EvidenceObservation.from_mapping(raw_item)
                for name in ("observation_id", "sensor_id", "collector_id", "provenance_host",
                             "source_ip", "target_ip", "signature", "verdict"):
                    value = getattr(obs, name)
                    if value is not None and not isinstance(value, str):
                        raise ValueError(name)
                for name in ("claimed_authentic", "claimed_independent"):
                    value = getattr(obs, name)
                    if value is not None and type(value) is not bool:
                        raise ValueError(name)
                confidence = obs.reported_confidence
                if confidence is not None and (type(confidence) not in (int, float)
                                               or not math.isfinite(confidence)):
                    raise ValueError("reported_confidence")
                if not isinstance(obs.telemetry, dict):
                    raise ValueError("telemetry")
                _validate_json_value(obs.telemetry)
                for name in ("response_status", "status_code", "distinct_ports", "packet_count",
                             "destination_port", "syn_ratio"):
                    value = obs.telemetry.get(name)
                    if value is not None and (type(value) not in (int, float) or not math.isfinite(value)):
                        raise ValueError(name)
                if "authorized_test" in obs.telemetry and type(obs.telemetry["authorized_test"]) is not bool:
                    raise ValueError("authorized_test")
                expected_digest = compute_payload_digest(obs)
            except (TypeError, ValueError, OverflowError, RecursionError):
                field_name = f"observation[{idx}]"
                _add_code(ReasonCode.MALFORMED_INPUT)
                all_malformed.append(field_name)
                obs_results.append(
                    ObservationCheckResult(
                        observation_id=f"idx-{idx}",
                        sensor_id=None,
                        trust_domain=None,
                        authenticity_status=CheckStatus.FAIL,
                        integrity_status=CheckStatus.FAIL,
                        freshness_status=CheckStatus.FAIL,
                        provenance_status=CheckStatus.FAIL,
                        is_duplicate=False,
                        duplicate_of=None,
                        eligible_for_corroboration=False,
                        missing_fields=[],
                        malformed_fields=[field_name],
                        reason_codes=[ReasonCode.MALFORMED_INPUT.value],
                        age_seconds=None,
                    )
                )
                continue

            obs_id = obs.observation_id or f"anon-{idx}"
            obs_missing: List[str] = []
            obs_malformed: List[str] = []
            obs_codes: List[str] = []

            def _add_obs_code(code: ReasonCode) -> None:
                _add_code(code)
                if code.value not in obs_codes:
                    obs_codes.append(code.value)

            # Track and discount self-reported confidence
            if obs.reported_confidence is not None:
                reported_conf_ignored = True
                _add_obs_code(ReasonCode.REPORTED_CONFIDENCE_DISCOUNTED)

            # Reject self-reported authenticity / independence claims
            if obs.claimed_authentic is True:
                self_reported_rejected.append(
                    f"{obs_id}: self-reported authenticity claim ignored pending trusted validation context"
                )
                _add_obs_code(ReasonCode.AUTH_SELF_REPORTED_IGNORED)
            if obs.claimed_independent is True:
                self_reported_rejected.append(
                    f"{obs_id}: self-reported sensor independence claim ignored pending trusted sensor registry"
                )
                _add_obs_code(ReasonCode.CORROBORATION_SELF_REPORTED_UNTRUSTED)

            # Structural required fields
            if not obs.observation_id:
                obs_missing.append("observation_id")
            if not obs.sensor_id or not isinstance(obs.sensor_id, str) or not obs.sensor_id.strip():
                obs_missing.append("sensor_id")
            if not obs.signature or not isinstance(obs.signature, str) or not obs.signature.strip():
                obs_missing.append("signature")
            if not obs.verdict or not isinstance(obs.verdict, str) or not obs.verdict.strip():
                obs_missing.append("verdict")
            elif obs.verdict.strip().upper() not in _ALL_KNOWN_VERDICTS:
                obs_malformed.append(f"verdict:{obs.verdict}")

            # IP checks (at least source_ip or target_ip must be present and valid if supplied)
            if not obs.source_ip and not obs.target_ip:
                obs_missing.append("source_ip_or_target_ip")
            if obs.source_ip is not None:
                _, ip_err = _validate_ip_literal(obs.source_ip)
                if ip_err:
                    obs_malformed.append("source_ip")
                    _add_obs_code(ReasonCode.INVALID_IP_ADDRESS)
            if obs.target_ip is not None:
                _, tip_err = _validate_ip_literal(obs.target_ip)
                if tip_err:
                    obs_malformed.append("target_ip")
                    _add_obs_code(ReasonCode.INVALID_IP_ADDRESS)

            if obs_missing:
                _add_obs_code(ReasonCode.MISSING_REQUIRED_FIELD)
            if obs_malformed:
                _add_obs_code(ReasonCode.MALFORMED_INPUT)

            # Integrity check (digest + structural validity)
            integrity_status = CheckStatus.PASS
            if obs_malformed:
                integrity_status = CheckStatus.FAIL
            elif obs.payload_sha256 is not None:
                if not isinstance(obs.payload_sha256, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", obs.payload_sha256):
                    integrity_status = CheckStatus.FAIL
                    obs_malformed.append("payload_sha256")
                    _add_obs_code(ReasonCode.INTEGRITY_HASH_MISMATCH)
                else:
                    if hmac.compare_digest(obs.payload_sha256.strip().lower(), expected_digest):
                        _add_obs_code(ReasonCode.INTEGRITY_HASH_VERIFIED)
                    else:
                        integrity_status = CheckStatus.FAIL
                        _add_obs_code(ReasonCode.INTEGRITY_HASH_MISMATCH)
            else:
                if validation_context is not None and validation_context.require_integrity_digest:
                    integrity_status = CheckStatus.FAIL
                    obs_missing.append("payload_sha256")
                    _add_obs_code(ReasonCode.INTEGRITY_HASH_MISSING)
                else:
                    integrity_status = CheckStatus.UNVERIFIED if obs_missing else CheckStatus.WARN
                    _add_obs_code(ReasonCode.INTEGRITY_HASH_MISSING)

            # Freshness check
            freshness_status = CheckStatus.PASS
            age_seconds: Optional[float] = None
            parsed_ts, ts_err = _parse_utc_timestamp(obs.timestamp)
            max_age = validation_context.max_age_seconds if validation_context else 300
            hard_exp = validation_context.hard_expiry_seconds if validation_context else 3600
            max_skew = validation_context.max_future_skew_seconds if validation_context else 60

            if ts_err == "missing":
                freshness_status = CheckStatus.FAIL
                obs_missing.append("timestamp")
                _add_obs_code(ReasonCode.FRESHNESS_MISSING_TIMESTAMP)
            elif ts_err is not None or parsed_ts is None:
                freshness_status = CheckStatus.FAIL
                obs_malformed.append("timestamp")
                integrity_status = CheckStatus.FAIL
                _add_obs_code(ReasonCode.INVALID_TIMESTAMP)
            else:
                age_seconds = (now_utc - parsed_ts).total_seconds()
                if age_seconds < -max_skew:
                    freshness_status = CheckStatus.FAIL
                    _add_obs_code(ReasonCode.FRESHNESS_FUTURE_SKEW)
                elif age_seconds > hard_exp:
                    freshness_status = CheckStatus.FAIL
                    _add_obs_code(ReasonCode.FRESHNESS_EXPIRED)
                elif age_seconds > max_age:
                    freshness_status = CheckStatus.WARN
                    _add_obs_code(ReasonCode.FRESHNESS_STALE)
                else:
                    _add_obs_code(ReasonCode.FRESHNESS_VALID)

            # Authenticity & Provenance check
            auth_status = CheckStatus.UNVERIFIED
            prov_status = CheckStatus.UNVERIFIED
            trust_domain: Optional[str] = None
            sensor_id_clean = obs.sensor_id.strip() if isinstance(obs.sensor_id, str) else None

            signature = obs.hmac_signature
            if signature is not None and (
                not isinstance(signature, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", signature)
            ):
                obs_malformed.append("hmac_signature")
                auth_status = CheckStatus.FAIL
                _add_obs_code(ReasonCode.AUTH_SIGNATURE_INVALID)

            if validation_context is not None:
                record = validation_context.trusted_sensors.get(sensor_id_clean)
                if record is None:
                    auth_status = CheckStatus.FAIL
                    _add_obs_code(ReasonCode.AUTH_UNTRUSTED_SENSOR)
                elif not record.enabled:
                    auth_status = CheckStatus.FAIL
                    _add_obs_code(ReasonCode.AUTH_DISABLED_SENSOR)
                else:
                    trust_domain = record.trust_domain.strip().casefold()
                    lineage = (
                        (obs.provenance_host, record.expected_host),
                        (obs.collector_id, record.expected_collector_id),
                    )
                    if any(reported and expected and reported.strip().casefold() != expected.strip().casefold()
                           for reported, expected in lineage):
                        prov_status = CheckStatus.FAIL
                        _add_obs_code(ReasonCode.PROVENANCE_MISMATCH)
                        _add_obs_code(ReasonCode.CONTRADICTION_PROVENANCE_CONFLICT)
                        contradictions.append(ContradictionFinding(
                            "PROVENANCE_CONFLICT", ReasonCode.CONTRADICTION_PROVENANCE_CONFLICT.value,
                            f"Observation '{obs_id}' conflicts with registered host or collector lineage.",
                            [obs_id],
                        ))
                    elif all(reported and reported.strip() and expected for reported, expected in lineage):
                        prov_status = CheckStatus.PASS
                        _add_obs_code(ReasonCode.PROVENANCE_VERIFIED)
                    else:
                        prov_status = CheckStatus.WARN
                        _add_obs_code(ReasonCode.PROVENANCE_MISSING)

                    if auth_status != CheckStatus.FAIL:
                        if record.shared_secret and signature is not None:
                            expected_hmac = compute_hmac_signature(obs, record.shared_secret)
                            if hmac.compare_digest(signature.lower(), expected_hmac):
                                auth_status = CheckStatus.PASS
                                _add_obs_code(ReasonCode.AUTH_VERIFIED_HMAC)
                            else:
                                auth_status = CheckStatus.FAIL
                                _add_obs_code(ReasonCode.AUTH_SIGNATURE_INVALID)
                        elif record.shared_secret and validation_context.require_hmac_when_secret_configured:
                            auth_status = CheckStatus.FAIL
                            obs_missing.append("hmac_signature")
                            _add_obs_code(ReasonCode.AUTH_SIGNATURE_MISSING)
                        else:
                            _add_obs_code(ReasonCode.AUTH_CRYPTOGRAPHY_UNAVAILABLE)

            # Per-observation internal semantic contradiction checks
            semantic_conflict = self._check_observation_semantics(obs, obs_id)
            if semantic_conflict is not None:
                contradictions.append(semantic_conflict)
                _add_obs_code(ReasonCode.CONTRADICTION_TELEMETRY_SEMANTICS)

            # Assess all copies and report divergent content under a reused ID.
            is_duplicate = False
            duplicate_of: Optional[str] = None
            if parsed_ts is not None:
                fp = _content_fingerprint(obs, parsed_ts)
                previous_fp = seen_event_ids.get(obs.observation_id)
                if previous_fp is not None and previous_fp != fp:
                    _add_obs_code(ReasonCode.CONTRADICTION_EVENT_ID_REUSE)
                    contradictions.append(ContradictionFinding(
                        "EVENT_ID_REUSE", ReasonCode.CONTRADICTION_EVENT_ID_REUSE.value,
                        f"Event ID '{obs_id}' is associated with different evidence.",
                        [obs_id],
                    ))
                elif fp in seen_fingerprints:
                    is_duplicate = True
                    duplicate_of = obs_id if previous_fp is not None else seen_fingerprints[fp]
                    duplicate_findings.append(DuplicateFinding(
                        obs_id, duplicate_of, "EVENT_ID" if previous_fp is not None else "CONTENT_FINGERPRINT",
                        sensor_id_clean,
                    ))
                    _add_obs_code(ReasonCode.DUPLICATE_EVENT_ID if previous_fp is not None
                                  else ReasonCode.DUPLICATE_CONTENT_FINGERPRINT)
                if obs.observation_id:
                    seen_event_ids.setdefault(obs.observation_id, fp)
                seen_fingerprints.setdefault(fp, obs_id)

            if obs_malformed:
                integrity_status = CheckStatus.FAIL
                _add_obs_code(ReasonCode.MALFORMED_INPUT)

            if parsed_ts is not None and integrity_status != CheckStatus.FAIL and freshness_status != CheckStatus.FAIL:
                valid_fingerprints.add(fp)

            for mf in obs_missing:
                if mf not in all_missing:
                    all_missing.append(mf)
            for malf in obs_malformed:
                if malf not in all_malformed:
                    all_malformed.append(malf)

            eligible = (
                integrity_status in (CheckStatus.PASS, CheckStatus.WARN)
                and auth_status == CheckStatus.PASS
                and freshness_status == CheckStatus.PASS
                and prov_status == CheckStatus.PASS
                and not obs_missing
                and not obs_malformed
                and semantic_conflict is None
            )

            obs_results.append(
                ObservationCheckResult(
                    observation_id=obs_id,
                    sensor_id=sensor_id_clean,
                    trust_domain=trust_domain,
                    authenticity_status=auth_status,
                    integrity_status=integrity_status,
                    freshness_status=freshness_status,
                    provenance_status=prov_status,
                    is_duplicate=is_duplicate,
                    duplicate_of=duplicate_of,
                    eligible_for_corroboration=eligible,
                    missing_fields=obs_missing,
                    malformed_fields=obs_malformed,
                    reason_codes=obs_codes,
                    age_seconds=round(age_seconds, 3) if age_seconds is not None else None,
                )
            )
            parsed_observations.append((idx, obs))

        # Cross-observation contradiction detection (across all non-malformed observations)
        cross_contradictions = self._check_cross_observation_contradictions(parsed_observations)
        for cc in cross_contradictions:
            contradictions.append(cc)
            _add_code(ReasonCode(cc.reason_code))

        if not contradictions:
            _add_code(ReasonCode.NO_CONTRADICTIONS_DETECTED)

        if not duplicate_findings and len(parsed_observations) > 0:
            _add_code(ReasonCode.UNIQUE_OBSERVATIONS_CONFIRMED)

        # Shared collectors can correlate entire domains. Count each connected
        # group once, using its first sorted domain as the representative.
        domain_collectors: Dict[str, Set[str]] = {}
        collector_domains: Dict[str, Set[str]] = {}
        domain_sensors: Dict[str, Set[str]] = {}
        for result in obs_results:
            if not result.eligible_for_corroboration:
                continue
            record = validation_context.trusted_sensors[result.sensor_id]
            collector = record.expected_collector_id.strip().casefold()
            domain_collectors.setdefault(result.trust_domain, set()).add(collector)
            collector_domains.setdefault(collector, set()).add(result.trust_domain)
            domain_sensors.setdefault(result.trust_domain, set()).add(result.sensor_id)

        same_domain_multi_sensor = any(len(sensors) > 1 for sensors in domain_sensors.values())
        shared_collector_collision = any(len(domains) > 1 for domains in collector_domains.values())
        if same_domain_multi_sensor:
            _add_code(ReasonCode.CORROBORATION_SAME_TRUST_DOMAIN)
        if shared_collector_collision:
            _add_code(ReasonCode.CORROBORATION_SHARED_COLLECTOR)

        accepted_domains_list: List[str] = []
        visited_domains: Set[str] = set()
        visited_collectors: Set[str] = set()
        for domain in sorted(domain_collectors):
            if domain in visited_domains:
                continue
            accepted_domains_list.append(domain)
            pending = [domain]
            while pending:
                connected_domain = pending.pop()
                if connected_domain in visited_domains:
                    continue
                visited_domains.add(connected_domain)
                for collector in domain_collectors[connected_domain] - visited_collectors:
                    visited_collectors.add(collector)
                    pending.extend(collector_domains[collector] - visited_domains)

        independent_count = len(accepted_domains_list)
        min_needed = validation_context.min_independent_sensors if validation_context else 2

        if independent_count >= min_needed:
            corroboration_status = CheckStatus.PASS
            _add_code(ReasonCode.CORROBORATION_INDEPENDENT_MULTI_SENSOR)
        elif independent_count == 1:
            corroboration_status = CheckStatus.WARN
            _add_code(ReasonCode.CORROBORATION_SINGLE_SENSOR_ONLY)
        else:
            corroboration_status = CheckStatus.FAIL if validation_context is not None else CheckStatus.UNVERIFIED
            _add_code(ReasonCode.CORROBORATION_NONE)

        # Every copy contributes to worst-case status, including invalid wrappers.

        agg_auth = self._worst_status([r.authenticity_status for r in obs_results])
        agg_integ = self._worst_status([r.integrity_status for r in obs_results])
        agg_fresh = self._worst_status([r.freshness_status for r in obs_results])
        agg_prov = self._worst_status([r.provenance_status for r in obs_results])

        valid_unique_count = len(valid_fingerprints)

        # Conservative rule-based reliability grading
        overall = self._assign_reliability_tier(
            obs_results=obs_results,
            agg_auth=agg_auth,
            agg_integ=agg_integ,
            agg_fresh=agg_fresh,
            agg_prov=agg_prov,
            contradictions=contradictions,
            independent_count=independent_count,
            min_independent=min_needed,
            validation_context=validation_context,
        )

        explanation = self._build_explanation(
            overall=overall,
            total_received=len(obs_list),
            valid_unique=valid_unique_count,
            duplicate_count=len(duplicate_findings),
            independent_count=independent_count,
            distinct_domains=sorted(accepted_domains_list),
            contradictions=contradictions,
            agg_auth=agg_auth,
            agg_integ=agg_integ,
            agg_fresh=agg_fresh,
            validation_context=validation_context,
            same_domain_multi_sensor=same_domain_multi_sensor,
            shared_collector_collision=shared_collector_collision,
            reported_conf_ignored=reported_conf_ignored,
            self_reported_rejected=self_reported_rejected,
        )

        return EvidenceReliabilityAssessment(
            overall_reliability=overall,
            authenticity_status=agg_auth,
            integrity_status=agg_integ,
            freshness_status=agg_fresh,
            provenance_status=agg_prov,
            corroboration_status=corroboration_status,
            contradiction_detected=bool(contradictions),
            total_observations_received=len(obs_list),
            valid_unique_observations=valid_unique_count,
            duplicate_count=len(duplicate_findings),
            duplicate_details=duplicate_findings,
            independent_sensor_count=independent_count,
            independent_trust_domains=sorted(accepted_domains_list),
            contradictions=contradictions,
            missing_fields=all_missing,
            malformed_fields=all_malformed,
            reason_codes=reason_codes,
            explanation=explanation,
            reported_confidence_ignored=reported_conf_ignored,
            self_reported_claims_rejected=self_reported_rejected,
            observation_assessments=obs_results,
            evaluated_at=evaluated_at_iso,
        )

    @staticmethod
    def _worst_status(statuses: Sequence[CheckStatus]) -> CheckStatus:
        """Conservative status aggregation: FAIL > UNVERIFIED > WARN > PASS."""
        if not statuses:
            return CheckStatus.FAIL
        order = {
            CheckStatus.FAIL: 3,
            CheckStatus.UNVERIFIED: 2,
            CheckStatus.WARN: 1,
            CheckStatus.PASS: 0,
        }
        return max(statuses, key=lambda s: order[s])

    @staticmethod
    def _check_observation_semantics(
        obs: EvidenceObservation,
        obs_id: str,
    ) -> Optional[ContradictionFinding]:
        """Detect internal semantic contradictions within a single observation."""
        sig = (obs.signature or "").strip().upper()
        verdict = (obs.verdict or "").strip().upper()
        telem = obs.telemetry or {}

        # Benign/authorized verdict paired with explicit attack enforcement telemetry
        if verdict in _BENIGN_VERDICTS and sig in {"CANARY_TRIGGERED", "SQL_INJECTION", "COMMAND_INJECTION"}:
            # Benign verdict on an explicit exploit/canary signature without test flag indicates conflict
            if telem.get("authorized_test") is not True:
                return ContradictionFinding(
                    contradiction_type="TELEMETRY_SEMANTIC_CONFLICT",
                    reason_code=ReasonCode.CONTRADICTION_TELEMETRY_SEMANTICS.value,
                    description=(
                        f"Observation '{obs_id}' reports benign verdict '{obs.verdict}' alongside "
                        f"high-severity attack signature '{sig}'."
                    ),
                    observation_ids=[obs_id],
                )

        # HTTP_404 / DIR_FUZZ claiming a 2xx success status code
        raw_status = telem.get("response_status") if "response_status" in telem else telem.get("status_code")
        if raw_status is not None and not isinstance(raw_status, bool):
            try:
                status_int = int(raw_status)
                if sig in {"HTTP_404", "NOT_FOUND", "404"} and 200 <= status_int < 300:
                    return ContradictionFinding(
                        contradiction_type="TELEMETRY_SEMANTIC_CONFLICT",
                        reason_code=ReasonCode.CONTRADICTION_TELEMETRY_SEMANTICS.value,
                        description=(
                            f"Observation '{obs_id}' asserts signature '{sig}' but telemetry "
                            f"reports HTTP {status_int}."
                        ),
                        observation_ids=[obs_id],
                    )
            except (TypeError, ValueError, OverflowError):
                pass

        # PORT_SCAN asserting only 1 port with 0 SYN ratio (if both explicitly supplied)
        if sig == "PORT_SCAN" and "distinct_ports" in telem and "syn_ratio" in telem:
            try:
                ports = int(telem["distinct_ports"])
                syn_r = float(telem["syn_ratio"])
                if ports <= 1 and syn_r == 0.0:
                    return ContradictionFinding(
                        contradiction_type="TELEMETRY_SEMANTIC_CONFLICT",
                        reason_code=ReasonCode.CONTRADICTION_TELEMETRY_SEMANTICS.value,
                        description=(
                            f"Observation '{obs_id}' asserts PORT_SCAN but reports distinct_ports={ports} and syn_ratio=0.0."
                        ),
                        observation_ids=[obs_id],
                    )
            except (TypeError, ValueError, OverflowError):
                pass

        return None

    @staticmethod
    def _check_cross_observation_contradictions(
        parsed: Sequence[Tuple[int, EvidenceObservation]],
    ) -> List[ContradictionFinding]:
        """Detect contradictions across multiple observations in the same bundle."""
        findings: List[ContradictionFinding] = []
        if len(parsed) < 2:
            return findings

        verdict_groups: Dict[str, List[str]] = {"MALICIOUS": [], "BENIGN": []}
        source_ips: Dict[str, List[str]] = {}
        target_ips: Dict[str, List[str]] = {}
        signatures: Dict[str, List[str]] = {}

        for idx, obs in parsed:
            obs_id = obs.observation_id or f"anon-{idx}"
            v = (obs.verdict or "").strip().upper()
            if v in _MALICIOUS_VERDICTS:
                verdict_groups["MALICIOUS"].append(obs_id)
            elif v in _BENIGN_VERDICTS:
                verdict_groups["BENIGN"].append(obs_id)

            if obs.source_ip and isinstance(obs.source_ip, str) and obs.source_ip.strip():
                source_ips.setdefault(obs.source_ip.strip(), []).append(obs_id)
            if obs.target_ip and isinstance(obs.target_ip, str) and obs.target_ip.strip():
                target_ips.setdefault(obs.target_ip.strip(), []).append(obs_id)
            if obs.signature and isinstance(obs.signature, str) and obs.signature.strip():
                signatures.setdefault(obs.signature.strip().upper(), []).append(obs_id)

        if verdict_groups["MALICIOUS"] and verdict_groups["BENIGN"]:
            findings.append(
                ContradictionFinding(
                    contradiction_type="CONFLICTING_VERDICTS",
                    reason_code=ReasonCode.CONTRADICTION_CONFLICTING_VERDICTS.value,
                    description=(
                        f"Conflicting verdicts across observations: malicious={verdict_groups['MALICIOUS']} "
                        f"vs benign={verdict_groups['BENIGN']}."
                    ),
                    observation_ids=verdict_groups["MALICIOUS"] + verdict_groups["BENIGN"],
                )
            )

        if len(source_ips) > 1:
            involved = [oid for oids in source_ips.values() for oid in oids]
            findings.append(
                ContradictionFinding(
                    contradiction_type="TARGET_IP_MISMATCH",
                    reason_code=ReasonCode.CONTRADICTION_TARGET_IP_MISMATCH.value,
                    description=f"Conflicting source_ip values across bundle: {sorted(source_ips.keys())}.",
                    observation_ids=involved,
                )
            )

        if len(target_ips) > 1:
            involved = [oid for oids in target_ips.values() for oid in oids]
            findings.append(
                ContradictionFinding(
                    contradiction_type="TARGET_IP_MISMATCH",
                    reason_code=ReasonCode.CONTRADICTION_TARGET_IP_MISMATCH.value,
                    description=f"Conflicting target_ip values across bundle: {sorted(target_ips.keys())}.",
                    observation_ids=involved,
                )
            )

        # Distinct signatures are only flagged if one is benign/operational vs attack, or incompatible
        # Note: multi-stage attacks (e.g. PORT_SCAN + DIR_FUZZ) can legitimately occur from the same IP;
        # however, if one observation reports a specific incompatible signature conflict on the same event_id,
        # flag it. Also flag if signature set mixes non-attack operational labels with attack labels.
        non_attack_sigs = {"HEARTBEAT", "PING", "HEALTHCHECK", "AUTH_SUCCESS", "LOGIN_SUCCESS", "BENIGN"}
        if len(signatures) > 1 and (set(signatures.keys()) & non_attack_sigs):
            involved = [oid for oids in signatures.values() for oid in oids]
            findings.append(
                ContradictionFinding(
                    contradiction_type="SIGNATURE_CONFLICT",
                    reason_code=ReasonCode.CONTRADICTION_SIGNATURE_MISMATCH.value,
                    description=f"Conflicting attack and operational/benign signatures in bundle: {sorted(signatures.keys())}.",
                    observation_ids=involved,
                )
            )

        return findings

    @staticmethod
    def _assign_reliability_tier(
        obs_results: Sequence[ObservationCheckResult],
        agg_auth: CheckStatus,
        agg_integ: CheckStatus,
        agg_fresh: CheckStatus,
        agg_prov: CheckStatus,
        contradictions: Sequence[ContradictionFinding],
        independent_count: int,
        min_independent: int,
        validation_context: Optional[TrustedValidationContext],
    ) -> ReliabilityTier:
        """
        Apply conservative rule-based grading without arbitrary numerical weights.
        """
        # 1. Any structural/malformed failure, integrity mismatch, authenticity FAIL,
        #    contradiction, or hard freshness failure -> UNRELIABLE
        if contradictions:
            return ReliabilityTier.UNRELIABLE

        if any(r.integrity_status == CheckStatus.FAIL for r in obs_results):
            return ReliabilityTier.UNRELIABLE

        if any(r.authenticity_status == CheckStatus.FAIL for r in obs_results):
            return ReliabilityTier.UNRELIABLE

        if any(r.provenance_status == CheckStatus.FAIL for r in obs_results):
            return ReliabilityTier.UNRELIABLE

        if all(r.freshness_status == CheckStatus.FAIL for r in obs_results):
            return ReliabilityTier.UNRELIABLE

        # Any future-skewed timestamp anywhere in the bundle indicates tampering/clock spoofing
        if any(ReasonCode.FRESHNESS_FUTURE_SKEW.value in r.reason_codes for r in obs_results):
            return ReliabilityTier.UNRELIABLE

        # 2. Without a trusted validation context or verified sensor authenticity -> max LOW
        if validation_context is None or agg_auth != CheckStatus.PASS:
            return ReliabilityTier.LOW

        # 3. Freshness warnings or missing required fields cap the tier at LOW
        if agg_fresh != CheckStatus.PASS:
            return ReliabilityTier.LOW

        if any(r.missing_fields for r in obs_results):
            return ReliabilityTier.LOW

        # 4. Verified fresh authentic observations with >= min_independent distinct trust domains -> HIGH
        if independent_count >= min_independent and agg_integ == CheckStatus.PASS and agg_prov == CheckStatus.PASS:
            return ReliabilityTier.HIGH

        # 5. Single verified domain (or >=2 domains where integrity digest was only WARN/not provided
        #    when optional) -> MODERATE
        if independent_count >= 1:
            return ReliabilityTier.MODERATE

        return ReliabilityTier.LOW

    @staticmethod
    def _build_explanation(
        overall: ReliabilityTier,
        total_received: int,
        valid_unique: int,
        duplicate_count: int,
        independent_count: int,
        distinct_domains: List[str],
        contradictions: Sequence[ContradictionFinding],
        agg_auth: CheckStatus,
        agg_integ: CheckStatus,
        agg_fresh: CheckStatus,
        validation_context: Optional[TrustedValidationContext],
        same_domain_multi_sensor: bool,
        shared_collector_collision: bool,
        reported_conf_ignored: bool,
        self_reported_rejected: Sequence[str],
    ) -> str:
        parts: List[str] = [
            f"Reliability={overall.value}: evaluated {total_received} observation(s) "
            f"({valid_unique} valid unique, {duplicate_count} duplicate(s) filtered)."
        ]
        if validation_context is None:
            parts.append("No TrustedValidationContext provided; authenticity and independence remain unverified.")
        else:
            parts.append(
                f"Authenticity={agg_auth.value}, Integrity={agg_integ.value}, Freshness={agg_fresh.value}."
            )
            parts.append(
                f"Independent corroboration: {independent_count} distinct trust domain(s) ({distinct_domains})."
            )
        if same_domain_multi_sensor:
            parts.append("Multiple sensors shared the same trust domain and did not count as independent corroboration.")
        if shared_collector_collision:
            parts.append("Observations sharing the same collector_id were collapsed for independence.")
        if contradictions:
            parts.append(f"Detected {len(contradictions)} contradiction(s): {contradictions[0].description}")
        if self_reported_rejected:
            parts.append("Untrusted self-reported authenticity/independence claims were rejected.")
        if reported_conf_ignored:
            parts.append("Reported detection confidence values were excluded from reliability grading.")
        return " ".join(parts)

    @staticmethod
    def _empty_assessment(
        evaluated_at_iso: str,
        reason_codes: List[str],
        explanation: str,
    ) -> EvidenceReliabilityAssessment:
        return EvidenceReliabilityAssessment(
            overall_reliability=ReliabilityTier.UNRELIABLE,
            authenticity_status=CheckStatus.FAIL,
            integrity_status=CheckStatus.FAIL,
            freshness_status=CheckStatus.FAIL,
            provenance_status=CheckStatus.FAIL,
            corroboration_status=CheckStatus.FAIL,
            contradiction_detected=False,
            total_observations_received=0,
            valid_unique_observations=0,
            duplicate_count=0,
            duplicate_details=[],
            independent_sensor_count=0,
            independent_trust_domains=[],
            contradictions=[],
            missing_fields=[],
            malformed_fields=[],
            reason_codes=reason_codes,
            explanation=explanation,
            reported_confidence_ignored=False,
            self_reported_claims_rejected=[],
            observation_assessments=[],
            evaluated_at=evaluated_at_iso,
        )


def evaluate_evidence_reliability(
    observations: Union[
        Sequence[Union[EvidenceObservation, Mapping[str, Any]]],
        EvidenceObservation,
        Mapping[str, Any],
        None,
    ],
    validation_context: Optional[TrustedValidationContext] = None,
    reference_time: Optional[datetime] = None,
) -> EvidenceReliabilityAssessment:
    """Convenience function invoking EvidenceReliabilityEngine().evaluate(...)."""
    return EvidenceReliabilityEngine().evaluate(
        observations=observations,
        validation_context=validation_context,
        reference_time=reference_time,
    )
