"""Offline, rule-based source attribution over an E1 evidence bundle."""

from __future__ import annotations

import hashlib
import ipaddress
import re
from dataclasses import asdict, dataclass, fields
from datetime import datetime, timezone
from enum import StrEnum
from typing import Any

from .evidence_reliability import (
    EvidenceObservation,
    EvidenceReliabilityAssessment,
    ReliabilityTier,
    TrustedValidationContext,
    _parse_utc_timestamp,
    compute_payload_digest,
    evaluate_evidence_reliability,
)


class AttributionTier(StrEnum):
    CONFIRMED = "CONFIRMED"
    PROBABLE = "PROBABLE"
    AMBIGUOUS = "AMBIGUOUS"
    UNATTRIBUTABLE = "UNATTRIBUTABLE"


class AddressRole(StrEnum):
    DIRECT = "DIRECT"
    DYNAMIC = "DYNAMIC"
    SHARED = "SHARED"
    NAT = "NAT"
    REVERSE_PROXY = "REVERSE_PROXY"


class ProtectionStatus(StrEnum):
    PROTECTED = "PROTECTED"
    NOT_LISTED = "NOT_LISTED"
    UNVERIFIED = "UNVERIFIED"


class AttributionReason(StrEnum):
    MALFORMED_INPUT = "MALFORMED_INPUT"
    INVALID_TARGET = "INVALID_TARGET"
    INVALID_EVALUATION_TIME = "INVALID_EVALUATION_TIME"
    INVALID_VALIDATION_CONTEXT = "INVALID_VALIDATION_CONTEXT"
    NO_VALIDATION_CONTEXT = "NO_VALIDATION_CONTEXT"
    UNBOUND_E1_ASSESSMENT = "UNBOUND_E1_ASSESSMENT"
    E1_INSUFFICIENT = "E1_INSUFFICIENT"
    E1_OBSERVATION_INELIGIBLE = "E1_OBSERVATION_INELIGIBLE"
    ACTIVITY_BINDING_REQUIRED = "ACTIVITY_BINDING_REQUIRED"
    INPUT_LIMIT_EXCEEDED = "INPUT_LIMIT_EXCEEDED"
    MISSING_OBSERVED_SOURCE = "MISSING_OBSERVED_SOURCE"
    FUTURE_OBSERVATION = "FUTURE_OBSERVATION"
    SOURCE_MISMATCH = "SOURCE_MISMATCH"
    TARGET_MISMATCH = "TARGET_MISMATCH"
    UNTRUSTED_CLAIMS_IGNORED = "UNTRUSTED_CLAIMS_IGNORED"
    ASSOCIATION_MISSING = "ASSOCIATION_MISSING"
    ASSOCIATION_EXPIRED = "ASSOCIATION_EXPIRED"
    ASSOCIATION_FUTURE = "ASSOCIATION_FUTURE"
    ASSOCIATION_COVERAGE_INCOMPLETE = "ASSOCIATION_COVERAGE_INCOMPLETE"
    CONFLICTING_ASSOCIATIONS = "CONFLICTING_ASSOCIATIONS"
    DYNAMIC_REASSIGNMENT = "DYNAMIC_REASSIGNMENT"
    SHARED_ADDRESS = "SHARED_ADDRESS"
    NAT_ADDRESS = "NAT_ADDRESS"
    PROXY_UNRESOLVED = "PROXY_UNRESOLVED"
    PROXY_RESOLVED = "PROXY_RESOLVED"
    PROXY_CONFLICT = "PROXY_CONFLICT"
    IDENTITY_BOUND = "IDENTITY_BOUND"


@dataclass(frozen=True)
class AssetAssociation:
    ip: str
    asset_id: str
    valid_from: datetime
    valid_until: datetime
    role: AddressRole = AddressRole.DIRECT


@dataclass(frozen=True)
class ProxyResolution:
    """Control-plane correlation of one E1 observation to a verified client."""

    observation_digest: str
    proxy_ip: str
    client_ip: str
    valid_from: datetime
    valid_until: datetime


@dataclass(frozen=True)
class AttributionValidationContext:
    """Independently provisioned identity records and protected IP labels."""

    associations: tuple[AssetAssociation, ...] = ()
    proxy_resolutions: tuple[ProxyResolution, ...] = ()
    protected_targets: tuple[tuple[str, str], ...] | None = None
    activity_digests: tuple[str, ...] = ()


@dataclass(frozen=True)
class SourceAttributionAssessment:
    tier: AttributionTier
    proposed_target: str | None
    evaluated_at: str | None
    evidence_bundle_sha256: str | None
    e1_reliability: ReliabilityTier | None
    observed_sources: tuple[str, ...]
    claimed_sources: tuple[str, ...]
    destinations: tuple[str, ...]
    reporting_sensors: tuple[str, ...]
    attributed_source: str | None
    asset_id: str | None
    protection_status: ProtectionStatus
    protection_label: str | None
    reason_codes: tuple[AttributionReason, ...]

    def to_dict(self) -> dict[str, Any]:
        """Return JSON-compatible diagnostics with no trust-context secrets."""
        return asdict(self)


_CLAIMED_SOURCE_FIELDS = {"claimed_source", "claimed_source_ip", "forwarded_for",
                          "x_forwarded_for", "x_real_ip", "forwarded"}
_CLAIM_FIELDS = _CLAIMED_SOURCE_FIELDS | {"claimed_asset_id", "claimed_device_id", "device_id",
                                         "trusted", "proxy_verified", "claimed_authentic",
                                         "claimed_independent", "self_reported_authentic",
                                         "self_reported_independent"}
_MAX_OBSERVATIONS = 256
_MAX_CONTEXT_RECORDS = 4096
_SNAPSHOT_BUDGET = 1_048_576
_MAX_VALUE_DEPTH = 32


class _InputLimitExceeded(ValueError):
    pass


def _snapshot_value(value: Any, budget: list[int], depth: int = 0) -> Any:
    """Copy plain data without invoking application-defined coercion or copy hooks."""
    kind = type(value)
    cost = len(value) if kind is str else value.bit_length() if kind is int else 0
    budget[0] -= 1 + cost
    if budget[0] < 0 or depth > _MAX_VALUE_DEPTH:
        raise _InputLimitExceeded
    if kind is dict:
        result = {}
        for key, item in value.items():
            if type(key) is not str:
                raise ValueError("expected plain string keys")
            _snapshot_value(key, budget, depth + 1)
            result[key] = _snapshot_value(item, budget, depth + 1)
        return result
    if kind is list:
        return [_snapshot_value(item, budget, depth + 1) for item in value]
    if value is None or kind in (str, bool, int, float):
        return value
    raise ValueError("expected plain JSON-shaped evidence")


def _digest(value: object) -> str:
    if type(value) is not str or not re.fullmatch(r"[a-fA-F0-9]{64}", value):
        raise ValueError("invalid observation digest")
    return value.lower()


def _ip(value: object) -> str:
    if type(value) is not str or "%" in value:
        raise ValueError("expected an unscoped IP literal")
    address = ipaddress.ip_address(value.strip())
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return str(address.ipv4_mapped)
    return str(address)


def _utc(value: datetime) -> datetime:
    if not isinstance(value, datetime) or value.utcoffset() is None:
        raise ValueError("expected a timezone-aware datetime")
    return value.astimezone(timezone.utc)


def _window(start: datetime, end: datetime) -> tuple[datetime, datetime]:
    start, end = _utc(start), _utc(end)
    if start >= end:
        raise ValueError("invalid validity interval")
    return start, end


def _label(value: object) -> str:
    if type(value) is not str or not value.strip():
        raise ValueError("expected a nonempty label")
    return value.strip()


def _context_indexes(context: AttributionValidationContext) -> tuple[
    dict[str, set[AssetAssociation]], dict[tuple[str, str], set[ProxyResolution]], dict[str, str]
]:
    if not isinstance(context, AttributionValidationContext):
        raise ValueError("expected an attribution validation context")
    record_groups = (context.associations, context.proxy_resolutions, context.activity_digests,
                     context.protected_targets if context.protected_targets is not None else ())
    if any(type(values) is not tuple for values in record_groups):
        raise ValueError("expected tuples of trusted records")
    if sum(map(len, record_groups)) > _MAX_CONTEXT_RECORDS:
        raise _InputLimitExceeded
    associations: dict[str, set[AssetAssociation]] = {}
    resolutions: dict[tuple[str, str], set[ProxyResolution]] = {}
    protection: dict[str, str] = {}
    for record in context.associations:
        if not isinstance(record, AssetAssociation) or not isinstance(record.role, AddressRole):
            raise ValueError("invalid asset association")
        ip = _ip(record.ip)
        start, end = _window(record.valid_from, record.valid_until)
        associations.setdefault(ip, set()).add(AssetAssociation(ip, _label(record.asset_id), start, end, record.role))
    for record in context.proxy_resolutions:
        if not isinstance(record, ProxyResolution):
            raise ValueError("invalid proxy resolution")
        digest = _digest(record.observation_digest)
        proxy, client = _ip(record.proxy_ip), _ip(record.client_ip)
        if proxy == client:
            raise ValueError("proxy and client must differ")
        start, end = _window(record.valid_from, record.valid_until)
        resolutions.setdefault((proxy, digest), set()).add(ProxyResolution(digest, proxy, client, start, end))
    for pair in record_groups[-1]:
        if not isinstance(pair, tuple) or len(pair) != 2:
            raise ValueError("invalid protected target record")
        ip, label = _ip(pair[0]), _label(pair[1])
        if protection.setdefault(ip, label) != label:
            raise ValueError("conflicting protection records")
    return associations, resolutions, protection


def _association(
    records: set[AssetAssociation], start: datetime, now: datetime
) -> tuple[AssetAssociation | None, AttributionReason | None, bool]:
    """Return continuous identity coverage, a finding, and an ambiguity flag."""
    relevant = sorted((record for record in records if record.valid_from <= now and record.valid_until > start),
                      key=lambda item: (item.valid_from, item.valid_until))
    identities = {(record.asset_id, record.role) for record in relevant}
    if len(identities) > 1:
        # Until the first conflicting overlap, active intervals can share only one identity.
        latest = relevant[0]
        overlap = False
        for record in relevant[1:]:
            if record.valid_from < latest.valid_until and (record.asset_id, record.role) != (latest.asset_id, latest.role):
                overlap = True
                break
            if record.valid_until > latest.valid_until:
                latest = record
        reason = AttributionReason.CONFLICTING_ASSOCIATIONS
        if not overlap and any(record.role == AddressRole.DYNAMIC for record in relevant):
            reason = AttributionReason.DYNAMIC_REASSIGNMENT
        return None, reason, True
    if not relevant:
        if records and all(record.valid_until <= start for record in records):
            return None, AttributionReason.ASSOCIATION_EXPIRED, False
        if records and all(record.valid_from > now for record in records):
            return None, AttributionReason.ASSOCIATION_FUTURE, False
        reason = AttributionReason.ASSOCIATION_COVERAGE_INCOMPLETE if records else AttributionReason.ASSOCIATION_MISSING
        return None, reason, False

    covered_until = start
    for record in relevant:
        if record.valid_from > covered_until:
            break
        covered_until = max(covered_until, record.valid_until)
        if covered_until > now:
            return record, None, False
    if max(record.valid_until for record in relevant) <= now:
        return None, AttributionReason.ASSOCIATION_EXPIRED, False
    return None, AttributionReason.ASSOCIATION_COVERAGE_INCOMPLETE, False


def evaluate_source_attribution(
    observations: list[EvidenceObservation | dict[str, Any]] | tuple[EvidenceObservation | dict[str, Any], ...]
    | EvidenceObservation | dict[str, Any] | None,
    proposed_target: str,
    *,
    reference_time: datetime,
    evidence_context: TrustedValidationContext | None = None,
    validation_context: AttributionValidationContext | None = None,
) -> SourceAttributionAssessment:
    """Re-evaluate E1 at the same instant and attribute the proposed IP offline."""
    reasons: set[AttributionReason] = set()
    target = evaluated_at = bundle_digest = protection_label = None
    reliability = None
    observed: set[str] = set()
    claimed: set[str] = set()
    destinations: set[str] = set()
    sensors: set[str] = set()
    protection_status = ProtectionStatus.UNVERIFIED

    def finish(tier: AttributionTier, reason: AttributionReason,
               source: str | None = None, asset: str | None = None) -> SourceAttributionAssessment:
        return SourceAttributionAssessment(
            tier, target, evaluated_at, bundle_digest, reliability,
            tuple(sorted(observed)), tuple(sorted(claimed)), tuple(sorted(destinations)), tuple(sorted(sensors)),
            source, asset, protection_status, protection_label, tuple(sorted(reasons | {reason})),
        )

    try:
        target = _ip(proposed_target)
    except ValueError:
        return finish(AttributionTier.UNATTRIBUTABLE, AttributionReason.INVALID_TARGET)
    try:
        now = _utc(reference_time)
        evaluated_at = now.isoformat()
    except (TypeError, ValueError, OverflowError):
        return finish(AttributionTier.UNATTRIBUTABLE, AttributionReason.INVALID_EVALUATION_TIME)

    if validation_context is not None:
        try:
            associations, resolutions, protection = _context_indexes(validation_context)
            activity = {_digest(value) for value in validation_context.activity_digests}
        except _InputLimitExceeded:
            return finish(AttributionTier.UNATTRIBUTABLE, AttributionReason.INPUT_LIMIT_EXCEEDED)
        except (TypeError, ValueError, OverflowError):
            return finish(AttributionTier.UNATTRIBUTABLE, AttributionReason.INVALID_VALIDATION_CONTEXT)
        protection_label = protection.get(target)
        if validation_context.protected_targets is not None:
            protection_status = ProtectionStatus.PROTECTED if protection_label is not None else ProtectionStatus.NOT_LISTED

    if isinstance(observations, EvidenceReliabilityAssessment) or isinstance(evidence_context, EvidenceReliabilityAssessment):
        return finish(AttributionTier.UNATTRIBUTABLE, AttributionReason.UNBOUND_E1_ASSESSMENT)
    if type(observations) in (EvidenceObservation, dict):
        bundle = (observations,)
    elif type(observations) in (list, tuple):
        if len(observations) > _MAX_OBSERVATIONS:
            return finish(AttributionTier.UNATTRIBUTABLE, AttributionReason.INPUT_LIMIT_EXCEEDED)
        bundle = tuple(observations)
    else:
        return finish(AttributionTier.UNATTRIBUTABLE, AttributionReason.MALFORMED_INPUT)

    try:
        snapshots = []
        unsigned_fields = []
        budget = [_SNAPSHOT_BUDGET]
        for raw in bundle:
            if type(raw) is EvidenceObservation:
                plain = _snapshot_value({field.name: getattr(raw, field.name) for field in fields(raw)}, budget)
                snapshots.append(EvidenceObservation(**plain))
                unsigned_fields.append({})
            elif type(raw) is dict:
                plain = _snapshot_value(raw, budget)
                snapshots.append(EvidenceObservation.from_mapping(plain))
                unsigned_fields.append({key: value for key, value in plain.items() if key != "telemetry"})
            else:
                return finish(AttributionTier.UNATTRIBUTABLE, AttributionReason.MALFORMED_INPUT)
        e1 = evaluate_evidence_reliability(snapshots, evidence_context, now)
        reliability = e1.overall_reliability
        if e1.malformed_fields:
            return finish(AttributionTier.UNATTRIBUTABLE, AttributionReason.MALFORMED_INPUT)
        if not bundle:
            return finish(AttributionTier.UNATTRIBUTABLE, AttributionReason.E1_INSUFFICIENT)
        timed_digests = []
        missing = False
        for extra, obs in zip(unsigned_fields, snapshots, strict=True):
            observed_time, error = _parse_utc_timestamp(obs.timestamp)
            if error is not None or observed_time is None:
                return finish(AttributionTier.UNATTRIBUTABLE, AttributionReason.MALFORMED_INPUT)
            timed_digests.append((observed_time, compute_payload_digest(obs)))
            if obs.source_ip is None:
                missing = True
            else:
                observed.add(_ip(obs.source_ip))
            if obs.target_ip is not None:
                destinations.add(_ip(obs.target_ip))
            sensors.add(_label(obs.sensor_id))
            for key, value in (*obs.telemetry.items(), *extra.items()):
                if not isinstance(key, str) or value is None:
                    continue
                key = key.lower().replace("-", "_")
                if key in _CLAIM_FIELDS:
                    reasons.add(AttributionReason.UNTRUSTED_CLAIMS_IGNORED)
                if key in _CLAIMED_SOURCE_FIELDS:
                    try:
                        claimed.add(_ip(value))
                    except ValueError:
                        pass
            if obs.claimed_authentic is not None or obs.claimed_independent is not None:
                reasons.add(AttributionReason.UNTRUSTED_CLAIMS_IGNORED)
        bundle_digest = hashlib.sha256("".join(sorted(digest for _, digest in timed_digests)).encode("ascii")).hexdigest()
    except _InputLimitExceeded:
        return finish(AttributionTier.UNATTRIBUTABLE, AttributionReason.INPUT_LIMIT_EXCEEDED)
    except (TypeError, ValueError, OverflowError, RecursionError, RuntimeError):
        return finish(AttributionTier.UNATTRIBUTABLE, AttributionReason.MALFORMED_INPUT)

    if reliability not in (ReliabilityTier.HIGH, ReliabilityTier.MODERATE):
        if len(observed) > 1:
            reasons.add(AttributionReason.SOURCE_MISMATCH)
        return finish(AttributionTier.UNATTRIBUTABLE, AttributionReason.E1_INSUFFICIENT)
    if missing:
        return finish(AttributionTier.UNATTRIBUTABLE, AttributionReason.MISSING_OBSERVED_SOURCE)
    if len(observed) != 1:
        return finish(AttributionTier.AMBIGUOUS, AttributionReason.SOURCE_MISMATCH)
    earliest = min(stamp for stamp, _ in timed_digests)
    if any(stamp > now for stamp, _ in timed_digests):
        return finish(AttributionTier.UNATTRIBUTABLE, AttributionReason.FUTURE_OBSERVATION)
    if validation_context is None:
        return finish(AttributionTier.UNATTRIBUTABLE, AttributionReason.NO_VALIDATION_CONTEXT)
    if not all(result.eligible_for_corroboration for result in e1.observation_assessments):
        return finish(AttributionTier.UNATTRIBUTABLE, AttributionReason.E1_OBSERVATION_INELIGIBLE)

    source = next(iter(observed))
    association, finding, ambiguous = _association(associations.get(source, set()), earliest, now)
    if association is None:
        tier = AttributionTier.AMBIGUOUS if ambiguous else AttributionTier.UNATTRIBUTABLE
        return finish(tier, finding)

    if association.role == AddressRole.REVERSE_PROXY:
        clients: set[str] = set()
        for stamp, digest in set(timed_digests):
            relevant = [record for record in resolutions.get((source, digest), ())
                        if record.valid_from <= now and stamp < record.valid_until]
            clients.update(record.client_ip for record in relevant)
            if not any(record.valid_from <= stamp and now < record.valid_until for record in relevant):
                reasons.add(AttributionReason.PROXY_UNRESOLVED)
        if len(clients) > 1:
            return finish(AttributionTier.AMBIGUOUS, AttributionReason.PROXY_CONFLICT)
        if AttributionReason.PROXY_UNRESOLVED in reasons:
            return finish(AttributionTier.AMBIGUOUS, AttributionReason.PROXY_UNRESOLVED)
        reasons.add(AttributionReason.PROXY_RESOLVED)
        source = next(iter(clients))
        association, finding, ambiguous = _association(associations.get(source, set()), earliest, now)
        if association is None:
            tier = AttributionTier.AMBIGUOUS if ambiguous else AttributionTier.UNATTRIBUTABLE
            return finish(tier, finding)
        if association.role == AddressRole.REVERSE_PROXY:
            return finish(AttributionTier.AMBIGUOUS, AttributionReason.PROXY_UNRESOLVED)

    if association.role == AddressRole.NAT:
        return finish(AttributionTier.AMBIGUOUS, AttributionReason.NAT_ADDRESS)
    if association.role == AddressRole.SHARED:
        return finish(AttributionTier.AMBIGUOUS, AttributionReason.SHARED_ADDRESS)
    if target != source:
        return finish(AttributionTier.UNATTRIBUTABLE, AttributionReason.TARGET_MISMATCH)
    distinct_digests = {digest for _, digest in timed_digests}
    if len(distinct_digests) > 1 and distinct_digests != activity:
        return finish(AttributionTier.AMBIGUOUS, AttributionReason.ACTIVITY_BINDING_REQUIRED)
    tier = AttributionTier.CONFIRMED if reliability == ReliabilityTier.HIGH else AttributionTier.PROBABLE
    return finish(tier, AttributionReason.IDENTITY_BOUND, source, association.asset_id)
