"""Deterministic, offline proportionality assessment. No execution interface."""

from __future__ import annotations

import hashlib
import ipaddress
import json
from dataclasses import asdict, dataclass, fields, replace
from datetime import datetime, timedelta, timezone
from enum import StrEnum
from typing import Any
from zoneinfo import ZoneInfo

from .evidence_reliability import (
    EvidenceObservation, EvidenceReliabilityAssessment, ReliabilityTier,
    TrustedSensorRecord, TrustedValidationContext, _BENIGN_VERDICTS,
)
from .source_attribution import (
    AssetAssociation, AttributionTier, AttributionValidationContext, ProxyResolution, SourceAttributionAssessment,
    _association, _context_indexes, _digest, _ip, _snapshot_value, evaluate_source_attribution,
)


class ActionKind(StrEnum):
    LOG_MONITOR = "LOG_MONITOR"
    BLOCK_IP = "BLOCK_IP"
    APP_REJECT = "APP_REJECT"
    AUTH_THROTTLE = "AUTH_THROTTLE"


class ProportionalityDecision(StrEnum):
    PROPORTIONATE = "PROPORTIONATE"
    MODIFICATION_REQUIRED = "MODIFICATION_REQUIRED"
    DEFER = "DEFER"
    DISPROPORTIONATE = "DISPROPORTIONATE"


class Criticality(StrEnum):
    ORDINARY = "ORDINARY"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ReviewedIntent(StrEnum):
    MALICIOUS = "MALICIOUS"
    BENIGN = "BENIGN"
    AUTHORIZED_TEST = "AUTHORIZED_TEST"
    UNKNOWN = "UNKNOWN"


class Finding(StrEnum):
    INVALID_INPUT = "INVALID_INPUT"
    UNSUPPORTED_ACTION = "UNSUPPORTED_ACTION"
    UPSTREAM_ASSESSMENT_REJECTED = "UPSTREAM_ASSESSMENT_REJECTED"
    INVALID_POLICY_CONTEXT = "INVALID_POLICY_CONTEXT"
    POLICY_MISSING = "POLICY_MISSING"
    POLICY_EXPIRED_OR_FUTURE = "POLICY_EXPIRED_OR_FUTURE"
    ACTION_NOT_ALLOWED = "ACTION_NOT_ALLOWED"
    CAPABILITY_UNVERIFIED = "CAPABILITY_UNVERIFIED"
    CAPABILITY_UNAVAILABLE = "CAPABILITY_UNAVAILABLE"
    CAPABILITY_SCOPE_MISMATCH = "CAPABILITY_SCOPE_MISMATCH"
    CAPABILITY_CONFLICT = "CAPABILITY_CONFLICT"
    EXCESSIVE_SCOPE = "EXCESSIVE_SCOPE"
    INVALID_ACTION_PARAMETERS = "INVALID_ACTION_PARAMETERS"
    INDEFINITE_DURATION = "INDEFINITE_DURATION"
    INVALID_DURATION = "INVALID_DURATION"
    EXCESSIVE_DURATION = "EXCESSIVE_DURATION"
    POLICY_HORIZON_INSUFFICIENT = "POLICY_HORIZON_INSUFFICIENT"
    PROTECTED_TARGET = "PROTECTED_TARGET"
    PROTECTION_UNKNOWN = "PROTECTION_UNKNOWN"
    CRITICALITY_UNKNOWN = "CRITICALITY_UNKNOWN"
    HIGH_CRITICALITY_TARGET = "HIGH_CRITICALITY_TARGET"
    SHARED_TARGET = "SHARED_TARGET"
    SHARING_UNKNOWN = "SHARING_UNKNOWN"
    DEPENDENCIES_UNKNOWN = "DEPENDENCIES_UNKNOWN"
    COLLATERAL_IMPACT = "COLLATERAL_IMPACT"
    ROLLBACK_UNVERIFIED = "ROLLBACK_UNVERIFIED"
    RECOVERY_UNAVAILABLE = "RECOVERY_UNAVAILABLE"
    EVIDENCE_INSUFFICIENT = "EVIDENCE_INSUFFICIENT"
    ATTRIBUTION_INSUFFICIENT = "ATTRIBUTION_INSUFFICIENT"
    IDENTITY_HORIZON_UNVERIFIED = "IDENTITY_HORIZON_UNVERIFIED"
    INVENTORY_IDENTITY_MISMATCH = "INVENTORY_IDENTITY_MISMATCH"
    THREAT_REVIEW_MISSING_OR_STALE = "THREAT_REVIEW_MISSING_OR_STALE"
    THREAT_REVIEW_CONFLICT = "THREAT_REVIEW_CONFLICT"
    THREAT_REVIEW_WITHDRAWN = "THREAT_REVIEW_WITHDRAWN"
    MALICIOUS_INTENT_UNVERIFIED = "MALICIOUS_INTENT_UNVERIFIED"
    NON_MALICIOUS_ACTIVITY = "NON_MALICIOUS_ACTIVITY"
    THREAT_ACTION_MISMATCH = "THREAT_ACTION_MISMATCH"
    NECESSITY_UNVERIFIED = "NECESSITY_UNVERIFIED"
    PREREQUISITES_SATISFIED = "PREREQUISITES_SATISFIED"


@dataclass(frozen=True)
class ProposedAction:
    kind: ActionKind
    targets: tuple[str, ...]
    duration_seconds: int | None = None
    service: str | None = None
    rate_per_minute: int | None = None
    enforcement_point: str | None = None


@dataclass(frozen=True)
class ActionRule:
    kind: ActionKind
    available: bool | None
    allowed_threats: tuple[str, ...] = ()
    max_duration_seconds: int | None = None
    service: str | None = None
    minimum_rate_per_minute: int | None = None
    expiry_verified: bool | None = None
    rollback_verified: bool | None = None
    recovery_verified: bool | None = None


@dataclass(frozen=True)
class Dependency:
    """Dependency with action-specific impact, or unknown impact when omitted."""

    label: str
    category: str
    affected_actions: tuple[ActionKind, ...] | None


@dataclass(frozen=True)
class TargetInventory:
    ip: str
    asset_id: str
    criticality: Criticality | None = None
    protected: bool | None = None
    shared: bool | None = None
    dependencies: tuple[Dependency, ...] | None = None


@dataclass(frozen=True)
class ThreatReview:
    """Independently vetted present activity, scoped to one bundle and target."""

    bundle_sha256: str
    target: str
    threat: str
    intent: ReviewedIntent
    necessary_actions: tuple[ActionKind, ...]
    valid_from: datetime
    valid_until: datetime
    service: str | None = None
    proposal_sha256: str | None = None
    revoked_at: datetime | None = None
    superseded_at: datetime | None = None


@dataclass(frozen=True)
class EnforcementCapability:
    """Independent attestation of the exact proposal's enforcement semantics."""

    proposal_sha256: str
    enforcement_point: str
    enforced_scope: str
    valid_from: datetime
    valid_until: datetime
    available: bool | None
    expiry_verified: bool | None
    rollback_verified: bool | None
    recovery_verified: bool | None


@dataclass(frozen=True)
class ProportionalityPolicy:
    policy_id: str
    valid_from: datetime
    valid_until: datetime
    rules: tuple[ActionRule, ...] = ()
    inventory: tuple[TargetInventory, ...] = ()
    reviews: tuple[ThreatReview, ...] = ()
    capabilities: tuple[EnforcementCapability, ...] = ()


@dataclass(frozen=True)
class ProportionalityAssessment:
    assessment_sha256: str
    evaluated_at: str | None
    evidence_input_sha256: str | None
    evidence_bundle_sha256: str | None
    policy_sha256: str | None
    upstream_context_sha256: str | None
    proposed_action: ProposedAction | None
    e1_reliability: ReliabilityTier | None
    e2_attribution: AttributionTier | None
    protection_status: str
    asset_criticality: Criticality | None
    reviewed_threat: str | None
    reviewed_intent: ReviewedIntent | None
    scope_status: str
    duration_status: str
    dependency_findings: tuple[Dependency, ...]
    affected_dependencies: tuple[str, ...]
    reversibility_status: str
    policy_status: str
    decision: ProportionalityDecision
    reason_codes: tuple[Finding, ...]
    missing_information: tuple[Finding, ...]
    suggested_alternatives: tuple[ProposedAction, ...]
    follow_up: tuple[str, ...]
    explanation: str
    action_authorized: bool = False
    action_executed: bool = False
    alternatives_require_reassessment: bool = True

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


_SERVICE_ACTIONS = (ActionKind.APP_REJECT, ActionKind.AUTH_THROTTLE)
_DEPENDENCY_CATEGORIES = frozenset({"LEGITIMATE_USERS", "ENTERPRISE_SERVICE", "AUTHENTICATION", "MANAGEMENT",
                                   "GATEWAY", "SOC_MONITORING", "SHARED_APPLICATION", "DEPENDENT_ASSET"})
_MAX_DURATION = 86_400
_MAX_RECORDS = 512
_MAX_TARGETS = 32


def _hash(value: Any) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                         allow_nan=False, default=_iso).encode("ascii")
    return hashlib.sha256(encoded).hexdigest()


def _utc(value: datetime) -> datetime:
    if type(value) is not datetime or type(value.tzinfo) not in (timezone, ZoneInfo):
        raise ValueError("a timezone-aware evaluation time is required")
    return value.astimezone(timezone.utc)


def _iso(value: datetime) -> str:
    return _utc(value).isoformat()


def _text(value: object) -> str:
    if type(value) is not str or not 0 < len(value) <= 256 or not value.strip():
        raise ValueError("invalid policy text")
    return value.strip()


def _records(value: tuple, limit: int = _MAX_RECORDS) -> tuple:
    if type(value) is not tuple or len(value) > limit:
        raise ValueError("invalid record collection")
    return value


def _positive(value: object, limit: int = _MAX_DURATION) -> bool:
    return type(value) is int and 0 < value <= limit


def _window(start: datetime, end: datetime) -> tuple[datetime, datetime]:
    start, end = _utc(start), _utc(end)
    if start >= end:
        raise ValueError("invalid policy validity window")
    return start, end


def _actions(values: tuple[ActionKind, ...]) -> tuple[ActionKind, ...]:
    if any(type(action) is not ActionKind for action in _records(values, len(ActionKind))):
        raise ValueError("invalid action entry")
    return tuple(sorted(set(values)))


def _validate_policy(policy: ProportionalityPolicy) -> ProportionalityPolicy:
    if type(policy) is not ProportionalityPolicy:
        raise ValueError("invalid trusted policy type")
    start, end = _window(policy.valid_from, policy.valid_until)
    rules = {}
    record_count = (len(_records(policy.rules)) + len(_records(policy.inventory))
                    + len(_records(policy.reviews)) + len(_records(policy.capabilities)))
    if record_count > _MAX_RECORDS:
        raise ValueError("too many policy records")
    for rule in _records(policy.rules):
        if type(rule) is not ActionRule or type(rule.kind) is not ActionKind:
            raise ValueError("invalid action rule")
        flags = (rule.available, rule.expiry_verified, rule.rollback_verified, rule.recovery_verified)
        if any(flag is not None and type(flag) is not bool for flag in flags):
            raise ValueError("invalid capability flag")
        service = _text(rule.service) if rule.service is not None else None
        record_count += len(_records(rule.allowed_threats))
        if record_count > _MAX_RECORDS:
            raise ValueError("too many threat rules")
        threats = tuple(sorted({_text(item) for item in _records(rule.allowed_threats)}))
        if (rule.kind in _SERVICE_ACTIONS) != (service is not None):
            raise ValueError("invalid service scope")
        if rule.max_duration_seconds is not None and (
            rule.kind is ActionKind.LOG_MONITOR or not _positive(rule.max_duration_seconds)
        ):
            raise ValueError("invalid duration cap")
        if rule.minimum_rate_per_minute is not None and (
            rule.kind is not ActionKind.AUTH_THROTTLE or not _positive(rule.minimum_rate_per_minute, 1_000_000)
        ):
            raise ValueError("invalid throttle floor")
        key = (rule.kind, service)
        normalized = replace(rule, service=service, allowed_threats=threats)
        if rules.setdefault(key, normalized) != normalized:
            raise ValueError("conflicting action rules")

    inventory = {}
    for asset in _records(policy.inventory):
        if type(asset) is not TargetInventory or (asset.criticality is not None and type(asset.criticality) is not Criticality):
            raise ValueError("invalid inventory entry")
        if any(flag is not None and type(flag) is not bool for flag in (asset.protected, asset.shared)):
            raise ValueError("invalid inventory flag")
        deps = None
        if asset.dependencies is not None:
            record_count += len(_records(asset.dependencies))
            if record_count > _MAX_RECORDS:
                raise ValueError("too many dependencies")
            by_label = {}
            for dep in asset.dependencies:
                if type(dep) is not Dependency or _text(dep.category) not in _DEPENDENCY_CATEGORIES:
                    raise ValueError("invalid dependency")
                label = _text(dep.label)
                normalized = Dependency(label, dep.category.strip(),
                                        None if dep.affected_actions is None else _actions(dep.affected_actions))
                if by_label.setdefault(label, normalized) != normalized:
                    raise ValueError("conflicting dependencies")
            deps = tuple(by_label[label] for label in sorted(by_label))
        ip = _ip(_text(asset.ip))
        normalized = replace(asset, ip=ip, asset_id=_text(asset.asset_id), dependencies=deps)
        if inventory.setdefault(ip, normalized) != normalized:
            raise ValueError("conflicting inventory entries")

    reviews = set()
    for review in _records(policy.reviews):
        if type(review) is not ThreatReview or type(review.intent) is not ReviewedIntent:
            raise ValueError("invalid threat review")
        digest = _digest(review.bundle_sha256)
        first, last = _window(review.valid_from, review.valid_until)
        reviews.add(replace(review, bundle_sha256=digest, target=_ip(_text(review.target)),
                            threat=_text(review.threat), necessary_actions=_actions(review.necessary_actions),
                            valid_from=first, valid_until=last,
                            service=_text(review.service) if review.service is not None else None,
                            proposal_sha256=_digest(review.proposal_sha256) if review.proposal_sha256 is not None else None,
                            revoked_at=_utc(review.revoked_at) if review.revoked_at is not None else None,
                            superseded_at=_utc(review.superseded_at) if review.superseded_at is not None else None))
    capabilities = set()
    for entry in _records(policy.capabilities):
        if type(entry) is not EnforcementCapability:
            raise ValueError("invalid enforcement capability")
        flags = (entry.available, entry.expiry_verified, entry.rollback_verified, entry.recovery_verified)
        if any(flag is not None and type(flag) is not bool for flag in flags):
            raise ValueError("invalid capability flag")
        first, last = _window(entry.valid_from, entry.valid_until)
        capabilities.add(replace(entry, proposal_sha256=_digest(entry.proposal_sha256),
                                 enforcement_point=_text(entry.enforcement_point), enforced_scope=_text(entry.enforced_scope),
                                 valid_from=first, valid_until=last))
    return ProportionalityPolicy(_text(policy.policy_id), start, end,
                                tuple(rules[key] for key in sorted(rules)),
                                tuple(inventory[key] for key in sorted(inventory)),
                                tuple(sorted(reviews, key=lambda item: _hash(asdict(item)))),
                                tuple(sorted(capabilities, key=lambda item: _hash(asdict(item)))))


def _scope(value: str) -> str:
    value = _text(value)
    if "/" not in value:
        return _ip(value)
    if "%" in value:
        raise ValueError("scoped network literal")
    network = ipaddress.ip_network(value, strict=True)
    if network.num_addresses == 1:
        return _ip(str(network.network_address))
    if network.version == 6 and network.prefixlen >= 96 and network.network_address.ipv4_mapped is not None:
        return str(ipaddress.ip_network((network.network_address.ipv4_mapped, network.prefixlen - 96)))
    return str(network)


def _normalize_proposal(proposal: ProposedAction) -> ProposedAction:
    if type(proposal) is not ProposedAction or type(proposal.kind) is not ActionKind:
        raise ValueError("invalid proposal")
    return replace(proposal, targets=tuple(sorted({_scope(item) for item in _records(proposal.targets, _MAX_TARGETS)})),
                   service=_text(proposal.service) if proposal.service is not None else None,
                   enforcement_point=_text(proposal.enforcement_point) if proposal.enforcement_point is not None else None)


def action_proposal_digest(proposal: ProposedAction) -> str:
    """Canonical binding for trusted review and capability producers."""
    normalized = _normalize_proposal(proposal)
    if any(value is not None and (type(value) is not int or value.bit_length() > 63)
           for value in (normalized.duration_seconds, normalized.rate_per_minute)):
        raise ValueError("invalid numeric representation")
    return _hash(asdict(normalized))


def _contains(scope: str, address: str) -> bool:
    if "/" not in scope:
        return scope == address
    network, ip = ipaddress.ip_network(scope), ipaddress.ip_address(address)
    if network.version == 6 and ip.version == 4:
        ip = ipaddress.IPv6Address(f"::ffff:{ip}")
    return ip in network


def _evidence_snapshot(observations: object) -> tuple[list, str]:
    items = observations if type(observations) in (tuple, list) else (observations,)
    if len(items) > 256:
        raise ValueError("too many observations")
    budget = [1_048_576]
    evidence, digests = [], []
    for item in tuple(items):
        if type(item) is EvidenceObservation:
            plain = _snapshot_value({field.name: getattr(item, field.name) for field in fields(item)}, budget)
            evidence.append(EvidenceObservation(**plain))
        elif type(item) is dict:
            plain = _snapshot_value(item, budget)
            evidence.append(plain)
        else:
            raise ValueError("invalid observation type")
        digests.append(_hash([type(item).__name__, plain]))
    return evidence, _hash(sorted(digests))


def _registry_snapshot(context: TrustedValidationContext | None) -> TrustedValidationContext | None:
    if context is None:
        return None
    if (type(context) is not TrustedValidationContext or type(context.trusted_sensors) is not dict
            or len(context.trusted_sensors) > _MAX_RECORDS):
        raise ValueError("invalid sensor registry")
    copied = context.trusted_sensors.copy()
    for key, record in copied.items():
        _text(key)
        if type(record) is not TrustedSensorRecord:
            raise ValueError("invalid sensor record")
        for name in ("sensor_id", "trust_domain", "sensor_type", "shared_secret", "expected_host", "expected_collector_id"):
            value = getattr(record, name)
            if value is not None:
                _text(value)
    return replace(context, trusted_sensors=copied)


def _context_fingerprint(registry: TrustedValidationContext | None, attribution: AttributionValidationContext | None) -> str:
    public_registry = None
    if registry is not None:
        public_registry = {field.name: getattr(registry, field.name) for field in fields(registry)
                           if field.name != "trusted_sensors"}
        public_registry["trusted_sensors"] = {
            key: {field.name: getattr(sensor, field.name) for field in fields(sensor) if field.name != "shared_secret"}
            for key, sensor in registry.trusted_sensors.items()
        }
    return _hash({"evidence_context": public_registry, "attribution_context": asdict(attribution) if attribution else None})


def _capability_flags(record: EnforcementCapability) -> tuple[bool | None, ...]:
    return record.available, record.expiry_verified, record.rollback_verified, record.recovery_verified


def _check_capability(policy: ProportionalityPolicy, proposal: ProposedAction, digest: str,
                      now: datetime, end: datetime, hard: set[Finding], missing: set[Finding]) -> bool:
    scope = "SOURCE_IP_AND_SERVICE" if proposal.kind in _SERVICE_ACTIONS else "SOURCE_IP"
    relevant = [item for item in policy.capabilities if item.proposal_sha256 == digest
                and item.enforcement_point == proposal.enforcement_point
                and item.valid_from <= end and now < item.valid_until]
    if any(item.enforced_scope != scope for item in relevant):
        hard.add(Finding.CAPABILITY_SCOPE_MISMATCH)
    if len({_capability_flags(item) for item in relevant}) > 1:
        hard.add(Finding.CAPABILITY_CONFLICT)
    if any(item.available is False for item in relevant):
        hard.add(Finding.CAPABILITY_UNAVAILABLE)
    if any(False in _capability_flags(item)[1:] for item in relevant):
        hard.add(Finding.RECOVERY_UNAVAILABLE)
    verified = any(item.enforced_scope == scope and item.valid_from <= now < item.valid_until
                   and end <= item.valid_until and all(flag is True for flag in _capability_flags(item))
                   for item in relevant)
    if not verified:
        missing.add(Finding.CAPABILITY_UNVERIFIED)
    return verified


def evaluate_action_proportionality(
    observations: object,
    proposal: ProposedAction,
    *,
    reference_time: datetime,
    policy: ProportionalityPolicy | None = None,
    evidence_context: TrustedValidationContext | None = None,
    attribution_context: AttributionValidationContext | None = None,
    upstream_assessment: object = None,
) -> ProportionalityAssessment:
    """Evaluate a proposal against a fresh upstream recomputation and trusted policy."""
    hard: set[Finding] = set()
    missing: set[Finding] = set()
    changes: set[Finding] = set()
    evaluated_at = evidence_digest = policy_digest = context_digest = None
    normalized = upstream = None
    protection, scope_result, duration_result, recovery, policy_status = ("UNKNOWN",) * 5
    criticality = reviewed_threat = reviewed_intent = None
    dependencies = ()
    affected = ()
    alternatives: tuple[ProposedAction, ...] = ()

    def finish() -> ProportionalityAssessment:
        if hard:
            decision, explanation = ProportionalityDecision.DISPROPORTIONATE, "A mandatory safety or compatibility rule failed."
        elif missing:
            decision, explanation = ProportionalityDecision.DEFER, "Required prerequisites are missing or unverified."
        elif changes:
            decision = ProportionalityDecision.MODIFICATION_REQUIRED if alternatives else ProportionalityDecision.DISPROPORTIONATE
            explanation = "The duration exceeds policy bounds."
        else:
            decision, explanation = ProportionalityDecision.PROPORTIONATE, "The recorded proportionality prerequisites are satisfied."
        reasons = tuple(sorted(hard | missing | changes)) or (Finding.PREREQUISITES_SATISFIED,)
        follow_up = ("ANALYST_REVIEW",) if hard or missing else ()
        if missing & {Finding.EVIDENCE_INSUFFICIENT, Finding.ATTRIBUTION_INSUFFICIENT}:
            follow_up += ("COLLECT_ADDITIONAL_EVIDENCE",)
        result = ProportionalityAssessment(
            "", evaluated_at, evidence_digest, upstream.evidence_bundle_sha256 if upstream else None,
            policy_digest, context_digest, normalized, upstream.e1_reliability if upstream else None, upstream.tier if upstream else None,
            protection, criticality, reviewed_threat, reviewed_intent, scope_result, duration_result,
            dependencies, affected, recovery, policy_status,
            decision, reasons, tuple(sorted(missing)), alternatives, follow_up,
            f"{explanation} No action has been authorized or executed.",
        )
        return replace(result, assessment_sha256=_hash(result.to_dict()))

    try:
        now = _utc(reference_time)
        evaluated_at = now.isoformat()
        if type(proposal) is not ProposedAction:
            raise ValueError("invalid proposal")
        if type(proposal.kind) is not ActionKind:
            hard.add(Finding.UNSUPPORTED_ACTION)
            return finish()
        for number, reason in ((proposal.duration_seconds, Finding.INVALID_DURATION),
                               (proposal.rate_per_minute, Finding.INVALID_ACTION_PARAMETERS)):
            if number is not None and (type(number) is not int or number.bit_length() > 63):
                hard.add(reason)
        if hard:
            return finish()
        normalized = _normalize_proposal(proposal)
        targets, service = normalized.targets, normalized.service
        proposal_digest = _hash(asdict(normalized))
    except (TypeError, ValueError, OverflowError):
        hard.add(Finding.INVALID_INPUT)
        return finish()

    kind = normalized.kind
    disruptive = kind is not ActionKind.LOG_MONITOR
    single = len(targets) == 1 and "/" not in targets[0]
    scope_result = "SINGLE_IP" if single else "UNSUPPORTED_SCOPE"
    if not single:
        hard.add(Finding.EXCESSIVE_SCOPE)
    if ((kind in _SERVICE_ACTIONS) != (service is not None)
            or (kind is ActionKind.AUTH_THROTTLE and not _positive(normalized.rate_per_minute, 1_000_000))
            or (kind is not ActionKind.AUTH_THROTTLE and normalized.rate_per_minute is not None)
            or (not disruptive and (normalized.duration_seconds is not None or normalized.enforcement_point is not None))):
        hard.add(Finding.INVALID_ACTION_PARAMETERS)
    if disruptive:
        if normalized.enforcement_point is None:
            missing.add(Finding.CAPABILITY_UNVERIFIED)
        if normalized.duration_seconds is None:
            hard.add(Finding.INDEFINITE_DURATION)
            duration_result = "INDEFINITE"
        elif not _positive(normalized.duration_seconds, 2**63 - 1):
            hard.add(Finding.INVALID_DURATION)
            duration_result = "INVALID"
        else:
            duration_result = "BOUNDED_UNVERIFIED"
    else:
        duration_result = recovery = "NOT_APPLICABLE"

    if upstream_assessment is not None or any(
        type(value) is assessment_type
        for value in (observations, evidence_context, attribution_context)
        for assessment_type in (EvidenceReliabilityAssessment, SourceAttributionAssessment)
    ):
        hard.add(Finding.UPSTREAM_ASSESSMENT_REJECTED)

    if policy is None:
        missing.add(Finding.POLICY_MISSING)
    else:
        try:
            policy = _validate_policy(policy)
            policy_digest = _hash(asdict(policy))
        except (TypeError, ValueError, OverflowError):
            hard.add(Finding.INVALID_POLICY_CONTEXT)
            return finish()

    current_policy = policy is not None and policy.valid_from <= now < policy.valid_until
    if policy is not None and not current_policy:
        missing.add(Finding.POLICY_EXPIRED_OR_FUTURE)
        policy_status = "OUTSIDE_VALIDITY"
    if current_policy:
        assets = {asset.ip: asset for asset in policy.inventory}
        rules = {(rule.kind, rule.service): rule for rule in policy.rules}
        rule = rules.get((kind, service))
        if rule is None:
            hard.add(Finding.ACTION_NOT_ALLOWED)
            policy_status = "DENIED"
        else:
            policy_status = "RULE_MATCHED"
            if rule.available is None:
                missing.add(Finding.CAPABILITY_UNVERIFIED)
            elif not rule.available:
                hard.add(Finding.CAPABILITY_UNAVAILABLE)
            if disruptive:
                if rule.max_duration_seconds is None:
                    missing.add(Finding.POLICY_MISSING)
                elif duration_result == "BOUNDED_UNVERIFIED":
                    if normalized.duration_seconds > rule.max_duration_seconds:
                        changes.add(Finding.EXCESSIVE_DURATION)
                        duration_result = "EXCEEDS_POLICY"
                    else:
                        duration_result = "WITHIN_POLICY"
                flags = (rule.expiry_verified, rule.rollback_verified, rule.recovery_verified)
                if False in flags:
                    hard.add(Finding.RECOVERY_UNAVAILABLE)
                    recovery = "UNAVAILABLE"
                elif None in flags:
                    missing.add(Finding.ROLLBACK_UNVERIFIED)
                if kind is ActionKind.AUTH_THROTTLE:
                    if rule.minimum_rate_per_minute is None:
                        missing.add(Finding.POLICY_MISSING)
                    elif _positive(normalized.rate_per_minute, 1_000_000) and normalized.rate_per_minute < rule.minimum_rate_per_minute:
                        hard.add(Finding.INVALID_ACTION_PARAMETERS)
        if any(asset.protected is True and any(_contains(target, asset.ip) for target in targets)
               for asset in assets.values()):
            protection = "PROTECTED"
            if disruptive:
                hard.add(Finding.PROTECTED_TARGET)
        asset = assets.get(targets[0]) if single else None
        if asset is not None:
            criticality = asset.criticality
            dependencies = asset.dependencies or ()
            affected = tuple(item.label for item in dependencies if item.affected_actions is not None and kind in item.affected_actions)
            if protection != "PROTECTED" and asset.protected is False:
                protection = "EXPLICITLY_UNPROTECTED"
        if disruptive and single:
            if protection == "UNKNOWN":
                missing.add(Finding.PROTECTION_UNKNOWN)
            if criticality is None:
                missing.add(Finding.CRITICALITY_UNKNOWN)
            elif criticality is not Criticality.ORDINARY:
                hard.add(Finding.HIGH_CRITICALITY_TARGET)
            if asset is None or asset.shared is None:
                missing.add(Finding.SHARING_UNKNOWN)
            elif asset.shared:
                hard.add(Finding.SHARED_TARGET)
            if asset is None or asset.dependencies is None or any(item.affected_actions is None for item in dependencies):
                missing.add(Finding.DEPENDENCIES_UNKNOWN)
            if affected:
                hard.add(Finding.COLLATERAL_IMPACT)

    upstream_associations = {}
    snapshot = []
    try:
        if attribution_context is not None and Finding.UPSTREAM_ASSESSMENT_REJECTED not in hard:
            if type(attribution_context) is not AttributionValidationContext:
                raise ValueError("invalid attribution context")
            for collection, record_type in ((attribution_context.associations, AssetAssociation),
                                            (attribution_context.proxy_resolutions, ProxyResolution)):
                for record in _records(collection, 4096):
                    if type(record) is not record_type:
                        raise ValueError("invalid attribution record")
                    _window(record.valid_from, record.valid_until)
            upstream_associations, resolutions, upstream_protection = _context_indexes(attribution_context)
            attribution_context = AttributionValidationContext(
                associations=tuple(sorted((record for group in upstream_associations.values() for record in group),
                                          key=lambda item: _hash(asdict(item)))),
                proxy_resolutions=tuple(sorted((record for group in resolutions.values() for record in group),
                                               key=lambda item: _hash(asdict(item)))),
                protected_targets=None if attribution_context.protected_targets is None else tuple(sorted(upstream_protection.items())),
                activity_digests=tuple(sorted({_digest(digest) for digest in attribution_context.activity_digests})),
            )
            if any(_contains(target, ip) for target in targets for ip in upstream_protection):
                protection = "PROTECTED"
                missing.discard(Finding.PROTECTION_UNKNOWN)
                if disruptive:
                    hard.add(Finding.PROTECTED_TARGET)
        if Finding.UPSTREAM_ASSESSMENT_REJECTED not in hard:
            if not any(type(observations) is kind for kind in (dict, list, tuple, EvidenceObservation)):
                raise ValueError("invalid evidence input type")
            snapshot, evidence_digest = _evidence_snapshot(observations)
            registry = _registry_snapshot(evidence_context)
            context_digest = _context_fingerprint(registry, attribution_context)
            if single:
                upstream = evaluate_source_attribution(snapshot, targets[0], reference_time=now,
                                                        evidence_context=registry,
                                                        validation_context=attribution_context)
    except (TypeError, ValueError, OverflowError, RuntimeError):
        hard.add(Finding.INVALID_INPUT)

    if disruptive and single:
        requested_end = now
        if duration_result in ("WITHIN_POLICY", "EXCEEDS_POLICY", "BOUNDED_UNVERIFIED"):
            try:
                requested_end = now + timedelta(seconds=normalized.duration_seconds)
            except OverflowError:
                hard.add(Finding.INVALID_DURATION)
        if current_policy and normalized.enforcement_point is not None and requested_end > now:
            capability_ok = _check_capability(policy, normalized, proposal_digest, now, requested_end, hard, missing)
            if capability_ok and Finding.ROLLBACK_UNVERIFIED not in missing and recovery != "UNAVAILABLE":
                recovery = "CAPABILITY_VERIFIED_ONLY"
        if upstream is None or upstream.e1_reliability is not ReliabilityTier.HIGH:
            missing.add(Finding.EVIDENCE_INSUFFICIENT)
        if upstream is None or upstream.tier is not AttributionTier.CONFIRMED:
            missing.add(Finding.ATTRIBUTION_INSUFFICIENT)
        if current_policy and upstream is not None:
            if upstream.tier is AttributionTier.CONFIRMED and asset is not None and asset.asset_id != upstream.asset_id:
                hard.add(Finding.INVENTORY_IDENTITY_MISMATCH)
            signed = [item if type(item) is EvidenceObservation else EvidenceObservation.from_mapping(item)
                      for item in snapshot] if upstream.tier is AttributionTier.CONFIRMED else []
            if any(item.verdict.strip().upper() in _BENIGN_VERDICTS or item.telemetry.get("authorized_test") is True
                   for item in signed):
                hard.add(Finding.NON_MALICIOUS_ACTIVITY)
            relevant_reviews = [review for review in policy.reviews if review.target == targets[0]
                                and review.bundle_sha256 == upstream.evidence_bundle_sha256
                                and review.proposal_sha256 == proposal_digest]
            if any(stamp is not None and (stamp <= now or stamp < requested_end) for review in relevant_reviews
                   for stamp in (review.revoked_at, review.superseded_at)):
                hard.add(Finding.THREAT_REVIEW_WITHDRAWN)
            active_reviews = [review for review in relevant_reviews if review.valid_from <= now < review.valid_until]
            outcomes = {(review.threat, review.intent, review.necessary_actions, review.service) for review in active_reviews}
            if not outcomes:
                missing.add(Finding.THREAT_REVIEW_MISSING_OR_STALE)
            elif len(outcomes) > 1:
                hard.add(Finding.THREAT_REVIEW_CONFLICT)
            else:
                threat, intent, necessary, reviewed_service = next(iter(outcomes))
                reviewed_threat, reviewed_intent = threat, intent
                if intent is ReviewedIntent.UNKNOWN:
                    missing.add(Finding.MALICIOUS_INTENT_UNVERIFIED)
                elif intent is not ReviewedIntent.MALICIOUS:
                    hard.add(Finding.NON_MALICIOUS_ACTIVITY)
                signatures = {item.signature.strip().upper() for item in signed}
                if ((signatures and signatures != {threat.upper()})
                        or (rule is not None and (threat not in rule.allowed_threats
                            or (kind in _SERVICE_ACTIONS and service != reviewed_service)))):
                    hard.add(Finding.THREAT_ACTION_MISMATCH)
                if kind not in necessary:
                    missing.add(Finding.NECESSITY_UNVERIFIED)
                if requested_end > now:
                    if requested_end > min(policy.valid_until, max(review.valid_until for review in active_reviews)):
                        missing.add(Finding.POLICY_HORIZON_INSUFFICIENT)
                    if any(review.valid_from < requested_end and now < review.valid_until
                           and (review.threat, review.intent, review.necessary_actions, review.service) not in outcomes
                           for review in relevant_reviews):
                        hard.add(Finding.THREAT_REVIEW_CONFLICT)
                    if upstream.tier is AttributionTier.CONFIRMED:
                        identity, _, _ = _association(upstream_associations.get(targets[0], set()), now, requested_end)
                        if identity is None or identity.asset_id != upstream.asset_id:
                            missing.add(Finding.IDENTITY_HORIZON_UNVERIFIED)

    if current_policy and disruptive and single:
        monitor = rules.get((ActionKind.LOG_MONITOR, None))
        if not hard and not missing and changes == {Finding.EXCESSIVE_DURATION}:
            alternatives = (replace(normalized, duration_seconds=rule.max_duration_seconds),)
        elif not hard and missing and monitor is not None and monitor.available is True:
            alternatives = (ProposedAction(ActionKind.LOG_MONITOR, targets),)
    return finish()
