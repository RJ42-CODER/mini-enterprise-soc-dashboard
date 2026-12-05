"""Independent, offline evaluation of synthetic enforcement observations."""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass, field, fields, replace
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Any

from .action_proportionality import (
    ActionKind, Criticality, Dependency, Finding, ProportionalityAssessment, ProportionalityDecision,
    ProposedAction, ReviewedIntent, _contains, _hash, _normalize_proposal, _records, _text, _utc, _window,
    action_proposal_digest,
)
from .defensive_authorization import AuthorizationDecision, AuthorizationReason, AuthorizationRecord, EvaluationMode
from .evidence_reliability import ReliabilityTier
from .source_attribution import AttributionTier, _digest, _ip


class ObservationMode(StrEnum):
    SIMULATION = "SIMULATION"
    LIVE = "LIVE"


class Provenance(StrEnum):
    SYNTHETIC = "SYNTHETIC"
    LIVE_LAB = "LIVE_LAB"


class ObserverRole(StrEnum):
    INDEPENDENT = "INDEPENDENT"
    ACTUATOR = "ACTUATOR"


class ObservationPhase(StrEnum):
    BASELINE = "BASELINE"
    AFTER = "AFTER"
    EXPIRY = "EXPIRY"
    RECOVERY = "RECOVERY"


class Measurement(StrEnum):
    MITIGATION = "MITIGATION"
    AVAILABILITY = "AVAILABILITY"
    SCOPE = "SCOPE"
    ACTION_ACTIVE = "ACTION_ACTIVE"


class VerificationDecision(StrEnum):
    VERIFIED_SAFE_SUCCESS = "VERIFIED_SAFE_SUCCESS"
    VERIFIED_INEFFECTIVE = "VERIFIED_INEFFECTIVE"
    VERIFIED_HARMFUL = "VERIFIED_HARMFUL"
    PARTIALLY_VERIFIED = "PARTIALLY_VERIFIED"
    UNVERIFIED = "UNVERIFIED"


class VerificationStatus(StrEnum):
    VERIFIED = "VERIFIED"
    FAILED = "FAILED"
    PENDING = "PENDING"
    UNKNOWN = "UNKNOWN"
    NOT_APPLICABLE = "NOT_APPLICABLE"


class VerificationReason(StrEnum):
    INVALID_INPUT = "INVALID_INPUT"
    LIVE_VERIFICATION_UNSUPPORTED = "LIVE_VERIFICATION_UNSUPPORTED"
    AUTHORIZATION_INVALID = "AUTHORIZATION_INVALID"
    AUTHORIZATION_NOT_CURRENT_AT_START = "AUTHORIZATION_NOT_CURRENT_AT_START"
    OUTSIDE_CONTEXT_WINDOW = "OUTSIDE_CONTEXT_WINDOW"
    OBSERVATION_PROVENANCE_MISMATCH = "OBSERVATION_PROVENANCE_MISMATCH"
    OBSERVATION_BINDING_MISMATCH = "OBSERVATION_BINDING_MISMATCH"
    UNTRUSTED_OBSERVER = "UNTRUSTED_OBSERVER"
    INVALID_OBSERVATION_SIGNATURE = "INVALID_OBSERVATION_SIGNATURE"
    ACTUATOR_REPORT_EXCLUDED = "ACTUATOR_REPORT_EXCLUDED"
    OBSERVATION_STALE = "OBSERVATION_STALE"
    OBSERVATION_FUTURE = "OBSERVATION_FUTURE"
    OBSERVATION_OUTSIDE_PHASE = "OBSERVATION_OUTSIDE_PHASE"
    DUPLICATE_OBSERVATION = "DUPLICATE_OBSERVATION"
    CONTRADICTORY_OBSERVATIONS = "CONTRADICTORY_OBSERVATIONS"
    INSUFFICIENT_INDEPENDENT_OBSERVATIONS = "INSUFFICIENT_INDEPENDENT_OBSERVATIONS"
    BASELINE_MISSING_OR_UNSUITABLE = "BASELINE_MISSING_OR_UNSUITABLE"
    POST_OBSERVATION_MISSING = "POST_OBSERVATION_MISSING"
    MITIGATION_INEFFECTIVE = "MITIGATION_INEFFECTIVE"
    SCOPE_MISMATCH = "SCOPE_MISMATCH"
    BROADER_SCOPE = "BROADER_SCOPE"
    SERVICE_DISRUPTION = "SERVICE_DISRUPTION"
    PROTECTED_SERVICE_DISRUPTION = "PROTECTED_SERVICE_DISRUPTION"
    SERVICE_INVENTORY_UNVERIFIED = "SERVICE_INVENTORY_UNVERIFIED"
    ACTION_PERSISTED_AFTER_EXPIRY = "ACTION_PERSISTED_AFTER_EXPIRY"
    EXPIRY_UNVERIFIED = "EXPIRY_UNVERIFIED"
    RECOVERY_UNVERIFIED = "RECOVERY_UNVERIFIED"
    RECOVERY_FAILED = "RECOVERY_FAILED"
    SIMULATED_SAFE_OUTCOME = "SIMULATED_SAFE_OUTCOME"


@dataclass(frozen=True)
class AvailabilityCheck:
    service: str
    protected: bool


@dataclass(frozen=True)
class VerificationPlan:
    """Trusted scenario definition and independently supplied E4 digest anchors."""

    run_id: str
    proposal: ProposedAction
    authorization_sha256: str
    authorization_binding_sha256: str
    evidence_bundle_sha256: str
    starts_at: datetime
    availability_checks: tuple[AvailabilityCheck, ...]
    rollback_at: datetime | None = None


@dataclass(frozen=True)
class VerificationObserver:
    observer_id: str
    trust_domain: str
    source_id: str
    role: ObserverRole
    provenance: Provenance
    secret: str = field(repr=False)
    collector_id: str | None = None


@dataclass(frozen=True)
class VerificationContext:
    snapshot_id: str
    valid_from: datetime
    valid_until: datetime
    observers: tuple[VerificationObserver, ...]
    quorum: int = 2
    max_age_seconds: int = 300
    required_availability_checks: tuple[AvailabilityCheck, ...] | None = None


@dataclass(frozen=True)
class VerificationObservation:
    observation_id: str
    observer_id: str
    trust_domain: str
    source_id: str
    provenance: Provenance
    mode: ObservationMode
    binding_sha256: str
    target: str
    enforcement_point: str
    observed_at: datetime
    phase: ObservationPhase
    measurement: Measurement
    value: bool | None = None
    service: str | None = None
    observed_proposal: ProposedAction | None = None
    signature: str | None = None
    collector_id: str | None = None


@dataclass(frozen=True)
class VerificationRecord:
    decision_sha256: str
    decision: VerificationDecision
    mode: ObservationMode | None
    provenance: Provenance | None
    evaluated_at: str | None
    binding_sha256: str | None
    context_sha256: str | None
    accepted_observations_sha256: str | None
    submitted_observations_sha256: str | None
    mitigation: VerificationStatus
    availability: VerificationStatus
    scope: VerificationStatus
    expiry: VerificationStatus
    rollback: VerificationStatus
    recovery: VerificationStatus
    disrupted_services: tuple[str, ...]
    protected_services_disrupted: tuple[str, ...]
    accepted_observation_count: int
    reasons: tuple[VerificationReason, ...]
    follow_up: tuple[str, ...]
    explanation: str
    live_enforcement_verified: bool = False
    action_executed: bool = False
    rollback_executed: bool = False

    def to_dict(self) -> dict[str, Any]:
        return _plain(self)


_ENUMS = (ActionKind, Criticality, Finding, ProportionalityDecision, ReviewedIntent, AttributionTier,
          ReliabilityTier, AuthorizationDecision, AuthorizationReason, EvaluationMode, ObservationMode,
          Provenance, ObserverRole, ObservationPhase, Measurement, VerificationDecision, VerificationStatus,
          VerificationReason)
_RECORDS = (AuthorizationRecord, ProportionalityAssessment, ProposedAction, Dependency, VerificationPlan,
            AvailabilityCheck, VerificationObservation, VerificationRecord)
_MAX_OBSERVATIONS = 256
_MAX_OBSERVERS = 128


def _plain(value: Any, budget: list[int] | None = None, depth: int = 0) -> Any:
    """Convert only known dataclasses and exact scalars without copy hooks."""
    if budget is None:
        budget = [65_536]
    typ = type(value)
    budget[0] -= len(value) + 1 if typ is str else 1
    if depth > 24 or budget[0] < 0:
        raise ValueError("record is oversized")
    if value is None or typ is str or typ is bool:
        return value
    if typ is int and value.bit_length() <= 64:
        return value
    if typ is datetime:
        return _utc(value).isoformat()
    if any(typ is allowed for allowed in _ENUMS):
        return value.value
    if typ is tuple:
        if len(value) > 4096:
            raise ValueError("record tuple is oversized")
        return tuple(_plain(item, budget, depth + 1) for item in value)
    if any(typ is allowed for allowed in _RECORDS):
        return {item.name: _plain(getattr(value, item.name), budget, depth + 1) for item in fields(value)}
    raise ValueError("invalid record field")


def _proposal(proposal: ProposedAction) -> ProposedAction:
    action_proposal_digest(proposal)
    return _normalize_proposal(proposal)


def _availability_checks(values: tuple[AvailabilityCheck, ...]) -> tuple[AvailabilityCheck, ...]:
    checks = {}
    for item in _records(values, 64):
        if type(item) is not AvailabilityCheck or type(item.protected) is not bool:
            raise ValueError("invalid availability check")
        service = _text(item.service)
        if checks.setdefault(service, item.protected) is not item.protected:
            raise ValueError("conflicting availability checks")
    return tuple(AvailabilityCheck(service, checks[service]) for service in sorted(checks))


def _plan(plan: VerificationPlan) -> VerificationPlan:
    if type(plan) is not VerificationPlan:
        raise ValueError("invalid verification plan")
    proposal = _proposal(plan.proposal)
    if (proposal.kind is ActionKind.LOG_MONITOR or len(proposal.targets) != 1 or "/" in proposal.targets[0]
            or proposal.enforcement_point is None or type(proposal.duration_seconds) is not int
            or not 0 < proposal.duration_seconds <= 86_400):
        raise ValueError("plan requires one bounded disruptive action")
    checks = _availability_checks(plan.availability_checks)
    if not checks or (proposal.service is not None and proposal.service not in {item.service for item in checks}):
        raise ValueError("availability inventory is incomplete")
    start = _utc(plan.starts_at)
    rollback = _utc(plan.rollback_at) if plan.rollback_at is not None else None
    if rollback is not None and not start < rollback <= start + timedelta(seconds=proposal.duration_seconds):
        raise ValueError("rollback time is outside the action interval")
    return replace(plan, run_id=_text(plan.run_id), proposal=proposal, starts_at=start, rollback_at=rollback,
                   authorization_sha256=_digest(plan.authorization_sha256),
                   authorization_binding_sha256=_digest(plan.authorization_binding_sha256),
                   evidence_bundle_sha256=_digest(plan.evidence_bundle_sha256),
                   availability_checks=checks)


def verification_binding_digest(plan: VerificationPlan) -> str:
    return _hash({"domain": "aavishkar:e5:verification:v1", "mode": "SIMULATION", "plan": _plain(_plan(plan))})


def _verify_authorization(plan: VerificationPlan, authorization: AuthorizationRecord) -> bool:
    if type(authorization) is not AuthorizationRecord:
        return False
    snapshot = _plain(authorization)
    if (authorization.decision is not AuthorizationDecision.AUTHORIZED_IN_DRY_RUN
            or authorization.mode is not EvaluationMode.DRY_RUN or authorization.live_enforcement_permitted is not False
            or authorization.action_executed is not False or authorization.reevaluation_required is not True
            or authorization.proposal is None or type(authorization.proportionality) is not ProportionalityAssessment
            or authorization.proportionality.decision is not ProportionalityDecision.PROPORTIONATE
            or authorization.proportionality.e1_reliability is not ReliabilityTier.HIGH
            or authorization.proportionality.e2_attribution is not AttributionTier.CONFIRMED
            or authorization.proportionality.reversibility_status != "CAPABILITY_VERIFIED_ONLY"
            or authorization.approval_id is None or authorization.replay_id is None):
        return False
    if (_digest(authorization.decision_sha256) != plan.authorization_sha256
            or _digest(authorization.binding_sha256) != plan.authorization_binding_sha256
            or _digest(authorization.proportionality.evidence_bundle_sha256) != plan.evidence_bundle_sha256
            or _proposal(authorization.proposal) != plan.proposal
            or _proposal(authorization.proportionality.proposed_action) != plan.proposal):
        return False
    snapshot["decision_sha256"] = ""
    return hmac.compare_digest(_hash(snapshot), plan.authorization_sha256)


def _observation(item: VerificationObservation) -> VerificationObservation:
    if (type(item) is not VerificationObservation or type(item.provenance) is not Provenance
            or type(item.mode) is not ObservationMode or type(item.phase) is not ObservationPhase
            or type(item.measurement) is not Measurement):
        raise ValueError("invalid verification observation")
    scoped = item.measurement is Measurement.SCOPE
    availability = item.measurement is Measurement.AVAILABILITY
    if ((scoped and (item.value is not None or item.observed_proposal is None))
            or (not scoped and (type(item.value) is not bool or item.observed_proposal is not None))
            or availability != (item.service is not None)):
        raise ValueError("invalid measurement fields")
    observed_proposal = _proposal(item.observed_proposal) if scoped else None
    if observed_proposal is not None and (
        not observed_proposal.targets or observed_proposal.enforcement_point is None
        or (observed_proposal.duration_seconds is not None and observed_proposal.duration_seconds <= 0)
        or (observed_proposal.rate_per_minute is not None and observed_proposal.rate_per_minute < 0)
    ):
        raise ValueError("invalid observed scope")
    return replace(item, observation_id=_text(item.observation_id), observer_id=_text(item.observer_id),
                   trust_domain=_text(item.trust_domain), source_id=_text(item.source_id),
                   collector_id=_text(item.collector_id),
                   binding_sha256=_digest(item.binding_sha256), target=_ip(_text(item.target)),
                   enforcement_point=_text(item.enforcement_point), observed_at=_utc(item.observed_at),
                   service=_text(item.service) if availability else None,
                   observed_proposal=observed_proposal,
                   signature=_digest(item.signature) if item.signature is not None else None)


def _sign_normalized_observation(observation: VerificationObservation, secret: str) -> str:
    payload = _plain(replace(observation, signature=None))
    fingerprint = _hash({"domain": "aavishkar:e5:observer:v1", "observation": payload})
    return hmac.new(secret.encode("utf-8"), fingerprint.encode("ascii"), hashlib.sha256).hexdigest()


def sign_verification_observation(observation: VerificationObservation, secret: str) -> str:
    """Utility for a separately trusted observation producer or synthetic fixture."""
    return _sign_normalized_observation(_observation(observation), _text(secret))


def _observer_registry(context: VerificationContext) -> tuple[dict, dict, tuple[AvailabilityCheck, ...] | None, str]:
    if (type(context) is not VerificationContext or type(context.quorum) is not int
            or not 2 <= context.quorum <= _MAX_OBSERVERS or type(context.max_age_seconds) is not int
            or not 1 <= context.max_age_seconds <= 86_400):
        raise ValueError("invalid verification context")
    start, end = _window(context.valid_from, context.valid_until)
    required = (None if context.required_availability_checks is None
                else _availability_checks(context.required_availability_checks))
    registry = {}
    for observer in _records(context.observers, _MAX_OBSERVERS):
        if (type(observer) is not VerificationObserver or type(observer.role) is not ObserverRole
                or type(observer.provenance) is not Provenance):
            raise ValueError("invalid observer")
        item = replace(observer, observer_id=_text(observer.observer_id), trust_domain=_text(observer.trust_domain),
                       source_id=_text(observer.source_id), collector_id=_text(observer.collector_id), secret=_text(observer.secret))
        if registry.setdefault(item.observer_id, item) != item:
            raise ValueError("conflicting observer records")

    groups = {key: key for key in registry}
    shared = {}

    def root(key: str) -> str:
        while groups[key] != key:
            key = groups[key]
        return key

    for key, observer in sorted(registry.items()):
        for field in ("trust_domain", "source_id", "collector_id", "secret"):
            marker = (field, getattr(observer, field))
            left, right = sorted((root(key), root(shared.setdefault(marker, key))))
            groups[right] = left
    resolved = {key: root(key) for key in groups}
    fingerprint = _hash({"snapshot": _text(context.snapshot_id), "start": start, "end": end,
                         "quorum": context.quorum, "max_age": context.max_age_seconds,
                         "required_availability_checks": None if required is None else _plain(required),
                         "observers": [(key, item.role, item.provenance, item.trust_domain, item.source_id,
                                        item.collector_id, resolved[key])
                                       for key, item in sorted(registry.items())]})
    return registry, resolved, required, fingerprint


def _in_phase(item: VerificationObservation, plan: VerificationPlan, ends_at: datetime) -> bool:
    when = item.observed_at
    if item.phase is ObservationPhase.BASELINE:
        return when < plan.starts_at and item.measurement in (Measurement.MITIGATION, Measurement.AVAILABILITY)
    if item.phase is ObservationPhase.AFTER:
        return (plan.starts_at <= when < (plan.rollback_at or ends_at)
                and item.measurement in (Measurement.MITIGATION, Measurement.AVAILABILITY, Measurement.SCOPE))
    if item.phase is ObservationPhase.EXPIRY:
        return ends_at <= when and item.measurement is Measurement.ACTION_ACTIVE
    return (plan.rollback_at is not None and plan.rollback_at <= when
            and item.measurement in (Measurement.ACTION_ACTIVE, Measurement.AVAILABILITY))


def _scope_vote(observed: ProposedAction, intended: ProposedAction) -> str:
    if observed == intended:
        return "MATCH"
    target, = intended.targets
    if (any(scope != target and _contains(scope, target) for scope in observed.targets)
            or any(not _contains(target, scope) for scope in observed.targets)
            or (intended.service is not None and observed.service != intended.service)
            or observed.enforcement_point != intended.enforcement_point
            or observed.duration_seconds is None or observed.duration_seconds > intended.duration_seconds
            or (intended.rate_per_minute is not None and observed.rate_per_minute != intended.rate_per_minute)
            or observed.kind != intended.kind):
        return "UNSAFE"
    return "MISMATCH"


def _collect(observations: tuple[VerificationObservation, ...], plan: VerificationPlan, binding: str,
             now: datetime, ends_at: datetime, context: VerificationContext, registry: dict,
             groups: dict, reasons: set) -> tuple[dict, dict, set[str]]:
    by_id = {}
    checks = {item.service for item in plan.availability_checks}
    actuator_groups = {groups[key] for key, item in registry.items() if item.role is ObserverRole.ACTUATOR}
    for item in observations:
        observer = registry.get(item.observer_id)
        if observer is None or (observer.trust_domain, observer.source_id, observer.collector_id) != (
            item.trust_domain, item.source_id, item.collector_id
        ):
            reasons.add(VerificationReason.UNTRUSTED_OBSERVER)
        elif (item.mode is not ObservationMode.SIMULATION or item.provenance is not Provenance.SYNTHETIC
              or observer.provenance is not item.provenance):
            reasons.add(VerificationReason.OBSERVATION_PROVENANCE_MISMATCH)
        elif (item.binding_sha256 != binding or item.target != plan.proposal.targets[0]
              or item.enforcement_point != plan.proposal.enforcement_point
              or (item.service is not None and item.service not in checks)):
            reasons.add(VerificationReason.OBSERVATION_BINDING_MISMATCH)
        elif not item.signature or not hmac.compare_digest(item.signature, _sign_normalized_observation(item, observer.secret)):
            reasons.add(VerificationReason.INVALID_OBSERVATION_SIGNATURE)
        elif groups[observer.observer_id] in actuator_groups:
            reasons.add(VerificationReason.ACTUATOR_REPORT_EXCLUDED)
        elif item.observed_at > now:
            reasons.add(VerificationReason.OBSERVATION_FUTURE)
        elif (item.observed_at < _utc(context.valid_from)
              or now - item.observed_at > timedelta(seconds=context.max_age_seconds)):
            reasons.add(VerificationReason.OBSERVATION_STALE)
        elif not _in_phase(item, plan, ends_at):
            reasons.add(VerificationReason.OBSERVATION_OUTSIDE_PHASE)
        else:
            copies = by_id.setdefault((item.observer_id, item.observation_id), set())
            if item in copies:
                reasons.add(VerificationReason.DUPLICATE_OBSERVATION)
            copies.add(item)
    votes, timed_votes, fingerprints = {}, {}, set()
    for copies in by_id.values():
        if len(copies) != 1:
            reasons.add(VerificationReason.CONTRADICTORY_OBSERVATIONS)
            continue
        item, = copies
        fingerprint = _hash(_plain(replace(item, observation_id="", signature=None)))
        if fingerprint in fingerprints:
            reasons.add(VerificationReason.DUPLICATE_OBSERVATION)
        fingerprints.add(fingerprint)
        vote = _scope_vote(item.observed_proposal, plan.proposal) if item.measurement is Measurement.SCOPE else item.value
        key = (item.phase, item.measurement, item.service)
        group = groups[item.observer_id]
        votes.setdefault(key, {}).setdefault(group, set()).add(vote)
        timed_votes.setdefault(key, {}).setdefault(item.observed_at, {}).setdefault(group, set()).add(vote)
    return votes, timed_votes, fingerprints


def evaluate_enforcement_verification(
    plan: VerificationPlan,
    observations: object,
    *,
    authorization: AuthorizationRecord,
    context: VerificationContext,
    mode: ObservationMode,
    reference_time: datetime,
) -> VerificationRecord:
    """Verify synthetic outcomes against trusted bindings without executing actions."""
    reasons: set[VerificationReason] = set()
    now = binding = context_sha = observations_sha = submitted_sha = None
    selected_mode = mode if mode is ObservationMode.SIMULATION or mode is ObservationMode.LIVE else None
    unknown = VerificationStatus.UNKNOWN
    mitigation = availability = scope = expiry = rollback = recovery = unknown
    disrupted: tuple[str, ...] = ()
    protected: tuple[str, ...] = ()
    follow_up: tuple[str, ...] = ()
    count = 0

    def finish(decision: VerificationDecision) -> VerificationRecord:
        simulated = selected_mode is ObservationMode.SIMULATION
        result = VerificationRecord(
            "", decision, selected_mode, Provenance.SYNTHETIC if simulated else None,
            now.isoformat() if now else None, binding, context_sha, observations_sha, submitted_sha,
            mitigation, availability, scope, expiry, rollback, recovery, disrupted, protected, count,
            tuple(sorted(reasons)), follow_up,
            "Synthetic outcome assessment only. No live enforcement, rollback, or recovery was executed or verified."
            if simulated else "Live outcome verification is unavailable. No action was executed.",
        )
        return replace(result, decision_sha256=_hash(result.to_dict()))

    try:
        now = _utc(reference_time)
        if selected_mode is None:
            raise ValueError("explicit observation mode required")
        if selected_mode is ObservationMode.LIVE:
            reasons.add(VerificationReason.LIVE_VERIFICATION_UNSUPPORTED)
            return finish(VerificationDecision.UNVERIFIED)
        plan = _plan(plan)
        binding = verification_binding_digest(plan)
        if not _verify_authorization(plan, authorization):
            reasons.add(VerificationReason.AUTHORIZATION_INVALID)
            return finish(VerificationDecision.UNVERIFIED)
        if type(authorization.evaluated_at) is not str or type(authorization.expires_at) is not str:
            raise ValueError("missing authorization times")
        issued = _utc(datetime.fromisoformat(authorization.evaluated_at))
        valid_until = _utc(datetime.fromisoformat(authorization.expires_at))
        if not issued <= plan.starts_at < valid_until or plan.starts_at > now:
            reasons.add(VerificationReason.AUTHORIZATION_NOT_CURRENT_AT_START)
            return finish(VerificationDecision.UNVERIFIED)
        registry, groups, required, context_sha = _observer_registry(context)
        if not _utc(context.valid_from) <= now < _utc(context.valid_until):
            reasons.add(VerificationReason.OUTSIDE_CONTEXT_WINDOW)
            return finish(VerificationDecision.UNVERIFIED)
        ends_at = plan.starts_at + timedelta(seconds=plan.proposal.duration_seconds)
        if type(observations) not in (list, tuple) or len(observations) > _MAX_OBSERVATIONS:
            raise ValueError("invalid observation collection")
        snapshot = tuple(_observation(item) for item in tuple(observations))
        submitted_sha = _hash(sorted(_hash(_plain(item)) for item in snapshot))
        votes, timed_votes, fingerprints = _collect(snapshot, plan, binding, now, ends_at, context, registry, groups, reasons)
    except (TypeError, ValueError, OverflowError):
        reasons.add(VerificationReason.INVALID_INPUT)
        return finish(VerificationDecision.UNVERIFIED)

    count = len(fingerprints)
    observations_sha = _hash(sorted(fingerprints))
    inventory_verified = required == plan.availability_checks
    if not inventory_verified:
        reasons.add(VerificationReason.SERVICE_INVENTORY_UNVERIFIED)
    if not count:
        reasons.add(VerificationReason.INSUFFICIENT_INDEPENDENT_OBSERVATIONS)
        return finish(VerificationDecision.UNVERIFIED)

    def quorum(phase: ObservationPhase, measurement: Measurement, service: str | None = None) -> set:
        independent = votes.get((phase, measurement, service), {})
        distinct = set().union(*independent.values())
        if len(distinct) > 1:
            reasons.add(VerificationReason.CONTRADICTORY_OBSERVATIONS)
        confirmed = {value for value in distinct
                     if sum(group_votes == {value} for group_votes in independent.values()) >= context.quorum}
        if not confirmed:
            reasons.add(VerificationReason.INSUFFICIENT_INDEPENDENT_OBSERVATIONS)
        return confirmed

    def adverse_at_sample(phase: ObservationPhase, measurement: Measurement, adverse: object,
                          service: str | None = None) -> bool:
        return any(sum(values == {adverse} for values in groups_at_time.values()) >= context.quorum
                   for groups_at_time in timed_votes.get((phase, measurement, service), {}).values())

    baseline = quorum(ObservationPhase.BASELINE, Measurement.MITIGATION)
    post = quorum(ObservationPhase.AFTER, Measurement.MITIGATION)
    if baseline != {False}:
        reasons.add(VerificationReason.BASELINE_MISSING_OR_UNSUITABLE)
    elif post == {True}:
        mitigation = VerificationStatus.VERIFIED
    elif post == {False}:
        mitigation = VerificationStatus.FAILED
        reasons.add(VerificationReason.MITIGATION_INEFFECTIVE)
    if not post:
        reasons.add(VerificationReason.POST_OBSERVATION_MISSING)

    scope_votes = quorum(ObservationPhase.AFTER, Measurement.SCOPE)
    if "UNSAFE" in scope_votes or adverse_at_sample(ObservationPhase.AFTER, Measurement.SCOPE, "UNSAFE"):
        scope = VerificationStatus.FAILED
        reasons.add(VerificationReason.BROADER_SCOPE)
    elif scope_votes == {"MATCH"}:
        scope = VerificationStatus.VERIFIED
    elif scope_votes:
        reasons.add(VerificationReason.SCOPE_MISMATCH)

    healthy = set()
    impact = set()
    for check in plan.availability_checks:
        name = check.service
        before = quorum(ObservationPhase.BASELINE, Measurement.AVAILABILITY, name)
        after = quorum(ObservationPhase.AFTER, Measurement.AVAILABILITY, name)
        if before != {True}:
            reasons.add(VerificationReason.BASELINE_MISSING_OR_UNSUITABLE)
        elif False in after or adverse_at_sample(ObservationPhase.AFTER, Measurement.AVAILABILITY, False, name):
            impact.add(name)
        elif after == {True}:
            healthy.add(name)
        if not after:
            reasons.add(VerificationReason.POST_OBSERVATION_MISSING)
    disrupted = tuple(sorted(impact))
    protected = tuple(sorted({check.service for check in (*plan.availability_checks, *(required or ()))
                              if check.protected and check.service in impact}))
    if impact:
        availability = VerificationStatus.FAILED
        reasons.add(VerificationReason.SERVICE_DISRUPTION)
        if protected:
            reasons.add(VerificationReason.PROTECTED_SERVICE_DISRUPTION)
    elif inventory_verified and len(healthy) == len(plan.availability_checks):
        availability = VerificationStatus.VERIFIED

    if now < ends_at:
        expiry = VerificationStatus.PENDING
    else:
        after_expiry = quorum(ObservationPhase.EXPIRY, Measurement.ACTION_ACTIVE)
        if True in after_expiry or adverse_at_sample(ObservationPhase.EXPIRY, Measurement.ACTION_ACTIVE, True):
            expiry = VerificationStatus.FAILED
            reasons.add(VerificationReason.ACTION_PERSISTED_AFTER_EXPIRY)
        elif after_expiry == {False} and scope is VerificationStatus.VERIFIED:
            expiry = VerificationStatus.VERIFIED
        else:
            reasons.add(VerificationReason.EXPIRY_UNVERIFIED)

    if plan.rollback_at is None:
        rollback = recovery = VerificationStatus.NOT_APPLICABLE
    elif now < plan.rollback_at:
        rollback = recovery = VerificationStatus.PENDING
    else:
        residual = quorum(ObservationPhase.RECOVERY, Measurement.ACTION_ACTIVE)
        persisted = True in residual or adverse_at_sample(ObservationPhase.RECOVERY, Measurement.ACTION_ACTIVE, True)
        rollback = (VerificationStatus.FAILED if persisted else VerificationStatus.VERIFIED
                    if residual == {False} and scope is VerificationStatus.VERIFIED else unknown)
        restored = [quorum(ObservationPhase.RECOVERY, Measurement.AVAILABILITY, item.service)
                    for item in plan.availability_checks]
        if (any(False in service for service in restored)
                or any(adverse_at_sample(ObservationPhase.RECOVERY, Measurement.AVAILABILITY, False, item.service)
                       for item in plan.availability_checks)):
            recovery = VerificationStatus.FAILED
            reasons.add(VerificationReason.RECOVERY_FAILED)
        elif inventory_verified and rollback is VerificationStatus.VERIFIED and all(service == {True} for service in restored):
            recovery = VerificationStatus.VERIFIED
        else:
            reasons.add(VerificationReason.RECOVERY_UNVERIFIED)

    if (VerificationStatus.FAILED in (availability, scope, expiry, rollback, recovery)):
        follow_up = ("REVIEW_RECOVERY_EVIDENCE",) if recovery is VerificationStatus.VERIFIED else ("REVIEW_ROLLBACK_AND_RECOVERY",)
        return finish(VerificationDecision.VERIFIED_HARMFUL)
    if mitigation is VerificationStatus.FAILED:
        follow_up = ("REVIEW_MITIGATION",)
        return finish(VerificationDecision.VERIFIED_INEFFECTIVE)
    if (mitigation is availability is scope is VerificationStatus.VERIFIED
            and expiry in (VerificationStatus.PENDING, VerificationStatus.VERIFIED)
            and recovery in (VerificationStatus.NOT_APPLICABLE, VerificationStatus.VERIFIED)
            and VerificationReason.CONTRADICTORY_OBSERVATIONS not in reasons):
        reasons.add(VerificationReason.SIMULATED_SAFE_OUTCOME)
        return finish(VerificationDecision.VERIFIED_SAFE_SUCCESS)
    return finish(VerificationDecision.PARTIALLY_VERIFIED)
