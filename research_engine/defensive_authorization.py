"""Offline authorization research evaluator. Results are never enforcement tokens."""

from __future__ import annotations

from dataclasses import asdict, dataclass, replace
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Any

from .action_proportionality import (
    ActionKind, Criticality, Finding, ProportionalityAssessment, ProportionalityDecision,
    ProportionalityPolicy, ProposedAction, _hash, _records, _text, _utc, _window,
    _evidence_snapshot, _registry_snapshot, _validate_policy, action_proposal_digest, evaluate_action_proportionality,
)
from .evidence_reliability import EvidenceObservation, EvidenceReliabilityAssessment, ReliabilityTier, TrustedValidationContext, _parse_utc_timestamp
from .source_attribution import AttributionTier, AttributionValidationContext, SourceAttributionAssessment, _digest, _ip


class EvaluationMode(StrEnum):
    DRY_RUN = "DRY_RUN"


class AuthorizationDecision(StrEnum):
    AUTHORIZED_IN_DRY_RUN = "AUTHORIZED_IN_DRY_RUN"
    DEFERRED = "DEFERRED"
    DENIED = "DENIED"


class AuthorizerRole(StrEnum):
    DUTY_AUTHORIZER = "DUTY_AUTHORIZER"
    INVESTIGATOR = "INVESTIGATOR"


class ApprovalDisposition(StrEnum):
    APPROVE = "APPROVE"
    DENY = "DENY"


class AuthorizationReason(StrEnum):
    DRY_RUN_REQUIRED = "DRY_RUN_REQUIRED"
    MALFORMED_INPUT = "MALFORMED_INPUT"
    INVALID_AUTHORIZATION_CONTEXT = "INVALID_AUTHORIZATION_CONTEXT"
    ASSESSMENT_REJECTED = "ASSESSMENT_REJECTED"
    UPSTREAM_DISPROPORTIONATE = "UPSTREAM_DISPROPORTIONATE"
    UPSTREAM_DEFERRED = "UPSTREAM_DEFERRED"
    MODIFIED_PROPOSAL_REQUIRES_REEVALUATION = "MODIFIED_PROPOSAL_REQUIRES_REEVALUATION"
    RELIABILITY_INSUFFICIENT = "RELIABILITY_INSUFFICIENT"
    ATTRIBUTION_INSUFFICIENT = "ATTRIBUTION_INSUFFICIENT"
    SAFETY_PREREQUISITES_MISSING = "SAFETY_PREREQUISITES_MISSING"
    CAPABILITY_UNVERIFIED = "CAPABILITY_UNVERIFIED"
    AUTHORIZATION_MISSING = "AUTHORIZATION_MISSING"
    AUTHORIZATION_CONTEXT_INACTIVE = "AUTHORIZATION_CONTEXT_INACTIVE"
    AUTHORIZATION_EXPIRED = "AUTHORIZATION_EXPIRED"
    AUTHORIZATION_FUTURE = "AUTHORIZATION_FUTURE"
    AUTHORIZATION_WITHDRAWN = "AUTHORIZATION_WITHDRAWN"
    AUTHORIZATION_CONFLICT = "AUTHORIZATION_CONFLICT"
    AUTHORIZER_UNKNOWN = "AUTHORIZER_UNKNOWN"
    AUTHORIZER_ROLE_INSUFFICIENT = "AUTHORIZER_ROLE_INSUFFICIENT"
    AUTHORITY_SCOPE_INSUFFICIENT = "AUTHORITY_SCOPE_INSUFFICIENT"
    AUTHORITY_INACTIVE = "AUTHORITY_INACTIVE"
    AUTHORITY_WITHDRAWN = "AUTHORITY_WITHDRAWN"
    AUTHORIZATION_DENIED = "AUTHORIZATION_DENIED"
    AUTHORIZATION_WINDOW_INSUFFICIENT = "AUTHORIZATION_WINDOW_INSUFFICIENT"
    SUPPORT_WINDOW_EXHAUSTED = "SUPPORT_WINDOW_EXHAUSTED"
    PASSIVE_INVESTIGATION_ONLY = "PASSIVE_INVESTIGATION_ONLY"
    DRY_RUN_PREREQUISITES_SATISFIED = "DRY_RUN_PREREQUISITES_SATISFIED"


@dataclass(frozen=True)
class AuthorityScope:
    kind: ActionKind
    target: str
    enforcement_point: str
    max_duration_seconds: int
    service: str | None = None
    min_rate_per_minute: int | None = None
    max_rate_per_minute: int | None = None


@dataclass(frozen=True)
class AuthorizerGrant:
    authorizer_id: str
    role: AuthorizerRole
    scopes: tuple[AuthorityScope, ...]
    valid_from: datetime
    valid_until: datetime
    revoked_at: datetime | None = None
    superseded_at: datetime | None = None


@dataclass(frozen=True)
class ApprovalRecord:
    approval_id: str
    authorizer_id: str
    binding_sha256: str
    disposition: ApprovalDisposition
    valid_from: datetime
    valid_until: datetime
    revoked_at: datetime | None = None
    superseded_at: datetime | None = None


@dataclass(frozen=True)
class AuthorizationContext:
    """Trusted, independently sourced snapshot. Never populated from request claims."""

    snapshot_id: str
    valid_from: datetime
    valid_until: datetime
    grants: tuple[AuthorizerGrant, ...] = ()
    approvals: tuple[ApprovalRecord, ...] = ()


@dataclass(frozen=True)
class AuthorizationRecord:
    decision_sha256: str
    decision: AuthorizationDecision
    mode: EvaluationMode | None
    evaluated_at: str | None
    expires_at: str | None
    proposal: ProposedAction | None
    binding_sha256: str | None
    authorization_context_sha256: str | None
    proportionality: ProportionalityAssessment | None
    approval_id: str | None
    authorizer_id: str | None
    replay_id: str | None
    reasons: tuple[AuthorizationReason, ...]
    missing: tuple[AuthorizationReason, ...]
    explanation: str
    live_enforcement_permitted: bool = False
    action_executed: bool = False
    reevaluation_required: bool = True

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


_ADVISORY_TTL = timedelta(seconds=30)
_MAX_RECORDS = 512
_DISRUPTIVE = (ActionKind.BLOCK_IP, ActionKind.APP_REJECT, ActionKind.AUTH_THROTTLE)


def authorization_binding_digest(assessment: ProportionalityAssessment) -> str:
    """Construct a binding for an independent producer after its own verification.

    The evaluator never accepts this helper's input as an upstream decision.
    """
    if type(assessment) is not ProportionalityAssessment or assessment.proposed_action is None:
        raise ValueError("a complete proportionality assessment is required")
    return _hash({
        "domain": "aavishkar:e4:approval:v1",
        "mode": EvaluationMode.DRY_RUN,
        "proposal": action_proposal_digest(assessment.proposed_action),
        "evidence_input": _digest(assessment.evidence_input_sha256),
        "evidence_bundle": _digest(assessment.evidence_bundle_sha256),
        "policy": _digest(assessment.policy_sha256),
        "upstream_context": _digest(assessment.upstream_context_sha256),
    })


def _withdrawal(record: AuthorizerGrant | ApprovalRecord) -> datetime:
    return min((value for value in (record.revoked_at, record.superseded_at, record.valid_until)
                if value is not None))


def _withdrawn(record: AuthorizerGrant | ApprovalRecord, now: datetime, end: datetime) -> bool:
    return any(value is not None and (value <= now or value < end)
               for value in (record.revoked_at, record.superseded_at))


def _optional_time(value: datetime | None) -> datetime | None:
    return _utc(value) if value is not None else None


def _validate_context(context: AuthorizationContext) -> AuthorizationContext:
    if type(context) is not AuthorizationContext:
        raise ValueError("invalid authorization snapshot")
    first, last = _window(context.valid_from, context.valid_until)
    count = len(_records(context.grants, _MAX_RECORDS)) + len(_records(context.approvals, _MAX_RECORDS))
    grants, approvals = {}, {}
    for grant in context.grants:
        if type(grant) is not AuthorizerGrant or type(grant.role) is not AuthorizerRole:
            raise ValueError("invalid grant")
        count += len(_records(grant.scopes, _MAX_RECORDS))
        if count > _MAX_RECORDS:
            raise ValueError("authorization snapshot is oversized")
        scopes = set()
        for scope in grant.scopes:
            if (type(scope) is not AuthorityScope or type(scope.kind) is not ActionKind or scope.kind not in _DISRUPTIVE
                    or type(scope.max_duration_seconds) is not int or not 0 < scope.max_duration_seconds <= 86_400):
                raise ValueError("invalid authority scope")
            service = None if scope.service is None else _text(scope.service)
            if (scope.kind is ActionKind.BLOCK_IP) != (service is None):
                raise ValueError("invalid authority service")
            minimum, maximum = scope.min_rate_per_minute, scope.max_rate_per_minute
            if minimum is not None or maximum is not None:
                if (scope.kind is not ActionKind.AUTH_THROTTLE or type(minimum) is not int
                        or type(maximum) is not int or not 0 < minimum <= maximum <= 1_000_000):
                    raise ValueError("invalid authority rate bounds")
            scopes.add(replace(scope, target=_ip(_text(scope.target)), service=service,
                               enforcement_point=_text(scope.enforcement_point)))
        start, expiry = _window(grant.valid_from, grant.valid_until)
        identifier = _text(grant.authorizer_id)
        normalized = replace(grant, authorizer_id=identifier,
                             scopes=tuple(sorted(scopes, key=lambda item: _hash(asdict(item)))),
                             valid_from=start, valid_until=expiry, revoked_at=_optional_time(grant.revoked_at),
                             superseded_at=_optional_time(grant.superseded_at))
        if grants.setdefault(identifier, normalized) != normalized:
            raise ValueError("conflicting grants")
    if count > _MAX_RECORDS:
        raise ValueError("authorization snapshot is oversized")
    for approval in context.approvals:
        if type(approval) is not ApprovalRecord or type(approval.disposition) is not ApprovalDisposition:
            raise ValueError("invalid approval")
        identifier = _text(approval.approval_id)
        start, expiry = _window(approval.valid_from, approval.valid_until)
        normalized = replace(approval, approval_id=identifier, authorizer_id=_text(approval.authorizer_id),
                             binding_sha256=_digest(approval.binding_sha256), valid_from=start, valid_until=expiry,
                             revoked_at=_optional_time(approval.revoked_at),
                             superseded_at=_optional_time(approval.superseded_at))
        if approvals.setdefault(identifier, normalized) != normalized:
            raise ValueError("conflicting copies of approval ID")
    return AuthorizationContext(_text(context.snapshot_id), first, last,
                                tuple(grants[key] for key in sorted(grants)),
                                tuple(approvals[key] for key in sorted(approvals)))


def _within_scope(proposal: ProposedAction, scope: AuthorityScope) -> bool:
    return (proposal.kind is scope.kind and proposal.targets == (scope.target,)
            and proposal.service == scope.service and proposal.enforcement_point == scope.enforcement_point
            and proposal.duration_seconds <= scope.max_duration_seconds
            and (proposal.kind is not ActionKind.AUTH_THROTTLE or (
                scope.min_rate_per_minute is not None and scope.max_rate_per_minute is not None
                and proposal.rate_per_minute is not None
                and scope.min_rate_per_minute <= proposal.rate_per_minute <= scope.max_rate_per_minute)))


def _evaluate_approvals(context: AuthorizationContext, proposal: ProposedAction, binding: str,
                        now: datetime, end: datetime, denied: set[AuthorizationReason],
                        missing: set[AuthorizationReason]) -> list[tuple[ApprovalRecord, datetime]]:
    grants = {grant.authorizer_id: grant for grant in context.grants}
    candidates = [approval for approval in context.approvals if approval.binding_sha256 == binding]
    active = [approval for approval in candidates if approval.valid_from <= now < approval.valid_until]
    if any(_withdrawn(record, now, end) for record in candidates):
        denied.add(AuthorizationReason.AUTHORIZATION_WITHDRAWN)
    scheduled_denials = [record for record in candidates if record.disposition is ApprovalDisposition.DENY
                         and now < record.valid_from < end]
    if not candidates:
        missing.add(AuthorizationReason.AUTHORIZATION_MISSING)
    elif not active:
        if any(record.valid_until <= now for record in candidates):
            denied.add(AuthorizationReason.AUTHORIZATION_EXPIRED)
        if any(record.valid_from > now for record in candidates):
            denied.add(AuthorizationReason.AUTHORIZATION_FUTURE)

    eligible = []
    for record in (*active, *scheduled_denials):
        effective_at = max(now, record.valid_from)
        grant = grants.get(record.authorizer_id)
        if grant is None:
            denied.add(AuthorizationReason.AUTHORIZER_UNKNOWN)
        elif grant.role is not AuthorizerRole.DUTY_AUTHORIZER:
            denied.add(AuthorizationReason.AUTHORIZER_ROLE_INSUFFICIENT)
        elif _withdrawn(grant, effective_at, end):
            denied.add(AuthorizationReason.AUTHORITY_WITHDRAWN)
        elif not grant.valid_from <= record.valid_from <= effective_at < grant.valid_until:
            denied.add(AuthorizationReason.AUTHORITY_INACTIVE)
        elif not any(_within_scope(proposal, scope) for scope in grant.scopes):
            denied.add(AuthorizationReason.AUTHORITY_SCOPE_INSUFFICIENT)
        else:
            bound = min(_withdrawal(grant), _withdrawal(record), context.valid_until)
            if record.disposition is ApprovalDisposition.DENY:
                denied.add(AuthorizationReason.AUTHORIZATION_DENIED)
            elif bound < end:
                missing.add(AuthorizationReason.AUTHORIZATION_WINDOW_INSUFFICIENT)
            else:
                eligible.append((record, bound))
    if eligible and AuthorizationReason.AUTHORIZATION_DENIED in denied:
        denied.add(AuthorizationReason.AUTHORIZATION_CONFLICT)
    return eligible


def _support_deadline(upstream: ProportionalityAssessment, observations: list, proposal: ProposedAction,
                      policy: ProportionalityPolicy, registry: TrustedValidationContext,
                      attribution: AttributionValidationContext, now: datetime) -> datetime:
    """Conservatively cap the record at the first known upstream boundary."""
    deadline = min(now + _ADVISORY_TTL, policy.valid_until)
    for item in observations:
        value = item.timestamp if type(item) is EvidenceObservation else item.get("timestamp")
        observed, error = _parse_utc_timestamp(value)
        if error is not None or observed is None:
            raise ValueError("missing verified evidence time")
        remaining = registry.max_age_seconds - (now - observed).total_seconds()
        if remaining < _ADVISORY_TTL.total_seconds():
            deadline = min(deadline, now + timedelta(seconds=max(0, remaining)))

    proposal_sha = action_proposal_digest(proposal)
    reviews = [record for record in policy.reviews if record.proposal_sha256 == proposal_sha
               and record.bundle_sha256 == upstream.evidence_bundle_sha256 and record.target in proposal.targets]
    capabilities = [record for record in policy.capabilities if record.proposal_sha256 == proposal_sha
                    and record.enforcement_point == proposal.enforcement_point]
    # Include temporal transitions from the trusted attribution snapshot. Capping
    # at an unrelated transition can shorten the record but cannot extend it.
    for record in (*reviews, *capabilities, *attribution.associations, *attribution.proxy_resolutions):
        for boundary in (record.valid_from, record.valid_until):
            boundary = _utc(boundary)
            if now < boundary:
                deadline = min(deadline, boundary)
    for review in reviews:
        for boundary in (review.revoked_at, review.superseded_at):
            if boundary is not None and now < boundary:
                deadline = min(deadline, boundary)
    return deadline


def evaluate_defensive_authorization(
    observations: object,
    proposal: ProposedAction,
    *,
    reference_time: datetime,
    mode: EvaluationMode | None = None,
    policy: ProportionalityPolicy | None = None,
    evidence_context: TrustedValidationContext | None = None,
    attribution_context: AttributionValidationContext | None = None,
    authorization_context: AuthorizationContext | None = None,
    upstream_assessment: object = None,
) -> AuthorizationRecord:
    """Recompute E3, validate independent authority, and record a simulation decision."""
    denied: set[AuthorizationReason] = set()
    missing: set[AuthorizationReason] = set()
    info: set[AuthorizationReason] = set()
    now = expiry = upstream = binding = context_digest = chosen = replay = None
    explicit_mode = mode if mode is EvaluationMode.DRY_RUN else None

    def finish() -> AuthorizationRecord:
        if denied:
            decision, message = AuthorizationDecision.DENIED, "A mandatory authorization requirement failed."
        elif missing:
            decision, message = AuthorizationDecision.DEFERRED, "Authorization prerequisites are unresolved."
        else:
            decision, message = AuthorizationDecision.AUTHORIZED_IN_DRY_RUN, "The offline dry-run prerequisites are satisfied."
        positive = decision is AuthorizationDecision.AUTHORIZED_IN_DRY_RUN
        result = AuthorizationRecord(
            "", decision, explicit_mode, now.isoformat() if now else None,
            expiry.isoformat() if positive and expiry else None,
            upstream.proposed_action if upstream else None, binding, context_digest, upstream,
            chosen.approval_id if positive and chosen else None, chosen.authorizer_id if positive and chosen else None,
            replay if positive else None, tuple(sorted(denied | missing | info)), tuple(sorted(missing)),
            f"{message} Live enforcement is disabled. No action was executed.",
        )
        return replace(result, decision_sha256=_hash(result.to_dict()))

    try:
        now = _utc(reference_time)
    except (TypeError, ValueError, OverflowError):
        denied.add(AuthorizationReason.MALFORMED_INPUT)
        return finish()
    if explicit_mode is None:
        denied.add(AuthorizationReason.DRY_RUN_REQUIRED)
        return finish()

    assessment_types = (EvidenceReliabilityAssessment, SourceAttributionAssessment, ProportionalityAssessment)
    if upstream_assessment is not None or any(type(item) is assessment_type
                                               for item in (observations, evidence_context, attribution_context, proposal, policy)
                                               for assessment_type in assessment_types):
        denied.update((AuthorizationReason.UPSTREAM_DISPROPORTIONATE, AuthorizationReason.ASSESSMENT_REJECTED))
        return finish()
    try:
        if (not any(type(observations) is kind for kind in (dict, list, tuple, EvidenceObservation))
                or (attribution_context is not None and type(attribution_context) is not AttributionValidationContext)):
            raise ValueError("invalid upstream inputs")
        observations, _ = _evidence_snapshot(observations)
        evidence_context = _registry_snapshot(evidence_context)
        policy = _validate_policy(policy) if policy is not None else None
        upstream = evaluate_action_proportionality(
            observations, proposal, reference_time=now, policy=policy, evidence_context=evidence_context,
            attribution_context=attribution_context,
        )
    except (TypeError, ValueError, OverflowError, RuntimeError):
        denied.update((AuthorizationReason.UPSTREAM_DISPROPORTIONATE, AuthorizationReason.MALFORMED_INPUT))
        return finish()
    if upstream.decision is ProportionalityDecision.DISPROPORTIONATE:
        denied.add(AuthorizationReason.UPSTREAM_DISPROPORTIONATE)
        if Finding.UPSTREAM_ASSESSMENT_REJECTED in upstream.reason_codes:
            denied.add(AuthorizationReason.ASSESSMENT_REJECTED)
    elif upstream.decision is ProportionalityDecision.MODIFICATION_REQUIRED:
        missing.add(AuthorizationReason.MODIFIED_PROPOSAL_REQUIRES_REEVALUATION)
    elif upstream.decision is ProportionalityDecision.DEFER:
        missing.add(AuthorizationReason.UPSTREAM_DEFERRED)

    normalized = upstream.proposed_action
    disruptive = normalized is not None and normalized.kind in _DISRUPTIVE
    if disruptive:
        if upstream.e1_reliability is not ReliabilityTier.HIGH:
            missing.add(AuthorizationReason.RELIABILITY_INSUFFICIENT)
        if upstream.e2_attribution is not AttributionTier.CONFIRMED:
            missing.add(AuthorizationReason.ATTRIBUTION_INSUFFICIENT)
        if (upstream.protection_status != "EXPLICITLY_UNPROTECTED" or upstream.asset_criticality is not Criticality.ORDINARY
                or upstream.scope_status != "SINGLE_IP" or upstream.affected_dependencies):
            missing.add(AuthorizationReason.SAFETY_PREREQUISITES_MISSING)
        if upstream.reversibility_status != "CAPABILITY_VERIFIED_ONLY":
            missing.add(AuthorizationReason.CAPABILITY_UNVERIFIED)

    try:
        context = _validate_context(authorization_context) if authorization_context is not None else None
        if context is not None:
            context_digest = _hash(asdict(context))
    except (TypeError, ValueError, OverflowError):
        denied.add(AuthorizationReason.INVALID_AUTHORIZATION_CONTEXT)
        return finish()
    if denied:
        return finish()

    if not disruptive:
        if not missing:
            try:
                expiry = min(now + _ADVISORY_TTL, policy.valid_until)
            except OverflowError:
                denied.add(AuthorizationReason.MALFORMED_INPUT)
                return finish()
            info.add(AuthorizationReason.PASSIVE_INVESTIGATION_ONLY)
        return finish()

    try:
        binding = authorization_binding_digest(upstream)
        end = now + timedelta(seconds=normalized.duration_seconds)
    except (AttributeError, TypeError, ValueError, OverflowError):
        if not missing:
            denied.add(AuthorizationReason.MALFORMED_INPUT)
        return finish()

    if context is None:
        missing.add(AuthorizationReason.AUTHORIZATION_MISSING)
    elif not context.valid_from <= now < context.valid_until:
        missing.add(AuthorizationReason.AUTHORIZATION_CONTEXT_INACTIVE)
    else:
        eligible = _evaluate_approvals(context, normalized, binding, now, end, denied, missing)
        if eligible and not denied and not missing:
            chosen, bound = eligible[0]
            try:
                expiry = min(bound, _support_deadline(upstream, observations, normalized, policy,
                                                     evidence_context, attribution_context, now))
            except (TypeError, ValueError, OverflowError):
                denied.add(AuthorizationReason.MALFORMED_INPUT)
                return finish()
            pending_denials = (record.valid_from for record in context.approvals
                               if record.binding_sha256 == binding and record.disposition is ApprovalDisposition.DENY
                               and now < record.valid_from)
            expiry = min(expiry, min(pending_denials, default=expiry))
            if expiry <= now:
                missing.add(AuthorizationReason.SUPPORT_WINDOW_EXHAUSTED)
                return finish()
            replay = _hash({"domain": "aavishkar:e4:replay:v1", "binding": binding})
            info.add(AuthorizationReason.DRY_RUN_PREREQUISITES_SATISFIED)
    return finish()
