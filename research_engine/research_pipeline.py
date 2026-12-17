"""Offline E1–E5 orchestration and a redacted dashboard projection."""

from __future__ import annotations

from dataclasses import asdict, dataclass, replace
from datetime import datetime
from enum import StrEnum
from typing import Any

from .action_proportionality import Finding, ProposedAction, ProportionalityPolicy, _evidence_snapshot, _hash, _registry_snapshot, _utc
from .defensive_authorization import AuthorizationContext, AuthorizationDecision, EvaluationMode, evaluate_defensive_authorization
from .enforcement_verification import ObservationMode, VerificationContext, VerificationPlan, evaluate_enforcement_verification
from .evidence_reliability import EvidenceObservation, TrustedValidationContext, evaluate_evidence_reliability
from .source_attribution import AttributionValidationContext, _digest, evaluate_source_attribution


class SourceProvenance(StrEnum):
    SYNTHETIC = "SYNTHETIC"
    PUBLIC_DATASET = "PUBLIC_DATASET"
    LIVE_LAB = "LIVE_LAB"
    OPERATIONAL_RECORD = "OPERATIONAL_RECORD"


@dataclass(frozen=True)
class ProvenanceBinding:
    evidence_input_sha256: str
    source: SourceProvenance


@dataclass(frozen=True)
class SimulationContext:
    plan: VerificationPlan
    observers: VerificationContext
    verification_time: datetime


@dataclass(frozen=True)
class PipelineContext:
    """Supplied by a trusted control plane, separately from request data."""

    provenance: ProvenanceBinding | None = None
    evidence: TrustedValidationContext | None = None
    attribution: AttributionValidationContext | None = None
    policy: ProportionalityPolicy | None = None
    authorization: AuthorizationContext | None = None
    simulation: SimulationContext | None = None


@dataclass(frozen=True)
class PipelineRequest:
    observations: object
    proposal: ProposedAction
    simulation_observations: object = None


@dataclass(frozen=True)
class PipelineCase:
    request: PipelineRequest
    context: PipelineContext


@dataclass(frozen=True)
class StageFinding:
    status: str
    explanation: str
    reasons: tuple[str, ...] = ()
    missing: tuple[str, ...] = ()
    fingerprint: str | None = None
    mode: str | None = None
    provenance: str | None = None


@dataclass(frozen=True)
class PipelineResult:
    evaluation_id: str
    evaluated_at: str | None
    source_provenance: SourceProvenance | None
    evidence_input_sha256: str | None
    policy_sha256: str | None
    upstream_context_sha256: str | None
    authorization_context_sha256: str | None
    verification_context_sha256: str | None
    verification_evaluated_at: str | None
    evidence_reliability: StageFinding
    source_attribution: StageFinding
    action_proportionality: StageFinding
    dry_run_authorization: StageFinding
    verification: StageFinding
    next_steps: tuple[str, ...]
    live_enforcement_permitted: bool = False
    action_executed: bool = False
    rollback_executed: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


_GROUND_TRUTH_KEYS = frozenset({"label", "labels", "class", "classlabel", "attacklabel", "groundtruth",
                                "groundtruthlabel", "expectedlabel", "expecteddecision", "ytrue", "targetlabel"})
_MAX_BATCH = 32
_ATTRIBUTION_PREREQUISITES = frozenset({"NO_VALIDATION_CONTEXT", "MISSING_OBSERVED_SOURCE", "ASSOCIATION_MISSING",
                                       "ASSOCIATION_EXPIRED", "ASSOCIATION_FUTURE", "ASSOCIATION_COVERAGE_INCOMPLETE",
                                       "PROXY_UNRESOLVED", "ACTIVITY_BINDING_REQUIRED", "E1_INSUFFICIENT"})
_REASON_EXPLANATIONS = {
    "PROTECTED_TARGET": "Trusted protection rules reject disruption of this target.",
    "EVIDENCE_INSUFFICIENT": "The evidence reliability requirement was not met.",
    "CONFLICTING_ASSOCIATIONS": "The supplied asset associations do not identify one consistent source.",
    "AUTHORIZATION_MISSING": "No matching independent approval is available.",
    "AUTHORIZATION_DENIED": "An applicable approval record denies the proposal.",
    "OBSERVATIONS_NOT_SUPPLIED": "No independent simulated outcome observations were submitted.",
    "LIVE_OUTCOME_UNVERIFIED": "This operational advisory has no independent live outcome verification.",
    "PROTECTED_SERVICE_DISRUPTION": "Independent synthetic observations corroborate harm to a protected service.",
    "SIMULATED_SAFE_OUTCOME": "The observed synthetic interval meets the applicable verification gates.",
}


def _reject_labels(value: object) -> None:
    if type(value) is dict:
        for key, item in value.items():
            normalized = "".join(char for char in key.casefold() if char.isalnum())
            if normalized in _GROUND_TRUTH_KEYS:
                raise ValueError("evaluation labels are not research decision inputs")
            _reject_labels(item)
    elif type(value) is list:
        for item in value:
            _reject_labels(item)


def _snapshot(observations: object) -> tuple[list, str]:
    if not any(type(observations) is kind for kind in (dict, list, tuple, EvidenceObservation)):
        raise ValueError("invalid observation input")
    items, digest = _evidence_snapshot(observations)
    for item in items:
        _reject_labels(item.telemetry if type(item) is EvidenceObservation else item)
    items.sort(key=lambda item: _hash(asdict(item) if type(item) is EvidenceObservation else item))
    return items, digest


def pipeline_evidence_digest(observations: object) -> str:
    """Compute the exact normalized-input binding for the trusted producer."""
    return _snapshot(observations)[1]


def _stage(status: str, purpose: str, reasons: Any = (), missing: Any = (),
           fingerprint: str | None = None, *, mode: str | None = None,
           provenance: str | None = None) -> StageFinding:
    codes = tuple(sorted({str(reason) for reason in reasons}))
    explanation = next((_REASON_EXPLANATIONS[code] for code in codes if code in _REASON_EXPLANATIONS),
                       f"{purpose} reports {status.replace('_', ' ').lower()}.")
    return StageFinding(status, explanation, codes, tuple(sorted({str(reason) for reason in missing})),
                        fingerprint, mode, provenance)


def _result(result: PipelineResult) -> PipelineResult:
    return replace(result, evaluation_id=_hash(result.to_dict()))


def _blocked(at: datetime | None, reason: str, digest: str | None = None) -> PipelineResult:
    skipped = StageFinding("NOT_EVALUATED", "The pipeline prerequisites were not met.", (reason,), (reason,))
    denied = StageFinding("NOT_EVALUATED", "Dry-run authorization was not evaluated.", (reason,), (reason,))
    verification = StageFinding("UNVERIFIED", "Verification prerequisites were not met.", (reason,), (reason,))
    return _result(PipelineResult("", at.isoformat() if at else None, None, digest, None, None, None, None, None,
                                  skipped, skipped, skipped, denied, verification, ("REVIEW_INPUT_AND_PROVENANCE",)))


def evaluate_research_pipeline(request: PipelineRequest, context: PipelineContext, *,
                               reference_time: datetime) -> PipelineResult:
    """Evaluate one offline case. A separate observation clock is allowed only for E5."""
    now = None
    try:
        now = _utc(reference_time)
        if type(request) is not PipelineRequest or type(context) is not PipelineContext:
            return _blocked(now, "INVALID_PIPELINE_INPUT")
        observations, digest = _snapshot(request.observations)
        binding = context.provenance
        if (type(binding) is not ProvenanceBinding or type(binding.source) is not SourceProvenance
                or _digest(binding.evidence_input_sha256) != digest):
            return _blocked(now, "TRUSTED_PROVENANCE_BINDING_REQUIRED", digest)
        registry = _registry_snapshot(context.evidence)
    except (TypeError, ValueError, RuntimeError, OverflowError):
        return _blocked(now, "INVALID_PIPELINE_INPUT")

    e1 = evaluate_evidence_reliability(observations, registry, now)
    e4 = evaluate_defensive_authorization(
        observations, request.proposal, reference_time=now, mode=EvaluationMode.DRY_RUN,
        evidence_context=registry, attribution_context=context.attribution, policy=context.policy,
        authorization_context=None if binding.source is SourceProvenance.PUBLIC_DATASET else context.authorization,
    )
    e3 = e4.proportionality
    e2 = None
    if (e3 is not None and e3.scope_status == "SINGLE_IP" and e3.proposed_action is not None
            and Finding.INVALID_INPUT not in e3.reason_codes
            and Finding.INVALID_POLICY_CONTEXT not in e3.reason_codes):
        # Reuse the same inputs and clock for the detailed attribution projection.
        e2 = evaluate_source_attribution(observations, e3.proposed_action.targets[0], reference_time=now,
                                         evidence_context=registry, validation_context=context.attribution)
    checks = []
    if e1.missing_fields:
        checks.append("EVIDENCE_FIELDS_MISSING")
    if e1.malformed_fields:
        checks.append("EVIDENCE_FIELDS_MALFORMED")
    evidence = _stage(e1.overall_reliability.value, "Evidence reliability", e1.reason_codes, checks)
    if e2:
        attribution = _stage(e2.tier.value, "Source attribution", e2.reason_codes,
                             _ATTRIBUTION_PREREQUISITES.intersection(e2.reason_codes), e2.evidence_bundle_sha256)
    else:
        prerequisite = "ATTRIBUTION_INPUTS_INVALID" if e3 and e3.scope_status == "SINGLE_IP" else "SINGLE_TARGET_REQUIRED"
        attribution = _stage("NOT_EVALUATED", "Attribution", (prerequisite,), (prerequisite,))
    proportionality = (_stage(e3.decision.value, "Action proportionality", e3.reason_codes, e3.missing_information,
                              e3.assessment_sha256) if e3 else _stage("NOT_EVALUATED", "Proportionality"))
    auth_reasons = e4.reasons + (("PUBLIC_DATASET_APPROVALS_DISABLED",) if binding.source is SourceProvenance.PUBLIC_DATASET else ())
    authorization = _stage(e4.decision.value, "Dry-run authorization", auth_reasons, e4.missing, e4.decision_sha256,
                           mode=e4.mode.value if e4.mode else None)

    e5 = None
    if binding.source is SourceProvenance.OPERATIONAL_RECORD:
        verification = _stage("UNVERIFIED", "Live outcome verification",
                              ("LIVE_OUTCOME_UNVERIFIED",), ("LIVE_OUTCOME_UNVERIFIED",))
    elif request.simulation_observations is None:
        verification = _stage("PENDING", "Simulation verification", ("OBSERVATIONS_NOT_SUPPLIED",), ("OBSERVATIONS_NOT_SUPPLIED",))
    else:
        simulation = context.simulation
        reason = None
        if binding.source is not SourceProvenance.SYNTHETIC:
            reason = "SYNTHETIC_PROVENANCE_REQUIRED"
        elif e4.decision is not AuthorizationDecision.AUTHORIZED_IN_DRY_RUN or e4.binding_sha256 is None:
            reason = "DISRUPTIVE_DRY_RUN_BINDING_REQUIRED"
        elif type(simulation) is not SimulationContext:
            reason = "TRUSTED_SIMULATION_CONTEXT_REQUIRED"
        else:
            try:
                observed_at = _utc(simulation.verification_time)
                if observed_at < now:
                    raise ValueError("verification clock predates decision")
            except (TypeError, ValueError, OverflowError):
                reason = "INVALID_SIMULATION_CLOCK"
        if reason:
            verification = _stage("UNVERIFIED", "Simulation verification", (reason,), (reason,))
        else:
            e5 = evaluate_enforcement_verification(simulation.plan, request.simulation_observations, authorization=e4,
                                                   context=simulation.observers, mode=ObservationMode.SIMULATION,
                                                   reference_time=observed_at)
            verification = _stage(e5.decision.value, "Synthetic outcome verification", e5.reasons,
                                  ("ADMISSIBLE_SIMULATION_EVIDENCE_REQUIRED",) if e5.decision.value in
                                  ("UNVERIFIED", "PARTIALLY_VERIFIED") else (), e5.decision_sha256,
                                  mode=e5.mode.value if e5.mode else None,
                                  provenance=e5.provenance.value if e5.provenance else None)

    steps = {"REVIEW_OFFLINE_FINDINGS"}
    if evidence.status != "HIGH" or attribution.status != "CONFIRMED":
        steps.add("COLLECT_AUTHENTICATED_EVIDENCE")
    if e3 and e3.suggested_alternatives:
        steps.add("REASSESS_ALTERNATIVES_OFFLINE")
    if binding.source is SourceProvenance.OPERATIONAL_RECORD:
        steps.add("REVIEW_INDEPENDENT_LIVE_OUTCOME_REQUIREMENTS")
    elif verification.status in ("PENDING", "UNVERIFIED", "PARTIALLY_VERIFIED"):
        steps.add("REVIEW_SIMULATION_EVIDENCE_REQUIREMENTS")
    if verification.status == "VERIFIED_HARMFUL":
        steps.add("REVIEW_SIMULATED_SERVICE_IMPACT")
    return _result(PipelineResult("", now.isoformat(), binding.source, digest, e3.policy_sha256 if e3 else None,
                                  e3.upstream_context_sha256 if e3 else None, e4.authorization_context_sha256,
                                  e5.context_sha256 if e5 else None, e5.evaluated_at if e5 else None,
                                  evidence, attribution, proportionality, authorization, verification, tuple(sorted(steps))))


def evaluate_research_batch(cases: list[PipelineCase] | tuple[PipelineCase, ...], *,
                            reference_time: datetime) -> tuple[PipelineResult, ...]:
    """Preserve case order, isolate malformed cases, and reject oversized batches."""
    if not (type(cases) is list or type(cases) is tuple) or len(cases) > _MAX_BATCH:
        return (_blocked(None, "INVALID_OR_OVERSIZED_BATCH"),)
    return tuple(evaluate_research_pipeline(case.request, case.context, reference_time=reference_time)
                 if type(case) is PipelineCase else _blocked(None, "INVALID_PIPELINE_CASE") for case in tuple(cases))
