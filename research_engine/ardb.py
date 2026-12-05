"""Deterministic ARDB-v1 fixtures and offline case construction."""

from __future__ import annotations

import hashlib
import json
import random
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import (
    ActionKind, ActionRule, AddressRole, ApprovalDisposition, ApprovalRecord, AssetAssociation,
    AttributionValidationContext, AuthorityScope, AuthorizationContext, AuthorizationDecision, AuthorizerGrant,
    AuthorizerRole, AvailabilityCheck, Criticality, EnforcementCapability, EvaluationMode, Measurement,
    ObservationMode, ObservationPhase, ObserverRole, PipelineContext, PipelineRequest, Provenance,
    ProvenanceBinding, ProportionalityDecision, ProportionalityPolicy, ProposedAction, ReviewedIntent,
    SimulationContext, SourceProvenance, TargetInventory, ThreatReview, TrustedSensorRecord,
    TrustedValidationContext, VerificationContext, VerificationObservation, VerificationObserver, VerificationPlan,
    action_proposal_digest, authorization_binding_digest, compute_hmac_signature, compute_payload_digest,
    evaluate_action_proportionality, evaluate_defensive_authorization, evaluate_source_attribution,
    pipeline_evidence_digest, sign_verification_observation, verification_binding_digest,
)


_SCENARIOS = (
    "legitimate", "attack_indicators", "legitimate_suspicious", "vpn_ambiguity", "authorized_testing",
    "unauthenticated", "integrity_failure", "stale", "duplicate", "conflicting_sensors", "shared_identity",
    "dynamic_identity", "incorrect_attribution", "protected", "excessive_duration", "withdrawn_approval",
    "simulated_success", "simulated_ineffective", "simulated_harm", "missing_verification", "simulated_recovery",
)
_PARTITIONS = {"development": (700, 714_923, 51), "holdout": (300, 982_441, 100), "presentation": (3, 159_227, 2)}
_PRESENTATION = ("simulated_success", "protected", "simulated_harm")
_EPOCH = datetime(2026, 11, 1, tzinfo=timezone.utc)
_SIMULATIONS = {"simulated_success": "successful", "simulated_ineffective": "ineffective",
                "simulated_harm": "harmful", "missing_verification": "incomplete", "simulated_recovery": "recovery"}


def _key(scenario_id: str, sensor: str) -> str:
    return f"PUBLIC_SYNTHETIC_ARDB_FIXTURE::{scenario_id}::{sensor}"


def generate_scenarios(partition: str):
    """Yield scenario records and separate authored truth. Groups never cross splits."""
    count, seed, network = _PARTITIONS[partition]
    rng = random.Random(seed)
    order = list(_SCENARIOS)
    rng.shuffle(order)
    for index in range(count):
        outcome = _PRESENTATION[index] if partition == "presentation" else order[index % len(order)]
        scenario_id = f"ardb-v1-{partition}-{index:04d}"
        prefix = {51: "198.51.100", 100: "203.0.113", 2: "192.0.2"}[network]
        target = f"{prefix}.{1 + (index + rng.randrange(1, 190)) % 199}"
        alternative = f"{prefix}.240"
        destination = f"{prefix}.250"
        clock = _EPOCH + timedelta(days={51: 0, 100: 12, 2: 24}[network], minutes=index * 3)
        verdict = {"legitimate": "BENIGN", "authorized_testing": "AUTHORIZED_TESTING", "legitimate_suspicious": "SUSPICIOUS"}.get(outcome, "MALICIOUS")
        signature = "SERVICE_OBSERVATION" if outcome == "legitimate" else "PORT_SCAN"
        delays = sorted(rng.sample(range(4, 49), 10), reverse=True)
        observations = []
        for j, delay in enumerate(delays):
            sensor = ("flow", "edge")[(j + (index if partition == "holdout" else 0)) % 2]
            event = {"event_id": f"{scenario_id}-{j:02d}", "sensor_id": sensor,
                     "provenance_host": f"fixture-{sensor}", "collector_id": f"fixture-collector-{sensor}",
                     "source_ip": target, "target_ip": destination, "signature": signature,
                     "verdict": "BENIGN" if outcome == "conflicting_sensors" and sensor == "edge" else verdict,
                     "timestamp": (clock - timedelta(seconds=delay + (600 if outcome == "stale" else 0))).isoformat(),
                     "telemetry": {"packet_count": rng.randrange(20, 700),
                                   "protocol": ("TCP", "UDP")[index % 2] if partition == "holdout" else "TCP"}}
            if outcome != "unauthenticated":
                event["payload_sha256"] = compute_payload_digest(event)
                event["hmac_signature"] = compute_hmac_signature(event, _key(scenario_id, sensor))
            if outcome == "integrity_failure" and j == 0:
                event["telemetry"]["packet_count"] += 1
            observations.append(dict(observations[0]) if outcome == "duplicate" and j >= 2 else event)
        control = {"reference_time": clock.isoformat(), "target": alternative if outcome == "incorrect_attribution" else target,
                   "duration_seconds": 240 if outcome == "excessive_duration" else 30,
                   "protected": outcome == "protected", "review_intent": verdict if verdict in {"BENIGN", "AUTHORIZED_TESTING"} else
                   "BENIGN" if outcome == "legitimate_suspicious" else "MALICIOUS",
                   "address_role": "SHARED" if outcome in {"shared_identity", "vpn_ambiguity"} else
                   "DYNAMIC" if outcome == "dynamic_identity" else "DIRECT",
                   "withdrawal": outcome == "withdrawn_approval", "simulation_fixture": _SIMULATIONS.get(outcome)}
        rows = [{"record_id": f"{scenario_id}:row:{j:02d}", "scenario_id": scenario_id, "partition": partition,
                 "source_provenance": "SYNTHETIC", "experimental_fixture": True, "event": event,
                 **({"fixture_context": control} if j == 0 else {})} for j, event in enumerate(observations)]
        yield rows, {"scenario_id": scenario_id, "partition": partition, "synthetic_scenario": outcome,
                     "record_ids": [row["record_id"] for row in rows]}


def _jsonline(value: dict) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n"


def write_benchmark(output: Path) -> dict:
    """Write deterministically into a new directory; refuse to overwrite fixtures."""
    output.mkdir(parents=True, exist_ok=False)
    manifest = {"dataset": "ARDB-v1", "source_provenance": "SYNTHETIC", "experimental_fixture": True,
                "seeds": {name: item[1] for name, item in _PARTITIONS.items()}, "partitions": {}, "files": {}}
    with (output / "ground_truth.jsonl").open("x", encoding="utf-8", newline="\n") as truth_file:
        for partition, config in _PARTITIONS.items():
            path = output / f"ardb_{partition}.jsonl"
            distribution = {name: 0 for name in _SCENARIOS}
            with path.open("x", encoding="utf-8", newline="\n") as events_file:
                for rows, truth in generate_scenarios(partition):
                    distribution[truth["synthetic_scenario"]] += 1
                    truth_file.write(_jsonline(truth))
                    events_file.writelines(_jsonline(row) for row in rows)
            manifest["partitions"][partition] = {"scenarios": config[0], "records": config[0] * 10,
                                                   "scenario_distribution": {k: v for k, v in distribution.items() if v}}
    for path in sorted(output.glob("*.jsonl")):
        with path.open("rb") as stream:
            manifest["files"][path.name] = {"bytes": path.stat().st_size, "sha256": hashlib.file_digest(stream, "sha256").hexdigest()}
    with (output / "dataset_manifest.json").open("x", encoding="utf-8", newline="\n") as stream:
        stream.write(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    return manifest


def build_case(rows: list[dict]) -> tuple[PipelineRequest, PipelineContext, datetime]:
    """Reconstruct trusted experimental inputs from one internally generated group."""
    if len(rows) != 10:
        raise ValueError("an ARDB fixture group must have ten rows")
    group = rows[0]["scenario_id"]
    if any(row.get("experimental_fixture") is not True or row.get("source_provenance") != "SYNTHETIC"
           or row.get("scenario_id") != group for row in rows):
        raise ValueError("inconsistent synthetic fixture group")
    config = rows[0]["fixture_context"]
    observations = [row["event"] for row in rows]
    now = datetime.fromisoformat(config["reference_time"])
    source = observations[0]["source_ip"]
    target = config["target"]
    first, last = now - timedelta(minutes=20), now + timedelta(minutes=15)
    kind, point = ActionKind.BLOCK_IP, "synthetic-boundary"
    proposal = ProposedAction(kind, (target,), config["duration_seconds"], enforcement_point=point)
    registry = TrustedValidationContext(trusted_sensors={name: TrustedSensorRecord(
        name, f"synthetic-domain-{name}", shared_secret=_key(group, name), expected_host=f"fixture-{name}",
        expected_collector_id=f"fixture-collector-{name}") for name in ("flow", "edge")})
    role = AddressRole(config["address_role"])
    if role is AddressRole.DYNAMIC:
        handoff = now - timedelta(seconds=2)
        assets = (AssetAssociation(source, "synthetic-old-holder", first, handoff, role),
                  AssetAssociation(source, "synthetic-subject", handoff, last, role))
    else:
        assets = (AssetAssociation(source, "synthetic-subject", first, last, role),)
    attribution = AttributionValidationContext(associations=assets,
                                              activity_digests=tuple(compute_payload_digest(item) for item in observations))
    e2 = evaluate_source_attribution(observations, target, reference_time=now, evidence_context=registry,
                                     validation_context=attribution)
    proposal_sha = action_proposal_digest(proposal)
    recorded_intent = config["review_intent"]
    intent = ReviewedIntent.AUTHORIZED_TEST if recorded_intent == "AUTHORIZED_TESTING" else ReviewedIntent(recorded_intent)
    reviews = () if e2.evidence_bundle_sha256 is None else (ThreatReview(
        e2.evidence_bundle_sha256, target, observations[0]["signature"], intent,
        (kind,), first, last, proposal_sha256=proposal_sha),)
    policy = ProportionalityPolicy(f"synthetic-policy-{group}", first, last,
        (ActionRule(kind, True, ("PORT_SCAN", "SERVICE_OBSERVATION"), 60, expiry_verified=True,
                    rollback_verified=True, recovery_verified=True), ActionRule(ActionKind.LOG_MONITOR, True)),
        (TargetInventory(target, "synthetic-subject", Criticality.ORDINARY, config["protected"], False, ()),), reviews,
        (EnforcementCapability(proposal_sha, point, "SOURCE_IP", first, last, True, True, True, True),))
    e3 = evaluate_action_proportionality(observations, proposal, reference_time=now, policy=policy,
                                         evidence_context=registry, attribution_context=attribution)
    authorization = None
    if e3.decision is ProportionalityDecision.PROPORTIONATE:
        grant = AuthorizerGrant("synthetic-reviewer", AuthorizerRole.DUTY_AUTHORIZER,
                                 (AuthorityScope(kind, target, point, 60),), first, last)
        record = ApprovalRecord("synthetic-approval", grant.authorizer_id, authorization_binding_digest(e3),
                                ApprovalDisposition.APPROVE, first, last,
                                revoked_at=now if config["withdrawal"] else None)
        authorization = AuthorizationContext(f"synthetic-authority-{group}", first, last, (grant,), (record,))
    context = PipelineContext(ProvenanceBinding(pipeline_evidence_digest(observations), SourceProvenance.SYNTHETIC),
                              registry, attribution, policy, authorization)
    request = PipelineRequest(observations, proposal)
    if config["simulation_fixture"] is None:
        return request, context, now
    e4 = evaluate_defensive_authorization(observations, proposal, mode=EvaluationMode.DRY_RUN, reference_time=now,
        policy=policy, evidence_context=registry, attribution_context=attribution, authorization_context=authorization)
    if e4.decision is not AuthorizationDecision.AUTHORIZED_IN_DRY_RUN:
        return request, context, now
    simulation, measurements = _simulation(group, config["simulation_fixture"], proposal, e4, now, first, last)
    return replace(request, simulation_observations=measurements), replace(context, simulation=simulation), now


def _simulation(group, fixture, proposal, authorization, now, first, last):
    start = now + timedelta(seconds=1)
    rollback = start + timedelta(seconds=10) if fixture == "recovery" else None
    check = AvailabilityCheck("synthetic-availability-probe", True)
    plan = VerificationPlan(group, proposal, authorization.decision_sha256, authorization.binding_sha256,
                            authorization.proportionality.evidence_bundle_sha256, start, (check,), rollback)
    observers = tuple(VerificationObserver(name, f"domain-{name}", f"source-{name}", ObserverRole.INDEPENDENT,
                       Provenance.SYNTHETIC, _key(group, name), f"collector-{name}") for name in ("probe-a", "probe-b"))
    observer_context = VerificationContext(group, first, last, observers, required_availability_checks=(check,))
    pre, post = ObservationPhase.BASELINE, ObservationPhase.AFTER
    description = [(-2, pre, Measurement.MITIGATION, False), (-2, pre, Measurement.AVAILABILITY, True),
                   (4, post, Measurement.MITIGATION, fixture != "ineffective"), (4, post, Measurement.SCOPE, None),
                   (4, post, Measurement.AVAILABILITY, fixture not in {"harmful", "recovery"})]
    if rollback:
        description += [(11, ObservationPhase.RECOVERY, Measurement.ACTION_ACTIVE, False),
                        (11, ObservationPhase.RECOVERY, Measurement.AVAILABILITY, True)]
    measurements = []
    binding = verification_binding_digest(plan)
    for observer in observers[:1] if fixture == "incomplete" else observers:
        for delta, phase, metric, value in description:
            item = VerificationObservation(f"{phase}-{metric}", observer.observer_id, observer.trust_domain,
                observer.source_id, Provenance.SYNTHETIC, ObservationMode.SIMULATION, binding, proposal.targets[0],
                proposal.enforcement_point, start + timedelta(seconds=delta), phase, metric, value,
                check.service if metric is Measurement.AVAILABILITY else None,
                proposal if metric is Measurement.SCOPE else None, collector_id=observer.collector_id)
            measurements.append(replace(item, signature=sign_verification_observation(item, observer.secret)))
    return SimulationContext(plan, observer_context, start + timedelta(seconds=15)), tuple(measurements)
