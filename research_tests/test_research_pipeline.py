import json
import unittest
from dataclasses import replace
from datetime import timedelta

import test_defensive_authorization as e4_fixture
import test_enforcement_verification as e5_fixture
from research_engine import (
    AddressRole, Finding, PipelineCase, PipelineContext, PipelineRequest, ProvenanceBinding,
    SimulationContext, SourceProvenance, evaluate_action_proportionality, evaluate_research_batch,
    evaluate_research_pipeline, pipeline_evidence_digest,
)


class TestResearchPipeline(unittest.TestCase):
    def setUp(self):
        self.fixture = e4_fixture.TestDefensiveAuthorization()
        self.fixture.setUp()
        self.request = PipelineRequest(self.fixture.bundle, self.fixture.proposal)
        self.provenance = ProvenanceBinding(pipeline_evidence_digest(self.request.observations), SourceProvenance.SYNTHETIC)
        self.context = PipelineContext(self.provenance, self.fixture.registry, self.fixture.attribution,
                                       self.fixture.policy, self.fixture.authorization)

    def evaluate(self, request=None, context=None):
        return evaluate_research_pipeline(self.request if request is None else request, self.context if context is None else context,
                                          reference_time=self.fixture.now)

    def test_direct_e3_rejects_custom_root_without_class_callback(self):
        calls = []

        class Custom:
            @property
            def __class__(self):
                calls.append(True)
                raise RuntimeError("unexpected callback")

        result = evaluate_action_proportionality(Custom(), self.fixture.proposal, reference_time=self.fixture.now)
        self.assertIn(Finding.INVALID_INPUT, result.reason_codes)
        self.assertEqual(calls, [])

    def test_bound_favourable_chain_leaves_e5_pending(self):
        result = self.evaluate()
        self.assertEqual((result.evidence_reliability.status, result.source_attribution.status,
                          result.action_proportionality.status, result.dry_run_authorization.status, result.verification.status),
                         ("HIGH", "CONFIRMED", "PROPORTIONATE", "AUTHORIZED_IN_DRY_RUN", "PENDING"))
        self.assertFalse(result.live_enforcement_permitted)
        self.assertFalse(result.action_executed)
        self.assertFalse(result.rollback_executed)

    def test_simulated_positive_and_harmful_outcomes_use_real_e5(self):
        measured = e5_fixture.TestEnforcementVerification()
        measured.setUp()
        context = replace(self.context, simulation=SimulationContext(measured.plan, measured.context, measured.now))
        for impact, status in ((None, "VERIFIED_SAFE_SUCCESS"), ("fictional-auth", "VERIFIED_HARMFUL")):
            result = self.evaluate(replace(self.request, simulation_observations=measured.good(impact=impact)), context)
            self.assertEqual(result.verification.status, status)
            self.assertEqual(result.verification.mode, "SIMULATION")
            self.assertEqual(result.verification.provenance, "SYNTHETIC")
            self.assertFalse(result.live_enforcement_permitted)
            self.assertEqual(result.verification_evaluated_at, measured.now.isoformat())

    def test_protected_target_veto(self):
        attribution = replace(self.fixture.attribution, protected_targets=((self.fixture.target, "private-gateway"),))
        result = self.evaluate(context=replace(self.context, attribution=attribution))
        self.assertEqual(result.dry_run_authorization.status, "DENIED")
        self.assertIn("PROTECTED_TARGET", result.action_proportionality.reasons)
        self.assertNotIn("private-gateway", json.dumps(result.to_dict()))

    def test_uncertain_attribution_and_missing_registry_defer(self):
        association = replace(self.fixture.attribution.associations[0], role=AddressRole.SHARED)
        uncertain = self.evaluate(context=replace(self.context, attribution=replace(self.fixture.attribution, associations=(association,))))
        self.assertEqual(uncertain.source_attribution.status, "AMBIGUOUS")
        self.assertEqual(uncertain.dry_run_authorization.status, "DEFERRED")
        low = self.evaluate(context=replace(self.context, evidence=None))
        self.assertEqual(low.evidence_reliability.status, "LOW")
        self.assertEqual(low.dry_run_authorization.status, "DEFERRED")

    def test_mixed_ipv4_and_ipv4_mapped_sources_still_fail_closed(self):
        mixed = [self.fixture.bundle[0], self.fixture.make_bundle(source_ip=f"::ffff:{self.fixture.target}")[1]]
        result = self.evaluate(replace(self.request, observations=mixed), replace(
            self.context, provenance=replace(self.provenance, evidence_input_sha256=pipeline_evidence_digest(mixed)),
            attribution=self.fixture.attribution_for(mixed)))
        self.assertEqual(result.evidence_reliability.status, "UNRELIABLE")
        self.assertEqual(result.dry_run_authorization.status, "DEFERRED")

    def test_provenance_label_and_substituted_input_do_not_pass_binding(self):
        for context, observations in ((replace(self.context, provenance=None),
                                      [dict(self.fixture.bundle[0], provenance="LIVE_LAB")]),
                                     (self.context, [dict(self.fixture.bundle[0], provenance="SYNTHETIC")])):
            result = self.evaluate(replace(self.request, observations=observations), context)
            self.assertIsNone(result.source_provenance)
            self.assertIn("TRUSTED_PROVENANCE_BINDING_REQUIRED", result.evidence_reliability.reasons)

    def test_evaluation_ground_truth_is_rejected_even_in_nested_telemetry(self):
        observations = [dict(self.fixture.bundle[0], telemetry={"nested": [{"Ground Truth": "malicious"}]})]
        result = self.evaluate(replace(self.request, observations=observations))
        self.assertEqual(result.evidence_reliability.status, "NOT_EVALUATED")
        with self.assertRaises(ValueError):
            pipeline_evidence_digest(observations)

    def test_public_dataset_never_uses_containment_approval(self):
        context = replace(self.context, provenance=replace(self.provenance, source=SourceProvenance.PUBLIC_DATASET))
        result = self.evaluate(replace(self.request, simulation_observations=[]), context)
        self.assertEqual(result.source_provenance, SourceProvenance.PUBLIC_DATASET)
        self.assertEqual(result.dry_run_authorization.status, "DEFERRED")
        self.assertIn("SYNTHETIC_PROVENANCE_REQUIRED", result.verification.reasons)

    def test_live_lab_provenance_never_enables_live_verification(self):
        result = self.evaluate(replace(self.request, simulation_observations=[]), replace(
            self.context, provenance=replace(self.provenance, source=SourceProvenance.LIVE_LAB)))
        self.assertEqual(result.source_provenance, SourceProvenance.LIVE_LAB)
        self.assertEqual(result.verification.status, "UNVERIFIED")
        self.assertFalse(result.live_enforcement_permitted)

    def test_operational_record_binding_never_verifies_a_live_or_simulated_outcome(self):
        context = replace(self.context, provenance=replace(self.provenance, source=SourceProvenance.OPERATIONAL_RECORD))
        for observations in (None, []):
            with self.subTest(observations=observations):
                result = self.evaluate(replace(self.request, simulation_observations=observations), context)
                self.assertEqual(result.source_provenance, SourceProvenance.OPERATIONAL_RECORD)
                self.assertEqual(result.verification.status, "UNVERIFIED")
                self.assertIn("LIVE_OUTCOME_UNVERIFIED", result.verification.reasons)
                self.assertFalse(result.live_enforcement_permitted)
                self.assertFalse(result.action_executed)

    def test_malformed_inputs_and_reversed_order(self):
        good = self.evaluate()
        reordered = self.evaluate(replace(self.request, observations=self.fixture.bundle[::-1]))
        self.assertEqual(good.to_dict(), reordered.to_dict())
        serialized = json.dumps(good.to_dict(), sort_keys=True, allow_nan=False)
        for private in ("synthetic-e4-key", "sensor-1", self.fixture.target, self.fixture.grant.authorizer_id):
            self.assertNotIn(private, serialized)
        invalid = self.evaluate(replace(self.request, observations=[object()]))
        self.assertIn("INVALID_PIPELINE_INPUT", invalid.evidence_reliability.reasons)

    def test_invalid_simulation_clock_does_not_verify(self):
        measured = e5_fixture.TestEnforcementVerification()
        measured.setUp()
        stale = SimulationContext(measured.plan, measured.context, self.fixture.now - timedelta(seconds=1))
        result = self.evaluate(replace(self.request, simulation_observations=measured.good()), replace(self.context, simulation=stale))
        self.assertIn("INVALID_SIMULATION_CLOCK", result.verification.reasons)

    def test_batch_bounds_and_case_isolation(self):
        case = PipelineCase(self.request, self.context)
        results = evaluate_research_batch([case, object(), case], reference_time=self.fixture.now)
        self.assertEqual(results[0], results[2])
        self.assertIn("INVALID_PIPELINE_CASE", results[1].evidence_reliability.reasons)
        oversized, = evaluate_research_batch([case] * 33, reference_time=self.fixture.now)
        self.assertIn("INVALID_OR_OVERSIZED_BATCH", oversized.evidence_reliability.reasons)
