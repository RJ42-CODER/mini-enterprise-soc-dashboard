"""Deterministic synthetic tests. No live infrastructure or enforcement."""

import json
import unittest
from dataclasses import replace
from datetime import datetime, timedelta, timezone, tzinfo

from research_engine import (
    ActionKind as Action, ActionRule, AddressRole, AssetAssociation, AttributionTier,
    AttributionValidationContext, Criticality, Dependency, EnforcementCapability, Finding, ProposedAction,
    ProportionalityDecision as Decision, ProportionalityPolicy, ReliabilityTier,
    ReviewedIntent, TargetInventory, ThreatReview, TrustedSensorRecord, TrustedValidationContext,
    action_proposal_digest, compute_hmac_signature, compute_payload_digest, evaluate_action_proportionality,
    evaluate_evidence_reliability, evaluate_source_attribution,
)


class TestActionProportionality(unittest.TestCase):
    now = datetime(2026, 12, 5, 12, tzinfo=timezone.utc)
    source = "198.51.100.25"
    destination = "192.0.2.51"

    def setUp(self):
        self.start = self.now - timedelta(minutes=10)
        self.end = self.now + timedelta(minutes=20)
        self.registry = TrustedValidationContext(trusted_sensors={
            f"sensor-{i}": TrustedSensorRecord(f"sensor-{i}", f"fixture-domain-{i}",
                                               shared_secret=f"synthetic-e3-key-{i}", expected_host=f"fixture-host-{i}",
                                               expected_collector_id=f"fixture-collector-{i}")
            for i in (1, 2)
        })
        self.bundle = self.make_bundle()
        self.association = AssetAssociation(self.source, "fictional-client", self.start, self.end)
        self.attribution = self.context_for(self.bundle)
        upstream = evaluate_source_attribution(self.bundle, self.source, reference_time=self.now,
                                               evidence_context=self.registry, validation_context=self.attribution)
        self.assertEqual(upstream.tier, AttributionTier.CONFIRMED)
        self.proposal = ProposedAction(Action.BLOCK_IP, (self.source,), 60, enforcement_point="fictional-edge")
        self.review = ThreatReview(upstream.evidence_bundle_sha256, self.source, "PORT_SCAN", ReviewedIntent.MALICIOUS,
                                   (Action.BLOCK_IP,), self.start, self.end,
                                   proposal_sha256=action_proposal_digest(self.proposal))
        self.asset = TargetInventory(self.source, self.association.asset_id, Criticality.ORDINARY, False, False, ())
        self.block_rule = ActionRule(Action.BLOCK_IP, True, ("PORT_SCAN",), 120,
                                     expiry_verified=True, rollback_verified=True, recovery_verified=True)
        self.monitor_rule = ActionRule(Action.LOG_MONITOR, True)
        proposals = [replace(self.proposal, duration_seconds=duration) for duration in (60, 120, 121, 300)]
        reviews = tuple(replace(self.review, proposal_sha256=action_proposal_digest(item)) for item in proposals)
        self.policy = ProportionalityPolicy("synthetic-policy", self.start, self.end,
                                           (self.block_rule, self.monitor_rule), (self.asset,), reviews,
                                           tuple(self.capability(item) for item in proposals))

    def capability(self, proposal):
        scope = "SOURCE_IP" if proposal.kind is Action.BLOCK_IP else "SOURCE_IP_AND_SERVICE"
        return EnforcementCapability(action_proposal_digest(proposal), proposal.enforcement_point, scope,
                                     self.start, self.end, True, True, True, True)

    def make_bundle(self, **changes):
        bundle = []
        for i in (1, 2):
            item = {"observation_id": f"event-{i}", "sensor_id": f"sensor-{i}",
                    "collector_id": f"fixture-collector-{i}", "provenance_host": f"fixture-host-{i}",
                    "source_ip": self.source, "target_ip": self.destination, "signature": "PORT_SCAN",
                    "verdict": "SUSPICIOUS", "timestamp": (self.now - timedelta(seconds=20)).isoformat(), **changes}
            item["payload_sha256"] = compute_payload_digest(item)
            item["hmac_signature"] = compute_hmac_signature(item, f"synthetic-e3-key-{i}")
            bundle.append(item)
        return bundle

    def context_for(self, bundle):
        return AttributionValidationContext(associations=(self.association,),
                                            activity_digests=tuple(compute_payload_digest(item) for item in bundle))

    def evaluate(self, **changes):
        return evaluate_action_proportionality(**{
            "observations": self.bundle, "proposal": self.proposal, "reference_time": self.now,
            "policy": self.policy, "evidence_context": self.registry, "attribution_context": self.attribution, **changes,
        })

    def assert_finding(self, result, decision, finding):
        self.assertEqual(result.decision, decision)
        self.assertIn(finding, result.reason_codes)
        self.assertFalse(result.action_authorized)
        self.assertFalse(result.action_executed)

    def with_asset(self, **changes):
        return self.evaluate(policy=replace(self.policy, inventory=(replace(self.asset, **changes),)))

    def with_rule(self, **changes):
        return self.evaluate(policy=replace(self.policy, rules=(replace(self.block_rule, **changes), self.monitor_rule)))

    def with_review(self, **changes):
        return self.evaluate(policy=replace(self.policy, reviews=(replace(self.review, **changes),)))

    def test_reliable_attributed_bounded_action(self):
        result = self.evaluate()
        self.assert_finding(result, Decision.PROPORTIONATE, Finding.PREREQUISITES_SATISFIED)
        self.assertEqual(result.e1_reliability, ReliabilityTier.HIGH)
        self.assertEqual(result.e2_attribution, AttributionTier.CONFIRMED)
        self.assertEqual(result.reviewed_intent, ReviewedIntent.MALICIOUS)
        self.assertEqual(result.duration_status, "WITHIN_POLICY")
        self.assertEqual(result.reversibility_status, "CAPABILITY_VERIFIED_ONLY")

    def test_insufficient_evidence(self):
        self.assert_finding(self.evaluate(evidence_context=None), Decision.DEFER, Finding.EVIDENCE_INSUFFICIENT)

    def test_ambiguous_attribution(self):
        context = replace(self.attribution, associations=(replace(self.association, role=AddressRole.NAT),))
        result = self.evaluate(attribution_context=context)
        self.assert_finding(result, Decision.DEFER, Finding.ATTRIBUTION_INSUFFICIENT)
        self.assertEqual(result.e2_attribution, AttributionTier.AMBIGUOUS)

    def test_unattributable_source(self):
        result = self.evaluate(attribution_context=None)
        self.assert_finding(result, Decision.DEFER, Finding.ATTRIBUTION_INSUFFICIENT)
        self.assertEqual(result.e2_attribution, AttributionTier.UNATTRIBUTABLE)

    def test_fabricated_assessment_is_rejected(self):
        result = self.evaluate(upstream_assessment={"tier": "CONFIRMED", "e1_reliability": "HIGH"})
        self.assert_finding(result, Decision.DISPROPORTIONATE, Finding.UPSTREAM_ASSESSMENT_REJECTED)

    def test_real_upstream_assessment_cannot_replace_evidence(self):
        e1 = evaluate_evidence_reliability(self.bundle, self.registry, self.now)
        result = self.evaluate(observations=e1)
        self.assert_finding(result, Decision.DISPROPORTIONATE, Finding.UPSTREAM_ASSESSMENT_REJECTED)

    def test_resigned_evidence_substitution_invalidates_review(self):
        bundle = self.make_bundle(telemetry={"packet_count": 30})
        result = self.evaluate(observations=bundle, attribution_context=self.context_for(bundle))
        self.assertEqual(result.e2_attribution, AttributionTier.CONFIRMED)
        self.assert_finding(result, Decision.DEFER, Finding.THREAT_REVIEW_MISSING_OR_STALE)
        self.assertNotEqual(result.evidence_bundle_sha256, self.evaluate().evidence_bundle_sha256)

    def test_target_substitution_disables_upstream_attribution(self):
        result = self.evaluate(proposal=replace(self.proposal, targets=(self.destination,)))
        self.assert_finding(result, Decision.DEFER, Finding.ATTRIBUTION_INSUFFICIENT)

    def test_stale_evidence_is_recomputed(self):
        result = self.evaluate(reference_time=self.now + timedelta(minutes=6))
        self.assert_finding(result, Decision.DEFER, Finding.EVIDENCE_INSUFFICIENT)

    def test_stale_review_does_not_establish_intent(self):
        self.assert_finding(self.with_review(valid_until=self.now), Decision.DEFER, Finding.THREAT_REVIEW_MISSING_OR_STALE)

    def test_unsupported_action_type(self):
        for action in ("UNBLOCK_IP", "RATE_LIMIT", "DELETE_ASSET"):
            with self.subTest(action=action):
                self.assert_finding(self.evaluate(proposal=replace(self.proposal, kind=action)),
                                    Decision.DISPROPORTIONATE, Finding.UNSUPPORTED_ACTION)

    def test_enforcement_capability_unavailable(self):
        self.assert_finding(self.with_rule(available=False), Decision.DISPROPORTIONATE, Finding.CAPABILITY_UNAVAILABLE)

    def test_enforcement_capability_unknown(self):
        self.assert_finding(self.with_rule(available=None), Decision.DEFER, Finding.CAPABILITY_UNVERIFIED)

    def test_threat_action_mismatch(self):
        self.assert_finding(self.with_rule(allowed_threats=("OTHER",)), Decision.DISPROPORTIONATE, Finding.THREAT_ACTION_MISMATCH)

    def test_review_cannot_relabel_signed_threat_to_make_it_fit(self):
        policy = replace(self.policy, rules=(replace(self.block_rule, allowed_threats=("OTHER",)),),
                         reviews=(replace(self.review, threat="OTHER"),))
        self.assert_finding(self.evaluate(policy=policy), Decision.DISPROPORTIONATE, Finding.THREAT_ACTION_MISMATCH)

    def test_protected_router_server_and_soc(self):
        for i, label in enumerate(("fictional-router", "fictional-server", "fictional-soc"), start=10):
            with self.subTest(label=label):
                ip = f"192.0.2.{i}"
                assets = (TargetInventory(ip, label, Criticality.CRITICAL, True, False, ()),)
                result = self.evaluate(proposal=replace(self.proposal, targets=(ip,)),
                                       policy=replace(self.policy, inventory=assets))
                self.assert_finding(result, Decision.DISPROPORTIONATE, Finding.PROTECTED_TARGET)

    def test_unknown_protection_status(self):
        result = self.with_asset(protected=None)
        self.assert_finding(result, Decision.DEFER, Finding.PROTECTION_UNKNOWN)
        self.assertEqual(result.protection_status, "UNKNOWN")

    def test_missing_asset_criticality(self):
        self.assert_finding(self.with_asset(criticality=None), Decision.DEFER, Finding.CRITICALITY_UNKNOWN)

    def test_invalid_asset_criticality(self):
        self.assert_finding(self.with_asset(criticality="ordinary"), Decision.DISPROPORTIONATE, Finding.INVALID_POLICY_CONTEXT)

    def test_high_criticality_even_if_unprotected(self):
        self.assert_finding(self.with_asset(criticality=Criticality.HIGH), Decision.DISPROPORTIONATE,
                            Finding.HIGH_CRITICALITY_TARGET)

    def test_critical_dependencies_override_favorable_assessments(self):
        dependency = Dependency("fictional-auth", "AUTHENTICATION", (Action.BLOCK_IP,))
        result = self.with_asset(dependencies=(dependency,))
        self.assert_finding(result, Decision.DISPROPORTIONATE, Finding.COLLATERAL_IMPACT)
        self.assertEqual(result.affected_dependencies, (dependency.label,))

    def test_unknown_dependencies_defer(self):
        for deps in (None, (Dependency("unknown-dependency", "DEPENDENT_ASSET", None),)):
            with self.subTest(deps=deps):
                self.assert_finding(self.with_asset(dependencies=deps), Decision.DEFER, Finding.DEPENDENCIES_UNKNOWN)

    def test_shared_infrastructure(self):
        self.assert_finding(self.with_asset(shared=True), Decision.DISPROPORTIONATE, Finding.SHARED_TARGET)

    def test_subnet_scope_is_excessive(self):
        result = self.evaluate(proposal=replace(self.proposal, targets=("198.51.100.0/24",)))
        self.assert_finding(result, Decision.DISPROPORTIONATE, Finding.EXCESSIVE_SCOPE)

    def test_multiple_targets_are_excessive(self):
        result = self.evaluate(proposal=replace(self.proposal, targets=(self.source, self.destination)))
        self.assert_finding(result, Decision.DISPROPORTIONATE, Finding.EXCESSIVE_SCOPE)

    def test_excessive_duration_suggests_bounded_reduction(self):
        result = self.evaluate(proposal=replace(self.proposal, duration_seconds=121))
        self.assert_finding(result, Decision.MODIFICATION_REQUIRED, Finding.EXCESSIVE_DURATION)
        self.assertEqual(result.suggested_alternatives, (replace(self.proposal, duration_seconds=120),))
        self.assertEqual(self.evaluate(proposal=result.suggested_alternatives[0]).decision, Decision.PROPORTIONATE)

    def test_indefinite_duration_rejected(self):
        self.assert_finding(self.evaluate(proposal=replace(self.proposal, duration_seconds=None)),
                            Decision.DISPROPORTIONATE, Finding.INDEFINITE_DURATION)

    def test_invalid_duration_rejected(self):
        for duration in (True, -1, 0, "60", 1.5, 2**80):
            with self.subTest(duration=duration):
                self.assert_finding(self.evaluate(proposal=replace(self.proposal, duration_seconds=duration)),
                                    Decision.DISPROPORTIONATE, Finding.INVALID_DURATION)

    def test_duration_at_policy_limit(self):
        result = self.evaluate(proposal=replace(self.proposal, duration_seconds=120))
        self.assert_finding(result, Decision.PROPORTIONATE, Finding.PREREQUISITES_SATISFIED)

    def test_missing_rollback_capability(self):
        self.assert_finding(self.with_rule(rollback_verified=None), Decision.DEFER, Finding.ROLLBACK_UNVERIFIED)

    def test_untrusted_rollback_claims_have_no_effect(self):
        bundle = [dict(item, rollback_verified=True, recovery_verified=True) for item in self.bundle]
        policy = replace(self.policy, rules=(replace(self.block_rule, rollback_verified=None), self.monitor_rule))
        self.assert_finding(self.evaluate(observations=bundle, policy=policy), Decision.DEFER, Finding.ROLLBACK_UNVERIFIED)

    def test_explicitly_unavailable_recovery_is_hard_failure(self):
        self.assert_finding(self.with_rule(recovery_verified=False), Decision.DISPROPORTIONATE, Finding.RECOVERY_UNAVAILABLE)

    def test_unsafe_duration_suggestion_is_suppressed(self):
        policy = replace(self.policy, valid_until=self.now + timedelta(seconds=90), rules=(self.block_rule,))
        result = self.evaluate(policy=policy, proposal=replace(self.proposal, duration_seconds=300))
        self.assert_finding(result, Decision.DEFER, Finding.POLICY_HORIZON_INSUFFICIENT)
        self.assertEqual(result.suggested_alternatives, ())

    def test_monitoring_recommendation_under_uncertainty(self):
        result = self.evaluate(evidence_context=None)
        self.assertEqual(result.suggested_alternatives, (ProposedAction(Action.LOG_MONITOR, (self.source,)),))
        self.assertEqual(result.follow_up, ("ANALYST_REVIEW", "COLLECT_ADDITIONAL_EVIDENCE"))
        self.assertFalse(result.action_authorized)

    def test_unsupported_monitoring_alternative_is_not_suggested(self):
        policy = replace(self.policy, rules=(self.block_rule, replace(self.monitor_rule, available=False)))
        self.assertEqual(self.evaluate(policy=policy, evidence_context=None).suggested_alternatives, ())

    def test_malformed_ip_and_network_inputs(self):
        for address in ("999.0.0.1", "198.51.100.9/24", "198.51.100.0/99", "fe80::1%eth0", "example.invalid"):
            with self.subTest(address=address):
                self.assert_finding(self.evaluate(proposal=replace(self.proposal, targets=(address,))),
                                    Decision.DISPROPORTIONATE, Finding.INVALID_INPUT)

    def test_invalid_trusted_policy_type_and_interval(self):
        for policy in ({"available": True}, replace(self.policy, valid_from=self.end)):
            with self.subTest(policy=policy):
                self.assert_finding(self.evaluate(policy=policy), Decision.DISPROPORTIONATE, Finding.INVALID_POLICY_CONTEXT)

    def test_conflicting_policy_rules(self):
        policy = replace(self.policy, rules=(self.block_rule, replace(self.block_rule, max_duration_seconds=90)))
        self.assert_finding(self.evaluate(policy=policy), Decision.DISPROPORTIONATE, Finding.INVALID_POLICY_CONTEXT)

    def test_conflicting_normalized_inventory_records(self):
        conflict = replace(self.asset, ip=f"::ffff:{self.source}", protected=True)
        policy = replace(self.policy, inventory=(self.asset, conflict))
        self.assert_finding(self.evaluate(policy=policy), Decision.DISPROPORTIONATE, Finding.INVALID_POLICY_CONTEXT)

    def test_future_conflicting_review_in_action_window(self):
        next_review = replace(self.review, intent=ReviewedIntent.AUTHORIZED_TEST, valid_from=self.now + timedelta(seconds=10))
        policy = replace(self.policy, reviews=(self.review, next_review))
        self.assert_finding(self.evaluate(policy=policy), Decision.DISPROPORTIONATE, Finding.THREAT_REVIEW_CONFLICT)

    def test_order_independence(self):
        policy = replace(self.policy, rules=self.policy.rules[::-1])
        self.assertEqual(self.evaluate().to_dict(), self.evaluate(observations=self.bundle[::-1], policy=policy).to_dict())

    def test_serialization_and_assessment_binding(self):
        result = self.evaluate()
        encoded = json.dumps(result.to_dict(), sort_keys=True, allow_nan=False)
        self.assertEqual(encoded, json.dumps(self.evaluate().to_dict(), sort_keys=True, allow_nan=False))
        self.assertNotIn("synthetic-e3-key", encoded)
        for change in ({"proposal": replace(self.proposal, duration_seconds=61)},
                       {"reference_time": self.now + timedelta(seconds=1)},
                       {"policy": replace(self.policy, policy_id="different-policy")},
                       {"observations": [dict(item, reported_confidence=0.9) for item in self.bundle]}):
            self.assertNotEqual(result.assessment_sha256, self.evaluate(**change).assessment_sha256)

    def test_equivalent_ip_spellings_cannot_bypass_protection(self):
        policy = replace(self.policy, inventory=(replace(self.asset, protected=True),))
        for ip in (self.source, f"::ffff:{self.source}", f"::ffff:{self.source}/128"):
            with self.subTest(ip=ip):
                result = self.evaluate(policy=policy, proposal=replace(self.proposal, targets=(ip,)))
                self.assert_finding(result, Decision.DISPROPORTIONATE, Finding.PROTECTED_TARGET)

    def test_mapped_range_cannot_hide_protected_ipv4(self):
        policy = replace(self.policy, inventory=(replace(self.asset, protected=True),))
        result = self.evaluate(policy=policy, proposal=replace(self.proposal, targets=("::ffff:198.51.100.0/120",)))
        self.assert_finding(result, Decision.DISPROPORTIONATE, Finding.PROTECTED_TARGET)
        self.assertIn(Finding.EXCESSIVE_SCOPE, result.reason_codes)

    def test_high_detection_confidence_does_not_replace_e1(self):
        bundle = [dict(item, reported_confidence=1.0) for item in self.bundle]
        self.assert_finding(self.evaluate(observations=bundle, evidence_context=None), Decision.DEFER,
                            Finding.EVIDENCE_INSUFFICIENT)

    def test_historical_reputation_cannot_supply_malicious_intent(self):
        bundle = [dict(item, historical_reputation="malicious", previous_alert_count=100_000) for item in self.bundle]
        policy = replace(self.policy, reviews=())
        self.assert_finding(self.evaluate(observations=bundle, policy=policy), Decision.DEFER,
                            Finding.THREAT_REVIEW_MISSING_OR_STALE)

    def test_authorized_test_is_hard_failure(self):
        self.assert_finding(self.with_review(intent=ReviewedIntent.AUTHORIZED_TEST), Decision.DISPROPORTIONATE,
                            Finding.NON_MALICIOUS_ACTIVITY)

    def test_malicious_intent_does_not_establish_necessity(self):
        self.assert_finding(self.with_review(necessary_actions=()), Decision.DEFER, Finding.NECESSITY_UNVERIFIED)

    def test_invalid_or_oversized_structures(self):
        for observations in ([self.bundle[0]] * 257, {"reported_confidence": object()}, self.make_bundle() + ["invalid"]):
            with self.subTest(size=len(observations)):
                self.assert_finding(self.evaluate(observations=observations), Decision.DISPROPORTIONATE, Finding.INVALID_INPUT)

    def test_upstream_protection_overrides_explicit_local_unprotected_status(self):
        context = replace(self.attribution, protected_targets=((self.source, "fictional-protected"),))
        result = self.evaluate(attribution_context=context)
        self.assert_finding(result, Decision.DISPROPORTIONATE, Finding.PROTECTED_TARGET)
        self.assertEqual(result.e2_attribution, AttributionTier.CONFIRMED)
        self.assertEqual(result.suggested_alternatives, ())

    def test_identity_reassignment_before_action_expiry_defers(self):
        transition = self.now + timedelta(seconds=15)
        context = replace(self.attribution, associations=(replace(self.association, valid_until=transition),
                          replace(self.association, valid_from=transition, asset_id="different-asset")))
        result = self.evaluate(attribution_context=context)
        self.assertEqual(result.e2_attribution, AttributionTier.CONFIRMED)
        self.assert_finding(result, Decision.DEFER, Finding.IDENTITY_HORIZON_UNVERIFIED)

    def test_inventory_identity_must_match_upstream_asset(self):
        self.assert_finding(self.with_asset(asset_id="different-asset"), Decision.DISPROPORTIONATE,
                            Finding.INVENTORY_IDENTITY_MISMATCH)

    def test_app_reject_requires_exact_reviewed_service(self):
        app = ProposedAction(Action.APP_REJECT, (self.source,), 60, "fictional-web", enforcement_point="fictional-proxy")
        rule = replace(self.block_rule, kind=Action.APP_REJECT, service=app.service)
        review = replace(self.review, necessary_actions=(Action.APP_REJECT,), service=app.service,
                         proposal_sha256=action_proposal_digest(app))
        policy = replace(self.policy, rules=(rule,), reviews=(review,), capabilities=(self.capability(app),))
        self.assertEqual(self.evaluate(proposal=app, policy=policy).decision, Decision.PROPORTIONATE)
        policy = replace(policy, reviews=(replace(review, service="other-service"),))
        self.assert_finding(self.evaluate(proposal=app, policy=policy), Decision.DISPROPORTIONATE,
                            Finding.THREAT_ACTION_MISMATCH)

    def test_auth_throttle_requires_policy_floor(self):
        throttle = ProposedAction(Action.AUTH_THROTTLE, (self.source,), 30, "fictional-auth", 20, "fictional-idp")
        rule = replace(self.block_rule, kind=Action.AUTH_THROTTLE, service=throttle.service, minimum_rate_per_minute=20)
        review = replace(self.review, necessary_actions=(Action.AUTH_THROTTLE,), service=throttle.service,
                         proposal_sha256=action_proposal_digest(throttle))
        policy = replace(self.policy, rules=(rule,), reviews=(review,), capabilities=(self.capability(throttle),))
        self.assertEqual(self.evaluate(proposal=throttle, policy=policy).decision, Decision.PROPORTIONATE)
        self.assert_finding(self.evaluate(proposal=replace(throttle, rate_per_minute=19), policy=policy),
                            Decision.DISPROPORTIONATE, Finding.INVALID_ACTION_PARAMETERS)

    def test_e1_mixed_ipv4_spellings_remain_insufficient_in_e3(self):
        bundle = [self.bundle[0], self.make_bundle(source_ip=f"::ffff:{self.source}")[1]]
        result = self.evaluate(observations=bundle, attribution_context=self.context_for(bundle))
        self.assert_finding(result, Decision.DEFER, Finding.EVIDENCE_INSUFFICIENT)
        self.assertEqual(result.e1_reliability, ReliabilityTier.UNRELIABLE)

    def test_monitoring_cannot_use_malformed_trusted_attribution_context(self):
        invalid = replace(self.attribution, activity_digests=("not-a-digest",))
        monitor = ProposedAction(Action.LOG_MONITOR, (self.source,))
        self.assert_finding(self.evaluate(proposal=monitor, attribution_context=invalid), Decision.DISPROPORTIONATE,
                            Finding.INVALID_INPUT)

    def test_unknown_intent_stays_unknown_despite_confirmed_source(self):
        result = self.with_review(intent=ReviewedIntent.UNKNOWN)
        self.assert_finding(result, Decision.DEFER, Finding.MALICIOUS_INTENT_UNVERIFIED)
        self.assertEqual(result.e2_attribution, AttributionTier.CONFIRMED)

    def test_protected_target_never_gets_shorter_containment_suggestion(self):
        policy = replace(self.policy, inventory=(replace(self.asset, protected=True),))
        result = self.evaluate(policy=policy, proposal=replace(self.proposal, duration_seconds=121))
        self.assert_finding(result, Decision.DISPROPORTIONATE, Finding.PROTECTED_TARGET)
        self.assertIn(Finding.EXCESSIVE_DURATION, result.reason_codes)
        self.assertEqual(result.suggested_alternatives, ())

    def test_review_cannot_be_reused_for_unreviewed_duration(self):
        result = self.evaluate(proposal=replace(self.proposal, duration_seconds=61))
        self.assert_finding(result, Decision.DEFER, "THREAT_REVIEW_MISSING_OR_STALE")

    def test_recommendations_explicitly_require_reassessment(self):
        result = self.evaluate(proposal=replace(self.proposal, duration_seconds=121))
        self.assertTrue(result.suggested_alternatives)
        self.assertTrue(getattr(result, "alternatives_require_reassessment", False))

    def test_rule_flags_alone_do_not_establish_exact_enforcement_capability(self):
        result = self.evaluate(policy=replace(self.policy, capabilities=()))
        self.assert_finding(result, Decision.DEFER, Finding.CAPABILITY_UNVERIFIED)

    def test_context_digest_changes_when_trusted_identity_window_changes(self):
        context = replace(self.attribution, associations=(replace(self.association, valid_until=self.end + timedelta(seconds=1)),))
        original, changed = self.evaluate(), self.evaluate(attribution_context=context)
        self.assertEqual(changed.decision, original.decision)
        self.assertNotEqual(changed.assessment_sha256, original.assessment_sha256)

    def test_custom_timezone_is_rejected_without_invoking_callback(self):
        calls = []

        class CallbackZone(tzinfo):
            def utcoffset(self, dt):
                calls.append(dt)
                return timedelta(0)

        result = self.evaluate(reference_time=self.now.replace(tzinfo=CallbackZone()))
        self.assert_finding(result, Decision.DISPROPORTIONATE, Finding.INVALID_INPUT)
        self.assertEqual(calls, [])

    def test_signed_authorized_testing_conflicts_with_disruptive_review(self):
        bundle = self.make_bundle(verdict="AUTHORIZED_TESTING")
        context = self.context_for(bundle)
        attribution = evaluate_source_attribution(bundle, self.source, reference_time=self.now,
                                                  evidence_context=self.registry, validation_context=context)
        self.assertEqual(attribution.tier, AttributionTier.CONFIRMED)
        policy = replace(self.policy, reviews=(replace(self.review, bundle_sha256=attribution.evidence_bundle_sha256),))
        result = self.evaluate(observations=bundle, attribution_context=context, policy=policy)
        self.assert_finding(result, Decision.DISPROPORTIONATE, Finding.NON_MALICIOUS_ACTIVITY)

    def test_withdrawal_blocks_even_when_positive_duplicate_is_present(self):
        for field in ("revoked_at", "superseded_at"):
            for effective in (self.now, self.now + timedelta(seconds=1)):
                with self.subTest(field=field, effective=effective):
                    negative = replace(self.review, **{field: effective})
                    policy = replace(self.policy, reviews=(self.review, negative))
                    self.assert_finding(self.evaluate(policy=policy), Decision.DISPROPORTIONATE, Finding.THREAT_REVIEW_WITHDRAWN)

    def test_capability_at_other_point_or_expiring_early_cannot_be_reused(self):
        capability = self.capability(self.proposal)
        for record in (replace(capability, enforcement_point="fictional-other"),
                       replace(capability, valid_until=self.now + timedelta(seconds=1))):
            with self.subTest(record=record):
                policy = replace(self.policy, capabilities=(record,))
                self.assert_finding(self.evaluate(policy=policy), Decision.DEFER, Finding.CAPABILITY_UNVERIFIED)

    def test_named_service_cannot_hide_broader_enforced_scope(self):
        proposal = ProposedAction(Action.APP_REJECT, (self.source,), 60, "fictional-web", enforcement_point="fictional-proxy")
        rule = replace(self.block_rule, kind=Action.APP_REJECT, service=proposal.service)
        review = replace(self.review, necessary_actions=(proposal.kind,), service=proposal.service,
                         proposal_sha256=action_proposal_digest(proposal))
        capability = replace(self.capability(proposal), enforced_scope="SERVICE_WIDE")
        policy = replace(self.policy, rules=(rule,), reviews=(review,), capabilities=(capability,))
        self.assert_finding(self.evaluate(proposal=proposal, policy=policy), Decision.DISPROPORTIONATE,
                            Finding.CAPABILITY_SCOPE_MISMATCH)

    def test_shorter_alternative_does_not_inherit_original_review(self):
        original = replace(self.proposal, duration_seconds=121)
        shorter = replace(self.proposal, duration_seconds=120)
        review = replace(self.review, proposal_sha256=action_proposal_digest(original))
        policy = replace(self.policy, reviews=(review,), capabilities=(self.capability(original), self.capability(shorter)))
        result = self.evaluate(proposal=original, policy=policy)
        self.assertEqual(result.suggested_alternatives, (shorter,))
        self.assert_finding(self.evaluate(proposal=shorter, policy=policy), Decision.DEFER,
                            Finding.THREAT_REVIEW_MISSING_OR_STALE)

    def test_canonical_proposal_digest_covers_rate_service_point_and_aliases(self):
        proposal = ProposedAction(Action.AUTH_THROTTLE, (self.source,), 60, "fictional-auth", 20, "fictional-idp")
        original = action_proposal_digest(proposal)
        self.assertEqual(original, action_proposal_digest(replace(proposal, targets=(f"::ffff:{self.source}/128",))))
        for changes in ({"rate_per_minute": 21}, {"service": "other"}, {"enforcement_point": "other"},
                        {"targets": (self.destination,)}, {"kind": Action.APP_REJECT}, {"duration_seconds": 30}):
            self.assertNotEqual(original, action_proposal_digest(replace(proposal, **changes)))
