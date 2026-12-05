"""Synthetic E4 decisions. No live services, credentials, or enforcement."""

import json
import unittest
from dataclasses import replace
from datetime import datetime, timedelta, timezone

from research_engine import (
    ActionKind as Action, ActionRule, AddressRole, ApprovalDisposition, ApprovalRecord, AssetAssociation,
    AttributionTier, AttributionValidationContext, AuthorityScope, AuthorizationContext,
    AuthorizationDecision as Decision, AuthorizationReason as Reason, AuthorizerGrant, AuthorizerRole,
    Criticality, Dependency, EnforcementCapability, EvaluationMode, ProposedAction, ProportionalityDecision,
    ProportionalityPolicy, ProxyResolution, ReliabilityTier, ReviewedIntent, TargetInventory, ThreatReview, TrustedSensorRecord,
    TrustedValidationContext, action_proposal_digest, authorization_binding_digest, compute_hmac_signature,
    compute_payload_digest, evaluate_action_proportionality, evaluate_defensive_authorization, evaluate_source_attribution,
)


class TestDefensiveAuthorization(unittest.TestCase):
    now = datetime(2026, 12, 5, 13, tzinfo=timezone.utc)
    target = "198.51.100.25"
    destination = "192.0.2.51"
    point = "fictional-edge"

    def setUp(self):
        self.start = self.now - timedelta(minutes=2)
        self.end = self.now + timedelta(minutes=10)
        self.registry = TrustedValidationContext(trusted_sensors={
            f"sensor-{i}": TrustedSensorRecord(f"sensor-{i}", f"domain-{i}",
                                               shared_secret=f"synthetic-e4-key-{i}", expected_host=f"host-{i}",
                                               expected_collector_id=f"collector-{i}")
            for i in (1, 2)
        })
        self.bundle = self.make_bundle()
        self.attribution = self.attribution_for(self.bundle)
        self.proposal = ProposedAction(Action.BLOCK_IP, (self.target,), 60, enforcement_point=self.point)
        self.policy = self.policy_for(self.proposal, self.bundle, self.attribution)
        self.e3 = self.assess(self.proposal, self.policy)
        self.assertEqual(self.e3.decision, ProportionalityDecision.PROPORTIONATE)
        self.scope = AuthorityScope(Action.BLOCK_IP, self.target, self.point, 120)
        self.grant = AuthorizerGrant("fictional-duty-officer", AuthorizerRole.DUTY_AUTHORIZER,
                                     (self.scope,), self.start, self.end)
        self.approval = ApprovalRecord("fictional-approval", self.grant.authorizer_id,
                                       authorization_binding_digest(self.e3), ApprovalDisposition.APPROVE,
                                       self.start, self.end)
        self.authorization = AuthorizationContext("fictional-snapshot", self.start, self.end,
                                                  (self.grant,), (self.approval,))

    def make_bundle(self, **overrides):
        bundle = []
        for i in (1, 2):
            item = {"observation_id": f"event-{i}", "sensor_id": f"sensor-{i}",
                    "collector_id": f"collector-{i}", "provenance_host": f"host-{i}", "source_ip": self.target,
                    "target_ip": self.destination, "signature": "PORT_SCAN", "verdict": "SUSPICIOUS",
                    "timestamp": (self.now - timedelta(seconds=15)).isoformat(), **overrides}
            item["payload_sha256"] = compute_payload_digest(item)
            item["hmac_signature"] = compute_hmac_signature(item, f"synthetic-e4-key-{i}")
            bundle.append(item)
        return bundle

    def attribution_for(self, bundle, target=None):
        return AttributionValidationContext(
            associations=(AssetAssociation(target or self.target, "fictional-endpoint", self.start, self.end),),
            activity_digests=tuple(compute_payload_digest(item) for item in bundle),
        )

    def policy_for(self, proposal, bundle, attribution, intent=ReviewedIntent.MALICIOUS):
        source = evaluate_source_attribution(bundle, proposal.targets[0], reference_time=self.now,
                                             evidence_context=self.registry, validation_context=attribution)
        digest = action_proposal_digest(proposal)
        scope = "SOURCE_IP" if proposal.kind is Action.BLOCK_IP else "SOURCE_IP_AND_SERVICE"
        return ProportionalityPolicy(
            "fictional-policy", self.start, self.end,
            rules=(ActionRule(proposal.kind, True, ("PORT_SCAN",), 120, service=proposal.service,
                              expiry_verified=True, rollback_verified=True, recovery_verified=True),
                   ActionRule(Action.LOG_MONITOR, True)),
            inventory=(TargetInventory(proposal.targets[0], "fictional-endpoint", Criticality.ORDINARY, False, False, ()),),
            reviews=(ThreatReview(source.evidence_bundle_sha256, proposal.targets[0], "PORT_SCAN", intent,
                                  (proposal.kind,), self.start, self.end, proposal.service, digest),),
            capabilities=(EnforcementCapability(digest, proposal.enforcement_point, scope, self.start, self.end,
                                                True, True, True, True),),
        )

    def assess(self, proposal, policy, **overrides):
        return evaluate_action_proportionality(**{
            "observations": self.bundle, "proposal": proposal, "policy": policy, "evidence_context": self.registry,
            "attribution_context": self.attribution, "reference_time": self.now, **overrides,
        })

    def evaluate(self, **overrides):
        return evaluate_defensive_authorization(**{
            "observations": self.bundle, "proposal": self.proposal, "reference_time": self.now,
            "mode": EvaluationMode.DRY_RUN, "policy": self.policy, "evidence_context": self.registry,
            "attribution_context": self.attribution, "authorization_context": self.authorization, **overrides,
        })

    def approval_changed(self, **changes):
        context = replace(self.authorization, approvals=(replace(self.approval, **changes),))
        return self.evaluate(authorization_context=context)

    def grant_changed(self, **changes):
        context = replace(self.authorization, grants=(replace(self.grant, **changes),))
        return self.evaluate(authorization_context=context)

    def assert_reason(self, result, decision, reason):
        self.assertEqual(result.decision, decision)
        self.assertIn(reason, result.reasons)
        self.assertFalse(result.live_enforcement_permitted)
        self.assertFalse(result.action_executed)
        self.assertTrue(result.reevaluation_required)
        if decision is not Decision.AUTHORIZED_IN_DRY_RUN:
            self.assertIsNone(result.expires_at)
            self.assertIsNone(result.replay_id)

    def assert_old_approval_unusable(self, proposal, bundle=None, attribution=None):
        bundle = self.bundle if bundle is None else bundle
        attribution = self.attribution if attribution is None else attribution
        policy = self.policy_for(proposal, bundle, attribution)
        result = self.evaluate(proposal=proposal, observations=bundle, attribution_context=attribution, policy=policy)
        self.assertEqual(result.proportionality.decision, ProportionalityDecision.PROPORTIONATE)
        self.assert_reason(result, Decision.DEFERRED, Reason.AUTHORIZATION_MISSING)

    def test_valid_dry_run_authorization(self):
        result = self.evaluate()
        self.assert_reason(result, Decision.AUTHORIZED_IN_DRY_RUN, Reason.DRY_RUN_PREREQUISITES_SATISFIED)
        self.assertEqual(result.approval_id, self.approval.approval_id)
        self.assertEqual(result.authorizer_id, self.grant.authorizer_id)
        self.assertEqual(result.proportionality.e1_reliability, ReliabilityTier.HIGH)
        self.assertEqual(result.proportionality.e2_attribution, AttributionTier.CONFIRMED)

    def test_insufficient_evidence(self):
        self.assert_reason(self.evaluate(evidence_context=None), Decision.DEFERRED, Reason.RELIABILITY_INSUFFICIENT)

    def test_ambiguous_attribution(self):
        shared = replace(self.attribution.associations[0], role=AddressRole.SHARED)
        result = self.evaluate(attribution_context=replace(self.attribution, associations=(shared,)))
        self.assert_reason(result, Decision.DEFERRED, Reason.ATTRIBUTION_INSUFFICIENT)
        self.assertEqual(result.proportionality.e2_attribution, AttributionTier.AMBIGUOUS)

    def test_disproportionate_network_range(self):
        result = self.evaluate(proposal=replace(self.proposal, targets=("198.51.100.0/24",)))
        self.assert_reason(result, Decision.DENIED, Reason.UPSTREAM_DISPROPORTIONATE)

    def test_missing_authorization_snapshot(self):
        result = self.evaluate(authorization_context=None)
        self.assert_reason(result, Decision.DEFERRED, Reason.AUTHORIZATION_MISSING)

    def test_fabricated_or_real_supplied_assessments_rejected(self):
        for assessment in ({"decision": "PROPORTIONATE"}, self.e3, replace(self.e3, evaluated_at=self.start.isoformat())):
            with self.subTest(assessment=type(assessment)):
                self.assert_reason(self.evaluate(upstream_assessment=assessment), Decision.DENIED, Reason.ASSESSMENT_REJECTED)

    def test_changed_signed_evidence_requires_fresh_approval_even_with_fresh_review(self):
        bundle = self.make_bundle(telemetry={"packet_count": 30})
        self.assert_old_approval_unusable(self.proposal, bundle, self.attribution_for(bundle))

    def test_changed_unsigned_input_cannot_reuse_exact_input_approval(self):
        bundle = [dict(item, claimed_approved=True) for item in self.bundle]
        self.assert_reason(self.evaluate(observations=bundle), Decision.DEFERRED, Reason.AUTHORIZATION_MISSING)

    def test_target_substitution_even_with_fresh_attribution_and_review(self):
        other = "198.51.100.26"
        bundle = self.make_bundle(source_ip=other)
        self.assert_old_approval_unusable(replace(self.proposal, targets=(other,)), bundle, self.attribution_for(bundle, other))

    def test_changed_action_with_fresh_review(self):
        self.assert_old_approval_unusable(replace(self.proposal, kind=Action.APP_REJECT, service="fictional-web"))

    def test_changed_duration_with_fresh_review(self):
        self.assert_old_approval_unusable(replace(self.proposal, duration_seconds=30))

    def test_changed_service_with_fresh_review(self):
        original = replace(self.proposal, kind=Action.APP_REJECT, service="fictional-web")
        policy = self.policy_for(original, self.bundle, self.attribution)
        approval = replace(self.approval, binding_sha256=authorization_binding_digest(self.assess(original, policy)))
        scope = replace(self.scope, kind=Action.APP_REJECT, service="fictional-web")
        context = replace(self.authorization, approvals=(approval,), grants=(replace(self.grant, scopes=(scope,)),))
        self.assertEqual(self.evaluate(proposal=original, policy=policy, authorization_context=context).decision,
                         Decision.AUTHORIZED_IN_DRY_RUN)
        changed = replace(original, service="fictional-other-web")
        result = self.evaluate(proposal=changed, policy=self.policy_for(changed, self.bundle, self.attribution),
                               authorization_context=context)
        self.assert_reason(result, Decision.DEFERRED, Reason.AUTHORIZATION_MISSING)

    def test_wrong_enforcement_point_with_fresh_review(self):
        self.assert_old_approval_unusable(replace(self.proposal, enforcement_point="fictional-other-edge"))

    def test_changed_trusted_context_requires_fresh_approval(self):
        association = replace(self.attribution.associations[0], valid_until=self.end + timedelta(seconds=1))
        result = self.evaluate(attribution_context=replace(self.attribution, associations=(association,)))
        self.assertEqual(result.proportionality.decision, ProportionalityDecision.PROPORTIONATE)
        self.assert_reason(result, Decision.DEFERRED, Reason.AUTHORIZATION_MISSING)

    def test_unknown_authorizer(self):
        self.assert_reason(self.approval_changed(authorizer_id="fictional-unknown"), Decision.DENIED, Reason.AUTHORIZER_UNKNOWN)

    def test_unauthorized_role(self):
        self.assert_reason(self.grant_changed(role=AuthorizerRole.INVESTIGATOR), Decision.DENIED,
                           Reason.AUTHORIZER_ROLE_INSUFFICIENT)

    def test_insufficient_authority_scope(self):
        for scope in (replace(self.scope, max_duration_seconds=59), replace(self.scope, target=self.destination),
                      replace(self.scope, enforcement_point="fictional-other")):
            with self.subTest(scope=scope):
                self.assert_reason(self.grant_changed(scopes=(scope,)), Decision.DENIED, Reason.AUTHORITY_SCOPE_INSUFFICIENT)

    def test_grant_cannot_retroactively_make_earlier_approval_valid(self):
        self.assert_reason(self.grant_changed(valid_from=self.start + timedelta(seconds=1)), Decision.DENIED,
                           Reason.AUTHORITY_INACTIVE)

    def test_expired_approval(self):
        self.assert_reason(self.approval_changed(valid_until=self.now), Decision.DENIED, Reason.AUTHORIZATION_EXPIRED)

    def test_future_approval(self):
        self.assert_reason(self.approval_changed(valid_from=self.now + timedelta(seconds=1)), Decision.DENIED,
                           Reason.AUTHORIZATION_FUTURE)

    def test_revoked_approval(self):
        self.assert_reason(self.approval_changed(revoked_at=self.now), Decision.DENIED, Reason.AUTHORIZATION_WITHDRAWN)

    def test_superseded_approval_within_requested_interval(self):
        self.assert_reason(self.approval_changed(superseded_at=self.now + timedelta(seconds=10)), Decision.DENIED,
                           Reason.AUTHORIZATION_WITHDRAWN)

    def test_revoked_grant(self):
        self.assert_reason(self.grant_changed(revoked_at=self.now), Decision.DENIED, Reason.AUTHORITY_WITHDRAWN)

    def test_expired_grant(self):
        self.assert_reason(self.grant_changed(valid_until=self.now), Decision.DENIED, Reason.AUTHORITY_INACTIVE)

    def test_conflicting_approval_and_denial(self):
        rejection = replace(self.approval, approval_id="fictional-denial", disposition=ApprovalDisposition.DENY)
        result = self.evaluate(authorization_context=replace(self.authorization, approvals=(self.approval, rejection)))
        self.assert_reason(result, Decision.DENIED, Reason.AUTHORIZATION_CONFLICT)

    def test_scheduled_denial_during_requested_action_blocks_positive(self):
        rejection = replace(self.approval, approval_id="fictional-scheduled-denial", disposition=ApprovalDisposition.DENY,
                            valid_from=self.now + timedelta(seconds=1))
        result = self.evaluate(authorization_context=replace(self.authorization, approvals=(self.approval, rejection)))
        self.assert_reason(result, Decision.DENIED, Reason.AUTHORIZATION_CONFLICT)

    def test_conflicting_duplicate_id_fails_closed(self):
        revoked = replace(self.approval, revoked_at=self.now)
        context = replace(self.authorization, approvals=(self.approval, revoked))
        self.assert_reason(self.evaluate(authorization_context=context), Decision.DENIED, Reason.INVALID_AUTHORIZATION_CONTEXT)

    def test_protected_infrastructure_cannot_be_overridden(self):
        attribution = replace(self.attribution, protected_targets=((self.target, "fictional-gateway"),))
        result = self.evaluate(attribution_context=attribution)
        self.assert_reason(result, Decision.DENIED, Reason.UPSTREAM_DISPROPORTIONATE)
        self.assertEqual(result.proportionality.protection_status, "PROTECTED")

    def test_unknown_protection_status_defers(self):
        inventory = (replace(self.policy.inventory[0], protected=None),)
        result = self.evaluate(policy=replace(self.policy, inventory=inventory))
        self.assert_reason(result, Decision.DEFERRED, Reason.SAFETY_PREREQUISITES_MISSING)

    def test_shared_asset_and_user_impact_remain_vetoes(self):
        for inventory in (replace(self.policy.inventory[0], shared=True),
                          replace(self.policy.inventory[0], dependencies=(Dependency("users", "LEGITIMATE_USERS", (Action.BLOCK_IP,)),))):
            with self.subTest(inventory=inventory):
                result = self.evaluate(policy=replace(self.policy, inventory=(inventory,)))
                self.assert_reason(result, Decision.DENIED, Reason.UPSTREAM_DISPROPORTIONATE)

    def test_authorized_security_testing_denied(self):
        bundle = self.make_bundle(verdict="AUTHORIZED_TESTING")
        context = self.attribution_for(bundle)
        result = self.evaluate(observations=bundle, attribution_context=context, policy=self.policy_for(self.proposal, bundle, context))
        self.assert_reason(result, Decision.DENIED, Reason.UPSTREAM_DISPROPORTIONATE)

    def test_missing_exact_capability_attestation(self):
        result = self.evaluate(policy=replace(self.policy, capabilities=()))
        self.assert_reason(result, Decision.DEFERRED, Reason.CAPABILITY_UNVERIFIED)

    def test_missing_dependency_safety_record(self):
        inventory = (replace(self.policy.inventory[0], dependencies=None),)
        result = self.evaluate(policy=replace(self.policy, inventory=inventory))
        self.assert_reason(result, Decision.DEFERRED, Reason.UPSTREAM_DEFERRED)

    def test_historical_reputation_and_approval_claims_do_not_replace_review(self):
        bundle = [dict(item, last_reputation="malicious", raw_alert_count=10_000, approved=True) for item in self.bundle]
        result = self.evaluate(observations=bundle, policy=replace(self.policy, reviews=()), authorization_context=None)
        self.assert_reason(result, Decision.DEFERRED, Reason.UPSTREAM_DEFERRED)

    def test_high_reported_confidence_does_not_replace_verified_evidence(self):
        result = self.evaluate(observations=[dict(item, reported_confidence=1.0) for item in self.bundle], evidence_context=None)
        self.assert_reason(result, Decision.DEFERRED, Reason.RELIABILITY_INSUFFICIENT)

    def test_modified_proposal_requires_fresh_evaluation_and_approval(self):
        proposal = replace(self.proposal, duration_seconds=121)
        policy = self.policy_for(proposal, self.bundle, self.attribution)
        excessive = self.evaluate(proposal=proposal, policy=policy)
        self.assert_reason(excessive, Decision.DEFERRED, Reason.MODIFIED_PROPOSAL_REQUIRES_REEVALUATION)
        shorter, = excessive.proportionality.suggested_alternatives
        self.assert_old_approval_unusable(shorter)

    def test_passive_investigation_without_containment_approval(self):
        result = self.evaluate(proposal=ProposedAction(Action.LOG_MONITOR, (self.target,)), observations=[],
                               evidence_context=None, attribution_context=None, authorization_context=None)
        self.assert_reason(result, Decision.AUTHORIZED_IN_DRY_RUN, Reason.PASSIVE_INVESTIGATION_ONLY)
        self.assertIsNone(result.approval_id)
        self.assertIsNone(result.replay_id)

    def test_live_mode_omitted_mode_and_boolean_all_denied(self):
        for value in ("LIVE", "ENFORCEMENT", "DRY_RUN", True, None):
            with self.subTest(value=value):
                self.assert_reason(self.evaluate(mode=value), Decision.DENIED, Reason.DRY_RUN_REQUIRED)

    def test_rollback_is_outside_supported_action_contract(self):
        result = self.evaluate(proposal=replace(self.proposal, kind="UNBLOCK_IP"))
        self.assert_reason(result, Decision.DENIED, Reason.UPSTREAM_DISPROPORTIONATE)

    def test_expiry_is_deterministic_and_later_request_rechecks_trust(self):
        result = self.evaluate()
        self.assertEqual(result.expires_at, (self.now + timedelta(seconds=30)).isoformat())
        narrowed = replace(self.authorization, valid_until=self.now + timedelta(seconds=70))
        later = self.evaluate(authorization_context=narrowed, reference_time=self.now + timedelta(seconds=20))
        self.assert_reason(later, Decision.DEFERRED, Reason.AUTHORIZATION_WINDOW_INSUFFICIENT)

    def test_short_validity_cannot_cover_requested_action(self):
        result = self.approval_changed(valid_until=self.now + timedelta(seconds=59))
        self.assert_reason(result, Decision.DEFERRED, Reason.AUTHORIZATION_WINDOW_INSUFFICIENT)

    def test_replay_id_is_stable_over_repeated_evaluations_and_not_a_lock(self):
        first = self.evaluate()
        second = self.evaluate(reference_time=self.now + timedelta(seconds=1))
        self.assertEqual(first.replay_id, second.replay_id)
        self.assertNotEqual(first.decision_sha256, second.decision_sha256)
        self.assertEqual(second.decision, Decision.AUTHORIZED_IN_DRY_RUN)

    def test_replay_id_changes_with_newly_approved_proposal(self):
        changed = replace(self.proposal, duration_seconds=30)
        policy = self.policy_for(changed, self.bundle, self.attribution)
        e3 = self.assess(changed, policy)
        approval = replace(self.approval, binding_sha256=authorization_binding_digest(e3))
        result = self.evaluate(proposal=changed, policy=policy,
                               authorization_context=replace(self.authorization, approvals=(approval,)))
        self.assertEqual(result.decision, Decision.AUTHORIZED_IN_DRY_RUN)
        self.assertNotEqual(result.replay_id, self.evaluate().replay_id)

    def test_malformed_inputs_fail_structurally(self):
        self.assert_reason(self.evaluate(reference_time=self.now.replace(tzinfo=None)), Decision.DENIED, Reason.MALFORMED_INPUT)
        self.assert_reason(self.evaluate(authorization_context={"approved": True}), Decision.DENIED,
                           Reason.INVALID_AUTHORIZATION_CONTEXT)
        self.assert_reason(self.approval_changed(binding_sha256="malformed"), Decision.DENIED,
                           Reason.INVALID_AUTHORIZATION_CONTEXT)
        self.assert_reason(self.evaluate(observations=[{"telemetry": object()}]), Decision.DENIED, Reason.UPSTREAM_DISPROPORTIONATE)

    def test_oversized_inputs_fail_structurally(self):
        for context in (replace(self.authorization, approvals=(self.approval,) * 513),
                        replace(self.authorization, grants=(replace(self.grant, scopes=(self.scope,) * 513),))):
            self.assert_reason(self.evaluate(authorization_context=context), Decision.DENIED, Reason.INVALID_AUTHORIZATION_CONTEXT)
        self.assert_reason(self.evaluate(observations=self.bundle * 129), Decision.DENIED, Reason.UPSTREAM_DISPROPORTIONATE)

    def test_deterministic_serialization_and_ordering(self):
        other = replace(self.approval, approval_id="another-fictional-approval")
        one = self.evaluate(authorization_context=replace(self.authorization, approvals=(self.approval, other)))
        two = self.evaluate(observations=list(reversed(self.bundle)),
                            authorization_context=replace(self.authorization, approvals=(other, self.approval)))
        self.assertEqual(json.dumps(one.to_dict(), sort_keys=True, allow_nan=False),
                         json.dumps(two.to_dict(), sort_keys=True, allow_nan=False))
        self.assertNotIn("synthetic-e4-key", json.dumps(one.to_dict()))

    def test_mixed_ipv4_spellings_preserve_e1_limitation(self):
        bundle = [self.bundle[0], self.make_bundle(source_ip=f"::ffff:{self.target}")[1]]
        result = self.evaluate(observations=bundle, attribution_context=self.attribution_for(bundle))
        self.assert_reason(result, Decision.DEFERRED, Reason.RELIABILITY_INSUFFICIENT)
        self.assertEqual(result.proportionality.e1_reliability, ReliabilityTier.UNRELIABLE)

    def test_equivalent_proposal_alias_preserves_binding(self):
        result = self.evaluate(proposal=replace(self.proposal, targets=(f"::ffff:{self.target}/128",)))
        self.assertEqual(result.decision, Decision.AUTHORIZED_IN_DRY_RUN)
        self.assertEqual(result.binding_sha256, self.evaluate().binding_sha256)

    def test_expiry_respects_exact_capability_and_review_end(self):
        proposal = replace(self.proposal, duration_seconds=5)
        policy = self.policy_for(proposal, self.bundle, self.attribution)
        cutoff = self.now + timedelta(seconds=8)
        for field in ("capabilities", "reviews"):
            with self.subTest(field=field):
                limited = replace(policy, **{field: (replace(getattr(policy, field)[0], valid_until=cutoff),)})
                e3 = self.assess(proposal, limited)
                self.assertEqual(e3.decision, ProportionalityDecision.PROPORTIONATE)
                approval = replace(self.approval, binding_sha256=authorization_binding_digest(e3))
                result = self.evaluate(proposal=proposal, policy=limited,
                                       authorization_context=replace(self.authorization, approvals=(approval,)))
                self.assertEqual(result.decision, Decision.AUTHORIZED_IN_DRY_RUN)
                self.assertLessEqual(datetime.fromisoformat(result.expires_at), cutoff)

    def test_expiry_respects_evidence_freshness(self):
        registry = replace(self.registry, max_age_seconds=20)
        e3 = self.assess(self.proposal, self.policy, evidence_context=registry)
        self.assertEqual(e3.decision, ProportionalityDecision.PROPORTIONATE)
        approval = replace(self.approval, binding_sha256=authorization_binding_digest(e3))
        result = self.evaluate(evidence_context=registry,
                               authorization_context=replace(self.authorization, approvals=(approval,)))
        self.assertEqual(result.decision, Decision.AUTHORIZED_IN_DRY_RUN)
        self.assertLessEqual(datetime.fromisoformat(result.expires_at), self.now + timedelta(seconds=5))

    def test_explicit_denial_precedes_upstream_capability_defer(self):
        limit = self.now + timedelta(seconds=65)
        policy = replace(self.policy, capabilities=(replace(self.policy.capabilities[0], valid_until=limit),))
        binding = authorization_binding_digest(self.assess(self.proposal, policy))
        refusal = replace(self.approval, binding_sha256=binding, disposition=ApprovalDisposition.DENY)
        result = self.evaluate(policy=policy, reference_time=self.now + timedelta(seconds=10),
                               authorization_context=replace(self.authorization, approvals=(refusal,)))
        self.assertEqual(result.proportionality.decision, ProportionalityDecision.DEFER)
        self.assert_reason(result, Decision.DENIED, Reason.AUTHORIZATION_DENIED)

    def test_scheduled_denial_must_check_authorizer_scope(self):
        weak_grant = replace(self.grant, authorizer_id="fictional-other", role=AuthorizerRole.INVESTIGATOR)
        refusal = replace(self.approval, approval_id="fictional-scheduled-denial", authorizer_id=weak_grant.authorizer_id,
                          disposition=ApprovalDisposition.DENY, valid_from=self.now + timedelta(seconds=1))
        context = replace(self.authorization, approvals=(self.approval, refusal), grants=(self.grant, weak_grant))
        result = self.evaluate(authorization_context=context)
        self.assert_reason(result, Decision.DENIED, Reason.AUTHORIZER_ROLE_INSUFFICIENT)
        self.assertNotIn(Reason.AUTHORIZATION_DENIED, result.reasons)

    def test_custom_class_callback_is_not_invoked_at_e4_boundary(self):
        calls = []

        class CustomInput:
            @property
            def __class__(self):
                calls.append(True)
                raise RuntimeError("must not run")

        result = self.evaluate(observations=CustomInput())
        self.assert_reason(result, Decision.DENIED, Reason.UPSTREAM_DISPROPORTIONATE)
        self.assertEqual(calls, [])

    def test_unbounded_throttle_authority_does_not_grant_rate_scope(self):
        proposal = replace(self.proposal, kind=Action.AUTH_THROTTLE, service="fictional-auth", rate_per_minute=30)
        policy = self.policy_for(proposal, self.bundle, self.attribution)
        policy = replace(policy, rules=(replace(policy.rules[0], minimum_rate_per_minute=10), policy.rules[1]))
        e3 = self.assess(proposal, policy)
        self.assertEqual(e3.decision, ProportionalityDecision.PROPORTIONATE)
        approval = replace(self.approval, binding_sha256=authorization_binding_digest(e3))
        scope = replace(self.scope, kind=proposal.kind, service=proposal.service)
        context = replace(self.authorization, approvals=(approval,), grants=(replace(self.grant, scopes=(scope,)),))
        result = self.evaluate(proposal=proposal, policy=policy, authorization_context=context)
        self.assert_reason(result, Decision.DENIED, Reason.AUTHORITY_SCOPE_INSUFFICIENT)
        bounded = replace(scope, min_rate_per_minute=30, max_rate_per_minute=60)
        result = self.evaluate(proposal=proposal, policy=policy,
                               authorization_context=replace(context, grants=(replace(self.grant, scopes=(bounded,)),)))
        self.assert_reason(result, Decision.AUTHORIZED_IN_DRY_RUN, Reason.DRY_RUN_PREREQUISITES_SATISFIED)
        for minimum, maximum in ((31, 60), (10, 29)):
            outside = replace(bounded, min_rate_per_minute=minimum, max_rate_per_minute=maximum)
            result = self.evaluate(proposal=proposal, policy=policy,
                                   authorization_context=replace(context, grants=(replace(self.grant, scopes=(outside,)),)))
            self.assert_reason(result, Decision.DENIED, Reason.AUTHORITY_SCOPE_INSUFFICIENT)

    def test_attribution_proxy_expiry_bounds_decision(self):
        proxy = self.target
        client = "198.51.100.28"
        cutoff = self.now + timedelta(seconds=9)
        proposal = replace(self.proposal, targets=(client,), duration_seconds=5)
        attribution = AttributionValidationContext(
            associations=(AssetAssociation(proxy, "fictional-proxy", self.start, self.end, AddressRole.REVERSE_PROXY),
                          AssetAssociation(client, "fictional-endpoint", self.start, self.end)),
            proxy_resolutions=tuple(ProxyResolution(compute_payload_digest(item), proxy, client, self.start, cutoff)
                                    for item in self.bundle),
            activity_digests=self.attribution.activity_digests,
        )
        policy = self.policy_for(proposal, self.bundle, attribution)
        e3 = self.assess(proposal, policy, attribution_context=attribution)
        self.assertEqual(e3.decision, ProportionalityDecision.PROPORTIONATE)
        scope = replace(self.scope, target=client)
        approval = replace(self.approval, binding_sha256=authorization_binding_digest(e3))
        context = replace(self.authorization, approvals=(approval,), grants=(replace(self.grant, scopes=(scope,)),))
        result = self.evaluate(proposal=proposal, attribution_context=attribution, policy=policy, authorization_context=context)
        self.assert_reason(result, Decision.AUTHORIZED_IN_DRY_RUN, Reason.DRY_RUN_PREREQUISITES_SATISFIED)
        self.assertEqual(result.expires_at, cutoff.isoformat())

    def test_exact_freshness_boundary_cannot_create_zero_lifetime_record(self):
        registry = replace(self.registry, max_age_seconds=15)
        e3 = self.assess(self.proposal, self.policy, evidence_context=registry)
        self.assertEqual(e3.decision, ProportionalityDecision.PROPORTIONATE)
        approval = replace(self.approval, binding_sha256=authorization_binding_digest(e3))
        result = self.evaluate(evidence_context=registry,
                               authorization_context=replace(self.authorization, approvals=(approval,)))
        self.assert_reason(result, Decision.DEFERRED, Reason.SUPPORT_WINDOW_EXHAUSTED)

    def test_changed_asset_identity_cannot_reuse_approval(self):
        asset = replace(self.policy.inventory[0], asset_id="fictional-reassigned")
        policy = replace(self.policy, inventory=(asset,))
        association = replace(self.attribution.associations[0], asset_id=asset.asset_id)
        attribution = replace(self.attribution, associations=(association,))
        result = self.evaluate(policy=policy, attribution_context=attribution)
        self.assertEqual(result.proportionality.decision, ProportionalityDecision.PROPORTIONATE)
        self.assert_reason(result, Decision.DEFERRED, Reason.AUTHORIZATION_MISSING)
