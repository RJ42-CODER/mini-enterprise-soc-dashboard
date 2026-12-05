"""Independent synthetic outcome observations over an actual E4 dry-run record."""

import json
import unittest
from dataclasses import replace
from datetime import datetime, timedelta, tzinfo

import test_defensive_authorization as e4_fixture
from research_engine import (
    AuthorizationDecision, AvailabilityCheck, Measurement, ObservationMode, ObservationPhase,
    ObserverRole, Provenance, VerificationContext, VerificationDecision, VerificationObservation,
    VerificationObserver, VerificationPlan, VerificationReason, VerificationStatus,
    evaluate_enforcement_verification, sign_verification_observation, verification_binding_digest,
)


class TestEnforcementVerification(unittest.TestCase):
    def setUp(self):
        upstream = e4_fixture.TestDefensiveAuthorization()
        upstream.setUp()
        self.authorization = upstream.evaluate()
        self.assertEqual(self.authorization.decision, AuthorizationDecision.AUTHORIZED_IN_DRY_RUN)
        self.starts_at = upstream.now + timedelta(seconds=1)
        self.now = self.starts_at + timedelta(seconds=20)
        self.ends_at = self.starts_at + timedelta(seconds=upstream.proposal.duration_seconds)
        self.plan = VerificationPlan(
            "synthetic-run", upstream.proposal, self.authorization.decision_sha256,
            self.authorization.binding_sha256, self.authorization.proportionality.evidence_bundle_sha256,
            self.starts_at, (AvailabilityCheck("fictional-portal", False), AvailabilityCheck("fictional-auth", True)),
        )
        self.observers = tuple(VerificationObserver(
            f"synthetic-observer-{i}", f"domain-{i}", f"underlying-probe-{i}", ObserverRole.INDEPENDENT,
            Provenance.SYNTHETIC, f"test-e5-key-{i}", collector_id=f"synthetic-collector-{i}",
        ) for i in range(1, 5))
        self.context = VerificationContext("synthetic-verification-snapshot", self.starts_at - timedelta(minutes=5),
                                           self.ends_at + timedelta(minutes=10), self.observers,
                                           required_availability_checks=self.plan.availability_checks)

    def observation(self, phase, measurement, *, plan=None, observer=None, service=None, value=None,
                    observed_proposal=None, when=None, **changes):
        plan = self.plan if plan is None else plan
        observer = self.observers[0] if observer is None else observer
        if when is None:
            when = {
                ObservationPhase.BASELINE: self.starts_at - timedelta(seconds=5),
                ObservationPhase.AFTER: self.starts_at + timedelta(seconds=5),
                ObservationPhase.EXPIRY: self.ends_at + timedelta(seconds=1),
                ObservationPhase.RECOVERY: (plan.rollback_at or self.ends_at) + timedelta(seconds=1),
            }[phase]
        if measurement is Measurement.SCOPE and observed_proposal is None:
            observed_proposal = plan.proposal
        item = VerificationObservation(
            f"{phase}-{measurement}-{service}-{observer.observer_id}", observer.observer_id,
            observer.trust_domain, observer.source_id, observer.provenance, ObservationMode.SIMULATION,
            verification_binding_digest(plan), plan.proposal.targets[0], plan.proposal.enforcement_point,
            when, phase, measurement, value, service, observed_proposal, collector_id=observer.collector_id,
        )
        item = replace(item, **changes)
        return replace(item, signature=sign_verification_observation(item, observer.secret))

    def pair(self, phase, measurement, **kwargs):
        observers = kwargs.pop("observers", self.observers[:2])
        return [self.observation(phase, measurement, observer=observer, **kwargs) for observer in observers]

    def good(self, *, plan=None, impact=None, effectiveness=True, observed_proposal=None, observers=None):
        plan = self.plan if plan is None else plan
        params = {"plan": plan, "observers": self.observers[:2] if observers is None else observers}
        bundle = self.pair(ObservationPhase.BASELINE, Measurement.MITIGATION, value=False, **params)
        bundle += self.pair(ObservationPhase.AFTER, Measurement.MITIGATION, value=effectiveness, **params)
        bundle += self.pair(ObservationPhase.AFTER, Measurement.SCOPE, observed_proposal=observed_proposal, **params)
        for check in plan.availability_checks:
            bundle += self.pair(ObservationPhase.BASELINE, Measurement.AVAILABILITY, service=check.service, value=True, **params)
            bundle += self.pair(ObservationPhase.AFTER, Measurement.AVAILABILITY, service=check.service,
                                value=check.service != impact, **params)
        return bundle

    def evaluate(self, observations=None, **overrides):
        return evaluate_enforcement_verification(**{
            "plan": self.plan, "observations": self.good() if observations is None else observations,
            "authorization": self.authorization, "context": self.context, "mode": ObservationMode.SIMULATION,
            "reference_time": self.now, **overrides,
        })

    def assert_result(self, result, decision, reason):
        self.assertEqual(result.decision, decision)
        self.assertIn(reason, result.reasons)
        self.assertFalse(result.live_enforcement_verified)
        self.assertFalse(result.action_executed)
        self.assertFalse(result.rollback_executed)

    def test_safe_simulated_success_keeps_expiry_pending(self):
        result = self.evaluate()
        self.assert_result(result, VerificationDecision.VERIFIED_SAFE_SUCCESS, VerificationReason.SIMULATED_SAFE_OUTCOME)
        self.assertEqual(result.provenance, Provenance.SYNTHETIC)
        self.assertEqual(result.mode, ObservationMode.SIMULATION)
        self.assertEqual(result.expiry, VerificationStatus.PENDING)

    def test_verified_ineffective_mitigation_keeps_availability_separate(self):
        result = self.evaluate(self.good(effectiveness=False))
        self.assert_result(result, VerificationDecision.VERIFIED_INEFFECTIVE, VerificationReason.MITIGATION_INEFFECTIVE)
        self.assertEqual(result.availability, VerificationStatus.VERIFIED)

    def test_successful_mitigation_with_service_disruption_is_harmful(self):
        result = self.evaluate(self.good(impact="fictional-portal"))
        self.assert_result(result, VerificationDecision.VERIFIED_HARMFUL, VerificationReason.SERVICE_DISRUPTION)
        self.assertEqual(result.mitigation, VerificationStatus.VERIFIED)
        self.assertIn("REVIEW_ROLLBACK_AND_RECOVERY", result.follow_up)

    def test_protected_service_disruption(self):
        result = self.evaluate(self.good(impact="fictional-auth"))
        self.assert_result(result, VerificationDecision.VERIFIED_HARMFUL, VerificationReason.PROTECTED_SERVICE_DISRUPTION)
        self.assertEqual(result.protected_services_disrupted, ("fictional-auth",))

    def test_no_independent_observations(self):
        self.assert_result(self.evaluate([]), VerificationDecision.UNVERIFIED,
                           VerificationReason.INSUFFICIENT_INDEPENDENT_OBSERVATIONS)

    def test_actuator_only_reports_cannot_verify_mitigation(self):
        actuator = replace(self.observers[0], role=ObserverRole.ACTUATOR)
        context = replace(self.context, observers=(actuator,))
        self.assert_result(self.evaluate(self.good(observers=(actuator,)), context=context),
                           VerificationDecision.UNVERIFIED, VerificationReason.ACTUATOR_REPORT_EXCLUDED)

    def test_observer_sharing_actuator_lineage_is_not_independent(self):
        actuator = replace(self.observers[2], role=ObserverRole.ACTUATOR, source_id=self.observers[0].source_id)
        context = replace(self.context, observers=(*self.observers[:2], actuator))
        self.assert_result(self.evaluate(context=context), VerificationDecision.PARTIALLY_VERIFIED,
                           VerificationReason.ACTUATOR_REPORT_EXCLUDED)

    def test_unknown_observer(self):
        observer = replace(self.observers[0], observer_id="unregistered-source")
        self.assert_result(self.evaluate(self.good(observers=(observer,))), VerificationDecision.UNVERIFIED,
                           VerificationReason.UNTRUSTED_OBSERVER)

    def test_invalid_observer_signature(self):
        items = [replace(item, signature="0" * 64) for item in self.good()]
        self.assert_result(self.evaluate(items), VerificationDecision.UNVERIFIED,
                           VerificationReason.INVALID_OBSERVATION_SIGNATURE)

    def test_duplicate_observations_cannot_inflate_votes(self):
        bundle = self.good(observers=(self.observers[0],))
        result = self.evaluate(bundle * 3)
        self.assert_result(result, VerificationDecision.PARTIALLY_VERIFIED, VerificationReason.DUPLICATE_OBSERVATION)
        self.assertEqual(result.accepted_observation_count, len(bundle))

    def test_shared_domain_source_or_key_collapses_independence(self):
        for attribute in ("trust_domain", "source_id", "secret"):
            with self.subTest(attribute=attribute):
                first, second = self.observers[:2]
                second = replace(second, **{attribute: getattr(first, attribute)})
                context = replace(self.context, observers=(first, second))
                result = self.evaluate(self.good(observers=(first, second)), context=context)
                self.assert_result(result, VerificationDecision.PARTIALLY_VERIFIED,
                                   VerificationReason.INSUFFICIENT_INDEPENDENT_OBSERVATIONS)

    def test_contradictory_mitigation_does_not_report_success(self):
        items = self.good() + self.pair(ObservationPhase.AFTER, Measurement.MITIGATION, value=False,
                                        observers=self.observers[2:])
        result = self.evaluate(items)
        self.assert_result(result, VerificationDecision.PARTIALLY_VERIFIED, VerificationReason.CONTRADICTORY_OBSERVATIONS)
        self.assertEqual(result.mitigation, VerificationStatus.UNKNOWN)

    def test_contradictory_service_reports_do_not_hide_confirmed_harm(self):
        items = self.good(impact="fictional-auth") + self.pair(ObservationPhase.AFTER, Measurement.AVAILABILITY,
                  service="fictional-auth", value=True, observers=self.observers[2:])
        self.assert_result(self.evaluate(items), VerificationDecision.VERIFIED_HARMFUL,
                           VerificationReason.PROTECTED_SERVICE_DISRUPTION)

    def test_reused_id_with_conflicting_content_is_excluded_order_independently(self):
        items = self.good()
        conflicting = self.observation(ObservationPhase.AFTER, Measurement.MITIGATION, value=False)
        first = self.evaluate(items + [conflicting])
        second = self.evaluate([conflicting] + items[::-1])
        self.assert_result(first, VerificationDecision.PARTIALLY_VERIFIED, VerificationReason.CONTRADICTORY_OBSERVATIONS)
        self.assertEqual(first.to_dict(), second.to_dict())

    def test_incorrect_binding_target_and_enforcement_point(self):
        for changes in ({"binding_sha256": "0" * 64}, {"target": "198.51.100.99"}, {"enforcement_point": "other"}):
            with self.subTest(changes=changes):
                items = self.pair(ObservationPhase.AFTER, Measurement.MITIGATION, value=True, **changes)
                self.assert_result(self.evaluate(items), VerificationDecision.UNVERIFIED,
                                   VerificationReason.OBSERVATION_BINDING_MISMATCH)

    def test_action_plan_substitution_breaks_e4_binding(self):
        for changes in ({"duration_seconds": 15}, {"targets": ("198.51.100.99",)}, {"enforcement_point": "other"}):
            with self.subTest(changes=changes):
                plan = replace(self.plan, proposal=replace(self.plan.proposal, **changes))
                self.assert_result(self.evaluate([], plan=plan), VerificationDecision.UNVERIFIED,
                                   VerificationReason.AUTHORIZATION_INVALID)

    def test_tampered_authorization_record_fails_digest_anchor(self):
        authorization = replace(self.authorization, authorizer_id="forged")
        self.assert_result(self.evaluate(authorization=authorization), VerificationDecision.UNVERIFIED,
                           VerificationReason.AUTHORIZATION_INVALID)

    def test_changed_provenance_plan_invalidates_binding(self):
        plan = replace(self.plan, run_id="unrelated-run")
        self.assert_result(self.evaluate(self.good(), plan=plan), VerificationDecision.UNVERIFIED,
                           VerificationReason.OBSERVATION_BINDING_MISMATCH)

    def test_broader_observed_scope_is_harmful(self):
        observed = replace(self.plan.proposal, targets=("198.51.100.0/24",))
        self.assert_result(self.evaluate(self.good(observed_proposal=observed)),
                           VerificationDecision.VERIFIED_HARMFUL, VerificationReason.BROADER_SCOPE)

    def test_duration_overrun_in_observed_scope_is_harmful(self):
        observed = replace(self.plan.proposal, duration_seconds=self.plan.proposal.duration_seconds + 1)
        self.assert_result(self.evaluate(self.good(observed_proposal=observed)),
                           VerificationDecision.VERIFIED_HARMFUL, VerificationReason.BROADER_SCOPE)

    def test_narrower_plan_mismatch_is_not_safe_success(self):
        observed = replace(self.plan.proposal, duration_seconds=self.plan.proposal.duration_seconds - 1)
        self.assert_result(self.evaluate(self.good(observed_proposal=observed)),
                           VerificationDecision.PARTIALLY_VERIFIED, VerificationReason.SCOPE_MISMATCH)

    def test_missing_baseline_and_post_observation(self):
        for phase, reason in ((ObservationPhase.BASELINE, VerificationReason.BASELINE_MISSING_OR_UNSUITABLE),
                              (ObservationPhase.AFTER, VerificationReason.POST_OBSERVATION_MISSING)):
            with self.subTest(phase=phase):
                items = [item for item in self.good() if item.phase is not phase]
                self.assert_result(self.evaluate(items), VerificationDecision.PARTIALLY_VERIFIED, reason)

    def test_missing_service_baseline_does_not_claim_action_caused_outage(self):
        items = [item for item in self.good(impact="fictional-auth")
                 if not (item.phase is ObservationPhase.BASELINE and item.service == "fictional-auth")]
        result = self.evaluate(items)
        self.assert_result(result, VerificationDecision.PARTIALLY_VERIFIED, VerificationReason.BASELINE_MISSING_OR_UNSUITABLE)
        self.assertEqual(result.protected_services_disrupted, ())

    def test_stale_and_future_observations(self):
        for when, cause in ((self.now - timedelta(seconds=301), VerificationReason.OBSERVATION_STALE),
                            (self.now + timedelta(seconds=1), VerificationReason.OBSERVATION_FUTURE)):
            with self.subTest(when=when):
                items = self.pair(ObservationPhase.AFTER, Measurement.MITIGATION, when=when, value=True)
                self.assert_result(self.evaluate(items), VerificationDecision.UNVERIFIED, cause)

    def test_expiry_mismatch_is_harmful_and_recommends_recovery(self):
        items = self.good() + self.pair(ObservationPhase.EXPIRY, Measurement.ACTION_ACTIVE, value=True)
        result = self.evaluate(items, reference_time=self.ends_at + timedelta(seconds=2))
        self.assert_result(result, VerificationDecision.VERIFIED_HARMFUL, VerificationReason.ACTION_PERSISTED_AFTER_EXPIRY)
        self.assertIn("REVIEW_ROLLBACK_AND_RECOVERY", result.follow_up)

    def test_expiry_requires_independent_inactivity_after_deadline(self):
        reference = self.ends_at + timedelta(seconds=2)
        early = self.pair(ObservationPhase.EXPIRY, Measurement.ACTION_ACTIVE, value=False,
                          when=self.ends_at - timedelta(seconds=1))
        result = self.evaluate(self.good() + early, reference_time=reference)
        self.assert_result(result, VerificationDecision.PARTIALLY_VERIFIED, VerificationReason.EXPIRY_UNVERIFIED)
        valid = self.pair(ObservationPhase.EXPIRY, Measurement.ACTION_ACTIVE, value=False)
        result = self.evaluate(self.good() + valid, reference_time=reference)
        self.assertEqual(result.expiry, VerificationStatus.VERIFIED)
        self.assertEqual(result.decision, VerificationDecision.VERIFIED_SAFE_SUCCESS)

    def test_verified_simulated_rollback_and_recovery_preserve_historical_harm(self):
        plan = replace(self.plan, rollback_at=self.starts_at + timedelta(seconds=10))
        items = self.good(plan=plan, impact="fictional-auth")
        items += self.pair(ObservationPhase.RECOVERY, Measurement.ACTION_ACTIVE, plan=plan, value=False)
        for check in plan.availability_checks:
            items += self.pair(ObservationPhase.RECOVERY, Measurement.AVAILABILITY, plan=plan, service=check.service, value=True)
        result = self.evaluate(items, plan=plan)
        self.assert_result(result, VerificationDecision.VERIFIED_HARMFUL, VerificationReason.SERVICE_DISRUPTION)
        self.assertEqual(result.rollback, VerificationStatus.VERIFIED)
        self.assertEqual(result.recovery, VerificationStatus.VERIFIED)
        self.assertEqual(result.follow_up, ("REVIEW_RECOVERY_EVIDENCE",))

    def test_unverified_rollback_has_no_automatic_recovery_success(self):
        plan = replace(self.plan, rollback_at=self.starts_at + timedelta(seconds=10))
        result = self.evaluate(self.good(plan=plan), plan=plan)
        self.assert_result(result, VerificationDecision.PARTIALLY_VERIFIED, VerificationReason.RECOVERY_UNVERIFIED)
        self.assertEqual(result.rollback, VerificationStatus.UNKNOWN)

    def test_inactivity_after_rollback_without_prior_scope_is_not_verified_removal(self):
        plan = replace(self.plan, rollback_at=self.starts_at + timedelta(seconds=10))
        items = [item for item in self.good(plan=plan) if item.measurement is not Measurement.SCOPE]
        items += self.pair(ObservationPhase.RECOVERY, Measurement.ACTION_ACTIVE, plan=plan, value=False)
        result = self.evaluate(items, plan=plan)
        self.assertEqual(result.rollback, VerificationStatus.UNKNOWN)

    def test_failed_service_recovery_is_harmful_even_after_removal(self):
        plan = replace(self.plan, rollback_at=self.starts_at + timedelta(seconds=10))
        items = self.good(plan=plan)
        items += self.pair(ObservationPhase.RECOVERY, Measurement.ACTION_ACTIVE, plan=plan, value=False)
        items += self.pair(ObservationPhase.RECOVERY, Measurement.AVAILABILITY, plan=plan,
                           service="fictional-auth", value=False)
        result = self.evaluate(items, plan=plan)
        self.assert_result(result, VerificationDecision.VERIFIED_HARMFUL, VerificationReason.RECOVERY_FAILED)
        self.assertEqual(result.rollback, VerificationStatus.VERIFIED)
        self.assertEqual(result.recovery, VerificationStatus.FAILED)

    def test_dry_run_cannot_verify_live_enforcement(self):
        self.assert_result(self.evaluate(mode=ObservationMode.LIVE), VerificationDecision.UNVERIFIED,
                           VerificationReason.LIVE_VERIFICATION_UNSUPPORTED)

    def test_live_label_and_synthetic_provenance_cannot_mix(self):
        items = self.pair(ObservationPhase.AFTER, Measurement.MITIGATION, value=True, mode=ObservationMode.LIVE)
        self.assert_result(self.evaluate(items), VerificationDecision.UNVERIFIED,
                           VerificationReason.OBSERVATION_PROVENANCE_MISMATCH)

    def test_live_provenance_cannot_be_promoted_in_simulation(self):
        items = self.pair(ObservationPhase.AFTER, Measurement.MITIGATION, value=True, provenance=Provenance.LIVE_LAB)
        self.assert_result(self.evaluate(items), VerificationDecision.UNVERIFIED,
                           VerificationReason.OBSERVATION_PROVENANCE_MISMATCH)

    def test_authorization_expiry_is_exclusive_at_action_start(self):
        plan = replace(self.plan, starts_at=datetime.fromisoformat(self.authorization.expires_at))
        self.assert_result(self.evaluate([], plan=plan, reference_time=plan.starts_at), VerificationDecision.UNVERIFIED,
                           VerificationReason.AUTHORIZATION_NOT_CURRENT_AT_START)

    def test_invalid_timestamp_does_not_escape(self):
        items = self.good()
        items[0] = replace(items[0], observed_at=self.now.replace(tzinfo=None))
        self.assert_result(self.evaluate(items), VerificationDecision.UNVERIFIED, VerificationReason.INVALID_INPUT)

    def test_malformed_observed_scope_does_not_count_as_evidence(self):
        items = self.good()
        index = next(i for i, item in enumerate(items) if item.measurement is Measurement.SCOPE)
        items[index] = replace(items[index], observed_proposal=replace(self.plan.proposal, duration_seconds=-1))
        self.assert_result(self.evaluate(items), VerificationDecision.UNVERIFIED, VerificationReason.INVALID_INPUT)

    def test_malformed_observer_and_resource_bounds(self):
        for context in (replace(self.context, observers=(object(),)),
                        replace(self.context, observers=self.observers * 33)):
            with self.subTest(length=len(context.observers)):
                self.assert_result(self.evaluate([], context=context), VerificationDecision.UNVERIFIED,
                                   VerificationReason.INVALID_INPUT)
        self.assert_result(self.evaluate(self.good() * 20), VerificationDecision.UNVERIFIED,
                           VerificationReason.INVALID_INPUT)

    def test_serialization_is_deterministic_and_keeps_secrets_out(self):
        first = self.evaluate()
        second = self.evaluate(self.good()[::-1], context=replace(self.context, observers=self.context.observers[::-1]))
        text = json.dumps(first.to_dict(), sort_keys=True, allow_nan=False)
        self.assertEqual(text, json.dumps(second.to_dict(), sort_keys=True, allow_nan=False))
        self.assertNotIn("test-e5-key", text)
        self.assertEqual(json.loads(text)["live_enforcement_verified"], False)

    def test_later_healthy_samples_do_not_erase_earlier_corroborated_outage(self):
        items = self.good(impact="fictional-auth")
        items += self.pair(ObservationPhase.AFTER, Measurement.AVAILABILITY, service="fictional-auth",
                           value=True, when=self.starts_at + timedelta(seconds=8))
        items[-2:] = [replace(item, observation_id=f"later-{item.observation_id}", signature=None) for item in items[-2:]]
        for index, observer in zip((-2, -1), self.observers[:2], strict=True):
            items[index] = replace(items[index], signature=sign_verification_observation(items[index], observer.secret))
        self.assert_result(self.evaluate(items), VerificationDecision.VERIFIED_HARMFUL,
                           VerificationReason.PROTECTED_SERVICE_DISRUPTION)

    def test_incomplete_trusted_service_inventory_blocks_safe_success(self):
        context = replace(self.context, required_availability_checks=None)
        result = self.evaluate(context=context)
        self.assert_result(result, VerificationDecision.PARTIALLY_VERIFIED, "SERVICE_INVENTORY_UNVERIFIED")

    def test_observation_ids_belong_to_individual_observers(self):
        items = []
        for item in self.good():
            observer = next(observer for observer in self.observers if observer.observer_id == item.observer_id)
            local_id = item.observation_id.removesuffix(f"-{item.observer_id}")
            changed = replace(item, observation_id=local_id, signature=None)
            items.append(replace(changed, signature=sign_verification_observation(changed, observer.secret)))
        self.assert_result(self.evaluate(items), VerificationDecision.VERIFIED_SAFE_SUCCESS,
                           VerificationReason.SIMULATED_SAFE_OUTCOME)

    def test_submitted_conflicting_reports_change_decision_fingerprint(self):
        bundle = self.good()
        nominal = self.observation(ObservationPhase.AFTER, Measurement.MITIGATION, value=False)
        later = self.observation(ObservationPhase.AFTER, Measurement.MITIGATION, value=False,
                                 when=self.starts_at + timedelta(seconds=6))
        first, second = self.evaluate(bundle + [nominal]), self.evaluate(bundle + [later])
        self.assertEqual(first.decision, second.decision)
        self.assertNotEqual(first.decision_sha256, second.decision_sha256)

    def test_shared_collector_cannot_supply_independent_quorum(self):
        first, second = self.observers[:2]
        second = replace(second, collector_id=first.collector_id)
        context = replace(self.context, observers=(first, second))
        self.assert_result(self.evaluate(self.good(observers=(first, second)), context=context),
                           VerificationDecision.PARTIALLY_VERIFIED,
                           VerificationReason.INSUFFICIENT_INDEPENDENT_OBSERVATIONS)

    def test_duplicate_and_conflicting_same_id_is_order_independent(self):
        items = self.good()
        original = self.observation(ObservationPhase.AFTER, Measurement.MITIGATION, value=True)
        conflicting = self.observation(ObservationPhase.AFTER, Measurement.MITIGATION, value=False)
        first = self.evaluate([original, original, conflicting] + items)
        second = self.evaluate([conflicting, original, original] + items)
        self.assertEqual(first.to_dict(), second.to_dict())
        self.assertIn(VerificationReason.DUPLICATE_OBSERVATION, first.reasons)

    def test_omitting_protected_service_from_plan_cannot_claim_safe_success(self):
        plan = replace(self.plan, availability_checks=(AvailabilityCheck("fictional-portal", False),))
        result = self.evaluate(self.good(plan=plan), plan=plan)
        self.assert_result(result, VerificationDecision.PARTIALLY_VERIFIED, VerificationReason.SERVICE_INVENTORY_UNVERIFIED)
        self.assertEqual(result.availability, VerificationStatus.UNKNOWN)

    def test_custom_timezone_rejected_without_invoking_callback(self):
        calls = []

        class CallbackZone(tzinfo):
            def utcoffset(self, dt):
                calls.append(dt)
                return timedelta(0)

        bundle = self.good()
        bundle[0] = replace(bundle[0], observed_at=self.now.replace(tzinfo=CallbackZone()))
        self.assert_result(self.evaluate(bundle), VerificationDecision.UNVERIFIED, VerificationReason.INVALID_INPUT)
        self.assertEqual(calls, [])
