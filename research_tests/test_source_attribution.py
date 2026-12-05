"""Deterministic synthetic E2 tests. No traffic, services, or host data."""

import json
import unittest
from dataclasses import replace
from datetime import datetime, timedelta, timezone

from research_engine import (
    AddressRole,
    AssetAssociation,
    AttributionReason as Reason,
    AttributionTier as Tier,
    AttributionValidationContext,
    ProtectionStatus,
    ProxyResolution,
    ReliabilityTier,
    TrustedSensorRecord,
    TrustedValidationContext,
    compute_hmac_signature,
    compute_payload_digest,
    evaluate_evidence_reliability,
    evaluate_source_attribution,
)


class TestSourceAttribution(unittest.TestCase):
    now = datetime(2026, 12, 5, 10, tzinfo=timezone.utc)
    source = "198.51.100.20"
    client = "203.0.113.21"
    destination = "192.0.2.30"
    event = now - timedelta(seconds=30)
    start = now - timedelta(minutes=5)
    end = now + timedelta(minutes=5)

    def setUp(self):
        self.registry = TrustedValidationContext(trusted_sensors={
            str(i): TrustedSensorRecord(str(i), f"fictional-domain-{i}",
                                        shared_secret=f"synthetic-e2-key-{i}",
                                        expected_host=f"sensor-host-{i}",
                                        expected_collector_id=f"collector-{i}")
            for i in (1, 2)
        })
        self.bundle = self.make_bundle()
        self.context = AttributionValidationContext(associations=(self.record(),))

    def make_bundle(self, **overrides):
        bundle = []
        for i in (1, 2):
            observation = {
                "observation_id": f"fictional-event-{i}", "sensor_id": str(i),
                "collector_id": f"collector-{i}", "provenance_host": f"sensor-host-{i}",
                "source_ip": self.source, "target_ip": self.destination,
                "timestamp": self.event.isoformat(), "signature": "SCAN", "verdict": "SUSPICIOUS",
                **overrides,
            }
            observation["payload_sha256"] = compute_payload_digest(observation)
            observation["hmac_signature"] = compute_hmac_signature(observation, f"synthetic-e2-key-{i}")
            bundle.append(observation)
        return bundle

    def record(self, **overrides):
        return replace(AssetAssociation(self.source, "fictional-endpoint-a", self.start, self.end), **overrides)

    def evaluate(self, *, bind_activity=True, **overrides):
        inputs = {
            "observations": self.bundle, "proposed_target": self.source, "reference_time": self.now,
            "evidence_context": self.registry, "validation_context": self.context, **overrides,
        }
        context, observations = inputs["validation_context"], inputs["observations"]
        if (bind_activity and isinstance(context, AttributionValidationContext) and not context.activity_digests
                and isinstance(observations, (list, tuple)) and len(observations) <= 256
                and all(isinstance(item, dict) for item in observations)):
            # Simulate a trusted producer supplying the reviewed synthetic activity group.
            digests = tuple(compute_payload_digest(item) for item in observations)
            inputs["validation_context"] = replace(context, activity_digests=digests)
        return evaluate_source_attribution(**inputs)

    def with_records(self, *records, **overrides):
        return self.evaluate(validation_context=replace(self.context, associations=records), **overrides)

    def proxy_context(self, bundle):
        return AttributionValidationContext(
            associations=(self.record(role=AddressRole.REVERSE_PROXY), self.record(ip=self.client)),
            proxy_resolutions=tuple(
                ProxyResolution(compute_payload_digest(item), self.source, self.client, self.start, self.end)
                for item in bundle
            ),
        )

    def assert_outcome(self, result, tier, reason):
        self.assertEqual(result.tier, tier)
        self.assertIn(reason, result.reason_codes)

    def test_confirmed_identity_distinguishes_network_roles(self):
        result = self.evaluate()
        self.assert_outcome(result, Tier.CONFIRMED, Reason.IDENTITY_BOUND)
        self.assertEqual(result.e1_reliability, ReliabilityTier.HIGH)
        self.assertEqual(result.observed_sources, (self.source,))
        self.assertEqual(result.destinations, (self.destination,))
        self.assertEqual(result.reporting_sensors, ("1", "2"))
        self.assertEqual(result.proposed_target, result.attributed_source)
        self.assertEqual(result.asset_id, "fictional-endpoint-a")

    def test_moderate_evidence_yields_probable_identity(self):
        result = self.evaluate(observations=self.bundle[0])
        self.assert_outcome(result, Tier.PROBABLE, Reason.IDENTITY_BOUND)
        self.assertEqual(result.e1_reliability, ReliabilityTier.MODERATE)

    def test_low_evidence_cannot_identify_asset(self):
        result = self.evaluate(evidence_context=None)
        self.assert_outcome(result, Tier.UNATTRIBUTABLE, Reason.E1_INSUFFICIENT)
        self.assertEqual(result.e1_reliability, ReliabilityTier.LOW)
        self.assertIsNone(result.asset_id)

    def test_unrelated_high_assessment_cannot_replace_bundle(self):
        unrelated = self.make_bundle(source_ip=self.client)
        assessment = evaluate_evidence_reliability(unrelated, self.registry, self.now)
        self.assertEqual(assessment.overall_reliability, ReliabilityTier.HIGH)
        self.assert_outcome(self.evaluate(observations=assessment), Tier.UNATTRIBUTABLE, Reason.UNBOUND_E1_ASSESSMENT)
        self.assert_outcome(self.evaluate(evidence_context=assessment), Tier.UNATTRIBUTABLE, Reason.UNBOUND_E1_ASSESSMENT)

    def test_destination_cannot_substitute_for_source_target(self):
        self.assert_outcome(self.evaluate(proposed_target=self.destination), Tier.UNATTRIBUTABLE, Reason.TARGET_MISMATCH)

    def test_missing_observed_source_remains_unverified(self):
        result = self.evaluate(observations=self.make_bundle(source_ip=None, claimed_source=self.source))
        self.assert_outcome(result, Tier.UNATTRIBUTABLE, Reason.MISSING_OBSERVED_SOURCE)
        self.assertEqual(result.claimed_sources, (self.source,))

    def test_missing_association_does_not_infer_identity_from_ip(self):
        self.assert_outcome(self.with_records(), Tier.UNATTRIBUTABLE, Reason.ASSOCIATION_MISSING)

    def test_shared_ip_is_ambiguous_even_with_single_inventory_identity(self):
        result = self.with_records(self.record(role=AddressRole.SHARED))
        self.assert_outcome(result, Tier.AMBIGUOUS, Reason.SHARED_ADDRESS)
        self.assertIsNone(result.asset_id)

    def test_nat_address_is_ambiguous(self):
        self.assert_outcome(self.with_records(self.record(role=AddressRole.NAT)), Tier.AMBIGUOUS, Reason.NAT_ADDRESS)

    def test_reverse_proxy_without_resolution_is_ambiguous(self):
        self.assert_outcome(self.with_records(self.record(role=AddressRole.REVERSE_PROXY)),
                            Tier.AMBIGUOUS, Reason.PROXY_UNRESOLVED)

    def test_signed_headers_and_flags_still_do_not_resolve_proxy(self):
        bundle = self.make_bundle(telemetry={"X-Forwarded-For": self.client, "proxy_verified": True})
        result = self.with_records(self.record(role=AddressRole.REVERSE_PROXY), self.record(ip=self.client),
                                   observations=bundle, proposed_target=self.client)
        self.assert_outcome(result, Tier.AMBIGUOUS, Reason.PROXY_UNRESOLVED)
        self.assertIn(Reason.UNTRUSTED_CLAIMS_IGNORED, result.reason_codes)
        self.assertEqual(result.claimed_sources, (self.client,))

    def test_independent_proxy_resolution_binds_exact_bundle_and_client(self):
        context = self.proxy_context(self.bundle)
        result = self.evaluate(validation_context=context, proposed_target=self.client)
        self.assert_outcome(result, Tier.CONFIRMED, Reason.PROXY_RESOLVED)
        self.assertEqual(result.observed_sources, (self.source,))
        self.assertEqual(result.attributed_source, self.client)
        self.assert_outcome(self.evaluate(validation_context=context), Tier.UNATTRIBUTABLE, Reason.TARGET_MISMATCH)

    def test_proxy_resolution_for_one_observation_cannot_cover_bundle(self):
        context = self.proxy_context(self.bundle[:1])
        self.assert_outcome(self.evaluate(validation_context=context, proposed_target=self.client),
                            Tier.AMBIGUOUS, Reason.PROXY_UNRESOLVED)

    def test_proxy_resolution_cannot_be_reused_for_changed_payload(self):
        context = self.proxy_context(self.bundle)
        result = self.evaluate(validation_context=context, proposed_target=self.client,
                               observations=self.make_bundle(telemetry={"path": "/fictional"}))
        self.assert_outcome(result, Tier.AMBIGUOUS, Reason.PROXY_UNRESOLVED)

    def test_conflicting_proxy_clients_are_ambiguous(self):
        context = self.proxy_context(self.bundle)
        conflict = replace(context.proxy_resolutions[0], client_ip="203.0.113.22")
        result = self.evaluate(validation_context=replace(context, proxy_resolutions=(*context.proxy_resolutions, conflict)),
                               proposed_target=self.client)
        self.assert_outcome(result, Tier.AMBIGUOUS, Reason.PROXY_CONFLICT)

    def test_proxy_resolution_expires_at_evaluation_time(self):
        context = self.proxy_context(self.bundle)
        expired = tuple(replace(record, valid_until=self.now) for record in context.proxy_resolutions)
        result = self.evaluate(validation_context=replace(context, proxy_resolutions=expired),
                               proposed_target=self.client)
        self.assert_outcome(result, Tier.AMBIGUOUS, Reason.PROXY_UNRESOLVED)

    def test_resolved_proxy_client_still_requires_independent_asset_record(self):
        context = self.proxy_context(self.bundle)
        proxy_only = replace(context, associations=context.associations[:1])
        result = self.evaluate(validation_context=proxy_only, proposed_target=self.client)
        self.assert_outcome(result, Tier.UNATTRIBUTABLE, Reason.ASSOCIATION_MISSING)

    def test_dynamic_reassignment_between_event_and_evaluation(self):
        transition = self.now - timedelta(seconds=10)
        result = self.with_records(self.record(role=AddressRole.DYNAMIC, valid_until=transition),
                                   self.record(role=AddressRole.DYNAMIC, valid_from=transition, asset_id="fictional-b"))
        self.assert_outcome(result, Tier.AMBIGUOUS, Reason.DYNAMIC_REASSIGNMENT)

    def test_dynamic_lease_continuously_bound_to_same_asset(self):
        transition = self.now - timedelta(seconds=10)
        result = self.with_records(self.record(role=AddressRole.DYNAMIC, valid_until=transition),
                                   self.record(role=AddressRole.DYNAMIC, valid_from=transition))
        self.assert_outcome(result, Tier.CONFIRMED, Reason.IDENTITY_BOUND)

    def test_expired_asset_association_uses_exclusive_end(self):
        self.assert_outcome(self.with_records(self.record(valid_until=self.now)),
                            Tier.UNATTRIBUTABLE, Reason.ASSOCIATION_EXPIRED)

    def test_future_asset_association(self):
        result = self.with_records(self.record(valid_from=self.now + timedelta(seconds=1)))
        self.assert_outcome(result, Tier.UNATTRIBUTABLE, Reason.ASSOCIATION_FUTURE)

    def test_current_association_without_event_coverage_is_unverified(self):
        self.assert_outcome(self.with_records(self.record(valid_from=self.now)),
                            Tier.UNATTRIBUTABLE, Reason.ASSOCIATION_COVERAGE_INCOMPLETE)

    def test_gap_between_renewals_is_unverified(self):
        result = self.with_records(self.record(valid_until=self.event + timedelta(seconds=1)),
                                   self.record(valid_from=self.event + timedelta(seconds=2)))
        self.assert_outcome(result, Tier.UNATTRIBUTABLE, Reason.ASSOCIATION_COVERAGE_INCOMPLETE)

    def test_conflicting_asset_identities_at_same_address(self):
        result = self.with_records(self.record(), self.record(asset_id="fictional-endpoint-b"))
        self.assert_outcome(result, Tier.AMBIGUOUS, Reason.CONFLICTING_ASSOCIATIONS)

    def test_protected_router_server_and_soc_separate_from_attribution(self):
        for offset, label in enumerate(("fictional-router", "fictional-server", "fictional-soc"), 10):
            with self.subTest(label=label):
                ip = f"192.0.2.{offset}"
                context = AttributionValidationContext((self.record(ip=ip),), protected_targets=((ip, label),))
                result = self.evaluate(observations=self.make_bundle(source_ip=ip, verdict="MALICIOUS"),
                                       proposed_target=ip, validation_context=context)
                self.assert_outcome(result, Tier.CONFIRMED, Reason.IDENTITY_BOUND)
                self.assertEqual(result.protection_status, ProtectionStatus.PROTECTED)
                self.assertEqual(result.protection_label, label)

    def test_protection_reported_even_if_evidence_insufficient(self):
        context = replace(self.context, protected_targets=((self.source, "fictional-protected"),))
        result = self.evaluate(evidence_context=None, validation_context=context)
        self.assert_outcome(result, Tier.UNATTRIBUTABLE, Reason.E1_INSUFFICIENT)
        self.assertEqual(result.protection_status, ProtectionStatus.PROTECTED)

    def test_untrusted_claimed_device_and_identity_flags_never_create_association(self):
        result = self.with_records(observations=self.make_bundle(claimed_device_id="fictional-self-claim", trusted=True))
        self.assert_outcome(result, Tier.UNATTRIBUTABLE, Reason.ASSOCIATION_MISSING)
        self.assertIn(Reason.UNTRUSTED_CLAIMS_IGNORED, result.reason_codes)
        self.assertIsNone(result.asset_id)

    def test_ipv4_mapped_ipv6_normalizes_to_same_target(self):
        result = self.evaluate(proposed_target=f"::ffff:{self.source}")
        self.assert_outcome(result, Tier.CONFIRMED, Reason.IDENTITY_BOUND)
        self.assertEqual(result.proposed_target, self.source)

    def test_ipv6_normalization_for_records_observations_and_target(self):
        result = self.with_records(self.record(ip="2001:db8::1"),
                                   observations=self.make_bundle(source_ip="2001:0DB8:0:0:0:0:0:0001"),
                                   proposed_target="2001:DB8::1")
        self.assert_outcome(result, Tier.CONFIRMED, Reason.IDENTITY_BOUND)
        self.assertEqual(result.observed_sources, ("2001:db8::1",))

    def test_malformed_targets_and_observed_ips(self):
        for ip in ("example.invalid", "198.51.100.20/24", "fe80::1%zone", [], "999.0.0.1"):
            with self.subTest(ip=ip):
                self.assert_outcome(self.evaluate(proposed_target=ip), Tier.UNATTRIBUTABLE, Reason.INVALID_TARGET)
        result = self.evaluate(observations=self.make_bundle(source_ip="invalid"))
        self.assert_outcome(result, Tier.UNATTRIBUTABLE, Reason.MALFORMED_INPUT)

    def test_missing_attribution_validation_context(self):
        result = self.evaluate(validation_context=None)
        self.assert_outcome(result, Tier.UNATTRIBUTABLE, Reason.NO_VALIDATION_CONTEXT)
        self.assertEqual(result.protection_status, ProtectionStatus.UNVERIFIED)

    def test_malformed_contexts_fail_closed(self):
        for context in (
            {"associations": [self.record()]}, replace(self.context, associations=(None,)),
            replace(self.context, associations=(self.record(role="DIRECT"),)),
            replace(self.context, associations=(self.record(valid_until=self.start),)),
            replace(self.context, associations=(self.record(valid_from=self.start.replace(tzinfo=None)),)),
            replace(self.context, protected_targets=((self.source, "a"), (f"::ffff:{self.source}", "b"))),
            replace(self.context, proxy_resolutions=(ProxyResolution("bad", self.source, self.client, self.start, self.end),)),
        ):
            with self.subTest(context=context):
                self.assert_outcome(self.evaluate(validation_context=context),
                                    Tier.UNATTRIBUTABLE, Reason.INVALID_VALIDATION_CONTEXT)

    def test_observation_and_record_order_independence(self):
        context = replace(self.context, associations=(self.record(), self.record(ip=self.client)))
        result = self.evaluate(validation_context=context)
        reversed_result = self.evaluate(observations=self.bundle[::-1],
                                        validation_context=replace(context, associations=context.associations[::-1]))
        self.assertEqual(result.to_dict(), reversed_result.to_dict())

    def test_duplicate_association_and_observation_do_not_inflate_tier(self):
        result = self.with_records(self.record(), self.record(), observations=[self.bundle[0]] * 2)
        self.assert_outcome(result, Tier.PROBABLE, Reason.IDENTITY_BOUND)
        self.assertEqual(result.asset_id, "fictional-endpoint-a")

    def test_serialization_is_deterministic_and_omits_secrets(self):
        result = self.evaluate()
        serialized = json.dumps(result.to_dict(), sort_keys=True, allow_nan=False)
        self.assertEqual(serialized, json.dumps(self.evaluate().to_dict(), sort_keys=True, allow_nan=False))
        self.assertEqual(json.loads(serialized)["tier"], "CONFIRMED")
        self.assertNotIn("synthetic-e2-key", serialized)
        self.assertEqual(len(result.evidence_bundle_sha256), 64)

    def test_conflicting_observed_sources_are_explicit(self):
        result = self.evaluate(observations=[self.bundle[0], self.make_bundle(source_ip=self.client)[1]])
        self.assert_outcome(result, Tier.UNATTRIBUTABLE, Reason.SOURCE_MISMATCH)
        self.assertIn(Reason.E1_INSUFFICIENT, result.reason_codes)

    def test_changed_core_changes_fingerprint_and_tamper_fails_e1(self):
        original = self.evaluate()
        changed = self.evaluate(observations=self.make_bundle(verdict="BENIGN"))
        self.assertNotEqual(original.evidence_bundle_sha256, changed.evidence_bundle_sha256)
        self.assertEqual(changed.tier, Tier.CONFIRMED)
        tampered = self.evaluate(observations=[dict(self.bundle[0], verdict="BENIGN"), self.bundle[1]])
        self.assert_outcome(tampered, Tier.UNATTRIBUTABLE, Reason.E1_INSUFFICIENT)

    def test_same_bundle_later_is_rechecked_for_e1_freshness(self):
        result = self.evaluate(reference_time=self.now + timedelta(minutes=6))
        self.assert_outcome(result, Tier.UNATTRIBUTABLE, Reason.E1_INSUFFICIENT)

    def test_e1_future_skew_grace_does_not_create_e2_identity(self):
        bundle = self.make_bundle(timestamp=(self.now + timedelta(seconds=1)).isoformat())
        self.assert_outcome(self.evaluate(observations=bundle), Tier.UNATTRIBUTABLE, Reason.FUTURE_OBSERVATION)

    def test_naive_evaluation_time_is_rejected(self):
        self.assert_outcome(self.evaluate(reference_time=self.now.replace(tzinfo=None)),
                            Tier.UNATTRIBUTABLE, Reason.INVALID_EVALUATION_TIME)

    def test_uncorrelated_observations_cannot_raise_attribution(self):
        unrelated = self.make_bundle(timestamp=(self.event + timedelta(seconds=5)).isoformat(), signature="OTHER")
        result = self.evaluate(observations=[self.bundle[0], unrelated[1]], bind_activity=False)
        self.assertEqual(result.e1_reliability, ReliabilityTier.HIGH)
        self.assert_outcome(result, Tier.AMBIGUOUS, Reason.ACTIVITY_BINDING_REQUIRED)

    def test_trusted_activity_binding_rejects_replacement_and_accepts_permutation(self):
        digests = tuple(compute_payload_digest(item) for item in self.bundle)
        context = replace(self.context, activity_digests=digests[::-1])
        self.assert_outcome(self.evaluate(validation_context=context, observations=self.bundle[::-1]),
                            Tier.CONFIRMED, Reason.IDENTITY_BOUND)
        replacement = self.make_bundle(telemetry={"path": "/unrelated"})[1]
        self.assert_outcome(self.evaluate(validation_context=context, observations=[self.bundle[0], replacement]),
                            Tier.AMBIGUOUS, Reason.ACTIVITY_BINDING_REQUIRED)

    def test_missing_sensor_lineage_cannot_support_positive_attribution(self):
        registry = dict(self.registry.trusted_sensors)
        registry["2"] = replace(registry["2"], expected_host=None)
        result = self.evaluate(evidence_context=replace(self.registry, trusted_sensors=registry))
        self.assertEqual(result.e1_reliability, ReliabilityTier.MODERATE)
        self.assert_outcome(result, Tier.UNATTRIBUTABLE, Reason.E1_OBSERVATION_INELIGIBLE)
        self.assertIsNone(result.asset_id)

    def test_string_subclass_cannot_change_ip_after_signature_validation(self):
        client = self.client

        class DifferentParsedIP(str):
            def strip(self, *args):
                return client

        bundle = [dict(item, source_ip=DifferentParsedIP(self.source)) for item in self.bundle]
        result = self.with_records(self.record(ip=self.client), observations=bundle, proposed_target=self.client)
        self.assert_outcome(result, Tier.UNATTRIBUTABLE, Reason.MALFORMED_INPUT)

    def test_expired_conflicting_proxy_record_at_event_cannot_be_discarded(self):
        context = self.proxy_context(self.bundle)
        conflict = replace(context.proxy_resolutions[0], client_ip="203.0.113.22", valid_until=self.now)
        result = self.evaluate(validation_context=replace(context, proxy_resolutions=(*context.proxy_resolutions, conflict)),
                               proposed_target=self.client)
        self.assert_outcome(result, Tier.AMBIGUOUS, Reason.PROXY_CONFLICT)

    def test_missing_protection_inventory_is_unverified(self):
        self.assertEqual(self.evaluate().protection_status, ProtectionStatus.UNVERIFIED)
        explicit_empty = replace(self.context, protected_targets=())
        self.assertEqual(self.evaluate(validation_context=explicit_empty).protection_status, ProtectionStatus.NOT_LISTED)

    def test_oversized_observation_bundle_has_structured_rejection(self):
        self.assert_outcome(self.evaluate(observations=[self.bundle[0]] * 257),
                            Tier.UNATTRIBUTABLE, Reason.INPUT_LIMIT_EXCEEDED)

    def test_deep_or_large_snapshot_and_oversized_context_fail_closed(self):
        deep = value = []
        for _ in range(33):
            child = []
            value.append(child)
            value = child
        for value in (deep, "x" * 1_048_576):
            result = self.evaluate(observations=[dict(self.bundle[0], payload=value)], bind_activity=False)
            self.assert_outcome(result, Tier.UNATTRIBUTABLE, Reason.INPUT_LIMIT_EXCEEDED)
        context = replace(self.context, associations=(self.record(),) * 4097)
        self.assert_outcome(self.evaluate(validation_context=context), Tier.UNATTRIBUTABLE, Reason.INPUT_LIMIT_EXCEEDED)

    def test_e1_mixed_valid_ip_spellings_are_a_conservative_limitation(self):
        bundle = [self.bundle[0], self.make_bundle(source_ip=f"::ffff:{self.source}")[1]]
        e1 = evaluate_evidence_reliability(bundle, self.registry, self.now)
        self.assertEqual(e1.overall_reliability, ReliabilityTier.UNRELIABLE)
        result = self.evaluate(observations=bundle)
        self.assert_outcome(result, Tier.UNATTRIBUTABLE, Reason.E1_INSUFFICIENT)
        self.assertEqual(result.observed_sources, (self.source,))
