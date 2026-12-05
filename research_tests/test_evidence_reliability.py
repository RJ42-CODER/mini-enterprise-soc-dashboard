"""
Unit tests for Phase E1: Evidence Reliability Engine.

Uses synthetic evidence fixtures only. Does not access live databases,
.env secrets, VMs, or firewall tools.
"""

from __future__ import annotations

import json
import unittest
from dataclasses import replace
from itertools import permutations
from datetime import datetime, timedelta, timezone
from typing import Any, Dict

from research_engine.evidence_reliability import (
    CheckStatus,
    EvidenceObservation,
    EvidenceReliabilityEngine,
    ReasonCode,
    ReliabilityTier,
    TrustedSensorRecord,
    TrustedValidationContext,
    compute_hmac_signature,
    compute_payload_digest,
    evaluate_evidence_reliability,
)


class TestEvidenceReliabilityEngine(unittest.TestCase):
    """Comprehensive normal and adversarial test suite for Phase E1."""

    def setUp(self) -> None:
        self.now = datetime(2026, 12, 4, 15, 0, 0, tzinfo=timezone.utc)
        self.fresh_ts = (self.now - timedelta(seconds=20)).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.fresh_ts_2 = (self.now - timedelta(seconds=15)).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.stale_warn_ts = (self.now - timedelta(seconds=600)).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.expired_ts = (self.now - timedelta(seconds=7200)).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.future_ts = (self.now + timedelta(seconds=300)).strftime("%Y-%m-%dT%H:%M:%SZ")

        self.secret_ids = "synthetic_fixture_secret_ids_01"
        self.secret_waf = "synthetic_fixture_secret_waf_02"
        self.secret_host = "synthetic_fixture_secret_host_03"

        self.ctx = TrustedValidationContext(
            trusted_sensors={
                "suricata-edge-01": TrustedSensorRecord(
                    sensor_id="suricata-edge-01",
                    trust_domain="network_ids",
                    sensor_type="suricata",
                    shared_secret=self.secret_ids,
                    expected_host="cn-sensor-01",
                    expected_collector_id="col-ids",
                    enabled=True,
                ),
                "suricata-edge-02": TrustedSensorRecord(
                    sensor_id="suricata-edge-02",
                    trust_domain="network_ids",  # Same trust domain as edge-01
                    sensor_type="suricata",
                    shared_secret=self.secret_ids,
                    expected_host="cn-sensor-02",
                    expected_collector_id="col-2",
                    enabled=True,
                ),
                "nginx-waf-01": TrustedSensorRecord(
                    sensor_id="nginx-waf-01",
                    trust_domain="web_waf",
                    sensor_type="waf",
                    shared_secret=self.secret_waf,
                    expected_host="cn-server",
                    expected_collector_id="col-waf",
                    enabled=True,
                ),
                "auditd-host-01": TrustedSensorRecord(
                    sensor_id="auditd-host-01",
                    trust_domain="host_audit",
                    sensor_type="auditd",
                    shared_secret=self.secret_host,
                    expected_host="cn-server",
                    expected_collector_id="col-host",
                    enabled=True,
                ),
                "disabled-sensor-01": TrustedSensorRecord(
                    sensor_id="disabled-sensor-01",
                    trust_domain="legacy_ids",
                    sensor_type="legacy",
                    shared_secret="synthetic_disabled_secret",
                    enabled=False,
                ),
            },
            require_hmac_when_secret_configured=True,
            require_integrity_digest=False,
            max_age_seconds=300,
            hard_expiry_seconds=3600,
            max_future_skew_seconds=60,
            min_independent_sensors=2,
        )
        self.engine = EvidenceReliabilityEngine()

    def _make_signed_obs(
        self,
        *,
        observation_id: str = "obs-001",
        sensor_id: str = "suricata-edge-01",
        collector_id: str | None = None,
        provenance_host: str = "cn-sensor-01",
        source_ip: str = "198.51.100.42",
        target_ip: str = "192.0.2.10",
        signature: str = "PORT_SCAN",
        verdict: str = "MALICIOUS",
        timestamp: str | int | float | None = None,
        telemetry: Dict[str, Any] | None = None,
        secret: str | None = None,
        reported_confidence: float | None = None,
        include_digest: bool = True,
        include_hmac: bool = True,
    ) -> Dict[str, Any]:
        obs: Dict[str, Any] = {
            "observation_id": observation_id,
            "sensor_id": sensor_id,
            "collector_id": collector_id if collector_id is not None else (
                self.ctx.trusted_sensors.get(sensor_id, TrustedSensorRecord(sensor_id, "unknown")).expected_collector_id
            ),
            "provenance_host": provenance_host,
            "source_ip": source_ip,
            "target_ip": target_ip,
            "signature": signature,
            "verdict": verdict,
            "timestamp": timestamp if timestamp is not None else self.fresh_ts,
            "telemetry": telemetry if telemetry is not None else {"distinct_ports": 25, "syn_ratio": 0.92},
        }
        if reported_confidence is not None:
            obs["reported_confidence"] = reported_confidence
        if include_digest:
            obs["payload_sha256"] = compute_payload_digest(obs)
        if include_hmac and secret:
            obs["hmac_signature"] = compute_hmac_signature(obs, secret)
        return obs

    # 1. Multi-sensor independent corroboration -> HIGH
    def test_01_high_reliability_independent_corroboration(self) -> None:
        obs1 = self._make_signed_obs(
            observation_id="obs-ids-1",
            sensor_id="suricata-edge-01",
            collector_id="col-ids",
            provenance_host="cn-sensor-01",
            secret=self.secret_ids,
        )
        obs2 = self._make_signed_obs(
            observation_id="obs-waf-1",
            sensor_id="nginx-waf-01",
            collector_id="col-waf",
            provenance_host="cn-server",
            timestamp=self.fresh_ts_2,
            signature="DIR_FUZZ",
            telemetry={"http_method": "GET", "path": "/.env", "response_status": 404},
            secret=self.secret_waf,
        )

        res = self.engine.evaluate([obs1, obs2], validation_context=self.ctx, reference_time=self.now)
        self.assertEqual(res.overall_reliability, ReliabilityTier.HIGH)
        self.assertEqual(res.authenticity_status, CheckStatus.PASS)
        self.assertEqual(res.integrity_status, CheckStatus.PASS)
        self.assertEqual(res.freshness_status, CheckStatus.PASS)
        self.assertEqual(res.provenance_status, CheckStatus.PASS)
        self.assertEqual(res.corroboration_status, CheckStatus.PASS)
        self.assertFalse(res.contradiction_detected)
        self.assertEqual(res.independent_sensor_count, 2)
        self.assertEqual(res.independent_trust_domains, ["network_ids", "web_waf"])
        self.assertIn(ReasonCode.CORROBORATION_INDEPENDENT_MULTI_SENSOR.value, res.reason_codes)

    # 2. Single verified sensor -> MODERATE (not HIGH)
    def test_02_single_verified_sensor_is_moderate(self) -> None:
        obs1 = self._make_signed_obs(
            observation_id="obs-single-1",
            sensor_id="suricata-edge-01",
            secret=self.secret_ids,
        )
        res = self.engine.evaluate([obs1], validation_context=self.ctx, reference_time=self.now)
        self.assertEqual(res.overall_reliability, ReliabilityTier.MODERATE)
        self.assertEqual(res.independent_sensor_count, 1)
        self.assertEqual(res.corroboration_status, CheckStatus.WARN)
        self.assertIn(ReasonCode.CORROBORATION_SINGLE_SENSOR_ONLY.value, res.reason_codes)

    # 3. Same trust domain across two sensors does NOT count as independent corroboration
    def test_03_same_trust_domain_not_independent(self) -> None:
        obs1 = self._make_signed_obs(
            observation_id="obs-edge-1",
            sensor_id="suricata-edge-01",
            collector_id="col-ids",
            provenance_host="cn-sensor-01",
            secret=self.secret_ids,
        )
        obs2 = self._make_signed_obs(
            observation_id="obs-edge-2",
            sensor_id="suricata-edge-02",
            collector_id="col-2",
            provenance_host="cn-sensor-02",
            timestamp=self.fresh_ts_2,
            secret=self.secret_ids,
        )
        res = self.engine.evaluate([obs1, obs2], validation_context=self.ctx, reference_time=self.now)
        self.assertEqual(res.overall_reliability, ReliabilityTier.MODERATE)
        self.assertEqual(res.independent_sensor_count, 1)
        self.assertIn(ReasonCode.CORROBORATION_SAME_TRUST_DOMAIN.value, res.reason_codes)

    # 4. Shared collector_id collapses apparent independence
    def test_04_shared_collector_collapses_independence(self) -> None:
        obs1 = self._make_signed_obs(
            observation_id="obs-col-1",
            sensor_id="suricata-edge-01",
            collector_id="shared-forwarder",
            provenance_host="cn-sensor-01",
            secret=self.secret_ids,
        )
        obs2 = self._make_signed_obs(
            observation_id="obs-col-2",
            sensor_id="nginx-waf-01",
            collector_id="shared-forwarder",
            provenance_host="cn-server",
            timestamp=self.fresh_ts_2,
            secret=self.secret_waf,
        )
        registered = {
            sensor_id: replace(record, expected_collector_id="shared-forwarder")
            for sensor_id, record in self.ctx.trusted_sensors.items()
        }
        context = replace(self.ctx, trusted_sensors=registered)
        res = self.engine.evaluate([obs1, obs2], validation_context=context, reference_time=self.now)
        self.assertEqual(res.overall_reliability, ReliabilityTier.MODERATE)
        self.assertEqual(res.independent_sensor_count, 1)
        self.assertIn(ReasonCode.CORROBORATION_SHARED_COLLECTOR.value, res.reason_codes)

    # 5. Reported confidence (0.99) never upgrades unreliable/unverified evidence
    def test_05_reported_confidence_never_inflates_reliability(self) -> None:
        unverified_obs = self._make_signed_obs(
            observation_id="obs-conf-99",
            sensor_id="rogue-sensor",
            reported_confidence=0.99,
            include_hmac=False,
        )
        res_with_ctx = self.engine.evaluate([unverified_obs], validation_context=self.ctx, reference_time=self.now)
        self.assertEqual(res_with_ctx.overall_reliability, ReliabilityTier.UNRELIABLE)
        self.assertTrue(res_with_ctx.reported_confidence_ignored)
        self.assertIn(ReasonCode.REPORTED_CONFIDENCE_DISCOUNTED.value, res_with_ctx.reason_codes)

        res_no_ctx = self.engine.evaluate([unverified_obs], validation_context=None, reference_time=self.now)
        self.assertEqual(res_no_ctx.overall_reliability, ReliabilityTier.LOW)
        self.assertTrue(res_no_ctx.reported_confidence_ignored)

    # 6. Self-reported authenticity and independence claims rejected without trusted context
    def test_06_self_reported_authenticity_and_independence_rejected(self) -> None:
        obs1 = {
            "observation_id": "obs-self-1",
            "sensor_id": "sensor-alpha",
            "source_ip": "198.51.100.77",
            "signature": "PORT_SCAN",
            "verdict": "MALICIOUS",
            "timestamp": self.fresh_ts,
            "claimed_authentic": True,
            "claimed_independent": True,
        }
        obs2 = {
            "observation_id": "obs-self-2",
            "sensor_id": "sensor-beta",
            "source_ip": "198.51.100.77",
            "signature": "PORT_SCAN",
            "verdict": "MALICIOUS",
            "timestamp": self.fresh_ts_2,
            "self_reported_authentic": True,
            "self_reported_independent": True,
        }
        res = self.engine.evaluate([obs1, obs2], validation_context=None, reference_time=self.now)
        self.assertEqual(res.overall_reliability, ReliabilityTier.LOW)
        self.assertEqual(res.authenticity_status, CheckStatus.UNVERIFIED)
        self.assertEqual(res.independent_sensor_count, 0)
        self.assertGreaterEqual(len(res.self_reported_claims_rejected), 4)
        self.assertIn(ReasonCode.AUTH_NO_VALIDATION_CONTEXT.value, res.reason_codes)
        self.assertIn(ReasonCode.AUTH_SELF_REPORTED_IGNORED.value, res.reason_codes)
        self.assertIn(ReasonCode.CORROBORATION_SELF_REPORTED_UNTRUSTED.value, res.reason_codes)

    # 7. Tampered payload digest fails integrity -> UNRELIABLE
    def test_07_tampered_payload_digest_fails(self) -> None:
        obs = self._make_signed_obs(
            observation_id="obs-tamper-1",
            sensor_id="suricata-edge-01",
            secret=self.secret_ids,
        )
        obs["source_ip"] = "203.0.113.99"  # Mutated after digest and HMAC generation
        res = self.engine.evaluate([obs], validation_context=self.ctx, reference_time=self.now)
        self.assertEqual(res.overall_reliability, ReliabilityTier.UNRELIABLE)
        self.assertEqual(res.integrity_status, CheckStatus.FAIL)
        self.assertIn(ReasonCode.INTEGRITY_HASH_MISMATCH.value, res.reason_codes)

    # 8. Invalid HMAC signature fails authenticity -> UNRELIABLE
    def test_08_invalid_hmac_signature_fails(self) -> None:
        obs = self._make_signed_obs(
            observation_id="obs-bad-hmac",
            sensor_id="suricata-edge-01",
            secret="wrong_attacker_secret",
        )
        res = self.engine.evaluate([obs], validation_context=self.ctx, reference_time=self.now)
        self.assertEqual(res.overall_reliability, ReliabilityTier.UNRELIABLE)
        self.assertEqual(res.authenticity_status, CheckStatus.FAIL)
        self.assertIn(ReasonCode.AUTH_SIGNATURE_INVALID.value, res.reason_codes)

    # 9. Missing HMAC signature when secret configured -> UNRELIABLE
    def test_09_missing_hmac_signature_rejected(self) -> None:
        obs = self._make_signed_obs(
            observation_id="obs-no-hmac",
            sensor_id="suricata-edge-01",
            secret=self.secret_ids,
            include_hmac=False,
        )
        res = self.engine.evaluate([obs], validation_context=self.ctx, reference_time=self.now)
        self.assertEqual(res.overall_reliability, ReliabilityTier.UNRELIABLE)
        self.assertEqual(res.authenticity_status, CheckStatus.FAIL)
        self.assertIn(ReasonCode.AUTH_SIGNATURE_MISSING.value, res.reason_codes)

    # 10. Disabled sensor in registry is rejected -> UNRELIABLE
    def test_10_disabled_sensor_rejected(self) -> None:
        obs = self._make_signed_obs(
            observation_id="obs-disabled",
            sensor_id="disabled-sensor-01",
            secret="synthetic_disabled_secret",
        )
        res = self.engine.evaluate([obs], validation_context=self.ctx, reference_time=self.now)
        self.assertEqual(res.overall_reliability, ReliabilityTier.UNRELIABLE)
        self.assertEqual(res.authenticity_status, CheckStatus.FAIL)
        self.assertIn(ReasonCode.AUTH_DISABLED_SENSOR.value, res.reason_codes)

    # 11. Duplicate event_id filtered from corroboration
    def test_11_duplicate_event_id_deduplicated(self) -> None:
        obs1 = self._make_signed_obs(
            observation_id="dup-evt-1",
            sensor_id="suricata-edge-01",
            secret=self.secret_ids,
        )
        obs2 = self._make_signed_obs(
            observation_id="dup-evt-1",
            sensor_id="suricata-edge-01",
            secret=self.secret_ids,
        )
        res = self.engine.evaluate([obs1, obs2], validation_context=self.ctx, reference_time=self.now)
        self.assertEqual(res.total_observations_received, 2)
        self.assertEqual(res.valid_unique_observations, 1)
        self.assertEqual(res.duplicate_count, 1)
        self.assertEqual(res.duplicate_details[0].duplicate_type, "EVENT_ID")
        self.assertIn(ReasonCode.DUPLICATE_EVENT_ID.value, res.reason_codes)

    # 12. Duplicate content fingerprint with different event_id detected
    def test_12_duplicate_content_fingerprint_detected(self) -> None:
        obs1 = self._make_signed_obs(
            observation_id="evt-replay-1",
            sensor_id="suricata-edge-01",
            secret=self.secret_ids,
        )
        obs2 = self._make_signed_obs(
            observation_id="evt-replay-2",
            sensor_id="suricata-edge-01",
            secret=self.secret_ids,
        )
        res = self.engine.evaluate([obs1, obs2], validation_context=self.ctx, reference_time=self.now)
        self.assertEqual(res.valid_unique_observations, 1)
        self.assertEqual(res.duplicate_count, 1)
        self.assertEqual(res.duplicate_details[0].duplicate_type, "CONTENT_FINGERPRINT")
        self.assertIn(ReasonCode.DUPLICATE_CONTENT_FINGERPRINT.value, res.reason_codes)

    # 13. Contradictory verdicts across sensors -> UNRELIABLE
    def test_13_conflicting_verdicts_contradiction(self) -> None:
        obs1 = self._make_signed_obs(
            observation_id="obs-mal-1",
            sensor_id="suricata-edge-01",
            provenance_host="cn-sensor-01",
            verdict="MALICIOUS",
            secret=self.secret_ids,
        )
        obs2 = self._make_signed_obs(
            observation_id="obs-ben-1",
            sensor_id="nginx-waf-01",
            provenance_host="cn-server",
            verdict="BENIGN",
            timestamp=self.fresh_ts_2,
            secret=self.secret_waf,
        )
        res = self.engine.evaluate([obs1, obs2], validation_context=self.ctx, reference_time=self.now)
        self.assertTrue(res.contradiction_detected)
        self.assertEqual(res.overall_reliability, ReliabilityTier.UNRELIABLE)
        self.assertIn(ReasonCode.CONTRADICTION_CONFLICTING_VERDICTS.value, res.reason_codes)

    # 14. Conflicting target/source IPs across observations -> UNRELIABLE
    def test_14_conflicting_source_ips_contradiction(self) -> None:
        obs1 = self._make_signed_obs(
            observation_id="obs-ip-1",
            sensor_id="suricata-edge-01",
            source_ip="198.51.100.10",
            secret=self.secret_ids,
        )
        obs2 = self._make_signed_obs(
            observation_id="obs-ip-2",
            sensor_id="nginx-waf-01",
            provenance_host="cn-server",
            source_ip="198.51.100.20",
            timestamp=self.fresh_ts_2,
            secret=self.secret_waf,
        )
        res = self.engine.evaluate([obs1, obs2], validation_context=self.ctx, reference_time=self.now)
        self.assertTrue(res.contradiction_detected)
        self.assertEqual(res.overall_reliability, ReliabilityTier.UNRELIABLE)
        self.assertIn(ReasonCode.CONTRADICTION_TARGET_IP_MISMATCH.value, res.reason_codes)

    # 15. Internal telemetry semantic contradiction (HTTP_404 with status 200) -> UNRELIABLE
    def test_15_internal_telemetry_semantic_contradiction(self) -> None:
        obs = self._make_signed_obs(
            observation_id="obs-sem-1",
            sensor_id="nginx-waf-01",
            provenance_host="cn-server",
            signature="HTTP_404",
            telemetry={"http_method": "GET", "path": "/index.html", "response_status": 200},
            secret=self.secret_waf,
        )
        res = self.engine.evaluate([obs], validation_context=self.ctx, reference_time=self.now)
        self.assertTrue(res.contradiction_detected)
        self.assertEqual(res.overall_reliability, ReliabilityTier.UNRELIABLE)
        self.assertIn(ReasonCode.CONTRADICTION_TELEMETRY_SEMANTICS.value, res.reason_codes)

    # 16. Provenance host mismatch against trusted sensor record -> UNRELIABLE
    def test_16_provenance_host_mismatch_detected(self) -> None:
        obs = self._make_signed_obs(
            observation_id="obs-prov-bad",
            sensor_id="suricata-edge-01",
            provenance_host="rogue-workstation",  # Registered expected_host is cn-sensor-01
            secret=self.secret_ids,
        )
        res = self.engine.evaluate([obs], validation_context=self.ctx, reference_time=self.now)
        self.assertTrue(res.contradiction_detected)
        self.assertEqual(res.provenance_status, CheckStatus.FAIL)
        self.assertEqual(res.overall_reliability, ReliabilityTier.UNRELIABLE)
        self.assertIn(ReasonCode.PROVENANCE_MISMATCH.value, res.reason_codes)

    # 17. Stale (warning window) vs hard-expired vs future-skewed timestamps
    def test_17_freshness_stale_expired_and_future_skew(self) -> None:
        stale_obs = self._make_signed_obs(
            observation_id="obs-stale",
            sensor_id="suricata-edge-01",
            timestamp=self.stale_warn_ts,
            secret=self.secret_ids,
        )
        res_stale = self.engine.evaluate([stale_obs], validation_context=self.ctx, reference_time=self.now)
        self.assertEqual(res_stale.freshness_status, CheckStatus.WARN)
        self.assertEqual(res_stale.overall_reliability, ReliabilityTier.LOW)
        self.assertIn(ReasonCode.FRESHNESS_STALE.value, res_stale.reason_codes)

        expired_obs = self._make_signed_obs(
            observation_id="obs-expired",
            sensor_id="suricata-edge-01",
            timestamp=self.expired_ts,
            secret=self.secret_ids,
        )
        res_exp = self.engine.evaluate([expired_obs], validation_context=self.ctx, reference_time=self.now)
        self.assertEqual(res_exp.freshness_status, CheckStatus.FAIL)
        self.assertEqual(res_exp.overall_reliability, ReliabilityTier.UNRELIABLE)
        self.assertIn(ReasonCode.FRESHNESS_EXPIRED.value, res_exp.reason_codes)

        future_obs = self._make_signed_obs(
            observation_id="obs-future",
            sensor_id="suricata-edge-01",
            timestamp=self.future_ts,
            secret=self.secret_ids,
        )
        res_fut = self.engine.evaluate([future_obs], validation_context=self.ctx, reference_time=self.now)
        self.assertEqual(res_fut.freshness_status, CheckStatus.FAIL)
        self.assertEqual(res_fut.overall_reliability, ReliabilityTier.UNRELIABLE)
        self.assertIn(ReasonCode.FRESHNESS_FUTURE_SKEW.value, res_fut.reason_codes)

    # 18. Empty, None, and malformed inputs handled conservatively without crashing
    def test_18_empty_missing_and_malformed_inputs(self) -> None:
        res_none = evaluate_evidence_reliability(None, validation_context=self.ctx, reference_time=self.now)
        self.assertEqual(res_none.overall_reliability, ReliabilityTier.UNRELIABLE)
        self.assertIn(ReasonCode.EMPTY_EVIDENCE_BUNDLE.value, res_none.reason_codes)

        res_empty = evaluate_evidence_reliability([], validation_context=self.ctx, reference_time=self.now)
        self.assertEqual(res_empty.overall_reliability, ReliabilityTier.UNRELIABLE)

        res_malformed = evaluate_evidence_reliability(
            ["not-a-dict", {"observation_id": "bad-ip", "source_ip": "999.999.1.1", "timestamp": "naive-ts"}],  # type: ignore[list-item]
            validation_context=self.ctx,
            reference_time=self.now,
        )
        self.assertEqual(res_malformed.overall_reliability, ReliabilityTier.UNRELIABLE)
        self.assertIn(ReasonCode.MALFORMED_INPUT.value, res_malformed.reason_codes)
        self.assertIn(ReasonCode.INVALID_IP_ADDRESS.value, res_malformed.reason_codes)
        self.assertIn(ReasonCode.INVALID_TIMESTAMP.value, res_malformed.reason_codes)

    # 19. Determinism & serialization check (EvidenceObservation dataclass + to_dict)
    def test_19_deterministic_reproducibility_and_serialization(self) -> None:
        obs_dict1 = self._make_signed_obs(
            observation_id="obs-det-1",
            sensor_id="suricata-edge-01",
            provenance_host="cn-sensor-01",
            secret=self.secret_ids,
        )
        obs_obj2 = EvidenceObservation.from_mapping(
            self._make_signed_obs(
                observation_id="obs-det-2",
                sensor_id="auditd-host-01",
                collector_id="col-host",
                provenance_host="cn-server",
                timestamp=self.fresh_ts_2,
                secret=self.secret_host,
            )
        )
        r1 = self.engine.evaluate([obs_dict1, obs_obj2], validation_context=self.ctx, reference_time=self.now)
        r2 = self.engine.evaluate([obs_dict1, obs_obj2], validation_context=self.ctx, reference_time=self.now)
        self.assertEqual(r1.to_dict(), r2.to_dict())
        self.assertEqual(r1.overall_reliability, ReliabilityTier.HIGH)


    def test_20_registry_membership_and_optional_hmac_do_not_authenticate(self) -> None:
        record = self.ctx.trusted_sensors["suricata-edge-01"]
        for secret in (None, self.secret_ids):
            with self.subTest(has_secret=secret is not None):
                context = replace(self.ctx, trusted_sensors={record.sensor_id: replace(record, shared_secret=secret)},
                                  require_hmac_when_secret_configured=False)
                result = self.engine.evaluate(self._make_signed_obs(), context, self.now)
                self.assertEqual(result.authenticity_status, CheckStatus.UNVERIFIED)
                self.assertEqual(result.overall_reliability, ReliabilityTier.LOW)
        signed = self._make_signed_obs(secret=self.secret_ids)
        signed["hmac_signature"] = "0" * 64
        result = self.engine.evaluate(signed, context, self.now)
        self.assertEqual(result.authenticity_status, CheckStatus.FAIL)

    def test_21_signed_collector_claim_cannot_override_registry(self) -> None:
        obs = self._make_signed_obs(collector_id="invented", secret=self.secret_ids)
        result = self.engine.evaluate(obs, self.ctx, self.now)
        self.assertEqual(result.authenticity_status, CheckStatus.PASS)
        self.assertEqual(result.provenance_status, CheckStatus.FAIL)
        self.assertEqual(result.independent_sensor_count, 0)
        self.assertEqual(result.overall_reliability, ReliabilityTier.UNRELIABLE)

    def test_22_missing_observed_or_registered_provenance_caps_tier(self) -> None:
        anchor = self._make_signed_obs(secret=self.secret_ids)
        for host, register_collector in (("", True), ("cn-server", False)):
            with self.subTest(host=host, register_collector=register_collector):
                second = self._make_signed_obs(observation_id="other", sensor_id="nginx-waf-01",
                                               provenance_host=host, secret=self.secret_waf)
                records = dict(self.ctx.trusted_sensors)
                if not register_collector:
                    records["nginx-waf-01"] = replace(records["nginx-waf-01"], expected_collector_id=None)
                result = self.engine.evaluate([anchor, second], replace(self.ctx, trusted_sensors=records), self.now)
                self.assertEqual(result.provenance_status, CheckStatus.WARN)
                self.assertEqual(result.overall_reliability, ReliabilityTier.MODERATE)

    def test_23_malformed_values_return_serializable_failure(self) -> None:
        circular = {}
        circular["self"] = circular
        for field, value in (
            ("sensor_id", []), ("signature", 5), ("provenance_host", {}),
            ("payload_sha256", "?" * 64), ("hmac_signature", "g" * 64),
            ("timestamp", True), ("timestamp", float("inf")), ("timestamp", "0001-01-01T00:00:00+01:00"),
            ("reported_confidence", float("nan")), ("telemetry", []),
            ("telemetry", {"nested": [float("inf")]}), ("telemetry", {"opaque": object()}),
            ("telemetry", {"mixed": {1: "x", "2": "y"}}), ("telemetry", circular),
        ):
            with self.subTest(field=field, kind=type(value)):
                obs = self._make_signed_obs(secret=self.secret_ids)
                obs[field] = value
                result = self.engine.evaluate(obs, self.ctx, self.now)
                self.assertEqual(result.overall_reliability, ReliabilityTier.UNRELIABLE)
                self.assertTrue(result.malformed_fields)
                json.dumps(result.to_dict(), allow_nan=False)
        result = self.engine.evaluate(EvidenceObservation(observation_id=[]), self.ctx, self.now)
        self.assertEqual(result.overall_reliability, ReliabilityTier.UNRELIABLE)

    def test_24_timestamp_representations_share_replay_fingerprint(self) -> None:
        epoch = (self.now - timedelta(seconds=20)).timestamp()
        observations = [
            self._make_signed_obs(observation_id=f"representation-{idx}", timestamp=stamp, secret=self.secret_ids)
            for idx, stamp in enumerate((int(epoch), epoch, self.fresh_ts, "2026-12-04T16:59:40+02:00"))
        ]
        result = self.engine.evaluate(observations, self.ctx, self.now)
        self.assertEqual(result.overall_reliability, ReliabilityTier.MODERATE)
        self.assertEqual(result.duplicate_count, 3)
        self.assertEqual(result.valid_unique_observations, 1)

    def test_25_reused_event_id_with_different_content_is_a_conflict(self) -> None:
        first = self._make_signed_obs(secret=self.secret_ids)
        second = self._make_signed_obs(secret=self.secret_ids, telemetry={"distinct_ports": 26, "syn_ratio": 0.92})
        for bundle in ([first, second], [second, first]):
            result = self.engine.evaluate(bundle, self.ctx, self.now)
            self.assertEqual(result.duplicate_count, 0)
            self.assertEqual(result.overall_reliability, ReliabilityTier.UNRELIABLE)
            self.assertIn(ReasonCode.CONTRADICTION_EVENT_ID_REUSE.value, result.reason_codes)

    def test_26_duplicate_with_invalid_signature_fails_in_either_order(self) -> None:
        valid = self._make_signed_obs(secret=self.secret_ids)
        invalid = dict(valid, hmac_signature="0" * 64)
        for bundle in ([valid, invalid], [invalid, valid]):
            result = self.engine.evaluate(bundle, self.ctx, self.now)
            self.assertEqual(result.duplicate_count, 1)
            self.assertEqual(result.authenticity_status, CheckStatus.FAIL)
            self.assertEqual(result.overall_reliability, ReliabilityTier.UNRELIABLE)

    def test_27_optional_digests_cap_corroborated_evidence_at_moderate(self) -> None:
        bundle = [
            self._make_signed_obs(secret=self.secret_ids, include_digest=False),
            self._make_signed_obs(observation_id="waf-2", sensor_id="nginx-waf-01",
                                  provenance_host="cn-server", secret=self.secret_waf, include_digest=False),
        ]
        result = self.engine.evaluate(bundle, self.ctx, self.now)
        self.assertEqual(result.overall_reliability, ReliabilityTier.MODERATE)
        self.assertEqual(result.independent_sensor_count, 2)
        self.assertEqual(result.integrity_status, CheckStatus.WARN)
        required = self.engine.evaluate(bundle, replace(self.ctx, require_integrity_digest=True), self.now)
        self.assertEqual(required.overall_reliability, ReliabilityTier.UNRELIABLE)

    def test_28_domain_collector_overlap_is_order_independent(self) -> None:
        records = dict(self.ctx.trusted_sensors)
        records["suricata-edge-02"] = replace(records["suricata-edge-02"], expected_collector_id="col-waf")
        context = replace(self.ctx, trusted_sensors=records)
        observations = [
            self._make_signed_obs(secret=self.secret_ids),
            self._make_signed_obs(observation_id="edge-2", sensor_id="suricata-edge-02",
                                  collector_id="col-waf", provenance_host="cn-sensor-02", secret=self.secret_ids),
            self._make_signed_obs(observation_id="waf-3", sensor_id="nginx-waf-01",
                                  provenance_host="cn-server", secret=self.secret_waf),
        ]
        for order in permutations(observations):
            result = self.engine.evaluate(order, context, self.now)
            self.assertEqual(result.independent_sensor_count, 1)
            self.assertEqual(result.independent_trust_domains, ["network_ids"])
            self.assertEqual(result.overall_reliability, ReliabilityTier.MODERATE)

    def test_29_invalid_context_fails_closed(self) -> None:
        obs = self._make_signed_obs(secret=self.secret_ids)
        rec = self.ctx.trusted_sensors["suricata-edge-01"]
        for overrides in (
            {"max_age_seconds": 100, "hard_expiry_seconds": 99},
            {"max_future_skew_seconds": -1},
            {"hard_expiry_seconds": float("inf")},
            {"min_independent_sensors": 1},
            {"max_age_seconds": True},
            {"require_integrity_digest": "false"},
            {"trusted_sensors": {"mismatch": rec}},
            {"trusted_sensors": {rec.sensor_id: replace(rec, trust_domain=" ")}},
            {"trusted_sensors": {rec.sensor_id: replace(rec, shared_secret=123)}},
        ):
            with self.subTest(fields=tuple(overrides)):
                result = self.engine.evaluate(obs, replace(self.ctx, **overrides), self.now)
                self.assertEqual(result.overall_reliability, ReliabilityTier.UNRELIABLE)
                self.assertIn(ReasonCode.INVALID_VALIDATION_CONTEXT.value, result.reason_codes)


if __name__ == "__main__":
    unittest.main()
