import csv
from datetime import datetime, timedelta, timezone
import itertools
import json
from pathlib import Path
import tempfile
import unittest

from research_engine import evaluate_research_pipeline
from research_engine.analyst_investigation import (
    AssetHistory, InvestigationContext, ReviewedDisposition, investigate, snapshot_digest,
)
from research_engine.ardb import build_case, generate_scenarios
from research_engine.cicids2017 import stream_flows
from research_engine.offline_evaluation import describe_upload


NOW = datetime(2026, 12, 5, 12, tzinfo=timezone.utc)
SOURCE = "192.0.2.12"
HEADER = ("Flow ID", "Source IP", "Destination IP", "Source Port", "Destination Port", "Protocol", "Timestamp",
          "Flow Duration", "Total Fwd Packets", "Total Backward Packets", "Total Length of Fwd Packets",
          "Total Length of Bwd Packets", "Label")
FLOW = ("flow", SOURCE, "198.51.100.7", 12345, 443, 6, "07/07/2017 12:05:09", 2000, 17, 4, 500, 220, "BENIGN")


class AdapterTests(unittest.TestCase):
    def read(self, rows, header=HEADER, **kwargs):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "flows.csv"
            with path.open("w", encoding="utf-8", newline="") as stream:
                writer = csv.writer(stream)
                writer.writerow(header)
                writer.writerows(rows)
            return list(stream_flows(path, **kwargs))

    def test_schema_requires_attribution_columns(self):
        with self.assertRaises(ValueError):
            self.read([FLOW[1:]], HEADER[1:])

    def test_label_exclusion_and_deterministic_identity(self):
        left = self.read([FLOW])[0]
        right = self.read([FLOW[:-1] + ("Attack",)])[0]
        self.assertEqual(left.event, right.event)
        self.assertNotEqual(left.ground_truth, right.ground_truth)
        self.assertNotIn("label", left.event)
        self.assertNotIn("timestamp", left.event)
        unlabeled = self.read([FLOW[:-1] + ("",)])[0]
        self.assertEqual(left.event, unlabeled.event)
        self.assertIsNone(unlabeled.ground_truth)

    def test_source_time_units_and_provenance(self):
        event = self.read([FLOW])[0].event
        self.assertEqual(event["source_provenance"], "PUBLIC_DATASET")
        self.assertEqual(event["telemetry"]["flow_duration_ms"], 2)
        self.assertEqual(event["telemetry"]["packet_count"], 21)
        self.assertIsNone(event["source_time_zone"])
        self.assertEqual(event["source_wall_time"], "2017-07-07T12:05:09")

    def test_malformed_and_nonfinite_rows(self):
        records = self.read([FLOW[:3], FLOW[:7] + ("Infinity",) + FLOW[8:], FLOW[:1] + ("invalid",) + FLOW[2:]])
        self.assertTrue(all(item.rejection == "MALFORMED_OR_UNSUPPORTED_ROW" for item in records))

    def test_integral_decimal_byte_totals_preserve_value(self):
        decimal = FLOW[:10] + ("500.0", "220.000", "BENIGN")
        fractional = FLOW[:10] + ("500.1", "220.000", "BENIGN")
        accepted, rejected = self.read([decimal, fractional])
        self.assertEqual(accepted.event["telemetry"]["byte_count"], 720)
        self.assertEqual(rejected.rejection, "MALFORMED_OR_UNSUPPORTED_ROW")

    def test_duplicate_window_bound_and_row_limit(self):
        other = ("another",) + FLOW[1:]
        rows = [FLOW, FLOW[:-1] + ("Attack",), other, FLOW]
        self.assertEqual(len(self.read(rows, limit=2)), 2)
        results = self.read(rows, duplicate_window=1)
        self.assertEqual(results[1].rejection, "DUPLICATE_IN_WINDOW")
        self.assertIsNone(results[3].rejection)
        with self.assertRaises(ValueError):
            self.read(rows, duplicate_window=65_537)

    def test_oversized_record_is_rejected_without_consuming_next_record(self):
        rows = self.read([("a" * (2**20),) + FLOW[1:], FLOW])
        self.assertEqual(rows[0].rejection, "OVERSIZED_PHYSICAL_ROW")
        self.assertIsNotNone(rows[1].event)


class BenchmarkTests(unittest.TestCase):
    def test_holdout_scenario_ids_addresses_and_clocks_are_disjoint(self):
        partitions = [list(itertools.islice(generate_scenarios(name), 21)) for name in ("development", "holdout")]
        for key in ("scenario_id", "source_ip", "timestamp"):
            def values(groups):
                return {row[key] if key == "scenario_id" else row["event"][key] for rows, _ in groups for row in rows}
            self.assertFalse(values(partitions[0]) & values(partitions[1]))

    def test_all_scenario_types_construct_and_keep_ground_truth_out(self):
        scenarios = list(itertools.islice(generate_scenarios("development"), 21))
        self.assertEqual(len({truth["synthetic_scenario"] for _, truth in scenarios}), 21)
        for rows, truth in scenarios:
            with self.subTest(scenario=truth["synthetic_scenario"]):
                request, context, now = build_case(rows)
                self.assertEqual(context.provenance.source, "SYNTHETIC")
                self.assertNotIn("synthetic_scenario", json.dumps(request.observations))
                result = evaluate_research_pipeline(request, context, reference_time=now)
                self.assertFalse(result.live_enforcement_permitted)
                self.assertFalse(result.action_executed)

    def test_presentation_reproducible_and_simulation_outcomes(self):
        groups = list(generate_scenarios("presentation"))
        self.assertEqual(groups, list(generate_scenarios("presentation")))
        decisions = []
        for rows, _ in groups:
            request, context, now = build_case(rows)
            result = evaluate_research_pipeline(request, context, reference_time=now)
            decisions.append((result.dry_run_authorization.status, result.verification.status))
        self.assertEqual(decisions, [("AUTHORIZED_IN_DRY_RUN", "VERIFIED_SAFE_SUCCESS"), ("DENIED", "PENDING"),
                                     ("AUTHORIZED_IN_DRY_RUN", "VERIFIED_HARMFUL")])

    def test_upload_is_metadata_only(self):
        self.assertEqual(describe_upload("flow.csv", 100)["status"], "HEADER_VALIDATION_REQUIRED")
        self.assertFalse(describe_upload("flow.jsonl", 100)["live_enforcement_permitted"])
        self.assertEqual(describe_upload("flow.exe", 100)["reason"], "UNSUPPORTED_FORMAT")
        self.assertEqual(describe_upload("flow.json", True)["reason"], "INVALID_FILE_SIZE")


class InvestigationTests(unittest.TestCase):
    def test_future_events_do_not_contribute_to_address_history(self):
        future = {**self.prior, "timestamp": (NOW + timedelta(days=1)).isoformat()}
        report = self.report(rows=[self.focus, future])
        self.assertEqual(report["I2_history"]["event_frequency"], 1)

    def setUp(self):
        self.focus = {"event_id": "focus", "timestamp": NOW.isoformat(), "source_ip": SOURCE,
                      "signature": "SCAN", "incident_id": 7, "detection_reason": "Synthetic rule exceeded"}
        self.prior = {**self.focus, "event_id": "prior", "signature": "RATE",
                      "timestamp": (NOW - timedelta(hours=1)).isoformat()}
        self.incident = {"incident_id": 7, "source_ip": SOURCE, "classification": "FALSE_POSITIVE"}

    def report(self, rows=None, incident=None, context=None):
        return investigate("focus", [self.focus, self.prior] if rows is None else rows,
                           [self.incident if incident is None else incident], reference_time=NOW, context=context)

    def test_history_order_duplicate_exclusion_and_claim_status(self):
        report = self.report(rows=[self.focus, self.prior, self.prior])
        self.assertEqual(report["I2_history"]["event_frequency"], 2)
        self.assertEqual(report["I2_history"]["related_incidents"], ["7"])
        self.assertEqual(report["I2_history"]["reviewed_outcomes"], {"UNRESOLVED": 1})
        self.assertEqual(report["I4_timeline"]["duplicate_events_excluded"], 1)
        self.assertEqual([event["event_id"] for event in report["I4_timeline"]["events"]], ["prior", "focus"])

    def test_conflicting_event_id_does_not_inflate_history(self):
        report = self.report(rows=[self.focus, self.prior, {**self.prior, "signature": "OTHER"}])
        self.assertEqual(report["I2_history"]["event_frequency"], 1)
        self.assertEqual(report["I4_timeline"]["conflicting_event_ids"], ("prior",))

    def test_only_separately_bound_dispositions_are_reviewed(self):
        review = ReviewedDisposition(snapshot_digest(self.incident), "fixture-reviewer", NOW, "Reviewed", "review-1")
        context = InvestigationContext(reviewed=(review,))
        self.assertEqual(self.report(context=context)["I2_history"]["reviewed_outcomes"], {"FALSE_POSITIVE": 1})
        altered = {**self.incident, "classification": "CONFIRMED_MALICIOUS"}
        self.assertEqual(self.report(incident=altered, context=context)["I2_history"]["reviewed_outcomes"], {"UNRESOLVED": 1})
        self.assertEqual(self.report(context=context)["I6_feedback"][0]["reviews"][0]["correction_of"], "review-1")

    def test_ip_reassignment_and_external_intelligence_uncertainty(self):
        assets = (AssetHistory(SOURCE, "fixture-old", NOW - timedelta(days=2), NOW - timedelta(days=1)),
                  AssetHistory(SOURCE, "fixture-new", NOW - timedelta(days=1), NOW + timedelta(days=1)))
        report = self.report(context=InvestigationContext(assets=assets, internal_networks=("192.0.2.0/24",)))
        self.assertEqual(report["I3_reputation"]["identity_status"], "CHANGED_OVER_HISTORY")
        self.assertEqual(report["I3_reputation"]["asset_at_event"]["value"], "fixture-new")
        self.assertEqual(report["I3_reputation"]["external_reputation"]["status"], "UNKNOWN")

    def test_report_references_missing_context_without_enforcement(self):
        report = self.report()
        self.assertEqual(report["I1_explanation"]["detection_reason"]["evidence_refs"], ["focus"])
        self.assertIn("RESEARCH_ASSESSMENT", report["I5_report"]["missing_information"])
        self.assertFalse(report["live_enforcement_permitted"])

    def test_pipeline_provenance_requires_matching_evidence_snapshot(self):
        rows, _ = next(generate_scenarios("presentation"))
        request, context, now = build_case(rows)
        result = evaluate_research_pipeline(request, context, reference_time=now)
        observations = tuple(request.observations)
        focus = observations[0]["event_id"]
        bound = InvestigationContext(research=result, research_observations=observations)
        matching = investigate(focus, observations, [], reference_time=now, context=bound)
        changed = ({**observations[0], "signature": "UNRELATED"}, *observations[1:])
        unrelated = investigate(focus, changed, [], reference_time=now, context=bound)
        self.assertEqual(matching["I1_explanation"]["bound_bundle_provenance"]["value"], "SYNTHETIC")
        self.assertEqual(unrelated["I1_explanation"]["bound_bundle_provenance"]["status"], "UNKNOWN")

    def test_malformed_scope_and_oversized_snapshot_fail_closed(self):
        self.assertEqual(self.report(context=InvestigationContext(internal_networks=("invalid",)))["status"], "UNKNOWN")
        self.assertEqual(self.report(rows=[self.focus] * 4097)["reason"], "INVALID_OR_OVERSIZED_SNAPSHOT")
