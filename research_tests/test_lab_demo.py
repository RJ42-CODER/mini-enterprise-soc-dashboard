import json
from io import StringIO
import unittest
from contextlib import redirect_stdout
from types import SimpleNamespace
from unittest.mock import MagicMock, call, patch

from research_engine import lab_demo
from research_engine.research_pipeline import pipeline_evidence_digest


class TestLabDemo(unittest.TestCase):
    def review(self):
        event = {"event_id": "EVT-HP-AB12CD34", "signature": "COMMAND_INJECTION",
                 "source_ip": "192.0.2.80", "authenticated_ingestion_receipt": True,
                 "ingested_at": "2026-12-07T08:00:04Z", "private_note": "fixture-private-note"}
        return {
            "event": event, "assessment_scope": {"kind": "SINGLE_EVENT", "id": event["event_id"], "observation_count": 1},
            "journey": {"provenance": "OPERATIONAL_RECORD", "evidence": [event],
                        "governed_review": {"state": "DENIED", "dispatch_ready": False}},
            "advisory": {
                "evidence_input_sha256": pipeline_evidence_digest([event]), "live_enforcement_permitted": False,
                "action_executed": False, "rollback_executed": False,
                "evidence_reliability": {"status": "LOW", "reasons": ["AUTH_NO_VALIDATION_CONTEXT", "UNRECOGNIZED"]},
                "source_attribution": {"status": "UNATTRIBUTABLE"},
                "action_proportionality": {"status": "DISPROPORTIONATE"},
                "dry_run_authorization": {"status": "DENIED"}, "verification": {"status": "UNVERIFIED"},
            },
        }

    def snapshot(self, start=1, end=2):
        return {"started_at": f"2026-12-07T08:00:{start:02d}Z", "completed_at": f"2026-12-07T08:00:{end:02d}Z",
                "probes": {name: {"http_status": 200, "http_2xx": True} for name in lab_demo.ENDPOINTS}}

    def test_actual_probe_uses_fixed_gets_and_never_follows_redirects_or_reads_bodies(self):
        portal, soc = MagicMock(), MagicMock()
        portal.getresponse.return_value = SimpleNamespace(status=302)
        soc.getresponse.side_effect = TimeoutError
        with patch.object(lab_demo, "HTTPConnection", side_effect=(portal, soc)) as connect:
            probes = lab_demo.availability()["probes"]
        self.assertEqual(connect.call_args_list, [call("192.168.30.10", 80, timeout=3),
                                                 call("192.168.57.20", 8443, timeout=3)])
        portal.request.assert_called_once_with("GET", "/", headers={"Connection": "close"})
        soc.request.assert_called_once_with("GET", "/api/health", headers={"Connection": "close"})
        portal.close.assert_called_once()
        soc.close.assert_called_once()
        self.assertEqual(probes["portal"], {"http_status": 302, "http_2xx": False})
        self.assertEqual(probes["soc"], {"http_status": None, "http_2xx": False})

    def test_live_probes_require_explicit_lab_confirmation(self):
        with patch.object(lab_demo, "availability") as probe, patch("sys.stderr", StringIO()):
            with self.assertRaises(SystemExit) as raised:
                lab_demo.main(["before", "sql-injection"])
        self.assertEqual(raised.exception.code, 2)
        probe.assert_not_called()

    def test_review_retains_receipt_and_codes_and_flags_shared_xss_signature(self):
        result = lab_demo.project_review(self.review(), "xss", "EVT-HP-AB12CD34")
        self.assertTrue(result["ingestion_receipt_recorded"])
        self.assertEqual(result["signature_match"], "SHARED_SIGNATURE_CATEGORY_UNVERIFIED")
        self.assertEqual(result["assessment"]["evidence_reliability"]["reason_codes"], ["AUTH_NO_VALIDATION_CONTEXT"])
        self.assertNotIn("fixture-private-note", json.dumps(result))

    def test_review_rejects_wrong_event_changed_evidence_or_execution_claim(self):
        mutations = (
            lambda value: value["assessment_scope"].update(id="EVT-HP-00000000"),
            lambda value: value["event"].update(source_ip="192.0.2.81"),
            lambda value: value["advisory"].update(action_executed=True),
            lambda value: value["advisory"]["verification"].update(status="VERIFIED"),
        )
        for mutate in mutations:
            with self.subTest(mutation=mutate):
                view = self.review()
                mutate(view)
                with self.assertRaises(ValueError):
                    lab_demo.project_review(view, "xss", "EVT-HP-AB12CD34")

    def test_after_validates_bracket_and_projects_only_review_fields(self):
        before = {"experiment": "xss", "provenance": "NETWORK_AVAILABILITY_BEFORE", "availability": self.snapshot()}
        with (patch.object(lab_demo, "read_json", side_effect=(before, self.review())),
              patch.object(lab_demo, "availability", return_value=self.snapshot(6, 7)),
              redirect_stdout(StringIO()) as output):
            self.assertEqual(lab_demo.main(["after", "xss", "--isolated-lab", "--before", "sample.json",
                                            "--soc-review", "review.json", "--event-id", "EVT-HP-AB12CD34"]), 0)
        self.assertEqual(json.loads(output.getvalue())["observation"]["receipt_timing"], "WITHIN_AVAILABILITY_BRACKET")

    def test_fixture_catalog_reuses_approved_signature_literals(self):
        self.assertEqual(lab_demo.fixture_signature("sql-injection"), ("SQL_INJECTION", "T1190"))
        self.assertEqual(lab_demo.fixture_signature("xss"), lab_demo.fixture_signature("command-injection"))
        self.assertEqual(lab_demo.fixture_signature("directory-fuzzing"), ("DIR_FUZZ", "T1083"))
