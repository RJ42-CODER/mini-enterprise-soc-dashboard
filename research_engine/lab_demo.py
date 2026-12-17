"""Standalone Aavishkar demo using isolated telemetry fixtures and benign HTTP probes."""

from __future__ import annotations

import argparse
import ast
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
from http.client import HTTPConnection, HTTPException
import importlib.util
from io import StringIO
import json
import os
from pathlib import Path
import re
import secrets
import shutil
from tempfile import TemporaryDirectory
from unittest.mock import patch

from .action_proportionality import Finding
from .defensive_authorization import AuthorizationReason
from .enforcement_verification import VerificationReason
from .evidence_reliability import ReasonCode
from .research_pipeline import pipeline_evidence_digest
from .source_attribution import AttributionReason

ROOT = Path(__file__).resolve().parents[1]
CASES = {
    "sql-injection": "SQL_INJECTION",
    "command-injection": "COMMAND_INJECTION",
    "path-traversal": "PATH_TRAVERSAL",
    "xss": "COMMAND_INJECTION",  # Portal's existing XSS fixture uses this compatibility signature.
    "directory-fuzzing": "DIR_FUZZ",
}
ENDPOINTS = {"portal": ("192.168.30.10", 80, "/"), "soc": ("192.168.57.20", 8443, "/api/health")}
STAGES = {
    "evidence_reliability": {"LOW", "MODERATE", "HIGH", "UNRELIABLE"},
    "source_attribution": {"CONFIRMED", "PROBABLE", "AMBIGUOUS", "UNATTRIBUTABLE"},
    "action_proportionality": {"PROPORTIONATE", "MODIFICATION_REQUIRED", "DEFER", "DISPROPORTIONATE"},
    "dry_run_authorization": {"AUTHORIZED_IN_DRY_RUN", "DEFERRED", "DENIED"},
    "verification": {"UNVERIFIED"},
}
CODES = frozenset(reason.value for enum in (ReasonCode, AttributionReason, Finding, AuthorizationReason,
                                           VerificationReason) for reason in enum) | {
    "TRUSTED_PROVENANCE_BINDING_REQUIRED", "LIVE_OUTCOME_UNVERIFIED", "INVALID_PIPELINE_INPUT",
    "ATTRIBUTION_INPUTS_INVALID", "SINGLE_TARGET_REQUIRED", "EVIDENCE_FIELDS_MISSING", "EVIDENCE_FIELDS_MALFORMED",
    "RESEARCH_AUTHORIZATION_REQUIRED", "PROTECTED_OPERATIONAL_TARGET", "INCIDENT_TARGET_MISMATCH",
    "UNSUPPORTED_RESEARCH_ACTION", "INCIDENT_EVIDENCE_REQUIRED",
}


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def timestamp(value):
    try:
        result = datetime.fromisoformat(value)
        return result.astimezone(timezone.utc) if result.tzinfo is not None else None
    except (TypeError, ValueError, OverflowError):
        return None


def read_json(path):
    path = path.resolve()
    if path.suffix.lower() != ".json":
        raise ValueError("Only JSON capture files can be read")
    with path.open("rb") as stream:
        data = stream.read(262_145)
    if len(data) > 262_144:
        raise ValueError("Input file exceeds 256 KiB")
    value = json.loads(data)
    if not isinstance(value, dict):
        raise ValueError("Expected a JSON object")
    return value


def availability():
    """Probe only the two reviewed read-only lab URLs. No request or response body is used."""
    snapshot = {"started_at": utc_now(), "probes": {}}
    for name, (ip, port, path) in ENDPOINTS.items():
        connection = HTTPConnection(ip, port, timeout=3)
        status = None
        try:
            connection.request("GET", path, headers={"Connection": "close"})
            status = connection.getresponse().status
        except (OSError, HTTPException):
            pass
        finally:
            connection.close()
        snapshot["probes"][name] = {"http_status": status, "http_2xx": status is not None and 200 <= status < 300}
    snapshot["completed_at"] = utc_now()
    return snapshot


def reviewed_capture(value, experiment):
    if value.get("experiment") != experiment or value.get("provenance") != "NETWORK_AVAILABILITY_BEFORE":
        raise ValueError("Before capture belongs to a different experiment")
    snapshot = value.get("availability")
    if not isinstance(snapshot, dict) or not isinstance(snapshot.get("probes"), dict):
        raise ValueError("Invalid before capture")
    start, end = (timestamp(snapshot.get(key)) for key in ("started_at", "completed_at"))
    if not start or not end or start > end or set(snapshot["probes"]) != set(ENDPOINTS):
        raise ValueError("Invalid before capture")
    probes = {}
    for name, probe in snapshot["probes"].items():
        if not isinstance(probe, dict):
            raise ValueError("Invalid availability probe")
        status = probe.get("http_status")
        if status is not None and (type(status) is not int or not 100 <= status < 600):
            raise ValueError("Invalid HTTP status")
        probes[name] = {"http_status": status, "http_2xx": status is not None and 200 <= status < 300}
    return {"started_at": start.isoformat(), "completed_at": end.isoformat(), "probes": probes}


def codes(value):
    return sorted({item for item in value if isinstance(item, str) and item in CODES}) if isinstance(value, (list, tuple)) else []


def project_review(snapshot, experiment, event_id, *, fixture=False):
    event = snapshot.get("event")
    scope = snapshot.get("assessment_scope")
    journey = snapshot.get("journey")
    advisory = snapshot.get("advisory")
    if not all(isinstance(section, dict) for section in (event, scope, journey, advisory)):
        raise ValueError("Expected a Phase 16 single-event investigation response")
    digest = advisory.get("evidence_input_sha256")
    if (event.get("event_id") != event_id or type(scope.get("observation_count")) is not int
            or scope != {"kind": "SINGLE_EVENT", "id": event_id, "observation_count": 1}
            or journey.get("provenance") != "OPERATIONAL_RECORD"
            or journey.get("evidence") != [event]
            or digest != pipeline_evidence_digest([event])
            or any(advisory.get(flag) is not False for flag in
                   ("live_enforcement_permitted", "action_executed", "rollback_executed"))):
        raise ValueError("Investigation scope, evidence binding or safety flags did not match")
    findings = {}
    for name, statuses in STAGES.items():
        finding = advisory.get(name)
        if not isinstance(finding, dict) or finding.get("status") not in statuses | {"NOT_EVALUATED"}:
            raise ValueError("Unexpected assessment status")
        findings[name] = {"status": finding["status"], "reason_codes": codes(finding.get("reasons")),
                          "missing": codes(finding.get("missing"))}
    if findings["verification"]["status"] != "UNVERIFIED":
        raise ValueError("Expected unverified operational outcome")
    gate = journey.get("governed_review")
    if not isinstance(gate, dict) or gate.get("dispatch_ready") is not False:
        raise ValueError("Expected a Phase 16 advisory response with dispatch disabled")
    outcome = gate.get("state")
    if outcome not in ("DENIED", "RESEARCH_DEFERRED", "PASSIVE_INVESTIGATION", "AUTHORIZED_FOR_DRY_RUN"):
        raise ValueError("Unknown response eligibility")
    signature = event.get("signature")
    known = signature in CASES.values()
    ingested = timestamp(event.get("ingested_at"))
    return {
        "provenance": "SYNTHETIC_TELEMETRY_ISOLATED_SOC" if fixture else "OPERATOR_SUPPLIED_SOC_RESPONSE",
        "event_id": event_id, "signature": signature if known else "OUTSIDE_DEMO_CATALOG",
        "signature_match": ("MISMATCH" if signature != CASES[experiment] else
                            "SHARED_SIGNATURE_CATEGORY_UNVERIFIED" if signature == "COMMAND_INJECTION" and not fixture else
                            "MATCHES_EXPECTED_SIGNATURE"),
        "ingested_at": ingested.isoformat() if ingested else None,
        "ingestion_receipt_recorded": event.get("authenticated_ingestion_receipt") is True,
        "assessment": findings, "authorization_outcome": outcome,
        "authorization_gate_reasons": codes(gate.get("gate_reasons")),
        "live_dispatch_permitted": False,
    }


def fixture_signature(experiment):
    """Reuse only the approved test's literal signature catalog, without importing the test."""
    tree = ast.parse((ROOT / "test_soc_backend.py").read_bytes())
    fixture = next(node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)
                   and node.name == "test_22_all_six_attack_signatures_ingestion_and_mitre_mapping")
    mapping = next(ast.literal_eval(node.value) for node in fixture.body if isinstance(node, ast.Assign)
                   and any(isinstance(target, ast.Name) and target.id == "expected_mappings" for target in node.targets))
    signature = CASES[experiment]
    return signature, mapping[signature]


def fixture_run(experiment):
    def network_disabled(*args, **kwargs):
        raise RuntimeError("Fixture network access disabled")

    signature, mitre = fixture_signature(experiment)
    event_id = f"fixture-{experiment}"
    with TemporaryDirectory(prefix="aavishkar-demo-") as directory:
        root = Path(directory)
        path = root / "soc_backend.py"
        shutil.copyfile(ROOT / path.name, path)
        env = {key: value for key, value in os.environ.items() if not key.startswith(
            ("SOC_", "SOAR_", "SLACK_", "ALLOWED_", "ANALYST_", "REMEDIATOR_", "PROTECTED_", "ENFORCEMENT_"))}
        with (patch.dict(os.environ, env, clear=True), patch("socket.socket.connect", network_disabled),
              patch("socket.socket.connect_ex", network_disabled), patch("socket.getaddrinfo", network_disabled),
              redirect_stdout(StringIO()), redirect_stderr(StringIO())):
            spec = importlib.util.spec_from_file_location("_aavishkar_demo_soc", path)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            agent, analyst = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
            module.app.config.update(SOC_DB_PATH=str(root / "demo.sqlite"), SOC_AGENT_TOKEN=agent,
                                     ANALYST_TOKEN=analyst, SOAR_DRY_RUN=True, SOAR_ENFORCEMENT_MODE=False)
            module.init_db()
            with module.app.test_client() as client:
                receipt = client.post("/api/events", headers={"Authorization": f"Bearer {agent}"},
                                      json={"event_id": event_id, "source_ip": "192.0.2.80",
                                            "signature": signature, "timestamp": utc_now(), "severity": "medium"})
                if receipt.status_code != 202 or receipt.json.get("mitre_id") != mitre:
                    raise ValueError("Fixture ingestion did not match the approved mapping")
                review = client.get("/api/soc/context/investigation", query_string={"event_id": event_id},
                                    headers={"Authorization": f"Bearer {analyst}"})
                if review.status_code != 200:
                    raise ValueError("Isolated SOC did not return a review")
                result = project_review(review.json, experiment, event_id, fixture=True)
    return {"experiment": experiment, "portal_detector": "MOCKED_SIGNATURE_INPUT",
            "http_availability": "UNMEASURED_IN_FIXTURE_MODE", "ingestion_http_status": receipt.status_code,
            "observation": result}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("fixture", "before", "after"))
    parser.add_argument("experiment", choices=CASES)
    parser.add_argument("--isolated-lab", action="store_true", help="Confirm the fixed lab addresses are isolated")
    parser.add_argument("--before", type=Path)
    parser.add_argument("--soc-review", type=Path)
    parser.add_argument("--event-id")
    args = parser.parse_args(argv)
    if args.mode != "fixture" and not args.isolated_lab:
        parser.error("Availability probes require --isolated-lab")
    if args.mode != "after" and any((args.before, args.soc_review, args.event_id)):
        parser.error("Capture inputs are only available in after mode")
    if args.mode == "after" and (not args.before or bool(args.soc_review) != bool(args.event_id)):
        parser.error("After mode requires --before. Provide --soc-review and --event-id together")
    if args.event_id and not re.fullmatch(r"EVT-HP-[0-9A-F]{8}", args.event_id):
        parser.error("Expected an exact Secure Portal event ID")
    try:
        if args.mode == "fixture":
            report = fixture_run(args.experiment)
        elif args.mode == "before":
            report = {"experiment": args.experiment, "provenance": "NETWORK_AVAILABILITY_BEFORE",
                      "availability": availability()}
        else:
            before = reviewed_capture(read_json(args.before), args.experiment)
            review = project_review(read_json(args.soc_review), args.experiment, args.event_id) if args.soc_review else None
            after = availability()
            bracket_start = timestamp(before["completed_at"])
            bracket_end = timestamp(after["started_at"])
            if bracket_start > bracket_end:
                raise ValueError("Before capture is future-dated")
            if review:
                observed = timestamp(review["ingested_at"])
                review["receipt_timing"] = ("WITHIN_AVAILABILITY_BRACKET" if observed and bracket_start <= observed <= bracket_end
                                            else "OUTSIDE_BRACKET_OR_UNKNOWN")
            report = {"experiment": args.experiment, "provenance": "ACTUAL_HTTP_AVAILABILITY",
                      "before": before, "after": after, "observation": review}
    except (AttributeError, ImportError, OSError, RuntimeError, TypeError, ValueError, KeyError, StopIteration):
        parser.exit(1, "Demo could not complete. Check fixture dependencies or input and scope.\n")
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
