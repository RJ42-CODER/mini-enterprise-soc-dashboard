"""Consume bounded offline fixtures and return provenance-labelled JSON projections."""

from collections import Counter
from datetime import datetime, timezone
import json
from pathlib import Path

from soc_ml_engine import NetworkFlowAnomalyDetector

from . import (ActionKind, PipelineContext, PipelineRequest, ProposedAction, ProvenanceBinding,
               SourceProvenance, evaluate_research_pipeline, pipeline_evidence_digest)
from .analyst_investigation import InvestigationContext, investigate
from .ardb import build_case
from .cicids2017 import stream_flows


def describe_upload(filename: str, size_bytes: int) -> dict:
    """Describe a candidate upload without opening, importing or storing it."""
    suffix = Path(filename).suffix.lower() if type(filename) is str and 0 < len(filename) <= 255 else ""
    reason = None
    if suffix not in {".csv", ".json", ".jsonl"}:
        reason = "UNSUPPORTED_FORMAT"
    elif type(size_bytes) is not int or not 0 < size_bytes <= 64 * 1024 * 1024:
        reason = "INVALID_FILE_SIZE"
    return {"status": "REJECTED" if reason else "HEADER_VALIDATION_REQUIRED", "reason": reason,
            "format": suffix[1:] or None, "mode": "OFFLINE_REPLAY", "live_enforcement_permitted": False}


def _presentation(path: Path):
    with path.open("rb") as stream:
        for _ in range(3):
            rows = []
            for _ in range(10):
                raw = stream.readline(16_385)
                if not raw or len(raw) > 16_384:
                    raise ValueError("missing or oversized presentation record")
                record = json.loads(raw)
                if type(record) is not dict or record.get("partition") != "presentation":
                    raise ValueError("invalid presentation record")
                rows.append(record)
            yield rows
        if stream.read(1):
            raise ValueError("unexpected additional presentation input")


def _public_assessment(event, model, reference_time):
    prediction = model.predict({"metadata": {"flow": event["telemetry"]}})
    observation = {key: event[key] for key in ("event_id", "source_ip", "target_ip", "telemetry")}
    observation.update(signature=prediction.predicted_category, verdict=("SUSPICIOUS" if
                       prediction.predicted_category == "ANOMALOUS_FLOW_RATE" else "UNKNOWN"))
    context = PipelineContext(ProvenanceBinding(pipeline_evidence_digest([observation]), SourceProvenance.PUBLIC_DATASET))
    proposal = ProposedAction(ActionKind.LOG_MONITOR, (event["source_ip"],))
    result = evaluate_research_pipeline(PipelineRequest([observation], proposal), context, reference_time=reference_time)
    return prediction, result, observation


def run_offline_smoke(cicids_root: Path, ardb_root: Path, *, per_file: int = 30) -> dict:
    """Run the local presentation cases and a head sample of each labelled-flow file."""
    if type(per_file) is not int or not 1 <= per_file <= 1000:
        raise ValueError("head sample must be between 1 and 1000 per file")
    demo = {"processed_records": 0, "rejected_records": 0, "evaluated_records": 0, "cases": []}
    for rows in _presentation(ardb_root / "ardb_presentation.jsonl"):
        request, context, clock = build_case(rows)
        result = evaluate_research_pipeline(request, context, reference_time=clock)
        case = {"scenario_id": rows[0]["scenario_id"], "records": len(rows), "assessment": result.to_dict()}
        if not demo["cases"]:
            focus = request.observations[0]["event_id"]
            case["investigation"] = investigate(focus, request.observations, [], reference_time=clock,
                context=InvestigationContext(research=result, research_observations=tuple(request.observations)))
        demo["cases"].append(case)
        demo["processed_records"] += len(rows)
        demo["evaluated_records"] += len(rows)

    root = cicids_root / "GeneratedLabelledFlows"
    paths = sorted(root.rglob("*.csv"))
    if not 1 <= len(paths) <= 16:
        raise ValueError("expected one to sixteen labelled flow files")
    model = NetworkFlowAnomalyDetector()
    predictions, rejected, verified = Counter(), Counter(), Counter()
    public = {"processed_records": 0, "rejected_records": 0, "evaluated_records": 0,
              "files": {}, "alert_feed_examples": []}
    clock = datetime(2026, 12, 5, tzinfo=timezone.utc)
    for path in paths:
        counts = {"processed_records": 0, "rejected_records": 0, "evaluated_records": 0}
        for row in stream_flows(path, limit=per_file):
            counts["processed_records"] += 1
            if row.rejection:
                rejected[row.rejection] += 1
                counts["rejected_records"] += 1
                continue
            prediction, result, _ = _public_assessment(row.event, model, clock)
            counts["evaluated_records"] += 1
            predictions[prediction.predicted_category] += 1
            verified[result.verification.status] += 1
            if prediction.predicted_category == "ANOMALOUS_FLOW_RATE" and len(public["alert_feed_examples"]) < 5:
                public["alert_feed_examples"].append({"event_id": row.event["event_id"],
                    "source_ref": row.event["source_ref"], "source_provenance": "PUBLIC_DATASET",
                    "source_time": row.event["source_wall_time"], "source_time_zone": None,
                    "signature": prediction.predicted_category, "detection_reason": prediction.explanation,
                    "detection_method": model.model_name, "observed_value": prediction.evidence,
                    "assessment": result.to_dict()})
        public["files"][str(path.relative_to(cicids_root).as_posix())] = counts
        for key, value in counts.items():
            public[key] += value
    public.update(predictions=dict(predictions), rejection_reasons=dict(rejected), verification=dict(verified))
    return {"schema_version": 1, "mode": "OFFLINE_REPLAY", "live_enforcement_permitted": False,
            "SYNTHETIC": demo, "PUBLIC_DATASET": public}
