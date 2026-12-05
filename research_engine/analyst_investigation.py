"""Read-only AICI projections over isolated snapshots, with explicit trust labels."""

from __future__ import annotations

import ipaddress
from collections import Counter
from dataclasses import dataclass
from datetime import datetime

from .action_proportionality import _hash, _text, _utc
from .research_pipeline import PipelineResult, pipeline_evidence_digest
from .source_attribution import _ip, _snapshot_value


@dataclass(frozen=True)
class ReviewedDisposition:
    incident_sha256: str
    reviewer_id: str
    reviewed_at: datetime
    observation: str | None = None
    correction_of: str | None = None


@dataclass(frozen=True)
class AssetHistory:
    address: str
    asset_id: str
    valid_from: datetime
    valid_until: datetime
    shared: bool = False


@dataclass(frozen=True)
class InvestigationContext:
    reviewed: tuple[ReviewedDisposition, ...] = ()
    assets: tuple[AssetHistory, ...] = ()
    internal_networks: tuple[str, ...] | None = None
    research: PipelineResult | None = None
    research_observations: tuple[dict, ...] = ()


_REVIEWED = {"CONFIRMED_MALICIOUS", "BENIGN_AUTHORIZED_TESTING", "FALSE_POSITIVE", "INCONCLUSIVE"}


def snapshot_digest(record: dict) -> str:
    if type(record) is not dict:
        raise ValueError("expected a plain snapshot record")
    return _hash(_snapshot_value(record, [1_048_576]))


def _datetime(value: object) -> datetime | None:
    if type(value) is not str or len(value) > 40:
        return None
    try:
        return _utc(datetime.fromisoformat(value))
    except (ValueError, OverflowError):
        return None


def _source(value: object) -> str | None:
    try:
        return _ip(value)
    except (ValueError, TypeError):
        return None


def _fact(value, status: str, references=()) -> dict:
    return {"value": value, "status": status if value is not None else "UNKNOWN", "evidence_refs": list(references)}


def _incident_id(value):
    if type(value) is int and 0 <= value <= 2**53:
        return str(value)
    return _text(value) if type(value) is str else None


def _snapshot(rows: object, id_key: str, bound: int, budget: list[int]) -> tuple[dict, tuple[str, ...], int]:
    if (type(rows) is not tuple and type(rows) is not list) or len(rows) > bound:
        raise ValueError("snapshot collection is oversized or invalid")
    indexed = {}
    conflicts = set()
    duplicates = 0
    for raw in rows:
        if type(raw) is not dict:
            raise ValueError("snapshot record is not plain data")
        item = _snapshot_value(raw, budget)
        identifier = _incident_id(item.get(id_key)) if id_key == "incident_id" else _text(item.get(id_key))
        if identifier is None:
            raise ValueError("invalid incident identifier")
        if identifier in indexed:
            if indexed[identifier] == item:
                duplicates += 1
            else:
                conflicts.add(identifier)
        else:
            indexed[identifier] = item
    return {k: v for k, v in indexed.items() if k not in conflicts}, tuple(sorted(conflicts)), duplicates


def investigate(event_id: str, events: object, incidents: object, *, reference_time: datetime,
                context: InvestigationContext | None = None) -> dict:
    """Derive an investigation report without writing snapshots or authorizing actions."""
    try:
        now = _utc(reference_time)
        key = _text(event_id)
        budget = [1_048_576]
        event_index, conflicts, duplicates = _snapshot(events, "event_id", 4096, budget)
        incident_index, incident_conflicts, _ = _snapshot(incidents, "incident_id", 1024, budget)
        if key not in event_index:
            return {"status": "UNKNOWN", "reason": "FOCUS_EVENT_MISSING_OR_CONFLICTED", "event_id": key}
        context = InvestigationContext() if context is None else context
        if type(context) is not InvestigationContext:
            raise ValueError("invalid investigation context")
        for items in (context.assets, context.reviewed, context.research_observations):
            if type(items) is not tuple or len(items) > 256:
                raise ValueError("trusted context bound exceeded")
        return _report(key, event_index, incident_index, conflicts, incident_conflicts, duplicates, context, now)
    except (TypeError, ValueError, OverflowError, RuntimeError):
        return {"status": "UNKNOWN", "reason": "INVALID_OR_OVERSIZED_SNAPSHOT"}


def _report(key, events, incidents, conflicts, incident_conflicts, duplicates, context, now):
    focus = events[key]
    times = {identifier: _datetime(item.get("timestamp")) for identifier, item in events.items()}
    if times[key] is not None and times[key] > now:
        return {"status": "UNKNOWN", "reason": "FOCUS_EVENT_AFTER_EVALUATION", "event_id": key}
    source = _source(focus.get("source_ip"))
    related = {identifier: item for identifier, item in events.items()
               if (times[identifier] is None or times[identifier] <= now)
               and (identifier == key or source is not None and _source(item.get("source_ip")) == source)}
    timeline = []
    for identifier, item in related.items():
        when = times[identifier]
        timeline.append({"event_id": identifier, "timestamp": when.isoformat() if when is not None and when <= now else None,
                         "category": item.get("signature"), "status": "REPORTED_CLAIM", "evidence_refs": [identifier]})
    timeline.sort(key=lambda item: (item["timestamp"] is None, item["timestamp"] or "", item["event_id"]))
    dated = [item["timestamp"] for item in timeline if item["timestamp"] is not None]
    categories = Counter(item["category"] for item in timeline if type(item["category"]) is str)
    linked = {_incident_id(item.get("incident_id")) for item in related.values()}
    linked.discard(None)
    linked.update(identifier for identifier, item in incidents.items()
                  if source is not None and _source(item.get("source_ip")) == source)
    review_index = {}
    for review in context.reviewed:
        if type(review) is not ReviewedDisposition:
            raise ValueError("invalid reviewed disposition")
        datetime_value = _utc(review.reviewed_at)
        identifier = _text(review.reviewer_id)
        if datetime_value > now:
            continue
        record = {"reviewer_id": identifier, "reviewed_at": datetime_value.isoformat(),
                  "observation": _text(review.observation) if review.observation is not None else None,
                  "correction_of": _text(review.correction_of) if review.correction_of is not None else None}
        review_index.setdefault(_text(review.incident_sha256), []).append(record)
    feedback, outcomes = [], Counter()
    for identifier in sorted(linked):
        item = incidents.get(identifier)
        if item is None:
            outcomes["UNRESOLVED"] += 1
            continue
        disposition = item.get("classification")
        reviews = sorted(review_index.get(_hash(item), ()), key=lambda record: (record["reviewed_at"], _hash(record)))
        verified = bool(reviews) and type(disposition) is str and disposition in _REVIEWED
        outcomes[disposition if verified else "UNRESOLVED"] += 1
        feedback.append({"incident_id": identifier, "disposition": _fact(disposition,
                         "VERIFIED_FACT" if verified else "REPORTED_CLAIM", (identifier,)), "reviews": reviews,
                         "reported_note": _fact(item.get("analyst_notes"), "REPORTED_CLAIM", (identifier,))})
    first, last = (dated[0], dated[-1]) if dated else (None, None)
    ownership = []
    focus_at = _datetime(focus.get("timestamp"))
    if focus_at is not None and focus_at > now:
        focus_at = None
    for asset in context.assets:
        if type(asset) is not AssetHistory or type(asset.shared) is not bool:
            raise ValueError("invalid trusted asset history")
        start, end = _utc(asset.valid_from), _utc(asset.valid_until)
        if start >= end:
            raise ValueError("invalid trusted ownership interval")
        if source is not None and _ip(asset.address) == source and start <= now:
            ownership.append((start, end, _text(asset.asset_id), asset.shared))
    current = {item[2] for item in ownership if focus_at is not None and item[0] <= focus_at < item[1]}
    address_class = None
    if context.internal_networks is not None:
        if type(context.internal_networks) is not tuple or len(context.internal_networks) > 64:
            raise ValueError("invalid internal-network snapshot")
        networks = tuple(ipaddress.ip_network(_text(value)) for value in context.internal_networks)
        if source is not None:
            address_class = "INTERNAL" if any(ipaddress.ip_address(source) in network for network in networks) else "EXTERNAL"
    identity = "SHARED_OR_CONFLICTED" if len(current) > 1 or any(item[3] for item in ownership) else (
        "CHANGED_OVER_HISTORY" if len({item[2] for item in ownership}) > 1 else "KNOWN" if current else "UNKNOWN")
    assessment = None
    if type(context.research) is PipelineResult and context.research_observations:
        try:
            matches = focus in context.research_observations and (
                pipeline_evidence_digest(context.research_observations) == context.research.evidence_input_sha256)
        except (TypeError, ValueError, RuntimeError, OverflowError):
            matches = False
        if matches:
            assessment = context.research.to_dict()
    impact = None
    if assessment and assessment["verification"]["mode"] == "SIMULATION" and (
        assessment["verification"]["status"] == "VERIFIED_HARMFUL"
    ):
        impact = "SYNTHETIC_HARM_CORROBORATED"
    missing = [name for name, absent in (("DETECTION_REASON", not focus.get("detection_reason")),
                ("SOURCE_TIME", not focus_at), ("ASSET_AT_EVENT", not current), ("RESEARCH_ASSESSMENT", assessment is None),
                ("SENSOR_ATTESTATION", True), ("EXTERNAL_REPUTATION", True)) if absent]
    explanation = {name: _fact(focus.get(name), "REPORTED_CLAIM", (key,)) for name in
                   ("detection_reason", "signature", "detection_method", "rule_id", "threshold_value", "observed_value",
                    "sensor_id", "source_provenance", "source_ref")}
    explanation["bound_bundle_provenance"] = _fact(None if assessment is None else assessment["source_provenance"],
                                                   "VERIFIED_FACT", (key,))
    explanation["sensor_attestation"] = _fact(None, "UNKNOWN", (key,))
    return {"status": "READY_FOR_ANALYST_REVIEW", "event_id": key, "evaluated_at": now.isoformat(),
            "I1_explanation": explanation,
            "I2_history": {"first_seen": first, "last_seen": last, "event_frequency": len(related),
                           "related_incidents": sorted(linked), "category_counts": dict(sorted(categories.items())),
                           "reviewed_outcomes": dict(sorted(outcomes.items())), "status": "DERIVED_FINDING",
                           "evidence_refs": sorted(related)},
            "I3_reputation": {"address_class": _fact(address_class, "VERIFIED_FACT", (key,)), "identity_status": identity,
                              "asset_at_event": _fact(next(iter(current)) if len(current) == 1 and identity != "SHARED_OR_CONFLICTED" else None,
                                                      "VERIFIED_FACT", (key,)),
                              "address_review_history": _fact(dict(sorted(outcomes.items())) if feedback else None, "DERIVED_FINDING", sorted(linked)),
                              "historical_reputation": _fact(None, "UNKNOWN"),
                              "external_reputation": _fact(None, "UNKNOWN")},
            "I4_timeline": {"events": timeline, "duplicate_events_excluded": duplicates, "conflicting_event_ids": conflicts,
                            "conflicting_incident_ids": incident_conflicts,
                            "category_changes": sum(a["category"] != b["category"] for a, b in zip(timeline, timeline[1:])
                                                    if a["timestamp"] is not None and b["timestamp"] is not None)},
            "I5_report": {"trigger": _fact(focus.get("detection_reason"), "REPORTED_CLAIM", (key,)),
                          "research_assessment": _fact(assessment, "DERIVED_FINDING", (key,)),
                          "potential_impact": _fact(impact, "DERIVED_FINDING", (key,)), "missing_information": missing,
                          "next_steps": ["REVIEW_REFERENCED_EVIDENCE", "REQUEST_INDEPENDENT_CONTEXT"],
                          "evidence_refs": sorted(set(related) | linked)},
            "I6_feedback": feedback, "live_enforcement_permitted": False}
