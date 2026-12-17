"""Bounded, connection-independent replay state for a loopback Research Lab."""

from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import secrets
from tempfile import TemporaryDirectory
import time

from soc_ml_engine import NetworkFlowAnomalyDetector

from . import evaluate_research_pipeline
from .analyst_investigation import InvestigationContext, investigate
from .ardb import build_case
from .cicids2017 import stream_flows
from .offline_evaluation import _presentation, _public_assessment


MAX_UPLOAD = 2 * 1024 * 1024
MAX_RECORDS = 240
SESSION_TTL = 1800
_DEMO_SHA256 = '870c235f419cbd32ab0c7131946429c2110c38566f7260e24b80687d0c71bc83'
_STAGES = ('evidence_reliability', 'source_attribution', 'action_proportionality', 'dry_run_authorization', 'verification')


def parse_json(raw):
    def object_pairs(pairs):
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError('Duplicate JSON keys')
        return result

    def invalid_constant(value):
        raise ValueError('Non-finite JSON number')

    return json.loads(raw, object_pairs_hook=object_pairs, parse_constant=invalid_constant)


def _json_event(row):
    if type(row) is not dict:
        raise ValueError('JSON record must be an object')
    if any(type(row[key]) is not str or len(row[key]) > 45 or '%' in row[key] for key in ('source_ip', 'target_ip')):
        raise ValueError('Invalid IP address')
    source = str(ipaddress.ip_address(row['source_ip']))
    target = str(ipaddress.ip_address(row['target_ip']))
    packets, duration = row['packet_count'], row['flow_duration_ms']
    if type(packets) is not int or not 0 <= packets <= 2**53 or type(duration) not in (int, float) or not 0 <= duration <= 2**53:
        raise ValueError('Invalid flow counters')
    entry = {'source_ip': source, 'target_ip': target,
             'telemetry': {'packet_count': packets, 'flow_duration_ms': float(duration)}}
    if 'timestamp' in row:
        value = row['timestamp']
        if type(value) is not str or len(value) > 40:
            raise ValueError('Invalid event timestamp')
        stamp = datetime.fromisoformat(value)
        if stamp.tzinfo is None:
            raise ValueError('JSON timestamp needs an explicit offset')
        entry['timestamp'] = stamp.astimezone(timezone.utc).isoformat()
    entry['event_id'] = hashlib.sha256(json.dumps(entry, sort_keys=True).encode()).hexdigest()
    return entry


@dataclass
class Replay:
    rows: list
    name: str
    provenance: str
    cases: dict = field(default_factory=dict)
    journey_cases: dict = field(default_factory=dict)
    rejected: Counter = field(default_factory=Counter)
    cursor: int = 0
    speed: int = 5
    status: str = 'READY'
    tick: float = 0
    touched: float = 0

    def advance(self, now):
        if self.status == 'PLAYING':
            count = int(max(0, now - self.tick) * self.speed)
            self.cursor = min(len(self.rows), self.cursor + count)
            self.tick += count / self.speed
            if self.cursor == len(self.rows):
                self.status = 'COMPLETE'

    def command(self, action, now, speed=None):
        self.advance(now)
        if action == 'start' and self.status in {'READY', 'STOPPED', 'COMPLETE'}:
            self.cursor, self.tick, self.status = 0, now, 'PLAYING'
        elif action == 'pause' and self.status == 'PLAYING':
            self.status = 'PAUSED'
        elif action == 'resume' and self.status == 'PAUSED':
            self.tick, self.status = now, 'PLAYING'
        elif action == 'stop' and self.status in {'PLAYING', 'PAUSED'}:
            self.status = 'STOPPED'
        elif action == 'reset':
            self.cursor, self.status = 0, 'READY'
        elif action == 'speed' and type(speed) is int and speed in {1, 2, 5, 10, 20}:
            self.tick, self.speed = now, speed
        else:
            raise ValueError('Command unavailable in current state')

    def snapshot(self, now):
        self.advance(now)
        visible = self.rows[:self.cursor]
        incidents = [item for item, (end, _, _, _) in self.cases.items() if end <= self.cursor and item.startswith('case-')]
        decision_counts = {stage: Counter() for stage in _STAGES}
        for end, result, _, _ in self.cases.values():
            if end <= self.cursor:
                for stage in _STAGES:
                    decision_counts[stage][getattr(result, stage).status] += 1
        return {'dataset': self.name, 'provenance': self.provenance, 'state': self.status, 'speed': self.speed,
                'processed': self.cursor, 'accepted': len(self.rows), 'rejected': self.rejected,
                'alerts': sum(item['kind'] == 'DETECTED_ALERT' for item in visible), 'research_incidents': incidents,
                'categories': Counter(item['signature'] for item in visible), 'severity': Counter(item['severity'] for item in visible),
                'decisions': decision_counts, 'events': visible[-40:], 'preview': self.rows[:3] if self.status == 'READY' else [],
                'live_enforcement_permitted': False}

    def detail(self, identifier, now):
        self.advance(now)
        visible = self.rows[:self.cursor]
        if identifier.startswith('case-'):
            if identifier not in self.cases or self.cases[identifier][0] > self.cursor:
                raise KeyError(identifier)
            focus = next((item for item in visible if item.get('incident_id') == identifier), None)
        else:
            focus = next((item for item in visible if item['event_id'] == identifier), None)
        if focus is None:
            raise KeyError(identifier)
        case_key = focus.get('incident_id', focus['event_id'])
        case = self.cases.get(case_key)
        result, evidence = (None, ()) if not case or case[0] > self.cursor else case[1:3]
        reference = case[3] if case else datetime.now(timezone.utc)
        history = [{key: value for key, value in item.items() if key != 'kind'} for item in visible]
        incidents = [{'incident_id': key, 'source_ip': item['source_ip']} for key in {row.get('incident_id') for row in visible}
                     if key for item in [next(row for row in visible if row.get('incident_id') == key)]]
        investigation = investigate(focus['event_id'], history, incidents, reference_time=reference)
        if result and evidence and investigation.get('I5_report'):
            bound = investigate(focus['event_id'], evidence, (), reference_time=case[3],
                context=InvestigationContext(research=result, research_observations=evidence))
            if bound.get('I5_report'):
                investigation['I5_report']['research_assessment'] = bound['I5_report']['research_assessment']
                investigation['I5_report']['potential_impact'] = bound['I5_report']['potential_impact']
                if bound['I5_report']['research_assessment']['value'] is not None:
                    investigation['I5_report']['missing_information'].remove('RESEARCH_ASSESSMENT')
        applicability = {}
        if result and result.source_provenance == 'PUBLIC_DATASET':
            if (focus.get('source_wall_time') and focus.get('source_time_zone') is None
                and result.source_attribution.reasons == ('MALFORMED_INPUT',)
                and 'FRESHNESS_MISSING_TIMESTAMP' in result.evidence_reliability.reasons
                and 'EVIDENCE_FIELDS_MALFORMED' not in result.evidence_reliability.missing):
                applicability['source_attribution'] = {
                    'code': 'OBSERVATION_UTC_UNAVAILABLE',
                    'explanation': 'The source record has a wall-clock time with no verified UTC offset. '
                                   'E2 requires a UTC observation time to bind source identity to evidence.'}
            if 'POLICY_MISSING' in result.action_proportionality.reasons:
                applicability['action_proportionality'] = {
                    'code': 'MONITORING_POLICY_UNAVAILABLE',
                    'explanation': 'The proposal is passive monitoring. No trusted monitoring policy was supplied for E3. '
                                   'Viewing the record does not require action approval.'}
            if 'PUBLIC_DATASET_APPROVALS_DISABLED' in result.dry_run_authorization.reasons:
                applicability['dry_run_authorization'] = {
                    'code': 'PUBLIC_FLOW_REVIEW_ONLY',
                    'explanation': 'The public record is available for offline review. No containment approval is supplied.'}
        scope = None if not result else {
            'kind': 'CASE_BUNDLE' if case_key != focus['event_id'] else 'SINGLE_EVENT',
            'id': case_key, 'observation_count': len(evidence)}
        journey = None
        if result:
            journey = {'provenance':self.provenance,
                       'evidence':[dict((key,item[key]) for key in ('event_id','source_ip','target_ip','sensor_id',
                           'timestamp','signature','telemetry','verdict','payload_sha256') if key in item) for item in evidence],
                       'proposal':{'kind':'LOG_MONITOR','targets':[focus['source_ip']]} if self.provenance == 'PUBLIC_DATASET' else None}
            journey.update(self.journey_cases.get(case_key, {}))
        return {'event': focus, 'assessment': result.to_dict() if result else None, 'investigation': investigation,
                'assessment_applicability': applicability, 'assessment_scope': scope, 'journey':journey}


class ReplayLab:
    def __init__(self, ardb_root, cicids_root, *, monotonic=time.monotonic):
        self.demo = Path(ardb_root) / 'ardb_presentation.jsonl'
        self.development = Path(ardb_root) / 'ardb_development.jsonl'
        root = Path(cicids_root).resolve()
        self.public_root = root
        public = sorted(root.glob('TrafficLabelling/*.csv'))[:16]
        self.public = {f'public-{i}': path for i, path in enumerate(public)
                       if path.resolve().is_relative_to(root) and path.is_file()}
        self.sessions = {}
        self.clock = monotonic

    def datasets(self):
        return [{'id': 'presentation', 'name': 'ARDB-v1 presentation', 'provenance': 'SYNTHETIC', 'limit': 30,
                 'available': self.demo.is_file()},
                {'id': 'analyst-journey', 'name': 'ARDB development · shared identity analyst demo',
                 'provenance': 'SYNTHETIC', 'limit': 10, 'available': self.development.is_file()}] + [
            {'id': key, 'name': path.name, 'provenance': 'PUBLIC_DATASET', 'limit': MAX_RECORDS, 'available': True}
            for key, path in self.public.items()]

    def expire(self):
        now = self.clock()
        self.sessions = {key: value for key, value in self.sessions.items() if now - value.touched < SESSION_TTL}
        return now

    def reserve(self):
        self.expire()
        if len(self.sessions) >= 8:
            raise ValueError('Research session limit reached')

    def install(self, replay):
        self.reserve()
        key = secrets.token_urlsafe(24)
        replay.touched = self.clock()
        self.sessions[key] = replay
        return key

    def lookup(self, key):
        now = self.expire()
        replay = self.sessions[key]
        replay.touched = now
        return replay, now

    def select(self, dataset):
        self.reserve()
        if dataset == 'presentation':
            return self.install(self.presentation())
        if dataset == 'analyst-journey':
            return self.install(self.analyst_journey())
        path = self.public[dataset].resolve(strict=True)
        if not path.is_relative_to(self.public_root):
            raise ValueError('Configured dataset moved outside the research root')
        return self.install(self.flows(path, 'PUBLIC_DATASET'))

    def presentation(self):
        with self.demo.open('rb') as stream:
            raw = stream.read(512_001)
        if len(raw) > 512_000 or hashlib.sha256(raw).hexdigest() != _DEMO_SHA256:
            raise ValueError('Presentation dataset failed pinned integrity verification')
        replay = Replay([], 'ARDB-v1 presentation', 'SYNTHETIC')
        # The staging copy binds the bytes verified above to the existing adapter.
        with TemporaryDirectory(prefix='research-fixture-') as folder:
            copy = Path(folder) / 'presentation.jsonl'
            copy.write_bytes(raw)
            for index, rows in enumerate(_presentation(copy), start=1):
                self._append_synthetic_case(replay, rows, f'case-{index:02}')
        return replay

    def analyst_journey(self):
        with self.development.open('rb') as stream:
            raw = stream.read(8_000_001)
        if hashlib.sha256(raw).hexdigest() != 'aefecd960635f7479bc40b6109b1baff82690a9bcf6c66806f9f1b87fee3cad9':
            raise ValueError('Development dataset failed pinned integrity verification')
        rows = [parse_json(line) for line in raw.splitlines() if b'ardb-v1-development-0005' in line]
        replay = Replay([], 'ARDB development · shared identity analyst demo', 'SYNTHETIC')
        self._append_synthetic_case(replay, rows, 'case-journey')
        return replay

    @staticmethod
    def _append_synthetic_case(replay, rows, incident):
        request, context, clock = build_case(rows)
        result = evaluate_research_pipeline(request, context, reference_time=clock)
        projection = {'kind':request.proposal.kind.value, 'targets':request.proposal.targets,
                      'duration_seconds':request.proposal.duration_seconds, 'enforcement_point':request.proposal.enforcement_point}
        for record in rows:
            item = record['event']
            event = {key: item[key] for key in ('event_id', 'source_ip', 'target_ip', 'timestamp', 'signature')}
            replay.rows.append({**event, 'kind':'SYNTHETIC_SCENARIO_EVENT','incident_id':incident,
                'source_provenance':'SYNTHETIC','source_ref':event['event_id'],'severity':'UNKNOWN',
                'observed_value':item['telemetry']})
        replay.cases[incident] = (len(replay.rows),result,tuple(request.observations),clock)
        inventory = context.policy.inventory[0]
        association = context.attribution.associations[0]
        replay.journey_cases[incident] = {'proposal':projection,'address_role':association.role.value,
            'fixture_asset':association.asset_id,'protected':inventory.protected,'dependencies':inventory.dependencies,
            'freshness_seconds':context.evidence.max_age_seconds,'minimum_sources':context.evidence.min_independent_sensors,
            'approval_supplied':context.authorization is not None,
            'simulation_references':[f'{item.observer_id}/{item.observation_id}' for item in (request.simulation_observations or ())]}
        if incident == 'case-journey':
            replay.journey_cases[incident].update(
                {'ownership':'Exclusive ownership unavailable for this shared address.',
                'illustrative_positive':any(item['verdict']=='MALICIOUS' for item in request.observations)})

    @staticmethod
    def flows(path, provenance):
        replay = Replay([], path.name, provenance)
        model = NetworkFlowAnomalyDetector()
        clock = datetime.now(timezone.utc)
        limit = MAX_RECORDS + (provenance == 'UNVERIFIED_UPLOAD')
        for row in stream_flows(path, limit=limit):
            if row.rejection:
                replay.rejected[row.rejection] += 1
                continue
            event = {key: row.event[key] for key in ('event_id', 'source_ip', 'target_ip', 'source_ref',
                                                     'source_wall_time', 'source_time_zone', 'telemetry')}
            event['source_provenance'] = provenance
            if provenance == 'PUBLIC_DATASET':
                prediction, result, observation = _public_assessment(event, model, clock)
                event['signature'] = prediction.predicted_category
                is_alert = prediction.predicted_category == 'ANOMALOUS_FLOW_RATE'
                event.update(detection_method=model.model_name, detection_reason=prediction.explanation,
                             observed_value=prediction.evidence, threshold_value={'rate_gt': 200, 'packets_gt': 500} if is_alert else None)
                replay.cases[event['event_id']] = (len(replay.rows) + 1, result, (observation,), clock)
            else:
                is_alert = False
                event['signature'] = 'FLOW_OBSERVATION'
            event.update(kind='DETECTED_ALERT' if is_alert else 'RAW_FLOW', severity='UNKNOWN')
            replay.rows.append(event)
        return replay

    def upload(self, name, raw):
        self.reserve()
        if type(name) is not str or not re.fullmatch(r'[A-Za-z0-9_-][A-Za-z0-9_. -]{0,79}\.(csv|jsonl?|CSV|JSONL?)', name):
            raise ValueError('Upload filename or format rejected')
        if not 0 < len(raw) <= MAX_UPLOAD:
            raise ValueError('Upload size outside limit')
        suffix = Path(name).suffix.lower()
        if suffix == '.csv':
            with TemporaryDirectory(prefix='research-upload-') as folder:
                path = Path(folder) / 'uploaded.csv'
                path.write_bytes(raw)
                replay = self.flows(path, 'UNVERIFIED_UPLOAD')
            replay.name = name
        else:
            rows = parse_json(raw) if suffix == '.json' else raw.splitlines()
            if type(rows) is not list or not 0 < len(rows) <= MAX_RECORDS:
                raise ValueError('Expected one to 240 JSON records')
            seen = set()
            replay = Replay([], name, 'UNVERIFIED_UPLOAD')
            for row in rows:
                try:
                    if suffix == '.jsonl':
                        if len(row) > 16_384:
                            raise ValueError('Oversized row')
                        row = parse_json(row)
                    item = _json_event(row)
                except (ValueError, TypeError, KeyError, RecursionError, OverflowError):
                    replay.rejected['MALFORMED_OR_UNSUPPORTED_ROW'] += 1
                    continue
                if item['event_id'] in seen:
                    replay.rejected['DUPLICATE_IN_WINDOW'] += 1
                    continue
                seen.add(item['event_id'])
                replay.rows.append({**item, 'source_provenance': replay.provenance, 'kind': 'RAW_FLOW',
                                    'signature': 'FLOW_OBSERVATION', 'severity': 'UNKNOWN'})
        if not replay.rows or len(replay.rows) + sum(replay.rejected.values()) > MAX_RECORDS:
            raise ValueError('Upload has no accepted rows or exceeds the record limit')
        return self.install(replay)


def anonymous_report(detail):
    """Project fixed fields only. Never export submitted text, identifiers, or IPs."""
    report = detail['investigation']
    assessment = detail['assessment'] or {}
    event = detail['event']
    return {'mode': 'OFFLINE_REPLAY', 'provenance': event['source_provenance'], 'kind': event['kind'],
            'assessment': {key: {field: assessment[key][field] for field in ('status', 'reasons', 'missing', 'mode')}
                           for key in _STAGES if key in assessment},
            'related_event_count': report.get('I2_history', {}).get('event_frequency'),
            'missing_information': report.get('I5_report', {}).get('missing_information', []),
            'potential_impact': report.get('I5_report', {}).get('potential_impact', {}).get('value'),
            'next_steps': report.get('I5_report', {}).get('next_steps', []),
            'live_enforcement_permitted': False}
