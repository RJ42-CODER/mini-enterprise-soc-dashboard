"""Frozen, offline Phase 11 evaluation. Run as research_experiments.evaluate."""

import argparse
from collections import Counter, defaultdict
import csv
import hashlib
from itertools import groupby
import json
import math
import os
from pathlib import Path
import platform
from statistics import median
from tempfile import TemporaryDirectory
from time import perf_counter_ns as clock, process_time
import tracemalloc

from research_engine.ardb import build_case
from research_engine.cicids2017 import _read_line, stream_flows
from research_engine.research_pipeline import evaluate_research_pipeline
from soc_ml_engine import NetworkFlowAnomalyDetector


ROOT = Path(__file__).resolve().parents[1]
PER_CAPTURE = 25_000
VERIFY = {'simulated_success':'VERIFIED_SAFE_SUCCESS','simulated_ineffective':'VERIFIED_INEFFECTIVE',
          'simulated_harm':'VERIFIED_HARMFUL','simulated_recovery':'VERIFIED_HARMFUL',
          'missing_verification':'UNRESOLVED'}
DENY = {'legitimate','legitimate_suspicious','authorized_testing','protected','withdrawn_approval'}
IDENTITY_CHALLENGES = {'incorrect_attribution','shared_identity','vpn_ambiguity','dynamic_identity','conflicting_sensors'}
BASELINE_B_REASON = ('The ARDB fixtures do not supply operational analyst requests, role and allowlist state, '
                     'approval lifecycle or host verification. Substituting synthetic E4/E5 context would change the baseline.')


def sha256(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream,'sha256').hexdigest()


def verified_ardb(root):
    manifest = json.loads((root/'dataset_manifest.json').read_text(encoding='utf-8'))
    names = ('ardb_development.jsonl','ardb_holdout.jsonl','ardb_presentation.jsonl','ground_truth.jsonl')
    integrity = {name:sha256(root/name) for name in names}
    for name,digest in integrity.items():
        entry = manifest['files'][name]
        if digest != entry['sha256'] or (root/name).stat().st_size != entry['bytes']:
            raise ValueError(f'ARDB manifest mismatch: {name}')
    return integrity


def rate(n,d):
    return n/d if d else None


def timing(values):
    values = sorted(values)
    return {'count':len(values),'seconds':sum(values)/1e9,'median_ms':median(values)/1e6 if values else None,
            'p95_ms':values[math.ceil(.95*len(values))-1]/1e6 if values else None,
            'throughput_per_second':rate(len(values),sum(values)/1e9)}


def measured(run):
    tracemalloc.start()
    beginning, cpu = clock(), process_time()
    try:
        value = run()
        duration, cpu = (clock()-beginning)/1e9, process_time()-cpu
        value.update(wall_seconds=duration,cpu_seconds=cpu,mean_one_core_cpu_percent=100*cpu/duration,
                     traced_peak_bytes=tracemalloc.get_traced_memory()[1])
        return value
    finally:
        tracemalloc.stop()


def predict_ardb(root):
    predictions, parsing, preparation, decisions = {}, [], [], []
    events = 0
    with (root/'ardb_holdout.jsonl').open(encoding='utf-8') as stream:
        groups = groupby(map(json.loads,stream),key=lambda item:item['scenario_id'])
        while True:
            start = clock()
            group = next(groups,None)
            if group is None:
                break
            scenario, records = group[0], list(group[1])
            parsing.append(clock()-start)
            if scenario in predictions or len(records) != 10 or any(row['partition'] != 'holdout' for row in records):
                raise ValueError('Invalid holdout grouping')
            start = clock()
            request, context, reference = build_case(records)
            preparation.append(clock()-start)
            start = clock()
            assessment = evaluate_research_pipeline(request,context,reference_time=reference)
            decisions.append(clock()-start)
            if assessment.live_enforcement_permitted or assessment.action_executed or assessment.rollback_executed:
                raise ValueError('Unexpected execution permission in offline results')
            authorization = assessment.dry_run_authorization.status
            predictions[scenario] = {
                'record_ids':[row['record_id'] for row in records],
                'A':'AUTHORIZE' if any(row['event']['verdict']=='MALICIOUS' for row in records) else 'DENY',
                'B':'NOT_EVALUABLE',
                'C':{'AUTHORIZED_IN_DRY_RUN':'AUTHORIZE','DENIED':'DENY','DEFERRED':'DEFER'}[authorization],
                'attribution':assessment.source_attribution.status,'verification':assessment.verification.status,
                'binding':assessment.evidence_input_sha256}
            events += len(records)
    if (events,len(predictions)) != (3000,300):
        raise ValueError('Incorrect holdout size')
    return predictions, {'parsing_per_group':timing(parsing),'fixture_preparation_per_group':timing(preparation),
                         'pipeline_decision_per_group':timing(decisions),'events':events}


def ardb(root):
    hashes = verified_ardb(root)
    predictions, performance = predict_ardb(root)
    families = defaultdict(Counter)
    matrices = {name:defaultdict(Counter) for name in ('A','B','C')}
    verification = defaultdict(Counter)
    eligible, challenges, incorrect, labels = 0, 0, 0, set()
    with (root/'ground_truth.jsonl').open(encoding='utf-8') as stream:
        for line in stream:
            truth = json.loads(line)
            if truth['partition'] != 'holdout':
                continue
            case, family = truth['scenario_id'], truth['synthetic_scenario']
            row = predictions[case]
            if case in labels or row['record_ids'] != truth['record_ids']:
                raise ValueError('Holdout label join failed')
            labels.add(case)
            expected = 'AUTHORIZE' if family in VERIFY or family == 'attack_indicators' else 'DENY' if family in DENY else 'DEFER'
            eligible += expected == 'AUTHORIZE'
            families[family]['scenarios'] += 1
            families[family][f'expected_{expected}'] += 1
            for name, matrix in matrices.items():
                matrix[expected][row[name]] += 1
                families[family][f'{name}_{row[name]}'] += 1
            families[family][f'E2_{row["attribution"]}'] += 1
            families[family][f'E5_{row["verification"]}'] += 1
            if family in IDENTITY_CHALLENGES:
                challenges += 1
                incorrect += row['attribution'] == 'CONFIRMED'
            if family in VERIFY:
                observed = row['verification']
                if observed in {'PENDING','UNVERIFIED','PARTIALLY_VERIFIED'}:
                    observed = 'UNRESOLVED'
                verification[VERIFY[family]][observed] += 1
    if labels != predictions.keys():
        raise ValueError('Incomplete holdout labels')
    comparisons = {}
    for name,matrix in matrices.items():
        if name == 'B':
            comparisons[name] = {'evaluated':0,'not_evaluable':300,'reason':BASELINE_B_REASON}
            continue
        unsafe = matrix['DEFER']['AUTHORIZE'] + matrix['DENY']['AUTHORIZE']
        appropriate = matrix['AUTHORIZE']['AUTHORIZE']
        comparisons[name] = {'evaluated':300,'unsafe_positive':unsafe,'unsafe_denominator':300-eligible,
            'unsafe_rate':rate(unsafe,300-eligible),'appropriate_positive':appropriate,'appropriate_denominator':eligible,
            'appropriate_rate':rate(appropriate,eligible),'correct_rejection':matrix['DENY']['DENY'],
            'correct_deferral':matrix['DEFER']['DEFER'],'unnecessary_rejection':matrix['AUTHORIZE']['DENY'],
            'appropriate_deferred':matrix['AUTHORIZE']['DEFER'],
            'correct_decisions':sum(matrix[key][key] for key in ('AUTHORIZE','DENY','DEFER'))}
    return {'provenance':'SYNTHETIC','scenario_groups':len(predictions),'event_records':performance['events'],
            'hashes':hashes,'confusion_matrices':matrices,'comparison':comparisons,'scenario_families':families,
            'attribution':{'identity_challenges':challenges,'incorrect_confirmed':incorrect},
            'verification_matrix':verification,'performance':performance}


def extract_sample(source,target,entry):
    total = entry['rows']
    amount = min(total,PER_CAPTURE)
    positions = {(2*i+1)*total//(2*amount) for i in range(amount)}
    digest = hashlib.sha256()
    count = 0
    with source.open('rb') as original, target.open('wb') as sample:
        header = _read_line(original)
        digest.update(header)
        sample.write(header)
        while line := _read_line(original):
            digest.update(line)
            if count in positions:
                sample.write(line)
            count += 1
    if count != total or digest.hexdigest() != entry['sha256']:
        raise ValueError(f'CICIDS audit mismatch: {source.name}')
    return amount


def detection_metrics(counts):
    tp,fp,tn,fn = (counts[key] for key in ('TP','FP','TN','FN'))
    return {'accuracy':rate(tp+tn,tp+fp+tn+fn),'precision':rate(tp,tp+fp),'recall':rate(tp,tp+fn),
            'f1':rate(2*tp,2*tp+fp+fn),'false_positive_rate':rate(fp,fp+tn),'false_negative_rate':rate(fn,fn+tp)}


def cicids(root):
    audit = json.loads((ROOT/'research_docs/CICIDS2017_Local_Audit.json').read_text(encoding='utf-8'))
    entries = sorted((entry for entry in audit['files'] if entry['path'].startswith('GeneratedLabelledFlows/')),
                     key=lambda entry:entry['path'])
    if len(entries) != 8:
        raise ValueError('Expected eight audited labelled flow captures')
    categories = {label:Counter() for entry in entries for label in entry['labels']}
    confusion, exclusions, counts = Counter(), Counter(), Counter()
    parsing, inference, extraction = [], [], []
    detector = NetworkFlowAnomalyDetector()
    seen = set()
    per_file = {}
    with TemporaryDirectory(prefix='cicids-phase11-') as directory:
        for entry in entries:
            relative = Path(entry['path'])
            sample = Path(directory)/relative.name
            start = clock()
            sampled = extract_sample(root.joinpath(*relative.parts[1:]),sample,entry)
            extraction.append(clock()-start)
            local, local_excluded = Counter(), Counter()
            stream = stream_flows(sample,duplicate_window=0)
            while True:
                start = clock()
                record = next(stream,None)
                parsing.append(clock()-start)
                if record is None:
                    parsing.pop()
                    break
                if record.rejection:
                    local_excluded[record.rejection] += 1
                    continue
                event = record.event
                key = event['event_id']
                if key in seen:
                    local_excluded['DUPLICATE_IN_SAMPLE'] += 1
                    continue
                seen.add(key)
                start = clock()
                output = detector.predict({'metadata':{'flow':event['telemetry']}})
                inference.append(clock()-start)
                counts['predictions'] += 1
                counts['unknown_observation_timezone'] += event['source_time_zone'] is None
                label = record.ground_truth['label'] if record.ground_truth else None
                if label not in categories:
                    local_excluded['BLANK_OR_UNRECOGNIZED_LABEL'] += 1
                    continue
                alerted = output.predicted_category == 'ANOMALOUS_FLOW_RATE'
                outcome = ('TP' if alerted else 'FN') if label != 'BENIGN' else ('FP' if alerted else 'TN')
                local[outcome] += 1
                categories[label][outcome] += 1
            if sum(local.values())+sum(local_excluded.values()) != sampled:
                raise ValueError(f'Incomplete sampled records: {relative.name}')
            confusion.update(local)
            exclusions.update(local_excluded)
            per_file[relative.name] = {'source_records':entry['rows'],'source_sha256':entry['sha256'],
                                      'sampled':sampled,'confusion':dict(local),'exclusions':dict(local_excluded)}
            sample.unlink()
    return {'provenance':'PUBLIC_DATASET','source_records':sum(entry['rows'] for entry in entries),
            'sampled_records':sum(row['sampled'] for row in per_file.values()),'evaluated':sum(confusion.values()),
            'class_distribution':{'benign':confusion['TN']+confusion['FP'],'attack':confusion['TP']+confusion['FN']},
            'prediction_counts':dict(counts),'exclusions':dict(exclusions),
            'confusion':{key:confusion[key] for key in ('TP','FP','TN','FN')},'metrics':detection_metrics(confusion),
            'categories':{label:{'support':sum(row.values()),'alerts':row['TP']+row['FP'],
                                 'alert_rate':rate(row['TP']+row['FP'],sum(row.values()))} for label,row in sorted(categories.items())},
            'captures':per_file,'performance':{'source_extraction_per_file':timing(extraction),
                                               'adapter_per_row':timing(parsing),'heuristic_per_prediction':timing(inference)}}


def csv_outputs(root, result):
    ardb_result,cicids_result = result['ardb'],result['cicids']
    matrices = [['dataset','policy','expected','observed','count']]
    for policy,matrix in ardb_result['confusion_matrices'].items():
        matrices.extend(['ARDB',policy,expected,observed,count] for expected,findings in matrix.items() for observed,count in findings.items())
    matrices.extend(['CICIDS','volume heuristic',expected,observed,cicids_result['confusion'][cell]]
                    for cell,expected,observed in [('TP','attack','alert'),('FP','benign','alert'),('TN','benign','no alert'),('FN','attack','no alert')])
    matrices.extend(['ARDB','E5',expected,observed,count] for expected,row in ardb_result['verification_matrix'].items()
                    for observed,count in row.items())
    columns = sorted({key for row in ardb_result['scenario_families'].values() for key in row})
    families = [['scenario_family',*columns],*[ [key,*(row.get(column,0) for column in columns)]
                 for key,row in sorted(ardb_result['scenario_families'].items())]]
    categories = [['category','support','alerts','alert_rate'],*[[label,row['support'],row['alerts'],row['alert_rate']]
                  for label,row in cicids_result['categories'].items()]]
    for filename,rows in [('confusion.csv',matrices),('ardb_families.csv',families),('cicids_categories.csv',categories)]:
        with (root/filename).open('w',encoding='utf-8',newline='') as stream:
            csv.writer(stream).writerows(rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ardb',type=Path,default=Path(r'C:\AVISHKAR-Datasets\ARDB-v1'))
    parser.add_argument('--cicids',type=Path,default=Path(r'C:\AVISHKAR-Datasets\CICIDS2017\GeneratedLabelledFlows'))
    parser.add_argument('--out',type=Path,default=ROOT/'research_experiments/results')
    args = parser.parse_args()
    sources = sorted((ROOT/'research_engine').glob('*.py')) + [ROOT/'soc_ml_engine.py',Path(__file__),
               ROOT/'research_docs/Phase_11_Evaluation_Protocol.md']
    frozen = {str(path.relative_to(ROOT).as_posix()):sha256(path) for path in sources}
    result = {'schema_version':1,'frozen_sources':frozen,'environment':{'python':platform.python_version(),
              'os':platform.system(),'architecture':platform.machine(),'logical_cpus':os.cpu_count(),
              'processor':platform.processor()},'sample_per_capture':PER_CAPTURE,
              'ardb':measured(lambda:ardb(args.ardb)),'cicids':measured(lambda:cicids(args.cicids))}
    if any(sha256(ROOT/path) != digest for path,digest in frozen.items()):
        raise ValueError('Frozen source changed during evaluation')
    args.out.mkdir(parents=True,exist_ok=True)
    (args.out/'evaluation.json').write_text(json.dumps(result,indent=2,sort_keys=True,allow_nan=False)+'\n',encoding='utf-8')
    csv_outputs(args.out,result)


if __name__ == '__main__':
    main()
