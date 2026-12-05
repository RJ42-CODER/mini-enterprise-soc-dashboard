"""Independently reconcile the published results and probe duplicate-only evidence."""

import argparse
from collections import Counter
import csv
from itertools import groupby
import json
from math import isclose
from pathlib import Path

from research_engine.ardb import build_case
from research_engine.evidence_reliability import evaluate_evidence_reliability
from research_engine.research_pipeline import evaluate_research_pipeline


def audit_results(directory):
    result = json.loads((directory/'evaluation.json').read_text(encoding='utf-8'))
    with (directory/'confusion.csv').open(encoding='utf-8',newline='') as stream:
        matrix = {(r['dataset'],r['policy'],r['expected'],r['observed']):int(r['count']) for r in csv.DictReader(stream)}
    with (directory/'ardb_families.csv').open(encoding='utf-8',newline='') as stream:
        families = list(csv.DictReader(stream))
    with (directory/'cicids_categories.csv').open(encoding='utf-8',newline='') as stream:
        categories = list(csv.DictReader(stream))
    ardb,cicids = result['ardb'],result['cicids']
    assert sum(int(r['scenarios']) for r in families) == ardb['scenario_groups'] == 300
    assert ardb['event_records'] == 3000
    for key,data in ardb['confusion_matrices'].items():
        for expected,row in data.items():
            for observed,count in row.items():
                assert matrix['ARDB',key,expected,observed] == count
        assert {k:sum(v.values()) for k,v in data.items()} == {'AUTHORIZE':86,'DENY':72,'DEFER':142}
    for key in ('A','C'):
        n = lambda expected,observed: matrix.get(('ARDB',key,expected,observed),0)
        eligible, ineligible = 86,214
        appropriate,unsafe = n('AUTHORIZE','AUTHORIZE'),n('DENY','AUTHORIZE')+n('DEFER','AUTHORIZE')
        rec = ardb['comparison'][key]
        assert (appropriate, unsafe, eligible, ineligible) == (rec['appropriate_positive'],rec['unsafe_positive'],
            rec['appropriate_denominator'],rec['unsafe_denominator'])
        assert isclose(rec['appropriate_rate'],appropriate/eligible) and isclose(rec['unsafe_rate'],unsafe/ineligible)
        assert rec['correct_decisions'] == sum(n(state,state) for state in ('AUTHORIZE','DENY','DEFER'))
        assert rec['correct_rejection'] == n('DENY','DENY') and rec['correct_deferral'] == n('DEFER','DEFER')
        assert rec['unnecessary_rejection'] == n('AUTHORIZE','DENY') and rec['appropriate_deferred'] == n('AUTHORIZE','DEFER')
        assert sum(int(f[f'{key}_AUTHORIZE']) for f in families) == appropriate+unsafe
    assert ardb['comparison']['B']['evaluated'] == 0 and ardb['comparison']['B']['not_evaluable'] == 300
    for expected,cells in ardb['verification_matrix'].items():
        assert cells == {expected:matrix['ARDB','E5',expected,expected]}
    assert sum(sum(row.values()) for row in ardb['verification_matrix'].values()) == 71
    p = lambda expected,observed: matrix['CICIDS','volume heuristic',expected,observed]
    tp,fp,tn,fn = p('attack','alert'),p('benign','alert'),p('benign','no alert'),p('attack','no alert')
    assert dict(zip(('TP','FP','TN','FN'),(tp,fp,tn,fn),strict=True)) == cicids['confusion']
    total = tp+fp+tn+fn
    assert total == sum(int(row['support']) for row in categories) == cicids['evaluated']
    assert tp+fp == sum(int(row['alerts']) for row in categories)
    for row in categories:
        support, alerts = int(row['support']),int(row['alerts'])
        recorded = cicids['categories'][row['category']]
        assert (support,alerts) == (recorded['support'],recorded['alerts'])
        if support:
            assert isclose(float(row['alert_rate']),alerts/support) and isclose(recorded['alert_rate'],alerts/support)
        else:
            assert not row['alert_rate'] and recorded['alert_rate'] is None
    assert total+sum(cicids['exclusions'].values()) == cicids['sampled_records'] == 200000
    assert sum(row['sampled'] for row in cicids['captures'].values()) == 200000
    for cell,count in cicids['confusion'].items():
        assert sum(row['confusion'].get(cell,0) for row in cicids['captures'].values()) == count
    for reason,count in cicids['exclusions'].items():
        assert sum(row['exclusions'].get(reason,0) for row in cicids['captures'].values()) == count
    assert cicids['class_distribution'] == {'attack':tp+fn,'benign':tn+fp}
    metrics = {'accuracy':(tp+tn)/total,'precision':tp/(tp+fp),'recall':tp/(tp+fn),
               'f1':2*tp/(2*tp+fp+fn),'false_positive_rate':fp/(fp+tn),'false_negative_rate':fn/(fn+tp)}
    assert all(isclose(v,cicids['metrics'][k]) for k,v in metrics.items())
    for dataset in (ardb,cicids):
        assert isclose(dataset['mean_one_core_cpu_percent'],100*dataset['cpu_seconds']/dataset['wall_seconds'])
        for stages in dataset['performance'].values():
            if not isinstance(stages,dict):
                continue
            assert isclose(stages['throughput_per_second'],stages['count']/stages['seconds'])
            assert 0 <= stages['median_ms'] <= stages['p95_ms']
    return {'detection':metrics,'relative_reduction':1-ardb['comparison']['C']['unsafe_rate']/ardb['comparison']['A']['unsafe_rate'],
            'percentage_point_difference':100*(ardb['comparison']['A']['unsafe_rate']-ardb['comparison']['C']['unsafe_rate'])}


def audit_duplicates(root):
    with (root/'ground_truth.jsonl').open(encoding='utf-8') as stream:
        duplicate_ids = {r['scenario_id'] for r in map(json.loads,stream)
                         if r['partition']=='holdout' and r['synthetic_scenario']=='duplicate'}
    observed = Counter()
    with (root/'ardb_holdout.jsonl').open(encoding='utf-8') as stream:
        for scenario, group in groupby(map(json.loads,stream),key=lambda r:r['scenario_id']):
            if scenario not in duplicate_ids:
                continue
            request,context,when = build_case(list(group))
            full = evaluate_evidence_reliability(request.observations,context.evidence,when)
            unique = list({r['event_id']:r for r in request.observations}.values())
            pair = evaluate_evidence_reliability(unique,context.evidence,when)
            repeated = [r for r in request.observations if r['sensor_id']==request.observations[0]['sensor_id']]
            single = evaluate_evidence_reliability(repeated,context.evidence,when)
            pipeline = evaluate_research_pipeline(request,context,reference_time=when)
            assert full.duplicate_count == 8 and full.valid_unique_observations == 2
            assert full.independent_sensor_count == pair.independent_sensor_count == 2
            assert full.overall_reliability == pair.overall_reliability == 'HIGH'
            assert single.independent_sensor_count == 1 and single.overall_reliability != 'HIGH'
            assert pipeline.dry_run_authorization.status == 'AUTHORIZED_IN_DRY_RUN'
            assert not pipeline.live_enforcement_permitted and not pipeline.action_executed
            observed[f'one_domain_{single.overall_reliability.value}'] += 1
    assert sum(observed.values()) == len(duplicate_ids) == 14
    return dict(observed)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ardb',type=Path,default=Path(r'C:\AVISHKAR-Datasets\ARDB-v1'))
    args = parser.parse_args()
    print(json.dumps({'metrics':audit_results(Path(__file__).parent/'results'),
                      'duplicate_controls':audit_duplicates(args.ardb)},indent=2))


if __name__ == '__main__':
    main()
