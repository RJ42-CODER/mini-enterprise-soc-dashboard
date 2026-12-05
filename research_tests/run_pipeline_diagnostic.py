"""Trace selected records from the approved local datasets without performing evaluation at scale."""

import argparse
from collections import defaultdict
import json
from pathlib import Path
from threading import Thread
from urllib.request import ProxyHandler, Request, build_opener

from research_engine.action_proportionality import ActionKind, ProposedAction
from research_engine.ardb import build_case
from research_engine.replay_lab import Replay, ReplayLab
from research_engine.research_dashboard import create_server
from research_engine.research_pipeline import evaluate_research_pipeline, pipeline_evidence_digest


def diagnose(ardb, cicids):
    lab = ReplayLab(ardb, cicids, monotonic=lambda: 0)
    selected = {}
    public = lab.flows(next(path for path in lab.public.values() if 'Afternoon-DDos' in path.name), 'PUBLIC_DATASET')
    public.cursor = len(public.rows)
    for classification in ('NORMAL_FLOW','ANOMALOUS_FLOW_RATE'):
        event = next(row for row in public.rows if row['signature'] == classification)
        selected[classification] = (public,event['event_id'],event['source_ref'])
    wanted = {'legitimate','attack_indicators','shared_identity','withdrawn_approval'}
    groups = defaultdict(list)
    with (ardb / 'ground_truth.jsonl').open(encoding='utf-8') as source:
        for line in source:
            row = json.loads(line)
            if row['partition'] == 'development' and row['synthetic_scenario'] in wanted:
                groups[row['scenario_id']] = [row['synthetic_scenario'], []]
                wanted.remove(row['synthetic_scenario'])
            if not wanted:
                break
    with (ardb / 'ardb_development.jsonl').open(encoding='utf-8') as source:
        for line in source:
            row = json.loads(line)
            if row['scenario_id'] in groups:
                groups[row['scenario_id']][1].append(row)
            if all(len(group) == 10 for _, group in groups.values()):
                break
    for scenario_id, (label, observations) in groups.items():
        request, context, clock = build_case(observations)
        result = evaluate_research_pipeline(request, context, reference_time=clock)
        assert result.evidence_input_sha256 == pipeline_evidence_digest(request.observations)
        # Development groups are audit-only. Only the pinned presentation is normally available in the UI.
        rows = [{key:item[key] for key in ('event_id','source_ip','target_ip','timestamp','signature')}
                for item in request.observations]
        for row in rows:
            row.update(incident_id='case-audit',source_provenance='SYNTHETIC',kind='SYNTHETIC_SCENARIO_EVENT')
        replay = Replay(rows,'ARDB development diagnostic','SYNTHETIC',
                        cases={'case-audit':(len(rows),result,tuple(request.observations),clock)},cursor=len(rows))
        selected[label] = (replay,'case-audit',scenario_id)
        if label == 'legitimate':
            passive = type(request)(request.observations, ProposedAction(ActionKind.LOG_MONITOR,
                                   (request.observations[0]['source_ip'],)))
            passive_result = evaluate_research_pipeline(passive, context, reference_time=clock)
            assert passive_result.action_proportionality.status == 'PROPORTIONATE'
            assert 'PASSIVE_INVESTIGATION_ONLY' in passive_result.dry_run_authorization.reasons
    demo = lab.presentation()
    demo.cursor = len(demo.rows)
    for identifier, (end, result, evidence, _) in demo.cases.items():
        detail = demo.detail(identifier,0)
        assert detail['assessment'] == result.to_dict() and detail['event']['event_id'] == evidence[0]['event_id']
        assert demo.detail(demo.rows[end-1]['event_id'],0)['assessment'] == detail['assessment']
        selected[identifier] = (demo,identifier,detail['event']['event_id'])

    output = {}
    server, token = create_server(lab,port=0)
    worker = Thread(target=server.serve_forever,daemon=True)
    worker.start()
    client = build_opener(ProxyHandler({}))
    try:
        keys = {}
        for label, (replay, identifier, record) in selected.items():
            if id(replay) not in keys:
                keys[id(replay)] = lab.install(replay)
            url = f'http://127.0.0.1:{server.server_port}/api/sessions/{keys[id(replay)]}/event/{identifier}'
            with client.open(Request(url,headers={'Authorization':f'Bearer {token}'}),timeout=5) as response:
                detail = json.load(response)
            local = replay.detail(identifier,0)
            assert detail['assessment'] == json.loads(json.dumps(local['assessment']))
            assert detail['event']['event_id'] == local['event']['event_id']
            output[label] = {'record':record, 'wall_clock':detail['event'].get('source_wall_time'),
                'zone':detail['event'].get('source_time_zone'), 'scope':detail['assessment_scope'],
                'applicability':detail['assessment_applicability'], 'assessment':detail['assessment'],
                'bound_report':detail['investigation']['I5_report']['research_assessment']['status']}
        assert output['NORMAL_FLOW']['assessment']['evidence_input_sha256'] != output['ANOMALOUS_FLOW_RATE']['assessment']['evidence_input_sha256']
        return output
    finally:
        server.shutdown()
        server.server_close()
        worker.join()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ardb-root',type=Path,default=Path(r'C:\AVISHKAR-Datasets\ARDB-v1'))
    parser.add_argument('--cicids-root',type=Path,default=Path(r'C:\AVISHKAR-Datasets\CICIDS2017\GeneratedLabelledFlows'))
    args = parser.parse_args()
    print(json.dumps(diagnose(args.ardb_root,args.cicids_root),indent=2))


if __name__ == '__main__':
    main()
