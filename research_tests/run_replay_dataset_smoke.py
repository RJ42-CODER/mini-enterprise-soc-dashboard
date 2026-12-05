"""Exercise real approved dataset paths through the loopback dashboard API."""

import argparse
import json
from pathlib import Path
from threading import Thread
from urllib.request import ProxyHandler, Request, build_opener

from research_engine.replay_lab import ReplayLab
from research_engine.research_dashboard import create_server


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ardb-root', type=Path, default=Path(r'C:\AVISHKAR-Datasets\ARDB-v1'))
    parser.add_argument('--cicids-root', type=Path, default=Path(r'C:\AVISHKAR-Datasets\CICIDS2017\GeneratedLabelledFlows'))
    args = parser.parse_args()
    clock = [0]
    server, token = create_server(ReplayLab(args.ardb_root, args.cicids_root, monotonic=lambda: clock[0]), port=0)
    worker = Thread(target=server.serve_forever, daemon=True)
    worker.start()
    browser = build_opener(ProxyHandler({}))

    def request(path, data=None):
        payload = None if data is None else json.dumps(data).encode()
        with browser.open(Request(f'http://127.0.0.1:{server.server_port}{path}', data=payload,
                                  headers={'Authorization':f'Bearer {token}'}), timeout=10) as response:
            return json.load(response)

    def replay(dataset):
        result = request('/api/sessions', {'dataset':dataset})
        path = '/api/sessions/' + result['session']
        request(path + '/control', {'action':'start'})
        clock[0] += 100
        state = request(path)
        if state['state'] != 'COMPLETE' or state['live_enforcement_permitted']:
            raise RuntimeError('Replay did not complete safely')
        return path, state

    try:
        dataset = next(item['id'] for item in request('/api/datasets') if item['provenance'] == 'PUBLIC_DATASET')
        demo_path, demo = replay('presentation')
        public_path, public = replay(dataset)
        statuses = []
        for case in demo['research_incidents']:
            report = request(f'{demo_path}/report/{case}')
            statuses.append([report['assessment'][key]['status'] for key in ('dry_run_authorization', 'verification')])
        expected = [['AUTHORIZED_IN_DRY_RUN', 'VERIFIED_SAFE_SUCCESS'], ['DENIED', 'PENDING'],
                    ['AUTHORIZED_IN_DRY_RUN', 'VERIFIED_HARMFUL']]
        if demo['processed'] != 30 or statuses != expected:
            raise RuntimeError('Unexpected presentation outcomes')
        detail = request(f"{public_path}/event/{public['events'][-1]['event_id']}")
        if detail['assessment']['verification']['status'] != 'PENDING' or public['provenance'] != 'PUBLIC_DATASET':
            raise RuntimeError('Unexpected public evaluation provenance or outcome')
        print(json.dumps({'presentation': {'replayed':demo['processed'], 'rejected':demo['rejected'], 'decisions':statuses},
                          'public': {'dataset':public['dataset'], 'replayed':public['processed'], 'rejected':public['rejected'],
                                     'alerts':public['alerts'], 'verification':public['decisions']['verification']}}, indent=2))
    finally:
        server.shutdown()
        server.server_close()
        worker.join()


if __name__ == '__main__':
    main()
