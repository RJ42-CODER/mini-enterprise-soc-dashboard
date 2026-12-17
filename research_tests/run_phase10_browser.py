"""Run the offline responsive browser check with disposable servers and credentials."""

import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread
from unittest.mock import patch

from werkzeug.serving import make_server

from research_engine.ardb import _jsonline, generate_scenarios
from research_engine.replay_lab import ReplayLab
from research_engine.research_dashboard import create_server


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--chrome', default=r'C:\Program Files\Google\Chrome\Application\chrome.exe')
    parser.add_argument('--cicids-root', type=Path)
    parser.add_argument('--journey-ardb-root', type=Path)
    parser.add_argument('--screenshots', type=Path)
    parser.add_argument('--operational-auth-review', action='store_true')
    parser.add_argument('--governed-response-review', action='store_true')
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    with TemporaryDirectory(prefix='resilient-ui-') as temp, ExitStack() as stack:
        area = Path(temp)
        for path in ('soc_backend.py', 'soc_ml_engine.py'):
            shutil.copyfile(root / path, area / path)
        for path in ('static', 'templates'):
            shutil.copytree(root / path, area / path)
        sys.path.insert(0, temp)
        stack.callback(sys.path.pop, 0)
        env = {key: value for key, value in os.environ.items()
               if not key.startswith(('SOC_', 'SOAR_', 'SLACK_', 'OPENAI_', 'ALLOWED_', 'ANALYST_', 'REMEDIATOR_', 'PROTECTED_'))}
        stack.enter_context(patch.dict(os.environ, env, clear=True))
        import soc_backend

        analyst = secrets.token_urlsafe(32)
        database = area / 'isolated.db'
        agent = secrets.token_urlsafe(32)
        soc_backend.app.config.update(SOC_DB_PATH=str(database), ANALYST_TOKEN=analyst,
                                      SOC_AGENT_TOKEN=agent, SOAR_DRY_RUN=True,
                                      SOAR_ENFORCEMENT_MODE=False)
        soc_backend.init_db(str(database))
        if args.journey_ardb_root:
            event = {'event_id':'journey-browser-fixture','source_ip':'192.0.2.18','signature':'PORT_SCAN','severity':'medium'}
            if args.operational_auth_review or args.governed_response_review:
                event.update(signature='BRUTE_FORCE_AUTH', event_type='LOGIN_FAILED', severity='low',
                             timestamp=datetime.now(timezone.utc).isoformat(), source='fixture-portal',
                             destination_ip='192.0.2.19', metadata={'failure_count':1, 'is_burst':False,
                                'threshold_value':3,'measurement_window_seconds':90,'detection_method':'sliding_window'})
            fixture = soc_backend.app.test_client().post('/api/events',headers={'Authorization':f'Bearer {agent}'},
                json=event)
            if not 200 <= fixture.status_code < 300:
                raise RuntimeError('Isolated browser fixture was not accepted')
            if args.governed_response_review:
                burst = dict(event, event_id='journey-browser-burst', event_type='AUTH_BRUTE_FORCE',
                             severity='high', metadata={'failure_count':3, 'is_burst':True,
                                 'threshold_value':3,'measurement_window_seconds':300,'detection_method':'sliding_window'})
                result = soc_backend.app.test_client().post('/api/events',
                    headers={'Authorization':f'Bearer {agent}'}, json=burst)
                if result.get_json().get('signature') != 'BRUTE_FORCE_AUTH':
                    raise RuntimeError('Isolated burst fixture was not accepted')
                with soc_backend.db(str(database), write=True) as db:
                    db.execute("""INSERT INTO response_actions
                        (action_id,incident_id,target_ip,action_type,status,triggered_by,created_at,timeout_seconds)
                        VALUES (10,?,?,'AUTH_THROTTLE','PENDING_IMPLEMENTATION','SOC_ANALYST',?,600)""",
                        (result.get_json()['incident_id'], burst["source_ip"], event["timestamp"]))
        (area / 'ardb_presentation.jsonl').write_bytes(''.join(
            _jsonline(event) for rows, _ in generate_scenarios('presentation') for event in rows).encode())
        operational = make_server('127.0.0.1', 0, soc_backend.app)
        research, token = create_server(ReplayLab(args.journey_ardb_root or area, args.cicids_root or area), port=0)
        soc_backend.app.config['SOC_PORT'] = operational.server_port
        for server in (operational, research):
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            stack.callback(thread.join)
            stack.callback(server.server_close)
            stack.callback(server.shutdown)
        out = (args.screenshots or root / 'research_docs' / 'screenshots').resolve()
        out.mkdir(parents=True, exist_ok=True)
        options = os.environ | {'RS_BROWSER': args.chrome, 'RS_PROFILE': str(area / 'chrome'),
            'RS_OUTPUT': str(out), 'RS_OP_PORT': str(operational.server_port), 'RS_LAB_PORT': str(research.server_port),
            'RS_OP_TOKEN': analyst, 'RS_LAB_TOKEN': token, 'RS_CHECK_PUBLIC': '1' if args.cicids_root else '0',
            'RS_CHECK_EXPERIMENT': '1' if (root / 'research_experiments/results/evaluation.json').is_file() else '0',
            'RS_CHECK_JOURNEY': '1' if args.journey_ardb_root else '0',
            'RS_CHECK_AUTH_REVIEW': '1' if args.operational_auth_review else '0',
            'RS_CHECK_GOVERNED_RESPONSE': '1' if args.governed_response_review else '0'}
        subprocess.run(['node', str(root / 'research_tests' / 'phase10_browser.cjs')], env=options, check=True, timeout=90)


if __name__ == '__main__':
    main()
