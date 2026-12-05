"""Run the operational regression suite or an isolated loopback dashboard preview."""

import argparse
import logging
import os
from pathlib import Path
import secrets
import shutil
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch


def _blocked(*args, **kwargs):
    raise RuntimeError('Outbound connection or subprocess blocked by isolated runner')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--preview', action='store_true')
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    previous = Path.cwd()
    with TemporaryDirectory(prefix='soc-isolated-') as directory:
        sandbox = Path(directory)
        for name in ('soc_backend.py', 'test_soc_backend.py', 'soc_ml_engine.py', 'agent_remediator.py'):
            shutil.copyfile(root / name, sandbox / name)
        for name in ('static', 'templates', 'research_engine'):
            shutil.copytree(root / name, sandbox / name, ignore=shutil.ignore_patterns('__pycache__'))
        for key in tuple(os.environ):
            if key.startswith(('SOC_', 'SOAR_', 'SLACK_', 'OPENAI_', 'ALLOWED_', 'ANALYST_', 'REMEDIATOR_', 'PROTECTED_')):
                del os.environ[key]
        os.environ.update(SOC_DB_PATH=str(sandbox / 'isolated.db'), SOAR_DRY_RUN='true', SOAR_ENFORCEMENT_MODE='false')
        sys.path.insert(0, directory)
        os.chdir(directory)
        try:
            with patch('subprocess.Popen', side_effect=_blocked), patch('socket.socket.connect', side_effect=_blocked):
                if not args.preview:
                    logging.disable(logging.CRITICAL)
                    suite = unittest.defaultTestLoader.loadTestsFromName('test_soc_backend')
                    return 0 if unittest.TextTestRunner().run(suite).wasSuccessful() else 1

                import soc_backend

                token = secrets.token_urlsafe(32)
                soc_backend.app.config.update(ANALYST_TOKEN=token, SOC_AGENT_TOKEN=secrets.token_urlsafe(32),
                                              SOC_PORT=8443, SOC_BIND_HOST='127.0.0.1')
                soc_backend.init_db()
                print('Isolated operational preview at http://127.0.0.1:8443/', flush=True)
                print(f'One-run analyst token: {token}', flush=True)
                soc_backend.app.run(host='127.0.0.1', port=8443, debug=False, use_reloader=False)
                return 0
        finally:
            os.chdir(previous)


if __name__ == '__main__':
    sys.exit(main())
