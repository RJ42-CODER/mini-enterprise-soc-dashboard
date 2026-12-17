"""Loopback-only HTTP adapter for the isolated Research Lab."""

import argparse
from collections import Counter
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import re
import secrets
from urllib.parse import urlsplit

from .replay_lab import MAX_UPLOAD, ReplayLab, anonymous_report, parse_json


ASSETS = Path(__file__).with_name('dashboard_assets')
_STATIC = {'/': ('index.html', 'text/html; charset=utf-8'),
           '/lab.js': ('lab.js', 'text/javascript; charset=utf-8'), '/lab.css': ('lab.css', 'text/css; charset=utf-8')}
_SESSION = re.compile(r'/api/sessions/([A-Za-z0-9_-]{32})(?:/(control|event|report)(?:/([A-Za-z0-9_-]{1,100}))?)?')


def create_server(lab, *, port=8765, token=None):
    instance_token = token if token is not None else secrets.token_urlsafe(32)

    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            self.request.settimeout(5)
            super().setup()

        def log_message(self, *args):
            pass

        def output(self, status, payload, content_type='application/json; charset=utf-8'):
            raw = payload if type(payload) is bytes else json.dumps(payload, allow_nan=False).encode('utf-8')
            self.send_response(status)
            self.send_header('Content-Type', content_type)
            self.send_header('Content-Length', str(len(raw)))
            self.send_header('Cache-Control', 'no-store')
            self.send_header('Referrer-Policy', 'no-referrer')
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.send_header('Content-Security-Policy', "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
            self.end_headers()
            self.wfile.write(raw)

        def body(self, maximum):
            sizes = self.headers.get_all('Content-Length', [])
            if self.headers.get('Transfer-Encoding') or len(sizes) != 1 or not re.fullmatch(r'[0-9]{1,8}', sizes[0]):
                raise ValueError('Invalid request framing')
            size = int(sizes[0])
            if not 0 < size <= maximum:
                raise ValueError('Request exceeds size limit')
            raw = self.rfile.read(size)
            if len(raw) != size:
                raise ValueError('Incomplete request')
            return raw

        def do_GET(self):
            self.dispatch()

        def do_POST(self):
            self.dispatch()

        def do_DELETE(self):
            self.dispatch()

        def dispatch(self):
            authority = f'127.0.0.1:{self.server.server_port}'
            if self.headers.get_all('Host') != [authority] or self.headers.get('Origin') not in (None, f'http://{authority}'):
                return self.output(403, {'error': 'Loopback origin required'})
            if self.path in _STATIC and self.command == 'GET':
                name, mime = _STATIC[self.path]
                return self.output(200, (ASSETS / name).read_bytes(), mime)
            if self.path in ('/resilient.css', '/resilient.js', '/decision_journey.js', '/decision_journey.css') and self.command == 'GET':
                name = self.path[1:]
                mime = 'text/css' if name.endswith('.css') else 'text/javascript'
                return self.output(200, (ASSETS.parents[1] / 'static' / name).read_bytes(), mime + '; charset=utf-8')
            credentials = self.headers.get_all('Authorization', [])
            supplied = credentials[0].encode('latin-1') if len(credentials) == 1 else b''
            if not secrets.compare_digest(supplied, f'Bearer {instance_token}'.encode('ascii')):
                return self.output(401, {'error': 'Research session token required'})
            try:
                status, result = self.api(urlsplit(self.path).path)
            except KeyError:
                status, result = 404, {'error': 'Research resource unavailable'}
            except (ValueError, TypeError, RecursionError, OverflowError, OSError):
                status, result = 400, {'error': 'Invalid request, dataset or replay state'}
            self.output(status, result)

        def api(self, path):
            if path == '/api/datasets' and self.command == 'GET':
                return 200, lab.datasets()
            if path == '/api/experiment-results' and self.command == 'GET':
                summary = ASSETS.parents[1] / 'research_experiments' / 'results' / 'evaluation.json'
                if not summary.is_file():
                    raise KeyError(path)
                with summary.open('rb') as stream:
                    raw = stream.read(1_048_577)
                if len(raw) > 1_048_576:
                    raise ValueError('Experiment summary is oversized')
                results = json.loads(raw)
                if results.get('schema_version') != 1:
                    raise ValueError('Unsupported experiment summary version')
                return 200, results
            if path == '/api/evaluation-labels' and self.command == 'GET':
                audit = ASSETS.parents[1] / 'research_docs' / 'CICIDS2017_Local_Audit.json'
                labels = Counter()
                for source in json.loads(audit.read_text(encoding='utf-8'))['files']:
                    if source['path'].startswith('GeneratedLabelledFlows/'):
                        labels.update(source['labels'])
                return 200, {'collection': 'CICIDS2017 labelled flow audit', 'labels': labels,
                             'mode': 'OFFLINE_GROUND_TRUTH_AGGREGATES'}
            if path == '/api/sessions' and self.command == 'POST':
                payload = parse_json(self.body(1024))
                if type(payload) is not dict or type(payload.get('dataset')) is not str:
                    raise ValueError('Dataset required')
                return 201, {'session': lab.select(payload['dataset'])}
            if path == '/api/uploads' and self.command == 'POST':
                return 201, {'session': lab.upload(self.headers.get('X-Filename'), self.body(MAX_UPLOAD))}
            match = _SESSION.fullmatch(path)
            if match is None:
                raise KeyError(path)
            session, operation, identifier = match.groups()
            replay, now = lab.lookup(session)
            if operation is None and self.command == 'GET':
                return 200, replay.snapshot(now)
            if operation is None and self.command == 'DELETE':
                del lab.sessions[session]
                return 200, {'status': 'REMOVED'}
            if operation == 'control' and identifier is None and self.command == 'POST':
                payload = parse_json(self.body(1024))
                if type(payload) is not dict or type(payload.get('action')) is not str:
                    raise ValueError('Control required')
                replay.command(payload['action'], now, payload.get('speed'))
                return 200, replay.snapshot(now)
            if operation in {'event', 'report'} and identifier and self.command == 'GET':
                detail = replay.detail(identifier, now)
                return 200, anonymous_report(detail) if operation == 'report' else detail
            raise KeyError(path)

    return HTTPServer(('127.0.0.1', port), Handler), instance_token


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--port', type=int, default=8765)
    parser.add_argument('--ardb-root', type=Path, default=Path(r'C:\AVISHKAR-Datasets\ARDB-v1'))
    parser.add_argument('--cicids-root', type=Path, default=Path(r'C:\AVISHKAR-Datasets\CICIDS2017\GeneratedLabelledFlows'))
    args = parser.parse_args()
    server, token = create_server(ReplayLab(args.ardb_root, args.cicids_root), port=args.port)
    with server:
        print(f'Research Lab at http://127.0.0.1:{server.server_port}/', flush=True)
        print(f'One-run Research Lab login token: {token}', flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == '__main__':
    main()
