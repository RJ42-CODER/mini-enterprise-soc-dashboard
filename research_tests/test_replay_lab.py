import csv
from http.client import HTTPConnection
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
import unittest

from research_engine.ardb import _jsonline, generate_scenarios
from research_engine.replay_lab import MAX_RECORDS, MAX_UPLOAD, ReplayLab
from research_engine.research_dashboard import create_server
from test_phase7_offline import FLOW, HEADER


class ReplayFixture(unittest.TestCase):
    def setUp(self):
        self.folder = TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        root = Path(self.folder.name)
        self.demo = root / 'ardb_presentation.jsonl'
        self.demo.write_bytes(''.join(_jsonline(row) for rows, _ in generate_scenarios('presentation') for row in rows).encode())
        traffic = root / 'TrafficLabelling'
        traffic.mkdir()
        self.public = traffic / 'example.csv'
        with self.public.open('w', newline='', encoding='utf-8') as stream:
            writer = csv.writer(stream)
            writer.writerow(HEADER)
            row = FLOW[:8] + (600, 2) + FLOW[10:]
            writer.writerows((row, row[:-1] + ('A DIFFERENT LABEL',)))
        self.now = 0
        self.lab = ReplayLab(root, root, monotonic=lambda: self.now)
        self.row = {'source_ip': '203.0.113.8', 'target_ip': '192.0.2.1', 'packet_count': 700, 'flow_duration_ms': 50,
                    'source_provenance': 'LIVE_LAB', 'label': 'malicious', 'detection_reason': '<script>hidden</script>'}


class ReplayTests(ReplayFixture):
    def test_upload_json_and_jsonl_deny_claimed_provenance(self):
        for name, raw in [('events.json', json.dumps([self.row]).encode()), ('events.jsonl', json.dumps(self.row).encode())]:
            replay, now = self.lab.lookup(self.lab.upload(name, raw))
            event = replay.snapshot(now)['preview'][0]
            self.assertEqual(event['source_provenance'], 'UNVERIFIED_UPLOAD')
            self.assertEqual(event['kind'], 'RAW_FLOW')
            self.assertNotIn('label', event)
            self.assertNotIn('detection_reason', event)
            self.assertFalse(replay.cases)

    def test_uploaded_csv_uses_adapter_without_authoritative_context(self):
        replay, now = self.lab.lookup(self.lab.upload('events.csv', self.public.read_bytes()))
        state = replay.snapshot(now)
        self.assertEqual((state['accepted'], state['rejected']['DUPLICATE_IN_WINDOW']), (1, 1))
        self.assertEqual(state['preview'][0]['source_provenance'], 'UNVERIFIED_UPLOAD')

    def test_schema_and_upload_limits(self):
        for filename, content in [('../events.json', b'[]'), ('file.csv', b'invalid'), ('file.json', b'{'),
                                   ('file.json', b' ' * (MAX_UPLOAD + 1)), ('file.jsonl', b'{}\n' * (MAX_RECORDS + 1)),
                                   ('file.jsonl', b'{"source_ip":"192.0.2.1","source_ip":"192.0.2.2"}')]:
            with self.subTest(filename=filename, size=len(content)), self.assertRaises((ValueError, KeyError)):
                self.lab.upload(filename, content)
        raw = self.public.read_bytes().splitlines()
        with self.assertRaises(ValueError):
            self.lab.upload('oversized.csv', b'\n'.join([raw[0]] + [raw[1]] * (MAX_RECORDS + 1)))

    def test_order_controls_and_reset(self):
        replay, _ = self.lab.lookup(self.lab.select('presentation'))
        replay.command('start', 0)
        self.assertEqual(replay.snapshot(1)['events'], replay.rows[:5])
        replay.command('pause', 1)
        self.assertEqual(replay.snapshot(500)['processed'], 5)
        replay.command('speed', 500, 10)
        replay.command('resume', 500)
        replay.command('stop', 501)
        self.assertEqual(replay.snapshot(999)['processed'], 15)
        replay.command('reset', 999)
        self.assertEqual(replay.snapshot(1000)['processed'], 0)

    def test_expiry_and_session_isolation(self):
        first = self.lab.select('public-0')
        second = self.lab.select('public-0')
        self.assertNotEqual(first, second)
        self.lab.lookup(first)[0].command('start', 0)
        self.now = 1
        self.assertEqual(self.lab.lookup(first)[0].snapshot(self.now)['processed'], 1)
        self.assertEqual(self.lab.lookup(second)[0].snapshot(self.now)['processed'], 0)
        self.now = 1802
        with self.assertRaises(KeyError):
            self.lab.lookup(first)

    def test_fixture_integrity_is_pinned(self):
        self.demo.write_bytes(self.demo.read_bytes() + b' ')
        with self.assertRaises(ValueError):
            self.lab.select('presentation')

    def test_public_detector_and_label_separation(self):
        replay, now = self.lab.lookup(self.lab.select('public-0'))
        replay.command('start', now)
        snapshot = replay.snapshot(1)
        self.assertEqual(snapshot['alerts'], 1)
        self.assertEqual(snapshot['events'][0]['source_provenance'], 'PUBLIC_DATASET')
        detail = replay.detail(snapshot['events'][0]['event_id'], 1)
        self.assertEqual(detail['assessment']['verification']['status'], 'PENDING')
        self.assertFalse(detail['assessment']['live_enforcement_permitted'])
        self.assertNotIn('A DIFFERENT LABEL', json.dumps(detail))


class DashboardHTTPTests(ReplayFixture):
    def test_public_utc_context_is_explained_without_replacing_raw_finding(self):
        _, opened = self.request('/api/sessions', method='POST', data=b'{"dataset":"public-0"}')
        path = '/api/sessions/' + opened['session']
        self.request(path + '/control', method='POST', data=b'{"action":"start"}')
        self.now = 2
        _, replay = self.request(path)
        event = replay['events'][0]
        status, detail = self.request(path + '/event/' + event['event_id'])
        self.assertEqual(status, 200)
        self.assertEqual(detail['assessment']['source_attribution']['reasons'], ['MALFORMED_INPUT'])
        self.assertEqual(detail.get('assessment_applicability', {}).get('source_attribution', {}).get('code'),
                         'OBSERVATION_UTC_UNAVAILABLE')

    def test_public_report_is_bound_to_the_selected_evaluated_observation(self):
        replay, _ = self.lab.lookup(self.lab.select('public-0'))
        replay.command('start', 0)
        event = replay.snapshot(2)['events'][0]
        detail = replay.detail(event['event_id'], 2)
        bound = detail['investigation']['I5_report']['research_assessment']
        self.assertEqual(bound['status'], 'DERIVED_FINDING')
        self.assertEqual(bound['value'], detail['assessment'])

    def test_research_case_is_unavailable_until_all_evidence_replays(self):
        _, result = self.request('/api/sessions', method='POST', data=b'{"dataset":"presentation"}')
        path = '/api/sessions/' + result['session']
        self.request(path + '/control', method='POST', data=b'{"action":"start"}')
        self.now = 1
        self.assertEqual(self.request(path + '/report/case-01')[0], 404)

    def setUp(self):
        super().setUp()
        self.server, self.token = create_server(self.lab, port=0, token='fixture-token')
        self.worker = Thread(target=self.server.serve_forever, daemon=True)
        self.worker.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def request(self, path, *, method='GET', data=None, token=True, headers=None):
        connection = HTTPConnection('127.0.0.1', self.server.server_port, timeout=5)
        params = {} if headers is None else headers.copy()
        if token:
            params['Authorization'] = f'Bearer {self.token}'
        try:
            connection.request(method, path, body=data, headers=params)
            response = connection.getresponse()
            raw = response.read().decode()
            return response.status, raw if not response.getheader('Content-Type', '').startswith('application/json') else json.loads(raw)
        finally:
            connection.close()

    def test_browser_shell_auth_and_loopback_host(self):
        status, html = self.request('/', token=False)
        self.assertEqual(status, 200)
        self.assertIn('Slot C2', html)
        self.assertIn('href="http://127.0.0.1:8443/"', html)
        self.assertIn('rel="noopener noreferrer"', html)
        self.assertNotIn(self.token, html)
        self.assertNotIn('Institute', html)
        self.assertEqual(self.request('/api/datasets', token=False)[0], 401)
        self.assertEqual(self.request('/api/datasets', headers={'Host':'not-loopback.invalid'})[0], 403)
        self.assertEqual(self.request('/api/datasets', headers={'Origin':'http://another.invalid'})[0], 403)
        self.assertEqual(self.request('/api/response-actions', method='POST')[0], 404)

    def test_replay_presentation_api_and_anonymous_export(self):
        status, response = self.request('/api/sessions', method='POST', data=b'{"dataset":"presentation"}')
        self.assertEqual(status, 201)
        path = '/api/sessions/' + response['session']
        self.assertEqual(self.request(path + '/event/case-01')[0], 404)
        status, _ = self.request(path + '/control', method='POST', data=b'{"action":"start"}')
        self.assertEqual(status, 200)
        self.now = 8
        _, snapshot = self.request(path)
        self.assertEqual(snapshot['processed'], 30)
        self.assertEqual(snapshot['research_incidents'], ['case-01', 'case-02', 'case-03'])
        statuses = []
        for case in snapshot['research_incidents']:
            status, detail = self.request(path + '/event/' + case)
            self.assertEqual(status, 200)
            self.assertEqual(detail['investigation']['I5_report']['research_assessment']['status'], 'DERIVED_FINDING')
            self.assertEqual(detail['assessment_scope']['observation_count'], 10)
            self.assertNotIn('hmac_signature',json.dumps(detail['journey']))
            self.assertEqual(bool(detail['journey']['simulation_references']),case != 'case-02')
            status, report = self.request(path + '/report/' + case)
            self.assertEqual(status, 200)
            self.assertEqual(len(report['assessment']), 5)
            self.assertFalse(report['live_enforcement_permitted'])
            self.assertNotIn(detail['event']['source_ip'], json.dumps(report))
            self.assertNotIn(detail['event']['event_id'], json.dumps(report))
            statuses.append(report['assessment']['verification']['status'])
        self.assertEqual(statuses, ['VERIFIED_SAFE_SUCCESS', 'PENDING', 'VERIFIED_HARMFUL'])
        self.assertEqual(self.request(path, method='DELETE')[0], 200)
        self.assertEqual(self.request(path)[0], 404)

    def test_upload_http_bad_requests_and_evaluation_mode(self):
        status, result = self.request('/api/uploads', method='POST', data=json.dumps([self.row]).encode(),
                                      headers={'X-Filename':'events.json'})
        self.assertEqual(status, 201)
        session = '/api/sessions/' + result['session']
        self.assertEqual(self.request(session + '/control', method='POST', data=b'[]')[0], 400)
        self.assertEqual(self.request('/api/uploads', method='POST', data=b'[]', headers={'X-Filename':'../unsafe.json'})[0], 400)
        status, result = self.request('/api/evaluation-labels')
        self.assertEqual(status, 200)
        self.assertEqual(result['mode'], 'OFFLINE_GROUND_TRUTH_AGGREGATES')
        self.assertGreater(result['labels']['BENIGN'], 0)
