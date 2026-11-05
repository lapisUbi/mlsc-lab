from pathlib import Path
import csv
import http.client
import json
import threading
import time

from mlsc_lab import manual_ait
from mlsc_lab.ait_logs import FEATURES
from mlsc_lab.common import Infrastructure, digest, sha, write_json
from mlsc_lab.crypto import keygen
from mlsc_lab.manual_ait_dashboard import DashboardState, Server


def _prepare_fixture(_archive, _acquisition, output, record, index, seed, per_class):
    output = Path(output); record = Path(record); index = Path(index)
    output.parent.mkdir(parents=True, exist_ok=True)
    rows = []
    selected = []
    for number in range(800):
        target = number % 2
        base = 10 + target * 100
        values = [base + (number % 7) + offset for offset in range(10)]
        rows.append([*values, target, number])
        selected.append({'line': number + 1, 'raw_sha256': sha(str(values).encode()), 'group_sha256': sha(f'group-{number}'.encode()), 'target': target})
    with output.open('x', newline='', encoding='ascii') as stream:
        writer = csv.writer(stream, lineterminator='\n')
        writer.writerow([*FEATURES, 'target', 'group_id'])
        writer.writerows(rows)
    write_json(index, {'schema_version': 1, 'member': 'test', 'selected': selected}, exclusive=True)
    metadata = {
        'schema_version': 1,
        'acquisition': {'status': 'verified_official_file', 'archive_sha256': manual_ait.digest(_archive)},
        'sampling': {'seed': seed, 'per_class': per_class, 'rows': len(rows), 'conflicting_rows_removed': 0},
        'sample_sha256': digest(output), 'index_file': index.name, 'index_sha256': digest(index),
    }
    write_json(record, metadata, exclusive=True)
    return metadata


def test_manual_ait_real_train_sign_gate_negative_controls_predict_and_timeline(tmp_path, monkeypatch):
    root = tmp_path / 'manual-root'; root.mkdir()
    archive = root / 'archive.zip'; archive.write_bytes(b'fixed AIT fixture')
    acquisition = root / 'acquisition.json'; acquisition.write_text('{}')
    private = root / 'identity/private.pem'; public = root / 'identity/public.pem'; keygen(private, public)
    monkeypatch.setattr(manual_ait, 'ROOT', root)
    monkeypatch.setattr(manual_ait, 'ARCHIVE', archive)
    monkeypatch.setattr(manual_ait, 'ACQUISITION', acquisition)
    monkeypatch.setattr(manual_ait, 'LATEST', root / '.local/manual-ait/latest.json')
    monkeypatch.setattr(manual_ait, 'verify_ait', lambda *_: {'observed_sha256': digest(archive)})
    monkeypatch.setattr(manual_ait, 'prepare_ait', _prepare_fixture)
    monkeypatch.setattr(manual_ait, '_manual_identity', lambda: {'source_workflow_run_id': 'fixture', 'private': private, 'public': public, 'public_key_sha256': digest(public)})
    monkeypatch.setattr(manual_ait, 'log_run', lambda _experiment, name, *_args, **_kwargs: {'run_id': name + '-fixture', 'experiment_id': 'fixture'})

    events = []
    result = manual_ait.run(event_hook=events.append)
    assert result['status'] == 'verified' and not result['scheduled'] and not result['automatic_delivery']
    assert set(result['models']) == {'logistic_regression', 'mlp_classifier'}
    assert all(model['trained_from_scratch'] and not model['warm_start'] for model in result['models'].values())
    assert len(result['prediction']['predictions']) == 1
    assert result['security_controls']['E2']['reason'] == 'SIGNATURE_OR_INTEGRITY_INVALID'
    assert result['security_controls']['E7']['reason'] == 'POLICY_DATASET'
    assert not result['security_controls']['E2']['loader_called'] and not result['security_controls']['E7']['loader_called']
    finals = [event for event in events if event['state'] != 'started']
    assert [event['stage'] for event in finals] == list(manual_ait.STAGES)
    assert all(event['state'] == 'succeeded' and event['duration_seconds'] >= 0 for event in finals)
    assert all(event['started_utc'] and event['finished_utc'] for event in finals)
    assert json.loads((root / '.local/manual-ait/latest.json').read_text())['manifest'].endswith('/manifest.json')
    predicted = manual_ait.predict_latest()
    assert predicted['status'] == 'success' and len(predicted['prediction']['predictions']) == 1
    saved = manual_ait.history()
    assert len(saved) == 1 and saved[0]['timeline'] and saved[0]['models']['mlp_classifier']['quality_holdout']['f1_attack'] > .95


def test_manual_ait_dashboard_http_repeat_and_failure(tmp_path):
    release = threading.Event()
    def runner(event_hook):
        event_hook({'sequence': 1, 'stage': 'input_verification', 'state': 'started', 'started_utc': '2026-01-01T00:00:00+00:00'})
        release.wait(5)
        event_hook({'sequence': 2, 'stage': 'input_verification', 'state': 'succeeded', 'started_utc': '2026-01-01T00:00:00+00:00', 'finished_utc': '2026-01-01T00:00:01+00:00', 'duration_seconds': 1.0})
        return {'status': 'verified'}
    state = DashboardState(runner=runner, predictor=lambda: {'status': 'success'}, history_reader=lambda: [{'run_id': 'legacy', 'status': 'legacy_workflow', 'timeline': None}])
    server = Server(('127.0.0.1', 0), state)
    thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
    connection = http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=5)
    host = f'127.0.0.1:{server.server_port}'
    connection.request('GET', '/', headers={'Host': host}); response = connection.getresponse()
    page = response.read().decode()
    assert response.status == 200 and 'Ручной AIT' in page
    assert "historyBody=document.getElementById('history')" in page
    assert 'history.replaceChildren()' not in page
    body = json.dumps({'action': 'run'})
    headers = {'Host': host, 'Content-Type': 'application/json', 'X-MLSC-CSRF': state.csrf}
    connection.request('POST', '/api/start', body=body, headers=headers); response = connection.getresponse()
    assert response.status == 202; response.read()
    connection.request('POST', '/api/start', body=body, headers=headers); response = connection.getresponse()
    assert response.status == 409; response.read()
    connection.request('POST', '/api/start', body=json.dumps({'action': 'unknown'}), headers=headers); response = connection.getresponse()
    assert response.status == 400; response.read()
    connection.request('POST', '/api/start', body=body, headers={'Host': host, 'Content-Type': 'application/json'}); response = connection.getresponse()
    assert response.status == 403; response.read()
    release.set()
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline and state.snapshot()['job']['status'] == 'running':
        time.sleep(.02)
    assert state.snapshot()['job']['status'] == 'finished'
    connection.request('GET', '/api/state', headers={'Host': host, 'X-MLSC-CSRF': state.csrf}); response = connection.getresponse()
    snapshot = json.loads(response.read()); assert response.status == 200 and snapshot['history'][0]['timeline'] is None
    connection.close(); server.shutdown(); server.server_close(); thread.join(timeout=5)

    failed = DashboardState(runner=lambda event_hook: (_ for _ in ()).throw(Infrastructure('EXPECTED_FAILURE')), history_reader=lambda: [])
    failed.start('run')
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline and failed.snapshot()['job']['status'] == 'running':
        time.sleep(.02)
    assert failed.snapshot()['job']['status'] == 'failed' and failed.snapshot()['job']['error'] == 'EXPECTED_FAILURE'
