from datetime import datetime, timedelta, timezone
from pathlib import Path
import csv
import http.client
import json
import shutil
import threading
import time

import numpy as np
import pytest

from mlsc_lab import continuous_training as ct
from mlsc_lab import classification_attack_demo as attack_demo
from mlsc_lab.ct_serving import CTServingState, Server
from mlsc_lab.mutation import mutate
from mlsc_lab.ait_logs import FEATURES, train as train_ait
from mlsc_lab.common import Infrastructure, digest, sha, source_state, write_json


def _candidate_training(root, algorithm, release_id):
    sample = root / 'sample.csv'
    index = root / 'sample-index.json'
    record = root / 'dataset-record.json'
    root.mkdir(parents=True, exist_ok=True)
    rows = []
    selected = []
    for number in range(800):
        target = number % 2
        base = 10 + target * 100
        features = [base + (number % 7) + offset for offset in range(10)]
        group_id = number
        rows.append([*features, target, group_id])
        selected.append({'line': number + 1, 'raw_sha256': sha(str(rows[-1]).encode()), 'group_sha256': sha(f'group-{number}'.encode()), 'target': target})
    with sample.open('x', newline='', encoding='ascii') as stream:
        writer = csv.writer(stream, lineterminator='\n')
        writer.writerow([*FEATURES, 'target', 'group_id'])
        writer.writerows(rows)
    write_json(index, {'schema_version': 1, 'member': 'test', 'selected': selected}, exclusive=True)
    write_json(record, {
        'schema_version': 1,
        'acquisition': {'status': 'verified_official_file'},
        'sampling': {'seed': 20261103},
        'sample_sha256': digest(sample),
        'index_file': index.name,
        'index_sha256': digest(index),
    }, exclusive=True)
    return train_ait(sample, record, root / algorithm, algorithm, model_id=ct.MODEL_ID, release_id=release_id)


@pytest.fixture
def ct_lab(tmp_path, monkeypatch):
    state = tmp_path / 'state'
    archive = tmp_path / 'archive.zip'
    acquisition = tmp_path / 'acquisition.json'
    archive.write_bytes(b'test fixture')
    acquisition.write_text('{}')
    monkeypatch.setattr(ct, 'verify_ait', lambda *_: {'status': 'verified_test_fixture'})
    initialized = ct.initialize(state, archive, acquisition)
    primary = _candidate_training(state / 'candidates/primary', 'mlp_classifier', 'ct-primary')
    alternate = _candidate_training(state / 'candidates/alternate', 'logistic_regression', 'ct-alternate')
    dataset = {'acquisition': {'archive_sha256': ct.AIT_SHA256}, 'sample_sha256': digest(state / 'candidates/primary/sample.csv')}
    monkeypatch.setattr(ct, '_train_candidates', lambda *_args, **_kwargs: (dataset, {'logistic_regression': alternate, 'mlp_classifier': primary}))
    def run_paths(run_id):
        base = state / 'runs' / run_id
        result = base / 'result'
        result.mkdir(parents=True)
        return base / 'data', base / 'build', base / 'artifacts', result
    monkeypatch.setattr(ct, '_training_paths', run_paths)
    monkeypatch.setattr(ct, 'log_run', lambda experiment, name, params, metrics, tags, artifacts: {'run_id': name + '-test', 'experiment_id': 'test'})
    return state, archive, acquisition, initialized


def test_real_repeating_ct_positive_not_due_and_tamper_retains_active(ct_lab):
    state, archive, acquisition, _ = ct_lab
    positive = ct.run(state, archive, acquisition, force=True)
    assert positive['status'] == 'activated' and positive['exit_code'] == 0, positive['activation']
    assert positive['classification_only'] and not positive['regression_started']
    active = json.loads((state / 'consumer/active.json').read_text())
    repeat = ct.run(state, archive, acquisition)
    assert repeat['status'] == 'not_due' and repeat['active_reverification']['activated']
    negative = ct.run(state, archive, acquisition, force=True, simulate_tamper=True)
    assert negative['status'] == 'rejected' and negative['exit_code'] == 2
    assert negative['activation']['attempt']['reason'] == 'SIGNATURE_OR_INTEGRITY_INVALID'
    assert negative['active_unchanged_on_rejection']
    assert json.loads((state / 'consumer/active.json').read_text()) == active
    prediction = ct.predict(state)
    assert prediction['status'] == 'success'
    assert prediction['prediction']['release_id'] == active['release_id']


def test_infrastructure_failure_is_not_reported_as_rejection(ct_lab, monkeypatch):
    state, archive, acquisition, _ = ct_lab
    positive = ct.run(state, archive, acquisition, force=True)
    active = json.loads((state / 'consumer/active.json').read_text())
    monkeypatch.setattr(ct.ActiveModel, 'activate', lambda *_args, **_kwargs: {
        'activated': False,
        'attempt': {'outcome': 'infrastructure_failure', 'reason': 'BACKEND_UNAVAILABLE_OR_TIMEOUT', 'release_sha256': None},
        'active': None,
    })
    failed = ct.run(state, archive, acquisition, force=True)
    assert positive['status'] == 'activated'
    assert failed['status'] == 'infrastructure_failure' and failed['exit_code'] == 1
    assert not failed['active_unchanged_on_rejection']
    assert json.loads((state / 'consumer/active.json').read_text()) == active


def test_scheduled_reverification_failure_does_not_retrain(ct_lab, monkeypatch):
    state, archive, acquisition, _ = ct_lab
    positive = ct.run(state, archive, acquisition, force=True)
    active = json.loads((state / 'consumer/active.json').read_text())
    monkeypatch.setattr(ct, '_activate_pointer', lambda *_args, **_kwargs: {
        'activated': False,
        'attempt': {'outcome': 'infrastructure_failure', 'reason': 'BACKEND_UNAVAILABLE_OR_TIMEOUT'},
        'active': active,
    })
    monkeypatch.setattr(ct, '_train_candidates', lambda *_args, **_kwargs: pytest.fail('not-due failure must not retrain'))
    failed = ct.run(state, archive, acquisition)
    assert positive['status'] == 'activated'
    assert failed['status'] == 'infrastructure_failure' and failed['exit_code'] == 1
    assert failed['active_unchanged'] and failed['active_after'] == active
    assert json.loads((state / 'consumer/active.json').read_text()) == active


def test_unmapped_read_only_namespace_ancestor_is_safe(monkeypatch):
    import mlsc_lab.staging as staging
    class Stat:
        st_uid = 65534
        st_mode = 0o040755
    monkeypatch.setattr(staging, '_uid_mapped', lambda uid: False)
    assert staging._safe_protected_ancestor(Stat())
    Stat.st_mode = 0o040777
    assert not staging._safe_protected_ancestor(Stat())


def test_due_time_proves_recurring_trigger():
    config = {'retrain_interval_hours': 168}
    now = datetime.now(timezone.utc)
    active = {'activated_utc': (now - timedelta(hours=169)).isoformat()}
    assert ct._next_due(active, config) < now
    active['activated_utc'] = (now - timedelta(hours=1)).isoformat()
    assert ct._next_due(active, config) > now


def test_trust_change_requires_explicit_reinitialization(ct_lab):
    state, archive, acquisition, _ = ct_lab
    trust_path = state / 'consumer/trust.json'
    trust = json.loads(trust_path.read_text())
    trust['source_tree_sha256'] = '0' * 64
    write_json(trust_path, trust)
    with pytest.raises(Infrastructure, match='CT_TRUST_CONFIGURATION_MISMATCH'):
        ct._trusted(ct._paths(state), archive, acquisition)


def test_explicit_trust_refresh_preserves_identity(ct_lab, monkeypatch):
    state, archive, acquisition, initialized = ct_lab
    original = initialized['trust']
    monkeypatch.setattr(ct, 'source_state', lambda: {'tree_sha256': 'a' * 64, 'commit': 'test'})
    refreshed = ct.initialize(state, archive, acquisition, refresh_trust=True)['trust']
    for key in ('model_id', 'builder_id', 'public_key_sha256', 'dataset_archive_sha256'):
        assert refreshed[key] == original[key]
    assert refreshed['source_tree_sha256'] == 'a' * 64
    assert refreshed['previous_created_utc'] == original['created_utc']


def test_trust_refresh_cannot_rotate_consumer_identity(ct_lab, monkeypatch):
    state, archive, acquisition, _ = ct_lab
    trust_path = state / 'consumer/trust.json'
    trust = json.loads(trust_path.read_text())
    trust['builder_id'] = 'unexpected-builder'
    write_json(trust_path, trust)
    monkeypatch.setattr(ct, 'source_state', lambda: {'tree_sha256': 'b' * 64, 'commit': 'test'})
    with pytest.raises(Infrastructure, match='CT_TRUST_REFRESH_IDENTITY_CHANGE_FORBIDDEN'):
        ct.initialize(state, archive, acquisition, refresh_trust=True)


def test_measured_classifier_substitution_c0_vs_c2_retains_active(ct_lab, tmp_path, monkeypatch):
    state, archive, acquisition, _ = ct_lab
    positive = ct.run(state, archive, acquisition, force=True)
    active = json.loads((state / 'consumer/active.json').read_text())
    training = Path(active['request']).resolve().parent
    record = json.loads((training / 'training-record.json').read_text())
    sample = state / 'candidates/primary/sample.csv'
    rows = list(csv.reader(sample.open(newline='', encoding='ascii')))[1:]
    Xtest = np.asarray([[float(value) for value in row[:10]] for row in rows[:200]])
    ytest = np.asarray([int(row[-2]) for row in rows[:200]])
    monkeypatch.setattr(attack_demo, 'ROOT', tmp_path)
    monkeypatch.setattr(attack_demo, '_heldout', lambda _active: (Xtest, ytest, record, sample))
    result = attack_demo.run(state)['summary']
    assert positive['status'] == 'activated'
    assert result['simulation']['controlled']
    assert result['simulation']['attack_type'] == 'post_signature_model_substitution'
    assert not result['simulation']['scenario_label_is_model_output']
    assert result['no_gate']['loader_called'] and result['no_gate']['outcome'] == 'success'
    assert result['c2']['outcome'] == 'admission_rejection'
    assert result['c2']['reason'] == 'SIGNATURE_OR_INTEGRITY_INVALID'
    assert not result['c2']['loader_called']
    assert result['no_gate']['release_sha256'] == result['c2']['release_sha256'] == result['same_tampered_release_sha256']
    assert result['protected_activation']['active_unchanged']
    tampered = result['same_holdout']['tampered_no_gate']
    assert tampered['missed_attacks'] == tampered['attack_rows']
    assert json.loads((state / 'consumer/active.json').read_text()) == active
    report = Path(tmp_path, 'results/continuous-training', result['run_id'], 'report.html').read_text()
    assert 'не вывод модели' in report


def test_running_ct_consumer_applies_verified_update_and_rejects_tamper(ct_lab, tmp_path, monkeypatch):
    state, archive, acquisition, _ = ct_lab
    first = ct.run(state, archive, acquisition, force=True)
    serving = CTServingState(state, tmp_path / 'serving-staging', tmp_path / 'serving-events')
    serving.start_watch(0.1)
    first_active = serving.status()['active']
    assert first['status'] == 'activated' and first_active['release_id'] == first['active_after']['release_id']
    server = Server(('127.0.0.1', 0), serving)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    connection = http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=5)
    connection.request('GET', '/', headers={'Host': f'127.0.0.1:{server.server_port}'})
    response = connection.getresponse()
    assert response.status == 200 and 'CT → MLSC' in response.read().decode()
    body = json.dumps({'action': 'status'})
    connection.request('POST', '/api/action', body=body, headers={'Host': f'127.0.0.1:{server.server_port}', 'Content-Type': 'application/json', 'X-MLSC-CSRF': serving.csrf})
    response = connection.getresponse()
    assert response.status == 200 and json.loads(response.read())['ok']
    connection.close(); server.shutdown(); server.server_close(); thread.join(timeout=5)

    primary = _candidate_training(state / 'candidates/update-primary', 'mlp_classifier', 'ct-update-primary')
    alternate = _candidate_training(state / 'candidates/update-alternate', 'logistic_regression', 'ct-update-alternate')
    dataset = {'acquisition': {'archive_sha256': ct.AIT_SHA256}, 'sample_sha256': digest(state / 'candidates/update-primary/sample.csv')}
    monkeypatch.setattr(ct, '_train_candidates', lambda *_args, **_kwargs: (dataset, {'logistic_regression': alternate, 'mlp_classifier': primary}))
    second = ct.run(state, archive, acquisition, force=True)
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline and serving.status()['active']['release_id'] != second['active_after']['release_id']:
        time.sleep(0.05)
    second_active = serving.status()['active']
    assert second['status'] == 'activated'
    assert second_active['release_id'] == second['active_after']['release_id'] != first_active['release_id']
    assert serving.action('predict')['prediction']['release_id'] == second_active['release_id']

    original_pointer = json.loads((state / 'consumer/active.json').read_text())
    tampered_release = state / 'tampered-delivery'
    shutil.copytree(original_pointer['release'], tampered_release)
    mutate(tampered_release, 'model', alternate / 'model.skops')
    tampered_pointer = {**original_pointer, 'release': str(tampered_release), 'release_sha256': digest(tampered_release / 'payload/model.skops')}
    ct._atomic_json(state / 'consumer/active.json', tampered_pointer)
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        delivery = serving.status()['last_delivery']
        if delivery and delivery['outcome'] == 'admission_rejection':
            break
        time.sleep(0.05)
    delivery = serving.status()['last_delivery']
    serving.stop_watch()
    assert delivery['reason'] == 'SIGNATURE_OR_INTEGRITY_INVALID'
    assert delivery['active_unchanged_on_failure']
    assert serving.status()['active'] == second_active
    assert serving.action('predict')['prediction']['release_id'] == second_active['release_id']

    redirected_key = {**original_pointer, 'public_key': str(state / 'consumer/trust.json')}
    ct._atomic_json(state / 'consumer/active.json', redirected_key)
    key_result = serving.refresh(force=True)
    assert key_result['outcome'] == 'infrastructure_failure'
    assert key_result['reason'] == 'CT_ACTIVE_POINTER_TRUST_REDIRECT'
    assert key_result['active_unchanged_on_failure'] and serving.status()['active'] == second_active

    permissive_policy = state / 'permissive-policy.json'
    policy = json.loads(Path(original_pointer['policy']).read_text())
    policy['builder_ids'].append('untrusted-builder')
    write_json(permissive_policy, policy)
    redirected_policy = {**original_pointer, 'policy': str(permissive_policy)}
    ct._atomic_json(state / 'consumer/active.json', redirected_policy)
    policy_result = serving.refresh(force=True)
    assert policy_result['outcome'] == 'admission_rejection'
    assert policy_result['reason'] == 'CT_SERVING_POLICY_NOT_PINNED'
    assert policy_result['active_unchanged_on_failure'] and serving.status()['active'] == second_active
    events = (tmp_path / 'serving-events/delivery-events.jsonl').read_text().splitlines()
    assert len(events) >= 5 and all(json.loads(line)['at_utc'] for line in events)


def test_systemd_units_are_persistent_and_classification_only(ct_lab, tmp_path, monkeypatch):
    state, *_ = ct_lab
    calls = []
    class Result:
        returncode = 0
        stdout = 'enabled\n'
        stderr = ''
    monkeypatch.setattr(ct, '_systemctl', lambda *args, **kwargs: calls.append(args) or Result())
    monkeypatch.setattr(ct, 'schedule_status', lambda: {'enabled': {'returncode': 0, 'value': 'enabled'}, 'active': {'returncode': 0, 'value': 'active'}})
    result = ct.install_schedule(state, tmp_path / 'config', enable=True)
    service = Path(result['service']).read_text()
    timer = Path(result['timer']).read_text()
    assert 'ExecStart=' in service and 'ct-run' in service and 'regression' not in service.lower()
    assert 'OnCalendar=daily' in timer and 'Persistent=true' in timer and 'RandomizedDelaySec=15m' in timer
    assert calls == [('daemon-reload',), ('enable', '--now', 'mlsc-ct.timer')]


def test_current_ct_config_is_valid_and_weekly_under_daily_check():
    config = ct._config()
    assert config['schedule'] == 'daily'
    assert config['retrain_interval_hours'] == 168
    assert config['promotion_algorithm'] in config['algorithms']
    assert source_state()['tree_sha256']
