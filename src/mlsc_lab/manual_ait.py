"""Manual AIT workflow: train, sign, C2-admit and predict without scheduling."""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import json
import os
import shutil
import stat
import time

from .activation import ActiveModel
from .ait_logs import prepare as prepare_ait, train as train_ait, verify as verify_ait
from .build import pack, provision_policy
from .common import ROOT, Infrastructure, Rejected, digest, read_json, source_state, unique_id, write_json
from .consumer import consume
from .crypto import backend
from .mutation import mutate
from .tracking import log_run


ARCHIVE = ROOT / 'data/external/ait-lds-v2.1/russellmitchell_no-pcaps.zip'
ACQUISITION = ROOT / 'data/external/ait-lds-v2.1/acquisition.json'
WORKFLOW_LATEST = ROOT / '.local/workflow-latest.json'
LATEST = ROOT / '.local/manual-ait/latest.json'
ALGORITHMS = ('logistic_regression', 'mlp_classifier')
PROMOTION_ALGORITHM = 'mlp_classifier'
SAMPLE_SEED = 20261103
PER_CLASS = 5000
MODEL_ID = 'ait-dns-security-manual'
STAGES = (
    'input_verification', 'dataset_preparation', 'train_logistic_regression',
    'train_mlp_classifier', 'quality_evaluation', 'package', 'signature',
    'policy_provisioning', 'mlsc_c2_admission', 'single_prediction', 'negative_security_controls',
    'mlflow_tracking',
)


def _now():
    return datetime.now(timezone.utc).isoformat()


def _notify(hook, event):
    if hook is not None:
        try:
            hook(event)
        except Exception:
            # A display failure must not change model admission or active state.
            pass


def _timed(hook, stage, operation, details=None):
    started_utc = _now()
    started_ns = time.monotonic_ns()
    _notify(hook, {'stage': stage, 'state': 'started', 'started_utc': started_utc})
    try:
        value = operation()
    except Rejected as exc:
        _notify(hook, {'stage': stage, 'state': 'rejected', 'reason': str(exc), 'started_utc': started_utc, 'finished_utc': _now(), 'duration_seconds': (time.monotonic_ns() - started_ns) / 1e9})
        raise
    except Exception as exc:
        reason = str(exc) if isinstance(exc, Infrastructure) else type(exc).__name__
        _notify(hook, {'stage': stage, 'state': 'error', 'reason': reason, 'started_utc': started_utc, 'finished_utc': _now(), 'duration_seconds': (time.monotonic_ns() - started_ns) / 1e9})
        raise
    extra = details(value) if details else {}
    _notify(hook, {'stage': stage, 'state': 'succeeded', 'started_utc': started_utc, 'finished_utc': _now(), 'duration_seconds': (time.monotonic_ns() - started_ns) / 1e9, **extra})
    return value


def _manual_identity():
    if not WORKFLOW_LATEST.is_file():
        raise Infrastructure('MANUAL_AIT_REQUIRES_COMPLETED_WORKFLOW')
    pointer = read_json(WORKFLOW_LATEST)
    manifest = (ROOT / pointer.get('manifest', '')).resolve()
    if not manifest.is_relative_to(ROOT.resolve()) or not manifest.is_file():
        raise Infrastructure('INVALID_WORKFLOW_POINTER')
    run_id = read_json(manifest).get('run_id')
    if not isinstance(run_id, str):
        raise Infrastructure('INVALID_WORKFLOW_POINTER')
    private = ROOT / '.local/keys' / run_id / 'private.pem'
    public = ROOT / '.local/keys' / run_id / 'public.pem'
    if not private.is_file() or not public.is_file():
        raise Infrastructure('MANUAL_AIT_SIGNING_IDENTITY_MISSING')
    if private.stat().st_uid != os.getuid() or stat.S_IMODE(private.stat().st_mode) != 0o600:
        raise Infrastructure('MANUAL_AIT_PRIVATE_KEY_PERMISSIONS')
    return {'source_workflow_run_id': run_id, 'private': private, 'public': public, 'public_key_sha256': digest(public)}


def _paths(run_id):
    result = ROOT / 'results/manual-ait' / run_id
    result.mkdir(parents=True, exist_ok=False)
    return {
        'data': ROOT / 'data/manual-ait' / run_id,
        'build': ROOT / 'build/manual-ait' / run_id,
        'artifacts': ROOT / 'artifacts/manual-ait' / run_id,
        'result': result,
        'staging': ROOT / '.local/manual-ait/staging' / run_id,
    }


def _training_details(path):
    record = read_json(Path(path) / 'training-record.json')
    return {
        'quality_holdout': record['quality_holdout'],
        'split_diagnostics': record['split_diagnostics'],
        'trained_from_scratch': True,
        'warm_start': False,
    }


def _single_request(training, output):
    request = read_json(Path(training) / 'request.json', 'request')
    value = {'schema_version': 1, 'features': request['features'], 'rows': [request['rows'][0]]}
    write_json(output, value, exclusive=True)
    return output


def _negative_controls(release, alternate, public, policy, request, staging, output, private):
    tampered = output / 'E2-tampered'
    shutil.copytree(release, tampered)
    mutate(tampered, 'model', Path(alternate) / 'model.skops')
    e2 = consume(tampered, public, policy, request, staging / 'E2', mode='C2', verify_only=True)
    if e2['outcome'] != 'admission_rejection' or e2['reason'] != 'SIGNATURE_OR_INTEGRITY_INVALID' or e2['loader_called']:
        raise Infrastructure('MANUAL_AIT_E2_MISMATCH')

    wrong_dataset = output / 'E7-signed-wrong-dataset'
    shutil.copytree(release, wrong_dataset)
    (wrong_dataset / 'signature.json').unlink()
    provenance = read_json(wrong_dataset / 'payload/provenance.json', 'provenance')
    provenance['dataset_sha256'] = '0' * 64
    write_json(wrong_dataset / 'payload/provenance.json', provenance)
    backend('sign', wrong_dataset, private)
    e7 = consume(wrong_dataset, public, policy, request, staging / 'E7', mode='C2', verify_only=True)
    if e7['outcome'] != 'admission_rejection' or e7['reason'] != 'POLICY_DATASET' or e7['loader_called']:
        raise Infrastructure('MANUAL_AIT_E7_MISMATCH')
    return {
        'E2': {key: e2[key] for key in ('outcome', 'reason', 'loader_called', 'release_sha256')},
        'E7': {key: e7[key] for key in ('outcome', 'reason', 'loader_called', 'release_sha256')},
        'matrix': security_matrix(release, tampered, wrong_dataset, public, policy, request, staging / 'matrix'),
    }


def security_matrix(release, tampered, wrong_dataset, public, policy, request, staging):
    """Compare gates on AIT packages without ever deserializing any model.

    C0/C1 acceptance is a research observation, not permission to activate.
    The UI cannot select paths, trust keys, policies or a model-loading mode.
    """
    rows = []
    for scenario, package in (('E1', release), ('E2', tampered), ('E7', wrong_dataset)):
        for mode in ('C0', 'C1', 'C2'):
            if not Path(package).is_dir():
                rows.append({'scenario': scenario, 'mode': mode, 'result': None, 'unavailable_reason': 'AIT_CONTROL_ARTIFACT_MISSING'})
                continue
            result = consume(package, public, policy, request, Path(staging) / scenario / mode,
                             mode=mode, research=mode != 'C2', verify_only=True)
            rows.append({'scenario': scenario, 'mode': mode, 'result': result})
    return {'scope': 'manual_ait_package', 'verification_only': True, 'checked_utc': _now(), 'rows': rows}


def check_latest_security():
    """Read existing AIT variants; no training, signing, key generation or load."""
    manifest_path = _latest_manifest_path()
    manifest = read_json(manifest_path)
    release, public, policy, request = _manifest_inputs(manifest)
    output = ROOT / 'results/manual-ait' / unique_id('security-check')
    controls = manifest_path.parent / 'negative'
    for path in (controls / 'E2-tampered', controls / 'E7-signed-wrong-dataset'):
        if not path.resolve().is_relative_to(ROOT.resolve()):
            raise Infrastructure('INVALID_MANUAL_AIT_POINTER')
    matrix = security_matrix(release, controls / 'E2-tampered', controls / 'E7-signed-wrong-dataset',
                             public, policy, request, ROOT / '.local/manual-ait/security-staging' / output.name)
    matrix.update(run_id=manifest['run_id'], release_id=manifest['release']['release_id'])
    write_json(output / 'matrix.json', matrix, exclusive=True)
    matrix['evidence_path'] = str((output / 'matrix.json').relative_to(ROOT))
    return matrix


def run(event_hook=None):
    timeline = []
    def observe(event):
        recorded = {'sequence': len(timeline) + 1, **event}
        timeline.append(recorded)
        _notify(event_hook, recorded)

    initial = source_state()
    run_id = unique_id('manual-ait')
    paths = _paths(run_id)
    identity = _timed(
        observe, 'input_verification',
        lambda: (_manual_identity(), verify_ait(ARCHIVE, ACQUISITION)),
        lambda value: {'source_workflow_run_id': value[0]['source_workflow_run_id'], 'public_key_sha256': value[0]['public_key_sha256'], 'archive_sha256': value[1]['observed_sha256']},
    )[0]
    sample = paths['data'] / 'ait-dns-balanced.csv'
    record = paths['data'] / 'dataset-record.json'
    index = paths['data'] / 'sample-index.json'
    dataset = _timed(
        observe, 'dataset_preparation',
        lambda: prepare_ait(ARCHIVE, ACQUISITION, sample, record, index, seed=SAMPLE_SEED, per_class=PER_CLASS),
        lambda value: {'sample_sha256': value['sample_sha256'], 'rows': value['sampling']['rows'], 'sample_seed': value['sampling']['seed'], 'conflicting_rows_removed': value['sampling']['conflicting_rows_removed']},
    )
    models = {}
    for algorithm in ALGORITHMS:
        models[algorithm] = _timed(
            observe, 'train_' + algorithm,
            lambda algorithm=algorithm: train_ait(sample, record, paths['build'] / algorithm, algorithm, model_id=MODEL_ID, release_id=run_id + '-' + algorithm.replace('_', '-')),
            _training_details,
        )
    evaluations = _timed(
        observe, 'quality_evaluation',
        lambda: {name: read_json(path / 'training-record.json') for name, path in models.items()},
        lambda value: {'metrics': {name: item['quality_holdout'] for name, item in value.items()}, 'quality_is_admission': False},
    )
    promoted = models[PROMOTION_ALGORITHM]
    release = _timed(observe, 'package', lambda: pack(promoted, paths['artifacts'] / 'candidate-release'), lambda value: {'release': str(value)})
    _timed(observe, 'signature', lambda: backend('sign', release, identity['private']), lambda _value: {'public_key_sha256': identity['public_key_sha256']})
    policy = _timed(
        observe, 'policy_provisioning',
        lambda: provision_policy(promoted, paths['artifacts'] / 'consumer-policy.json'),
        lambda value: {'policy': str(value)},
    )
    request = _single_request(promoted, paths['result'] / 'single-request.json')
    manager = ActiveModel()
    activation = _timed(
        observe, 'mlsc_c2_admission',
        lambda: manager.activate(release, identity['public'], policy, request, paths['staging'] / 'accepted'),
        lambda value: {'activated': value['activated'], 'outcome': value['attempt']['outcome'], 'reason': value['attempt']['reason'], 'release_sha256': value['attempt']['release_sha256'], 'loader_called': value['attempt']['loader_called']},
    )
    if not activation['activated']:
        raise Infrastructure('MANUAL_AIT_ACTIVATION_FAILED')
    prediction = _timed(
        observe, 'single_prediction', lambda: manager.predict(request),
        lambda value: {'release_id': value['release_id'], 'predictions': value['predictions']},
    )
    controls = _timed(
        observe, 'negative_security_controls',
        lambda: _negative_controls(release, models['logistic_regression'], identity['public'], policy, request, paths['staging'], paths['result'] / 'negative', identity['private']),
        lambda value: {'E2': value['E2'], 'E7': value['E7'], 'matrix': value['matrix']},
    )
    def tracking_operation():
        tracked = {}
        for name, path in models.items():
            item = evaluations[name]
            metrics = {key: value for key, value in item['quality_holdout'].items() if isinstance(value, (int, float))}
            tracked[name] = log_run(
                'mlsc-lab-manual-ait', 'manual-' + name,
                {'dataset': 'AIT-LDS-v2.1 DNS security log', 'model': name, 'sample_seed': SAMPLE_SEED, 'manual_run_id': run_id},
                metrics,
                {'task': 'manual_security_log_classification', 'manual_run_id': run_id, 'candidate_for_manual_activation': name == PROMOTION_ALGORITHM, 'admission_outcome': activation['attempt']['outcome']},
                [path / 'training-record.json', path / 'provenance.json', path / 'model.skops'],
            )
        return tracked
    tracking = _timed(observe, 'mlflow_tracking', tracking_operation, lambda value: {'logged_runs': len(value)})
    if source_state() != initial:
        raise Infrastructure('SOURCE_CHANGED_DURING_MANUAL_AIT')
    manifest = {
        'schema_version': 1, 'workflow': 'manual_ait', 'run_id': run_id, 'status': 'verified',
        'source': initial, 'created_utc': _now(), 'scheduled': False, 'automatic_delivery': False,
        'execution_mode': 'local_demo',
        'github_ci': None,
        'dataset': {'archive_sha256': dataset['acquisition']['archive_sha256'], 'sample_sha256': dataset['sample_sha256'], 'sample_seed': SAMPLE_SEED, 'per_class': PER_CLASS, 'fixed_dataset': True},
        'models': {name: {'training': str(path.relative_to(ROOT)), 'quality_holdout': evaluations[name]['quality_holdout'], 'split_diagnostics': evaluations[name]['split_diagnostics'], 'trained_from_scratch': True, 'warm_start': False} for name, path in models.items()},
        'promotion_algorithm': PROMOTION_ALGORITHM,
        'release': {'path': str(release.relative_to(ROOT)), 'policy': str(Path(policy).relative_to(ROOT)), 'public_key': str(identity['public'].relative_to(ROOT)), 'release_id': prediction['release_id'], 'release_sha256': prediction['release_sha256']},
        'single_request': str(request.relative_to(ROOT)), 'prediction': prediction, 'activation': activation,
        'security_controls': controls, 'tracking': tracking, 'timeline': timeline,
        'limitations': ['fixed synthetic AIT testbed; no new data arrival or drift trigger', 'quality metrics are separate from MLSC admission', 'trusted signer can still sign harmful weights'],
    }
    write_json(paths['result'] / 'manifest.json', manifest, exclusive=True)
    latest = {'schema_version': 1, 'manifest': str((paths['result'] / 'manifest.json').relative_to(ROOT))}
    LATEST.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    write_json(LATEST, latest)
    return manifest


def _latest_manifest_path():
    if not LATEST.is_file():
        raise Infrastructure('NO_MANUAL_AIT_RUN')
    pointer = read_json(LATEST)
    manifest = (ROOT / pointer.get('manifest', '')).resolve()
    if not manifest.is_relative_to(ROOT.resolve()) or not manifest.is_file():
        raise Infrastructure('INVALID_MANUAL_AIT_POINTER')
    return manifest


def _latest_manifest():
    return read_json(_latest_manifest_path())


def _manifest_inputs(manifest):
    release = (ROOT / manifest['release']['path']).resolve()
    policy = (ROOT / manifest['release']['policy']).resolve()
    public = (ROOT / manifest['release']['public_key']).resolve()
    request = (ROOT / manifest['single_request']).resolve()
    if any(not path.is_relative_to(ROOT.resolve()) or not path.exists() for path in (release, policy, public, request)):
        raise Infrastructure('INVALID_MANUAL_AIT_POINTER')
    return release, public, policy, request


def predict_latest():
    manifest = _latest_manifest()
    release, public, policy, request = _manifest_inputs(manifest)
    manager = ActiveModel()
    activation = manager.activate(release, public, policy, request, ROOT / '.local/manual-ait/prediction-staging' / unique_id('manual-predict'))
    if not activation['activated']:
        raise Infrastructure('MANUAL_AIT_REVERIFICATION_FAILED')
    return {'status': 'success', 'activation': activation, 'prediction': manager.predict(request)}


def history():
    rows = []
    for path in sorted((ROOT / 'results/manual-ait').glob('manual-ait-*/manifest.json')):
        try:
            item = read_json(path)
            rows.append({key: item.get(key) for key in ('run_id', 'status', 'created_utc', 'dataset', 'models', 'promotion_algorithm', 'release', 'prediction', 'security_controls', 'timeline', 'execution_mode', 'github_ci')})
        except (OSError, Rejected):
            rows.append({'run_id': path.parent.name, 'status': 'invalid_manifest'})
    legacy_pointer = WORKFLOW_LATEST
    if legacy_pointer.is_file():
        try:
            pointer = read_json(legacy_pointer)
            legacy = read_json(ROOT / pointer['manifest'])
            rows.insert(0, {'run_id': legacy.get('run_id'), 'status': 'legacy_workflow', 'created_utc': None, 'dataset': legacy.get('datasets', {}).get('ait_lds_v2_1'), 'models': {}, 'timeline': None, 'historical_note': 'Stages and durations were not recorded.'})
        except (OSError, Rejected, KeyError):
            pass
    return rows


def main(argv=None):
    import argparse
    parser = argparse.ArgumentParser(description='Manual AIT train/sign/admit/predict workflow')
    parser.add_argument('command', choices=('run', 'predict', 'history'))
    args = parser.parse_args(argv)
    try:
        value = run() if args.command == 'run' else (predict_latest() if args.command == 'predict' else {'history': history()})
        print(json.dumps(value, ensure_ascii=False, sort_keys=True))
        return 0
    except (Infrastructure, Rejected) as exc:
        print(json.dumps({'status': 'failed', 'reason': str(exc)}, ensure_ascii=False, sort_keys=True))
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
