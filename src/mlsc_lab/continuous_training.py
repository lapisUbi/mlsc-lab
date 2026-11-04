"""Recurring classification-only CT with an independently initialized trust root."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import argparse
import fcntl
import json
import os
import shutil
import stat
import subprocess
import sys

from .activation import ActiveModel
from .ait_logs import SHA256 as AIT_SHA256, prepare as prepare_ait, train as train_ait, verify as verify_ait
from .build import pack, provision_policy
from .common import ROOT, Infrastructure, Rejected, canonical, digest, read_json, sha, source_state, unique_id, validate, write_json
from .crypto import backend, keygen
from .mutation import mutate
from .tracking import log_run


DEFAULT_STATE = ROOT / '.local/continuous-training'
DEFAULT_ARCHIVE = ROOT / 'data/external/ait-lds-v2.1/russellmitchell_no-pcaps.zip'
DEFAULT_ACQUISITION = ROOT / 'data/external/ait-lds-v2.1/acquisition.json'
CONFIG = ROOT / 'configs/continuous_training.json'
MODEL_ID = 'ait-dns-security-ct'
BUILDER_ID = 'local-trusted-builder-v1'
MANAGED_MARKER = '# Managed by MLSC lab continuous training.\n'


def _now():
    return datetime.now(timezone.utc).isoformat()


def _private_dir(path):
    path = Path(path)
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.is_symlink() or path.stat().st_uid != os.getuid():
        raise Infrastructure('CT_STATE_OWNERSHIP')
    mode = stat.S_IMODE(path.stat().st_mode)
    if mode != 0o700:
        os.chmod(path, 0o700)
    return path


def _atomic_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + '.' + unique_id('tmp'))
    try:
        write_json(temporary, value, exclusive=True)
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def _config():
    value = validate(read_json(CONFIG), 'continuous_training')
    if value['promotion_algorithm'] not in value['algorithms']:
        raise Infrastructure('CT_PROMOTION_ALGORITHM_NOT_TRAINED')
    return value


def _paths(state_root=DEFAULT_STATE):
    state = Path(state_root).resolve()
    return {
        'state': state,
        'signer': state / 'signer',
        'consumer': state / 'consumer',
        'private': state / 'signer/private.pem',
        'signer_public': state / 'signer/public.pem',
        'public': state / 'consumer/public.pem',
        'trust': state / 'consumer/trust.json',
        'active': state / 'consumer/active.json',
        'last': state / 'last-run.json',
        'lock': state / 'ct.lock',
    }


def initialize(state_root=DEFAULT_STATE, archive=DEFAULT_ARCHIVE, acquisition=DEFAULT_ACQUISITION, *, refresh_trust=False):
    """One-time operator action: establish signer key and consumer trust separately."""
    paths = _paths(state_root)
    for name in ('state', 'signer', 'consumer'):
        _private_dir(paths[name])
    verify_ait(archive, acquisition)
    key_status = keygen(paths['private'], paths['signer_public'])
    if not paths['public'].exists():
        shutil.copyfile(paths['signer_public'], paths['public'])
    elif paths['public'].read_bytes() != paths['signer_public'].read_bytes():
        raise Infrastructure('CT_CONSUMER_KEY_MISMATCH')
    trust = {
        'schema_version': 1,
        'created_utc': _now(),
        'model_id': MODEL_ID,
        'builder_id': BUILDER_ID,
        'public_key_sha256': digest(paths['public']),
        'dataset_archive_sha256': AIT_SHA256,
        'source_tree_sha256': source_state()['tree_sha256'],
        'config_sha256': digest(CONFIG),
        'allowed_algorithms': _config()['algorithms'],
        'minimum_f1_attack': _config()['minimum_f1_attack'],
        'retrain_interval_hours': _config()['retrain_interval_hours'],
        'note': 'This pins local CT trust. It does not make a compromised trusted builder safe.',
    }
    if paths['trust'].exists():
        existing = read_json(paths['trust'])
        stable = {k: v for k, v in trust.items() if k != 'created_utc'}
        if any(existing.get(key) != value for key, value in stable.items()):
            if not refresh_trust:
                raise Infrastructure('CT_TRUST_EXISTS_NO_AUTOMATIC_ROTATION')
            immutable = ('model_id', 'builder_id', 'public_key_sha256', 'dataset_archive_sha256')
            if any(existing.get(key) != trust.get(key) for key in immutable):
                raise Infrastructure('CT_TRUST_REFRESH_IDENTITY_CHANGE_FORBIDDEN')
            trust['previous_created_utc'] = existing.get('created_utc')
            trust['refresh_reason'] = 'operator-approved source/config review; signer identity and dataset pin unchanged'
            _atomic_json(paths['trust'], trust)
        else:
            trust = existing
    else:
        write_json(paths['trust'], trust, exclusive=True)
    return {'status': 'initialized', 'key': key_status, 'state_root': str(paths['state']), 'trust': trust}


def _trusted(paths, archive, acquisition):
    if not all(paths[name].is_file() for name in ('private', 'signer_public', 'public', 'trust')):
        raise Infrastructure('CT_NOT_INITIALIZED_RUN_MLSC_CT_INIT')
    keygen(paths['private'], paths['signer_public'])
    if paths['signer_public'].read_bytes() != paths['public'].read_bytes():
        raise Infrastructure('CT_CONSUMER_KEY_MISMATCH')
    trust = read_json(paths['trust'])
    config = _config()
    current = source_state()
    required = {
        'schema_version': 1,
        'model_id': MODEL_ID,
        'builder_id': BUILDER_ID,
        'public_key_sha256': digest(paths['public']),
        'dataset_archive_sha256': AIT_SHA256,
        'source_tree_sha256': current['tree_sha256'],
        'config_sha256': digest(CONFIG),
        'allowed_algorithms': config['algorithms'],
        'minimum_f1_attack': config['minimum_f1_attack'],
        'retrain_interval_hours': config['retrain_interval_hours'],
    }
    if any(trust.get(key) != value for key, value in required.items()):
        raise Infrastructure('CT_TRUST_CONFIGURATION_MISMATCH')
    verify_ait(archive, acquisition)
    return trust, config, current


def _trigger_fingerprint(config, current):
    return sha(canonical({
        'dataset_archive_sha256': AIT_SHA256,
        'source_tree_sha256': current['tree_sha256'],
        'config_sha256': digest(CONFIG),
        'sample_seed': config['sample_seed'],
        'per_class': config['per_class'],
    }))


def _next_due(active, config):
    if not active:
        return None
    try:
        activated = datetime.fromisoformat(active['activated_utc'])
    except (KeyError, TypeError, ValueError) as exc:
        raise Infrastructure('CT_ACTIVE_POINTER_INVALID') from exc
    if activated.tzinfo is None:
        raise Infrastructure('CT_ACTIVE_POINTER_INVALID')
    return activated + timedelta(hours=config['retrain_interval_hours'])


def _activate_pointer(paths, active, label):
    manager = ActiveModel()
    return manager.activate(
        active['release'], active['public_key'], active['policy'], active['request'],
        paths['state'] / 'reverification-staging' / label,
    )


def _training_paths(run_id):
    data_root = ROOT / 'data/continuous-training' / run_id
    build_root = ROOT / 'build/continuous-training' / run_id
    artifact_root = ROOT / 'artifacts/continuous-training' / run_id
    result_root = ROOT / 'results/continuous-training' / run_id
    result_root.mkdir(parents=True, exist_ok=False)
    return data_root, build_root, artifact_root, result_root


def _train_candidates(run_id, config, archive, acquisition, data_root, build_root):
    sample = data_root / 'ait-dns-balanced.csv'
    record = data_root / 'dataset-record.json'
    index = data_root / 'sample-index.json'
    dataset = prepare_ait(archive, acquisition, sample, record, index, seed=config['sample_seed'], per_class=config['per_class'])
    candidates = {}
    for algorithm in config['algorithms']:
        release_id = run_id + '-' + algorithm.replace('_', '-')
        candidates[algorithm] = train_ait(sample, record, build_root / algorithm, algorithm, model_id=MODEL_ID, release_id=release_id)
    return dataset, candidates


def _validate_candidate(training, trust, config):
    record = read_json(Path(training) / 'training-record.json')
    provenance = record.get('provenance', {})
    if provenance.get('model_id') != trust['model_id'] or provenance.get('builder_id') != trust['builder_id']:
        raise Infrastructure('CT_CANDIDATE_IDENTITY_MISMATCH')
    model_family = provenance.get('model_spec', {}).get('family')
    if model_family not in trust['allowed_algorithms']:
        raise Infrastructure('CT_CANDIDATE_ALGORITHM_NOT_ALLOWED')
    if provenance.get('source', {}).get('tree_sha256') != trust['source_tree_sha256']:
        raise Infrastructure('CT_CANDIDATE_SOURCE_NOT_APPROVED')
    if provenance.get('log_data_config', {}).get('source_archive_sha256') != trust['dataset_archive_sha256']:
        raise Infrastructure('CT_CANDIDATE_DATASET_NOT_APPROVED')
    quality = record.get('quality_holdout', {})
    f1 = quality.get('f1_attack')
    if not isinstance(f1, (int, float)) or f1 < config['minimum_f1_attack']:
        raise Infrastructure('CT_CANDIDATE_QUALITY_BELOW_THRESHOLD')
    return record


def _pointer(paths, release, policy, request, activation, run_id, trigger):
    return {
        'schema_version': 1,
        'ct_run_id': run_id,
        'trigger_fingerprint': trigger,
        'activated_utc': _now(),
        'release': str(Path(release).resolve()),
        'policy': str(Path(policy).resolve()),
        'request': str(Path(request).resolve()),
        'public_key': str(paths['public']),
        'release_id': activation['active']['release_id'],
        'release_sha256': activation['active']['release_sha256'],
        'verification_status': activation['active']['verification_status'],
    }


def _active_snapshot(paths):
    return read_json(paths['active']) if paths['active'].is_file() else None


def run(state_root=DEFAULT_STATE, archive=DEFAULT_ARCHIVE, acquisition=DEFAULT_ACQUISITION, *, force=False, simulate_tamper=False):
    """Execute one scheduled check; unchanged inputs are an observable no-op."""
    paths = _paths(state_root)
    _private_dir(paths['state'])
    with paths['lock'].open('a+b') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return {'status': 'already_running', 'exit_code': 0}
        trust, config, current = _trusted(paths, archive, acquisition)
        trigger = _trigger_fingerprint(config, current)
        active_before = _active_snapshot(paths)
        due = _next_due(active_before, config)
        if not force and active_before and active_before.get('trigger_fingerprint') == trigger and due and datetime.now(timezone.utc) < due:
            reverification = _activate_pointer(paths, active_before, unique_id('scheduled-check'))
            if reverification['activated']:
                result = {
                    'status': 'not_due', 'exit_code': 0, 'trigger_fingerprint': trigger,
                    'active': active_before, 'checked_utc': _now(), 'next_retraining_utc': due.isoformat(),
                    'active_reverification': reverification,
                }
                _atomic_json(paths['last'], result)
                return result
            attempt = reverification['attempt']
            rejected = attempt['outcome'] == 'admission_rejection'
            result = {
                'status': 'rejected' if rejected else 'infrastructure_failure',
                'exit_code': 2 if rejected else 1,
                'classification_only': True,
                'regression_started': False,
                'trigger_fingerprint': trigger,
                'active_before': active_before,
                'active_after': active_before,
                'active_unchanged': True,
                'checked_utc': _now(),
                'next_retraining_utc': due.isoformat(),
                'active_reverification': reverification,
                'retry': 'next daily timer run or explicit ct-run',
            }
            _atomic_json(paths['last'], result)
            return result

        run_id = unique_id('ct')
        data_root, build_root, artifact_root, result_root = _training_paths(run_id)
        dataset, candidates = _train_candidates(run_id, config, archive, acquisition, data_root, build_root)
        for training in candidates.values():
            _validate_candidate(training, trust, config)
        promoted = candidates[config['promotion_algorithm']]
        alternate_name = next((name for name in config['algorithms'] if name != config['promotion_algorithm']), None)
        alternate = candidates[alternate_name] if alternate_name else promoted
        release = pack(promoted, artifact_root / 'candidate-release')
        backend('sign', release, paths['private'])
        policy = provision_policy(promoted, artifact_root / 'consumer-policy.json')
        request = Path(promoted) / 'request.json'
        if simulate_tamper:
            mutate(release, 'model', Path(alternate) / 'model.skops')

        manager = ActiveModel()
        activation = manager.activate(release, paths['public'], policy, request, paths['state'] / 'staging' / run_id)
        active_after = active_before
        if activation['activated']:
            active_after = _pointer(paths, release, policy, request, activation, run_id, trigger)

        tracking = []
        for name, training in candidates.items():
            record = read_json(Path(training) / 'training-record.json')
            metrics = {k: v for k, v in record['quality_holdout'].items() if isinstance(v, (int, float))}
            tracking.append(log_run(
                'mlsc-lab-continuous-training',
                'ct-' + name,
                {'dataset': 'AIT-LDS-v2.1 DNS security log', 'model': name, 'trigger_fingerprint': trigger},
                metrics,
                {
                    'task': 'security_log_classification_ct',
                    'ct_run_id': run_id,
                    'candidate_for_promotion': name == config['promotion_algorithm'],
                    'admission_outcome': activation['attempt']['outcome'],
                    'admission_reason': activation['attempt']['reason'],
                    'simulate_tamper': simulate_tamper,
                    'trusted_builder_limitation': 'signature does not prove benign weights',
                },
                [Path(training) / 'training-record.json', Path(training) / 'provenance.json', Path(training) / 'model.skops'],
            ))

        success = activation['activated']
        outcome = activation['attempt']['outcome']
        result_status = 'activated' if success else ('rejected' if outcome == 'admission_rejection' else 'infrastructure_failure')
        exit_code = 0 if success else (2 if outcome == 'admission_rejection' else 1)
        result = {
            'schema_version': 1,
            'status': result_status,
            'exit_code': exit_code,
            'run_id': run_id,
            'trigger': {'kind': 'recurring_interval', 'fingerprint': trigger, 'forced': force, 'retrain_interval_hours': config['retrain_interval_hours']},
            'classification_only': True,
            'regression_started': False,
            'dataset': {'archive_sha256': dataset['acquisition']['archive_sha256'], 'sample_sha256': dataset['sample_sha256']},
            'promotion_algorithm': config['promotion_algorithm'],
            'quality_threshold_f1_attack': config['minimum_f1_attack'],
            'activation': activation,
            'active_before': active_before,
            'active_after': active_after,
            'active_unchanged_on_rejection': outcome == 'admission_rejection' and active_before == active_after,
            'tracking': tracking,
            'limitations': ['trusted builder can still sign poisoned weights with allowed claims', 'AIT-LDS is a synthetic testbed, not production SIEM traffic'],
        }
        if success:
            _atomic_json(paths['active'], active_after)
        write_json(result_root / 'manifest.json', result, exclusive=True)
        _atomic_json(paths['last'], result)
        return result


def predict(state_root=DEFAULT_STATE):
    paths = _paths(state_root)
    active = _active_snapshot(paths)
    if active is None:
        raise Infrastructure('CT_NO_ACTIVE_MODEL')
    for key in ('release', 'policy', 'request', 'public_key'):
        candidate = Path(active[key]).resolve()
        if not candidate.exists() or not (candidate.is_relative_to(ROOT.resolve()) or candidate.is_relative_to(paths['state'])):
            raise Infrastructure('CT_ACTIVE_POINTER_INVALID')
    manager = ActiveModel()
    activation = manager.activate(active['release'], active['public_key'], active['policy'], active['request'], paths['state'] / 'prediction-staging' / unique_id('activation'))
    if not activation['activated']:
        raise Infrastructure('CT_ACTIVE_REVERIFICATION_FAILED')
    return {'status': 'success', 'activation': activation, 'prediction': manager.predict(active['request'])}


def _systemd_escape(value):
    value = str(value)
    if '\n' in value or '\r' in value:
        raise Infrastructure('CT_SYSTEMD_INVALID_PATH')
    return value.replace('%', '%%').replace('\\', '\\x5c').replace(' ', '\\x20').replace('\t', '\\x09')


def _unit_contents():
    root = _systemd_escape(ROOT.resolve())
    launcher = _systemd_escape((ROOT / 'mlsc').resolve())
    service = MANAGED_MARKER + f'''[Unit]\nDescription=MLSC classification continuous training\n\n[Service]\nType=oneshot\nWorkingDirectory={root}\nExecStart={launcher} ct-run\nNice=10\nNoNewPrivileges=true\nPrivateTmp=true\n'''
    timer = MANAGED_MARKER + '''[Unit]\nDescription=Run MLSC classification CT daily\n\n[Timer]\nOnCalendar=daily\nPersistent=true\nRandomizedDelaySec=15m\nUnit=mlsc-ct.service\n\n[Install]\nWantedBy=timers.target\n'''
    return service, timer


def _systemd_dir(config_home=None):
    base = Path(config_home or os.environ.get('XDG_CONFIG_HOME', Path.home() / '.config'))
    return base / 'systemd/user'


def _write_managed(path, content):
    path = Path(path)
    if path.exists() and not path.read_text().startswith(MANAGED_MARKER):
        raise Infrastructure('CT_SYSTEMD_FILE_CONFLICT')
    temporary = path.with_name(path.name + '.' + unique_id('tmp'))
    temporary.write_text(content)
    os.replace(temporary, path)


def _systemctl(*args, check=True):
    result = subprocess.run(['systemctl', '--user', *args], capture_output=True, text=True, timeout=30)
    if check and result.returncode != 0:
        raise Infrastructure('CT_SYSTEMD_COMMAND_FAILED')
    return result


def install_schedule(state_root=DEFAULT_STATE, config_home=None, enable=True):
    paths = _paths(state_root)
    if not paths['trust'].is_file():
        raise Infrastructure('CT_NOT_INITIALIZED_RUN_MLSC_CT_INIT')
    directory = _systemd_dir(config_home)
    directory.mkdir(parents=True, exist_ok=True)
    service, timer = _unit_contents()
    _write_managed(directory / 'mlsc-ct.service', service)
    _write_managed(directory / 'mlsc-ct.timer', timer)
    if enable:
        _systemctl('daemon-reload')
        _systemctl('enable', '--now', 'mlsc-ct.timer')
    status = schedule_status()
    return {'status': 'installed', 'service': str(directory / 'mlsc-ct.service'), 'timer': str(directory / 'mlsc-ct.timer'), 'enabled_requested': enable, 'timer_status': status}


def schedule_status():
    def value(*args):
        result = _systemctl(*args, check=False)
        return {'returncode': result.returncode, 'value': result.stdout.strip() or result.stderr.strip()}
    return {'enabled': value('is-enabled', 'mlsc-ct.timer'), 'active': value('is-active', 'mlsc-ct.timer'), 'next': value('list-timers', 'mlsc-ct.timer', '--no-pager', '--no-legend')}


def status(state_root=DEFAULT_STATE):
    paths = _paths(state_root)
    return {
        'initialized': paths['trust'].is_file(),
        'state_root': str(paths['state']),
        'active': _active_snapshot(paths),
        'last_run': read_json(paths['last']) if paths['last'].is_file() else None,
        'schedule': schedule_status(),
        'regression_automation': False,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description='Classification-only continuous training')
    sub = parser.add_subparsers(dest='command', required=True)
    init_parser = sub.add_parser('init')
    init_parser.add_argument('--refresh-trust', action='store_true', help='explicitly repin reviewed source/config without rotating identity or dataset trust')
    run_parser = sub.add_parser('run')
    run_parser.add_argument('--force', action='store_true')
    run_parser.add_argument('--simulate-tamper', action='store_true', help='controlled lab negative path; never used by timer')
    sub.add_parser('status')
    sub.add_parser('predict')
    install_parser = sub.add_parser('install-schedule')
    install_parser.add_argument('--no-enable', action='store_true')
    args = parser.parse_args(argv)
    try:
        if args.command == 'init': result = initialize(refresh_trust=args.refresh_trust)
        elif args.command == 'run': result = run(force=args.force, simulate_tamper=args.simulate_tamper)
        elif args.command == 'status': result = status()
        elif args.command == 'predict': result = predict()
        else: result = install_schedule(enable=not args.no_enable)
        print(json.dumps(result, ensure_ascii=False, sort_keys=True))
        return int(result.get('exit_code', 0))
    except (Infrastructure, Rejected) as exc:
        print(json.dumps({'status': 'failed', 'reason': str(exc)}, ensure_ascii=False, sort_keys=True))
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
