"""Manual GitHub Actions AIT release pipeline and independent consumer."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
from pathlib import Path
import json
import os
import shutil
import tempfile

from .activation import ActiveModel
from .ait_logs import SHA256 as ARCHIVE_SHA256, fetch, prepare, train, verify
from .build import pack, provision_policy
from .common import ROOT, Infrastructure, Rejected, canonical, digest, read_json, sha, source_state, unique_id, write_json
from .crypto import backend, keygen


ALGORITHMS = ('logistic_regression', 'mlp_classifier')
SAMPLE_SEED = 20261103
PER_CLASS = 5000
MIN_F1_ATTACK = .95
MIN_RECALL_ATTACK = .95
BUILDER_ID = 'github-actions-ephemeral-demo-builder-v1'
BUNDLE_FILES = frozenset({
    'README.txt', 'consumer-policy.json', 'demo-public.pem', 'release-report.json', 'single-request.json',
    'release/signature.json', 'release/payload/model.skops', 'release/payload/input_schema.json',
    'release/payload/provenance.json', 'release/payload/requirements.lock',
})


def _now():
    return datetime.now(timezone.utc).isoformat()


def _relative_hashes(root):
    root = Path(root)
    return {str(path.relative_to(root)): digest(path) for path in sorted(root.rglob('*')) if path.is_file()}


def _quality_candidate(training, min_f1, min_recall):
    evaluated = {}
    eligible = []
    for algorithm, path in training.items():
        record = read_json(path / 'training-record.json')
        quality = record['quality_holdout']
        accepted = quality['f1_attack'] >= min_f1 and quality['recall_attack'] >= min_recall
        evaluated[algorithm] = {
            'quality_holdout': quality,
            'split_diagnostics': record['split_diagnostics'],
            'model_sha256': digest(path / 'model.skops'),
            'quality_threshold_passed': accepted,
        }
        if accepted:
            eligible.append((quality['f1_attack'], quality['recall_attack'], quality['precision_attack'], algorithm == 'mlp_classifier', algorithm))
    if not eligible:
        raise Infrastructure('CI_AIT_QUALITY_GATE_FAILED')
    # Deterministic educational tie-break: F1, recall, precision, then MLP.
    return max(eligible)[-1], evaluated


def _single_request(training, output):
    request = read_json(Path(training) / 'request.json', 'request')
    write_json(output, {'schema_version': 1, 'features': request['features'], 'rows': [request['rows'][0]]}, exclusive=True)
    return output


def _check_clean_source(expected_commit=None):
    source = source_state()
    if source['dirty'] or source['developmental'] or source['code_commit'] is None:
        raise Infrastructure('CI_AIT_REQUIRES_CLEAN_REVISION')
    if expected_commit is not None and source['code_commit'] != expected_commit:
        raise Infrastructure('CI_AIT_COMMIT_MISMATCH')
    return source


STAGES = ('dataset', 'training', 'quality', 'sign', 'c2', 'result')


def _binding(expected_commit):
    """Bind hosted evidence to one repository, run, attempt and source revision."""
    if os.environ.get('GITHUB_ACTIONS') != 'true':
        return None
    import re
    values = {key: os.environ.get(key, '') for key in (
        'GITHUB_REPOSITORY', 'GITHUB_RUN_ID', 'GITHUB_RUN_ATTEMPT', 'GITHUB_SHA',
    )}
    if (values['GITHUB_REPOSITORY'] != 'lapisUbi/mlsc-lab'
            or values['GITHUB_SHA'] != expected_commit
            or not re.fullmatch(r'[1-9][0-9]{0,18}', values['GITHUB_RUN_ID'])
            or not re.fullmatch(r'[1-9][0-9]{0,8}', values['GITHUB_RUN_ATTEMPT'])):
        raise Infrastructure('CI_AIT_HOSTED_IDENTITY_INVALID')
    return values


def _workspace_hashes(work):
    return {name: value for name, value in _relative_hashes(work).items()
            if name != '.pipeline-state.json'}


def stage(name, workspace, output, expected_commit, archive=None, acquisition=None,
          download=False, min_f1=MIN_F1_ATTACK, min_recall=MIN_RECALL_ATTACK):
    """One real process per GitHub step; only the immediate predecessor permits it.

    Persisted hashes bind stage inputs to prior output. No private key survives
    the signing step, and no publication path exists before C2 succeeds.
    """
    if name not in STAGES:
        raise Infrastructure('CI_AIT_STAGE_INVALID')
    work = Path(workspace).resolve(); output = Path(output).resolve()
    if work == output or work in output.parents or output in work.parents:
        raise Infrastructure('CI_AIT_PATH_OVERLAP')
    source = _check_clean_source(expected_commit)
    binding = _binding(expected_commit)
    if name == 'dataset':
        if work.exists() or output.exists():
            raise Infrastructure('CI_AIT_OUTPUT_EXISTS')
        local_inputs = archive is not None and acquisition is not None
        if download == local_inputs or (archive is None) != (acquisition is None):
            raise Infrastructure('CI_AIT_INPUT_MODE_INVALID')
        if not 0 < min_f1 <= 1 or not 0 < min_recall <= 1:
            raise Infrastructure('CI_AIT_THRESHOLD_INVALID')
        work.mkdir(parents=True, mode=0o700)
        state = {'source': source, 'binding': binding, 'output': str(output),
                 'completed': [], 'min_f1': min_f1, 'min_recall': min_recall}
    else:
        state = read_json(work / '.pipeline-state.json')
        if (state.get('completed') != list(STAGES[:STAGES.index(name)])
                or state.get('source') != source or state.get('binding') != binding
                or state.get('output') != str(output)
                or any(p.is_symlink() for p in work.rglob('*'))
                or state.get('hashes') != _workspace_hashes(work)):
            raise Infrastructure('CI_AIT_STAGE_BINDING_INVALID')
        if output.exists():
            raise Infrastructure('CI_AIT_OUTPUT_EXISTS')
    publication = work / 'publication'
    training = {algorithm: work / 'training' / algorithm for algorithm in ALGORITHMS}
    if name == 'dataset':
        if download:
            archive_path = work / 'input/russellmitchell_no-pcaps.zip'
            acquisition_path = work / 'input/acquisition.json'
            acquisition_evidence = fetch(archive_path, acquisition_path)
        else:
            archive_path = Path(archive).resolve(); acquisition_path = Path(acquisition).resolve()
            acquisition_evidence = verify(archive_path, acquisition_path)
        dataset = prepare(archive_path, acquisition_path, work / 'data/ait-dns-balanced.csv',
                          work / 'data/dataset-record.json', work / 'data/sample-index.json',
                          seed=SAMPLE_SEED, per_class=PER_CLASS)
        state.update(dataset=dataset, acquisition=acquisition_evidence)
        if download:
            shutil.rmtree(work / 'input')
    elif name == 'training':
        for algorithm in ALGORITHMS:
            train(work / 'data/ait-dns-balanced.csv', work / 'data/dataset-record.json',
                  training[algorithm], algorithm, model_id='ait-dns-security-ci-demo',
                  release_id=f'ait-ci-{source["code_commit"][:12]}-{algorithm.replace("_", "-")}',
                  builder_id=BUILDER_ID)
    elif name == 'quality':
        candidate, evaluations = _quality_candidate(training, state['min_f1'], state['min_recall'])
        state.update(candidate=candidate, evaluations=evaluations)
    elif name == 'sign':
        publication.mkdir()
        release = pack(training[state['candidate']], publication / 'release')
        # Private material is scoped to this step and never part of an artifact.
        with tempfile.TemporaryDirectory(prefix='ephemeral-key-', dir=work) as keydir:
            private = Path(keydir) / 'private.pem'; public = Path(keydir) / 'public.pem'
            keygen(private, public)
            backend('sign', release, private)
            shutil.copyfile(public, publication / 'demo-public.pem')
        provision_policy(training[state['candidate']], publication / 'consumer-policy.json')
        _single_request(training[state['candidate']], publication / 'single-request.json')
    elif name == 'c2':
        release = publication / 'release'; policy = publication / 'consumer-policy.json'
        request = publication / 'single-request.json'
        admission = ActiveModel().activate(release, publication / 'demo-public.pem', policy,
                                           request, work / 'staging/publisher')
        if not admission['activated'] or admission['attempt']['outcome'] != 'success' or admission['attempt']['reason'] != 'VERIFIED':
            raise Infrastructure('CI_AIT_REAL_PACKAGE_ADMISSION_FAILED')
        dataset = state['dataset']; acquisition_evidence = state['acquisition']
        candidate = state['candidate']; evaluations = state['evaluations']
        min_f1 = state['min_f1']; min_recall = state['min_recall']
        report = {
            'schema_version': 1,
            'status': 'verified_for_publication',
            'pipeline': 'manual_github_actions_ait_release',
            'created_utc': _now(),
            'source': source,
            'hosted_run': state['binding'],
            'dataset': {
                'archive_sha256': ARCHIVE_SHA256,
                'acquisition_status': acquisition_evidence['status'],
                'sample_sha256': dataset['sample_sha256'],
                'sample_seed': SAMPLE_SEED,
                'per_class': PER_CLASS,
                'synthetic_testbed': True,
                'conflicting_rows_removed': dataset['sampling']['conflicting_rows_removed'],
            },
            'quality_gate': {
                'minimum_f1_attack': min_f1,
                'minimum_recall_attack': min_recall,
                'candidate_selection': 'highest f1, recall, precision; MLP wins an exact tie',
                'candidate': candidate,
                'models': evaluations,
            },
            'package': {
                'release_sha256': admission['attempt']['release_sha256'],
                'release_id': admission['active']['release_id'],
                'model_id': admission['active']['model_id'],
                'public_key_sha256': digest(publication / 'demo-public.pem'),
                'policy_sha256': digest(policy),
                'request_sha256': digest(request),
            },
            'publisher_c2': {
                'outcome': admission['attempt']['outcome'],
                'reason': admission['attempt']['reason'],
                'activated_for_validation': admission['activated'],
            },
            'trust_boundary': {
                'key_scope': 'ephemeral_educational_workflow_only',
                'private_key_published': False,
                'bundled_public_key_is_independently_trusted': False,
                'automatic_deployment': False,
                'continuous_training': False,
            },
        }
        write_json(publication / 'release-report.json', report, exclusive=True)
        (publication / 'README.txt').write_text(
            'Educational artifact. demo-public.pem is not trusted merely because it is bundled.\n'
            'Independently pin the public-key digest and policy, then use ./mlsc ci-consume.\n',
            encoding='utf-8',
        )
        hashes = _relative_hashes(publication)
        (publication / 'SHA256SUMS').write_text(''.join(f'{value}  {name}\n' for name, value in sorted(hashes.items())), encoding='ascii')
        _verify_manifest(publication)
    elif name == 'result':
        _verify_manifest(publication)
        output.parent.mkdir(parents=True, exist_ok=True)
        if source_state() != source:
            raise Infrastructure('SOURCE_CHANGED_DURING_CI_AIT_BUILD')
        os.replace(publication, output)
    if name != 'result' and source_state() != source:
        raise Infrastructure('SOURCE_CHANGED_DURING_CI_AIT_BUILD')
    state['completed'].append(name)
    state['hashes'] = _workspace_hashes(work)
    write_json(work / '.pipeline-state.json', state)
    return read_json(output / 'release-report.json') if name == 'result' else {'stage': name, 'status': 'success'}


def build(output, archive=None, acquisition=None, download=False, min_f1=MIN_F1_ATTACK,
          min_recall=MIN_RECALL_ATTACK, expected_commit=None):
    """Compatibility CLI: run exactly the same ordered stage implementations."""
    output = Path(output).resolve()
    if output.exists():
        raise Infrastructure('CI_AIT_OUTPUT_EXISTS')
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.ci-ait-', dir=output.parent) as directory:
        for name in STAGES:
            result = stage(name, Path(directory) / 'workspace', output, expected_commit,
                           archive=archive, acquisition=acquisition, download=download,
                           min_f1=min_f1, min_recall=min_recall)
    _verify_manifest(output)
    return result


def _verify_manifest(bundle):
    bundle = Path(bundle)
    manifest = bundle / 'SHA256SUMS'
    if not manifest.is_file() or manifest.is_symlink():
        raise Rejected('CI_AIT_MANIFEST_MISSING')
    if manifest.stat().st_size > 65536 or any(path.is_symlink() for path in bundle.rglob('*')):
        raise Rejected('CI_AIT_MANIFEST_INVALID')
    expected = {}
    try:
        for line in manifest.read_text(encoding='ascii').splitlines():
            value, name = line.split('  ', 1)
            path = Path(name)
            if len(value) != 64 or any(c not in '0123456789abcdef' for c in value) or path.is_absolute() or '..' in path.parts or name in expected:
                raise ValueError
            expected[name] = value
    except (OSError, UnicodeError, ValueError):
        raise Rejected('CI_AIT_MANIFEST_INVALID')
    actual = _relative_hashes(bundle)
    actual.pop('SHA256SUMS', None)
    if set(expected) != BUNDLE_FILES or actual != expected:
        raise Rejected('CI_AIT_MANIFEST_MISMATCH')


def consume_bundle(bundle, trusted_public_key, trusted_policy, request):
    bundle = Path(bundle).resolve(); trusted_public_key = Path(trusted_public_key).resolve(); trusted_policy = Path(trusted_policy).resolve(); request = Path(request).resolve()
    _verify_manifest(bundle)
    manager = ActiveModel()
    activation = manager.activate(bundle / 'release', trusted_public_key, trusted_policy, request, ROOT / '.local/ci-ait-consumer-staging' / unique_id('consume'))
    if not activation['activated']:
        raise Rejected(activation['attempt']['reason'])
    return {'status': 'success', 'activation': activation, 'prediction': manager.predict(request)}


def main(argv=None):
    parser = argparse.ArgumentParser(description='Manual GitHub Actions AIT release pipeline')
    sub = parser.add_subparsers(dest='command', required=True)
    build_parser = sub.add_parser('build')
    build_parser.add_argument('--output', type=Path, required=True)
    build_parser.add_argument('--archive', type=Path)
    build_parser.add_argument('--acquisition', type=Path)
    build_parser.add_argument('--download', action='store_true')
    build_parser.add_argument('--min-f1', type=float, default=MIN_F1_ATTACK)
    build_parser.add_argument('--min-recall', type=float, default=MIN_RECALL_ATTACK)
    build_parser.add_argument('--expected-commit')
    stage_parser = sub.add_parser('stage')
    stage_parser.add_argument('name', choices=STAGES)
    stage_parser.add_argument('--workspace', type=Path, required=True)
    stage_parser.add_argument('--output', type=Path, required=True)
    stage_parser.add_argument('--expected-commit', required=True)
    stage_parser.add_argument('--download', action='store_true')
    consume_parser = sub.add_parser('consume')
    consume_parser.add_argument('--bundle', type=Path, required=True)
    consume_parser.add_argument('--trusted-public-key', type=Path, required=True)
    consume_parser.add_argument('--trusted-policy', type=Path, required=True)
    consume_parser.add_argument('--request', type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == 'build':
            value = build(args.output, args.archive, args.acquisition, args.download, args.min_f1, args.min_recall, args.expected_commit)
        elif args.command == 'stage':
            value = stage(args.name, args.workspace, args.output, args.expected_commit, download=args.download)
        else:
            value = consume_bundle(args.bundle, args.trusted_public_key, args.trusted_policy, args.request)
        print(json.dumps(value, ensure_ascii=False, sort_keys=True))
        return 0
    except (Infrastructure, Rejected, OSError, ValueError) as exc:
        print(json.dumps({'status': 'failed', 'reason': str(exc) if isinstance(exc, (Infrastructure, Rejected)) else type(exc).__name__}, sort_keys=True))
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
