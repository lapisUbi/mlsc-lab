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


def build(output, archive=None, acquisition=None, download=False, min_f1=MIN_F1_ATTACK, min_recall=MIN_RECALL_ATTACK, expected_commit=None):
    """Build once, C2-verify the exact publication copy, then atomically expose it."""
    output = Path(output).resolve()
    if output.exists():
        raise Infrastructure('CI_AIT_OUTPUT_EXISTS')
    local_inputs = archive is not None and acquisition is not None
    if download == local_inputs or (archive is None) != (acquisition is None):
        raise Infrastructure('CI_AIT_INPUT_MODE_INVALID')
    if not 0 < min_f1 <= 1 or not 0 < min_recall <= 1:
        raise Infrastructure('CI_AIT_THRESHOLD_INVALID')
    source = _check_clean_source(expected_commit)
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.ci-ait-', dir=output.parent) as directory:
        work = Path(directory)
        if download:
            archive_path = work / 'input/russellmitchell_no-pcaps.zip'
            acquisition_path = work / 'input/acquisition.json'
            acquisition_evidence = fetch(archive_path, acquisition_path)
        else:
            archive_path = Path(archive).resolve(); acquisition_path = Path(acquisition).resolve()
            acquisition_evidence = verify(archive_path, acquisition_path)
        dataset = prepare(
            archive_path, acquisition_path, work / 'data/ait-dns-balanced.csv',
            work / 'data/dataset-record.json', work / 'data/sample-index.json',
            seed=SAMPLE_SEED, per_class=PER_CLASS,
        )
        training = {}
        short = source['code_commit'][:12]
        for algorithm in ALGORITHMS:
            training[algorithm] = train(
                work / 'data/ait-dns-balanced.csv', work / 'data/dataset-record.json',
                work / 'training' / algorithm, algorithm,
                model_id='ait-dns-security-ci-demo',
                release_id=f'ait-ci-{short}-{algorithm.replace("_", "-")}',
                builder_id=BUILDER_ID,
            )
        candidate, evaluations = _quality_candidate(training, min_f1, min_recall)
        publication = work / 'publication'; publication.mkdir()
        release = pack(training[candidate], publication / 'release')
        private = work / 'ephemeral-key/private.pem'; public = work / 'ephemeral-key/public.pem'
        keygen(private, public)
        backend('sign', release, private)
        shutil.copyfile(public, publication / 'demo-public.pem')
        policy = provision_policy(training[candidate], publication / 'consumer-policy.json')
        request = _single_request(training[candidate], publication / 'single-request.json')
        admission = ActiveModel().activate(release, publication / 'demo-public.pem', policy, request, work / 'staging/publisher')
        if not admission['activated'] or admission['attempt']['outcome'] != 'success' or admission['attempt']['reason'] != 'VERIFIED':
            raise Infrastructure('CI_AIT_REAL_PACKAGE_ADMISSION_FAILED')
        if source_state() != source:
            raise Infrastructure('SOURCE_CHANGED_DURING_CI_AIT_BUILD')
        report = {
            'schema_version': 1,
            'status': 'verified_for_publication',
            'pipeline': 'manual_github_actions_ait_release',
            'created_utc': _now(),
            'source': source,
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
        os.replace(publication, output)
    # The TemporaryDirectory containing the private key is gone here.
    final_report = read_json(output / 'release-report.json')
    _verify_manifest(output)
    if final_report['package']['release_sha256'] != admission['attempt']['release_sha256']:
        raise Infrastructure('CI_AIT_PUBLICATION_DIGEST_MISMATCH')
    return final_report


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
    consume_parser = sub.add_parser('consume')
    consume_parser.add_argument('--bundle', type=Path, required=True)
    consume_parser.add_argument('--trusted-public-key', type=Path, required=True)
    consume_parser.add_argument('--trusted-policy', type=Path, required=True)
    consume_parser.add_argument('--request', type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == 'build':
            value = build(args.output, args.archive, args.acquisition, args.download, args.min_f1, args.min_recall, args.expected_commit)
        else:
            value = consume_bundle(args.bundle, args.trusted_public_key, args.trusted_policy, args.request)
        print(json.dumps(value, ensure_ascii=False, sort_keys=True))
        return 0
    except (Infrastructure, Rejected, OSError, ValueError) as exc:
        print(json.dumps({'status': 'failed', 'reason': str(exc) if isinstance(exc, (Infrastructure, Rejected)) else type(exc).__name__}, sort_keys=True))
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
