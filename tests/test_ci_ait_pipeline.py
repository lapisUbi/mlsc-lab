from pathlib import Path
import csv
import json
import shutil

import pytest
import yaml

from mlsc_lab import ait_logs, ci_ait_pipeline
from mlsc_lab.ait_logs import FEATURES
from mlsc_lab.common import Rejected, digest, sha, write_json
from mlsc_lab.crypto import keygen


ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(autouse=True)
def isolate_hosted_identity_in_local_fixtures(monkeypatch):
    # These fixtures deliberately use a synthetic clean source identity. The
    # explicit hosted-binding test enables and verifies runner identity itself.
    monkeypatch.delenv('GITHUB_ACTIONS', raising=False)


def _source():
    return {'code_commit': 'a' * 40, 'dirty': False, 'tree_sha256': 'b' * 64, 'developmental': False, 'git_status': ''}


def _prepare_fixture(_archive, _acquisition, output, record, index, seed, per_class):
    output = Path(output); record = Path(record); index = Path(index)
    output.parent.mkdir(parents=True, exist_ok=True)
    rows = []; selected = []
    for number in range(800):
        target = number % 2; base = 10 + target * 100
        values = [base + (number % 7) + offset for offset in range(10)]
        rows.append([*values, target, number])
        selected.append({'line': number + 1, 'raw_sha256': sha(str(values).encode()), 'group_sha256': sha(f'group-{number}'.encode()), 'target': target})
    with output.open('x', newline='', encoding='ascii') as stream:
        writer = csv.writer(stream, lineterminator='\n'); writer.writerow([*FEATURES, 'target', 'group_id']); writer.writerows(rows)
    write_json(index, {'schema_version': 1, 'member': 'test', 'selected': selected}, exclusive=True)
    metadata = {
        'schema_version': 1,
        'acquisition': {'status': 'verified_official_file', 'archive_sha256': ci_ait_pipeline.ARCHIVE_SHA256},
        'sampling': {'seed': seed, 'per_class': per_class, 'rows': len(rows), 'conflicting_rows_removed': 0},
        'sample_sha256': digest(output), 'index_file': index.name, 'index_sha256': digest(index),
    }
    write_json(record, metadata, exclusive=True)
    return metadata


def test_ci_ait_build_exact_publication_and_independent_consume(tmp_path, monkeypatch):
    archive = tmp_path / 'official.zip'; archive.write_bytes(b'bounded official fixture')
    acquisition = tmp_path / 'acquisition.json'; acquisition.write_text('{}')
    monkeypatch.setattr(ci_ait_pipeline, 'source_state', _source)
    monkeypatch.setattr(ait_logs, 'source_state', _source)
    monkeypatch.setattr(ci_ait_pipeline, 'verify', lambda *_: {'status': 'verified_official_file'})
    monkeypatch.setattr(ci_ait_pipeline, 'prepare', _prepare_fixture)
    output = tmp_path / 'approved'

    report = ci_ait_pipeline.build(output, archive, acquisition, expected_commit='a' * 40)
    assert report['status'] == 'verified_for_publication'
    assert report['source'] == _source()
    assert report['quality_gate']['candidate'] == 'mlp_classifier'
    assert all(item['quality_threshold_passed'] for item in report['quality_gate']['models'].values())
    assert report['publisher_c2'] == {'outcome': 'success', 'reason': 'VERIFIED', 'activated_for_validation': True}
    assert report['trust_boundary']['private_key_published'] is False
    assert not list(output.rglob('private.pem'))
    ci_ait_pipeline._verify_manifest(output)

    result = ci_ait_pipeline.consume_bundle(output, output / 'demo-public.pem', output / 'consumer-policy.json', output / 'single-request.json')
    assert result['status'] == 'success' and len(result['prediction']['predictions']) == 1
    assert result['activation']['attempt']['release_sha256'] == report['package']['release_sha256']

    wrong_private = tmp_path / 'wrong/private.pem'; wrong_public = tmp_path / 'wrong/public.pem'; keygen(wrong_private, wrong_public)
    with pytest.raises(Rejected, match='SIGNATURE_OR_INTEGRITY_INVALID'):
        ci_ait_pipeline.consume_bundle(output, wrong_public, output / 'consumer-policy.json', output / 'single-request.json')


def test_ci_ait_manifest_tamper_blocks_before_model_activation(tmp_path):
    bundle = tmp_path / 'bundle'; (bundle / 'release/payload').mkdir(parents=True)
    payload = bundle / 'release/payload/model.skops'; payload.write_bytes(b'not loaded')
    (bundle / 'SHA256SUMS').write_text(f'{digest(payload)}  release/payload/model.skops\n', encoding='ascii')
    payload.write_bytes(b'tampered')
    with pytest.raises(Rejected, match='CI_AIT_MANIFEST_MISMATCH'):
        ci_ait_pipeline.consume_bundle(bundle, tmp_path / 'key', tmp_path / 'policy', tmp_path / 'request')


def test_ci_ait_quality_gate_fails_closed(tmp_path):
    training = {}
    for algorithm in ci_ait_pipeline.ALGORITHMS:
        path = tmp_path / algorithm; path.mkdir(); (path / 'model.skops').write_bytes(algorithm.encode())
        write_json(path / 'training-record.json', {
            'quality_holdout': {'f1_attack': .5, 'recall_attack': .5, 'precision_attack': 1.0},
            'split_diagnostics': {'group_overlap_count': 0},
        })
        training[algorithm] = path
    with pytest.raises(Exception, match='CI_AIT_QUALITY_GATE_FAILED'):
        ci_ait_pipeline._quality_candidate(training, .95, .95)


def test_ci_ait_build_failure_never_exposes_publication(tmp_path, monkeypatch):
    archive = tmp_path / 'official.zip'; archive.write_bytes(b'bounded official fixture')
    acquisition = tmp_path / 'acquisition.json'; acquisition.write_text('{}')
    output = tmp_path / 'must-not-exist'
    monkeypatch.setattr(ci_ait_pipeline, 'source_state', _source)
    monkeypatch.setattr(ait_logs, 'source_state', _source)
    monkeypatch.setattr(ci_ait_pipeline, 'verify', lambda *_: {'status': 'verified_official_file'})
    monkeypatch.setattr(ci_ait_pipeline, 'prepare', _prepare_fixture)
    monkeypatch.setattr(
        ci_ait_pipeline,
        '_quality_candidate',
        lambda *_: (_ for _ in ()).throw(ci_ait_pipeline.Infrastructure('CI_AIT_QUALITY_GATE_FAILED')),
    )

    with pytest.raises(Exception, match='CI_AIT_QUALITY_GATE_FAILED'):
        ci_ait_pipeline.build(output, archive, acquisition, expected_commit='a' * 40)
    assert not output.exists()
    assert not list(tmp_path.glob('.ci-ait-*'))


def test_manual_release_workflow_is_sequential_fail_closed_and_ephemeral():
    workflow = yaml.load((ROOT / '.github/workflows/ait-release.yml').read_text(), Loader=yaml.BaseLoader)
    assert set(workflow['on']) == {'workflow_dispatch'}
    assert workflow['permissions'] == {'contents': 'read'}
    gate = workflow['jobs']['code-and-mlsc-gate']; build = workflow['jobs']['train-sign-admit-publish']
    assert build['needs'] == 'code-and-mlsc-gate'
    gate_names = [step['name'] for step in gate['steps']]
    assert gate_names.index('Run complete unit and security regression suite') < gate_names.index('Run MLSC C2 control gate before any AIT training')
    build_names = [step['name'] for step in build['steps']]
    from mlsc_lab.hosted_ait import STAGE_SPECS
    actual = [name for name in build_names if name.startswith('AIT ') or name.startswith('Publish only')]
    assert actual == [name for _, _, _, names in STAGE_SPECS[1:] for name in names]
    text = (ROOT / '.github/workflows/ait-release.yml').read_text()
    assert '--expected-commit "${{ github.sha }}"' in text
    assert 'schedule:' not in text and 'secrets.' not in text and '.local/keys' not in text
    assert 'actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02' in text
    assert 'continue-on-error' not in text and 'if: always()' not in text


@pytest.fixture
def staged_pipeline(tmp_path, monkeypatch):
    archive = tmp_path / 'official.zip'; archive.write_bytes(b'fixture')
    acquisition = tmp_path / 'acquisition.json'; acquisition.write_text('{}')
    monkeypatch.setattr(ci_ait_pipeline, 'source_state', _source)
    monkeypatch.setattr(ait_logs, 'source_state', _source)
    monkeypatch.setattr(ci_ait_pipeline, 'verify', lambda *_: {'status': 'verified_official_file'})
    monkeypatch.setattr(ci_ait_pipeline, 'prepare', _prepare_fixture)
    work = tmp_path / 'work'; output = tmp_path / 'approved'
    def advance(name):
        return ci_ait_pipeline.stage(name, work, output, 'a'*40, archive=archive, acquisition=acquisition)
    return work, output, advance


def test_distinct_stages_enforce_order_preserve_identity_and_remove_private_key(staged_pipeline):
    work, output, advance = staged_pipeline
    advance('dataset')
    with pytest.raises(Exception, match='STAGE_BINDING_INVALID'): advance('sign')
    assert not output.exists()
    advance('training'); advance('quality'); advance('sign')
    assert not list(work.rglob('private.pem'))
    assert not output.exists()
    advance('c2')
    assert not output.exists()
    report = advance('result')
    assert output.is_dir() and report['source'] == _source()
    assert json.loads((work/'.pipeline-state.json').read_text())['completed'] == list(ci_ait_pipeline.STAGES)
    ci_ait_pipeline._verify_manifest(output)


def test_modified_intermediate_blocks_next_stage_before_training(staged_pipeline):
    work, output, advance = staged_pipeline
    advance('dataset'); (work/'data/ait-dns-balanced.csv').write_text('tampered')
    with pytest.raises(Exception, match='STAGE_BINDING_INVALID'): advance('training')
    assert not output.exists() and not (work/'training').exists()


def test_failed_quality_never_signs_or_exposes_output(staged_pipeline, monkeypatch):
    work, output, advance = staged_pipeline
    advance('dataset'); advance('training')
    monkeypatch.setattr(ci_ait_pipeline, '_quality_candidate', lambda *_: (_ for _ in ()).throw(ci_ait_pipeline.Infrastructure('CI_AIT_QUALITY_GATE_FAILED')))
    with pytest.raises(Exception, match='QUALITY_GATE_FAILED'): advance('quality')
    with pytest.raises(Exception, match='STAGE_BINDING_INVALID'): advance('sign')
    assert not output.exists() and not (work/'publication').exists()


def test_signing_error_removes_ephemeral_private_key(staged_pipeline, monkeypatch):
    work, output, advance = staged_pipeline
    advance('dataset'); advance('training'); advance('quality')
    monkeypatch.setattr(ci_ait_pipeline, 'backend', lambda *_: (_ for _ in ()).throw(ci_ait_pipeline.Infrastructure('EXPECTED_SIGN_FAILURE')))
    with pytest.raises(Exception, match='EXPECTED_SIGN_FAILURE'): advance('sign')
    assert not list(work.rglob('private.pem')) and not output.exists()


def test_failed_c2_never_exposes_publication(staged_pipeline, monkeypatch):
    work, output, advance = staged_pipeline
    for stage in ('dataset','training','quality','sign'): advance(stage)
    class Denied:
        def activate(self,*args): return {'activated':False,'attempt':{'outcome':'admission_rejection','reason':'POLICY_DATASET'}}
    monkeypatch.setattr(ci_ait_pipeline,'ActiveModel',Denied)
    with pytest.raises(Exception,match='ADMISSION_FAILED'): advance('c2')
    with pytest.raises(Exception,match='STAGE_BINDING_INVALID'): advance('result')
    assert not output.exists()


def test_hosted_binding_changes_block_continuation(staged_pipeline, monkeypatch):
    work, output, advance = staged_pipeline
    for key,value in {'GITHUB_ACTIONS':'true','GITHUB_REPOSITORY':'lapisUbi/mlsc-lab', 'GITHUB_SHA':'a'*40,'GITHUB_RUN_ID':'12','GITHUB_RUN_ATTEMPT':'1'}.items(): monkeypatch.setenv(key,value)
    advance('dataset'); monkeypatch.setenv('GITHUB_RUN_ATTEMPT','2')
    with pytest.raises(Exception,match='STAGE_BINDING_INVALID'): advance('training')
    assert not output.exists()
