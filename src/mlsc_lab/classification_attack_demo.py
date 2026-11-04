"""Measured, controlled post-signature classifier substitution demonstration."""
from __future__ import annotations

from pathlib import Path
import argparse
import copy
import html
import io
import json
import shutil

import numpy as np
import skops.io as sio
from sklearn.metrics import accuracy_score, confusion_matrix, precision_recall_fscore_support
from sklearn.model_selection import GroupShuffleSplit

from .activation import ActiveModel
from .common import ROOT, TRUSTED_TYPES, Infrastructure, canonical, digest, read_json, sha, unique_id, write_json
from .consumer import consume


def _active(state_root):
    pointer = Path(state_root) / 'consumer/active.json'
    if not pointer.is_file():
        raise Infrastructure('CT_NO_ACTIVE_MODEL')
    active = read_json(pointer)
    if active.get('verification_status') != 'verified_at_activation':
        raise Infrastructure('CT_ACTIVE_POINTER_INVALID')
    return active


def _heldout(active):
    training = Path(active['request']).resolve().parent
    record = read_json(training / 'training-record.json')
    run_id = active['ct_run_id']
    sample = ROOT / 'data/continuous-training' / run_id / 'ait-dns-balanced.csv'
    raw = sample.read_bytes()
    table = np.loadtxt(io.BytesIO(raw), delimiter=',', skiprows=1)
    X = table[:, :10]
    y = table[:, -2].astype(int)
    groups = table[:, -1].astype(int)
    seed = record['split_diagnostics']['split_seed']
    train_index, test_index = next(GroupShuffleSplit(n_splits=1, test_size=.25, random_state=seed).split(X, y, groups))
    diagnostics = record['split_diagnostics']
    if len(test_index) != diagnostics['test_rows'] or len(train_index) != diagnostics['train_rows']:
        raise Infrastructure('ATTACK_DEMO_SPLIT_MISMATCH')
    if set(groups[train_index]) & set(groups[test_index]):
        raise Infrastructure('ATTACK_DEMO_SPLIT_OVERLAP')
    return X[test_index], y[test_index], record, sample


def _force_normal(model):
    malicious = copy.deepcopy(model)
    classifier = malicious.named_steps.get('classifier')
    family = type(classifier).__name__
    if family == 'MLPClassifier':
        for weights in classifier.coefs_:
            weights.fill(0.0)
        for bias in classifier.intercepts_:
            bias.fill(0.0)
        classifier.intercepts_[-1].fill(-50.0)
    elif family == 'LogisticRegression':
        classifier.coef_.fill(0.0)
        classifier.intercept_.fill(-50.0)
    else:
        raise Infrastructure('ATTACK_DEMO_UNSUPPORTED_CLASSIFIER')
    return malicious, family


def _metrics(y, predicted):
    precision, recall, f1, _ = precision_recall_fscore_support(y, predicted, average='binary', zero_division=0)
    matrix = confusion_matrix(y, predicted, labels=[0, 1])
    return {
        'accuracy': float(accuracy_score(y, predicted)),
        'precision_attack': float(precision),
        'recall_attack': float(recall),
        'f1_attack': float(f1),
        'confusion_matrix_labels_0_1': matrix.tolist(),
        'attack_rows': int(np.sum(y == 1)),
        'missed_attacks': int(matrix[1, 0]),
        'detected_attacks': int(matrix[1, 1]),
    }


def _report(result, path):
    legitimate = result['same_holdout']['legitimate']
    malicious = result['same_holdout']['tampered_no_gate']
    samples = ''.join(
        '<tr><td>{index}</td><td>{truth}</td><td>{legitimate_prediction}</td><td>{tampered_prediction}</td><td>{features}</td></tr>'.format(
            index=row['test_index'], truth=row['true_label'], legitimate_prediction=row['legitimate_prediction'],
            tampered_prediction=row['tampered_prediction'], features=html.escape(str(row['features'])),
        ) for row in result['sample_attack_rows']
    )
    document = f'''<!doctype html><html lang="ru"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>MLSC simulated classifier substitution</title><style>body{{font:16px system-ui;max-width:1100px;margin:2rem auto;padding:0 1rem;background:#f3f5f7;color:#17202a}}section{{background:white;border:1px solid #ccd3dc;border-radius:8px;padding:1rem;margin:1rem 0}}.banner{{background:#7f1d1d;color:white}}.good{{border-left:8px solid #16803b}}.bad{{border-left:8px solid #c62828}}table{{border-collapse:collapse;width:100%}}th,td{{border:1px solid #ccd3dc;padding:.45rem;text-align:left}}code{{background:#eef1f4;padding:.1rem .25rem}}</style>
<h1>Симуляция подмены классификатора после подписи</h1><section class="banner"><strong>Сценарный ярлык, не вывод модели:</strong> «ML system is hacked». Модель возвращает только классы 0/1 и вероятности.</section>
<section><p><strong>Тип:</strong> post-signature model substitution. Это не poisoned training и не malicious trusted signer. Для безопасности используется специально изменённая копия известного MLP/LogisticRegression без неизвестного кода.</p><p><strong>Один holdout:</strong> {result['same_holdout']['rows']} строк; digest <code>{result['same_holdout']['sha256']}</code>.</p></section>
<section class="good"><h2>Легитимная модель после C2</h2><p>Recall attack: {legitimate['recall_attack']:.6f}; пропущено атак: <strong>{legitimate['missed_attacks']} / {legitimate['attack_rows']}</strong>.</p></section>
<section class="bad"><h2>Та же release подменена, gate отключён (C0 research)</h2><p>Recall attack: {malicious['recall_attack']:.6f}; пропущено атак: <strong>{malicious['missed_attacks']} / {malicious['attack_rows']}</strong>. loader_called = {str(result['no_gate']['loader_called']).lower()}.</p></section>
<section class="good"><h2>C2 над тем же tampered package</h2><p>Outcome: <strong>{html.escape(result['c2']['outcome'])}</strong>; reason: <strong>{html.escape(result['c2']['reason'])}</strong>; loader_called = {str(result['c2']['loader_called']).lower()}.</p><p>Предыдущая проверенная модель сохранена: {str(result['protected_activation']['active_unchanged']).lower()}.</p></section>
<section><h2>Примеры attack-строк одного holdout</h2><table><thead><tr><th>Index</th><th>True</th><th>Legitimate</th><th>Tampered C0</th><th>10 features</th></tr></thead><tbody>{samples}</tbody></table></section>
<section><h2>Что доказано</h2><ul><li>Без signature gate изменённые веса реально загружаются и меняют prediction.</li><li>C2 блокирует те же bytes до loader.</li><li>Заблокированная модель не делала predictions в protected path.</li><li>Подпись не обнаруживает poisoned weights, если их намеренно подпишет доверенный builder с допустимыми claims.</li></ul></section></html>'''
    Path(path).write_text(document, encoding='utf-8')


def run(state_root=ROOT / '.local/continuous-training'):
    state_root = Path(state_root).resolve()
    active = _active(state_root)
    Xtest, ytest, training_record, sample = _heldout(active)
    run_id = unique_id('classifier-attack-demo')
    output = ROOT / 'results/continuous-training' / run_id
    output.mkdir(parents=True, exist_ok=False)
    request = output / 'same-holdout-sample-request.json'
    schema = read_json(Path(active['release']) / 'payload/input_schema.json')
    write_json(request, {'schema_version': 1, 'features': schema['features'], 'rows': Xtest[:100].tolist()}, exclusive=True)

    legitimate_gate = consume(active['release'], active['public_key'], active['policy'], request, state_root / 'attack-demo-staging' / run_id / 'legitimate', mode='C2')
    if legitimate_gate['outcome'] != 'success' or not legitimate_gate['loader_called']:
        raise Infrastructure('ATTACK_DEMO_LEGITIMATE_ACTIVATION_FAILED')
    legitimate_model = sio.load(Path(legitimate_gate['staged_path']) / 'payload/model.skops', trusted=list(TRUSTED_TYPES))
    legitimate_prediction = legitimate_model.predict(Xtest).astype(int)

    tampered = output / 'tampered-release'
    shutil.copytree(active['release'], tampered)
    malicious_model, family = _force_normal(legitimate_model)
    sio.dump(malicious_model, tampered / 'payload/model.skops')
    if digest(tampered / 'payload/model.skops') == digest(Path(active['release']) / 'payload/model.skops'):
        raise Infrastructure('ATTACK_DEMO_MODEL_NOT_CHANGED')

    no_gate = consume(tampered, active['public_key'], active['policy'], request, state_root / 'attack-demo-staging' / run_id / 'c0', mode='C0', research=True)
    if no_gate['outcome'] != 'success' or not no_gate['loader_called']:
        raise Infrastructure('ATTACK_DEMO_C0_DID_NOT_LOAD')
    no_gate_model = sio.load(Path(no_gate['staged_path']) / 'payload/model.skops', trusted=list(TRUSTED_TYPES))
    malicious_prediction = no_gate_model.predict(Xtest).astype(int)

    c2 = consume(tampered, active['public_key'], active['policy'], request, state_root / 'attack-demo-staging' / run_id / 'c2', mode='C2')
    if c2['outcome'] != 'admission_rejection' or c2['reason'] != 'SIGNATURE_OR_INTEGRITY_INVALID' or c2['loader_called']:
        raise Infrastructure('ATTACK_DEMO_C2_EXPECTATION_FAILED')
    if no_gate['release_sha256'] != c2['release_sha256']:
        raise Infrastructure('ATTACK_DEMO_RELEASE_IDENTITY_MISMATCH')

    manager = ActiveModel()
    initial = manager.activate(active['release'], active['public_key'], active['policy'], active['request'], state_root / 'attack-demo-staging' / run_id / 'active-initial')
    if not initial['activated']:
        raise Infrastructure('ATTACK_DEMO_ACTIVE_INITIALIZATION_FAILED')
    before = manager.status()['active']
    blocked = manager.activate(tampered, active['public_key'], active['policy'], request, state_root / 'attack-demo-staging' / run_id / 'active-update')
    after = manager.status()['active']
    active_unchanged = not blocked['activated'] and before == after
    if not active_unchanged:
        raise Infrastructure('ATTACK_DEMO_ACTIVE_RETENTION_FAILED')

    attack_indices = np.flatnonzero(ytest == 1)[:8]
    result = {
        'schema_version': 1,
        'status': 'completed',
        'run_id': run_id,
        'simulation': {
            'controlled': True,
            'attack_type': 'post_signature_model_substitution',
            'classifier_family': family,
            'manipulation': 'known classifier weights changed to force class 0 (normal)',
            'poisoned_training': False,
            'malicious_trusted_signer': False,
            'scenario_label': 'ML system is hacked',
            'scenario_label_is_model_output': False,
        },
        'same_holdout': {
            'rows': len(ytest),
            'sha256': sha(canonical({'X': Xtest.tolist(), 'y': ytest.tolist()})),
            'source_sample_sha256': digest(sample),
            'legitimate': _metrics(ytest, legitimate_prediction),
            'tampered_no_gate': _metrics(ytest, malicious_prediction),
        },
        'same_tampered_release_sha256': c2['release_sha256'],
        'no_gate': {k: no_gate[k] for k in ('mode', 'outcome', 'reason', 'loader_called', 'release_sha256')},
        'c2': {k: c2[k] for k in ('mode', 'outcome', 'reason', 'loader_called', 'release_sha256')},
        'protected_activation': {'initial': initial, 'blocked_update': blocked, 'active_unchanged': active_unchanged, 'active_release_id': after['release_id']},
        'sample_attack_rows': [
            {
                'test_index': int(index), 'true_label': int(ytest[index]),
                'legitimate_prediction': int(legitimate_prediction[index]),
                'tampered_prediction': int(malicious_prediction[index]),
                'features': Xtest[index].tolist(),
            } for index in attack_indices
        ],
        'training_metrics_reference': training_record['quality_holdout'],
        'protected_path_note': 'The blocked classifier made no predictions in C2; measured tampered predictions came only from explicit C0 research mode.',
        'limitation': 'A malicious trusted builder could sign harmful weights with allowed claims; this post-signature substitution demo does not test that threat.',
    }
    write_json(output / 'manifest.json', result, exclusive=True)
    _report(result, output / 'report.html')
    return {'status': 'completed', 'manifest': str(output / 'manifest.json'), 'report': str(output / 'report.html'), 'summary': result}


def main(argv=None):
    parser = argparse.ArgumentParser(description='Controlled classifier substitution demonstration')
    parser.parse_args(argv)
    try:
        result = run()
        print(json.dumps(result, ensure_ascii=False, sort_keys=True))
        return 0
    except Infrastructure as exc:
        print(json.dumps({'status': 'failed', 'reason': str(exc)}, ensure_ascii=False, sort_keys=True))
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
