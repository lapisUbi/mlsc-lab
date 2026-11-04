from pathlib import Path
import shutil
import subprocess

import yaml

ROOT=Path(__file__).resolve().parents[1]

def test_github_workflow_has_minimal_permissions_and_pinned_actions():
    workflow=yaml.load((ROOT/'.github/workflows/ci.yml').read_text(),Loader=yaml.BaseLoader)
    assert workflow['permissions']=={'contents':'read'}
    assert set(workflow['on'])=={'push','pull_request','workflow_dispatch'}
    job=workflow['jobs']['test-and-admission']
    assert job['runs-on']=='ubuntu-24.04' and int(job['timeout-minutes'])<=25
    uses=[step['uses'] for step in job['steps'] if 'uses' in step]
    assert uses and all(len(value.rsplit('@',1)[1])==40 for value in uses)
    assert not any('pull_request_target' in key for key in workflow['on'])
    text=(ROOT/'.github/workflows/ci.yml').read_text()
    assert 'persist-credentials: false' in text and 'secrets.' not in text and 'upload-artifact' not in text

def test_publication_audit_current_prospective_tree():
    result=subprocess.run(['python3.12',str(ROOT/'scripts/publication-audit')],cwd=ROOT,capture_output=True,text=True,timeout=20)
    assert result.returncode==0,result.stdout+result.stderr
    assert 'values suppressed' in result.stdout

def test_publication_audit_fails_without_printing_secret_value(tmp_path):
    repo=tmp_path/'repo'; (repo/'scripts').mkdir(parents=True); shutil.copyfile(ROOT/'scripts/publication-audit',repo/'scripts/publication-audit')
    subprocess.run(['git','init','-q'],cwd=repo,check=True)
    secret='github_pat_'+'A'*30
    (repo/'notes.txt').write_text('credential='+secret+'\n')
    result=subprocess.run(['python3.12',str(repo/'scripts/publication-audit')],cwd=repo,capture_output=True,text=True,timeout=20)
    assert result.returncode==1 and 'github_token: notes.txt' in result.stdout
    assert secret not in result.stdout and 'values suppressed' in result.stdout

def test_publication_audit_rejects_tracked_symlink(tmp_path):
    repo=tmp_path/'repo'; (repo/'scripts').mkdir(parents=True); shutil.copyfile(ROOT/'scripts/publication-audit',repo/'scripts/publication-audit')
    subprocess.run(['git','init','-q'],cwd=repo,check=True)
    (repo/'target.txt').write_text('benign\n'); (repo/'link.txt').symlink_to('target.txt')
    result=subprocess.run(['python3.12',str(repo/'scripts/publication-audit')],cwd=repo,capture_output=True,text=True,timeout=20)
    assert result.returncode==1 and 'tracked_symlink: link.txt' in result.stdout

def test_ci_security_demo_uses_ephemeral_keys_and_expected_fail_closed_cases():
    result=subprocess.run([str(ROOT/'.venv/bin/python'),str(ROOT/'scripts/ci-security-demo')],cwd=ROOT,capture_output=True,text=True,timeout=90)
    assert result.returncode==0,result.stdout+result.stderr
    assert '"key_scope": "ephemeral_ci_only"' in result.stdout
    assert '"production_trust_used": false' in result.stdout
    assert 'SIGNATURE_OR_INTEGRITY_INVALID' in result.stdout and 'SIGNATURE_MISSING' in result.stdout and 'POLICY_DATASET' in result.stdout
