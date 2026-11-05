from pathlib import Path
import hashlib
import json
import shutil
import subprocess

import pytest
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
    assert 'Run real MLSC C2 admission gate' in text
    assert '--report "$RUNNER_TEMP/mlsc-admission-report.json"' in text
    assert '--github-summary "$GITHUB_STEP_SUMMARY"' in text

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
    assert result.returncode==1 and 'github_token: notes.txt' in result.stdout and '[current/source]' in result.stdout
    assert secret not in result.stdout and 'values suppressed' in result.stdout

@pytest.mark.parametrize('prefix',('sk-','sk-proj-','sk-svcacct-','sk-admin-'))
def test_publication_audit_rejects_openai_style_key_variants_without_disclosure(tmp_path,prefix):
    repo=tmp_path/'repo'; (repo/'scripts').mkdir(parents=True); shutil.copyfile(ROOT/'scripts/publication-audit',repo/'scripts/publication-audit')
    subprocess.run(['git','init','-q'],cwd=repo,check=True)
    synthetic=prefix+('Ab_1-'*8)
    (repo/'notes.txt').write_text('credential='+synthetic+'\n')
    result=subprocess.run(['python3.12',str(repo/'scripts/publication-audit')],cwd=repo,capture_output=True,text=True,timeout=20)
    assert result.returncode==1 and 'openai_style_key: notes.txt' in result.stdout
    assert synthetic not in result.stdout and synthetic not in result.stderr and 'values suppressed' in result.stdout

def test_publication_audit_rejects_tracked_symlink(tmp_path):
    repo=tmp_path/'repo'; (repo/'scripts').mkdir(parents=True); shutil.copyfile(ROOT/'scripts/publication-audit',repo/'scripts/publication-audit')
    subprocess.run(['git','init','-q'],cwd=repo,check=True)
    (repo/'target.txt').write_text('benign\n'); (repo/'link.txt').symlink_to('target.txt')
    result=subprocess.run(['python3.12',str(repo/'scripts/publication-audit')],cwd=repo,capture_output=True,text=True,timeout=20)
    assert result.returncode==1 and 'tracked_symlink: link.txt' in result.stdout

def test_publication_audit_allows_intentional_unstaged_tracked_deletion(tmp_path):
    repo=tmp_path/'repo'; (repo/'scripts').mkdir(parents=True); shutil.copyfile(ROOT/'scripts/publication-audit',repo/'scripts/publication-audit')
    subprocess.run(['git','init','-q'],cwd=repo,check=True); removed=repo/'obsolete.txt'; removed.write_text('benign\n')
    subprocess.run(['git','add','.'],cwd=repo,check=True)
    subprocess.run(['git','-c','user.name=Test','-c','user.email=test@example.invalid','commit','-qm','fixture'],cwd=repo,check=True)
    removed.unlink()
    result=subprocess.run(['python3.12',str(repo/'scripts/publication-audit')],cwd=repo,capture_output=True,text=True,timeout=20)
    assert result.returncode==0,result.stdout+result.stderr
    assert 'obsolete.txt' not in result.stdout

@pytest.mark.parametrize('name',('.env','.env.local','.env.production','.env.development.local'))
def test_publication_audit_rejects_env_family(tmp_path,name):
    repo=tmp_path/'repo'; (repo/'scripts').mkdir(parents=True); shutil.copyfile(ROOT/'scripts/publication-audit',repo/'scripts/publication-audit')
    subprocess.run(['git','init','-q'],cwd=repo,check=True); (repo/name).write_text('PASSWORD=unquoted-example-value\n')
    subprocess.run(['git','add','-f',name],cwd=repo,check=True)
    result=subprocess.run(['python3.12',str(repo/'scripts/publication-audit')],cwd=repo,capture_output=True,text=True,timeout=20)
    assert result.returncode==1 and f'sensitive_or_generated_filename: {name}' in result.stdout
    assert 'unquoted-example-value' not in result.stdout and 'unquoted-example-value' not in result.stderr

@pytest.mark.parametrize('name',('.env.example','.env.sample','.env.template'))
def test_publication_audit_allows_explicit_env_templates(tmp_path,name):
    repo=tmp_path/'repo'; (repo/'scripts').mkdir(parents=True); shutil.copyfile(ROOT/'scripts/publication-audit',repo/'scripts/publication-audit')
    subprocess.run(['git','init','-q'],cwd=repo,check=True); (repo/name).write_text('SERVICE_URL=https://example.invalid\n')
    result=subprocess.run(['python3.12',str(repo/'scripts/publication-audit')],cwd=repo,capture_output=True,text=True,timeout=20)
    assert result.returncode==0,result.stdout+result.stderr

def test_publication_audit_rejects_unquoted_credential_assignment_without_disclosure(tmp_path):
    repo=tmp_path/'repo'; (repo/'scripts').mkdir(parents=True); shutil.copyfile(ROOT/'scripts/publication-audit',repo/'scripts/publication-audit')
    subprocess.run(['git','init','-q'],cwd=repo,check=True); value='synthetic-password-value'; name='PASS'+'WORD'; (repo/'settings.txt').write_text(name+'='+value+'\n')
    result=subprocess.run(['python3.12',str(repo/'scripts/publication-audit')],cwd=repo,capture_output=True,text=True,timeout=20)
    assert result.returncode==1 and 'credential_assignment: settings.txt' in result.stdout
    assert value not in result.stdout and value not in result.stderr

@pytest.mark.parametrize('embedded', (False,True))
def test_publication_audit_rejects_prefixed_and_embedded_quoted_assignments(tmp_path,embedded):
    repo=tmp_path/'repo'; (repo/'scripts').mkdir(parents=True); shutil.copyfile(ROOT/'scripts/publication-audit',repo/'scripts/publication-audit')
    subprocess.run(['git','init','-q'],cwd=repo,check=True); value='synthetic-'+('quoted-'*2)+'value'
    if embedded:
        name='pass'+'word'; payload='connect('+name+'="'+value+'")\n'; expected='embedded_quoted_credential_assignment'
    else:
        name='db_'+'password'; payload=name+'='+value+'\n'; expected='credential_assignment'
    (repo/'settings.py').write_text(payload)
    result=subprocess.run(['python3.12',str(repo/'scripts/publication-audit')],cwd=repo,capture_output=True,text=True,timeout=20)
    assert result.returncode==1 and f'{expected}: settings.py' in result.stdout
    assert value not in result.stdout and value not in result.stderr

def test_publication_audit_scans_deleted_history_and_classifies_fixture(tmp_path):
    repo=tmp_path/'repo'; (repo/'scripts').mkdir(parents=True); (repo/'tests').mkdir(); shutil.copyfile(ROOT/'scripts/publication-audit',repo/'scripts/publication-audit')
    subprocess.run(['git','init','-q'],cwd=repo,check=True)
    synthetic='sk-proj-'+('Z_9-'*8); fixture=repo/'tests/removed-fixture.txt'; fixture.write_text(synthetic+'\n')
    subprocess.run(['git','add','.'],cwd=repo,check=True); subprocess.run(['git','-c','user.name=Test','-c','user.email=test@example.invalid','commit','-qm','fixture'],cwd=repo,check=True)
    fixture.unlink(); subprocess.run(['git','add','-u'],cwd=repo,check=True); subprocess.run(['git','-c','user.name=Test','-c','user.email=test@example.invalid','commit','-qm','remove'],cwd=repo,check=True)
    current=subprocess.run(['python3.12',str(repo/'scripts/publication-audit')],cwd=repo,capture_output=True,text=True,timeout=20)
    history=subprocess.run(['python3.12',str(repo/'scripts/publication-audit'),'--history'],cwd=repo,capture_output=True,text=True,timeout=30)
    assert current.returncode==0 and history.returncode==1
    assert '[history/test_fixture] openai_style_key: tests/removed-fixture.txt' in history.stdout
    assert synthetic not in history.stdout and synthetic not in history.stderr

def test_publication_audit_history_keeps_old_name_for_renamed_identical_blob(tmp_path):
    repo=tmp_path/'repo'; (repo/'scripts').mkdir(parents=True); shutil.copyfile(ROOT/'scripts/publication-audit',repo/'scripts/publication-audit')
    subprocess.run(['git','init','-q'],cwd=repo,check=True); (repo/'.env.production').write_text('PUBLIC_SETTING=example\n')
    identity=['-c','user.name=Test','-c','user.email=test@example.invalid']
    subprocess.run(['git','add','.'],cwd=repo,check=True); subprocess.run(['git',*identity,'commit','-qm','env name'],cwd=repo,check=True)
    subprocess.run(['git','mv','.env.production','notes.txt'],cwd=repo,check=True); subprocess.run(['git',*identity,'commit','-qm','rename'],cwd=repo,check=True)
    current=subprocess.run(['python3.12',str(repo/'scripts/publication-audit')],cwd=repo,capture_output=True,text=True,timeout=20)
    history=subprocess.run(['python3.12',str(repo/'scripts/publication-audit'),'--history'],cwd=repo,capture_output=True,text=True,timeout=30)
    assert current.returncode==0,current.stdout+current.stderr
    assert history.returncode==1 and '[history/source] sensitive_or_generated_filename: .env.production' in history.stdout

def test_publication_audit_scans_blob_referenced_directly_by_tag(tmp_path):
    repo=tmp_path/'repo'; (repo/'scripts').mkdir(parents=True); shutil.copyfile(ROOT/'scripts/publication-audit',repo/'scripts/publication-audit')
    subprocess.run(['git','init','-q'],cwd=repo,check=True); secret='sk-' + ('Direct_9-'*4)
    oid=subprocess.run(['git','hash-object','-w','--stdin'],cwd=repo,input=secret+'\n',capture_output=True,text=True,check=True).stdout.strip()
    subprocess.run(['git','tag','blob-secret',oid],cwd=repo,check=True)
    current=subprocess.run(['python3.12',str(repo/'scripts/publication-audit')],cwd=repo,capture_output=True,text=True,timeout=20)
    history=subprocess.run(['python3.12',str(repo/'scripts/publication-audit'),'--history'],cwd=repo,capture_output=True,text=True,timeout=30)
    assert current.returncode==0,current.stdout+current.stderr
    assert history.returncode==1 and '[history/source] openai_style_key: @ref-object/' in history.stdout
    assert secret not in history.stdout and secret not in history.stderr

def test_publication_audit_reports_personal_path_as_advisory_not_secret(tmp_path):
    repo=tmp_path/'repo'; (repo/'scripts').mkdir(parents=True); shutil.copyfile(ROOT/'scripts/publication-audit',repo/'scripts/publication-audit')
    subprocess.run(['git','init','-q'],cwd=repo,check=True); (repo/'notes.md').write_text('example /home/example-user/project only\n')
    result=subprocess.run(['python3.12',str(repo/'scripts/publication-audit')],cwd=repo,capture_output=True,text=True,timeout=20)
    assert result.returncode==0 and 'advisory [current/documentation] personal_absolute_path: notes.md' in result.stdout

def test_ci_security_demo_uses_ephemeral_keys_and_expected_fail_closed_cases():
    result=subprocess.run([str(ROOT/'.venv/bin/python'),str(ROOT/'scripts/ci-security-demo')],cwd=ROOT,capture_output=True,text=True,timeout=90)
    assert result.returncode==0,result.stdout+result.stderr
    assert '"key_scope": "ephemeral_ci_only"' in result.stdout
    assert '"production_trust_used": false' in result.stdout
    assert 'SIGNATURE_OR_INTEGRITY_INVALID' in result.stdout and 'SIGNATURE_MISSING' in result.stdout and 'POLICY_DATASET' in result.stdout

def test_ci_security_demo_writes_verifiable_report_and_step_summary(tmp_path):
    report=tmp_path/'mlsc-admission-report.json'; summary=tmp_path/'step-summary.md'
    result=subprocess.run(
        [str(ROOT/'.venv/bin/python'),str(ROOT/'scripts/ci-security-demo'),'--report',str(report),'--github-summary',str(summary)],
        cwd=ROOT,capture_output=True,text=True,timeout=90,
    )
    assert result.returncode==0,result.stdout+result.stderr
    output=json.loads(result.stdout); evidence=json.loads(report.read_text())
    assert evidence['status']=='verified' and evidence['gate']=='mlsc_c2_admission' and evidence['mode']=='C2'
    assert evidence['controls']=={
        'deployment_performed':False,
        'ephemeral_workspace_removed':True,
        'fixture_scope':'generated_synthetic_ci_only',
        'key_scope':'ephemeral_ci_only',
        'local_ct_state_used':False,
        'production_trust_used':False,
    }
    assert set(evidence['cases'])=={'E1','E2','E5','E7'} and all(case['matched'] for case in evidence['cases'].values())
    assert evidence['cases']['E1']['observed']['loader_called']
    assert all(not evidence['cases'][name]['observed']['loader_called'] for name in ('E2','E5','E7'))
    assert evidence['cases']['E2']['observed']['reason']=='SIGNATURE_OR_INTEGRITY_INVALID'
    assert output['report_sha256']==hashlib.sha256(report.read_bytes()).hexdigest()
    rendered=summary.read_text(); assert 'MLSC C2 admission gate' in rendered and output['report_sha256'] in rendered
    assert 'CI is the automation that invokes MLSC' in rendered and 'SIGNATURE_OR_INTEGRITY_INVALID' in rendered
    assert '<summary>Canonical JSON report</summary>' in rendered
    assert report.read_text().strip() in rendered
