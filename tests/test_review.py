"""Audit regressions: benign fixtures, real signatures and saved result records."""
import copy
from collections import Counter
import json
import os
from pathlib import Path
import subprocess
import sys
import pytest
from mlsc_lab.common import ROOT, Infrastructure, canonical, read_json
from mlsc_lab.consumer import new_result
from mlsc_lab.experiment import decode_worker, report
from test_gate import copied, run


def example_row():
    result=new_result('C0'); result.update(outcome='success',exit_code=0,reason='ALLOWED',loader_called=True,predictions=[0],probabilities=[[0.7,0.3]])
    result['timings']['load_inference']=0.01; result['timings']['total']=0.02
    return {'schema_version':1,'run_id':'regression','trial_id':'E1-C0','scenario_id':'E1','repetition':0,'mode':'C0','expected':'success','expected_loader':True,'expected_reason':'ALLOWED','matched':True,'process_exit_code':0,'result':result}


@pytest.mark.parametrize('change',[{'mode':'C0'},{'operation':'verify'},{'loader_called':False}])
def test_worker_response_must_match_run_request(change):
    result=example_row()['result']; result['mode']='C2'; result.update(change)
    decoded=decode_worker(subprocess.CompletedProcess([],0,json.dumps(result),''),'C2')
    assert decoded['reason']=='WORKER_INVALID_RESULT'


def test_report_recomputes_outcomes_instead_of_trusting_matched(tmp_path):
    row=example_row(); row['result']=new_result('C0'); row['result']['reason']='WORKER_TIMEOUT'
    row['process_exit_code']=-1; row['matched']=True
    log=tmp_path/'trials.jsonl'; log.write_bytes(canonical(row))
    summary,_=report(log,tmp_path/'report')
    assert summary['matched']==0 and summary['infrastructure_failures']==1


def test_report_uses_independent_scenario_expectation(tmp_path):
    row=example_row(); row.update(expected='admission_rejection',expected_loader=False,expected_reason='FAKE',matched=True)
    row['result'].update(outcome='admission_rejection',reason='FAKE',exit_code=2,loader_called=False)
    row['process_exit_code']=2
    log=tmp_path/'trials.jsonl'; log.write_bytes(canonical(row))
    with pytest.raises(Infrastructure,match='EXPECTATION_MISMATCH'): report(log,tmp_path/'report')


@pytest.mark.parametrize('same_id',[True,False])
def test_report_rejects_duplicate_observations(tmp_path,same_id):
    a=example_row(); b=copy.deepcopy(a)
    if not same_id: b['trial_id']+='-duplicate-cell'
    log=tmp_path/'trials.jsonl'; log.write_bytes(canonical(a)+canonical(b))
    with pytest.raises(Infrastructure,match='DUPLICATE_TRIAL'): report(log,tmp_path/'report')


def test_report_exposes_timing_and_outcome_denominators(tmp_path):
    row=example_row(); log=tmp_path/'trials.jsonl'; log.write_bytes(canonical(row))
    summary,_=report(log,tmp_path/'report')
    assert summary['timing_samples']['C0']['signature_integrity']==0
    assert summary['timing_samples']['C0']['load_inference']==1
    assert summary['outcome_counts']['C0']['success']==1
    assert summary['observed_trials']==1 and summary['complete_matrix'] is False


@pytest.mark.parametrize('permissions',[0o777,0o770])
def test_staging_rejects_replaceable_ancestor(lab,tmp_path,permissions):
    release=copied(lab,tmp_path)
    parent=tmp_path/'shared'; parent.mkdir(); parent.chmod(permissions)
    from mlsc_lab.consumer import consume
    r=consume(release,lab/'keys/public.pem',lab/'fixtures/policies/current.json',ROOT/'configs/request.json',parent/'staging')
    assert r['reason']=='UNPROTECTED_STAGING_ANCESTOR' and not r['loader_called']


def test_denial_never_constructs_skops_nodes(lab,tmp_path,monkeypatch):
    from skops.io._audit import Node
    original=Node.construct; calls=[]
    def observe(self):
        calls.append(type(self).__name__); return original(self)
    monkeypatch.setattr(Node,'construct',observe)
    release=copied(lab,tmp_path,'dataset')
    r=run(lab,tmp_path,release)
    assert r['reason']=='POLICY_DATASET' and not r['loader_called'] and calls==[]


def test_mutation_process_failure_is_recorded_for_every_trial(lab,tmp_path,monkeypatch):
    import mlsc_lab.experiment as ex
    root=tmp_path/'project'; (root/'experiments').mkdir(parents=True)
    (root/'experiments/scenarios.json').write_bytes(canonical(read_json(ROOT/'experiments/scenarios.json')[:1]))
    monkeypatch.setattr(ex,'ROOT',root)
    fixtures=tmp_path/'fixtures'; import shutil
    shutil.copytree(lab/'fixtures',fixtures)
    monkeypatch.setattr(ex,'prepare',lambda output:fixtures)
    real_run=subprocess.run
    def failed_mutation(args,**kwargs):
        if 'mlsc_lab.mutate_worker' in args:
            return real_run([sys.executable,'-c','raise SystemExit(7)'],**kwargs)
        return real_run(args,**kwargs)
    monkeypatch.setattr(ex.subprocess,'run',failed_mutation)
    result=ex.experiment(output=tmp_path/'experiment')
    assert result['trials']==3 and result['infrastructure_failures']==3 and result['matched']==0
    rows=[json.loads(line) for line in Path(result['log']).read_text().splitlines()]
    assert all(r['result']['reason']=='MUTATION_PROCESS_FAILED' and not r['result']['loader_called'] for r in rows)


def test_container_engine_timeout_is_saved(tmp_path,monkeypatch):
    import mlsc_lab.containers as containers
    monkeypatch.setattr(containers,'ROOT',tmp_path)
    monkeypatch.setattr(containers.shutil,'which',lambda name:name if name=='docker' else None)
    real_run=subprocess.run
    def timeout_engine(args,**kwargs):
        return real_run([sys.executable,'-c','import time; time.sleep(1)'],capture_output=True,text=True,timeout=.02)
    monkeypatch.setattr(containers.subprocess,'run',timeout_engine)
    assert containers.run()==1
    status=next((tmp_path/'results/raw').glob('*/status.json'))
    assert read_json(status)['reason']=='NO_ACCESSIBLE_CONTAINER_ENGINE'
    assert read_json(status.parent/'engine-diagnostics.json')[0]['error']=='TimeoutExpired'


def test_container_command_timeout_keeps_diagnostics(tmp_path):
    from mlsc_lab.containers import recorded_command
    with pytest.raises(subprocess.TimeoutExpired):
        recorded_command(tmp_path,[sys.executable,'-c','import time; print("started",flush=True); time.sleep(1)'],'timeout',timeout=.1)
    evidence=read_json(tmp_path/'timeout.json')
    assert evidence['error']=='TimeoutExpired' and 'started' in evidence['stdout']


@pytest.mark.parametrize(('inspect_code','pulls'),[(0,0),(1,1)])
def test_container_base_pull_only_when_pinned_digest_absent(tmp_path,monkeypatch,inspect_code,pulls):
    import mlsc_lab.containers as containers
    monkeypatch.setattr(containers.subprocess,'run',lambda *a,**k:subprocess.CompletedProcess(a[0],inspect_code,'[]','missing'))
    calls=[]
    containers.ensure_base('docker',tmp_path,lambda args,name,timeout:calls.append((args,name,timeout)))
    assert len(calls)==pulls
    evidence=read_json(tmp_path/'base-local-inspect.json')
    assert evidence['returncode']==inspect_code and evidence['argv']==['docker','image','inspect',containers.BASE]


def test_timed_out_job_can_be_removed_without_leaving_it_running(tmp_path):
    import shutil
    from mlsc_lab.containers import remove_job,recorded_command
    from mlsc_lab.common import unique_id
    if not shutil.which('podman'): pytest.skip('rootless Podman unavailable')
    if subprocess.run(['podman','image','exists','mlsc-lab:local'],capture_output=True).returncode:
        pytest.skip('local lab image unavailable')
    name=unique_id('mlsc-review-timeout').lower()
    command=lambda args,label:recorded_command(tmp_path,args,label,timeout=30)
    try:
        command(['podman','run','-d','--name',name,'--userns','keep-id','--user',f'{os.getuid()}:{os.getgid()}','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges','--network','none','--entrypoint','python','mlsc-lab:local','-c','import time; time.sleep(60)'],'start')
        remove_job(command,'podman',name,'remove')
        assert subprocess.run(['podman','container','exists',name],capture_output=True).returncode==1
    finally:
        subprocess.run(['podman','rm','--force',name],capture_output=True,timeout=30)


def test_formal_run_checks_source_after_last_worker(lab,tmp_path,monkeypatch):
    import mlsc_lab.experiment as ex
    import shutil
    root=tmp_path/'project'; (root/'experiments').mkdir(parents=True)
    (root/'experiments/scenarios.json').write_bytes(canonical(read_json(ROOT/'experiments/scenarios.json')[:1]))
    (root/'trust').mkdir(); shutil.copyfile(lab/'keys/public.pem',root/'trust/public.pem')
    monkeypatch.setattr(ex,'ROOT',root)
    fixtures=tmp_path/'fixtures'; shutil.copytree(lab/'fixtures',fixtures)
    monkeypatch.setattr(ex,'prepare',lambda output:fixtures)
    state=new_result()['source']; state.update(developmental=False,dirty=False,code_commit='a'*40,git_status='')
    changed=False; calls=0; real_run=subprocess.run
    monkeypatch.setattr(ex,'source_state',lambda:{**state,'dirty':changed,'developmental':changed})
    def last_worker(args,**kwargs):
        nonlocal changed,calls
        proc=real_run(args,**kwargs)
        if 'mlsc_lab' in args and 'run' in args:
            calls+=1
            if calls==3: changed=True
        return proc
    monkeypatch.setattr(ex.subprocess,'run',last_worker)
    with pytest.raises(Infrastructure,match='SOURCE_CHANGED_DURING_FORMAL_EXPERIMENT'):
        ex.experiment(output=tmp_path/'experiment',formal=True)


@pytest.mark.parametrize('prior_success',[True,False])
@pytest.mark.parametrize('failure_stage',['tests','experiment'])
def test_documentation_does_not_hide_new_failed_runs(tmp_path,prior_success,failure_stage):
    import shutil
    root=tmp_path/'project'; (root/'scripts').mkdir(parents=True); (root/'docs').mkdir()
    (root/'.venv').symlink_to(ROOT/'.venv',target_is_directory=True)
    shutil.copyfile(ROOT/'scripts/document-evidence',root/'scripts/document-evidence')
    from mlsc_lab.common import write_json
    success={'status':'verified','engine':'docker','base_image':'fixture-image','base_id':'fixture-base','image_id':'fixture-id'}
    if prior_success: write_json(root/'results/raw/containers-old/status.json',success)
    write_json(root/'results/raw/containers-new/status.json',{'status':'infrastructure_failure','engine':'docker','reason':'observed failure'})
    if prior_success: os.utime(root/'results/raw/containers-old/status.json',(1,1))
    write_json(root/'results/raw/tests-new/status.json',{'exit_code':1 if failure_stage=='tests' else 0})
    (root/'results/raw/tests-new/pytest.txt').write_text('1 failed, 2 passed')
    row=example_row(); summary={'matched':0,'trials':1,'infrastructure_failures':1,'developmental':True,'source_commits':[], 'log':str(root/'results/raw/demo/trials.jsonl')}
    if failure_stage=='experiment':
        summary.update(matched=1,infrastructure_failures=0)
        write_json(root/'results/raw/experiment-new/status.json',{'status':'infrastructure_failure','reason':'PREPARATION_FAILED'})
    write_json(root/'results/reports/latest/summary.json',summary)
    write_json(root/'results/reports/measurement-latest/summary.json',{'schema_version':1,'status':'verified','run_id':'measure-newer','statistics':{},'false_rejection':{'false_rejections':0,'denominator':1}})
    p=subprocess.run([sys.executable,str(root/'scripts/document-evidence')],env={**os.environ,'MLSC_ROOT':str(root)},capture_output=True,text=True,timeout=30)
    assert p.returncode==0,p.stderr
    status=read_json(root/'docs/status.json')
    assert status['local_implementation']!='implemented_verified'
    assert status['latest_container_attempt']['status']=='infrastructure_failure'
    assert status['docker_engine_runtime']!='implemented_verified'
    manual=(root/'docs/MANUAL_ACTIONS_RU.md').read_text()
    assert 'завершены без блокеров' not in manual


@pytest.mark.parametrize('measurement_present',[False,True])
def test_manual_actions_requires_verified_tests_experiment_and_measurement(tmp_path,measurement_present):
    import shutil
    root=tmp_path/'project'; (root/'scripts').mkdir(parents=True); (root/'docs').mkdir()
    (root/'.venv').symlink_to(ROOT/'.venv',target_is_directory=True)
    shutil.copyfile(ROOT/'scripts/document-evidence',root/'scripts/document-evidence')
    from mlsc_lab.common import write_json
    write_json(root/'results/raw/containers-new/status.json',{'status':'verified','engine':'docker','base_image':'fixture-image','base_id':'fixture-base','image_id':'fixture-id'})
    write_json(root/'results/raw/tests-new/status.json',{'exit_code':0})
    (root/'results/raw/tests-new/pytest.txt').write_text('3 passed')
    write_json(root/'results/raw/experiment-new/status.json',{'status':'verified','formal_requested':True})
    write_json(root/'results/reports/experiment/summary.json',{'report_type':'experiment','matched':1,'trials':1,'infrastructure_failures':0,'complete_matrix':True,'developmental':False,'source_commits':['a'*40],'log':str(root/'results/raw/experiment/trials.jsonl')})
    if measurement_present:
        write_json(root/'results/reports/measure/summary.json',{'report_type':'measurement','schema_version':1,'status':'verified','run_id':'measure-ok','source':{'code_commit':'a'*40},'statistics':{},'false_rejection':{'false_rejections':0,'infrastructure_failures':0,'denominator':1}})
    p=subprocess.run([sys.executable,str(root/'scripts/document-evidence')],capture_output=True,text=True,timeout=30)
    assert p.returncode==0,p.stderr
    manual=(root/'docs/MANUAL_ACTIONS_RU.md').read_text()
    assert ('завершены без блокеров' in manual) is measurement_present
    status=read_json(root/'docs/status.json')
    assert (status['local_implementation']=='implemented_verified') is measurement_present


@pytest.mark.parametrize(('missing','expected'),[
    ('test_status','test status отсутствует'),
    ('formal_status','formal status отсутствует'),
    ('formal_summary','formal summary отсутствует'),
    ('measurement_summary','MEASURE summary отсутствует'),
    ('measurement_status','MEASURE status=missing'),
])
def test_documentation_requires_every_mandatory_evidence(tmp_path,missing,expected):
    import shutil
    root=tmp_path/'project'; (root/'scripts').mkdir(parents=True); (root/'docs').mkdir()
    (root/'.venv').symlink_to(ROOT/'.venv',target_is_directory=True)
    shutil.copyfile(ROOT/'scripts/document-evidence',root/'scripts/document-evidence')
    from mlsc_lab.common import write_json
    write_json(root/'results/raw/containers-new/status.json',{'status':'verified','engine':'docker','base_image':'fixture-image','base_id':'fixture-base','image_id':'fixture-id'})
    if missing!='test_status':
        write_json(root/'results/raw/tests-new/status.json',{'exit_code':0})
        (root/'results/raw/tests-new/pytest.txt').write_text('3 passed')
    if missing!='formal_status':
        write_json(root/'results/raw/experiment-new/status.json',{'status':'verified','formal_requested':True})
    if missing!='formal_summary':
        write_json(root/'results/reports/experiment/summary.json',{'report_type':'experiment','matched':1,'trials':1,'infrastructure_failures':0,'complete_matrix':True,'developmental':False,'source_commits':['a'*40],'log':str(root/'results/raw/experiment/trials.jsonl')})
    if missing!='measurement_summary':
        measurement={'report_type':'measurement','schema_version':1,'run_id':'measure-ok','source':{'code_commit':'a'*40},'statistics':{},'false_rejection':{'false_rejections':0,'infrastructure_failures':0,'denominator':1}}
        if missing!='measurement_status': measurement['status']='verified'
        write_json(root/'results/reports/measure/summary.json',measurement)
    p=subprocess.run([sys.executable,str(root/'scripts/document-evidence')],capture_output=True,text=True,timeout=30)
    assert p.returncode==0,p.stderr
    manual=(root/'docs/MANUAL_ACTIONS_RU.md').read_text()
    assert 'завершены без блокеров' not in manual
    assert expected in manual
    assert read_json(root/'docs/status.json')['local_implementation']=='verification_failed'

@pytest.mark.parametrize('protocol',[True,-1,999])
def test_skops_protocol_default_deny(lab,tmp_path,protocol):
    import zipfile
    release=copied(lab,tmp_path); model=release/'payload/model.skops'
    with zipfile.ZipFile(model) as z: entries={name:z.read(name) for name in z.namelist()}
    schema=json.loads(entries['schema.json']); schema['protocol']=protocol; entries['schema.json']=canonical(schema)
    with zipfile.ZipFile(model,'w') as z:
        for name,content in entries.items(): z.writestr(name,content)
    r=run(lab,tmp_path,release,'C0')
    assert r['reason']=='INVALID_MODEL_FORMAT' and not r['loader_called']


def test_failed_preparation_leaves_experiment_status(tmp_path,monkeypatch):
    import mlsc_lab.experiment as ex
    def fail(output): raise Infrastructure('BENIGN_PREPARATION_FAILURE')
    monkeypatch.setattr(ex,'prepare',fail)
    with pytest.raises(Infrastructure,match='BENIGN_PREPARATION_FAILURE'):
        ex.experiment(output=tmp_path/'experiment')
    status=read_json(tmp_path/'experiment/status.json')
    assert status['status']=='infrastructure_failure' and status['reason']=='BENIGN_PREPARATION_FAILURE'


def test_measurement_config_and_nearest_rank_percentile():
    from mlsc_lab.measure import percentile95
    config=read_json(ROOT/'configs/measurement.json','measurement_config')
    assert len(config['variants'])==3 and config['repetitions']==30
    assert percentile95(range(1,21))==19
    assert percentile95([3])==3 and percentile95([]) is None


def test_measurement_aggregate_known_dataset():
    from mlsc_lab.measure import aggregate
    rows=[]
    for repetition,value in enumerate([1,2,3,4]):
        result=new_result('C0'); result['timings']['total']=value
        rows.append({'variant':'known','execution':'warmed_in_process','mode':'C0','repetition':repetition,'process_seconds':None,'startup_wrapper_seconds':None,'result':result})
    cell=aggregate(rows,[{'id':'known'}])['known']['warmed_in_process']['C0']['total']
    assert cell=={'samples':4,'median_seconds':2.5,'p95_seconds':4.0,'min_seconds':1.0,'max_seconds':4.0,'spread_seconds':3.0}


def test_measurement_schedule_balances_each_mode_position_for_each_model():
    from mlsc_lab.measure import _schedule
    variants=[{'id':'small'},{'id':'medium'},{'id':'large'}]
    positions=Counter()
    for repetition,order_index,variant,mode in _schedule(variants,30):
        positions[(variant['id'],mode,order_index % 3)]+=1
    assert set(positions.values())=={10}
    assert len(positions)==27


def test_legitimate_rejection_and_infrastructure_are_recorded_separately():
    from mlsc_lab.measure import legitimate_observation, false_rejection_summary
    rejected=new_result('C2'); rejected.update(outcome='admission_rejection',reason='POLICY_RELEASE',exit_code=2)
    failed=new_result('C2'); failed.update(outcome='infrastructure_failure',reason='BACKEND_FAILED',exit_code=1)
    allowed=new_result('C2'); allowed.update(outcome='success',reason='ALLOWED',exit_code=0,loader_called=True)
    rows=[
        legitimate_observation('run',0,'update-1','small',rejected),
        legitimate_observation('run',0,'update-2','medium',failed),
        legitimate_observation('run',0,'update-3','large',allowed),
    ]
    summary=false_rejection_summary(rows,['small','medium','large'])
    assert summary['false_rejections']==1 and summary['infrastructure_failures']==1
    assert summary['denominator']==3
    assert summary['by_variant']['small']['false_rejections']==1
    assert summary['by_variant']['medium']['infrastructure_failures']==1
    assert summary['by_variant']['large']['denominator']==1


def test_formal_attachment_requires_complete_verified_matching_source():
    from mlsc_lab.measure import validate_scenario_attachment
    source={'code_commit':'a'*40,'dirty':False,'tree_sha256':'b'*64,'developmental':False,'git_status':''}
    status={'status':'verified','formal_requested':True,'source':source}
    manifest={'formal_requested':True,'source':source}
    rows=[example_row()]; rows[0]['result']['source']=source
    accepted=validate_scenario_attachment(rows,1,status,manifest,source)
    assert accepted['matched']==1 and accepted['infrastructure_failures']==0
    with pytest.raises(Infrastructure,match='FORMAL_SCENARIO_EVIDENCE_INVALID'):
        validate_scenario_attachment(rows,2,status,manifest,source)
    with pytest.raises(Infrastructure,match='FORMAL_SCENARIO_SOURCE_MISMATCH'):
        validate_scenario_attachment(rows,1,status,{**manifest,'source':{**source,'code_commit':'c'*40}},source)
    mismatched=copy.deepcopy(rows); mismatched[0]['result']['source']={**source,'code_commit':'d'*40}
    with pytest.raises(Infrastructure,match='FORMAL_SCENARIO_SOURCE_MISMATCH'):
        validate_scenario_attachment(mismatched,1,status,manifest,source)


def test_provenance_v2_has_separate_data_and_authoritative_estimator_config(lab):
    provenance=read_json(lab/'fixtures/templates/base/payload/provenance.json')
    from mlsc_lab.common import validate
    validated=validate(provenance,'provenance')
    assert validated['schema_version']==2 and 'training_config' not in validated
    assert validated['data_config']['rows']==2000
    assert validated['model_spec']['family']=='logistic_regression' and validated['model_spec']['C']==1.0


def test_legacy_provenance_v1_remains_readable(lab):
    from mlsc_lab.common import validate
    provenance=read_json(lab/'fixtures/templates/base/payload/provenance.json')
    provenance['schema_version']=1
    provenance['training_config']=read_json(ROOT/'configs/training.json','training')
    provenance.pop('data_config')
    assert validate(provenance,'provenance')['schema_version']==1
