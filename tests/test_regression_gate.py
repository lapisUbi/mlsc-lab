from pathlib import Path
import json
import shutil
import zipfile

from mlsc_lab import regression
from mlsc_lab.common import digest
from mlsc_lab.consumer import consume
from mlsc_lab.crypto import keygen
from mlsc_lab.live_demo import State
from mlsc_lab.mutation import mutate
from mlsc_lab.regression import train_auto_mpg
from mlsc_lab.regression_consumer import consume_regression
from mlsc_lab.regression_fixtures import prepare_regression_live

def _archive(path):
    rows=[]
    for i in range(398):
        horsepower='?' if i%67==0 else str(70+i%100)
        rows.append(f'{18+i%20}.0 {4+(i%3)*2} {100+i%250}.0 {horsepower} {1800+i*7}.0 {8+i%12}.0 {70+i%13} {1+i%3} "car {i}"\n')
    with zipfile.ZipFile(path,'w',compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr('Index','index'); archive.writestr('auto-mpg.data',''.join(rows)); archive.writestr('auto-mpg.data-original','original'); archive.writestr('auto-mpg.names','names')

def _fixture(monkeypatch,tmp_path):
    archive=tmp_path/'auto.zip'; _archive(archive); observed=digest(archive); monkeypatch.setattr(regression,'AUTO_MPG_SHA256',observed)
    acquisition=tmp_path/'acquisition.json'
    acquisition.write_text(json.dumps({'schema_version':1,'status':'verified_official_download','source_url':regression.AUTO_MPG_URL,'final_url':regression.AUTO_MPG_URL,'download_started_utc':'2026-11-03T00:00:00+00:00','download_completed_utc':'2026-11-03T00:00:01+00:00','expected_sha256':observed,'observed_sha256':observed,'bytes':archive.stat().st_size}))
    base=tmp_path/'base'; alternate=tmp_path/'alternate'
    train_auto_mpg(archive,acquisition,base,alpha=1.0,release_id='ridge-base')
    train_auto_mpg(archive,acquisition,alternate,alpha=10.0,release_id='ridge-update')
    private=tmp_path/'keys/private.pem'; public=tmp_path/'keys/public.pem'; keygen(private,public)
    fixtures=prepare_regression_live(base,alternate,private,public,tmp_path/'fixtures')
    return base,fixtures,public

def test_regression_uses_same_staging_signature_policy_order(monkeypatch,tmp_path):
    base,fixtures,public=_fixture(monkeypatch,tmp_path); events=[]
    result=consume_regression(fixtures/'templates/base',public,fixtures/'policies/current.json',base/'request.json',tmp_path/'staging',event_hook=events.append)
    assert result['outcome']=='success' and result['reason']=='ALLOWED' and result['loader_called']
    assert result['probabilities'] is None and all(isinstance(value,float) for value in result['predictions'])
    started=[event['phase'] for event in events if event['state']=='started']
    assert started==['admission','staging','format_input','signature_integrity','policy','load_inference']

def test_regression_valid_model_replacement_is_rejected_before_load(monkeypatch,tmp_path):
    base,fixtures,public=_fixture(monkeypatch,tmp_path); release=tmp_path/'tampered'; shutil.copytree(fixtures/'templates/base',release)
    mutate(release,'model',fixtures/'training/alternate/model.skops')
    result=consume_regression(release,public,fixtures/'policies/current.json',base/'request.json',tmp_path/'staging')
    assert result['outcome']=='admission_rejection' and result['reason']=='SIGNATURE_OR_INTEGRITY_INVALID' and not result['loader_called']

def test_regression_signed_wrong_dataset_reaches_policy_rejection(monkeypatch,tmp_path):
    base,fixtures,public=_fixture(monkeypatch,tmp_path)
    result=consume_regression(fixtures/'templates/dataset',public,fixtures/'policies/current.json',base/'request.json',tmp_path/'staging')
    assert result['outcome']=='admission_rejection' and result['reason']=='POLICY_DATASET' and not result['loader_called']

def test_classifier_consumer_does_not_accept_regression_release(monkeypatch,tmp_path):
    base,fixtures,public=_fixture(monkeypatch,tmp_path)
    result=consume(fixtures/'templates/base',public,fixtures/'policies/current.json',base/'request.json',tmp_path/'staging')
    assert result['outcome']=='admission_rejection' and not result['loader_called']

def test_regression_live_state_executes_real_gate(monkeypatch,tmp_path):
    base,fixtures,public=_fixture(monkeypatch,tmp_path)
    state=State(fixtures,fixtures/'policies',public,base/'request.json',tmp_path/'staging',tmp_path/'runs',task='regression')
    for scenario,expected in [('E1','success'),('E2','admission_rejection'),('E7','admission_rejection')]:
        job_id=state.start(scenario,'C2')
        import time
        for _ in range(1000):
            job=state.snapshot(job_id)
            if job['status']!='running': break
            time.sleep(.01)
        assert job['result']['outcome']==expected and job['result']['loader_called']==(expected=='success')
