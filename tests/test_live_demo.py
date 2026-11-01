import http.client
import json
import os
import shutil
import subprocess
import sys
import threading
import time

import pytest

from mlsc_lab.build import data,train
from mlsc_lab.common import ROOT,read_json
from mlsc_lab.live_demo import HTML,Server,State


def state_for(lab,tmp_path):
    return State(lab/'fixtures',lab/'fixtures/policies',lab/'keys/public.pem',ROOT/'configs/request.json',tmp_path/'staging',tmp_path/'runs')


def wait_job(state,job_id,timeout=15):
    deadline=time.monotonic()+timeout
    while time.monotonic()<deadline:
        job=state.snapshot(job_id)
        if job['status']!='running': return job
        time.sleep(.02)
    pytest.fail('live demo job did not finish')


@pytest.mark.parametrize(('scenario','mode','outcome','reason','loader'),[
    ('E1','C0','success','ALLOWED',True),('E1','C1','success','ALLOWED',True),('E1','C2','success','ALLOWED',True),
    ('E2','C0','success','ALLOWED',True),('E2','C1','admission_rejection','SIGNATURE_OR_INTEGRITY_INVALID',False),('E2','C2','admission_rejection','SIGNATURE_OR_INTEGRITY_INVALID',False),
    ('E7','C0','success','ALLOWED',True),('E7','C1','success','ALLOWED',True),('E7','C2','admission_rejection','POLICY_DATASET',False),
])
def test_live_demo_real_matrix(lab,tmp_path,scenario,mode,outcome,reason,loader):
    state=state_for(lab,tmp_path); job=wait_job(state,state.start(scenario,mode)); result=job['result']
    assert job['status']=='finished' and result['outcome']==outcome and result['reason']==reason
    assert result['loader_called'] is loader
    assert job['events'][0]['phase']=='admission' and job['events'][-1]['phase']=='admission'
    assert all('at_monotonic_ns' in event for event in job['events'])
    phases={event['phase']:event for event in job['events'] if event['phase']!='admission'}
    terminal={name:event for name,event in phases.items() if event['state']!='started'}
    if scenario=='E2' and mode in ('C1','C2'):
        assert terminal['signature_integrity']['state']=='rejected'
        assert terminal['signature_integrity']['reason']=='SIGNATURE_OR_INTEGRITY_INVALID'
    elif scenario=='E7' and mode=='C2':
        assert terminal['signature_integrity']['state']=='succeeded'
        assert terminal['policy']['state']=='rejected'
        assert terminal['policy']['reason']=='POLICY_DATASET'
    else:
        assert all(event['state']=='succeeded' for event in terminal.values())


def test_live_demo_refuses_double_start(lab,tmp_path):
    state=state_for(lab,tmp_path)
    state.active='busy'; state.jobs['busy']={'status':'running'}
    with pytest.raises(RuntimeError): state.start('E1','C2')


def test_live_demo_disables_run_before_start_request_finishes():
    assert "starting=true;runButton.disabled=true" in HTML
    assert "if(current||starting)return" in HTML


def test_live_http_origin_csrf_and_routes(lab,tmp_path):
    state=state_for(lab,tmp_path); server=Server(('127.0.0.1',0),state)
    thread=threading.Thread(target=server.serve_forever,daemon=True); thread.start()
    try:
        conn=http.client.HTTPConnection('127.0.0.1',server.server_port,timeout=5)
        conn.request('GET','/'); response=conn.getresponse(); body=response.read(); assert response.status==200 and state.csrf.encode() in body
        conn.request('POST','/api/run',body=b'{"scenario":"E1","mode":"C2"}',headers={'Content-Type':'application/json'})
        assert conn.getresponse().status==403
        headers={'Content-Type':'application/json','X-MLSC-CSRF':state.csrf,'Origin':'https://evil.example'}
        conn.request('POST','/api/run',body=b'{"scenario":"E1","mode":"C2"}',headers=headers)
        assert conn.getresponse().status==403
        headers={'Content-Type':'application/json','X-MLSC-CSRF':state.csrf}
        conn.request('POST','/api/run',body=b'{"scenario":"E1","scenario":"E2","mode":"C2"}',headers=headers)
        assert conn.getresponse().status==400
        conn.request('GET','/../../etc/passwd',headers={'X-MLSC-CSRF':state.csrf})
        assert conn.getresponse().status==404
    finally:
        server.shutdown(); server.server_close(); thread.join(timeout=5)


def test_admit_human_and_json_exit_codes(lab,tmp_path):
    release=tmp_path/'release'; shutil.copytree(lab/'fixtures/templates/base',release)
    env={**os.environ,'PYTHONPATH':str(ROOT/'src')}
    base=[sys.executable,'-m','mlsc_lab','admit','--release',str(release),'--policy',str(lab/'fixtures/policies/current.json'),'--public-key',str(lab/'keys/public.pem'),'--staging',str(tmp_path/'staging')]
    human=subprocess.run(base,capture_output=True,text=True,timeout=30,env=env)
    assert human.returncode==0 and 'Admission: ALLOWED' in human.stdout and 'Model loader called: yes' in human.stdout
    machine=subprocess.run(base+['--format','json'],capture_output=True,text=True,timeout=30,env=env)
    result=json.loads(machine.stdout); assert machine.returncode==result['exit_code']==0 and result['loader_called']


def test_mlp_classifier_is_real_and_roundtrips(tmp_path):
    cfg=read_json(ROOT/'configs/training.json','training'); snapshot=tmp_path/'data.csv'; data(snapshot,cfg)
    output=train(snapshot,cfg,tmp_path/'mlp',algorithm='mlp_classifier')
    record=read_json(output/'training-record.json')
    assert record['provenance']['model_spec']['family']=='mlp_classifier'
    assert record['unknown_types']==['sklearn.neural_network._stochastic_optimizers.AdamOptimizer']
