"""One-command local MLOps workflow and launchers for the latest prepared UIs."""
from __future__ import annotations

from pathlib import Path
import argparse
import json
import os
import shutil
import subprocess
import sys

from .common import ROOT,Infrastructure,digest,source_state,unique_id,write_json
from .crypto import keygen
from .ait_logs import fetch as fetch_ait,prepare as prepare_ait,record_existing as record_existing_ait,train as train_ait,verify as verify_ait
from .live_fixtures import prepare_live
from .regression import AUTO_MPG_SHA256,fetch_auto_mpg,train_auto_mpg,verify_auto_mpg
from .regression_consumer import consume_regression
from .regression_fixtures import prepare_regression_live
from .pipeline_check import run as run_pipeline_check
from .tracking import log_run,server_argv

LATEST=ROOT/'.local/workflow-latest.json'

def _relative(path): return str(Path(path).resolve().relative_to(ROOT.resolve()))

def _official_inputs():
    auto=ROOT/'data/external/auto-mpg-v1'; auto_archive=auto/'auto-mpg.zip'; auto_record=auto/'acquisition.json'
    if auto_archive.exists() or auto_record.exists():
        if not (auto_archive.is_file() and auto_record.is_file()): raise Infrastructure('AUTO_MPG_INPUT_INCOMPLETE')
        verify_auto_mpg(auto_archive,auto_record)
    else: fetch_auto_mpg(auto_archive,auto_record)
    ait=ROOT/'data/external/ait-lds-v2.1'; ait_archive=ait/'russellmitchell_no-pcaps.zip'; ait_record=ait/'acquisition.json'
    if ait_archive.is_file() and not ait_record.exists(): record_existing_ait(ait_archive,ait_record)
    elif not ait_archive.exists() and not ait_record.exists(): fetch_ait(ait_archive,ait_record)
    if not (ait_archive.is_file() and ait_record.is_file()): raise Infrastructure('AIT_INPUT_INCOMPLETE')
    verify_ait(ait_archive,ait_record)
    return auto_archive,auto_record,ait_archive,ait_record

def _smoke(fixtures,request,staging,run_root,output,task='classification'):
    command=[sys.executable,'-m','mlsc_lab.live_smoke','--fixtures',str(fixtures),'--policy-root',str(fixtures/'policies'),'--public-key',str(fixtures/'trust/public.pem'),'--request',str(request),'--staging',str(staging),'--run-root',str(run_root),'--output',str(output),'--task',task]
    result=subprocess.run(command,capture_output=True,text=True,timeout=180)
    if result.returncode!=0: raise Infrastructure('WORKFLOW_LIVE_SMOKE_FAILED')
    summary=json.loads((output/'summary.json').read_text())
    if summary.get('matched')!=9 or summary.get('matrix_cells')!=9: raise Infrastructure('WORKFLOW_LIVE_SMOKE_MISMATCH')
    return summary

def run():
    if shutil.disk_usage(ROOT).free<1024**3: raise Infrastructure('INSUFFICIENT_FREE_SPACE')
    initial=source_state(); run_id=unique_id('workflow')
    data_root=ROOT/'data/workflows'/run_id; build_root=ROOT/'build'/run_id; artifact_root=ROOT/'artifacts'/run_id; result_root=ROOT/'results/workflows'/run_id; key_root=ROOT/'.local/keys'/run_id
    result_root.mkdir(parents=True,exist_ok=False)
    auto_archive,auto_acquisition,ait_archive,ait_acquisition=_official_inputs()

    regression_root=build_root/'auto-mpg-ridge'; regression=train_auto_mpg(auto_archive,auto_acquisition,regression_root,alpha=1.0,release_id=run_id+'-ridge')
    regression_alternate_root=build_root/'auto-mpg-ridge-alternate'; regression_alternate=train_auto_mpg(auto_archive,auto_acquisition,regression_alternate_root,alpha=10.0,release_id=run_id+'-ridge-alternate')
    security_sample=data_root/'ait-dns-balanced.csv'; security_record=data_root/'dataset-record.json'; security_index=data_root/'sample-index.json'
    dataset=prepare_ait(ait_archive,ait_acquisition,security_sample,security_record,security_index,seed=20261103,per_class=5000)
    model_id='ait-dns-security-workflow'
    logistic=train_ait(security_sample,security_record,build_root/'security-logistic','logistic_regression',model_id=model_id,release_id=run_id+'-logistic')
    mlp=train_ait(security_sample,security_record,build_root/'security-mlp','mlp_classifier',model_id=model_id,release_id=run_id+'-mlp')

    private=key_root/'private.pem'; public=key_root/'public.pem'; keygen(private,public)
    regression_fixtures=prepare_regression_live(regression_root,regression_alternate_root,private,public,artifact_root/'live-regression')
    regression_smoke=_smoke(regression_fixtures,regression_root/'request.json',ROOT/'.local/regression-workflow-staging'/run_id,result_root/'regression-live-runs',result_root/'regression-live-summary',task='regression')
    fixtures=prepare_live(mlp,logistic,private,public,artifact_root/'live-security')
    smoke=_smoke(fixtures,mlp/'request.json',ROOT/'.local/workflow-staging'/run_id,result_root/'live-runs',result_root/'live-summary')
    checkpoints=run_pipeline_check(fixtures,public,fixtures/'policies/current.json',mlp/'request.json',ROOT/'.local/checkpoint-staging'/run_id,result_root/'two-checkpoints')

    regression_tracking=log_run('mlsc-lab-workflow','auto-mpg-ridge',{'dataset':'Auto MPG','split_seed':4242,'model':'Ridge(alpha=1.0)'},regression['metrics'],{'task':'regression','run_id':run_id,'source_commit':initial['code_commit']},[regression_root/'training-record.json',regression_root/'model.skops'])
    tracking=[]
    for name,path in (('security-logistic',logistic),('security-mlp',mlp)):
        record=json.loads((path/'training-record.json').read_text()); quality=record['quality_holdout']
        tracking.append(log_run('mlsc-lab-workflow',name,{'dataset':'AIT-LDS-v2.1 DNS security log','split_seed':record['split_diagnostics']['split_seed'],'model':record['provenance']['model_spec']['family']},{k:v for k,v in quality.items() if isinstance(v,(int,float))},{'task':'security_log_classification','run_id':run_id,'source_commit':initial['code_commit'],'admission_matrix':'9/9','two_checkpoints':str(checkpoints['matched'])},[path/'training-record.json',path/'provenance.json',path/'model.skops']))

    if source_state()!=initial: raise Infrastructure('SOURCE_CHANGED_DURING_WORKFLOW')
    manifest={'schema_version':1,'run_id':run_id,'source':initial,'datasets':{'auto_mpg':{'archive_sha256':AUTO_MPG_SHA256,'training':_relative(regression_root),'alternate_training':_relative(regression_alternate_root),'metrics':regression['metrics']},'ait_lds_v2_1':{'archive_sha256':dataset['acquisition']['archive_sha256'],'synthetic_testbed':True,'sample_sha256':dataset['sample_sha256'],'sample':_relative(security_sample),'sample_index':_relative(security_index),'logistic':_relative(logistic),'mlp':_relative(mlp)}},'regression_security_demo':{'fixtures':_relative(regression_fixtures),'request':_relative(regression_root/'request.json'),'matrix':{'matched':regression_smoke['matched'],'cells':regression_smoke['matrix_cells']},'summary':_relative(result_root/'regression-live-summary/summary.json'),'task':'regression','model_family':'ridge'},'security_demo':{'fixtures':_relative(fixtures),'request':_relative(mlp/'request.json'),'matrix':{'matched':smoke['matched'],'cells':smoke['matrix_cells']},'summary':_relative(result_root/'live-summary/summary.json'),'two_checkpoints':_relative(result_root/'two-checkpoints/summary.json')},'tracking':{'regression':regression_tracking,'classifiers':tracking},'limitations':['E2 uses a controlled alternate trained model, not unknown executable code','signature proves package integrity and trusted-key provenance, not benign model weights','prediction requests use the version verified at activation; they do not repeat cryptographic verification','publisher checkpoint is reproduced locally; GitHub CI separately invokes the same MLSC C2 gate with synthetic fixtures and does not deploy to CT','Auto MPG random holdout and AIT transaction-group holdout are laboratory evaluations, not production guarantees','AIT-LDS is generated in a synthetic enterprise testbed; it is not production SOC traffic']}
    write_json(result_root/'manifest.json',manifest,exclusive=True); write_json(LATEST,{'schema_version':1,'manifest':_relative(result_root/'manifest.json')})
    print(json.dumps({'status':'completed','run_id':run_id,'manifest':str(result_root/'manifest.json'),'ui_command':'./mlsc ui','regression_ui_command':'./mlsc regression-ui','regression_check_command':'./mlsc regression-check','prediction_ui_command':'./mlsc serve','mlflow_command':'./mlsc mlflow','regression_metrics':regression['metrics'],'regression_security_matrix':'9/9','security_matrix':'9/9','two_checkpoints':'matched'},ensure_ascii=False))
    return 0

def _latest_manifest():
    if not LATEST.is_file(): raise Infrastructure('NO_COMPLETED_WORKFLOW_RUN')
    pointer=json.loads(LATEST.read_text()); manifest=(ROOT/pointer['manifest']).resolve()
    if not manifest.is_relative_to(ROOT.resolve()) or not manifest.is_file(): raise Infrastructure('INVALID_WORKFLOW_POINTER')
    return json.loads(manifest.read_text())

def ui():
    manifest=_latest_manifest(); demo=manifest['security_demo']; fixtures=(ROOT/demo['fixtures']).resolve(); request=(ROOT/demo['request']).resolve()
    for path in (fixtures,request):
        if not path.is_relative_to(ROOT.resolve()): raise Infrastructure('INVALID_WORKFLOW_POINTER')
    run_id=manifest['run_id']; argv=[sys.executable,'-m','mlsc_lab.live_demo','--fixtures',str(fixtures),'--policy-root',str(fixtures/'policies'),'--public-key',str(fixtures/'trust/public.pem'),'--request',str(request),'--staging',str(ROOT/'.local/ui-staging'/run_id),'--run-root',str(ROOT/'results/ui'/run_id),'--port','8765']
    os.execv(sys.executable,argv)

def regression_ui():
    manifest=_latest_manifest(); demo=manifest['regression_security_demo']; fixtures=(ROOT/demo['fixtures']).resolve(); request=(ROOT/demo['request']).resolve(); run_id=manifest['run_id']
    for path in (fixtures,request):
        if not path.is_relative_to(ROOT.resolve()): raise Infrastructure('INVALID_WORKFLOW_POINTER')
    argv=[sys.executable,'-m','mlsc_lab.live_demo','--fixtures',str(fixtures),'--policy-root',str(fixtures/'policies'),'--public-key',str(fixtures/'trust/public.pem'),'--request',str(request),'--staging',str(ROOT/'.local/regression-ui-staging'/run_id),'--run-root',str(ROOT/'results/ui'/run_id/'regression'),'--task','regression','--port','8767']
    os.execv(sys.executable,argv)

def regression_check():
    manifest=_latest_manifest(); demo=manifest['regression_security_demo']; fixtures=(ROOT/demo['fixtures']).resolve(); request=(ROOT/demo['request']).resolve(); run_id=manifest['run_id']
    result=consume_regression(fixtures/'templates/base',fixtures/'trust/public.pem',fixtures/'policies/current.json',request,ROOT/'.local/regression-check-staging'/run_id)
    print(json.dumps(result,ensure_ascii=False,sort_keys=True)); return result['exit_code']

def serve():
    manifest=_latest_manifest(); demo=manifest['security_demo']; fixtures=(ROOT/demo['fixtures']).resolve(); request=(ROOT/demo['request']).resolve(); run_id=manifest['run_id']
    for path in (fixtures,request):
        if not path.is_relative_to(ROOT.resolve()): raise Infrastructure('INVALID_WORKFLOW_POINTER')
    argv=[sys.executable,'-m','mlsc_lab.prediction_demo','--fixtures',str(fixtures),'--public-key',str(fixtures/'trust/public.pem'),'--policy',str(fixtures/'policies/current.json'),'--request',str(request),'--staging',str(ROOT/'.local/active-staging'/run_id),'--run-root',str(ROOT/'results/ui'/run_id/'active'),'--port','8766']; os.execv(sys.executable,argv)

def mlflow_server():
    argv=server_argv(5000); os.execv(argv[0],argv)

def main(argv=None):
    p=argparse.ArgumentParser(description='One-command local MLSC workflow'); p.add_argument('command',choices=['run','ui','regression-ui','regression-check','serve','mlflow']); args=p.parse_args(argv)
    try:
        return {'run':run,'ui':ui,'regression-ui':regression_ui,'regression-check':regression_check,'serve':serve,'mlflow':mlflow_server}[args.command]() or 0
    except Infrastructure as exc:
        print(json.dumps({'status':'failed','reason':str(exc)})); return 1

if __name__=='__main__': raise SystemExit(main())
