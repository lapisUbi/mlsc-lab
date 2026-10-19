from pathlib import Path
import csv
import html
import statistics
import subprocess
import sys
import shutil
from .common import ROOT, Infrastructure, canonical, parse_json,read_json,write_json,validate,source_state,environment,unique_id,digest
from .fixtures import prepare
from .mutation import mutate
from .consumer import new_result
from .build import provision_policy

def report(log,output=None):
    log=Path(log); rows=[validate(parse_json(line),'trial') for line in log.read_bytes().splitlines() if line]
    if not rows: raise Infrastructure('EMPTY_EXPERIMENT_LOG')
    output=Path(output or ROOT/'results/reports'/unique_id('report')); output.mkdir(parents=True,exist_ok=False)
    with (output/'trials.csv').open('w',newline='') as f:
        writer=csv.DictWriter(f,fieldnames=['run_id','trial_id','scenario','mode','expected','actual','reason','loader_called','exit_code','matched','developmental','total_s','staging_s','signature_integrity_s','policy_s','load_inference_s']); writer.writeheader()
        for row in rows:
            r=row['result']; t=r['timings']; writer.writerow({'run_id':row['run_id'],'trial_id':row['trial_id'],'scenario':row['scenario_id'],'mode':row['mode'],'expected':row['expected'],'actual':r['outcome'],'reason':r['reason'],'loader_called':r['loader_called'],'exit_code':r['exit_code'],'matched':row['matched'],'developmental':r['developmental'],'total_s':t['total'],'staging_s':t['staging'],'signature_integrity_s':t['signature_integrity'],'policy_s':t['policy'],'load_inference_s':t['load_inference']})
    summary={'trials':len(rows),'matched':sum(r['matched'] for r in rows),'infrastructure_failures':sum(r['result']['outcome']=='infrastructure_failure' for r in rows),'developmental':any(r['result']['developmental'] for r in rows),'log':str(log),'log_sha256':digest(log),'source_commits':sorted({r['result']['source']['code_commit'] or 'null' for r in rows}),'medians_seconds':{m:{k:statistics.median(v) if (v:=[r['result']['timings'][k] for r in rows if r['mode']==m and r['result']['timings'][k] is not None]) else None for k in ['staging','signature_integrity','policy','load_inference','total']} for m in ['C0','C1','C2']}}
    write_json(output/'summary.json',summary)
    lines=['# Фактические результаты локального пилота','',f"Совпало {summary['matched']} из {len(rows)}. Инфраструктурных ошибок: {summary['infrastructure_failures']}.",f"Статус: {'developmental; не формальный воспроизводимый benchmark' if summary['developmental'] else 'чистая записанная ревизия; малый пилот, не статистический benchmark'}.",'','Синтетические данные не являются доказательством обнаружения реальных вторжений. E10 проверяет общий staging. E11 показывает предел доверия к подписанным заявлениям сборщика.','', '| Сценарий | Режим | Ожидание | Факт | Причина | loader | Совпало |','|---|---|---|---|---|---|---|']
    for r in rows:
        x=r['result']; lines.append(f"| {r['scenario_id']} | {r['mode']} | {r['expected']} | {x['outcome']} | {x['reason']} | {x['loader_called']} | {r['matched']} |")
    (output/'report.md').write_text('\n'.join(lines)+'\n')
    (output/'report.html').write_text('<!doctype html><html lang="ru"><meta charset="utf-8"><title>MLSC pilot</title><style>body{max-width:1300px;margin:2em auto;font:16px system-ui}pre{white-space:pre-wrap}</style><body><h1>MLSC: фактический пилот</h1><pre>'+html.escape('\n'.join(lines))+'</pre></body></html>')
    return summary,output

def experiment(repetitions=1,output=None,formal=False):
    initial=source_state()
    if formal and (initial['developmental'] or not initial['code_commit']): raise Infrastructure('FORMAL_RUN_REQUIRES_CLEAN_RECORDED_REVISION')
    run_id=unique_id('experiment'); output=Path(output or ROOT/'results/raw'/run_id); output.mkdir(parents=True,exist_ok=False)
    fixtures=prepare(ROOT/'artifacts'/run_id)
    protected_policy=ROOT/'policy/generated'/run_id
    provision_policy(fixtures/'training/base',protected_policy/'current.json')
    provision_policy(fixtures/'training/alternate',protected_policy/'update.json')
    if formal and source_state()!=initial: raise Infrastructure('SOURCE_CHANGED_DURING_FORMAL_PREPARATION')
    scenarios=read_json(ROOT/'experiments/scenarios.json')
    write_json(output/'experiment.json',{'run_id':run_id,'source':initial,'environment':environment(),'repetitions':repetitions,'formal_requested':formal,'fixtures':str(fixtures),'protected_policy':str(protected_policy),'scenario_config_sha256':digest(ROOT/'experiments/scenarios.json')})
    log=output/'trials.jsonl'
    with log.open('xb') as f:
        for repetition in range(repetitions):
            for scenario in scenarios:
                for i,mode in enumerate(['C0','C1','C2']):
                    trial_id=unique_id(scenario['id']+'-'+mode); disposable=fixtures/'trials'/trial_id
                    shutil.copytree(fixtures/'templates'/scenario['template'],disposable)
                    # This subprocess is given artifact paths only, no signing key/policy.
                    cmd=[sys.executable,'-m','mlsc_lab.mutate_worker',str(disposable),scenario['mutation'],str(fixtures/'training/alternate/model.skops')]
                    subprocess.run(cmd,check=True,timeout=30,capture_output=True)
                    if formal and source_state()!=initial: raise Infrastructure('SOURCE_CHANGED_DURING_FORMAL_EXPERIMENT')
                    policy=protected_policy/('update.json' if scenario['id']=='E9' else 'current.json')
                    cmd=[sys.executable,'-m','mlsc_lab','run','--release',str(disposable),'--public-key',str(ROOT/'trust/public.pem'),'--policy',str(policy),'--staging',str(ROOT/'.local/consumer-staging'),'--mode',mode,'--research']
                    if scenario['id']=='E10': cmd+=['--mutate-after-stage']
                    before=digest(disposable/'payload/model.skops')
                    proc=None
                    try:
                        proc=subprocess.run(cmd,capture_output=True,text=True,timeout=90)
                        result=decode_worker(proc,mode)
                        process_exit=proc.returncode
                    except subprocess.TimeoutExpired as e:
                        result=new_result(mode); result['reason']='WORKER_TIMEOUT'; process_exit=-1
                    if result['outcome']=='infrastructure_failure':
                        write_json(output/(trial_id+'-process-failure.json'),{'reason':result['reason'],'stdout':getattr(proc,'stdout',''),'stderr':getattr(proc,'stderr','')})
                    expected=scenario['outcomes'][i]; expected_loader=expected=='success'
                    matched=(result['outcome']==expected and result['loader_called']==expected_loader and result['reason']==scenario['reasons'][i] and process_exit==result['exit_code']==(0 if expected=='success' else 2))
                    if scenario['id']=='E10': matched=matched and before!=digest(disposable/'payload/model.skops')
                    row={'schema_version':1,'run_id':run_id,'trial_id':trial_id,'scenario_id':scenario['id'],'repetition':repetition,'mode':mode,'expected':expected,'expected_loader':expected_loader,'expected_reason':scenario['reasons'][i],'matched':matched,'process_exit_code':process_exit,'storage_model_before_sha256':before,'storage_model_after_sha256':digest(disposable/'payload/model.skops'),'result':result}
                    f.write(canonical(validate(row,'trial'))); f.flush()
    summary,report_dir=report(log)
    return {'run_id':run_id,'log':str(log),'report':str(report_dir),'fixtures':str(fixtures),'protected_policy':str(protected_policy),**summary}


def decode_worker(proc,mode):
    """An argparse exit 2 or a crash is infrastructure failure, never an attack detection."""
    try:
        result=validate(parse_json(proc.stdout),'result')
        expected_code={'success':0,'admission_rejection':2,'infrastructure_failure':1}[result['outcome']]
        if result['exit_code']!=expected_code or proc.returncode!=expected_code:
            raise ValueError('inconsistent exit status')
        if result['outcome']=='admission_rejection' and result['loader_called']:
            raise ValueError('denial after load')
        return result
    except Exception:
        result=new_result(mode); result['reason']='WORKER_INVALID_RESULT'; return result
