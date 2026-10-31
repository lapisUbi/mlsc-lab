from pathlib import Path
import csv
import html
import statistics
import subprocess
import sys
import shutil
from .common import ROOT, Infrastructure, canonical, parse_json,read_json,write_json,validate,source_state,environment,unique_id,digest
from .fixtures import prepare
from .consumer import new_result
from .build import provision_policy

MODES=('C0','C1','C2')
TIMINGS=('staging','format_input','signature_integrity','policy','load_inference','total')

def matches(row):
    r=row['result']; expected=row['expected']
    ok=(r['mode']==row['mode'] and r['operation']=='run' and
        r['outcome']==expected and r['loader_called']==row['expected_loader'] and
        r['reason']==row['expected_reason'] and
        row['process_exit_code']==r['exit_code']==(0 if expected=='success' else 2))
    if row['scenario_id']=='E10':
        ok=ok and row.get('storage_model_before_sha256') is not None and row.get('storage_model_after_sha256') is not None and row['storage_model_before_sha256']!=row['storage_model_after_sha256']
    return bool(ok)

def audit_rows(rows,log):
    scenarios={s['id']:s for s in read_json(ROOT/'experiments/scenarios.json')}
    ids=set(); cells=set()
    for row in rows:
        key=(row['run_id'],row['trial_id']); cell=(row['run_id'],row['repetition'],row['scenario_id'],row['mode'])
        if key in ids or cell in cells: raise Infrastructure('DUPLICATE_TRIAL')
        ids.add(key); cells.add(cell)
        scenario=scenarios.get(row['scenario_id']); i=MODES.index(row['mode'])
        if scenario is None or (row['expected'],row['expected_loader'],row['expected_reason'])!=(scenario['outcomes'][i],scenario['outcomes'][i]=='success',scenario['reasons'][i]):
            raise Infrastructure('EXPECTATION_MISMATCH')
    runs={r['run_id'] for r in rows}
    if len(runs)!=1: raise Infrastructure('MIXED_EXPERIMENT_RUNS')
    manifest=log.parent/'experiment.json'
    repetitions=max(r['repetition'] for r in rows)+1
    if manifest.exists():
        metadata=read_json(manifest)
        if metadata['run_id'] not in runs or metadata['scenario_config_sha256']!=digest(ROOT/'experiments/scenarios.json'):
            raise Infrastructure('EXPERIMENT_MANIFEST_MISMATCH')
        repetitions=metadata['repetitions']
        if not isinstance(repetitions,int) or isinstance(repetitions,bool) or not 1<=repetitions<=100: raise Infrastructure('INVALID_REPETITIONS')
        if any(r['repetition']>=repetitions for r in rows): raise Infrastructure('INVALID_REPETITION')
    for row in rows: row['matched']=matches(row)
    return repetitions*len(scenarios)*len(MODES)

def report(log,output=None):
    log=Path(log); rows=[validate(parse_json(line),'trial') for line in log.read_bytes().splitlines() if line]
    if not rows: raise Infrastructure('EMPTY_EXPERIMENT_LOG')
    planned=audit_rows(rows,log)
    output=Path(output or ROOT/'results/reports'/unique_id('report')); output.mkdir(parents=True,exist_ok=False)
    with (output/'trials.csv').open('w',newline='') as f:
        writer=csv.DictWriter(f,fieldnames=['run_id','trial_id','scenario','mode','expected','actual','reason','loader_called','exit_code','matched','developmental','total_s','staging_s','signature_integrity_s','policy_s','load_inference_s']); writer.writeheader()
        for row in rows:
            r=row['result']; t=r['timings']; writer.writerow({'run_id':row['run_id'],'trial_id':row['trial_id'],'scenario':row['scenario_id'],'mode':row['mode'],'expected':row['expected'],'actual':r['outcome'],'reason':r['reason'],'loader_called':r['loader_called'],'exit_code':r['exit_code'],'matched':row['matched'],'developmental':r['developmental'],'total_s':t['total'],'staging_s':t['staging'],'signature_integrity_s':t['signature_integrity'],'policy_s':t['policy'],'load_inference_s':t['load_inference']})
    summary={'report_type':'experiment','trials':len(rows),'matched':sum(r['matched'] for r in rows),'infrastructure_failures':sum(r['result']['outcome']=='infrastructure_failure' for r in rows),'developmental':any(r['result']['developmental'] for r in rows),'log':str(log),'log_sha256':digest(log),'source_commits':sorted({r['result']['source']['code_commit'] or 'null' for r in rows}),'medians_seconds':{m:{k:statistics.median(v) if (v:=[r['result']['timings'][k] for r in rows if r['mode']==m and r['result']['timings'][k] is not None]) else None for k in TIMINGS} for m in ['C0','C1','C2']}}
    summary.update(observed_trials=len(rows),planned_trials=planned,missing_trials=planned-len(rows),complete_matrix=len(rows)==planned,
        outcome_counts={m:{o:sum(r['mode']==m and r['result']['outcome']==o for r in rows) for o in ('success','admission_rejection','infrastructure_failure')} for m in MODES},
        timing_samples={m:{k:sum(r['mode']==m and r['result']['timings'][k] is not None for r in rows) for k in TIMINGS} for m in MODES},
        timing_population='All observed trials reaching the phase, including rejection and infrastructure failure; worker startup excluded from consumer total.')
    write_json(output/'summary.json',summary)
    lines=['# Фактические результаты локального пилота','',f"Совпало {summary['matched']} из {len(rows)}. Инфраструктурных ошибок: {summary['infrastructure_failures']}.",f"Статус: {'developmental; не формальный воспроизводимый benchmark' if summary['developmental'] else 'чистая записанная ревизия; малый пилот, не статистический benchmark'}.",'','Синтетические данные не являются доказательством обнаружения реальных вторжений. E10 проверяет общий staging. E11 показывает предел доверия к подписанным заявлениям сборщика.','', '| Сценарий | Режим | Ожидание | Факт | Причина | loader | Совпало |','|---|---|---|---|---|---|---|']
    lines[-2:-2] = [f'Наблюдений: {len(rows)}; план: {planned}; отсутствует: {planned-len(rows)}. Медианы включают все исходы, достигшие фазы; знаменатели фаз — timing_samples в summary.json.', '']
    for r in rows:
        x=r['result']; lines.append(f"| {r['scenario_id']} | {r['mode']} | {r['expected']} | {x['outcome']} | {x['reason']} | {x['loader_called']} | {r['matched']} |")
    (output/'report.md').write_text('\n'.join(lines)+'\n')
    (output/'report.html').write_text('<!doctype html><html lang="ru"><meta charset="utf-8"><title>MLSC pilot</title><style>body{max-width:1300px;margin:2em auto;font:16px system-ui}pre{white-space:pre-wrap}</style><body><h1>MLSC: фактический пилот</h1><pre>'+html.escape('\n'.join(lines))+'</pre></body></html>')
    return summary,output

def experiment(repetitions=1,output=None,formal=False):
    run_id=unique_id('experiment'); output=Path(output or ROOT/'results/raw'/run_id)
    output.mkdir(parents=True,exist_ok=False)
    status={'status':'running','run_id':run_id,'formal_requested':formal,'repetitions':repetitions,'source':source_state()}
    write_json(output/'status.json',status)
    try:
        result=_experiment(repetitions,output,formal,run_id)
        status.update(status='verified' if result['matched']==result['trials'] and result['infrastructure_failures']==0 and result['complete_matrix'] else 'expectation_mismatch',report=result['report'],log=result['log'])
        write_json(output/'status.json',status)
        return result
    except Exception as e:
        status.update(status='infrastructure_failure',reason=str(e),error=type(e).__name__)
        write_json(output/'status.json',status)
        raise


def _experiment(repetitions,output,formal,run_id):
    initial=source_state()
    if formal and (initial['developmental'] or not initial['code_commit']): raise Infrastructure('FORMAL_RUN_REQUIRES_CLEAN_RECORDED_REVISION')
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
                    mutation_failure=None
                    try:
                        mutation_proc=subprocess.run(cmd,timeout=30,capture_output=True,text=True)
                        if mutation_proc.returncode:
                            mutation_failure='MUTATION_PROCESS_FAILED'
                            write_json(output/(trial_id+'-mutation-failure.json'),{'exit_code':mutation_proc.returncode,'stdout':mutation_proc.stdout,'stderr':mutation_proc.stderr})
                    except (subprocess.TimeoutExpired,OSError) as e:
                        mutation_failure='MUTATION_'+type(e).__name__.upper()
                        write_json(output/(trial_id+'-mutation-failure.json'),{'error':type(e).__name__})
                    if formal and source_state()!=initial: raise Infrastructure('SOURCE_CHANGED_DURING_FORMAL_EXPERIMENT')
                    policy=protected_policy/('update.json' if scenario['id']=='E9' else 'current.json')
                    cmd=[sys.executable,'-m','mlsc_lab','run','--release',str(disposable),'--public-key',str(ROOT/'trust/public.pem'),'--policy',str(policy),'--staging',str(ROOT/'.local/consumer-staging'),'--mode',mode,'--research']
                    if scenario['id']=='E10': cmd+=['--mutate-after-stage']
                    before=digest(disposable/'payload/model.skops') if (disposable/'payload/model.skops').is_file() else None
                    proc=None
                    try:
                        if mutation_failure:
                            result=new_result(mode); result['reason']=mutation_failure; process_exit=-1
                        else:
                            proc=subprocess.run(cmd,capture_output=True,text=True,timeout=90)
                            result=decode_worker(proc,mode)
                            process_exit=proc.returncode
                    except (subprocess.TimeoutExpired,OSError) as e:
                        result=new_result(mode); result['reason']='WORKER_TIMEOUT' if isinstance(e,subprocess.TimeoutExpired) else 'WORKER_UNAVAILABLE'; process_exit=-1
                    if result['outcome']=='infrastructure_failure':
                        write_json(output/(trial_id+'-process-failure.json'),{'reason':result['reason'],'stdout':getattr(proc,'stdout',''),'stderr':getattr(proc,'stderr','')})
                    expected=scenario['outcomes'][i]; expected_loader=expected=='success'
                    row={'schema_version':1,'run_id':run_id,'trial_id':trial_id,'scenario_id':scenario['id'],'repetition':repetition,'mode':mode,'expected':expected,'expected_loader':expected_loader,'expected_reason':scenario['reasons'][i],'matched':False,'process_exit_code':process_exit,'result':result}
                    if before is not None: row['storage_model_before_sha256']=before
                    if (disposable/'payload/model.skops').is_file(): row['storage_model_after_sha256']=digest(disposable/'payload/model.skops')
                    row['matched']=matches(row)
                    f.write(canonical(validate(row,'trial'))); f.flush()
    if formal and source_state()!=initial: raise Infrastructure('SOURCE_CHANGED_DURING_FORMAL_EXPERIMENT')
    summary,report_dir=report(log)
    return {'run_id':run_id,'log':str(log),'report':str(report_dir),'fixtures':str(fixtures),'protected_policy':str(protected_policy),**summary}


def decode_worker(proc,mode):
    """An argparse exit 2 or a crash is infrastructure failure, never an attack detection."""
    observed=None
    try:
        result=validate(parse_json(proc.stdout),'result'); observed=result['loader_called']
        if result['mode']!=mode or result['operation']!='run': raise ValueError('unexpected worker operation or mode')
        if result['outcome']=='success' and not result['loader_called']: raise ValueError('run succeeded without load')
        expected_code={'success':0,'admission_rejection':2,'infrastructure_failure':1}[result['outcome']]
        if result['exit_code']!=expected_code or proc.returncode!=expected_code:
            raise ValueError('inconsistent exit status')
        if result['outcome']=='admission_rejection' and result['loader_called']:
            raise ValueError('denial after load')
        return result
    except Exception:
        result=new_result(mode); result['reason']='WORKER_INVALID_RESULT'; result['loader_called']=observed is True; return result
