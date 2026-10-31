"""Reproducible allowed-release measurements, separate from attack scenarios."""
from __future__ import annotations
import csv
import html
import io
import json
import math
import os
from pathlib import Path
import platform
import statistics
import subprocess
import sys
import time
import warnings
import numpy as np
import skops.io as sio
from sklearn.exceptions import ConvergenceWarning
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split
from sklearn.neural_network import MLPClassifier
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from .build import data, pack, provision_policy
from .common import ROOT, Infrastructure, canonical, digest, environment, parse_json, read_json, sha, source_state, unique_id, validate, write_json
from .consumer import consume
from .crypto import backend
from .experiment import audit_rows

MODES=('C0','C1','C2')
PHASES=('staging','format_input','signature_integrity','policy','load_inference','total')
EXECUTIONS=('warmed_in_process','fresh_process')

def percentile95(values):
    """Nearest-rank p95 for the finite recorded sample."""
    values=sorted(float(x) for x in values)
    if not values: return None
    return values[max(0,math.ceil(.95*len(values))-1)]

def describe(values):
    values=[float(x) for x in values if x is not None]
    if not values: return {'samples':0,'median_seconds':None,'p95_seconds':None,'min_seconds':None,'max_seconds':None,'spread_seconds':None}
    return {'samples':len(values),'median_seconds':statistics.median(values),'p95_seconds':percentile95(values),'min_seconds':min(values),'max_seconds':max(values),'spread_seconds':max(values)-min(values)}

def host_environment():
    result=environment()
    result.update(logical_cpus=os.cpu_count(),cpu_model=None,memory_total_bytes=None,os_release={})
    try:
        for line in Path('/proc/cpuinfo').read_text().splitlines():
            if line.startswith('model name'):
                result['cpu_model']=line.split(':',1)[1].strip(); break
        result['memory_total_bytes']=os.sysconf('SC_PAGE_SIZE')*os.sysconf('SC_PHYS_PAGES')
        for line in Path('/etc/os-release').read_text().splitlines():
            if '=' in line:
                key,value=line.split('=',1)
                if key in ('ID','VERSION_ID','PRETTY_NAME'): result['os_release'][key]=value.strip('"')
    except (OSError,ValueError):
        pass
    return result

def _relative(path):
    return str(Path(path).resolve().relative_to(ROOT.resolve()))

def _model(config,variant):
    if variant['family']=='logistic_regression':
        classifier=LogisticRegression(C=config['C'],max_iter=config['max_iter'],random_state=config['model_seed'])
        spec={'family':'logistic_regression','hidden_layer_sizes':[],'solver':'lbfgs','max_iter':config['max_iter'],'C':config['C']}
    else:
        classifier=MLPClassifier(hidden_layer_sizes=tuple(variant['hidden_layer_sizes']),solver='lbfgs',max_iter=config['measurement_mlp_max_iter'],random_state=config['model_seed'])
        spec={'family':'mlp_classifier','hidden_layer_sizes':variant['hidden_layer_sizes'],'solver':'lbfgs','max_iter':config['measurement_mlp_max_iter'],'C':None}
    return Pipeline([('scaler',StandardScaler()),('classifier',classifier)]),spec

def _prepare_variant(work,dataset,table,training_config,variant,initial):
    variant_id=variant['id']; training=work/'training'/variant_id; training.mkdir(parents=True)
    Xtrain,Xtest,ytrain,ytest=train_test_split(table[:,:-1],table[:,-1].astype(int),test_size=training_config['test_size'],random_state=training_config['split_seed'],stratify=table[:,-1])
    model,spec=_model(training_config,variant)
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always',ConvergenceWarning); model.fit(Xtrain,ytrain)
    schema={'schema_version':1,'features':[f'f{i}' for i in range(10)],'dtype':'float64','n_features':10}
    write_json(training/'input_schema.json',validate(schema,'input_schema'))
    (training/'requirements.lock').write_bytes((ROOT/'requirements.lock').read_bytes())
    sio.dump(model,training/'model.skops')
    unknown=sio.get_untrusted_types(file=training/'model.skops')
    if unknown: raise Infrastructure('UNREVIEWED_MEASUREMENT_TYPES')
    restored=sio.load(training/'model.skops',trusted=[])
    request=np.asarray(read_json(ROOT/'configs/request.json','request')['rows'])
    np.testing.assert_array_equal(model.predict(request),restored.predict(request))
    np.testing.assert_allclose(model.predict_proba(request),restored.predict_proba(request),rtol=0,atol=0)
    if source_state()!=initial: raise Infrastructure('SOURCE_CHANGED_DURING_MEASUREMENT_PREPARATION')
    outputs={name:digest(training/name) for name in ('model.skops','input_schema.json','requirements.lock')}
    data_config={k:training_config[k] for k in ('schema_version','rows','features','data_seed','split_seed','model_seed','test_size')}
    provenance={'schema_version':2,'model_id':'measurement-binary','release_id':unique_id('measurement-release'),'code_commit':initial['code_commit'],'source':initial,'dataset_sha256':digest(dataset),'lock_sha256':outputs['requirements.lock'],'data_config':data_config,'model_spec':spec,'builder_id':'local-measurement-builder-v1','run_id':unique_id('measurement-training'),'outputs':outputs}
    write_json(training/'provenance.json',validate(provenance,'provenance'))
    write_json(training/'training-record.json',{'provenance':provenance,'provenance_sha256':digest(training/'provenance.json'),'accuracy_synthetic_holdout':float(model.score(Xtest,ytest)),'request_predictions':model.predict(request).astype(int).tolist(),'request_probabilities':model.predict_proba(request).tolist(),'unknown_types':unknown,'convergence_warnings':sum(issubclass(x.category,ConvergenceWarning) for x in caught),'dataset_path':_relative(dataset)})
    release=pack(training,work/'releases'/variant_id)
    backend('sign',release,ROOT/'.local/keys/private.pem')
    return {'id':variant_id,'training':training,'release':release,'release_id':provenance['release_id'],'model_bytes':(release/'payload/model.skops').stat().st_size,'payload_bytes':sum(p.stat().st_size for p in (release/'payload').iterdir()),'model_spec':spec,'accuracy_synthetic_holdout':float(model.score(Xtest,ytest))}

def _policies(variants,policy_root):
    seed=policy_root/'seed.json'; provision_policy(variants[0]['training'],seed); base=read_json(seed,'policy')
    result=[]
    for i in range(len(variants)):
        policy={**base,'allowed_release_ids':[x['release_id'] for x in variants[:i+1]]}
        path=policy_root/(f'update-{i+1}.json'); write_json(path,validate(policy,'policy'),exclusive=True)
        result.append({'id':f'update-{i+1}','path':path,'allowed_variants':[x['id'] for x in variants[:i+1]]})
    return result

def _normalize_result(result):
    if result['staged_path'] is not None: result['staged_path']=_relative(result['staged_path'])
    return result

def _allowed(result,mode,process_exit=0):
    if result['mode']!=mode or result['operation']!='run' or result['outcome']!='success' or result['reason']!='ALLOWED' or not result['loader_called'] or result['exit_code']!=0 or process_exit!=0:
        raise Infrastructure('MEASUREMENT_RELEASE_NOT_ALLOWED')

def _in_process(variant,policy,mode,staging,require_allowed=True):
    result=consume(variant['release'],ROOT/'trust/public.pem',policy,ROOT/'configs/request.json',staging,mode=mode,research=mode!='C2')
    if require_allowed: _allowed(result,mode)
    return _normalize_result(result),None,None

def _fresh_process(variant,policy,mode,staging):
    cmd=[sys.executable,'-m','mlsc_lab','run','--release',str(variant['release']),'--public-key',str(ROOT/'trust/public.pem'),'--policy',str(policy),'--request',str(ROOT/'configs/request.json'),'--staging',str(staging),'--mode',mode]
    if mode!='C2': cmd.append('--research')
    start=time.monotonic_ns(); proc=subprocess.run(cmd,capture_output=True,text=True,timeout=120); elapsed=(time.monotonic_ns()-start)/1e9
    try: result=validate(parse_json(proc.stdout),'result')
    except Exception as e: raise Infrastructure('FRESH_PROCESS_INVALID_RESULT') from e
    _allowed(result,mode,proc.returncode)
    wrapper=elapsed-result['timings']['total']
    return _normalize_result(result),elapsed,wrapper

def _schedule(variants,repetitions):
    stable_position={variant['id']:index for index,variant in enumerate(variants)}
    for repetition in range(repetitions):
        ordered=variants[repetition%len(variants):]+variants[:repetition%len(variants)]
        order_index=0
        for variant in ordered:
            shift=(repetition+stable_position[variant['id']])%len(MODES)
            modes=MODES[shift:]+MODES[:shift]
            for mode in modes:
                yield repetition,order_index,variant,mode
                order_index+=1

def validate_scenario_attachment(rows,planned,status,manifest,expected_source):
    summary={'trials':len(rows),'planned':planned,'matched':sum(r['matched'] for r in rows),'infrastructure_failures':sum(r['result']['outcome']=='infrastructure_failure' for r in rows),'denials':sum(r['result']['outcome']=='admission_rejection' for r in rows),'denied_loader_calls':sum(r['result']['outcome']=='admission_rejection' and r['result']['loader_called'] for r in rows)}
    if status.get('status')!='verified' or status.get('formal_requested') is not True or manifest.get('formal_requested') is not True:
        raise Infrastructure('FORMAL_SCENARIO_EVIDENCE_INVALID')
    if status.get('source')!=expected_source or manifest.get('source')!=expected_source:
        raise Infrastructure('FORMAL_SCENARIO_SOURCE_MISMATCH')
    if any(row['result']['source']!=expected_source for row in rows):
        raise Infrastructure('FORMAL_SCENARIO_SOURCE_MISMATCH')
    if summary['trials']!=planned or summary['matched']!=planned or summary['infrastructure_failures'] or summary['denied_loader_calls']:
        raise Infrastructure('FORMAL_SCENARIO_EVIDENCE_INVALID')
    return summary

def _scenario_summary(log,expected_source):
    log=Path(log); rows=[validate(parse_json(line),'trial') for line in log.read_bytes().splitlines() if line]
    planned=audit_rows(rows,log)
    status=read_json(log.parent/'status.json'); manifest=read_json(log.parent/'experiment.json')
    summary=validate_scenario_attachment(rows,planned,status,manifest,expected_source)
    return {'log':_relative(log),'log_sha256':digest(log),**summary,'formal_requested':True,'source':expected_source,'E10_common_staging_control':True,'E11_trusted_builder_limit':True}

def legitimate_observation(run_id,repetition,policy_id,variant_id,result):
    matched=result['outcome']=='success' and result['reason']=='ALLOWED' and result['loader_called'] and result['exit_code']==0
    return {'schema_version':1,'run_id':run_id,'repetition':repetition,'policy_id':policy_id,'variant':variant_id,'expected':'success','actual':result['outcome'],'reason':result['reason'],'loader_called':result['loader_called'],'matched':matched}

def false_rejection_summary(rows,variant_ids):
    def counts(selected):
        denominator=len(selected)
        rejected=sum(row['actual']=='admission_rejection' for row in selected)
        failed=sum(row['actual']=='infrastructure_failure' for row in selected)
        return {'false_rejections':rejected,'infrastructure_failures':failed,'denominator':denominator,'rate':rejected/denominator if denominator else None}
    result=counts(rows)
    result['by_variant']={variant_id:counts([row for row in rows if row['variant']==variant_id]) for variant_id in variant_ids}
    return result

def aggregate(rows,variants):
    result={}
    for variant in variants:
        vid=variant['id']; result[vid]={}
        for execution in EXECUTIONS:
            selected=[r for r in rows if r['variant']==vid and r['execution']==execution]
            result[vid][execution]={}
            for mode in MODES:
                mode_rows=[r for r in selected if r['mode']==mode]
                phases={phase:describe([r['result']['timings'][phase] for r in mode_rows]) for phase in PHASES}
                phases['process_seconds']=describe([r['process_seconds'] for r in mode_rows])
                phases['startup_wrapper_seconds']=describe([r['startup_wrapper_seconds'] for r in mode_rows])
                result[vid][execution][mode]=phases
    return result

def _paired_overhead(rows,variants):
    result={}
    for variant in variants:
        vid=variant['id']; result[vid]={}
        for execution in EXECUTIONS:
            selected=[r for r in rows if r['variant']==vid and r['execution']==execution]
            by={(r['repetition'],r['mode']):r for r in selected}; repetitions=sorted({r['repetition'] for r in selected})
            metrics={}
            for mode in ('C1','C2'):
                metrics[mode+'_minus_C0_consume_total']=describe([by[(i,mode)]['result']['timings']['total']-by[(i,'C0')]['result']['timings']['total'] for i in repetitions])
                if execution=='fresh_process': metrics[mode+'_minus_C0_process_total']=describe([by[(i,mode)]['process_seconds']-by[(i,'C0')]['process_seconds'] for i in repetitions])
            result[vid][execution]=metrics
    return result

def _svg(summary,path):
    colors={'C0':'#64748b','C1':'#2563eb','C2':'#dc2626'}; width=1040; height=620
    panels=[]
    for panel,execution in enumerate(EXECUTIONS):
        metric='total' if execution=='warmed_in_process' else 'process_seconds'
        values=[summary['statistics'][v['id']][execution][m][metric]['median_seconds'] for v in summary['variants'] for m in MODES]
        top=max(values) or 1; baseline=270+panel*290; x=100
        panels.append(f'<text x="30" y="{baseline-230}" font-size="18">{execution}: median {metric}</text><line x1="80" y1="{baseline}" x2="1000" y2="{baseline}" stroke="#111"/>')
        for variant in summary['variants']:
            for mode in MODES:
                value=summary['statistics'][variant['id']][execution][mode][metric]['median_seconds']; h=190*value/top
                panels.append(f'<rect x="{x}" y="{baseline-h:.1f}" width="48" height="{h:.1f}" fill="{colors[mode]}"/><text x="{x+24}" y="{baseline-h-5:.1f}" text-anchor="middle" font-size="11">{value:.3f}</text><text x="{x+24}" y="{baseline+17}" text-anchor="middle" font-size="11">{mode}</text>'); x+=58
            panels.append(f'<text x="{x-87}" y="{baseline+39}" text-anchor="middle" font-size="12">{variant["id"]}</text>'); x+=42
    path.write_text(f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}"><rect width="100%" height="100%" fill="white"/><text x="30" y="25" font-size="20">MLSC allowed-release timing, seconds</text>{"".join(panels)}</svg>')

def _write_report(report,summary):
    lines=['# MLSC admission overhead measurement','',f'Exact measured commit: `{summary["source"]["code_commit"]}`. Repetitions: {summary["repetitions"]} per model/mode/execution; warm-ups: {summary["warmups"]}.','', '| Variant | model.skops bytes | warmed C0/C1/C2 median | fresh process C0/C1/C2 median | warmed C2−C0 median | false rejects |','|---|---:|---:|---:|---:|---:|']
    fmt=lambda x:'null' if x is None else f'{x:.6f}s'
    for variant in summary['variants']:
        vid=variant['id']; s=summary['statistics'][vid]; o=summary['paired_overhead'][vid]['warmed_in_process']['C2_minus_C0_consume_total']['median_seconds']
        warmed='/'.join(fmt(s['warmed_in_process'][m]['total']['median_seconds']) for m in MODES)
        fresh='/'.join(fmt(s['fresh_process'][m]['process_seconds']['median_seconds']) for m in MODES)
        false_rejection=summary['false_rejection']['by_variant'][vid]
        lines.append(f'| {vid} | {variant["model_bytes"]} | {warmed} | {fresh} | {fmt(o)} | {false_rejection["false_rejections"]}/{false_rejection["denominator"]} |')
    lines += ['', f'All legitimate observations: {summary["false_rejection"]["false_rejections"]}/{summary["false_rejection"]["denominator"]} false rejections; infrastructure failures: {summary["false_rejection"]["infrastructure_failures"]}.', '', 'p95 uses nearest-rank; every statistics cell also records min, max and spread. Fresh-process time includes interpreter startup, imports, consume and JSON output; it is not described as a cold filesystem-cache result. Warmed in-process time calls consume repeatedly after imports. The same signed allowed release and final trusted policy are used across C0/C1/C2 for each model. The signature_integrity phase includes the model-signing subprocess and is not a measurement of the signature mathematics alone.', '', 'E10 is a common staging control. E11 is the trusted-builder limit. Neither is counted as a prevented policy attack. Results are descriptive for this host and synthetic workload; no statistical significance or production throughput is claimed.', '', f'Raw aggregate cross-check: `{summary["crosscheck"]["status"]}`.']
    markdown='\n'.join(lines)+'\n'; (report/'report.md').write_text(markdown)
    svg=(report/'timing.svg').read_text()
    (report/'report.html').write_text('<!doctype html><html lang="en"><meta charset="utf-8"><title>MLSC measurement</title><style>body{max-width:1200px;margin:2em auto;font:15px system-ui}pre{white-space:pre-wrap;background:#f8fafc;padding:1em}svg{max-width:100%;height:auto}</style><body><h1>MLSC measurement</h1>'+svg+'<pre>'+html.escape(markdown)+'</pre></body></html>')

def measure(config_path=None,repetitions=None,warmups=None,smoke=False,scenario_log=None):
    config=read_json(config_path or ROOT/'configs/measurement.json','measurement_config')
    effective={**config,'repetitions':2 if smoke else (repetitions if repetitions is not None else config['repetitions']),'warmups':0 if smoke else (warmups if warmups is not None else config['warmups']),'legitimate_update_repetitions':1 if smoke else config['legitimate_update_repetitions']}
    validate(effective,'measurement_config')
    if not smoke and scenario_log is None: raise Infrastructure('FORMAL_SCENARIO_LOG_REQUIRED')
    initial=source_state()
    if initial['developmental'] or not initial['code_commit']: raise Infrastructure('MEASUREMENT_REQUIRES_CLEAN_RECORDED_REVISION')
    if not (ROOT/'.local/keys/private.pem').is_file() or not (ROOT/'trust/public.pem').is_file(): raise Infrastructure('EXISTING_KEYPAIR_REQUIRED')
    run_id=unique_id('measure-smoke' if smoke else 'measure'); raw=ROOT/'results/raw'/run_id; raw.mkdir(parents=True)
    report=ROOT/'results/reports'/run_id; report.mkdir(parents=True)
    work=ROOT/'artifacts'/run_id; work.mkdir(parents=True)
    policy_root=ROOT/'policy/generated'/run_id; policy_root.mkdir(parents=True)
    status={'status':'running','run_id':run_id,'source':initial,'config_sha256':sha(canonical(effective))}; write_json(raw/'status.json',status)
    try:
        training_config={**read_json(ROOT/'configs/training.json','training'),'rows':effective['dataset_rows'],'data_seed':effective['data_seed'],'split_seed':effective['split_seed'],'model_seed':effective['model_seed'],'test_size':effective['test_size'],'measurement_mlp_max_iter':effective['mlp_max_iter']}
        dataset=work/'data/measurement.csv'; data(dataset,{k:training_config[k] for k in ('schema_version','rows','features','data_seed','split_seed','model_seed','test_size','max_iter','C')})
        table=np.loadtxt(io.BytesIO(dataset.read_bytes()),delimiter=',',skiprows=1)
        variants=[_prepare_variant(work,dataset,table,training_config,v,initial) for v in effective['variants']]
        policies=_policies(variants,policy_root); final_policy=policies[-1]['path']
        scenario=_scenario_summary(scenario_log,initial) if scenario_log is not None else None
        manifest={'schema_version':1,'run_id':run_id,'source':initial,'environment':host_environment(),'config':effective,'config_sha256':sha(canonical(effective)),'dataset':_relative(dataset),'dataset_sha256':digest(dataset),'scenario_matrix':scenario,'schedule':{'variant_order':'cyclic rotation by repetition','mode_order':'cyclic rotation by repetition plus stable model index','recorded_fields':['order_index','variant_position','mode_position'],'expected_position_count_per_mode':effective['repetitions']//len(MODES) if effective['repetitions']%len(MODES)==0 else None},'container_for_measured_revision':{'status':'not_executed','reason':'Docker excluded from this authorized stage; historical image evidence is not attributed to the measured revision'},'phase_boundaries':{'staging':'bounded descriptor-relative copy into a fresh private snapshot','format_input':'JSON/schema/ZIP/type audit and request conversion','signature_integrity':'combined model-signing subprocess verification of the staged payload; includes process startup and backend work, not signature mathematics alone','policy':'C2 allowlist and provenance policy checks','load_inference':'skops load plus predict and predict_proba','total':'consume call including result/source/environment/config setup and all reached phases; excludes interpreter startup/imports, training, signing and report generation','process_seconds':'fresh interpreter process from spawn through validated JSON completion; includes startup/imports and consume; not a cold filesystem-cache claim','startup_wrapper_seconds':'process_seconds minus consume total; includes startup/imports/wrapper and output overhead'},'variants':[{k:v[k] if k not in ('release','training') else _relative(v[k]) for k in ('id','training','release','release_id','model_bytes','payload_bytes','model_spec','accuracy_synthetic_holdout')} for v in variants],'policies':[{'id':p['id'],'path':_relative(p['path']),'allowed_variants':p['allowed_variants']} for p in policies]}
        write_json(raw/'config.json',effective); write_json(raw/'environment.json',manifest['environment']); write_json(raw/'run.json',manifest)
        staging=work/'staging'; staging.mkdir(mode=0o700)
        for variant in variants:
            for _ in range(effective['warmups']):
                for mode in MODES: _in_process(variant,final_policy,mode,staging/'warmup'/variant['id'])
        rows=[]
        with (raw/'performance.jsonl').open('xb') as f:
            for execution,runner in (('warmed_in_process',_in_process),('fresh_process',_fresh_process)):
                for repetition,order_index,variant,mode in _schedule(variants,effective['repetitions']):
                    result,process_seconds,wrapper=runner(variant,final_policy,mode,staging/execution/variant['id'])
                    row={'schema_version':1,'run_id':run_id,'execution':execution,'variant':variant['id'],'model_bytes':variant['model_bytes'],'payload_bytes':variant['payload_bytes'],'repetition':repetition,'order_index':order_index,'variant_position':order_index//len(MODES),'mode_position':order_index%len(MODES),'mode':mode,'process_seconds':process_seconds,'startup_wrapper_seconds':wrapper,'result':result}
                    f.write(canonical(validate(row,'measurement_row'))); f.flush(); rows.append(row)
        update_rows=[]
        with (raw/'legitimate-updates.jsonl').open('xb') as f:
            for repetition in range(effective['legitimate_update_repetitions']):
                for policy in policies:
                    for variant in variants[:len(policy['allowed_variants'])]:
                        result,_,_=_in_process(variant,policy['path'],'C2',staging/'legitimate-updates'/variant['id'],require_allowed=False)
                        row=legitimate_observation(run_id,repetition,policy['id'],variant['id'],result)
                        f.write(canonical(row)); f.flush(); update_rows.append(row)
        if source_state()!=initial: raise Infrastructure('SOURCE_CHANGED_DURING_MEASUREMENT')
        statistics_by_variant=aggregate(rows,variants); paired=_paired_overhead(rows,variants)
        false_rejection=false_rejection_summary(update_rows,[v['id'] for v in variants])
        sample=[r['result']['timings']['total'] for r in rows if r['variant']==variants[0]['id'] and r['execution']=='warmed_in_process' and r['mode']=='C0']
        check=describe(sample); recorded=statistics_by_variant[variants[0]['id']]['warmed_in_process']['C0']['total']
        crosscheck={'cell':f'{variants[0]["id"]}/warmed_in_process/C0/total','raw_samples':len(sample),'recomputed_median_seconds':statistics.median(sample),'recorded_median_seconds':recorded['median_seconds'],'status':'passed' if check==recorded else 'failed'}
        if crosscheck['status']!='passed': raise Infrastructure('AGGREGATE_CROSSCHECK_FAILED')
        false_rejection.update(policy_updates=len(policies),legitimate_releases=len(variants))
        summary={'schema_version':1,'report_type':'measurement','run_id':run_id,'status':'verified' if not false_rejection['infrastructure_failures'] else 'infrastructure_failure','source':initial,'config_sha256':manifest['config_sha256'],'repetitions':effective['repetitions'],'warmups':effective['warmups'],'variants':manifest['variants'],'statistics':statistics_by_variant,'paired_overhead':paired,'false_rejection':false_rejection,'scenario_matrix':scenario,'crosscheck':crosscheck,'p95_method':'nearest-rank','limitations':['synthetic binary classification','single local host','no filesystem cache flush or cold-cache claim','descriptive statistics only; no statistical significance claim','C0/C1 are research references; C2 is the default security mode','signature_integrity includes model-signing subprocess startup and backend work','Docker not executed for this exact revision']}
        write_json(report/'summary.json',summary)
        with (report/'statistics.csv').open('w',newline='') as f:
            writer=csv.DictWriter(f,fieldnames=['variant','model_bytes','execution','mode','phase','samples','median_seconds','p95_seconds','min_seconds','max_seconds','spread_seconds']); writer.writeheader()
            for variant in variants:
                for execution in EXECUTIONS:
                    for mode in MODES:
                        for phase,values in statistics_by_variant[variant['id']][execution][mode].items(): writer.writerow({'variant':variant['id'],'model_bytes':variant['model_bytes'],'execution':execution,'mode':mode,'phase':phase,**values})
        _svg(summary,report/'timing.svg'); _write_report(report,summary)
        if false_rejection['infrastructure_failures']:
            raise Infrastructure('LEGITIMATE_UPDATE_INFRASTRUCTURE_FAILURE')
        status.update(status='verified',raw=_relative(raw/'performance.jsonl'),summary=_relative(report/'summary.json'),report=_relative(report/'report.html'),scenario_matrix=scenario); write_json(raw/'status.json',status)
        return {'status':'verified','run_id':run_id,'raw':_relative(raw),'report':_relative(report),'source':initial,'model_bytes':{v['id']:v['model_bytes'] for v in variants},'repetitions':effective['repetitions'],'performance_rows':len(rows),'false_rejection':summary['false_rejection']}
    except Exception as e:
        status.update(status='infrastructure_failure',error=type(e).__name__,reason=str(e)); write_json(raw/'status.json',status); raise
