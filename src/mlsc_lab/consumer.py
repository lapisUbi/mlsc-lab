from __future__ import annotations
from contextlib import contextmanager
from pathlib import Path
import stat
import time
import zipfile
import re
import numpy as np
import skops.io as sio
from .common import ROOT, TRUSTED_TYPES, Rejected, Infrastructure, canonical, sha, digest, parse_json, read_json, validate, source_state, environment
from .crypto import backend
from .staging import stage

def emit(event_hook, phase, state, **details):
    if event_hook is not None:
        event_hook({'phase':phase,'state':state,**details})

@contextmanager
def timing(result,key,event_hook=None):
    start=time.monotonic_ns()
    emit(event_hook,key,'started')
    try:
        yield
    except Rejected as exc:
        elapsed=(time.monotonic_ns()-start)/1e9
        result['timings'][key]=elapsed
        emit(event_hook,key,'rejected',seconds=elapsed,reason=str(exc))
        raise
    except Exception as exc:
        elapsed=(time.monotonic_ns()-start)/1e9
        result['timings'][key]=elapsed
        reason=str(exc) if isinstance(exc,Infrastructure) else type(exc).__name__
        emit(event_hook,key,'error',seconds=elapsed,reason=reason)
        raise
    else:
        elapsed=(time.monotonic_ns()-start)/1e9
        result['timings'][key]=elapsed
        emit(event_hook,key,'succeeded',seconds=elapsed)

def format_check(staged,request,limits):
    p=staged/'payload'
    schema=read_json(p/'input_schema.json','input_schema'); prov=read_json(p/'provenance.json','provenance')
    if prov['code_commit']!=prov['source']['code_commit']: raise Rejected('SOURCE_METADATA_INCONSISTENT')
    source=prov['source']
    if source['developmental']!=(source['dirty'] or source['code_commit'] is None): raise Rejected('SOURCE_METADATA_INCONSISTENT')
    raw=Path(request).read_bytes()
    if len(raw)>65536: raise Rejected('INPUT_SIZE_LIMIT')
    query=validate(parse_json(raw),'request')
    if query['features']!=schema['features']: raise Rejected('INPUT_SCHEMA_MISMATCH')
    try:
        lock=(p/'requirements.lock').read_bytes().decode('utf-8')
    except UnicodeDecodeError as exc:
        raise Rejected('INVALID_LOCK_FORMAT') from exc
    lines=[s for s in lock.splitlines() if s and not s.startswith('#')]
    if not lines or any(not re.fullmatch(r'[a-zA-Z0-9_.-]+==[a-zA-Z0-9_.+!-]+ --hash=sha256:[0-9a-f]{64}',s) for s in lines): raise Rejected('INVALID_LOCK_FORMAT')
    try:
        with zipfile.ZipFile(p/'model.skops') as z:
            entries=z.infolist()
            if len(entries)>limits['max_zip_entries']: raise Rejected('ZIP_ENTRY_LIMIT')
            if len({x.filename for x in entries})!=len(entries): raise Rejected('DUPLICATE_ZIP_MEMBER')
            total=0
            for x in entries:
                if '/' in x.filename or '\\' in x.filename or x.filename.startswith('.') or x.is_dir() or stat.S_ISLNK(x.external_attr>>16): raise Rejected('UNSAFE_ZIP_MEMBER')
                total+=x.file_size
                if x.file_size>limits['max_file_bytes'] or total>limits['max_zip_uncompressed_bytes']: raise Rejected('ZIP_SIZE_LIMIT')
            if 'schema.json' not in z.namelist(): raise Rejected('INVALID_MODEL_FORMAT')
            parse_json(z.read('schema.json'))
    except (zipfile.BadZipFile,KeyError,RuntimeError) as e: raise Rejected('INVALID_MODEL_FORMAT') from e
    try: unknown=sio.get_untrusted_types(file=p/'model.skops')
    except Exception as e: raise Rejected('INVALID_MODEL_FORMAT') from e
    if set(unknown)-set(TRUSTED_TYPES): raise Rejected('UNTRUSTED_SERIALIZED_TYPE')
    return prov,np.asarray(query['rows'],dtype=np.float64)

def check_policy(staged,p,policy):
    files=staged/'payload'
    checks=[(p['model_id']==policy['model_id'],'POLICY_MODEL_ID'),
            (p['release_id'] in policy['allowed_release_ids'],'POLICY_RELEASE_ID'),
            (p['dataset_sha256'] in policy['dataset_sha256'],'POLICY_DATASET'),
            (p['builder_id'] in policy['builder_ids'],'POLICY_BUILDER'),
            (digest(files/'input_schema.json')==policy['input_schema_sha256'],'POLICY_INPUT_SCHEMA'),
            (digest(files/'requirements.lock')==policy['lock_sha256']==p['lock_sha256'],'POLICY_LOCK')]
    for ok,reason in checks:
        if not ok: raise Rejected(reason)
    s=p['source']
    if s['tree_sha256'] not in policy['approved_source_digests']: raise Rejected('POLICY_SOURCE')
    if policy['status']=='clean_revision':
        if s['developmental'] or s['dirty'] or p['code_commit'] is None or p['code_commit'] not in policy['approved_commits']: raise Rejected('POLICY_COMMIT')
    elif not s['developmental']: raise Rejected('POLICY_DEVELOPMENT_STATUS')
    for name,expected in p['outputs'].items():
        if digest(files/name)!=expected: raise Rejected('PROVENANCE_OUTPUT_MISMATCH')

def new_result(mode='C2',verify_only=False):
    src=source_state()
    result={'schema_version':1,'operation':'verify' if verify_only else 'run','mode':mode,'outcome':'infrastructure_failure','exit_code':1,'reason':'UNINITIALIZED','loader_called':False,'predictions':None,'probabilities':None,'source':src,'release_sha256':None,'config_sha256':sha(b''),'sizes':{},'timings':{k:None for k in ['staging','signature_integrity','policy','format_input','load_inference','total']},'environment':environment(),'training_source':None,'developmental':True,'staged_path':None}
    return result

def consume(release,public,policy_path,request,staging_root,mode='C2',research=False,verify_only=False,after_stage=None,limits_override=None,event_hook=None):
    start=time.monotonic_ns(); result=new_result(mode,verify_only); src=result['source']
    emit(event_hook,'admission','started',mode=mode,operation=result['operation'])
    try:
        if mode not in ('C0','C1','C2'): raise Infrastructure('INVALID_MODE')
        if (mode!='C2' or after_stage is not None) and not research: raise Infrastructure('RESEARCH_FLAG_REQUIRED')
        try:
            limits=read_json(ROOT/'configs/limits.json','limits') if limits_override is None else validate(limits_override,'limits')
            policy=read_json(policy_path,'policy') if mode=='C2' else None
            result['config_sha256']=sha(canonical({'mode':mode,'limits':limits,'policy':policy,'request_sha256':digest(request),'public_sha256':digest(public) if mode!='C0' else None}))
        except Rejected as e: raise Infrastructure('INVALID_CONSUMER_CONFIGURATION') from e
        with timing(result,'staging',event_hook):
            staged,sizes,release_digest=stage(release,staging_root,limits)
            result.update(sizes=sizes,release_sha256=release_digest,staged_path=str(staged))
        if after_stage is not None: after_stage()
        # No code below accesses release/source storage.
        with timing(result,'format_input',event_hook):
            prov,X=format_check(staged,request,limits)
            result['training_source']=prov['source']; result['developmental']=src['developmental'] or prov['source']['developmental']
        if mode!='C0':
            with timing(result,'signature_integrity',event_hook): backend('verify',staged,public,limits['backend_timeout_seconds'])
        if mode=='C2':
            with timing(result,'policy',event_hook): check_policy(staged,prov,policy)
        if not verify_only:
            with timing(result,'load_inference',event_hook):
                result['loader_called']=True  # Instrument the actual deserialization boundary.
                model=sio.load(staged/'payload/model.skops',trusted=list(TRUSTED_TYPES))
                result['predictions']=model.predict(X).astype(int).tolist()
                result['probabilities']=model.predict_proba(X).tolist()
        result.update(outcome='success',exit_code=0,reason='VERIFIED' if verify_only else 'ALLOWED')
    except Rejected as e: result.update(outcome='admission_rejection',exit_code=2,reason=str(e))
    except (Infrastructure,OSError,ValueError,TypeError,RuntimeError) as e:
        result.update(outcome='infrastructure_failure',exit_code=1,reason=str(e) if isinstance(e,Infrastructure) else 'RUNTIME_'+type(e).__name__)
    except Exception as e:
        result.update(outcome='infrastructure_failure',exit_code=1,reason='RUNTIME_'+type(e).__name__)
    result['timings']['total']=(time.monotonic_ns()-start)/1e9
    validate(result,'result')
    emit(event_hook,'admission','finished',outcome=result['outcome'],reason=result['reason'],loader_called=result['loader_called'],exit_code=result['exit_code'],seconds=result['timings']['total'])
    return result
