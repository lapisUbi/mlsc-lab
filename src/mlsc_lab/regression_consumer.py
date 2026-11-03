"""Regression adapter for the common protected staging/signature/policy gate.

Classifier schemas and trusted types remain unchanged.  This adapter is strict to
the seven-feature Auto MPG Ridge release and still verifies the staged snapshot
before the only deserialization boundary.
"""
from __future__ import annotations

from pathlib import Path
import re
import stat
import time
import zipfile

import numpy as np
import skops.io as sio

from .common import ROOT,Infrastructure,Rejected,canonical,digest,environment,parse_json,read_json,sha,source_state,validate
from .consumer import check_policy,emit,timing
from .crypto import backend
from .staging import stage

TRUSTED_REGRESSION_TYPES=('numpy.dtype',)

def _format_check(staged,request,limits):
    payload=staged/'payload'
    schema=read_json(payload/'input_schema.json','regression_input_schema')
    provenance=read_json(payload/'provenance.json','regression_provenance')
    if provenance['code_commit']!=provenance['source']['code_commit']: raise Rejected('SOURCE_METADATA_INCONSISTENT')
    source=provenance['source']
    if source['developmental']!=(source['dirty'] or source['code_commit'] is None): raise Rejected('SOURCE_METADATA_INCONSISTENT')
    raw=Path(request).read_bytes()
    if len(raw)>65536: raise Rejected('INPUT_SIZE_LIMIT')
    query=validate(parse_json(raw),'regression_request')
    if query['features']!=schema['features']: raise Rejected('INPUT_SCHEMA_MISMATCH')
    try: lock=(payload/'requirements.lock').read_bytes().decode('utf-8')
    except UnicodeDecodeError as exc: raise Rejected('INVALID_LOCK_FORMAT') from exc
    lines=[line for line in lock.splitlines() if line and not line.startswith('#')]
    if not lines or any(not re.fullmatch(r'[a-zA-Z0-9_.-]+==[a-zA-Z0-9_.+!-]+ --hash=sha256:[0-9a-f]{64}',line) for line in lines): raise Rejected('INVALID_LOCK_FORMAT')
    try:
        with zipfile.ZipFile(payload/'model.skops') as archive:
            entries=archive.infolist()
            if len(entries)>limits['max_zip_entries']: raise Rejected('ZIP_ENTRY_LIMIT')
            if len({entry.filename for entry in entries})!=len(entries): raise Rejected('DUPLICATE_ZIP_MEMBER')
            total=0
            for entry in entries:
                if '/' in entry.filename or '\\' in entry.filename or entry.filename.startswith('.') or entry.is_dir() or stat.S_ISLNK(entry.external_attr>>16): raise Rejected('UNSAFE_ZIP_MEMBER')
                total+=entry.file_size
                if entry.file_size>limits['max_file_bytes'] or total>limits['max_zip_uncompressed_bytes']: raise Rejected('ZIP_SIZE_LIMIT')
            if 'schema.json' not in archive.namelist(): raise Rejected('INVALID_MODEL_FORMAT')
            parse_json(archive.read('schema.json'))
    except (zipfile.BadZipFile,KeyError,RuntimeError) as exc: raise Rejected('INVALID_MODEL_FORMAT') from exc
    try: unknown=sio.get_untrusted_types(file=payload/'model.skops')
    except Exception as exc: raise Rejected('INVALID_MODEL_FORMAT') from exc
    if set(unknown)-set(TRUSTED_REGRESSION_TYPES): raise Rejected('UNTRUSTED_SERIALIZED_TYPE')
    return provenance,np.asarray(query['rows'],dtype=np.float64)

def _result(mode,verify_only):
    source=source_state()
    return {'schema_version':1,'operation':'verify' if verify_only else 'run','mode':mode,'outcome':'infrastructure_failure','exit_code':1,'reason':'UNINITIALIZED','loader_called':False,'predictions':None,'probabilities':None,'source':source,'release_sha256':None,'config_sha256':sha(b''),'sizes':{},'timings':{key:None for key in ('staging','signature_integrity','policy','format_input','load_inference','total')},'environment':environment(),'training_source':None,'developmental':True,'staged_path':None}

def consume_regression(release,public,policy_path,request,staging_root,mode='C2',research=False,verify_only=False,after_stage=None,limits_override=None,event_hook=None):
    start=time.monotonic_ns(); result=_result(mode,verify_only); source=result['source']
    emit(event_hook,'admission','started',mode=mode,operation=result['operation'])
    try:
        if mode not in ('C0','C1','C2'): raise Infrastructure('INVALID_MODE')
        if (mode!='C2' or after_stage is not None) and not research: raise Infrastructure('RESEARCH_FLAG_REQUIRED')
        try:
            limits=read_json(ROOT/'configs/limits.json','limits') if limits_override is None else validate(limits_override,'limits')
            policy=read_json(policy_path,'policy') if mode=='C2' else None
            result['config_sha256']=sha(canonical({'mode':mode,'limits':limits,'policy':policy,'request_sha256':digest(request),'public_sha256':digest(public) if mode!='C0' else None,'task':'regression'}))
        except Rejected as exc: raise Infrastructure('INVALID_CONSUMER_CONFIGURATION') from exc
        with timing(result,'staging',event_hook):
            staged,sizes,release_digest=stage(release,staging_root,limits)
            result.update(sizes=sizes,release_sha256=release_digest,staged_path=str(staged))
        if after_stage is not None: after_stage()
        with timing(result,'format_input',event_hook):
            provenance,X=_format_check(staged,request,limits)
            result['training_source']=provenance['source']; result['developmental']=source['developmental'] or provenance['source']['developmental']
        if mode!='C0':
            with timing(result,'signature_integrity',event_hook): backend('verify',staged,public,limits['backend_timeout_seconds'])
        if mode=='C2':
            with timing(result,'policy',event_hook): check_policy(staged,provenance,policy)
        if not verify_only:
            with timing(result,'load_inference',event_hook):
                result['loader_called']=True
                model=sio.load(staged/'payload/model.skops',trusted=list(TRUSTED_REGRESSION_TYPES))
                result['predictions']=model.predict(X).astype(float).tolist()
        result.update(outcome='success',exit_code=0,reason='VERIFIED' if verify_only else 'ALLOWED')
    except Rejected as exc: result.update(outcome='admission_rejection',exit_code=2,reason=str(exc))
    except (Infrastructure,OSError,ValueError,TypeError,RuntimeError) as exc: result.update(outcome='infrastructure_failure',exit_code=1,reason=str(exc) if isinstance(exc,Infrastructure) else 'RUNTIME_'+type(exc).__name__)
    except Exception as exc: result.update(outcome='infrastructure_failure',exit_code=1,reason='RUNTIME_'+type(exc).__name__)
    result['timings']['total']=(time.monotonic_ns()-start)/1e9
    validate(result,'regression_result')
    emit(event_hook,'admission','finished',outcome=result['outcome'],reason=result['reason'],loader_called=result['loader_called'],exit_code=result['exit_code'],seconds=result['timings']['total'])
    return result
