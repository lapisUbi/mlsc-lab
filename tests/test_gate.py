import copy
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import zipfile
import pytest
import skops.io as sio
from mlsc_lab.common import ROOT,read_json,write_json,parse_json,digest,Rejected,Infrastructure,source_state,validate
from mlsc_lab.consumer import consume
from mlsc_lab.crypto import keygen,backend
from mlsc_lab.mutation import mutate
from mlsc_lab.build import data,pack


def copied(lab,tmp_path,template='base'):
    dest=tmp_path/'release'; shutil.copytree(lab/'fixtures/templates'/template,dest); return dest

def run(lab,tmp_path,release,mode='C2',**kwargs):
    return consume(release,lab/'keys/public.pem',kwargs.pop('policy',lab/'fixtures/policies/current.json'),kwargs.pop('request',ROOT/'configs/request.json'),tmp_path/'staging',mode,research=True,**kwargs)

def denied(result):
    assert result['outcome']=='admission_rejection',result
    assert result['exit_code']==2 and result['loader_called'] is False

@pytest.mark.parametrize('scenario',read_json(ROOT/'experiments/scenarios.json'),ids=lambda x:x['id'])
@pytest.mark.parametrize('mode',['C0','C1','C2'])
def test_all_real_scenarios(lab,tmp_path,scenario,mode):
    release=copied(lab,tmp_path,scenario['template']); mutate(release,scenario['mutation'],lab/'fixtures/training/alternate/model.skops')
    hook=(lambda:mutate(release,'storage-replacement')) if scenario['id']=='E10' else None
    policy=lab/'fixtures/policies'/('update.json' if scenario['id']=='E9' else 'current.json')
    r=run(lab,tmp_path,release,mode,after_stage=hook,policy=policy); i=['C0','C1','C2'].index(mode)
    assert r['outcome']==scenario['outcomes'][i],r
    assert r['reason']==scenario['reasons'][i],r
    assert r['loader_called']==(scenario['outcomes'][i]=='success')
    if scenario['id']=='E10': assert (release/'payload/model.skops').read_bytes().startswith(b'benign replacement')

@pytest.mark.parametrize('name',['model.skops','input_schema.json','provenance.json','requirements.lock'])
@pytest.mark.parametrize('mode',['C1','C2'])
def test_every_required_payload_file_authenticated(lab,tmp_path,name,mode,monkeypatch):
    release=copied(lab,tmp_path); path=release/'payload'/name
    if name=='model.skops': shutil.copyfile(lab/'fixtures/training/alternate/model.skops',path)
    else:
        with path.open('ab') as f: f.write(b'\n# benign extra lock comment\n' if name=='requirements.lock' else b'\n ')
    called=[]
    monkeypatch.setattr(sio,'load',lambda *a,**k:called.append(1))
    r=run(lab,tmp_path,release,mode); denied(r)
    assert r['reason']=='SIGNATURE_OR_INTEGRITY_INVALID' and not called

@pytest.mark.parametrize('raw',[b'{"schema_version":1,"schema_version":1}',b'{"x":NaN}',b'{"x":Infinity}',b'{"x":1e999}',b'[]',b'{}',b'{'])
@pytest.mark.parametrize('file',['provenance.json','input_schema.json'])
def test_strict_json_before_load(lab,tmp_path,raw,file):
    release=copied(lab,tmp_path); (release/'payload'/file).write_bytes(raw)
    denied(run(lab,tmp_path,release,'C0'))

@pytest.mark.parametrize('change',[{'schema_version':3},{'schema_version':True},{'extra':'no'},{'model_id':123},{'code_commit':False}])
def test_provenance_schema_rejects_unknown_fields_versions_types(lab,tmp_path,change):
    release=copied(lab,tmp_path); path=release/'payload/provenance.json'; p=read_json(path); p.update(change); write_json(path,p)
    denied(run(lab,tmp_path,release,'C0'))


def test_non_utf8_lock_is_an_admission_rejection_before_load(lab,tmp_path):
    release=copied(lab,tmp_path); (release/'payload/requirements.lock').write_bytes(b'package==1 --hash=sha256:'+b'f'*63+b'\xff')
    result=run(lab,tmp_path,release,'C0')
    denied(result)
    assert result['reason']=='INVALID_LOCK_FORMAT'

@pytest.mark.parametrize('kind',['extra','hidden','.git','directory','symlink','hardlink','fifo','socket','payload-symlink','root-symlink','parent-symlink','signature-symlink'])
@pytest.mark.parametrize('mode',['C0','C2'])
def test_unsafe_file_sets(lab,tmp_path,kind,mode):
    release=copied(lab,tmp_path); model=release/'payload/model.skops'; handle=None
    if kind in ('extra','hidden','.git'): (release/'payload'/('extra' if kind=='extra' else '.'+kind.strip('.'))).write_text('x')
    elif kind in ('directory','symlink','hardlink','fifo','socket'):
        model.unlink()
        if kind=='directory': model.mkdir()
        elif kind=='symlink': model.symlink_to(lab/'fixtures/templates/base/payload/model.skops')
        elif kind=='hardlink': os.link(lab/'fixtures/templates/base/payload/model.skops',model)
        elif kind=='fifo': os.mkfifo(model)
        else: handle=socket.socket(socket.AF_UNIX); handle.bind(str(model))
    elif kind=='payload-symlink':
        (release/'payload').rename(release/'saved'); (release/'payload').symlink_to(release/'saved')
    elif kind=='signature-symlink':
        (release/'signature.json').unlink(); (release/'signature.json').symlink_to(lab/'fixtures/templates/base/signature.json')
    else:
        link=tmp_path/'link'; link.symlink_to(release if kind=='root-symlink' else tmp_path,target_is_directory=True)
        release=link if kind=='root-symlink' else link/'release'
    try: denied(run(lab,tmp_path,release,mode))
    finally:
        if handle: handle.close()

@pytest.mark.parametrize('key,value,reason',[('max_file_bytes',100,'FILE_SIZE_LIMIT'),('max_total_bytes',300,'TOTAL_SIZE_LIMIT'),('max_files',2,'FILE_COUNT_LIMIT'),('max_zip_entries',1,'ZIP_ENTRY_LIMIT'),('max_zip_uncompressed_bytes',100,'ZIP_SIZE_LIMIT')])
def test_bounds(lab,tmp_path,key,value,reason):
    release=copied(lab,tmp_path); limits=read_json(ROOT/'configs/limits.json'); limits[key]=value
    r=run(lab,tmp_path,release,'C0',limits_override=limits); denied(r); assert r['reason']==reason

@pytest.mark.parametrize('raw',[b'{}',b'{"schema_version":1,"schema_version":1}',b'{"schema_version":999}',b'{"x":NaN}'])
def test_invalid_consumer_policy_is_configuration_failure(lab,tmp_path,raw):
    release=copied(lab,tmp_path); p=tmp_path/'policy.json'; p.write_bytes(raw)
    r=run(lab,tmp_path,release,policy=p)
    assert r['outcome']=='infrastructure_failure' and r['exit_code']==1 and not r['loader_called']

@pytest.mark.parametrize('raw',[b'{}',b'{"mediaType":"x","mediaType":"y"}',b'{"x":NaN}',b'{"mediaType":2}',b'{'])
def test_invalid_signature(lab,tmp_path,raw):
    release=copied(lab,tmp_path); (release/'signature.json').write_bytes(raw)
    denied(run(lab,tmp_path,release,'C1'))

def test_verify_does_not_authorize_future_unchecked_load(lab,tmp_path):
    release=copied(lab,tmp_path)
    r=run(lab,tmp_path,release,verify_only=True); assert r['outcome']=='success' and not r['loader_called']
    mutate(release,'model',lab/'fixtures/training/alternate/model.skops')
    denied(run(lab,tmp_path,release))

def test_invalid_request_before_load(lab,tmp_path):
    release=copied(lab,tmp_path); request=read_json(ROOT/'configs/request.json'); request['features'].reverse(); path=tmp_path/'request.json'; write_json(path,request)
    denied(run(lab,tmp_path,release,'C0',request=path))

def test_staging_private_permissions(lab,tmp_path):
    release=copied(lab,tmp_path); staging=tmp_path/'staging'; staging.mkdir(mode=0o755)
    r=run(lab,tmp_path,release); assert r['exit_code']==1 and not r['loader_called']

def test_research_flag_required(lab,tmp_path):
    release=copied(lab,tmp_path)
    r=consume(release,lab/'keys/public.pem',lab/'fixtures/policies/current.json',ROOT/'configs/request.json',tmp_path/'s','C0')
    assert r['reason']=='RESEARCH_FLAG_REQUIRED' and not r['loader_called']

def test_key_reuse_and_mismatch_no_rotation(tmp_path):
    private=tmp_path/'keys/private.pem'; public=tmp_path/'public.pem'
    assert keygen(private,public)=='created'; original=private.read_bytes(); pub=public.read_bytes()
    assert keygen(private,public)=='reused'; assert private.read_bytes()==original
    public.write_bytes(b'invalid')
    with pytest.raises(Infrastructure): keygen(private,public)
    assert private.read_bytes()==original and public.read_bytes()==b'invalid'
    public.unlink()
    with pytest.raises(Infrastructure): keygen(private,public)

def test_dataset_exact_snapshot_reproducible(tmp_path):
    cfg=read_json(ROOT/'configs/training.json'); a=data(tmp_path/'a.csv',cfg); b=data(tmp_path/'b.csv',cfg)
    assert a['dataset_sha256']==b['dataset_sha256']==digest(tmp_path/'a.csv')

def test_pack_does_not_relabel_or_accept_changed_outputs(lab,tmp_path):
    training=tmp_path/'training'; shutil.copytree(lab/'fixtures/training/base',training)
    with (training/'requirements.lock').open('ab') as f: f.write(b'\n')
    with pytest.raises(Infrastructure,match='TRAINING_OUTPUT_CHANGED'): pack(training,tmp_path/'release')

def test_cli_real_exit_codes_and_json(lab,tmp_path):
    release=copied(lab,tmp_path)
    cmd=[sys.executable,'-m','mlsc_lab','run','--release',str(release),'--policy',str(lab/'fixtures/policies/current.json'),'--public-key',str(lab/'keys/public.pem'),'--staging',str(tmp_path/'staging')]
    for expected in [0,2]:
        p=subprocess.run(cmd,capture_output=True,text=True,timeout=45)
        r=validate(parse_json(p.stdout),'result'); assert p.returncode==r['exit_code']==expected
        mutate(release,'model',lab/'fixtures/training/alternate/model.skops')
    p=subprocess.run(cmd[:-2]+['--staging',str(tmp_path/'staging'),'--mode','C0'],capture_output=True,text=True,timeout=45)
    r=validate(parse_json(p.stdout),'result'); assert p.returncode==r['exit_code']==1

def test_changed_source_during_fd_copy_authentic_or_rejected(lab,tmp_path,monkeypatch):
    release=copied(lab,tmp_path)
    import mlsc_lab.staging as st
    original=st.os.read; mutated=False
    def racing_read(fd,n):
        nonlocal mutated
        value=original(fd,n)
        if not mutated:
            mutated=True
            mutate(release,'provenance')
        return value
    monkeypatch.setattr(st.os,'read',racing_read)
    r=run(lab,tmp_path,release)
    denied(r) # Modification before provenance copying invalidates the signed snapshot.

def test_source_directory_replaced_after_staging(lab,tmp_path):
    release=copied(lab,tmp_path)
    def replace():
        release.rename(tmp_path/'old-source'); release.symlink_to('/nonexistent')
    r=run(lab,tmp_path,release,after_stage=replace)
    assert r['outcome']=='success' and r['loader_called']
    assert r['predictions']==read_json(lab/'fixtures/training/base/training-record.json')['request_predictions']

def test_no_automatic_trust_of_unknown_types(lab,tmp_path):
    release=copied(lab,tmp_path); sio.dump(Path('benign'),release/'payload/model.skops')
    r=run(lab,tmp_path,release,'C0'); denied(r); assert r['reason']=='UNTRUSTED_SERIALIZED_TYPE'

def test_null_commit_is_not_wildcard(lab,tmp_path):
    release=copied(lab,tmp_path); p=read_json(lab/'fixtures/policies/current.json'); p['status']='clean_revision'; p['approved_commits']=['a'*40]; path=tmp_path/'formal-policy.json'; write_json(path,p)
    denied(run(lab,tmp_path,release,policy=path))

@pytest.mark.parametrize('code,stdout',[(2,''),(2,'usage: run --release'),(1,'Traceback'),(-11,''),(0,'{}')])
def test_worker_crashes_and_argparse_are_not_attack_detections(code,stdout):
    from mlsc_lab.experiment import decode_worker
    r=decode_worker(subprocess.CompletedProcess([],code,stdout,''),'C2')
    assert r['outcome']=='infrastructure_failure' and not r['loader_called']
    validate(r,'result')

def test_real_backend_timeout_is_infrastructure(lab,tmp_path,monkeypatch):
    release=copied(lab,tmp_path)
    import mlsc_lab.crypto as crypto
    original=crypto.subprocess.run
    def timed(args,**kwargs):
        if 'model_signing' in args: raise subprocess.TimeoutExpired(args,kwargs.get('timeout',30))
        return original(args,**kwargs)
    monkeypatch.setattr(crypto.subprocess,'run',timed)
    r=run(lab,tmp_path,release)
    assert r['reason']=='BACKEND_UNAVAILABLE_OR_TIMEOUT' and r['exit_code']==1 and not r['loader_called']

def test_replacement_changes_model_behavior(lab,tmp_path):
    release=copied(lab,tmp_path)
    baseline=run(lab,tmp_path,release,'C0')
    mutate(release,'model',lab/'fixtures/training/alternate/model.skops')
    replacement=run(lab,tmp_path,release,'C0')
    assert replacement['exit_code']==0 and baseline['probabilities']!=replacement['probabilities']

def test_protected_signature_covers_exact_file_names(lab,tmp_path):
    import base64
    release=copied(lab,tmp_path); path=release/'signature.json'; signature=read_json(path)
    stmt=parse_json(base64.b64decode(signature['dsseEnvelope']['payload']))
    stmt['predicate']['resources'][0]['name']='../model.skops'
    from mlsc_lab.common import canonical
    signature['dsseEnvelope']['payload']=base64.b64encode(canonical(stmt)).decode(); write_json(path,signature)
    denied(run(lab,tmp_path,release,'C1'))

def test_symlink_substitution_between_listing_and_open(lab,tmp_path,monkeypatch):
    release=copied(lab,tmp_path)
    import mlsc_lab.staging as staging
    original=staging.os.open; replaced=False
    def open_race(path,flags,*args,**kwargs):
        nonlocal replaced
        if path=='model.skops' and kwargs.get('dir_fd') is not None and not replaced:
            replaced=True; target=release/'payload/model.skops'; target.unlink()
            target.symlink_to(lab/'fixtures/templates/base/payload/model.skops')
        return original(path,flags,*args,**kwargs)
    monkeypatch.setattr(staging.os,'open',open_race)
    denied(run(lab,tmp_path,release))

@pytest.mark.parametrize('member',['../escape','.hidden','nested/file'])
def test_unsafe_zip_members_before_skops(lab,tmp_path,member):
    release=copied(lab,tmp_path)
    with zipfile.ZipFile(release/'payload/model.skops','a') as z: z.writestr(member,'benign')
    r=run(lab,tmp_path,release,'C0'); denied(r); assert r['reason']=='UNSAFE_ZIP_MEMBER'
