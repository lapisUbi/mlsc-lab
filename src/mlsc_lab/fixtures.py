"""Trusted preparation only. Mutation workers use mutation.py with no key."""
from pathlib import Path
import copy
import shutil
import tempfile
from .common import ROOT,read_json,write_json,digest,unique_id
from .build import data,train,pack,provision_policy
from .crypto import keygen,backend

def prepare(output,private=None,public=None):
    output=Path(output); output.mkdir(parents=True,exist_ok=False)
    private=Path(private or ROOT/'.local/keys/private.pem'); public=Path(public or ROOT/'trust/public.pem')
    keygen(private,public)
    cfg=read_json(ROOT/'configs/training.json','training')
    data(output/'data/base.csv',cfg)
    base_training=train(output/'data/base.csv',cfg,output/'training/base',release_id=unique_id('current'))
    altcfg={**cfg,'data_seed':91}
    data(output/'data/alternate.csv',altcfg)
    alt_training=train(output/'data/alternate.csv',altcfg,output/'training/alternate',release_id=unique_id('update'))
    base=pack(base_training,output/'templates/base'); backend('sign',base,private)
    update=pack(alt_training,output/'templates/update'); backend('sign',update,private)
    provision_policy(base_training,output/'policies/current.json')
    provision_policy(alt_training,output/'policies/update.json')
    for name in ['wrong-key','model-id','dataset','source','old','lying-builder']:
        dest=output/'templates'/name; shutil.copytree(base,dest); (dest/'signature.json').unlink()
        prov=read_json(dest/'payload/provenance.json')
        if name=='model-id': prov['model_id']='disallowed-model'
        if name=='dataset': prov['dataset_sha256']='0'*64
        if name=='source': prov['source']['tree_sha256']='0'*64
        if name=='old': prov['release_id']='retired-release-v0'
        if name=='lying-builder':
            shutil.copyfile(alt_training/'model.skops',dest/'payload/model.skops')
            prov['outputs']['model.skops']=digest(dest/'payload/model.skops')
        write_json(dest/'payload/provenance.json',prov)
        if name=='wrong-key':
            with tempfile.TemporaryDirectory() as td:
                wrong=Path(td); keygen(wrong/'private.pem',wrong/'public.pem'); backend('sign',dest,wrong/'private.pem')
        else: backend('sign',dest,private)
    write_json(output/'fixture-record.json',{'schema_version':1,'baseline_training':str(base_training),'alternate_training':str(alt_training),'public_key_sha256':digest(public),'E11':'Intentionally false provenance signed by the trusted builder; expected acceptance is a documented limit, not poisoning detection.','preparation_id':unique_id('setup')})
    return output
