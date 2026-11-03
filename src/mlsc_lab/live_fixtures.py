"""Controlled preparation for live-demo fixtures; the web UI never calls this."""
from pathlib import Path
import shutil

from .build import pack,provision_policy
from .common import digest,read_json,write_json
from .crypto import backend

def prepare_live(training,alternate_training,private_key,public_key,output):
    training=Path(training); alternate_training=Path(alternate_training); output=Path(output)
    output.mkdir(parents=True,exist_ok=False)
    base=pack(training,output/'templates/base'); backend('sign',base,private_key)
    update=pack(alternate_training,output/'templates/update'); backend('sign',update,private_key)
    wrong=output/'templates/dataset'; shutil.copytree(base,wrong); (wrong/'signature.json').unlink()
    provenance=read_json(wrong/'payload/provenance.json'); provenance['dataset_sha256']='0'*64
    write_json(wrong/'payload/provenance.json',provenance); backend('sign',wrong,private_key)
    (output/'training/alternate').mkdir(parents=True)
    shutil.copyfile(Path(alternate_training)/'model.skops',output/'training/alternate/model.skops')
    provision_policy(training,output/'policies/current.json')
    provision_policy(alternate_training,output/'policies/update.json')
    (output/'trust').mkdir(); shutil.copyfile(public_key,output/'trust/public.pem')
    write_json(output/'live-fixture-record.json',{'schema_version':1,'training':str(training.absolute()),'alternate_training':str(Path(alternate_training).absolute()),'public_key_sha256':digest(public_key),'scenarios':['E1','E2','E7'],'legitimate_update':{'template':'templates/update','policy':'policies/update.json'},'private_key_in_fixture':False})
    return output
