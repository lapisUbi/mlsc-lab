"""Sequential OCI jobs. No Git revision is invented inside the image."""
from pathlib import Path
import json
import os
import shutil
import sys
from .common import ROOT,read_json,write_json,source_state

def main(job):
    assert os.getuid()!=0
    root=Path('/artifacts')
    if job=='signer':
        from .crypto import backend
        from .staging import stage
        for case in ['E1','E7']:
            snapshot,_,_=stage(root/case,'/tmp/signer-staging',read_json(ROOT/'configs/limits.json','limits'))
            backend('sign',snapshot,'/keys/private.pem')
            shutil.copyfile(snapshot/'signature.json',root/case/'signature.json')
        print(json.dumps({'job':job,'uid':os.getuid(),'key_present':Path('/keys/private.pem').is_file(),'source':source_state()}))
    elif job=='mutation':
        from .mutation import mutate
        assert not Path('/keys/private.pem').exists() and not Path('/staging').exists() and not Path('/policy').exists()
        shutil.copytree(root/'E1',root/'E2'); mutate(root/'E2','model',root/'alternate.skops')
        print(json.dumps({'job':job,'uid':os.getuid(),'key_present':False,'staging_present':False}))
    elif job=='consumer':
        from .consumer import consume
        assert not Path('/keys/private.pem').exists()
        results=[]
        for case,reason in [('E1','ALLOWED'),('E2','SIGNATURE_OR_INTEGRITY_INVALID'),('E7','POLICY_DATASET')]:
            result=consume(root/case,'/trust/public.pem','/policy/current.json',ROOT/'configs/request.json','/staging')
            assert result['reason']==reason,result
            assert result['loader_called']==(case=='E1'),result
            write_json(Path('/results')/(case+'.json'),result,exclusive=True); results.append({'case':case,'outcome':result['outcome'],'reason':result['reason']})
        print(json.dumps({'job':job,'uid':os.getuid(),'results':results,'key_present':False}))
    else: raise ValueError('unknown job')
if __name__=='__main__': main(sys.argv[1])
