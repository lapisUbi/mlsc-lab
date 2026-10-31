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
    assert not (ROOT/'.local').exists() and not (ROOT/'.git').exists() and not (ROOT/'trust').exists()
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
        assert not Path('/keys/private.pem').exists() and not Path('/staging').exists() and not Path('/policy').exists() and not Path('/trust').exists()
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
        # Explicit research probes independently establish fixture validity inside OCI.
        baseline=consume(root/'E1','/trust/public.pem','/policy/current.json',ROOT/'configs/request.json','/staging',mode='C0',research=True)
        replacement=consume(root/'E2','/trust/public.pem','/policy/current.json',ROOT/'configs/request.json','/staging',mode='C0',research=True)
        signed_policy_failure=consume(root/'E7','/trust/public.pem','/policy/current.json',ROOT/'configs/request.json','/staging',mode='C1',research=True)
        for label,result in [('E1-C0',baseline),('E2-C0',replacement),('E7-C1',signed_policy_failure)]:
            assert result['exit_code']==0 and result['loader_called'],result
            write_json(Path('/results')/(label+'.json'),result,exclusive=True)
        assert baseline['probabilities']!=replacement['probabilities']
        print(json.dumps({'job':job,'uid':os.getuid(),'results':results,'key_present':False,'E2_C0_changed_probabilities':True,'E7_C1_valid_signature':True}))
    else: raise ValueError('unknown job')
if __name__=='__main__': main(sys.argv[1])
