from pathlib import Path
import argparse
import json
import os
import sys
from .common import ROOT,Infrastructure,Rejected,unique_id,read_json,write_json,source_state,environment

def main(argv=None):
    parser=argparse.ArgumentParser(description='Local MLOps supply-chain admission laboratory')
    sub=parser.add_subparsers(dest='command',required=True)
    sub.add_parser('doctor')
    for command in ['data','train']:
        p=sub.add_parser(command); p.add_argument('--config',type=Path,default=ROOT/'configs/training.json'); p.add_argument('--output',type=Path)
        if command=='train':
            p.add_argument('--data',type=Path,required=True); p.add_argument('--model-id',default='synthetic-binary'); p.add_argument('--release-id'); p.add_argument('--algorithm',choices=['logistic_regression','mlp_classifier'],default='logistic_regression')
    p=sub.add_parser('pack'); p.add_argument('--training',type=Path,required=True); p.add_argument('--output',type=Path,required=True)
    p=sub.add_parser('keygen'); p.add_argument('--private-key',type=Path,default=ROOT/'.local/keys/private.pem'); p.add_argument('--public-key',type=Path,default=ROOT/'trust/public.pem')
    p=sub.add_parser('sign'); p.add_argument('--release',type=Path,required=True); p.add_argument('--private-key',type=Path,default=ROOT/'.local/keys/private.pem')
    for command in ['run','verify','admit']:
        p=sub.add_parser(command); p.add_argument('--release',type=Path,required=True); p.add_argument('--public-key',type=Path,default=ROOT/'trust/public.pem'); p.add_argument('--policy',type=Path,required=True); p.add_argument('--request',type=Path,default=ROOT/'configs/request.json'); p.add_argument('--staging',type=Path,default=ROOT/'.local/consumer-staging'); p.add_argument('--mode',choices=['C0','C1','C2'],default='C2'); p.add_argument('--research',action='store_true'); p.add_argument('--mutate-after-stage',action='store_true')
        if command=='admit': p.add_argument('--format',choices=['text','json'],default='text')
    p=sub.add_parser('fixtures'); p.add_argument('--output',type=Path)
    p=sub.add_parser('experiment'); p.add_argument('--output',type=Path); p.add_argument('--repetitions',type=int,default=1); p.add_argument('--formal',action='store_true')
    p=sub.add_parser('report'); p.add_argument('--log',type=Path,required=True); p.add_argument('--output',type=Path)
    p=sub.add_parser('cyber-fetch'); p.add_argument('--output',type=Path,required=True); p.add_argument('--record',type=Path,required=True)
    p=sub.add_parser('cyber-prepare'); p.add_argument('--archive',type=Path,required=True); p.add_argument('--acquisition-record',type=Path); p.add_argument('--output',type=Path,required=True); p.add_argument('--record',type=Path,required=True); p.add_argument('--seed',type=int,default=20261101); p.add_argument('--per-class',type=int,default=10000)
    p=sub.add_parser('cyber-train'); p.add_argument('--data',type=Path,required=True); p.add_argument('--dataset-record',type=Path,required=True); p.add_argument('--output',type=Path,required=True); p.add_argument('--algorithm',choices=['logistic_regression','mlp_classifier'],required=True); p.add_argument('--model-id'); p.add_argument('--release-id')
    p=sub.add_parser('live-prepare'); p.add_argument('--training',type=Path,required=True); p.add_argument('--alternate-training',type=Path,required=True); p.add_argument('--private-key',type=Path,required=True); p.add_argument('--public-key',type=Path,required=True); p.add_argument('--output',type=Path,required=True)
    args=parser.parse_args(argv)
    try:
        if args.command=='doctor':
            from .crypto import keygen
            result={'python_supported':sys.version_info[:2]==(3,12),'fd_staging_supported':sys.platform=='linux' and hasattr(os,'O_NOFOLLOW'),'environment':environment(),'source':source_state()}
        elif args.command=='keygen':
            from .crypto import keygen
            result={'keys':keygen(args.private_key,args.public_key)}
        elif args.command in ('data','train','pack'):
            from .build import data,train,pack
            if args.command=='data': result=data(args.output or ROOT/'data'/(unique_id('data')+'.csv'),read_json(args.config,'training'))
            elif args.command=='train': result={'training':str(train(args.data,read_json(args.config,'training'),args.output or ROOT/'build'/unique_id('training'),args.model_id,args.release_id,args.algorithm))}
            else: result={'release':str(pack(args.training,args.output))}
        elif args.command=='sign':
            from .crypto import backend
            from .staging import stage
            import shutil
            if (args.release/'signature.json').exists(): raise Infrastructure('SIGNATURE_EXISTS_NO_OVERWRITE')
            staged,_,_=stage(args.release,ROOT/'.local/signer-staging',read_json(ROOT/'configs/limits.json','limits'))
            backend('sign',staged,args.private_key)
            with (args.release/'signature.json').open('xb') as f: f.write((staged/'signature.json').read_bytes())
            result={'signed':str(args.release)}
        elif args.command in ('run','verify','admit'):
            from .consumer import consume
            from .mutation import mutate
            result=consume(args.release,args.public_key,args.policy,args.request,args.staging,args.mode,args.research,args.command=='verify',(lambda:mutate(args.release,'storage-replacement')) if args.mutate_after_stage else None)
            if args.command=='admit' and args.format=='text':
                from .admit import render_text
                print(render_text(result))
            else: print(json.dumps(result,allow_nan=False))
            return result['exit_code']
        elif args.command=='fixtures':
            from .fixtures import prepare
            result={'fixtures':str(prepare(args.output or ROOT/'artifacts'/unique_id('fixtures')))}
        elif args.command=='experiment':
            from .experiment import experiment
            if not 1<=args.repetitions<=100: raise Infrastructure('REPETITIONS_OUT_OF_RANGE')
            result=experiment(args.repetitions,args.output,args.formal)
            print(json.dumps(result,allow_nan=False)); return 0 if result['matched']==result['trials'] and result['infrastructure_failures']==0 else 1
        elif args.command=='cyber-fetch':
            from .cyber_dataset import fetch_official
            result={'acquisition':fetch_official(args.output,args.record),'archive':str(args.output),'record':str(args.record)}
        elif args.command=='cyber-prepare':
            from .cyber_dataset import prepare_sample
            result={'dataset':prepare_sample(args.archive,args.output,args.record,args.seed,args.per_class,args.acquisition_record),'sample':str(args.output),'record':str(args.record)}
        elif args.command=='cyber-train':
            from .cyber_dataset import train_sample
            result={'training':str(train_sample(args.data,args.dataset_record,args.output,args.algorithm,args.model_id,args.release_id))}
        elif args.command=='live-prepare':
            from .live_fixtures import prepare_live
            result={'live_fixtures':str(prepare_live(args.training,args.alternate_training,args.private_key,args.public_key,args.output))}
        else:
            from .experiment import report
            summary,output=report(args.log,args.output); result={'summary':summary,'report':str(output)}
        print(json.dumps(result,allow_nan=False)); return 0
    except Exception as e:
        print(json.dumps({'outcome':'infrastructure_failure','exit_code':1,'reason':str(e) if isinstance(e,(Infrastructure,Rejected)) else type(e).__name__+': '+str(e)})); return 1

if __name__=='__main__': sys.exit(main())
