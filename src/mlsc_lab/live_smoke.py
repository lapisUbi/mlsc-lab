"""Headless smoke of the same state machine used by the browser demo."""
from pathlib import Path
import argparse
import time

from .common import Infrastructure,write_json
from .live_demo import State

EXPECTED={
 ('E1','C0'):('success','ALLOWED',True),('E1','C1'):('success','ALLOWED',True),('E1','C2'):('success','ALLOWED',True),
 ('E2','C0'):('success','ALLOWED',True),('E2','C1'):('admission_rejection','SIGNATURE_OR_INTEGRITY_INVALID',False),('E2','C2'):('admission_rejection','SIGNATURE_OR_INTEGRITY_INVALID',False),
 ('E7','C0'):('success','ALLOWED',True),('E7','C1'):('success','ALLOWED',True),('E7','C2'):('admission_rejection','POLICY_DATASET',False),
}

def main(argv=None):
    p=argparse.ArgumentParser(description='Run E1/E2/E7 x C0/C1/C2 through the live-demo backend')
    for name in ('fixtures','policy-root','public-key','request','staging','run-root','output'): p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--task',choices=['classification','regression'],default='classification')
    args=p.parse_args(argv); output=args.output; output.mkdir(parents=True,exist_ok=False)
    state=State(args.fixtures,args.policy_root,args.public_key,args.request,args.staging,args.run_root,args.task)
    rows=[]
    for (scenario,mode),expected in EXPECTED.items():
        job_id=state.start(scenario,mode); deadline=time.monotonic()+120
        while time.monotonic()<deadline:
            job=state.snapshot(job_id)
            if job['status']!='running': break
            time.sleep(.02)
        else: raise Infrastructure('LIVE_SMOKE_TIMEOUT')
        result=job.get('result'); actual=(result['outcome'],result['reason'],result['loader_called']) if result else None
        rows.append({'scenario':scenario,'mode':mode,'expected':expected,'actual':actual,'matched':actual==expected,'job':job})
    summary={'schema_version':1,'matrix_cells':len(rows),'matched':sum(row['matched'] for row in rows),'rows':rows}
    write_json(output/'summary.json',summary,exclusive=True)
    print(output/'summary.json')
    return 0 if summary['matched']==summary['matrix_cells'] else 1

if __name__=='__main__': raise SystemExit(main())
