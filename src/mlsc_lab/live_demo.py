"""Loopback-only, fixed-scenario live demonstration of the real admission gate."""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import argparse
import json
import os
import secrets
import shutil
import stat
import threading
import time
import urllib.parse

from .common import Infrastructure, Rejected, canonical, parse_json, unique_id, write_json
from .consumer import consume
from .regression_consumer import consume_regression
from .mutation import mutate

SCENARIOS={
    'E1':('base','none','Legitimate signed release'),
    'E2':('base','model','Model replaced after signing'),
    'E7':('dataset','none','Signed release with disallowed dataset provenance'),
}
PHASES=('staging','format_input','signature_integrity','policy','load_inference')

HTML=r'''<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>MLSC live admission demo</title><style>
body{font:16px system-ui;max-width:1050px;margin:2rem auto;padding:0 1rem;background:#f5f6f8;color:#18202a}fieldset,section{background:white;border:1px solid #ccd3dc;border-radius:8px;padding:1rem;margin:1rem 0}button,select{font:inherit;padding:.5rem}.phase{padding:.5rem;border-left:5px solid #aab4c0;margin:.3rem 0}.started{border-color:#d69e00}.succeeded{border-color:#248a3d}.rejected{border-color:#c62828;color:#8b1a1a}.error{border-color:#b85c00;color:#7a3d00}.skipped{border-color:#aab4c0;color:#667}#verdict{font-size:1.25rem;font-weight:700}pre{white-space:pre-wrap;overflow-wrap:anywhere}.warning{color:#8a5100}</style>
<h1>ML supply-chain admission — live</h1><p>Each phase below is emitted by the real gate. C2 is the normal policy; C0/C1 are teaching comparisons.</p>
<fieldset><label>Scenario <select id="scenario"><option>E1</option><option>E2</option><option>E7</option></select></label> <label>Mode <select id="mode"><option selected>C2</option><option>C1 (research)</option><option>C0 (research)</option></select></label> <button id="run">Run</button> <button id="cancel" disabled>Cancel</button><p class="warning" id="note"></p></fieldset>
<section><div id="verdict">Idle</div><div id="phases"></div><pre id="detail"></pre></section>
<script nonce="__NONCE__">const csrf='__TOKEN__';let current=null,timer=null,starting=false;const phases=['staging','format_input','signature_integrity','policy','load_inference'];const runButton=document.querySelector('#run'),cancelButton=document.querySelector('#cancel'),scenarioSelect=document.querySelector('#scenario'),modeSelect=document.querySelector('#mode'),note=document.querySelector('#note');
function draw(j){let latest={};for(const e of j.events||[])latest[e.phase]=e;phasesEl.innerHTML=phases.map(p=>{let e=latest[p];let reason=e&&e.reason?' — '+e.reason:'';return `<div class="phase ${e?e.state:'skipped'}"><b>${p}</b>: ${e?(e.state+(e.seconds!==undefined?' — '+e.seconds.toFixed(6)+' s':'')+reason):'not reached'}</div>`}).join('');if(j.result){let r=j.result;verdict.textContent=`${r.outcome.toUpperCase()}: ${r.reason}; loader_called=${r.loader_called}`;detail.textContent=JSON.stringify(r,null,2)}else verdict.textContent=j.status.toUpperCase();cancelButton.disabled=j.status!=='running'}
async function poll(){if(!current)return;let r=await fetch('/api/job/'+current,{headers:{'X-MLSC-CSRF':csrf}});if(!r.ok){verdict.textContent='Polling error '+r.status;current=null;runButton.disabled=false;return}let j=await r.json();draw(j);if(j.status==='running')timer=setTimeout(poll,150);else{current=null;runButton.disabled=false;cancelButton.disabled=true}}
runButton.onclick=async()=>{if(current||starting)return;starting=true;runButton.disabled=true;let mode=modeSelect.value.slice(0,2);note.textContent=mode==='C2'?'':'Research mode: this deliberately omits protections.';let r;try{r=await fetch('/api/run',{method:'POST',headers:{'Content-Type':'application/json','X-MLSC-CSRF':csrf},body:JSON.stringify({scenario:scenarioSelect.value,mode})})}catch(e){starting=false;runButton.disabled=false;verdict.textContent='Start failed';return}starting=false;if(!r.ok){verdict.textContent='Start rejected: '+r.status;runButton.disabled=false;return}let j=await r.json();current=j.id;cancelButton.disabled=false;poll()};
cancelButton.onclick=async()=>{if(!current)return;await fetch('/api/job/'+current+'/cancel',{method:'POST',headers:{'X-MLSC-CSRF':csrf}})};
const phasesEl=document.querySelector('#phases'),verdict=document.querySelector('#verdict'),detail=document.querySelector('#detail');
</script></html>'''

class State:
    def __init__(self,fixtures,policy_root,public_key,request,staging,run_root,task='classification'):
        self.fixtures=Path(fixtures).resolve(); self.policy_root=Path(policy_root).resolve()
        self.public_key=Path(public_key).resolve(); self.request=Path(request).resolve()
        self.staging=Path(staging).resolve(); self.run_root=Path(run_root).resolve()
        self.csrf=secrets.token_urlsafe(24); self.nonce=secrets.token_urlsafe(18)
        self.lock=threading.Lock(); self.jobs={}; self.active=None
        if task not in ('classification','regression'): raise Infrastructure('LIVE_DEMO_INVALID_TASK')
        self.task=task
        required=[self.public_key,self.request,self.policy_root/'current.json',self.fixtures/'templates/base',self.fixtures/'templates/dataset',self.fixtures/'training/alternate/model.skops']
        if any(not p.exists() for p in required): raise Infrastructure('LIVE_DEMO_INPUT_MISSING')
        self.run_root.mkdir(parents=True,exist_ok=True,mode=0o700)
        self.staging.mkdir(parents=True,exist_ok=True,mode=0o700)
        for path in (self.staging,self.run_root):
            st=path.stat()
            if st.st_uid!=os.getuid() or stat.S_IMODE(st.st_mode)!=0o700: raise Infrastructure('LIVE_DEMO_OUTPUT_MUST_BE_PRIVATE_0700')

    def start(self,scenario,mode):
        if scenario not in SCENARIOS or mode not in ('C0','C1','C2'): raise ValueError
        with self.lock:
            if self.active and self.jobs[self.active]['status']=='running': raise RuntimeError
            job_id=secrets.token_urlsafe(18); job={'id':job_id,'scenario':scenario,'mode':mode,'status':'running','events':[],'result':None,'cancel':False}
            self.jobs[job_id]=job; self.active=job_id
            if len(self.jobs)>20:
                for old in list(self.jobs)[:-20]: self.jobs.pop(old,None)
        threading.Thread(target=self._worker,args=(job_id,),daemon=True).start()
        return job_id

    def _worker(self,job_id):
        run_dir=None
        try:
            with self.lock: job=self.jobs[job_id]; scenario=job['scenario']; mode=job['mode']
            run_dir=self.run_root/unique_id('live'); release=run_dir/'release'; run_dir.mkdir(mode=0o700)
            template,mutation,_=SCENARIOS[scenario]
            shutil.copytree(self.fixtures/'templates'/template,release)
            if mutation=='model': mutate(release,'model',self.fixtures/'training/alternate/model.skops')
            def event_hook(event):
                event={'at_monotonic_ns':time.monotonic_ns(),**event}
                with self.lock:
                    current=self.jobs[job_id]
                    if current['cancel'] and event['state']=='started' and event['phase']!='admission': raise Infrastructure('CANCELLED')
                    current['events'].append(event)
            runner=consume if self.task=='classification' else consume_regression
            result=runner(release,self.public_key,self.policy_root/'current.json',self.request,self.staging,mode,research=mode!='C2',event_hook=event_hook)
            write_json(run_dir/'result.json',result,exclusive=True)
            with self.lock:
                job=self.jobs[job_id]; job['result']=result; job['status']='finished'; job['run_dir']=str(run_dir)
        except Exception as exc:
            with self.lock:
                job=self.jobs[job_id]; job['status']='failed'; job['error']='LIVE_DEMO_'+type(exc).__name__; job['run_dir']=str(run_dir) if run_dir else None

    def snapshot(self,job_id):
        with self.lock:
            if job_id not in self.jobs: return None
            job=self.jobs[job_id]
            return {k:v for k,v in job.items() if k!='cancel'}

class Server(ThreadingHTTPServer):
    daemon_threads=True
    def __init__(self,address,state): super().__init__(address,Handler); self.state=state

class Handler(BaseHTTPRequestHandler):
    server_version='MLSC-Demo/1'
    def setup(self):
        super().setup(); self.connection.settimeout(5)
    def log_message(self,fmt,*args): pass
    def _headers(self,code,kind='application/json; charset=utf-8',length=0):
        self.send_response(code); self.send_header('Content-Type',kind); self.send_header('Content-Length',str(length)); self.send_header('Cache-Control','no-store'); self.send_header('X-Content-Type-Options','nosniff'); self.send_header('Content-Security-Policy',"default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-%s'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'"%self.server.state.nonce); self.end_headers()
    def _send(self,code,obj):
        body=canonical(obj); self._headers(code,length=len(body)); self.wfile.write(body)
    def _authorized(self):
        host=self.headers.get('Host',''); origin=self.headers.get('Origin')
        allowed={f'127.0.0.1:{self.server.server_port}',f'localhost:{self.server.server_port}'}
        return host in allowed and self.headers.get('X-MLSC-CSRF')==self.server.state.csrf and (origin is None or origin in {f'http://{x}' for x in allowed})
    def do_GET(self):
        parsed=urllib.parse.urlsplit(self.path)
        if parsed.path=='/':
            if self.headers.get('Host','') not in {f'127.0.0.1:{self.server.server_port}',f'localhost:{self.server.server_port}'}:
                self._send(403,{'error':'forbidden'}); return
            body=HTML.replace('__TOKEN__',self.server.state.csrf).replace('__NONCE__',self.server.state.nonce).encode(); self._headers(200,'text/html; charset=utf-8',len(body)); self.wfile.write(body); return
        if not self._authorized(): self._send(403,{'error':'forbidden'}); return
        parts=parsed.path.strip('/').split('/')
        if len(parts)==3 and parts[:2]==['api','job']:
            job=self.server.state.snapshot(parts[2]); self._send(200,job) if job else self._send(404,{'error':'not_found'}); return
        self._send(404,{'error':'not_found'})
    def do_POST(self):
        if not self._authorized(): self._send(403,{'error':'forbidden'}); return
        parts=urllib.parse.urlsplit(self.path).path.strip('/').split('/')
        if parts==['api','run']:
            try:
                n=int(self.headers.get('Content-Length','-1'))
                if not 0<=n<=1024 or self.headers.get_content_type()!='application/json': raise ValueError
                data=parse_json(self.rfile.read(n));
                if set(data)!={'scenario','mode'}: raise ValueError
                job_id=self.server.state.start(data['scenario'],data['mode'])
            except RuntimeError: self._send(409,{'error':'job_running'}); return
            except (ValueError,TypeError,Rejected): self._send(400,{'error':'invalid_request'}); return
            self._send(202,{'id':job_id}); return
        if len(parts)==4 and parts[:2]==['api','job'] and parts[3]=='cancel':
            with self.server.state.lock:
                job=self.server.state.jobs.get(parts[2])
                if not job: self._send(404,{'error':'not_found'}); return
                job['cancel']=True
            self._send(202,{'status':'cancellation_requested'}); return
        self._send(404,{'error':'not_found'})

def build_parser():
    p=argparse.ArgumentParser(description='Loopback-only MLSC live demo')
    p.add_argument('--fixtures',type=Path,required=True); p.add_argument('--policy-root',type=Path,required=True)
    p.add_argument('--public-key',type=Path,required=True); p.add_argument('--request',type=Path,required=True)
    p.add_argument('--staging',type=Path,required=True); p.add_argument('--run-root',type=Path,required=True)
    p.add_argument('--port',type=int,default=8765)
    p.add_argument('--task',choices=['classification','regression'],default='classification')
    return p

def main(argv=None):
    args=build_parser().parse_args(argv)
    if not 1024<=args.port<=65535: raise SystemExit('port must be 1024..65535')
    state=State(args.fixtures,args.policy_root,args.public_key,args.request,args.staging,args.run_root,args.task)
    server=Server(('127.0.0.1',args.port),state)
    print(json.dumps({'url':f'http://127.0.0.1:{server.server_port}/','binding':'loopback-only','task':args.task,'scenarios':list(SCENARIOS),'modes':['C2','C1','C0']}),flush=True)
    try: server.serve_forever()
    except KeyboardInterrupt: pass
    finally: server.server_close()

if __name__=='__main__': main()
