"""Loopback-only UI for verified activation, safe updates, and in-memory prediction."""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from pathlib import Path
import argparse
import os
import secrets
import shutil
import stat
import threading
import urllib.parse

from .activation import ActiveModel
from .common import Infrastructure,Rejected,canonical,parse_json,unique_id
from .mutation import mutate

HTML=r'''<!doctype html><html lang="ru"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>MLSC active model</title><style>body{font:16px system-ui;max-width:960px;margin:2rem auto;padding:0 1rem;background:#f4f6f8;color:#18202a}section{background:#fff;border:1px solid #ccd3dc;border-radius:8px;padding:1rem;margin:1rem 0}button{font:inherit;padding:.55rem;margin:.25rem}.ok{border-left:6px solid #248a3d}.bad{border-left:6px solid #c62828}pre{white-space:pre-wrap;overflow-wrap:anywhere}</style><h1>Проверенная активная модель</h1><p>Криптографический gate выполняется при активации и каждом обновлении. Предсказание использует уже проверенную версию в памяти и показывает её ID; новой криптографической проверки на каждом запросе нет.</p><section><button data-a="predict">Запросить предсказание</button><button data-a="clean_update">Обновить легитимно</button><button data-a="tampered_update">Попытаться активировать подмену</button></section><section id="status"></section><section><pre id="detail"></pre></section><script nonce="__NONCE__">const csrf='__TOKEN__',status=document.querySelector('#status'),detail=document.querySelector('#detail');async function call(action){for(const b of document.querySelectorAll('button'))b.disabled=true;let r=await fetch('/api/action',{method:'POST',headers:{'Content-Type':'application/json','X-MLSC-CSRF':csrf},body:JSON.stringify({action})});let j=await r.json();status.className=j.ok?'ok':'bad';status.textContent=j.message;detail.textContent=JSON.stringify(j,null,2);for(const b of document.querySelectorAll('button'))b.disabled=false}document.querySelectorAll('button').forEach(b=>b.onclick=()=>call(b.dataset.a));call('status');</script></html>'''

class State:
    def __init__(self,fixtures,public_key,policy,request,staging,run_root):
        self.fixtures=Path(fixtures).resolve(); self.public_key=Path(public_key).resolve(); self.policy=Path(policy).resolve(); self.request=Path(request).resolve(); self.staging=Path(staging).resolve(); self.run_root=Path(run_root).resolve(); self.csrf=secrets.token_urlsafe(24); self.nonce=secrets.token_urlsafe(18); self.lock=threading.Lock(); self.manager=ActiveModel()
        for path in (self.staging,self.run_root):
            path.mkdir(parents=True,exist_ok=True,mode=0o700); st=path.stat()
            if st.st_uid!=os.getuid() or stat.S_IMODE(st.st_mode)!=0o700: raise Infrastructure('PREDICTION_DEMO_OUTPUT_MUST_BE_PRIVATE_0700')
        required=(self.fixtures/'templates/base',self.fixtures/'templates/update',self.fixtures/'policies/update.json',self.fixtures/'training/alternate/model.skops',self.public_key,self.policy,self.request)
        if any(not x.exists() for x in required): raise Infrastructure('PREDICTION_DEMO_INPUT_MISSING')
        initial=self.manager.activate(self.fixtures/'templates/base',self.public_key,self.policy,self.request,self.staging/'initial')
        if not initial['activated']: raise Infrastructure('INITIAL_MODEL_ACTIVATION_FAILED')

    def action(self,name):
        with self.lock:
            if name=='status': return {'ok':True,'message':'Активная версия проверена при активации','status':self.manager.status()}
            if name=='predict': return {'ok':True,'message':'Предсказание выполнено активной проверенной версией','prediction':self.manager.predict(self.request),'status':self.manager.status()}
            if name not in ('clean_update','tampered_update'): raise ValueError
            run=self.run_root/unique_id('update')
            if name=='clean_update':
                shutil.copytree(self.fixtures/'templates/update',run); update_policy=self.fixtures/'policies/update.json'
            else:
                shutil.copytree(self.fixtures/'templates/base',run); mutate(run,'model',self.fixtures/'training/alternate/model.skops'); update_policy=self.policy
            before=self.manager.status()['active']; result=self.manager.activate(run,self.public_key,update_policy,self.request,self.staging/unique_id('activation')); after=self.manager.status()['active']
            if name=='clean_update':
                ok=result['activated'] and before is not None and after is not None and before['release_sha256']!=after['release_sha256'] and before['release_id']!=after['release_id']; message='Другая подписанная допустимая версия активирована' if ok else 'Легитимное обновление не доказано'
            else:
                rejected=result['attempt']['outcome']=='admission_rejection' and result['attempt']['reason']=='SIGNATURE_OR_INTEGRITY_INVALID'
                ok=rejected and before==after
                if ok: message='Подмена отклонена подписью; прежняя проверенная версия осталась активной'
                elif result['attempt']['outcome']=='infrastructure_failure': message='Инфраструктурный сбой; обнаружение подмены не подтверждено'
                else: message='Неожиданный результат проверки подмены'
            return {'ok':ok,'message':message,'update':result,'active_unchanged':before==after,'status':self.manager.status()}

class Server(ThreadingHTTPServer):
    daemon_threads=True
    def __init__(self,address,state): super().__init__(address,Handler); self.state=state

class Handler(BaseHTTPRequestHandler):
    server_version='MLSC-Active/1'
    def log_message(self,fmt,*args): pass
    def _headers(self,code,kind='application/json; charset=utf-8',length=0):
        self.send_response(code); self.send_header('Content-Type',kind); self.send_header('Content-Length',str(length)); self.send_header('Cache-Control','no-store'); self.send_header('X-Content-Type-Options','nosniff'); self.send_header('Content-Security-Policy',"default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-%s'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'"%self.server.state.nonce); self.end_headers()
    def _send(self,code,obj): body=canonical(obj); self._headers(code,length=len(body)); self.wfile.write(body)
    def _authorized(self):
        allowed={f'127.0.0.1:{self.server.server_port}',f'localhost:{self.server.server_port}'}; origin=self.headers.get('Origin')
        return self.headers.get('Host','') in allowed and self.headers.get('X-MLSC-CSRF')==self.server.state.csrf and (origin is None or origin in {f'http://{x}' for x in allowed})
    def do_GET(self):
        if urllib.parse.urlsplit(self.path).path!='/' or self.headers.get('Host','') not in {f'127.0.0.1:{self.server.server_port}',f'localhost:{self.server.server_port}'}: self._send(403,{'error':'forbidden'}); return
        body=HTML.replace('__TOKEN__',self.server.state.csrf).replace('__NONCE__',self.server.state.nonce).encode(); self._headers(200,'text/html; charset=utf-8',len(body)); self.wfile.write(body)
    def do_POST(self):
        if not self._authorized() or urllib.parse.urlsplit(self.path).path!='/api/action': self._send(403,{'error':'forbidden'}); return
        try:
            n=int(self.headers.get('Content-Length','-1'))
            if not 0<=n<=256 or self.headers.get_content_type()!='application/json': raise ValueError
            data=parse_json(self.rfile.read(n))
            if set(data)!={'action'} or data['action'] not in ('status','predict','clean_update','tampered_update'): raise ValueError
            self._send(200,self.server.state.action(data['action']))
        except (ValueError,TypeError,Rejected): self._send(400,{'error':'invalid_request'})

def main(argv=None):
    p=argparse.ArgumentParser(description='Verified active-model prediction demo'); p.add_argument('--fixtures',type=Path,required=True); p.add_argument('--public-key',type=Path,required=True); p.add_argument('--policy',type=Path,required=True); p.add_argument('--request',type=Path,required=True); p.add_argument('--staging',type=Path,required=True); p.add_argument('--run-root',type=Path,required=True); p.add_argument('--port',type=int,default=8766); a=p.parse_args(argv)
    if not 1024<=a.port<=65535: raise SystemExit('port must be 1024..65535')
    state=State(a.fixtures,a.public_key,a.policy,a.request,a.staging,a.run_root); server=Server(('127.0.0.1',a.port),state); print(canonical({'url':f'http://127.0.0.1:{server.server_port}/','binding':'loopback-only'}).decode().strip(),flush=True)
    try: server.serve_forever()
    except KeyboardInterrupt: pass
    finally: server.server_close()

if __name__=='__main__': main()
