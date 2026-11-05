"""Foreground loopback UI for the manual AIT workflow."""
from __future__ import annotations

from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import argparse
import copy
import json
import secrets
import threading
import urllib.parse

from .common import Infrastructure, Rejected, canonical, source_state
from .manual_ait import STAGES, history, predict_latest, run


class DashboardState:
    def __init__(self, runner=None, predictor=None, history_reader=None):
        self.runner = runner or run
        self.predictor = predictor or predict_latest
        self.history_reader = history_reader or history
        self.csrf = secrets.token_urlsafe(24)
        self.nonce = secrets.token_urlsafe(18)
        self.lock = threading.RLock()
        self.job = None

    def start(self, action):
        with self.lock:
            if self.job and self.job['status'] == 'running':
                raise RuntimeError('MANUAL_AIT_JOB_RUNNING')
            job_id = secrets.token_urlsafe(18)
            self.job = {'id': job_id, 'action': action, 'status': 'running', 'started_utc': datetime.now(timezone.utc).isoformat(), 'events': [], 'result': None, 'error': None}
        threading.Thread(target=self._worker, args=(job_id, action), daemon=True, name='mlsc-manual-ait-ui').start()
        return job_id

    def _worker(self, job_id, action):
        def event_hook(event):
            with self.lock:
                if self.job and self.job['id'] == job_id:
                    self.job['events'].append(copy.deepcopy(event))
        try:
            result = self.runner(event_hook=event_hook) if action == 'run' else self.predictor()
            with self.lock:
                if self.job and self.job['id'] == job_id:
                    self.job.update(status='finished', result=result, finished_utc=datetime.now(timezone.utc).isoformat())
        except (Infrastructure, Rejected) as exc:
            with self.lock:
                if self.job and self.job['id'] == job_id:
                    self.job.update(status='failed', error=str(exc), finished_utc=datetime.now(timezone.utc).isoformat())
        except Exception as exc:
            with self.lock:
                if self.job and self.job['id'] == job_id:
                    self.job.update(status='failed', error='MANUAL_AIT_UI_' + type(exc).__name__, finished_utc=datetime.now(timezone.utc).isoformat())

    def snapshot(self):
        with self.lock:
            job = copy.deepcopy(self.job)
        return {'source': source_state(), 'stages': list(STAGES), 'job': job, 'history': self.history_reader(), 'scheduled': False, 'production_ready': False}


HTML = r'''<!doctype html><html lang="ru"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Ручной AIT workflow</title>
<style>body{font:15px system-ui;max-width:1200px;margin:1.5rem auto;padding:0 1rem;background:#f4f6f8;color:#18202a}section{background:#fff;border:1px solid #ccd3dc;border-radius:8px;padding:1rem;margin:1rem 0}button{font:inherit;padding:.55rem;margin-right:.4rem}.stage{border-left:5px solid #aab4c0;padding:.45rem;margin:.3rem 0}.started{border-color:#d69e00}.succeeded{border-color:#248a3d}.rejected,.error{border-color:#c62828}.waiting{color:#667}table{border-collapse:collapse;width:100%;font-size:.9rem}th,td{border:1px solid #ccd3dc;padding:.4rem;text-align:left;vertical-align:top}.note{border-left:7px solid #d69e00}pre{white-space:pre-wrap;overflow-wrap:anywhere}</style>
<h1>Ручной AIT → модель → MLSC → один прогноз</h1><section class="note"><p>Автоматического CT и scheduler здесь нет. Workflow запускается только кнопкой. LogisticRegression и MLPClassifier обучаются с нуля на фиксированной воспроизводимой выборке AIT.</p><p>Quality metrics оценивают классификатор; MLSC C2 отдельно проверяет подписанный пакет. Проценты и ETA не вычисляются — показывается только реальное время уже начатых стадий.</p></section>
<section><button id="run">Запустить полный ручной workflow</button><button id="predict">Один прогноз последней модели</button><span id="message"></span></section>
<section><h2>Текущий запуск</h2><div id="stages"></div><pre id="result"></pre></section>
<section><h2>История</h2><p>Для старого workflow timestamps отсутствуют и честно показаны как «нет данных».</p><div style="overflow:auto"><table><thead><tr><th>Run</th><th>Статус</th><th>Алгоритм</th><th>Accuracy</th><th>Precision attack</th><th>Recall attack</th><th>F1 attack</th><th>Split</th><th>MLSC / release</th><th>Время</th></tr></thead><tbody id="history"></tbody></table></div></section>
<script nonce="__NONCE__">const csrf='__TOKEN__',plan=__STAGES__,stageBox=document.getElementById('stages'),resultBox=document.getElementById('result'),runButton=document.getElementById('run'),predictButton=document.getElementById('predict'),messageBox=document.getElementById('message'),historyBody=document.getElementById('history');const f=v=>typeof v==='number'?v.toFixed(6):'—',clock=v=>v||'нет данных';function cell(r,v){let c=document.createElement('td');c.textContent=v;r.appendChild(c)}function draw(x){let j=x.job,events=j?j.events:[];stageBox.replaceChildren();for(const name of plan){let all=events.filter(e=>e.stage===name),e=all[all.length-1],d=document.createElement('div');d.className='stage '+(e?e.state:'waiting');let duration='';if(e){let seconds=e.duration_seconds;if(e.state==='started')seconds=(Date.now()-Date.parse(e.started_utc))/1000;if(Number.isFinite(seconds))duration=` — ${seconds.toFixed(3)} s`}d.textContent=`${name}: ${e?e.state:'не выполнялась'}${duration}${e&&e.reason?' — '+e.reason:''} | начало: ${clock(e&&e.started_utc)} | окончание: ${clock(e&&e.finished_utc)}`;stageBox.appendChild(d)}resultBox.textContent=j?JSON.stringify({action:j.action,status:j.status,error:j.error,result:j.result},null,2):'Запусков из этого интерфейса ещё нет.';runButton.disabled=predictButton.disabled=Boolean(j&&j.status==='running');historyBody.replaceChildren();for(const item of x.history.slice().reverse()){let models=item.models||{};let names=Object.keys(models);if(!names.length)names=['нет данных'];for(const name of names){let m=models[name]||{},q=m.quality_holdout||{},s=m.split_diagnostics||{},r=document.createElement('tr');cell(r,item.run_id||'—');cell(r,item.status||'—');cell(r,name);cell(r,f(q.accuracy));cell(r,f(q.precision_attack));cell(r,f(q.recall_attack));cell(r,f(q.f1_attack));cell(r,s.train_rows!==undefined?`${s.method}; ${s.train_rows}/${s.test_rows}; overlap ${s.group_overlap_count}`:'нет данных');cell(r,item.release?`${item.release.release_id||'—'} / ${String(item.release.release_sha256||'').slice(0,12)}…`:'нет данных');let timeline=item.timeline;if(Array.isArray(timeline)&&timeline.length){let finals=timeline.filter(e=>e.finished_utc),starts=timeline.filter(e=>e.state==='started');let seconds=finals.reduce((a,e)=>a+(Number(e.duration_seconds)||0),0);cell(r,`${clock(starts[0]&&starts[0].started_utc)} → ${clock(finals.length&&finals[finals.length-1].finished_utc)}; ${seconds.toFixed(3)} s (сумма стадий)`)}else cell(r,'нет данных');historyBody.appendChild(r)}}}
async function refresh(){try{let r=await fetch('/api/state',{headers:{'X-MLSC-CSRF':csrf}});draw(await r.json())}catch(e){messageBox.textContent='Ошибка чтения состояния'}setTimeout(refresh,500)}async function start(action){if(action==='run'&&!confirm('Будут реально подготовлены AIT данные, обучены две модели, создан и подписан пакет, выполнены C2 и один прогноз. Продолжить?'))return;let r=await fetch('/api/start',{method:'POST',headers:{'Content-Type':'application/json','X-MLSC-CSRF':csrf},body:JSON.stringify({action})});let x=await r.json();messageBox.textContent=r.ok?'Запуск '+x.id:'Отказ: '+(x.error||r.status)}runButton.onclick=()=>start('run');predictButton.onclick=()=>start('predict');refresh();</script></html>'''


class Server(ThreadingHTTPServer):
    daemon_threads = True
    def __init__(self, address, state):
        super().__init__(address, Handler)
        self.state = state


class Handler(BaseHTTPRequestHandler):
    server_version = 'MLSC-Manual-AIT/1'
    def log_message(self, fmt, *args):
        pass
    def _headers(self, code, kind='application/json; charset=utf-8', length=0):
        self.send_response(code); self.send_header('Content-Type', kind); self.send_header('Content-Length', str(length)); self.send_header('Cache-Control', 'no-store'); self.send_header('X-Content-Type-Options', 'nosniff'); self.send_header('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-%s'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'" % self.server.state.nonce); self.end_headers()
    def _send(self, code, value):
        body = canonical(value); self._headers(code, length=len(body)); self.wfile.write(body)
    def _host_ok(self):
        return self.headers.get('Host', '') in {f'127.0.0.1:{self.server.server_port}', f'localhost:{self.server.server_port}'}
    def _authorized(self):
        origin = self.headers.get('Origin')
        return self._host_ok() and self.headers.get('X-MLSC-CSRF') == self.server.state.csrf and (origin is None or origin in {f'http://127.0.0.1:{self.server.server_port}', f'http://localhost:{self.server.server_port}'})
    def do_GET(self):
        path = urllib.parse.urlsplit(self.path).path
        if path == '/' and self._host_ok():
            body = HTML.replace('__TOKEN__', self.server.state.csrf).replace('__NONCE__', self.server.state.nonce).replace('__STAGES__', json.dumps(STAGES)).encode()
            self._headers(200, 'text/html; charset=utf-8', len(body)); self.wfile.write(body); return
        if path == '/api/state' and self._authorized():
            self._send(200, self.server.state.snapshot()); return
        self._send(403 if not self._authorized() else 404, {'error': 'forbidden' if not self._authorized() else 'not_found'})
    def do_POST(self):
        if not self._authorized() or urllib.parse.urlsplit(self.path).path != '/api/start':
            self._send(403, {'error': 'forbidden'}); return
        try:
            length = int(self.headers.get('Content-Length', '-1'))
            if not 0 <= length <= 128 or self.headers.get_content_type() != 'application/json':
                raise ValueError
            value = json.loads(self.rfile.read(length))
            if not isinstance(value, dict) or set(value) != {'action'} or value['action'] not in ('run', 'predict'):
                raise ValueError
            job_id = self.server.state.start(value['action'])
        except RuntimeError:
            self._send(409, {'error': 'job_running'}); return
        except (ValueError, TypeError, json.JSONDecodeError):
            self._send(400, {'error': 'invalid_request'}); return
        self._send(202, {'id': job_id})


def main(argv=None):
    parser = argparse.ArgumentParser(description='Foreground manual AIT workflow visualization')
    parser.add_argument('--port', type=int, default=8769)
    args = parser.parse_args(argv)
    if not 1024 <= args.port <= 65535:
        raise SystemExit('port must be 1024..65535')
    state = DashboardState()
    server = Server(('127.0.0.1', args.port), state)
    print(canonical({'url': f'http://127.0.0.1:{server.server_port}/', 'binding': 'loopback-only', 'scheduled': False, 'production_ready': False}).decode().strip(), flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == '__main__':
    main()
