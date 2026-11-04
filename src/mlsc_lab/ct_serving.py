"""Loopback-only consumer that follows the CT active pointer and re-verifies updates."""
from __future__ import annotations

from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import argparse
import os
import secrets
import stat
import threading
import urllib.parse

from .activation import ActiveModel
from .common import ROOT, Infrastructure, Rejected, canonical, digest, parse_json, read_json, sha, unique_id, validate
from .continuous_training import DEFAULT_STATE, _paths


HTML = r'''<!doctype html><html lang="ru"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>MLSC CT consumer</title><style>body{font:16px system-ui;max-width:1000px;margin:2rem auto;padding:0 1rem;background:#f4f6f8;color:#18202a}section{background:#fff;border:1px solid #ccd3dc;border-radius:8px;padding:1rem;margin:1rem 0}.ok{border-left:6px solid #248a3d}.bad{border-left:6px solid #c62828}button{font:inherit;padding:.55rem;margin:.25rem}pre{white-space:pre-wrap;overflow-wrap:anywhere}</style><h1>CT → MLSC → активный consumer</h1><p>Сервис следит за атомарным CT active pointer. Новая версия сначала копируется в private staging, проходит C2 и дополнительные CT trust pins, затем загружается из той же копии. При отказе в памяти остаётся предыдущая модель.</p><section><button data-a="status">Статус</button><button data-a="refresh">Проверить обновление</button><button data-a="predict">Предсказание</button></section><section id="status"></section><section><pre id="detail"></pre></section><script nonce="__NONCE__">const csrf='__TOKEN__',status=document.querySelector('#status'),detail=document.querySelector('#detail');async function call(action){for(const b of document.querySelectorAll('button'))b.disabled=true;let r=await fetch('/api/action',{method:'POST',headers:{'Content-Type':'application/json','X-MLSC-CSRF':csrf},body:JSON.stringify({action})});let j=await r.json();status.className=j.ok?'ok':'bad';status.textContent=j.message;detail.textContent=JSON.stringify(j,null,2);for(const b of document.querySelectorAll('button'))b.disabled=false}document.querySelectorAll('button').forEach(b=>b.onclick=()=>call(b.dataset.a));call('status');</script></html>'''

ACTIVE_FIELDS = {
    'schema_version', 'ct_run_id', 'trigger_fingerprint', 'activated_utc', 'release', 'policy',
    'request', 'public_key', 'release_id', 'release_sha256', 'verification_status',
}


def _now():
    return datetime.now(timezone.utc).isoformat()


class CTServingState:
    def __init__(self, state_root=DEFAULT_STATE, staging=None, run_root=None, *, auto_activate=True):
        self.paths = _paths(state_root)
        self.staging = Path(staging or self.paths['state'] / 'serving-staging').resolve()
        self.run_root = Path(run_root or ROOT / 'results/continuous-training/serving').resolve()
        self.csrf = secrets.token_urlsafe(24)
        self.nonce = secrets.token_urlsafe(18)
        self.lock = threading.RLock()
        self.manager = ActiveModel()
        self._request = None
        self._active_pointer_sha256 = None
        self._last_attempt_pointer_sha256 = None
        self._last_delivery = None
        self._stop = threading.Event()
        self._watcher = None
        for path in (self.staging, self.run_root):
            path.mkdir(parents=True, exist_ok=True, mode=0o700)
            if path.is_symlink() or path.stat().st_uid != os.getuid():
                raise Infrastructure('CT_SERVING_OUTPUT_OWNERSHIP')
            if stat.S_IMODE(path.stat().st_mode) != 0o700:
                os.chmod(path, 0o700)
        if auto_activate:
            result = self.refresh(force=True)
            if not result['activated']:
                raise Infrastructure('CT_SERVING_INITIAL_ACTIVATION_FAILED')

    def _load_pointer(self):
        pointer_path = self.paths['active']
        raw = pointer_path.read_bytes()
        if len(raw) > 65536:
            raise Infrastructure('CT_ACTIVE_POINTER_INVALID')
        pointer = parse_json(raw)
        if not isinstance(pointer, dict) or set(pointer) != ACTIVE_FIELDS or pointer.get('schema_version') != 1:
            raise Infrastructure('CT_ACTIVE_POINTER_INVALID')
        pointer_sha = sha(canonical(pointer))
        allowed_roots = (ROOT.resolve(), self.paths['state'])
        resolved = {}
        for key in ('release', 'policy', 'request', 'public_key'):
            candidate = Path(pointer[key]).resolve()
            if not candidate.exists() or not any(candidate.is_relative_to(root) for root in allowed_roots):
                raise Infrastructure('CT_ACTIVE_POINTER_INVALID')
            resolved[key] = candidate
        if resolved['public_key'] != self.paths['public'] or pointer.get('verification_status') != 'verified_at_activation':
            raise Infrastructure('CT_ACTIVE_POINTER_TRUST_REDIRECT')
        return pointer, pointer_sha, resolved

    def _trust_validator(self, pointer, resolved):
        trust = read_json(self.paths['trust'])
        policy = validate(read_json(resolved['policy']), 'policy')
        if digest(self.paths['public']) != trust.get('public_key_sha256'):
            raise Infrastructure('CT_SERVING_TRUST_KEY_MISMATCH')
        exact = (
            policy['model_id'] == trust.get('model_id'),
            policy['builder_ids'] == [trust.get('builder_id')],
            policy['allowed_release_ids'] == [pointer['release_id']],
            policy['approved_source_digests'] == [trust.get('source_tree_sha256')],
        )
        if not all(exact):
            raise Rejected('CT_SERVING_POLICY_NOT_PINNED')

        def validate_candidate(result, _staged, provenance, _schema):
            source = provenance['source']
            commit_policy_ok = (
                policy['status'] == 'developmental' and source['developmental'] and policy['approved_commits'] == []
            ) or (
                policy['status'] == 'clean_revision' and not source['developmental'] and policy['approved_commits'] == [provenance['code_commit']]
            )
            checks = (
                (result['release_sha256'] == pointer['release_sha256'], 'CT_POINTER_RELEASE_DIGEST'),
                (provenance['release_id'] == pointer['release_id'], 'CT_POINTER_RELEASE_ID'),
                (provenance['model_id'] == trust.get('model_id'), 'CT_TRUST_MODEL_ID'),
                (provenance['builder_id'] == trust.get('builder_id'), 'CT_TRUST_BUILDER'),
                (provenance['source']['tree_sha256'] == trust.get('source_tree_sha256'), 'CT_TRUST_SOURCE'),
                (provenance.get('log_data_config', {}).get('source_archive_sha256') == trust.get('dataset_archive_sha256'), 'CT_TRUST_DATASET'),
                (provenance.get('model_spec', {}).get('family') in trust.get('allowed_algorithms', []), 'CT_TRUST_ALGORITHM'),
                (commit_policy_ok, 'CT_TRUST_COMMIT'),
            )
            for ok, reason in checks:
                if not ok:
                    raise Rejected(reason)
        return validate_candidate

    def _record(self, event):
        event = {'at_utc': _now(), **event}
        with (self.run_root / 'delivery-events.jsonl').open('ab') as stream:
            stream.write(canonical(event))
            stream.flush()
            os.fsync(stream.fileno())

    def refresh(self, *, force=False):
        with self.lock:
            before = self.manager.status()['active']
            try:
                pointer, pointer_sha, resolved = self._load_pointer()
                if not force and pointer_sha == self._last_attempt_pointer_sha256 and self._last_delivery and self._last_delivery['outcome'] != 'infrastructure_failure':
                    return {'activated': False, 'unchanged_pointer': True, 'active': before, 'last_delivery': self._last_delivery}
                self._last_attempt_pointer_sha256 = pointer_sha
                validator = self._trust_validator(pointer, resolved)
                result = self.manager.activate(
                    resolved['release'], self.paths['public'], resolved['policy'], resolved['request'],
                    self.staging / unique_id('delivery'), candidate_validator=validator,
                )
                after = self.manager.status()['active']
                activated = result['activated']
                if activated:
                    self._request = resolved['request']
                    self._active_pointer_sha256 = pointer_sha
                delivery = {
                    'pointer_sha256': pointer_sha, 'activated': activated,
                    'outcome': result['attempt']['outcome'], 'reason': result['attempt']['reason'],
                    'active_before': before, 'active_after': after, 'active_unchanged_on_failure': not activated and before == after,
                }
            except Exception as exc:
                after = self.manager.status()['active']
                delivery = {
                    'pointer_sha256': None, 'activated': False,
                    'outcome': 'admission_rejection' if isinstance(exc, Rejected) else 'infrastructure_failure',
                    'reason': str(exc) if isinstance(exc, (Rejected, Infrastructure)) else 'CT_SERVING_'+type(exc).__name__,
                    'active_before': before, 'active_after': after, 'active_unchanged_on_failure': before == after,
                }
            self._last_delivery = delivery
            self._record(delivery)
            return delivery

    def action(self, name):
        with self.lock:
            if name == 'refresh':
                delivery = self.refresh(force=True)
                return {'ok': delivery['activated'], 'message': 'Обновление проверено и активировано' if delivery['activated'] else 'Обновление не активировано; сохранена последняя проверенная модель', 'delivery': delivery, 'status': self.status()}
            if name == 'predict':
                if self._request is None:
                    raise Infrastructure('CT_SERVING_NO_ACTIVE_REQUEST')
                return {'ok': True, 'message': 'Предсказание выполнено последней проверенной CT-моделью', 'prediction': self.manager.predict(self._request), 'status': self.status()}
            if name == 'status':
                return {'ok': self.manager.status()['active'] is not None, 'message': 'CT consumer использует проверенную модель' if self.manager.status()['active'] else 'Нет активной проверенной модели', 'status': self.status()}
            raise ValueError

    def status(self):
        return {
            'active': self.manager.status()['active'], 'last_delivery': self._last_delivery,
            'active_pointer_sha256': self._active_pointer_sha256,
            'automatic_watch': self._watcher is not None and self._watcher.is_alive(),
            'poll_interval_seconds': getattr(self, '_poll_interval', None),
            'production_ready': False,
        }

    def start_watch(self, interval=2.0):
        if not 0.1 <= interval <= 3600:
            raise Infrastructure('CT_SERVING_INVALID_POLL_INTERVAL')
        with self.lock:
            if self._watcher is not None and self._watcher.is_alive():
                return
            self._poll_interval = interval
            self._stop.clear()
            self._watcher = threading.Thread(target=self._watch_loop, name='mlsc-ct-pointer-watch', daemon=True)
            self._watcher.start()

    def _watch_loop(self):
        while not self._stop.wait(self._poll_interval):
            self.refresh()

    def stop_watch(self):
        self._stop.set()
        watcher = self._watcher
        if watcher is not None:
            watcher.join(timeout=max(1.0, self._poll_interval * 2))


class Server(ThreadingHTTPServer):
    daemon_threads = True
    def __init__(self, address, state):
        super().__init__(address, Handler)
        self.state = state


class Handler(BaseHTTPRequestHandler):
    server_version = 'MLSC-CT-Consumer/1'
    def log_message(self, fmt, *args):
        pass
    def _headers(self, code, kind='application/json; charset=utf-8', length=0):
        self.send_response(code); self.send_header('Content-Type', kind); self.send_header('Content-Length', str(length)); self.send_header('Cache-Control', 'no-store'); self.send_header('X-Content-Type-Options', 'nosniff'); self.send_header('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-%s'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'" % self.server.state.nonce); self.end_headers()
    def _send(self, code, obj):
        body = canonical(obj); self._headers(code, length=len(body)); self.wfile.write(body)
    def _authorized(self):
        allowed = {f'127.0.0.1:{self.server.server_port}', f'localhost:{self.server.server_port}'}; origin = self.headers.get('Origin')
        return self.headers.get('Host', '') in allowed and self.headers.get('X-MLSC-CSRF') == self.server.state.csrf and (origin is None or origin in {f'http://{x}' for x in allowed})
    def do_GET(self):
        if urllib.parse.urlsplit(self.path).path != '/' or self.headers.get('Host', '') not in {f'127.0.0.1:{self.server.server_port}', f'localhost:{self.server.server_port}'}:
            self._send(403, {'error': 'forbidden'}); return
        body = HTML.replace('__TOKEN__', self.server.state.csrf).replace('__NONCE__', self.server.state.nonce).encode(); self._headers(200, 'text/html; charset=utf-8', len(body)); self.wfile.write(body)
    def do_POST(self):
        if not self._authorized() or urllib.parse.urlsplit(self.path).path != '/api/action':
            self._send(403, {'error': 'forbidden'}); return
        try:
            length = int(self.headers.get('Content-Length', '-1'))
            if not 0 <= length <= 256 or self.headers.get_content_type() != 'application/json':
                raise ValueError
            data = parse_json(self.rfile.read(length))
            if set(data) != {'action'} or data['action'] not in ('status', 'refresh', 'predict'):
                raise ValueError
            self._send(200, self.server.state.action(data['action']))
        except (ValueError, TypeError, Rejected):
            self._send(400, {'error': 'invalid_request'})


def main(argv=None):
    parser = argparse.ArgumentParser(description='Verified consumer following the local CT active pointer')
    parser.add_argument('--state-root', type=Path, default=DEFAULT_STATE)
    parser.add_argument('--staging', type=Path)
    parser.add_argument('--run-root', type=Path)
    parser.add_argument('--port', type=int, default=8768)
    parser.add_argument('--poll-seconds', type=float, default=2.0)
    args = parser.parse_args(argv)
    if not 1024 <= args.port <= 65535:
        raise SystemExit('port must be 1024..65535')
    state = CTServingState(args.state_root, args.staging, args.run_root)
    state.start_watch(args.poll_seconds)
    server = Server(('127.0.0.1', args.port), state)
    print(canonical({'url': f'http://127.0.0.1:{server.server_port}/', 'binding': 'loopback-only', 'poll_seconds': args.poll_seconds, 'production_ready': False}).decode().strip(), flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        state.stop_watch(); server.server_close()


if __name__ == '__main__':
    main()
