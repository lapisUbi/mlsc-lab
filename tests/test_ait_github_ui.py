"""Hosted/local separation: HTTP security and JavaScript DOM unit checks."""
import copy
import http.client
import json
from pathlib import Path
import re
import shutil
import subprocess
import threading
import time

import pytest
import yaml

from mlsc_lab.common import Infrastructure
from mlsc_lab.manual_ait_dashboard import DashboardState, HTML, Server
from mlsc_lab.manual_ait import STAGES

SOURCE = {'code_commit': 'a' * 40, 'dirty': True, 'developmental': True, 'tree_sha256': 'b' * 64}


class Observer:
    def __init__(self, availability='auth_required'):
        self.availability = availability
        self.reads = 0

    def snapshot(self):
        self.reads += 1
        return {
            'availability': self.availability, 'error_code': 'GITHUB_AUTH_REQUIRED' if self.availability != 'available' else None,
            'stale': self.availability != 'available', 'refreshing': False,
            'runs': [], 'workflows': [], 'jobs': [], 'artifacts': [],
            'checked_at': '2026-11-08T00:00:00+00:00', 'last_success_at': None,
        }


def state(**kwargs):
    return DashboardState(history_reader=lambda: [], source_reader=lambda: copy.deepcopy(SOURCE), github=Observer(), **kwargs)


@pytest.mark.parametrize('availability', ['auth_required', 'network_error', 'available'])
def test_hosted_request_never_dispatches_or_falls_back_to_local_training(availability):
    invoked = []
    app = DashboardState(
        runner=lambda **kwargs: invoked.append(kwargs), github=Observer(availability),
        source_reader=lambda: copy.deepcopy(SOURCE), history_reader=lambda: [],
    )
    snapshot = app.snapshot()
    assert snapshot['default_mode'] == 'github_hosted' and snapshot['hosted_stages_from_api_only']
    assert snapshot['source']['dirty'] and snapshot['job'] is None
    with pytest.raises(Infrastructure, match='GITHUB_HOSTED_REQUIRES_CLEAN_RESTART'):
        app.start('run')
    assert app.snapshot()['job'] is None and invoked == []


def test_only_explicit_local_demo_action_calls_local_runner():
    invoked = []
    app = state(runner=lambda event_hook: invoked.append('explicit local demo') or {'execution_mode': 'local_demo'})
    app.snapshot()
    assert invoked == []
    app.start('local_demo')
    deadline = time.monotonic() + 3
    while app.snapshot()['job']['status'] == 'running' and time.monotonic() < deadline:
        time.sleep(0.01)
    assert app.snapshot()['job']['status'] == 'finished'
    assert invoked == ['explicit local demo']
    assert app.snapshot()['job']['result']['execution_mode'] == 'local_demo'


def test_snapshot_exposes_source_change_without_rewriting_identity():
    current = [copy.deepcopy(SOURCE)]
    app = DashboardState(source_reader=lambda: copy.deepcopy(current[0]), github=Observer(), history_reader=lambda: [])
    assert app.snapshot()['server_source_matches']
    current[0]['tree_sha256'] = 'c' * 64
    assert not app.snapshot()['server_source_matches']
    assert app.startup_source == SOURCE


def test_http_hosted_blocking_and_observation_keep_origin_csrf_and_no_store():
    invoked = []
    app = state(runner=lambda **kwargs: invoked.append(kwargs))
    server = Server(('127.0.0.1', 0), app)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    connection = http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=5)
    host = f'127.0.0.1:{server.server_port}'
    headers = {'Host': host, 'Content-Type': 'application/json', 'X-MLSC-CSRF': app.csrf}
    def request(method, path, value=None, custom=None):
        connection.request(method, path, None if value is None else json.dumps(value), headers if custom is None else custom)
        response = connection.getresponse()
        return response.status, dict(response.getheaders()), response.read()
    try:
        status, response_headers, page = request('GET', '/', custom={'Host': host})
        assert status == 200
        assert response_headers['Cache-Control'] == 'no-store'
        assert "connect-src 'self'" in response_headers['Content-Security-Policy']
        assert '<option value="github_hosted" selected>' in page.decode()
        assert '<div id="local-panel" hidden>' in page.decode()
        assert 'innerHTML' not in page.decode()
        status, _, payload = request('GET', '/api/state')
        parsed = json.loads(payload)
        assert status == 200 and parsed['github']['error_code'] == 'GITHUB_AUTH_REQUIRED'
        assert parsed['source']['dirty'] and parsed['default_mode'] == 'github_hosted'
        assert request('GET', '/api/state', custom={'Host': host})[0] == 403
        assert request('GET', '/api/state', custom={**headers, 'Origin': 'https://evil.invalid'})[0] == 403
        assert request('GET', '/api/state', custom={**headers, 'Host': 'evil.invalid'})[0] == 403
        status, _, payload = request('POST', '/api/start', {'action': 'run'})
        assert status == 409 and json.loads(payload)['error'] == 'GITHUB_HOSTED_REQUIRES_CLEAN_RESTART'
        assert request('POST', '/api/start', {'action': 'run'})[0] == 409
        assert request('POST', '/api/start', {'action': 'run', 'fallback': 'local_demo'})[0] == 400
        assert request('POST', '/api/start', {'action': 'dispatch'})[0] == 400
        assert request('POST', '/api/start', {'action': 'local_demo'}, custom={'Host': host, 'Content-Type': 'application/json'})[0] == 403
        assert app.snapshot()['job'] is None and invoked == []
    finally:
        connection.close()
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_hosted_workflow_keeps_training_dependent_on_same_run_gate_and_sha():
    root = Path(__file__).resolve().parents[1]
    workflow = yaml.load((root / '.github/workflows/ait-release.yml').read_text(), Loader=yaml.BaseLoader)
    assert set(workflow['on']) == {'workflow_dispatch'}
    jobs = workflow['jobs']
    assert jobs['train-sign-admit-publish']['needs'] == 'code-and-mlsc-gate'
    assert workflow['permissions'] == {'contents': 'read'}
    for item in jobs.values():
        assert 'continue-on-error' not in item and 'if' not in item
        for step in item['steps']:
            assert 'continue-on-error' not in step and 'if' not in step
            if 'uses' in step:
                assert len(step['uses'].rsplit('@', 1)[1]) == 40
    train = jobs['train-sign-admit-publish']['steps']
    assert any('--expected-commit "${{ github.sha }}"' in step.get('run', '') for step in train)
    assert any('scripts/test' == step.get('run') for step in jobs['code-and-mlsc-gate']['steps'])


@pytest.mark.skipif(shutil.which('node') is None, reason='Node unavailable for DOM unit test; not a real-browser test')
def test_javascript_modes_errors_real_steps_cancel_repeat_and_clear():
    script = re.search(r'<script nonce="__NONCE__">([\s\S]*?)</script>', HTML).group(1)
    script = script.replace('__TOKEN__', 'unit-test-csrf').replace('__STAGES__', json.dumps(STAGES))
    script = script.replace('clearButton.onclick=clear;controls(null);refresh();', 'clearButton.onclick=clear;controls(null);')
    snapshot = state().snapshot()
    harness = r"""
const assert = require('node:assert/strict');
const vm = require('node:vm');
class Element {
  constructor(tag='div') { this.tag=tag; this.children=[]; this._text=''; this.disabled=false; this.hidden=false; this.value=''; }
  appendChild(child) { this.children.push(child); return child; }
  replaceChildren(...children) { this.children=children; this._text=''; }
  set textContent(value) { this._text=String(value); this.children=[]; }
  get textContent() { return this._text+this.children.map(c=>c.textContent).join(''); }
}
const elements = new Map();
const document = {
  getElementById(id) { if(!elements.has(id))elements.set(id,new Element()); return elements.get(id); },
  createElement(tag) { return new Element(tag); }
};
document.getElementById('mode').value='github_hosted';
let posts=[];
const context=vm.createContext({
  document, URL, Date, Number, Object, JSON, Boolean, String, Error, console,
  setTimeout:()=>0, confirm:()=>false,
  fetch:async(path,options)=>{posts.push({path,options});return {ok:true,json:async()=>({id:'accepted-local-job',cleared:true})}}
});
vm.runInContext(SCRIPT, context);
context.data=DATA;
vm.runInContext('draw(data)',context);
assert.equal(elements.get('local-panel').hidden,true);
assert.equal(elements.get('run').disabled,true);
assert.equal(elements.get('predict').disabled,true);
assert.equal(elements.get('security').disabled,true);
assert.match(elements.get('github-status').textContent,/не авторизован/);
assert.match(elements.get('github-blocker').textContent,/не представлены этим SHA/);
assert.equal(posts.length,0);
(async()=>{
 await vm.runInContext("start('local_demo')",context);
 assert.equal(posts.length,0,'hosted mode must not start local demo even by JS call');
 elements.get('mode').value='local_demo'; elements.get('mode').onchange();
 assert.equal(elements.get('local-panel').hidden,false);
 assert.equal(elements.get('run').disabled,false);
 await vm.runInContext("start('local_demo')",context);
 assert.equal(posts.length,0,'cancel does not send request');
 context.confirm=()=>true;
 await vm.runInContext("start('local_demo')",context);
 assert.equal(posts.length,1);
 assert.deepEqual(JSON.parse(posts[0].options.body),{action:'local_demo'});
 assert.equal(elements.get('mode').disabled,true);
 assert.equal(elements.get('run').disabled,true);
 assert.equal(elements.get('clear').disabled,true);
 context.data={...DATA,job:{id:'accepted-local-job',action:'local_demo',status:'finished',events:[],result:null,error:null}};
 vm.runInContext('draw(data)',context);
 assert.equal(elements.get('clear').disabled,false);
 await vm.runInContext('clear()',context);
 assert.equal(posts.length,2);
 assert.equal(posts[1].path,'/api/clear');
 assert.equal(elements.get('clear').disabled,true);
 await vm.runInContext('clear()',context);
 assert.equal(posts.length,2,'repeated clear without job sends no request');
 elements.get('mode').value='github_hosted';elements.get('mode').onchange();
 context.data={...DATA,github:{
   availability:'available',stale:false,refreshing:false,workflows:[],artifacts:[],
   selected_run_id:123,runs:[{id:123,run_attempt:2,name:'<img src=x onerror=attack()>',path:'.github/workflows/ait-release.yml',head_sha:'c'.repeat(40),status:'completed',conclusion:'failure',html_url:'https://evil.invalid'}],
   jobs:[{id:456,name:'train-sign-admit-publish',status:'completed',conclusion:'skipped',steps:[{number:1,name:'Download and verify AIT, train, quality-gate, sign and C2-admit exact package',status:'completed',conclusion:'skipped'}]}]
 }};
 vm.runInContext('draw(data)',context);
 assert.equal(elements.get('mode').value,'github_hosted','error must not switch to local mode');
 assert.equal(elements.get('run').disabled,true);
 assert.match(elements.get('github-runs').textContent,/другая ревизия/);
 assert.match(elements.get('github-runs').textContent,/<img src=x/);
 assert.match(elements.get('github-jobs').textContent,/train-sign-admit-publish/);
 assert.match(elements.get('github-jobs').textContent,/skipped/);
 assert.doesNotMatch(elements.get('github-jobs').textContent,/train_logistic_regression/);
 const anchors=[];function walk(e){if(e.tag==='a')anchors.push(e);for(const c of e.children)walk(c)};for(const e of elements.values())walk(e);
 assert.equal(anchors.length,0,'untrusted link must not become anchor');
 context.data={...DATA,source:{...DATA.source,dirty:false,developmental:false},hosted:{status:'idle',dispatch_enabled:true,stages:[]},job:null};
 vm.runInContext('draw(data)',context);
 assert.equal(elements.get('run').disabled,false);
 context.confirm=()=>false;let before=posts.length;
 await vm.runInContext("start('run')",context);assert.equal(posts.length,before,'cancel hosted dispatch');
 context.confirm=()=>true;
 await vm.runInContext("start('run')",context);assert.equal(posts.length,before+1);
 assert.deepEqual(JSON.parse(posts.at(-1).options.body),{action:'run'});
 assert.equal(elements.get('run').disabled,true);
 await vm.runInContext("start('run')",context);assert.equal(posts.length,before+1,'repeat cannot dispatch');
 context.data={...context.data,hosted:{status:'success',dispatch_enabled:true,request_id:'c'.repeat(32),run_id:12,run_attempt:1,sha:'a'.repeat(40),stale:false,artifact:{name:'exact-run-artifact'},stages:[{key:'ci',label:'CI gate',status:'success',steps:[]}]}};
 vm.runInContext('draw(data)',context);
 assert.match(elements.get('hosted-run').textContent,/Run 12/);
 assert.match(elements.get('hosted-flow').textContent,/1. CI gate.*success/);
 assert.match(elements.get('hosted-result').textContent,/exact-run-artifact/);
 context.data.hosted.stale=true;context.data.hosted.error_code='GITHUB_NETWORK_ERROR';
 vm.runInContext('draw(data)',context);
 assert.match(elements.get('hosted-run').textContent,/СТАТУС НЕ ПОДТВЕРЖДЁН/);
 assert.equal(elements.get('hosted-flow').children[0].className,'stage waiting');
 assert.doesNotMatch(elements.get('hosted-result').textContent,/pipeline завершён/);
 console.log('DOM unit QA passed: hosted default, no fallback, real steps, explicit local, cancel, busy state, clear');
})().catch(error=>{console.error(error);process.exitCode=1});
"""
    harness = harness.replace('DATA', json.dumps(snapshot)).replace('SCRIPT', json.dumps(script))
    process = subprocess.run(['node', '-'], input=harness, capture_output=True, text=True, timeout=10)
    assert process.returncode == 0, process.stdout + process.stderr
    assert 'DOM unit QA passed' in process.stdout
