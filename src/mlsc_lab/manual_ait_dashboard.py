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

from .common import ROOT, Infrastructure, Rejected, canonical, source_state
from .github_actions import GitHubActions
from .hosted_ait import HostedAIT, TERMINAL
from .manual_ait import STAGES, check_latest_security, history, predict_latest, run


class DashboardState:
    def __init__(self, runner=None, predictor=None, history_reader=None, security_checker=None, github=None, source_reader=None, hosted=None):
        self.runner = runner or run
        self.predictor = predictor or predict_latest
        self.history_reader = history_reader or history
        self.security_checker = security_checker or check_latest_security
        self.github = github if github is not None else GitHubActions()
        self.source_reader = source_reader or source_state
        self.startup_source = copy.deepcopy(self.source_reader())
        self.hosted = hosted if hosted is not None else HostedAIT(source_reader=self.source_reader, state_path=ROOT / '.local/hosted-ait/request.json')
        self.csrf = secrets.token_urlsafe(24)
        self.nonce = secrets.token_urlsafe(18)
        self.lock = threading.RLock()
        self.job = None

    def start(self, action):
        if action == 'run':
            with self.lock:
                if self.job and self.job['status'] == 'running':
                    raise RuntimeError('MANUAL_AIT_JOB_RUNNING')
                return self.hosted.start()
        if action not in ('local_demo', 'predict', 'security'):
            raise ValueError('INVALID_MANUAL_AIT_ACTION')
        with self.lock:
            if self.hosted.snapshot()['status'] not in TERMINAL | {'idle'}:
                raise Infrastructure('GITHUB_HOSTED_REQUEST_PENDING')
            if self.job and self.job['status'] == 'running':
                raise RuntimeError('MANUAL_AIT_JOB_RUNNING')
            job_id = secrets.token_urlsafe(18)
            self.job = {'id': job_id, 'action': action, 'status': 'running', 'started_utc': datetime.now(timezone.utc).isoformat(), 'events': [], 'result': None, 'error': None}
        threading.Thread(target=self._worker, args=(job_id, action), daemon=True, name='mlsc-manual-ait-ui').start()
        return job_id

    def clear(self, job_id):
        # Only volatile display state. Never touch files, history or keys.
        with self.lock:
            if self.job and self.job['status'] == 'running':
                raise RuntimeError('job_running')
            if self.job and self.job['id'] != job_id:
                raise RuntimeError('stale_job')
            self.job = None

    def _worker(self, job_id, action):
        def event_hook(event):
            with self.lock:
                if self.job and self.job['id'] == job_id:
                    self.job['events'].append(copy.deepcopy(event))
        try:
            if action == 'local_demo':
                result = self.runner(event_hook=event_hook)
            elif action == 'predict':
                result = self.predictor()
            else:
                result = self.security_checker()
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
        source = self.source_reader()
        return {
            'source': source, 'server_source_matches': source == self.startup_source,
            'stages': list(STAGES), 'hosted_stages_from_api_only': True,
            'job': job, 'hosted': self.hosted.snapshot(), 'github': self.github.snapshot(), 'history': self.history_reader(),
            'default_mode': 'github_hosted', 'scheduled': False, 'production_ready': False,
        }


HTML = r'''<!doctype html><html lang="ru"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Ручной AIT workflow</title>
<style>
[hidden]{display:none!important}select{font:inherit;padding:.6rem;max-width:100%}a{color:#12528a}.remote{border-left:7px solid #2368a0}.remote-list{overflow:auto}.badge{font-weight:600}body{font:15px system-ui;max-width:1200px;margin:1.5rem auto;padding:0 1rem;background:#f4f6f8;color:#18202a}section,.card{background:#fff;border:1px solid #ccd3dc;border-radius:8px;padding:1rem;margin:1rem 0}button{font:inherit;padding:.6rem;margin:.25rem .4rem .25rem 0;cursor:pointer}button:disabled{cursor:default}.stage{border-left:5px solid #aab4c0;padding:.45rem;margin:.3rem 0}.started{border-color:#b27b00}.succeeded{border-color:#248a3d}.rejected,.error{border-color:#c62828}.waiting{color:#596575}table{border-collapse:collapse;width:100%;font-size:.9rem}th,td{border:1px solid #ccd3dc;padding:.4rem;text-align:left;vertical-align:top}.note{border-left:7px solid #b27b00}pre,.digest{white-space:pre-wrap;overflow-wrap:anywhere}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:.8rem}.grid .card{margin:0}.card h3{margin-top:0}.cell{padding:.6rem 0;border-top:1px solid #ccd3dc}.cell p{margin:.35rem 0}.ok{color:#17682b}.denied{color:#a81c1c}.research{color:#875e00}.small{font-size:.85rem}#message{display:block;min-height:1.5em}details{margin:1rem 0}
</style>
<h1>AIT + CI · единый pipeline</h1>
<section class="note"><p><strong>Один запуск: CI gate → Dataset → Training → Quality gate → Sign → MLSC C2 → Result.</strong> Все стадии выполняются последовательно в одном GitHub Actions run на одном SHA. Следующая стадия не запускается, если предыдущая завершилась ошибкой.</p><p>Подпись использует временный учебный ключ runner. Активные ключи не передаются. Hosted C2 не заменяет доверенный ключ и policy потребителя и не активирует локальную модель.</p></section>
<section class="remote" aria-label="Единый AIT pipeline"><h2>Текущий единый запуск</h2><p id="hosted-run" class="digest" role="status"></p><div id="hosted-flow"></div><p id="hosted-result"></p><div id="hosted-recovery" hidden><label>Если run не найден: ID из GitHub <input id="bind-run-id" type="number" min="1"></label><button id="bind-run">Найти этот run без повторного запуска</button><p class="small">Проверяются request ID, SHA, ветка и attempt. Чужой запуск не будет принят.</p></div></section>
<details><summary>История GitHub и исходные jobs/steps</summary>
<section class="remote" aria-label="GitHub Actions"><h2>1. GitHub CI и hosted pipeline</h2><p id="github-status" role="status">GitHub ещё не проверен.</p><p id="source-context" class="digest"></p><p id="github-blocker" class="denied"></p><div id="github-workflows"></div><div class="remote-list"><table><thead><tr><th>Workflow / run</th><th>Ревизия</th><th>Статус / conclusion</th><th>Фактическое время</th></tr></thead><tbody id="github-runs"></tbody></table></div><div id="github-jobs"></div><div id="github-artifacts"></div><p class="small">Чтение обновляется не чаще раза в 20 секунд. Метрики модели и результат локального C2 нельзя выводить из одного зелёного CI: содержимое artifacts здесь не скачивается, модели не загружаются.</p></section>
</details>
<section aria-label="Режим и действия"><label for="mode"><strong>Режим: </strong></label><select id="mode"><option value="github_hosted" selected>GitHub Actions · основной CI-first pipeline</option><option value="local_demo">Локальная демонстрация · без GitHub CI</option></select><p id="mode-note"></p><button id="run" disabled>Запустить единый AIT + CI</button><button id="predict" disabled>Один прогноз локальной модели</button><button id="security" disabled>Локально: сравнить C0/C1/C2 без загрузки</button><button id="clear" disabled>Очистить текущий локальный экран</button><p class="small">Очистка убирает только текущий локальный результат и стадии из UI. История, модели, датасет, evidence и ключи сохраняются. Во время прогона очистка недоступна.</p><span id="message" role="status" aria-live="polite"></span></section>
<div id="local-panel" hidden>
<section class="note"><h2>Локальная демонстрация · отдельный исследовательский путь</h2><p>Здесь нет GitHub CI и нет hosted training. Запуск только после явного выбора этого режима и подтверждения. Это не продолжение и не замена отказавшего GitHub pipeline.</p><p>LogisticRegression и MLPClassifier обучаются с нуля на фиксированной выборке AIT. Quality metrics оценивают классификатор; подпись и policy проверяет отдельный MLSC C2 до обычного прогноза.</p></section>
<section><h2>C: что проверяется</h2><div class="grid"><article class="card"><h3>C0 · только формат</h3><p>Staging, структура пакета, допустимые типы и входные данные. Подпись и policy не проверяются.</p><strong class="research">Исследовательский режим. Здесь без загрузки.</strong></article><article class="card"><h3>C1 · подпись и целостность</h3><p>Проверки C0 + подпись закреплённым ключом. Dataset, release и source policy не проверяются.</p><strong class="research">Исследовательский режим. Здесь без загрузки.</strong></article><article class="card"><h3>C2 · подпись + policy</h3><p>Проверки C1 + доверенная consumer policy. Только этот режим разрешает обычный прогноз.</p><strong>Основной режим допуска.</strong></article></div></section>
<section><h2>E: проверка именно AIT-пакета</h2><p id="security-context">Сравнение ещё не выполнялось. Нажмите «Сравнить C0/C1/C2 без загрузки» для последнего ручного AIT release.</p><p class="small">Матрица выполняет реальные проверки verify-only. «Допущен проверкой» в C0/C1 не означает безопасную модель: отсутствующие проверки перечислены выше. Ни одна ячейка матрицы не загружает модель.</p><div id="security-cards" class="grid"></div><div id="activation"></div></section>
<section><h2>Текущий локальный запуск</h2><div id="stages"></div><details><summary>Фактический JSON результата</summary><pre id="result"></pre></details></section>
<section><h2>Локальная история</h2><p>Для старого workflow timestamps отсутствуют и честно показаны как «нет данных».</p><div style="overflow:auto"><table><thead><tr><th>Run / режим</th><th>Статус</th><th>Алгоритм</th><th>Accuracy</th><th>Precision attack</th><th>Recall attack</th><th>F1 attack</th><th>Split</th><th>MLSC / release</th><th>Время</th></tr></thead><tbody id="history"></tbody></table></div></section>
</div>
<script nonce="__NONCE__">
const csrf='__TOKEN__',plan=__STAGES__,stageBox=document.getElementById('stages'),resultBox=document.getElementById('result'),runButton=document.getElementById('run'),predictButton=document.getElementById('predict'),securityButton=document.getElementById('security'),clearButton=document.getElementById('clear'),messageBox=document.getElementById('message'),historyBody=document.getElementById('history');
const modeSelect=document.getElementById('mode'),localPanel=document.getElementById('local-panel'),modeNote=document.getElementById('mode-note');
const githubStatus=document.getElementById('github-status'),sourceContext=document.getElementById('source-context'),githubBlocker=document.getElementById('github-blocker'),githubWorkflows=document.getElementById('github-workflows'),githubRuns=document.getElementById('github-runs'),githubJobs=document.getElementById('github-jobs'),githubArtifacts=document.getElementById('github-artifacts');
const securityBox=document.getElementById('security-cards'),contextBox=document.getElementById('security-context'),activationBox=document.getElementById('activation');
const scenarios={E1:['Исходный подписанный AIT package','Тот же MLP release, который используется для обычного прогноза.'],E2:['Подмена модели после подписи','В копии пакета MLP заменён на LogisticRegression; подпись не обновлена.'],E7:['Подписанный неверный dataset','В копии provenance изменён dataset digest; подпись корректна, но policy не совпадает.']};
const reasons={VERIFIED:'Выбранные проверки пройдены; загрузка не выполнялась.',ALLOWED:'Проверки пройдены; выполнена загрузка.',SIGNATURE_OR_INTEGRITY_INVALID:'Подпись или целостность пакета не совпадает.',POLICY_DATASET:'Dataset пакета не разрешён consumer policy.',AIT_CONTROL_ARTIFACT_MISSING:'Артефакт этого AIT-сценария отсутствует. Выполните полный ручной workflow.'};
let lastState=null,pending=false,revision=0;
const f=v=>typeof v==='number'?v.toFixed(6):'—',clock=v=>v||'нет данных';
function node(tag,text,parent,cls){const el=document.createElement(tag);el.textContent=text;if(cls)el.className=cls;if(parent)parent.appendChild(el);return el}
function cell(r,v){node('td',v,r)}
function controls(j){
 const h=lastState&&lastState.hosted||{},source=lastState&&lastState.source||{},local=modeSelect.value==='local_demo';
 const remoteBusy=Boolean(h.request_id)&&!['success','failure','cancelled','blocked'].includes(h.status),busy=pending||Boolean(j&&j.status==='running')||remoteBusy;
 modeSelect.disabled=busy;runButton.disabled=busy||(!local&&(source.dirty!==false||source.developmental!==false||lastState&&lastState.server_source_matches===false||h.dispatch_enabled!==true));
 predictButton.disabled=securityButton.disabled=busy||!local;predictButton.hidden=securityButton.hidden=clearButton.hidden=!local;clearButton.disabled=busy||!j;
 runButton.textContent=local?'Запустить локальную демонстрацию без CI':'Запустить единый AIT + CI';localPanel.hidden=!local;
 modeNote.textContent=local?'Отдельный исследовательский режим без GitHub CI. Не продолжение hosted pipeline.':'Один явный запуск в GitHub Actions. Нет push, автоматического повтора dispatch или локального fallback.';
}
function drawHosted(x){
 const h=x.hosted||{};document.getElementById('hosted-recovery').hidden=!h.request_id||Boolean(h.run_id);document.getElementById('bind-run').disabled=pending||h.refreshing;const box=document.getElementById('hosted-flow'),info=document.getElementById('hosted-run'),result=document.getElementById('hosted-result');
 box.replaceChildren();info.replaceChildren();
 if(!h.request_id){info.textContent='Запуск ещё не запрошен. Кнопка ниже запускает CI и AIT как одну последовательность.'}
 else{remoteLink(info,'Run '+(h.run_id||'ожидает ID')+' · attempt '+(h.run_attempt||'—'),h.html_url);node('span',' · SHA '+h.sha+' · request '+h.request_id+' · '+h.status+(h.stale?' · СТАТУС НЕ ПОДТВЕРЖДЁН':'')+(h.error_code?' · '+h.error_code:''),info)}
 const names=[['ci','CI gate'],['dataset','Dataset'],['training','Training'],['quality','Quality gate'],['sign','Sign package'],['c2','MLSC C2 admission'],['result','Result']];
 for(const [i,[key,label]] of names.entries()){const stage=(h.stages||[]).find(v=>v.key===key),status=stage?stage.status:'not_started',d=node('div',(i+1)+'. '+label+' · '+status,box,'stage '+(h.stale?'waiting':status==='success'?'succeeded':status==='in_progress'?'started':['failure','cancelled','invalid_evidence'].includes(status)?'error':'waiting'));if(stage){node('p',remoteTime(stage),d,'small');for(const step of stage.steps||[])node('p',step.name+' · '+step.status+' / '+(step.conclusion||'—'),d,'small')}}
 result.textContent=h.status==='success'&&!h.stale?'Единый hosted pipeline завершён; C2 прошёл, artifact: '+(h.artifact&&h.artifact.name||'нет данных')+'. Это учебная проверка publisher, не локальный допуск или deployment.':h.error_code==='GITHUB_DISPATCH_UNCERTAIN'||h.error_code==='GITHUB_RUN_NOT_VISIBLE'?'Результат отправки ещё не подтверждён. Повторный dispatch заблокирован: продолжается поиск этого request ID.':h.status==='failure'||h.status==='cancelled'?'Pipeline остановлен. Последующие стадии не считаются пройденными.':'Финальный результат появится только после успешных стадий и подтверждения artifact этого run/attempt.';
}

function remoteLink(parent,text,url){if(typeof url!=='string')return node('span',text,parent);try{const u=new URL(url);if(u.origin!=='https://github.com'||!u.pathname.startsWith('/lapisUbi/mlsc-lab/actions/')||u.search||u.hash)return node('span',text,parent);const a=node('a',text,parent);a.href=u.href;a.target='_blank';a.rel='noopener noreferrer';return a}catch(e){return node('span',text,parent)}}
const githubErrors={auth_required:'GitHub не авторизован в процессе UI.',not_found_or_no_access:'Репозиторий/Actions недоступен: нет доступа либо ресурс не найден.',access_denied:'GitHub отказал в доступе.',rate_limited:'Достигнут лимит GitHub API.',network_error:'Не удалось связаться с GitHub.',timeout:'GitHub не ответил вовремя.',gh_unavailable:'GitHub CLI gh не найден.',process_error:'Не удалось выполнить GitHub CLI.',malformed_response:'Некорректный ответ GitHub.',response_too_large:'Ответ GitHub превысил безопасный размер.',reader_error:'Ошибка чтения GitHub.',not_checked:'GitHub ещё не проверен.'};
function remoteTime(item){const start=item.started_at,end=item.completed_at,a=Date.parse(start),b=Date.parse(end);let duration='';if(Number.isFinite(a)&&Number.isFinite(b)&&b>=a)duration=' · '+((b-a)/1000).toFixed(1)+' s';else if(item.status==='in_progress'&&Number.isFinite(a))duration=' · прошло '+Math.max(0,(Date.now()-a)/1000).toFixed(1)+' s';return clock(start)+' → '+clock(end)+duration}
function drawGitHub(x){
 const g=x.github||{},source=x.source||{},available=g.availability==='available',stale=g.stale===true;
 githubStatus.className=available&&!stale?'ok':'denied';
 githubStatus.textContent=(available?'Ответ GitHub получен.':(githubErrors[g.availability]||'GitHub недоступен.'))+(stale?' Данные устарели или ещё не получены.':'')+(g.refreshing?' Идёт чтение.':'')+' Проверено: '+clock(g.checked_at)+'; последний успешный ответ: '+clock(g.last_success_at)+(g.error_code?' ['+g.error_code+']':'');
 sourceContext.textContent='Локальный SHA: '+(source.code_commit||'нет данных')+' · '+(source.dirty?'есть незакоммиченные изменения':'чистая рабочая копия')+(x.server_source_matches===false?' · код изменился после старта UI; нужен перезапуск':'');
 const blockers=[];if(!available||stale)blockers.push('История GitHub сейчас не подтверждена; устаревшие данные не означают успех текущего pipeline.');if(source.dirty)blockers.push('Локальные изменения не представлены этим SHA: зелёный remote run не проверяет текущую рабочую копию.');if(x.server_source_matches===false)blockers.push('После обновления кода перезапустите UI.');blockers.push('UI отправляет один явный dispatch; push и fallback на локальное обучение отсутствуют.');githubBlocker.textContent=blockers.join(' ');
 githubWorkflows.replaceChildren();for(const w of g.workflows||[]){const p=node('p','',githubWorkflows);remoteLink(p,w.name+' · '+w.state,w.html_url);node('span',' · '+w.path,p)}if(available&&!((g.workflows||[]).some(w=>w.path==='.github/workflows/ait-release.yml')))node('p','Ручной ait-release workflow отсутствует в прочитанном списке GitHub. Локальный YAML ещё не доказывает его публикацию.',githubWorkflows,'denied');
 githubRuns.replaceChildren();for(const run of g.runs||[]){const row=node('tr','',githubRuns),title=node('td','',row);remoteLink(title,(run.name||run.path)+' · #'+run.id+' · attempt '+run.run_attempt,run.html_url);cell(row,(run.head_sha||'нет SHA')+' · '+(run.head_sha===source.code_commit?(source.dirty?'HEAD совпал, но рабочая копия изменена':'совпадает с локальным SHA'):'другая ревизия'));cell(row,(run.status||'нет данных')+' / '+(run.conclusion||'ещё нет conclusion'));cell(row,'начало: '+clock(run.run_started_at||run.created_at)+'; обновлено: '+clock(run.updated_at))}if(!(g.runs||[]).length){const row=node('tr','',githubRuns),td=node('td',available?'В прочитанном списке нет запусков CI/AIT.':'Запуски GitHub не прочитаны.',row);td.colSpan=4}if(g.runs_truncated){const row=node('tr','',githubRuns),td=node('td','Показана ограниченная последняя страница, не вся история.',row);td.colSpan=4}
 githubJobs.replaceChildren();const selected=(g.runs||[]).find(r=>r.id===g.selected_run_id);if(selected){node('h3','Реальные jobs/steps: '+selected.name+' · run '+selected.id+' · attempt '+selected.run_attempt,githubJobs);node('p','SHA '+selected.head_sha+(selected.path==='.github/workflows/ait-release.yml'?' · hosted AIT pipeline':' · CI проверки, не обучение AIT'),githubJobs,'digest');for(const job of g.jobs||[]){const card=node('article','',githubJobs,'card');remoteLink(card,job.name+' · '+job.status+' / '+(job.conclusion||'нет conclusion'),job.html_url);node('p',remoteTime(job),card);for(const step of job.steps||[])node('p',step.number+'. '+step.name+' · '+step.status+' / '+(step.conclusion||'нет conclusion')+' · '+remoteTime(step),card,'small')}if(g.jobs_truncated)node('p','Список jobs неполный; нельзя считать его полным доказательством CI.',githubJobs,'denied')}
 githubArtifacts.replaceChildren();if(selected)node('h3','Artifacts этого run: только metadata',githubArtifacts);for(const a of g.artifacts||[])node('p',(a.name||'без имени')+' · '+(a.size_in_bytes===null?'нет размера':a.size_in_bytes+' bytes')+' · '+(a.expired===true?'истёк':a.expired===false?'не истёк':'срок неизвестен')+' · expires '+clock(a.expires_at),githubArtifacts);if(selected&&!(g.artifacts||[]).length)node('p','В ответе нет artifacts. Это не результат допуска или прогноз модели.',githubArtifacts);if(g.artifacts_truncated)node('p','Список artifacts неполный.',githubArtifacts);
}
function drawSecurity(j){
 const result=j&&j.result,events=j?j.events:[],controlEvent=events.filter(e=>e.stage==='negative_security_controls'&&e.matrix).pop();
 const matrix=result&&(result.scope==='manual_ait_package'?result:result.security_controls&&result.security_controls.matrix)||controlEvent&&controlEvent.matrix;
 securityBox.replaceChildren();
 contextBox.textContent=matrix?`AIT run: ${matrix.run_id||result&&result.run_id||'текущий запуск'} | Проверено: ${clock(matrix.checked_utc)}${matrix.evidence_path?' | Evidence: '+matrix.evidence_path:''}`:'Сравнение ещё не выполнялось. Нажмите «Сравнить C0/C1/C2 без загрузки» для последнего ручного AIT release.';
 for(const [id,[title,description]] of Object.entries(scenarios)){
  const card=node('article','',securityBox,'card');node('h3',id+' · '+title,card);node('p',description,card);
  for(const mode of ['C0','C1','C2']){
   const row=matrix&&matrix.rows.find(r=>r.scenario===id&&r.mode===mode),r=row&&row.result,c=node('div','',card,'cell');
   if(!r){node('strong',mode+' · не проверено',c);node('p',row?(reasons[row.unavailable_reason]||row.unavailable_reason):'Нет результата для этой комбинации.',c);continue}
   const status=r.outcome==='success'?'допущен проверкой':r.outcome==='admission_rejection'?'отказ':'ошибка проверки';
   node('strong',mode+' · '+status,c,r.outcome==='success'?(mode==='C2'?'ok':'research'):r.outcome==='admission_rejection'?'denied':'research');
   node('p',(reasons[r.reason]||'Подробная причина указана ниже.')+' ['+r.reason+']',c);
   node('p','Загрузчик: '+(r.loader_called===true?'вызывался':r.loader_called===false?'не вызывался':'нет данных')+(r.operation==='verify'?' · verify-only':''),c);
   node('p','SHA-256: '+(r.release_sha256||'нет данных'),c,'digest small');
   node('p','Время: '+(r.timings&&Number.isFinite(r.timings.total)?r.timings.total.toFixed(3)+' s':'нет данных'),c,'small');
  }
 }
 activationBox.replaceChildren();
 const admission=result&&result.activation&&result.activation.attempt||events.filter(e=>e.stage==='mlsc_c2_admission'&&e.outcome).pop();
 if(admission){const a=node('div','',activationBox,'card');node('h3','Обычный путь · C2 перед прогнозом',a);node('p',`Результат: ${admission.outcome}; причина: ${admission.reason}`,a);node('p','Загрузчик: '+(admission.loader_called===true?'вызывался после успешного C2':admission.loader_called===false?'не вызывался':'нет данных'),a);node('p','SHA-256: '+(admission.release_sha256||'нет данных'),a,'digest small')}
}
function draw(x){
 lastState=x;drawHosted(x);drawGitHub(x);const j=x.job,events=j?j.events:[];stageBox.replaceChildren();
 if(j&&j.action!=='local_demo')node('p',j.action==='security'?'Сравнение E1/E2/E7 × C0/C1/C2: '+j.status+' · без обучения, подписи и загрузки.':'Один прогноз с повторной C2-проверкой: '+j.status,stageBox);
 else for(const name of plan){const all=events.filter(e=>e.stage===name),e=all[all.length-1],d=node('div','',stageBox,'stage '+(e?e.state:'waiting'));let duration='';if(e){let seconds=e.duration_seconds;if(e.state==='started')seconds=(Date.now()-Date.parse(e.started_utc))/1000;if(Number.isFinite(seconds))duration=` — ${seconds.toFixed(3)} s`}d.textContent=`${name}: ${e?e.state:'не выполнялась'}${duration}${e&&e.reason?' — '+e.reason:''} | начало: ${clock(e&&e.started_utc)} | окончание: ${clock(e&&e.finished_utc)}`}
 resultBox.textContent=j?JSON.stringify({action:j.action,status:j.status,error:j.error,result:j.result},null,2):'Запусков на текущем экране нет.';
 controls(j);drawSecurity(j);historyBody.replaceChildren();
 for(const item of x.history.slice().reverse()){const models=item.models||{};let names=Object.keys(models);if(!names.length)names=['нет данных'];for(const name of names){const m=models[name]||{},q=m.quality_holdout||{},s=m.split_diagnostics||{},r=document.createElement('tr');cell(r,(item.run_id||'—')+' · '+(item.execution_mode==='local_demo'?'local demo, без CI':'исторический локальный run, CI не подтверждён'));cell(r,item.status||'—');cell(r,name);cell(r,f(q.accuracy));cell(r,f(q.precision_attack));cell(r,f(q.recall_attack));cell(r,f(q.f1_attack));cell(r,s.train_rows!==undefined?`${s.method}; ${s.train_rows}/${s.test_rows}; overlap ${s.group_overlap_count}`:'нет данных');cell(r,item.release?`${item.release.release_id||'—'} / ${String(item.release.release_sha256||'').slice(0,12)}…`:'нет данных');const timeline=item.timeline;if(Array.isArray(timeline)&&timeline.length){const finals=timeline.filter(e=>e.finished_utc),starts=timeline.filter(e=>e.state==='started'),seconds=finals.reduce((a,e)=>a+(Number(e.duration_seconds)||0),0);cell(r,`${clock(starts[0]&&starts[0].started_utc)} → ${clock(finals.length&&finals[finals.length-1].finished_utc)}; ${seconds.toFixed(3)} s (сумма стадий)`)}else cell(r,'нет данных');historyBody.appendChild(r)}}
}
async function refresh(){const version=revision;try{const r=await fetch('/api/state',{headers:{'X-MLSC-CSRF':csrf}});if(!r.ok)throw Error();const x=await r.json();if(version===revision)draw(x)}catch(e){messageBox.textContent='Ошибка чтения UI: данные на экране могут быть устаревшими'}setTimeout(refresh,500)}
async function send(path,value){const r=await fetch(path,{method:'POST',headers:{'Content-Type':'application/json','X-MLSC-CSRF':csrf},body:JSON.stringify(value)});const x=await r.json();if(!r.ok)throw Error(x.error||r.status);return x}
async function start(action){
 if(pending)return;const local=modeSelect.value==='local_demo';
 if((local&&action==='run')||(!local&&action!=='run'))return;
 const h=lastState&&lastState.hosted||{};if(h.request_id&&!['success','failure','cancelled','blocked'].includes(h.status))return;
 if(action==='run'&&!confirm('Запустить ОДИН hosted GitHub Actions run для SHA '+(lastState&&lastState.source&&lastState.source.code_commit||'неизвестен')+'? CI → Dataset → Training → Quality → Sign → C2 → Result. Активные ключи не передаются; deployment нет.'))return;
 if(action==='local_demo'&&!confirm('Это отдельное локальное демо БЕЗ GitHub CI. Обучить, подписать, проверить C2 и сделать прогноз?'))return;
 pending=true;controls(lastState&&lastState.job);
 try{const x=await send('/api/start',{action});revision++;if(lastState){if(action==='run')draw({...lastState,hosted:{request_id:x.id,status:'submitting',sha:lastState.source.code_commit,stale:true,stages:[],dispatch_enabled:true}});else draw({...lastState,job:{id:x.id,action,status:'running',events:[],result:null,error:null}})}messageBox.textContent=action==='run'?'Запрос единого pipeline '+x.id:'Локальный запуск '+x.id}
 catch(e){messageBox.textContent='Отказ или неизвестный результат запроса: '+e.message+'. Перед повтором дождитесь обновления состояния.';}
 finally{pending=false;controls(lastState&&lastState.job)}
}

async function clear(){if(pending||!lastState||!lastState.job)return;pending=true;controls(lastState.job);try{await send('/api/clear',{job_id:lastState.job.id});revision++;draw({...lastState,job:null});messageBox.textContent='Текущий экран очищен. История и файлы сохранены.'}catch(e){messageBox.textContent='Отказ: '+e.message}finally{pending=false;controls(lastState&&lastState.job)}}
document.getElementById('bind-run').onclick=async()=>{if(pending)return;const id=Number(document.getElementById('bind-run-id').value);if(!Number.isSafeInteger(id)||id<=0){messageBox.textContent='Укажите числовой GitHub run ID.';return}pending=true;try{await send('/api/bind',{run_id:id});messageBox.textContent='Run проверен; состояние обновится.'}catch(e){messageBox.textContent='Run не принят: '+e.message}finally{pending=false}};
modeSelect.onchange=()=>controls(lastState&&lastState.job);runButton.onclick=()=>start(modeSelect.value==='local_demo'?'local_demo':'run');predictButton.onclick=()=>start('predict');securityButton.onclick=()=>start('security');clearButton.onclick=clear;controls(null);refresh();
</script></html>'''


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
        path = urllib.parse.urlsplit(self.path).path
        if not self._authorized() or path not in ('/api/start', '/api/clear', '/api/bind'):
            self._send(403, {'error': 'forbidden'}); return
        try:
            length = int(self.headers.get('Content-Length', '-1'))
            if not 0 <= length <= 128 or self.headers.get_content_type() != 'application/json':
                raise ValueError
            value = json.loads(self.rfile.read(length))
            if not isinstance(value, dict):
                raise ValueError
            if path == '/api/bind':
                if set(value) != {'run_id'} or type(value['run_id']) is not int:
                    raise ValueError
                self.server.state.hosted.bind_run(value['run_id'])
                self._send(200, {'bound': True}); return
            if path == '/api/clear':
                if set(value) != {'job_id'} or not (value['job_id'] is None or isinstance(value['job_id'], str)):
                    raise ValueError
                self.server.state.clear(value['job_id'])
                self._send(200, {'cleared': True}); return
            if set(value) != {'action'} or value['action'] not in ('run', 'local_demo', 'predict', 'security'):
                raise ValueError
            job_id = self.server.state.start(value['action'])
        except Infrastructure as exc:
            self._send(409, {'error': str(exc)}); return
        except RuntimeError as exc:
            self._send(409, {'error': 'stale_job' if str(exc) == 'stale_job' else 'job_running'}); return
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
