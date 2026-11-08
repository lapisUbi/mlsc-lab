"""One explicit UI request -> one hosted run, never a local training fallback."""
from __future__ import annotations

import copy
from datetime import datetime
import fcntl
import os
from pathlib import Path
import re
import secrets
import subprocess
import threading
import time

from .common import ROOT, Infrastructure, canonical, read_json, source_state, write_json
from .github_actions import (BASE, REPOSITORY, GhTransport, GitHubActionsError,
                             _bounded_process, _collection, _jobs, _now, _run)

WORKFLOW = '.github/workflows/ait-release.yml'
GATE_JOB = 'code-and-mlsc-gate'
BUILD_JOB = 'train-sign-admit-publish'
GATE_STEPS = (
    'Bind request to exact source revision', 'Audit publishable tracked files',
    'Install hash-pinned dependencies', 'Run complete unit and security regression suite',
    'Run MLSC C2 control gate before any AIT training', 'Preserve successful code-gate evidence',
)
STAGE_SPECS = (
    ('ci', 'CI gate', GATE_JOB, GATE_STEPS),
    ('dataset', 'Dataset', BUILD_JOB, ('AIT 1 · Dataset',)),
    ('training', 'Training', BUILD_JOB, ('AIT 2 · Training',)),
    ('quality', 'Quality gate', BUILD_JOB, ('AIT 3 · Quality gate',)),
    ('sign', 'Sign package', BUILD_JOB, ('AIT 4 · Sign package',)),
    ('c2', 'MLSC C2 admission', BUILD_JOB, ('AIT 5 · MLSC C2 admission',)),
    ('result', 'Result', BUILD_JOB, ('AIT 6 · Prepare result', 'Publish only the C2-approved package and reports')),
)
TERMINAL = frozenset({'success', 'failure', 'cancelled', 'blocked'})


def _fail(code):
    raise GitHubActionsError('GITHUB_' + code)


def branch_name():
    result = subprocess.run(['git', 'symbolic-ref', '--quiet', '--short', 'HEAD'],
                            cwd=ROOT, capture_output=True, text=True, timeout=5)
    value = result.stdout.strip()
    if result.returncode or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._/-]{0,199}', value):
        _fail('HOSTED_BRANCH_REQUIRED')
    return value


class GhDispatch:
    """The only write capability: one fixed workflow, explicit SHA and request ID."""
    def __call__(self, branch, sha, request_id):
        if (not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._/-]{0,199}', branch)
                or not re.fullmatch(r'[0-9a-f]{40}', sha)
                or not re.fullmatch(r'[0-9a-f]{32}', request_id)):
            _fail('DISPATCH_INPUT_INVALID')
        env = os.environ.copy(); env.pop('GH_DEBUG', None)
        env.update(GH_PROMPT_DISABLED='1', GH_PAGER='cat', NO_COLOR='1')
        argv = ['gh', 'api', '--hostname', 'github.com', '--method', 'POST',
                '-H', 'Accept: application/vnd.github+json',
                '-H', 'X-GitHub-Api-Version: 2022-11-28',
                BASE + 'workflows/ait-release.yml/dispatches',
                '--raw-field', 'ref=' + branch,
                '--raw-field', 'inputs[expected_sha]=' + sha,
                '--raw-field', 'inputs[request_id]=' + request_id]
        # A timeout/error may still have accepted the POST. Never retry it.
        status, _, _ = _bounded_process(argv, timeout=20, stdout_limit=65536,
                                        stderr_limit=65536, env=env)
        if status:
            _fail('DISPATCH_UNCERTAIN')


def _timestamp(value):
    try:
        parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
        return parsed.timestamp() if parsed.tzinfo is not None else None
    except (AttributeError, TypeError, ValueError, OverflowError):
        return None


def stages_from_jobs(run, jobs, truncated=False):
    """Require actual success, numbered order and non-overlapping stage timing."""
    stages = []; previous_passed = True; previous_end = None; last_numbers = {}
    for key, label, job_name, required in STAGE_SPECS:
        matches = [job for job in jobs if job['name'] == job_name]
        job = matches[0] if len(matches) == 1 else None
        found = []; duplicate = False
        for name in required:
            candidates = [step for step in (job or {}).get('steps', []) if step['name'] == name]
            duplicate = duplicate or len(candidates) > 1
            if len(candidates) == 1: found.append(candidates[0])
        complete = job is not None and len(found) == len(required) and not truncated
        success = complete and all(s['status'] == 'completed' and s['conclusion'] == 'success' for s in found)
        if key == 'ci': success = success and job['status'] == 'completed' and job['conclusion'] == 'success'
        invalid = len(matches) > 1 or duplicate
        previous_number = last_numbers.get(job_name, 0)
        stage_end = previous_end
        for step in found:
            number = step['number']
            if type(number) is not int or number <= previous_number: invalid = True
            else: previous_number = number
            start = _timestamp(step['started_at']); end = _timestamp(step['completed_at'])
            if step['status'] in ('in_progress', 'completed') and step['conclusion'] != 'skipped':
                if start is None or (stage_end is not None and start < stage_end): invalid = True
                if step['status'] == 'completed':
                    if end is None or start is None or end < start: invalid = True
                    else: stage_end = end
        last_numbers[job_name] = previous_number
        failed = next((s['conclusion'] for s in found if s['status'] == 'completed'
                       and s['conclusion'] in ('failure', 'cancelled', 'timed_out', 'action_required')), None)
        active = any(s['status'] == 'in_progress' for s in found)
        if invalid or (success and not previous_passed): status = 'invalid_evidence'
        elif failed: status = 'cancelled' if failed == 'cancelled' else 'failure'
        elif key == 'result' and job and run['status'] == 'completed' and job['conclusion'] != 'success': status = 'failure'
        elif success: status = 'success'
        elif active and previous_passed: status = 'in_progress'
        elif any(s['conclusion'] == 'skipped' for s in found) or (job and job['conclusion'] == 'skipped'): status = 'skipped'
        elif run['status'] == 'completed': status = 'not_verified' if previous_passed else 'blocked'
        else: status = 'waiting' if previous_passed else 'blocked'
        stages.append({'key': key, 'label': label, 'status': status,
                       'job_id': job['id'] if job else None, 'steps': copy.deepcopy(found),
                       'started_at': next((s['started_at'] for s in found if s['started_at']), None),
                       'completed_at': found[-1]['completed_at'] if complete else None})
        previous_passed = status == 'success'
        if previous_passed: previous_end = stage_end
    return stages


class HostedAIT:
    def __init__(self, transport=None, dispatcher=None, source_reader=None,
                 branch_reader=None, state_path=None, ttl=20):
        self.transport = transport or GhTransport()
        self.dispatcher = dispatcher or GhDispatch()
        self.source_reader = source_reader or source_state
        self.branch_reader = branch_reader or branch_name
        self.startup_source = copy.deepcopy(self.source_reader())
        self.path = Path(state_path) if state_path else None
        self.lease = None
        self.lock = threading.RLock(); self.inflight = False; self.last_read = 0; self.ttl = ttl
        self.state = {'status': 'idle', 'request_id': None, 'run_id': None, 'stages': [],
                      'stale': True, 'error_code': None, 'dispatch_enabled': True}
        if self.path and self.path.exists():
            try:
                saved = read_json(self.path)
                if (not re.fullmatch(r'[0-9a-f]{32}', saved['request_id'])
                        or not re.fullmatch(r'[0-9a-f]{40}', saved['sha'])
                        or not isinstance(saved['branch'], str)):
                    raise ValueError
                self.state.update(saved, stale=True)
            except Exception:
                self.state.update(status='recovery_required', error_code='GITHUB_REQUEST_STATE_INVALID')

    def _save(self):
        if not self.path: return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        transient = None
        if self.lease is None:
            transient = self.path.with_suffix('.lock').open('a')
            try:
                fcntl.flock(transient, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                transient.close(); return  # another UI owns writes; this one only observes
            if self.path.exists() and read_json(self.path).get('request_id') != self.state.get('request_id'):
                transient.close(); return  # never overwrite a newer request from another UI
        temporary = self.path.with_suffix('.tmp-' + secrets.token_hex(6))
        try:
            with temporary.open('xb') as stream:
                stream.write(canonical(self.state)); stream.flush(); os.fsync(stream.fileno())
            os.replace(temporary, self.path)
            descriptor = os.open(self.path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try: os.fsync(descriptor)
            finally: os.close(descriptor)
        finally:
            temporary.unlink(missing_ok=True)
            if transient: transient.close()

    def start(self):
        with self.lock:
            if self.state['status'] not in TERMINAL | {'idle'} or self.inflight:
                _fail('HOSTED_REQUEST_PENDING')
            source = self.source_reader()
            if (source != self.startup_source or source.get('dirty') is not False
                    or source.get('developmental') is not False
                    or not re.fullmatch(r'[0-9a-f]{40}', source.get('code_commit') or '')):
                _fail('HOSTED_REQUIRES_CLEAN_RESTART')
            if self.path and self.lease is None:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                lease = self.path.with_suffix('.lock').open('a')
                try:
                    fcntl.flock(lease, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    lease.close(); _fail('HOSTED_OTHER_UI_ACTIVE')
                self.lease = lease
                # Another UI may have persisted a request after this UI opened.
                if self.path.exists():
                    saved = read_json(self.path)
                    if saved.get('status') not in TERMINAL | {'idle'}:
                        self.state.update(saved, stale=True)
                        _fail('HOSTED_REQUEST_PENDING')
            branch = self.branch_reader()
            request = secrets.token_hex(16)
            self.state = {'status': 'submitting', 'request_id': request,
                          'sha': source['code_commit'], 'branch': branch,
                          'run_id': None, 'run_attempt': None, 'stages': [],
                          'stale': True, 'error_code': None, 'dispatch_enabled': True,
                          'created_at': _now()}
            self._save()  # durable intent BEFORE sending, including across restart
            self.inflight = True
            threading.Thread(target=self._dispatch, daemon=True, name='mlsc-hosted-dispatch').start()
            return request

    def _dispatch(self):
        try:
            self.dispatcher(self.state['branch'], self.state['sha'], self.state['request_id'])
        except Exception:
            status, error = 'dispatch_uncertain', 'GITHUB_DISPATCH_UNCERTAIN'
        else:
            status, error = 'awaiting_run', None
        with self.lock:
            self.state.update(status=status, error_code=error)
            try: self._save()
            except OSError:
                self.state.update(status='dispatch_uncertain', stale=True, error_code='GITHUB_STATE_PERSIST_FAILED')
            finally:
                self.inflight = False; self.last_read = 0

    def snapshot(self):
        with self.lock:
            due = time.monotonic() - self.last_read >= self.ttl
            if self.state.get('request_id') and due and not self.inflight:
                self.inflight = True
                threading.Thread(target=self.refresh, daemon=True, name='mlsc-hosted-read').start()
            result = copy.deepcopy(self.state)
            result['refreshing'] = self.inflight
            if due: result['stale'] = True
            return result

    def refresh(self):
        with self.lock:
            expected = copy.deepcopy(self.state)
        try:
            result = self._read(expected)
        except GitHubActionsError as exc:
            result = {'stale': True, 'error_code': exc.code}
        except Exception:
            result = {'stale': True, 'error_code': 'GITHUB_HOSTED_READER_ERROR'}
        with self.lock:
            if self.state.get('request_id') == expected.get('request_id'):
                self.state.update(result, checked_at=_now())
                try: self._save()
                except OSError: self.state.update(stale=True, error_code='GITHUB_STATE_PERSIST_FAILED')
            self.last_read = time.monotonic(); self.inflight = False
            return copy.deepcopy(self.state)

    def bind_run(self, identifier):
        """Read-only recovery when run discovery is outside the latest API page."""
        if type(identifier) is not int or not 0 < identifier < 10 ** 19:
            _fail('HOSTED_RUN_ID_INVALID')
        with self.lock:
            if self.inflight or not self.state.get('request_id'):
                _fail('HOSTED_REQUEST_PENDING')
            expected = copy.deepcopy(self.state)
            if expected.get('run_id') not in (None, identifier):
                _fail('HOSTED_RUN_ALREADY_BOUND')
            self.inflight = True
        try:
            result = self._read({**expected, 'run_id': identifier})
            with self.lock:
                self.state.update(result, checked_at=_now()); self._save()
                return copy.deepcopy(self.state)
        finally:
            with self.lock:
                self.inflight = False; self.last_read = time.monotonic()

    def _read(self, expected):
        if expected.get('run_id'):
            selected = _run(self.transport(BASE + f"runs/{expected['run_id']}"))
        else:
            rows, truncated = _collection(self.transport(
                BASE + 'workflows/ait-release.yml/runs?per_page=20'), 'workflow_runs', 20)
            matches = [_run(row) for row in rows if row.get('display_title') == 'AIT ' + expected['request_id']]
            if len(matches) > 1:
                _fail('HOSTED_DUPLICATE_RUN')
            if not matches:
                return {'stale': True, 'error_code': 'GITHUB_RUN_NOT_VISIBLE',
                        'discovery_truncated': truncated}
            selected = matches[0]
        if (selected['head_sha'] != expected['sha'] or selected['head_branch'] != expected['branch']
                or selected['path'] != WORKFLOW or selected['event'] != 'workflow_dispatch'
                or selected['display_title'] != 'AIT ' + expected['request_id']):
            _fail('HOSTED_RUN_IDENTITY_MISMATCH')
        if expected.get('run_attempt') and selected['run_attempt'] != expected['run_attempt']:
            _fail('HOSTED_RUN_ATTEMPT_CHANGED')
        identifier, attempt = selected['id'], selected['run_attempt']
        jobs, truncated = _jobs(self.transport(BASE + f'runs/{identifier}/attempts/{attempt}/jobs?per_page=100'))
        artifacts, artifact_truncated = _collection(self.transport(
            BASE + f'runs/{identifier}/artifacts?per_page=100'), 'artifacts', 100)
        latest = _run(self.transport(BASE + f'runs/{identifier}'))
        for key in ('id', 'run_attempt', 'head_sha', 'head_branch', 'path', 'event', 'display_title', 'status', 'conclusion'):
            if latest[key] != selected[key]:
                _fail('HOSTED_RUN_CHANGED_DURING_READ')
        stages = stages_from_jobs(selected, jobs, truncated)
        status = selected['status']
        artifact_name = f"ait-approved-{expected['sha']}-{identifier}-{attempt}"
        published = [a for a in artifacts if a.get('name') == artifact_name and a.get('expired') is False]
        if status == 'completed':
            status = 'failure'
            if selected['conclusion'] == 'cancelled': status = 'cancelled'
            if (selected['conclusion'] == 'success' and all(s['status'] == 'success' for s in stages)
                    and not artifact_truncated and len(published) == 1):
                status = 'success'
            elif stages[-1]['status'] == 'success':
                stages[-1]['status'] = 'not_verified'
        return {'run_id': identifier, 'run_attempt': attempt, 'html_url': selected['html_url'],
                'status': status, 'run_status': selected['status'], 'conclusion': selected['conclusion'],
                'stages': stages, 'stale': False, 'error_code': None,
                'artifact': {'name': artifact_name, 'id': published[0]['id']} if len(published) == 1 else None,
                'trust_note': 'Hosted C2 validates an ephemeral demo publisher. Consumer trust and policy must be pinned independently; no local activation or deployment.'}
