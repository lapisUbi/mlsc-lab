"""Read-only GitHub Actions observations and a fail-closed, exact-revision CI gate.

No credentials are extracted and no workflow can be started by this module.
A cached dashboard observation is never admission evidence. Gate calls always
make fresh GET requests. Callers must recheck their source snapshot immediately
before training and keep a separately labelled local-demo path.
"""
from __future__ import annotations

import copy
from datetime import datetime, timezone
import os
import re
import selectors
import subprocess
import threading
import time
from urllib.parse import urlsplit

from .common import Infrastructure, Rejected, parse_json

REPOSITORY = 'lapisUbi/mlsc-lab'
BASE = 'repos/' + REPOSITORY + '/actions/'
WORKFLOWS = frozenset({'.github/workflows/ci.yml', '.github/workflows/ait-release.yml'})
REQUIRED_CI_STEPS = frozenset({
    'Audit publishable tracked files',
    'Install hash-pinned dependencies',
    'Run unit and security regression tests',
    'Run real MLSC C2 admission gate',
})
_ENDPOINT = re.compile(
    re.escape(BASE) + r'(?:workflows\?per_page=100|runs\?per_page=20|'
    r'workflows/ait-release\.yml/runs\?per_page=20|'
    r'workflows/(?:ci|ait-release)\.yml/runs\?head_sha=[0-9a-f]{40}&per_page=20|'
    r'runs/[1-9][0-9]{0,18}(?:/attempts/[1-9][0-9]{0,8}/jobs\?per_page=100|'
    r'/artifacts\?per_page=100)?)'
)


class GitHubActionsError(Infrastructure):
    """A stable code only: never expose CLI stderr, headers or credentials."""
    def __init__(self, code):
        self.code = code
        super().__init__(code)


def _error(code):
    raise GitHubActionsError('GITHUB_' + code)


def _now():
    return datetime.now(timezone.utc).isoformat()


def _identifier(value):
    if type(value) is not int or not 0 < value < 10 ** 19:
        _error('MALFORMED_RESPONSE')
    return value


def _attempt(value):
    if type(value) is not int or not 0 < value < 10 ** 9:
        _error('MALFORMED_RESPONSE')
    return value


def _text(value, limit=512):
    return value[:limit] if isinstance(value, str) else None


def _link(value):
    if not isinstance(value, str) or len(value) > 2048:
        return None
    try:
        url = urlsplit(value)
        if (url.scheme == 'https' and url.netloc == 'github.com'
                and url.path.startswith('/' + REPOSITORY + '/actions/')
                and not url.query and not url.fragment
                and not any(ord(c) < 32 for c in value)):
            return value
    except ValueError:
        pass
    return None


def _collection(payload, key, limit):
    if not isinstance(payload, dict) or not isinstance(payload.get(key), list):
        _error('MALFORMED_RESPONSE')
    rows = payload[key]
    count = payload.get('total_count')
    if (type(count) is not int or count < len(rows) or len(rows) > limit
            or any(not isinstance(row, dict) for row in rows)):
        _error('MALFORMED_RESPONSE')
    return rows, count > len(rows)


def _bounded_process(argv, *, timeout, stdout_limit, stderr_limit, env):
    """Bound both pipes while reading, not after buffering an entire response."""
    try:
        process = subprocess.Popen(
            argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, env=env, shell=False,
        )
    except FileNotFoundError:
        _error('GH_UNAVAILABLE')
    except OSError:
        _error('PROCESS_ERROR')
    selector = selectors.DefaultSelector()
    output = [bytearray(), bytearray()]
    limits = (stdout_limit, stderr_limit)
    deadline = time.monotonic() + timeout
    try:
        selector.register(process.stdout, selectors.EVENT_READ, 0)
        selector.register(process.stderr, selectors.EVENT_READ, 1)
        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                _error('TIMEOUT')
            for key, _ in selector.select(min(remaining, 0.1)):
                chunk = os.read(key.fileobj.fileno(), 65536)
                if not chunk:
                    selector.unregister(key.fileobj)
                    continue
                index = key.data
                if len(output[index]) + len(chunk) > limits[index]:
                    _error('RESPONSE_TOO_LARGE')
                output[index].extend(chunk)
        try:
            status = process.wait(timeout=max(0.001, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            _error('TIMEOUT')
        return status, bytes(output[0]), bytes(output[1])
    except OSError:
        _error('PROCESS_ERROR')
    finally:
        selector.close()
        if process.poll() is None:
            process.kill()
        process.wait()
        process.stdout.close()
        process.stderr.close()


class GhTransport:
    """Fixed-host, fixed-repository, GET-only transport using existing gh auth."""
    def __init__(self, timeout=15, max_response_bytes=2 * 1024 * 1024):
        if not 0 < timeout <= 60 or not 1024 <= max_response_bytes <= 8 * 1024 * 1024:
            raise ValueError('invalid transport limits')
        self.timeout = timeout
        self.max_response_bytes = max_response_bytes

    def __call__(self, endpoint):
        if not isinstance(endpoint, str) or not _ENDPOINT.fullmatch(endpoint):
            _error('ENDPOINT_NOT_ALLOWED')
        env = os.environ.copy()
        # gh debug can print authorization details. Do not expose raw output,
        # and prevent debug logging even if inherited from an interactive shell.
        env.pop('GH_DEBUG', None)
        env.update(GH_PROMPT_DISABLED='1', GH_PAGER='cat', NO_COLOR='1')
        argv = [
            'gh', 'api', '--hostname', 'github.com', '--method', 'GET',
            '-H', 'Accept: application/vnd.github+json',
            '-H', 'X-GitHub-Api-Version: 2022-11-28', endpoint,
        ]
        status, stdout, stderr = _bounded_process(
            argv, timeout=self.timeout, stdout_limit=self.max_response_bytes,
            stderr_limit=65536, env=env,
        )
        if status:
            # Strings are used only to classify a small stable code, never returned.
            diagnostic = (stdout + stderr).decode('utf-8', errors='replace').lower()
            if 'http 401' in diagnostic or '"status":"401"' in diagnostic.replace(' ', ''):
                _error('AUTH_REQUIRED')
            if 'rate limit' in diagnostic or 'http 429' in diagnostic:
                _error('RATE_LIMITED')
            if 'http 403' in diagnostic:
                _error('ACCESS_DENIED')
            if 'http 404' in diagnostic:
                _error('NOT_FOUND_OR_NO_ACCESS')
            if 'gh auth login' in diagnostic or 'not logged into' in diagnostic:
                _error('AUTH_REQUIRED')
            _error('NETWORK_ERROR')
        try:
            payload = parse_json(stdout)
        except Rejected:
            _error('MALFORMED_RESPONSE')
        if not isinstance(payload, dict):
            _error('MALFORMED_RESPONSE')
        return payload


def _run(row):
    identifier = _identifier(row.get('id'))
    attempt = _attempt(row.get('run_attempt'))
    result = {
        key: _text(row.get(key)) for key in (
            'name', 'display_title', 'path', 'event', 'status', 'conclusion', 'head_branch',
            'head_sha', 'created_at', 'updated_at', 'run_started_at',
        )
    }
    result.update(
        id=identifier, run_attempt=attempt, html_url=_link(row.get('html_url')),
        run_number=row.get('run_number') if type(row.get('run_number')) is int else None,
    )
    return result


def _jobs(payload):
    rows, truncated = _collection(payload, 'jobs', 100)
    jobs = []
    for row in rows:
        steps = row.get('steps')
        if (not isinstance(steps, list) or len(steps) > 1000
                or any(not isinstance(step, dict) for step in steps)):
            _error('MALFORMED_RESPONSE')
        jobs.append({
            'id': _identifier(row.get('id')),
            **{key: _text(row.get(key)) for key in (
                'name', 'status', 'conclusion', 'started_at', 'completed_at',
            )},
            'html_url': _link(row.get('html_url')),
            'steps': [{
                **{key: _text(step.get(key)) for key in (
                    'name', 'status', 'conclusion', 'started_at', 'completed_at',
                )},
                'number': step.get('number') if type(step.get('number')) is int else None,
            } for step in steps],
        })
    return jobs, truncated


class GitHubActions:
    """Thread-safe dashboard cache plus a separate uncached CI admission check."""
    def __init__(self, transport=None, ttl_seconds=20, monotonic=None):
        if not 1 <= ttl_seconds <= 300:
            raise ValueError('invalid cache TTL')
        self.transport = transport or GhTransport()
        self.ttl_seconds = ttl_seconds
        self.monotonic = monotonic or time.monotonic
        self._lock = threading.RLock()
        self._inflight = False
        self._last_check = None
        self._state = {
            'repository': REPOSITORY, 'read_only': True, 'dispatch_enabled': False,
            'availability': 'not_checked', 'checked_at': None, 'last_success_at': None,
            'stale': True, 'refreshing': False, 'error_code': None,
            'workflows': [], 'runs': [], 'jobs': [], 'artifacts': [],
            'selected_run_id': None, 'runs_truncated': False,
            'jobs_truncated': False, 'artifacts_truncated': False,
        }

    def snapshot(self):
        """Nonblocking; at most one background refresh, including after errors."""
        with self._lock:
            due = self._last_check is None or self.monotonic() - self._last_check >= self.ttl_seconds
            if due and not self._inflight:
                self._inflight = True
                self._state['refreshing'] = True
                threading.Thread(target=self._refresh, daemon=True, name='mlsc-github-read').start()
            result = copy.deepcopy(self._state)
            if due:
                result['stale'] = True
            return result

    def refresh(self):
        """Synchronous forced refresh for a worker/CLI, never CI admission."""
        with self._lock:
            if self._inflight:
                return copy.deepcopy(self._state)
            self._inflight = True
            self._state['refreshing'] = True
        self._refresh()
        with self._lock:
            return copy.deepcopy(self._state)

    def _refresh(self):
        try:
            result = self._read_dashboard()
        except GitHubActionsError as exc:
            error = exc.code
        except Exception:
            # No raw exception might leak a CLI diagnostic into the browser.
            error = 'GITHUB_READER_ERROR'
        else:
            error = None
        now = _now()
        with self._lock:
            if error is None:
                self._state.update(result, availability='available', last_success_at=now, stale=False)
            else:
                self._state.update(availability=error.removeprefix('GITHUB_').lower(), stale=True)
            self._state.update(checked_at=now, error_code=error, refreshing=False)
            self._last_check = self.monotonic()
            self._inflight = False

    def _read_dashboard(self):
        rows, _ = _collection(self.transport(BASE + 'workflows?per_page=100'), 'workflows', 100)
        workflows = [{
            'id': _identifier(row.get('id')), 'name': _text(row.get('name')),
            'path': row['path'], 'state': _text(row.get('state')),
            'html_url': _link(row.get('html_url')),
        } for row in rows if row.get('path') in WORKFLOWS]
        rows, truncated = _collection(self.transport(BASE + 'runs?per_page=20'), 'workflow_runs', 20)
        runs = [_run(row) for row in rows if row.get('path') in WORKFLOWS]
        result = {
            'workflows': workflows, 'runs': runs, 'runs_truncated': truncated,
            'jobs': [], 'artifacts': [], 'selected_run_id': None,
            'jobs_truncated': False, 'artifacts_truncated': False,
        }
        if runs:
            selected = next((item for item in runs if item['path'] == '.github/workflows/ait-release.yml'), runs[0])
            identifier, attempt = selected['id'], selected['run_attempt']
            jobs, jobs_truncated = _jobs(self.transport(
                BASE + f'runs/{identifier}/attempts/{attempt}/jobs?per_page=100'))
            rows, artifacts_truncated = _collection(self.transport(
                BASE + f'runs/{identifier}/artifacts?per_page=100'), 'artifacts', 100)
            artifacts = [{
                'id': _identifier(row.get('id')), 'name': _text(row.get('name')),
                'size_in_bytes': row.get('size_in_bytes') if type(row.get('size_in_bytes')) is int else None,
                'expired': row.get('expired') if type(row.get('expired')) is bool else None,
                'created_at': _text(row.get('created_at')), 'expires_at': _text(row.get('expires_at')),
                # REST archive_download_url is deliberately not exposed or followed.
            } for row in rows]
            result.update(
                selected_run_id=identifier, jobs=jobs, jobs_truncated=jobs_truncated,
                artifacts=artifacts, artifacts_truncated=artifacts_truncated,
            )
        return result

    def require_ci_for_source(self, source, branch=None):
        """Require fresh successful CI for a clean caller-provided source snapshot.

        No cached success, other SHA, PR merge run, skipped job, authentication
        error or network error can authorize training. The caller must compare
        source_state() again after this returns, before running any training.
        """
        if (not isinstance(source, dict) or source.get('dirty') is not False
                or source.get('developmental') is not False):
            _error('CI_REQUIRES_CLEAN_SOURCE')
        commit = source.get('code_commit')
        if not isinstance(commit, str) or not re.fullmatch(r'[0-9a-f]{40}', commit):
            _error('INVALID_COMMIT')
        if branch is not None and (not isinstance(branch, str) or not branch or len(branch) > 255):
            _error('INVALID_BRANCH')
        rows, _ = _collection(self.transport(
            BASE + f'workflows/ci.yml/runs?head_sha={commit}&per_page=20'), 'workflow_runs', 20)
        eligible = [
            _run(row) for row in rows if row.get('head_sha') == commit
            and row.get('path') == '.github/workflows/ci.yml'
            and row.get('event') in ('push', 'workflow_dispatch')
            and (branch is None or row.get('head_branch') == branch)
        ]
        if not eligible:
            _error('CI_NOT_FOUND')
        # A newer failed/pending run must not be bypassed by an older success.
        selected = max(eligible, key=lambda row: (row['run_number'] or 0, row['id']))
        self._require_completed(selected)
        identifier, attempt = selected['id'], selected['run_attempt']
        jobs, truncated = _jobs(self.transport(
            BASE + f'runs/{identifier}/attempts/{attempt}/jobs?per_page=100'))
        if truncated:
            _error('CI_INCOMPLETE')
        matching = [job for job in jobs if job['name'] == 'test-and-admission']
        if len(matching) != 1:
            _error('CI_INCOMPLETE')
        job = matching[0]
        if job['status'] != 'completed' or job['conclusion'] != 'success':
            _error('CI_FAILED')
        for name in REQUIRED_CI_STEPS:
            steps = [step for step in job['steps'] if step['name'] == name]
            if len(steps) != 1 or steps[0]['status'] != 'completed' or steps[0]['conclusion'] != 'success':
                _error('CI_INCOMPLETE')
        # Recheck this exact run/attempt after the jobs response: reruns may
        # have invalidated a previously completed status while we were reading.
        latest = _run(self.transport(BASE + f'runs/{identifier}'))
        identity = ('id', 'run_attempt', 'head_sha', 'head_branch', 'path', 'event')
        if any(latest[key] != selected[key] for key in identity):
            _error('CI_CHANGED_DURING_CHECK')
        self._require_completed(latest)
        return {
            'repository': REPOSITORY, 'workflow': '.github/workflows/ci.yml',
            'head_sha': commit, 'run_id': identifier, 'run_attempt': attempt,
            'checked_at': _now(), 'status': 'verified', 'conclusion': 'success',
            'html_url': latest['html_url'], 'job_id': job['id'],
            'source': copy.deepcopy(source),
        }

    @staticmethod
    def _require_completed(run):
        if run['status'] != 'completed':
            _error('CI_PENDING')
        if run['conclusion'] != 'success':
            _error('CI_FAILED')
