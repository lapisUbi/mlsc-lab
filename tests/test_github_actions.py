import copy
import os
import sys
import threading
import time

import pytest

from mlsc_lab import github_actions as ga

SHA = 'a' * 40
SOURCE = {'code_commit': SHA, 'dirty': False, 'developmental': False, 'tree_sha256': 'b' * 64}
BRANCH = 'feature/linux-cli-live-demo'


def run(identifier=12, attempt=1, status='completed', conclusion='success', **changes):
    result = {
        'id': identifier, 'run_number': identifier, 'run_attempt': attempt,
        'name': 'CI', 'path': '.github/workflows/ci.yml', 'event': 'push',
        'head_sha': SHA, 'head_branch': BRANCH, 'status': status, 'conclusion': conclusion,
        'html_url': f'https://github.com/{ga.REPOSITORY}/actions/runs/{identifier}',
    }
    result.update(changes)
    return result


def job(**changes):
    result = {
        'id': 30, 'name': 'test-and-admission', 'status': 'completed', 'conclusion': 'success',
        'html_url': f'https://github.com/{ga.REPOSITORY}/actions/runs/12/job/30',
        'steps': [{'name': name, 'status': 'completed', 'conclusion': 'success', 'number': index}
                  for index, name in enumerate(sorted(ga.REQUIRED_CI_STEPS), 1)],
    }
    result.update(changes)
    return result


class FakeTransport:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def __call__(self, endpoint):
        self.calls.append(endpoint)
        value = self.responses.pop(0)
        if isinstance(value, Exception):
            raise value
        return copy.deepcopy(value)


def gate_responses(**changes):
    selected = run(**changes)
    return [
        {'total_count': 1, 'workflow_runs': [selected]},
        {'total_count': 1, 'jobs': [job()]},
        selected,
    ]


def dashboard_responses():
    return [
        {'total_count': 1, 'workflows': [{
            'id': 1, 'name': 'CI', 'path': '.github/workflows/ci.yml', 'state': 'active',
        }]},
        {'total_count': 1, 'workflow_runs': [run()]},
        {'total_count': 1, 'jobs': [job()]},
        {'total_count': 1, 'artifacts': [{
            'id': 77, 'name': 'evidence', 'size_in_bytes': 15, 'expired': False,
            'archive_download_url': 'https://api.github.com/private-download',
        }]},
    ]


@pytest.mark.parametrize('endpoint', [
    'https://attacker.invalid/path',
    'repos/other/repo/actions/runs?per_page=20',
    ga.BASE + 'runs/12/rerun',
    ga.BASE + 'workflows/ci.yml/dispatches',
    ga.BASE + 'runs/12/logs',
    ga.BASE + 'runs/../secrets',
    ga.BASE + 'runs/12?arbitrary=true',
    ga.BASE + 'runs/12\n',
])
def test_transport_rejects_any_unapproved_endpoint_without_starting_process(monkeypatch, endpoint):
    monkeypatch.setattr(ga, '_bounded_process', lambda *args, **kwargs: pytest.fail('started process'))
    with pytest.raises(ga.GitHubActionsError, match='ENDPOINT_NOT_ALLOWED'):
        ga.GhTransport()(endpoint)


def test_transport_forces_get_fixed_host_and_no_shell_or_token_extraction(monkeypatch):
    captured = {}
    monkeypatch.setenv('GH_DEBUG', 'api')
    def execute(argv, **kwargs):
        captured.update(argv=argv, **kwargs)
        return 0, b'{"total_count":0,"workflow_runs":[]}', b''
    monkeypatch.setattr(ga, '_bounded_process', execute)
    payload = ga.GhTransport()(ga.BASE + 'runs?per_page=20')
    assert payload['workflow_runs'] == []
    assert captured['argv'][:6] == ['gh', 'api', '--hostname', 'github.com', '--method', 'GET']
    assert captured['argv'][-1] == ga.BASE + 'runs?per_page=20'
    assert 'GH_DEBUG' not in captured['env']
    assert captured['env']['GH_PROMPT_DISABLED'] == '1'
    assert captured['stdout_limit'] == 2 * 1024 * 1024
    assert captured['stderr_limit'] == 65536


@pytest.mark.parametrize(('diagnostic', 'code'), [
    (b'gh: HTTP 401 secret-must-not-escape', 'AUTH_REQUIRED'),
    (b'gh: HTTP 403', 'ACCESS_DENIED'),
    (b'API rate limit exceeded HTTP 403', 'RATE_LIMITED'),
    (b'gh: HTTP 429', 'RATE_LIMITED'),
    (b'gh: HTTP 404', 'NOT_FOUND_OR_NO_ACCESS'),
    (b'please run gh auth login', 'AUTH_REQUIRED'),
    (b'DNS lookup failed', 'NETWORK_ERROR'),
])
def test_transport_errors_are_codes_not_raw_diagnostics(monkeypatch, diagnostic, code):
    monkeypatch.setattr(ga, '_bounded_process', lambda *args, **kwargs: (1, b'{}', diagnostic))
    with pytest.raises(ga.GitHubActionsError) as error:
        ga.GhTransport()(ga.BASE + 'runs?per_page=20')
    assert str(error.value) == 'GITHUB_' + code
    assert 'secret' not in str(error.value)


@pytest.mark.parametrize('payload', [b'not json', b'[]', b'{"duplicate":1,"duplicate":2}', b'{"x":NaN}'])
def test_transport_rejects_malformed_json(monkeypatch, payload):
    monkeypatch.setattr(ga, '_bounded_process', lambda *args, **kwargs: (0, payload, b''))
    with pytest.raises(ga.GitHubActionsError, match='MALFORMED_RESPONSE'):
        ga.GhTransport()(ga.BASE + 'runs?per_page=20')


def test_missing_gh_is_explicit(monkeypatch):
    def missing(*args, **kwargs):
        raise FileNotFoundError
    monkeypatch.setattr(ga.subprocess, 'Popen', missing)
    with pytest.raises(ga.GitHubActionsError, match='GH_UNAVAILABLE'):
        ga.GhTransport()(ga.BASE + 'runs?per_page=20')


@pytest.mark.parametrize(('program', 'code'), [
    ("import time; time.sleep(5)", 'TIMEOUT'),
    ("import sys; sys.stdout.write('x'*100000)", 'RESPONSE_TOO_LARGE'),
    ("import sys; sys.stderr.write('x'*100000)", 'RESPONSE_TOO_LARGE'),
])
def test_process_has_actual_timeout_and_pipe_size_bounds(program, code):
    with pytest.raises(ga.GitHubActionsError, match=code):
        ga._bounded_process(
            [sys.executable, '-c', program], timeout=0.2,
            stdout_limit=1024, stderr_limit=1024, env=os.environ.copy(),
        )


def test_process_returns_separate_pipes():
    status, output, error = ga._bounded_process(
        [sys.executable, '-c', "import sys; print('ok'); print('err', file=sys.stderr)"],
        timeout=5, stdout_limit=1024, stderr_limit=1024, env=os.environ.copy(),
    )
    assert status == 0 and output == b'ok\n' and error == b'err\n'


def test_dashboard_reads_only_real_steps_and_artifact_metadata():
    transport = FakeTransport(dashboard_responses())
    reader = ga.GitHubActions(transport=transport)
    state = reader.refresh()
    assert state['availability'] == 'available' and not state['stale']
    assert state['read_only'] and not state['dispatch_enabled']
    assert state['selected_run_id'] == 12
    assert state['jobs'][0]['steps'][0]['name'] in ga.REQUIRED_CI_STEPS
    assert 'archive_download_url' not in state['artifacts'][0]
    assert 'metrics' not in state and 'ci_passed' not in state
    assert transport.calls[2] == ga.BASE + 'runs/12/attempts/1/jobs?per_page=100'
    state['runs'].clear()
    assert reader.snapshot()['runs']


def test_dashboard_caches_failure_and_marks_previous_success_stale():
    clock = [0]
    transport = FakeTransport(dashboard_responses() + [ga.GitHubActionsError('GITHUB_AUTH_REQUIRED')])
    reader = ga.GitHubActions(transport=transport, monotonic=lambda: clock[0])
    good = reader.refresh()
    failed = reader.refresh()
    assert failed['availability'] == 'auth_required' and failed['stale']
    assert failed['last_success_at'] == good['last_success_at']
    assert failed['runs'] == good['runs']
    assert failed['checked_at'] and failed['error_code'] == 'GITHUB_AUTH_REQUIRED'
    calls = len(transport.calls)
    assert reader.snapshot()['stale']
    assert len(transport.calls) == calls


def test_snapshot_is_nonblocking_and_single_flight():
    entered, release = threading.Event(), threading.Event()
    calls = []
    def transport(endpoint):
        calls.append(endpoint)
        entered.set()
        assert release.wait(5)
        raise ga.GitHubActionsError('GITHUB_AUTH_REQUIRED')
    reader = ga.GitHubActions(transport=transport)
    before = time.monotonic()
    assert reader.snapshot()['refreshing']
    assert time.monotonic() - before < 1
    assert entered.wait(2)
    for _ in range(10):
        assert reader.snapshot()['refreshing']
    assert len(calls) == 1
    release.set()
    deadline = time.monotonic() + 3
    while reader.snapshot()['refreshing'] and time.monotonic() < deadline:
        time.sleep(0.01)
    assert reader.snapshot()['availability'] == 'auth_required'
    assert len(calls) == 1


def test_expired_snapshot_starts_one_new_refresh():
    clock = [0]
    transport = FakeTransport(dashboard_responses() + dashboard_responses())
    reader = ga.GitHubActions(transport=transport, monotonic=lambda: clock[0])
    reader.refresh()
    assert len(transport.calls) == 4
    clock[0] = 21
    reader.snapshot()
    deadline = time.monotonic() + 3
    while reader.snapshot()['refreshing'] and time.monotonic() < deadline:
        time.sleep(0.01)
    assert len(transport.calls) == 8


@pytest.mark.parametrize('value', [
    'https://attacker.invalid/lapisUbi/mlsc-lab/actions/runs/12',
    'https://github.com.attacker.invalid/lapisUbi/mlsc-lab/actions/runs/12',
    'https://user@github.com/lapisUbi/mlsc-lab/actions/runs/12',
    'https://github.com/other/repo/actions/runs/12',
    'https://github.com/lapisUbi/mlsc-lab/actions/runs/12?token=bad',
    'javascript:alert(1)',
])
def test_only_expected_github_links_are_exposed(value):
    assert ga._link(value) is None


def test_exact_clean_revision_gate_uses_uncached_gets_and_rechecks_attempt():
    transport = FakeTransport(gate_responses())
    evidence = ga.GitHubActions(transport=transport).require_ci_for_source(SOURCE, BRANCH)
    assert evidence['status'] == 'verified' and evidence['head_sha'] == SHA
    assert evidence['run_id'] == 12 and evidence['run_attempt'] == 1
    assert evidence['job_id'] == 30 and evidence['checked_at']
    assert transport.calls == [
        ga.BASE + f'workflows/ci.yml/runs?head_sha={SHA}&per_page=20',
        ga.BASE + 'runs/12/attempts/1/jobs?per_page=100',
        ga.BASE + 'runs/12',
    ]
    assert evidence['source'] == SOURCE and evidence['source'] is not SOURCE


@pytest.mark.parametrize('source', [
    {**SOURCE, 'dirty': True}, {**SOURCE, 'developmental': True},
    {'code_commit': SHA}, None, {**SOURCE, 'code_commit': 'not-a-commit'},
])
def test_source_errors_block_before_network(source):
    transport = FakeTransport([])
    with pytest.raises(ga.GitHubActionsError):
        ga.GitHubActions(transport=transport).require_ci_for_source(source)
    assert transport.calls == []


@pytest.mark.parametrize('changes', [
    {'head_sha': 'c' * 40}, {'path': '.github/workflows/ait-release.yml'},
    {'event': 'pull_request'}, {'head_branch': 'other'},
])
def test_wrong_revision_workflow_event_or_branch_cannot_authorize(changes):
    transport = FakeTransport([{'total_count': 1, 'workflow_runs': [run(**changes)]}])
    with pytest.raises(ga.GitHubActionsError, match='CI_NOT_FOUND'):
        ga.GitHubActions(transport=transport).require_ci_for_source(SOURCE, BRANCH)


@pytest.mark.parametrize(('status', 'conclusion', 'code'), [
    ('queued', None, 'CI_PENDING'), ('in_progress', None, 'CI_PENDING'),
    ('completed', 'failure', 'CI_FAILED'), ('completed', 'cancelled', 'CI_FAILED'),
    ('completed', 'skipped', 'CI_FAILED'), ('completed', 'neutral', 'CI_FAILED'),
])
def test_non_successful_ci_blocks_before_training(status, conclusion, code):
    transport = FakeTransport([{'total_count': 1, 'workflow_runs': [run(status=status, conclusion=conclusion)]}])
    with pytest.raises(ga.GitHubActionsError, match=code):
        ga.GitHubActions(transport=transport).require_ci_for_source(SOURCE)


def test_newer_failure_cannot_fall_back_to_older_success():
    transport = FakeTransport([{'total_count': 2, 'workflow_runs': [
        run(identifier=12, conclusion='failure'), run(identifier=11),
    ]}])
    with pytest.raises(ga.GitHubActionsError, match='CI_FAILED'):
        ga.GitHubActions(transport=transport).require_ci_for_source(SOURCE)


@pytest.mark.parametrize('kind', ['missing', 'skipped', 'job_failed', 'truncated', 'duplicate'])
def test_missing_skipped_failed_or_truncated_gate_evidence_blocks(kind):
    responses = gate_responses()
    if kind == 'missing':
        responses[1]['jobs'][0]['steps'].pop()
    elif kind == 'skipped':
        responses[1]['jobs'][0]['steps'][0]['conclusion'] = 'skipped'
    elif kind == 'job_failed':
        responses[1]['jobs'][0]['conclusion'] = 'failure'
    elif kind == 'truncated':
        responses[1]['total_count'] = 2
    else:
        responses[1]['jobs'][0]['steps'].append(copy.deepcopy(responses[1]['jobs'][0]['steps'][0]))
    with pytest.raises(ga.GitHubActionsError):
        ga.GitHubActions(transport=FakeTransport(responses)).require_ci_for_source(SOURCE)


@pytest.mark.parametrize('changes', [
    {'attempt': 2}, {'head_sha': 'c' * 40}, {'conclusion': 'failure'}, {'status': 'in_progress'},
])
def test_changed_run_or_rerun_is_rejected(changes):
    responses = gate_responses()
    responses[-1] = run(**changes)
    with pytest.raises(ga.GitHubActionsError):
        ga.GitHubActions(transport=FakeTransport(responses)).require_ci_for_source(SOURCE)


def test_cached_dashboard_success_never_authorizes_on_auth_failure():
    transport = FakeTransport(dashboard_responses() + [ga.GitHubActionsError('GITHUB_AUTH_REQUIRED')])
    reader = ga.GitHubActions(transport=transport)
    assert reader.refresh()['runs'][0]['conclusion'] == 'success'
    with pytest.raises(ga.GitHubActionsError, match='AUTH_REQUIRED'):
        reader.require_ci_for_source(SOURCE)
    assert len(transport.calls) == 5


@pytest.mark.parametrize('payload', [
    {}, {'total_count': 1, 'workflow_runs': 'not-list'},
    {'total_count': True, 'workflow_runs': []},
    {'total_count': 1, 'workflow_runs': [run(identifier=True)]},
    {'total_count': 1, 'workflow_runs': [run(attempt=0)]},
])
def test_malformed_api_data_never_passes_gate(payload):
    with pytest.raises(ga.GitHubActionsError):
        ga.GitHubActions(transport=FakeTransport([payload])).require_ci_for_source(SOURCE)
