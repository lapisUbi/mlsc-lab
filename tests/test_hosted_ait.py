"""One hosted run end to end with deterministic API fixtures; never dispatch GitHub."""
import copy
import threading
import time

import pytest

from mlsc_lab import hosted_ait as h
from mlsc_lab import github_actions as ga
from mlsc_lab.manual_ait_dashboard import DashboardState

SHA = 'a' * 40
REQUEST = 'c' * 32
SOURCE = {'code_commit': SHA, 'dirty': False, 'developmental': False, 'tree_sha256': 'b' * 64}
BRANCH = 'feature/linux-cli-live-demo'


def run(**changes):
    value = {'id': 12, 'run_attempt': 1, 'run_number': 1, 'name': 'AIT',
             'display_title': 'AIT ' + REQUEST, 'path': h.WORKFLOW, 'event': 'workflow_dispatch',
             'head_sha': SHA, 'head_branch': BRANCH, 'status': 'completed', 'conclusion': 'success',
             'html_url': f'https://github.com/{ga.REPOSITORY}/actions/runs/12'}
    value.update(changes); return value


def jobs():
    result = []
    for index, name in enumerate((h.GATE_JOB, h.BUILD_JOB), 1):
        names = [step for _, _, job, steps in h.STAGE_SPECS if job == name for step in steps]
        result.append({'id': index, 'name': name, 'status': 'completed', 'conclusion': 'success',
                       'steps': [{'name': step, 'number': number, 'status': 'completed',
                                  'conclusion': 'success', 'started_at': f'2026-11-08T01:{(index-1)*20+number:02}:00Z',
                                  'completed_at': f'2026-11-08T01:{(index-1)*20+number:02}:01Z'}
                                 for number, step in enumerate(names, 1)]})
    return result


class Transport:
    def __init__(self, responses): self.responses = responses; self.calls = []
    def __call__(self, endpoint):
        self.calls.append(endpoint)
        value = self.responses.pop(0)
        if isinstance(value, Exception): raise value
        return copy.deepcopy(value)


def responses(selected=None, job_rows=None, artifacts=None):
    selected = selected or run()
    return [{'total_count': 1, 'workflow_runs': [selected]},
            {'total_count': 2, 'jobs': job_rows if job_rows is not None else jobs()},
            {'total_count': 1, 'artifacts': artifacts if artifacts is not None else [
                {'id': 80, 'name': f'ait-approved-{SHA}-12-1', 'expired': False}]}, selected]


def controller(transport=None, **kwargs):
    return h.HostedAIT(transport=transport or Transport([]), source_reader=lambda: copy.deepcopy(SOURCE),
                       branch_reader=lambda: BRANCH, **kwargs)


def pending(c):
    c.state.update(status='awaiting_run', request_id=REQUEST, sha=SHA, branch=BRANCH)
    return c


def wait_dispatch(c):
    deadline = time.monotonic() + 3
    while c.inflight and time.monotonic() < deadline: time.sleep(.01)
    assert not c.inflight


def test_one_post_is_fixed_to_repo_workflow_sha_request_and_no_secret_extraction(monkeypatch):
    seen = []
    monkeypatch.setenv('GH_DEBUG', 'api')
    monkeypatch.setattr(h, '_bounded_process', lambda argv, **kw: seen.append((argv, kw)) or (0, b'', b''))
    h.GhDispatch()(BRANCH, SHA, REQUEST)
    argv, options = seen[0]
    assert argv[:6] == ['gh', 'api', '--hostname', 'github.com', '--method', 'POST']
    assert ga.BASE + 'workflows/ait-release.yml/dispatches' in argv
    assert 'inputs[expected_sha]=' + SHA in argv and 'inputs[request_id]=' + REQUEST in argv
    assert 'GH_DEBUG' not in options['env']
    assert 'auth' not in argv and 'token' not in argv
    with pytest.raises(ga.GitHubActionsError): h.GhDispatch()('bad\nbranch', SHA, REQUEST)
    assert len(seen) == 1


def test_repeated_clicks_and_restart_never_repeat_uncertain_dispatch(tmp_path):
    sent = []; entered = threading.Event(); release = threading.Event()
    def dispatch(*args):
        sent.append(args); entered.set(); release.wait(3); raise TimeoutError
    path = tmp_path / 'request.json'
    c = controller(dispatcher=dispatch, state_path=path)
    request = c.start(); assert entered.wait(2)
    with pytest.raises(ga.GitHubActionsError, match='PENDING'): c.start()
    release.set(); wait_dispatch(c)
    assert c.state['status'] == 'dispatch_uncertain'
    restored = controller(dispatcher=lambda *_: pytest.fail('duplicate dispatch'), state_path=path)
    assert restored.state['request_id'] == request
    with pytest.raises(ga.GitHubActionsError, match='PENDING'): restored.start()
    assert len(sent) == 1
    c.lease.close()


def test_second_ui_cannot_dispatch_after_first_ui_claims_request(tmp_path):
    path = tmp_path / 'request.json'
    first = controller(dispatcher=lambda *_: None, state_path=path)
    second = controller(dispatcher=lambda *_: pytest.fail('second dispatch'), state_path=path)
    first.start(); wait_dispatch(first)
    with pytest.raises(ga.GitHubActionsError, match='OTHER_UI_ACTIVE'): second.start()
    first.lease.close()


@pytest.mark.parametrize('change', [{'dirty': True}, {'developmental': True}, {'code_commit': 'bad'}])
def test_dirty_or_unbound_source_never_dispatches(change):
    c = controller(dispatcher=lambda *_: pytest.fail('dispatch'))
    c.source_reader = lambda: {**SOURCE, **change}
    with pytest.raises(ga.GitHubActionsError, match='CLEAN_RESTART'): c.start()


def test_unified_success_reads_one_run_and_attempt_and_exact_artifact():
    transport = Transport(responses())
    result = pending(controller(transport)).refresh()
    assert result['status'] == 'success' and not result['stale']
    assert result['run_id'] == 12 and result['run_attempt'] == 1
    assert [x['key'] for x in result['stages']] == ['ci','dataset','training','quality','sign','c2','result']
    assert all(x['status'] == 'success' for x in result['stages'])
    assert transport.calls[1] == ga.BASE + 'runs/12/attempts/1/jobs?per_page=100'
    assert result['artifact']['id'] == 80


@pytest.mark.parametrize('changes', [{'head_sha': 'd'*40}, {'head_branch': 'other'},
                                    {'event': 'push'}, {'path': '.github/workflows/ci.yml'}])
def test_mismatched_run_never_shows_success(changes):
    c = pending(controller(Transport(responses(run(**changes)))))
    state = c.refresh()
    assert state['stale'] and state['error_code'] == 'GITHUB_HOSTED_RUN_IDENTITY_MISMATCH'
    assert state['status'] != 'success'


def test_attempt_change_invalidates_prior_success():
    c = pending(controller(Transport(responses())))
    assert c.refresh()['status'] == 'success'
    c.transport.responses = [run(run_attempt=2)]
    state = c.refresh()
    assert state['stale'] and state['error_code'] == 'GITHUB_HOSTED_RUN_ATTEMPT_CHANGED'


def test_read_race_fails_closed():
    values = responses(); values[-1] = run(status='in_progress', conclusion=None)
    state = pending(controller(Transport(values))).refresh()
    assert state['stale'] and state['error_code'] == 'GITHUB_HOSTED_RUN_CHANGED_DURING_READ'


@pytest.mark.parametrize('kind', ['missing_step', 'skipped', 'duplicate', 'wrong_artifact', 'expired', 'truncated'])
def test_missing_or_untrusted_evidence_never_yields_success(kind):
    values = responses()
    if kind == 'missing_step': values[1]['jobs'][1]['steps'].pop(2)
    elif kind == 'skipped': values[1]['jobs'][1]['steps'][2]['conclusion'] = 'skipped'
    elif kind == 'duplicate': values[1]['jobs'][1]['steps'].append(copy.deepcopy(values[1]['jobs'][1]['steps'][0]))
    elif kind == 'wrong_artifact': values[2]['artifacts'][0]['name'] += '-wrong-attempt'
    elif kind == 'expired': values[2]['artifacts'][0]['expired'] = True
    else: values[1]['total_count'] = 3
    state = pending(controller(Transport(values))).refresh()
    assert state['status'] != 'success'


def test_failed_ci_blocks_all_following_stages_even_if_api_claims_success():
    rows = jobs(); rows[0]['conclusion'] = 'failure'; rows[0]['steps'][2]['conclusion'] = 'failure'
    stages = h.stages_from_jobs(run(conclusion='failure'), ga._jobs({'total_count':2,'jobs':rows})[0])
    assert stages[0]['status'] == 'failure'
    assert all(s['status'] != 'success' for s in stages[1:])


def test_network_failure_preserves_evidence_as_stale_without_local_fallback():
    c = pending(controller(Transport(responses())))
    good = c.refresh(); c.transport.responses = [ga.GitHubActionsError('GITHUB_NETWORK_ERROR')]
    bad = c.refresh()
    assert bad['stale'] and bad['stages'] == good['stages']
    assert bad['error_code'] == 'GITHUB_NETWORK_ERROR'


def test_hosted_action_calls_only_controller_not_local_runner():
    calls=[]
    c=controller(dispatcher=lambda *args: calls.append(args))
    class Reader:
        def snapshot(self): return {}
    app=DashboardState(runner=lambda **_: pytest.fail('local training'), github=Reader(),
                       source_reader=lambda: copy.deepcopy(SOURCE), history_reader=lambda: [],hosted=c)
    request=app.start('run'); wait_dispatch(c)
    assert calls[0][2] == request and app.job is None


def test_reversed_actual_step_order_cannot_be_shown_successful():
    rows = jobs()
    for job in rows:
        for step in job['steps']: step['number'] = 100 - step['number']
    state = pending(controller(Transport(responses(job_rows=rows)))).refresh()
    assert state['status'] != 'success'
    assert any(s['status'] == 'invalid_evidence' for s in state['stages'])


def test_training_started_before_ci_finished_cannot_pass():
    rows = jobs(); rows[1]['steps'][0]['started_at'] = '2026-11-08T01:00:00Z'
    state = pending(controller(Transport(responses(job_rows=rows)))).refresh()
    assert state['status'] != 'success' and state['stages'][1]['status'] == 'invalid_evidence'


def test_verified_run_id_recovery_is_read_only_and_identity_checked():
    values=responses(); values[0]=run()
    c=pending(controller(Transport(values),dispatcher=lambda *_: pytest.fail('dispatch')))
    assert c.bind_run(12)['status']=='success'
    assert c.transport.calls[0]==ga.BASE+'runs/12'
    bad=controller(Transport([run(head_sha='d'*40)])); pending(bad)
    with pytest.raises(ga.GitHubActionsError,match='IDENTITY_MISMATCH'): bad.bind_run(12)
    assert bad.state['run_id'] is None


def test_readonly_second_ui_cannot_overwrite_new_owner_request(tmp_path):
    from mlsc_lab.common import read_json
    path=tmp_path/'request.json'
    first=pending(controller(Transport(responses()),dispatcher=lambda *_:None,state_path=path))
    first.refresh()
    second=controller(Transport([run(),*responses()[1:]]),state_path=path)
    newest=first.start(); wait_dispatch(first)
    second.refresh()
    assert read_json(path)['request_id']==newest
    first.lease.close()


def test_direct_local_action_is_blocked_while_hosted_request_is_pending():
    class Reader:
        def snapshot(self): return {}
    c=pending(controller(Transport([ga.GitHubActionsError('GITHUB_NETWORK_ERROR')])))
    app=DashboardState(github=Reader(),hosted=c,source_reader=lambda:copy.deepcopy(SOURCE),history_reader=lambda:[],runner=lambda **_:pytest.fail('local fallback'))
    with pytest.raises(h.Infrastructure,match='HOSTED_REQUEST_PENDING'):
        app.start('local_demo')
