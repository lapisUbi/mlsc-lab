from pathlib import Path
import shutil

from mlsc_lab.activation import ActiveModel
from mlsc_lab.mutation import mutate
from mlsc_lab.pipeline_check import run as pipeline_check
from mlsc_lab.prediction_demo import State

ROOT=Path(__file__).resolve().parents[1]

def test_rejected_update_keeps_verified_active_model(lab,tmp_path):
    manager=ActiveModel(); request=ROOT/'configs/request.json'; policy=lab/'fixtures/policies/current.json'; public=lab/'keys/public.pem'; base=lab/'fixtures/templates/base'
    activated=manager.activate(base,public,policy,request,tmp_path/'initial'); assert activated['activated']
    before=manager.status()['active']; update=tmp_path/'update'; shutil.copytree(base,update); mutate(update,'model',lab/'fixtures/training/alternate/model.skops')
    rejected=manager.activate(update,public,policy,request,tmp_path/'update-staging'); after=manager.status()['active']
    assert not rejected['activated'] and rejected['attempt']['outcome']=='admission_rejection' and before==after
    prediction=manager.predict(request); assert prediction['release_id']==before['release_id'] and prediction['verification_status']=='verified_at_activation' and not prediction['cryptographic_check_per_prediction']

def test_two_real_checkpoints(lab,tmp_path):
    summary=pipeline_check(lab/'fixtures',lab/'keys/public.pem',lab/'fixtures/policies/current.json',ROOT/'configs/request.json',tmp_path/'staging',tmp_path/'output')
    assert summary['matched'] and summary['checkpoints']['tamper_after_publisher']['active_unchanged']

def test_prediction_state_actions(lab,tmp_path):
    state=State(lab/'fixtures',lab/'keys/public.pem',lab/'fixtures/policies/current.json',ROOT/'configs/request.json',tmp_path/'staging',tmp_path/'runs')
    assert state.action('predict')['ok']
    result=state.action('tampered_update'); assert result['ok'] and result['active_unchanged'] and not result['update']['activated']
