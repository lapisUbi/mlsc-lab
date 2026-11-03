"""Two real checkpoints: publisher-job admission and consumer activation."""
from pathlib import Path
import shutil

from .activation import ActiveModel
from .common import Infrastructure,write_json
from .consumer import consume
from .mutation import mutate

def run(fixtures,public_key,policy,request,staging,output):
    fixtures=Path(fixtures); output=Path(output); output.mkdir(parents=True,exist_ok=False)
    alternate=fixtures/'training/alternate/model.skops'; base=fixtures/'templates/base'

    before=output/'tamper-before-publisher'; shutil.copytree(base,before); mutate(before,'model',alternate)
    publisher_block=consume(before,public_key,policy,request,Path(staging)/'publisher-before',mode='C2',verify_only=True)

    after=output/'tamper-after-publisher'; shutil.copytree(base,after)
    publisher_pass=consume(after,public_key,policy,request,Path(staging)/'publisher-after',mode='C2',verify_only=True)
    manager=ActiveModel(); initial=manager.activate(base,public_key,policy,request,Path(staging)/'consumer-initial')
    active_before=manager.status()['active']; mutate(after,'model',alternate)
    rejected_update=manager.activate(after,public_key,policy,request,Path(staging)/'consumer-update'); active_after=manager.status()['active']
    prediction=manager.predict(request)
    ok=publisher_block['outcome']=='admission_rejection' and publisher_pass['outcome']=='success' and initial['activated'] and not rejected_update['activated'] and active_before==active_after and prediction['release_id']==active_before['release_id']
    summary={'schema_version':1,'matched':ok,'checkpoints':{'tamper_before_publisher':{'publisher_verification':publisher_block},'tamper_after_publisher':{'publisher_verification':publisher_pass,'consumer_update':rejected_update,'active_unchanged':active_before==active_after,'prediction':prediction}},'claims':{'publisher_checkpoint':'local reproducible equivalent of a CI job; no external CI configured','consumer_checkpoint':'cryptographic verification and load occur at activation/update from one protected staging snapshot','prediction_checkpoint':'uses verified in-memory model and reports its ID/status; does not repeat cryptographic verification per request'}}
    write_json(output/'summary.json',summary,exclusive=True)
    if not ok: raise Infrastructure('TWO_CHECKPOINT_MISMATCH')
    return summary
