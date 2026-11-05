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
    legitimate=manager.activate(fixtures/'templates/update',public_key,fixtures/'policies/update.json',request,Path(staging)/'consumer-legitimate-update'); active_updated=manager.status()['active']
    before_rejected=publisher_block['outcome']=='admission_rejection' and publisher_block['reason']=='SIGNATURE_OR_INTEGRITY_INVALID'
    after_rejected=rejected_update['attempt']['outcome']=='admission_rejection' and rejected_update['attempt']['reason']=='SIGNATURE_OR_INTEGRITY_INVALID'
    distinct_update=legitimate['activated'] and active_updated['release_sha256']!=active_before['release_sha256'] and active_updated['release_id']!=active_before['release_id']
    ok=before_rejected and publisher_pass['outcome']=='success' and initial['activated'] and after_rejected and active_before==active_after and prediction['release_id']==active_before['release_id'] and distinct_update
    summary={'schema_version':1,'matched':ok,'checkpoints':{'tamper_before_publisher':{'publisher_verification':publisher_block,'expected_specific_rejection':before_rejected},'tamper_after_publisher':{'publisher_verification':publisher_pass,'consumer_update':rejected_update,'expected_specific_rejection':after_rejected,'active_unchanged':active_before==active_after,'prediction':prediction},'legitimate_distinct_update':{'activation':legitimate,'previous_release_sha256':active_before['release_sha256'],'new_release_sha256':active_updated['release_sha256'],'distinct_release':distinct_update}},'claims':{'publisher_checkpoint':'local reproduction of publisher admission; GitHub CI separately invokes the same MLSC C2 gate with synthetic fixtures','consumer_checkpoint':'cryptographic verification and load occur at activation/update from one protected staging snapshot','prediction_checkpoint':'uses verified in-memory model and reports its ID/status; does not repeat cryptographic verification per request','infrastructure_failure':'never counted as tamper detection'}}
    write_json(output/'summary.json',summary,exclusive=True)
    if not ok: raise Infrastructure('TWO_CHECKPOINT_MISMATCH')
    return summary
