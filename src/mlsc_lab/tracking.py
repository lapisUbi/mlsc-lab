"""Local MLflow tracking with a SQLite backend and loopback-only UI."""
from pathlib import Path
import importlib.util

from .common import ROOT,Infrastructure

def available(): return importlib.util.find_spec('mlflow') is not None

def paths():
    root=ROOT/'.local/mlflow'; return root,root/'mlflow.db',root/'artifacts'

def log_run(experiment,run_name,params,metrics,tags,artifacts):
    if not available(): raise Infrastructure('MLFLOW_NOT_INSTALLED_RUN_MLSC_SETUP')
    import mlflow
    root,database,artifact_root=paths(); root.mkdir(parents=True,exist_ok=True,mode=0o700); artifact_root.mkdir(parents=True,exist_ok=True)
    mlflow.set_tracking_uri(f'sqlite:///{database}')
    client=mlflow.MlflowClient(); existing=client.get_experiment_by_name(experiment)
    experiment_id=existing.experiment_id if existing else client.create_experiment(experiment,artifact_location=str(artifact_root/experiment))
    with mlflow.start_run(experiment_id=experiment_id,run_name=run_name) as run:
        mlflow.log_params({k:str(v) for k,v in params.items()}); mlflow.log_metrics(metrics); mlflow.set_tags({k:str(v) for k,v in tags.items()})
        for artifact in artifacts: mlflow.log_artifact(str(artifact))
        return {'run_id':run.info.run_id,'experiment_id':run.info.experiment_id,'tracking_uri':f'sqlite:///{database}','artifact_root':str(artifact_root)}

def server_argv(port=5000):
    if not available(): raise Infrastructure('MLFLOW_NOT_INSTALLED_RUN_MLSC_SETUP')
    root,database,artifact_root=paths(); root.mkdir(parents=True,exist_ok=True,mode=0o700); artifact_root.mkdir(parents=True,exist_ok=True)
    return [str(ROOT/'.venv/bin/mlflow'),'server','--host','127.0.0.1','--port',str(port),'--backend-store-uri',f'sqlite:///{database}','--default-artifact-root',str(artifact_root)]
