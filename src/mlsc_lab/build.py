from __future__ import annotations
from pathlib import Path
import io
import shutil
import numpy as np
import skops.io as sio
from sklearn.datasets import make_classification
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.linear_model import LogisticRegression
from sklearn.neural_network import MLPClassifier
from .common import ROOT, TRUSTED_TYPES, Infrastructure, read_json, write_json, digest, sha, source_state, unique_id, validate

def classifier_for(algorithm,config):
    if algorithm=='logistic_regression':
        return LogisticRegression(C=config['C'],max_iter=config['max_iter'],random_state=config['model_seed']),{'family':'logistic_regression','hidden_layer_sizes':[],'solver':'lbfgs','max_iter':config['max_iter'],'C':config['C']}
    if algorithm=='mlp_classifier':
        return MLPClassifier(hidden_layer_sizes=(32,16),solver='adam',max_iter=config['max_iter'],random_state=config['model_seed'],early_stopping=True),{'family':'mlp_classifier','hidden_layer_sizes':[32,16],'solver':'adam','max_iter':config['max_iter'],'C':None}
    raise Infrastructure('UNSUPPORTED_ALGORITHM')

def data(path,config):
    path=Path(path); path.parent.mkdir(parents=True,exist_ok=True)
    X,y=make_classification(n_samples=config['rows'],n_features=config['features'],n_informative=6,n_redundant=2,random_state=config['data_seed'])
    output=io.StringIO(); np.savetxt(output,np.column_stack([X,y]),delimiter=',',fmt='%.17g',header=','.join([f'f{i}' for i in range(10)]+['target']),comments='')
    raw=output.getvalue().encode('ascii')
    if path.exists():
        if path.read_bytes()!=raw: raise Infrastructure('EXISTING_DATA_DIFFERS')
    else: path.write_bytes(raw)
    return {'path':str(path),'dataset_sha256':sha(raw),'rows':len(y)}

def train(snapshot,config,output,model_id='synthetic-binary',release_id=None,algorithm='logistic_regression'):
    config=validate(config,'training'); output=Path(output); output.mkdir(parents=True,exist_ok=False)
    before=source_state(); raw=Path(snapshot).read_bytes()
    table=np.loadtxt(io.BytesIO(raw),delimiter=',',skiprows=1)
    if table.shape!=(config['rows'],11) or not np.isfinite(table).all() or set(table[:,-1])!={0,1}: raise Infrastructure('INVALID_TRAINING_DATA')
    Xtrain,Xtest,ytrain,ytest=train_test_split(table[:,:-1],table[:,-1].astype(int),test_size=config['test_size'],random_state=config['split_seed'],stratify=table[:,-1])
    classifier,model_spec=classifier_for(algorithm,config)
    model=Pipeline([('scaler',StandardScaler()),('classifier',classifier)])
    model.fit(Xtrain,ytrain)
    schema={'schema_version':1,'features':[f'f{i}' for i in range(10)],'dtype':'float64','n_features':10}
    write_json(output/'input_schema.json',validate(schema,'input_schema'))
    shutil.copyfile(ROOT/'requirements.lock',output/'requirements.lock')
    sio.dump(model,output/'model.skops')
    unknown=sio.get_untrusted_types(file=output/'model.skops')
    if set(unknown)-set(TRUSTED_TYPES): raise Infrastructure('UNREVIEWED_TRAINING_TYPES')
    restored=sio.load(output/'model.skops',trusted=list(TRUSTED_TYPES))
    request=np.asarray(read_json(ROOT/'configs/request.json','request')['rows'])
    np.testing.assert_array_equal(model.predict(request),restored.predict(request))
    np.testing.assert_allclose(model.predict_proba(request),restored.predict_proba(request),rtol=0,atol=0)
    after=source_state()
    if before!=after: raise Infrastructure('SOURCE_CHANGED_DURING_TRAINING')
    outputs={name:digest(output/name) for name in ['model.skops','input_schema.json','requirements.lock']}
    data_config={k:config[k] for k in ('schema_version','rows','features','data_seed','split_seed','model_seed','test_size')}
    provenance={'schema_version':2,'model_id':model_id,'release_id':release_id or unique_id('release'),'code_commit':before['code_commit'],'source':before,'dataset_sha256':sha(raw),'lock_sha256':outputs['requirements.lock'],'data_config':data_config,'model_spec':model_spec,'builder_id':'local-trusted-builder-v1','run_id':unique_id('training'),'outputs':outputs}
    write_json(output/'provenance.json',validate(provenance,'provenance'))
    write_json(output/'training-record.json',{'provenance':provenance,'provenance_sha256':digest(output/'provenance.json'),'accuracy_synthetic_holdout':float(model.score(Xtest,ytest)),'request_predictions':model.predict(request).tolist(),'request_probabilities':model.predict_proba(request).tolist(),'unknown_types':unknown,'train_rows':len(ytrain),'test_rows':len(ytest),'dataset_path':str(Path(snapshot).absolute())})
    return output

def pack(training,release):
    training,release=Path(training),Path(release)
    record=read_json(training/'training-record.json'); prov=read_json(training/'provenance.json','provenance')
    if record['provenance']!=prov or digest(training/'provenance.json')!=record['provenance_sha256']: raise Infrastructure('TRAINING_METADATA_CHANGED')
    for name,expected in prov['outputs'].items():
        if digest(training/name)!=expected: raise Infrastructure('TRAINING_OUTPUT_CHANGED')
    release.mkdir(parents=True,exist_ok=False); (release/'payload').mkdir()
    for name in [*prov['outputs'],'provenance.json']: shutil.copyfile(training/name,release/'payload'/name)
    return release

def provision_policy(training,path):
    """Only call in trusted build preparation; argument is a training record, never a received release."""
    record=read_json(Path(training)/'training-record.json'); p=record['provenance']
    policy={'schema_version':1,'status':'developmental' if p['source']['developmental'] else 'clean_revision','model_id':p['model_id'],'allowed_release_ids':[p['release_id']],'dataset_sha256':[p['dataset_sha256']],'builder_ids':[p['builder_id']],'input_schema_sha256':p['outputs']['input_schema.json'],'lock_sha256':p['lock_sha256'],'approved_commits':[] if p['source']['developmental'] else [p['code_commit']],'approved_source_digests':[p['source']['tree_sha256']]}
    write_json(path,validate(policy,'policy'),exclusive=True)
    return Path(path)
