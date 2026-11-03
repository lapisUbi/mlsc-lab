"""Small, reproducible Auto MPG regression example from the official UCI archive."""
from __future__ import annotations

from datetime import datetime,timezone
from pathlib import Path
import io
import math
import stat
import urllib.request
import zipfile

import numpy as np
import skops.io as sio
from sklearn.impute import SimpleImputer
from sklearn.linear_model import Ridge
from sklearn.metrics import mean_absolute_error,mean_squared_error,r2_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from .common import Infrastructure,Rejected,digest,read_json,source_state,write_json

AUTO_MPG_URL='https://archive.ics.uci.edu/static/public/9/auto+mpg.zip'
AUTO_MPG_PAGE='https://archive.ics.uci.edu/dataset/9/auto+mpg'
AUTO_MPG_DOI='10.24432/C5859H'
AUTO_MPG_LICENSE='CC BY 4.0'
AUTO_MPG_SHA256='5fc1507522b73b8050d3aa45df51eefe1b666ae5f428a5f1347b6483339f1003'
AUTO_MPG_MEMBER='auto-mpg.data'
FEATURES=('cylinders','displacement','horsepower','weight','acceleration','model_year','origin')
EXPECTED_MEMBERS=frozenset({'Index','auto-mpg.data','auto-mpg.data-original','auto-mpg.names'})
TRUSTED_REGRESSION_TYPES=('numpy.dtype',)

def fetch_auto_mpg(output,record):
    output=Path(output); record=Path(record)
    output.parent.mkdir(parents=True,exist_ok=True); record.parent.mkdir(parents=True,exist_ok=True)
    started=datetime.now(timezone.utc).isoformat(); created=False
    request=urllib.request.Request(AUTO_MPG_URL,headers={'User-Agent':'mlsc-lab-auto-mpg/1'},method='GET')
    try:
        with urllib.request.urlopen(request,timeout=60) as response, output.open('xb') as target:
            created=True; size=0
            while chunk:=response.read(65536):
                size+=len(chunk)
                if size>1024*1024: raise Infrastructure('AUTO_MPG_ARCHIVE_TOO_LARGE')
                target.write(chunk)
            final_url=response.geturl()
            if final_url!=AUTO_MPG_URL: raise Infrastructure('AUTO_MPG_UNSAFE_REDIRECT')
    except Exception:
        if created: output.unlink(missing_ok=True)
        raise
    observed=digest(output)
    if observed!=AUTO_MPG_SHA256:
        output.unlink(missing_ok=True); raise Infrastructure('AUTO_MPG_DIGEST_MISMATCH')
    evidence={'schema_version':1,'status':'verified_official_download','source_url':AUTO_MPG_URL,'final_url':final_url,'download_started_utc':started,'download_completed_utc':datetime.now(timezone.utc).isoformat(),'expected_sha256':AUTO_MPG_SHA256,'observed_sha256':observed,'bytes':output.stat().st_size}
    try: write_json(record,evidence,exclusive=True)
    except Exception:
        output.unlink(missing_ok=True); raise
    return evidence

def verify_auto_mpg(archive,record):
    archive=Path(archive); record=Path(record)
    try: evidence=read_json(record)
    except (Rejected,OSError) as exc: raise Infrastructure('AUTO_MPG_ACQUISITION_MISMATCH') from exc
    required={'schema_version':1,'status':'verified_official_download','source_url':AUTO_MPG_URL,'final_url':AUTO_MPG_URL,'expected_sha256':AUTO_MPG_SHA256,'observed_sha256':AUTO_MPG_SHA256,'bytes':archive.stat().st_size}
    if digest(archive)!=AUTO_MPG_SHA256 or any(evidence.get(k)!=v for k,v in required.items()): raise Infrastructure('AUTO_MPG_ACQUISITION_MISMATCH')
    for name in ('download_started_utc','download_completed_utc'):
        value=evidence.get(name)
        if not isinstance(value,str) or not value: raise Infrastructure('AUTO_MPG_ACQUISITION_MISMATCH')
        try: parsed=datetime.fromisoformat(value)
        except ValueError: raise Infrastructure('AUTO_MPG_ACQUISITION_MISMATCH')
        if parsed.tzinfo is None or parsed.utcoffset()!=timezone.utc.utcoffset(parsed): raise Infrastructure('AUTO_MPG_ACQUISITION_MISMATCH')
    if datetime.fromisoformat(evidence['download_completed_utc'])<datetime.fromisoformat(evidence['download_started_utc']): raise Infrastructure('AUTO_MPG_ACQUISITION_MISMATCH')
    return evidence

def _read_rows(archive):
    archive=Path(archive)
    if archive.stat().st_size>1024*1024: raise Infrastructure('AUTO_MPG_ARCHIVE_TOO_LARGE')
    with zipfile.ZipFile(archive) as z:
        entries=z.infolist()
        if {x.filename for x in entries}!=EXPECTED_MEMBERS: raise Infrastructure('AUTO_MPG_ARCHIVE_LAYOUT')
        for info in entries:
            if info.is_dir() or stat.S_ISLNK(info.external_attr>>16) or info.file_size>128*1024 or info.compress_size<=0 or info.file_size/info.compress_size>20: raise Infrastructure('AUTO_MPG_ARCHIVE_LAYOUT')
        with z.open(AUTO_MPG_MEMBER) as raw:
            rows=[]
            for line in io.TextIOWrapper(raw,encoding='ascii'):
                fields=line.split(maxsplit=8)
                if len(fields)!=9: raise Infrastructure('AUTO_MPG_ROW_FORMAT')
                try:
                    target=float(fields[0]); values=[float(x) if x!='?' else np.nan for x in fields[1:8]]
                except ValueError: raise Infrastructure('AUTO_MPG_NON_NUMERIC')
                if not math.isfinite(target) or any(not (math.isfinite(x) or math.isnan(x)) for x in values): raise Infrastructure('AUTO_MPG_NONFINITE')
                rows.append((values,target))
    if len(rows)!=398: raise Infrastructure('AUTO_MPG_ROW_COUNT')
    return np.asarray([x for x,_ in rows]),np.asarray([y for _,y in rows])

def train_auto_mpg(archive,acquisition_record,output):
    archive=Path(archive); acquisition_record=Path(acquisition_record); output=Path(output)
    output.mkdir(parents=True,exist_ok=False); before=source_state()
    evidence=verify_auto_mpg(archive,acquisition_record); X,y=_read_rows(archive)
    split_seed=4242; test_size=.2
    Xtrain,Xtest,ytrain,ytest=train_test_split(X,y,test_size=test_size,random_state=split_seed)
    model=Pipeline([('imputer',SimpleImputer(strategy='median')),('scaler',StandardScaler()),('regressor',Ridge(alpha=1.0))])
    model.fit(Xtrain,ytrain); predicted=model.predict(Xtest)
    metrics={'mae':float(mean_absolute_error(ytest,predicted)),'rmse':float(math.sqrt(mean_squared_error(ytest,predicted))),'r2':float(r2_score(ytest,predicted))}
    sio.dump(model,output/'model.skops'); unknown=sio.get_untrusted_types(file=output/'model.skops')
    if set(unknown)!=set(TRUSTED_REGRESSION_TYPES): raise Infrastructure('AUTO_MPG_UNREVIEWED_SKOPS_TYPES')
    restored=sio.load(output/'model.skops',trusted=list(TRUSTED_REGRESSION_TYPES)); np.testing.assert_allclose(predicted,restored.predict(Xtest),rtol=0,atol=0)
    write_json(output/'request.json',{'schema_version':1,'features':list(FEATURES),'rows':Xtest[:5].tolist()})
    record={'schema_version':1,'task':'regression','dataset':{'name':'Auto MPG','page':AUTO_MPG_PAGE,'doi':AUTO_MPG_DOI,'license':AUTO_MPG_LICENSE,'archive_sha256':AUTO_MPG_SHA256,'acquisition_record_sha256':digest(acquisition_record),'acquisition_status':evidence['status']},'features':list(FEATURES),'target':'mpg','missing_handling':'horsepower ? converted to NaN; median imputer fit only on train','split':{'method':'random_holdout','seed':split_seed,'test_size':test_size,'train_rows':len(ytrain),'test_rows':len(ytest)},'model':{'family':'ridge','alpha':1.0,'pipeline':['median_imputer','standard_scaler','ridge']},'metrics':metrics,'model_sha256':digest(output/'model.skops'),'source':before,'unknown_types':unknown}
    write_json(output/'training-record.json',record)
    if source_state()!=before: raise Infrastructure('SOURCE_CHANGED_DURING_TRAINING')
    return record
