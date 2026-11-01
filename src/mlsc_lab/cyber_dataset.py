"""Bounded, reproducible RT-IoT2022 preparation and two-classifier training."""
from __future__ import annotations

from pathlib import Path
import csv
import io
import math
import random
import shutil
import stat
import zipfile

import numpy as np
import skops.io as sio
from sklearn.metrics import accuracy_score, confusion_matrix, precision_recall_fscore_support
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from .build import classifier_for
from .common import ROOT, TRUSTED_TYPES, Infrastructure, digest, sha, source_state, unique_id, validate, write_json

SOURCE_URL='https://archive.ics.uci.edu/static/public/942/rt-iot2022.zip'
DATASET_PAGE='https://archive.ics.uci.edu/dataset/942/rt-iot2022'
DOI='10.24432/C5P338'
LICENSE='CC BY 4.0'
CITATION='S., B. & Nagapadma, R. (2023). RT-IoT2022 [Dataset]. UCI Machine Learning Repository. https://doi.org/10.24432/C5P338.'
MEMBER='RT_IOT2022'
FEATURES=('id.orig_p','id.resp_p','flow_duration','fwd_pkts_tot','bwd_pkts_tot','fwd_data_pkts_tot','bwd_data_pkts_tot','fwd_pkts_per_sec','bwd_pkts_per_sec','flow_pkts_per_sec')
NORMAL_LABELS=frozenset({'Thing_Speak','MQTT_Publish','Wipro_bulb'})

def prepare_sample(archive,output,record,seed=20261101,per_class=10000):
    archive=Path(archive); output=Path(output); record=Path(record)
    if not 100<=per_class<=20000: raise Infrastructure('INVALID_SAMPLE_SIZE')
    if archive.stat().st_size>5*1024*1024: raise Infrastructure('DATASET_ARCHIVE_TOO_LARGE')
    with zipfile.ZipFile(archive) as z:
        entries=z.infolist()
        if len(entries)!=1 or entries[0].filename!=MEMBER or entries[0].is_dir() or stat.S_ISLNK(entries[0].external_attr>>16): raise Infrastructure('UNSAFE_DATASET_ARCHIVE')
        info=entries[0]
        if info.file_size>64*1024*1024 or info.compress_size<=0 or info.file_size/info.compress_size>20: raise Infrastructure('DATASET_EXPANSION_LIMIT')
        with z.open(info) as raw:
            reader=csv.DictReader(io.TextIOWrapper(raw,encoding='utf-8-sig',newline=''))
            if reader.fieldnames is None or not set(FEATURES+('Attack_type',))<=set(reader.fieldnames): raise Infrastructure('DATASET_SCHEMA_MISMATCH')
            rng=random.Random(seed); reservoirs={0:[],1:[]}; seen={0:0,1:0}; source_labels={}
            for row in reader:
                label_name=row['Attack_type']; label=0 if label_name in NORMAL_LABELS else 1
                source_labels[label_name]=source_labels.get(label_name,0)+1
                try: values=[float(row[name]) for name in FEATURES]
                except (TypeError,ValueError): raise Infrastructure('DATASET_NON_NUMERIC_VALUE')
                if not all(math.isfinite(v) for v in values): raise Infrastructure('DATASET_NONFINITE_VALUE')
                seen[label]+=1; bucket=reservoirs[label]
                normalized=[format(v,'.17g') for v in values]+[str(label)]
                if len(bucket)<per_class: bucket.append(normalized)
                else:
                    index=rng.randrange(seen[label])
                    if index<per_class: bucket[index]=normalized
    if any(len(reservoirs[x])<per_class for x in (0,1)): raise Infrastructure('DATASET_CLASS_TOO_SMALL')
    rows=reservoirs[0]+reservoirs[1]; random.Random(seed+1).shuffle(rows)
    output.parent.mkdir(parents=True,exist_ok=True)
    with output.open('x',newline='',encoding='ascii') as f:
        writer=csv.writer(f,lineterminator='\n'); writer.writerow([*FEATURES,'target']); writer.writerows(rows)
    metadata={'schema_version':1,'dataset':'RT-IoT2022','dataset_page':DATASET_PAGE,'source_url':SOURCE_URL,'doi':DOI,'license':LICENSE,'citation':CITATION,'retrieved_utc':'2026-11-01','archive_sha256':digest(archive),'archive_bytes':archive.stat().st_size,'member':MEMBER,'member_uncompressed_bytes':info.file_size,'source_label_counts':source_labels,'binary_mapping':{'normal':sorted(NORMAL_LABELS),'attack':'all other Attack_type values'},'features':list(FEATURES),'missing_and_nonfinite_handling':'strict rejection; none observed','sampling':{'method':'per-class reservoir then deterministic shuffle','seed':seed,'per_class':per_class,'rows':len(rows)},'sample_sha256':digest(output),'sample_bytes':output.stat().st_size}
    write_json(record,metadata,exclusive=True)
    return metadata

def train_sample(sample,dataset_record,output,algorithm,model_id=None,release_id=None):
    sample=Path(sample); dataset_record=Path(dataset_record); output=Path(output)
    output.mkdir(parents=True,exist_ok=False)
    before=source_state(); raw=sample.read_bytes(); lines=raw.splitlines()
    if not lines or lines[0].decode('ascii').split(',')!=[*FEATURES,'target']: raise Infrastructure('DATASET_SAMPLE_SCHEMA_MISMATCH')
    table=np.loadtxt(io.BytesIO(raw),delimiter=',',skiprows=1)
    if table.ndim!=2 or table.shape[1]!=11 or not np.isfinite(table).all() or set(table[:,-1])!={0,1}: raise Infrastructure('INVALID_TRAINING_DATA')
    X=table[:,:-1]; y=table[:,-1].astype(int)
    split_seed=4242; model_seed=4343; test_size=0.25
    Xtrain,Xtest,ytrain,ytest=train_test_split(X,y,test_size=test_size,random_state=split_seed,stratify=y)
    cfg={'C':1.0,'max_iter':500,'model_seed':model_seed}
    classifier,model_spec=classifier_for(algorithm,cfg)
    model=Pipeline([('scaler',StandardScaler()),('classifier',classifier)])
    model.fit(Xtrain,ytrain)
    predicted=model.predict(Xtest); precision,recall,f1,_=precision_recall_fscore_support(ytest,predicted,average='binary',zero_division=0)
    matrix=confusion_matrix(ytest,predicted,labels=[0,1]).tolist()
    schema={'schema_version':1,'features':list(FEATURES),'dtype':'float64','n_features':10}
    write_json(output/'input_schema.json',validate(schema,'input_schema'))
    shutil.copyfile(ROOT/'requirements.lock',output/'requirements.lock'); sio.dump(model,output/'model.skops')
    unknown=sio.get_untrusted_types(file=output/'model.skops')
    if set(unknown)-set(TRUSTED_TYPES): raise Infrastructure('UNREVIEWED_TRAINING_TYPES')
    restored=sio.load(output/'model.skops',trusted=list(TRUSTED_TYPES))
    np.testing.assert_array_equal(predicted,restored.predict(Xtest))
    request={'schema_version':1,'features':list(FEATURES),'rows':Xtest[:5].tolist()}
    write_json(output/'request.json',validate(request,'request'))
    after=source_state()
    if before!=after: raise Infrastructure('SOURCE_CHANGED_DURING_TRAINING')
    outputs={name:digest(output/name) for name in ('model.skops','input_schema.json','requirements.lock')}
    dataset_meta=__import__('json').loads(dataset_record.read_text())
    if dataset_meta.get('sample_sha256')!=sha(raw): raise Infrastructure('DATASET_RECORD_MISMATCH')
    provenance={'schema_version':3,'model_id':model_id or f'rt-iot2022-{algorithm}','release_id':release_id or unique_id(algorithm),'code_commit':before['code_commit'],'source':before,'dataset_sha256':sha(raw),'lock_sha256':outputs['requirements.lock'],'external_data_config':{'dataset':'RT-IoT2022','dataset_record_sha256':digest(dataset_record),'source_archive_sha256':dataset_meta['archive_sha256'],'sample_seed':dataset_meta['sampling']['seed'],'sample_rows':len(y),'split_seed':split_seed,'test_size':test_size,'features':list(FEATURES),'target':'binary Attack_type: normal=0, attack=1'},'model_spec':model_spec,'builder_id':'local-trusted-builder-v1','run_id':unique_id('training'),'outputs':outputs}
    write_json(output/'provenance.json',validate(provenance,'provenance'))
    record={'provenance':provenance,'provenance_sha256':digest(output/'provenance.json'),'quality_holdout':{'accuracy':float(accuracy_score(ytest,predicted)),'precision_attack':float(precision),'recall_attack':float(recall),'f1_attack':float(f1),'confusion_matrix_labels_0_1':matrix},'unknown_types':unknown,'train_rows':len(ytrain),'test_rows':len(ytest),'class_counts_train':np.bincount(ytrain,minlength=2).tolist(),'class_counts_test':np.bincount(ytest,minlength=2).tolist(),'dataset_path':str(sample.absolute()),'request_path':str((output/'request.json').absolute())}
    write_json(output/'training-record.json',record)
    return output
