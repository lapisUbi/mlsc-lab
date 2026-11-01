"""Bounded, reproducible RT-IoT2022 preparation and two-classifier training."""
from __future__ import annotations

from pathlib import Path
import csv
from datetime import datetime,timezone
import io
import json
import math
import random
import shutil
import stat
import urllib.request
import zipfile

import numpy as np
import skops.io as sio
from sklearn.metrics import accuracy_score, confusion_matrix, precision_recall_fscore_support
from sklearn.model_selection import GroupShuffleSplit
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
ATTACK_LABELS=frozenset({'ARP_poisioning','DDOS_Slowloris','DOS_SYN_Hping','Metasploit_Brute_Force_SSH','NMAP_FIN_SCAN','NMAP_OS_DETECTION','NMAP_TCP_scan','NMAP_UDP_SCAN','NMAP_XMAS_TREE_SCAN'})
OFFICIAL_ARCHIVE_SHA256='bcaa24d62abbb1215be576d5cf9c02dfcb0bb7c4c2f5a00e03055afaa1ed109e'

def _utc_timestamp(value):
    if not isinstance(value,str) or not value.strip(): raise Infrastructure('DATASET_ACQUISITION_RECORD_MISMATCH')
    try: parsed=datetime.fromisoformat(value)
    except ValueError: raise Infrastructure('DATASET_ACQUISITION_RECORD_MISMATCH')
    if parsed.tzinfo is None or parsed.utcoffset()!=timezone.utc.utcoffset(parsed): raise Infrastructure('DATASET_ACQUISITION_RECORD_MISMATCH')
    return parsed

def fetch_official(output,record):
    """Download the one reviewed HTTPS object and retain acquisition evidence."""
    output=Path(output); record=Path(record); output.parent.mkdir(parents=True,exist_ok=True); record.parent.mkdir(parents=True,exist_ok=True)
    started=datetime.now(timezone.utc).isoformat()
    request=urllib.request.Request(SOURCE_URL,headers={'User-Agent':'mlsc-lab-dataset-fetch/1'},method='GET')
    created=False
    try:
        with urllib.request.urlopen(request,timeout=120) as response, output.open('xb') as target:
            created=True
            size=0
            while chunk:=response.read(65536):
                size+=len(chunk)
                if size>5*1024*1024: raise Infrastructure('DATASET_ARCHIVE_TOO_LARGE')
                target.write(chunk)
            final_url=response.geturl()
            if final_url!=SOURCE_URL:
                raise Infrastructure('OFFICIAL_DATASET_UNSAFE_REDIRECT')
            headers={k:response.headers.get(k) for k in ('ETag','Last-Modified','Content-Length') if response.headers.get(k) is not None}
    except Exception:
        if created: output.unlink(missing_ok=True)
        raise
    observed=digest(output)
    if observed!=OFFICIAL_ARCHIVE_SHA256:
        output.unlink(missing_ok=True); raise Infrastructure('OFFICIAL_DATASET_DIGEST_MISMATCH')
    evidence={'schema_version':1,'status':'verified_official_download','source_url':SOURCE_URL,'final_url':final_url,'download_started_utc':started,'download_completed_utc':datetime.now(timezone.utc).isoformat(),'expected_sha256':OFFICIAL_ARCHIVE_SHA256,'observed_sha256':observed,'bytes':output.stat().st_size,'http_response_headers':headers}
    try: write_json(record,evidence,exclusive=True)
    except Exception:
        output.unlink(missing_ok=True)
        raise
    return evidence

def prepare_sample(archive,output,record,seed=20261101,per_class=10000,acquisition_record=None):
    archive=Path(archive); output=Path(output); record=Path(record); archive_sha=digest(archive)
    if not 100<=per_class<=20000: raise Infrastructure('INVALID_SAMPLE_SIZE')
    if archive.stat().st_size>5*1024*1024: raise Infrastructure('DATASET_ARCHIVE_TOO_LARGE')
    acquisition={'status':'unverified_local_input','record_sha256':None}
    if acquisition_record is not None:
        acquisition_record=Path(acquisition_record); observed=json.loads(acquisition_record.read_text())
        required={'schema_version':1,'status':'verified_official_download','source_url':SOURCE_URL,'final_url':SOURCE_URL,'expected_sha256':OFFICIAL_ARCHIVE_SHA256,'observed_sha256':OFFICIAL_ARCHIVE_SHA256,'bytes':archive.stat().st_size}
        if any(observed.get(k)!=v for k,v in required.items()): raise Infrastructure('DATASET_ACQUISITION_RECORD_MISMATCH')
        if archive_sha!=OFFICIAL_ARCHIVE_SHA256: raise Infrastructure('DATASET_ACQUISITION_RECORD_MISMATCH')
        started=_utc_timestamp(observed.get('download_started_utc')); completed=_utc_timestamp(observed.get('download_completed_utc'))
        if completed<started: raise Infrastructure('DATASET_ACQUISITION_RECORD_MISMATCH')
        acquisition={'status':'verified_official_download','record_sha256':digest(acquisition_record),'source_url':observed['source_url'],'final_url':observed['final_url'],'download_started_utc':observed['download_started_utc'],'download_completed_utc':observed['download_completed_utc']}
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
                label_name=row.get('Attack_type')
                if label_name in NORMAL_LABELS: label=0
                elif label_name in ATTACK_LABELS: label=1
                else: raise Infrastructure('DATASET_UNKNOWN_OR_MISSING_LABEL')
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
    metadata={'schema_version':2,'dataset_reference':{'name':'RT-IoT2022','page':DATASET_PAGE,'doi':DOI,'license':LICENSE,'citation':CITATION},'acquisition':acquisition,'archive':{'sha256':archive_sha,'bytes':archive.stat().st_size,'member':MEMBER,'member_uncompressed_bytes':info.file_size},'source_label_counts':source_labels,'binary_mapping':{'normal':sorted(NORMAL_LABELS),'attack':sorted(ATTACK_LABELS),'unknown_or_missing':'reject'},'features':list(FEATURES),'missing_nonfinite_and_unknown_label_handling':'strict rejection; none observed','sampling':{'method':'per-class reservoir then deterministic shuffle','seed':seed,'per_class':per_class,'rows':len(rows)},'sample_sha256':digest(output),'sample_bytes':output.stat().st_size}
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
    keys=[tuple(row) for row in X]
    group_labels={}
    for key,label in zip(keys,y): group_labels.setdefault(key,set()).add(int(label))
    conflicting={key for key,labels in group_labels.items() if len(labels)>1}
    keep=np.asarray([key not in conflicting for key in keys])
    removed_rows=int((~keep).sum()); X=X[keep]; y=y[keep]; keys=[key for key,ok in zip(keys,keep) if ok]
    if set(y)!={0,1}: raise Infrastructure('CONFLICT_FILTER_REMOVED_CLASS')
    group_ids={key:index for index,key in enumerate(dict.fromkeys(keys))}; groups=np.asarray([group_ids[key] for key in keys])
    train_index,test_index=next(GroupShuffleSplit(n_splits=1,test_size=test_size,random_state=split_seed).split(X,y,groups))
    Xtrain,Xtest,ytrain,ytest=X[train_index],X[test_index],y[train_index],y[test_index]
    train_groups=set(groups[train_index]); test_groups=set(groups[test_index]); overlap=len(train_groups&test_groups)
    if overlap: raise Infrastructure('GROUP_SPLIT_OVERLAP')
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
    dataset_meta=json.loads(dataset_record.read_text())
    if dataset_meta.get('sample_sha256')!=sha(raw): raise Infrastructure('DATASET_RECORD_MISMATCH')
    split={'method':'group_shuffle_split','group_key':'exact 10-feature vector','split_seed':split_seed,'requested_test_size':test_size,'sample_rows_before_conflict_filter':len(table),'sample_rows_after_conflict_filter':len(y),'unique_feature_groups_before_filter':len(group_labels),'conflicting_groups_removed':len(conflicting),'conflicting_rows_removed':removed_rows,'train_rows':len(ytrain),'test_rows':len(ytest),'train_groups':len(train_groups),'test_groups':len(test_groups),'group_overlap_count':overlap}
    provenance={'schema_version':4,'model_id':model_id or f'rt-iot2022-{algorithm}-group-split','release_id':release_id or unique_id(algorithm),'code_commit':before['code_commit'],'source':before,'dataset_sha256':sha(raw),'lock_sha256':outputs['requirements.lock'],'group_data_config':{'dataset':'RT-IoT2022','dataset_record_sha256':digest(dataset_record),'source_archive_sha256':dataset_meta['archive']['sha256'],'archive_origin_status':dataset_meta['acquisition']['status'],'sample_seed':dataset_meta['sampling']['seed'],'split':split,'features':list(FEATURES),'target':'binary Attack_type: explicit normal=0 and attack=1 allowlists; unknown=reject'},'model_spec':model_spec,'builder_id':'local-trusted-builder-v1','run_id':unique_id('training'),'outputs':outputs}
    write_json(output/'provenance.json',validate(provenance,'provenance'))
    record={'provenance':provenance,'provenance_sha256':digest(output/'provenance.json'),'quality_holdout':{'methodology':'group-separated exact-feature-vector holdout; not device/session/time generalization','accuracy':float(accuracy_score(ytest,predicted)),'precision_attack':float(precision),'recall_attack':float(recall),'f1_attack':float(f1),'confusion_matrix_labels_0_1':matrix},'split_diagnostics':split,'unknown_types':unknown,'train_rows':len(ytrain),'test_rows':len(ytest),'class_counts_train':np.bincount(ytrain,minlength=2).tolist(),'class_counts_test':np.bincount(ytest,minlength=2).tolist(),'dataset_path':str(sample.absolute()),'dataset_record_path':str(dataset_record.absolute()),'request_path':str((output/'request.json').absolute())}
    write_json(output/'training-record.json',record)
    return output
