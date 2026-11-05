"""Bounded AIT-LDS v2.1 DNS security-log preparation and classification."""
from __future__ import annotations

from datetime import datetime,timezone
from pathlib import Path,PurePosixPath
import csv
import hashlib
import io
import math
import random
import re
import shutil
import stat
import urllib.request
import zipfile

import numpy as np
import skops.io as sio
from sklearn.metrics import accuracy_score,confusion_matrix,precision_recall_fscore_support
from sklearn.model_selection import GroupShuffleSplit
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from .build import classifier_for
from .common import ROOT,TRUSTED_TYPES,Infrastructure,Rejected,digest,parse_json,read_json,sha,source_state,unique_id,validate,write_json

RECORD='19483937'
ARCHIVE='russellmitchell_no-pcaps.zip'
URL=f'https://zenodo.org/records/{RECORD}/files/{ARCHIVE}?download=1'
PAGE=f'https://zenodo.org/records/{RECORD}'
DOI='10.5281/zenodo.19483937'
LICENSE='Open dataset; cite the AIT-LDS papers and record (Zenodo page does not state a standard SPDX license)'
BYTES=522084364
MD5='abb43a46c70939ad9f98669e3510d2b7'
SHA256='51a03f51daea0fbbdcfe9b8abe0dbbe10633716f4f98074f861204a162ee1978'
LOG_MEMBER='gather/inet-firewall/logs/dnsmasq.log'
LABEL_MEMBER='labels/inet-firewall/logs/dnsmasq.log'
FEATURES=('line_length','token_count','digit_count','alpha_count','dot_count','hyphen_count','slash_count','star_count','is_query','is_reply')
DOMAIN=re.compile(r'\]: (?:query\[[^]]+\]|forwarded|reply|cached) (\S+) (?:from|to|is) ')

def _md5(path):
    h=hashlib.md5(usedforsecurity=False)
    with Path(path).open('rb') as f:
        while chunk:=f.read(1024*1024): h.update(chunk)
    return h.hexdigest()

def _official_file(archive):
    archive=Path(archive)
    return archive.is_file() and archive.stat().st_size==BYTES and _md5(archive)==MD5 and digest(archive)==SHA256

def record_existing(archive,record):
    archive=Path(archive); record=Path(record)
    if not _official_file(archive): raise Infrastructure('AIT_ARCHIVE_DIGEST_MISMATCH')
    evidence={'schema_version':1,'status':'verified_official_file','source_url':URL,'record_url':PAGE,'expected_bytes':BYTES,'observed_bytes':archive.stat().st_size,'expected_md5':MD5,'observed_md5':_md5(archive),'observed_sha256':digest(archive),'verified_utc':datetime.now(timezone.utc).isoformat(),'evidence_note':'Existing file was observed and matched Zenodo size/MD5 plus locally recorded SHA-256; no download start time is claimed.'}
    write_json(record,evidence,exclusive=True); return evidence

def fetch(output,record):
    output=Path(output); record=Path(record); output.parent.mkdir(parents=True,exist_ok=True); record.parent.mkdir(parents=True,exist_ok=True)
    started=datetime.now(timezone.utc).isoformat(); created=False
    request=urllib.request.Request(URL,headers={'User-Agent':'mlsc-lab-ait-lds/1'},method='GET')
    try:
        with urllib.request.urlopen(request,timeout=120) as response, output.open('xb') as target:
            created=True; size=0
            while chunk:=response.read(1024*1024):
                size+=len(chunk)
                if size>550*1024*1024: raise Infrastructure('AIT_ARCHIVE_TOO_LARGE')
                target.write(chunk)
            final_url=response.geturl()
    except Exception:
        if created: output.unlink(missing_ok=True)
        raise
    if final_url!=URL or not _official_file(output):
        output.unlink(missing_ok=True); raise Infrastructure('AIT_ARCHIVE_DIGEST_MISMATCH')
    evidence={'schema_version':1,'status':'verified_official_download','source_url':URL,'final_url':final_url,'record_url':PAGE,'download_started_utc':started,'download_completed_utc':datetime.now(timezone.utc).isoformat(),'expected_bytes':BYTES,'observed_bytes':output.stat().st_size,'expected_md5':MD5,'observed_md5':_md5(output),'observed_sha256':digest(output)}
    try: write_json(record,evidence,exclusive=True)
    except Exception:
        output.unlink(missing_ok=True); raise
    return evidence

def verify(archive,record):
    archive=Path(archive); record=Path(record)
    try: evidence=read_json(record)
    except (Rejected,OSError) as exc: raise Infrastructure('AIT_ACQUISITION_MISMATCH') from exc
    required={'schema_version':1,'source_url':URL,'record_url':PAGE,'expected_bytes':BYTES,'observed_bytes':BYTES,'expected_md5':MD5,'observed_md5':MD5,'observed_sha256':SHA256}
    if evidence.get('status') not in ('verified_official_download','verified_official_file') or any(evidence.get(k)!=v for k,v in required.items()) or not _official_file(archive): raise Infrastructure('AIT_ACQUISITION_MISMATCH')
    return evidence

def _safe_zip(archive):
    z=zipfile.ZipFile(archive); entries=z.infolist()
    if not 1<=len(entries)<=16000: raise Infrastructure('AIT_ARCHIVE_LAYOUT')
    total=0; names=set()
    for info in entries:
        path=PurePosixPath(info.filename)
        if path.is_absolute() or '..' in path.parts or '\\' in info.filename or info.filename in names or stat.S_ISLNK(info.external_attr>>16): raise Infrastructure('AIT_ARCHIVE_LAYOUT')
        names.add(info.filename); total+=info.file_size
        if info.file_size>600*1024*1024 or total>8*1024**3: raise Infrastructure('AIT_ARCHIVE_EXPANSION_LIMIT')
        if not info.is_dir() and info.file_size>0 and info.compress_size<=0: raise Infrastructure('AIT_ARCHIVE_LAYOUT')
        if info.compress_size and info.file_size/info.compress_size>600: raise Infrastructure('AIT_ARCHIVE_EXPANSION_LIMIT')
    if not {LOG_MEMBER,LABEL_MEMBER,'dataset.yaml'}<=names: raise Infrastructure('AIT_ARCHIVE_LAYOUT')
    return z

def _features(line):
    return [len(line),len(line.split()),sum(c.isdigit() for c in line),sum(c.isalpha() for c in line),line.count('.'),line.count('-'),line.count('/'),line.count('*'),int(']: query[' in line),int(']: reply ' in line)]

def _group(line):
    match=DOMAIN.search(line)
    normalized=match.group(1) if match else re.sub(r'^[A-Z][a-z]{2} +\d+ \d\d:\d\d:\d\d dnsmasq\[\d+\]: ','',line)
    return sha(normalized.encode('utf-8'))

def prepare(archive,acquisition_record,output,record,index,seed=20261103,per_class=5000):
    archive=Path(archive); output=Path(output); record=Path(record); index=Path(index)
    if not 500<=per_class<=10000: raise Infrastructure('AIT_INVALID_SAMPLE_SIZE')
    evidence=verify(archive,acquisition_record); z=_safe_zip(archive)
    try:
        labels={}
        for raw in z.open(LABEL_MEMBER):
            item=parse_json(raw)
            if set(item)!= {'line','labels','rules'} or not isinstance(item['line'],int) or item['line']<1 or item['line'] in labels or not isinstance(item['labels'],list) or not item['labels'] or not all(isinstance(x,str) and x for x in item['labels']) or not isinstance(item['rules'],dict): raise Infrastructure('AIT_LABEL_FORMAT')
            labels[item['line']]=item['labels']
        rows=[]; group_labels={}; total=0
        for number,raw in enumerate(z.open(LOG_MEMBER),1):
            total=number
            if number>400000 or len(raw)>4096: raise Infrastructure('AIT_LOG_LIMIT')
            try: line=raw.decode('utf-8').rstrip('\n')
            except UnicodeDecodeError as exc: raise Infrastructure('AIT_LOG_ENCODING') from exc
            target=int(number in labels); group=_group(line); group_labels.setdefault(group,set()).add(target)
            rows.append((number,line,group,target,_features(line)))
    finally: z.close()
    if labels.keys()-set(range(1,total+1)): raise Infrastructure('AIT_LABEL_OUT_OF_RANGE')
    conflicts={group for group,values in group_labels.items() if len(values)>1}
    rng=random.Random(seed); reservoirs={0:[],1:[]}; seen={0:0,1:0}; removed=0
    for row in rows:
        if row[2] in conflicts: removed+=1; continue
        target=row[3]; seen[target]+=1; bucket=reservoirs[target]
        if len(bucket)<per_class: bucket.append(row)
        else:
            position=rng.randrange(seen[target])
            if position<per_class: bucket[position]=row
    if any(len(reservoirs[x])<per_class for x in (0,1)): raise Infrastructure('AIT_CLASS_TOO_SMALL')
    selected=reservoirs[0]+reservoirs[1]; random.Random(seed+1).shuffle(selected); group_ids={g:i for i,g in enumerate(dict.fromkeys(row[2] for row in selected))}
    output.parent.mkdir(parents=True,exist_ok=True)
    with output.open('x',newline='',encoding='ascii') as f:
        writer=csv.writer(f,lineterminator='\n'); writer.writerow([*FEATURES,'target','group_id'])
        for _,_,group,target,values in selected: writer.writerow([*values,target,group_ids[group]])
    index_rows=[{'line':n,'raw_sha256':sha(line.encode()),'group_sha256':group,'target':target} for n,line,group,target,_ in selected]
    write_json(index,{'schema_version':1,'member':LOG_MEMBER,'selected':index_rows},exclusive=True)
    metadata={'schema_version':1,'dataset_reference':{'name':'AIT Log Data Set v2.1 / russellmitchell no-PCAP','record':PAGE,'doi':DOI,'license_note':LICENSE,'synthetic':True},'acquisition':{'status':evidence['status'],'record_sha256':digest(acquisition_record),'archive_sha256':SHA256,'archive_md5':MD5,'archive_bytes':BYTES},'source':{'log_member':LOG_MEMBER,'label_member':LABEL_MEMBER,'log_rows':total,'attack_labeled_rows':len(labels),'normal_rows':total-len(labels)},'features':list(FEATURES),'label_mapping':{'0':'line absent from ground-truth file','1':'line present in ground-truth file with one or more attack labels'},'sampling':{'method':'per-class reservoir after conflicting normalized DNS domain/transaction groups removed','seed':seed,'per_class':per_class,'rows':len(selected),'candidate_rows_by_class':seen,'conflicting_groups_removed':len(conflicts),'conflicting_rows_removed':removed,'conflict_limitation':'All rows in a domain/transaction group that has both attack and normal labels are excluded before sampling; metrics do not cover those ambiguous groups.'},'sample_sha256':digest(output),'index_file':index.name,'index_sha256':digest(index)}
    write_json(record,metadata,exclusive=True); return metadata

def train(sample,dataset_record,output,algorithm,model_id=None,release_id=None,builder_id='local-trusted-builder-v1'):
    sample=Path(sample); dataset_record=Path(dataset_record); output=Path(output); output.mkdir(parents=True,exist_ok=False)
    before=source_state(); raw=sample.read_bytes(); lines=raw.splitlines()
    if not lines or lines[0].decode('ascii').split(',')!=[*FEATURES,'target','group_id']: raise Infrastructure('AIT_SAMPLE_SCHEMA')
    table=np.loadtxt(io.BytesIO(raw),delimiter=',',skiprows=1)
    if table.ndim!=2 or table.shape[1]!=12 or not np.isfinite(table).all() or set(table[:,-2])!={0,1}: raise Infrastructure('AIT_INVALID_TRAINING_DATA')
    X=table[:,:10]; y=table[:,-2].astype(int); groups=table[:,-1].astype(int); split_seed=4242; model_seed=4343
    for attempt in range(20):
        train_index,test_index=next(GroupShuffleSplit(n_splits=1,test_size=.25,random_state=split_seed+attempt).split(X,y,groups))
        if set(y[train_index])==set(y[test_index])=={0,1}: split_seed+=attempt; break
    else: raise Infrastructure('AIT_GROUP_SPLIT_CLASS_LOSS')
    if set(groups[train_index])&set(groups[test_index]): raise Infrastructure('AIT_GROUP_SPLIT_OVERLAP')
    Xtrain,Xtest,ytrain,ytest=X[train_index],X[test_index],y[train_index],y[test_index]
    cfg={'C':1.0,'max_iter':500,'model_seed':model_seed}; classifier,model_spec=classifier_for(algorithm,cfg); model=Pipeline([('scaler',StandardScaler()),('classifier',classifier)])
    model.fit(Xtrain,ytrain); predicted=model.predict(Xtest); precision,recall,f1,_=precision_recall_fscore_support(ytest,predicted,average='binary',zero_division=0)
    schema={'schema_version':1,'features':list(FEATURES),'dtype':'float64','n_features':10}; write_json(output/'input_schema.json',validate(schema,'input_schema')); shutil.copyfile(ROOT/'requirements.lock',output/'requirements.lock'); sio.dump(model,output/'model.skops')
    unknown=sio.get_untrusted_types(file=output/'model.skops')
    if set(unknown)-set(TRUSTED_TYPES): raise Infrastructure('AIT_UNREVIEWED_TRAINING_TYPES')
    restored=sio.load(output/'model.skops',trusted=list(TRUSTED_TYPES)); np.testing.assert_array_equal(predicted,restored.predict(Xtest))
    write_json(output/'request.json',validate({'schema_version':1,'features':list(FEATURES),'rows':Xtest[:5].tolist()},'request'))
    metadata=read_json(dataset_record)
    if metadata.get('sample_sha256')!=sha(raw): raise Infrastructure('AIT_DATASET_RECORD_MISMATCH')
    index_path=dataset_record.parent/metadata.get('index_file','')
    if not index_path.is_file() or digest(index_path)!=metadata.get('index_sha256'): raise Infrastructure('AIT_SAMPLE_INDEX_MISMATCH')
    sample_index=read_json(index_path)
    selected=sample_index.get('selected')
    if not isinstance(selected,list) or len(selected)!=len(table) or any(not isinstance(row,dict) or not isinstance(row.get('group_sha256'),str) for row in selected): raise Infrastructure('AIT_SAMPLE_INDEX_MISMATCH')
    train_domains={selected[i]['group_sha256'] for i in train_index}; test_domains={selected[i]['group_sha256'] for i in test_index}; independent_overlap=len(train_domains&test_domains)
    if independent_overlap: raise Infrastructure('AIT_DOMAIN_SPLIT_OVERLAP')
    outputs={name:digest(output/name) for name in ('model.skops','input_schema.json','requirements.lock')}
    split={'method':'group_shuffle_split','group_key':'normalized DNS transaction/domain SHA-256','split_seed':split_seed,'requested_test_size':.25,'train_rows':len(ytrain),'test_rows':len(ytest),'train_groups':len(set(groups[train_index])),'test_groups':len(set(groups[test_index])),'group_overlap_count':0,'independent_domain_hash_overlap_count':independent_overlap}
    provenance={'schema_version':5,'model_id':model_id or f'ait-dns-{algorithm}','release_id':release_id or unique_id(algorithm),'code_commit':before['code_commit'],'source':before,'dataset_sha256':sha(raw),'lock_sha256':outputs['requirements.lock'],'log_data_config':{'dataset':'AIT-LDS-v2.1-russellmitchell','dataset_record_sha256':digest(dataset_record),'source_archive_sha256':SHA256,'archive_origin_status':metadata['acquisition']['status'],'sample_seed':metadata['sampling']['seed'],'split':split,'features':list(FEATURES),'target':'binary per-line AIT ground truth: attack-related=1, otherwise=0','synthetic_testbed':True},'model_spec':model_spec,'builder_id':builder_id,'run_id':unique_id('training'),'outputs':outputs}
    write_json(output/'provenance.json',validate(provenance,'provenance'))
    quality={'methodology':'group-separated normalized DNS transaction/domain holdout; synthetic testbed only','accuracy':float(accuracy_score(ytest,predicted)),'precision_attack':float(precision),'recall_attack':float(recall),'f1_attack':float(f1),'confusion_matrix_labels_0_1':confusion_matrix(ytest,predicted,labels=[0,1]).tolist()}
    write_json(output/'training-record.json',{'provenance':provenance,'provenance_sha256':digest(output/'provenance.json'),'quality_holdout':quality,'split_diagnostics':split,'unknown_types':unknown,'class_counts_train':np.bincount(ytrain,minlength=2).tolist(),'class_counts_test':np.bincount(ytest,minlength=2).tolist()})
    if source_state()!=before: raise Infrastructure('SOURCE_CHANGED_DURING_TRAINING')
    return output
