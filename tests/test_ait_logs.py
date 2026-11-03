from pathlib import Path
import json
import zipfile

import pytest

from mlsc_lab import ait_logs
from mlsc_lab.common import Infrastructure,digest,read_json

def archive(path,bad=False,bad_label=False):
    logs=[]; labels=[]
    for i in range(1,2001):
        attack=i<=1000; domain=('attack' if attack else 'normal')+f'-{i}.example.test'; logs.append(f'Jan 21 00:00:09 dnsmasq[3468]: query[A] {domain} from 10.0.0.1\n')
        if attack: labels.append(json.dumps({'line':3000 if bad_label and i==1 else i,'labels':['attack'],'rules':{'attack':['test']}})+'\n')
    with zipfile.ZipFile(path,'w',compression=zipfile.ZIP_DEFLATED) as z:
        z.writestr('dataset.yaml','name: test\n'); z.writestr(ait_logs.LOG_MEMBER,''.join(logs)); z.writestr(ait_logs.LABEL_MEMBER,''.join(labels))
        if bad: z.writestr('../escape','x')

def evidence(monkeypatch,path,record):
    monkeypatch.setattr(ait_logs,'BYTES',path.stat().st_size); monkeypatch.setattr(ait_logs,'MD5',ait_logs._md5(path)); monkeypatch.setattr(ait_logs,'SHA256',digest(path)); ait_logs.record_existing(path,record)

def test_ait_prepare_is_reproducible_and_grouped(monkeypatch,tmp_path):
    source=tmp_path/'ait.zip'; archive(source); record=tmp_path/'acquisition.json'; evidence(monkeypatch,source,record)
    first=ait_logs.prepare(source,record,tmp_path/'first.csv',tmp_path/'first.json',tmp_path/'first-index.json',per_class=500)
    second=ait_logs.prepare(source,record,tmp_path/'second.csv',tmp_path/'second.json',tmp_path/'second-index.json',per_class=500)
    assert (tmp_path/'first.csv').read_bytes()==(tmp_path/'second.csv').read_bytes()
    assert first['sampling']==second['sampling'] and first['sampling']['rows']==1000
    assert first['source']['attack_labeled_rows']==1000 and first['features']==list(ait_logs.FEATURES)

def test_ait_rejects_path_traversal(monkeypatch,tmp_path):
    source=tmp_path/'ait.zip'; archive(source,bad=True); record=tmp_path/'acquisition.json'; evidence(monkeypatch,source,record)
    with pytest.raises(Infrastructure,match='AIT_ARCHIVE_LAYOUT'): ait_logs.prepare(source,record,tmp_path/'sample.csv',tmp_path/'dataset.json',tmp_path/'index.json',per_class=500)

def test_ait_rejects_out_of_range_label(monkeypatch,tmp_path):
    source=tmp_path/'ait.zip'; archive(source,bad_label=True); record=tmp_path/'acquisition.json'; evidence(monkeypatch,source,record)
    with pytest.raises(Infrastructure,match='AIT_LABEL_OUT_OF_RANGE'): ait_logs.prepare(source,record,tmp_path/'sample.csv',tmp_path/'dataset.json',tmp_path/'index.json',per_class=500)


def test_query_forward_reply_and_cached_share_one_domain_group():
    domain='db.local.clamav.net'
    lines=[
        f'Jan 21 00:02:37 dnsmasq[3468]: query[A] {domain} from 10.0.0.1',
        f'Jan 21 00:02:37 dnsmasq[3468]: forwarded {domain} to 192.0.2.1',
        f'Jan 21 00:02:37 dnsmasq[3468]: reply {domain} is 192.0.2.2',
        f'Jan 21 00:02:37 dnsmasq[3468]: cached {domain} is 192.0.2.2',
    ]
    assert len({ait_logs._group(line) for line in lines})==1
