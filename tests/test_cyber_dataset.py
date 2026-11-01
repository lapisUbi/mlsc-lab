import csv
import io
import zipfile

import pytest

from mlsc_lab.common import Infrastructure,digest,read_json,write_json
from mlsc_lab import cyber_dataset
from mlsc_lab.cyber_dataset import FEATURES,MEMBER,fetch_official,prepare_sample,train_sample


UNCHANGED=object()

def archive(path,rows=240,bad=None,member=MEMBER,unknown_label=UNCHANGED,conflict=False):
    out=io.StringIO(); writer=csv.writer(out,lineterminator='\n'); writer.writerow([*FEATURES,'Attack_type'])
    for i in range(rows):
        values=[str((i+1)*(j+3)%997+0.125*j) for j in range(10)]
        if bad is not None and i==3: values[2]=bad
        label='Thing_Speak' if i%2==0 else 'DOS_SYN_Hping'
        if unknown_label is not UNCHANGED and i==3: label=unknown_label
        if conflict and i in (10,11):
            values=['42']*10; label='Thing_Speak' if i==10 else 'DOS_SYN_Hping'
        writer.writerow([*values,label])
    with zipfile.ZipFile(path,'w',compression=zipfile.ZIP_STORED) as z: z.writestr(member,out.getvalue())


def test_dataset_sample_reproducible_and_bounded(tmp_path):
    source=tmp_path/'source.zip'; archive(source)
    a=prepare_sample(source,tmp_path/'a.csv',tmp_path/'a.json',seed=71,per_class=100)
    b=prepare_sample(source,tmp_path/'b.csv',tmp_path/'b.json',seed=71,per_class=100)
    assert (tmp_path/'a.csv').read_bytes()==(tmp_path/'b.csv').read_bytes()
    assert a['sample_sha256']==b['sample_sha256'] and a['sampling']['rows']==200
    assert a['binary_mapping']['normal']==['MQTT_Publish','Thing_Speak','Wipro_bulb']
    assert a['acquisition']['status']=='unverified_local_input'
    assert 'source_url' not in a


def test_dataset_does_not_claim_official_origin_from_arbitrary_record(tmp_path):
    source=tmp_path/'source.zip'; archive(source); claimed=tmp_path/'acquisition.json'
    write_json(claimed,{'schema_version':1,'status':'verified_official_download'})
    with pytest.raises(Infrastructure,match='DATASET_ACQUISITION_RECORD_MISMATCH'):
        prepare_sample(source,tmp_path/'sample.csv',tmp_path/'record.json',per_class=100,acquisition_record=claimed)


def acquisition_claim(source,expected,**overrides):
    claim={'schema_version':1,'status':'verified_official_download','source_url':cyber_dataset.SOURCE_URL,
           'final_url':cyber_dataset.SOURCE_URL,'download_started_utc':'2026-11-01T20:00:00+00:00',
           'download_completed_utc':'2026-11-01T20:00:01+00:00','expected_sha256':expected,
           'observed_sha256':digest(source),'bytes':source.stat().st_size,'http_response_headers':{}}
    claim.update(overrides); return claim


def test_dataset_rejects_fully_populated_claim_for_nonofficial_bytes(tmp_path):
    source=tmp_path/'synthetic.zip'; archive(source); claimed=tmp_path/'acquisition.json'
    write_json(claimed,acquisition_claim(source,cyber_dataset.OFFICIAL_ARCHIVE_SHA256))
    with pytest.raises(Infrastructure,match='DATASET_ACQUISITION_RECORD_MISMATCH'):
        prepare_sample(source,tmp_path/'sample.csv',tmp_path/'record.json',per_class=100,acquisition_record=claimed)


@pytest.mark.parametrize(('field','value'),[
    ('download_started_utc',None),('download_completed_utc',None),
    ('download_started_utc',''),('download_completed_utc','2026-11-01T20:00:01'),
    ('download_completed_utc','2026-11-01T19:59:59+00:00'),
])
def test_dataset_rejects_missing_invalid_or_unordered_acquisition_times(monkeypatch,tmp_path,field,value):
    source=tmp_path/'source.zip'; archive(source); official=digest(source)
    monkeypatch.setattr(cyber_dataset,'OFFICIAL_ARCHIVE_SHA256',official)
    claimed=tmp_path/'acquisition.json'; write_json(claimed,acquisition_claim(source,official,**{field:value}))
    with pytest.raises(Infrastructure,match='DATASET_ACQUISITION_RECORD_MISMATCH'):
        prepare_sample(source,tmp_path/'sample.csv',tmp_path/'record.json',per_class=100,acquisition_record=claimed)


def test_dataset_rejects_missing_acquisition_time(monkeypatch,tmp_path):
    source=tmp_path/'source.zip'; archive(source); official=digest(source)
    monkeypatch.setattr(cyber_dataset,'OFFICIAL_ARCHIVE_SHA256',official)
    claim=acquisition_claim(source,official); claim.pop('download_started_utc')
    claimed=tmp_path/'acquisition.json'; write_json(claimed,claim)
    with pytest.raises(Infrastructure,match='DATASET_ACQUISITION_RECORD_MISMATCH'):
        prepare_sample(source,tmp_path/'sample.csv',tmp_path/'record.json',per_class=100,acquisition_record=claimed)


def test_dataset_rejects_nonofficial_final_url(monkeypatch,tmp_path):
    source=tmp_path/'source.zip'; archive(source); official=digest(source)
    monkeypatch.setattr(cyber_dataset,'OFFICIAL_ARCHIVE_SHA256',official)
    claimed=tmp_path/'acquisition.json'; write_json(claimed,acquisition_claim(source,official,final_url='https://example.test/archive.zip'))
    with pytest.raises(Infrastructure,match='DATASET_ACQUISITION_RECORD_MISMATCH'):
        prepare_sample(source,tmp_path/'sample.csv',tmp_path/'record.json',per_class=100,acquisition_record=claimed)


def test_dataset_accepts_complete_consistent_official_evidence(monkeypatch,tmp_path):
    source=tmp_path/'source.zip'; archive(source); official=digest(source)
    monkeypatch.setattr(cyber_dataset,'OFFICIAL_ARCHIVE_SHA256',official)
    claimed=tmp_path/'acquisition.json'; write_json(claimed,acquisition_claim(source,official))
    metadata=prepare_sample(source,tmp_path/'sample.csv',tmp_path/'record.json',per_class=100,acquisition_record=claimed)
    assert metadata['acquisition']['status']=='verified_official_download'
    assert metadata['acquisition']['final_url']==cyber_dataset.SOURCE_URL


class FakeResponse:
    def __init__(self,payload,url='https://archive.ics.uci.edu/static/public/942/rt-iot2022.zip'):
        self.payload=io.BytesIO(payload); self.url=url
        self.headers={'Content-Length':str(len(payload)),'ETag':'"test"'}
    def __enter__(self): return self
    def __exit__(self,*_): pass
    def read(self,size): return self.payload.read(size)
    def geturl(self): return self.url


def test_official_fetch_records_actual_evidence(monkeypatch,tmp_path):
    payload=b'reviewed official bytes'
    monkeypatch.setattr(cyber_dataset,'OFFICIAL_ARCHIVE_SHA256',__import__('hashlib').sha256(payload).hexdigest())
    monkeypatch.setattr(cyber_dataset.urllib.request,'urlopen',lambda request,timeout: FakeResponse(payload))
    evidence=fetch_official(tmp_path/'download/archive.zip',tmp_path/'evidence/acquisition.json')
    assert evidence['status']=='verified_official_download'
    assert evidence['observed_sha256']==digest(tmp_path/'download/archive.zip')
    assert evidence['download_completed_utc']>=evidence['download_started_utc']
    assert read_json(tmp_path/'evidence/acquisition.json')==evidence


def test_official_fetch_rejects_redirect_and_preserves_existing_target(monkeypatch,tmp_path):
    payload=b'payload'; target=tmp_path/'archive.zip'; target.write_bytes(b'keep')
    monkeypatch.setattr(cyber_dataset,'OFFICIAL_ARCHIVE_SHA256',__import__('hashlib').sha256(payload).hexdigest())
    monkeypatch.setattr(cyber_dataset.urllib.request,'urlopen',lambda request,timeout: FakeResponse(payload))
    with pytest.raises(FileExistsError): fetch_official(target,tmp_path/'record.json')
    assert target.read_bytes()==b'keep'
    target.unlink()
    monkeypatch.setattr(cyber_dataset.urllib.request,'urlopen',lambda request,timeout: FakeResponse(payload,'https://example.test/archive.zip'))
    with pytest.raises(Infrastructure,match='OFFICIAL_DATASET_UNSAFE_REDIRECT'):
        fetch_official(target,tmp_path/'record.json')
    assert not target.exists()


@pytest.mark.parametrize('member',['../escape','nested/file','.hidden'])
def test_dataset_archive_member_is_fixed(tmp_path,member):
    source=tmp_path/'source.zip'; archive(source,member=member)
    with pytest.raises(Infrastructure,match='UNSAFE_DATASET_ARCHIVE'):
        prepare_sample(source,tmp_path/'sample.csv',tmp_path/'record.json',per_class=100)


@pytest.mark.parametrize('bad',['NaN','Infinity','not-a-number'])
def test_dataset_rejects_nonfinite_and_non_numeric(tmp_path,bad):
    source=tmp_path/'source.zip'; archive(source,bad=bad)
    with pytest.raises(Infrastructure,match='DATASET_(NONFINITE|NON_NUMERIC)_VALUE'):
        prepare_sample(source,tmp_path/'sample.csv',tmp_path/'record.json',per_class=100)


@pytest.mark.parametrize('label',['','unknown-attack',None])
def test_dataset_rejects_unknown_or_missing_labels(tmp_path,label):
    source=tmp_path/'source.zip'; archive(source,unknown_label=label)
    with pytest.raises(Infrastructure,match='DATASET_UNKNOWN_OR_MISSING_LABEL'):
        prepare_sample(source,tmp_path/'sample.csv',tmp_path/'record.json',per_class=100)


@pytest.mark.parametrize('algorithm',['logistic_regression','mlp_classifier'])
def test_real_dataset_training_schema_and_metrics(tmp_path,algorithm):
    source=tmp_path/'source.zip'; archive(source,rows=400,conflict=True)
    sample=tmp_path/'sample.csv'; record=tmp_path/'record.json'; prepare_sample(source,sample,record,seed=17,per_class=150)
    output=train_sample(sample,record,tmp_path/algorithm,algorithm)
    training=read_json(output/'training-record.json')
    assert training['provenance']['schema_version']==4
    assert training['provenance']['model_spec']['family']==algorithm
    assert 0<=training['quality_holdout']['f1_attack']<=1
    assert training['split_diagnostics']['group_overlap_count']==0
    assert training['split_diagnostics']['conflicting_groups_removed']==1
    assert training['split_diagnostics']['conflicting_rows_removed']==2
    assert read_json(output/'request.json')['features']==list(FEATURES)
