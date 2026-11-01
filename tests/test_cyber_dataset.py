import csv
import io
import zipfile

import pytest

from mlsc_lab.common import Infrastructure,read_json
from mlsc_lab.cyber_dataset import FEATURES,MEMBER,prepare_sample,train_sample


def archive(path,rows=240,bad=None,member=MEMBER):
    out=io.StringIO(); writer=csv.writer(out,lineterminator='\n'); writer.writerow([*FEATURES,'Attack_type'])
    for i in range(rows):
        values=[str((i+1)*(j+3)%997+0.125*j) for j in range(10)]
        if bad is not None and i==3: values[2]=bad
        writer.writerow([*values,'Thing_Speak' if i%2==0 else 'DOS_SYN_Hping'])
    with zipfile.ZipFile(path,'w',compression=zipfile.ZIP_STORED) as z: z.writestr(member,out.getvalue())


def test_dataset_sample_reproducible_and_bounded(tmp_path):
    source=tmp_path/'source.zip'; archive(source)
    a=prepare_sample(source,tmp_path/'a.csv',tmp_path/'a.json',seed=71,per_class=100)
    b=prepare_sample(source,tmp_path/'b.csv',tmp_path/'b.json',seed=71,per_class=100)
    assert (tmp_path/'a.csv').read_bytes()==(tmp_path/'b.csv').read_bytes()
    assert a['sample_sha256']==b['sample_sha256'] and a['sampling']['rows']==200
    assert a['binary_mapping']['normal']==['MQTT_Publish','Thing_Speak','Wipro_bulb']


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


@pytest.mark.parametrize('algorithm',['logistic_regression','mlp_classifier'])
def test_real_dataset_training_schema_and_metrics(tmp_path,algorithm):
    source=tmp_path/'source.zip'; archive(source,rows=400)
    sample=tmp_path/'sample.csv'; record=tmp_path/'record.json'; prepare_sample(source,sample,record,seed=17,per_class=150)
    output=train_sample(sample,record,tmp_path/algorithm,algorithm)
    training=read_json(output/'training-record.json')
    assert training['provenance']['schema_version']==3
    assert training['provenance']['model_spec']['family']==algorithm
    assert 0<=training['quality_holdout']['f1_attack']<=1
    assert read_json(output/'request.json')['features']==list(FEATURES)
