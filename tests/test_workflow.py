from pathlib import Path
import hashlib
import json
import subprocess
import zipfile

import pytest

from mlsc_lab import regression
from mlsc_lab.common import Infrastructure,digest
from mlsc_lab.regression import fetch_auto_mpg,train_auto_mpg
from mlsc_lab.tracking import available,server_argv


def auto_archive(path,extra=False):
    rows=[]
    for i in range(398):
        horsepower='?' if i%67==0 else str(70+i%100)
        rows.append(f'{18+i%20}.0 {4+(i%3)*2} {100+i%250}.0 {horsepower} {1800+i*7}.0 {8+i%12}.0 {70+i%13} {1+i%3} "car {i}"\n')
    with zipfile.ZipFile(path,'w',compression=zipfile.ZIP_DEFLATED) as z:
        z.writestr('Index','index'); z.writestr('auto-mpg.data',''.join(rows)); z.writestr('auto-mpg.data-original','original'); z.writestr('auto-mpg.names','names')
        if extra: z.writestr('../escape','bad')


def evidence(path,sha):
    return {'schema_version':1,'status':'verified_official_download','source_url':regression.AUTO_MPG_URL,'final_url':regression.AUTO_MPG_URL,'download_started_utc':'2026-11-03T00:00:00+00:00','download_completed_utc':'2026-11-03T00:00:01+00:00','expected_sha256':sha,'observed_sha256':sha,'bytes':path.stat().st_size}


def test_auto_mpg_train_is_reproducible_and_train_only_pipeline(monkeypatch,tmp_path):
    archive=tmp_path/'auto.zip'; auto_archive(archive); sha=digest(archive); monkeypatch.setattr(regression,'AUTO_MPG_SHA256',sha)
    acquisition=tmp_path/'acquisition.json'; acquisition.write_text(json.dumps(evidence(archive,sha)))
    first=train_auto_mpg(archive,acquisition,tmp_path/'first'); second=train_auto_mpg(archive,acquisition,tmp_path/'second')
    assert first['metrics']==second['metrics'] and first['split']==second['split']
    assert first['split']['train_rows']==318 and first['split']['test_rows']==80
    assert first['unknown_types']==['numpy.dtype'] and first['model']['pipeline'][0]=='median_imputer'
    assert first['metrics']==second['metrics']
    assert json.loads((tmp_path/'first/request.json').read_text())==json.loads((tmp_path/'second/request.json').read_text())


def test_auto_mpg_rejects_unexpected_archive_member(monkeypatch,tmp_path):
    archive=tmp_path/'auto.zip'; auto_archive(archive,extra=True); sha=digest(archive); monkeypatch.setattr(regression,'AUTO_MPG_SHA256',sha)
    acquisition=tmp_path/'acquisition.json'; acquisition.write_text(json.dumps(evidence(archive,sha)))
    with pytest.raises(Infrastructure,match='AUTO_MPG_ARCHIVE_LAYOUT'):
        train_auto_mpg(archive,acquisition,tmp_path/'training')


def test_auto_mpg_rejects_malformed_acquisition_record(monkeypatch,tmp_path):
    archive=tmp_path/'auto.zip'; auto_archive(archive); monkeypatch.setattr(regression,'AUTO_MPG_SHA256',digest(archive))
    acquisition=tmp_path/'acquisition.json'; acquisition.write_text('{"schema_version":1,"schema_version":1}')
    with pytest.raises(Infrastructure,match='AUTO_MPG_ACQUISITION_MISMATCH'):
        train_auto_mpg(archive,acquisition,tmp_path/'training')


def test_fetch_auto_mpg_rejects_wrong_digest_without_leaving_file(monkeypatch,tmp_path):
    class Response:
        headers={}
        def __enter__(self): return self
        def __exit__(self,*_): pass
        def read(self,_): value=getattr(self,'value',b'not official'); self.value=b''; return value
        def geturl(self): return regression.AUTO_MPG_URL
    monkeypatch.setattr(regression.urllib.request,'urlopen',lambda request,timeout:Response())
    with pytest.raises(Infrastructure,match='AUTO_MPG_DIGEST_MISMATCH'):
        fetch_auto_mpg(tmp_path/'archive.zip',tmp_path/'record.json')
    assert not (tmp_path/'archive.zip').exists() and not (tmp_path/'record.json').exists()


def test_short_launcher_and_mlflow_loopback():
    root=Path(__file__).resolve().parents[1]
    result=subprocess.run([str(root/'mlsc'),'--help'],capture_output=True,text=True,timeout=10)
    assert result.returncode==0 and 'workflow  regression' in result.stdout
    assert available() and server_argv()[2:6]==['--host','127.0.0.1','--port','5000']
