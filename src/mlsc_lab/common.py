from __future__ import annotations
import hashlib
import importlib.metadata
import json
import math
import os
from pathlib import Path
import platform
import subprocess
import uuid
from datetime import datetime, timezone
from functools import lru_cache
from jsonschema import Draft202012Validator

ROOT = Path(os.environ.get('MLSC_ROOT', Path(__file__).resolve().parents[2]))
PAYLOAD = frozenset({'model.skops', 'input_schema.json', 'provenance.json', 'requirements.lock'})
# Pipeline/StandardScaler/LogisticRegression need no extra skops types.  The one
# explicit addition is the sklearn optimizer state stored by MLPClassifier;
# unknown types are still rejected rather than copied into this allowlist.
TRUSTED_TYPES: tuple[str, ...] = ('sklearn.neural_network._stochastic_optimizers.AdamOptimizer',)

class Rejected(Exception):
    pass

class Infrastructure(Exception):
    pass

def unique_id(prefix='run'):
    return prefix + '-' + datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S') + '-' + uuid.uuid4().hex[:12]

def canonical(obj):
    return (json.dumps(obj, sort_keys=True, ensure_ascii=False, allow_nan=False, separators=(',', ':'))+'\n').encode()

def sha(data):
    return hashlib.sha256(data).hexdigest()

def digest(path):
    return sha(Path(path).read_bytes())

def write_json(path, obj, exclusive=False):
    path=Path(path); path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('xb' if exclusive else 'wb') as f:
        f.write(canonical(obj))

def parse_json(data):
    def pairs(items):
        result={}
        for k,v in items:
            if k in result: raise Rejected('DUPLICATE_JSON_KEY')
            result[k]=v
        return result
    def bad(_): raise Rejected('NONFINITE_JSON')
    def finite(x):
        if isinstance(x,float) and not math.isfinite(x): raise Rejected('NONFINITE_JSON')
        if isinstance(x,dict):
            for v in x.values(): finite(v)
        if isinstance(x,list):
            for v in x: finite(v)
    try:
        obj=json.loads(data,object_pairs_hook=pairs,parse_constant=bad); finite(obj); return obj
    except (ValueError, UnicodeError, RecursionError) as e:
        raise Rejected('INVALID_JSON') from e

@lru_cache(maxsize=32)
def validator(name):
    schema=parse_json((ROOT/'schemas'/f'{name}.json').read_bytes())
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)

def validate(obj,name):
    if next(validator(name).iter_errors(obj),None) is not None:
        raise Rejected('INVALID_'+name.upper())
    return obj

def read_json(path,name=None):
    obj=parse_json(Path(path).read_bytes())
    return validate(obj,name) if name else obj

def source_state():
    """Never infer a revision from an image label; absent Git means null."""
    paths=[]
    for d in ('src','configs','schemas','scripts','tests','experiments'):
        if (ROOT/d).exists():
            paths += [p for p in (ROOT/d).rglob('*') if p.is_file() and '__pycache__' not in p.parts and not any(part.endswith('.egg-info') for part in p.parts) and p.suffix!='.pyc']
    paths += [ROOT/f for f in ('requirements.lock','pyproject.toml','Dockerfile','compose.yaml','.dockerignore','AGENTS.md','mlsc') if (ROOT/f).is_file()]
    tree=sha(canonical({str(p.relative_to(ROOT)):digest(p) for p in sorted(paths)}))
    def git(*args):
        try:
            r=subprocess.run(['git','-C',str(ROOT),*args],capture_output=True,text=True,timeout=10)
            return r.stdout.strip() if r.returncode==0 else None
        except (FileNotFoundError,subprocess.TimeoutExpired): return None
    commit=git('rev-parse','HEAD'); status=git('status','--porcelain','--untracked-files=normal')
    dirty=commit is None or status is None or bool(status)
    return {'code_commit':commit,'dirty':dirty,'tree_sha256':tree,'developmental':dirty,'git_status':status}

def environment():
    return {'python':platform.python_version(),'platform':platform.platform(),'machine':platform.machine(),
            'packages':{p:importlib.metadata.version(p) for p in ('numpy','scikit-learn','skops','model-signing','jsonschema','pytest')}}
