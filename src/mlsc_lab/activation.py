"""Verify-on-activation model holder; predictions use the verified in-memory version."""
from __future__ import annotations

from datetime import datetime,timezone
from pathlib import Path
import threading

import numpy as np
import skops.io as sio

from .common import TRUSTED_TYPES,Infrastructure,read_json
from .consumer import consume

class ActiveModel:
    def __init__(self):
        self._lock=threading.RLock(); self._active=None; self._last_activation=None

    def activate(self,release,public_key,policy,request,staging):
        result=consume(release,public_key,policy,request,staging,mode='C2',verify_only=True)
        attempt={'at_utc':datetime.now(timezone.utc).isoformat(),'outcome':result['outcome'],'reason':result['reason'],'release_sha256':result['release_sha256']}
        if result['outcome']!='success':
            with self._lock: self._last_activation=attempt
            return {'activated':False,'attempt':attempt,'active':self.status()['active']}
        staged=Path(result['staged_path']); provenance=read_json(staged/'payload/provenance.json','provenance'); schema=read_json(staged/'payload/input_schema.json','input_schema')
        try: model=sio.load(staged/'payload/model.skops',trusted=list(TRUSTED_TYPES))
        except Exception as exc: raise Infrastructure('ACTIVATION_LOAD_FAILED') from exc
        candidate={'model':model,'release_id':provenance['release_id'],'model_id':provenance['model_id'],'release_sha256':result['release_sha256'],'source_tree_sha256':provenance['source']['tree_sha256'],'features':schema['features'],'activated_utc':attempt['at_utc'],'verification_status':'verified_at_activation','cryptographic_check_per_prediction':False,'staged_path':str(staged)}
        with self._lock: self._active=candidate; self._last_activation=attempt
        return {'activated':True,'attempt':attempt,'active':self.status()['active']}

    def status(self):
        with self._lock:
            public=None if self._active is None else {k:v for k,v in self._active.items() if k not in ('model','staged_path')}
            return {'active':public,'last_activation':self._last_activation}

    def predict(self,request):
        query=read_json(request,'request')
        with self._lock: active=self._active
        if active is None: raise Infrastructure('NO_ACTIVE_MODEL')
        if query['features']!=active['features']: raise Infrastructure('ACTIVE_INPUT_SCHEMA_MISMATCH')
        X=np.asarray(query['rows'],dtype=np.float64); predictions=active['model'].predict(X).astype(int).tolist(); probabilities=active['model'].predict_proba(X).tolist()
        return {'release_id':active['release_id'],'model_id':active['model_id'],'release_sha256':active['release_sha256'],'verification_status':active['verification_status'],'cryptographic_check_per_prediction':False,'predictions':predictions,'probabilities':probabilities}
