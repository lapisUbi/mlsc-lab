from __future__ import annotations
import base64
import os
from pathlib import Path
import subprocess
import sys
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from .common import Infrastructure, Rejected, PAYLOAD, read_json, parse_json, validate

def keygen(private,public):
    private,public=Path(private),Path(public)
    if private.is_symlink() or public.is_symlink(): raise Infrastructure('KEY_SYMLINK')
    if private.exists() or public.exists():
        if not (private.is_file() and public.is_file()): raise Infrastructure('INCOMPLETE_KEYPAIR_NO_ROTATION')
        key=serialization.load_pem_private_key(private.read_bytes(),password=None)
        expected=key.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo)
        if expected!=public.read_bytes(): raise Infrastructure('KEYPAIR_MISMATCH_NO_ROTATION')
        if private.stat().st_mode & 0o077: raise Infrastructure('PRIVATE_KEY_PERMISSIONS')
        return 'reused'
    private.parent.mkdir(parents=True,exist_ok=True,mode=0o700); public.parent.mkdir(parents=True,exist_ok=True)
    key=ec.generate_private_key(ec.SECP256R1())
    data=key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())
    fd=os.open(private,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,'wb') as f: f.write(data)
    with public.open('xb') as f: f.write(key.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo))
    return 'created'

def check_signature_format(path):
    sig=read_json(path,'signature')
    try:
        statement=validate(parse_json(base64.b64decode(sig['dsseEnvelope']['payload'],validate=True)),'statement')
        for s in sig['dsseEnvelope']['signatures']: base64.b64decode(s['sig'],validate=True)
    except (ValueError,TypeError) as e: raise Rejected('INVALID_SIGNATURE') from e
    if {r['name'] for r in statement['predicate']['resources']}!=PAYLOAD:
        raise Rejected('INVALID_SIGNATURE_COVERAGE')

def backend(action,release,key,timeout=30):
    release=Path(release); key=Path(key)
    if not key.is_file(): raise Infrastructure('PINNED_KEY_UNAVAILABLE')
    try:
        if action=='verify': serialization.load_pem_public_key(key.read_bytes())
        else: serialization.load_pem_private_key(key.read_bytes(),password=None)
    except (ValueError,TypeError) as e: raise Infrastructure('KEY_INVALID') from e
    args=[sys.executable,'-m','model_signing',action,'key',str(release/'payload'),
          '--signature',str(release/'signature.json'),'--no-ignore-git-paths',
          '--public_key' if action=='verify' else '--private_key',str(key)]
    if action=='verify':
        if not (release/'signature.json').is_file(): raise Rejected('SIGNATURE_MISSING')
        check_signature_format(release/'signature.json')
        args.append('--no-ignore_unsigned_files')
    try:
        result=subprocess.run(args,capture_output=True,text=True,timeout=timeout)
    except (OSError,subprocess.TimeoutExpired) as e: raise Infrastructure('BACKEND_UNAVAILABLE_OR_TIMEOUT') from e
    if result.returncode!=0:
        if action=='verify' and result.returncode==1 and result.stderr.startswith('Verification failed with error:'):
            raise Rejected('SIGNATURE_OR_INTEGRITY_INVALID')
        raise Infrastructure('BACKEND_PROCESS_FAILED')
    if action=='sign': check_signature_format(release/'signature.json')
