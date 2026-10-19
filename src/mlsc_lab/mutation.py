"""Benign fixture mutations. This module takes no key or policy argument."""
from pathlib import Path
import shutil
from .common import read_json,write_json,digest

def mutate(release,kind,replacement=None):
    release=Path(release); p=release/'payload'
    if kind in ('none','after-stage'): return
    if kind in ('model','checksum'):
        shutil.copyfile(replacement,p/'model.skops')
    if kind=='provenance':
        prov=read_json(p/'provenance.json'); prov['builder_id']='modified-after-signing'; write_json(p/'provenance.json',prov)
    if kind=='checksum': write_json(release/'signature.json',{'sha256':digest(p/'model.skops')})
    if kind=='missing': (release/'signature.json').unlink()
    if kind=='storage-replacement':
        # Rename the original payload and replace it AFTER the private snapshot exists.
        (p/'model.skops').write_bytes(b'benign replacement after staging, not a model')
