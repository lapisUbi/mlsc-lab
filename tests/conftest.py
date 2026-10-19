import pytest
from mlsc_lab.common import ROOT
from mlsc_lab.fixtures import prepare

@pytest.fixture(scope='session')
def lab(tmp_path_factory):
    root=tmp_path_factory.mktemp('trusted-setup')
    prepare(root/'fixtures',root/'keys/private.pem',root/'keys/public.pem')
    return root
