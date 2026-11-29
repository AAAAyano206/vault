import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("VAULT_KDF_N", "4096")


@pytest.fixture()
def home(tmp_path):
    return str(tmp_path / "vaulthome")
