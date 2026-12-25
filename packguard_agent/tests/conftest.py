"""Pytest configuration for laptop agent tests."""

import os
import pytest

@pytest.fixture(autouse=True)
def clean_env():
    old = os.environ.get("_PACKGUARD_REAL_PIP")
    yield
    if old is None:
        os.environ.pop("_PACKGUARD_REAL_PIP", None)
    else:
        os.environ["_PACKGUARD_REAL_PIP"] = old
