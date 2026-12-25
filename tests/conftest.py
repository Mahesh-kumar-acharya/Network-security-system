"""Shared pytest fixtures for PhishGuard tests."""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fastapi.testclient import TestClient


@pytest.fixture(scope="session")
def client():
    """FastAPI TestClient with the model pre-loaded (skip if no model file)."""
    if not os.path.exists("final_model/model.pkl"):
        pytest.skip("final_model/model.pkl not present — train the model first")
    os.environ.setdefault("PHISHGUARD_RATE_LIMIT", "1000")
    import importlib
    import app as app_module
    importlib.reload(app_module)
    with TestClient(app_module.app) as c:
        yield c
