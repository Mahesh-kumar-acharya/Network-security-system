"""Label-contract tests: dataset 1=legit / -1=phishing; training maps -1 -> 0,
so MODEL class 0 = PHISHING, class 1 = LEGITIMATE."""
import numpy as np
import pandas as pd
import pytest

from NetworkSecurity.utilis.ml_utils.model.estimator import NetworkModel


class DummyPreproc:
    """Pass-through 'preprocessor' preserving column names."""

    def transform(self, X):
        return np.asarray(X, dtype=float)


class DummyModel:
    """Model whose class 0 (= phishing) fires when having_IP_Address == -1."""

    classes_ = np.array([0, 1])

    def predict(self, X):
        col = X[:, 0]  # having_IP_Address
        return np.where(col == -1, 0, 1)  # 0 = phishing per contract

    def predict_proba(self, X):
        col = X[:, 0]
        p0 = np.where(col == -1, 0.9, 0.1)
        return np.vstack([p0, 1 - p0]).T


def test_model_class0_is_phishing():
    """A URL hosted on a raw IP (feature -1 = phishing signal) must produce
    model class 0 and predict_proba must return P(phishing) = P(class 0)."""
    nm = NetworkModel(preprocessor=DummyPreproc(), model=DummyModel())
    df = pd.DataFrame([{"having_IP_Address": -1}])
    assert int(nm.predict(df)[0]) == 0        # 0 = phishing
    assert float(nm.predict_proba(df)[0]) > 0.5


def test_model_class1_is_legitimate():
    nm = NetworkModel(preprocessor=DummyPreproc(), model=DummyModel())
    df = pd.DataFrame([{"having_IP_Address": 1}])
    assert int(nm.predict(df)[0]) == 1        # 1 = legit
    assert float(nm.predict_proba(df)[0]) < 0.5


def test_predict_proba_equals_p_class0():
    nm = NetworkModel(preprocessor=DummyPreproc(), model=DummyModel())
    df = pd.DataFrame([{"having_IP_Address": -1}, {"having_IP_Address": 1}])
    proba = nm.predict_proba(df)
    assert proba[0] == pytest.approx(0.9)
    assert proba[1] == pytest.approx(0.1)


def test_dataset_mapping_in_transformation():
    """DataTransformation maps Result -1 -> 0 so the model sees 0=phishing."""
    from NetworkSecurity.components.data_transformation import DataTransformation
    src = open(
        "NetworkSecurity/components/data_transformation.py", encoding="utf-8"
    ).read()
    assert "replace(-1, 0)" in src
    assert DataTransformation is not None
