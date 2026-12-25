from NetworkSecurity.constant.training_pipeline import SAVED_MODEL_DIR, MODEL_FILE_NAME

import os
import sys

import numpy as np
import pandas as pd

from NetworkSecurity.exception.exception import NetworkSecurityException
from NetworkSecurity.logging.logger import logging


class NetworkModel:
    def __init__(self, preprocessor, model):
        try:
            self.preprocessor = preprocessor
            self.model = model
        except Exception as e:
            raise NetworkSecurityException(e, sys)

    def _prepare(self, x) -> pd.DataFrame:
        """Drop target column if present and enforce training column order."""
        if hasattr(x, 'columns') and 'Result' in x.columns:
            x = x.drop(columns=['Result'])
        return x

    def predict(self, x):
        try:
            x = self._prepare(x)
            x_transform = self.preprocessor.transform(x)
            y_hat = self.model.predict(x_transform)
            return y_hat
        except Exception as e:
            raise NetworkSecurityException(e, sys)

    def predict_proba(self, x):
        """Return the model's probability estimates.

        LABEL CONTRACT: training mapped the dataset's Result (-1 phishing, 1 legit)
        to {0, 1}, so MODEL class 0 = PHISHING and class 1 = LEGITIMATE.
        This method returns p_phishing = P(model class 0).
        """
        try:
            x = self._prepare(x)
            x_transform = self.preprocessor.transform(x)
            if not hasattr(self.model, "predict_proba"):
                raise NetworkSecurityException(
                    f"model {type(self.model).__name__} does not support predict_proba", sys)
            proba = self.model.predict_proba(x_transform)
            # index 0 of the model's class list is model class 0 = phishing
            return proba[:, 0]
        except NetworkSecurityException:
            raise
        except Exception as e:
            raise NetworkSecurityException(e, sys)
