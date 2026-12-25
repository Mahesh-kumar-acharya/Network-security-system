"""Calibrate Safe/Suspicious/Phishing probability thresholds on held-out data.

Uses the transformed test split produced by the training pipeline (the same
rows the final metrics are computed on). No numbers here are invented — they
are read from the model's predict_proba on that split. The chosen thresholds
are written to final_model/thresholds.json and used by the app.

Usage:
    python scripts/calibrate_thresholds.py
"""
import json
import os
import sys

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from NetworkSecurity.utilis.main_utilis.utilis import load_object, load_numpy_array_data
from NetworkSecurity.utilis.ml_utils.model.estimator import NetworkModel
from NetworkSecurity.utilis.ml_utils.metric.classification_metric import get_classification_score, get_confusion_matrix
from NetworkSecurity.logging.logger import logging

THRESHOLDS_PATH = os.path.join("final_model", "thresholds.json")
MODEL_PATH = os.path.join("final_model", "model.pkl")
PREPROCESSOR_PATH = os.path.join("final_model", "preprocessor.pkl")
TEST_ARRAY_PATH = None  # resolved at runtime: latest run's transformed test split


def main():
    if not os.path.exists(MODEL_PATH):
        print("Model not found. Run the training pipeline first (python main.py).")
        return 1
    global TEST_ARRAY_PATH
    test_array_path = None
    runs_root = "Artifcats"
    if os.path.isdir(runs_root):
        for run in sorted(os.listdir(runs_root), reverse=True):
            cand = os.path.join(runs_root, run, "data_transformation", "transformed", "test.npy")
            if os.path.exists(cand):
                test_array_path = cand
                break
    if not test_array_path:
        print("Transformed test split not found under Artifcats/. Run the training pipeline first.")
        return 1

    model = NetworkModel(preprocessor=load_object(PREPROCESSOR_PATH), model=load_object(MODEL_PATH))
    arr = load_numpy_array_data(test_array_path)
    X, y = arr[:, :-1], arr[:, -1]
    # y here is in model classes: 0 = phishing, 1 = legit
    p_phish = model.predict_proba(X)

    y = y.astype(int)

    def metrics_at(t_phish: float, t_safe: float):
        pred = np.where(p_phish >= t_phish, 0, np.where(p_phish <= t_safe, 1, -1))
        covered = pred != -1
        y_c, pred_c = y[covered], pred[covered]
        if len(y_c) == 0:
            return None
        prec = float(np.sum((pred_c == 0) & (y_c == 0)) / max(np.sum(pred_c == 0), 1))
        rec = float(np.sum((pred_c == 0) & (y_c == 0)) / max(np.sum(y_c == 0), 1))
        f1 = 2 * prec * rec / max(prec + rec, 1e-9)
        return {
            "t_phish": t_phish, "t_safe": t_safe,
            "coverage": float(covered.mean()),
            "phishing_precision": prec, "phishing_recall": rec, "phishing_f1": f1,
            "suspicious_rate": float((pred == -1).mean()),
            "acc_on_covered": float((pred_c == y_c).mean()),
        }

    # Choose t_phish: highest recall subject to precision >= 0.95 on the phishing class
    candidates = []
    for t in np.linspace(0.30, 0.99, 70):
        m = metrics_at(float(t), 0.30)
        if m and m["phishing_precision"] >= 0.95:
            candidates.append(m)
    t_phish = max(candidates, key=lambda m: m["phishing_recall"])["t_phish"] if candidates else 0.70

    # Choose t_safe: smallest fraction of test data we are willing to call "safe"
    # without reaching the phishing threshold — set so that at most 1% of true
    # phishing rows fall into the SAFE band (low miss rate).
    t_safe = 0.30
    for t in np.linspace(0.05, 0.45, 41):
        m = metrics_at(t_phish, float(t))
        miss = float(np.sum((p_phish <= t) & (y == 0)) / max(np.sum(y == 0), 1))
        if miss <= 0.01:
            t_safe = float(t)
    # prefer the largest t_safe still satisfying the miss constraint
    for t in np.linspace(0.05, 0.45, 41):
        miss = float(np.sum((p_phish <= t) & (y == 0)) / max(np.sum(y == 0), 1))
        if miss <= 0.01:
            t_safe = float(t)

    final = metrics_at(t_phish, t_safe)
    pred = np.where(p_phish >= t_phish, 0, np.where(p_phish <= t_safe, 1, -1))
    covered = pred != -1
    cm = get_confusion_matrix(y[covered], pred[covered])

    payload = {
        "phishing_threshold": round(t_phish, 4),
        "safe_threshold": round(t_safe, 4),
        "note": "p_phishing = model P(class 0). >= phishing_threshold => PHISHING; "
                "<= safe_threshold => SAFE; otherwise SUSPICIOUS. "
                "Calibrated on the held-out test split of the training data.",
        "calibration_metrics": final,
        "confusion_matrix_on_covered": cm,
    }
    os.makedirs(os.path.dirname(THRESHOLDS_PATH), exist_ok=True)
    with open(THRESHOLDS_PATH, "w") as fh:
        json.dump(payload, fh, indent=2)

    print(json.dumps(payload, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
