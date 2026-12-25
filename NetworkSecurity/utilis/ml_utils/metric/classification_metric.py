from NetworkSecurity.entity.artifact_entity import ClassificationMetricArtifact
from NetworkSecurity.exception.exception import NetworkSecurityException
from sklearn.metrics import f1_score, precision_score, recall_score, confusion_matrix
import sys

# LABEL CONTRACT: training mapped the dataset's Result (-1 phishing, 1 legit)
# to {0, 1}. So MODEL class 0 = PHISHING, class 1 = LEGITIMATE.
# All metrics below are reported for the PHISHING class (pos_label=0).
PHISHING_LABEL = 0


def get_classification_score(y_true, y_pred) -> ClassificationMetricArtifact:
    try:
        model_f1_score = f1_score(y_true, y_pred, pos_label=PHISHING_LABEL)
        model_recall_score = recall_score(y_true, y_pred, pos_label=PHISHING_LABEL)
        model_precision_score = precision_score(y_true, y_pred, pos_label=PHISHING_LABEL)
        classification_metric = ClassificationMetricArtifact(f1_score=model_f1_score,
                    precision_score=model_precision_score,
                    recall_score=model_recall_score)
        return classification_metric
    except Exception as e:
        raise NetworkSecurityException(e, sys)


def get_confusion_matrix(y_true, y_pred):
    """Confusion matrix for the phishing task.

    Returns dict: tn = legit predicted legit, fp = legit flagged phishing,
    fn = phishing passed as legit (worst error), tp = phishing caught.
    """
    try:
        cm = confusion_matrix(y_true, y_pred, labels=[1, 0])
        # labels order [legit(1), phishing(0)]
        # cm[0][0]=legit->legit (TN), cm[0][1]=legit->phishing (FP),
        # cm[1][0]=phishing->legit (FN), cm[1][1]=phishing->phishing (TP)
        return {
            "true_negatives_legit_ok": int(cm[0][0]),
            "false_positives_legit_flagged": int(cm[0][1]),
            "false_negatives_phishing_missed": int(cm[1][0]),
            "true_positives_phishing_caught": int(cm[1][1]),
        }
    except Exception as e:
        raise NetworkSecurityException(e, sys)
