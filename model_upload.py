"""
model_upload.py
Handles model file ingestion and SHA-256 fingerprinting.
"""

import hashlib
import tempfile
import os


class ModelUploader:

    def fingerprint(self, model_bytes: bytes) -> str:
        return hashlib.sha256(model_bytes).hexdigest()


def create_demo_model(output_path=None):
    """Generate a small demo scikit-learn model and save it."""
    import joblib
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.datasets import load_iris
    import numpy as np

    X, y = load_iris(return_X_y=True)
    clf = RandomForestClassifier(n_estimators=10, random_state=42)
    clf.fit(X, y)

    if output_path is None:
        tmp = tempfile.mktemp(suffix=".pkl")
        output_path = tmp

    joblib.dump(clf, output_path)
    return output_path
