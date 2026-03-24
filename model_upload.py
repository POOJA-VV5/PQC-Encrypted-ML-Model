"""
model_upload.py — Model Ingestion Module
=========================================
Accepts any pre-trained ML model file (.pkl, .joblib, .onnx, .pt, etc.)
and returns it as raw bytes for downstream encryption.

The system deliberately treats the model as an opaque binary artifact —
it does NOT load, inspect, or modify the model weights. This ensures that:
  • Any framework (sklearn, PyTorch, ONNX, etc.) is supported.
  • The encryption layer is framework-agnostic.
  • Minimal attack surface during the upload step.
"""

import os
import hashlib
import json
from pathlib import Path
from typing import Tuple


SUPPORTED_EXTENSIONS = {".pkl", ".joblib", ".onnx", ".pt", ".pth", ".h5", ".bin", ".model"}


def upload_model(model_path: str) -> Tuple[bytes, dict]:
    """
    Load a pre-trained model file from disk and return its raw bytes.

    Parameters
    ----------
    model_path : str
        Filesystem path to the trained model file.

    Returns
    -------
    model_bytes : bytes
        Raw binary content of the model file.
    metadata : dict
        File provenance information (name, size, SHA-256 hash, extension).

    Raises
    ------
    FileNotFoundError
        If the path does not exist.
    ValueError
        If the file extension is not in the supported list (can be relaxed).
    """
    path = Path(model_path)

    if not path.exists():
        raise FileNotFoundError(f"Model file not found: {model_path}")

    ext = path.suffix.lower()
    if ext not in SUPPORTED_EXTENSIONS:
        # Warn but don't block — the system handles any binary file.
        print(f"  [WARNING] Extension '{ext}' is non-standard. Proceeding anyway.")

    # Read the model as raw bytes — no parsing, no deserialization.
    with open(path, "rb") as f:
        model_bytes = f.read()

    if len(model_bytes) == 0:
        raise ValueError("Model file is empty.")

    # Compute a SHA-256 fingerprint for integrity verification later.
    sha256 = hashlib.sha256(model_bytes).hexdigest()

    metadata = {
        "original_filename": path.name,
        "extension": ext,
        "size_bytes": len(model_bytes),
        "sha256": sha256,
    }

    print(f"\n{'='*60}")
    print("  STEP 1 — MODEL UPLOAD")
    print(f"{'='*60}")
    print(f"  File        : {path.name}")
    print(f"  Size        : {len(model_bytes):,} bytes")
    print(f"  SHA-256     : {sha256[:32]}...")
    print(f"  Status      : ✓ Model uploaded successfully")

    return model_bytes, metadata


def create_demo_model(output_path: str = "/tmp/demo_model.pkl") -> str:
    """
    Create a tiny scikit-learn model for demonstration purposes.
    This represents a 'company's pre-trained model' that needs protection.

    In a real deployment, the company would supply their own model file.
    This function only exists so the demo is self-contained.
    """
    import pickle
    from sklearn.datasets import load_iris
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.preprocessing import StandardScaler
    from sklearn.pipeline import Pipeline

    # Train a simple classifier on the Iris dataset.
    # This simulates a valuable proprietary model that must be protected.
    iris = load_iris()
    X, y = iris.data, iris.target

    model = Pipeline([
        ("scaler", StandardScaler()),
        ("clf",    RandomForestClassifier(n_estimators=50, random_state=42))
    ])
    model.fit(X, y)

    # Attach metadata so the demo can show meaningful inference results.
    model._demo_feature_names = iris.feature_names
    model._demo_target_names  = iris.target_names.tolist()
    model._demo_sample_input  = X[:5].tolist()    # 5 sample inputs

    with open(output_path, "wb") as f:
        pickle.dump(model, f)

    print(f"\n  [DEMO] Trained a RandomForest (Iris dataset) → saved to {output_path}")
    return output_path
