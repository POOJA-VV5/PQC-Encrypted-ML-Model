"""
QuantumShield - Fixed app.py
KEY SECURITY FIX:
  - Private key is NEVER written to the storage folder
  - At encryption time, the private key is returned ONCE to the browser (download)
  - Decryption requires the user to UPLOAD their private key file
  - Wrong / missing key → explicit cryptographic failure message
"""

import os, sys, json, time, hashlib, base64, traceback
from pathlib import Path
from flask import Flask, request, jsonify, send_from_directory

# ── path setup ────────────────────────────────────────────────────────────────
BASE = Path(__file__).parent
sys.path.insert(0, str(BASE))
STORAGE = BASE / "storage"
STORAGE.mkdir(exist_ok=True)
REGISTRY = STORAGE / "registry.json"

from mlkem import MLKEM768
from aes_encrypt_model import AESModelEncryptor
from model_upload import ModelUploader

app = Flask(__name__, static_folder=str(BASE / "static"))
uploader  = ModelUploader()
encryptor = AESModelEncryptor()
kem       = MLKEM768()

# ── helpers ───────────────────────────────────────────────────────────────────

def load_registry():
    if REGISTRY.exists():
        return json.loads(REGISTRY.read_text())
    return {}

def save_registry(reg):
    REGISTRY.write_text(json.dumps(reg, indent=2))

def _infer(model_bytes, name):
    """Load model bytes and run sample inference. Returns list of result dicts."""
    import io, joblib, numpy as np
    model = joblib.load(io.BytesIO(model_bytes))
    results = []
    # Build sample inputs based on feature count
    try:
        n_features = model.n_features_in_
    except AttributeError:
        n_features = 4
    samples = np.random.default_rng(42).uniform(0, 5, (5, n_features))
    preds = model.predict(samples)
    try:
        probas = model.predict_proba(samples)
        confs  = probas.max(axis=1).tolist()
    except Exception:
        confs = [1.0] * len(preds)
    for i, (p, c) in enumerate(zip(preds, confs)):
        results.append({"sample": i+1, "prediction": str(p), "confidence": round(c*100, 1)})
    return results

# ── routes ────────────────────────────────────────────────────────────────────

@app.route("/")
def index():
    return send_from_directory(app.static_folder, "index.html")

@app.route("/vault")
def vault():
    return send_from_directory(app.static_folder, "vault.html")


@app.route("/api/encrypt", methods=["POST"])
def api_encrypt():
    """
    Encrypt a model file.
    Returns JSON with:
      - model_id
      - private_key_b64  ← sent ONCE to browser; NEVER stored on server
      - metrics
    """
    if "model" not in request.files:
        return jsonify({"error": "No model file uploaded"}), 400

    model_file = request.files["model"]
    model_name = request.form.get("name", model_file.filename) or model_file.filename
    model_bytes = model_file.read()

    try:
        t0 = time.perf_counter()

        # 1. Fingerprint
        fingerprint = hashlib.sha256(model_bytes).hexdigest()

        # 2. AES-256-GCM encrypt
        t_aes_start = time.perf_counter()
        aes_key, nonce, tag, enc_model = encryptor.encrypt(model_bytes)
        t_aes = (time.perf_counter() - t_aes_start) * 1000

        # 3. ML-KEM keygen
        t_kg_start = time.perf_counter()
        pk, sk = kem.keygen()
        t_kg = (time.perf_counter() - t_kg_start) * 1000

        # 4. Encapsulate AES key
        t_enc_start = time.perf_counter()
        kem_ct, shared_secret = kem.encapsulate(pk)
        # XOR aes_key with first 32 bytes of shared_secret so recovery needs sk
        wrapped_key = bytes(a ^ b for a, b in zip(aes_key, shared_secret[:32]))
        t_enc = (time.perf_counter() - t_enc_start) * 1000

        t_total = (time.perf_counter() - t0) * 1000

        # 5. Persist encrypted artefacts — NO private key written here
        model_id = hashlib.sha256(model_name.encode() + nonce).hexdigest()[:12]
        model_dir = STORAGE / model_id
        model_dir.mkdir(exist_ok=True)

        (model_dir / "encrypted_model.bin").write_bytes(enc_model)
        (model_dir / "kem_ciphertext.bin").write_bytes(kem_ct)
        (model_dir / "wrapped_key.bin").write_bytes(wrapped_key)
        (model_dir / "nonce.bin").write_bytes(nonce)
        (model_dir / "tag.bin").write_bytes(tag)
        (model_dir / "public_key.bin").write_bytes(pk)
        # !! private key (sk) is intentionally NOT saved here !!

        # 6. Update registry
        reg = load_registry()
        reg[model_id] = {
            "name": model_name,
            "model_id": model_id,
            "fingerprint": fingerprint,
            "size_bytes": len(model_bytes),
            "enc_size_bytes": len(enc_model),
            "algorithm": "ML-KEM-768 + AES-256-GCM",
            "created_at": time.strftime("%Y-%m-%dT%H:%M:%S")
        }
        save_registry(reg)

        # 7. Return private key as base64 — browser will trigger download
        sk_b64 = base64.b64encode(sk).decode()

        return jsonify({
            "success": True,
            "model_id": model_id,
            "model_name": model_name,
            "fingerprint": fingerprint,
            "private_key_b64": sk_b64,         # returned ONCE, never stored
            "metrics": {
                "aes_encrypt_ms":   round(t_aes, 2),
                "kem_keygen_ms":    round(t_kg, 2),
                "kem_encaps_ms":    round(t_enc, 2),
                "total_ms":         round(t_total, 2)
            },
            "storage_files": [
                "encrypted_model.bin",
                "kem_ciphertext.bin",
                "wrapped_key.bin",
                "nonce.bin",
                "tag.bin",
                "public_key.bin"
                # private_key.bin is intentionally absent
            ]
        })

    except Exception as e:
        traceback.print_exc()
        return jsonify({"error": str(e)}), 500


@app.route("/api/decrypt", methods=["POST"])
def api_decrypt():
    """
    Decrypt a model.
    Requires:  model_id (form field) + private_key file (upload)
    Wrong key  → returns {"error": "...", "key_error": true}
    """
    model_id   = request.form.get("model_id", "").strip()
    key_file   = request.files.get("private_key")

    if not model_id:
        return jsonify({"error": "model_id required"}), 400
    if not key_file:
        return jsonify({"error": "Private key file required. Upload the .pqkey file you downloaded when encrypting.", "key_error": True}), 400

    model_dir = STORAGE / model_id
    if not model_dir.exists():
        return jsonify({"error": f"Model '{model_id}' not found in storage"}), 404

    try:
        # Load user-supplied private key
        sk = key_file.read()

        # Load storage artefacts
        enc_model   = (model_dir / "encrypted_model.bin").read_bytes()
        kem_ct      = (model_dir / "kem_ciphertext.bin").read_bytes()
        wrapped_key = (model_dir / "wrapped_key.bin").read_bytes()
        nonce       = (model_dir / "nonce.bin").read_bytes()
        tag         = (model_dir / "tag.bin").read_bytes()

        # ML-KEM decapsulation
        t_dec_start = time.perf_counter()
        try:
            shared_secret = kem.decapsulate(sk, kem_ct)
        except Exception:
            # ML-KEM decapsulation itself failed (malformed key)
            return jsonify({
                "error": "❌ Decapsulation failed — the private key is invalid or corrupted.",
                "key_error": True,
                "detail": "The uploaded file is not a valid ML-KEM-768 private key."
            }), 403

        t_kem_dec = (time.perf_counter() - t_dec_start) * 1000

        # Recover AES key by XOR-ing with shared secret
        recovered_aes_key = bytes(a ^ b for a, b in zip(wrapped_key, shared_secret[:32]))

        # AES-256-GCM decryption — tag verification catches wrong-key silently
        t_aes_start = time.perf_counter()
        try:
            model_bytes = encryptor.decrypt(recovered_aes_key, nonce, tag, enc_model)
        except Exception:
            # Wrong key produced wrong shared_secret → wrong AES key → tag mismatch
            return jsonify({
                "error": "❌ Authentication tag mismatch — WRONG PRIVATE KEY detected.",
                "key_error": True,
                "detail": (
                    "The AES-256-GCM authentication tag verification failed. "
                    "This means the private key you uploaded does not match the one "
                    "used to encrypt this model. Decryption is cryptographically impossible "
                    "without the correct key."
                )
            }), 403

        t_aes_dec = (time.perf_counter() - t_aes_start) * 1000

        # Integrity check
        reg = load_registry()
        meta = reg.get(model_id, {})
        recovered_hash = hashlib.sha256(model_bytes).hexdigest()
        fingerprint_ok = (recovered_hash == meta.get("fingerprint", ""))

        # Run inference
        try:
            predictions = _infer(model_bytes, meta.get("name", "model"))
        except Exception as inf_e:
            predictions = [{"sample": 1, "prediction": f"Inference error: {inf_e}", "confidence": 0}]

        return jsonify({
            "success": True,
            "model_name": meta.get("name", model_id),
            "fingerprint_verified": fingerprint_ok,
            "recovered_hash": recovered_hash,
            "predictions": predictions,
            "metrics": {
                "kem_decaps_ms": round(t_kem_dec, 2),
                "aes_decrypt_ms": round(t_aes_dec, 2),
                "total_ms": round(t_kem_dec + t_aes_dec, 2)
            }
        })

    except Exception as e:
        traceback.print_exc()
        return jsonify({"error": str(e)}), 500


@app.route("/api/models", methods=["GET"])
def api_models():
    reg = load_registry()
    return jsonify(list(reg.values()))


@app.route("/api/delete/<model_id>", methods=["DELETE"])
def api_delete(model_id):
    import shutil
    model_dir = STORAGE / model_id
    if model_dir.exists():
        shutil.rmtree(model_dir)
    reg = load_registry()
    reg.pop(model_id, None)
    save_registry(reg)
    return jsonify({"success": True})


if __name__ == "__main__":
    print("\n" + "="*60)
    print("  QuantumShield - SECURE VERSION")
    print("  Private key is NEVER stored in storage.")
    print("  Decryption requires uploading the correct .pqkey file.")
    print("="*60 + "\n")
    app.run(debug=True, port=5000)
