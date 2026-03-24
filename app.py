"""
app.py — Flask Web Server for QuantumShield
Two pages: Main (encrypt) + Vault (stored models)
"""
import sys, os, json, time, tempfile, hashlib, pickle, traceback, uuid
sys.path.insert(0, os.path.dirname(__file__))

from flask import Flask, request, jsonify, send_from_directory
from werkzeug.utils import secure_filename

from mlkem import keygen, encapsulate, decapsulate
from aes_encrypt_model import encrypt_model, decrypt_model
from model_upload import upload_model

app = Flask(__name__, static_folder='static')
app.config['MAX_CONTENT_LENGTH'] = 500 * 1024 * 1024

STORAGE_DIR   = os.path.join(os.path.dirname(__file__), 'storage')
REGISTRY_FILE = os.path.join(STORAGE_DIR, 'registry.json')
os.makedirs(STORAGE_DIR, exist_ok=True)

SESSIONS = {}


# ── Registry helpers ──────────────────────────────────────────────────────────

def load_registry():
    if not os.path.exists(REGISTRY_FILE):
        return []
    with open(REGISTRY_FILE) as f:
        return json.load(f)

def save_registry(reg):
    with open(REGISTRY_FILE, 'w') as f:
        json.dump(reg, f, indent=2)

def add_to_registry(entry):
    reg = load_registry()
    reg.append(entry)
    save_registry(reg)


# ── Pages ─────────────────────────────────────────────────────────────────────

@app.route('/')
def index():
    return send_from_directory('static', 'index.html')

@app.route('/vault')
def vault():
    return send_from_directory('static', 'vault.html')


# ── API: Generate Keys ────────────────────────────────────────────────────────

@app.route('/api/generate-keys', methods=['POST'])
def generate_keys():
    try:
        t0 = time.perf_counter()
        public_key, private_key = keygen()
        keygen_ms = (time.perf_counter() - t0) * 1000

        session_id = hashlib.sha256(os.urandom(16)).hexdigest()[:16]
        SESSIONS[session_id] = {
            'public_key':  public_key,
            'private_key': private_key,
            'state': 'keys_generated'
        }

        return jsonify({
            'session_id':       session_id,
            'public_key_hex':   public_key.hex()[:64] + '...',
            'private_key_size': len(private_key),
            'public_key_size':  len(public_key),
            'keygen_ms':        round(keygen_ms, 2),
            'algorithm':        'ML-KEM-768 (NIST FIPS 203)',
            'security_level':   'NIST Level 3'
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500


# ── API: Encrypt ──────────────────────────────────────────────────────────────

@app.route('/api/encrypt', methods=['POST'])
def encrypt():
    try:
        session_id = request.form.get('session_id')
        model_name = request.form.get('model_name', '').strip() or None

        if not session_id or session_id not in SESSIONS:
            return jsonify({'error': 'Invalid session. Generate keys first.'}), 400

        session = SESSIONS[session_id]

        if 'file' not in request.files:
            return jsonify({'error': 'No file uploaded'}), 400

        f = request.files['file']
        if f.filename == '':
            return jsonify({'error': 'No file selected'}), 400

        tmp = tempfile.NamedTemporaryFile(delete=False, suffix=os.path.splitext(f.filename)[1])
        f.save(tmp.name)
        tmp.close()

        model_bytes, metadata = upload_model(tmp.name)
        metadata['original_filename'] = secure_filename(f.filename)
        os.unlink(tmp.name)

        aes_key, nonce, ciphertext, tag, enc_ms = encrypt_model(model_bytes)

        public_key = session['public_key']
        t0 = time.perf_counter()
        kem_ciphertext, shared_secret = encapsulate(public_key)
        encaps_ms = (time.perf_counter() - t0) * 1000

        wrapped_aes_key = bytes(a ^ b for a, b in zip(aes_key, shared_secret))

        model_id     = uuid.uuid4().hex[:12]
        display_name = model_name or metadata['original_filename']

        with open(os.path.join(STORAGE_DIR, f'{model_id}_model.bin'),  'wb') as fp: fp.write(ciphertext)
        with open(os.path.join(STORAGE_DIR, f'{model_id}_tag.bin'),    'wb') as fp: fp.write(tag)
        with open(os.path.join(STORAGE_DIR, f'{model_id}_nonce.bin'),  'wb') as fp: fp.write(nonce)
        with open(os.path.join(STORAGE_DIR, f'{model_id}_kem_ct.bin'), 'wb') as fp: fp.write(kem_ciphertext)
        with open(os.path.join(STORAGE_DIR, f'{model_id}_wrapped.bin'),'wb') as fp: fp.write(wrapped_aes_key)
        with open(os.path.join(STORAGE_DIR, f'{model_id}_privkey.bin'),'wb') as fp: fp.write(session['private_key'])

        entry = {
            'model_id':  model_id,
            'name':      display_name,
            'filename':  metadata['original_filename'],
            'size_bytes':metadata['size_bytes'],
            'sha256':    metadata['sha256'],
            'enc_size':  len(ciphertext),
            'algorithm': 'AES-256-GCM + ML-KEM-768',
            'timestamp': time.strftime('%Y-%m-%d %H:%M:%S'),
            'enc_ms':    round(enc_ms, 3),
            'encaps_ms': round(encaps_ms, 2),
        }
        add_to_registry(entry)

        session['state']          = 'encrypted'
        session['model_id']       = model_id
        session['model_metadata'] = metadata

        return jsonify({
            'success':               True,
            'model_id':              model_id,
            'filename':              metadata['original_filename'],
            'original_size':         metadata['size_bytes'],
            'encrypted_size':        len(ciphertext),
            'sha256':                metadata['sha256'],
            'aes_key_preview':       aes_key.hex()[:32] + '...',
            'shared_secret_preview': shared_secret.hex()[:32] + '...',
            'kem_ciphertext_size':   len(kem_ciphertext),
            'enc_ms':                round(enc_ms, 3),
            'encaps_ms':             round(encaps_ms, 2),
            'storage_files': [
                {'name': 'encrypted_model.bin', 'size': len(ciphertext)},
                {'name': 'kem_ciphertext.bin',  'size': len(kem_ciphertext)},
                {'name': 'wrapped_key.bin',     'size': len(wrapped_aes_key)},
                {'name': 'nonce.bin',           'size': len(nonce)},
                {'name': 'tag.bin',             'size': len(tag)},
                {'name': 'public_key.bin',      'size': len(public_key)},
            ]
        })
    except Exception as e:
        traceback.print_exc()
        return jsonify({'error': str(e)}), 500


# ── API: Decrypt (main page session) ─────────────────────────────────────────

@app.route('/api/decrypt', methods=['POST'])
def decrypt():
    try:
        data       = request.get_json()
        session_id = data.get('session_id')
        if not session_id or session_id not in SESSIONS:
            return jsonify({'error': 'Invalid session'}), 400
        session = SESSIONS[session_id]
        if session.get('state') != 'encrypted':
            return jsonify({'error': 'No encrypted model in this session.'}), 400
        return _do_decrypt(session['model_id'], session['private_key'], session['model_metadata'])
    except Exception as e:
        traceback.print_exc()
        return jsonify({'error': str(e)}), 500


# ── API: Vault list ───────────────────────────────────────────────────────────

@app.route('/api/vault/models', methods=['GET'])
def vault_models():
    return jsonify(load_registry())


# ── API: Vault decrypt ────────────────────────────────────────────────────────

@app.route('/api/vault/decrypt/<model_id>', methods=['POST'])
def vault_decrypt(model_id):
    try:
        reg   = load_registry()
        entry = next((e for e in reg if e['model_id'] == model_id), None)
        if not entry:
            return jsonify({'error': 'Model not found in vault'}), 404

        privkey_path = os.path.join(STORAGE_DIR, f'{model_id}_privkey.bin')
        if not os.path.exists(privkey_path):
            return jsonify({'error': 'Private key not available'}), 400

        with open(privkey_path, 'rb') as fp:
            private_key = fp.read()

        metadata = {'sha256': entry['sha256'], 'extension': os.path.splitext(entry['filename'])[1]}
        return _do_decrypt(model_id, private_key, metadata)
    except Exception as e:
        traceback.print_exc()
        return jsonify({'error': str(e)}), 500


# ── API: Vault delete ─────────────────────────────────────────────────────────

@app.route('/api/vault/delete/<model_id>', methods=['DELETE'])
def vault_delete(model_id):
    try:
        for s in ['_model.bin','_tag.bin','_nonce.bin','_kem_ct.bin','_wrapped.bin','_privkey.bin']:
            p = os.path.join(STORAGE_DIR, model_id + s)
            if os.path.exists(p): os.remove(p)
        reg = [e for e in load_registry() if e['model_id'] != model_id]
        save_registry(reg)
        return jsonify({'success': True})
    except Exception as e:
        return jsonify({'error': str(e)}), 500


# ── Shared decrypt logic ──────────────────────────────────────────────────────

def _do_decrypt(model_id, private_key, metadata):
    with open(os.path.join(STORAGE_DIR, f'{model_id}_model.bin'),  'rb') as fp: ciphertext      = fp.read()
    with open(os.path.join(STORAGE_DIR, f'{model_id}_tag.bin'),    'rb') as fp: tag             = fp.read()
    with open(os.path.join(STORAGE_DIR, f'{model_id}_nonce.bin'),  'rb') as fp: nonce           = fp.read()
    with open(os.path.join(STORAGE_DIR, f'{model_id}_kem_ct.bin'), 'rb') as fp: kem_ciphertext  = fp.read()
    with open(os.path.join(STORAGE_DIR, f'{model_id}_wrapped.bin'),'rb') as fp: wrapped_aes_key = fp.read()

    t0 = time.perf_counter()
    shared_secret = decapsulate(private_key, kem_ciphertext)
    decaps_ms     = (time.perf_counter() - t0) * 1000

    aes_key             = bytes(a ^ b for a, b in zip(wrapped_aes_key, shared_secret))
    model_bytes, dec_ms = decrypt_model(aes_key, nonce, ciphertext, tag)

    recovered_sha256 = hashlib.sha256(model_bytes).hexdigest()
    sha_match        = recovered_sha256 == metadata.get('sha256', '')

    predictions = []; inference_result = None
    try:
        model = pickle.loads(model_bytes)
        if hasattr(model, 'predict') and hasattr(model, '_demo_sample_input'):
            import numpy as np
            X           = np.array(model._demo_sample_input)
            preds       = model.predict(X)
            proba       = model.predict_proba(X) if hasattr(model, 'predict_proba') else None
            class_names = getattr(model, '_demo_target_names', None)
            feat_names  = getattr(model, '_demo_feature_names', [f'f{i}' for i in range(X.shape[1])])
            for i, (row, pred) in enumerate(zip(X.tolist(), preds.tolist())):
                label = class_names[pred] if class_names else str(pred)
                conf  = round(float(proba[i].max()) * 100, 1) if proba is not None else None
                predictions.append({
                    'sample': i+1,
                    'features': dict(zip([n.replace(' (cm)','') for n in feat_names], [round(v,1) for v in row])),
                    'prediction': label, 'confidence': conf
                })
            inference_result = 'success'
    except Exception as ie:
        inference_result = f'Loaded (inference skipped: {str(ie)[:60]})'

    return jsonify({
        'success': True, 'sha256_match': sha_match,
        'original_sha256':  metadata.get('sha256','')[:32]+'...',
        'recovered_sha256': recovered_sha256[:32]+'...',
        'decaps_ms': round(decaps_ms,2), 'dec_ms': round(dec_ms,3),
        'model_size': len(model_bytes),
        'inference_result': inference_result, 'predictions': predictions
    })


if __name__ == '__main__':
    print("\n" + "="*55)
    print("  QuantumShield — Web UI")
    print("  Main page : http://localhost:5000")
    print("  Vault     : http://localhost:5000/vault")
    print("="*55 + "\n")
    app.run(debug=False, port=5000)
