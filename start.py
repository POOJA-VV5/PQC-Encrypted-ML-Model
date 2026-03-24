"""
start.py — QuantumShield launcher
Run: python start.py
"""
import subprocess, sys, webbrowser, time, os

# Auto-install dependencies
def install(pkg):
    subprocess.check_call([sys.executable, "-m", "pip", "install", pkg, "-q"])

for pkg in ["flask", "cryptography", "scikit-learn", "joblib"]:
    try:
        __import__(pkg.replace("-","_"))
    except ImportError:
        print(f"Installing {pkg}…")
        install(pkg)

os.chdir(os.path.dirname(os.path.abspath(__file__)))

print("\n" + "="*60)
print("  QuantumShield - SECURE VERSION v2")
print("  🔑 Private keys are NEVER stored on the server")
print("  🔓 Decryption requires uploading your .pqkey file")
print("  🚫 Wrong key → cryptographic failure demonstrated")
print("="*60)
print("  Opening http://localhost:5000 …\n")

time.sleep(1)
webbrowser.open("http://localhost:5000")

from app import app
app.run(debug=False, port=5000)
