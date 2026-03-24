"""
start.py — One-click launcher for the QuantumShield web app.
Run this file: python start.py
Then open your browser to http://localhost:5000
"""
import subprocess, sys, os, webbrowser, time

print("""
╔══════════════════════════════════════════════════════════╗
║         QUANTUMSHIELD — WEB UI LAUNCHER                  ║
╚══════════════════════════════════════════════════════════╝
""")

# Check dependencies
missing = []
for pkg in ['flask', 'cryptography', 'sklearn']:
    try: __import__(pkg)
    except ImportError: missing.append(pkg)

if missing:
    print(f"  Installing missing packages: {', '.join(missing)}")
    subprocess.check_call([sys.executable, '-m', 'pip', 'install', 'flask', 'cryptography', 'scikit-learn'])

print("  Starting web server...")
print("  Browser will open automatically in 2 seconds.")
print("  URL: http://localhost:5000")
print("  Press Ctrl+C to stop.\n")

# Launch browser after a short delay
def open_browser():
    time.sleep(2)
    webbrowser.open('http://localhost:5000')

import threading
threading.Thread(target=open_browser, daemon=True).start()

# Start Flask from the webapp directory
os.chdir(os.path.dirname(os.path.abspath(__file__)))
os.environ['FLASK_ENV'] = 'production'

from app import app
app.run(host='127.0.0.1', port=5000, debug=False)
