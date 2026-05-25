"""
AI Security Threat Monitoring Agent
=====================================
Just run:  python run.py
Then open: http://localhost:5000
"""
import subprocess, sys, os, webbrowser, threading, time

DIR = os.path.dirname(os.path.abspath(__file__))

def install_flask():
    try:
        import flask
        print("  [OK] Flask is ready")
    except ImportError:
        print("  [..] Installing Flask (one time only)...")
        subprocess.check_call([sys.executable, "-m", "pip", "install", "flask"],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        print("  [OK] Flask installed")

def open_browser():
    time.sleep(1.5)
    webbrowser.open("http://localhost:5000")

if __name__ == "__main__":
    print("")
    print("  ╔══════════════════════════════════════════╗")
    print("  ║  AI Security Threat Monitoring Agent     ║")
    print("  ╚══════════════════════════════════════════╝")
    print("")
    install_flask()
    threading.Thread(target=open_browser, daemon=True).start()
    print("  [OK] Server starting at http://localhost:5000")
    print("  [OK] Login: admin / demo1234")
    print("  [OK] Press Ctrl+C to stop")
    print("")
    os.chdir(DIR)
    from server import app
    app.run(host="0.0.0.0", port=5000, debug=False)
