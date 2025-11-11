#!/usr/bin/env python3
import os
import subprocess
import platform
import time

# ==== CONFIG ====
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
BACKEND_DIR = os.path.join(BASE_DIR, "backend")
FRONTEND_DIR = os.path.join(BASE_DIR, "frontend")
VENV_PATH = os.path.join(BACKEND_DIR, "venv")
BACKEND_CMD = "uvicorn app:app --reload --host 127.0.0.1 --port 8000"
FRONTEND_CMD = ["npm", "run", "dev"]

# ==== FUNCTIONS ====

def run_backend():
    """Activate venv and run backend"""
    print("[*] Starting Python backend server...")

    # Detect platform
    if platform.system() == "Windows":
        activate_cmd = f'"{VENV_PATH}\\Scripts\\activate" && {BACKEND_CMD}'
        subprocess.Popen(["cmd", "/k", activate_cmd], cwd=BACKEND_DIR)
    else:
        # Quote path in case there are spaces
        activate_cmd = f"source '{VENV_PATH}/bin/activate' && {BACKEND_CMD}"
        subprocess.Popen(["bash", "-c", activate_cmd], cwd=BACKEND_DIR)

    print("✅ Backend started at http://127.0.0.1:8000")

def run_frontend():
    """Run Vite frontend"""
    print("[*] Starting frontend (Vite)...")
    subprocess.Popen(FRONTEND_CMD, cwd=FRONTEND_DIR)
    print("✅ Frontend started at http://localhost:5173")

def main():
    print("🚀 Launching SecureScan full stack...\n")
    time.sleep(1)

    # Start backend
    run_backend()
    time.sleep(3)

    # Start frontend
    run_frontend()

    print("\n[✔] Both backend and frontend are running!\n")
    print("🔹 Backend → http://127.0.0.1:8000")
    print("🔹 Frontend → http://localhost:5173\n")
    print("Press Ctrl+C to stop.\n")

    try:
        while True:
            time.sleep(10)
    except KeyboardInterrupt:
        print("\n🛑 Stopped both services.")

# ==== ENTRY ====
if __name__ == "__main__":
    main()
