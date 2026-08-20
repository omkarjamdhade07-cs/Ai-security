"""
start.py — Team Mavericks one-click launcher.

Usage:
    py d:\\Team Mavericks\\start.py

What it does:
  1. Checks / installs FastAPI, uvicorn, pydantic, python-multipart
  2. Validates all backend files import cleanly
  3. Starts the server on http://localhost:8000
  4. Frontend is served automatically from /frontend by the same process
"""
from __future__ import annotations
import subprocess, sys, os, importlib, time
from pathlib import Path

ROOT    = Path(__file__).parent
BACKEND = ROOT / "backend"

PACKAGES = [
    ("fastapi",        "fastapi"),
    ("uvicorn",        "uvicorn"),
    ("pydantic",       "pydantic"),
    ("multipart",      "python-multipart"),
    ("starlette",      "starlette"),
    ("supabase",       "supabase"),
    ("dotenv",         "python-dotenv"),
]

# ── Step 1: install missing packages ─────────────────────────────────────────
print("\n" + "="*56)
print("  Team Mavericks — AI Security Testing Platform")
print("="*56)
print("\n[1/3] Checking Python dependencies...")

missing = []
for module, pkg in PACKAGES:
    try:
        importlib.import_module(module)
    except ImportError:
        missing.append(pkg)

if missing:
    print(f"  Installing: {', '.join(missing)}")
    ret = subprocess.run(
        [sys.executable, "-m", "pip", "install", "--quiet"] + missing
    )
    if ret.returncode != 0:
        print("\nERROR: Installation failed.")
        print("Please run manually:")
        print(f"  py -m pip install {' '.join(missing)}")
        input("\nPress Enter to exit.")
        sys.exit(1)
    print("  Done.\n")
else:
    print("  All packages present.\n")

# ── Step 2: validate backend imports ─────────────────────────────────────────
print("[2/3] Validating backend modules...")
sys.path.insert(0, str(BACKEND))
os.chdir(BACKEND)

try:
    import models, target, judge, seeds, orchestrator, api, database
    print("  models       OK")
    print("  target       OK")
    print("  judge        OK")
    print("  seeds        OK")
    print("  orchestrator OK")
    print("  api          OK")
    print("  database     OK")
except Exception as e:
    print(f"\nERROR importing backend module: {e}")
    import traceback; traceback.print_exc()
    input("\nPress Enter to exit.")
    sys.exit(1)

# ── Step 2b: check Supabase connection ───────────────────────────────────────
print("\n[2b/3] Checking database...")
db_status = database.ping()
if db_status["connected"]:
    print(f"  Supabase     CONNECTED ✓  ({db_status['url']})")
elif db_status["mode"] == "memory":
    print("  Supabase     NOT CONFIGURED — running with in-memory storage")
    print("  (Data will be lost on restart. Set SUPABASE_URL + SUPABASE_KEY to persist.)")
else:
    print(f"  Supabase     UNAVAILABLE — falling back to in-memory  ({db_status['url']})")
    print(f"  Tip: check your SUPABASE_URL and SUPABASE_KEY in .env")

# ── Step 3: launch server ─────────────────────────────────────────────────────
print(f"\n[3/3] Starting server...")
print(f"\n  ➜  Local:   http://localhost:8000")
print(f"  ➜  Network: http://0.0.0.0:8000")
print(f"\n  Press Ctrl+C to stop.\n")
print("="*56 + "\n")

import uvicorn
uvicorn.run(
    "api:app",
    host="0.0.0.0",
    port=8000,
    reload=False,
    log_level="info",
)
