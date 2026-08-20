"""
run.py — Team Mavericks launcher.
Installs missing dependencies then starts uvicorn.
Run with:  py run.py
"""
import subprocess, sys, os, importlib

REQUIRED = {
    "fastapi":      "fastapi",
    "uvicorn":      "uvicorn",
    "pydantic":     "pydantic",
    "multipart":    "python-multipart",
    "starlette":    "starlette",
}

def check_and_install():
    to_install = []
    for module, pip_name in REQUIRED.items():
        try:
            importlib.import_module(module)
        except ImportError:
            print(f"  [missing] {pip_name}")
            to_install.append(pip_name)

    if to_install:
        print(f"\nInstalling: {' '.join(to_install)}")
        result = subprocess.run(
            [sys.executable, "-m", "pip", "install"] + to_install,
            text=True
        )
        if result.returncode != 0:
            print("ERROR: pip install failed. Please run manually:")
            print(f"  py -m pip install {' '.join(to_install)}")
            sys.exit(1)
        print("All packages installed.\n")
    else:
        print("All dependencies already installed.\n")

if __name__ == "__main__":
    print("=" * 55)
    print("  Team Mavericks — AI Security Testing Platform")
    print("=" * 55)
    print("\nChecking dependencies...")
    check_and_install()

    # Change into backend dir so relative imports work
    backend_dir = os.path.join(os.path.dirname(__file__), "backend")
    os.chdir(backend_dir)
    sys.path.insert(0, backend_dir)

    print("Starting server at http://localhost:8000 ...")
    print("Press Ctrl+C to stop.\n")

    import uvicorn
    uvicorn.run(
        "api:app",
        host="0.0.0.0",
        port=8000,
        reload=False,        # reload=True requires watchfiles; keep False for stability
        log_level="info",
    )
