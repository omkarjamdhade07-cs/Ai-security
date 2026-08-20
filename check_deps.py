import subprocess, sys

packages = ["fastapi", "uvicorn", "pydantic", "multipart"]
missing  = []

for pkg in packages:
    try:
        __import__(pkg)
        print(f"OK:      {pkg}")
    except ImportError:
        print(f"MISSING: {pkg}")
        missing.append(pkg)

if missing:
    print("\nInstalling missing packages...")
    result = subprocess.run(
        [sys.executable, "-m", "pip", "install",
         "fastapi", "uvicorn[standard]", "pydantic", "python-multipart"],
        capture_output=True, text=True
    )
    print("STDOUT:", result.stdout[-2000:])
    print("STDERR:", result.stderr[-1000:])
    print("Return code:", result.returncode)
else:
    print("\nAll dependencies satisfied.")
