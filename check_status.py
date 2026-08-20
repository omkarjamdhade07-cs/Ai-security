#!/usr/bin/env python3
"""Check the status of the latest test run."""

import json
from urllib.request import urlopen

try:
    # Get latest test
    with urlopen("http://localhost:8000/api/tests?limit=1&sort=date_desc", timeout=10) as response:
        data = json.loads(response.read().decode("utf-8"))
        
        if not data.get("tests"):
            print("No tests found.")
        else:
            test = data["tests"][0]
            run_id = test.get("run_id")
            status = test.get("status")
            intensity = test.get("intensity", "N/A")
            progress = test.get("progress", 0)
            findings = test.get("findings_count", 0)
            
            print(f"📊 Latest Test: {run_id}")
            print(f"   Status: {status.upper()}")
            print(f"   Intensity: {intensity}")
            print(f"   Progress: {progress}%")
            print(f"   Findings: {findings}")
            print()
            print(f"🔗 View results:")
            print(f"   http://localhost:8000/results.html?id={run_id}")
            
except Exception as e:
    print(f"Error: {e}")
