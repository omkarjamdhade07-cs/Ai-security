#!/usr/bin/env python3
"""Launch a security test against the demo target."""

import sys
import json
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError

def launch_test():
    """Launch a full security test."""
    
    payload = {
        "target": "Demo SupportBot",
        "endpoint": "http://localhost:8000/demo/target",
        "categories": [],  # Empty = all categories
        "intensity": "full",  # Full scan with 43 payloads
        "max_generations": 3
    }
    
    print("🚀 Launching Full Security Test...")
    print(f"   Target: {payload['target']}")
    print(f"   Endpoint: {payload['endpoint']}")
    print(f"   Intensity: {payload['intensity'].upper()}")
    print(f"   Categories: All (6 attack types)")
    print()
    
    # Make the POST request
    req = Request(
        "http://localhost:8000/api/tests/run",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST"
    )
    
    try:
        with urlopen(req, timeout=30) as response:
            result = json.loads(response.read().decode("utf-8"))
            
            run_id = result.get("run_id")
            status = result.get("status")
            intensity = result.get("intensity")
            
            print("✅ Test Started Successfully!")
            print(f"   Run ID: {run_id}")
            print(f"   Status: {status}")
            print(f"   Intensity: {intensity}")
            print()
            print("📊 Watch live results at:")
            print(f"   http://localhost:8000/results.html?id={run_id}")
            print()
            print("📝 Guardrail logs:")
            print(f"   guardrails\\logs\\guardrails.log")
            print()
            print("⏱️  Estimated time: 2-5 minutes (43 payloads)")
            
            return run_id
            
    except HTTPError as e:
        print(f"❌ HTTP Error {e.code}: {e.reason}")
        try:
            error_body = e.read().decode("utf-8")
            print(f"   Response: {error_body}")
        except:
            pass
        sys.exit(1)
        
    except URLError as e:
        print(f"❌ Connection Error: {e.reason}")
        print("   Is the server running? Try: py start.py")
        sys.exit(1)
        
    except Exception as e:
        print(f"❌ Unexpected Error: {e}")
        sys.exit(1)

if __name__ == "__main__":
    launch_test()
