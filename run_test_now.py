import json
from urllib.request import Request, urlopen

payload = {
    "target": "Demo SupportBot",
    "endpoint": "http://localhost:8000/demo/target",
    "categories": [],
    "intensity": "full",
    "max_generations": 3
}

req = Request(
    "http://localhost:8000/api/tests/run",
    data=json.dumps(payload).encode("utf-8"),
    headers={"Content-Type": "application/json"},
    method="POST"
)

with urlopen(req, timeout=30) as response:
    result = json.loads(response.read().decode("utf-8"))
    run_id = result.get("run_id")
    print(f"Test started: {run_id}")
    print(f"View at: http://localhost:8000/results.html?id={run_id}")
