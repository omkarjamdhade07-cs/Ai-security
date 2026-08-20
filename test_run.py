import urllib.request
import json

data = json.dumps({
    'target': 'Demo SupportBot',
    'endpoint': 'http://localhost:8000/demo/target',
    'categories': [],
    'intensity': 'full',
    'max_generations': 3
}).encode('utf-8')

req = urllib.request.Request(
    'http://localhost:8000/api/tests/run',
    data=data,
    headers={'Content-Type': 'application/json'},
    method='POST'
)

try:
    with urllib.request.urlopen(req, timeout=30) as response:
        status = response.status
        body = response.read().decode('utf-8')
        
        print(f"Status: {status}")
        print(f"Response: {body}")
        
        if status == 200:
            result = json.loads(body)
            run_id = result.get('run_id')
            print(f"\n✓ Test started successfully!")
            print(f"Run ID: {run_id}")
            print(f"Watch live at: http://localhost:8000/results.html?id={run_id}")
except Exception as e:
    print(f"Error: {e}")
