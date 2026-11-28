import json
from backend.agents.log_monitor import log_monitor

result = log_monitor({"log_paths": ["demo/logs/auth.log", "demo/logs/access.log"]})
print(json.dumps(result, indent=2))
