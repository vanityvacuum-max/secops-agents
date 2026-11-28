import os
from backend.agents.log_monitor import log_monitor
from backend.agents.vuln_scanner import vuln_scanner
from backend.agents.threat_intel import threat_intel
from backend.agents.incident_response import incident_response

print("Running agents 1-3...")
state = {"findings": log_monitor({"log_paths": ["demo/logs/auth.log", "demo/logs/access.log"]})["findings"]
                     + vuln_scanner({"target_dir": "demo/vulnerable_app"})["findings"]}
state.update(threat_intel(state))

print("Running Incident Response...\n")
plan = incident_response(state)["plan"]
print(plan)

os.makedirs("data", exist_ok=True)
with open("data/plan.md", "w", encoding="utf-8") as f:
    f.write(plan)
print("\nSaved to data/plan.md")
