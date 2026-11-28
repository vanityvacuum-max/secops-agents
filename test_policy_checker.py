from backend.agents.log_monitor import log_monitor
from backend.agents.vuln_scanner import vuln_scanner
from backend.agents.threat_intel import threat_intel
from backend.agents.policy_checker import policy_checker

print("Running agents 1-3...")
state = {"findings": log_monitor({"log_paths": ["demo/logs/auth.log", "demo/logs/access.log"]})["findings"]
                     + vuln_scanner({"target_dir": "demo/vulnerable_app"})["findings"]}
state.update(threat_intel(state))

print("Running Policy Checker...\n")
for row in policy_checker(state)["compliance"]:
    mark = "GAP" if row["status"] == "gap" else "ok "
    print(f"[{mark}] {row['control']:9} {row['name']}")
    if row["status"] == "gap":
        print(f"          {len(row['findings'])} findings. {row['explanation']}")
