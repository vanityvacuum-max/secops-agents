"""Turns data/last_run.json (from `python -m backend.graph`) into dashboard/public/snapshot.json,
in the same shape the API returns, so the deployed dashboard can replay a real run."""
import json, os

ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

with open("data/last_run.json", encoding="utf-8") as f:
    state = json.load(f)

intel = state.get("intel", {})
findings = []
for f in state.get("findings", []):
    findings.append({
        "id": f["id"], "source": f["source"], "category": f["category"], "severity": f["severity"],
        "title": f["title"], "evidence": f["evidence"], "cve": f.get("cve"), "fix": f.get("fix"),
        "in_kev": int(intel.get(f["id"], {}).get("in_kev", False)),
        "epss": intel.get(f["id"], {}).get("epss"),
    })
findings.sort(key=lambda f: (ORDER.get(f["severity"], 4), f["id"]))

correlations = state.get("correlations", [])
compliance = state.get("compliance", [])
plan = state.get("plan", "")
logs = sum(1 for f in findings if f["source"] == "logs")
scans = sum(1 for f in findings if f["source"] == "scanner")
kev = sum(1 for i in intel.values() if i.get("in_kev"))
bad = sum(1 for c in correlations if c.get("likely_compromised"))
gaps = sum(1 for c in compliance if c.get("status") == "gap")

snapshot = {
    "status": "done",
    "plan": plan,
    "agents_done": [
        {"agent": "log_monitor", "summary": f"{logs} findings"},
        {"agent": "vuln_scanner", "summary": f"{scans} findings"},
        {"agent": "threat_intel", "summary": f"{len(intel)} CVEs checked, {kev} actively exploited, {bad} attacks likely succeeded"},
        {"agent": "incident_response", "summary": f"plan written ({len(plan.splitlines())} lines)"},
        {"agent": "policy_checker", "summary": f"{gaps} of {len(compliance)} controls show a gap"},
    ],
    "findings": findings,
    "correlations": correlations,
    "compliance": compliance,
    "cost": state.get("cost"),
}

os.makedirs("dashboard/public", exist_ok=True)
with open("dashboard/public/snapshot.json", "w", encoding="utf-8") as f:
    json.dump(snapshot, f, indent=1)
print(f"Wrote dashboard/public/snapshot.json ({len(findings)} findings, {bad} likely compromised, {gaps} gaps)")
