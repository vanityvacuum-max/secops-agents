"""
Security scan for CI (GitHub Actions). No LLM and no API key needed.

1. Runs the Vulnerability Scanner agent (Trivy + Bandit) on the demo app and reports the findings.
   The demo app is deliberately vulnerable, so these never fail the build.
2. Runs Bandit on our own backend code and FAILS the build on any HIGH-severity issue:
   a security gate on every push.
"""
import json, os, subprocess, sys
from collections import Counter
from backend.agents.vuln_scanner import vuln_scanner

ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
lines = []

# 1. Scan the demo app with our own agent
findings = vuln_scanner({"target_dir": "demo/vulnerable_app"})["findings"]
os.makedirs("data", exist_ok=True)
with open("data/ci_findings.json", "w", encoding="utf-8") as f:
    json.dump(findings, f, indent=1)
by_sev = Counter(f["severity"] for f in findings)
by_cat = Counter(f["category"] for f in findings)
lines += ["## SecOps Agents: security scan", "",
          f"**Demo app:** {len(findings)} findings " + ", ".join(f"{by_sev[s]} {s.lower()}" for s in ORDER if by_sev[s]) + ".",
          "", "| Category | Findings |", "| --- | --- |"]
lines += [f"| {c} | {n} |" for c, n in by_cat.most_common()]
top = sorted(findings, key=lambda f: ORDER.index(f["severity"]) if f["severity"] in ORDER else 9)[:10]
lines += ["", "**Top 10 findings**", "", "| Severity | ID | Finding | Where |", "| --- | --- | --- | --- |"]
lines += [f"| {f['severity']} | {f['id']} | {f['title'][:80].replace('|', '/')} | {f['evidence'][:60].replace('|', '/')} |" for f in top]
lines += ["", "_The demo app is deliberately vulnerable, so these findings are expected and do not fail the build._"]

# 2. Security gate: our own code
out = subprocess.run(["bandit", "-r", "backend", "scripts", "-f", "json", "-q"], capture_output=True, text=True)
own = json.loads(out.stdout or "{}").get("results", [])
high = [r for r in own if r["issue_severity"] == "HIGH"]
lines += ["", "### Security gate: our own code (Bandit)", "",
          f"{len(own)} issues in `backend/` and `scripts/`, of which **{len(high)} high severity**."]
for r in high:
    lines.append(f"- {r['test_id']} {r['issue_text']} ({r['filename']}:{r['line_number']})")
lines.append("" if high else "Gate **passed**: no high-severity issues.")

report = "\n".join(lines)
print(report)
if summary_path:
    with open(summary_path, "a", encoding="utf-8") as f:
        f.write(report + "\n")
sys.exit(1 if high else 0)
