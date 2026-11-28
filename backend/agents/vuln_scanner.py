import json, os, shutil, subprocess

# Trivy: a copy in the repo root (Windows: trivy.exe), otherwise whatever is installed on the PATH (CI)
_local = os.path.abspath("trivy.exe" if os.name == "nt" else "trivy")
TRIVY = _local if os.path.exists(_local) else (shutil.which("trivy") or "trivy")

def _run(cmd):
    out = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    return json.loads(out.stdout or "{}")     # both tools exit non-zero when they find issues

def _trivy(target):
    return _run([TRIVY, "fs", "--scanners", "vuln,misconfig,secret",
                 "--format", "json", "--quiet", target])

def _bandit(target):
    return _run(["bandit", "-r", target, "-f", "json", "-q"])

def vuln_scanner(state):
    target, findings, seen = state["target_dir"], [], set()

    for result in _trivy(target).get("Results", []):
        for v in result.get("Vulnerabilities") or []:
            key = (v["VulnerabilityID"], v["PkgName"])
            if key in seen:
                continue
            seen.add(key)
            findings.append({
                "category": "vulnerable_dependency", "severity": v["Severity"],
                "title": f"{v['PkgName']} {v['InstalledVersion']}: {v.get('Title', v['VulnerabilityID'])}",
                "evidence": result["Target"], "cve": v["VulnerabilityID"],
                "fix": f"Upgrade to {v['FixedVersion']}" if v.get("FixedVersion") else None,
            })
        for m in result.get("Misconfigurations") or []:
            findings.append({
                "category": "misconfiguration", "severity": m["Severity"],
                "title": m["Title"], "evidence": f"{result['Target']}: {m.get('Message', '')}",
                "cve": None, "fix": m.get("Resolution"),
            })

    for b in _bandit(target).get("results", []):
        findings.append({
            "category": "insecure_code", "severity": b["issue_severity"],
            "title": f"{b['test_id']}: {b['issue_text']}",
            "evidence": f"{os.path.basename(b['filename'])}:{b['line_number']}",
            "cve": None, "fix": None,
        })

    for i, f in enumerate(findings):
        f.update(id=f"SCAN-{i + 1}", source="scanner")
    return {"findings": findings}
