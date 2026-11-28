from backend.agents.log_monitor import log_monitor
from backend.agents.vuln_scanner import vuln_scanner
from backend.agents.threat_intel import threat_intel

print("Running Log Monitor and Vulnerability Scanner...")
findings = (log_monitor({"log_paths": ["demo/logs/auth.log", "demo/logs/access.log"]})["findings"]
            + vuln_scanner({"target_dir": "demo/vulnerable_app"})["findings"])
print(f"{len(findings)} findings in total\n")

print("Running Threat Intelligence...")
out = threat_intel({"findings": findings})
by_id = {f["id"]: f for f in findings}

kev_hits = [fid for fid, i in out["intel"].items() if i["in_kev"]]
print(f"\nCVEs checked: {len(out['intel'])}   Actively exploited (CISA KEV): {len(kev_hits)}")
for fid in kev_hits:
    print(f"  KEV  {fid}  {by_id[fid]['cve']}  {by_id[fid]['title'][:60]}")

top = sorted(((i["epss"] or 0, fid) for fid, i in out["intel"].items()), reverse=True)[:5]
print("\nHighest EPSS (chance of exploitation in the next 30 days):")
for score, fid in top:
    print(f"  {score:6.1%}  {fid}  {by_id[fid]['cve']}  {by_id[fid]['title'][:50]}")

print("\nAttacks linked to weaknesses:")
for c in out["correlations"]:
    flag = "LIKELY COMPROMISED" if c["likely_compromised"] else "attempted"
    print(f"  {c['log_finding']} -> {c['code_finding']}  [{flag}]")
    print(f"     {c['explanation']}")
