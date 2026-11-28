from collections import Counter
from backend.agents.vuln_scanner import vuln_scanner

findings = vuln_scanner({"target_dir": "demo/vulnerable_app"})["findings"]
print(f"{len(findings)} findings")
print("By category:", dict(Counter(f["category"] for f in findings)))
print("By severity:", dict(Counter(f["severity"] for f in findings)))
print()
for f in findings:
    print(f"{f['id']:8} {f['severity']:9} {f['title'][:70]}  [{f['evidence']}]")
