import json, re
from collections import defaultdict
from packaging.version import InvalidVersion, Version
from backend.llm import llm

PROMPT = """You are an incident responder. Write a response plan in markdown with
these sections: Summary, 1. Contain (next hour), 2. Eradicate, 3. Recover,
4. Lessons learned.

Rules:
- The FIRST actions in "Contain" must address every item in MUST ADDRESS FIRST:
  fix the vulnerable code at the exact file and line, and say what the attacker
  may have obtained and what must be reset or rotated as a result.
- Also in "Contain": every CRITICAL finding from the logs (e.g. a successful
  brute-force login) gets its own action, such as locking that account, rotating
  its credentials and reviewing what it did after logging in.
- If an SQL injection was likely successful, treat any data it queried (e.g. user
  passwords) as stolen. Treat any secret found in code or config as exposed: name each one (variable
  name, file) and rotate it.
- Use the UPGRADES list exactly as given for package versions. Do not change the versions.
- Be specific: name IPs, accounts, files, line numbers and exact package versions.
- Every action cites the finding IDs it addresses, e.g. (LOG-1, SCAN-3).
- Do not invent findings that are not in the data below.
- Output the markdown itself, not wrapped in a code block.

MUST ADDRESS FIRST (attacks that probably succeeded):
{must_first}

SECRETS TO ROTATE (every one must be named in "Contain", with the action to rotate it):
{secrets}

UPGRADES (one per package, already the safe target version):
{upgrades}

FINDINGS:
{findings}

THREAT INTEL (by finding id):
{intel}
"""

def _compact(findings):
    keep = ("id", "category", "severity", "title", "evidence", "cve", "fix", "source_ip")
    return [{k: f[k] for k in keep if f.get(k)} for f in findings]

def _upgrades(findings):
    """Highest fixed version per package, so one upgrade covers every CVE in it."""
    targets, ids = {}, defaultdict(list)
    for f in findings:
        if f["category"] != "vulnerable_dependency" or not f.get("fix"):
            continue
        pkg = f["title"].split(" ")[0]
        ids[pkg].append(f["id"])
        for v in f["fix"].replace("Upgrade to", "").split(","):
            try:
                v = Version(v.strip())
            except InvalidVersion:
                continue
            if pkg not in targets or v > targets[pkg]:
                targets[pkg] = v
    return [{"package": p, "upgrade_to": str(v), "covers": ids[p]} for p, v in sorted(targets.items())]

def _secrets(findings):
    """Exposed secrets found by the scanners, named so the plan can't skip them."""
    out = []
    for f in findings:
        text = f"{f.get('title', '')} {f.get('evidence', '')}"
        for name in re.findall(r'secret env "(\w+)"', text):
            out.append({"secret": name, "where": "Dockerfile (ENV)", "finding": f["id"]})
        if re.search(r"hardcoded password", text, re.I):
            out.append({"secret": "SECRET_KEY (hard-coded value)", "where": f.get("evidence", ""), "finding": f["id"]})
    return out

def _must_first(state):
    by_id = {f["id"]: f for f in state["findings"]}
    return [{**c,
             "attack": by_id.get(c["log_finding"], {}).get("evidence"),
             "weakness_at": by_id.get(c["code_finding"], {}).get("evidence"),
             "weakness": by_id.get(c["code_finding"], {}).get("title")}
            for c in state.get("correlations", []) if c.get("likely_compromised")]

def _strip_fences(text):
    text = text.strip()
    if text.startswith("```"):
        text = text.split("\n", 1)[1] if "\n" in text else ""
        if text.rstrip().endswith("```"):
            text = text.rstrip()[:-3]
    return text.strip()

def incident_response(state):
    plan = llm.invoke(PROMPT.format(
        must_first=json.dumps(_must_first(state), indent=1),
        secrets=json.dumps(_secrets(state["findings"]), indent=1),
        upgrades=json.dumps(_upgrades(state["findings"]), indent=1),
        findings=json.dumps(_compact(state["findings"]), indent=1),
        intel=json.dumps(state.get("intel", {}), indent=1),
    )).content
    return {"plan": _strip_fences(plan)}
