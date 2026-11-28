import json, re
from collections import defaultdict
from packaging.version import InvalidVersion, Version
from backend.llm import llm
from backend import rag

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
- Base each fix on the SECURITY GUIDANCE where it applies, and cite the source in
  square brackets after the action, e.g. [OWASP SQL Injection Prevention Cheat Sheet].
- Output the markdown itself, not wrapped in a code block.

SECURITY GUIDANCE (passages retrieved from the OWASP Cheat Sheets):
{guidance}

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

GUIDANCE_QUERIES = {
    "sql_injection": "prevent SQL injection with parameterized queries and prepared statements",
    "command_injection": "prevent OS command injection, avoid passing user input to a shell",
    "brute_force": "protect login against brute force attacks with account lockout and multi-factor authentication",
    "prompt_injection": "defend an LLM application against prompt injection in untrusted input",
}

def _guidance(state):
    """Retrieve one OWASP passage per kind of problem found (RAG)."""
    findings = state["findings"]
    queries = [GUIDANCE_QUERIES[c] for c in sorted({f["category"] for f in findings if f["source"] == "logs"})
               if c in GUIDANCE_QUERIES]
    if _secrets(findings):
        queries.append("rotate leaked secrets and keep secrets out of code and environment variables")
    if any("MD5" in f.get("title", "") for f in findings):
        queries.append("store passwords with a strong adaptive hashing algorithm instead of MD5")
    if any(f["category"] == "misconfiguration" for f in findings):
        queries.append("Docker security: run the container as a non-root user")
    seen, out = set(), []
    try:
        for q in queries:
            for r in rag.search(q, k=1, source_filter="OWASP"):
                if (r["source"], r["section"]) not in seen:
                    seen.add((r["source"], r["section"]))
                    out.append(r)
    except Exception as e:   # no knowledge base or no network: the plan still works without RAG
        print(f"   (RAG unavailable: {e})")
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
    guidance = _guidance(state)
    plan = llm.invoke(PROMPT.format(
        guidance=json.dumps([{"source": g["source"], "section": g["section"], "text": g["text"][:1000]}
                             for g in guidance], indent=1) if guidance else "(none available)",
        must_first=json.dumps(_must_first(state), indent=1),
        secrets=json.dumps(_secrets(state["findings"]), indent=1),
        upgrades=json.dumps(_upgrades(state["findings"]), indent=1),
        findings=json.dumps(_compact(state["findings"]), indent=1),
        intel=json.dumps(state.get("intel", {}), indent=1),
    )).content
    plan = _strip_fences(plan)
    if guidance:
        refs = sorted({(g["source"], g["url"]) for g in guidance})
        plan += "\n\n## References\n" + "\n".join(f"- [{t}]({u})" for t, u in refs)
    return {"plan": plan}
