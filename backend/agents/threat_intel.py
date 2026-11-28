import json, os
import httpx
from pydantic import BaseModel, Field
from backend.llm import llm

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"

def _kev_ids():
    cache = "data/kev.json"                       # download once, reuse offline
    if not os.path.exists(cache):
        os.makedirs("data", exist_ok=True)
        with open(cache, "w", encoding="utf-8") as f:
            f.write(httpx.get(KEV_URL, timeout=30, follow_redirects=True).text)
    with open(cache, encoding="utf-8") as f:
        return {v["cveID"] for v in json.load(f)["vulnerabilities"]}

def _epss(cves):
    cves = [c for c in cves if c.startswith("CVE-")]
    if not cves:
        return {}
    r = httpx.get(EPSS_URL, params={"cve": ",".join(cves)}, timeout=30)
    return {d["cve"]: float(d["epss"]) for d in r.json().get("data", [])}

class Correlation(BaseModel):
    log_finding: str = Field(description="ID of the attack seen in the logs, e.g. LOG-2")
    code_finding: str = Field(description="ID of the code or config weakness, e.g. SCAN-33")
    explanation: str = Field(description="One sentence: how this weakness lets this attack succeed")
    likely_compromised: bool = Field(description="True if the logs suggest the attack probably succeeded")

class Correlations(BaseModel):
    correlations: list[Correlation]

def threat_intel(state):
    findings = state["findings"]
    cves = sorted({f["cve"] for f in findings if f.get("cve")})
    kev, epss = _kev_ids(), _epss(cves)
    intel = {f["id"]: {"in_kev": f["cve"] in kev, "epss": epss.get(f["cve"])}
             for f in findings if f.get("cve")}

    logs = [f for f in findings if f["source"] == "logs"]
    code = [f for f in findings if f["category"] in ("insecure_code", "misconfiguration")]
    result = llm.with_structured_output(Correlations).invoke(
        "Match each attack seen in the logs to any code weakness that would let it "
        "succeed. Only link findings where the weakness genuinely explains the attack. "
        "A 200 response with a large body to an injection attempt suggests it worked.\n\n"
        f"ATTACKS:\n{json.dumps(logs, indent=1)}\n\nWEAKNESSES:\n{json.dumps(code, indent=1)}"
    )
    return {"intel": intel, "correlations": [c.model_dump() for c in result.correlations]}
