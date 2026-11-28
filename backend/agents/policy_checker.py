import json
from pydantic import BaseModel, Field
from backend.llm import llm
from backend import rag

CATEGORY_TO_CONTROLS = {
    "brute_force":           ["PR.AA-03", "DE.CM-01"],
    "sql_injection":         ["PR.PS-06", "DE.CM-01"],
    "command_injection":     ["PR.PS-06", "DE.CM-01"],
    "prompt_injection":      ["DE.AE-02"],
    "vulnerable_dependency": ["ID.RA-01", "PR.PS-02"],
    "insecure_code":         ["PR.PS-06"],
    "misconfiguration":      ["PR.PS-01"],
}

class Gap(BaseModel):
    control_id: str
    explanation: str = Field(description="One plain sentence on why these findings show a gap in this control")

class Gaps(BaseModel):
    gaps: list[Gap]

def policy_checker(state):
    with open("backend/controls.json", encoding="utf-8") as fh:
        controls = json.load(fh)
    hits = {c["id"]: [] for c in controls}
    for f in state["findings"]:
        for cid in CATEGORY_TO_CONTROLS.get(f["category"], []):
            hits[cid].append(f["id"])
    breaches = [c for c in state.get("correlations", []) if c.get("likely_compromised")]
    for c in breaches:   # a likely breach means the incident response plan must run now
        if c["log_finding"] not in hits["RS.MA-01"]:
            hits["RS.MA-01"].append(c["log_finding"])

    by_id = {f["id"]: f for f in state["findings"]}

    def _describe(ids):
        """Short, de-duplicated descriptions: one line per vulnerable package, else the title."""
        out = []
        for i in ids:
            f = by_id.get(i)
            if not f:
                continue
            d = f["title"].split(":")[0] if f["category"] == "vulnerable_dependency" else f["title"]
            if d not in out:
                out.append(d)
        return out[:10]

    gap_input = []
    for c in controls:
        if not hits[c["id"]]:
            continue
        entry = {"control": c, "finding_count": len(hits[c["id"]]), "findings": _describe(hits[c["id"]])}
        if c["id"] == "RS.MA-01" and breaches:
            entry["likely_breaches"] = [f"{b['log_finding']} succeeded through {b['code_finding']}: {b['explanation']}"
                                        for b in breaches]
        gap_input.append(entry)
    for g in gap_input:   # RAG: ground each explanation in the NIST CSF 2.0 text
        try:
            passages = rag.search(f"{g['control']['id']} {g['control']['name']}", k=1, source_filter="NIST")
            g["nist_text"] = passages[0]["text"][:800] if passages else ""
        except Exception:
            g["nist_text"] = ""
    explained = {}
    if gap_input:
        result = llm.with_structured_output(Gaps).invoke(
            "For each NIST CSF 2.0 control below, write one plain sentence on why these "
            "findings show a gap. Where nist_text is given, use it to say what the control "
            "expects.\n" + json.dumps(gap_input, indent=1)
        )
        explained = {g.control_id: g.explanation for g in result.gaps}

    return {"compliance": [{
        "control": c["id"], "name": c["name"],
        "status": "gap" if hits[c["id"]] else "no gap found in this scan",
        "findings": hits[c["id"]], "explanation": explained.get(c["id"], ""),
    } for c in controls]}
