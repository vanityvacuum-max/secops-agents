import json, os, time
from langgraph.graph import StateGraph, START, END
from backend.state import SecState
from backend.agents.log_monitor import log_monitor
from backend.agents.vuln_scanner import vuln_scanner
from backend.agents.threat_intel import threat_intel
from backend.agents.incident_response import incident_response
from backend.agents.policy_checker import policy_checker
from backend.cost import CostTracker

g = StateGraph(SecState)
g.add_node("log_monitor", log_monitor)
g.add_node("vuln_scanner", vuln_scanner)
g.add_node("threat_intel", threat_intel)
g.add_node("incident_response", incident_response)
g.add_node("policy_checker", policy_checker)

g.add_edge(START, "log_monitor")                              # these two run in parallel
g.add_edge(START, "vuln_scanner")
g.add_edge(["log_monitor", "vuln_scanner"], "threat_intel")  # waits for both
g.add_edge("threat_intel", "incident_response")
g.add_edge("incident_response", "policy_checker")
g.add_edge("policy_checker", END)

graph = g.compile()

DEMO_INPUT = {
    "log_paths": ["demo/logs/auth.log", "demo/logs/access.log"],
    "target_dir": "demo/vulnerable_app",
    "findings": [],
}

def _summary(agent, output):
    if agent in ("log_monitor", "vuln_scanner"):
        return f"{len(output['findings'])} findings"
    if agent == "threat_intel":
        kev = sum(1 for i in output["intel"].values() if i["in_kev"])
        bad = sum(1 for c in output["correlations"] if c["likely_compromised"])
        return f"{len(output['intel'])} CVEs checked, {kev} actively exploited, {bad} attacks likely succeeded"
    if agent == "incident_response":
        return f"plan written ({len(output['plan'].splitlines())} lines)"
    if agent == "policy_checker":
        gaps = sum(1 for r in output["compliance"] if r["status"] == "gap")
        return f"{gaps} of {len(output['compliance'])} controls show a gap"
    return ""

if __name__ == "__main__":
    print("Architecture (paste into https://mermaid.live for a diagram):\n")
    print(graph.get_graph().draw_mermaid())

    start, state, tracker = time.time(), {}, CostTracker()
    for update in graph.stream(DEMO_INPUT, config={"callbacks": [tracker]}, stream_mode="updates"):
        for agent, output in update.items():
            print(f"[{time.time() - start:5.1f}s] {agent:18} {_summary(agent, output)}")
            for k, v in output.items():
                state[k] = state.get(k, []) + v if k == "findings" else v

    cost = tracker.summary()
    state["cost"] = cost
    print(f"\nLLM cost of this run: ${cost['total_usd']:.4f} "
          f"({cost['calls']} calls, {cost['input_tokens']:,} input + {cost['output_tokens']:,} output tokens)")
    for agent, a in sorted(cost["by_agent"].items(), key=lambda x: -x[1]["usd"]):
        print(f"   {agent:18} ${a['usd']:.4f}  ({a['input_tokens']:,} in / {a['output_tokens']:,} out)")

    os.makedirs("data", exist_ok=True)
    with open("data/last_run.json", "w", encoding="utf-8") as f:
        json.dump(state, f, indent=1)
    print(f"\nDone in {time.time() - start:.1f}s. Full results saved to data/last_run.json")
