import { useEffect, useState } from "react";
import Markdown from "react-markdown";

const API = "http://localhost:8000";
const LIVE = ["localhost", "127.0.0.1"].includes(window.location.hostname);
const REPLAY_MS = [900, 900, 2200, 4200, 5600];   // when each agent "finishes" in the replay
const AGENTS = [
  { id: "log_monitor", label: "Log Monitor" },
  { id: "vuln_scanner", label: "Vulnerability Scanner" },
  { id: "threat_intel", label: "Threat Intelligence" },
  { id: "incident_response", label: "Incident Response" },
  { id: "policy_checker", label: "Policy Checker" },
];

type Finding = {
  id: string; source: string; category: string; severity: string; title: string;
  evidence: string; cve: string | null; fix: string | null; in_kev: number; epss: number | null;
};
type Correlation = { log_finding: string; code_finding: string; explanation: string; likely_compromised: boolean };
type Control = { control: string; name: string; status: string; findings: string[]; explanation: string };
type AgentCost = { calls: number; input_tokens: number; output_tokens: number; usd: number };
type Cost = {
  model: string; prices_per_million: { input: number; output: number }; calls: number;
  input_tokens: number; output_tokens: number; total_usd: number; by_agent: Record<string, AgentCost>;
};
type Run = {
  status: string; plan: string | null; agents_done: { agent: string; summary: string }[];
  findings: Finding[]; correlations: Correlation[]; compliance: Control[]; cost?: Cost | null;
};

export default function App() {
  const [runId, setRunId] = useState<number | null>(null);
  const [run, setRun] = useState<Run | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [filter, setFilter] = useState("ALL");
  const [replayed, setReplayed] = useState(false);

  useEffect(() => {
    if (runId === null) return;
    const timer = setInterval(async () => {
      try {
        const r: Run = await (await fetch(`${API}/runs/${runId}`)).json();
        setRun(r);
        if (r.status !== "running") clearInterval(timer);
      } catch {
        setError("Can't reach the API. Is uvicorn running on port 8000?");
        clearInterval(timer);
      }
    }, 1000);
    return () => clearInterval(timer);
  }, [runId]);

  const replay = async () => {
    setRun(null); setError(null);
    try {
      const snap: Run = await (await fetch("/snapshot.json")).json();
      setRun({ ...snap, status: "running", agents_done: [] });
      snap.agents_done.forEach((_a, i) => setTimeout(() => {
        const last = i === snap.agents_done.length - 1;
        setRun({ ...snap, status: last ? "done" : "running", agents_done: snap.agents_done.slice(0, i + 1) });
        if (last) setReplayed(true);
      }, REPLAY_MS[i] ?? 1000 * (i + 1)));
    } catch {
      setError("Couldn't load the recorded run.");
    }
  };

  const start = async () => {
    if (!LIVE) return replay();
    setRun(null); setError(null);
    try {
      const { run_id } = await (await fetch(`${API}/runs`, { method: "POST" })).json();
      setRunId(run_id);
    } catch {
      setError("Can't reach the API. Is uvicorn running on port 8000?");
    }
  };

  const running = run !== null && run.status === "running";
  const done = run?.agents_done.map(a => a.agent) ?? [];
  const byId = Object.fromEntries((run?.findings ?? []).map(f => [f.id, f]));
  const shown = (run?.findings ?? []).filter(f => filter === "ALL" || f.severity === filter);
  const critical = run?.findings.filter(f => f.severity === "CRITICAL").length ?? 0;
  const breached = run?.correlations.filter(c => c.likely_compromised).length ?? 0;
  const gaps = run?.compliance.filter(c => c.status === "gap").length ?? 0;

  return (
    <main>
      <header>
        <div>
          <h1>SecOps Agents</h1>
          <p className="muted">Five AI agents investigating an incident end to end</p>
        </div>
        <button onClick={start} disabled={running}>{running ? "Investigating…" : "Run investigation"}</button>
      </header>

      {!LIVE && (
        <p className="banner">
          Demo mode: this replays a real recorded run of the five agents. To run a live investigation,
          clone the repository and follow the README.{replayed ? "" : " Press \"Run investigation\" to start."}
        </p>
      )}
      {error && <p className="error">{error}</p>}
      {run?.status.startsWith("error") && <p className="error">{run.status}</p>}

      <ol className="pipeline">
        {AGENTS.map(a => {
          const ev = run?.agents_done.find(e => e.agent === a.id);
          const state = ev ? "done" : running ? "waiting" : "idle";
          return (
            <li key={a.id} className={state}>
              <strong>{a.label}</strong>
              <span>{ev ? ev.summary : running ? "working…" : ""}</span>
            </li>
          );
        })}
      </ol>

      {run && run.status === "done" && (<>
        <section className="tiles">
          <div><b>{run.findings.length}</b>findings</div>
          <div className="crit"><b>{critical}</b>critical</div>
          <div className="crit"><b>{breached}</b>attacks likely succeeded</div>
          <div><b>{gaps}/{run.compliance.length}</b>NIST controls with gaps</div>
          {run.cost && <div><b>${run.cost.total_usd.toFixed(3)}</b>AI cost of this run</div>}
        </section>

        <h2>Attacks linked to weaknesses</h2>
        {run.correlations.map(c => (
          <div key={c.log_finding + c.code_finding} className={"card " + (c.likely_compromised ? "breach" : "")}>
            <div className="tag">{c.likely_compromised ? "LIKELY COMPROMISED" : "ATTEMPTED"}</div>
            <p><b>{c.log_finding}</b> {byId[c.log_finding]?.title} → <b>{c.code_finding}</b> {byId[c.code_finding]?.evidence}</p>
            <p className="muted">{c.explanation}</p>
          </div>
        ))}

        <h2>Response plan</h2>
        <div className="card plan"><Markdown>{run.plan ?? ""}</Markdown></div>

        <h2>Findings</h2>
        <div className="filters">
          {["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"].map(s => (
            <button key={s} className={filter === s ? "on" : ""} onClick={() => setFilter(s)}>{s}</button>
          ))}
        </div>
        <table>
          <thead><tr><th>Severity</th><th>ID</th><th>Finding</th><th>CVE</th><th>Evidence</th></tr></thead>
          <tbody>{shown.map(f => (
            <tr key={f.id}>
              <td><span className={"sev " + f.severity}>{f.severity}</span></td>
              <td>{f.id}</td>
              <td>{f.title}{f.fix ? <div className="muted">{f.fix}</div> : null}</td>
              <td>{f.cve ?? ""}{f.in_kev ? <div className="sev CRITICAL">exploited</div> : null}
                  {f.epss != null ? <div className="muted">EPSS {(f.epss * 100).toFixed(1)}%</div> : null}</td>
              <td className="evidence">{f.evidence}</td>
            </tr>))}
          </tbody>
        </table>

        <h2>NIST CSF 2.0 controls</h2>
        <table>
          <tbody>{run.compliance.map(c => (
            <tr key={c.control}>
              <td><span className={"sev " + (c.status === "gap" ? "HIGH" : "LOW")}>{c.status === "gap" ? "GAP" : "OK"}</span></td>
              <td><b>{c.control}</b></td>
              <td>{c.name}<div className="muted">{c.explanation}</div></td>
            </tr>))}
          </tbody>
        </table>

        {run.cost && (<>
          <h2>Cost of this run</h2>
          <p className="muted">
            {run.cost.calls} LLM calls, {run.cost.input_tokens.toLocaleString()} input and {run.cost.output_tokens.toLocaleString()} output
            tokens, at {run.cost.model} prices (${run.cost.prices_per_million.input} / ${run.cost.prices_per_million.output} per million tokens).
            Detection by the scanners and rules costs nothing.
          </p>
          <table>
            <thead><tr><th>Agent</th><th>LLM calls</th><th>Input tokens</th><th>Output tokens</th><th>Cost</th></tr></thead>
            <tbody>{Object.entries(run.cost.by_agent).sort((a, b) => b[1].usd - a[1].usd).map(([name, a]) => (
              <tr key={name}>
                <td>{AGENTS.find(x => x.id === name)?.label ?? name}</td><td>{a.calls}</td>
                <td>{a.input_tokens.toLocaleString()}</td><td>{a.output_tokens.toLocaleString()}</td><td>${a.usd.toFixed(4)}</td>
              </tr>))}
            </tbody>
          </table>
        </>)}
      </>)}
      {done.length === 0 && !running && !run && <p className="muted">Press "Run investigation" to start.</p>}
    </main>
  );
}
