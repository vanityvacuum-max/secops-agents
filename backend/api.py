import json, os, sqlite3, threading
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from backend.graph import graph, DEMO_INPUT, _summary
from backend.cost import CostTracker

os.makedirs("data", exist_ok=True)
DB = "data/secops.db"
app = FastAPI(title="SecOps Agents API")
app.add_middleware(CORSMiddleware, allow_origins=["http://localhost:5173"],
                   allow_methods=["*"], allow_headers=["*"])

def db():
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    return conn

with db() as c, open("backend/schema.sql", encoding="utf-8") as f:
    c.executescript(f.read())
    try:  # databases created before cost tracking need the new column
        c.execute("ALTER TABLE runs ADD COLUMN cost_json TEXT")
    except sqlite3.OperationalError:
        pass

def _run(run_id):
    state, tracker = {}, CostTracker()
    try:
        for update in graph.stream(DEMO_INPUT, config={"callbacks": [tracker]}, stream_mode="updates"):
            for agent, output in update.items():
                with db() as c:
                    c.execute("INSERT INTO events (run_id, agent, summary) VALUES (?, ?, ?)",
                              (run_id, agent, _summary(agent, output)))
                for k, v in output.items():
                    state[k] = state.get(k, []) + v if k == "findings" else v
        intel = state.get("intel", {})
        with db() as c:
            c.executemany("INSERT INTO findings VALUES (?,?,?,?,?,?,?,?,?,?,?)", [
                (run_id, f["id"], f["source"], f["category"], f["severity"], f["title"],
                 f["evidence"], f.get("cve"), f.get("fix"),
                 int(intel.get(f["id"], {}).get("in_kev", False)), intel.get(f["id"], {}).get("epss"))
                for f in state.get("findings", [])])
            c.execute("UPDATE runs SET status='done', plan=?, compliance_json=?, correlations_json=?, cost_json=? WHERE id=?",
                      (state.get("plan"), json.dumps(state.get("compliance", [])),
                       json.dumps(state.get("correlations", [])), json.dumps(tracker.summary()), run_id))
    except Exception as e:
        with db() as c:
            c.execute("UPDATE runs SET status=? WHERE id=?", (f"error: {e}", run_id))

@app.post("/runs")
def start_run():
    with db() as c:
        run_id = c.execute("INSERT INTO runs DEFAULT VALUES").lastrowid
    threading.Thread(target=_run, args=(run_id,), daemon=True).start()
    return {"run_id": run_id}

@app.get("/runs/{run_id}")
def get_run(run_id: int):
    c = db()
    row = c.execute("SELECT * FROM runs WHERE id=?", (run_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "No such run")
    run = dict(row)
    run["agents_done"] = [dict(r) for r in c.execute(
        "SELECT agent, summary FROM events WHERE run_id=? ORDER BY rowid", (run_id,))]
    run["findings"] = [dict(r) for r in c.execute("""
        SELECT * FROM findings WHERE run_id=?
        ORDER BY CASE severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1
                               WHEN 'MEDIUM' THEN 2 ELSE 3 END, id""", (run_id,))]
    run["compliance"] = json.loads(run.pop("compliance_json") or "[]")
    run["correlations"] = json.loads(run.pop("correlations_json") or "[]")
    run["cost"] = json.loads(run.pop("cost_json", None) or "null")
    return run
