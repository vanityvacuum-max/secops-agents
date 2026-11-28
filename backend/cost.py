"""Counts tokens and cost for every LLM call in a run, broken down by agent."""
import threading
from collections import defaultdict
from langchain_core.callbacks import BaseCallbackHandler

# USD per 1 million tokens. GPT-4o list price; update here if the model or price changes.
PRICES = {"input": 2.50, "output": 10.00}
MODEL = "gpt-4o"


class CostTracker(BaseCallbackHandler):
    def __init__(self):
        self._lock = threading.Lock()
        self._agent_of_run = {}
        self.by_agent = defaultdict(lambda: {"calls": 0, "input_tokens": 0, "output_tokens": 0})

    def on_chat_model_start(self, serialized, messages, *, run_id, metadata=None, **kwargs):
        with self._lock:
            self._agent_of_run[run_id] = (metadata or {}).get("langgraph_node", "other")

    def on_llm_end(self, response, *, run_id, **kwargs):
        with self._lock:
            agent = self._agent_of_run.pop(run_id, "other")
            for gens in response.generations:
                for g in gens:
                    usage = getattr(getattr(g, "message", None), "usage_metadata", None) or {}
                    a = self.by_agent[agent]
                    a["calls"] += 1
                    a["input_tokens"] += usage.get("input_tokens", 0)
                    a["output_tokens"] += usage.get("output_tokens", 0)

    def summary(self):
        def usd(i, o):
            return round(i / 1e6 * PRICES["input"] + o / 1e6 * PRICES["output"], 5)
        agents = {name: {**a, "usd": usd(a["input_tokens"], a["output_tokens"])} for name, a in self.by_agent.items()}
        tin = sum(a["input_tokens"] for a in agents.values())
        tout = sum(a["output_tokens"] for a in agents.values())
        return {"model": MODEL, "prices_per_million": PRICES,
                "calls": sum(a["calls"] for a in agents.values()),
                "input_tokens": tin, "output_tokens": tout, "total_usd": usd(tin, tout),
                "by_agent": agents}
