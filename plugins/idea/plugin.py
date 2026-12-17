#!/usr/bin/env python3
"""Idea plugin: saved ideas, starter catalog, idea widget spec.

Pluggable capability for the agent core. Stdlib only. Native plugin
protocol: one JSON object per line (methods: manifest, call). State in
$AGENT_PLUGIN_STATE_DIR/idea.db (default agent-state/idea.db), seeded
deterministically on first use. Starters are a fixed built-in catalog.
"""
import json
import os
import sqlite3
import sys


def _schema(props, required=()):
    return {"type": "object", "properties": props, "required": list(required)}


S = {"type": "string"}
I = {"type": "integer"}

TOOLS = [
    {"name": "idea_create_idea_widget", "capability": "idea:read",
     "scope_args": [],
     "description": "Return an embed spec presenting an existing idea by id.",
     "input_schema": _schema({"idea_id": S}, ["idea_id"])},
    {"name": "idea_get", "capability": "idea:read", "scope_args": [],
     "description": "Read one saved or starter idea in full by id.",
     "input_schema": _schema({"idea_id": S}, ["idea_id"])},
    {"name": "idea_list", "capability": "idea:read", "scope_args": [],
     "description": "List saved ideas the user acted on, optionally by domain/status.",
     "input_schema": _schema({"domain": S, "status": S, "limit": I})},
    {"name": "idea_list_starters", "capability": "idea:read", "scope_args": [],
     "description": "List the curated onboarding starter ideas in order.",
     "input_schema": _schema({})},
    {"name": "idea_search", "capability": "idea:read", "scope_args": [],
     "description": "Search saved ideas and the starter catalog by keywords.",
     "input_schema": _schema({"query": S, "domain": S, "limit": I},
                             ["query"])},
]

STARTERS = [
    {"id": "starter-morning-brief", "title": "Morning brief",
     "summary": "A daily brief with calendar, weather, and top tasks.",
     "domain": "productivity", "category": "daily",
     "how_it_works": "Each morning, gather the day ahead into one card."},
    {"id": "starter-trip-planner", "title": "Trip planner",
     "summary": "Plan flights, stays, and activities in one itinerary.",
     "domain": "travel", "category": "planning",
     "how_it_works": "Collect options, compare totals, keep one living plan."},
    {"id": "starter-budget-watch", "title": "Budget watch",
     "summary": "Track spending against a monthly budget with alerts.",
     "domain": "money", "category": "finance",
     "how_it_works": "Categorize spending and flag drift from the budget."},
    {"id": "starter-reading-list", "title": "Reading list",
     "summary": "Save articles and get a weekly digest of highlights.",
     "domain": "interests", "category": "reading",
     "how_it_works": "Queue links, summarize, deliver a weekly digest."},
]

SEED_IDEAS = [
    ("Bubble tea budget tracker",
     "Track bubble tea spending and sugar levels each week.",
     "money", "finance", "saved"),
    ("Kyoto photo walk",
     "A self-guided photo walk route through Kyoto side streets.",
     "travel", "planning", "acted"),
    ("Agent capability map",
     "Reverse-engineer an agent's tools and verify them with fake APIs.",
     "productivity", "research", "acted"),
]

DDL = """
CREATE TABLE IF NOT EXISTS ideas(
  id INTEGER PRIMARY KEY, title TEXT NOT NULL, summary TEXT DEFAULT '',
  domain TEXT DEFAULT '', category TEXT DEFAULT '',
  status TEXT NOT NULL DEFAULT 'saved', created_at REAL NOT NULL);
"""


def db():
    directory = os.environ.get("AGENT_PLUGIN_STATE_DIR") or "agent-state"
    os.makedirs(directory, exist_ok=True)
    conn = sqlite3.connect(os.path.join(directory, "idea.db"))
    conn.row_factory = sqlite3.Row
    conn.executescript(DDL)
    count = conn.execute("SELECT COUNT(*) c FROM ideas").fetchone()["c"]
    if count == 0:
        for index, (title, summary, domain, category, status) in enumerate(
                SEED_IDEAS):
            conn.execute(
                "INSERT INTO ideas(title,summary,domain,category,status,"
                "created_at) VALUES(?,?,?,?,?,?)",
                (title, summary, domain, category, status,
                 1700000000.0 + index))
        conn.commit()
    return conn


def _idea(row):
    out = dict(row)
    out["id"] = "idea-%d" % row["id"]
    out["source"] = "saved"
    return out


def _find(conn, raw_id):
    text = str(raw_id or "")
    for starter in STARTERS:
        if text in (starter["id"], "idea:" + starter["id"]):
            return dict(starter, source="starter")
    numeric = text[5:] if text.startswith("idea-") else text
    if numeric.startswith("idea:"):
        numeric = numeric[5:]
    try:
        row = conn.execute("SELECT * FROM ideas WHERE id=?",
                           (int(numeric),)).fetchone()
    except ValueError:
        row = None
    if row is None:
        raise ValueError("idea not found: %s" % raw_id)
    return _idea(row)


def _matches(idea, terms, domain):
    if domain and idea.get("domain") != domain:
        return False
    haystack = " ".join(str(idea.get(k, "")) for k in
                        ("title", "summary", "domain", "category")).lower()
    return all(term in haystack for term in terms)


def call(tool, args):
    conn = db()
    try:
        if tool == "idea_list_starters":
            return {"starters": [dict(s, source="starter") for s in STARTERS]}
        if tool == "idea_list":
            sql = "SELECT * FROM ideas WHERE 1=1"
            params = []
            if args.get("domain"):
                sql += " AND domain=?"
                params.append(str(args["domain"]))
            if args.get("status"):
                sql += " AND status=?"
                params.append(str(args["status"]))
            limit = int(args.get("limit") or 24)
            rows = conn.execute(sql + " ORDER BY id LIMIT ?",
                                params + [limit]).fetchall()
            return {"ideas": [_idea(r) for r in rows]}
        if tool == "idea_get":
            return _find(conn, args["idea_id"])
        if tool == "idea_search":
            terms = str(args["query"]).lower().split()
            domain = str(args["domain"]) if args.get("domain") else None
            limit = int(args.get("limit") or 10)
            saved = [_idea(r) for r in conn.execute(
                "SELECT * FROM ideas ORDER BY id")]
            results = [i for i in saved if _matches(i, terms, domain)]
            results += [dict(s, source="starter") for s in STARTERS
                        if _matches(s, terms, domain)]
            return {"results": results[:limit]}
        if tool == "idea_create_idea_widget":
            idea = _find(conn, args["idea_id"])
            return {"widget": {"kind": "idea", "idea_id": idea["id"],
                               "title": idea["title"],
                               "summary": idea["summary"],
                               "domain": idea.get("domain", "")},
                    "embed_token": "[[idea_widget:%s]]" % idea["id"]}
        return None  # unknown tool
    finally:
        conn.close()


def main():
    for line in sys.stdin:
        try:
            req = json.loads(line)
        except Exception:
            continue  # never exit on bad input
        method, rid = req.get("method"), req.get("id")
        if method == "manifest":
            out = {"id": rid, "result": {"tools": TOOLS}}
        elif method == "call":
            params = req.get("params") or {}
            try:
                result = call(params.get("tool"), params.get("args") or {})
                if result is None:
                    content, is_error = (
                        "unknown tool: %s" % params.get("tool"), True)
                else:
                    content, is_error = json.dumps(result, ensure_ascii=False), False
            except Exception as exc:
                content, is_error = "error: %s" % exc, True
            out = {"id": rid,
                   "result": {"content": content, "is_error": is_error}}
        else:
            out = {"id": rid, "error": "unknown method"}
        print(json.dumps(out), flush=True)


if __name__ == "__main__":
    main()
