#!/usr/bin/env python3
"""State plugin: long-term memory, todo, tracking, goals.

Pluggable capability for the agent core. Stdlib only. Speaks the native
plugin protocol: one JSON object per line on stdin/stdout
(methods: manifest, call). State lives in workspace/agent-state/state.db
(override with AGENT_STATE_DB for tests); the plugin owns its schema.
"""
import collections
import json
import math
import os
import re
import sqlite3
import sys
import time


def _schema(props, required=()):
    return {"type": "object", "properties": props, "required": list(required)}


S = {"type": "string"}
I = {"type": "integer"}

TOOLS = [
    {"name": "memory_save", "capability": "memory:write", "scope_args": [],
     "description": "Save a durable memory note with provenance (source, session_id) and optional supersedes id of the claim it replaces. Returns its id.",
     "input_schema": _schema({"text": S, "tags": S, "source": S,
        "session_id": S, "supersedes": S, "salience": {"type": "number"}}, ["text"])},
    {"name": "memory_search", "capability": "memory:read", "scope_args": [],
     "description": "Ranked memory search (BM25 over words and CJK bigrams). Accepts query or queries (multiple phrasings, merged by best score). Superseded claims are hidden unless include_superseded. Returns results with score and status.",
     "input_schema": _schema({"query": S,
        "queries": {"type": "array", "items": S}, "limit": I,
        "min_score": {"type": "number"},
        "include_superseded": {"type": "boolean"}})},
    {"name": "memory_context", "capability": "memory:read", "scope_args": [],
     "description": "Resident-memory block for session start: most salient active memories, optionally ranked by query. Inject the returned text into context.",
     "input_schema": _schema({"query": S, "limit": I})},
    {"name": "memory_extract", "capability": "memory:write", "scope_args": [],
     "description": "Background extraction: scan conversation text for durable facts (preferences, decisions, constraints) and save them with source=background_extract. Returns saved ids.",
     "input_schema": _schema({"text": S, "session_id": S}, ["text"])},
    {"name": "memory_get", "capability": "memory:read", "scope_args": [],
     "description": "Read one memory by id.",
     "input_schema": _schema({"id": S}, ["id"])},
    {"name": "memory_forget", "capability": "memory:write", "scope_args": [],
     "description": "Delete a memory by id, or all memories matching a query.",
     "input_schema": _schema({"id": S, "query": S})},
    {"name": "todo_write", "capability": "state:write", "scope_args": [],
     "description": "Replace the working todo list. Items: {text, status} with status pending|in_progress|blocked|completed.",
     "input_schema": _schema({"todos": {"type": "array", "items": {"type": "object",
        "properties": {"text": S, "status": S}, "required": ["text", "status"]}}}, ["todos"])},
    {"name": "todo_list", "capability": "state:read", "scope_args": [],
     "description": "Read the current todo list.",
     "input_schema": _schema({})},
    {"name": "tracking_create", "capability": "state:write", "scope_args": [],
     "description": "Create a tracked item (reservation, delivery, project). Returns its id.",
     "input_schema": _schema({"title": S, "description": S}, ["title"])},
    {"name": "tracking_list", "capability": "state:read", "scope_args": [],
     "description": "List tracked items, optionally by status (active|completed).",
     "input_schema": _schema({"status": S})},
    {"name": "tracking_get", "capability": "state:read", "scope_args": [],
     "description": "Read one tracked item with its entries.",
     "input_schema": _schema({"id": S}, ["id"])},
    {"name": "tracking_update", "capability": "state:write", "scope_args": [],
     "description": "Update a tracked item's title or description.",
     "input_schema": _schema({"id": S, "title": S, "description": S}, ["id"])},
    {"name": "tracking_create_entry", "capability": "state:write", "scope_args": [],
     "description": "Log a progress entry on a tracked item.",
     "input_schema": _schema({"id": S, "text": S}, ["id", "text"])},
    {"name": "tracking_set_status", "capability": "state:write", "scope_args": [],
     "description": "Set a tracked item active or completed, with a reason.",
     "input_schema": _schema({"id": S, "status": S, "reason": S}, ["id", "status"])},
    {"name": "goal_create", "capability": "state:write", "scope_args": [],
     "description": "Create a durable goal. Returns its id.",
     "input_schema": _schema({"title": S, "description": S}, ["title"])},
    {"name": "goal_list", "capability": "state:read", "scope_args": [],
     "description": "List goals, optionally by status (active|completed).",
     "input_schema": _schema({"status": S})},
    {"name": "goal_get", "capability": "state:read", "scope_args": [],
     "description": "Read one goal with its entries.",
     "input_schema": _schema({"id": S}, ["id"])},
    {"name": "goal_update", "capability": "state:write", "scope_args": [],
     "description": "Update a goal's title or description.",
     "input_schema": _schema({"id": S, "title": S, "description": S}, ["id"])},
    {"name": "goal_create_entry", "capability": "state:write", "scope_args": [],
     "description": "Log a progress entry on a goal.",
     "input_schema": _schema({"id": S, "text": S}, ["id", "text"])},
    {"name": "goal_set_status", "capability": "state:write", "scope_args": [],
     "description": "Set a goal active or completed, with a reason.",
     "input_schema": _schema({"id": S, "status": S, "reason": S}, ["id", "status"])},
    {"name": "memory_explain", "capability": "memory:read", "scope_args": [],
     "description": "Explain a memory's provenance: when saved, tags, source.",
     "input_schema": _schema({"id": S}, ["id"])},
    {"name": "tracking_search", "capability": "state:read", "scope_args": [],
     "description": "Search tracked items by keywords in title/description.",
     "input_schema": _schema({"query": S}, ["query"])},
    {"name": "tracking_delete", "capability": "state:write", "scope_args": [],
     "description": "Delete a tracked item and its entries.",
     "input_schema": _schema({"id": S}, ["id"])},
    {"name": "tracking_update_entry", "capability": "state:write", "scope_args": [],
     "description": "Edit one entry on a tracked item by entry id.",
     "input_schema": _schema({"entry_id": S, "text": S}, ["entry_id", "text"])},
    {"name": "tracking_delete_entry", "capability": "state:write", "scope_args": [],
     "description": "Delete one entry from a tracked item by entry id.",
     "input_schema": _schema({"entry_id": S}, ["entry_id"])},
    {"name": "goal_search", "capability": "state:read", "scope_args": [],
     "description": "Search goals by keywords in title/description.",
     "input_schema": _schema({"query": S}, ["query"])},
    {"name": "goal_delete", "capability": "state:write", "scope_args": [],
     "description": "Delete a goal and its entries.",
     "input_schema": _schema({"id": S}, ["id"])},
    {"name": "goal_update_entry", "capability": "state:write", "scope_args": [],
     "description": "Edit one entry on a goal by entry id.",
     "input_schema": _schema({"entry_id": S, "text": S}, ["entry_id", "text"])},
    {"name": "goal_delete_entry", "capability": "state:write", "scope_args": [],
     "description": "Delete one entry from a goal by entry id.",
     "input_schema": _schema({"entry_id": S}, ["entry_id"])},
    {"name": "goal_create_briefing", "capability": "state:write", "scope_args": [],
     "description": "Create a briefing record for a goal. Returns its id.",
     "input_schema": _schema({"goal_id": S, "title": S}, ["goal_id", "title"])},
    {"name": "goal_delete_briefing", "capability": "state:write", "scope_args": [],
     "description": "Delete a goal briefing by id.",
     "input_schema": _schema({"briefing_id": S}, ["briefing_id"])},
]

DDL = """
CREATE TABLE IF NOT EXISTS memories(
  id INTEGER PRIMARY KEY, text TEXT NOT NULL, tags TEXT DEFAULT '',
  created_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS todos(
  id INTEGER PRIMARY KEY, text TEXT NOT NULL, status TEXT NOT NULL,
  position INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS items(
  id INTEGER PRIMARY KEY, kind TEXT NOT NULL, title TEXT NOT NULL,
  description TEXT DEFAULT '', status TEXT NOT NULL DEFAULT 'active',
  created_at REAL NOT NULL, updated_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS briefings(
  id INTEGER PRIMARY KEY, goal_id INTEGER NOT NULL, title TEXT NOT NULL,
  created_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS entries(
  id INTEGER PRIMARY KEY, item_id INTEGER NOT NULL, text TEXT NOT NULL,
  created_at REAL NOT NULL);
"""


def db():
    path = os.environ.get("AGENT_STATE_DB") or os.path.join(
        "agent-state", "state.db")
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.executescript(DDL)
    cols = {r[1] for r in conn.execute("PRAGMA table_info(memories)")}
    for col, decl in (("source", "TEXT DEFAULT 'memory_save'"),
                      ("session_id", "TEXT DEFAULT ''"),
                      ("supersedes", "INTEGER"),
                      ("superseded_by", "INTEGER"),
                      ("salience", "REAL DEFAULT 1.0")):
        if col not in cols:
            conn.execute("ALTER TABLE memories ADD COLUMN %s %s" % (col, decl))
    conn.commit()
    return conn


def _id(prefix, row_id):
    return "%s-%d" % (prefix, row_id)


def _parse_id(value, prefix):
    text = str(value or "")
    if text.startswith(prefix + "-"):
        text = text[len(prefix) + 1:]
    return int(text)


def _item(conn, kind, prefix, raw_id):
    row = conn.execute(
        "SELECT * FROM items WHERE id=? AND kind=?",
        (_parse_id(raw_id, prefix), kind)).fetchone()
    if row is None:
        raise ValueError("%s not found: %s" % (kind, raw_id))
    out = dict(row)
    out["id"] = _id(prefix, row["id"])
    out["entries"] = [{"id": "entry-%d" % e["id"], "text": e["text"],
                       "created_at": e["created_at"]} for e in conn.execute(
        "SELECT id, text, created_at FROM entries WHERE item_id=? ORDER BY id",
        (row["id"],))]
    return out


def _tokens(text):
    text = str(text).lower()
    tokens = re.findall(r"[a-z0-9_]+", text)
    for run in re.findall(r"[\u4e00-\u9fff]+", text):
        tokens.extend(run)  # unigrams
        tokens.extend(run[i:i + 2] for i in range(len(run) - 1))  # bigrams
    return tokens


def _memory_view(row, score=None):
    out = {"id": _id("mem", row["id"]), "text": row["text"],
           "tags": row["tags"], "created_at": row["created_at"],
           "source": row["source"], "session_id": row["session_id"],
           "salience": row["salience"],
           "status": "superseded" if row["superseded_by"] else "active",
           "supersedes": _id("mem", row["supersedes"]) if row["supersedes"] else None,
           "superseded_by": (_id("mem", row["superseded_by"])
                             if row["superseded_by"] else None)}
    if score is not None:
        out["score"] = round(score, 4)
    return out


SYNONYMS = {
    "甜度": ["糖", "半糖", "無糖", "甜"], "飲料": ["奶茶", "茶", "咖啡", "喝"],
    "外掛": ["可插拔", "plugin", "插拔"], "原則": ["要求", "必須"],
    "底座": ["核心", "agent"], "偏好": ["喜歡", "preference"],
    "架構": ["architecture", "核心", "plugin"], "旅行": ["出發", "飯店", "travel"],
    "語言": ["中文", "繁體"], "溝通": ["中文", "language"],
}


def _expand_query(query):
    tokens = set(_tokens(query))
    for word, synonyms in SYNONYMS.items():
        if word in str(query):
            for synonym in synonyms:
                tokens.update(_tokens(synonym))
    return tokens


def _search_memories(conn, queries, limit, min_score, include_superseded):
    rows = conn.execute("SELECT * FROM memories ORDER BY id").fetchall()
    if not include_superseded:
        rows = [r for r in rows if not r["superseded_by"]]
    if not rows:
        return []
    docs = [collections.Counter(_tokens(r["text"] + " " + r["tags"]))
            for r in rows]
    lengths = [max(1, sum(d.values())) for d in docs]
    avg_len = sum(lengths) / len(lengths)
    doc_freq = collections.Counter()
    for doc in docs:
        doc_freq.update(doc.keys())
    n = len(rows)
    best = {}
    for query in queries:
        for term in _expand_query(query):
            df = doc_freq.get(term, 0)
            if not df:
                continue
            idf = math.log(1 + (n - df + 0.5) / (df + 0.5))
            for row, doc, length in zip(rows, docs, lengths):
                tf = doc.get(term, 0)
                if not tf:
                    continue
                score = idf * tf * 2.2 / (tf + 1.2 * (0.25 + 0.75 * length / avg_len))
                # Exact phrase / tag hits get a boost over scattered terms.
                if term in row["tags"].lower():
                    score *= 1.5
                best[row["id"]] = best.get(row["id"], 0.0) + score
    ranked = sorted(best.items(), key=lambda kv: -kv[1])
    by_id = {r["id"]: r for r in rows}
    return [_memory_view(by_id[row_id], score)
            for row_id, score in ranked if score >= min_score][:limit]


def call(tool, args):
    conn = db()
    try:
        now = time.time()
        if tool == "memory_save":
            supersedes = (_parse_id(args["supersedes"], "mem")
                          if args.get("supersedes") else None)
            cur = conn.execute(
                "INSERT INTO memories(text,tags,created_at,source,session_id,"
                "supersedes,salience) VALUES(?,?,?,?,?,?,?)",
                (str(args["text"]), str(args.get("tags", "")), now,
                 str(args.get("source") or "memory_save"),
                 str(args.get("session_id") or ""), supersedes,
                 float(args.get("salience") or 1.0)))
            if supersedes:
                conn.execute(
                    "UPDATE memories SET superseded_by=? WHERE id=?",
                    (cur.lastrowid, supersedes))
            conn.commit()
            return {"id": _id("mem", cur.lastrowid),
                    "supersedes": args.get("supersedes")}
        if tool == "memory_search":
            queries = args.get("queries") or ([args["query"]] if args.get("query") else None)
            if not queries:
                raise ValueError("memory_search needs query or queries")
            return {"results": _search_memories(
                conn, queries, int(args.get("limit") or 10),
                float(args.get("min_score") or 0.0),
                bool(args.get("include_superseded")))}
        if tool == "memory_context":
            limit = int(args.get("limit") or 10)
            if args.get("query"):
                picked = _search_memories(conn, [args["query"]], limit, 0.0, False)
            else:
                rows = conn.execute(
                    "SELECT * FROM memories WHERE superseded_by IS NULL "
                    "ORDER BY salience DESC, id DESC LIMIT ?", (limit,)).fetchall()
                picked = [_memory_view(r) for r in rows]
            return {"memories": picked,
                    "context": "\n".join("- " + m["text"] for m in picked)}
        if tool == "memory_extract":
            markers = ("記住", "偏好", "決定", "以後", "不要", "喜歡", "討厭",
                       "prefer", "decided", "remember", "always", "never")
            saved = []
            for sentence in re.split(r"[。！？!?\n]+", str(args["text"])):
                sentence = sentence.strip()
                if len(sentence) < 4 or not any(m in sentence.lower()
                                                for m in markers):
                    continue
                exists = conn.execute(
                    "SELECT id FROM memories WHERE text=? AND "
                    "superseded_by IS NULL", (sentence,)).fetchone()
                if exists:
                    continue
                cur = conn.execute(
                    "INSERT INTO memories(text,tags,created_at,source,"
                    "session_id) VALUES(?,?,?,?,?)",
                    (sentence, "extracted", now, "background_extract",
                     str(args.get("session_id") or "")))
                saved.append(_id("mem", cur.lastrowid))
            conn.commit()
            return {"saved": saved, "count": len(saved)}
        if tool == "memory_get":
            row = conn.execute("SELECT * FROM memories WHERE id=?",
                               (_parse_id(args["id"], "mem"),)).fetchone()
            if row is None:
                raise ValueError("memory not found: %s" % args["id"])
            out = dict(row)
            out["id"] = _id("mem", row["id"])
            return out
        if tool == "memory_forget":
            if args.get("id"):
                cur = conn.execute("DELETE FROM memories WHERE id=?",
                                   (_parse_id(args["id"], "mem"),))
            elif args.get("query"):
                cur = conn.execute(
                    "DELETE FROM memories WHERE text LIKE ?",
                    ("%" + str(args["query"]) + "%",))
            else:
                raise ValueError("memory_forget needs id or query")
            conn.commit()
            return {"deleted": cur.rowcount}
        if tool == "todo_write":
            conn.execute("DELETE FROM todos")
            for pos, item in enumerate(args.get("todos") or []):
                conn.execute(
                    "INSERT INTO todos(text,status,position) VALUES(?,?,?)",
                    (str(item["text"]), str(item["status"]), pos))
            conn.commit()
            return {"count": len(args.get("todos") or [])}
        if tool == "todo_list":
            return {"todos": [dict(r) for r in conn.execute(
                "SELECT text,status FROM todos ORDER BY position")]}
        for kind, prefix in (("tracking", "trk"), ("goal", "goal")):
            if tool == kind + "_create":
                cur = conn.execute(
                    "INSERT INTO items(kind,title,description,created_at,"
                    "updated_at) VALUES(?,?,?,?,?)",
                    (kind, str(args["title"]),
                     str(args.get("description", "")), now, now))
                conn.commit()
                return {"id": _id(prefix, cur.lastrowid)}
            if tool == kind + "_list":
                sql = "SELECT * FROM items WHERE kind=?"
                params = [kind]
                if args.get("status"):
                    sql += " AND status=?"
                    params.append(str(args["status"]))
                rows = conn.execute(sql + " ORDER BY id", params).fetchall()
                return {"items": [
                    {"id": _id(prefix, r["id"]), "title": r["title"],
                     "description": r["description"], "status": r["status"]}
                    for r in rows]}
            if tool == kind + "_get":
                return _item(conn, kind, prefix, args["id"])
            if tool == kind + "_update":
                item = _item(conn, kind, prefix, args["id"])
                conn.execute(
                    "UPDATE items SET title=?, description=?, updated_at=? "
                    "WHERE id=?",
                    (str(args.get("title", item["title"])),
                     str(args.get("description", item["description"])),
                     now, _parse_id(args["id"], prefix)))
                conn.commit()
                return _item(conn, kind, prefix, args["id"])
            if tool == kind + "_create_entry":
                item = _item(conn, kind, prefix, args["id"])
                conn.execute(
                    "INSERT INTO entries(item_id,text,created_at) "
                    "VALUES(?,?,?)",
                    (_parse_id(args["id"], prefix), str(args["text"]), now))
                conn.commit()
                return {"id": item["id"], "entries": len(item["entries"]) + 1}
            if tool == kind + "_set_status":
                status = str(args["status"])
                if status not in ("active", "completed"):
                    raise ValueError("status must be active or completed")
                _item(conn, kind, prefix, args["id"])
                conn.execute(
                    "UPDATE items SET status=?, updated_at=? WHERE id=?",
                    (status, now, _parse_id(args["id"], prefix)))
                if args.get("reason"):
                    conn.execute(
                        "INSERT INTO entries(item_id,text,created_at) "
                        "VALUES(?,?,?)",
                        (_parse_id(args["id"], prefix),
                         "status=%s: %s" % (status, args["reason"]), now))
                conn.commit()
                return _item(conn, kind, prefix, args["id"])

        if tool == "memory_explain":
            row = conn.execute("SELECT * FROM memories WHERE id=?",
                               (_parse_id(args["id"], "mem"),)).fetchone()
            if row is None:
                raise ValueError("memory not found: %s" % args["id"])
            chain, seen, cursor = [], set(), row
            while cursor is not None and cursor["id"] not in seen:
                seen.add(cursor["id"])
                chain.append(_memory_view(cursor))
                cursor = (conn.execute(
                    "SELECT * FROM memories WHERE id=?",
                    (cursor["supersedes"],)).fetchone()
                    if cursor["supersedes"] else None)
            replaced_by = []
            cursor = row
            while cursor["superseded_by"] and cursor["superseded_by"] not in seen:
                seen.add(cursor["superseded_by"])
                cursor = conn.execute(
                    "SELECT * FROM memories WHERE id=?",
                    (cursor["superseded_by"],)).fetchone()
                if cursor is None:
                    break
                replaced_by.append(_memory_view(cursor))
            view = _memory_view(row)
            view["provenance"] = {
                "source": row["source"], "session_id": row["session_id"],
                "first_learned_at": chain[-1]["created_at"],
                "replaces": chain[1:], "replaced_by": replaced_by}
            return view
        for kind, prefix in (("tracking", "trk"), ("goal", "goal")):
            if tool == kind + "_search":
                terms = str(args["query"]).lower().split()
                rows = conn.execute(
                    "SELECT * FROM items WHERE kind=? ORDER BY id",
                    (kind,)).fetchall()
                hits = [r for r in rows if all(
                    term in (r["title"] + " " + r["description"]).lower()
                    for term in terms)]
                return {"items": [
                    {"id": _id(prefix, r["id"]), "title": r["title"],
                     "description": r["description"], "status": r["status"]}
                    for r in hits]}
            if tool == kind + "_delete":
                item = _item(conn, kind, prefix, args["id"])
                conn.execute("DELETE FROM entries WHERE item_id=?",
                             (_parse_id(args["id"], prefix),))
                conn.execute("DELETE FROM items WHERE id=?",
                             (_parse_id(args["id"], prefix),))
                conn.commit()
                return {"deleted": item["id"]}
            if tool == kind + "_update_entry":
                cur = conn.execute(
                    "UPDATE entries SET text=? WHERE id=?",
                    (str(args["text"]), _parse_id(args["entry_id"], "entry")))
                conn.commit()
                if cur.rowcount == 0:
                    raise ValueError("entry not found: %s" % args["entry_id"])
                return {"updated": args["entry_id"]}
            if tool == kind + "_delete_entry":
                cur = conn.execute(
                    "DELETE FROM entries WHERE id=?",
                    (_parse_id(args["entry_id"], "entry"),))
                conn.commit()
                return {"deleted": cur.rowcount}

        if tool == "goal_create_briefing":
            _item(conn, "goal", "goal", args["goal_id"])
            cur = conn.execute(
                "INSERT INTO briefings(goal_id,title,created_at) VALUES(?,?,?)",
                (_parse_id(args["goal_id"], "goal"), str(args["title"]), now))
            conn.commit()
            return {"id": _id("briefing", cur.lastrowid)}
        if tool == "goal_delete_briefing":
            cur = conn.execute("DELETE FROM briefings WHERE id=?",
                               (_parse_id(args["briefing_id"], "briefing"),))
            conn.commit()
            if cur.rowcount == 0:
                raise ValueError("briefing not found: %s" % args["briefing_id"])
            return {"deleted": args["briefing_id"]}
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
            except Exception as exc:  # tool errors are data, not crashes
                content, is_error = "error: %s" % exc, True
            out = {"id": rid,
                   "result": {"content": content, "is_error": is_error}}
        else:
            out = {"id": rid, "error": "unknown method"}
        print(json.dumps(out), flush=True)


if __name__ == "__main__":
    main()
