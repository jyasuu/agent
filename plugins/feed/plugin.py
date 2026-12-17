#!/usr/bin/env python3
"""Feed plugin: personal newspaper prompt + units.

Pluggable capability for the agent core. Stdlib only. Native plugin
protocol: one JSON object per line (methods: manifest, call). State in
$AGENT_PLUGIN_STATE_DIR/feed.db (default agent-state/feed.db).
"""
import json
import os
import sqlite3
import sys
import time


def _schema(props, required=()):
    return {"type": "object", "properties": props, "required": list(required)}


S = {"type": "string"}
I = {"type": "integer"}
DEFAULT_PROMPT = ("Write short editorial posts about topics the user cares "
                  "about: technology, local life, and useful discoveries.")

TOOLS = [
    {"name": "feed_inspect_logs", "capability": "feed:read", "scope_args": [],
     "description": "Inspect recent feed generation/activity logs.",
     "input_schema": _schema({"limit": I})},
    {"name": "feed_prompt_get", "capability": "feed:read", "scope_args": [],
     "description": "Get the current feed prompt and whether it is the default.",
     "input_schema": _schema({})},
    {"name": "feed_prompt_reset", "capability": "feed:write", "scope_args": [],
     "description": "Reset the feed prompt to the default.",
     "input_schema": _schema({})},
    {"name": "feed_prompt_update", "capability": "feed:write", "scope_args": [],
     "description": "Replace the feed prompt.",
     "input_schema": _schema({"prompt": S}, ["prompt"])},
    {"name": "feed_regenerate", "capability": "feed:write", "scope_args": [],
     "description": "Regenerate feed units from the current prompt. Optional count and topic.",
     "input_schema": _schema({"count": I, "topic": S})},
    {"name": "feed_search", "capability": "feed:read", "scope_args": [],
     "description": "Search published feed units by keywords.",
     "input_schema": _schema({"query": S, "limit": I}, ["query"])},
    {"name": "feed_status", "capability": "feed:read", "scope_args": [],
     "description": "Feed status: unit count, prompt state, generation count.",
     "input_schema": _schema({})},
    {"name": "feed_unit_create", "capability": "feed:write", "scope_args": [],
     "description": "Create a feed unit. Returns its id.",
     "input_schema": _schema({"title": S, "body": S, "tags": S}, ["title"])},
    {"name": "feed_unit_delete", "capability": "feed:write", "scope_args": [],
     "description": "Delete a feed unit by id.",
     "input_schema": _schema({"id": S}, ["id"])},
    {"name": "feed_unit_get", "capability": "feed:read", "scope_args": [],
     "description": "Read one feed unit by id.",
     "input_schema": _schema({"id": S}, ["id"])},
    {"name": "feed_unit_list", "capability": "feed:read", "scope_args": [],
     "description": "List feed units in display order.",
     "input_schema": _schema({"limit": I})},
    {"name": "feed_unit_reorder", "capability": "feed:write", "scope_args": [],
     "description": "Reorder feed units by giving ids in the new display order.",
     "input_schema": _schema(
         {"ids": {"type": "array", "items": S}}, ["ids"])},
    {"name": "feed_unit_update", "capability": "feed:write", "scope_args": [],
     "description": "Update a feed unit's title, body, or tags.",
     "input_schema": _schema(
         {"id": S, "title": S, "body": S, "tags": S}, ["id"])},
]

DDL = """
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS units(
  id INTEGER PRIMARY KEY, title TEXT NOT NULL, body TEXT DEFAULT '',
  tags TEXT DEFAULT '', position INTEGER NOT NULL,
  created_at REAL NOT NULL, updated_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS logs(
  id INTEGER PRIMARY KEY, event TEXT NOT NULL, detail TEXT DEFAULT '',
  created_at REAL NOT NULL);
"""


def db():
    directory = os.environ.get("AGENT_PLUGIN_STATE_DIR") or "agent-state"
    os.makedirs(directory, exist_ok=True)
    conn = sqlite3.connect(os.path.join(directory, "feed.db"))
    conn.row_factory = sqlite3.Row
    conn.executescript(DDL)
    return conn


def _log(conn, event, detail=""):
    conn.execute("INSERT INTO logs(event,detail,created_at) VALUES(?,?,?)",
                 (event, detail, time.time()))


def _meta(conn, key, default=None):
    row = conn.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
    return row["value"] if row else default


def _set_meta(conn, key, value):
    conn.execute("INSERT OR REPLACE INTO meta(key,value) VALUES(?,?)",
                 (key, str(value)))


def _prompt(conn):
    return _meta(conn, "prompt", DEFAULT_PROMPT)


def _parse_id(value):
    text = str(value or "")
    if text.startswith("unit-"):
        text = text[5:]
    return int(text)


def _unit(row):
    out = dict(row)
    out["id"] = "unit-%d" % row["id"]
    return out


def _get_unit(conn, raw_id):
    row = conn.execute("SELECT * FROM units WHERE id=?",
                       (_parse_id(raw_id),)).fetchone()
    if row is None:
        raise ValueError("feed unit not found: %s" % raw_id)
    return row


def call(tool, args):
    conn = db()
    try:
        now = time.time()
        if tool == "feed_prompt_get":
            prompt = _prompt(conn)
            return {"prompt": prompt, "is_default": prompt == DEFAULT_PROMPT}
        if tool == "feed_prompt_update":
            prompt = str(args["prompt"]).strip()
            if not prompt:
                raise ValueError("prompt must not be empty")
            _set_meta(conn, "prompt", prompt)
            _log(conn, "prompt_updated", prompt[:80])
            conn.commit()
            return {"prompt": prompt, "is_default": False}
        if tool == "feed_prompt_reset":
            conn.execute("DELETE FROM meta WHERE key='prompt'")
            _log(conn, "prompt_reset")
            conn.commit()
            return {"prompt": DEFAULT_PROMPT, "is_default": True}
        if tool == "feed_status":
            count = conn.execute("SELECT COUNT(*) c FROM units").fetchone()["c"]
            return {"unit_count": count,
                    "prompt_is_default": _prompt(conn) == DEFAULT_PROMPT,
                    "generation_count": int(_meta(conn, "generations", "0")),
                    "last_regenerated_at": _meta(conn, "last_regenerated_at")}
        if tool == "feed_regenerate":
            count = int(args.get("count") or 3)
            if count < 1 or count > 20:
                raise ValueError("count must be between 1 and 20")
            generation = int(_meta(conn, "generations", "0")) + 1
            topic = str(args.get("topic") or "today")
            prompt = _prompt(conn)
            base = conn.execute(
                "SELECT COALESCE(MAX(position),-1) m FROM units"
            ).fetchone()["m"]
            created = []
            for i in range(count):
                cur = conn.execute(
                    "INSERT INTO units(title,body,tags,position,created_at,"
                    "updated_at) VALUES(?,?,?,?,?,?)",
                    ("%s briefing %d.%d" % (topic, generation, i + 1),
                     "Generated from feed prompt: %s" % prompt,
                     "generated", base + 1 + i, now, now))
                created.append("unit-%d" % cur.lastrowid)
            _set_meta(conn, "generations", generation)
            _set_meta(conn, "last_regenerated_at", now)
            _log(conn, "regenerated",
                 "generation=%d count=%d topic=%s" % (generation, count, topic))
            conn.commit()
            return {"created": created, "generation": generation}
        if tool == "feed_unit_create":
            base = conn.execute(
                "SELECT COALESCE(MAX(position),-1) m FROM units"
            ).fetchone()["m"]
            cur = conn.execute(
                "INSERT INTO units(title,body,tags,position,created_at,"
                "updated_at) VALUES(?,?,?,?,?,?)",
                (str(args["title"]), str(args.get("body", "")),
                 str(args.get("tags", "")), base + 1, now, now))
            _log(conn, "unit_created", str(args["title"])[:80])
            conn.commit()
            return {"id": "unit-%d" % cur.lastrowid}
        if tool == "feed_unit_list":
            limit = int(args.get("limit") or 50)
            rows = conn.execute(
                "SELECT * FROM units ORDER BY position, id LIMIT ?",
                (limit,)).fetchall()
            return {"units": [_unit(r) for r in rows]}
        if tool == "feed_unit_get":
            return _unit(_get_unit(conn, args["id"]))
        if tool == "feed_unit_update":
            row = _get_unit(conn, args["id"])
            conn.execute(
                "UPDATE units SET title=?, body=?, tags=?, updated_at=? "
                "WHERE id=?",
                (str(args.get("title", row["title"])),
                 str(args.get("body", row["body"])),
                 str(args.get("tags", row["tags"])), now, row["id"]))
            _log(conn, "unit_updated", "unit-%d" % row["id"])
            conn.commit()
            return _unit(_get_unit(conn, args["id"]))
        if tool == "feed_unit_delete":
            row = _get_unit(conn, args["id"])
            conn.execute("DELETE FROM units WHERE id=?", (row["id"],))
            _log(conn, "unit_deleted", "unit-%d" % row["id"])
            conn.commit()
            return {"deleted": "unit-%d" % row["id"]}
        if tool == "feed_unit_reorder":
            ids = args.get("ids") or []
            rows = [_get_unit(conn, raw) for raw in ids]  # validate first
            for position, row in enumerate(rows):
                conn.execute("UPDATE units SET position=? WHERE id=?",
                             (position, row["id"]))
            _log(conn, "units_reordered", ",".join(str(i) for i in ids))
            conn.commit()
            return {"order": ["unit-%d" % r["id"] for r in rows]}
        if tool == "feed_search":
            terms = str(args["query"]).lower().split()
            rows = conn.execute(
                "SELECT * FROM units ORDER BY position, id").fetchall()
            hits = [r for r in rows if all(
                t in (r["title"] + " " + r["body"] + " " + r["tags"]).lower()
                for t in terms)]
            limit = int(args.get("limit") or 10)
            return {"results": [_unit(r) for r in hits[:limit]]}
        if tool == "feed_inspect_logs":
            limit = int(args.get("limit") or 20)
            rows = conn.execute(
                "SELECT event, detail, created_at FROM logs "
                "ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
            return {"logs": [dict(r) for r in rows]}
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
