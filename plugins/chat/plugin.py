#!/usr/bin/env python3
"""Chat plugin: chats, messages, connections, company conversations, forget.

Pluggable capability for the agent core. Stdlib only. Speaks the native
plugin protocol: one JSON object per line on stdin/stdout
(methods: manifest, call).

Own state lives in ``$AGENT_PLUGIN_STATE_DIR/chat.db`` (default
``agent-state/chat.db``). The forget tools are the one deliberate exception:
they scan/delete the state plugin's memories table in ``$AGENT_STATE_DB``
(default ``agent-state/state.db``), in two phases -- forget_plan records a
plan without deleting, forget_confirm executes that exact plan.

Sending a message to a chat created with kind="company" does not deliver
it; it stores a pending message that company_authorize_message then sends
or declines. That mirrors the decision-gated company conversation flow.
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
B = {"type": "boolean"}
O = {"type": "object"}
ARR_S = {"type": "array", "items": S}

TOOLS = [
    {"name": "chat_create", "capability": "chat:write", "scope_args": [],
     "description": "Create a chat. kind is 'chat' (default) or 'company' (decision-gated). Optional name/title, context_mode, and an initial message. Returns the chat id.",
     "input_schema": _schema({"name": S, "title": S, "kind": S,
                              "context_mode": S, "message": S})},
    {"name": "chat_list", "capability": "chat:read", "scope_args": [],
     "description": "List chats. Archived chats are excluded unless include_archived is true; closed chats are excluded unless include_closed is true.",
     "input_schema": _schema({"include_archived": B, "include_closed": B,
                              "kind": S, "limit": I})},
    {"name": "chat_send_message", "capability": "chat:write", "scope_args": [],
     "description": "Append a message to a chat and return its message id. On a company chat the message is stored pending a decision instead of being sent.",
     "input_schema": _schema({"chat_id": S, "id": S, "message": S, "text": S,
                              "role": S, "sender": S}, [])},
    {"name": "chat_read_messages", "capability": "chat:read", "scope_args": [],
     "description": "Read a chat's messages in order, paged with offset/limit (or before/after message id).",
     "input_schema": _schema({"chat_id": S, "id": S, "offset": I, "limit": I,
                              "before": S, "after": S})},
    {"name": "chat_rename", "capability": "chat:write", "scope_args": [],
     "description": "Rename a chat.",
     "input_schema": _schema({"chat_id": S, "id": S, "name": S, "title": S})},
    {"name": "chat_archive", "capability": "chat:write", "scope_args": [],
     "description": "Archive one chat (chat_id) or several (chat_ids). History is kept.",
     "input_schema": _schema({"chat_id": S, "id": S, "chat_ids": ARR_S})},
    {"name": "chat_unarchive", "capability": "chat:write", "scope_args": [],
     "description": "Restore archived chats to the active list.",
     "input_schema": _schema({"chat_id": S, "id": S, "chat_ids": ARR_S})},
    {"name": "chat_delete", "capability": "chat:write", "scope_args": [],
     "description": "Permanently delete chats and their messages.",
     "input_schema": _schema({"chat_id": S, "id": S, "chat_ids": ARR_S})},
    {"name": "chat_configure_connection", "capability": "chat:write",
     "scope_args": [],
     "description": "Save a messaging connection's configuration (channel/provider name plus a config object). Marks it connected unless enabled is false.",
     "input_schema": _schema({"channel": S, "name": S, "provider": S,
                              "config": O, "settings": O, "enabled": B})},
    {"name": "chat_connection_status", "capability": "chat:read",
     "scope_args": [],
     "description": "Report one connection's status, or all connections when no channel is named.",
     "input_schema": _schema({"channel": S, "name": S, "provider": S})},
    {"name": "chat_disconnect", "capability": "chat:write", "scope_args": [],
     "description": "Disconnect a messaging connection; its saved configuration is kept.",
     "input_schema": _schema({"channel": S, "name": S, "provider": S})},
    {"name": "company_authorize_message", "capability": "company:write",
     "scope_args": [],
     "description": "Decide a pending company message: decision 'send' delivers it (optional replacement text), 'decline' leaves it unsent. Identified by message_id, optionally scoped by conversation_id/chat_id.",
     "input_schema": _schema({"conversation_id": S, "chat_id": S,
                              "message_id": S, "decision": S, "text": S,
                              "reason": S, "authorized_by": S,
                              "expected_revision": I})},
    {"name": "company_close", "capability": "company:write", "scope_args": [],
     "description": "End a company conversation. Pending messages stay unsent; this does not cancel any order or booking already made.",
     "input_schema": _schema({"chat_id": S, "conversation_id": S, "id": S})},
    {"name": "forget_plan", "capability": "memory:write", "scope_args": [],
     "description": "Scan saved memories for a query and record a deletion plan. Nothing is deleted yet; returns the plan id and matching memories.",
     "input_schema": _schema({"query": S}, ["query"])},
    {"name": "forget_confirm", "capability": "memory:write", "scope_args": [],
     "description": "Execute a forget plan by plan id: deletes exactly the memories the plan matched and returns the deleted count.",
     "input_schema": _schema({"plan_id": S, "id": S})},
]

DDL = """
CREATE TABLE IF NOT EXISTS chats(
  id INTEGER PRIMARY KEY, name TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL DEFAULT 'chat', context_mode TEXT DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  created_at REAL NOT NULL, updated_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS messages(
  id INTEGER PRIMARY KEY, chat_id INTEGER NOT NULL,
  role TEXT NOT NULL DEFAULT 'user', sender TEXT DEFAULT '',
  text TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'sent',
  revision INTEGER NOT NULL DEFAULT 1,
  created_at REAL NOT NULL, decided_at REAL);
CREATE TABLE IF NOT EXISTS connections(
  name TEXT PRIMARY KEY, config TEXT NOT NULL DEFAULT '{}',
  status TEXT NOT NULL DEFAULT 'connected', updated_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS forget_plans(
  id INTEGER PRIMARY KEY, query TEXT NOT NULL, memory_ids TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'planned',
  created_at REAL NOT NULL, confirmed_at REAL);
"""

MEMORIES_DDL = """
CREATE TABLE IF NOT EXISTS memories(
  id INTEGER PRIMARY KEY, text TEXT NOT NULL, tags TEXT DEFAULT '',
  created_at REAL NOT NULL);
"""


def state_dir():
    return os.environ.get("AGENT_PLUGIN_STATE_DIR") or "agent-state"


def db():
    directory = state_dir()
    os.makedirs(directory, exist_ok=True)
    conn = sqlite3.connect(os.path.join(directory, "chat.db"))
    conn.row_factory = sqlite3.Row
    conn.executescript(DDL)
    return conn


def memories_db():
    path = os.environ.get("AGENT_STATE_DB") or os.path.join(
        "agent-state", "state.db")
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.executescript(MEMORIES_DDL)
    return conn


def _parse_id(value, prefix):
    text = str(value or "")
    if text.startswith(prefix + "-"):
        text = text[len(prefix) + 1:]
    return int(text)


def _chat_id_arg(args):
    value = args.get("chat_id") or args.get("conversation_id") or args.get("id")
    if not value:
        raise ValueError("chat_id is required")
    return _parse_id(value, "chat")


def _chat_ids_arg(args):
    values = args.get("chat_ids") or []
    if not values:
        values = [args.get("chat_id") or args.get("id")]
    if not values or not values[0]:
        raise ValueError("chat_id or chat_ids is required")
    return [_parse_id(v, "chat") for v in values]


def _chat_row(conn, chat_id):
    row = conn.execute("SELECT * FROM chats WHERE id=?", (chat_id,)).fetchone()
    if row is None:
        raise ValueError("chat not found: chat-%d" % chat_id)
    return row


def _chat_out(conn, row):
    count = conn.execute(
        "SELECT COUNT(*) AS n FROM messages WHERE chat_id=?",
        (row["id"],)).fetchone()["n"]
    return {"id": "chat-%d" % row["id"], "chat_id": "chat-%d" % row["id"],
            "name": row["name"], "title": row["name"], "kind": row["kind"],
            "context_mode": row["context_mode"], "status": row["status"],
            "archived": row["status"] == "archived",
            "message_count": count,
            "created_at": row["created_at"], "updated_at": row["updated_at"]}


def _message_out(row):
    return {"id": "msg-%d" % row["id"], "message_id": "msg-%d" % row["id"],
            "chat_id": "chat-%d" % row["chat_id"], "role": row["role"],
            "sender": row["sender"], "text": row["text"],
            "message": row["text"], "status": row["status"],
            "revision": row["revision"], "created_at": row["created_at"]}


def _append_message(conn, chat, text, role, sender, now):
    status = "pending" if chat["kind"] == "company" else "sent"
    cur = conn.execute(
        "INSERT INTO messages(chat_id,role,sender,text,status,created_at) "
        "VALUES(?,?,?,?,?,?)",
        (chat["id"], role, sender, text, status, now))
    conn.execute("UPDATE chats SET updated_at=? WHERE id=?", (now, chat["id"]))
    row = conn.execute("SELECT * FROM messages WHERE id=?",
                       (cur.lastrowid,)).fetchone()
    return _message_out(row)


def _connection_name(args):
    name = args.get("channel") or args.get("name") or args.get("provider")
    if not name:
        raise ValueError("channel is required")
    return str(name)


def _connection_out(row):
    return {"channel": row["name"], "name": row["name"],
            "status": row["status"],
            "connected": row["status"] == "connected",
            "config": json.loads(row["config"] or "{}"),
            "updated_at": row["updated_at"]}


def call(tool, args):
    conn = db()
    try:
        now = time.time()
        if tool == "chat_create":
            kind = str(args.get("kind") or "chat")
            if kind not in ("chat", "company"):
                raise ValueError("kind must be chat or company")
            name = str(args.get("name") or args.get("title") or "")
            cur = conn.execute(
                "INSERT INTO chats(name,kind,context_mode,created_at,"
                "updated_at) VALUES(?,?,?,?,?)",
                (name, kind, str(args.get("context_mode") or ""), now, now))
            chat = _chat_row(conn, cur.lastrowid)
            out = _chat_out(conn, chat)
            if args.get("message"):
                out["message"] = _append_message(
                    conn, chat, str(args["message"]), "user", "", now)
            conn.commit()
            return out
        if tool == "chat_list":
            sql = "SELECT * FROM chats WHERE 1=1"
            params = []
            if not args.get("include_archived"):
                sql += " AND status != 'archived'"
            if not args.get("include_closed"):
                sql += " AND status != 'closed'"
            if args.get("kind"):
                sql += " AND kind=?"
                params.append(str(args["kind"]))
            rows = conn.execute(sql + " ORDER BY id", params).fetchall()
            chats = [_chat_out(conn, r) for r in rows]
            if args.get("limit"):
                chats = chats[:int(args["limit"])]
            return {"chats": chats, "items": chats, "count": len(chats)}
        if tool == "chat_send_message":
            chat = _chat_row(conn, _chat_id_arg(args))
            if chat["status"] == "closed":
                raise ValueError("chat is closed: chat-%d" % chat["id"])
            text = args.get("message")
            if text is None:
                text = args.get("text")
            if text is None:
                raise ValueError("message is required")
            out = _append_message(
                conn, chat, str(text), str(args.get("role") or "user"),
                str(args.get("sender") or ""), now)
            conn.commit()
            return out
        if tool == "chat_read_messages":
            chat = _chat_row(conn, _chat_id_arg(args))
            sql = "SELECT * FROM messages WHERE chat_id=?"
            params = [chat["id"]]
            if args.get("before"):
                sql += " AND id < ?"
                params.append(_parse_id(args["before"], "msg"))
            if args.get("after"):
                sql += " AND id > ?"
                params.append(_parse_id(args["after"], "msg"))
            rows = conn.execute(sql + " ORDER BY id", params).fetchall()
            total = len(rows)
            offset = int(args.get("offset") or 0)
            limit = int(args.get("limit") or 50)
            page = rows[offset:offset + limit]
            return {"chat_id": "chat-%d" % chat["id"],
                    "messages": [_message_out(r) for r in page],
                    "total": total, "offset": offset, "limit": limit,
                    "has_more": offset + limit < total}
        if tool == "chat_rename":
            chat = _chat_row(conn, _chat_id_arg(args))
            name = args.get("name")
            if name is None:
                name = args.get("title")
            if name is None:
                raise ValueError("name is required")
            conn.execute("UPDATE chats SET name=?, updated_at=? WHERE id=?",
                         (str(name), now, chat["id"]))
            conn.commit()
            return _chat_out(conn, _chat_row(conn, chat["id"]))
        if tool in ("chat_archive", "chat_unarchive"):
            status = "archived" if tool == "chat_archive" else "active"
            done = []
            for chat_id in _chat_ids_arg(args):
                chat = _chat_row(conn, chat_id)
                if chat["status"] == "closed":
                    raise ValueError("chat is closed: chat-%d" % chat_id)
                conn.execute(
                    "UPDATE chats SET status=?, updated_at=? WHERE id=?",
                    (status, now, chat_id))
                done.append(_chat_out(conn, _chat_row(conn, chat_id)))
            conn.commit()
            return {"chats": done, "status": status, "count": len(done)}
        if tool == "chat_delete":
            deleted = []
            for chat_id in _chat_ids_arg(args):
                _chat_row(conn, chat_id)
                conn.execute("DELETE FROM messages WHERE chat_id=?",
                             (chat_id,))
                conn.execute("DELETE FROM chats WHERE id=?", (chat_id,))
                deleted.append("chat-%d" % chat_id)
            conn.commit()
            return {"deleted": deleted, "count": len(deleted)}
        if tool == "chat_configure_connection":
            name = _connection_name(args)
            config = args.get("config")
            if config is None:
                config = args.get("settings") or {}
            status = ("disconnected" if args.get("enabled") is False
                      else "connected")
            conn.execute(
                "INSERT INTO connections(name,config,status,updated_at) "
                "VALUES(?,?,?,?) ON CONFLICT(name) DO UPDATE SET "
                "config=excluded.config, status=excluded.status, "
                "updated_at=excluded.updated_at",
                (name, json.dumps(config), status, now))
            conn.commit()
            row = conn.execute("SELECT * FROM connections WHERE name=?",
                               (name,)).fetchone()
            return _connection_out(row)
        if tool == "chat_connection_status":
            if args.get("channel") or args.get("name") or args.get("provider"):
                name = _connection_name(args)
                row = conn.execute(
                    "SELECT * FROM connections WHERE name=?",
                    (name,)).fetchone()
                if row is None:
                    return {"channel": name, "name": name,
                            "status": "not_configured", "connected": False,
                            "config": {}}
                return _connection_out(row)
            rows = conn.execute(
                "SELECT * FROM connections ORDER BY name").fetchall()
            connections = [_connection_out(r) for r in rows]
            return {"connections": connections, "count": len(connections)}
        if tool == "chat_disconnect":
            name = _connection_name(args)
            row = conn.execute("SELECT * FROM connections WHERE name=?",
                               (name,)).fetchone()
            if row is None:
                raise ValueError("connection not found: %s" % name)
            conn.execute(
                "UPDATE connections SET status='disconnected', "
                "updated_at=? WHERE name=?", (now, name))
            conn.commit()
            row = conn.execute("SELECT * FROM connections WHERE name=?",
                               (name,)).fetchone()
            return _connection_out(row)
        if tool == "company_authorize_message":
            decision = str(args.get("decision") or "")
            if decision not in ("send", "decline"):
                raise ValueError("decision must be send or decline")
            if not args.get("message_id"):
                raise ValueError("message_id is required")
            row = conn.execute(
                "SELECT * FROM messages WHERE id=?",
                (_parse_id(args["message_id"], "msg"),)).fetchone()
            if row is None:
                raise ValueError("message not found: %s" % args["message_id"])
            chat = _chat_row(conn, row["chat_id"])
            if chat["kind"] != "company":
                raise ValueError("chat is not a company conversation")
            if args.get("conversation_id") or args.get("chat_id"):
                if _chat_id_arg(args) != chat["id"]:
                    raise ValueError("message does not belong to conversation")
            if row["status"] != "pending":
                raise ValueError("message is not pending: %s" % row["status"])
            if args.get("expected_revision") is not None and \
                    int(args["expected_revision"]) != row["revision"]:
                raise ValueError("revision mismatch: expected %s, current %s"
                                 % (args["expected_revision"], row["revision"]))
            text = str(args["text"]) if args.get("text") else row["text"]
            status = "sent" if decision == "send" else "declined"
            conn.execute(
                "UPDATE messages SET text=?, status=?, decided_at=? "
                "WHERE id=?", (text, status, now, row["id"]))
            conn.commit()
            out = _message_out(conn.execute(
                "SELECT * FROM messages WHERE id=?", (row["id"],)).fetchone())
            out["decision"] = decision
            out["reason"] = str(args.get("reason") or "")
            return out
        if tool == "company_close":
            chat = _chat_row(conn, _chat_id_arg(args))
            if chat["kind"] != "company":
                raise ValueError("chat is not a company conversation")
            conn.execute(
                "UPDATE chats SET status='closed', updated_at=? WHERE id=?",
                (now, chat["id"]))
            conn.commit()
            out = _chat_out(conn, _chat_row(conn, chat["id"]))
            out["closed"] = True
            return out
        if tool == "forget_plan":
            query = str(args["query"])
            terms = query.lower().split()
            mem = memories_db()
            try:
                rows = mem.execute(
                    "SELECT * FROM memories ORDER BY id").fetchall()
            finally:
                mem.close()
            matches = [r for r in rows if all(
                term in (r["text"] + " " + (r["tags"] or "")).lower()
                for term in terms)]
            cur = conn.execute(
                "INSERT INTO forget_plans(query,memory_ids,created_at) "
                "VALUES(?,?,?)",
                (query, json.dumps([r["id"] for r in matches]), now))
            conn.commit()
            return {"id": "plan-%d" % cur.lastrowid,
                    "plan_id": "plan-%d" % cur.lastrowid, "query": query,
                    "status": "planned", "count": len(matches),
                    "deleted": 0,
                    "matches": [{"id": "mem-%d" % r["id"], "text": r["text"],
                                 "tags": r["tags"]} for r in matches]}
        if tool == "forget_confirm":
            plan_value = args.get("plan_id") or args.get("id")
            if not plan_value:
                raise ValueError("plan_id is required")
            plan = conn.execute(
                "SELECT * FROM forget_plans WHERE id=?",
                (_parse_id(plan_value, "plan"),)).fetchone()
            if plan is None:
                raise ValueError("forget plan not found: %s" % plan_value)
            if plan["status"] == "confirmed":
                return {"id": "plan-%d" % plan["id"],
                        "plan_id": "plan-%d" % plan["id"],
                        "status": "confirmed", "deleted": 0}
            memory_ids = json.loads(plan["memory_ids"])
            mem = memories_db()
            try:
                deleted = 0
                for memory_id in memory_ids:
                    cur = mem.execute("DELETE FROM memories WHERE id=?",
                                      (memory_id,))
                    deleted += cur.rowcount
                mem.commit()
            finally:
                mem.close()
            conn.execute(
                "UPDATE forget_plans SET status='confirmed', "
                "confirmed_at=? WHERE id=?", (now, plan["id"]))
            conn.commit()
            return {"id": "plan-%d" % plan["id"],
                    "plan_id": "plan-%d" % plan["id"],
                    "status": "confirmed", "deleted": deleted}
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
