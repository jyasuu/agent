#!/usr/bin/env python3
"""Meta plugin: muse.* meta tools (catalog search, options, preferences,
session status, read-only DB query, visual grounding).

Pluggable capability for the agent core. Stdlib only. Speaks the native
plugin protocol: one JSON object per line on stdin/stdout
(methods: manifest, call). State lives in AGENT_PLUGIN_STATE_DIR
(default agent-state/); the plugin owns its schema.

Intent-style tools (options, reaction, skip/nothing) cannot drive the host
UI from a plugin, so they record a structured intent and return its spec
for the core/host to render or honor. Visual grounding has no real provider
here: it returns deterministic coordinates from a fake provider, marked
"fake": true, so cases can assert exact output.
"""
import glob
import hashlib
import json
import os
import re
import sqlite3
import sys
import time

STARTED_AT = time.time()


def _schema(props, required=()):
    return {"type": "object", "properties": props, "required": list(required)}


S = {"type": "string"}
I = {"type": "integer"}
ARR_S = {"type": "array", "items": {"type": "string"}}

TOOLS = [
    {"name": "muse_connector_search", "capability": "meta:read", "scope_args": [],
     "description": "Search the local connector catalog by name or capability.",
     "input_schema": _schema({"queries": ARR_S, "query": S, "maxResults": I})},
    {"name": "muse_create_options", "capability": "meta:write", "scope_args": [],
     "description": "Record an options-widget intent: tappable reply choices.",
     "input_schema": _schema({"options": ARR_S, "button_style": S}, ["options"])},
    {"name": "muse_db", "capability": "meta:read", "scope_args": [],
     "description": "Run a read-only SELECT against a sqlite db in the state dir.",
     "input_schema": _schema({"sql": S, "db": S}, ["sql"])},
    {"name": "muse_nothing_to_do", "capability": "meta:write", "scope_args": [],
     "description": "Record the intent to end the turn without replying.",
     "input_schema": _schema({"reason": S})},
    {"name": "muse_offer_preference", "capability": "meta:write", "scope_args": [],
     "description": "Offer to save a preference; records the offer, saves nothing yet.",
     "input_schema": _schema({"key": S, "value": {}, "description": S}, ["key"])},
    {"name": "muse_react_to_user_message", "capability": "meta:write", "scope_args": [],
     "description": "Record a reaction intent (emoji) for a user message.",
     "input_schema": _schema({"emoji": S, "message_id": S}, ["emoji"])},
    {"name": "muse_session_status", "capability": "meta:read", "scope_args": [],
     "description": "Session/plugin status statistics: intents, preferences, catalog size.",
     "input_schema": _schema({})},
    {"name": "muse_set_preferred", "capability": "meta:write", "scope_args": [],
     "description": "Save a preferred value (key/value) durably.",
     "input_schema": _schema({"key": S, "name": S, "value": {}})},
    {"name": "muse_skill_search", "capability": "meta:read", "scope_args": [],
     "description": "Search the local skill catalog by task or capability.",
     "input_schema": _schema({"queries": ARR_S, "query": S, "maxResults": I})},
    {"name": "muse_skip_reply", "capability": "meta:write", "scope_args": [],
     "description": "Record the intent to skip replying to this message.",
     "input_schema": _schema({"reason": S})},
    {"name": "muse_visual_grounding", "capability": "meta:read", "scope_args": ["image_path"],
     "description": "Locate objects in an image (fake provider: deterministic coords).",
     "input_schema": _schema({"image_path": S, "object_names": ARR_S,
                              "format_type": S, "title": S},
                             ["image_path", "object_names"])},
]

BUILTIN_CONNECTORS = [
    {"name": "gmail", "description": "Search, read, draft and send Gmail email",
     "aliases": ["email", "mail", "inbox"]},
    {"name": "google_calendar", "description": "Read and schedule Google Calendar events",
     "aliases": ["calendar", "schedule", "events"]},
    {"name": "google_drive", "description": "Find, upload and share Google Drive files",
     "aliases": ["drive", "files"]},
    {"name": "google_docs", "description": "Read, create and edit Google Docs",
     "aliases": ["docs", "documents"]},
    {"name": "spotify", "description": "Search and play Spotify music and podcasts",
     "aliases": ["music", "playlists"]},
    {"name": "instagram", "description": "Read and publish Instagram posts and stories",
     "aliases": ["social", "photos"]},
    {"name": "facebook_cli", "description": "Read and post to Facebook, groups and Marketplace",
     "aliases": ["facebook", "social"]},
    {"name": "threads", "description": "Read and publish Threads posts",
     "aliases": ["social"]},
    {"name": "places", "description": "Find places, addresses, hours and reviews",
     "aliases": ["restaurants", "stores", "map"]},
    {"name": "ticketmaster", "description": "Find events and compare ticket prices",
     "aliases": ["tickets", "events"]},
    {"name": "shopify", "description": "Run a Shopify store: products, orders, inventory",
     "aliases": ["store", "commerce"]},
    {"name": "stripe", "description": "Manage Stripe payments, invoices and refunds",
     "aliases": ["payments", "billing"]},
]

BUILTIN_SKILLS = [
    {"name": "documents", "description": "Read, write and revise documents, PDFs, spreadsheets, presentations",
     "aliases": ["pdf", "spreadsheet", "deck"]},
    {"name": "email_management", "description": "Find, triage, draft and send email",
     "aliases": ["email", "inbox"]},
    {"name": "scheduling", "description": "Find times across people and calendars, book appointments",
     "aliases": ["calendar", "meetings"]},
    {"name": "shopping", "description": "Find, compare and buy products with prices",
     "aliases": ["buy", "products"]},
    {"name": "flight_booking", "description": "Find and book flights by price and travel time",
     "aliases": ["flights", "travel"]},
    {"name": "hotel_booking", "description": "Compare and book hotels and rentals",
     "aliases": ["hotels", "lodging", "travel"]},
    {"name": "restaurant_reservations", "description": "Find and book restaurant tables",
     "aliases": ["restaurants", "dining"]},
    {"name": "place_discovery", "description": "Find and compare restaurants, cafes, shops, attractions",
     "aliases": ["places", "restaurants", "map"]},
    {"name": "trip_planning", "description": "Plan a trip itinerary: flights, stays, dining, activities",
     "aliases": ["travel", "itinerary"]},
    {"name": "financial_planning", "description": "Budgets, affordability, debt repayment plans",
     "aliases": ["budget", "money"]},
    {"name": "fitness_tracking", "description": "Review activity, sleep and recovery against goals",
     "aliases": ["health", "workouts"]},
    {"name": "generate_podcast", "description": "Research, script and produce a podcast episode",
     "aliases": ["audio", "podcast"]},
]

DDL = """
CREATE TABLE IF NOT EXISTS intents(
  id INTEGER PRIMARY KEY, kind TEXT NOT NULL, payload TEXT NOT NULL,
  created_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS preferences(
  key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at REAL NOT NULL);
"""


def state_dir():
    path = os.environ.get("AGENT_PLUGIN_STATE_DIR") or "agent-state"
    os.makedirs(path, exist_ok=True)
    return path


def db():
    conn = sqlite3.connect(os.path.join(state_dir(), "meta.db"))
    conn.row_factory = sqlite3.Row
    conn.executescript(DDL)
    return conn


def record_intent(conn, kind, payload):
    cur = conn.execute(
        "INSERT INTO intents(kind,payload,created_at) VALUES(?,?,?)",
        (kind, json.dumps(payload), time.time()))
    conn.commit()
    return "intent-%d" % cur.lastrowid


def catalog_plugins():
    """Scan plugins/*/plugin.json near cwd and near this plugin file."""
    roots = [os.getcwd(),
             os.path.dirname(os.path.dirname(os.path.dirname(
                 os.path.abspath(__file__))))]
    found = {}
    for root in roots:
        for path in glob.glob(os.path.join(root, "plugins", "*", "plugin.json")):
            try:
                with open(path) as f:
                    manifest = json.load(f)
            except Exception:
                continue
            name = manifest.get("name") or os.path.basename(
                os.path.dirname(path))
            tools = manifest.get("tools") or []
            found[name] = {
                "name": name,
                "description": "Local plugin with %d tools: %s" % (
                    len(tools), ", ".join(t.get("name", "") for t in tools[:8])),
                "aliases": [t.get("name", "") for t in tools],
                "source": "plugin",
            }
    return list(found.values())


def search_catalog(entries, args):
    queries = args.get("queries") or (
        [args["query"]] if args.get("query") else [])
    if not queries:
        raise ValueError("search needs queries or query")
    limit = int(args.get("maxResults") or 8)
    results = []
    for query in queries:
        terms = str(query).lower().split()
        scored = []
        for entry in entries:
            haystack = (entry["name"] + " " + entry["description"] + " "
                        + " ".join(entry.get("aliases") or [])).lower()
            score = sum(2 if term == entry["name"].lower() else 1
                        for term in terms if term in haystack)
            if score:
                scored.append((score, entry))
        scored.sort(key=lambda pair: (-pair[0], pair[1]["name"]))
        results.append({"query": query, "results": [
            {"name": e["name"], "description": e["description"],
             "source": e.get("source", "builtin")}
            for _, e in scored[:limit]]})
    return {"searches": results,
            "results": results[0]["results"] if results else []}


def call(tool, args):
    conn = db()
    try:
        if tool == "muse_connector_search":
            return search_catalog(
                BUILTIN_CONNECTORS + catalog_plugins(), args)
        if tool == "muse_skill_search":
            return search_catalog(BUILTIN_SKILLS + catalog_plugins(), args)
        if tool == "muse_create_options":
            options = [str(o) for o in args.get("options") or []]
            if not options:
                raise ValueError("options must be a non-empty list")
            style = str(args.get("button_style") or "dotted_lines")
            intent_id = record_intent(conn, "options", {
                "options": options, "button_style": style})
            return {"kind": "options", "intent_id": intent_id,
                    "widget": {"kind": "options", "options": options,
                               "button_style": style},
                    "embed_token": "[[hatch_widget:meta-%s]]" % intent_id}
        if tool == "muse_db":
            sql = str(args.get("sql") or "").strip()
            if not re.match(r"(?is)^select\b", sql) or ";" in sql.rstrip(";"):
                raise ValueError("muse_db is read-only: single SELECT only")
            if re.search(r"(?i)\b(insert|update|delete|drop|alter|attach|"
                         r"pragma|replace|create)\b", sql):
                raise ValueError("muse_db is read-only: single SELECT only")
            name = os.path.basename(str(args.get("db") or "meta.db"))
            path = os.path.join(state_dir(), name)
            if not os.path.exists(path):
                raise ValueError("db not found in state dir: %s" % name)
            ro = sqlite3.connect("file:%s?mode=ro" % path, uri=True)
            ro.row_factory = sqlite3.Row
            try:
                rows = [dict(r) for r in ro.execute(sql).fetchmany(200)]
            finally:
                ro.close()
            return {"db": name, "rows": rows, "count": len(rows)}
        if tool == "muse_nothing_to_do":
            intent_id = record_intent(
                conn, "nothing_to_do", {"reason": args.get("reason")})
            return {"kind": "nothing_to_do", "intent_id": intent_id,
                    "recorded": True}
        if tool == "muse_skip_reply":
            intent_id = record_intent(
                conn, "skip_reply", {"reason": args.get("reason")})
            return {"kind": "skip_reply", "intent_id": intent_id,
                    "recorded": True}
        if tool == "muse_offer_preference":
            intent_id = record_intent(conn, "offer_preference", {
                "key": args["key"], "value": args.get("value"),
                "description": args.get("description")})
            return {"kind": "offer_preference", "intent_id": intent_id,
                    "key": args["key"], "status": "offered", "saved": False}
        if tool == "muse_react_to_user_message":
            intent_id = record_intent(conn, "reaction", {
                "emoji": args["emoji"],
                "message_id": args.get("message_id")})
            return {"kind": "reaction", "intent_id": intent_id,
                    "emoji": args["emoji"], "applied": True}
        if tool == "muse_set_preferred":
            key = args.get("key") or args.get("name")
            if not key:
                raise ValueError("muse_set_preferred needs key")
            conn.execute(
                "INSERT INTO preferences(key,value,updated_at) VALUES(?,?,?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value, "
                "updated_at=excluded.updated_at",
                (str(key), json.dumps(args.get("value")), time.time()))
            conn.commit()
            return {"key": str(key), "value": args.get("value"),
                    "saved": True}
        if tool == "muse_session_status":
            intents = {r["kind"]: r["n"] for r in conn.execute(
                "SELECT kind, COUNT(*) AS n FROM intents GROUP BY kind")}
            prefs = conn.execute(
                "SELECT COUNT(*) AS n FROM preferences").fetchone()["n"]
            plugins = catalog_plugins()
            return {"status": "running",
                    "uptime_secs": round(time.time() - STARTED_AT, 3),
                    "state_dir": state_dir(),
                    "intents": intents,
                    "intent_total": sum(intents.values()),
                    "preferences": prefs,
                    "catalog_plugins": len(plugins),
                    "builtin_connectors": len(BUILTIN_CONNECTORS),
                    "builtin_skills": len(BUILTIN_SKILLS)}
        if tool == "muse_visual_grounding":
            fmt = str(args.get("format_type") or "point")
            results = []
            for name in args.get("object_names") or []:
                digest = hashlib.sha256(
                    ("%s|%s" % (args["image_path"], name)).encode()).digest()
                x = int.from_bytes(digest[:2], "big") % 1001
                y = int.from_bytes(digest[2:4], "big") % 1001
                if fmt == "bbox":
                    results.append({"object": name, "bbox": {
                        "x_min": max(0, x - 50), "y_min": max(0, y - 50),
                        "x_max": min(1000, x + 50),
                        "y_max": min(1000, y + 50)}})
                elif fmt == "count":
                    results.append({"object": name,
                                    "points": [{"x": x, "y": y}],
                                    "count": 1})
                else:
                    results.append({"object": name, "point": {"x": x, "y": y}})
            return {"provider": "fake", "fake": True,
                    "image_path": args["image_path"],
                    "format_type": fmt, "results": results}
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
