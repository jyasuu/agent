#!/usr/bin/env python3
"""Trash plugin: recoverable delete (put / list / restore).

Pluggable capability for the agent core. Stdlib only. Speaks the native
plugin protocol: one JSON object per line on stdin/stdout
(methods: manifest, call). Trashed files move into
<AGENT_PLUGIN_STATE_DIR or agent-state/>/trash/ with an index.json
recording each original absolute path; restore moves back and refuses
to overwrite an existing path.
"""
import json
import os
import shutil
import sys
import time


def _schema(props, required=()):
    return {"type": "object", "properties": props, "required": list(required)}


S = {"type": "string"}

TOOLS = [
    {"name": "trash_put", "capability": "trash:write",
     "scope_args": ["path"],
     "description": "Move a file or directory into the trash. Returns its trash id.",
     "input_schema": _schema({"path": S}, ["path"])},
    {"name": "trash_list", "capability": "trash:read", "scope_args": [],
     "description": "List trashed entries with original paths.",
     "input_schema": _schema({})},
    {"name": "trash_restore", "capability": "trash:write", "scope_args": [],
     "description": "Restore a trashed entry to its original path. Errors if that path exists again.",
     "input_schema": _schema({"id": S}, ["id"])},
]


def _trash_dir():
    state = os.environ.get("AGENT_PLUGIN_STATE_DIR") or "agent-state"
    path = os.path.join(state, "trash")
    os.makedirs(path, exist_ok=True)
    return path


def _load_index(trash_dir):
    index_path = os.path.join(trash_dir, "index.json")
    if os.path.exists(index_path):
        with open(index_path) as f:
            return json.load(f)
    return {"next_id": 1, "entries": []}


def _save_index(trash_dir, index):
    index_path = os.path.join(trash_dir, "index.json")
    tmp = index_path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(index, f, indent=2)
    os.replace(tmp, index_path)


def call(tool, args):
    trash_dir = _trash_dir()
    index = _load_index(trash_dir)
    if tool == "trash_put":
        original = os.path.abspath(str(args["path"]))
        if not os.path.lexists(original):
            raise ValueError("path not found: %s" % args["path"])
        if os.path.commonpath([original, os.path.abspath(trash_dir)]) == \
                os.path.abspath(trash_dir):
            raise ValueError("refusing to trash the trash itself")
        entry_id = "trash-%d" % index["next_id"]
        index["next_id"] += 1
        stored = "%s-%s" % (entry_id, os.path.basename(original) or "item")
        shutil.move(original, os.path.join(trash_dir, stored))
        entry = {"id": entry_id, "original_path": original,
                 "stored_name": stored, "trashed_at": time.time(),
                 "is_dir": os.path.isdir(os.path.join(trash_dir, stored))}
        index["entries"].append(entry)
        _save_index(trash_dir, index)
        return entry
    if tool == "trash_list":
        return {"entries": index["entries"]}
    if tool == "trash_restore":
        entry_id = str(args.get("id") or args.get("entry_id") or "")
        entry = next((e for e in index["entries"]
                      if e["id"] == entry_id), None)
        if entry is None:
            raise ValueError("trash entry not found: %s" % entry_id)
        original = entry["original_path"]
        if os.path.lexists(original):
            raise ValueError(
                "restore conflict: %s already exists" % original)
        parent = os.path.dirname(original)
        if parent:
            os.makedirs(parent, exist_ok=True)
        shutil.move(os.path.join(trash_dir, entry["stored_name"]), original)
        index["entries"] = [e for e in index["entries"]
                            if e["id"] != entry_id]
        _save_index(trash_dir, index)
        return {"restored": entry_id, "original_path": original}
    return None  # unknown tool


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
