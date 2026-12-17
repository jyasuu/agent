#!/usr/bin/env python3
"""Process plugin: start and manage child processes (exec equivalent).

Pluggable capability for the agent core. Stdlib only. Speaks the native
plugin protocol: one JSON object per line on stdin/stdout
(methods: manifest, call). Sessions live in this plugin process; each child
gets stdin/stdout pipes (stderr merged into stdout), a background reader
thread accumulating its log, and its own process group so kill/c-c reach
the whole tree. State dir (AGENT_PLUGIN_STATE_DIR, default agent-state/)
is only used for session metadata snapshots.
"""
import json
import os
import signal
import subprocess
import sys
import threading
import time


def _schema(props, required=()):
    return {"type": "object", "properties": props, "required": list(required)}


S = {"type": "string"}
I = {"type": "integer"}
B = {"type": "boolean"}

TOOLS = [
    {"name": "process_start", "capability": "process:write", "scope_args": [],
     "description": "Start a child process. command is a list of argv strings, or a shell string. Returns session_id and pid.",
     "input_schema": _schema({"command": {"type": ["string", "array"],
                                           "items": S},
                              "cwd": S}, ["command"])},
    {"name": "process_list", "capability": "process:read", "scope_args": [],
     "description": "List process sessions with status and exit code.",
     "input_schema": _schema({})},
    {"name": "process_log", "capability": "process:read", "scope_args": [],
     "description": "Read accumulated output lines of a session (offset/limit paging).",
     "input_schema": _schema({"session_id": S, "offset": I, "limit": I},
                             ["session_id"])},
    {"name": "process_poll", "capability": "process:read", "scope_args": [],
     "description": "Wait up to timeout_ms for new output or exit; returns output since the last poll.",
     "input_schema": _schema({"session_id": S, "timeout_ms": I},
                             ["session_id"])},
    {"name": "process_write", "capability": "process:write", "scope_args": [],
     "description": "Write raw text to a session's stdin; eof closes stdin.",
     "input_schema": _schema({"session_id": S, "data": S, "eof": B},
                             ["session_id", "data"])},
    {"name": "process_send_keys", "capability": "process:write",
     "scope_args": [],
     "description": "Send named keys: enter, tab, escape, space, backspace, up/down/left/right, home, end, pageup, pagedown, delete, f1-f12, c-<char> (c-c interrupts).",
     "input_schema": _schema({"session_id": S,
                              "keys": {"type": "array", "items": S},
                              "eof": B}, ["session_id", "keys"])},
    {"name": "process_kill", "capability": "process:write", "scope_args": [],
     "description": "Terminate a session's whole process group (SIGTERM, then SIGKILL).",
     "input_schema": _schema({"session_id": S}, ["session_id"])},
    {"name": "process_clear", "capability": "process:write", "scope_args": [],
     "description": "Remove a finished session from tracking. Errors if still running.",
     "input_schema": _schema({"session_id": S}, ["session_id"])},
]

KEY_BYTES = {
    "enter": b"\n", "return": b"\n", "tab": b"\t", "escape": b"\x1b",
    "esc": b"\x1b", "space": b" ", "backspace": b"\x7f",
    "up": b"\x1b[A", "down": b"\x1b[B", "right": b"\x1b[C",
    "left": b"\x1b[D", "home": b"\x1b[H", "end": b"\x1b[F",
    "pageup": b"\x1b[5~", "pagedown": b"\x1b[6~", "insert": b"\x1b[2~",
    "delete": b"\x1b[3~",
}
for _n in range(1, 13):
    KEY_BYTES["f%d" % _n] = ("\x1b[%d~" % (10 + _n)).encode()

SESSIONS = {}
COUNTER = [0]
LOCK = threading.Lock()


class Session:
    def __init__(self, session_id, command, proc):
        self.id = session_id
        self.command = command
        self.proc = proc
        self.started_at = time.time()
        self.lines = []
        self.poll_cursor = 0
        self.cond = threading.Condition()
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()

    def _read(self):
        try:
            for line in self.proc.stdout:
                with self.cond:
                    self.lines.append(
                        line.decode("utf-8", "replace").rstrip("\n"))
                    self.cond.notify_all()
        except Exception:
            pass
        finally:
            self.proc.wait()
            with self.cond:
                self.cond.notify_all()

    @property
    def status(self):
        return "running" if self.proc.poll() is None else "completed"

    def info(self):
        return {"session_id": self.id, "pid": self.proc.pid,
                "command": self.command, "status": self.status,
                "exit_code": self.proc.poll(),
                "started_at": self.started_at,
                "output_lines": len(self.lines)}


def _session(args):
    session = SESSIONS.get(str(args.get("session_id") or ""))
    if session is None:
        raise ValueError("session not found: %s" % args.get("session_id"))
    return session


def _write_bytes(session, data):
    if session.proc.poll() is not None:
        raise ValueError("session %s already exited (code %s)"
                         % (session.id, session.proc.poll()))
    session.proc.stdin.write(data)
    session.proc.stdin.flush()


def call(tool, args):
    if tool == "process_start":
        command = args["command"]
        kwargs = dict(stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                      stderr=subprocess.STDOUT, cwd=args.get("cwd") or None,
                      start_new_session=True)
        if isinstance(command, str):
            proc = subprocess.Popen(command, shell=True, **kwargs)
        else:
            proc = subprocess.Popen([str(c) for c in command], **kwargs)
        with LOCK:
            COUNTER[0] += 1
            session_id = "proc-%d" % COUNTER[0]
            session = Session(session_id, command, proc)
            SESSIONS[session_id] = session
        return {"session_id": session_id, "pid": proc.pid,
                "status": "running"}
    if tool == "process_list":
        with LOCK:
            sessions = list(SESSIONS.values())
        return {"sessions": [s.info() for s in sessions]}
    if tool == "process_log":
        session = _session(args)
        # brief wait so just-started output is visible deterministically
        with session.cond:
            if not session.lines and session.status == "running":
                session.cond.wait(timeout=0.5)
            lines = list(session.lines)
        offset = int(args.get("offset") or 0)
        limit = int(args.get("limit") or 200)
        page = lines[offset:offset + limit]
        return {"session_id": session.id, "status": session.status,
                "exit_code": session.proc.poll(), "lines": page,
                "total_lines": len(lines),
                "next_offset": offset + len(page)}
    if tool == "process_poll":
        session = _session(args)
        timeout = max(0, int(args.get("timeout_ms") or 1000)) / 1000.0
        deadline = time.time() + timeout
        with session.cond:
            # wait for new output or exit, then let output settle briefly
            # so a process that printed and is exiting reports completed
            last_count, last_change = len(session.lines), time.time()
            while session.status == "running":
                now = time.time()
                if len(session.lines) != last_count:
                    last_count, last_change = len(session.lines), now
                if (len(session.lines) > session.poll_cursor
                        and now - last_change >= 0.25):
                    break
                if now >= deadline:
                    break
                session.cond.wait(timeout=min(0.05, deadline - now))
            new = session.lines[session.poll_cursor:]
            session.poll_cursor = len(session.lines)
        return {"session_id": session.id, "status": session.status,
                "exit_code": session.proc.poll(), "output": new}
    if tool == "process_write":
        session = _session(args)
        data = str(args.get("data") or "")
        if data:
            _write_bytes(session, data.encode())
        if args.get("eof"):
            session.proc.stdin.close()
        return {"session_id": session.id, "bytes_written": len(data.encode()),
                "status": session.status}
    if tool == "process_send_keys":
        session = _session(args)
        sent = []
        for key in args.get("keys") or []:
            name = str(key).lower()
            if name == "c-c":
                # pipe stdin has no tty line discipline: interrupt the group
                try:
                    os.killpg(session.proc.pid, signal.SIGINT)
                except (ProcessLookupError, PermissionError):
                    pass
            elif name.startswith("c-") and len(name) == 3:
                _write_bytes(session, bytes([ord(name[2]) - 96]))
            elif name in KEY_BYTES:
                _write_bytes(session, KEY_BYTES[name])
            else:
                raise ValueError("unsupported key: %s" % key)
            sent.append(name)
        if args.get("eof"):
            session.proc.stdin.close()
        return {"session_id": session.id, "keys_sent": sent,
                "status": session.status}
    if tool == "process_kill":
        session = _session(args)
        if session.proc.poll() is None:
            try:
                os.killpg(session.proc.pid, signal.SIGTERM)
            except (ProcessLookupError, PermissionError):
                session.proc.terminate()
            try:
                session.proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(session.proc.pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    session.proc.kill()
                session.proc.wait(timeout=2)
        session.reader.join(timeout=1)
        return {"session_id": session.id, "status": session.status,
                "exit_code": session.proc.poll()}
    if tool == "process_clear":
        session = _session(args)
        try:
            session.proc.wait(timeout=2)  # join briefly if it is exiting
        except subprocess.TimeoutExpired:
            raise ValueError("session %s still running; kill it first"
                             % session.id)
        session.reader.join(timeout=1)
        with LOCK:
            SESSIONS.pop(session.id, None)
        return {"cleared": session.id}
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
    # stdin closed: do not leave children running
    for session in list(SESSIONS.values()):
        if session.proc.poll() is None:
            try:
                os.killpg(session.proc.pid, signal.SIGTERM)
            except Exception:
                pass


if __name__ == "__main__":
    main()
