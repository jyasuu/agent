#!/usr/bin/env python3
"""Vault plugin: credentials, traveler profiles, onboarding, proactivity.

Pluggable capability for the agent core. Stdlib only. Speaks the native
plugin protocol: one JSON object per line on stdin/stdout
(methods: manifest, call).

Security model: this plugin NEVER stores or returns secret values.
request_* tools only create a pending request record (simulating a secure
input card the owner fills in out-of-band) and return its id. Any
secret-looking argument a caller passes by mistake is dropped, never
persisted, and reported by field name only. State lives in
$AGENT_PLUGIN_STATE_DIR/vault.json (default agent-state/), mode 0600.
"""
import json
import os
import sys
import time


def _schema(props, required=()):
    return {"type": "object", "properties": props, "required": list(required)}


S = {"type": "string"}
B = {"type": "boolean"}
ARR_S = {"type": "array", "items": {"type": "string"}}

TOOLS = [
    {"name": "credentials_list", "capability": "credentials:read",
     "scope_args": [],
     "description": "List saved logins/API credentials as metadata only. Never returns secret values.",
     "input_schema": _schema({"service": S})},
    {"name": "credentials_request_api_access",
     "capability": "credentials:write", "scope_args": [],
     "description": "Open a secure card for the owner to enter an API key for a service. Returns a pending request id; the key never passes through the model.",
     "input_schema": _schema({"service": S, "purpose": S, "fields": ARR_S},
                             ["service"])},
    {"name": "credentials_request_login", "capability": "credentials:write",
     "scope_args": [],
     "description": "Open a secure card for the owner to enter a website login. Returns a pending request id; the password never passes through the model.",
     "input_schema": _schema({"service": S, "url": S, "username_hint": S},
                             ["service"])},
    {"name": "credentials_request_new_password",
     "capability": "credentials:write", "scope_args": [],
     "description": "Open a secure card for the owner to set a new password for a service. Returns a pending request id.",
     "input_schema": _schema({"service": S, "url": S}, ["service"])},
    {"name": "traveler_list", "capability": "traveler:read", "scope_args": [],
     "description": "List saved travelers: name, relationship, and which detail fields are present. Never returns the detail values.",
     "input_schema": _schema({})},
    {"name": "traveler_request", "capability": "traveler:write",
     "scope_args": [],
     "description": "Open a secure traveler-details card (new traveler, or fields a booking needs). Returns a pending request id; sensitive values are entered on the card, never in chat.",
     "input_schema": _schema({
         "traveler_id": S, "name": S, "relationship": S, "purpose": S,
         "fields": ARR_S,
         "prefill": {"type": "array", "items": {"type": "object",
                     "properties": {"field": S, "value": S},
                     "required": ["field"]}}})},
    {"name": "onboarding_create_name_widget", "capability": "onboarding:write",
     "scope_args": [],
     "description": "Create the assistant-name picker widget spec with options for the owner to choose from.",
     "input_schema": _schema({"options": ARR_S, "user_name": S})},
    {"name": "onboarding_update_identity", "capability": "onboarding:write",
     "scope_args": [],
     "description": "Save the assistant name the owner chose.",
     "input_schema": _schema({"name": S}, ["name"])},
    {"name": "proactivity_settings", "capability": "proactivity:write",
     "scope_args": [],
     "description": "Read or update proactive-work settings: off, paused_until, preferences, looks, after_conversations, permit, revoke. No arguments reads current settings.",
     "input_schema": _schema({
         "off": B, "paused_until": S, "preferences": S, "looks": ARR_S,
         "after_conversations": S,
         "permit": {"type": "object",
                    "properties": {"permission": S, "message_id": S},
                    "required": ["permission"]},
         "revoke": ARR_S})},
]

SECRET_KEYS = {"password", "new_password", "api_key", "apikey", "secret",
               "token", "access_token", "private_key", "otp", "code",
               "known_traveler_number", "redress_number", "passport_number",
               "national_id_number", "driver_licence_number", "cpf"}
DEFAULT_NAME_OPTIONS = ["Nova", "Milo", "Echo", "Sage"]


def _state_path():
    directory = os.environ.get("AGENT_PLUGIN_STATE_DIR") or "agent-state"
    return directory, os.path.join(directory, "vault.json")


def _load():
    _, path = _state_path()
    if os.path.exists(path):
        with open(path) as f:
            return json.load(f)
    return {"credentials": [], "requests": [], "travelers": [],
            "identity": {"name": None, "options": []},
            "proactivity": {"off": False, "paused_until": None,
                            "preferences": "", "looks": [],
                            "after_conversations": None, "permits": []},
            "seq": 0}


def _save(state):
    directory, path = _state_path()
    os.makedirs(directory, exist_ok=True)
    try:
        os.chmod(directory, 0o700)
    except OSError:
        pass
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(state, f, ensure_ascii=False, indent=2)
    os.replace(tmp, path)
    os.chmod(path, 0o600)


def _next_id(state, prefix):
    state["seq"] += 1
    return "%s-%d" % (prefix, state["seq"])


def _dropped_secret_fields(args):
    return sorted(k for k in args if k.lower() in SECRET_KEYS)


def _new_request(state, kind, service, fields, extra=None):
    request = {"id": _next_id(state, "req"), "kind": kind,
               "service": service, "fields": fields, "status": "pending",
               "card": "secure_input", "created_at": time.time()}
    if extra:
        request.update(extra)
    state["requests"].append(request)
    return request


def _request_result(request, dropped):
    return {"request_id": request["id"], "kind": request["kind"],
            "service": request["service"], "status": "pending",
            "card": "secure_input", "fields": request["fields"],
            "secret_returned": False, "dropped_secret_fields": dropped}


def call(tool, args):
    state = _load()
    dropped = _dropped_secret_fields(args)
    clean = {k: v for k, v in args.items() if k.lower() not in SECRET_KEYS}

    if tool == "credentials_list":
        items = state["credentials"]
        if clean.get("service"):
            items = [c for c in items if c["service"] == clean["service"]]
        return {"credentials": items, "secret_returned": False}

    if tool in ("credentials_request_api_access",
                "credentials_request_login",
                "credentials_request_new_password"):
        kind = {"credentials_request_api_access": "api_access",
                "credentials_request_login": "login",
                "credentials_request_new_password": "new_password"}[tool]
        service = str(clean["service"])
        fields = clean.get("fields") or {
            "api_access": ["api_key"],
            "login": ["username", "password"],
            "new_password": ["new_password"]}[kind]
        request = _new_request(state, kind, service, list(fields),
                               {"purpose": clean.get("purpose", ""),
                                "url": clean.get("url", "")})
        state["credentials"].append({
            "id": _next_id(state, "cred"), "service": service, "kind": kind,
            "label": clean.get("purpose") or service,
            "username_hint": clean.get("username_hint", ""),
            "status": "pending", "has_secret": False,
            "request_id": request["id"], "created_at": time.time()})
        _save(state)
        return _request_result(request, dropped)

    if tool == "traveler_list":
        return {"travelers": state["travelers"], "secret_returned": False}

    if tool == "traveler_request":
        traveler = None
        if clean.get("traveler_id"):
            for candidate in state["travelers"]:
                if candidate["id"] == clean["traveler_id"]:
                    traveler = candidate
            if traveler is None:
                raise ValueError("traveler not found: %s"
                                 % clean["traveler_id"])
        # Prefill values are dropped; only which fields are present is kept.
        prefill_fields = [str(p.get("field")) for p in
                          (clean.get("prefill") or []) if p.get("field")]
        if traveler is None:
            traveler = {"id": _next_id(state, "trav"),
                        "name": str(clean.get("name", "")),
                        "relationship": str(clean.get("relationship", "")),
                        "fields_present": [], "loyalty_programs": []}
            state["travelers"].append(traveler)
        for field in prefill_fields:
            if field not in traveler["fields_present"]:
                traveler["fields_present"].append(field)
        fields = list(clean.get("fields") or
                      ["given_name", "family_name", "born_on", "email",
                       "phone"])
        request = _new_request(state, "traveler_details",
                               clean.get("purpose") or "profile", fields,
                               {"traveler_id": traveler["id"]})
        _save(state)
        result = _request_result(request, dropped)
        result["traveler_id"] = traveler["id"]
        result["traveler"] = traveler
        return result

    if tool == "onboarding_create_name_widget":
        options = list(clean.get("options") or DEFAULT_NAME_OPTIONS)
        state["identity"]["options"] = options
        _save(state)
        return {"widget": {"kind": "name_picker",
                           "prompt": "What would you like to call me?",
                           "user_name": clean.get("user_name", ""),
                           "options": options},
                "embed_token": "[[name_picker]]"}

    if tool == "onboarding_update_identity":
        name = str(clean["name"]).strip()
        if not name:
            raise ValueError("name must not be empty")
        state["identity"]["name"] = name
        _save(state)
        return {"name": name, "updated": True}

    if tool == "proactivity_settings":
        settings = state["proactivity"]
        changed = False
        for key in ("off", "paused_until", "preferences", "looks",
                    "after_conversations"):
            if key in clean:
                settings[key] = clean[key]
                changed = True
        if clean.get("permit"):
            permit = clean["permit"]
            settings["permits"].append({
                "id": _next_id(state, "permit"),
                "permission": str(permit.get("permission", "")),
                "message_id": str(permit.get("message_id", ""))})
            changed = True
        if clean.get("revoke"):
            revoke = set(clean["revoke"])
            settings["permits"] = [p for p in settings["permits"]
                                   if p["id"] not in revoke]
            changed = True
        if changed:
            _save(state)
        return {"settings": settings, "updated": changed}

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
