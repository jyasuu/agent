#!/usr/bin/env python3
"""Adapters plugin: map, media, ads, device.

Pluggable capability pack for the agent core. Stdlib only. Speaks the native
plugin protocol: one JSON object per line on stdin/stdout
(methods: manifest, call).

No live API is available, so every tool goes through a provider interface.
The default (and currently only) provider is a deterministic fake: fixed
results for known inputs, hash-derived stable results for unknown ones.
Every response is marked provider="fake" so coverage reports can tell
replicated-but-faked capabilities from live ones. To go live, implement
the same provider methods against a real API and register it in PROVIDERS;
tool names, schemas and capabilities stay unchanged.

State and generated media live under AGENT_PLUGIN_STATE_DIR
(default: agent-state/ in the workspace).
"""
import hashlib
import html
import json
import math
import os
import sys


def _schema(props, required=()):
    return {"type": "object", "properties": props, "required": list(required)}


S = {"type": "string"}
N = {"type": "number"}
I = {"type": "integer"}

TOOLS = [
    {"name": "map_geocode", "capability": "map:read", "scope_args": [],
     "description": "Geocode a place name or address to coordinates.",
     "input_schema": _schema({"query": S, "address": S})},
    {"name": "map_navigation", "capability": "map:read", "scope_args": [],
     "description": "Route between origin and destination; returns distance, duration estimate and steps. Mode: walking|driving|transit|cycling.",
     "input_schema": _schema({"origin": S, "destination": S, "mode": S},
                             ["origin", "destination"])},
    {"name": "map_reverse_geocode", "capability": "map:read", "scope_args": [],
     "description": "Reverse-geocode coordinates to the nearest place/address.",
     "input_schema": _schema({"latitude": N, "longitude": N},
                             ["latitude", "longitude"])},
    {"name": "media_generate_icon", "capability": "media:write",
     "scope_args": [],
     "description": "Generate a square icon from a prompt; writes an SVG file and returns its path and sha256.",
     "input_schema": _schema({"prompt": S, "size": I}, ["prompt"])},
    {"name": "media_generate_video", "capability": "media:write",
     "scope_args": [],
     "description": "Generate a video from a prompt; writes a placeholder file with metadata and returns its path and sha256.",
     "input_schema": _schema({"prompt": S, "duration_secs": N}, ["prompt"])},
    {"name": "media_image_gen", "capability": "media:write", "scope_args": [],
     "description": "Generate an image from a prompt; writes an SVG file and returns its path and sha256. Size like 1024x1024.",
     "input_schema": _schema({"prompt": S, "size": S}, ["prompt"])},
    {"name": "ads_resolve_entities", "capability": "ads:read", "scope_args": [],
     "description": "Resolve ad entity names (account/campaign/ad set/ad) to ids.",
     "input_schema": _schema({"query": S,
                              "entities": {"type": "array", "items": S},
                              "names": {"type": "array", "items": S}})},
    {"name": "device_describe", "capability": "device:read", "scope_args": [],
     "description": "Describe one paired device by id.",
     "input_schema": _schema({"id": S, "device_id": S})},
    {"name": "device_invoke", "capability": "device:write", "scope_args": [],
     "description": "Invoke a command on a paired device; returns the device result.",
     "input_schema": _schema({"id": S, "device_id": S, "command": S,
                              "args": {"type": "object"}}, ["command"])},
    {"name": "device_list", "capability": "device:read", "scope_args": [],
     "description": "List paired devices.",
     "input_schema": _schema({})},
    {"name": "device_unpair", "capability": "device:write", "scope_args": [],
     "description": "Unpair a device by id.",
     "input_schema": _schema({"id": S, "device_id": S})},
]


def state_dir():
    path = os.environ.get("AGENT_PLUGIN_STATE_DIR") or "agent-state"
    os.makedirs(path, exist_ok=True)
    return path


def _hash(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


KNOWN_PLACES = {
    "taipei 101": ("Taipei 101", 25.033964, 121.564468,
                   "No. 7, Section 5, Xinyi Road, Taipei, Taiwan"),
    "taipei station": ("Taipei Station", 25.047924, 121.517081,
                       "No. 3, Beiping West Road, Taipei, Taiwan"),
    "tokyo tower": ("Tokyo Tower", 35.658581, 139.745433,
                    "4-2-8 Shibakoen, Minato, Tokyo, Japan"),
    "eiffel tower": ("Eiffel Tower", 48.858370, 2.294481,
                     "Champ de Mars, Paris, France"),
    "statue of liberty": ("Statue of Liberty", 40.689247, -74.044502,
                          "Liberty Island, New York, USA"),
}


class FakeProvider:
    """Deterministic stand-in for map/media/ads/device APIs."""

    name = "fake"

    # -- map -------------------------------------------------------------
    def geocode(self, query):
        key = " ".join(str(query).strip().lower().split())
        if key in KNOWN_PLACES:
            name, lat, lng, address = KNOWN_PLACES[key]
            return {"provider": self.name, "source": "fake-known-place",
                    "matched": True, "name": name, "address": address,
                    "latitude": lat, "longitude": lng}
        digest = _hash(key)
        lat = -60.0 + (int(digest[:8], 16) % 1350000) / 10000.0
        lng = -180.0 + (int(digest[8:16], 16) % 3600000) / 10000.0
        return {"provider": self.name, "source": "fake", "matched": False,
                "name": str(query), "address": "Fake address for %s" % query,
                "latitude": round(lat, 6), "longitude": round(lng, 6)}

    def reverse_geocode(self, latitude, longitude):
        lat, lng = float(latitude), float(longitude)
        best = None
        for name, plat, plng, address in KNOWN_PLACES.values():
            dist = _haversine_km(lat, lng, plat, plng)
            if best is None or dist < best[0]:
                best = (dist, name, address)
        if best and best[0] <= 2.0:
            return {"provider": self.name, "source": "fake-known-place",
                    "matched": True, "name": best[1], "address": best[2],
                    "latitude": lat, "longitude": lng,
                    "distance_km": round(best[0], 3)}
        digest = _hash("%.6f,%.6f" % (lat, lng))
        return {"provider": self.name, "source": "fake", "matched": False,
                "name": "Fake Place %s" % digest[:6],
                "address": "%d Fake Road" % (int(digest[:4], 16) % 999 + 1),
                "latitude": lat, "longitude": lng}

    def navigation(self, origin, destination, mode="driving"):
        speeds = {"walking": 5.0, "cycling": 15.0, "transit": 30.0,
                  "driving": 40.0}
        if mode not in speeds:
            raise ValueError("mode must be one of %s" % sorted(speeds))
        start = self.geocode(origin)
        end = self.geocode(destination)
        straight = _haversine_km(start["latitude"], start["longitude"],
                                 end["latitude"], end["longitude"])
        distance = round(straight * 1.3, 3)  # fake road factor
        duration = round(distance / speeds[mode] * 60, 1)
        return {"provider": self.name, "source": "fake", "mode": mode,
                "origin": start, "destination": end,
                "distance_km": distance, "duration_minutes": duration,
                "steps": [
                    "Depart %s" % start["name"],
                    "Travel %.3f km by %s" % (distance, mode),
                    "Arrive at %s" % end["name"]]}

    # -- media -----------------------------------------------------------
    def _write_media(self, kind, prompt, filename, content):
        folder = os.path.join(state_dir(), "media")
        os.makedirs(folder, exist_ok=True)
        path = os.path.join(folder, filename)
        data = content.encode("utf-8")
        with open(path, "wb") as f:
            f.write(data)
        return {"provider": self.name, "source": "fake", "kind": kind,
                "prompt": prompt, "path": path,
                "sha256": hashlib.sha256(data).hexdigest(),
                "bytes": len(data)}

    def _svg(self, prompt, width, height):
        digest = _hash(prompt)
        color = "#" + digest[:6]
        accent = "#" + digest[6:12]
        text = html.escape(prompt[:80])
        return (
            '<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d">'
            '<rect width="100%%" height="100%%" fill="%s"/>'
            '<circle cx="%d" cy="%d" r="%d" fill="%s"/>'
            '<text x="50%%" y="92%%" text-anchor="middle" '
            'font-family="sans-serif" font-size="%d" fill="#ffffff">%s</text>'
            "</svg>\n"
            % (width, height, color, width // 2, height // 2,
               min(width, height) // 4, accent, max(12, width // 24), text))

    def generate_icon(self, prompt, size=512):
        size = int(size or 512)
        result = self._write_media(
            "icon", prompt, "icon-%s.svg" % _hash(prompt)[:12],
            self._svg(prompt, size, size))
        result.update({"format": "svg", "width": size, "height": size})
        return result

    def image_gen(self, prompt, size="1024x1024"):
        try:
            width, height = (int(part) for part in str(size).lower().split("x"))
        except Exception:
            raise ValueError("size must look like 1024x1024")
        result = self._write_media(
            "image", prompt, "image-%s.svg" % _hash(prompt)[:12],
            self._svg(prompt, width, height))
        result.update({"format": "svg", "width": width, "height": height})
        return result

    def generate_video(self, prompt, duration_secs=5):
        duration = float(duration_secs or 5)
        metadata = {"provider": self.name, "source": "fake",
                    "kind": "video-placeholder", "prompt": prompt,
                    "duration_secs": duration, "width": 1280, "height": 720,
                    "note": "placeholder; no live video API connected"}
        result = self._write_media(
            "video", prompt, "video-%s.placeholder.mp4" % _hash(prompt)[:12],
            json.dumps(metadata, indent=2, sort_keys=True) + "\n")
        result.update({"format": "placeholder", "duration_secs": duration,
                       "width": 1280, "height": 720})
        return result

    # -- ads -------------------------------------------------------------
    def resolve_entities(self, names):
        resolved = []
        for name in names:
            lowered = str(name).lower()
            if "campaign" in lowered:
                kind = "campaign"
            elif "ad set" in lowered or "adset" in lowered:
                kind = "ad_set"
            elif "account" in lowered:
                kind = "ad_account"
            else:
                kind = "ad"
            resolved.append({
                "name": str(name), "type": kind,
                "id": "fake-%s-%s" % (kind, _hash(lowered)[:12]),
                "provider": self.name, "source": "fake"})
        return {"provider": self.name, "source": "fake",
                "entities": resolved}

    # -- device ----------------------------------------------------------
    def _devices_path(self):
        return os.path.join(state_dir(), "devices.json")

    def _load_devices(self):
        path = self._devices_path()
        if not os.path.exists(path):
            devices = [
                {"id": "fake-phone-1", "name": "Fake Phone",
                 "type": "phone", "platform": "fake-os",
                 "capabilities": ["contacts", "calendar", "location"],
                 "paired": True, "provider": self.name},
                {"id": "fake-laptop-1", "name": "Fake Laptop",
                 "type": "laptop", "platform": "fake-os",
                 "capabilities": ["files", "shell"],
                 "paired": True, "provider": self.name},
            ]
            self._save_devices(devices)
            return devices
        with open(path) as f:
            return json.load(f)

    def _save_devices(self, devices):
        with open(self._devices_path(), "w") as f:
            json.dump(devices, f, indent=2)
            f.write("\n")

    def _device(self, device_id):
        for device in self._load_devices():
            if device["id"] == device_id:
                return device
        raise ValueError("device not found: %s" % device_id)

    def device_list(self):
        return {"provider": self.name, "source": "fake",
                "devices": self._load_devices()}

    def device_describe(self, device_id):
        result = dict(self._device(device_id))
        result.update({"provider": self.name, "source": "fake"})
        return result

    def device_invoke(self, device_id, command, args=None):
        device = self._device(device_id)
        if command not in device["capabilities"] and command != "ping":
            raise ValueError(
                "device %s does not support command: %s"
                % (device_id, command))
        return {"provider": self.name, "source": "fake",
                "device_id": device_id, "command": command,
                "args": args or {}, "ok": True,
                "result": "fake %s result from %s" % (command, device_id)}

    def device_unpair(self, device_id):
        devices = self._load_devices()
        kept = [d for d in devices if d["id"] != device_id]
        if len(kept) == len(devices):
            raise ValueError("device not found: %s" % device_id)
        self._save_devices(kept)
        return {"provider": self.name, "source": "fake",
                "unpaired": device_id, "remaining": len(kept)}


PROVIDERS = {"fake": FakeProvider}


def get_provider():
    name = os.environ.get("AGENT_ADAPTERS_PROVIDER") or "fake"
    if name not in PROVIDERS:
        raise ValueError("unknown adapters provider: %s" % name)
    return PROVIDERS[name]()


def _haversine_km(lat1, lng1, lat2, lng2):
    radius = 6371.0
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dlmb = math.radians(lng2 - lng1)
    a = (math.sin(dphi / 2) ** 2
         + math.cos(phi1) * math.cos(phi2) * math.sin(dlmb / 2) ** 2)
    return 2 * radius * math.asin(math.sqrt(a))


def _device_id(args):
    device_id = args.get("id") or args.get("device_id")
    if not device_id:
        raise ValueError("device id required (id or device_id)")
    return str(device_id)


def call(tool, args):
    provider = get_provider()
    if tool == "map_geocode":
        query = args.get("query") or args.get("address")
        if not query:
            raise ValueError("map_geocode needs query or address")
        return provider.geocode(query)
    if tool == "map_navigation":
        return provider.navigation(args["origin"], args["destination"],
                                   str(args.get("mode") or "driving"))
    if tool == "map_reverse_geocode":
        return provider.reverse_geocode(args["latitude"], args["longitude"])
    if tool == "media_generate_icon":
        return provider.generate_icon(str(args["prompt"]),
                                      args.get("size") or 512)
    if tool == "media_generate_video":
        return provider.generate_video(str(args["prompt"]),
                                       args.get("duration_secs") or 5)
    if tool == "media_image_gen":
        return provider.image_gen(str(args["prompt"]),
                                  args.get("size") or "1024x1024")
    if tool == "ads_resolve_entities":
        names = args.get("entities") or args.get("names")
        if not names and args.get("query"):
            names = [args["query"]]
        if not names:
            raise ValueError(
                "ads_resolve_entities needs query, entities or names")
        return provider.resolve_entities(names)
    if tool == "device_list":
        return provider.device_list()
    if tool == "device_describe":
        return provider.device_describe(_device_id(args))
    if tool == "device_invoke":
        return provider.device_invoke(_device_id(args),
                                      str(args["command"]),
                                      args.get("args") or {})
    if tool == "device_unpair":
        return provider.device_unpair(_device_id(args))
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
