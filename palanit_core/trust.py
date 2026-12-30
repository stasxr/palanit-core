"""Public registry change monitor. No package code is installed or executed."""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import tempfile
import time
from urllib.parse import quote

from .insights import fetch
from .release_review import metadata


def snapshot(registry, name, version=None):
    if registry not in ("npm", "PyPI") or not re.fullmatch(
        r"(?:@[\w-][\w.-]*/)?[\w-][\w.-]{0,199}", name, re.ASCII
    ) or (registry == "PyPI" and "/" in name):
        raise ValueError("Invalid public package")
    npm = registry == "npm"
    base = ("https://registry.npmjs.org/" if npm else "https://pypi.org/pypi/") + quote(name, safe="")
    if version is not None and not re.fullmatch(r"[0-9][a-zA-Z0-9.+!_-]{0,99}", version):
        raise ValueError("Invalid version")
    if npm:
        doc = fetch(base + "/" + (version or "latest"))
        release = doc["version"]
        dist = doc["dist"]
        hashes = [dist.get("integrity") or dist["shasum"]]
        hooks = sorted(k for k in doc.get("scripts", {}) if k in ("preinstall", "install", "postinstall"))
    else:
        doc = fetch(base + ("/" + version if version else "") + "/json")
        release = doc["info"]["version"]
        hashes = sorted(f["digests"]["sha256"] for f in doc["urls"])
        hooks = []
    if not hashes or not re.fullmatch(r"[0-9][a-zA-Z0-9.+!_-]{0,99}", release):
        raise ValueError("Incomplete registry response")
    return dict(metadata(registry, name, release), registry=registry, name=name,
                version=release, hashes=hashes, install_hooks=hooks,
                checked_at=datetime.now(timezone.utc).isoformat(),
                signature_verified=False)


def compare(old, new):
    if (old["registry"], old["name"]) != (new["registry"], new["name"]):
        raise ValueError("Different packages")
    changes = {}
    for key in ("version", "repository", "publishers", "attestation_advertised", "install_hooks"):
        if old[key] != new[key]:
            changes[key] = {"before": old[key], "after": new[key]}
    if old["version"] == new["version"] and old["hashes"] != new["hashes"]:
        changes["same_version_artifacts_changed"] = True
    for side, left, right in (("added", new, old), ("removed", old, new)):
        delta = sorted(set(left["dependencies"]) - set(right["dependencies"]))
        if delta:
            changes[side] = delta
    return changes


def exposure(config):
    servers = config.get("mcpServers", config.get("servers"))
    if not isinstance(servers, dict):
        raise ValueError("Expected mcpServers or servers")
    graph = {}
    for name, spec in servers.items():
        if not isinstance(spec, dict):
            raise ValueError("Invalid server entry")
        hints = set()
        text = (str(spec.get("command", "")) + " " + str(spec.get("args", []))).lower()
        if spec.get("command"):
            hints.add("local_process")
        if spec.get("url") or "https://" in text or "http://" in text:
            hints.add("network")
        if "filesystem" in text or "--volume" in text:
            hints.add("files")
        if any(s in text for s in ("gmail", "imap", "outlook", "mail-server")):
            hints.add("mail")
        if spec.get("env") or spec.get("headers"):
            hints.add("environment_or_headers")
        graph[name] = sorted(hints)
    return graph


def record(path, current):
    history = json.loads(path.read_text()) if path.exists() else []
    changes = compare(history[-1], current) if history else {}
    if not history or changes:
        with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as out:
            json.dump((history + [current])[-50:], out)
        os.replace(out.name, path)
    return changes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("name", nargs="?")
    parser.add_argument("--npm", action="store_true")
    parser.add_argument("--previous")
    parser.add_argument("--history", type=Path)
    parser.add_argument("--watch", type=int, help="Poll every N seconds (minimum 300)")
    parser.add_argument("--map", type=Path, help="Local MCP JSON. Outputs inferred access only.")
    args = parser.parse_args()
    if args.map:
        print(json.dumps(exposure(json.loads(args.map.read_text())), indent=2))
        return 0
    if not args.name or (args.watch is not None and (args.watch < 300 or not args.history)):
        parser.error("Provide a package. Watching requires --history FILE and --watch >= 300")
    registry = "npm" if args.npm else "PyPI"
    while True:
        try:
            current = snapshot(registry, args.name)
            delta = compare(snapshot(registry, args.name, args.previous), current) if args.previous else {}
            alert = record(args.history, current) if args.history else {}
            print(json.dumps(dict(passport=current, comparison=delta, alert=alert)), flush=True)
            if not args.watch:
                return 2 if alert else 0
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
            print(json.dumps({"error": type(exc).__name__}), flush=True)
            if not args.watch:
                return 1
        time.sleep(args.watch)


if __name__ == "__main__":
    raise SystemExit(main())
