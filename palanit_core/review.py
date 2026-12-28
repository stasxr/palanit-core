"""Offline change review and crypto inventory from user-supplied JSON exports."""
from __future__ import annotations

import json
import re
import sys
from collections import Counter
from pathlib import Path


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def _read(filename):
    with Path(filename).open("rb") as stream:
        raw = stream.read(16 * 1024 * 1024 + 1)
    if len(raw) > 16 * 1024 * 1024:
        raise ValueError("oversized")
    obj = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_unique)
    if not isinstance(obj, dict):
        raise ValueError("expected object")
    return obj


def _entries(doc):
    if "mcpServers" in doc:
        servers = doc["mcpServers"]
        if not isinstance(servers, dict) or "tools" in doc or "result" in doc:
            raise ValueError("invalid server map")
        kind, entries = "servers", servers
    else:
        body = doc.get("result", doc)
        if not isinstance(body, dict) or not isinstance(body.get("tools"), list):
            raise ValueError("expected tools")
        if body.get("nextCursor") or ("result" in doc and "tools" in doc):
            raise ValueError("expected one complete list")
        kind, entries = "tools", {}
        for tool in body["tools"]:
            if not isinstance(tool, dict) or not isinstance(tool.get("name"), str):
                raise ValueError("missing tool name")
            name = tool["name"]
            if name in entries:
                raise ValueError("ambiguous name")
            entries[name] = tool
    for name, value in entries.items():
        if not name.strip() or not isinstance(value, dict):
            raise ValueError("invalid entry")
    return kind, entries


_FIELDS = frozenset("command args env url headers type transport cwd description "
                    "inputSchema outputSchema annotations title icons execution _meta".split())


def compare(before, after):
    """Report top-level fields, never their values or arbitrary extension keys."""
    kind, left = _entries(before)
    other, right = _entries(after)
    if kind != other:
        raise ValueError("incompatible documents")
    changed = []
    for name in sorted(left.keys() & right.keys()):
        old, new = left[name], right[name]
        fields = set()
        for key in old.keys() | new.keys():
            if (key not in old or key not in new or
                    json.dumps(old[key], sort_keys=True, allow_nan=False) !=
                    json.dumps(new[key], sort_keys=True, allow_nan=False)):
                fields.add(key if key in _FIELDS else "other")
        if fields:
            changed.append({"name": name, "fields": sorted(fields)})
    return {"schema": "palanit.review.v1", "kind": kind,
            "added": sorted(right.keys() - left.keys()),
            "removed": sorted(left.keys() - right.keys()), "changed": changed}


# Only classify explicit names. Never infer a live TLS mode or implementation.
_FAMILIES = {
    "migration_review": {
        "RSA": r"RSA(?:-?(?:1024|2048|3072|4096|8192)|-PSS|-OAEP)?",
        "EC": r"ECDSA|ECDH|ECDHE|ED25519|ED448|X25519|X448|P-(?:256|384|521)",
        "DH/DSA": r"DH|DHE|DSA",
    },
    "pqc_named": {
        "ML-KEM": r"ML-KEM(?:-(?:512|768|1024))?",
        "ML-DSA": r"ML-DSA(?:-(?:44|65|87))?",
        "SLH-DSA": r"SLH-DSA(?:-(?:SHA2|SHAKE)-(?:128|192|256)[SF])?",
    },
    "symmetric_or_hash": {
        "AES": r"AES(?:-?(?:128|192|256))?(?:-GCM)?",
        "SHA": r"SHA(?:2|3)?-(?:224|256|384|512)",
    },
}


def inventory(doc):
    if doc.get("bomFormat") != "CycloneDX" or not isinstance(doc.get("components"), list):
        raise ValueError("expected CycloneDX")
    counts = Counter()
    assets = []
    stack = [(doc["components"], "/components")]
    while stack:
        components, pointer = stack.pop()
        if not isinstance(components, list):
            raise ValueError("invalid components")
        for index, item in enumerate(components):
            if not isinstance(item, dict):
                raise ValueError("invalid component")
            path = f"{pointer}/{index}"
            if "components" in item:
                stack.append((item["components"], path + "/components"))
            if item.get("type") != "cryptographic-asset":
                continue
            props = item.get("cryptoProperties", {})
            if not isinstance(props, dict):
                raise ValueError("invalid properties")
            if props.get("assetType") != "algorithm":
                group, family = "other_asset", "unclassified"
            else:
                name = item.get("name")
                if not isinstance(name, str) or not name.strip():
                    raise ValueError("missing algorithm name")
                label = name.strip().upper().replace("_", "-")
                group, family = next(((g, f) for g, families in _FAMILIES.items()
                                      for f, pattern in families.items()
                                      if re.fullmatch(pattern, label)),
                                     ("manual_review", "unclassified"))
            counts[group] += 1
            assets.append({"pointer": path, "category": group, "family": family})
    return {"schema": "palanit.cbom.v1", "counts": dict(counts), "assets": assets,
            "assessment": "inventory_only", "total": len(assets)}


def run(args):
    try:
        if args.command == "review":
            from .insights import permissions
            left, right = _read(args.before), _read(args.after)
            report = compare(left, right)
            report["declared_hint_changes"] = permissions(left, right)
            changed = any(report[k] for k in ("added", "removed", "changed"))
            status = int(args.fail_on_change and changed)
        else:
            report = inventory(_read(args.file))
            status = 0
    except (OSError, ValueError, RecursionError):
        print("palanit: unreadable, invalid, incomplete or incompatible JSON "
              "(maximum 16 MiB per file). See command help.", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True))
    return status
