"""Local evidence for agent changes. No configured command is ever executed."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import sys
import time
from urllib.parse import quote
from urllib.request import Request, urlopen
import zipfile

from .review import _entries, _read, inventory

CLIENTS = (
    ".claude.json",
    ".cursor/mcp.json",
    ".vscode/mcp.json",
    ".codex/config.toml",
    ".codeium/windsurf/mcp_config.json",
    ".config/opencode/opencode.json",
    ".config/Code/User/mcp.json",
    "Library/Application Support/Code/User/mcp.json",
    "Library/Application Support/Claude/claude_desktop_config.json",
    ".config/Claude/claude_desktop_config.json",
)
HINTS = ("readOnlyHint", "destructiveHint", "openWorldHint", "idempotentHint")


def permissions(before, after):
    kind, left = _entries(before)
    other, right = _entries(after)
    if kind != other:
        raise ValueError()
    changes = []
    for name in sorted(left.keys() & right.keys()):
        old, new = left[name], right[name]
        for field in HINTS:

            def hint(item):
                annotations = item.get("annotations")
                value = (
                    annotations.get(field) if isinstance(annotations, dict) else None
                )
                return value if type(value) is bool else None

            if hint(old) != hint(new):
                changes.append(
                    {
                        "name": name,
                        "hint": field,
                        "before": hint(old),
                        "after": hint(new),
                    }
                )
    return changes


def read_config(path):
    if path.suffix.lower() == ".toml":
        if sys.version_info < (3, 11):
            raise ValueError()
        import tomllib

        with path.open("rb") as stream:
            doc = tomllib.loads(stream.read(16777217).decode())
        return {"mcpServers": doc["mcp_servers"]}
    doc = _read(path)
    for key in ("servers", "mcp"):
        if key in doc and "mcpServers" not in doc:
            return {"mcpServers": doc[key]}
    return doc


def watch_snapshot(files):
    paths = [Path(f) for f in files] if files else [Path.home() / f for f in CLIENTS]
    state, skipped = {}, []
    for path in paths:
        if not files and not path.exists():
            continue
        try:
            if not path.is_file() or path.stat().st_size > 16777216:
                raise ValueError()
            doc = read_config(path)
            kind, entries = _entries(doc)
            identity = hashlib.sha256(str(path.absolute()).encode()).hexdigest()[:16]
            state[identity] = {
                name: hashlib.sha256(
                    json.dumps(
                        item, sort_keys=True, default=str, allow_nan=False
                    ).encode()
                ).hexdigest()
                for name, item in entries.items()
            }
        except (OSError, KeyError, ValueError, RecursionError):
            skipped.append(path.name)
    return state, skipped


def watch(args):
    while True:
        snapshot, skipped = watch_snapshot(args.files)
        report = {
            "schema": "palanit.watch.v1",
            "clients": len(snapshot),
            "skipped": skipped,
            "changes": [],
        }
        if args.approve:
            if skipped or not snapshot or args.interval:
                raise ValueError()
            with open(
                args.state, "x", opener=lambda path, flags: os.open(path, flags, 0o600)
            ) as f:
                json.dump({"clients": snapshot}, f)
        else:
            old = _read(args.state)["clients"]
            if not isinstance(old, dict) or not old:
                raise ValueError()
            for client in sorted(old.keys() | snapshot.keys()):
                a, b = old.get(client, {}), snapshot.get(client, {})
                if a != b or client not in old or client not in snapshot:
                    report["changes"].append(
                        {
                            "client": client,
                            "added": sorted(b.keys() - a.keys()),
                            "removed": sorted(a.keys() - b.keys()),
                            "changed": sorted(
                                k for k in a.keys() & b.keys() if a[k] != b[k]
                            ),
                        }
                    )
        print(json.dumps(report), flush=True)
        if not args.interval:
            return 2 if skipped else int(bool(report["changes"]))
        time.sleep(max(5, args.interval))


PATTERNS = {
    "external_link": r"https?://",
    "shell": r"(?i)\b(?:bash|powershell|cmd\.exe|subprocess|child_process)\b",
    "credentials": r"(?i)\b(?:api[_-]?key|access[_-]?token|password|private[_-]?key)\b",
    "instruction_override": r"(?i)ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions",
    "invisible_text": r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069]",
}


def skill_files(path):
    if path.is_symlink():
        raise ValueError()
    if path.is_dir():
        count = size = 0

        def fail(error):
            raise error

        for root, dirs, files in os.walk(path, onerror=fail):
            count += len(dirs) + len(files)
            if count > 512 or any((Path(root) / d).is_symlink() for d in dirs):
                raise ValueError()
            for name in files:
                f = Path(root) / name
                if f.is_symlink() or not f.is_file():
                    raise ValueError()
                size += f.stat().st_size
                if size > 8388608:
                    raise ValueError()
                yield str(f.relative_to(path)), f.read_bytes()
    elif not path.is_file() or path.stat().st_size > 8388608:
        raise ValueError()
    elif path.suffix.lower() == ".zip":
        with zipfile.ZipFile(path) as archive:
            if len(archive.infolist()) > 512:
                raise ValueError()
            remaining = 8388608
            for item in archive.infolist():
                remaining -= item.file_size
                if remaining < 0 or item.flag_bits & 1:
                    raise ValueError()
                if not item.is_dir():
                    yield item.filename, archive.read(item)
    else:
        yield path.name, path.read_bytes()


def skills(path):
    results, skipped = [], []
    for filename, data in skill_files(Path(path)):
        try:
            text = data.decode("utf-8")
            if "\0" in text:
                raise ValueError()
        except ValueError:
            skipped.append(filename)
            continue
        signals = [k for k, pattern in PATTERNS.items() if re.search(pattern, text)]
        results.append(
            {
                "file": filename,
                "signals": signals,
                "sha256": hashlib.sha256(data).hexdigest(),
            }
        )
    return {
        "schema": "palanit.skills.v1",
        "files": results,
        "unreadable": skipped,
        "assessment": "static_signals_only",
    }


def fetch(url, body=None):
    data = json.dumps(body).encode() if body else None
    request = Request(
        url,
        data=data,
        headers={"Content-Type": "application/json", "User-Agent": "palanit-core"},
    )
    with urlopen(request, timeout=10) as response:
        raw = response.read(8388609)
    if len(raw) > 8388608:
        raise ValueError()
    return json.loads(raw)


def supply(ecosystem, name, version):
    if not re.fullmatch(
        r"(?:@[a-zA-Z0-9._-]+/)?[a-zA-Z0-9][a-zA-Z0-9._-]{0,211}", name
    ):
        raise ValueError()
    if not re.fullmatch(r"[0-9][a-zA-Z0-9.+!_-]{0,99}", version):
        raise ValueError()
    package = {"ecosystem": ecosystem, "name": name}
    encoded = quote(name, safe="")
    if ecosystem == "PyPI":
        meta = fetch(f"https://pypi.org/pypi/{encoded}/{version}/json")
        info = meta["info"]
        files = meta["urls"]
        origin = info.get("project_urls") or {}
        published = min((f["upload_time_iso_8601"] for f in files), default=None)
        links = [
            f"https://pypi.org/integrity/{encoded}/{version}/{quote(f['filename'], safe='')}/provenance"
            for f in files
        ]
    else:
        info = fetch(f"https://registry.npmjs.org/{encoded}/{version}")
        origin = info.get("repository")
        published = None
        links = [info.get("dist", {}).get("attestations", {}).get("url")]
    if info["version"] != version:
        raise ValueError()
    answer = fetch(
        "https://api.osv.dev/v1/query", {"package": package, "version": version}
    )
    if (
        not isinstance(answer, dict)
        or "error" in answer
        or answer.get("next_page_token")
    ):
        raise ValueError()
    return {
        "package": package,
        "version": version,
        "published": published,
        "declared_repository": origin,
        "unverified_provenance_links": [x for x in links if x],
        "advisories": [v["id"] for v in answer.get("vulns", [])],
        "assessment": "registry_and_osv_only",
    }


def sarif(result):
    from .models import Severity

    rows = []
    for finding in result.findings:
        path = finding.location.split("#")[0]
        row = {
            "ruleId": finding.rule_id,
            "message": {"text": finding.title},
            "level": "error" if finding.severity >= Severity.HIGH else "warning",
        }
        if path:
            row["locations"] = [
                {"physicalLocation": {"artifactLocation": {"uri": quote(path)}}}
            ]
        rows.append(row)
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "PALANIT Core"}},
                "results": rows,
                "invocations": [{"executionSuccessful": not bool(result.errors)}],
            }
        ],
    }


def run(args):
    try:
        if args.command == "watch":
            return watch(args)
        if args.command == "skills":
            report = skills(args.path)
            status = (
                2
                if report["unreadable"] or not report["files"]
                else int(any(f["signals"] for f in report["files"]))
            )
        elif args.command == "supply":
            report = supply(args.ecosystem, args.name, args.release)
            from .release_review import enrich

            enrich(args, report)
            status = int(bool(report["advisories"] or report.get("review_signals")))
        else:
            from .release_review import migration

            candidate = _read(args.after)
            before, after = inventory(_read(args.before)), inventory(candidate)
            work = migration(candidate)
            for item, asset in zip(work, after["assets"]):
                item.update(asset)
                item["next_step"] = (
                    "renew_certificate"
                    if item.get("expiry") in ("expired", "due_90d")
                    else "assign_migration_review"
                    if item["category"] == "migration_review"
                    else "confirm_inventory"
                    if item.get("expiry") == "unknown"
                    or item["category"] == "manual_review"
                    else "track"
                )
            report = {
                "work_queue": work,
                "before": before["counts"],
                "after": after["counts"],
                "delta": {
                    k: after["counts"].get(k, 0) - before["counts"].get(k, 0)
                    for k in sorted(before["counts"].keys() | after["counts"].keys())
                },
            }
            status = 0
        print(json.dumps(report, indent=2))
        return status
    except (
        OSError,
        KeyError,
        TypeError,
        ValueError,
        AttributeError,
        RuntimeError,
        zipfile.BadZipFile,
    ):
        print(
            "Incomplete assessment. Check inputs, limits, state file and registry availability.",
            file=sys.stderr,
        )
        return 2


def register(sub):
    p = sub.add_parser(
        "watch", help="compare local agent configs against an approved snapshot"
    )
    p.add_argument("files", nargs="*")
    p.add_argument("--state", required=True)
    p.add_argument("--approve", action="store_true")
    p.add_argument("--interval", type=int, default=0)
    p.set_defaults(func=run)
    p = sub.add_parser(
        "skills", help="inspect a local file, directory or ZIP without running it"
    )
    p.add_argument("path")
    p.set_defaults(func=run)
    p = sub.add_parser(
        "supply", help="send a public package name and version to the registry and OSV"
    )
    p.add_argument("ecosystem", choices=["npm", "PyPI"])
    p.add_argument("name")
    p.add_argument("release")
    p.add_argument(
        "--previous", help="compare registry declarations against this release"
    )
    p.add_argument("--expect-github", help="expected owner/repo for public metadata")
    p.set_defaults(func=run)
    p = sub.add_parser("cbom-diff", help="compare CycloneDX inventory categories")
    p.add_argument("before")
    p.add_argument("after")
    p.set_defaults(func=run)
