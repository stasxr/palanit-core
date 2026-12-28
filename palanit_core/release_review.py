"""Compare public registry metadata. Never fetch package contents or vendor-supplied URLs."""

from __future__ import annotations

from datetime import datetime, timezone
from urllib.error import HTTPError
from urllib.parse import quote
import re

from .insights import fetch


def repo_id(value):
    if not isinstance(value, str):
        return None
    match = re.fullmatch(
        r"(?:git\+)?https://github\.com/([\w.-]+/[\w.-]+)/?", value, re.I
    )
    return match[1].removesuffix(".git").lower() if match else None


def metadata(ecosystem, name, release):
    package = quote(name, safe="")
    if ecosystem == "npm":
        doc = fetch(f"https://registry.npmjs.org/{package}/{release}")
        repo = doc.get("repository") or {}
        publisher = (doc.get("_npmUser") or {}).get("name")
        dependencies = doc.get("dependencies") or {}
        if not isinstance(dependencies, dict):
            raise ValueError()
        return {
            "repository": repo_id(repo.get("url") if isinstance(repo, dict) else repo),
            "publishers": [publisher] if publisher else [],
            "dependencies": sorted(f"{k}@{v}" for k, v in dependencies.items()),
            "publisher_scope": "npm release metadata",
            "attestation_advertised": bool(doc.get("dist", {}).get("attestations")),
        }
    doc = fetch(f"https://pypi.org/pypi/{package}/{release}/json")
    info = doc["info"]
    urls = info.get("project_urls") or {}
    candidates = [repo_id(v) for v in urls.values() if repo_id(v)]
    publishers = set()
    # Report the exact scope of the sample. Large projects have hundreds of wheels.
    artifacts = sorted(doc["urls"], key=lambda f: f["packagetype"] != "sdist")
    if not artifacts:
        raise ValueError()
    filename = artifacts[0]["filename"]
    try:
        provenance = fetch(
            f"https://pypi.org/integrity/{package}/{release}/{quote(filename, safe='')}/provenance"
        )
    except HTTPError as exc:
        if exc.code != 404:
            raise
    else:
        for record in provenance["attestation_bundles"]:
            p = record["publisher"]
            publishers.add(
                (p.get("kind") or "")
                + "/"
                + (p.get("repository") or "")
                + "/"
                + (p.get("workflow") or "")
            )
    return {
        "repository": candidates[0] if len(set(candidates)) == 1 else None,
        "publishers": sorted(publishers),
        "publisher_scope": filename,
        "dependencies": sorted(info.get("requires_dist") or []),
        "attestation_advertised": bool(publishers),
    }


def enrich(args, report):
    if not args.previous and not args.expect_github:
        return
    if args.previous and not re.fullmatch(
        r"[0-9][a-zA-Z0-9.+!_-]{0,99}", args.previous
    ):
        raise ValueError()
    current = metadata(args.ecosystem, args.name, args.release)
    report["release_metadata"] = current
    report["signature_verified"] = False
    signals = []
    if args.expect_github:
        expected = args.expect_github.lower()
        if not re.fullmatch(r"[\w.-]+/[\w.-]+", expected):
            raise ValueError()
        if current["repository"] != expected:
            signals.append(
                "repository_mismatch" if current["repository"] else "repository_unknown"
            )
        if args.ecosystem == "PyPI":
            if not current["publishers"]:
                signals.append("publisher_unknown")
            elif any(
                not p.lower().startswith("github/" + expected + "/")
                for p in current["publishers"]
            ):
                signals.append("publisher_mismatch")
    if args.previous:
        previous = metadata(args.ecosystem, args.name, args.previous)
        report["compared_with"] = args.previous
        for field in ("repository", "publishers", "attestation_advertised"):
            if current[field] != previous[field]:
                signals.append(field + "_changed")
        if not current["publishers"] or not previous["publishers"]:
            signals.append("publisher_comparison_incomplete")
        old, new = set(previous["dependencies"]), set(current["dependencies"])
        report["dependencies_added"] = sorted(new - old)
        report["dependencies_removed"] = sorted(old - new)
        if old != new:
            signals.append("dependencies_changed")
    report["review_signals"] = signals


def migration(doc):
    """Produce a local work queue, grouping by containing component."""
    stack = [(doc["components"], "/components", None)]
    queue = []
    now = datetime.now(timezone.utc)
    while stack:
        items, path, owner = stack.pop()
        for i, item in enumerate(items):
            pointer = f"{path}/{i}"
            if "components" in item:
                stack.append((item["components"], pointer + "/components", pointer))
            if item.get("type") != "cryptographic-asset":
                continue
            props = item.get("cryptoProperties", {})
            row = {
                "pointer": pointer,
                "component": owner,
                "asset_type": props.get("assetType"),
            }
            if row["asset_type"] == "certificate":
                expiry = (props.get("certificateProperties") or {}).get("notValidAfter")
                try:
                    date = datetime.fromisoformat(expiry.replace("Z", "+00:00"))
                    days = (date - now).days
                    row["expiry"] = (
                        "expired" if days < 0 else "due_90d" if days < 90 else "later"
                    )
                except (ValueError, TypeError, AttributeError):
                    row["expiry"] = "unknown"
            queue.append(row)
    return queue
