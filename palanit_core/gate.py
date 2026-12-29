"""Release gates. Never install or import the inspected distribution."""
import json
import os
import re
from pathlib import Path
from urllib.request import build_opener, HTTPRedirectHandler, Request
from urllib.parse import quote
from .engine import scan_files
from .models import Severity


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def read(url, token=None):
    req = Request(url)
    if token:
        req.add_header("Authorization", "Bearer " + token)
    with build_opener(NoRedirect).open(req, timeout=15) as response:
        data = response.read(4000001)
        if len(data) > 4000000:
            raise ValueError("response too large")
        return data


def verify(path, repository):
    if repository.startswith("npm:"):
        from .npm_signature import verify_npm
        return verify_npm(path, repository[4:], read)
    from pypi_attestations import Distribution, Provenance, GitHubPublisher, GitLabPublisher
    from packaging.utils import parse_sdist_filename, parse_wheel_filename

    gitlab = repository.startswith("gitlab:")
    expected = GitLabPublisher if gitlab else GitHubPublisher
    if gitlab:
        repository = repository[7:]
    if not re.fullmatch(r"[a-zA-Z0-9_-]+(?:/[a-zA-Z0-9_-][a-zA-Z0-9_.-]*)+", repository):
        raise ValueError("expected owner/repo")
    dist = Distribution.from_file(Path(path))
    parse = parse_wheel_filename if dist.name.endswith(".whl") else parse_sdist_filename
    project, version = parse(dist.name)[:2]
    url = f"https://pypi.org/integrity/{project}/{version}/{quote(dist.name)}/provenance"
    bundles = Provenance.model_validate_json(read(url)).attestation_bundles
    if not bundles:
        raise ValueError("missing attestations")
    count = 0
    for bundle in bundles:
        publisher = bundle.publisher
        if not isinstance(publisher, expected) or publisher.repository != repository:
            raise ValueError("unexpected publisher")
        if not bundle.attestations:
            raise ValueError("empty bundle")
        for item in bundle.attestations:
            item.verify(publisher, dist)
            count += 1
    return {"publisher": publisher.kind, "sha256": dist.digest, "repository": repository, "attestations": count}


def run(args):
    try:
        if args.command == "verify-package":
            report = verify(args.file, args.repository)
            print(json.dumps(dict(report, signature_verified=True)))
            return 0
        if args.fleet:
            token = os.environ.get("PALANIT_DEVICE_TOKEN")
            if not token:
                raise ValueError("missing device token")
            policy = json.loads(read("https://palanit.com/api/os/fleet/policy", token))
        else:
            policy = json.loads(Path(args.policy).read_text(encoding="utf-8"))
        if set(policy) != {"threshold", "repository"}:
            raise ValueError("invalid policy")
        threshold = Severity.parse(policy["threshold"])
        repo = policy["repository"]
        if not isinstance(repo, str) or bool(repo) != bool(args.package):
            raise ValueError("package and publisher must be paired")
        evidence = [verify(path, repo) for path in args.package]
        blocked = []
        for path in args.files:
            result = scan_files([path])
            if result.errors or not (result.scanned_tools or result.scanned_servers):
                raise ValueError("incomplete scan")
            blocked.extend(f.rule_id for f in result.findings if f.severity >= threshold)
        print(json.dumps({"decision": "deny" if blocked else "allow",
                          "rules": sorted(set(blocked)), "verified": evidence}))
        return int(bool(blocked))
    except Exception as exc:
        reason = "install palanit-core[verify]" if isinstance(exc, ImportError) else type(exc).__name__
        print(json.dumps({"decision": "deny", "error": reason}))
        return 2


def register(sub):
    parser = sub.add_parser("verify-package", help="check PyPI publisher or npm registry signature")
    parser.add_argument("file")
    parser.add_argument("--repository", required=True, help="owner/repo, gitlab:group/project or npm:name@version")
    parser.set_defaults(func=run)
    gate = sub.add_parser("gate", help="enforce a trusted local or Fleet policy")
    group = gate.add_mutually_exclusive_group(required=True)
    group.add_argument("--policy")
    group.add_argument("--fleet", action="store_true")
    gate.add_argument("--package", action="append", default=[])
    gate.add_argument("files", nargs="+")
    gate.set_defaults(func=run)
