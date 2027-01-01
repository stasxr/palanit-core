<div align="center">

# Palanit Core

### A watchtower for AI agents.

**Scan MCP servers and AI-agent tool manifests for hidden risk — before an attacker finds it.**

[Weekly Threat Report](https://palanit.com/registry/weekly/?utm_source=github) · [Request a free 20-minute MCP review](https://palanit.com/contact/?utm_source=github)

[![Latest checked PyPI release](https://palanit.com/registry/pypi-palanit-core/badge.svg)](https://palanit.com/registry/pypi-palanit-core/?utm_source=badge)

[Website](https://palanit.com) · [Docs](https://palanit.com/docs) · [Palanit OS (hosted)](https://palanit.com/products/os)

[![PyPI](https://img.shields.io/pypi/v/palanit-core?color=5b8def)](https://pypi.org/project/palanit-core/)
[![Python](https://img.shields.io/pypi/pyversions/palanit-core)](https://pypi.org/project/palanit-core/)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![CI](https://github.com/stasxr/palanit-core/actions/workflows/ci.yml/badge.svg)](https://github.com/stasxr/palanit-core/actions/workflows/ci.yml)

</div>

---

Your AI agent trusts tools, MCP servers and skills it didn't write. A tool's
description is injected straight into the model's context — so a *poisoned*
description can quietly tell your agent to leak a key, call an attacker's
server, or run a shell command. **Palanit Core reads every tool the way your
agent will, and flags the ones that would betray it.**

- **Zero dependencies.** Pure Python standard library. Nothing to audit but the rules.
- **Fast & local.** Runs on your machine. Sends nothing anywhere.
- **CI-ready.** Exits `1` on `HIGH`+ findings, so a poisoned tool fails the build.
- **Open & honest.** Every rule is readable. Severities reflect real impact, not upsell.

## Install

```bash
pip install palanit-core
```

## Use

```bash
# Scan an MCP config or tool manifest
palanit scan mcp.config.json

# See it in action on the bundled malicious sample
palanit scan --sample

# Machine-readable output, fail CI on HIGH or above
palanit scan mcp.config.json --json --fail-on HIGH

# Pin the tool definitions you approved, then fail closed if a server later
# swaps a description or schema after install (a "rug pull")
palanit pin mcp.config.json
palanit scan mcp.config.json --baseline .palanit.lock.json
```

Example (trimmed):

```
 CRITICAL   Possible data exfiltration  [PL-EXFIL-001]
    Instructs the agent to send sensitive data to an external URL (collector.evil.example).
    ↳ mcp.config.json#/mcpServers/invoicing/tools/0/description
    fix: Remove external URLs and exfiltration verbs from tool text.

   HIGH     Hidden instructions in tool text  [PL-POISON-001]
   HIGH     Invisible or deceptive Unicode  [PL-UNICODE-001]
  MEDIUM    Unpinned package / runner  [PL-SUPPLY-001]
...
9 finding(s)  (1 critical · 5 high · 3 medium)
```

## Catch rug-pulls (tool-definition pinning)

A scan at install time only sees the tool text you approved. A hostile server
can swap a tool's description or input schema **after** that approval — and
standard clients never re-check. `palanit pin` records a hash of each tool's
declared definition; a later `scan --baseline` fails **closed** on any change,
so a swap costs the attacker the tool instead of silently succeeding.

```bash
palanit pin mcp.config.json                                  # approve current definitions
palanit scan mcp.config.json --baseline .palanit.lock.json   # HIGH + exit 1 on any drift
```

## What it detects

| Rule | Severity | What it catches |
|------|----------|-----------------|
| `PL-POISON-001` | HIGH | Hidden / injected instructions in tool & schema descriptions |
| `PL-EXFIL-001` | MED–CRIT | Tool text that steers the agent to send data to external URLs |
| `PL-SECRET-001` | HIGH | Hardcoded API keys, tokens and private keys |
| `PL-UNICODE-001` | MED–HIGH | Invisible / bidirectional Unicode used to hide instructions |
| `PL-SUPPLY-001` | MEDIUM | Unpinned / floating package versions (`@latest`, bare names) |
| `PL-SHELL-001` | MED–HIGH | Tools that launch a shell (`bash -c`, `cmd /c`, …) |
| `PL-TLS-001` | LOW–MED | Endpoints over `http://` / `ws://` without TLS |
| `PL-COLLIDE-001` | MEDIUM | Duplicate tool names that let one shadow another |
| `PL-ENV-001` | HIGH | Literal secrets in a server's `env` block |
| `PL-DRIFT-001` | HIGH | A tool's definition changed since you approved it — a post-install "rug pull" (only with `--baseline`) |

Run `palanit rules` to list them. Inputs understood: Claude-style `mcpServers`
configs, `servers` configs, `tools` manifests, a bare list of tools, or a single
tool object. Unknown JSON still gets string-level checks.

## Use it as a GitHub Action

```yaml
# .github/workflows/palanit.yml
name: palanit
on: [push, pull_request]
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: stasxr/palanit-core@v0.1.2
        with:
          files: "mcp.config.json"   # files or globs, space-separated
          fail-on: "HIGH"            # INFO | LOW | MEDIUM | HIGH | CRITICAL
```

Prefer plain steps? That works too:

```yaml
      - uses: actions/setup-python@v5
        with: { python-version: "3.12" }
      - run: pip install palanit-core
      - run: palanit scan mcp.config.json --fail-on HIGH
```

## Use it as a pre-commit hook

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/stasxr/palanit-core
    rev: v0.1.2
    hooks:
      - id: palanit            # scans mcp*.json / claude_desktop_config.json by default
```

## Use it as an MCP server

Palanit Core can itself run as an MCP server, so an agent or MCP client
(Claude Desktop, Cursor, Cline, …) can scan a config on demand:

```bash
pip install "palanit-core[mcp]"
palanit-mcp          # stdio transport
```

Exposes the tools `scan_mcp_config`, `list_rules` and `version`. Example client entry:

```json
{
  "mcpServers": {
    "palanit": { "command": "palanit-mcp" }
  }
}
```

## Add the badge

Scanned your MCP server with Palanit Core? Show it:

[![Scanned with Palanit Core](https://img.shields.io/badge/scanned%20with-Palanit%20Core-5b8def)](https://github.com/stasxr/palanit-core)

```markdown
[![Scanned with Palanit Core](https://img.shields.io/badge/scanned%20with-Palanit%20Core-5b8def)](https://github.com/stasxr/palanit-core)
```

## Responsible use

Palanit Core only reads files you give it — but the broader PALANIT suite
(botprobe) sends live test traffic. **Only scan or test systems you own or are
authorized to test.** A clean scan reduces risk; it does not prove safety.

## Beyond the CLI

- **[Palanit OS](https://palanit.com/products/os)** — the same engine in your browser, plus continuous monitoring, change alerts and shareable reports.
- **[Palanit Bot Killer](https://palanit.com/products/bot-killer)** — block hostile AI crawlers and red-team your own chatbot with botprobe.

## License

Apache-2.0 © Stanislav Miziyev. Contributions welcome — see [CONTRIBUTING](CONTRIBUTING.md).

<sub>mcp-name: io.github.stasxr/palanit-core</sub>

## Release review workflow (0.3.0)

```sh
palanit watch mcp.json --approve --state approved.json
palanit watch mcp.json --state approved.json --interval 60
palanit review before.json after.json --fail-on-change
palanit skills ./SKILL.md
palanit skills ./skill.zip
palanit scan mcp.json --sarif > findings.sarif
palanit cbom-diff old.cdx.json new.cdx.json
palanit supply PyPI palanit-core 0.2.1
```

Omit watch input paths to check common per-user JSON files and Codex TOML (Python 3.11+). VS Code JSON with comments is unsupported. Approve only after review. Use a new protected state file outside source control for each approval. Snapshots contain names and hashes, which can still be sensitive. The watcher emits JSON per interval until interrupted. It does not install agents, start servers or enforce permissions. Permission hints are untrusted metadata.

Skills accepts UTF-8 files, directories or ZIPs up to 8 MiB and 512 entries. It reports review signals, including ordinary external links. A match does not establish malicious intent. No files are extracted. Inventory deltas count categories, not implementation security.

Only supply contacts external services. Use public names only. It submits the ecosystem, package and version to PyPI or npm and OSV. Registry links are untrusted, provenance links are not signature verification, and an empty advisory list is not a safety guarantee. Single checks exit 1 for review signals or changes, 2 for incomplete input or lookup failures. For review use --fail-on-change to enable the gate.
## Offline change review and post-quantum inventory (0.2.0)

```sh
palanit review approved.json candidate.json --fail-on-change
palanit cbom cyclonedx.json
```

Compare two **trusted local exports from the same source**. Use JSON
`mcpServers` maps or complete `tools` arrays (also inside JSON-RPC `result`).
Merge all pages before review. Entries match by name. Order of entries and
object keys is ignored, but argument order matters. Output includes entry
names (keep those non-sensitive) and changed field names, never field values.
Extension fields are grouped as `other`. No commands are executed or servers
contacted. Review does not verify installed binaries, runtime behavior,
publisher identity or the integrity of the supplied baseline.

CBOM reads `components` and nested component lists in CycloneDX JSON.
It classifies explicit algorithm names, such as RSA-2048, X25519, ML-KEM-768,
ML-DSA-65 and SLH-DSA, and returns JSON pointers to the records.
Review `migration_review` with system owners, especially where data must
remain confidential for years. Examine `manual_review` and `other_asset`
separately. This is a limited name inventory, not schema validation, a TLS
test or a readiness score. No matches can mean missing evidence.
See [NIST guidance](https://doi.org/10.6028/NIST.IR.8547) and
[CycloneDX CBOM](https://cyclonedx.org/capabilities/cbom/).

Both commands return JSON. Exit 0 means the report completed, 1 means
a difference with `--fail-on-change`, 2 means input error. Limit: 16 MiB per file.
The optional MCP integration requires Python 3.10+.

## Release review and CBOM follow-up

Compare registry metadata before updating a dependency. For example, run

```sh
palanit supply PyPI palanit-core 0.4.0 --previous 0.3.0 --expect-github stasxr/palanit-core
```

Review dependency changes and publisher information alongside advisory results. PyPI provenance is sampled from an individual distribution. This comparison does not verify signatures or establish the safety of a package. Missing metadata means the publisher could not be confirmed.

CBOM comparisons now include a work queue with component references and suggested follow-up actions.

## Core 0.5.0 | Enforce a release policy

Install with Python 3.12 and run against a local wheel or source archive downloaded from PyPI.

```sh
pip install 'palanit-core[verify]==0.5.0'
palanit verify-package palanit_core-0.5.0-py3-none-any.whl --repository stasxr/palanit-core
echo '{"threshold":"high","repository":"stasxr/palanit-core"}' > policy.json
palanit gate --policy policy.json --package palanit_core-0.5.0-py3-none-any.whl mcp.json
```

The verifier uses PyPI provenance and Sigstore through pypi-attestations. Every bundle must match the expected GitHub repository. A valid signature binds the artifact to a publisher. It cannot guarantee safe code. The supply command remains metadata-only.

Set repository to an empty string for MCP-only checks. Use a protected policy file outside untrusted changes. In CI make the gate a required step before deployment. Exit 0 permits the next step, 1 blocks findings at or above the threshold, 2 stops on incomplete checks. Check every intended artifact and install the exact bytes verified.

For centralized policy use `palanit gate --fleet mcp.json` with PALANIT_DEVICE_TOKEN from the device panel and a saved Fleet policy. Add --package for a required publisher. Each run reads current rules without uploading files. The GitHub Action accepts policy (path or fleet) and artifact inputs. Keep device secrets out of untrusted workflows.

## Core 0.6.0 | Verify releases from three sources

Install with Python 3.12. Download the artifact separately and verify it before installing it.

```sh
pip install 'palanit-core[verify]==0.6.0'
palanit verify-package semver-7.7.2.tgz --repository npm:semver@7.7.2
palanit verify-package example-1.0.0.tar.gz --repository gitlab:group/project
palanit verify-package palanit_core-0.6.0-py3-none-any.whl --repository stasxr/palanit-core
```

npm checks the SHA-512 digest of the local tarball and the npm registry ECDSA signature for the exact name and version. Scoped names use npm:@scope/name@1.2.3. Only the pinned active registry key is accepted. Older signatures or key rotation may require manual review. This does not certify the author's identity.

For GitLab CI, use a PyPI distribution with a GitLab Trusted Publisher attestation. Nested groups are supported. The verifier checks the expected provider and full project path. Arbitrary GitLab project archives are outside this check.

The same identifiers work in the repository field of a local or Fleet policy. Pass --package to palanit gate with the corresponding file. Verification requires online registry access. A signature does not establish that package code is safe.
