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
