## Palanit Core 0.2.0

- Review local MCP server configurations or complete tool lists before approving updates. Report added, removed and modified entries without printing configuration values.
- Summarize declared CycloneDX cryptographic assets for post-quantum migration planning. This does not test live encryption or certify quantum resistance.
- Includes MCP tool annotations, recursion limits and version alignment from the previously unreleased 0.1.4 work.
- The optional MCP extra needs Python 3.10+ and SDK 1.30+ or 2.2+ (below 3). The standalone CLI still supports Python 3.9 without runtime dependencies.

Install with `python -m pip install --upgrade palanit-core==0.2.0`.
