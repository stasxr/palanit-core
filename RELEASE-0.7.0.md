## Trust tools 0.7.0

* `palanit-trust palanit-core --previous 0.6.0` compares the latest public release with a baseline. Inspect publisher, repository, attestation availability and dependency changes.
* `palanit-trust --npm semver --history semver.json --watch 900` polls every 15 minutes. Keep it running for JSON alerts on stdout. Without --watch a changed history returns exit code 2, errors return 1. Use a separate new history file per package. Stores 50 snapshots.
* `palanit-trust --map mcp.json` infers possible access locally. Only server names and categories are printed.

Registry metadata is self-reported. PyPI publisher metadata samples one artifact. Use the [signature checker](https://palanit.com/signatures/) for cryptographic checks. Only query public names.
