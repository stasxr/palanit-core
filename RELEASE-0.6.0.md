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
