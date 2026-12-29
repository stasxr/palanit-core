"""Verify the exact npm tarball, without unpacking it or running scripts."""
import base64
import hashlib
import json
import re
from urllib.parse import quote

# Pinned npm registry key, https://registry.npmjs.org/-/npm/v1/keys.
# Rotate only after independent review. Reject unrecognized or retired keys.
KEY_ID = "SHA256:DhQ8wR5APBvFHLF/+Tc+AYvPOdTpcIDqOhxsBHRwC7U"
KEY = ("MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEY6Ya7W++7aUPzvMTrezH6Ycx3c+"
       "HOKYCcNGybJZSCJq/fd7Qa8uuAKtdIkUQtQiEKERhAmE5lMMJhP8OkDOa2g==")


def verify_npm(path, spec, read):
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    match = re.fullmatch(
        r"((?:@[a-z0-9._-]+/)?[a-z0-9_-][a-z0-9._-]*)@"
        r"([0-9]+\.[0-9]+\.[0-9]+(?:-[a-zA-Z0-9.-]+)?(?:\+[a-zA-Z0-9.-]+)?)", spec)
    if not match:
        raise ValueError("use npm:name@exact.version")
    name, version = match.groups()
    base = "https://registry.npmjs.org/"
    release = json.loads(read(base + quote(name, safe="@") + "/" + version))
    if (release["name"], release["version"]) != (name, version):
        raise ValueError("registry mismatch")
    digest = hashlib.sha512()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    integrity = "sha512-" + base64.b64encode(digest.digest()).decode()
    if release["dist"]["integrity"] != integrity:
        raise ValueError("artifact mismatch")
    keys = json.loads(read(base + "-/npm/v1/keys"))["keys"]
    if not any(k["keyid"] == KEY_ID and k["key"] == KEY and k["expires"] is None for k in keys):
        raise ValueError("registry key not active")
    pub = serialization.load_der_public_key(base64.b64decode(KEY))
    for sig in release["dist"]["signatures"]:
        if sig["keyid"] == KEY_ID:
            pub.verify(base64.b64decode(sig["sig"], validate=True),
                       (spec + ":" + integrity).encode(), ec.ECDSA(hashes.SHA256()))
            return {"registry": "npm", "package": spec, "integrity": integrity, "keyid": KEY_ID}
    raise ValueError("signature missing")
