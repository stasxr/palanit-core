from palanit_core import gate


def test_npm_mismatch(monkeypatch, tmp_path):
    import pytest
    pytest.importorskip("cryptography")
    artifact = tmp_path / "a.tgz"
    artifact.write_bytes(b"changed")
    monkeypatch.setattr(gate, "read", lambda url: b'{"name":"@a/b","version":"1.0.0","dist":{"integrity":"sha512-other"}}')
    with pytest.raises(ValueError, match="artifact mismatch"):
        gate.verify(artifact, "npm:@a/b@1.0.0")
    for spec in ["npm:name@latest", "npm:../other@1.0.0", "npm:@a/b@1.0.1"]:
        with pytest.raises(ValueError):
            gate.verify(artifact, spec)


def test_publisher_namespace(monkeypatch, tmp_path):
    import pytest
    pytest.importorskip("pypi_attestations")
    artifact = tmp_path / "demo-1.0.0.tar.gz"
    artifact.write_bytes(b"test")
    monkeypatch.setattr(gate, "read", lambda url: b'{}')
    for spec in ["gitlab:group", "gitlab:../repo", "gitlab:group//repo"]:
        with pytest.raises(ValueError, match="expected owner"):
            gate.verify(artifact, spec)
