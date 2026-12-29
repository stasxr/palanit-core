from pathlib import Path
from palanit_core.cli import main
from palanit_core import gate

samples = Path(gate.__file__).parent / "samples"


def test_enforce(tmp_path):
    p = tmp_path / "policy"
    def check(sample="clean"):
        return main(["gate", "--policy", str(p), str(samples / (sample+".mcp.json"))])
    assert check() == 2
    p.write_text('{"threshold":"high","repository":""}')
    assert check() == 0
    assert check("malicious") == 1
    assert check("missing") == 2
    p.write_text('{"threshold":"high","repository":"org/name"}')
    assert check() == 2


def test_fleet(monkeypatch):
    args = ["gate", "--fleet", str(samples / "clean.mcp.json")]
    monkeypatch.delenv("PALANIT_DEVICE_TOKEN", raising=False)
    assert main(args) == 2
    monkeypatch.setenv("PALANIT_DEVICE_TOKEN", "test")
    monkeypatch.setattr(gate, "read", lambda *a: b'{"threshold":"high","repository":""}')
    assert main(args) == 0
    monkeypatch.setattr(gate, "read", lambda *a: b'{}')
    assert main(args) == 2
