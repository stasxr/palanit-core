import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path

from palanit_core.cli import main
from palanit_core.review import compare, inventory


def asset(name):
    return {"type": "cryptographic-asset", "name": name,
            "cryptoProperties": {"assetType": "algorithm"}}


class ReviewTests(unittest.TestCase):
    def test_servers(self):
        old = {"mcpServers": {"mail": {"args": ["v1"], "env": {}}, "gone": {}}}
        new = {"mcpServers": {"mail": {"args": ["v2"], "env": {"A": "private"},
                                        "private": "private"}, "added": {}}}
        report = compare(old, new)
        self.assertEqual(report["added"], ["added"])
        self.assertEqual(report["removed"], ["gone"])
        self.assertEqual(report["changed"][0]["fields"], ["args", "env", "other"])
        self.assertNotIn("private", json.dumps(report))

    def test_metadata(self):
        old = {"tools": [{"name": "a", "annotations": {"x": True}}]}
        new = {"result": {"tools": [{"name": "a", "annotations": {"x": 1},
                                     "outputSchema": {}}]}}
        self.assertEqual(compare(old, new)["changed"][0]["fields"],
                         ["annotations", "outputSchema"])

    def test_order(self):
        tools = [{"name": "a"}, {"name": "b"}]
        self.assertFalse(compare({"tools": tools}, {"tools": tools[::-1]})["changed"])

    def test_invalid(self):
        for doc in ({"tools": [{"name": "a"}]*2}, {"tools": [], "nextCursor": "x"},
                    {"tools": [{}]}, {"mcpServers": []}, {}, {"tools": [], "mcpServers": {}}):
            with self.assertRaises(ValueError):
                compare(doc, doc)
        with self.assertRaises(ValueError):
            compare({"tools": []}, {"mcpServers": {}})

    def test_cbom(self):
        items = [asset(x) for x in ["RSA-2048", "ECDSA", "ML-KEM-768", "ML-DSA-65",
                                    "SLH-DSA-SHA2-128s", "AES-256", "private"]]
        items.append({"type": "cryptographic-asset", "cryptoProperties": {"assetType": "certificate"}})
        report = inventory({"bomFormat": "CycloneDX", "components": [{"components": items}]})
        self.assertEqual(report["counts"], {"migration_review": 2, "pqc_named": 3,
                         "manual_review": 1, "symmetric_or_hash": 1, "other_asset": 1})
        self.assertEqual(report["assets"][0]["pointer"], "/components/0/components/0")
        self.assertNotIn("private", json.dumps(report))

    def test_no_evidence(self):
        self.assertEqual(inventory({"bomFormat": "CycloneDX", "components": []})["total"], 0)
        with self.assertRaises(ValueError):
            inventory({"components": []})

    def test_cli(self):
        with tempfile.TemporaryDirectory() as d, redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            path = Path(d) / "a"
            path.write_text('{"tools":[]}')
            other = Path(d) / "b"
            other.write_text('{"tools":[{"name":"new"}]}')
            args = ["review", str(path), str(other)]
            self.assertEqual(main(args), 0)
            self.assertEqual(main(args + ["--fail-on-change"]), 1)
            other.write_text('{"tools":[],"tools":[]}')
            self.assertEqual(main(args), 2)
