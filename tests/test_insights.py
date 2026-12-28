import io
import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch
from contextlib import redirect_stdout, redirect_stderr
from palanit_core.cli import main
from palanit_core.insights import skills, permissions


class Insights(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.root = Path(d.name)
        self.config = self.root / "agent.json"
        self.config.write_text(
            '{"mcpServers":{"mail":{"env":{"TOKEN":"private-example"}}}}'
        )

    def cmd(self, *args):
        buf = io.StringIO()
        with redirect_stdout(buf), redirect_stderr(io.StringIO()):
            status = main(list(map(str, args)))
        return status, buf.getvalue()

    def test_watch(self):
        state = self.root / "state"
        args = ("watch", self.config, "--state", state)
        self.assertEqual(self.cmd(*args, "--approve")[0], 0)
        self.assertEqual(self.cmd(*args, "--approve")[0], 2)
        self.assertNotIn("private-example", state.read_text())
        self.assertEqual(self.cmd(*args)[0], 0)
        self.config.write_text('{"mcpServers":{"mail":{}}}')
        status, out = self.cmd(*args)
        self.assertEqual(status, 1)
        self.assertEqual(json.loads(out)["changes"][0]["changed"], ["mail"])
        self.config.write_text("{}")
        self.assertEqual(self.cmd(*args)[0], 2)

    def test_zip(self):
        path = self.root / "skill.zip"
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("../SKILL.md", "https://example.invalid")
        self.assertEqual(skills(path)["files"][0]["signals"], ["external_link"])
        self.assertFalse((self.root.parent / "SKILL.md").exists())

    def test_permissions(self):
        def doc(v):
            return {"tools": [{"name": "calendar", "annotations": {"readOnlyHint": v}}]}

        self.assertEqual(permissions(doc(True), doc(False))[0]["after"], False)

    def test_sarif(self):
        status, out = self.cmd("scan", "--sample", "--sarif")
        self.assertEqual(status, 1)
        self.assertTrue(json.loads(out)["runs"][0]["results"])
        self.assertNotIn("evidence", out)

    def test_supply(self):
        with patch(
            "palanit_core.insights.fetch",
            side_effect=[{"version": "1.0.0"}, {"vulns": [{"id": "example"}]}],
        ):
            status, out = self.cmd("supply", "npm", "demo", "1.0.0")
        self.assertEqual(status, 1)
        self.assertEqual(json.loads(out)["advisories"], ["example"])

    def test_cbom_delta(self):
        self.config.write_text('{"bomFormat":"CycloneDX","components":[]}')
        self.assertEqual(
            json.loads(self.cmd("cbom-diff", self.config, self.config)[1])["delta"], {}
        )


class ReleaseTests(unittest.TestCase):
    def test_metadata(self):
        from palanit_core.release_review import enrich
        from argparse import Namespace

        args = Namespace(
            name="demo",
            ecosystem="PyPI",
            release="1.1",
            previous="1.0",
            expect_github="acme/demo",
        )
        previous = {
            "publishers": ["GitHub/acme/demo/ci.yml"],
            "repository": "acme/demo",
            "attestation_advertised": True,
            "dependencies": [],
        }
        current = dict(
            previous, dependencies=["example"], publishers=["GitHub/other/demo/ci.yml"]
        )
        with patch(
            "palanit_core.release_review.metadata", side_effect=[current, previous]
        ):
            report = {}
            enrich(args, report)
        self.assertIn("publisher_mismatch", report["review_signals"])
        self.assertIn("dependencies_changed", report["review_signals"])
        self.assertFalse(report["signature_verified"])

    def test_cert(self):
        from palanit_core.release_review import migration

        doc = {
            "components": [
                {
                    "components": [
                        {
                            "type": "cryptographic-asset",
                            "cryptoProperties": {
                                "assetType": "certificate",
                                "certificateProperties": {
                                    "notValidAfter": "2000-01-01T00:00:00Z"
                                },
                            },
                        }
                    ]
                }
            ]
        }
        row = migration(doc)[0]
        self.assertEqual(row["component"], "/components/0")
        self.assertEqual(row["expiry"], "expired")
