from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from palanit_core.trust import record, exposure, compare, snapshot


class Trust(unittest.TestCase):
    def test_map(self):
        graph = exposure({"mcpServers":{"x":{"command":"filesystem","env":{"TOKEN":"private"}}}})
        self.assertEqual(graph["x"], ["environment_or_headers","files","local_process"])
        self.assertNotIn("private", str(graph))

    def test_history(self):
        row = dict(name="x",registry="npm",version="1",repository=None,publishers=[],
                   attestation_advertised=False,install_hooks=[],hashes=["a"],dependencies=[])
        with TemporaryDirectory() as d:
            p = Path(d)/"state"
            self.assertFalse(record(p,row))
            self.assertFalse(record(p,row))
            alert = record(p,dict(row,hashes=["b"],publishers=["y"],dependencies=["d"]))
            self.assertTrue(alert["same_version_artifacts_changed"])
            self.assertEqual(alert["added"], ["d"])
            self.assertIn("publishers",alert)
            with self.assertRaises(ValueError):
                compare(row,dict(row,name="second"))

    def test_invalid(self):
        with self.assertRaises(ValueError):
            snapshot("npm","../invalid")
