import unittest
from palanit_core.loaders import normalize
from palanit_core.pin import build_baseline

class TestDeclarations(unittest.TestCase):
    def test_drift(self):
        def lock(**extra):
            return build_baseline(normalize({'tools':[{'name':'calendar',**extra}]}))
        for key in ('annotations','execution','outputSchema'):
            self.assertNotEqual(lock(),lock(**{key:{}}))
        self.assertNotEqual(lock(annotations={'readOnlyHint':True}),lock(annotations={'readOnlyHint':False}))
