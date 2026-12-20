import unittest
from pathlib import Path

from ips.feature_extractor import CLASSES, FEATURE_NAMES
from ips.ml_engine import MLEngine


class EngineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = Path(__file__).resolve().parents[1]
        cls.engine = MLEngine(root / "ips_multiclass_enhanced_model.json",
                              root / "ips_label_enhanced_encoder.pkl")

    def test_saved_model_prediction(self):
        values = [500000, 2, 160, 80, 400, 4, 320, 1, 1, 60, 100, 1, 0, 1, 0, 500000, 0]
        features = dict(zip(FEATURE_NAMES, values))
        attack, label, confidence = self.engine.predict(dict(reversed(features.items())))
        self.assertIn(label, CLASSES)
        self.assertTrue(0 <= confidence <= 1)
        self.assertEqual(attack, label != "BENIGN" and confidence >= 0.8)

    def test_invalid_features(self):
        with self.assertRaises(KeyError):
            self.engine.predict({})
        with self.assertRaises(ValueError):
            self.engine.predict(dict.fromkeys(FEATURE_NAMES, float("nan")))
