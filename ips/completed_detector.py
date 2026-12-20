"""Batched, alert-only scoring of completed flows."""
import logging
from pathlib import Path

import numpy as np
from xgboost import Booster

if __package__:
    from .feature_extractor import FEATURE_NAMES
else:
    from feature_extractor import FEATURE_NAMES


class CompletedDetector:
    def __init__(self):
        self.model = Booster(params={"nthread": 2})
        self.model.load_model(Path(__file__).parent / "phase2b" / "detector.json")
        if self.model.feature_names != FEATURE_NAMES + ["Destination Port"]:
            raise ValueError("Unexpected completed-flow schema")
        self.threshold = float(self.model.attr("alert_threshold"))
        if not 0 < self.threshold <= 1:
            raise ValueError("Invalid completed-flow threshold")

    def inspect(self, records):
        values = np.asarray([[features[k] for k in FEATURE_NAMES] + [port]
                             for origin, port, features in records], dtype=np.float32)
        scores = self.model.inplace_predict(values)
        for (origin, port, features), score in zip(records, scores):
            if float(score) >= self.threshold:
                logging.warning("Completed flow alert src=%s:%s dst_port=%s packets=%s score=%.5f",
                                *origin, port, features["Total Packets"], score)
