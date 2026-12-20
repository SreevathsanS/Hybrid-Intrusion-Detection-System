"""Replay both decisions on the same completed flows, without live blocking."""
import sys
from pathlib import Path
import json
import pandas as pd
import numpy as np
from xgboost import Booster, XGBClassifier

from ips.phase2b.train import read_data, metrics, INPUTS, ROOT
from ips.feature_extractor import CLASSES, FEATURE_NAMES
from ips.ml_engine import MLEngine

data = read_data(Path(sys.argv[1]))
test = pd.util.hash_pandas_object(data[FEATURE_NAMES], index=False) % 4 == 0
known = data.label.isin(CLASSES)
train = data[known & ~test].sample(150000, random_state=42)
sample = data[known & test].sample(200000, random_state=43)
extra = data[~known & test]
candidate = Booster()
candidate.load_model(ROOT / "detector.json")
threshold = float(candidate.attr("alert_threshold"))
saved = MLEngine("ips/ips_multiclass_enhanced_model.json",
                 "ips/ips_label_enhanced_encoder.pkl", 0.85)
fresh = XGBClassifier(objective="multi:softprob", num_class=9, n_estimators=500,
                      max_depth=8, learning_rate=0.05, subsample=0.85,
                      colsample_bytree=0.85, tree_method="hist", device="cpu",
                      eval_metric="mlogloss", random_state=42, n_jobs=4)
fresh.fit(train[FEATURE_NAMES], train.label.map(CLASSES.index))
report = {}
for group, frame in [("known", sample), ("other", extra)]:
    additional = candidate.inplace_predict(frame[INPUTS]).astype(float) >= threshold
    report[group] = {}
    for name, booster in [("fresh", fresh.get_booster()), ("saved", saved.model)]:
        prob = booster.inplace_predict(frame[FEATURE_NAMES])
        alerts = (prob.argmax(axis=1) != CLASSES.index("BENIGN")) & (prob.max(axis=1).astype(float) >= 0.85)
        report[group][name] = metrics(frame, alerts, 0.5)
        report[group][name + "_union"] = metrics(frame, alerts | additional, 0.5)
        print(group, name, report[group][name + "_union"])
(ROOT / "comparison.json").write_text(json.dumps(report, indent=2) + "\n")
