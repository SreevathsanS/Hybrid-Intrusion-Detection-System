"""Train and evaluate the completed-flow binary classifier on CICIDS2017."""
import hashlib
import json
import sys
import zipfile
from pathlib import Path

import numpy as np
import pandas as pd
from xgboost import XGBClassifier

from ips.train import build_features
from ips.feature_extractor import CLASSES, FEATURE_NAMES

ROOT = Path(__file__).parent
PORT = "Destination Port"
INPUTS = FEATURE_NAMES + [PORT]


def read_data(path):
    frames = []
    cols = set(INPUTS + ["Label", "Packet Length Std"])
    with zipfile.ZipFile(path) as archive:
        for name in sorted(archive.namelist()):
            if not name.endswith(".csv"):
                continue
            df = pd.read_csv(archive.open(name), encoding="latin1",
                             usecols=lambda c: c.strip() in cols).rename(columns=str.strip)
            features = build_features(df).astype("float32")
            features[PORT] = df[PORT].astype("float32")
            features["label"] = df.Label.str.strip().str.replace(bytes.fromhex("efbfbd").decode("latin1"), "-", regex=False)
            frames.append(features)
    return pd.concat(frames, ignore_index=True)


def metrics(sample, scores, threshold):
    flag = scores >= threshold
    labels = sample.label.to_numpy()
    attack = labels != "BENIGN"
    tp, fp = int((flag & attack).sum()), int((flag & ~attack).sum())
    tn, fn = int((~flag & ~attack).sum()), int((~flag & attack).sum())
    return dict(tp=tp, fp=fp, tn=tn, fn=fn, accuracy=(tp+tn)/len(sample),
                recall=tp/(tp+fn), fpr=fp/(tn+fp) if tn+fp else None,
                precision=tp/(tp+fp) if tp+fp else None,
                flagged_total={k: [int((flag & (labels == k)).sum()), int((labels == k).sum())]
                               for k in sorted(set(labels))})


def main(path):
    data = read_data(path)
    # Preserve Phase 2 test membership even when the port differs.
    groups = pd.util.hash_pandas_object(data[FEATURE_NAMES], index=False)
    test = groups % 4 == 0
    validation = groups % 8 == 1
    known = data.label.isin(CLASSES)
    pool = data[~test & ~validation]
    train = pd.concat([pool[pool.label.isin(CLASSES)].sample(500000, random_state=42),
                       pool[~pool.label.isin(CLASSES)]])
    val = data[validation]
    holdout = data[known & test].sample(200000, random_state=43)
    other = data[~known & test]
    assert set(train.label) == set(data.label)
    print(train.label.value_counts(), len(val))
    model = XGBClassifier(n_estimators=400, max_depth=8, learning_rate=0.08,
                          subsample=0.9, colsample_bytree=0.9, tree_method="hist",
                          objective="binary:logistic", random_state=42, n_jobs=4)
    model.fit(train[INPUTS], train.label != "BENIGN")
    scores = model.predict_proba(val[INPUTS])[:, 1].astype(float)
    sweep = {t: metrics(val, scores, t) for t in
             [0.3, 0.4, 0.5, 0.6, 0.7, 0.75, 0.8, 0.85, 0.9, 0.95, 0.98, 0.99, 0.999]}
    threshold = min(t for t, m in sweep.items() if m["fpr"] <= 0.0008)
    print("selected", threshold)
    booster = model.get_booster()
    booster.set_attr(alert_threshold=str(threshold))
    booster.save_model(ROOT / "detector.json")
    report = dict(archive_sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
                  train=train.label.value_counts().to_dict(), validation=sweep,
                  threshold=threshold)
    for name, sample in [("known", holdout), ("other", other),
                         ("short", holdout[holdout["Total Packets"] < 5]),
                         ("all_test", data[test])]:
        scores = booster.inplace_predict(sample[INPUTS]).astype(float)
        report[name] = metrics(sample, scores, threshold)
        print(name, report[name])
    (ROOT / "results.json").write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
