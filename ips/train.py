"""Train the nine-class IPS classifier from CICIDS CSV files."""
import argparse
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.preprocessing import LabelEncoder
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix
from xgboost import XGBClassifier

if __package__:
    from .feature_extractor import CLASSES, FEATURE_NAMES
else:
    from feature_extractor import CLASSES, FEATURE_NAMES

RANDOM_STATE = 42


def build_features(df):
    duration = df["Flow Duration"].clip(lower=1)
    seconds = duration / 1_000_000
    packets = df["Total Fwd Packets"] + df["Total Backward Packets"]
    size = df["Total Length of Fwd Packets"] + df["Total Length of Bwd Packets"]
    features = df.assign(**{
        "Flow Duration": duration,
        "Total Packets": packets,
        "Total Bytes": size,
        "Packet_Size_Var": df["Packet Length Std"] ** 2,
        "Packets_per_sec": packets / seconds,
        "Bytes_per_sec": size / seconds,
    })[FEATURE_NAMES]
    if not np.isfinite(features.to_numpy(dtype=float)).all():
        raise ValueError("Non-finite training features")
    return features


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("data", type=Path, help="Directory containing CICIDS CSV files")
    parser.add_argument("--output", type=Path, default=Path("trained"))
    parser.add_argument("--device", choices=["cpu", "cuda"], default="cpu")
    args = parser.parse_args()
    files = sorted(args.data.glob("*.csv"))
    if not files:
        parser.error("No CSV files found")
    frames = []
    for path in files:
        df = pd.read_csv(path, encoding="latin1").rename(columns=str.strip)
        df["Label"] = df["Label"].str.strip()
        selected = df.loc[df["Label"].isin(CLASSES)]
        frames.append(build_features(selected).assign(Label=selected["Label"]))
    X = pd.concat(frames, ignore_index=True)
    y = X.pop("Label")
    if set(y) != set(CLASSES):
        parser.error(f"Missing training classes: {sorted(set(CLASSES) - set(y))}")

    # Encode labels
    encoder = LabelEncoder()
    y_enc = encoder.fit_transform(y)

    # Train/test split
    X_train, X_test, y_train, y_test = train_test_split(
        X, y_enc, test_size=0.25, random_state=RANDOM_STATE, stratify=y_enc
    )

    # -------------- MODEL --------------
    print("Training on", args.device)
    model = XGBClassifier(
        objective="multi:softprob",
        num_class=len(encoder.classes_),
        n_estimators=500,
        max_depth=8,
        learning_rate=0.05,
        subsample=0.85,
        colsample_bytree=0.85,
        tree_method="hist",
        device=args.device,
        eval_metric="mlogloss",
        random_state=RANDOM_STATE,
    )

    model.fit(X_train, y_train, eval_set=[(X_test, y_test)], verbose=1)

    # -------------- EVAL --------------
    y_pred = model.predict(X_test)
    print("\n=== Classification Report ===")
    print(classification_report(y_test, y_pred, target_names=encoder.classes_))
    print("\n=== Confusion Matrix ===")
    print(confusion_matrix(y_test, y_pred))

    args.output.mkdir(parents=True, exist_ok=True)
    model.save_model(args.output / "ips_multiclass_enhanced_model.json")
    joblib.dump(encoder, args.output / "ips_label_enhanced_encoder.pkl")


if __name__ == "__main__":
    main()
