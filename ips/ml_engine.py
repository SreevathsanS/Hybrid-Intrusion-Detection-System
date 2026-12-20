import json
import xgboost as xgb
import numpy as np
import joblib


if __package__:
    from .feature_extractor import CLASSES, FEATURE_NAMES
else:
    from feature_extractor import CLASSES, FEATURE_NAMES


class MLEngine:
    FEATURE_NAMES = FEATURE_NAMES

    def __init__(self, model_path, encoder_path, confidence_threshold=0.80):
        self.confidence_threshold = confidence_threshold
        self.model = xgb.Booster()
        self.model.load_model(model_path)
        if self.model.feature_names != FEATURE_NAMES:
            raise ValueError("Model feature names or order differ from the IPS schema")
        self.encoder = joblib.load(encoder_path)
        config = json.loads(self.model.save_config())["learner"]
        if config["objective"]["name"] != "multi:softprob":
            raise ValueError("Expected a multiclass probability model")
        if int(config["learner_model_param"]["num_class"]) != len(CLASSES) or list(self.encoder.classes_) != CLASSES:
            raise ValueError("Expected the nine IPS classes in training order")

    def predict(self, feature_dict):
        features = self._prepare_features(feature_dict)
        probs = self.model.inplace_predict(features)[0]
        index = int(np.argmax(probs))
        confidence = float(probs[index])
        label = self.encoder.inverse_transform([index])[0]
        return label != "BENIGN" and confidence >= self.confidence_threshold, label, confidence

    def _prepare_features(self, feature_dict):
        values = np.array([[feature_dict[name] for name in self.FEATURE_NAMES]], dtype=float)
        if not np.isfinite(values).all():
            raise ValueError("Non-finite IPS feature")
        return values
