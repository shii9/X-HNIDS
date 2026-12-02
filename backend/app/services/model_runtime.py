"""Frozen inference runtime for the X-HNIDS hybrid detection pipeline.

This module loads and executes the trained models from the validated model bundle.
It NEVER fits, trains, or recalibrates anything in the request path.
All preprocessing parameters, branch weights, and calibration are frozen from
the offline training pipeline.

Architecture:
  Branch 1 (Classical):  DecisionTree (binary) + IsolationForest (anomaly)
  Branch 2 (Ensemble):   XGBoost + RandomForest + ExtraTrees (multiclass)
  Branch 3 (Neural):     ResMLP + TabNet (multiclass)
  Fusion:                CatBoost meta-learner on 102 meta-features
  Calibration:           OVR Isotonic calibration (10 classes)
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import sys
import threading
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import numpy as np

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Custom sklearn-compatible classes needed for deserialization
# ---------------------------------------------------------------------------

class QuantileClipper:
    """Clip features to quantile bounds fitted offline.

    This class mirrors the custom transformer used during training.
    It only applies the frozen lower_bounds_ and upper_bounds_ arrays.
    """
    def __init__(self, **kwargs: Any):
        for k, v in kwargs.items():
            setattr(self, k, v)

    def fit(self, X: Any, y: Any = None) -> "QuantileClipper":
        raise RuntimeError("QuantileClipper.fit() must not be called in production.")

    def transform(self, X: np.ndarray) -> np.ndarray:
        return np.clip(X, self.lower_bounds_, self.upper_bounds_)

    def get_params(self, deep: bool = True) -> dict:
        return {}

    def set_params(self, **params: Any) -> "QuantileClipper":
        return self

    def get_feature_names_out(self, input_features: Any = None) -> Any:
        if input_features is not None:
            return np.asarray(input_features)
        return None


class OVRIsotonicCalibrator:
    """One-vs-Rest isotonic calibration with frozen IsotonicRegression models.

    Each model in models_ maps raw probabilities for one class to calibrated
    probabilities. The calibrator was fitted offline and is frozen.
    """
    def __init__(self, **kwargs: Any):
        for k, v in kwargs.items():
            setattr(self, k, v)

    def fit(self, *args: Any, **kwargs: Any) -> None:
        raise RuntimeError("OVRIsotonicCalibrator.fit() must not be called in production.")

    def predict_proba(self, raw_probs: np.ndarray) -> np.ndarray:
        """Calibrate raw probabilities using frozen isotonic models."""
        n_samples = raw_probs.shape[0]
        n_classes = len(self.models_)
        calibrated = np.zeros((n_samples, n_classes), dtype=np.float64)
        for i, model in enumerate(self.models_):
            calibrated[:, i] = model.predict(np.clip(raw_probs[:, i], 0.0, 1.0))
        # Normalize rows to sum to 1
        row_sums = calibrated.sum(axis=1, keepdims=True)
        row_sums = np.where(row_sums > 0, row_sums, 1.0)
        return calibrated / row_sums


def _inject_custom_classes() -> None:
    """Inject custom classes into __main__ so joblib can deserialize them."""
    main = sys.modules.get("__main__")
    if main is not None:
        if not hasattr(main, "QuantileClipper"):
            main.QuantileClipper = QuantileClipper
        if not hasattr(main, "OVRIsotonicCalibrator"):
            main.OVRIsotonicCalibrator = OVRIsotonicCalibrator


# ---------------------------------------------------------------------------
# Frozen runtime state
# ---------------------------------------------------------------------------

@dataclass(frozen=False)
class FrozenRuntime:
    """Holds all loaded model artifacts and preprocessing state."""
    preprocessor: Any = None          # sklearn ColumnTransformer
    decision_tree: Any = None         # DecisionTreeClassifier (binary)
    isolation_forest: Any = None      # IsolationForest
    xgboost_model: Any = None         # xgb.Booster
    random_forest: Any = None         # RandomForestClassifier
    extra_trees: Any = None           # ExtraTreesClassifier
    resmlp_model: Any = None          # Keras Functional model
    tabnet_model: Any = None          # TabNet model
    catboost_model: Any = None        # CatBoostClassifier
    calibrator: Any = None            # OVRIsotonicCalibrator

    # Frozen parameters from model_schema.json
    branch1_alpha: float = 0.755
    branch2_weights: list[float] = field(default_factory=lambda: [0.361, 0.323, 0.316])
    branch3_weights: list[float] = field(default_factory=lambda: [0.5, 0.5])
    class_names: list[str] = field(default_factory=list)
    selected_features: list[str] = field(default_factory=list)
    meta_columns: list[str] = field(default_factory=list)

    loaded: bool = False
    load_error: str | None = None


_runtime_lock = threading.Lock()
_runtime: FrozenRuntime | None = None


def _load_runtime(bundle_root: Path, manifest: dict[str, Any]) -> FrozenRuntime:
    """Load all model artifacts from a validated bundle. Thread-safe, called once."""
    import joblib

    _inject_custom_classes()

    rt = FrozenRuntime()

    # Load model_schema.json for frozen hyperparameters
    schema_path = bundle_root / "model_schema.json"
    if schema_path.is_file():
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        rt.branch1_alpha = float(schema.get("branch1_alpha", 0.755))
        rt.branch2_weights = [float(w) for w in schema.get("branch2_weights", [0.361, 0.323, 0.316])]
        rt.branch3_weights = [float(w) for w in schema.get("branch3_weights", [0.5, 0.5])]
        rt.class_names = schema.get("class_names", [])
        rt.selected_features = schema.get("selected_features", [])
        rt.meta_columns = schema.get("meta_columns", [])

    models = manifest["models"]

    # Load preprocessor (not part of the 8 branch models but needed for inference)
    prep_path = bundle_root / "final_preprocessor.joblib"
    if prep_path.is_file():
        rt.preprocessor = joblib.load(prep_path)
        logger.info("Loaded preprocessor: %s", type(rt.preprocessor).__name__)

    # Branch 1: Classical
    dt_path = bundle_root / models["decision_tree"]["path"]
    rt.decision_tree = joblib.load(dt_path)
    logger.info("Loaded decision_tree: %s", type(rt.decision_tree).__name__)

    if_path = bundle_root / models["isolation_forest"]["path"]
    rt.isolation_forest = joblib.load(if_path)
    logger.info("Loaded isolation_forest: %s", type(rt.isolation_forest).__name__)

    # Branch 2: Ensemble
    import xgboost as xgb
    xgb_path = bundle_root / models["xgboost"]["path"]
    rt.xgboost_model = xgb.Booster()
    rt.xgboost_model.load_model(str(xgb_path))
    logger.info("Loaded xgboost model from %s", xgb_path.name)

    rf_path = bundle_root / models["random_forest"]["path"]
    rt.random_forest = joblib.load(rf_path)
    logger.info("Loaded random_forest: n_estimators=%d", rt.random_forest.n_estimators)

    et_path = bundle_root / models["extra_trees"]["path"]
    rt.extra_trees = joblib.load(et_path)
    logger.info("Loaded extra_trees: n_estimators=%d", rt.extra_trees.n_estimators)

    # Branch 3: Neural
    # ResMLP (Keras with PyTorch backend)
    os.environ.setdefault("KERAS_BACKEND", "torch")
    os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "2")
    import keras
    resmlp_path = bundle_root / models["resmlp"]["path"]
    rt.resmlp_model = keras.saving.load_model(str(resmlp_path))
    logger.info("Loaded resmlp model: %s", resmlp_path.name)

    # TabNet (PyTorch)
    tabnet_path = bundle_root / models["tabnet"]["path"]
    rt.tabnet_model = _load_tabnet(tabnet_path)
    logger.info("Loaded tabnet model from %s", tabnet_path.name)

    # Fusion: CatBoost
    from catboost import CatBoostClassifier
    cb_path = bundle_root / models["catboost"]["path"]
    rt.catboost_model = CatBoostClassifier()
    rt.catboost_model.load_model(str(cb_path))
    logger.info("Loaded catboost meta-model: %d trees", rt.catboost_model.tree_count_)

    # Calibrator
    cal_path = bundle_root / "calibrator.joblib"
    if cal_path.is_file():
        rt.calibrator = joblib.load(cal_path)
        logger.info("Loaded calibrator: %s with %d class models",
                     type(rt.calibrator).__name__, len(rt.calibrator.models_))

    rt.loaded = True
    return rt


def _load_tabnet(zip_path: Path) -> Any:
    """Load TabNet from a zip archive using pytorch_tabnet."""
    from pytorch_tabnet.tab_model import TabNetClassifier
    clf = TabNetClassifier()
    clf.load_model(str(zip_path))
    return clf


# ---------------------------------------------------------------------------
# Public inference API
# ---------------------------------------------------------------------------

def get_runtime(bundle_root: Path, manifest: dict[str, Any]) -> FrozenRuntime:
    """Get or initialize the frozen runtime. Thread-safe singleton."""
    global _runtime
    if _runtime is not None and _runtime.loaded:
        return _runtime
    with _runtime_lock:
        if _runtime is not None and _runtime.loaded:
            return _runtime
        try:
            _runtime = _load_runtime(bundle_root, manifest)
        except Exception as exc:
            logger.error("Failed to load model runtime: %s", exc, exc_info=True)
            rt = FrozenRuntime()
            rt.load_error = str(exc)
            _runtime = rt
        return _runtime


def _entropy(probs: np.ndarray) -> float:
    """Compute entropy of a probability distribution."""
    probs = probs[probs > 0]
    return float(-np.sum(probs * np.log(probs + 1e-15)))


def _build_meta_features(
    branch1_outputs: dict[str, float],
    xgb_probs: np.ndarray,
    rf_probs: np.ndarray,
    et_probs: np.ndarray,
    resmlp_probs: np.ndarray,
    tabnet_probs: np.ndarray,
    class_names: list[str],
    branch2_weights: list[float],
    branch3_weights: list[float],
) -> np.ndarray:
    """Construct the 102 meta-features for CatBoost fusion.

    Exactly matches the meta_columns ordering from model_schema.json.
    """
    meta = []

    # Branch 1 (4 features)
    meta.append(branch1_outputs["l1_rule_attack_prob"])
    meta.append(branch1_outputs["l1_anomaly_attack_prob"])
    meta.append(branch1_outputs["l1_branch_attack_prob"])
    meta.append(branch1_outputs["l1_rule_anomaly_gap"])

    # Per-component probabilities + summary stats
    for prefix, probs in [
        ("xgb", xgb_probs), ("rf", rf_probs), ("et", et_probs),
        ("resmlp", resmlp_probs), ("tabnet", tabnet_probs),
    ]:
        for prob in probs:
            meta.append(float(prob))
        meta.append(float(np.max(probs)))        # max_prob
        sorted_p = np.sort(probs)[::-1]
        meta.append(float(sorted_p[0] - sorted_p[1]) if len(sorted_p) > 1 else float(sorted_p[0]))  # margin
        meta.append(_entropy(probs))               # entropy

    # Branch 2 weighted ensemble (13 features)
    w_xgb, w_rf, w_et = branch2_weights
    l2_probs = w_xgb * xgb_probs + w_rf * rf_probs + w_et * et_probs
    for p in l2_probs:
        meta.append(float(p))
    meta.append(float(np.max(l2_probs)))
    l2_sorted = np.sort(l2_probs)[::-1]
    meta.append(float(l2_sorted[0] - l2_sorted[1]) if len(l2_sorted) > 1 else float(l2_sorted[0]))
    meta.append(_entropy(l2_probs))

    # Branch 3 weighted ensemble (13 features)
    w_resmlp, w_tabnet = branch3_weights
    l3_probs = w_resmlp * resmlp_probs + w_tabnet * tabnet_probs
    for p in l3_probs:
        meta.append(float(p))
    meta.append(float(np.max(l3_probs)))
    l3_sorted = np.sort(l3_probs)[::-1]
    meta.append(float(l3_sorted[0] - l3_sorted[1]) if len(l3_sorted) > 1 else float(l3_sorted[0]))
    meta.append(_entropy(l3_probs))

    # Cross-branch agreement features (7 features)
    l2_pred = int(np.argmax(l2_probs))
    l3_pred = int(np.argmax(l3_probs))
    meta.append(1.0 if l2_pred == l3_pred else 0.0)  # l2_l3_agree

    l1_attack = branch1_outputs["l1_branch_attack_prob"]
    l2_attack = 1.0 - float(l2_probs[class_names.index("Normal")]) if "Normal" in class_names else 0.0
    l3_attack = 1.0 - float(l3_probs[class_names.index("Normal")]) if "Normal" in class_names else 0.0
    meta.append(abs(l1_attack - l2_attack))  # l1_vs_l2_attack_gap
    meta.append(abs(l1_attack - l3_attack))  # l1_vs_l3_attack_gap

    xgb_pred = int(np.argmax(xgb_probs))
    rf_pred = int(np.argmax(rf_probs))
    et_pred = int(np.argmax(et_probs))
    meta.append(1.0 if xgb_pred == rf_pred == et_pred else 0.0)  # xgb_rf_et_all_agree

    resmlp_pred = int(np.argmax(resmlp_probs))
    tabnet_pred = int(np.argmax(tabnet_probs))
    meta.append(1.0 if resmlp_pred == tabnet_pred else 0.0)  # resmlp_tabnet_agree

    # resmlp_tabnet_prob_l1_gap
    l3_max = float(np.max(l3_probs))
    meta.append(abs(l3_max - l1_attack))

    # max_component_vote_count
    all_preds = [xgb_pred, rf_pred, et_pred, resmlp_pred, tabnet_pred]
    from collections import Counter
    counts = Counter(all_preds)
    meta.append(float(counts.most_common(1)[0][1]))

    return np.array(meta, dtype=np.float64)


def predict_flow(
    rt: FrozenRuntime,
    features: dict[str, Any],
) -> dict[str, Any]:
    """Run the full hybrid detection pipeline on a single preprocessed flow.

    Args:
        rt: Loaded FrozenRuntime
        features: Dict of the 25 selected features (matching selected_features_ordered)

    Returns:
        Dict with calibrated probabilities, branch evidence, and meta-features.
    """
    import pandas as pd
    import xgboost as xgb

    # 1. Build input DataFrame in the exact feature order
    feature_values = {}
    for feat_name in rt.selected_features:
        if feat_name in features:
            feature_values[feat_name] = features[feat_name]
        else:
            feature_values[feat_name] = 0  # Missing features get 0

    input_df = pd.DataFrame([feature_values], columns=rt.selected_features)

    # 2. Preprocess using frozen ColumnTransformer
    if rt.preprocessor is not None:
        processed = rt.preprocessor.transform(input_df)
        if hasattr(processed, "toarray"):
            processed = processed.toarray()
    else:
        processed = input_df.values

    processed = np.array(processed, dtype=np.float64)

    # 3. Branch 1: Classical (binary attack detection + anomaly)
    dt_pred = rt.decision_tree.predict_proba(processed)
    # Binary classifier: P(attack) is class 1
    if dt_pred.shape[1] == 2:
        rule_attack_prob = float(dt_pred[0, 1])
    else:
        rule_attack_prob = float(1.0 - dt_pred[0, 0])

    # IsolationForest: anomaly score (higher = more anomalous)
    if_scores = rt.isolation_forest.decision_function(processed)
    # Convert to [0, 1] probability: more negative = more anomalous
    anomaly_attack_prob = float(1.0 / (1.0 + np.exp(if_scores[0])))  # sigmoid

    alpha = rt.branch1_alpha
    branch1_attack_prob = alpha * rule_attack_prob + (1 - alpha) * anomaly_attack_prob
    rule_anomaly_gap = abs(rule_attack_prob - anomaly_attack_prob)

    branch1_outputs = {
        "l1_rule_attack_prob": rule_attack_prob,
        "l1_anomaly_attack_prob": anomaly_attack_prob,
        "l1_branch_attack_prob": branch1_attack_prob,
        "l1_rule_anomaly_gap": rule_anomaly_gap,
    }

    # 4. Branch 2: Ensemble (multiclass)
    # XGBoost
    dmatrix = xgb.DMatrix(processed)
    xgb_probs = rt.xgboost_model.predict(dmatrix)[0]  # (10,)

    # RandomForest
    rf_probs = rt.random_forest.predict_proba(processed)[0]  # (10,)

    # ExtraTrees
    et_probs = rt.extra_trees.predict_proba(processed)[0]  # (10,)

    # 5. Branch 3: Neural (multiclass)
    # ResMLP
    resmlp_probs = rt.resmlp_model.predict(processed, verbose=0)[0]  # (10,)
    resmlp_probs = np.clip(resmlp_probs, 0, 1)
    resmlp_sum = resmlp_probs.sum()
    if resmlp_sum > 0:
        resmlp_probs = resmlp_probs / resmlp_sum

    # TabNet
    tabnet_probs = rt.tabnet_model.predict_proba(processed)[0]  # (10,)
    tabnet_probs = np.clip(tabnet_probs, 0, 1)
    tabnet_sum = tabnet_probs.sum()
    if tabnet_sum > 0:
        tabnet_probs = tabnet_probs / tabnet_sum

    # 6. Build 102 meta-features
    meta = _build_meta_features(
        branch1_outputs,
        xgb_probs, rf_probs, et_probs,
        resmlp_probs, tabnet_probs,
        rt.class_names,
        rt.branch2_weights,
        rt.branch3_weights,
    )

    # 7. CatBoost fusion on meta-features
    from catboost import Pool
    meta_pool = Pool(data=meta.reshape(1, -1))
    raw_probs = rt.catboost_model.predict(meta_pool, prediction_type="Probability")[0]  # (10,)

    # 8. OVR Isotonic calibration
    if rt.calibrator is not None:
        calibrated = rt.calibrator.predict_proba(raw_probs.reshape(1, -1))[0]
    else:
        calibrated = raw_probs

    # Ensure probabilities sum to 1
    cal_sum = calibrated.sum()
    if cal_sum > 0:
        calibrated = calibrated / cal_sum

    predicted_idx = int(np.argmax(calibrated))
    predicted_class = rt.class_names[predicted_idx] if predicted_idx < len(rt.class_names) else f"class_{predicted_idx}"
    confidence = float(calibrated[predicted_idx])

    return {
        "predicted_class": predicted_class,
        "confidence": confidence,
        "calibrated_probabilities": {
            name: float(calibrated[i])
            for i, name in enumerate(rt.class_names)
        },
        "raw_fusion_probabilities": {
            name: float(raw_probs[i])
            for i, name in enumerate(rt.class_names)
        },
        "branch_evidence": {
            "branch1_classical": branch1_outputs,
            "branch2_ensemble": {
                "xgboost": {name: float(xgb_probs[i]) for i, name in enumerate(rt.class_names)},
                "random_forest": {name: float(rf_probs[i]) for i, name in enumerate(rt.class_names)},
                "extra_trees": {name: float(et_probs[i]) for i, name in enumerate(rt.class_names)},
                "weighted": {
                    name: float(rt.branch2_weights[0] * xgb_probs[i] +
                                rt.branch2_weights[1] * rf_probs[i] +
                                rt.branch2_weights[2] * et_probs[i])
                    for i, name in enumerate(rt.class_names)
                },
            },
            "branch3_neural": {
                "resmlp": {name: float(resmlp_probs[i]) for i, name in enumerate(rt.class_names)},
                "tabnet": {name: float(tabnet_probs[i]) for i, name in enumerate(rt.class_names)},
                "weighted": {
                    name: float(rt.branch3_weights[0] * resmlp_probs[i] +
                                rt.branch3_weights[1] * tabnet_probs[i])
                    for i, name in enumerate(rt.class_names)
                },
            },
        },
        "meta_feature_count": len(meta),
        "novelty_evidence": {
            "isolation_forest_score": float(if_scores[0]),
            "anomaly_attack_prob": anomaly_attack_prob,
        },
    }


def reset_runtime() -> None:
    """Reset the cached runtime (for testing or bundle rotation)."""
    global _runtime
    with _runtime_lock:
        _runtime = None
