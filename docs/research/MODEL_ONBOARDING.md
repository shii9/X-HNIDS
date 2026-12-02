# Research — Trained Model Onboarding Specification

## Required artifacts
1. Model files for each branch: DT and IsolationForest; XGBoost, RandomForest and ExtraTrees; ResMLP and TabNet; and CatBoost meta-model.
2. Branch-level mixing logic and weights/thresholds; exactly trained ordered meta-feature layout.
3. Fitted imputer, numeric scaler/clipping, categorical encoder with unknown handling and selected-feature order.
4. All 13 engineered feature source definitions, label order (Normal plus nine UNSW families), calibrated probability transformation and any post-processing thresholds.
5. Training notebook/source, package versions (Python, sklearn, xgboost, torch, catboost, TabNet), random seeds and golden sample predictions.
6. Explicit provenance, file SHA256 sums, permitted loader formats and trusted author verification.

## Safe upload and loading
Prefer portable, verifiable formats where possible. Treat `.pkl`/`.joblib` as potentially executable and do not unpickle unknown sources. Isolate inspection from the main machine, hash and scan artifacts, and pin dependency versions. Never allow arbitrary user files to be loaded on public API endpoints. Trained model bundle must be signed/approved for deployment.

## Required manifest
Fill `models/registry/model_bundle.template.json` using actual artifacts. Required: `bundle_id`, `version`, `training_dataset`, `preprocessing_hash`, `feature_contract_version`, `selected_features_ordered`, `engineered_feature_definitions`, `class_order`, `models`, `meta_features_ordered`, `calibration`, `approval`, `dependencies`, `golden_vectors`. This starter intentionally has no valid bundle or generated predictions.

## Verification and golden samples
- Evaluate N golden inputs in the original training notebook; record scores for each component and final CatBoost calibrated output.
- Run same immutable records through new serving adapter and assert shape/class-order/probability matching.
- Assert sum of class probabilities ≈ 1; reject NaN/Inf, wrong shape or changed class labels.
- Test branch binary auxiliary output cannot be used as a multiclass class map.
- Reject invalid/missing inputs by contract, never map them to 'Normal'.
- Benchmark model runtime on candidate host CPU/GPU, full-flow vs partial-flow separately.

## Deployment states
`missing` → `uploaded_untrusted` → `hash_verified` → `golden_validated` → `approved` → `shadow` → `active` → `retired`. Only human-authorized `active` bundle serves production; no automatic promotion.
