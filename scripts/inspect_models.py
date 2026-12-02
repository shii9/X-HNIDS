import joblib
import json
import os
from pathlib import Path
import numpy as np

bundle_dir = Path("models/artifacts/Deployment_Bundle")

print("Checking Deployment_Bundle files:")
for f in bundle_dir.iterdir():
    print(f"  {f.name} ({f.stat().st_size:,} bytes)")

# 1. model_schema.json
with open(bundle_dir / "model_schema.json", "r") as f:
    schema = json.load(f)
print("\n--- Model Schema ---")
print("Selected features count:", len(schema["selected_features"]))
print("Processed features count:", len(schema["processed_feature_names"]))
print("Classes:", schema["class_names"])
print("Calibrator:", schema.get("calibrator"))
print("Branch 1 alpha:", schema.get("branch1_alpha"))
print("Branch 2 weights:", schema.get("branch2_weights"))
print("Branch 3 weights:", schema.get("branch3_weights"))
print("Meta columns count:", len(schema["meta_columns"]))

# 2. Inspect branch1_dt_if.joblib
print("\n--- Inspecting branch1_dt_if.joblib ---")
try:
    b1 = joblib.load(bundle_dir / "branch1_dt_if.joblib")
    print("b1 type:", type(b1))
    if isinstance(b1, dict):
        for k, v in b1.items():
            print(f"  {k}: {type(v)}")
    else:
        print("  attributes:", dir(b1)[:10])
except Exception as e:
    print("Error loading b1:", e)

# 3. Inspect final_preprocessor.joblib
print("\n--- Inspecting final_preprocessor.joblib ---")
try:
    prep = joblib.load(bundle_dir / "final_preprocessor.joblib")
    print("prep type:", type(prep))
    if isinstance(prep, dict):
        for k, v in prep.items():
            print(f"  {k}: {type(v)}")
    else:
        print("  attributes:", [a for a in dir(prep) if not a.startswith('_')][:15])
except Exception as e:
    print("Error loading prep:", e)

# 4. Inspect calibrator.joblib
print("\n--- Inspecting calibrator.joblib ---")
try:
    calib = joblib.load(bundle_dir / "calibrator.joblib")
    print("calib type:", type(calib))
    if isinstance(calib, dict):
        for k, v in calib.items():
            print(f"  {k}: {type(v)}")
    else:
        print("  attributes:", [a for a in dir(calib) if not a.startswith('_')][:15])
except Exception as e:
    print("Error loading calib:", e)

# 5. Inspect CatBoost
print("\n--- Inspecting CatBoost meta ---")
try:
    from catboost import CatBoostClassifier
    cb = CatBoostClassifier()
    cb.load_model(str(bundle_dir / "catboost_meta.cbm"))
    print("CatBoost loaded successfully!")
    print("  classes count / type:", len(cb.classes_) if hasattr(cb, 'classes_') else 'N/A')
    print("  tree count:", cb.tree_count_)
except Exception as e:
    print("Error loading CatBoost:", e)

# 6. Inspect XGBoost
print("\n--- Inspecting XGBoost ---")
try:
    import xgboost as xgb
    xgb_clf = xgb.Booster()
    xgb_clf.load_model(str(bundle_dir / "xgboost.json"))
    print("XGBoost loaded successfully!")
except Exception as e:
    print("Error loading XGBoost:", e)

# 7. Inspect RandomForest & ExtraTrees
print("\n--- Inspecting RF & ExtraTrees ---")
try:
    rf = joblib.load(bundle_dir / "random_forest.joblib")
    print("RandomForest loaded! n_estimators:", getattr(rf, 'n_estimators', None))
except Exception as e:
    print("Error loading RF:", e)

try:
    surrogate = joblib.load(bundle_dir / "surrogate_tree.joblib")
    print("SurrogateTree loaded! type:", type(surrogate))
except Exception as e:
    print("Error loading surrogate:", e)
