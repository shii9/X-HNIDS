import hashlib
import json
import joblib
from pathlib import Path

bundle_dir = Path("models/artifacts/Deployment_Bundle")

# 1. Extract rule and iforest from branch1_dt_if.joblib
b1 = joblib.load(bundle_dir / "branch1_dt_if.joblib")
joblib.dump(b1["rule"], bundle_dir / "decision_tree.joblib")
joblib.dump(b1["iforest"], bundle_dir / "isolation_forest.joblib")
print("Saved decision_tree.joblib and isolation_forest.joblib")

def sha256_file(path):
    d = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024*1024), b""):
            d.update(chunk)
    return d.hexdigest()

files = [
    "decision_tree.joblib",
    "isolation_forest.joblib",
    "xgboost.json",
    "random_forest.joblib",
    "extra_trees.joblib",
    "resmlp.keras",
    "tabnet.zip",
    "catboost_meta.cbm",
    "calibrator.joblib",
    "final_preprocessor.joblib",
    "surrogate_tree.joblib",
    "model_schema.json"
]

checksums = {}
for name in files:
    h = sha256_file(bundle_dir / name)
    checksums[name] = h
    print(f"  {name}: {h}")

with open(bundle_dir / "checksums.json", "w") as f:
    json.dump(checksums, f, indent=2)
