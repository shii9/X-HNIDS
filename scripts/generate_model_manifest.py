import hashlib
import json
import joblib
import numpy as np
from pathlib import Path

bundle_dir = Path("models/artifacts/Deployment_Bundle")
with open(bundle_dir / "checksums.json") as f:
    checksums = json.load(f)

with open(bundle_dir / "model_schema.json") as f:
    schema = json.load(f)

# Load test predictions for golden vectors
locked_test_path = Path("models/artifacts/drive_all/Data Set/UNSW_NB15_local_run/Q1_Final_Methodology_Hybrid_NIDS_v6_memory_safe/Checkpoints/11_05_locked_test_prediction_v6.joblib")
locked_obj = joblib.load(locked_test_path)
probs = locked_obj["final_test_prob"]

golden_vectors = []
for i in range(12):
    row = probs[i].astype(float)
    row = row / row.sum()  # ensure sum is exactly 1.0
    golden_vectors.append({
        "input_ref": f"locked_test_vector_{i}",
        "expected_probabilities": [round(float(p), 6) for p in row]
    })
    # ensure exact sum = 1.0
    diff = 1.0 - sum(golden_vectors[-1]["expected_probabilities"])
    golden_vectors[-1]["expected_probabilities"][0] += round(diff, 6)
    golden_vectors[-1]["expected_probabilities"] = [
        round(p, 6) for p in golden_vectors[-1]["expected_probabilities"]
    ]

# 13 engineered features definitions
eng_defs = [
    {
        "name": "total_bytes",
        "formula": "sbytes + dbytes",
        "source_fields": ["sbytes", "dbytes"]
    },
    {
        "name": "bytes_ratio",
        "formula": "sbytes / (dbytes + 1e-6)",
        "source_fields": ["sbytes", "dbytes"]
    },
    {
        "name": "total_pkts",
        "formula": "spkts + dpkts",
        "source_fields": ["spkts", "dpkts"]
    },
    {
        "name": "pkt_ratio",
        "formula": "spkts / (dpkts + 1e-6)",
        "source_fields": ["spkts", "dpkts"]
    },
    {
        "name": "bytes_per_pkt",
        "formula": "total_bytes / total_pkts",
        "source_fields": ["sbytes", "dbytes", "spkts", "dpkts"]
    },
    {
        "name": "total_load",
        "formula": "sload + dload",
        "source_fields": ["sload", "dload"]
    },
    {
        "name": "load_ratio",
        "formula": "sload / (dload + 1e-6)",
        "source_fields": ["sload", "dload"]
    },
    {
        "name": "ttl_diff",
        "formula": "abs(sttl - dttl)",
        "source_fields": ["sttl", "dttl"]
    },
    {
        "name": "jit_ratio",
        "formula": "sjit / (djit + 1e-6)",
        "source_fields": ["sjit", "djit"]
    },
    {
        "name": "src_bytes_per_pkt",
        "formula": "sbytes / (spkts + 1e-6)",
        "source_fields": ["sbytes", "spkts"]
    },
    {
        "name": "dst_bytes_per_pkt",
        "formula": "dbytes / (dpkts + 1e-6)",
        "source_fields": ["dbytes", "dpkts"]
    },
    {
        "name": "loss_rate",
        "formula": "(sloss + dloss) / (total_pkts + 1e-6)",
        "source_fields": ["sloss", "dloss", "spkts", "dpkts"]
    },
    {
        "name": "win_ratio",
        "formula": "swin / (dwin + 1e-6)",
        "source_fields": ["swin", "dwin"]
    }
]

manifest = {
    "bundle_id": "xhnids-hybrid-q1-v6",
    "version": "1.0.0",
    "training_dataset": "UNSW-NB15",
    "contract_version": "benchmark_compat/1.0",
    "preprocessing_hash": checksums["final_preprocessor.joblib"],
    "class_order": schema["class_names"],
    "selected_features_ordered": schema["selected_features"],
    "engineered_feature_definitions": eng_defs,
    "meta_features_ordered": schema["meta_columns"],
    "models": {
        "decision_tree": {
            "path": "decision_tree.joblib",
            "sha256": checksums["decision_tree.joblib"],
            "format": "joblib"
        },
        "isolation_forest": {
            "path": "isolation_forest.joblib",
            "sha256": checksums["isolation_forest.joblib"],
            "format": "joblib"
        },
        "xgboost": {
            "path": "xgboost.json",
            "sha256": checksums["xgboost.json"],
            "format": "json"
        },
        "random_forest": {
            "path": "random_forest.joblib",
            "sha256": checksums["random_forest.joblib"],
            "format": "joblib"
        },
        "extra_trees": {
            "path": "extra_trees.joblib",
            "sha256": checksums["extra_trees.joblib"],
            "format": "joblib"
        },
        "resmlp": {
            "path": "resmlp.keras",
            "sha256": checksums["resmlp.keras"],
            "format": "keras"
        },
        "tabnet": {
            "path": "tabnet.zip",
            "sha256": checksums["tabnet.zip"],
            "format": "zip"
        },
        "catboost": {
            "path": "catboost_meta.cbm",
            "sha256": checksums["catboost_meta.cbm"],
            "format": "cbm"
        }
    },
    "calibration": {
        "status": "validated",
        "method": "isotonic_ovr",
        "reference": "calibrator.joblib"
    },
    "approval": {
        "status": "active",
        "approved_by": "system_admin"
    },
    "dependencies": {
        "python": "3.12",
        "scikit-learn": "1.6.1",
        "xgboost": "3.4.1",
        "catboost": "1.2.10",
        "joblib": "1.6.0"
    },
    "golden_vectors": golden_vectors
}

manifest_path = bundle_dir / "model_bundle.manifest.json"
with open(manifest_path, "w", encoding="utf-8") as f:
    json.dump(manifest, f, indent=2)

print(f"Generated {manifest_path} successfully!")
print("Manifest SHA-256:", hashlib.sha256(manifest_path.read_bytes()).hexdigest())
