import os
import sys
from pathlib import Path

# Add backend to path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))

from app.services.model_bundle import validate_model_bundle
from app.services.model_runtime import get_runtime, predict_flow

manifest_path = Path("models/artifacts/Deployment_Bundle/model_bundle.manifest.json")
print("Validating bundle manifest...")
bundle = validate_model_bundle(manifest_path)
print(f"Bundle valid! Bundle ID: {bundle.manifest['bundle_id']}, status: {bundle.deployment_status}")

print("Loading runtime...")
rt = get_runtime(bundle.bundle_root, bundle.manifest)
print(f"Runtime loaded: {rt.loaded}, error: {rt.load_error}")

if rt.loaded:
    sample_flow = {
        "service": "http",
        "proto": "tcp",
        "sttl": 64,
        "dttl": 64,
        "sbytes": 1024,
        "dbytes": 4096,
        "sload": 50000.0,
        "dload": 200000.0,
        "spkts": 10,
        "dpkts": 15,
        "rate": 100.0,
        "smean": 102.4,
        "dmean": 273.0,
        "ct_srv_dst": 1,
        "ct_dst_src_ltm": 1,
        "ct_dst_sport_ltm": 1,
        "ct_srv_src": 1,
        "ct_src_dport_ltm": 1,
        "ct_dst_ltm": 1,
        "ct_state_ttl": 1,
        "ct_src_ltm": 1,
        "bytes_per_pkt": 204.8,
        "src_bytes_per_pkt": 102.4,
        "dst_bytes_per_pkt": 273.0,
        "total_bytes": 5120,
        "ttl_diff": 0,
        "bytes_ratio": 0.25,
        "total_load": 250000.0,
    }
    print("Running prediction...")
    res = predict_flow(rt, sample_flow)
    print("Prediction result:")
    print(f"  Class: {res['predicted_class']}")
    print(f"  Confidence: {res['confidence']:.4f}")
    print(f"  Novelty: {res['novelty_evidence']}")
    print("  Calibrated probabilities:")
    for k, v in res['calibrated_probabilities'].items():
        print(f"    {k}: {v:.6f}")
    print("\nSUCCESS!")
else:
    print(f"FAILED to load runtime: {rt.load_error}")
    sys.exit(1)
