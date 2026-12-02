import json
from pathlib import Path

bundle_dir = Path("models/artifacts/Deployment_Bundle")
with open(bundle_dir / "model_schema.json") as f:
    schema = json.load(f)

selected_features = schema["selected_features"]

# Construct feature specifications for the 25 selected features
features = []
required_inputs_set = set()

for feat in selected_features:
    if feat in ("service", "proto"):
        feat_type = "string"
        unit = None
        deps = [feat]
        formula = f"lowercase(trim({feat}))"
        required_inputs_set.add((feat, "string", None))
    elif feat in ("sbytes", "dbytes", "total_bytes"):
        feat_type = "number"
        unit = "bytes"
        deps = [feat] if feat != "total_bytes" else ["sbytes", "dbytes"]
        formula = feat if feat != "total_bytes" else "sbytes + dbytes"
        if feat != "total_bytes":
            required_inputs_set.add((feat, "integer", "bytes"))
        else:
            required_inputs_set.add(("sbytes", "integer", "bytes"))
            required_inputs_set.add(("dbytes", "integer", "bytes"))
    elif "pkt" in feat:
        feat_type = "number"
        unit = "bytes/packet" if "bytes" in feat else "packets"
        deps = [feat]
        formula = feat
        required_inputs_set.add((feat, "number", unit))
    elif "load" in feat:
        feat_type = "number"
        unit = "bits/second"
        deps = [feat] if feat != "total_load" else ["sload", "dload"]
        formula = feat if feat != "total_load" else "sload + dload"
        if feat != "total_load":
            required_inputs_set.add((feat, "number", "bits/second"))
        else:
            required_inputs_set.add(("sload", "number", "bits/second"))
            required_inputs_set.add(("dload", "number", "bits/second"))
    elif "ttl" in feat:
        feat_type = "number"
        unit = None
        deps = [feat] if feat != "ttl_diff" else ["sttl", "dttl"]
        formula = feat if feat != "ttl_diff" else "abs(sttl - dttl)"
        if feat != "ttl_diff":
            required_inputs_set.add((feat, "number", None))
        else:
            required_inputs_set.add(("sttl", "number", None))
            required_inputs_set.add(("dttl", "number", None))
    elif feat == "bytes_ratio":
        feat_type = "number"
        unit = "ratio"
        deps = ["sbytes", "dbytes"]
        formula = "sbytes / (dbytes + 1e-6)"
        required_inputs_set.add(("sbytes", "integer", "bytes"))
        required_inputs_set.add(("dbytes", "integer", "bytes"))
    else:
        feat_type = "number"
        unit = None
        deps = [feat]
        formula = feat
        required_inputs_set.add((feat, "number", None))

    features.append({
        "name": feat,
        "type": feat_type,
        "unit": unit,
        "dependencies": deps,
        "formula": formula
    })

required_inputs = [
    {
        "name": name,
        "type": inp_type,
        "nullable": False,
        "minimum": 0 if inp_type != "string" else None,
        "unit": unit
    }
    for name, inp_type, unit in sorted(required_inputs_set)
]
# Clean up minimum if None
for inp in required_inputs:
    if inp["minimum"] is None:
        del inp["minimum"]

contract = {
    "contract_id": "benchmark_compat",
    "version": "1.0.0",
    "mode": "benchmark_compat",
    "status": "ready",
    "model_compatible": True,
    "source_schema_version": "1.0",
    "description": "Authoritative UNSW-NB15 benchmark pipeline feature contract matching Q1-NIDS-final-methodology-v6.",
    "required_inputs": required_inputs,
    "features": features,
    "blockers": []
}

contract_path = Path("contracts/features/benchmark_compat.v1.json")
with open(contract_path, "w", encoding="utf-8") as f:
    json.dump(contract, f, indent=2)

print(f"Updated {contract_path} successfully!")
