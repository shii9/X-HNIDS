import joblib
from pathlib import Path
import numpy as np
from skl2onnx import convert_sklearn
from skl2onnx.common.data_types import FloatTensorType
import onnxruntime as ort

bundle_dir = Path("models/artifacts/Deployment_Bundle")

# 1. Load branch1 models
b1 = joblib.load(bundle_dir / "branch1_dt_if.joblib")
dt = b1["rule"]
iforest = b1["iforest"]

print(f"DecisionTree classes: {dt.classes_}, n_features: {dt.n_features_in_}")
print(f"IsolationForest n_features: {iforest.n_features_in_}")

# Convert DecisionTree to ONNX
initial_type = [('float_input', FloatTensorType([None, dt.n_features_in_]))]
onx_dt = convert_sklearn(dt, initial_types=initial_type, target_opset=17)
with open("models/artifacts/Deployment_Bundle/decision_tree.onnx", "wb") as f:
    f.write(onx_dt.SerializeToString())
print("Successfully exported decision_tree.onnx!")

# Test running with onnxruntime
sess = ort.InferenceSession("models/artifacts/Deployment_Bundle/decision_tree.onnx")
dummy = np.random.randn(2, dt.n_features_in_).astype(np.float32)
res = sess.run(None, {'float_input': dummy})
print("DecisionTree ONNX output shapes:", [r.shape if hasattr(r, 'shape') else len(r) for r in res])

# Convert IsolationForest to ONNX
onx_if = convert_sklearn(iforest, initial_types=initial_type, target_opset=17)
with open("models/artifacts/Deployment_Bundle/isolation_forest.onnx", "wb") as f:
    f.write(onx_if.SerializeToString())
print("Successfully exported isolation_forest.onnx!")
sess_if = ort.InferenceSession("models/artifacts/Deployment_Bundle/isolation_forest.onnx")
res_if = sess_if.run(None, {'float_input': dummy})
print("IsolationForest ONNX output shapes:", [r.shape if hasattr(r, 'shape') else len(r) for r in res_if])
