import joblib
from pathlib import Path
import numpy as np

path = Path("models/artifacts/drive_all/Data Set/UNSW_NB15_local_run/Q1_Final_Methodology_Hybrid_NIDS_v6_memory_safe/Checkpoints/11_05_locked_test_prediction_v6.joblib")
obj = joblib.load(path)

print("Keys:", list(obj.keys()))
probs = obj["final_test_prob"]
preds = obj["final_test_pred"]
print("probs shape:", probs.shape)
print("preds shape:", preds.shape)
print("First 5 probs:")
for i in range(5):
    print(f"  {i}: sum={probs[i].sum():.6f}, pred={preds[i]}, probs={probs[i].round(4)}")
