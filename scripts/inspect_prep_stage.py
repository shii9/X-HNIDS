import sys
import joblib
from pathlib import Path

class QuantileClipper:
    def __init__(self, *args, **kwargs): pass
    def __setstate__(self, state): self.__dict__.update(state)

sys.modules['__main__'].QuantileClipper = QuantileClipper

path = Path("models/artifacts/drive_all/Data Set/UNSW_NB15_local_run/Q1_Final_Methodology_Hybrid_NIDS_v6_memory_safe/Checkpoints/11_01_final_preprocessor_v6.joblib")
obj = joblib.load(path)
print("Keys:", list(obj.keys()))
if "X_test_final" in obj:
    xt = obj["X_test_final"]
    print("X_test_final type:", type(xt), "shape:", getattr(xt, 'shape', None))
    print("X_test_final columns:", getattr(xt, 'columns', None))
