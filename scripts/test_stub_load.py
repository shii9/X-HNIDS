import sys
import types
import joblib
from pathlib import Path

bundle_dir = Path("models/artifacts/Deployment_Bundle")

# Create stub classes in __main__
class QuantileClipper:
    def __init__(self, *args, **kwargs):
        pass
    def __setstate__(self, state):
        self.__dict__.update(state)

class OVRIsotonicCalibrator:
    def __init__(self, *args, **kwargs):
        pass
    def __setstate__(self, state):
        self.__dict__.update(state)

# Inject into __main__
sys.modules['__main__'].QuantileClipper = QuantileClipper
sys.modules['__main__'].OVRIsotonicCalibrator = OVRIsotonicCalibrator

print("--- Testing final_preprocessor with stub ---")
try:
    prep = joblib.load(bundle_dir / "final_preprocessor.joblib")
    print("Preproc loaded! Keys / vars:")
    if isinstance(prep, dict):
        for k, v in prep.items():
            print(f"  {k}: {type(v)}")
    else:
        print("  Attributes:", vars(prep))
except Exception as e:
    import traceback
    traceback.print_exc()

print("\n--- Testing calibrator with stub ---")
try:
    calib = joblib.load(bundle_dir / "calibrator.joblib")
    print("Calibrator loaded! Keys / vars:")
    if isinstance(calib, dict):
        for k, v in calib.items():
            print(f"  {k}: {type(v)}")
    else:
        print("  Attributes:", vars(calib).keys())
        for k, v in vars(calib).items():
            print(f"    {k}: {type(v)} = {str(v)[:100]}")
except Exception as e:
    import traceback
    traceback.print_exc()
