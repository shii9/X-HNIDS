import zlib
import gzip
import pickletools
from pathlib import Path

bundle_dir = Path("models/artifacts/Deployment_Bundle")

def decompress_if_needed(data):
    try:
        return zlib.decompress(data)
    except Exception:
        try:
            return gzip.decompress(data)
        except Exception:
            return data

print("--- pickletools for calibrator.joblib ---")
with open(bundle_dir / "calibrator.joblib", "rb") as f:
    raw = f.read()

data = decompress_if_needed(raw)
ops = []
for opcode, arg, pos in pickletools.genops(data):
    if opcode.name in ('GLOBAL', 'STACK_GLOBAL', 'SHORT_BINUNICODE', 'BINUNICODE'):
        ops.append((opcode.name, arg))
print("Global & string ops in calibrator (first 50):", ops[:50])

print("\n--- pickletools for final_preprocessor.joblib ---")
with open(bundle_dir / "final_preprocessor.joblib", "rb") as f:
    raw = f.read()

data = decompress_if_needed(raw)
ops = []
for opcode, arg, pos in pickletools.genops(data):
    if opcode.name in ('GLOBAL', 'STACK_GLOBAL', 'SHORT_BINUNICODE', 'BINUNICODE'):
        ops.append((opcode.name, arg))
print("Global & string ops in final_preprocessor (first 50):", ops[:50])
