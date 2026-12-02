import joblib
from pathlib import Path
import numpy as np

path = Path('models/artifacts/drive_all/Data Set/UNSW_NB15_local_run/Q1_Final_Methodology_Hybrid_NIDS_v6_memory_safe/Checkpoints/03_02_engineered_features_v6.joblib')
obj = joblib.load(path)
df = obj['df_dev'].head(20)

print("Checking engineered features on 20 rows:")
# total_bytes == sbytes + dbytes
assert np.allclose(df['total_bytes'], df['sbytes'] + df['dbytes'])
print("  total_bytes: matches sbytes + dbytes")

# total_pkts == spkts + dpkts
assert np.allclose(df['total_pkts'], df['spkts'] + df['dpkts'])
print("  total_pkts: matches spkts + dpkts")

# bytes_per_pkt == total_bytes / total_pkts (or total_pkts clipped/epsilon)
ratio_b_p = df['total_bytes'] / np.maximum(df['total_pkts'], 1)
print("  bytes_per_pkt max diff:", np.max(np.abs(df['bytes_per_pkt'] - ratio_b_p)))

# ttl_diff == abs(sttl - dttl)
assert np.allclose(df['ttl_diff'], np.abs(df['sttl'] - df['dttl']))
print("  ttl_diff: matches abs(sttl - dttl)")

# total_load == sload + dload
assert np.allclose(df['total_load'], df['sload'] + df['dload'])
print("  total_load: matches sload + dload")
