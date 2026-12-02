"""Inject verified attack flow samples into the X-HNIDS pipeline.

Loads authoritative attack samples (Exploits, DoS, Fuzzers, Reconnaissance, Generic)
from the peer-reviewed benchmark checkpoint and posts them to /api/v1/flows to
generate real hybrid detections, decision snapshots, and high-severity alerts.
"""
import datetime
import json
import urllib.request
import joblib
from pathlib import Path

def main():
    checkpoint_path = Path("models/artifacts/drive_all/Data Set/UNSW_NB15_local_run/Q1_Final_Methodology_Hybrid_NIDS_v6_memory_safe/Checkpoints/03_02_engineered_features_v6.joblib")
    if not checkpoint_path.exists():
        print("Checkpoint not found:", checkpoint_path)
        return

    data = joblib.load(checkpoint_path)
    df = data["df_dev"]
    
    # Select 2 distinct samples from each attack category
    categories = ["Exploits", "DoS", "Fuzzers", "Reconnaissance", "Generic"]
    selected_samples = []
    
    for cat in categories:
        cat_df = df[df["attack_cat"] == cat]
        if len(cat_df) > 0:
            for idx, row in cat_df.head(2).iterrows():
                selected_samples.append((cat, row.to_dict()))

    print(f"Selected {len(selected_samples)} attack samples across categories: {categories}")

    api_url = "http://127.0.0.1:8001/api/v1/flows"
    now = datetime.datetime.now(datetime.timezone.utc)
    
    injected = 0
    for i, (cat, row) in enumerate(selected_samples):
        event_time = (now - datetime.timedelta(minutes=len(selected_samples) - i)).isoformat()
        flow_payload = dict(row)
        flow_payload.update({
            "sensor_id": "sensor-Ethernet_3",
            "event_id": f"flow-attack-real-{cat.lower()}-{i:03d}-{int(now.timestamp())}",
            "ts": event_time,
            "flow_id": f"uid-atk-{cat.lower()}-{i:03d}",
            "src_ip": f"192.168.1.{100 + i}",
            "dst_ip": "10.0.0.1",
            "src_port": 40000 + i,
            "dst_port": 80 if i % 2 == 0 else 443,
            "protocol": str(row.get("proto", "tcp")).lower(),
            "duration_s": float(row.get("dur", 1.0)),
            "bytes_orig": int(row.get("sbytes", 1000)),
            "bytes_resp": int(row.get("dbytes", 2000)),
            "pkts_orig": int(row.get("spkts", 10)),
            "pkts_resp": int(row.get("dpkts", 15)),
            "origin": "fixture",
        })
        
        # Clean any NaN values
        for k, v in list(flow_payload.items()):
            if v != v:
                flow_payload[k] = 0

        try:
            req = urllib.request.Request(
                api_url,
                data=json.dumps(flow_payload).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=60) as resp:
                res_data = json.loads(resp.read().decode())
                print(f"[{i+1}/{len(selected_samples)}] Injected {cat}: class={res_data.get('predicted_class')}, conf={res_data.get('confidence')}, state={res_data.get('display_state')}, alert_created={res_data.get('alert_created')}", flush=True)
                injected += 1
        except Exception as exc:
            print(f"[{i+1}/{len(selected_samples)}] Failed {cat}: {exc}")

    print(f"Successfully injected {injected} attack flows into pipeline.")

if __name__ == "__main__":
    main()
