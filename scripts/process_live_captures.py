#!/usr/bin/env python3
"""Process completed rotating PCAP segments through the local Level 2 API."""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen


def validate_api_url(value: str) -> str:
    parsed = urlparse(value)
    if parsed.hostname not in {"127.0.0.1", "localhost", "::1"}:
        raise argparse.ArgumentTypeError("The live sensor processor only accepts a loopback API URL.")
    if parsed.scheme != "http":
        raise argparse.ArgumentTypeError("The live sensor processor requires an HTTP loopback API URL.")
    return value.rstrip("/")


def load_admin_token(config_path: Path) -> str:
    try:
        config = json.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"Unable to read sensor configuration: {exc}") from exc
    token = str(config.get("AdminToken", "")).strip()
    if len(token) < 32:
        raise RuntimeError("Sensor configuration does not contain a valid collector administrator token.")
    return token


def analyze_segment(
    *, api_url: str, admin_token: str, pcap_path: Path, sensor_id: str
) -> dict:
    payload = json.dumps(
        {
            "pcap_path": str(pcap_path.resolve()),
            "run_zeek": True,
            "run_suricata": True,
            "sensor_id_zeek": f"{sensor_id}-zeek",
            "sensor_id_suricata": f"{sensor_id}-suricata",
            "origin": "sensor",
        }
    ).encode("utf-8")
    request = Request(
        f"{api_url}/api/v1/collector/pcap/analyze",
        data=payload,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "X-Admin-Token": admin_token,
        },
    )
    with urlopen(request, timeout=180) as response:
        body = response.read().decode("utf-8", errors="replace")
        if response.status < 200 or response.status >= 300:
            raise RuntimeError(f"collector returned HTTP {response.status}: {body[:400]}")
    try:
        return json.loads(body)
    except json.JSONDecodeError as exc:
        raise RuntimeError("collector returned a non-JSON response") from exc


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capture-dir", required=True, type=Path)
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--api-url", default="http://127.0.0.1:8001", type=validate_api_url)
    parser.add_argument("--sensor-id", required=True)
    parser.add_argument("--interval", type=float, default=5.0)
    parser.add_argument("--settle-seconds", type=float, default=8.0)
    parser.add_argument("--state-file", type=Path)
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()

    capture_dir = args.capture_dir.resolve()
    capture_dir.mkdir(parents=True, exist_ok=True)
    state_file = (args.state_file or capture_dir.parent / "processed-segments.jsonl").resolve()
    admin_token = load_admin_token(args.config.resolve())
    started_at = time.time() - 2.0
    processed: set[str] = set()
    stable: dict[str, tuple[int, float]] = {}

    # Do not replay stale captures from an earlier run. Only segments created after
    # this privileged launcher started are eligible for live processing.
    if state_file.exists():
        for line in state_file.read_text(encoding="utf-8", errors="replace").splitlines()[-512:]:
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(item, dict) and item.get("file"):
                processed.add(str(item["file"]))

    while True:
        candidates = sorted(
            (path for path in capture_dir.glob("*.pcapng") if path.is_file()),
            key=lambda path: path.stat().st_mtime,
        )
        for path in candidates:
            key = str(path.resolve())
            try:
                stat = path.stat()
            except OSError:
                continue
            if stat.st_mtime < started_at or key in processed:
                continue
            previous = stable.get(key)
            current = (stat.st_size, stat.st_mtime)
            stable[key] = current
            if previous != current or time.time() - stat.st_mtime < args.settle_seconds:
                continue
            try:
                result = analyze_segment(
                    api_url=args.api_url,
                    admin_token=admin_token,
                    pcap_path=path,
                    sensor_id=args.sensor_id,
                )
                zeek = result.get("zeek_ingest", {})
                suricata = result.get("suricata_ingest", {})
                record = {
                    "file": path.name,
                    "processed_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    "zeek_inserted": int(zeek.get("inserted", 0) or 0),
                    "suricata_flows_inserted": int(suricata.get("flows_inserted", 0) or 0),
                    "suricata_alerts_inserted": int(suricata.get("alerts_inserted", 0) or 0),
                    "processor": "live_sensor_api",
                }
                with state_file.open("a", encoding="utf-8") as handle:
                    handle.write(json.dumps(record, sort_keys=True) + "\n")
                processed.add(key)
                print(json.dumps(record, sort_keys=True), flush=True)
            except (HTTPError, URLError, OSError, RuntimeError) as exc:
                print(f"segment processing failed for {path.name}: {exc}", file=sys.stderr, flush=True)

        if args.once:
            return 0
        time.sleep(max(0.5, args.interval))


if __name__ == "__main__":
    raise SystemExit(main())
