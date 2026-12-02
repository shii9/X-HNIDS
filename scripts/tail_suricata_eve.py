#!/usr/bin/env python3
"""Forward bounded Suricata EVE batches with a durable local cursor."""
from __future__ import annotations

import argparse
import json
import secrets
import sys
import time
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from app.services.eve_tailer import EveFileTailer  # noqa: E402


def validate_api_url(value: str) -> str:
    parsed = urlparse(value)
    loopback = parsed.hostname in {"localhost", "127.0.0.1", "::1"}
    if parsed.scheme == "https" or (parsed.scheme == "http" and loopback):
        return value.rstrip("/")
    raise argparse.ArgumentTypeError("Use HTTPS, or HTTP only for a loopback API URL.")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--eve", required=True, type=Path)
    parser.add_argument("--state-dir", required=True, type=Path)
    parser.add_argument("--api-url", required=True, type=validate_api_url)
    parser.add_argument("--sensor-id", required=True)
    parser.add_argument(
        "--api-key-file",
        required=True,
        type=Path,
        help="Path to a file containing the sensor API key (keeps secrets out of process arguments).",
    )
    parser.add_argument("--interval", type=float, default=1.0)
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()

    try:
        api_key = args.api_key_file.read_text(encoding="utf-8").strip()
    except OSError as exc:
        parser.error(f"cannot read --api-key-file: {exc}")
    if len(api_key) < 32:
        parser.error("sensor API key must be at least 32 characters")

    tailer = EveFileTailer(args.eve, args.state_dir)

    def submit(events: list[dict]) -> None:
        payload = json.dumps({
            "events": events,
            "nonce": secrets.token_hex(16),
            "origin": "sensor",
        }).encode()
        request = Request(
            f"{args.api_url}/api/v1/collector/suricata/submit",
            data=payload,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "X-Sensor-ID": args.sensor_id,
                "Authorization": f"Bearer {api_key}",
            },
        )
        with urlopen(request, timeout=30) as response:
            if response.status < 200 or response.status >= 300:
                raise RuntimeError(f"Collector returned HTTP {response.status}")

    while True:
        try:
            result = tailer.poll(submit)
            print(json.dumps(result, sort_keys=True))
        except (FileNotFoundError, HTTPError, URLError, RuntimeError) as exc:
            print(f"collector error: {exc}", file=sys.stderr)
            if args.once:
                return 1
        if args.once:
            return 0
        time.sleep(max(0.1, args.interval))


if __name__ == "__main__":
    raise SystemExit(main())
