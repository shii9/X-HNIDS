# Zeek Level 2 collector

Run Zeek on a dedicated authorized sensor or isolated replay host, never inside the web/API container. Generate JSON connection logs:

```text
zeek -r /authorized/path/capture.pcap LogAscii::use_json=T
```

Submit bounded batches to `/api/v1/collector/zeek/submit` with `X-Sensor-ID`, `Authorization: Bearer <sensor key>`, a client-generated nonce, and `origin=sensor`. Sensor registration and PCAP analysis require the separately configured `X-Admin-Token`.

The Python PCAP bridge is a fallback parser, not proof that Zeek ran. Operational verification requires an actual Zeek version, command result, `conn.log` hash, parser counters, source ID, and UTC evidence under `evidence/level-2/`.

Record interface counters before and after the measurement window. Preserve Zeek `missed_bytes` separately; it is not a NIC packet-drop counter.

## Local workstation deployment

The verified workstation path uses Zeek 8.0 from `/opt/zeek/bin/zeek` inside WSL. `scripts/run_level2_machine_sensor.ps1` captures on Windows and replays each completed segment with `-C` and `LogAscii::use_json=T`; `-C` avoids false checksum failures caused by NIC checksum offload. Per-segment output is written below the runtime capture directory and pruned with the capture-retention window.
