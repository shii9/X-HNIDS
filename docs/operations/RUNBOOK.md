# Operations — Local Start, Health, Incident Triage and Recovery

## Start
1. Copy `.env.example` to `.env`, edit local values if desired.
2. `docker compose up --build` on a machine with Docker Compose; the API container applies Alembic migrations before serving. API: `127.0.0.1:8000`; UI: `127.0.0.1:5173`.
3. `curl http://127.0.0.1:8000/api/v1/health` → status and `model_not_configured` (until model approved).
4. `python scripts/seed_demo.py` imports clearly labeled FIXTURE data into API.
5. Run `python -m pytest backend/tests -q`; review `STATUS.md` for scope limits.
6. Stop: `docker compose down` (without `-v` so DB volume remains). Back up before migration or changing volumes.

## Triage runbook
- **Alert:** check `origin`, `source_type`, severity policy, raw hash, sensor, timestamp and evidence. Suricata alert is an independent signature match, not an AI class.
- **Investigation:** link related flow/connection events, inspect contextual telemetry, update case state and disposition.
- **Evidence:** preserve original bytes where policy permits, hash files, note handler and UTC dates, audit every mutation.
- **True-positive review:** annotate behavior and independent corroboration. Review does not deploy a new model.
- **False-positive review:** preserve and categorize root cause (signature quality, model confidence, feature mismatch, domain drift, capture error).

## Model readiness failures
- `model_not_configured`: model bundle absent; sensor alerts can still be ingested.
- `feature_incompatible`: do not ML score, compare feature contract and extractor.
- `model_degraded`: pin previous approved model or stop ML predictions; do not automatically output Normal.
- High FAR: assess threshold/calibration and input population; change only after validated experiment and approval.

## Sensor integration note
Zeek, Suricata and packet capture are **not launched by starter Compose**. Deploy them separately with sensor privileges and correct mirrored NIC. Shipping an API container with capture privileges is not acceptable. Use authenticated ingestion before external sensors send events.

## This workstation — Level 2 machine sensor

The local Windows sensor captures the active `Ethernet 3` adapter with Npcap/dumpcap, rotates full-packet PCAPNG files every 60 seconds, and submits each completed segment to the localhost API for real Zeek and Suricata analysis in WSL. Three completed/current segments are retained. Runtime captures, generated logs, and the locally generated API secret are under `data/runtime/machine-sensor/` and are excluded from source control.

Start it manually from an ordinary PowerShell session:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\run_level2_machine_sensor.ps1 -Interface "Ethernet 3" -SegmentSeconds 60 -RetentionSegments 3 -ApiPort 8012
```

It also starts at user sign-in through `X-HNIDS Level 2 Sensor.lnk` in the user's Startup folder. The API binds only to `127.0.0.1:8012`.

Health and activity checks:

```powershell
Invoke-RestMethod http://127.0.0.1:8012/api/v1/health
Get-Content .\data\runtime\machine-sensor\sensor.log -Tail 30
Get-ChildItem .\data\runtime\machine-sensor\captures\*.pcapng
```

Start the dashboard API with the same local collector configuration on port 8001:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\run_dashboard_api.ps1 -Port 8001
```

The dashboard's PCAP uploader sends raw `.pcap` or `.pcapng` bytes to the localhost API with a 64 MiB limit, validates the filename and capture structure, records SHA-256 provenance, and ingests deduplicated flows. Selecting a file does not transmit it; the upload starts only after pressing **Upload & Ingest PCAP**.

To stop it, stop the `dumpcap.exe` process whose command line contains `machine-sensor`; the launcher then shuts down its localhost API. If a forced termination leaves Npcap unavailable, restart the `npcap` Windows service from an elevated PowerShell session.

Scope boundaries: this sensor observes packets traversing `Ethernet 3`. It does not independently capture Windows loopback, VMware virtual adapters, or WSL's virtual adapter. TLS/QUIC payloads remain encrypted unless endpoint decryption is separately and lawfully configured. This is passive IDS collection; it does not block traffic. Capture files may contain sensitive content, so retain and share them only under the applicable authorization and evidence policy.

## Rollback workflow
Freeze evidence and counters → stop promotion → select last approved artifact with matching feature contract → deploy in shadow → verify golden vectors and healthy sensor statistics → switch approved alias → monitor errors and calibration → document rollback audit. Do not re-fit on live alerts.

## Observability and incident checklist
Sensor last seen, packet drops, event parse errors, queue depth, model load status, feature mismatch count, inference error, API p95 latency, alert delivery lag, storage volume, clock skew, worker CPU/memory, XAI timeout. Escalate sustained unknown/failed states; prefer explicit degraded state over silent absence.
