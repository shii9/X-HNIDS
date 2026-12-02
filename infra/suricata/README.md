# Suricata Level 2 collector

Validate configuration and process only an authorized PCAP or approved capture interface:

```text
suricata -T -c /etc/suricata/suricata.yaml
suricata -r /authorized/path/capture.pcap -c /etc/suricata/suricata.yaml -l /bounded/output
```

Use `scripts/tail_suricata_eve.py` to forward bounded EVE batches. Its durable cursor advances only after the authenticated collector accepts a batch; malformed lines go to a local dead-letter file.

```text
python scripts/tail_suricata_eve.py --eve /var/log/suricata/eve.json --state-dir /var/lib/xhnids/eve-state --api-url https://xhnids.example --sensor-id suricata-01 --api-key-file /run/secrets/xhnids-suricata-api-key
```

Suricata evidence remains independent of ML predictions. A PCAP that produces zero alerts can still be a successful collection run; record EVE event-type counts and capture statistics. Missing packet/drop counters must remain unavailable (`null`), never zero-filled.

## Local workstation deployment

The verified workstation path uses Suricata 8 in WSL with Emerging Threats Open rules. `scripts/run_level2_machine_sensor.ps1` captures on Windows and sends each completed PCAPNG segment to the localhost analysis API. Offline replay disables PCAP checksum checks because transmit checksum offload can make valid host captures appear invalid; it also disables Suricata's Unix command socket and signature-group cache for isolated per-segment output. Runtime EVE output is pruned with the capture-retention window.
