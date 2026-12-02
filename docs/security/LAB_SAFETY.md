# Security — Controlled Simulation Lab Safety Standard

## Rules
- Only owned/authorized, isolated virtual targets; no public IP, no third-party host, no unauthorized scanning.
- Explicit allowlisted targets, scenario ID, operator identity, approval, start/end time, request/packet rate ceilings and stop switch.
- Use benign controls and labeled PCAP fixtures first. Physical attack execution is **not** included in starter; no arbitrary OS command API.
- Avoid persistence/malware or credential harvesting on non-disposable systems. Snapshot lab targets before experiments.
- Capture independently from target where feasible, verify NIC mirror visibility and drop counters.
- Record attack start, observed network event and alert delivery timestamps separately.
- Isolate the lab from the host corporate/home network with host-only/internal virtual networking and routing safeguards.
- Dataset feedback only after analyst confirmation, not automatically from attack simulation script's desired outcome.

## Example scenario types (requirements only)
| Scenario ID | Observable behavior | Truth source | Constraints |
|---|---|---|---|
| LAB-REC-01 | Bounded service enumeration / connection bursts | Operator-controlled authorized source + run ID | Fixed low rate and allowlisted target |
| LAB-AUTH-01 | Repeated login failures on mock service | Server auth log correlated by time | Disposable accounts and no real credentials |
| LAB-HTTP-01 | Rate-limited HTTP request bursts | Test web server access log | Hard ceiling and localhost/host-only |
| LAB-PCAP-01 | Labeled captured-traffic replay | Curated PCAP label annotations | No external routing, recorded playback speed |

## Test result template
Scenario ID, sensor ID, lab topology, input PCAP hash (if used), source/target, true event timestamps, observed logs, model/contract version, signature IDs, matched alerts, classification, detection latency, misses, source provenance, packet loss, analyst sign-off.

## Fail conditions
Unknown/non-allowlisted IP, no time sync, sensor disconnected, too many dropped packets, unknown PCAP origin, unavailable kill switch, or evidence of egress outside isolated lab. Stop experiment and record reason; do not silently continue.
