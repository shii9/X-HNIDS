# Security — Threat Model (STRIDE-informed)

## Assets and trust boundaries
Assets: sensor credentials, packet captures, IP/session metadata, alert/case records, analyst accounts, trained model files, ground-truth labels, signing and deployment approvals. Boundaries: mirrored NIC → sensor, sensor → API, API → DB, model registry → inference worker, lab orchestrator → isolated targets, analyst portal → backend, retraining datasets → new model.

| Threat | Risk | Mitigation and test |
|---|---|---|
| Unauthorized sensor event injection | Fake high-severity alerts | Authenticated ingest credentials/mTLS, sensor allowlist, replay protection, rate limits |
| Training data poisoning | False positives become model 'truth' | Quarantine, reviewer provenance, label QA, dual approval for training, anomaly and drift audit |
| Malicious pickle/joblib | Arbitrary code during load | Trusted artifact hash/signature, isolated inspection, strict import formats, never public upload loader |
| Feature mismatch | False confidence / hidden misses | Versioned parity contract, golden vectors, fail-closed ML fallback |
| Replay or timestamp spoofing | Misleading detection latency | Independent clocks, scenario IDs, sensor time sync, raw event hash and received time |
| PCAP/payload sensitive data exposure | Privacy breach | Minimal metadata, redact exports, encryption, retention, role restrictions |
| Public attack executor | Abuse external assets | Air-gap/cyber range, target allowlist, immutable scenario manifest, no arbitrary command endpoint |
| Alert flooding / resource exhaustion | Missing alerts and unavailable UI | Queue backpressure, rate-limit, dead-letter storage, XAI worker caps, max payload sizes |
| Model promotion takeover | Unapproved model in production | Signed version, registry approvals, CI gates, shadow/canary, rollback, audit |
| Tampering/deleting evidence | Broken investigations | Append-only audit, content hashes, restricted roles, backup with recovery test |
| False-positive auto-block | Denial of service to legitimate users | Passive NIDS default; human response approval; no firewall write access |

## Security requirements before production
OIDC/RBAC (analyst, researcher, admin, lab operator); TLS, secrets manager, patch baseline, trusted network segmentation, minimized containers and Linux capabilities; cross-origin allowlist; CSRF protection if cookie auth; audit integrity, monitoring, intrusion tests and incident response runbook.

## Starter security disclaimer
The included FastAPI starter is for **localhost development** and lacks login, ingest signature verification, cryptographic audit, rate limits and production isolation. Never expose it to the Internet or route its simulation interface to real hosts.
