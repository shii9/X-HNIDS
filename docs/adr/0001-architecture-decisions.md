# ADR 0001 — Key X-HNIDS design decisions

- **D01 Keep original research methodology**: The three branches, group-safe OOF, CatBoost, calibration and XAI are immutable reference architecture until demonstrated changes pass ablations.
- **D02 Research separate from runtime**: Offline training and OOF do not run in online inference; runtime loads frozen approved artifacts.
- **D03 Feature parity must fail closed**: Zeek fields are not assumed UNSW equivalents; scientific validity over convenience.
- **D04 Correlate Suricata after fusion**: No trained fusion weights exist for signatures; risk reasoning must retain separate evidence.
- **D05 Human-reviewed learning only**: Prevent poisoning/reinforcement by requiring source review, QA and approval.
- **D06 Event provenance mandatory**: synthetic, PCAP and live events visibly tagged and separately measured.
- **D07 Passive detection default**: No inline IPS/firewall changes; analyst recommendations require independent validation.
- **D08 Technology pragmatism**: Docker Compose + PostgreSQL + FastAPI + React initially; Kafka/Kubernetes only if workload demands.
- **D09 Predictive uncertainty**: Abstention separate from ground truth class; never assert unknown == zero-day attack.
- **D10 Performance truthfulness**: Reconciling abstract 98.83% vs locked test 77.31% is a blocking publication/claim task.
- **D11 Asynchronous XAI**: Expensive explanation jobs are bounded and cannot block alert generation.
- **D12 Local MVP security**: API bind localhost; multi-user use requires auth and TLS; privileged sniffers separated from app.
