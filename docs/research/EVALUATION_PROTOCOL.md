# Research — Evaluation, Ablation and Experimental Protocol

## 1. Separate claims by evaluation domain
A. **Official UNSW benchmark**: official train = 175,341; official locked test = 82,332. B. **Independent lab traffic**: independently captured and truth-labeled; separate training/validation/test by time or entity/attack run. C. **Deployment monitoring**: unlabelled operational monitoring + sampled analyst-confirmed outcomes, never assume all alerts correct. D. **PCAP replay**: replay of training or test PCAP is a functional/instrumentation check, not evidence of unseen generalization.

## 2. Baselines
- Suricata-only alerts (known threat rules); anomaly/DT branch only; XGBoost-only; RF-only; ExtraTrees-only; ResMLP/TabNet; three-branch CatBoost; fused model + evidence correlation; fused model + abstention policy.
- For each variant keep identical data split, capture tooling, labels, threshold selection policy, timing instrumentation and test hardware.
- Deep models retained only if their incremental contribution is measurable (accuracy/recall/error complementarity/cost).

## 3. Required metrics
- **Classification:** macro-F1, weighted-F1, balanced accuracy, class-level precision/recall/F1, MCC, AUPRC, ROC-AUC, N→Attack false-positive rate, confidence calibration (ECE/Brier if appropriate).
- **SOC alerting:** false alerts/hour during benign windows, alert precision on truth-labeled runs, event-level vs incident-level recall, duplicate alert ratio, time-to-triage.
- **Operations:** packet drops, flow extraction delay, per-branch and meta-model inference ms, alert delivery p50/p95/p99, memory/CPU, sustained flows per second, backlog.
- **Drift and robustness:** PSI/KS or appropriate distribution test for raw inputs (interpret cautiously), class-specific model deterioration, constrained perturbation prediction/explanation shifts, clean-vs-adversarial tradeoff.
- **XAI:** top-k attribution overlap, Spearman rank, direction agreement, surrogate fidelity, explanatory runtime, analyst comprehension (if studied).

## 4. Study design
- Training fold-local preprocessing; grouped duplicate-aware and time-based tests for leakage.
- Holdout family and environmental shifts; do not treat 'unknown' as zero-day ground truth unless independent novelty labels exist.
- Calibration and abstention thresholds fitted only on development validation, not official test.
- Distinguish score generated on completed flows from partial-flow early detection.
- Lab scenario ground truth set independently from detector output; matched by time, event/flow UID and known process/source metadata.
- Attack taxonomy for lab protocols does not automatically map 1:1 to nine UNSW attack categories or MITRE techniques.

## 5. Scientific baseline caveat
The user's paper abstract quotes 98.83% but the Results locked test reports accuracy 77.31%, Macro-F1 0.5377, balanced accuracy 58.99%, FAR 23.91%; it also describes strong class confusion. Reconcile experiment provenance and avoid presenting either value as a new deployment measurement. Since the official test labels have already influenced interpretation, newly optimized approaches need a fresh, independent holdout for fair evidence.

## 6. Evidence folder per experiment
`run_id/`: scenario or dataset manifest (hash, license, provenance), config/seeds, sensor/mirror notes, model version and contract hash, signed truth file, raw count totals, metrics JSON, confusion/PR curves, latency percentile CSV, packet-loss log, ablation matrix, environment capture, analysis README. No raw private PCAP in source control.

## 7. Acceptance criteria
A scientific result passes only if labels and splits documented, feature definitions reproducible, no test-driven tuning, comparisons fair, intervals reported where useful, failures/misses published, and code/artifacts independently rerunnable.
