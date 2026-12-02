# Research — Feature Parity and Deployment Compatibility Protocol

**Hard gate:** The trained UNSW-NB15 model must not receive guessed or approximate Zeek/NFStream fields as though they were training features.

## Source benchmark methodology
Dataset record values were derived from network captures through a specific original extraction pipeline, not interchangeable with arbitrary runtime flow exporters. The paper engineers 13 row-wise features, uses group-aware fold-local preprocessing and top-25 consensus features. Precise source code and names for all 25 features are required to reproduce deployment. Do not infer formulas from names.

## Compatibility checklist per feature
For each of the 25 selected variables define: training field name, primitive source, flow orientation, timestamp and window timing, measurement unit, packet vs IP vs payload byte accounting, null handling, formula, value bounds, feature engineering version, sensor extraction function and golden-record expected result. For derived count features such as `ct_srv_dst`, the definition of connection history and timing/window must match exactly; do not treat these as instantaneous flow fields.

| Feature example | Scientific issue to resolve | Gate |
|---|---|---|
| `sbytes`/`dbytes` | Are bytes counted at payload, IP, link, or flow direction level? | Side-by-side replay parity |
| `sttl` | TTL sampled from which source packet? Does exporter expose it? | Raw PCAP packet verification |
| `ct_srv_dst` | Stateful count across what previous connection window? | Deterministic chronological replay test |
| `ct_dst_src_ltm` | Definition of recent count and temporal ordering | Window state isolation test |
| `bytes_per_pkt` | Is packet count zero? Same byte semantics as training? | Formula and property tests |
| `service` | Zeek protocol identification differs from original extraction in edge cases | Canonical categorical mapping with unknown handling |

## Parity experiment
1. Obtain original UNSW feature computation and preprocessing code.
2. Extract a labeled PCAP subset through **both** original and proposed live extractor where feasible.
3. Compare exact categorical levels; for numeric features report distribution of signed differences, relative errors, missing rates and failure cases.
4. Derive invariants: nonnegative counts, valid port bounds, bidirectional packet consistency, no future-window leakage, late/partial flow handling.
5. Prohibit production scoring until all selected features meet pre-specified tolerances or an independently validated live-compatible model exists.
6. Maintain separate model versions for `UNSW-compat` and `Live-neutral` schemas. Never silently substitute one for the other.

## Verification artifacts
`contracts/model_bundle.schema.json`; `contracts/feature_contract.template.yaml`; source code hash; train/inference golden vectors; raw source PCAP hash; comparison CSV/report; contract version; test logs. The template is intentionally incomplete pending user model input and must not be treated as an importable model manifest.

## Model outcomes
- **Full parity**: reuse vetted frozen trained bundle and calibrated decision logic.
- **Partial parity**: signature-only or telemetry-only safe mode; separately develop a model on deployable features.
- **No parity**: explicitly reject ML inference, do not fabricate a mapped attack family.
