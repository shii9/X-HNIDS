# 04 — UI/UX Brief: X-HNIDS SOC Console

## 1. Design objective
Build an enterprise-style, accessible SOC console optimized for fast L1 triage, evidence inspection, cautious ML interpretation and safe simulation management. Data integrity and user trust outrank decorative gauges. Never display fixture events as live traffic or imply that a model is ready before its validated bundle is loaded.

## 2. Information architecture
Primary navigation:
1. **Overview** — telemetry ingestion, alert counts, sensor heartbeat, inference readiness, incident pulse.
2. **Alerts** — chronological filtering, severity, model/signature source, uncertainty, detailed evidence drawer.
3. **Investigations** — cases, owner, status, notes, event timeline, reviewed verdict.
4. **Live Traffic** — flow rates, protocols, source/destination trends, capture health; **not** an implicit model score.
5. **Simulation Lab** — scenario cards, allowlisted assets, approval, replay/run progress, observed-vs-ground-truth report.
6. **Explainable AI** — feature contributions, local/global comparisons, LIME repeat stability, surrogate fidelity and report latency.
7. **Models & Evaluation** — active approved version, contract hash, benchmark results, model readiness, drift, shadow results.
8. **Administration** — sensors, pipelines, event retention, integrations, system health and audit.

## 3. Dashboard layout (desktop)
Header: brand, environment (LAB / LIVE), active model status, sensor health, last ingest timestamp, user.
Left navigation: consistent icons + labels.
Summary cards: observed flows, alerts by severity, acknowledged cases, **last sensor event age** (never fabricated live metrics).
Trend: flows vs signature events vs ML findings, clearly separate series.
Main body: sortable real alert table with origin pill and evidence source.
Right detail panel: event ID, observed timestamp, 5-tuple, collector, signature or class, independent evidence, status, raw link.
Footer: dataset/metric definitions and capture gaps if relevant.

## 4. Explicit state labeling
- **LIVE**: event received from authenticated live sensor within sensor freshness threshold.
- **PCAP**: replay, always labeled with run ID and timestamp interpretation.
- **FIXTURE**: deterministic synthetic demonstration, bold neutral UI label; excluded from effectiveness results.
- **MODEL NOT CONFIGURED**: show informative empty state, do not show fake risk scores.
- **FEATURE INCOMPATIBLE**: explain rejected fields; keep telemetry for diagnostics.
- **NO TELEMETRY**: display zero/none, not placeholder attack events.
- **MODEL DEGRADED**: show reduced detection with exact failure details.

## 5. Screen requirements & actions
| Screen | Must show | Must allow |
|---|---|---|
| Overview | true source/event counts, readiness, ingestion latency | time filters, drilldown |
| Alerts | time, source, class/signature, confidence only if ML, status | filter, inspect, open case |
| Alert detail | raw provenance, linked flow, model version, rationale, uncertainty | link evidence / dismiss with reason |
| Cases | evidence timeline, owner, triage and review fields | create, update, label with audit |
| Explain | feature-attribution plot + original feature meaning and fidelity | compare methods, download traceable report |
| Simulation | lab banner, target allowlist, scenario ID, output status | dry-run validation, approved launch when supported |
| Models | approved alias/hash, compatibility state, final-test vs live metrics | request shadow comparison, approval flow |

## 6. Interaction & copy rules
- `Confidence` means calibrated model probability of predicted category. It is **not** incident likelihood without validation.
- `Severity` is a separate correlation/policy decision, not simply confidence transformed into red color.
- `Unknown`/`Abstained` indicates uncertainty or novelty, not proof of a zero-day.
- Alert buttons must be reversible/audited as appropriate; review verdict requires evidence and reviewer identity.
- Raw IP/payload and artifact exports should respect role and data redaction policies.

## 7. Visual design system
Dark navy with neutral light-on-dark foreground, restrained cyan/green for sensor/confirmed operational status, amber for needs-review, red exclusively for severe confirmed/severe-source signals. Minimum contrast WCAG AA. Fonts: Inter or system UI; monospaced figures/event IDs. 8px spacing grid, 12–16px card radii, density toggle for triage tables; readable desktop 1440px+ and laptop 1024px; tablet fallback. Avoid flashing animations and traffic dashboards that look healthy while sensors disconnected.

## 8. UX acceptance tests
1. Empty installation shows zero events + MODEL NOT CONFIGURED, no fake attacks.
2. Fixture import shows FIXTURE in event list and summaries.
3. Alert detail differentiates Suricata signature vs hybrid model class.
4. Analyst can open case and record `false_positive`, `true_positive`, or `insufficient_evidence`, without triggering retraining.
5. Alert text remains accessible at 200% zoom; keyboard accessible controls and tab order.
6. Time series never merges capture timestamp with processing timestamp without labels.

## 9. Suggested routes and components
`/` Overview, `/alerts` AlertList, `/alerts/:id` AlertDetail, `/cases` CaseBoard, `/cases/:id` CaseDetail, `/traffic`, `/simulation`, `/models`, `/settings`; `StatusPill`, `SensorHealth`, `RiskEvidenceList`, `TimeRangePicker`, `FeatureAttribution`, `ReviewDialog`, `ExperimentReport`. The starter implements only an overview and simple alert/case display; build remaining routes in later phases.
