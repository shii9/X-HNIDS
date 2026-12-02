import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type CSSProperties,
  type KeyboardEvent as ReactKeyboardEvent,
  type MouseEvent as ReactMouseEvent,
  type PointerEvent as ReactPointerEvent,
  type ReactNode,
} from "react";
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  BarChart3,
  Bell,
  BrainCircuit,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  Clock3,
  Database,
  Eye,
  FileSearch,
  FileUp,
  Fingerprint,
  FlaskConical,
  Gauge,
  GitMerge,
  HardDrive,
  Info,
  Layers3,
  LayoutDashboard,
  Mail,
  Menu,
  Moon,
  Network,
  PanelLeftClose,
  PanelLeftOpen,
  Radio,
  RefreshCw,
  Search,
  Settings2,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Sun,
  Trash2,
  UploadCloud,
  UserRound,
  X,
  type LucideIcon,
} from "lucide-react";
import {
  Area,
  AreaChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

const API = import.meta.env.VITE_API_URL || "http://127.0.0.1:8001";
type PageName =
  | "Overview"
  | "Live Traffic"
  | "Detections"
  | "Sensors"
  | "Feature Integrity"
  | "Network Intelligence"
  | "Action Center"
  | "Investigations"
  | "Packet Analysis"
  | "Detection Models"
  | "Decision Fusion"
  | "Explainability"
  | "Platform Services"
  | "Research Governance"
  | "System Readiness"
  | "Profile";
type Tone = "green" | "blue" | "amber" | "red" | "purple" | "neutral";

interface AlertRecord {
  id: number;
  event_time: string;
  created_at?: string;
  flow_id?: number | null;
  source_type: string;
  title: string;
  severity: string;
  status: string;
  origin: string;
  signature_id: string | null;
  model_version: string | null;
  sensor_id: string;
  raw_hash?: string | null;
}
interface CaseRecord {
  id: number;
  title: string;
  status: string;
  priority: string;
  owner: string | null;
  created_at: string;
  updated_at: string;
}
interface CaseReview {
  id: number;
  case_id: number;
  label: "true_positive" | "false_positive" | "insufficient_evidence";
  reviewer: string;
  notes: string;
  reviewed_at: string;
  approved_for_dataset: boolean;
}
interface CaseAudit {
  id: number;
  action: string;
  actor: string;
  at: string;
  details_json: string;
}
interface CaseDetail extends CaseRecord {
  linked_alerts: AlertRecord[];
  reviews: CaseReview[];
  audit_events: CaseAudit[];
}
interface FlowRecord {
  id: number;
  event_id: string;
  sensor_id: string;
  timestamp: string;
  src_ip: string;
  dst_ip: string;
  src_port: number;
  dst_port: number;
  protocol: string;
  bytes_orig: number;
  bytes_resp: number;
  origin: string;
  raw_hash?: string;
}
interface NetworkInterface {
  id: string;
  name: string;
  description: string;
  status: string;
  is_up: boolean;
  mac_address: string;
  ip_address: string;
  all_ips: string[];
  link_speed: string;
  received_bytes: number;
  sent_bytes: number;
  packet_errors: number;
}
interface SourcesSummary {
  gate_state: string;
  total_flows: number;
  flows_by_origin: {
    live_span: number;
    pcap: number;
    fixture: number;
    sensor: number;
  };
  protocols: Record<string, number>;
  sensors_count: number;
  timestamp: string;
}
interface LiveSensor {
  active: boolean;
  capture_mode: string;
  interface: string;
  segment_seconds: number;
  retention_segments: number;
  segments_present: number;
  latest_segment: string | null;
  latest_segment_bytes: number | null;
  latest_segment_updated_utc: string | null;
  last_processed: {
    file?: string;
    processed_utc?: string;
    zeek_inserted?: number;
    suricata_flows_inserted?: number;
    suricata_alerts_inserted?: number;
  } | null;
  scope_note: string;
}
interface PcapSummary {
  sha256: string;
  file_size_bytes: number;
  packet_count: number;
  flow_count: number;
  protocol_counts: Record<string, number>;
  unique_ip_count: number;
  duration_seconds: number;
  start_time: string;
  end_time: string;
}
interface ApiHealth {
  status: string;
  environment: string;
  model_status: string;
  message: string;
}
interface FeatureContractStatus {
  contract_id: "neutral_live" | "benchmark_compat";
  version: string;
  status: "ready" | "blocked_reference_required";
  model_compatible: boolean;
  contract_sha256: string;
  feature_count: number;
  blockers: string[];
}
interface FeatureIntegrityStatus {
  level: number;
  status: string;
  ml_serving_enabled: boolean;
  reason: string;
  contracts: FeatureContractStatus[];
  feature_definitions: Array<{
    name: string;
    type: string;
    unit: string | null;
    dependencies: string[];
    formula: string;
  }>;
  blocking_requirements: string[];
  level_2_integration: {
    input_schema: string;
    sample_size: number;
    sample_compatible: number;
    sample_incompatible: number;
    latest_compatible_flow: {
      event_id: string;
      sensor_id: string;
      timestamp: string;
      origin: string;
    } | null;
  };
}
interface FeatureResultRecord {
  flow_id: number;
  event_id: string;
  timestamp: string;
  sensor_id: string;
  decoder: string;
  origin: "sensor" | "pcap" | "fixture";
  status: "feature_ready" | "feature_incompatible";
  compatible: boolean;
  contract_id: "neutral_live" | "benchmark_compat";
  contract_version: string;
  contract_sha256: string;
  features: Record<string, string | number>;
  errors: Array<{ field: string; code: string; message: string }>;
  flow: {
    src_ip: string;
    src_port: number;
    dst_ip: string;
    dst_port: number;
    protocol: string;
    duration_s: number | null;
    bytes_orig: number | null;
    bytes_resp: number | null;
    pkts_orig: number | null;
    pkts_resp: number | null;
  };
}
interface ActionRecommendation {
  id: string;
  priority: "high" | "medium" | "low";
  title: string;
  rationale: string;
  evidence: Array<{ source: string; label: string; value: string | number }>;
  workflow: string[];
  action: { label: string; target: PageName };
}
interface RecommendationStatus {
  contract_version: string;
  automation: "none";
  signals: {
    sensor_active: boolean;
    unclosed_detections: number;
    high_or_critical_detections: number;
    feature_sample_size: number;
    compatible_feature_samples: number;
    level_4_serving_enabled: boolean;
    level_4_passed_gates: number;
    level_4_total_gates: number;
  };
  recommendations: ActionRecommendation[];
}
interface ModelBranchStatus {
  branch_id: "classical" | "ensemble" | "neural" | "fusion";
  title: string;
  models: string[];
  status: "missing" | "hash_verified";
  formats: Record<string, string>;
}
interface UploadedArtifactInventory {
  present: boolean;
  directory: string;
  artifact_count: number;
  artifacts: Array<{
    path: string;
    extension: string;
    size_bytes: number;
    sha256: string;
    execution_status: "not_loaded";
  }>;
  schema: {
    pipeline_version?: string;
    selected_feature_count?: number;
    processed_feature_count?: number;
    class_names?: string[];
    calibrator?: string;
    parse_status?: string;
  } | null;
  portable_artifact_count: number;
  unsafe_serialization_count: number;
  activation_requirements: string[];
  safe_to_execute: boolean;
  reason: string;
}
interface ModelReadinessStatus {
  level: number;
  status: string;
  reason: string;
  serving_enabled: boolean;
  bundle_id: string | null;
  lifecycle_status: string;
  artifact_count: number;
  required_artifact_count: number;
  uploaded_inventory: UploadedArtifactInventory;
  branches: ModelBranchStatus[];
  gates: Record<string, boolean>;
}
interface DecisionFieldStatus {
  name: string;
  type: string;
  nullable: boolean;
  description: string;
}
interface DecisionDisplayState {
  value: "known_attack" | "suspicious" | "unknown";
  description: string;
}
interface DecisionFusionStatus {
  level: 5;
  contract_version: "decision-fusion/1.0";
  status: "blocked_level_4" | "fusion_not_configured" | "ready";
  reason: string;
  decision_enabled: boolean;
  policy_id: string | null;
  lifecycle_status: string;
  artifact_count: number;
  required_artifact_count: number;
  policy_error: string | null;
  snapshot_contract: {
    contract_version: "decision-snapshot/1.0";
    storage_ready: boolean;
    append_only: boolean;
    content_addressed: boolean;
    write_mode: "approved_pipeline_only";
  };
  upstream: {
    level: 4;
    status: string;
    serving_enabled: boolean;
    bundle_id: string | null;
  };
  gates: Record<string, boolean>;
  decision_fields: DecisionFieldStatus[];
  display_states: DecisionDisplayState[];
  correlation_sources: Array<"model" | "anomaly" | "suricata" | "context">;
  safety_invariants: string[];
}
interface DecisionSnapshotStatus {
  contract_version: "decision-snapshot/1.0";
  storage_ready: true;
  append_only: true;
  content_addressed: true;
  public_write_enabled: false;
  snapshot_count: number;
}
interface DecisionSnapshotRecord {
  snapshot_id: string;
  content_sha256: string;
  model_bundle_id: string;
  decision: {
    display_state?: string;
    predicted_class?: string | null;
    abstained?: boolean;
  };
  created_at: string;
}
interface ExplanationMethodStatus {
  method_id: "permutation_shap" | "repeated_lime" | "surrogate";
  title: string;
  purpose: string;
  status: "planned";
}
interface PipelineStageStatus {
  level: number;
  stage_id: "source" | "collection" | "features" | "detection" | "decision" | "explanation";
  title: string;
  status: string;
  operational: boolean;
  downstream_ready: boolean;
  reason: string;
  blockers: string[];
  metrics: Record<string, string | number | boolean | null>;
}
interface PipelineReadinessStatus {
  contract_version: "pipeline-readiness/1.0";
  overall_status: string;
  fully_operational: boolean;
  active_through_level: number;
  levels_operational: number;
  levels_total: 6;
  stages: PipelineStageStatus[];
  links: Array<{
    from_level: number;
    to_level: number;
    ready: boolean;
    status: "ready" | "blocked";
  }>;
  safety_summary: string;
}
interface AnalystReadinessStatus {
  level: 7;
  contract_version: "analyst-operations/1.0";
  status: "core_not_ready" | "operational_core_upstream_gated" | "ready";
  reason: string;
  core_enabled: boolean;
  fully_enabled: boolean;
  gates: Record<string, boolean>;
  inventory: {
    cases: number;
    open_cases: number;
    linked_evidence: number;
    reviewed_verdicts: number;
    case_audit_events: number;
  };
  upstream: {
    level_5_status: string;
    level_5_decision_enabled: boolean;
    level_6_status: string;
    level_6_explanation_enabled: boolean;
  };
  capabilities: string[];
  safety_invariants: string[];
}
interface PlatformReadinessStatus {
  level: 8;
  contract_version: "platform-integration/1.0";
  status: "software_boundary_ready_production_gated" | "ready";
  reason: string;
  software_boundary_ready: boolean;
  fully_enabled: boolean;
  gates: Record<string, boolean>;
  summary: {
    passed_gates: number;
    total_gates: number;
    database_backend: "sqlite" | "postgresql";
    delivery_states: number;
  };
  upstream: {
    level_7_status: string;
    level_7_core_enabled: boolean;
    level_7_fully_enabled: boolean;
  };
  delivery_states: string[];
  budgets: Record<string, string>;
  capabilities: string[];
  safety_invariants: string[];
}
interface ResearchReadinessStatus {
  level: 9;
  contract_version: "research-governance/1.0";
  status: "governance_foundation_ready_artifacts_blocked" | "ready";
  reason: string;
  governance_foundation_ready: boolean;
  fully_enabled: boolean;
  gates: Record<string, boolean>;
  summary: {
    passed_gates: number;
    total_gates: number;
    reviewed_labels: number;
    dataset_approved_labels: number;
    registered_research_runs: number;
    approved_model_bundles: number;
  };
  lifecycle: string[];
  required_artifacts: string[];
  safety_invariants: string[];
}
interface ExplanationFieldStatus {
  name: string;
  type: string;
  nullable: boolean;
  description: string;
}
interface ExplanationJobState {
  value: "queued" | "running" | "completed" | "failed" | "timed_out" | "cancelled";
  description: string;
}
interface ExplanationReadinessStatus {
  level: 6;
  contract_version: "explainability-readiness/1.0";
  status: "blocked_level_5" | "infrastructure_not_configured" | "ready";
  reason: string;
  explanation_enabled: boolean;
  upstream: {
    level: 5;
    status: string;
    decision_enabled: boolean;
    contract_version: string;
  };
  gates: Record<string, boolean>;
  explainers: ExplanationMethodStatus[];
  explanation_fields: ExplanationFieldStatus[];
  job_states: ExplanationJobState[];
  robustness_dimensions: string[];
  safety_invariants: string[];
}
interface SelectOption {
  value: string;
  label: string;
}
interface AnalystProfile {
  name: string;
  role: string;
  email: string;
  team: string;
  timezone: string;
}
type ThemeMode = "light" | "dark";
type TrafficWindow = "all" | "7d" | "24h" | "1h" | "30m" | "1m";
const SIDEBAR_MIN_WIDTH = 220;
const SIDEBAR_MAX_WIDTH = 420;
const SIDEBAR_DEFAULT_WIDTH = 272;
const GRAPH_WIDTH = 760;
const GRAPH_HEIGHT = 410;

function clampSidebarWidth(width: number) {
  return Math.min(SIDEBAR_MAX_WIDTH, Math.max(SIDEBAR_MIN_WIDTH, width));
}

function loadSidebarWidth() {
  const stored = Number(localStorage.getItem("xhnids-sidebar-width"));
  return Number.isFinite(stored) && stored > 0
    ? clampSidebarWidth(stored)
    : SIDEBAR_DEFAULT_WIDTH;
}

type ViewTransitionDocument = Document & {
  startViewTransition?: (update: () => void) => { ready: Promise<void> };
};

const trafficWindowOptions: SelectOption[] = [
  { value: "all", label: "All" },
  { value: "7d", label: "Last 7 days" },
  { value: "24h", label: "Last 24 hours" },
  { value: "1h", label: "Last hour" },
  { value: "30m", label: "Last 30 minutes" },
  { value: "1m", label: "Last minute" },
];
const trafficWindowMilliseconds: Record<Exclude<TrafficWindow, "all">, number> = {
  "7d": 7 * 24 * 60 * 60 * 1000,
  "24h": 24 * 60 * 60 * 1000,
  "1h": 60 * 60 * 1000,
  "30m": 30 * 60 * 1000,
  "1m": 60 * 1000,
};

function isWithinWindow(timestamp: string, window: TrafficWindow) {
  if (window === "all") return true;
  const observedAt = new Date(timestamp).getTime();
  return (
    Number.isFinite(observedAt) &&
    observedAt >= Date.now() - trafficWindowMilliseconds[window]
  );
}

const navGroups: {
  label: string;
  items: { name: PageName; icon: LucideIcon }[];
}[] = [
  {
    label: "Monitor",
    items: [
      { name: "Overview", icon: LayoutDashboard },
      { name: "Live Traffic", icon: Activity },
      { name: "Detections", icon: ShieldAlert },
      { name: "Sensors", icon: Radio },
      { name: "Feature Integrity", icon: Gauge },
      { name: "Network Intelligence", icon: Network },
    ],
  },
  {
    label: "Respond",
    items: [
      { name: "Action Center", icon: Sparkles },
      { name: "Investigations", icon: FileSearch },
      { name: "Packet Analysis", icon: FlaskConical },
    ],
  },
  {
    label: "Platform",
    items: [
      { name: "Detection Models", icon: Layers3 },
      { name: "Decision Fusion", icon: GitMerge },
      { name: "Explainability", icon: BrainCircuit },
      { name: "Platform Services", icon: HardDrive },
      { name: "Research Governance", icon: FlaskConical },
      { name: "System Readiness", icon: Settings2 },
    ],
  },
];

const pageMeta: Record<
  PageName,
  { eyebrow: string; title: string; description: string }
> = {
  Overview: {
    eyebrow: "Security operations",
    title: "Network defense overview",
    description:
      "Live visibility across traffic, packet sensors, detections, and analyst work.",
  },
  "Live Traffic": {
    eyebrow: "Network telemetry",
    title: "Live traffic explorer",
    description:
      "Search normalized connections from full-packet capture and authorized imports.",
  },
  Detections: {
    eyebrow: "Threat evidence",
    title: "Detections",
    description:
      "Review Suricata evidence and promote relevant events into investigations.",
  },
  Sensors: {
    eyebrow: "Collection health",
    title: "Sensors and interfaces",
    description:
      "Monitor packet rotation, processing health, and available network adapters.",
  },
  "Feature Integrity": {
    eyebrow: "Level 3 · feature pipeline",
    title: "Feature integrity",
    description:
      "Inspect deterministic, live-neutral features extracted from Zeek and Suricata flow telemetry.",
  },
  "Network Intelligence": {
    eyebrow: "Evidence intelligence",
    title: "Network intelligence",
    description:
      "Explore bounded topology and directional relationships derived from verified network flows.",
  },
  "Action Center": {
    eyebrow: "Evidence-guided workflow",
    title: "Actionable recommendations",
    description:
      "Prioritized analyst recommendations derived from current sensor, detection, feature, and model-gate evidence.",
  },
  Investigations: {
    eyebrow: "Analyst workspace",
    title: "Investigations",
    description: "Track evidence-driven cases created from network detections.",
  },
  "Packet Analysis": {
    eyebrow: "Forensic ingestion",
    title: "Packet analysis",
    description:
      "Validate, fingerprint, parse, and ingest authorized packet evidence.",
  },
  "Detection Models": {
    eyebrow: "Detection intelligence",
    title: "Detection models",
    description:
      "See which engines are operational and which remain safety-gated.",
  },
  "Decision Fusion": {
    eyebrow: "Decision intelligence",
    title: "Decision fusion",
    description:
      "Inspect evidence-correlation, abstention, and analyst display-state readiness.",
  },
  Explainability: {
    eyebrow: "Model assurance",
    title: "Explainability and robustness",
    description:
      "Inspect explanation methods, asynchronous job safety, and reliability gates.",
  },
  "Platform Services": {
    eyebrow: "Production foundation",
    title: "Platform services",
    description:
      "Inspect integration contracts, delivery lifecycle, storage, recovery, security, and deployment gates.",
  },
  "Research Governance": {
    eyebrow: "Offline research control",
    title: "Research governance",
    description:
      "Track dataset lineage, reproducible runs, evaluation evidence, model promotion, and rollback controls.",
  },
  "System Readiness": {
    eyebrow: "Capability assurance",
    title: "System readiness",
    description:
      "A truthful view of capabilities, dependencies, and safety boundaries.",
  },
  Profile: {
    eyebrow: "Analyst workspace",
    title: "Analyst profile",
    description:
      "Manage local analyst details, preferences, and operational context.",
  },
};

const fmtTime = (value?: string | null) => {
  if (!value) return "Not available";
  const d = new Date(value);
  return Number.isNaN(d.getTime())
    ? value
    : d.toLocaleTimeString([], {
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
      });
};
const fmtDate = (value?: string | null) => {
  if (!value) return "Not available";
  const d = new Date(value);
  return Number.isNaN(d.getTime())
    ? value
    : d.toLocaleString([], {
        month: "short",
        day: "numeric",
        hour: "2-digit",
        minute: "2-digit",
      });
};
const fmtBytes = (value = 0) =>
  value < 1024
    ? `${value} B`
    : value < 1048576
      ? `${(value / 1024).toFixed(1)} KB`
      : `${(value / 1048576).toFixed(1)} MB`;

const serviceName = (port: number) =>
  ({
    22: "SSH",
    53: "DNS",
    80: "HTTP",
    123: "NTP",
    443: "HTTPS",
    445: "SMB",
    3389: "RDP",
  })[port] || `Port ${port}`;
const apiError = (body: unknown, fallback: string) => {
  if (!body || typeof body !== "object") return fallback;
  const detail = (body as { detail?: unknown }).detail;
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail)) {
    const messages = detail
      .map((item) =>
        item && typeof item === "object" && "msg" in item
          ? String((item as { msg: unknown }).msg)
          : "",
      )
      .filter(Boolean);
    if (messages.length) return messages.join(" ");
  }
  return fallback;
};
const defaultProfile: AnalystProfile = {
  name: "Local SOC Analyst",
  role: "Security Operator",
  email: "",
  team: "X-HNIDS Local SOC",
  timezone: "Asia/Dhaka",
};
const loadProfile = (): AnalystProfile => {
  try {
    const saved = localStorage.getItem("xhnids-profile");
    return saved ? { ...defaultProfile, ...JSON.parse(saved) } : defaultProfile;
  } catch {
    return defaultProfile;
  }
};
const profileInitials = (name: string) =>
  name
    .trim()
    .split(/\s+/)
    .slice(0, 2)
    .map((part) => part[0]?.toUpperCase() || "")
    .join("") || "SO";

function Pill({
  tone = "neutral",
  children,
}: {
  tone?: Tone;
  children: ReactNode;
}) {
  return <span className={`status-pill ${tone}`}>{children}</span>;
}
function Kpi({
  label,
  value,
  detail,
  icon: Icon,
  tone = "blue",
}: {
  label: string;
  value: ReactNode;
  detail: ReactNode;
  icon: LucideIcon;
  tone?: Tone;
}) {
  return (
    <article className="kpi-card">
      <div className={`kpi-icon ${tone}`}>
        <Icon size={18} />
      </div>
      <div>
        <span>{label}</span>
        <strong>{value}</strong>
        <small>{detail}</small>
      </div>
    </article>
  );
}
function Empty({
  icon: Icon,
  title,
  copy,
  action,
}: {
  icon: LucideIcon;
  title: string;
  copy: string;
  action?: ReactNode;
}) {
  return (
    <div className="empty-state">
      <div>
        <Icon size={22} />
      </div>
      <strong>{title}</strong>
      <p>{copy}</p>
      {action}
    </div>
  );
}

function RoundedSelect({
  id,
  value,
  options,
  onChange,
  ariaLabel,
  disabled = false,
  className = "",
}: {
  id: string;
  value: string;
  options: SelectOption[];
  onChange: (value: string) => void;
  ariaLabel: string;
  disabled?: boolean;
  className?: string;
}) {
  const [open, setOpen] = useState(false);
  const rootRef = useRef<HTMLDivElement>(null),
    buttonRef = useRef<HTMLButtonElement>(null),
    listRef = useRef<HTMLDivElement>(null);
  const selected =
    options.find((option) => option.value === value) ?? options[0];
  useEffect(() => {
    if (!open) return;
    const close = (event: PointerEvent) => {
      if (!rootRef.current?.contains(event.target as Node)) setOpen(false);
    };
    document.addEventListener("pointerdown", close);
    return () => document.removeEventListener("pointerdown", close);
  }, [open]);
  useEffect(() => {
    if (!open) return;
    const frame = requestAnimationFrame(() =>
      listRef.current
        ?.querySelector<HTMLElement>('[aria-selected="true"]')
        ?.focus(),
    );
    return () => cancelAnimationFrame(frame);
  }, [open]);
  const choose = (next: string) => {
    onChange(next);
    setOpen(false);
    requestAnimationFrame(() => buttonRef.current?.focus());
  };
  const move = (event: ReactKeyboardEvent<HTMLElement>, step: number) => {
    event.preventDefault();
    const items = Array.from(
      listRef.current?.querySelectorAll<HTMLElement>('[role="option"]') ?? [],
    );
    if (!items.length) return;
    const current = Math.max(
      0,
      items.indexOf(document.activeElement as HTMLElement),
    );
    items[(current + step + items.length) % items.length]?.focus();
  };
  const listKey = (event: ReactKeyboardEvent<HTMLElement>, option: string) => {
    if (event.key === "ArrowDown") move(event, 1);
    else if (event.key === "ArrowUp") move(event, -1);
    else if (event.key === "Home") {
      event.preventDefault();
      listRef.current?.querySelector<HTMLElement>('[role="option"]')?.focus();
    } else if (event.key === "End") {
      event.preventDefault();
      const items =
        listRef.current?.querySelectorAll<HTMLElement>('[role="option"]');
      items?.[items.length - 1]?.focus();
    } else if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      choose(option);
    } else if (event.key === "Escape" || event.key === "Tab") {
      setOpen(false);
      if (event.key === "Escape") {
        event.preventDefault();
        event.stopPropagation();
        buttonRef.current?.focus();
      }
    }
  };
  return (
    <div ref={rootRef} className={`rounded-select ${open ? "open" : ""} ${className}`}>
      <button
        ref={buttonRef}
        id={id}
        type="button"
        className="rounded-select-trigger"
        aria-label={`${ariaLabel}: ${selected?.label ?? "Choose an option"}`}
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-controls={`${id}-options`}
        disabled={disabled}
        onClick={() => setOpen((current) => !current)}
        onKeyDown={(event) => {
          if (["ArrowDown", "ArrowUp", "Enter", " "].includes(event.key)) {
            event.preventDefault();
            setOpen(true);
          } else if (event.key === "Escape" && open) {
            event.preventDefault();
            event.stopPropagation();
            setOpen(false);
          }
        }}
      >
        <span>{selected?.label ?? "Choose an option"}</span>
        <ChevronDown size={15} />
      </button>
      {open && (
        <div
          ref={listRef}
          id={`${id}-options`}
          className="rounded-select-menu"
          role="listbox"
          aria-label={ariaLabel}
        >
          {options.map((option) => (
            <button
              key={option.value}
              type="button"
              role="option"
              aria-selected={option.value === value}
              tabIndex={-1}
              onClick={() => choose(option.value)}
              onKeyDown={(event) => listKey(event, option.value)}
            >
              <span>{option.label}</span>
              {option.value === value && <Check size={14} />}
            </button>
          ))}
        </div>
      )}
    </div>
  );
}

function SectionSearch({
  id,
  value,
  onChange,
  label,
  placeholder,
}: {
  id: string;
  value: string;
  onChange: (value: string) => void;
  label: string;
  placeholder: string;
}) {
  return (
    <div className="section-search">
      <label className="sr-only" htmlFor={id}>
        {label}
      </label>
      <Search size={16} aria-hidden="true" />
      <input
        id={id}
        name={id}
        type="search"
        value={value}
        onChange={(event) => onChange(event.target.value)}
        placeholder={placeholder}
      />
      {value && (
        <button
          type="button"
          aria-label={`Clear ${label.toLowerCase()}`}
          onClick={() => onChange("")}
        >
          <X size={14} />
        </button>
      )}
    </div>
  );
}

function TimeWindowFilter({
  id,
  value,
  onChange,
  label,
}: {
  id: string;
  value: TrafficWindow;
  onChange: (value: TrafficWindow) => void;
  label: string;
}) {
  return (
    <div className="section-time-filter">
      <Clock3 size={15} aria-hidden="true" />
      <RoundedSelect
        id={id}
        ariaLabel={label}
        value={value}
        options={trafficWindowOptions}
        onChange={(next) => onChange(next as TrafficWindow)}
      />
    </div>
  );
}

function paginationItems(currentPage: number, totalPages: number) {
  if (totalPages <= 7)
    return Array.from({ length: totalPages }, (_, index) => index + 1);
  const pages = new Set<number>([1, totalPages, currentPage]);
  if (currentPage <= 4) [2, 3, 4, 5].forEach((page) => pages.add(page));
  else if (currentPage >= totalPages - 3)
    [totalPages - 4, totalPages - 3, totalPages - 2, totalPages - 1].forEach(
      (page) => pages.add(page),
    );
  else {
    pages.add(currentPage - 1);
    pages.add(currentPage + 1);
  }
  const sorted = [...pages].filter((page) => page > 0).sort((a, b) => a - b);
  const items: Array<number | string> = [];
  sorted.forEach((page, index) => {
    if (index && page - sorted[index - 1] > 1)
      items.push(`ellipsis-${sorted[index - 1]}`);
    items.push(page);
  });
  return items;
}

function paginatedItems<T>(items: T[], page: number, pageSize: number) {
  const totalPages = Math.max(1, Math.ceil(items.length / pageSize));
  const safePage = Math.min(Math.max(page, 1), totalPages);
  const start = (safePage - 1) * pageSize;
  return items.slice(start, start + pageSize);
}

function Pagination({
  page,
  pageSize,
  totalItems,
  onPageChange,
  label,
}: {
  page: number;
  pageSize: number;
  totalItems: number;
  onPageChange: (page: number) => void;
  label: string;
}) {
  if (!totalItems) return null;
  const totalPages = Math.max(1, Math.ceil(totalItems / pageSize));
  const safePage = Math.min(Math.max(page, 1), totalPages);
  const start = (safePage - 1) * pageSize + 1;
  const end = Math.min(safePage * pageSize, totalItems);
  return (
    <nav className="pagination" aria-label={`${label} pagination`}>
      <span className="pagination-summary">
        Showing {start}–{end} of {totalItems}
      </span>
      <div className="pagination-controls">
        <button
          type="button"
          className="pagination-step"
          disabled={safePage === 1}
          onClick={() => onPageChange(safePage - 1)}
          aria-label={`Previous ${label.toLowerCase()} page`}
        >
          <ChevronLeft size={15} />
          <span>Previous</span>
        </button>
        <div className="pagination-pages">
          {paginationItems(safePage, totalPages).map((item) =>
            typeof item === "number" ? (
              <button
                type="button"
                key={item}
                className={item === safePage ? "active" : ""}
                aria-current={item === safePage ? "page" : undefined}
                aria-label={`${label} page ${item}`}
                onClick={() => onPageChange(item)}
              >
                {item}
              </button>
            ) : (
              <span key={item} aria-hidden="true">
                …
              </span>
            ),
          )}
        </div>
        <button
          type="button"
          className="pagination-step"
          disabled={safePage === totalPages}
          onClick={() => onPageChange(safePage + 1)}
          aria-label={`Next ${label.toLowerCase()} page`}
        >
          <span>Next</span>
          <ChevronRight size={15} />
        </button>
      </div>
    </nav>
  );
}

function Modal({
  title,
  description,
  onClose,
  children,
  width = "720px",
  className = "",
}: {
  title: string;
  description?: string;
  onClose: () => void;
  children: ReactNode;
  width?: string;
  className?: string;
}) {
  const panelRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const previous = document.activeElement as HTMLElement | null;
    const panel = panelRef.current;
    panel?.querySelector<HTMLElement>("button,input,select,textarea")?.focus();
    const key = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        if (panel?.querySelector(".rounded-select.open")) return;
        onClose();
      }
      if (e.key !== "Tab" || !panel) return;
      const controls = Array.from(
        panel.querySelectorAll<HTMLElement>(
          'button:not(:disabled),input:not(:disabled),select:not(:disabled),textarea:not(:disabled),[tabindex]:not([tabindex="-1"])',
        ),
      );
      if (!controls.length) return;
      const first = controls[0],
        last = controls[controls.length - 1];
      if (e.shiftKey && document.activeElement === first) {
        e.preventDefault();
        last.focus();
      } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault();
        first.focus();
      }
    };
    document.addEventListener("keydown", key);
    document.body.classList.add("modal-open");
    return () => {
      document.removeEventListener("keydown", key);
      document.body.classList.remove("modal-open");
      previous?.focus();
    };
  }, [onClose]);
  return (
    <div
      className="modal-backdrop"
      onMouseDown={(e) => e.target === e.currentTarget && onClose()}
    >
      <div
        ref={panelRef}
        className={`modal-panel ${className}`}
        style={{ maxWidth: width }}
        role="dialog"
        aria-modal="true"
        aria-labelledby="modal-title"
      >
        <div className="modal-scroll">
          <div className="modal-header">
            <div>
              <h2 id="modal-title">{title}</h2>
              {description && <p>{description}</p>}
            </div>
            <button
              className="icon-button"
              onClick={onClose}
              aria-label={`Close ${title}`}
            >
              <X size={18} />
            </button>
          </div>
          {children}
        </div>
      </div>
    </div>
  );
}

export default function DashboardApp() {
  const [page, setPage] = useState<PageName>("Overview"),
    [sidebarOpen, setSidebarOpen] = useState(false);
  const [theme, setTheme] = useState<ThemeMode>(() =>
    document.documentElement.dataset.theme === "dark" ? "dark" : "light",
  );
  const [sidebarCollapsed, setSidebarCollapsed] = useState(
    () => localStorage.getItem("xhnids-sidebar-collapsed") === "true",
  );
  const [sidebarWidth, setSidebarWidth] = useState(loadSidebarWidth);
  const sidebarWidthRef = useRef(sidebarWidth);
  const [profile, setProfile] = useState<AnalystProfile>(loadProfile),
    [profileDraft, setProfileDraft] = useState<AnalystProfile>(loadProfile);
  const [summary, setSummary] = useState<SourcesSummary | null>(null),
    [flows, setFlows] = useState<FlowRecord[]>([]),
    [liveFlowResults, setLiveFlowResults] = useState<FlowRecord[]>([]),
    [liveFlowLoading, setLiveFlowLoading] = useState(false),
    [interfaces, setInterfaces] = useState<NetworkInterface[]>([]),
    [live, setLive] = useState<LiveSensor | null>(null),
    [alerts, setAlerts] = useState<AlertRecord[]>([]),
    [cases, setCases] = useState<CaseRecord[]>([]),
    [health, setHealth] = useState<ApiHealth | null>(null),
    [featureIntegrity, setFeatureIntegrity] =
      useState<FeatureIntegrityStatus | null>(null),
    [featureRows, setFeatureRows] = useState<FeatureResultRecord[]>([]),
    [recommendations, setRecommendations] = useState<RecommendationStatus | null>(null),
    [modelReadiness, setModelReadiness] =
      useState<ModelReadinessStatus | null>(null),
    [decisionReadiness, setDecisionReadiness] =
      useState<DecisionFusionStatus | null>(null),
    [snapshotStatus, setSnapshotStatus] =
      useState<DecisionSnapshotStatus | null>(null),
    [decisionSnapshots, setDecisionSnapshots] =
      useState<DecisionSnapshotRecord[]>([]),
    [explanationReadiness, setExplanationReadiness] =
      useState<ExplanationReadinessStatus | null>(null),
    [pipelineReadiness, setPipelineReadiness] =
      useState<PipelineReadinessStatus | null>(null),
    [analystReadiness, setAnalystReadiness] =
      useState<AnalystReadinessStatus | null>(null),
    [platformReadiness, setPlatformReadiness] =
      useState<PlatformReadinessStatus | null>(null),
    [researchReadiness, setResearchReadiness] =
      useState<ResearchReadinessStatus | null>(null);
  const [trafficQuery, setTrafficQuery] = useState(""),
    [featureQuery, setFeatureQuery] = useState(""),
    [detectionQuery, setDetectionQuery] = useState(""),
    [sensorQuery, setSensorQuery] = useState(""),
    [caseQuery, setCaseQuery] = useState(""),
    [packetQuery, setPacketQuery] = useState(""),
    [protocol, setProtocol] = useState("all"),
    [origin, setOrigin] = useState("sensor"),
    [selectedFlow, setSelectedFlow] = useState<FlowRecord | null>(null),
    [selectedAlert, setSelectedAlert] = useState<AlertRecord | null>(null);
  const [trafficWindow, setTrafficWindow] = useState<TrafficWindow>("all");
  const [featureWindow, setFeatureWindow] = useState<TrafficWindow>("all");
  const [graphWindow, setGraphWindow] = useState<TrafficWindow>("all");
  const [graphNodePositions, setGraphNodePositions] = useState<Record<string, { x: number; y: number }>>(() => {
    try {
      return JSON.parse(localStorage.getItem("xhnids-topology-node-positions") || "{}");
    } catch {
      return {};
    }
  });
  const [detectionWindow, setDetectionWindow] =
      useState<TrafficWindow>("all"),
    [caseWindow, setCaseWindow] = useState<TrafficWindow>("all"),
    [packetWindow, setPacketWindow] = useState<TrafficWindow>("all"),
    [detectionSeverity, setDetectionSeverity] = useState("all"),
    [detectionStatus, setDetectionStatus] = useState("all"),
    [sensorStatus, setSensorStatus] = useState("all"),
    [caseFilterStatus, setCaseFilterStatus] = useState("all"),
    [casePriority, setCasePriority] = useState("all");
  const [trafficPage, setTrafficPage] = useState(1),
    [featurePage, setFeaturePage] = useState(1),
    [detectionPage, setDetectionPage] = useState(1),
    [sensorPage, setSensorPage] = useState(1),
    [casePage, setCasePage] = useState(1),
    [packetPage, setPacketPage] = useState(1);
  const [selectedCase, setSelectedCase] = useState<CaseDetail | null>(null),
    [caseDeleteTarget, setCaseDeleteTarget] = useState<CaseRecord | null>(null),
    [caseLoading, setCaseLoading] = useState(false),
    [caseStatus, setCaseStatus] = useState<"open" | "investigating" | "closed">(
      "open",
    ),
    [caseOwner, setCaseOwner] = useState(""),
    [reviewLabel, setReviewLabel] = useState<
      "true_positive" | "false_positive" | "insufficient_evidence"
    >("insufficient_evidence"),
    [reviewer, setReviewer] = useState("local-analyst"),
    [reviewNotes, setReviewNotes] = useState("");
  const [busy, setBusy] = useState(false),
    [refreshing, setRefreshing] = useState(false),
    [error, setError] = useState(""),
    [feedback, setFeedback] = useState("");
  const [sourceOpen, setSourceOpen] = useState(false),
    [sourceMode, setSourceMode] = useState<"machine" | "pcap" | "lab">("pcap"),
    [selectedInterface, setSelectedInterface] = useState(""),
    [sampleSize, setSampleSize] = useState(20),
    [pcapFile, setPcapFile] = useState<File | null>(null),
    [pcapSummary, setPcapSummary] = useState<PcapSummary | null>(null),
    [dragOver, setDragOver] = useState(false);
  const [checklistOpen, setChecklistOpen] = useState(false),
    [sensorSetupOpen, setSensorSetupOpen] = useState(false),
    [checklist, setChecklist] = useState({
      span_port_confirmed: true,
      span_direction_verified: true,
      traffic_visible_on_sensor: true,
      utc_clock_synced: true,
      isolation_verified: true,
      verified_by: "local-analyst",
      notes: "Local packet sensor and primary interface reviewed.",
    });
  const fileRef = useRef<HTMLInputElement>(null);
  const graphSvgRef = useRef<SVGSVGElement>(null);
  const graphDragRef = useRef<{ nodeId: string; pointerId: number } | null>(null);
  const lastGraphDragAt = useRef(0);
  const sidebarResizeStart = useRef<{
    pointerId: number;
    x: number;
    width: number;
  } | null>(null);

  const toggleTheme = (event: ReactMouseEvent<HTMLButtonElement>) => {
    const next: ThemeMode = theme === "light" ? "dark" : "light";
    const root = document.documentElement;
    const rect = event.currentTarget.getBoundingClientRect();
    const x = rect.left + rect.width / 2,
      y = rect.top + rect.height / 2;
    const radius = Math.hypot(
      Math.max(x, window.innerWidth - x),
      Math.max(y, window.innerHeight - y),
    );
    const commit = () => {
      root.dataset.theme = next;
      root.style.colorScheme = next;
      localStorage.setItem("xhnids-theme", next);
      setTheme(next);
    };
    const reduced = window.matchMedia(
      "(prefers-reduced-motion: reduce)",
    ).matches;
    const transition = (document as ViewTransitionDocument).startViewTransition;
    if (!transition || reduced) {
      commit();
      return;
    }
    const viewTransition = transition.call(document, commit);
    void viewTransition.ready.then(() =>
      root.animate(
        {
          clipPath: [
            `circle(0px at ${x}px ${y}px)`,
            `circle(${radius}px at ${x}px ${y}px)`,
          ],
        },
        {
          duration: 620,
          easing: "cubic-bezier(.2,.75,.2,1)",
          pseudoElement: "::view-transition-new(root)",
        } as KeyframeAnimationOptions,
      ),
    );
  };
  const toggleSidebar = () =>
    setSidebarCollapsed((current) => {
      const next = !current;
      localStorage.setItem("xhnids-sidebar-collapsed", String(next));
      return next;
    });
  const saveSidebarWidth = (width: number) => {
    const next = clampSidebarWidth(width);
    sidebarWidthRef.current = next;
    setSidebarWidth(next);
    localStorage.setItem("xhnids-sidebar-width", String(next));
  };
  const startSidebarResize = (event: ReactPointerEvent<HTMLDivElement>) => {
    if (event.button !== 0 || sidebarCollapsed) return;
    event.preventDefault();
    event.currentTarget.setPointerCapture(event.pointerId);
    sidebarResizeStart.current = {
      pointerId: event.pointerId,
      x: event.clientX,
      width: sidebarWidth,
    };
    document.body.classList.add("sidebar-resizing");
  };
  const moveSidebarResize = (event: ReactPointerEvent<HTMLDivElement>) => {
    const start = sidebarResizeStart.current;
    if (!start || start.pointerId !== event.pointerId) return;
    const next = clampSidebarWidth(start.width + event.clientX - start.x);
    sidebarWidthRef.current = next;
    setSidebarWidth(next);
  };
  const finishSidebarResize = (event: ReactPointerEvent<HTMLDivElement>) => {
    const start = sidebarResizeStart.current;
    if (!start || start.pointerId !== event.pointerId) return;
    if (event.currentTarget.hasPointerCapture(event.pointerId)) {
      event.currentTarget.releasePointerCapture(event.pointerId);
    }
    sidebarResizeStart.current = null;
    document.body.classList.remove("sidebar-resizing");
    localStorage.setItem(
      "xhnids-sidebar-width",
      String(sidebarWidthRef.current),
    );
  };
  const resizeSidebarWithKeyboard = (
    event: ReactKeyboardEvent<HTMLDivElement>,
  ) => {
    let next = sidebarWidth;
    if (event.key === "ArrowLeft") next -= 10;
    else if (event.key === "ArrowRight") next += 10;
    else if (event.key === "Home") next = SIDEBAR_MIN_WIDTH;
    else if (event.key === "End") next = SIDEBAR_MAX_WIDTH;
    else return;
    event.preventDefault();
    saveSidebarWidth(next);
  };
  const openProfile = () => {
    setProfileDraft(profile);
    setError("");
    navigate("Profile");
  };
  const saveProfile = () => {
    if (profileDraft.name.trim().length < 2) {
      setError("Profile name must contain at least two characters.");
      return;
    }
    if (
      profileDraft.role.trim().length < 2 ||
      profileDraft.team.trim().length < 2
    ) {
      setError("Role and team are required.");
      return;
    }
    if (
      profileDraft.email &&
      !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(profileDraft.email)
    ) {
      setError("Enter a valid email address or leave it blank.");
      return;
    }
    const saved = {
      ...profileDraft,
      name: profileDraft.name.trim(),
      role: profileDraft.role.trim(),
      email: profileDraft.email.trim(),
      team: profileDraft.team.trim(),
      timezone: profileDraft.timezone.trim() || "Asia/Dhaka",
    };
    setProfile(saved);
    localStorage.setItem("xhnids-profile", JSON.stringify(saved));
    setFeedback("Local analyst profile saved on this browser.");
  };

  const copySensorCommand = async () => {
    const interfaceName = live?.interface || "Ethernet 3";
    const command = `powershell -ExecutionPolicy Bypass -File .\\scripts\\start_level2_machine_sensor.ps1 -InterfaceName "${interfaceName}"`;
    try {
      await navigator.clipboard.writeText(command);
      setFeedback("Privileged sensor command copied to the clipboard.");
    } catch {
      setError("Clipboard access was denied. Copy the command from the sensor setup dialog.");
    }
  };

  const refresh = useCallback(async (announce = false) => {
    setRefreshing(true);
    try {
      const responses = await Promise.all(
        [
          "/api/v1/sources/summary",
          "/api/v1/sources/flows?limit=200",
          "/api/v1/sources/interfaces",
          "/api/v1/sources/live/status",
          "/api/v1/alerts",
          "/api/v1/cases",
          "/api/v1/health",
          "/api/v1/features/status",
          "/api/v1/features/recent?limit=100",
          "/api/v1/recommendations",
          "/api/v1/models/status",
          "/api/v1/decisions/status",
          "/api/v1/decisions/snapshots/status",
          "/api/v1/decisions/snapshots?limit=5",
          "/api/v1/explanations/status",
          "/api/v1/pipeline/status",
          "/api/v1/analyst/status",
          "/api/v1/platform/status",
          "/api/v1/research/status",
        ].map((path) => fetch(`${API}${path}`)),
      );
      const failed = responses.find((r) => !r.ok);
      if (failed)
        throw new Error(`Dashboard API returned HTTP ${failed.status}`);
      const [
        s,
        f,
        i,
        l,
        a,
        c,
        h,
        featureStatus,
        featureRecent,
        recommendationStatus,
        modelStatus,
        decisionStatus,
        decisionSnapshotStatus,
        recentDecisionSnapshots,
        explanationStatus,
        pipelineStatus,
        analystStatus,
        platformStatus,
        researchStatus,
      ] = await Promise.all(responses.map((r) => r.json()));
      setSummary(s);
      setFlows(f);
      setInterfaces(i.interfaces || []);
      setLive(l);
      setAlerts(a);
      setCases(c);
      setHealth(h);
      setFeatureIntegrity(featureStatus);
      setFeatureRows(featureRecent.results || []);
      setRecommendations(recommendationStatus);
      setModelReadiness(modelStatus);
      setDecisionReadiness(decisionStatus);
      setSnapshotStatus(decisionSnapshotStatus);
      setDecisionSnapshots(recentDecisionSnapshots);
      setExplanationReadiness(explanationStatus);
      setPipelineReadiness(pipelineStatus);
      setAnalystReadiness(analystStatus);
      setPlatformReadiness(platformStatus);
      setResearchReadiness(researchStatus);
      setSelectedInterface(
        (current) =>
          current ||
          i.interfaces?.find((item: NetworkInterface) => item.name === l.interface)?.id ||
          i.interfaces?.find((item: NetworkInterface) => item.is_up)?.id ||
          i.interfaces?.[0]?.id ||
          "",
      );
      setError("");
      if (announce)
        setFeedback("Dashboard data refreshed from local NIDS services.");
    } catch (reason) {
      setError(
        reason instanceof Error
          ? reason.message
          : "Local dashboard API is unavailable.",
      );
    } finally {
      setRefreshing(false);
    }
  }, []);
  const startSensor = async () => {
    setBusy(true);
    setError("");
    try {
      const response = await fetch(`${API}/api/v1/sources/live/start`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          interface_id: live?.interface || selectedInterface || "Ethernet 3",
          capture_only: false,
        }),
      });
      const payload = (await response.json().catch(() => ({}))) as {
        detail?: string;
        message?: string;
      };
      if (!response.ok) {
        throw new Error(payload.detail || `Sensor start returned HTTP ${response.status}`);
      }
      setSensorSetupOpen(false);
      setFeedback(payload.message || "Windows UAC approval requested. Approve it to start packet capture.");
      window.setTimeout(() => void refresh(), 1500);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Unable to request privileged sensor start.");
    } finally {
      setBusy(false);
    }
  };
  useEffect(() => {
    void refresh();
    const timer = window.setInterval(() => void refresh(), 6000);
    return () => window.clearInterval(timer);
  }, [refresh]);

  useEffect(() => {
    if (page !== "Live Traffic") return;
    const controller = new AbortController();
    let interval = 0;
    const load = async () => {
      const params = new URLSearchParams({ limit: "500" });
      const search = trafficQuery.trim();
      if (search) params.set("search", search);
      if (protocol !== "all") params.set("protocol", protocol);
      if (origin !== "all") params.set("origin", origin);
      if (trafficWindow !== "all") {
        params.set(
          "since",
          new Date(
            Date.now() - trafficWindowMilliseconds[trafficWindow],
          ).toISOString(),
        );
      }
      setLiveFlowLoading(true);
      try {
        const response = await fetch(
          `${API}/api/v1/sources/flows?${params.toString()}`,
          { signal: controller.signal },
        );
        if (!response.ok)
          throw new Error(`Live traffic search returned HTTP ${response.status}`);
        setLiveFlowResults(await response.json());
      } catch (reason) {
        if (!controller.signal.aborted) {
          setError(
            reason instanceof Error
              ? reason.message
              : "Live traffic search is unavailable.",
          );
        }
      } finally {
        if (!controller.signal.aborted) setLiveFlowLoading(false);
      }
    };
    const initial = window.setTimeout(() => {
      void load();
      interval = window.setInterval(() => void load(), 6000);
    }, 250);
    return () => {
      window.clearTimeout(initial);
      if (interval) window.clearInterval(interval);
      controller.abort();
    };
  }, [page, trafficQuery, trafficWindow, protocol, origin]);

  const navigate = (name: PageName) => {
    setPage(name);
    setSidebarOpen(false);
    window.scrollTo({ top: 0, behavior: "smooth" });
  };
  const openSource = (mode: "machine" | "pcap" | "lab") => {
    setSourceMode(mode);
    setSourceOpen(true);
    setError("");
  };
  const selectFile = (file: File) => {
    setError("");
    setFeedback("");
    setPcapSummary(null);
    const n = file.name.toLowerCase();
    if (!n.endsWith(".pcap") && !n.endsWith(".pcapng")) {
      setPcapFile(null);
      setError("Choose a Wireshark .pcap or .pcapng file.");
      return;
    }
    if (!file.size) {
      setPcapFile(null);
      setError("The selected capture is empty.");
      return;
    }
    if (file.size > 64 * 1024 * 1024) {
      setPcapFile(null);
      setError("The selected capture exceeds the 64 MiB limit.");
      return;
    }
    setPcapFile(file);
  };

  const uploadPcap = async () => {
    if (!pcapFile) {
      setError("Select a packet capture before importing.");
      return;
    }
    setBusy(true);
    setError("");
    try {
      const params = new URLSearchParams({
        filename: pcapFile.name,
        auto_ingest: "true",
        source_id: "SRC-PCAP-UI",
      });
      const response = await fetch(
        `${API}/api/v1/sources/pcap/upload-binary?${params}`,
        {
          method: "POST",
          headers: { "Content-Type": "application/octet-stream" },
          body: pcapFile,
        },
      );
      if (!response.ok) {
        const body = await response.json().catch(() => null);
        throw new Error(
          apiError(body, `Import failed with HTTP ${response.status}`),
        );
      }
      const data = await response.json();
      setPcapSummary(data.parsed_summary);
      setFeedback(
        `${pcapFile.name} verified: ${data.parsed_summary.packet_count} packets, ${data.parsed_summary.flow_count} flows, ${data.ingest_result?.inserted ?? 0} inserted.`,
      );
      await refresh();
    } catch (reason) {
      setError(
        reason instanceof Error ? reason.message : "Packet import failed.",
      );
    } finally {
      setBusy(false);
    }
  };
  const sampleConnections = async () => {
    setBusy(true);
    setError("");
    try {
      const response = await fetch(`${API}/api/v1/sources/live/capture`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          interface_id: selectedInterface || null,
          max_samples: sampleSize,
          auto_ingest: true,
        }),
      });
      if (!response.ok)
        throw new Error(
          `Connection sampling failed with HTTP ${response.status}`,
        );
      const data = await response.json();
      setFeedback(
        `Imported ${data.sampled_flows_count} current connection records from ${data.interface}.`,
      );
      setSourceOpen(false);
      await refresh();
    } catch (reason) {
      setError(
        reason instanceof Error
          ? reason.message
          : "Connection sampling failed.",
      );
    } finally {
      setBusy(false);
    }
  };
  const safeSample = async () => {
    setBusy(true);
    setError("");
    try {
      const bytes = new Uint8Array([
        0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff,
        0, 0, 1, 0, 0, 0, 0, 0, 0, 0x65, 0, 0, 0, 0, 0x36, 0, 0, 0, 0x36, 0, 0,
        0, 0, 0x11, 0x22, 0x33, 0x44, 0x55, 0, 0x55, 0x44, 0x33, 0x22, 0x11, 8,
        0, 0x45, 0, 0, 0x28, 0, 1, 0x40, 0, 0x40, 6, 0, 0, 0xc0, 0xa8, 0, 0x65,
        10, 0, 0, 1, 0xd0, 0, 1, 0xbb, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 2, 0x20, 0,
        0, 0, 0, 0,
      ]);
      const binary = Array.from(bytes, (b) => String.fromCharCode(b)).join("");
      const response = await fetch(`${API}/api/v1/sources/pcap/upload`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          filename: "authorized_benchmark_sample.pcap",
          file_base64: btoa(binary),
          auto_ingest: true,
          source_id: "SRC-SAFE-SAMPLE",
        }),
      });
      if (!response.ok)
        throw new Error(`Sample import failed with HTTP ${response.status}`);
      const data = await response.json();
      setPcapSummary(data.parsed_summary);
      setFeedback(
        `Authorized sample verified with ${data.parsed_summary.flow_count} normalized flow.`,
      );
      setSourceOpen(false);
      await refresh();
    } catch (reason) {
      setError(
        reason instanceof Error ? reason.message : "Sample import failed.",
      );
    } finally {
      setBusy(false);
    }
  };
  const validateLab = async () => {
    setBusy(true);
    setError("");
    try {
      const response = await fetch(`${API}/api/v1/sources/lab/validate`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          scenario: {
            scenario_id: "LAB-VALIDATION-001",
            name: "Isolated validation range",
            network: "isolated_only",
            allowed_targets: ["10.10.10.10"],
            truth_source: "local_sensor_and_flow_logs",
            max_duration_seconds: 60,
            requires_approval: true,
            schema_version: "1.0",
          },
        }),
      });
      if (!response.ok)
        throw new Error(
          `Scenario validation failed with HTTP ${response.status}`,
        );
      const data = await response.json();
      if (!data.valid) {
        setError(`Scenario rejected: ${(data.errors || []).join(", ")}`);
        return;
      }
      setFeedback("Isolated lab scenario passed safety validation.");
      setSourceOpen(false);
    } catch (reason) {
      setError(
        reason instanceof Error
          ? reason.message
          : "Scenario validation failed.",
      );
    } finally {
      setBusy(false);
    }
  };
  const submitChecklist = async () => {
    setBusy(true);
    setError("");
    try {
      const response = await fetch(
        `${API}/api/v1/sources/hardware-checklist/validate`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(checklist),
        },
      );
      if (!response.ok)
        throw new Error(`Checklist failed with HTTP ${response.status}`);
      const data = await response.json();
      setFeedback(
        data.complete
          ? "Collection hardware checklist is complete."
          : `Checklist needs attention: ${data.missing_items.join(", ")}.`,
      );
      setChecklistOpen(false);
    } catch (reason) {
      setError(
        reason instanceof Error
          ? reason.message
          : "Checklist validation failed.",
      );
    } finally {
      setBusy(false);
    }
  };
  const createCase = async (alert: AlertRecord) => {
    setBusy(true);
    setError("");
    try {
      const response = await fetch(`${API}/api/v1/cases`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          title: `Investigate: ${alert.title}`,
          priority: alert.severity,
          alert_id: alert.id,
          actor: "local-analyst",
        }),
      });
      if (!response.ok)
        throw new Error(`Case creation failed with HTTP ${response.status}`);
      setFeedback(`Investigation created from detection #${alert.id}.`);
      setSelectedAlert(null);
      await refresh();
      navigate("Investigations");
    } catch (reason) {
      setError(
        reason instanceof Error ? reason.message : "Case creation failed.",
      );
    } finally {
      setBusy(false);
    }
  };
  const loadCase = async (caseId: number) => {
    setCaseLoading(true);
    setError("");
    try {
      const response = await fetch(`${API}/api/v1/cases/${caseId}`);
      if (!response.ok)
        throw new Error(
          `Investigation could not be loaded (HTTP ${response.status}).`,
        );
      const detail: CaseDetail = await response.json();
      setSelectedCase(detail);
      setCaseStatus(detail.status as "open" | "investigating" | "closed");
      setCaseOwner(detail.owner || "");
      setReviewNotes("");
    } catch (reason) {
      setError(
        reason instanceof Error
          ? reason.message
          : "Investigation could not be loaded.",
      );
    } finally {
      setCaseLoading(false);
    }
  };
  const updateCase = async () => {
    if (!selectedCase) return;
    setBusy(true);
    setError("");
    try {
      const response = await fetch(`${API}/api/v1/cases/${selectedCase.id}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          status: caseStatus,
          owner: caseOwner.trim() || null,
          actor: "local-analyst",
        }),
      });
      if (!response.ok) {
        const body = await response.json().catch(() => null);
        throw new Error(
          apiError(
            body,
            `Investigation update failed with HTTP ${response.status}`,
          ),
        );
      }
      setFeedback(
        `Investigation CASE-${String(selectedCase.id).padStart(4, "0")} updated.`,
      );
      await refresh();
      await loadCase(selectedCase.id);
    } catch (reason) {
      setError(
        reason instanceof Error
          ? reason.message
          : "Investigation update failed.",
      );
    } finally {
      setBusy(false);
    }
  };
  const deleteCase = async () => {
    if (!caseDeleteTarget) return;
    const target = caseDeleteTarget;
    setBusy(true);
    setError("");
    try {
      const response = await fetch(`${API}/api/v1/cases/${target.id}`, {
        method: "DELETE",
      });
      if (!response.ok) {
        const body = await response.json().catch(() => null);
        throw new Error(
          apiError(body, `Investigation deletion failed with HTTP ${response.status}`),
        );
      }
      setCases((current) => current.filter((item) => item.id !== target.id));
      setCaseDeleteTarget(null);
      if (selectedCase?.id === target.id) setSelectedCase(null);
      setFeedback(`Investigation CASE-${String(target.id).padStart(4, "0")} deleted.`);
    } catch (reason) {
      setError(
        reason instanceof Error ? reason.message : "Investigation deletion failed.",
      );
    } finally {
      setBusy(false);
    }
  };
  const addCaseReview = async () => {
    if (!selectedCase) return;
    if (reviewer.trim().length < 2) {
      setError("Reviewer name must contain at least two characters.");
      return;
    }
    if (reviewNotes.trim().length < 5) {
      setError("Review notes must contain at least five characters.");
      return;
    }
    setBusy(true);
    setError("");
    try {
      const response = await fetch(
        `${API}/api/v1/cases/${selectedCase.id}/labels`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            label: reviewLabel,
            reviewer: reviewer.trim(),
            notes: reviewNotes.trim(),
          }),
        },
      );
      if (!response.ok) {
        const body = await response.json().catch(() => null);
        throw new Error(
          apiError(
            body,
            `Review could not be saved (HTTP ${response.status}).`,
          ),
        );
      }
      setFeedback(
        `Analyst verdict recorded for CASE-${String(selectedCase.id).padStart(4, "0")}.`,
      );
      setReviewNotes("");
      await loadCase(selectedCase.id);
    } catch (reason) {
      setError(
        reason instanceof Error ? reason.message : "Review could not be saved.",
      );
    } finally {
      setBusy(false);
    }
  };

  const trafficQ = trafficQuery.trim().toLowerCase(),
    featureQ = featureQuery.trim().toLowerCase(),
    detectionQ = detectionQuery.trim().toLowerCase(),
    sensorQ = sensorQuery.trim().toLowerCase(),
    caseQ = caseQuery.trim().toLowerCase(),
    packetQ = packetQuery.trim().toLowerCase();
  const filteredFlows = useMemo(
    () =>
      liveFlowResults.filter(
        (f) =>
          (!trafficQ ||
            `${f.event_id} ${f.src_ip} ${f.dst_ip} ${f.src_port} ${f.dst_port} ${f.sensor_id}`
              .toLowerCase()
              .includes(trafficQ)) &&
          isWithinWindow(f.timestamp, trafficWindow) &&
          (protocol === "all" || f.protocol.toLowerCase() === protocol) &&
          (origin === "all" || f.origin.toLowerCase() === origin),
      ),
    [liveFlowResults, trafficQ, trafficWindow, protocol, origin],
  );
  const filteredFeatureRows = useMemo(
    () =>
      featureRows.filter(
        (row) =>
          (!featureQ ||
            `${row.event_id} ${row.sensor_id} ${row.decoder} ${row.flow.src_ip} ${row.flow.dst_ip} ${row.flow.protocol}`
              .toLowerCase()
              .includes(featureQ)) &&
          isWithinWindow(row.timestamp, featureWindow),
      ),
    [featureRows, featureQ, featureWindow],
  );
  const intelligenceProjection = useMemo(() => {
    const sourceFlows = flows
      .filter((flow) => flow.origin !== "fixture")
      .filter((flow) => isWithinWindow(flow.timestamp, graphWindow))
      .slice(0, 160);
    const degree = new Map<string, number>();
    const relationships = new Map<string, { id: string; src_ip: string; dst_ip: string; flow_count: number; bytes: number; representative: FlowRecord }>();
    sourceFlows.forEach((flow) => {
      degree.set(flow.src_ip, (degree.get(flow.src_ip) || 0) + 1);
      degree.set(flow.dst_ip, (degree.get(flow.dst_ip) || 0) + 1);
      const id = `${flow.src_ip}→${flow.dst_ip}`;
      const existing = relationships.get(id);
      if (existing) {
        existing.flow_count += 1;
        existing.bytes += (flow.bytes_orig || 0) + (flow.bytes_resp || 0);
      } else {
        relationships.set(id, {
          id,
          src_ip: flow.src_ip,
          dst_ip: flow.dst_ip,
          flow_count: 1,
          bytes: (flow.bytes_orig || 0) + (flow.bytes_resp || 0),
          representative: flow,
        });
      }
    });
    const nodeIds = [...degree.entries()]
      .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
      .slice(0, 24)
      .map(([id]) => id);
    const nodeSet = new Set(nodeIds);
    const edges = [...relationships.values()]
      .filter((edge) => nodeSet.has(edge.src_ip) && nodeSet.has(edge.dst_ip))
      .sort((left, right) => right.flow_count - left.flow_count || right.bytes - left.bytes || left.id.localeCompare(right.id))
      .slice(0, 56);
    const positions = new Map<string, { x: number; y: number }>();
    nodeIds.forEach((id, index) => {
      const angle = (index / Math.max(1, nodeIds.length)) * Math.PI * 2;
      const ring = 105 + ((index * 47) % 85);
      positions.set(id, {
        x: GRAPH_WIDTH / 2 + Math.cos(angle) * ring,
        y: GRAPH_HEIGHT / 2 + Math.sin(angle) * ring * 0.7,
      });
    });
    for (let iteration = 0; iteration < 100; iteration += 1) {
      const forces = new Map(nodeIds.map((id) => [id, { x: 0, y: 0 }]));
      for (let leftIndex = 0; leftIndex < nodeIds.length; leftIndex += 1) {
        for (let rightIndex = leftIndex + 1; rightIndex < nodeIds.length; rightIndex += 1) {
          const left = positions.get(nodeIds[leftIndex])!;
          const right = positions.get(nodeIds[rightIndex])!;
          const dx = left.x - right.x;
          const dy = left.y - right.y;
          const distanceSquared = Math.max(550, dx * dx + dy * dy);
          const force = 3300 / distanceSquared;
          const distance = Math.sqrt(distanceSquared);
          const fx = (dx / distance) * force;
          const fy = (dy / distance) * force;
          forces.get(nodeIds[leftIndex])!.x += fx;
          forces.get(nodeIds[leftIndex])!.y += fy;
          forces.get(nodeIds[rightIndex])!.x -= fx;
          forces.get(nodeIds[rightIndex])!.y -= fy;
        }
      }
      edges.forEach((edge) => {
        const source = positions.get(edge.src_ip)!;
        const target = positions.get(edge.dst_ip)!;
        const dx = target.x - source.x;
        const dy = target.y - source.y;
        const distance = Math.max(1, Math.hypot(dx, dy));
        const desired = 118 + Math.min(72, edge.flow_count * 4);
        const force = (distance - desired) * 0.008;
        const fx = (dx / distance) * force;
        const fy = (dy / distance) * force;
        forces.get(edge.src_ip)!.x += fx;
        forces.get(edge.src_ip)!.y += fy;
        forces.get(edge.dst_ip)!.x -= fx;
        forces.get(edge.dst_ip)!.y -= fy;
      });
      nodeIds.forEach((id) => {
        const position = positions.get(id)!;
        const force = forces.get(id)!;
        position.x = Math.min(GRAPH_WIDTH - 30, Math.max(30, position.x + force.x + (GRAPH_WIDTH / 2 - position.x) * 0.0015));
        position.y = Math.min(GRAPH_HEIGHT - 35, Math.max(35, position.y + force.y + (GRAPH_HEIGHT / 2 - position.y) * 0.0015));
      });
    }
    const nodes = nodeIds.map((id) => ({
      id,
      ...positions.get(id)!,
      count: degree.get(id) || 0,
    }));
    const nodeMap = new Map(nodes.map((node) => [node.id, node]));
    return { flows: sourceFlows, nodes, nodeMap, edges };
  }, [flows, graphWindow]);
  const positionedGraphNodes = useMemo(
    () => intelligenceProjection.nodes.map((node) => ({ ...node, ...graphNodePositions[node.id] })),
    [intelligenceProjection.nodes, graphNodePositions],
  );
  const positionedGraphNodeMap = useMemo(
    () => new Map(positionedGraphNodes.map((node) => [node.id, node])),
    [positionedGraphNodes],
  );
  const graphPointerPosition = (event: ReactPointerEvent<SVGGElement>) => {
    const bounds = graphSvgRef.current?.getBoundingClientRect();
    if (!bounds) return null;
    return {
      x: Math.min(GRAPH_WIDTH - 24, Math.max(24, ((event.clientX - bounds.left) / bounds.width) * GRAPH_WIDTH)),
      y: Math.min(GRAPH_HEIGHT - 26, Math.max(26, ((event.clientY - bounds.top) / bounds.height) * GRAPH_HEIGHT)),
    };
  };
  const startGraphNodeDrag = (event: ReactPointerEvent<SVGGElement>, nodeId: string) => {
    if (event.button !== 0) return;
    event.preventDefault();
    event.stopPropagation();
    const position = graphPointerPosition(event);
    if (!position) return;
    event.currentTarget.setPointerCapture(event.pointerId);
    graphDragRef.current = { nodeId, pointerId: event.pointerId };
    setGraphNodePositions((current) => ({ ...current, [nodeId]: position }));
  };
  const moveGraphNode = (event: ReactPointerEvent<SVGGElement>) => {
    const drag = graphDragRef.current;
    if (!drag || drag.pointerId !== event.pointerId) return;
    const position = graphPointerPosition(event);
    if (!position) return;
    setGraphNodePositions((current) => ({ ...current, [drag.nodeId]: position }));
  };
  const finishGraphNodeDrag = (event: ReactPointerEvent<SVGGElement>) => {
    const drag = graphDragRef.current;
    if (!drag || drag.pointerId !== event.pointerId) return;
    if (event.currentTarget.hasPointerCapture(event.pointerId)) {
      event.currentTarget.releasePointerCapture(event.pointerId);
    }
    graphDragRef.current = null;
    lastGraphDragAt.current = Date.now();
    setGraphNodePositions((current) => {
      localStorage.setItem("xhnids-topology-node-positions", JSON.stringify(current));
      return current;
    });
  };
  const resetGraphLayout = () => {
    setGraphNodePositions({});
    localStorage.removeItem("xhnids-topology-node-positions");
  };
  const filteredAlerts = useMemo(
    () =>
      alerts.filter(
        (a) =>
          (!detectionQ ||
            `${a.title} ${a.sensor_id} ${a.signature_id || ""} ${a.source_type}`
              .toLowerCase()
              .includes(detectionQ)) &&
          isWithinWindow(a.event_time, detectionWindow) &&
          (detectionSeverity === "all" ||
            a.severity.toLowerCase() === detectionSeverity) &&
          (detectionStatus === "all" ||
            a.status.toLowerCase() === detectionStatus),
      ),
    [
      alerts,
      detectionQ,
      detectionWindow,
      detectionSeverity,
      detectionStatus,
    ],
  );
  const filteredCases = useMemo(
    () =>
      cases.filter(
        (c) =>
          (!caseQ ||
            `${c.id} ${c.title} ${c.owner || ""} ${c.status} ${c.priority}`
              .toLowerCase()
              .includes(caseQ)) &&
          isWithinWindow(c.updated_at || c.created_at, caseWindow) &&
          (caseFilterStatus === "all" ||
            c.status.toLowerCase() === caseFilterStatus) &&
          (casePriority === "all" ||
            c.priority.toLowerCase() === casePriority),
      ),
    [
      cases,
      caseQ,
      caseWindow,
      caseFilterStatus,
      casePriority,
    ],
  );
  const filteredInterfaces = useMemo(
    () =>
      interfaces.filter(
        (networkInterface) =>
          (!sensorQ ||
            `${networkInterface.name} ${networkInterface.description} ${networkInterface.ip_address} ${networkInterface.mac_address}`
              .toLowerCase()
              .includes(sensorQ)) &&
          (sensorStatus === "all" ||
            (sensorStatus === "up"
              ? networkInterface.is_up
              : !networkInterface.is_up)),
      ),
    [interfaces, sensorQ, sensorStatus],
  );
  const machineInterfaceOptions = useMemo(
    () =>
      [...interfaces]
        .sort((left, right) => {
          const leftActive = left.name === live?.interface ? 1 : 0;
          const rightActive = right.name === live?.interface ? 1 : 0;
          if (leftActive !== rightActive) return rightActive - leftActive;
          if (left.is_up !== right.is_up) return Number(right.is_up) - Number(left.is_up);
          return left.name.localeCompare(right.name);
        })
        .map((networkInterface) => ({
          value: networkInterface.id,
          label: `${networkInterface.name} — ${networkInterface.ip_address || "No IP"}${networkInterface.name === live?.interface ? " · active sensor" : ""}`,
        })),
    [interfaces, live?.interface],
  );
  const filteredPacketFlows = useMemo(
    () =>
      flows.filter(
        (flow) =>
          flow.origin === "pcap" &&
          (!packetQ ||
            `${flow.event_id} ${flow.src_ip} ${flow.dst_ip} ${flow.src_port} ${flow.dst_port}`
              .toLowerCase()
              .includes(packetQ)) &&
          isWithinWindow(flow.timestamp, packetWindow),
      ),
    [flows, packetQ, packetWindow],
  );

  useEffect(
    () => setTrafficPage(1),
    [trafficQuery, trafficWindow, protocol, origin],
  );
  useEffect(
    () => setDetectionPage(1),
    [detectionQuery, detectionWindow, detectionSeverity, detectionStatus],
  );
  useEffect(() => setSensorPage(1), [sensorQuery, sensorStatus]);
  useEffect(
    () => setCasePage(1),
    [caseQuery, caseWindow, caseFilterStatus, casePriority],
  );
  useEffect(() => setPacketPage(1), [packetQuery, packetWindow]);

  const criticalAlerts = alerts.filter((a) =>
      ["critical", "high"].includes(a.severity.toLowerCase()),
    ).length,
    sensorEvents =
      (live?.last_processed?.zeek_inserted || 0) +
      (live?.last_processed?.suricata_flows_inserted || 0);
  const trafficWindowLabel =
      trafficWindowOptions.find((option) => option.value === trafficWindow)
        ?.label || "All",
    windowedFlows =
      trafficWindow === "all"
        ? flows
        : flows.filter((flow) => {
            const observedAt = new Date(flow.timestamp).getTime();
            return (
              Number.isFinite(observedAt) &&
              observedAt >=
                Date.now() - trafficWindowMilliseconds[trafficWindow]
            );
          }),
    windowTrafficBytes = windowedFlows.reduce(
      (total, flow) =>
        total + (flow.bytes_orig || 0) + (flow.bytes_resp || 0),
      0,
    );
  const chartData = windowedFlows
      .slice(0, 36)
      .reverse()
      .map((f) => ({
        time:
          trafficWindow === "all" || trafficWindow === "7d"
            ? fmtDate(f.timestamp)
            : fmtTime(f.timestamp),
        inbound: f.bytes_resp || 0,
        outbound: f.bytes_orig || 0,
      })),
    protocolData = Object.entries(summary?.protocols || {}).map(
      ([name, value]) => ({ name: name.toUpperCase(), value: Number(value) }),
    );

  const overviewIntelligence = useMemo(() => {
    const endpointStats = new Map<
      string,
      { address: string; flows: number; bytes: number }
    >();
    const serviceStats = new Map<
      number,
      { port: number; flows: number; bytes: number }
    >();

    flows.forEach((flow) => {
      const bytes = (flow.bytes_orig || 0) + (flow.bytes_resp || 0);
      const endpoint = endpointStats.get(flow.src_ip) || {
        address: flow.src_ip,
        flows: 0,
        bytes: 0,
      };
      endpoint.flows += 1;
      endpoint.bytes += bytes;
      endpointStats.set(flow.src_ip, endpoint);

      if (Number.isFinite(flow.dst_port) && flow.dst_port > 0) {
        const service = serviceStats.get(flow.dst_port) || {
          port: flow.dst_port,
          flows: 0,
          bytes: 0,
        };
        service.flows += 1;
        service.bytes += bytes;
        serviceStats.set(flow.dst_port, service);
      }
    });

    return {
      topEndpoints: [...endpointStats.values()]
        .sort((left, right) => right.bytes - left.bytes)
        .slice(0, 5),
      topServices: [...serviceStats.values()]
        .sort((left, right) => right.flows - left.flows)
        .slice(0, 5),
      recentLiveFlows: flows
        .filter((flow) => flow.origin === "sensor")
        .sort(
          (left, right) =>
            new Date(right.timestamp).getTime() -
            new Date(left.timestamp).getTime(),
        )
        .slice(0, 8),
    };
  }, [flows]);

  const flowTable = (sourceRows: FlowRecord[], limit?: number) => {
    const rows =
      typeof limit === "number" ? sourceRows.slice(0, limit) : sourceRows;
    return (
      <div className="table-scroll">
        <table>
          <thead>
            <tr>
              <th>Time</th>
              <th>Source</th>
              <th>Destination</th>
              <th>Protocol</th>
              <th>Origin</th>
              <th>Volume</th>
              <th>Sensor</th>
              <th>
                <span className="sr-only">Actions</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {rows.map((flow) => (
              <tr key={flow.id}>
                <td className="nowrap muted">{fmtTime(flow.timestamp)}</td>
                <td className="mono">
                  {flow.src_ip}:{flow.src_port ?? "—"}
                </td>
                <td className="mono">
                  {flow.dst_ip}:{flow.dst_port ?? "—"}
                </td>
                <td>
                  <Pill
                    tone={
                      flow.protocol.toLowerCase() === "tcp" ? "blue" : "amber"
                    }
                  >
                    {flow.protocol.toUpperCase()}
                  </Pill>
                </td>
                <td>
                  {flow.origin === "pcap"
                    ? "Packet capture"
                    : flow.origin === "sensor"
                      ? "Live machine"
                      : flow.origin}
                </td>
                <td>
                  {fmtBytes((flow.bytes_orig || 0) + (flow.bytes_resp || 0))}
                </td>
                <td className="muted">{flow.sensor_id}</td>
                <td>
                  <button
                    className="table-action"
                    onClick={() => setSelectedFlow(flow)}
                  >
                    Inspect <ChevronRight size={14} />
                  </button>
                </td>
              </tr>
            ))}
            {!rows.length && (
              <tr>
                <td colSpan={8}>
                  <Empty
                    icon={Network}
                    title="No matching traffic"
                    copy="Adjust the filters or connect an authorized traffic source."
                  />
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    );
  };

  const overview = (
    <>
      <section className="welcome-panel">
        <div>
          <span className="eyebrow">Live defense posture</span>
          <h2>
            {live?.active
              ? "Packet monitoring is active"
              : "Packet sensor needs attention"}
          </h2>
          <p>
            {live?.active
              ? `${live.interface} is capturing full packets in ${live.segment_seconds}-second segments. Zeek and Suricata process each completed segment.`
              : "Fresh rotating packet segments were not detected."}
          </p>
        </div>
        <div className="welcome-actions">
          <button
            className="button primary"
            onClick={() => navigate("Live Traffic")}
          >
            Explore traffic <ArrowRight size={16} />
          </button>
          <button
            className="button secondary"
            onClick={() => openSource("pcap")}
          >
            <UploadCloud size={16} />
            Import PCAP
          </button>
        </div>
      </section>
      <section className="kpi-grid" aria-label="Key security metrics">
        <Kpi
          label="Observed flows"
          value={(summary?.total_flows || flows.length).toLocaleString()}
          detail={`${(summary?.flows_by_origin.pcap || 0).toLocaleString()} from packet evidence`}
          icon={Activity}
        />
        <Kpi
          label="Security detections"
          value={alerts.length}
          detail={
            criticalAlerts
              ? `${criticalAlerts} high priority`
              : "No high-priority evidence"
          }
          icon={ShieldAlert}
          tone={criticalAlerts ? "red" : "green"}
        />
        <Kpi
          label="Packet sensor"
          value={live?.active ? "Online" : "Offline"}
          detail={live?.interface || "No interface reported"}
          icon={Radio}
          tone={live?.active ? "green" : "red"}
        />
        <Kpi
          label="Open investigations"
          value={cases.filter((c) => c.status !== "closed").length}
          detail={`${cases.length} total cases`}
          icon={FileSearch}
          tone="purple"
        />
      </section>
      <section className="dashboard-grid">
        <article className="panel">
          <div className="panel-header">
            <div>
              <span className="panel-kicker">Traffic volume</span>
              <h3>Recent network activity</h3>
            </div>
            <div className="traffic-panel-actions">
              <div className="traffic-range-control">
                <Clock3 size={15} aria-hidden="true" />
                <RoundedSelect
                  id="traffic-time-window"
                  ariaLabel="Traffic chart time range"
                  value={trafficWindow}
                  options={trafficWindowOptions}
                  onChange={(value) =>
                    setTrafficWindow(value as TrafficWindow)
                  }
                />
              </div>
              <button
                className="text-button"
                onClick={() => navigate("Live Traffic")}
              >
                View traffic <ArrowRight size={14} />
              </button>
            </div>
          </div>
          <div className="chart-wrap">
            {chartData.length ? (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart
                  data={chartData}
                  margin={{ top: 12, right: 8, left: -22, bottom: 0 }}
                >
                  <defs>
                    <linearGradient id="inbound" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stopColor="#1456e8" stopOpacity=".24" />
                      <stop offset="100%" stopColor="#1456e8" stopOpacity="0" />
                    </linearGradient>
                    <linearGradient id="outbound" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stopColor="#14b8a6" stopOpacity=".2" />
                      <stop offset="100%" stopColor="#14b8a6" stopOpacity="0" />
                    </linearGradient>
                  </defs>
                  <CartesianGrid stroke="#e7eaf0" vertical={false} />
                  <XAxis
                    dataKey="time"
                    tick={{ fill: "#758195", fontSize: 11 }}
                    axisLine={false}
                    tickLine={false}
                    minTickGap={34}
                  />
                  <YAxis
                    tick={{ fill: "#758195", fontSize: 11 }}
                    axisLine={false}
                    tickLine={false}
                  />
                  <Tooltip
                    contentStyle={{
                      border: "1px solid #e0e5ed",
                      borderRadius: 10,
                    }}
                  />
                  <Area
                    type="monotone"
                    dataKey="inbound"
                    stroke="#1456e8"
                    strokeWidth={2}
                    fill="url(#inbound)"
                    name="Inbound bytes"
                  />
                  <Area
                    type="monotone"
                    dataKey="outbound"
                    stroke="#14b8a6"
                    strokeWidth={2}
                    fill="url(#outbound)"
                    name="Outbound bytes"
                  />
                </AreaChart>
              </ResponsiveContainer>
            ) : (
              <Empty
                icon={Activity}
                title={
                  flows.length
                    ? `No traffic in ${trafficWindowLabel.toLowerCase()}`
                    : "Awaiting traffic"
                }
                copy={
                  flows.length
                    ? "Choose a wider time range or wait for new network activity."
                    : "Connect a traffic source to populate the activity chart."
                }
              />
            )}
          </div>
          <div className="chart-legend">
            <span>
              <i className="legend-dot blue" />
              Inbound
            </span>
            <span>
              <i className="legend-dot teal" />
              Outbound
            </span>
            <strong>
              {fmtBytes(windowTrafficBytes)} · {trafficWindowLabel}
            </strong>
          </div>
        </article>
        <article className="panel sensor-summary">
          <div className="panel-header">
            <div>
              <span className="panel-kicker">Collection</span>
              <h3>Sensor health</h3>
            </div>
            <Pill tone={live?.active ? "green" : "red"}>
              {live?.active ? "Healthy" : "Attention"}
            </Pill>
          </div>
          <div className="sensor-hero">
            <div className={`sensor-ring ${live?.active ? "online" : ""}`}>
              <Radio size={26} />
            </div>
            <div>
              <strong>{live?.interface || "Packet sensor"}</strong>
              <span>
                {live?.capture_mode?.replace(/_/g, " ") || "No capture mode"}
              </span>
            </div>
          </div>
          <dl className="detail-list">
            <div>
              <dt>Rotation</dt>
              <dd>{live?.segment_seconds || 0}s segments</dd>
            </div>
            <div>
              <dt>Retained</dt>
              <dd>
                {live?.segments_present || 0} / {live?.retention_segments || 0}
              </dd>
            </div>
            <div>
              <dt>Last processed</dt>
              <dd>{fmtTime(live?.last_processed?.processed_utc)}</dd>
            </div>
            <div>
              <dt>Parsed events</dt>
              <dd>{sensorEvents.toLocaleString()}</dd>
            </div>
          </dl>
          <button
            className="button secondary full"
            onClick={() => navigate("Sensors")}
          >
            Open sensor details <ArrowRight size={15} />
          </button>
        </article>
      </section>
      <section className="overview-intelligence-grid">
        <article className="panel">
          <div className="panel-header">
            <div>
              <span className="panel-kicker">Current sample</span>
              <h3>Top source endpoints</h3>
              <p>Highest observed byte volume in the latest dashboard window.</p>
            </div>
            <Network size={19} />
          </div>
          <div className="ranked-metrics">
            {overviewIntelligence.topEndpoints.map((endpoint, index) => {
              const maximum = overviewIntelligence.topEndpoints[0]?.bytes || 1;
              return (
                <div className="ranked-metric" key={endpoint.address}>
                  <div>
                    <span>{String(index + 1).padStart(2, "0")}</span>
                    <strong className="mono">{endpoint.address}</strong>
                    <small>{endpoint.flows} flows</small>
                    <b>{fmtBytes(endpoint.bytes)}</b>
                  </div>
                  <i>
                    <span style={{ width: `${Math.max(5, (endpoint.bytes / maximum) * 100)}%` }} />
                  </i>
                </div>
              );
            })}
            {!overviewIntelligence.topEndpoints.length && (
              <Empty icon={Network} title="No endpoints observed" copy="Live endpoint activity will appear here." />
            )}
          </div>
        </article>
        <article className="panel">
          <div className="panel-header">
            <div>
              <span className="panel-kicker">Service exposure</span>
              <h3>Top destination services</h3>
              <p>Most frequently contacted destination ports in recent flows.</p>
            </div>
            <BarChart3 size={19} />
          </div>
          <div className="ranked-metrics service-metrics">
            {overviewIntelligence.topServices.map((service, index) => {
              const maximum = overviewIntelligence.topServices[0]?.flows || 1;
              return (
                <div className="ranked-metric" key={service.port}>
                  <div>
                    <span>{String(index + 1).padStart(2, "0")}</span>
                    <strong>{serviceName(service.port)}</strong>
                    <small className="mono">TCP/UDP {service.port}</small>
                    <b>{service.flows} flows</b>
                  </div>
                  <i>
                    <span style={{ width: `${Math.max(5, (service.flows / maximum) * 100)}%` }} />
                  </i>
                </div>
              );
            })}
            {!overviewIntelligence.topServices.length && (
              <Empty icon={BarChart3} title="No services observed" copy="Destination service activity will appear here." />
            )}
          </div>
        </article>
      </section>
      <section className="dashboard-grid lower-grid">
        <article className="panel">
          <div className="panel-header">
            <div>
              <span className="panel-kicker">Threat evidence</span>
              <h3>Recent detections</h3>
            </div>
            <button
              className="text-button"
              onClick={() => navigate("Detections")}
            >
              View all <ArrowRight size={14} />
            </button>
          </div>
          <div className="compact-list">
            {alerts.slice(0, 5).map((a) => (
              <div className="compact-row" key={a.id}>
                <i className={`severity-mark ${a.severity.toLowerCase()}`} />
                <div>
                  <strong>{a.title}</strong>
                  <span>
                    {a.sensor_id} · {fmtDate(a.event_time)}
                  </span>
                </div>
                <Pill
                  tone={
                    ["high", "critical"].includes(a.severity.toLowerCase())
                      ? "red"
                      : "amber"
                  }
                >
                  {a.severity}
                </Pill>
                <button
                  className="icon-button compact-row-action"
                  aria-label={`View detection ${a.id}`}
                  title="View detection details"
                  onClick={() => setSelectedAlert(a)}
                >
                  <Eye size={15} />
                </button>
              </div>
            ))}
            {!alerts.length && (
              <Empty
                icon={ShieldCheck}
                title="No detections recorded"
                copy="Suricata evidence will appear here when a signature matches."
              />
            )}
          </div>
        </article>
        <article className="panel">
          <div className="panel-header">
            <div>
              <span className="panel-kicker">Composition</span>
              <h3>Protocol distribution</h3>
            </div>
          </div>
          <div className="protocol-content">
            <div className="protocol-chart">
              {protocolData.length && (
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={protocolData}
                      dataKey="value"
                      innerRadius={52}
                      outerRadius={72}
                      paddingAngle={3}
                    >
                      {protocolData.map((item, index) => (
                        <Cell
                          key={item.name}
                          aria-label={`${item.name}: ${item.value.toLocaleString()} flows`}
                          fill={
                            ["#1456e8", "#14b8a6", "#f59e0b", "#8b5cf6"][
                              index % 4
                            ]
                          }
                        />
                      ))}
                    </Pie>
                    <Tooltip />
                  </PieChart>
                </ResponsiveContainer>
              )}
              <div className="donut-center">
                <strong>
                  {protocolData
                    .reduce((n, i) => n + i.value, 0)
                    .toLocaleString()}
                </strong>
                <span>flows</span>
              </div>
            </div>
            <div className="protocol-legend">
              {protocolData.map((item, index) => (
                <div key={item.name}>
                  <i
                    style={{
                      background: ["#1456e8", "#14b8a6", "#f59e0b", "#8b5cf6"][
                        index % 4
                      ],
                    }}
                  />
                  <span>{item.name}</span>
                  <strong>{item.value.toLocaleString()}</strong>
                </div>
              ))}
            </div>
          </div>
        </article>
      </section>
      <section className="overview-recommendations-section" aria-label="Actionable recommendations" style={{ marginBottom: 20 }}>
        <article className="panel">
          <div className="panel-header" style={{ marginBottom: 16 }}>
            <div>
              <span className="panel-kicker">Operational guidance</span>
              <h3>Actionable recommendations</h3>
              <p>Prioritized actions derived from live sensor telemetry, detection evidence, and model governance.</p>
            </div>
            <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
              <Pill tone="blue">{recommendations?.recommendations.length ?? 0} active</Pill>
              <button className="button secondary" onClick={() => navigate("Action Center")}>
                View all recommendations <ArrowRight size={14} />
              </button>
            </div>
          </div>
          <div className="recommendation-grid" style={{ marginBottom: 0 }}>
            {(recommendations?.recommendations || []).slice(0, 4).map((rec) => (
              <article className={`panel recommendation-card ${rec.priority}`} key={`overview-${rec.id}`}>
                <div className="recommendation-heading">
                  <Pill tone={rec.priority === "high" ? "red" : rec.priority === "medium" ? "amber" : "blue"}>{rec.priority}</Pill>
                  <span className="panel-kicker">{rec.evidence.map((item) => item.source).filter((value, index, values) => values.indexOf(value) === index).join(" · ")}</span>
                </div>
                <h2>{rec.title}</h2>
                <p>{rec.rationale}</p>
                <dl className="recommendation-evidence">
                  {rec.evidence.map((item) => <div key={`${rec.id}-${item.label}`}><dt>{item.label}</dt><dd>{String(item.value)}</dd></div>)}
                </dl>
                <ol className="recommendation-workflow">
                  {rec.workflow.map((step) => <li key={step}>{step}</li>)}
                </ol>
                <button className="button primary" onClick={() => navigate(rec.action.target as PageName)}>
                  {rec.action.label} <ArrowRight size={15} />
                </button>
              </article>
            ))}
            {!recommendations && (
              <div className="recommendation-loading">
                <RefreshCw className="spin" size={22} />
                <h2>Building recommendations...</h2>
              </div>
            )}
          </div>
        </article>
      </section>
      <article className="panel overview-live-table">
        <div className="panel-header table-heading">
          <div>
            <span className="panel-kicker">Live evidence feed</span>
            <h3>Recent machine connections</h3>
            <p>Newest normalized records produced by the local packet sensor.</p>
          </div>
          <button className="text-button" onClick={() => navigate("Live Traffic") }>
            Open traffic explorer <ArrowRight size={14} />
          </button>
        </div>
        {flowTable(overviewIntelligence.recentLiveFlows)}
      </article>
    </>
  );

  const traffic = (
    <>
      <section className="kpi-grid">
        <Kpi
          label="Visible flows"
          value={filteredFlows.length}
          detail={
            liveFlowLoading
              ? "Refreshing server results"
              : `${liveFlowResults.length} server matches`
          }
          icon={Network}
        />
        <Kpi
          label="Observed volume"
          value={fmtBytes(
            filteredFlows.reduce(
              (total, flow) =>
                total + (flow.bytes_orig || 0) + (flow.bytes_resp || 0),
              0,
            ),
          )}
          detail="Filtered bidirectional bytes"
          icon={HardDrive}
          tone="green"
        />
        <Kpi
          label="Protocols"
          value={Object.keys(summary?.protocols || {}).length}
          detail="Normalized families"
          icon={BarChart3}
          tone="purple"
        />
        <Kpi
          label="Latest update"
          value={fmtTime(summary?.timestamp)}
          detail="Refreshes every 6 seconds"
          icon={Clock3}
          tone="amber"
        />
      </section>
      <article className="panel">
        <div className="panel-header table-heading">
          <div>
            <span className="panel-kicker">Connection records</span>
            <h3>Observed network flows</h3>
            <p>
              Normalized five-tuples from packet processing and authorized
              captures.
            </p>
          </div>
          <div className="section-action-bar">
            <SectionSearch
              id="traffic-ip-search"
              label="Search live traffic"
              placeholder="Search source or destination IP"
              value={trafficQuery}
              onChange={setTrafficQuery}
            />
            <TimeWindowFilter
              id="live-traffic-time-filter"
              label="Live traffic time range"
              value={trafficWindow}
              onChange={setTrafficWindow}
            />
            <button
              className="button primary"
              onClick={() => openSource("pcap")}
            >
              <FileUp size={16} />
              Import capture
            </button>
          </div>
        </div>
        <div className="filter-toolbar">
          <div className="segmented">
            {["all", "tcp", "udp", "icmp"].map((p) => (
              <button
                key={p}
                className={protocol === p ? "active" : ""}
                onClick={() => setProtocol(p)}
              >
                {p.toUpperCase()}
              </button>
            ))}
          </div>
          <RoundedSelect
            id="traffic-source-filter"
            ariaLabel="Traffic source"
            value={origin}
            onChange={setOrigin}
            options={[
              { value: "all", label: "All sources" },
              { value: "pcap", label: "Packet captures" },
              { value: "sensor", label: "Live machine" },
              { value: "fixture", label: "Fixtures" },
            ]}
          />
        </div>
        {flowTable(paginatedItems(filteredFlows, trafficPage, 20))}
        <Pagination
          page={trafficPage}
          pageSize={20}
          totalItems={filteredFlows.length}
          onPageChange={setTrafficPage}
          label="Traffic"
        />
      </article>
    </>
  );

  const detections = (
    <>
      <section className="kpi-grid">
        <Kpi
          label="All detections"
          value={alerts.length}
          detail="Stored signature evidence"
          icon={ShieldAlert}
          tone="red"
        />
        <Kpi
          label="High priority"
          value={criticalAlerts}
          detail="High and critical"
          icon={AlertTriangle}
          tone={criticalAlerts ? "red" : "green"}
        />
        <Kpi
          label="Suricata evidence"
          value={alerts.filter((a) => a.source_type === "suricata").length}
          detail="Signature observations"
          icon={Fingerprint}
        />
        <Kpi
          label="Investigations"
          value={cases.length}
          detail="Analyst-created cases"
          icon={FileSearch}
          tone="purple"
        />
      </section>
      <article className="panel">
        <div className="panel-header table-heading">
          <div>
            <span className="panel-kicker">Detection queue</span>
            <h3>Security evidence</h3>
            <p>
              Review before escalation. Signature matches are not proof of
              compromise.
            </p>
          </div>
          <div className="section-action-bar">
            <SectionSearch
              id="detection-search"
              label="Search detections"
              placeholder="Search detection, sensor, or signature"
              value={detectionQuery}
              onChange={setDetectionQuery}
            />
            <TimeWindowFilter
              id="detection-time-filter"
              label="Detection time range"
              value={detectionWindow}
              onChange={setDetectionWindow}
            />
          </div>
        </div>
        <div className="filter-toolbar filter-toolbar-end">
          <span className="filter-summary">
            {filteredAlerts.length} of {alerts.length} detections
          </span>
          <div className="filter-selects">
            <RoundedSelect
              id="detection-severity-filter"
              ariaLabel="Detection severity"
              value={detectionSeverity}
              onChange={setDetectionSeverity}
              options={[
                { value: "all", label: "All severities" },
                { value: "critical", label: "Critical" },
                { value: "high", label: "High" },
                { value: "medium", label: "Medium" },
                { value: "low", label: "Low" },
              ]}
            />
            <RoundedSelect
              id="detection-status-filter"
              ariaLabel="Detection status"
              value={detectionStatus}
              onChange={setDetectionStatus}
              options={[
                { value: "all", label: "All statuses" },
                { value: "new", label: "New" },
                { value: "investigating", label: "Investigating" },
                { value: "closed", label: "Closed" },
              ]}
            />
          </div>
        </div>
        <div className="table-scroll">
          <table>
            <thead>
              <tr>
                <th>Severity</th>
                <th>Detection</th>
                <th>Sensor</th>
                <th>Source</th>
                <th>Observed</th>
                <th>Status</th>
                <th>
                  <span className="sr-only">Action</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {paginatedItems(filteredAlerts, detectionPage, 20).map((a) => (
                <tr key={a.id}>
                  <td>
                    <Pill
                      tone={
                        ["high", "critical"].includes(a.severity.toLowerCase())
                          ? "red"
                          : "amber"
                      }
                    >
                      {a.severity}
                    </Pill>
                  </td>
                  <td>
                    <strong className="table-title">{a.title}</strong>
                    <span className="table-subtitle">
                      Signature {a.signature_id || "not supplied"}
                    </span>
                  </td>
                  <td className="mono muted">{a.sensor_id}</td>
                  <td>{a.source_type}</td>
                  <td>{fmtDate(a.event_time)}</td>
                  <td>
                    <Pill tone="blue">{a.status}</Pill>
                  </td>
                  <td>
                    <div className="detection-actions">
                      <button
                        className="button secondary small"
                        onClick={() => setSelectedAlert(a)}
                      >
                        <Eye size={14} />
                        View
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
              {!filteredAlerts.length && (
                <tr>
                  <td colSpan={7}>
                    <Empty
                      icon={ShieldCheck}
                      title="No matching detections"
                      copy="No security evidence matches the current search."
                    />
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
        <Pagination
          page={detectionPage}
          pageSize={20}
          totalItems={filteredAlerts.length}
          onPageChange={setDetectionPage}
          label="Detections"
        />
      </article>
    </>
  );

  const sensors = (
    <>
      <section className={`sensor-banner ${live?.active ? "online" : ""}`}>
        <div>
          <Radio size={24} />
        </div>
        <div>
          <span className="eyebrow">Full-packet collection</span>
          <h2>
            {live?.active
              ? `${live.interface} sensor is online`
              : "Packet sensor is offline"}
          </h2>
          <p>{live?.scope_note || "Waiting for local sensor telemetry."}</p>
        </div>
        <div className="sensor-start-actions">
          <Pill tone={live?.active ? "green" : "red"}>
            {live?.active ? "Capturing" : "No fresh segments"}
          </Pill>
          {!live?.active && (
            <button
              className="button primary sensor-start-button"
              onClick={() => setSensorSetupOpen(true)}
            >
              <ShieldAlert size={15} />
              Start capture
            </button>
          )}
        </div>
      </section>
      <section className="two-grid">
        <article className="panel">
          <div className="panel-header">
            <div>
              <span className="panel-kicker">Capture runtime</span>
              <h3>Packet rotation</h3>
            </div>
            <Gauge size={20} />
          </div>
          <dl className="metric-list">
            <div>
              <dt>Interface</dt>
              <dd>{live?.interface || "—"}</dd>
            </div>
            <div>
              <dt>Segment duration</dt>
              <dd>{live?.segment_seconds || 0} seconds</dd>
            </div>
            <div>
              <dt>Retention</dt>
              <dd>{live?.retention_segments || 0} segments</dd>
            </div>
            <div>
              <dt>Latest segment</dt>
              <dd className="mono wrap">{live?.latest_segment || "—"}</dd>
            </div>
            <div>
              <dt>Segment size</dt>
              <dd>{fmtBytes(live?.latest_segment_bytes || 0)}</dd>
            </div>
          </dl>
        </article>
        <article className="panel">
          <div className="panel-header">
            <div>
              <span className="panel-kicker">Processing</span>
              <h3>Zeek and Suricata</h3>
            </div>
            <Database size={20} />
          </div>
          <dl className="metric-list">
            <div>
              <dt>Last file</dt>
              <dd className="mono wrap">{live?.last_processed?.file || "—"}</dd>
            </div>
            <div>
              <dt>Zeek flows</dt>
              <dd>{live?.last_processed?.zeek_inserted || 0}</dd>
            </div>
            <div>
              <dt>Suricata flows</dt>
              <dd>{live?.last_processed?.suricata_flows_inserted || 0}</dd>
            </div>
            <div>
              <dt>Suricata alerts</dt>
              <dd>{live?.last_processed?.suricata_alerts_inserted || 0}</dd>
            </div>
            <div>
              <dt>Processed</dt>
              <dd>{fmtDate(live?.last_processed?.processed_utc)}</dd>
            </div>
          </dl>
        </article>
      </section>
      <article className="panel">
        <div className="panel-header table-heading">
          <div>
            <span className="panel-kicker">Host networking</span>
            <h3>Available interfaces</h3>
            <p>Packet capture is configured separately for each adapter.</p>
          </div>
          <div className="section-action-bar">
            <SectionSearch
              id="sensor-interface-search"
              label="Search network interfaces"
              placeholder="Search interface, IP, or MAC"
              value={sensorQuery}
              onChange={setSensorQuery}
            />
            <RoundedSelect
              id="sensor-status-filter"
              ariaLabel="Interface status"
              value={sensorStatus}
              onChange={setSensorStatus}
              options={[
                { value: "all", label: "All interfaces" },
                { value: "up", label: "Online" },
                { value: "down", label: "Offline" },
              ]}
            />
            <button
              className="button secondary"
              onClick={() => setChecklistOpen(true)}
            >
              <CheckCircle2 size={16} />
              Verify collection
            </button>
          </div>
        </div>
        <div className="table-scroll">
          <table>
            <thead>
              <tr>
                <th>Interface</th>
                <th>Status</th>
                <th>IP address</th>
                <th>MAC address</th>
                <th>Link speed</th>
                <th>Errors</th>
              </tr>
            </thead>
            <tbody>
              {paginatedItems(filteredInterfaces, sensorPage, 10).map((i) => (
                <tr key={i.id}>
                  <td>
                    <strong className="table-title">{i.name}</strong>
                    <span className="table-subtitle">{i.description}</span>
                  </td>
                  <td>
                    <Pill tone={i.is_up ? "green" : "neutral"}>
                      {i.is_up ? "Up" : "Down"}
                    </Pill>
                  </td>
                  <td className="mono">{i.ip_address || "—"}</td>
                  <td className="mono muted">{i.mac_address || "—"}</td>
                  <td>{i.link_speed || "Unknown"}</td>
                  <td>{i.packet_errors || 0}</td>
                </tr>
              ))}
              {!filteredInterfaces.length && (
                <tr>
                  <td colSpan={6}>
                    <Empty
                      icon={Radio}
                      title="No matching interfaces"
                      copy="Adjust the interface search or status filter."
                    />
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
        <Pagination
          page={sensorPage}
          pageSize={10}
          totalItems={filteredInterfaces.length}
          onPageChange={setSensorPage}
          label="Sensors"
        />
      </article>
    </>
  );

  const featureIntegrityPage = (
    <>
      <section className="model-banner feature-banner">
        <div><Gauge size={28} /></div>
        <div>
          <span className="eyebrow">Live-neutral extraction</span>
          <h2>
            {featureIntegrity?.level_2_integration.sample_compatible
              ? "Zeek and Suricata flow features are being extracted"
              : "Waiting for compatible decoded flow telemetry"}
          </h2>
          <p>
            {featureIntegrity?.reason ||
              "Loading the normalized flow feature contract."}
          </p>
        </div>
        <Pill tone={featureIntegrity?.level_2_integration.sample_compatible ? "green" : "amber"}>
          {featureIntegrity?.level_2_integration.sample_compatible
            ? "Extracting"
            : "Awaiting flows"}
        </Pill>
      </section>

      <section className="kpi-grid" aria-label="Level 3 feature pipeline metrics">
        <Kpi
          label="Compatible flows"
          value={featureIntegrity?.level_2_integration.sample_compatible ?? 0}
          detail={`of ${featureIntegrity?.level_2_integration.sample_size ?? 0} latest records`}
          icon={CheckCircle2}
          tone="green"
        />
        <Kpi
          label="Live feature set"
          value={featureIntegrity?.contracts.find((item) => item.contract_id === "neutral_live")?.feature_count ?? 0}
          detail="Deterministic observability features"
          icon={Gauge}
          tone="blue"
        />
        <Kpi
          label="Zeek decoded"
          value={featureRows.filter((row) => row.decoder === "Zeek conn.log").length}
          detail="Recent decoded connection records"
          icon={Network}
          tone="purple"
        />
        <Kpi
          label="Suricata decoded"
          value={featureRows.filter((row) => row.decoder === "Suricata EVE flow").length}
          detail="Recent decoded flow records"
          icon={Fingerprint}
          tone="amber"
        />
      </section>

      <article className="panel feature-contract-panel">
        <div className="panel-header">
          <div>
            <span className="panel-kicker">Feature contract</span>
            <h3>Relevant live-network features</h3>
            <p>
              These values are computed from decoded flow counters and remain
              separate from the blocked UNSW benchmark model contract.
            </p>
          </div>
          <Pill tone="blue">neutral-live v1</Pill>
        </div>
        <div className="feature-definition-grid">
          {(featureIntegrity?.feature_definitions || []).map((feature) => (
            <article key={feature.name}>
              <code>{feature.name}</code>
              <strong>{feature.unit || feature.type}</strong>
              <span>{feature.formula}</span>
              <small>From {feature.dependencies.join(" · ")}</small>
            </article>
          ))}
        </div>
      </article>

      <article className="panel">
        <div className="panel-header table-heading">
          <div>
            <span className="panel-kicker">Decoded feature records</span>
            <h3>Latest Zeek and Suricata flow extraction</h3>
            <p>
              Every displayed value traces to a stored normalized flow and its
              source decoder.
            </p>
          </div>
          <div className="section-action-bar">
            <SectionSearch
              id="feature-search"
              label="Search decoded feature records"
              placeholder="Search IP, decoder, sensor, or protocol"
              value={featureQuery}
              onChange={setFeatureQuery}
            />
            <TimeWindowFilter
              id="feature-time-filter"
              label="Feature record time range"
              value={featureWindow}
              onChange={setFeatureWindow}
            />
          </div>
        </div>
        <div className="filter-result-line">
          {filteredFeatureRows.length} of {featureRows.length} decoded records ·
          {" "}benchmark model input remains disabled until its approved mapping is supplied.
        </div>
        <div className="table-scroll">
          <table className="feature-record-table">
            <thead>
              <tr>
                <th>Observed</th>
                <th>Decoder</th>
                <th>Connection</th>
                <th>Protocol</th>
                <th>Relevant extracted features</th>
                <th>Contract</th>
              </tr>
            </thead>
            <tbody>
              {paginatedItems(filteredFeatureRows, featurePage, 20).map((row) => (
                <tr key={`${row.flow_id}-${row.event_id}`}>
                  <td>
                    <strong className="table-title">{fmtDate(row.timestamp)}</strong>
                    <span className="table-subtitle">{row.origin === "sensor" ? "Live machine" : row.origin}</span>
                  </td>
                  <td>
                    <strong className="table-title">{row.decoder}</strong>
                    <span className="table-subtitle mono">{row.sensor_id}</span>
                  </td>
                  <td className="mono">
                    {row.flow.src_ip}:{row.flow.src_port} → {row.flow.dst_ip}:{row.flow.dst_port}
                  </td>
                  <td><Pill tone={row.flow.protocol.toLowerCase() === "tcp" ? "blue" : "amber"}>{row.flow.protocol.toUpperCase()}</Pill></td>
                  <td>
                    {row.compatible ? (
                      <div className="feature-value-list">
                        <span><b>Total bytes</b>{fmtBytes(Number(row.features.total_bytes || 0))}</span>
                        <span><b>Packets</b>{Number(row.features.total_packets || 0).toLocaleString()}</span>
                        <span><b>Rate</b>{Math.round(Number(row.features.bytes_per_second || 0)).toLocaleString()} B/s</span>
                        <span><b>Byte asymmetry</b>{(Number(row.features.byte_asymmetry || 0) * 100).toFixed(1)}%</span>
                      </div>
                    ) : (
                      <span className="feature-error">{row.errors[0]?.message || "Required flow counters are unavailable."}</span>
                    )}
                  </td>
                  <td><Pill tone={row.compatible ? "green" : "amber"}>{row.compatible ? "Ready" : "Incomplete"}</Pill></td>
                </tr>
              ))}
              {!filteredFeatureRows.length && (
                <tr><td colSpan={6}><Empty icon={Gauge} title="No decoded feature records" copy="Wait for Zeek or Suricata to finish a capture segment, or widen the current filters." /></td></tr>
              )}
            </tbody>
          </table>
        </div>
        <Pagination
          page={featurePage}
          pageSize={20}
          totalItems={filteredFeatureRows.length}
          onPageChange={setFeaturePage}
          label="Feature records"
        />
      </article>

      <article className="panel feature-boundary-panel">
        <Info size={18} />
        <div>
          <span className="panel-kicker">Model boundary</span>
          <h3>Live extraction is active; benchmark scoring is not.</h3>
          <p>
            {featureIntegrity?.blocking_requirements[0] ||
              "The approved benchmark feature mapping and golden vectors are required before model inference can be enabled."}
          </p>
        </div>
        <button className="button secondary" onClick={() => navigate("Detection Models")}>
          View model gate <ArrowRight size={15} />
        </button>
      </article>
    </>
  );

  const networkIntelligence = (
    <>
      <section className="welcome-panel intelligence-banner">
        <div>
          <span className="eyebrow">Level 10 · evidence intelligence</span>
          <h2>Network topology from verified flows</h2>
          <p>
            A bounded, read-only projection of observed packet flows. Select an edge to inspect the exact evidence that created it.
          </p>
        </div>
        <div className="welcome-actions">
          <Pill tone={live?.active ? "green" : "amber"}>
            {live?.active ? "Live evidence" : "Historical evidence"}
          </Pill>
          <span className="intelligence-count">
            {intelligenceProjection.edges.length} edges · {intelligenceProjection.nodes.length} entities
          </span>
        </div>
      </section>
      <div className="dashboard-grid lower-grid">
        <article className="panel intelligence-graph-panel">
          <div className="panel-header">
            <div>
              <span className="panel-kicker">10.1 · Network topology</span>
              <h3>Observed communicating entities</h3>
              <p>Drag an entity to arrange the map. Lines appear only where captured flows prove a directional relationship.</p>
            </div>
            <div className="intelligence-controls">
              <TimeWindowFilter
                id="intelligence-time-filter"
                label="Network intelligence time range"
                value={graphWindow}
                onChange={setGraphWindow}
              />
              <button className="text-button" onClick={resetGraphLayout}>Reset layout</button>
            </div>
          </div>
          {intelligenceProjection.nodes.length ? (
            <div className="intelligence-graph-wrap">
              <svg
                className="intelligence-graph"
                viewBox={`0 0 ${GRAPH_WIDTH} ${GRAPH_HEIGHT}`}
                role="img"
                aria-label="Observed network topology graph"
                ref={graphSvgRef}
              >
                <defs>
                  <marker id="intelligence-arrow" markerWidth="8" markerHeight="8" refX="7" refY="3" orient="auto">
                    <path d="M0,0 L0,6 L7,3 z" fill="currentColor" />
                  </marker>
                </defs>
                <g className="intelligence-edges">
                  {intelligenceProjection.edges.map((edge) => {
                    const source = positionedGraphNodeMap.get(edge.src_ip);
                    const target = positionedGraphNodeMap.get(edge.dst_ip);
                    if (!source || !target) return null;
                    return (
                      <line
                        key={edge.id}
                        x1={source.x}
                        y1={source.y}
                        x2={target.x}
                        y2={target.y}
                        strokeWidth={Math.max(1.2, Math.min(4.5, 1 + edge.flow_count * 0.35 + edge.bytes / 120000))}
                        markerEnd="url(#intelligence-arrow)"
                        onClick={() => setSelectedFlow(edge.representative)}
                        role="button"
                        tabIndex={0}
                        aria-label={`Inspect ${edge.flow_count} observed flows from ${edge.src_ip} to ${edge.dst_ip}`}
                        onKeyDown={(event) => {
                          if (event.key === "Enter" || event.key === " ") setSelectedFlow(edge.representative);
                        }}
                      />
                    );
                  })}
                </g>
                <g className="intelligence-nodes">
                  {positionedGraphNodes.map((node) => {
                    const related = intelligenceProjection.edges.find(
                      (edge) => edge.src_ip === node.id || edge.dst_ip === node.id,
                    );
                    return (
                      <g
                        key={node.id}
                        transform={`translate(${node.x} ${node.y})`}
                        className={node.count > 8 ? "primary" : ""}
                        role="button"
                        tabIndex={0}
                        aria-label={`${node.id}, ${node.count} observed flows`}
                        onPointerDown={(event) => startGraphNodeDrag(event, node.id)}
                        onPointerMove={moveGraphNode}
                        onPointerUp={finishGraphNodeDrag}
                        onPointerCancel={finishGraphNodeDrag}
                        onClick={() => {
                          if (Date.now() - lastGraphDragAt.current > 220 && related) setSelectedFlow(related.representative);
                        }}
                        onKeyDown={(event) => {
                          if ((event.key === "Enter" || event.key === " ") && related) setSelectedFlow(related.representative);
                        }}
                      >
                        <circle r={node.count > 8 ? 18 : 13} />
                        <text y={32}>{node.id}</text>
                        <title>{`${node.id} · ${node.count} observed flows`}</title>
                      </g>
                    );
                  })}
                </g>
              </svg>
            </div>
          ) : (
            <Empty
              icon={Network}
              title="No verified flow relationships"
              copy="Capture or import authorized traffic to build the first topology projection."
            />
          )}
          <div className="info-note">
            <Info size={16} />
            This graph is a derived read view. Manual placement changes only this browser's layout; it never creates a new relationship or infers attacker identity, threat class, or hidden connections.
          </div>
        </article>
        <article className="panel intelligence-summary-panel">
          <div className="panel-header">
            <div>
              <span className="panel-kicker">Evidence contract</span>
              <h3>Graph integrity</h3>
            </div>
            <ShieldCheck size={20} />
          </div>
          <dl className="metric-list">
            <div><dt>Projection scope</dt><dd>Verified flows only</dd></div>
            <div><dt>Source records</dt><dd>{intelligenceProjection.flows.length}</dd></div>
            <div><dt>Entities</dt><dd>{intelligenceProjection.nodes.length}</dd></div>
            <div><dt>Directional relationships</dt><dd>{intelligenceProjection.edges.length}</dd></div>
            <div><dt>Model overlays</dt><dd>Hidden until approved</dd></div>
          </dl>
          <div className="intelligence-legend">
            <span><i className="intelligence-legend-dot observed" />Observed relationship</span>
            <span><i className="intelligence-legend-dot primary" />Top communicating entity</span>
          </div>
        </article>
      </div>
      <article className="panel">
        <div className="panel-header">
          <div>
            <span className="panel-kicker">10.2 · Flow evidence</span>
            <h3>Graph-backed records</h3>
            <p>Keyboard-accessible table alternative for every displayed edge.</p>
          </div>
        </div>
        <div className="table-scroll">
          <table>
            <thead><tr><th>Observed</th><th>Source</th><th>Destination</th><th>Protocol</th><th>Volume</th><th>Evidence</th></tr></thead>
            <tbody>
              {intelligenceProjection.edges.slice(0, 12).map((edge) => (
                <tr key={`graph-row-${edge.id}`}>
                  <td>{fmtDate(edge.representative.timestamp)}</td>
                  <td className="mono">{edge.src_ip}:{edge.representative.src_port}</td>
                  <td className="mono">{edge.dst_ip}:{edge.representative.dst_port}</td>
                  <td><Pill tone="blue">{edge.representative.protocol.toUpperCase()}</Pill></td>
                  <td>{edge.flow_count} flows · {fmtBytes(edge.bytes)}</td>
                  <td><button className="table-action" onClick={() => setSelectedFlow(edge.representative)}>Inspect <ChevronRight size={14} /></button></td>
                </tr>
              ))}
              {!intelligenceProjection.edges.length && <tr><td colSpan={6}><Empty icon={Network} title="No graph edges" copy="There are no matching verified flow records in this time range." /></td></tr>}
            </tbody>
          </table>
        </div>
      </article>
    </>
  );

  const investigations = (
    <>
      <section className={`model-banner analyst-banner ${analystReadiness?.core_enabled ? "ready" : ""}`}>
        <div>
          <FileSearch size={28} />
        </div>
        <div>
          <span className="eyebrow">Level 7 analyst operations</span>
          <h2>
            {analystReadiness?.fully_enabled
              ? "Complete analyst operations are active"
              : analystReadiness?.core_enabled
                ? "Evidence-driven analyst core is operational"
                : "Analyst operations require attention"}
          </h2>
          <p>
            {analystReadiness?.reason ||
              "Checking investigation, evidence review, and audit controls."}
          </p>
        </div>
        <Pill tone={analystReadiness?.fully_enabled ? "green" : analystReadiness?.core_enabled ? "amber" : "red"}>
          {analystReadiness?.fully_enabled ? "Fully ready" : analystReadiness?.core_enabled ? "Core operational" : "Blocked"}
        </Pill>
      </section>

      <article className="panel analyst-readiness-panel">
        <div className="panel-header">
          <div>
            <span className="panel-kicker">Operational evidence</span>
            <h3>Investigation workspace readiness</h3>
            <p>{analystReadiness?.contract_version || "analyst-operations/1.0"}</p>
          </div>
          <Pill tone={analystReadiness?.upstream.level_5_decision_enabled ? "green" : "neutral"}>
            Level 5 {analystReadiness?.upstream.level_5_decision_enabled ? "integrated" : "unavailable"}
          </Pill>
        </div>
        <div className="analyst-readiness-metrics">
          {[
            ["Open cases", analystReadiness?.inventory.open_cases ?? 0],
            ["Linked evidence", analystReadiness?.inventory.linked_evidence ?? 0],
            ["Reviewed verdicts", analystReadiness?.inventory.reviewed_verdicts ?? 0],
            ["Audit events", analystReadiness?.inventory.case_audit_events ?? 0],
          ].map(([label, value]) => (
            <div key={label as string}>
              <span>{label}</span>
              <strong>{value}</strong>
            </div>
          ))}
        </div>
        <div className="analyst-gate-line">
          {[
            ["case_lifecycle_implemented", "Case lifecycle"],
            ["linked_evidence_provenance", "Evidence provenance"],
            ["review_history_implemented", "Review history"],
            ["append_only_audit_api", "Audit history"],
            ["no_auto_training_enforced", "No auto-training"],
            ["analyst_identity_and_rbac", "Production RBAC"],
          ].map(([gate, label]) => {
            const passed = analystReadiness?.gates[gate] ?? false;
            return (
              <span className={passed ? "passed" : "blocked"} key={gate}>
                {passed ? <CheckCircle2 size={14} /> : <Clock3 size={14} />}
                {label}
              </span>
            );
          })}
        </div>
      </article>

      <article className="panel">
      <div className="panel-header table-heading">
        <div>
          <span className="panel-kicker">Case management</span>
          <h3>Analyst investigations</h3>
          <p>
            Open a case to assign ownership, update status, and record a
            reviewed verdict.
          </p>
        </div>
        <div className="section-action-bar">
          <SectionSearch
            id="investigation-search"
            label="Search investigations"
            placeholder="Search case, owner, or title"
            value={caseQuery}
            onChange={setCaseQuery}
          />
          <TimeWindowFilter
            id="investigation-time-filter"
            label="Investigation time range"
            value={caseWindow}
            onChange={setCaseWindow}
          />
          <button
            className="button secondary"
            onClick={() => navigate("Detections")}
          >
            <ShieldAlert size={16} />
            Review detections
          </button>
        </div>
      </div>
      <div className="filter-toolbar filter-toolbar-end">
        <span className="filter-summary">
          {filteredCases.length} of {cases.length} investigations
        </span>
        <div className="filter-selects">
          <RoundedSelect
            id="investigation-status-filter"
            ariaLabel="Investigation status"
            value={caseFilterStatus}
            onChange={setCaseFilterStatus}
            options={[
              { value: "all", label: "All statuses" },
              { value: "open", label: "Open" },
              { value: "investigating", label: "Investigating" },
              { value: "closed", label: "Closed" },
            ]}
          />
          <RoundedSelect
            id="investigation-priority-filter"
            ariaLabel="Investigation priority"
            value={casePriority}
            onChange={setCasePriority}
            options={[
              { value: "all", label: "All priorities" },
              { value: "critical", label: "Critical" },
              { value: "high", label: "High" },
              { value: "medium", label: "Medium" },
              { value: "low", label: "Low" },
            ]}
          />
        </div>
      </div>
      <div className="case-grid">
        {paginatedItems(filteredCases, casePage, 6).map((c) => (
          <article
            className="case-card"
            key={c.id}
            role="button"
            tabIndex={caseLoading ? -1 : 0}
            aria-label={`Open investigation CASE-${String(c.id).padStart(4, "0")}`}
            onClick={() => void loadCase(c.id)}
            onKeyDown={(event) => {
              if (event.key === "Enter" || event.key === " ") {
                event.preventDefault();
                void loadCase(c.id);
              }
            }}
          >
            <div>
              <span>CASE-{String(c.id).padStart(4, "0")}</span>
              <div className="case-card-actions">
                <Pill tone={c.status === "closed" ? "neutral" : "blue"}>
                  {c.status}
                </Pill>
                <button
                  type="button"
                  className="case-delete-button"
                  aria-label={`Delete investigation CASE-${String(c.id).padStart(4, "0")}`}
                  title="Delete investigation"
                  onClick={(event) => {
                    event.stopPropagation();
                    setCaseDeleteTarget(c);
                  }}
                >
                  <Trash2 size={14} />
                </button>
              </div>
            </div>
            <h3>{c.title}</h3>
            <footer>
              <span>
                <AlertTriangle size={14} />
                {c.priority} priority
              </span>
              <span>
                <Clock3 size={14} />
                {fmtDate(c.updated_at || c.created_at)}
              </span>
              <span>
                <FileSearch size={14} />
                {c.owner || "Unassigned"}
              </span>
            </footer>
            <span className="case-open">
              Open investigation <ChevronRight size={14} />
            </span>
          </article>
        ))}
        {!filteredCases.length && (
          <Empty
            icon={FileSearch}
            title="No investigations found"
            copy="Create a case from a reviewed detection to begin an evidence trail."
            action={
              <button
                className="button primary"
                onClick={() => navigate("Detections")}
              >
                Open detections
              </button>
            }
          />
        )}
      </div>
      <Pagination
        page={casePage}
        pageSize={6}
        totalItems={filteredCases.length}
        onPageChange={setCasePage}
        label="Investigations"
      />
      </article>
    </>
  );

  const packetAnalysis = (
    <>
      <section className="welcome-panel">
        <div>
          <span className="eyebrow">Authorized evidence only</span>
          <h2>From packet file to searchable telemetry</h2>
          <p>
            Every import is bounded, fingerprinted, parsed, normalized, and
            deduplicated.
          </p>
        </div>
        <div className="welcome-actions">
          <button className="button primary" onClick={() => openSource("pcap")}>
            <UploadCloud size={16} />
            Import packet capture
          </button>
          <button
            className="button secondary"
            disabled={busy}
            onClick={() => void safeSample()}
          >
            <FlaskConical size={16} />
            Load safe sample
          </button>
        </div>
      </section>
      <section className="process-grid">
        {[
          [
            "01",
            "Validate",
            "Confirm extension, filename, size, and packet structure.",
          ],
          [
            "02",
            "Fingerprint",
            "Calculate SHA-256 identity and attach provenance.",
          ],
          [
            "03",
            "Normalize",
            "Convert packets into consistent connection records.",
          ],
          ["04", "Explore", "Search traffic and inspect flow evidence."],
        ].map(([n, t, c]) => (
          <article key={n}>
            <span>{n}</span>
            <h3>{t}</h3>
            <p>{c}</p>
          </article>
        ))}
      </section>
      <section className="two-grid">
        <article className="panel">
          <div className="panel-header">
            <div>
              <span className="panel-kicker">Last import</span>
              <h3>Packet evidence summary</h3>
            </div>
            {pcapSummary && <Pill tone="green">Verified</Pill>}
          </div>
          {pcapSummary ? (
            <dl className="metric-list">
              <div>
                <dt>SHA-256</dt>
                <dd className="mono wrap">{pcapSummary.sha256}</dd>
              </div>
              <div>
                <dt>Packets</dt>
                <dd>{pcapSummary.packet_count}</dd>
              </div>
              <div>
                <dt>Normalized flows</dt>
                <dd>{pcapSummary.flow_count}</dd>
              </div>
              <div>
                <dt>Unique IPs</dt>
                <dd>{pcapSummary.unique_ip_count}</dd>
              </div>
              <div>
                <dt>Duration</dt>
                <dd>{pcapSummary.duration_seconds.toFixed(3)} seconds</dd>
              </div>
            </dl>
          ) : (
            <Empty
              icon={FileUp}
              title="No capture imported this session"
              copy="Import a PCAP or PCAPNG to see its evidence summary."
            />
          )}
        </article>
        <article className="panel">
          <div className="panel-header">
            <div>
              <span className="panel-kicker">Safety envelope</span>
              <h3>Import controls</h3>
            </div>
            <ShieldCheck size={20} />
          </div>
          <ul className="check-list">
            {[
              "PCAP and PCAPNG only",
              "64 MiB maximum request",
              "Safe filename and source IDs",
              "Strict parser errors",
              "Duplicate flow protection",
              "No execution from file content",
            ].map((i) => (
              <li key={i}>
                <Check size={15} />
                {i}
              </li>
            ))}
          </ul>
        </article>
      </section>
      <article className="panel packet-evidence-table">
        <div className="panel-header table-heading">
          <div>
            <span className="panel-kicker">Imported evidence</span>
            <h3>Packet-capture flows</h3>
            <p>Search normalized PCAP records by IP, port, or event ID.</p>
          </div>
          <div className="section-action-bar">
            <SectionSearch
              id="packet-flow-search"
              label="Search packet-capture flows"
              placeholder="Search IP, port, or event ID"
              value={packetQuery}
              onChange={setPacketQuery}
            />
            <TimeWindowFilter
              id="packet-flow-time-filter"
              label="Packet flow time range"
              value={packetWindow}
              onChange={setPacketWindow}
            />
            <button
              className="button primary"
              onClick={() => openSource("pcap")}
            >
              <FileUp size={16} />
              Import capture
            </button>
          </div>
        </div>
        {flowTable(paginatedItems(filteredPacketFlows, packetPage, 20))}
        <Pagination
          page={packetPage}
          pageSize={20}
          totalItems={filteredPacketFlows.length}
          onPageChange={setPacketPage}
          label="Packet flows"
        />
      </article>
    </>
  );

  const models = (
    <>
      <section className="model-banner">
        <div>
          <Layers3 size={28} />
        </div>
        <div>
          <span className="eyebrow">Model safety gate</span>
          <h2>
            {modelReadiness?.serving_enabled
              ? "Approved hybrid detection is active"
              : "Machine-learning scoring is intentionally unavailable"}
          </h2>
          <p>
            {modelReadiness?.reason ||
              "No trusted compatibility-checked model bundle has been approved. Placeholder scores are never shown as real detections."}
          </p>
        </div>
        <Pill tone={modelReadiness?.serving_enabled ? "green" : "amber"}>
          {modelReadiness?.status || health?.model_status || "Unavailable"}
        </Pill>
      </section>
      <article className="panel level4-workflow-panel">
        <div>
          <span className="panel-kicker">Level 4 activation workflow</span>
          <h3>Evidence must pass in this order</h3>
          <p>Feature extraction is operational. Model scoring stays disabled until every trusted-artifact and approval gate has evidence.</p>
        </div>
        <ol>
          <li><CheckCircle2 size={15} /><span>Confirm live-neutral extraction and investigate incomplete flow records.</span></li>
          <li><Clock3 size={15} /><span>Attach the approved feature mapping, preprocessing artifacts, hashes, and golden vectors.</span></li>
          <li><Clock3 size={15} /><span>Validate calibration, frozen runtime, human approval, and rollback evidence.</span></li>
        </ol>
        <button className="button secondary" onClick={() => navigate("Action Center")}>
          Open action center <ArrowRight size={15} />
        </button>
      </article>
      {modelReadiness?.uploaded_inventory?.present && (
        <article className="panel model-inventory-panel">
          <div className="panel-header">
            <div>
              <span className="panel-kicker">Supplied artifact inventory</span>
              <h3>Bundle is present and hashed, not loaded</h3>
              <p>{modelReadiness.uploaded_inventory.reason}</p>
            </div>
            <Pill tone="amber">Execution blocked</Pill>
          </div>
          <div className="model-inventory-summary">
            <div><span>Files discovered</span><strong>{modelReadiness.uploaded_inventory.artifact_count}</strong></div>
            <div><span>Portable formats</span><strong>{modelReadiness.uploaded_inventory.portable_artifact_count}</strong></div>
            <div><span>Unsafe serializations</span><strong>{modelReadiness.uploaded_inventory.unsafe_serialization_count}</strong></div>
            <div><span>Selected features</span><strong>{modelReadiness.uploaded_inventory.schema?.selected_feature_count ?? "—"}</strong></div>
          </div>
          <div className="model-activation-requirements">
            <span className="panel-kicker">What is required to activate this bundle</span>
            <ol>{modelReadiness.uploaded_inventory.activation_requirements.map((requirement) => <li key={requirement}>{requirement}</li>)}</ol>
          </div>
          <div className="table-scroll model-inventory-table">
            <table>
              <thead><tr><th>Artifact</th><th>Format</th><th>Size</th><th>Identity</th><th>Runtime</th></tr></thead>
              <tbody>{modelReadiness.uploaded_inventory.artifacts.map((artifact) => (
                <tr key={artifact.path}>
                  <td className="mono">{artifact.path}</td>
                  <td>{artifact.extension}</td>
                  <td>{fmtBytes(artifact.size_bytes)}</td>
                  <td className="mono">{artifact.sha256.slice(0, 12)}…</td>
                  <td><Pill tone="amber">Not loaded</Pill></td>
                </tr>
              ))}</tbody>
            </table>
          </div>
        </article>
      )}
      <section className="model-grid">
        {(modelReadiness?.branches || [
          {
            branch_id: "classical",
            title: "Classical branch",
            models: ["decision_tree", "isolation_forest"],
            status: "missing",
            formats: {},
          },
          {
            branch_id: "ensemble",
            title: "Ensemble branch",
            models: ["xgboost", "random_forest", "extra_trees"],
            status: "missing",
            formats: {},
          },
          {
            branch_id: "neural",
            title: "Neural branch",
            models: ["resmlp", "tabnet"],
            status: "missing",
            formats: {},
          },
          {
            branch_id: "fusion",
            title: "Fusion and calibration",
            models: ["catboost"],
            status: "missing",
            formats: {},
          },
        ]).map((branch) => (
          <article className="panel model-card" key={branch.branch_id}>
            <div>
              <Sparkles size={18} />
              <Pill tone={branch.status === "hash_verified" ? "blue" : "neutral"}>
                {branch.status === "hash_verified" ? "Hashes verified" : "Not loaded"}
              </Pill>
            </div>
            <h3>{branch.title}</h3>
            <p>{branch.models.map((name) => name.replace(/_/g, " ")).join(" + ")}</p>
            <footer>
              <Info size={15} />
              {branch.status === "hash_verified"
                ? "Artifact identity verified; execution remains gated"
                : "Awaiting approved artifacts"}
            </footer>
          </article>
        ))}
      </section>
      <article className="panel model-gate-panel">
        <div className="panel-header">
          <div>
            <span className="panel-kicker">Level 4 gate matrix</span>
            <h3>Hybrid detection readiness</h3>
            <p>
              {modelReadiness?.uploaded_inventory?.artifact_count ?? 0} files were
              supplied; {modelReadiness?.artifact_count ?? 0} of{" "}
              {modelReadiness?.required_artifact_count ?? 8} required model artifacts
              passed trusted-manifest checks.
            </p>
          </div>
          <Pill tone="purple">
            {modelReadiness?.lifecycle_status || "missing"}
          </Pill>
        </div>
        <div className="model-gate-grid">
          {[
            ["artifact_hashes_valid", "Artifact hashes"],
            ["benchmark_feature_parity", "Feature parity"],
            ["golden_vectors_validated", "Golden vectors"],
            ["calibration_validated", "Calibration"],
            ["human_approved", "Human approval"],
            ["runtime_implemented", "Frozen runtime"],
          ].map(([gate, label]) => {
            const passed = modelReadiness?.gates[gate] ?? false;
            return (
              <div key={gate}>
                {passed ? <CheckCircle2 size={16} /> : <Clock3 size={16} />}
                <span>{label}</span>
                <Pill tone={passed ? "green" : "amber"}>
                  {passed ? "Passed" : "Blocked"}
                </Pill>
              </div>
            );
          })}
        </div>
      </article>
      <article className="panel readiness-callout">
        <div>
          <span className="panel-kicker">Required before activation</span>
          <h3>
            Trusted artifacts, feature parity, calibration, and rollback
            evidence
          </h3>
          <p>
            These controls prevent incompatible models from influencing
            analysts.
          </p>
        </div>
        <button
          className="button secondary"
          onClick={() => navigate("System Readiness")}
        >
          View readiness <ArrowRight size={15} />
        </button>
      </article>
    </>
  );

  const actionCenter = (
    <>
      <section className="model-banner recommendation-banner">
        <div><Sparkles size={28} /></div>
        <div>
          <span className="eyebrow">Evidence-guided workflow</span>
          <h2>Prioritized analyst recommendations</h2>
          <p>
            Recommendations are derived from current sensor health, detection evidence,
            feature coverage, and model-gate state. They never take network action automatically.
          </p>
        </div>
        <Pill tone="blue">{recommendations?.recommendations.length ?? 0} active</Pill>
      </section>
      <section className="kpi-grid" aria-label="Actionable recommendation signals">
        <Kpi label="Open detections" value={recommendations?.signals.unclosed_detections ?? 0} detail={`${recommendations?.signals.high_or_critical_detections ?? 0} high or critical`} icon={ShieldAlert} tone="red" />
        <Kpi label="Feature coverage" value={`${recommendations?.signals.compatible_feature_samples ?? 0}/${recommendations?.signals.feature_sample_size ?? 0}`} detail="Recent live-neutral records" icon={Gauge} tone="green" />
        <Kpi label="Level 4 gates" value={`${recommendations?.signals.level_4_passed_gates ?? 0}/${recommendations?.signals.level_4_total_gates ?? 0}`} detail={recommendations?.signals.level_4_serving_enabled ? "Serving enabled" : "Serving safely disabled"} icon={Layers3} tone="amber" />
        <Kpi label="Packet sensor" value={recommendations?.signals.sensor_active ? "Online" : "Offline"} detail={live?.interface || "No interface reported"} icon={Radio} tone={recommendations?.signals.sensor_active ? "green" : "red"} />
      </section>
      <section className="recommendation-grid" aria-label="Actionable recommendations">
        {(recommendations?.recommendations || []).map((recommendation) => (
          <article className={`panel recommendation-card ${recommendation.priority}`} key={recommendation.id}>
            <div className="recommendation-heading">
              <Pill tone={recommendation.priority === "high" ? "red" : recommendation.priority === "medium" ? "amber" : "blue"}>{recommendation.priority}</Pill>
              <span className="panel-kicker">{recommendation.evidence.map((item) => item.source).filter((value, index, values) => values.indexOf(value) === index).join(" · ")}</span>
            </div>
            <h2>{recommendation.title}</h2>
            <p>{recommendation.rationale}</p>
            <dl className="recommendation-evidence">
              {recommendation.evidence.map((item) => <div key={`${recommendation.id}-${item.label}`}><dt>{item.label}</dt><dd>{String(item.value)}</dd></div>)}
            </dl>
            <ol className="recommendation-workflow">
              {recommendation.workflow.map((step) => <li key={step}>{step}</li>)}
            </ol>
            <button className="button primary" onClick={() => navigate(recommendation.action.target)}>
              {recommendation.action.label} <ArrowRight size={15} />
            </button>
          </article>
        ))}
        {!recommendations && <article className="panel recommendation-loading"><RefreshCw className="spin" size={22} /><h2>Building evidence-guided workflows</h2><p>The dashboard is collecting sensor, detection, feature, and Level 4 gate signals.</p></article>}
      </section>
      <article className="panel recommendation-boundary">
        <ShieldCheck size={18} />
        <div><span className="panel-kicker">Safety boundary</span><h3>Recommendations guide analysts; they do not change the network.</h3><p>Containment, model activation, case conclusions, and training promotion always require evidence and authorized human action.</p></div>
      </article>
    </>
  );

  const readinessPage = (
    <>
      <article className="panel pipeline-overview">
        <div>
          <span className="panel-kicker">Unified Levels 1–6 contract</span>
          <h2>End-to-end NIDS pipeline</h2>
          <p>
            {pipelineReadiness?.safety_summary ||
              "Loading the combined source, collection, feature, detection, decision, and explanation status."}
          </p>
        </div>
        <div className="pipeline-score">
          <strong>{pipelineReadiness?.levels_operational ?? 0}/{pipelineReadiness?.levels_total ?? 6}</strong>
          <span>levels operational</span>
        </div>
        <div className="pipeline-links" aria-label="Level handoff status">
          {(pipelineReadiness?.links || []).map((link) => (
            <span className={link.ready ? "ready" : "blocked"} key={link.from_level}>
              L{link.from_level} <ArrowRight size={12} /> L{link.to_level}
            </span>
          ))}
        </div>
      </article>

      <div className="readiness-grid pipeline-readiness-grid">
        {(pipelineReadiness?.stages || []).map((stage) => {
          const tone: Tone = stage.stage_id === "features" && stage.operational
            ? "green"
            : stage.downstream_ready
            ? "green"
            : stage.operational
              ? "amber"
              : "red";
          const label = stage.stage_id === "features" && stage.operational
            ? "Live extraction operational"
            : stage.downstream_ready
            ? "Operational"
            : stage.operational
              ? "Operational · next gate blocked"
              : "Blocked";
          const target: PageName =
            stage.stage_id === "source"
              ? "Packet Analysis"
              : stage.stage_id === "collection"
                ? "Sensors"
                : stage.stage_id === "features"
                  ? "Feature Integrity"
                  : stage.stage_id === "detection"
                  ? "Detection Models"
                  : stage.stage_id === "decision"
                    ? "Decision Fusion"
                    : "Explainability";
          return (
            <article key={stage.level}>
              <div className="readiness-top">
                <div className={`readiness-icon ${tone}`}>
                  <ShieldCheck size={18} />
                </div>
                <Pill tone={tone}>{label}</Pill>
              </div>
              <span className="panel-kicker">Level {stage.level} · {stage.stage_id}</span>
              <h2>{stage.title}</h2>
              <p>{stage.reason}</p>
              <ul>
                {Object.entries(stage.metrics).slice(0, 4).map(([name, value]) => (
                  <li key={name}>
                    <Check size={14} />
                    <span>{name.replace(/_/g, " ")}: <strong>{String(value)}</strong></span>
                  </li>
                ))}
              </ul>
              <div className="boundary">
                <Info size={15} />
                <span>
                  {stage.stage_id === "features" && stage.operational
                    ? "Live Zeek and Suricata features are ready. The blocked benchmark mapping applies only to Level 4 model scoring."
                    : stage.blockers[0] ||
                    (stage.downstream_ready
                      ? "This level is ready to hand off to the next level."
                      : "This level is operational in its current safe scope.")}
                </span>
              </div>
              <button className="text-button" onClick={() => navigate(target)}>
                {stage.stage_id === "features" ? "Open feature workspace" : "Open workspace"} <ArrowRight size={14} />
              </button>
            </article>
          );
        })}
        {!pipelineReadiness && (
          <article className="pipeline-loading">
            <RefreshCw className="spin" size={22} />
            <h2>Checking all six levels</h2>
            <p>The dashboard is loading one consistent integration snapshot.</p>
          </article>
        )}
      </div>

      <article className="panel level7-readiness-card">
        <div className="readiness-top">
          <div className={`readiness-icon ${analystReadiness?.core_enabled ? "green" : "red"}`}>
            <FileSearch size={18} />
          </div>
          <Pill tone={analystReadiness?.fully_enabled ? "green" : analystReadiness?.core_enabled ? "amber" : "red"}>
            {analystReadiness?.fully_enabled ? "Fully ready" : analystReadiness?.core_enabled ? "Operational core" : "Blocked"}
          </Pill>
        </div>
        <span className="panel-kicker">Level 7 · analyst operations</span>
        <h2>Evidence-driven investigations</h2>
        <p>{analystReadiness?.reason || "Loading the analyst operations contract."}</p>
        <div className="analyst-readiness-metrics">
          <div><span>Cases</span><strong>{analystReadiness?.inventory.cases ?? 0}</strong></div>
          <div><span>Linked evidence</span><strong>{analystReadiness?.inventory.linked_evidence ?? 0}</strong></div>
          <div><span>Verdicts</span><strong>{analystReadiness?.inventory.reviewed_verdicts ?? 0}</strong></div>
          <div><span>Audit events</span><strong>{analystReadiness?.inventory.case_audit_events ?? 0}</strong></div>
        </div>
        <div className="boundary">
          <Info size={15} />
          <span>
            Production identity/RBAC and Level 5–6 enrichment remain fail-closed;
            Suricata-based case work stays available.
          </span>
        </div>
        <button className="text-button" onClick={() => navigate("Investigations")}>
          Open investigations <ArrowRight size={14} />
        </button>
      </article>
      <article className="panel level8-readiness-card">
        <div className="readiness-top">
          <div className={`readiness-icon ${platformReadiness?.fully_enabled ? "green" : "amber"}`}>
            <HardDrive size={18} />
          </div>
          <Pill tone={platformReadiness?.fully_enabled ? "green" : "amber"}>
            {platformReadiness?.fully_enabled ? "Production ready" : "Software boundary ready"}
          </Pill>
        </div>
        <span className="panel-kicker">Level 8 · platform integration</span>
        <h2>Production foundation and integrations</h2>
        <p>{platformReadiness?.reason || "Loading the platform integration contract."}</p>
        <div className="analyst-readiness-metrics">
          <div><span>Passed gates</span><strong>{platformReadiness?.summary.passed_gates ?? 0}/{platformReadiness?.summary.total_gates ?? 12}</strong></div>
          <div><span>Database</span><strong>{platformReadiness?.summary.database_backend || "Unknown"}</strong></div>
          <div><span>Delivery states</span><strong>{platformReadiness?.summary.delivery_states ?? 0}</strong></div>
          <div><span>Level 7 core</span><strong>{platformReadiness?.upstream.level_7_core_enabled ? "Ready" : "Blocked"}</strong></div>
        </div>
        <div className="boundary">
          <Info size={15} />
          <span>Production readiness remains open until recovery, durable delivery, identity, TLS, observability, isolation, and measured budgets pass.</span>
        </div>
        <button className="text-button" onClick={() => navigate("Platform Services")}>
          Open platform services <ArrowRight size={14} />
        </button>
      </article>
      <article className="panel level9-readiness-card">
        <div className="readiness-top">
          <div className={`readiness-icon ${researchReadiness?.fully_enabled ? "green" : "amber"}`}>
            <FlaskConical size={18} />
          </div>
          <Pill tone={researchReadiness?.fully_enabled ? "green" : "amber"}>
            {researchReadiness?.fully_enabled ? "Research ready" : "Artifacts gated"}
          </Pill>
        </div>
        <span className="panel-kicker">Level 9 · research governance</span>
        <h2>Reproducible research and promotion</h2>
        <p>{researchReadiness?.reason || "Loading the research governance contract."}</p>
        <div className="analyst-readiness-metrics">
          <div><span>Passed gates</span><strong>{researchReadiness?.summary.passed_gates ?? 0}/{researchReadiness?.summary.total_gates ?? 12}</strong></div>
          <div><span>Reviewed labels</span><strong>{researchReadiness?.summary.reviewed_labels ?? 0}</strong></div>
          <div><span>Approved labels</span><strong>{researchReadiness?.summary.dataset_approved_labels ?? 0}</strong></div>
          <div><span>Research runs</span><strong>{researchReadiness?.summary.registered_research_runs ?? 0}</strong></div>
        </div>
        <div className="boundary"><Info size={15} /><span>Official dataset lineage, exact feature formulas, reproducible training, benchmark reconciliation, human approval, and rollback evidence remain required.</span></div>
        <button className="text-button" onClick={() => navigate("Research Governance")}>Open research governance <ArrowRight size={14} /></button>
      </article>
      <article className="panel level10-readiness-card">
        <div className="readiness-top">
          <div className="readiness-icon blue">
            <Network size={18} />
          </div>
          <Pill tone="blue">Phase 1 operational</Pill>
        </div>
        <span className="panel-kicker">Level 10 · network intelligence</span>
        <h2>Evidence-linked topology</h2>
        <p>
          A bounded, read-only graph is available from verified flow records.
          Analysts can filter the time range, select a node or edge, and open
          the exact source evidence behind it.
        </p>
        <div className="analyst-readiness-metrics">
          <div><span>Projection</span><strong>Read-only</strong></div>
          <div><span>Source</span><strong>Verified flows</strong></div>
          <div><span>Overlays</span><strong>Gated</strong></div>
          <div><span>Bound</span><strong>160 flows</strong></div>
        </div>
        <div className="boundary">
          <Info size={15} />
          <span>
            Threat correlation, live reconnect streaming, and model overlays
            remain separate gates; no attacker identity is inferred.
          </span>
        </div>
        <button className="text-button" onClick={() => navigate("Network Intelligence")}>
          Open network intelligence <ArrowRight size={14} />
        </button>
      </article>
    </>
  );

  const researchGovernance = (
    <>
      <section className={`model-banner research-banner ${researchReadiness?.fully_enabled ? "ready" : ""}`}>
        <div><FlaskConical size={28} /></div>
        <div>
          <span className="eyebrow">Level 9 reproducibility boundary</span>
          <h2>{researchReadiness?.fully_enabled ? "Governed research lifecycle is approved" : "Research governance foundation is ready"}</h2>
          <p>{researchReadiness?.reason || "Loading research governance."}</p>
        </div>
        <Pill tone={researchReadiness?.fully_enabled ? "green" : "amber"}>{researchReadiness?.fully_enabled ? "Research ready" : "Artifacts gated"}</Pill>
      </section>
      <section className="platform-summary-grid research-summary-grid">
        <Kpi icon={ShieldCheck} label="Readiness gates" value={`${researchReadiness?.summary.passed_gates ?? 0}/${researchReadiness?.summary.total_gates ?? 12}`} detail="Governance and science controls" tone="blue" />
        <Kpi icon={FileSearch} label="Reviewed labels" value={researchReadiness?.summary.reviewed_labels ?? 0} detail={`${researchReadiness?.summary.dataset_approved_labels ?? 0} dataset-approved`} tone="purple" />
        <Kpi icon={RefreshCw} label="Research runs" value={researchReadiness?.summary.registered_research_runs ?? 0} detail="Immutable run manifests" tone="amber" />
        <Kpi icon={Layers3} label="Approved bundles" value={researchReadiness?.summary.approved_model_bundles ?? 0} detail="Human promotion required" tone="green" />
      </section>
      <article className="panel model-gate-panel research-gate-panel">
        <div className="panel-header"><div><span className="panel-kicker">Research activation gates</span><h3>Lineage, evaluation, and promotion matrix</h3><p>Only checksum-linked artifacts may move a candidate toward shadow or active status.</p></div><Pill tone="purple">{researchReadiness?.contract_version || "research-governance/1.0"}</Pill></div>
        <div className="model-gate-grid research-gate-grid">
          {[
            ["evaluation_protocol_documented", "Evaluation protocol"],
            ["research_run_contract", "Run manifest contract"],
            ["repository_checksum_ledger", "Checksum ledger"],
            ["no_automatic_training_or_promotion", "No auto-promotion"],
            ["official_dataset_manifests_verified", "Official dataset lineage"],
            ["exact_feature_pipeline_reproduced", "Exact feature pipeline"],
            ["group_safe_splits_leakage_audited", "Leakage-audited splits"],
            ["three_branch_training_reproduced", "Three branch training"],
            ["group_safe_oof_and_calibration_reproduced", "OOF and calibration"],
            ["canonical_benchmark_reconciled", "Benchmark reconciliation"],
            ["independent_holdout_and_robustness_verified", "Independent holdout"],
            ["human_approval_and_rollback_drill", "Approval and rollback"],
          ].map(([gate, label]) => { const passed = researchReadiness?.gates[gate] ?? false; return <div key={gate}>{passed ? <CheckCircle2 size={16} /> : <Clock3 size={16} />}<span>{label}</span><Pill tone={passed ? "green" : "amber"}>{passed ? "Passed" : "Blocked"}</Pill></div>; })}
        </div>
      </article>
      <section className="platform-detail-grid research-detail-grid">
        <article className="panel"><div className="panel-header"><div><span className="panel-kicker">Controlled lifecycle</span><h3>Candidate promotion states</h3><p>Every transition requires evidence, approval, and a reversible fallback.</p></div></div><div className="delivery-state-line">{(researchReadiness?.lifecycle || []).map((state) => <Pill key={state} tone={state === "active" ? "green" : state === "rejected" || state === "retired" ? "red" : "neutral"}>{state}</Pill>)}</div><ul className="decision-rule-list">{(researchReadiness?.required_artifacts || []).map((item) => <li key={item}><CheckCircle2 size={16} /><span>{item}</span></li>)}</ul></article>
        <article className="panel"><div className="panel-header"><div><span className="panel-kicker">Scientific safety</span><h3>Governance invariants</h3><p>Production feedback remains separate from offline training evidence.</p></div></div><ul className="decision-rule-list">{(researchReadiness?.safety_invariants || []).map((rule) => <li key={rule}><ShieldCheck size={16} /><span>{rule}</span></li>)}</ul></article>
      </section>
      <article className="panel decision-safety-panel"><div><span className="panel-kicker">Next evidence</span><h3>Supply authoritative research artifacts</h3></div><p className="research-next-copy">The dashboard will reveal benchmark and promotion results only after the official dataset manifests, feature formulas, frozen preprocessing, golden vectors, evaluation reports, security review, and rollback drill are attached and validated.</p><button className="button secondary" onClick={() => navigate("System Readiness")}>Review all levels <ArrowRight size={15} /></button></article>
    </>
  );

  const platformServices = (
    <>
      <section className={`model-banner platform-banner ${platformReadiness?.fully_enabled ? "ready" : ""}`}>
        <div><HardDrive size={28} /></div>
        <div>
          <span className="eyebrow">Level 8 production boundary</span>
          <h2>{platformReadiness?.fully_enabled ? "Production platform controls are active" : "Platform software boundary is ready"}</h2>
          <p>{platformReadiness?.reason || "Loading platform readiness."}</p>
        </div>
        <Pill tone={platformReadiness?.fully_enabled ? "green" : "amber"}>
          {platformReadiness?.fully_enabled ? "Production ready" : "Production gated"}
        </Pill>
      </section>

      <section className="platform-summary-grid">
        <Kpi icon={ShieldCheck} label="Readiness gates" value={`${platformReadiness?.summary.passed_gates ?? 0}/${platformReadiness?.summary.total_gates ?? 12}`} detail="Evidence-backed controls" tone="blue" />
        <Kpi icon={Database} label="Database backend" value={platformReadiness?.summary.database_backend || "Unknown"} detail="PostgreSQL required for production" tone="purple" />
        <Kpi icon={RefreshCw} label="Delivery lifecycle" value={`${platformReadiness?.summary.delivery_states ?? 0} states`} detail="No external delivery claimed" tone="amber" />
        <Kpi icon={FileSearch} label="Upstream analyst core" value={platformReadiness?.upstream.level_7_core_enabled ? "Operational" : "Blocked"} detail="Full Level 7 remains separately gated" tone="green" />
      </section>

      <article className="panel model-gate-panel platform-gate-panel">
        <div className="panel-header">
          <div>
            <span className="panel-kicker">Production activation gates</span>
            <h3>Platform hardening matrix</h3>
            <p>Every control requires real deployment evidence before Level 8 can close.</p>
          </div>
          <Pill tone="purple">{platformReadiness?.contract_version || "platform-integration/1.0"}</Pill>
        </div>
        <div className="model-gate-grid platform-gate-grid">
          {[
            ["versioned_api_contract", "Versioned API"],
            ["collector_authentication_minimum", "Collector authentication"],
            ["siem_export_contract", "SIEM export contract"],
            ["durable_delivery_tracking", "Durable delivery"],
            ["production_postgresql", "Production PostgreSQL"],
            ["backup_restore_validated", "Backup and restore"],
            ["durable_bounded_queues", "Durable bounded queues"],
            ["analyst_identity_and_rbac", "Analyst identity/RBAC"],
            ["tls_and_external_secrets", "TLS and secrets"],
            ["deployment_observability", "Deployment observability"],
            ["performance_budgets_recorded", "Performance budgets"],
            ["nonprivileged_service_isolation_verified", "Service isolation"],
          ].map(([gate, label]) => {
            const passed = platformReadiness?.gates[gate] ?? false;
            return <div key={gate}>{passed ? <CheckCircle2 size={16} /> : <Clock3 size={16} />}<span>{label}</span><Pill tone={passed ? "green" : "amber"}>{passed ? "Passed" : "Blocked"}</Pill></div>;
          })}
        </div>
      </article>

      <section className="platform-detail-grid">
        <article className="panel">
          <div className="panel-header"><div><span className="panel-kicker">SOC integration</span><h3>Wazuh delivery contract</h3><p>Schema-preserving alert export is implemented; external delivery remains disabled until durable tracking and credentials exist.</p></div></div>
          <div className="delivery-state-line">
            {(platformReadiness?.delivery_states || []).map((state) => <Pill key={state} tone={state === "delivered" ? "green" : state === "failed" || state === "dead_letter" ? "red" : "neutral"}>{state.replace(/_/g, " ")}</Pill>)}
          </div>
          <ul className="decision-rule-list">
            {(platformReadiness?.capabilities || []).map((item) => <li key={item}><CheckCircle2 size={16} /><span>{item}</span></li>)}
          </ul>
        </article>
        <article className="panel">
          <div className="panel-header"><div><span className="panel-kicker">Exit-gate measurements</span><h3>Operational budgets</h3><p>TBD values deliberately keep production readiness open.</p></div></div>
          <div className="platform-budget-grid">
            {Object.entries(platformReadiness?.budgets || {}).map(([name, value]) => <div key={name}><span>{name.replace(/_/g, " ")}</span><strong>{value}</strong></div>)}
          </div>
        </article>
      </section>

      <article className="panel decision-safety-panel">
        <div><span className="panel-kicker">Non-negotiable controls</span><h3>Platform truthfulness</h3></div>
        <ul className="decision-rule-list">{(platformReadiness?.safety_invariants || []).map((rule) => <li key={rule}><ShieldCheck size={16} /><span>{rule}</span></li>)}</ul>
        <button className="button secondary" onClick={() => navigate("System Readiness")}>Review all levels <ArrowRight size={15} /></button>
      </article>
    </>
  );

  const decisionFusion = (
    <>
      <section className={`model-banner decision-banner ${decisionReadiness?.decision_enabled ? "ready" : ""}`}>
        <div>
          <GitMerge size={28} />
        </div>
        <div>
          <span className="eyebrow">Level 5 safety boundary</span>
          <h2>
            {decisionReadiness?.decision_enabled
              ? "Approved decision fusion is active"
              : decisionReadiness?.status === "fusion_not_configured"
                ? "Decision policy is not approved"
                : "Decision fusion is blocked by Level 4"}
          </h2>
          <p>
            {decisionReadiness?.reason ||
              "Decision output stays disabled until the upstream model and every fusion safety gate pass."}
          </p>
        </div>
        <Pill tone={decisionReadiness?.decision_enabled ? "green" : "amber"}>
          {decisionReadiness?.status?.replace(/_/g, " ") || "Unavailable"}
        </Pill>
      </section>

      <article className="panel model-gate-panel">
        <div className="panel-header">
          <div>
            <span className="panel-kicker">Activation gates</span>
            <h3>Decision policy readiness</h3>
            <p>
              Every control must pass before X-HNIDS may publish a fused decision.
            </p>
          </div>
          <Pill tone={decisionReadiness?.upstream.serving_enabled ? "blue" : "red"}>
            Level 4 {decisionReadiness?.upstream.serving_enabled ? "ready" : "blocked"}
          </Pill>
        </div>
        <div className="snapshot-metrics decision-policy-metrics">
          <div>
            <span>Policy</span>
            <strong>{decisionReadiness?.policy_id || "Not installed"}</strong>
          </div>
          <div>
            <span>Lifecycle</span>
            <strong>{decisionReadiness?.lifecycle_status?.replace(/_/g, " ") || "Missing"}</strong>
          </div>
          <div>
            <span>Verified artifacts</span>
            <strong>
              {decisionReadiness?.artifact_count ?? 0} / {decisionReadiness?.required_artifact_count ?? 4}
            </strong>
          </div>
        </div>
        {decisionReadiness?.policy_error && (
          <p className="form-error" role="alert">{decisionReadiness.policy_error}</p>
        )}
        <div className="model-gate-grid">
          {[
            ["level_4_serving_enabled", "Level 4 serving"],
            ["meta_feature_order_validated", "Meta-feature order"],
            ["catboost_hash_verified", "CatBoost hash"],
            ["calibration_validated", "Calibration"],
            ["abstention_policy_validated", "Abstention policy"],
            ["correlation_policy_validated", "Correlation policy"],
            ["golden_decisions_validated", "Golden decisions"],
            ["human_approved", "Human approval"],
          ].map(([gate, label]) => {
            const passed = decisionReadiness?.gates[gate] ?? false;
            return (
              <div key={gate}>
                {passed ? <CheckCircle2 size={16} /> : <Clock3 size={16} />}
                <span>{label}</span>
                <Pill tone={passed ? "green" : "amber"}>
                  {passed ? "Passed" : "Blocked"}
                </Pill>
              </div>
            );
          })}
        </div>
      </article>

      <section className="decision-workspace-grid">
        <article className="panel">
          <div className="panel-header">
            <div>
              <span className="panel-kicker">Versioned output contract</span>
              <h3>Decision fields</h3>
              <p>{decisionReadiness?.contract_version || "decision-fusion/1.0"}</p>
            </div>
            <Pill tone="purple">
              {decisionReadiness?.decision_fields.length ?? 0} fields
            </Pill>
          </div>
          <div className="decision-contract-grid">
            {(decisionReadiness?.decision_fields || []).map((field) => (
              <div className="decision-field-card" key={field.name}>
                <div>
                  <strong>{field.name.replace(/_/g, " ")}</strong>
                  <Pill tone={field.nullable ? "neutral" : "blue"}>
                    {field.nullable ? "Nullable" : "Required"}
                  </Pill>
                </div>
                <code>{field.type}</code>
                <p>{field.description}</p>
              </div>
            ))}
          </div>
        </article>

        <article className="panel">
          <div className="panel-header">
            <div>
              <span className="panel-kicker">Analyst interpretation</span>
              <h3>Display states</h3>
              <p>States describe evidence posture without overstating certainty.</p>
            </div>
          </div>
          <div className="decision-state-grid">
            {(decisionReadiness?.display_states || []).map((state) => (
              <div key={state.value}>
                <span className={`decision-state-mark ${state.value}`} />
                <section>
                  <strong>{state.value.replace(/_/g, " ")}</strong>
                  <p>{state.description}</p>
                </section>
              </div>
            ))}
          </div>
          <div className="decision-source-line">
            <span>Independent evidence sources</span>
            <div>
              {(decisionReadiness?.correlation_sources || []).map((source) => (
                <Pill key={source} tone="neutral">{source}</Pill>
              ))}
            </div>
          </div>
        </article>
      </section>

      <section className="decision-snapshot-grid">
        <article className="panel snapshot-status-card">
          <div className="panel-header">
            <div>
              <span className="panel-kicker">Immutable evidence foundation</span>
              <h3>Decision snapshot store</h3>
              <p>{snapshotStatus?.contract_version || "decision-snapshot/1.0"}</p>
            </div>
            <Pill tone={snapshotStatus?.storage_ready ? "green" : "amber"}>
              {snapshotStatus?.storage_ready ? "Storage ready" : "Unavailable"}
            </Pill>
          </div>
          <div className="snapshot-metrics">
            <div>
              <span>Saved snapshots</span>
              <strong>{snapshotStatus?.snapshot_count ?? 0}</strong>
            </div>
            <div>
              <span>Write path</span>
              <strong>Approved pipeline only</strong>
            </div>
            <div>
              <span>Identity</span>
              <strong>SHA-256 addressed</strong>
            </div>
          </div>
          <div className="snapshot-controls">
            {[
              [snapshotStatus?.append_only, "Append-only records"],
              [snapshotStatus?.content_addressed, "Content-addressed identity"],
              [snapshotStatus?.public_write_enabled === false, "Public writes disabled"],
            ].map(([passed, label]) => (
              <span key={label as string}>
                {passed ? <CheckCircle2 size={15} /> : <Clock3 size={15} />}
                {label as string}
              </span>
            ))}
          </div>
        </article>

        <article className="panel snapshot-list-card">
          <div className="panel-header">
            <div>
              <span className="panel-kicker">Recent immutable records</span>
              <h3>Decision snapshots</h3>
              <p>Only approved Level 5 outputs may create these records.</p>
            </div>
          </div>
          {decisionSnapshots.length ? (
            <div className="snapshot-list">
              {decisionSnapshots.map((snapshot) => (
                <div key={snapshot.snapshot_id}>
                  <code>{snapshot.snapshot_id}</code>
                  <span>
                    {snapshot.decision.display_state?.replace(/_/g, " ") || "Unavailable"}
                    {" · "}
                    {fmtDate(snapshot.created_at)}
                  </span>
                  <Pill tone="neutral">{snapshot.model_bundle_id}</Pill>
                </div>
              ))}
            </div>
          ) : (
            <div className="snapshot-empty">
              <Database size={22} />
              <strong>No approved snapshots yet</strong>
              <p>
                Storage is ready, but Level 4 and Level 5 must pass before any
                decision record can be created.
              </p>
            </div>
          )}
        </article>
      </section>

      <article className="panel decision-safety-panel">
        <div>
          <span className="panel-kicker">Non-negotiable controls</span>
          <h3>Live decision safety</h3>
        </div>
        <ul className="decision-rule-list">
          {(decisionReadiness?.safety_invariants || []).map((rule) => (
            <li key={rule}>
              <ShieldCheck size={16} />
              <span>{rule}</span>
            </li>
          ))}
        </ul>
        <button className="button secondary" onClick={() => navigate("Detection Models")}>
          Review upstream model gate <ArrowRight size={15} />
        </button>
      </article>
    </>
  );

  const explainability = (
    <>
      <section className={`model-banner explanation-banner ${explanationReadiness?.explanation_enabled ? "ready" : ""}`}>
        <div>
          <BrainCircuit size={28} />
        </div>
        <div>
          <span className="eyebrow">Level 6 assurance boundary</span>
          <h2>
            {explanationReadiness?.explanation_enabled
              ? "Approved explanation processing is active"
              : explanationReadiness?.status === "infrastructure_not_configured"
                ? "Explanation infrastructure is not approved"
                : "Explainability is blocked by Level 5"}
          </h2>
          <p>
            {explanationReadiness?.reason ||
              "Explanation jobs stay disabled until approved immutable decisions and every operational safety gate exist."}
          </p>
        </div>
        <Pill tone={explanationReadiness?.explanation_enabled ? "green" : "amber"}>
          {explanationReadiness?.status?.replace(/_/g, " ") || "Unavailable"}
        </Pill>
      </section>

      <article className="panel model-gate-panel">
        <div className="panel-header">
          <div>
            <span className="panel-kicker">Activation gates</span>
            <h3>Explanation system readiness</h3>
            <p>All ten controls must pass before explanation jobs may be accepted.</p>
          </div>
          <Pill tone={explanationReadiness?.upstream.decision_enabled ? "blue" : "red"}>
            Level 5 {explanationReadiness?.upstream.decision_enabled ? "ready" : "blocked"}
          </Pill>
        </div>
        <div className="model-gate-grid explanation-gate-grid">
          {[
            ["level_5_decision_enabled", "Level 5 decisions"],
            ["immutable_snapshot_contract_validated", "Immutable snapshots"],
            ["durable_bounded_queue_ready", "Durable bounded queue"],
            ["explainer_artifacts_verified", "Explainer artifacts"],
            ["dependent_feature_recompute_validated", "Feature recomputation"],
            ["fidelity_thresholds_validated", "Fidelity thresholds"],
            ["stability_thresholds_validated", "Stability thresholds"],
            ["timeout_recovery_validated", "Timeout recovery"],
            ["ingestion_isolation_verified", "Ingestion isolation"],
            ["human_approved", "Human approval"],
          ].map(([gate, label]) => {
            const passed = explanationReadiness?.gates[gate] ?? false;
            return (
              <div key={gate}>
                {passed ? <CheckCircle2 size={16} /> : <Clock3 size={16} />}
                <span>{label}</span>
                <Pill tone={passed ? "green" : "amber"}>
                  {passed ? "Passed" : "Blocked"}
                </Pill>
              </div>
            );
          })}
        </div>
      </article>

      <section className="explainer-grid">
        {(explanationReadiness?.explainers || []).map((method) => (
          <article className="panel explainer-card" key={method.method_id}>
            <div>
              <BrainCircuit size={18} />
              <Pill tone="neutral">{method.status}</Pill>
            </div>
            <h3>{method.title}</h3>
            <p>{method.purpose}</p>
            <footer>
              <Info size={15} />
              Requires an approved immutable decision snapshot
            </footer>
          </article>
        ))}
      </section>

      <section className="explanation-workspace-grid">
        <article className="panel">
          <div className="panel-header">
            <div>
              <span className="panel-kicker">Versioned result contract</span>
              <h3>Explanation fields</h3>
              <p>{explanationReadiness?.contract_version || "explainability-readiness/1.0"}</p>
            </div>
            <Pill tone="purple">
              {explanationReadiness?.explanation_fields.length ?? 0} fields
            </Pill>
          </div>
          <div className="decision-contract-grid">
            {(explanationReadiness?.explanation_fields || []).map((field) => (
              <div className="decision-field-card" key={field.name}>
                <div>
                  <strong>{field.name.replace(/_/g, " ")}</strong>
                  <Pill tone={field.nullable ? "neutral" : "blue"}>
                    {field.nullable ? "Nullable" : "Required"}
                  </Pill>
                </div>
                <code>{field.type}</code>
                <p>{field.description}</p>
              </div>
            ))}
          </div>
        </article>

        <aside className="explanation-side-stack">
          <article className="panel">
            <div className="panel-header">
              <div>
                <span className="panel-kicker">Durable lifecycle</span>
                <h3>Job states</h3>
                <p>Failure and timeout states remain visible.</p>
              </div>
            </div>
            <div className="job-state-grid">
              {(explanationReadiness?.job_states || []).map((state) => (
                <div key={state.value}>
                  <Pill
                    tone={
                      state.value === "completed"
                        ? "green"
                        : state.value === "failed" || state.value === "timed_out"
                          ? "red"
                          : "neutral"
                    }
                  >
                    {state.value.replace(/_/g, " ")}
                  </Pill>
                  <p>{state.description}</p>
                </div>
              ))}
            </div>
          </article>
          <article className="panel">
            <div className="panel-header">
              <div>
                <span className="panel-kicker">Reliability coverage</span>
                <h3>Robustness dimensions</h3>
              </div>
            </div>
            <div className="robustness-tags">
              {(explanationReadiness?.robustness_dimensions || []).map((dimension) => (
                <span key={dimension}>{dimension.replace(/_/g, " ")}</span>
              ))}
            </div>
          </article>
        </aside>
      </section>

      <article className="panel decision-safety-panel explanation-safety-panel">
        <div>
          <span className="panel-kicker">Non-negotiable controls</span>
          <h3>Explanation safety</h3>
        </div>
        <ul className="decision-rule-list">
          {(explanationReadiness?.safety_invariants || []).map((rule) => (
            <li key={rule}>
              <ShieldCheck size={16} />
              <span>{rule}</span>
            </li>
          ))}
        </ul>
        <button className="button secondary" onClick={() => navigate("Decision Fusion")}>
          Review upstream decision gate <ArrowRight size={15} />
        </button>
      </article>
    </>
  );

  const profilePage = (
    <div className="profile-page-layout">
      <section className="panel profile-editor">
        <section className="profile-hero">
          <div className="profile-avatar">
            <UserRound size={24} />
          </div>
          <div>
            <span className="panel-kicker">LOCAL ANALYST</span>
            <h3>{profileDraft.name || "Unnamed analyst"}</h3>
            <p>{profileDraft.role || "Security operations role"}</p>
          </div>
          <Pill tone="blue">Browser profile</Pill>
        </section>
        <div className="profile-section-heading">
          <div>
            <h2>Personal and team details</h2>
            <p>Used to identify local investigation and review activity.</p>
          </div>
        </div>
        <div className="form-grid profile-form">
          <label>
            <span>Display name</span>
            <input
              id="profile-display-name"
              name="profile-display-name"
              value={profileDraft.name}
              onChange={(e) =>
                setProfileDraft({ ...profileDraft, name: e.target.value })
              }
              placeholder="Analyst name"
            />
          </label>
          <label>
            <span>Role</span>
            <input
              id="profile-role"
              name="profile-role"
              value={profileDraft.role}
              onChange={(e) =>
                setProfileDraft({ ...profileDraft, role: e.target.value })
              }
              placeholder="Security Analyst"
            />
          </label>
          <label>
            <span>Email</span>
            <div className="input-with-icon">
              <Mail size={15} />
              <input
                id="profile-email"
                name="profile-email"
                type="email"
                value={profileDraft.email}
                onChange={(e) =>
                  setProfileDraft({ ...profileDraft, email: e.target.value })
                }
                placeholder="analyst@example.com"
              />
            </div>
          </label>
          <label>
            <span>Team</span>
            <input
              id="profile-team"
              name="profile-team"
              value={profileDraft.team}
              onChange={(e) =>
                setProfileDraft({ ...profileDraft, team: e.target.value })
              }
              placeholder="SOC team"
            />
          </label>
          <label className="full-field">
            <span>Timezone</span>
            <input
              id="profile-timezone"
              name="profile-timezone"
              value={profileDraft.timezone}
              onChange={(e) =>
                setProfileDraft({ ...profileDraft, timezone: e.target.value })
              }
              placeholder="Asia/Dhaka"
            />
          </label>
        </div>
        <p className="profile-privacy">
          <Info size={15} />
          This profile is stored only in this browser. Production identity,
          sign-in, and role-based access control are not configured.
        </p>
        <div className="profile-page-actions">
          <button
            className="button secondary"
            onClick={() => {
              setProfileDraft(profile);
              setError("");
              setFeedback("Unsaved profile changes reset.");
            }}
          >
            Reset changes
          </button>
          <button className="button primary" onClick={saveProfile}>
            Save profile
          </button>
        </div>
      </section>
      <aside className="profile-side" aria-label="Profile context">
        <section className="panel">
          <div className="profile-section-heading compact">
            <div>
              <span className="panel-kicker">CURRENT SESSION</span>
              <h2>Operational context</h2>
            </div>
          </div>
          <div className="profile-context">
            <div>
              <span>Workspace</span>
              <strong>X-HNIDS Local</strong>
            </div>
            <div>
              <span>API</span>
              <strong>
                {health?.status === "ok" ? "Healthy" : "Status unknown"}
              </strong>
            </div>
            <div>
              <span>Sensor</span>
              <strong>
                {live?.active
                  ? `${live.interface || "Interface"} active`
                  : "Attention required"}
              </strong>
            </div>
            <div>
              <span>Appearance</span>
              <strong>{theme === "dark" ? "Dark mode" : "Light mode"}</strong>
            </div>
          </div>
        </section>
        <section className="panel">
          <div className="profile-section-heading compact">
            <div>
              <span className="panel-kicker">QUICK ACCESS</span>
              <h2>Analyst workspaces</h2>
            </div>
          </div>
          <div className="profile-shortcuts" aria-label="Profile shortcuts">
            <button
              className="profile-shortcut"
              onClick={() => navigate("Investigations")}
            >
              <FileSearch size={17} />
              <span>
                <strong>Investigations</strong>
                <small>Review evidence-driven cases</small>
              </span>
              <ChevronRight size={15} />
            </button>
            <button
              className="profile-shortcut"
              onClick={() => navigate("Sensors")}
            >
              <Radio size={17} />
              <span>
                <strong>Sensor health</strong>
                <small>Inspect collection status</small>
              </span>
              <ChevronRight size={15} />
            </button>
            <button
              className="profile-shortcut"
              onClick={() => navigate("System Readiness")}
            >
              <ShieldCheck size={17} />
              <span>
                <strong>System readiness</strong>
                <small>Check capability boundaries</small>
              </span>
              <ChevronRight size={15} />
            </button>
          </div>
        </section>
      </aside>
    </div>
  );

  const current =
    page === "Overview"
      ? overview
      : page === "Live Traffic"
        ? traffic
        : page === "Detections"
          ? detections
          : page === "Sensors"
            ? sensors
            : page === "Feature Integrity"
              ? featureIntegrityPage
            : page === "Network Intelligence"
              ? networkIntelligence
            : page === "Action Center"
              ? actionCenter
            : page === "Investigations"
              ? investigations
              : page === "Packet Analysis"
                ? packetAnalysis
                : page === "Detection Models"
                  ? models
                  : page === "Decision Fusion"
                    ? decisionFusion
                    : page === "Explainability"
                      ? explainability
                    : page === "Platform Services"
                      ? platformServices
                    : page === "Research Governance"
                      ? researchGovernance
                  : page === "Profile"
                    ? profilePage
                    : readinessPage;

  return (
    <div
      className={`app-shell ${sidebarCollapsed ? "sidebar-collapsed" : ""}`}
      style={{ "--sidebar-width": `${sidebarWidth}px` } as CSSProperties}
    >
      <button
        className={`mobile-scrim ${sidebarOpen ? "visible" : ""}`}
        aria-label="Close navigation"
        onClick={() => setSidebarOpen(false)}
      />
      <aside
        id="primary-sidebar"
        className={`sidebar ${sidebarOpen ? "open" : ""}`}
      >
        <div
          className="sidebar-resize-handle"
          role="separator"
          aria-label="Resize navigation sidebar"
          aria-orientation="vertical"
          aria-valuemin={SIDEBAR_MIN_WIDTH}
          aria-valuemax={SIDEBAR_MAX_WIDTH}
          aria-valuenow={sidebarWidth}
          tabIndex={sidebarCollapsed ? -1 : 0}
          title="Drag to resize · Double-click to reset"
          onPointerDown={startSidebarResize}
          onPointerMove={moveSidebarResize}
          onPointerUp={finishSidebarResize}
          onPointerCancel={finishSidebarResize}
          onDoubleClick={() => saveSidebarWidth(SIDEBAR_DEFAULT_WIDTH)}
          onKeyDown={resizeSidebarWithKeyboard}
        />
        <div className="brand">
          <div className="brand-mark">
            <Shield size={21} />
          </div>
          <section>
            <strong>X-HNIDS</strong>
            <span>Network Defense</span>
          </section>
          <button
            type="button"
            className="sidebar-collapse"
            aria-controls="primary-sidebar"
            aria-expanded={!sidebarCollapsed}
            aria-label={
              sidebarCollapsed ? "Expand navigation" : "Collapse navigation"
            }
            title={
              sidebarCollapsed ? "Expand navigation" : "Collapse navigation"
            }
            onClick={toggleSidebar}
          >
            {sidebarCollapsed ? (
              <PanelLeftOpen size={17} />
            ) : (
              <PanelLeftClose size={17} />
            )}
          </button>
        </div>
        <nav aria-label="Primary navigation">
          {navGroups.map((g) => (
            <div className="nav-group" key={g.label}>
              <span>{g.label}</span>
              {g.items.map(({ name, icon: Icon }) => {
                const label = name === "Action Center" ? "Recommendations" : name;
                return (
                  <button
                    key={name}
                    className={page === name ? "active" : ""}
                    aria-current={page === name ? "page" : undefined}
                    aria-label={label}
                    title={sidebarCollapsed ? label : undefined}
                    onClick={() => navigate(name)}
                  >
                    <Icon size={18} />
                    <span className="nav-label">{label}</span>
                    {page === name && <i />}
                  </button>
                );
              })}
            </div>
          ))}
        </nav>
        <div
          className="sidebar-status"
          title={
            sidebarCollapsed
              ? `${live?.active ? "Monitoring active" : "Sensor attention"} — ${live?.interface || "Local sensor"}`
              : undefined
          }
        >
          <div>
            <i className={live?.active ? "online" : ""} />
            <strong>
              {live?.active ? "Monitoring active" : "Sensor attention"}
            </strong>
          </div>
          <span>
            {live?.interface || "Local sensor"} · {live?.segments_present || 0}{" "}
            segments
          </span>
          <button
            aria-label="View collection health"
            onClick={() => navigate("Sensors")}
          >
            <span>View collection health</span>
            <ChevronRight size={14} />
          </button>
        </div>
      </aside>
      <main className="main-shell">
        <header className="topbar">
          <button
            className="icon-button mobile-menu"
            aria-label="Open navigation"
            onClick={() => setSidebarOpen(true)}
          >
            <Menu size={19} />
          </button>
          <div className="topbar-context" aria-label="Current workspace">
            <span>{pageMeta[page].eyebrow}</span>
            <strong>{pageMeta[page].title}</strong>
          </div>
          <div className="topbar-actions">
            <span className="sync-state">
              <i className={live?.active ? "online" : ""} />
              {live?.active ? "Live" : "Offline"}
            </span>
            <button
              className="icon-button theme-toggle"
              aria-label={`Switch to ${theme === "light" ? "dark" : "light"} mode`}
              title={`Switch to ${theme === "light" ? "dark" : "light"} mode`}
              onClick={toggleTheme}
            >
              {theme === "light" ? <Moon size={17} /> : <Sun size={17} />}
            </button>
            <button
              className="icon-button"
              aria-label="Refresh dashboard"
              title="Refresh dashboard"
              onClick={() => void refresh(true)}
              disabled={refreshing}
            >
              <RefreshCw className={refreshing ? "spin" : ""} size={17} />
            </button>
            <button
              className="icon-button notification-button"
              aria-label={`${Math.min(alerts.length, 99)} detections`}
              title="Open detections"
              onClick={() => navigate("Detections")}
            >
              <Bell size={17} />
              {alerts.length > 0 && <span>{Math.min(alerts.length, 99)}</span>}
            </button>
            <button
              className={`avatar-button ${page === "Profile" ? "active" : ""}`}
              aria-label="Open analyst profile"
              title="Analyst profile"
              onClick={openProfile}
            >
              {profileInitials(profile.name)}
            </button>
          </div>
        </header>
        <div className="page-wrap">
          <div className="page-heading">
            <div>
              <span className="eyebrow">{pageMeta[page].eyebrow}</span>
              <h1>{pageMeta[page].title}</h1>
              <p>{pageMeta[page].description}</p>
            </div>
            <div className="page-actions">
              {page === "Profile" ? (
                <>
                  <button
                    className="button secondary"
                    onClick={() => navigate("Overview")}
                  >
                    Back to dashboard
                  </button>
                  <button className="button primary" onClick={saveProfile}>
                    Save changes
                  </button>
                </>
              ) : (page === "Overview" || page === "Sensors") ? (
                <>
                  {page === "Sensors" && (
                    <button
                      className="button secondary"
                      onClick={() => setChecklistOpen(true)}
                    >
                      <ShieldCheck size={16} />
                      Verify collection
                    </button>
                  )}
                  <button
                    className="button primary"
                    onClick={() => openSource("pcap")}
                  >
                    <UploadCloud size={16} />
                    Add traffic source
                  </button>
                </>
              ) : null}
            </div>
          </div>
          {feedback && (
            <div className="toast success" role="status">
              <CheckCircle2 size={18} />
              <span>{feedback}</span>
              <button
                aria-label="Dismiss success"
                onClick={() => setFeedback("")}
              >
                <X size={16} />
              </button>
            </div>
          )}
          {error && (
            <div className="toast error" role="alert">
              <AlertTriangle size={18} />
              <span>{error}</span>
              <button aria-label="Dismiss error" onClick={() => setError("")}>
                <X size={16} />
              </button>
            </div>
          )}
          {current}
        </div>
      </main>
      {sourceOpen && (
        <Modal
          title="Add a traffic source"
          description="Choose how authorized network evidence enters the console."
          onClose={() => setSourceOpen(false)}
          width="820px"
          className="source-modal"
        >
          <div className="source-tabs" role="tablist">
            {(
              [
                ["machine", Radio, "Machine", "Sensor and connections"],
                ["pcap", FileUp, "PCAP import", "Wireshark evidence"],
                ["lab", FlaskConical, "Isolated lab", "Safe scenario"],
              ] as const
            ).map(([mode, Icon, title, copy]) => (
              <button
                key={mode}
                role="tab"
                aria-selected={sourceMode === mode}
                className={sourceMode === mode ? "active" : ""}
                onClick={() => setSourceMode(mode)}
              >
                <Icon size={18} />
                <span>
                  <strong>{title}</strong>
                  <small>{copy}</small>
                </span>
              </button>
            ))}
          </div>
          {sourceMode === "machine" && (
            <div className="modal-body">
              <div className={`source-status ${live?.active ? "online" : ""}`}>
                <Radio size={22} />
                <div>
                  <strong>
                    {live?.active
                      ? "Full-packet sensor active"
                      : "Packet sensor unavailable"}
                  </strong>
                  <span>
                    {live?.interface || "No interface"} ·{" "}
                    {live?.segment_seconds || 0}s rotation
                  </span>
                </div>
                <Pill tone={live?.active ? "green" : "red"}>
                  {live?.active ? "Capturing" : "Offline"}
                </Pill>
              </div>
              <div className="form-grid">
                <label>
                  <span>Capture interface</span>
                  <RoundedSelect
                    id="connection-interface"
                    ariaLabel="Capture interface"
                    value={selectedInterface}
                    onChange={setSelectedInterface}
                    options={machineInterfaceOptions}
                    className="source-interface-select"
                  />
                  <small className="field-help">The active packet sensor is shown first. Other adapters can be sampled without changing capture.</small>
                </label>
                <label>
                  <span>Maximum records</span>
                  <input
                    type="number"
                    min="1"
                    max="100"
                    value={sampleSize}
                    onChange={(e) => setSampleSize(Number(e.target.value))}
                  />
                </label>
              </div>
              <div className="info-note">
                <Info size={16} />
                Sampling imports the selected adapter's current connection
                table. Full packets continue to be captured only by the
                active sensor shown above.
              </div>
              <div className="modal-actions">
                <button
                  className="button secondary"
                  onClick={() => {
                    setSourceOpen(false);
                    navigate("Sensors");
                  }}
                >
                  View sensor
                </button>
                <button
                  className="button primary"
                  disabled={busy}
                  onClick={() => void sampleConnections()}
                >
                  {busy ? "Importing…" : "Import current connections"}
                </button>
              </div>
            </div>
          )}
          {sourceMode === "pcap" && (
            <div className="modal-body">
              <input
                ref={fileRef}
                className="sr-only"
                type="file"
                accept=".pcap,.pcapng"
                onChange={(e) =>
                  e.target.files?.[0] && selectFile(e.target.files[0])
                }
              />
              <button
                className={`drop-zone ${dragOver ? "dragging" : ""}`}
                onClick={() => fileRef.current?.click()}
                onDragOver={(e) => {
                  e.preventDefault();
                  setDragOver(true);
                }}
                onDragLeave={() => setDragOver(false)}
                onDrop={(e) => {
                  e.preventDefault();
                  setDragOver(false);
                  if (e.dataTransfer.files[0])
                    selectFile(e.dataTransfer.files[0]);
                }}
              >
                <UploadCloud size={24} />
                <strong>
                  {pcapFile?.name || "Choose or drop a packet capture"}
                </strong>
                <span>
                  {pcapFile
                    ? `${fmtBytes(pcapFile.size)} ready for validation`
                    : "PCAP or PCAPNG · maximum 64 MiB"}
                </span>
              </button>
              <div className="info-note">
                <Fingerprint size={16} />
                The file is sent only after you press Import. It is
                fingerprinted, parsed, and deduplicated.
              </div>
              {pcapSummary && (
                <div className="import-result">
                  <CheckCircle2 size={18} />
                  <div>
                    <strong>Capture verified</strong>
                    <span>
                      {pcapSummary.packet_count} packets ·{" "}
                      {pcapSummary.flow_count} flows
                    </span>
                  </div>
                </div>
              )}
              <div className="modal-actions">
                <button
                  className="button secondary"
                  disabled={busy}
                  onClick={() => void safeSample()}
                >
                  Load safe sample
                </button>
                <button
                  className="button primary"
                  disabled={busy || !pcapFile}
                  onClick={() => void uploadPcap()}
                >
                  {busy ? "Validating…" : "Import and ingest"}
                </button>
              </div>
            </div>
          )}
          {sourceMode === "lab" && (
            <div className="modal-body">
              <div className="source-status online">
                <FlaskConical size={22} />
                <div>
                  <strong>Isolated validation range</strong>
                  <span>
                    10.10.10.10 · 60-second maximum · approval required
                  </span>
                </div>
                <Pill tone="green">Contained</Pill>
              </div>
              <div className="info-note">
                <ShieldCheck size={16} />
                This validates metadata only. It does not launch traffic,
                exploits, or external actions.
              </div>
              <div className="modal-actions">
                <button
                  className="button secondary"
                  onClick={() => setSourceOpen(false)}
                >
                  Cancel
                </button>
                <button
                  className="button primary"
                  disabled={busy}
                  onClick={() => void validateLab()}
                >
                  {busy ? "Validating…" : "Validate scenario"}
                </button>
              </div>
            </div>
          )}
        </Modal>
      )}
      {sensorSetupOpen && (
        <Modal
          title="Start privileged packet capture"
          description="Windows requires administrator approval before a network adapter can be captured."
          onClose={() => setSensorSetupOpen(false)}
          width="680px"
        >
          <div className="modal-body">
            <div className="info-note sensor-permission-note">
              <ShieldAlert size={17} />
              <span>
                The dashboard cannot grant administrator access from the browser. The local PowerShell launcher will request a Windows UAC approval, validate the adapter and capture tools, and refuse to claim a live sensor unless those checks pass.
              </span>
            </div>
            <ol className="sensor-start-steps">
              <li>Press <strong>Allow and start capture</strong> below.</li>
              <li>Approve the administrator prompt shown by Windows.</li>
              <li>The dashboard will refresh automatically after the first segment is written.</li>
            </ol>
            <pre className="sensor-command">{`powershell -ExecutionPolicy Bypass -File .\\scripts\\start_level2_machine_sensor.ps1 -InterfaceName "${live?.interface || "Ethernet 3"}"`}</pre>
            <div className="modal-actions">
              <button
                className="button secondary"
                disabled={busy}
                onClick={() => void copySensorCommand()}
              >
                Copy command
              </button>
              <button
                className="button primary"
                disabled={busy}
                onClick={() => void startSensor()}
              >
                {busy ? "Requesting UAC…" : "Allow and start capture"}
              </button>
            </div>
            <p className="muted sensor-permission-footnote">
              This machine currently needs Windows Npcap/Wireshark dumpcap and WSL Zeek plus Suricata for full Level 2 processing. If only dumpcap is available, the launcher can be run with <code>-CaptureOnly</code>, but the dashboard will keep processing incomplete and will not mark Level 2 online.
            </p>
          </div>
        </Modal>
      )}
      {checklistOpen && (
        <Modal
          title="Collection verification"
          description="Record human checks required for trustworthy collection."
          onClose={() => setChecklistOpen(false)}
          width="640px"
        >
          <div className="modal-body">
            <div className="check-options">
              {(
                [
                  ["span_port_confirmed", "Capture source confirmed"],
                  ["span_direction_verified", "Traffic direction verified"],
                  ["traffic_visible_on_sensor", "Traffic visible on sensor"],
                  ["utc_clock_synced", "UTC clock synchronized"],
                  ["isolation_verified", "Lab isolation verified"],
                ] as const
              ).map(([key, label]) => (
                <label key={key}>
                  <input
                    type="checkbox"
                    checked={checklist[key]}
                    onChange={(e) =>
                      setChecklist((c) => ({ ...c, [key]: e.target.checked }))
                    }
                  />
                  <span>{label}</span>
                </label>
              ))}
            </div>
            <div className="form-grid">
              <label>
                <span>Verified by</span>
                <input
                  value={checklist.verified_by}
                  onChange={(e) =>
                    setChecklist((c) => ({ ...c, verified_by: e.target.value }))
                  }
                />
              </label>
              <label className="full-field">
                <span>Notes</span>
                <textarea
                  rows={3}
                  value={checklist.notes}
                  onChange={(e) =>
                    setChecklist((c) => ({ ...c, notes: e.target.value }))
                  }
                />
              </label>
            </div>
            <div className="modal-actions">
              <button
                className="button secondary"
                onClick={() => setChecklistOpen(false)}
              >
                Cancel
              </button>
              <button
                className="button primary"
                disabled={busy}
                onClick={() => void submitChecklist()}
              >
                {busy ? "Checking…" : "Save verification"}
              </button>
            </div>
          </div>
        </Modal>
      )}
      {caseDeleteTarget && (
        <Modal
          title="Delete investigation"
          description="Remove this case from the investigation workspace. Linked detection evidence will remain available."
          onClose={() => setCaseDeleteTarget(null)}
          width="520px"
        >
          <div className="modal-body">
            <div className="delete-confirmation">
              <Trash2 size={20} />
              <div>
                <strong>
                  Delete CASE-{String(caseDeleteTarget.id).padStart(4, "0")}?
                </strong>
                <p>{caseDeleteTarget.title}</p>
              </div>
            </div>
            <div className="info-note">
              <Info size={16} />
              This removes the investigation, its review labels, and evidence links. Original detections and packet evidence are not deleted.
            </div>
            <div className="modal-actions">
              <button
                className="button secondary"
                disabled={busy}
                onClick={() => setCaseDeleteTarget(null)}
              >
                Cancel
              </button>
              <button
                className="button danger"
                disabled={busy}
                onClick={() => void deleteCase()}
              >
                {busy ? "Deleting…" : "Delete investigation"}
              </button>
            </div>
          </div>
        </Modal>
      )}
      {selectedFlow && (
        <Modal
          title="Flow evidence"
          description="Normalized connection details and evidence identity."
          onClose={() => setSelectedFlow(null)}
          width="620px"
        >
          <div className="modal-body">
            <div className="flow-route">
              <div>
                <span>Source</span>
                <strong className="mono">
                  {selectedFlow.src_ip}:{selectedFlow.src_port ?? "—"}
                </strong>
              </div>
              <ArrowRight size={20} />
              <div>
                <span>Destination</span>
                <strong className="mono">
                  {selectedFlow.dst_ip}:{selectedFlow.dst_port ?? "—"}
                </strong>
              </div>
            </div>
            <dl className="metric-list">
              <div>
                <dt>Protocol</dt>
                <dd>{selectedFlow.protocol.toUpperCase()}</dd>
              </div>
              <div>
                <dt>Observed</dt>
                <dd>{fmtDate(selectedFlow.timestamp)}</dd>
              </div>
              <div>
                <dt>Origin</dt>
                <dd>{selectedFlow.origin}</dd>
              </div>
              <div>
                <dt>Sensor</dt>
                <dd className="mono">{selectedFlow.sensor_id}</dd>
              </div>
              <div>
                <dt>Volume</dt>
                <dd>
                  {fmtBytes(
                    (selectedFlow.bytes_orig || 0) +
                      (selectedFlow.bytes_resp || 0),
                  )}
                </dd>
              </div>
              <div>
                <dt>Event ID</dt>
                <dd className="mono wrap">{selectedFlow.event_id}</dd>
              </div>
            </dl>
            <div className="modal-actions">
              <button
                className="button primary"
                onClick={() => setSelectedFlow(null)}
              >
                Done
              </button>
            </div>
          </div>
        </Modal>
      )}
      {selectedAlert && (
        <Modal
          title={`Detection #${selectedAlert.id}`}
          description="Review the detection evidence before creating an investigation."
          onClose={() => setSelectedAlert(null)}
          width="720px"
        >
          <div className="modal-body">
            <section className="detection-detail-hero">
              <div className="detection-detail-icon">
                <ShieldAlert size={21} />
              </div>
              <div>
                <div className="detection-detail-meta">
                  <Pill
                    tone={
                      ["high", "critical"].includes(
                        selectedAlert.severity.toLowerCase(),
                      )
                        ? "red"
                        : "amber"
                    }
                  >
                    {selectedAlert.severity}
                  </Pill>
                  <Pill tone="blue">{selectedAlert.status}</Pill>
                </div>
                <h3>{selectedAlert.title}</h3>
                <p>
                  {selectedAlert.source_type} evidence from {selectedAlert.sensor_id}.
                </p>
              </div>
            </section>
            <dl className="metric-list detection-detail-list">
              <div>
                <dt>Observed</dt>
                <dd>{fmtDate(selectedAlert.event_time)}</dd>
              </div>
              <div>
                <dt>Evidence source</dt>
                <dd>{selectedAlert.origin}</dd>
              </div>
              <div>
                <dt>Sensor</dt>
                <dd className="mono">{selectedAlert.sensor_id}</dd>
              </div>
              <div>
                <dt>Signature ID</dt>
                <dd className="mono">
                  {selectedAlert.signature_id || "Not supplied"}
                </dd>
              </div>
              <div>
                <dt>Linked flow</dt>
                <dd>{selectedAlert.flow_id ?? "Not linked"}</dd>
              </div>
              <div>
                <dt>Model version</dt>
                <dd>{selectedAlert.model_version || "Signature evidence"}</dd>
              </div>
              <div>
                <dt>Evidence hash</dt>
                <dd className="mono wrap">
                  {selectedAlert.raw_hash || "Not supplied"}
                </dd>
              </div>
            </dl>
            <div className="info-note">
              <Info size={16} />
              A detection is evidence for analyst review, not automatic proof of
              compromise. Creating a case preserves this detection in the audit trail.
            </div>
            <div className="modal-actions">
              <button
                className="button secondary"
                onClick={() => setSelectedAlert(null)}
              >
                Close
              </button>
              <button
                className="button primary"
                disabled={busy}
                onClick={() => void createCase(selectedAlert)}
              >
                <FileSearch size={16} />
                {busy ? "Creating…" : "Create case"}
              </button>
            </div>
          </div>
        </Modal>
      )}
      {selectedCase && (
        <Modal
          title={`CASE-${String(selectedCase.id).padStart(4, "0")}: ${selectedCase.title}`}
          description="Manage ownership, lifecycle, linked evidence, and analyst verdicts."
          onClose={() => setSelectedCase(null)}
          width="860px"
        >
          <div className="case-detail-body">
            <section className="case-detail-summary">
              <div>
                <span>Priority</span>
                <Pill
                  tone={
                    ["high", "critical"].includes(selectedCase.priority)
                      ? "red"
                      : "amber"
                  }
                >
                  {selectedCase.priority}
                </Pill>
              </div>
              <div>
                <span>Created</span>
                <strong>{fmtDate(selectedCase.created_at)}</strong>
              </div>
              <div>
                <span>Updated</span>
                <strong>{fmtDate(selectedCase.updated_at)}</strong>
              </div>
              <div>
                <span>Evidence</span>
                <strong>
                  {selectedCase.linked_alerts.length} linked detection
                  {selectedCase.linked_alerts.length === 1 ? "" : "s"}
                </strong>
              </div>
            </section>
            <section className="case-workflow">
              <div className="case-section-heading">
                <div>
                  <span className="panel-kicker">Case workflow</span>
                  <h3>Assignment and status</h3>
                </div>
              </div>
              <div className="form-grid">
                <label>
                  <span>Status</span>
                  <RoundedSelect
                    id="case-status"
                    ariaLabel="Status"
                    value={caseStatus}
                    onChange={(value) =>
                      setCaseStatus(
                        value as "open" | "investigating" | "closed",
                      )
                    }
                    options={[
                      { value: "open", label: "Open" },
                      { value: "investigating", label: "Investigating" },
                      { value: "closed", label: "Closed" },
                    ]}
                  />
                </label>
                <label>
                  <span>Owner</span>
                  <input
                    id="case-owner"
                    name="case-owner"
                    value={caseOwner}
                    placeholder="Assign an analyst"
                    onChange={(e) => setCaseOwner(e.target.value)}
                  />
                </label>
              </div>
              <div className="case-action-row">
                <span>Changes are written to the immutable audit history.</span>
                <button
                  className="button primary"
                  disabled={busy}
                  onClick={() => void updateCase()}
                >
                  {busy ? "Saving…" : "Save case changes"}
                </button>
              </div>
            </section>
            <section className="case-evidence">
              <div className="case-section-heading">
                <div>
                  <span className="panel-kicker">Linked evidence</span>
                  <h3>Detection evidence</h3>
                </div>
              </div>
              {selectedCase.linked_alerts.map((alert) => (
                <article key={alert.id}>
                  <div>
                    <Pill
                      tone={
                        ["high", "critical"].includes(alert.severity)
                          ? "red"
                          : "amber"
                      }
                    >
                      {alert.severity}
                    </Pill>
                    <strong>{alert.title}</strong>
                  </div>
                  <span>
                    {alert.sensor_id} · Signature{" "}
                    {alert.signature_id || "not supplied"} ·{" "}
                    {fmtDate(alert.event_time)}
                  </span>
                </article>
              ))}
              {!selectedCase.linked_alerts.length && (
                <p className="case-empty-copy">
                  No detection is linked to this case.
                </p>
              )}
            </section>
            <section className="case-workflow">
              <div className="case-section-heading">
                <div>
                  <span className="panel-kicker">Analyst verdict</span>
                  <h3>Record reviewed evidence</h3>
                </div>
              </div>
              <div className="form-grid">
                <label>
                  <span>Verdict</span>
                  <RoundedSelect
                    id="review-label"
                    ariaLabel="Verdict"
                    value={reviewLabel}
                    onChange={(value) =>
                      setReviewLabel(
                        value as
                          | "true_positive"
                          | "false_positive"
                          | "insufficient_evidence",
                      )
                    }
                    options={[
                      { value: "true_positive", label: "True positive" },
                      { value: "false_positive", label: "False positive" },
                      {
                        value: "insufficient_evidence",
                        label: "Insufficient evidence",
                      },
                    ]}
                  />
                </label>
                <label>
                  <span>Reviewer</span>
                  <input
                    id="case-reviewer"
                    name="case-reviewer"
                    value={reviewer}
                    onChange={(e) => setReviewer(e.target.value)}
                  />
                </label>
                <label className="full-field">
                  <span>Review notes</span>
                  <textarea
                    id="review-notes"
                    name="review-notes"
                    rows={3}
                    value={reviewNotes}
                    placeholder="Explain the evidence supporting this verdict"
                    onChange={(e) => setReviewNotes(e.target.value)}
                  />
                </label>
              </div>
              <div className="case-action-row">
                <span>
                  Verdicts are never approved for training automatically.
                </span>
                <button
                  className="button primary"
                  disabled={busy}
                  onClick={() => void addCaseReview()}
                >
                  {busy ? "Recording…" : "Record verdict"}
                </button>
              </div>
            </section>
            <section className="case-history">
              <div className="case-section-heading">
                <div>
                  <span className="panel-kicker">Review history</span>
                  <h3>Analyst decisions</h3>
                </div>
                <Pill tone="blue">{selectedCase.reviews.length} reviews</Pill>
              </div>
              {selectedCase.reviews.map((review) => (
                <article key={review.id}>
                  <div>
                    <Pill
                      tone={
                        review.label === "true_positive"
                          ? "red"
                          : review.label === "false_positive"
                            ? "green"
                            : "amber"
                      }
                    >
                      {review.label.replace(/_/g, " ")}
                    </Pill>
                    <strong>{review.reviewer}</strong>
                    <span>{fmtDate(review.reviewed_at)}</span>
                  </div>
                  <p>{review.notes}</p>
                  <small>
                    {review.approved_for_dataset
                      ? "Approved for dataset"
                      : "Not approved for training"}
                  </small>
                </article>
              ))}
              {!selectedCase.reviews.length && (
                <p className="case-empty-copy">
                  No analyst verdict has been recorded.
                </p>
              )}
            </section>
            <section className="case-audit">
              <div className="case-section-heading">
                <div>
                  <span className="panel-kicker">Audit trail</span>
                  <h3>Case activity</h3>
                </div>
              </div>
              {selectedCase.audit_events.map((event) => (
                <div key={event.id}>
                  <i />
                  <strong>{event.action}</strong>
                  <span>by {event.actor}</span>
                  <time>{fmtDate(event.at)}</time>
                </div>
              ))}
            </section>
          </div>
        </Modal>
      )}
    </div>
  );
}
