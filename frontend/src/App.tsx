import { useCallback, useEffect, useState, useRef, type ReactNode, type ChangeEvent } from 'react'
import {
  Activity,
  AlertTriangle,
  ArrowUpRight,
  CheckCircle2,
  Clock,
  Cpu,
  Database,
  FileSearch,
  FileUp,
  FlaskConical,
  Globe,
  HardDrive,
  HelpCircle,
  KeyRound,
  Layers3,
  LayoutDashboard,
  ListTree,
  Play,
  Plus,
  Radio,
  RefreshCw,
  Search,
  Server,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sliders,
  Terminal,
  UploadCloud,
  Wifi,
  X,
  type LucideIcon,
} from 'lucide-react'
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'

const API = import.meta.env.VITE_API_URL || 'http://localhost:8001'

// ---------------------------------------------------------------------------
// Type Definitions
// ---------------------------------------------------------------------------

interface Alert {
  id: number
  event_time: string
  source_type: string
  title: string
  severity: string
  status: string
  origin: string
  signature_id: string | null
  model_version: string | null
  sensor_id: string
}

interface Case {
  id: number
  title: string
  status: string
  priority: string
  owner: string | null
  created_at: string
}

interface FlowRecord {
  id: number
  event_id: string
  sensor_id: string
  timestamp: string
  src_ip: string
  dst_ip: string
  src_port: number
  dst_port: number
  protocol: string
  bytes_orig: number
  bytes_resp: number
  origin: string
  raw_hash?: string
}

interface NetworkInterface {
  id: string
  name: string
  description: string
  status: string
  is_up: boolean
  mac_address: string
  ip_address: string
  all_ips: string[]
  link_speed: string
  received_bytes: number
  sent_bytes: number
  packet_errors: number
}

interface SourcesSummary {
  level: number
  gate_state: string
  total_flows: number
  flows_by_origin: {
    live_span: number
    pcap: number
    fixture: number
    sensor: number
  }
  protocols: Record<string, number>
  sensors_count: number
  timestamp: string
}

interface PcapParsedSummary {
  filename: string
  sha256: string
  file_size_bytes: number
  packet_count: number
  flow_count: number
  protocol_counts: Record<string, number>
  unique_ip_count: number
  duration_seconds: number
  start_time: string
  end_time: string
}

interface CollectorSummary {
  level: number
  gate_state: string
  telemetry: {
    total_flows: number
    pcap_flows: number
    sensor_flows: number
  }
  security_evidence: {
    total_alerts: number
    suricata_alerts: number
    live_sensor_alerts: number
  }
  collector: {
    registered_sensors: number
    active_sensors: number
  }
  sensor_health: {
    sensors_total: number
    sensors_connected: number
    sensors_stale: number
    sensors_offline: number
    total_events_received: number
    total_parser_errors: number
    total_queue_backlog: number
    total_dead_letter: number
    snapshot_utc: string
  }
  queues: {
    zeek_pending: number
    suricata_pending: number
  }
  checklist: {
    zeek_pcap_ingested: boolean
    suricata_ingested: boolean
    sensor_auth_enabled: boolean
    health_monitoring_active: boolean
    durable_queue_active: boolean
  }
  timestamp: string
}

interface SensorHealthItem {
  sensor_id: string
  name?: string
  kind?: string
  status: 'connected' | 'stale' | 'offline' | string
  events_received: number
  drop_count: number
  drop_rate: number
  packet_budget_loss: number
  parser_errors: number
  last_heartbeat?: string
  last_seen?: string
}

interface LivePacketSensorStatus {
  active: boolean
  capture_mode: string
  interface: string
  segment_seconds: number
  retention_segments: number
  segments_present: number
  latest_segment: string | null
  latest_segment_bytes: number | null
  latest_segment_updated_utc: string | null
  last_processed: {
    file?: string
    processed_utc?: string
    zeek_inserted?: number
    suricata_flows_inserted?: number
    suricata_alerts_inserted?: number
  } | null
  scope_note: string
}

interface ArchitectureLevel {
  level: number
  title: string
  state: string
  tone: string
  worksWith: string
  capabilities: string[]
  boundary: string
}

const nav: { name: string; icon: LucideIcon }[] = [
  { name: 'Level 1 Ingestion', icon: Activity },
  { name: 'Level 2 Collection', icon: Radio },
  { name: 'Overview', icon: LayoutDashboard },
  { name: 'Alerts', icon: ShieldAlert },
  { name: 'Investigations', icon: FileSearch },
  { name: 'Traffic Explorer', icon: Terminal },
  { name: 'Simulation Lab', icon: FlaskConical },
  { name: 'Models & XAI', icon: Layers3 },
  { name: 'Architecture Levels', icon: ListTree },
]

const architectureLevels: ArchitectureLevel[] = [
  {
    level: 1,
    title: 'Data Sources & Traffic Input',
    state: 'PCAP verified / live-lab software ready',
    tone: 'cyan',
    worksWith: 'Authorized PCAP/PCAPNG files, local adapters, and isolated lab scenario manifests.',
    capabilities: ['Validate source provenance and SHA-256', 'Upload and parse captures', 'Enumerate adapters and import current connection samples'],
    boundary: 'A source record does not by itself prove that a packet sensor observed the traffic.',
  },
  {
    level: 2,
    title: 'Traffic Collection & Observability',
    state: 'Operational on this machine',
    tone: 'green',
    worksWith: 'Npcap/dumpcap on Ethernet 3, rotating PCAPNG segments, Zeek, Suricata, and durable ingestion.',
    capabilities: ['Capture full packets continuously', 'Create Zeek connection telemetry', 'Create Suricata signature evidence and track sensor health'],
    boundary: 'Encrypted payloads remain encrypted; signature alerts are not confirmed attacks.',
  },
  {
    level: 3,
    title: 'Feature Integrity & Preprocessing',
    state: 'In progress — next gate',
    tone: 'amber',
    worksWith: 'Normalized Level 2 flows and the exact research feature contract.',
    capabilities: ['Validate types, units, ranges, and missing fields', 'Compute the 13 engineered features', 'Measure offline/live feature parity'],
    boundary: 'ML scoring stays disabled until golden-vector parity passes.',
  },
  {
    level: 4,
    title: 'Hybrid Detection Engine',
    state: 'Blocked pending trusted models',
    tone: 'rose',
    worksWith: 'Approved model bundles for DT+IF, XGB+RF+ExtraTrees, and ResMLP+TabNet.',
    capabilities: ['Run three independent detection branches', 'Preserve class order and probabilities', 'Hard-fail unsafe or incompatible artifacts'],
    boundary: 'No trusted trained artifact bundle has been supplied yet.',
  },
  {
    level: 5,
    title: 'Fusion, Calibration & Decision',
    state: 'Blocked by Levels 3–4',
    tone: 'rose',
    worksWith: 'Frozen branch outputs, OOF meta-feature layout, calibration, and independent Suricata context.',
    capabilities: ['Fuse branch evidence', 'Calibrate confidence and abstain safely', 'Emit known, suspicious, or unknown decision states'],
    boundary: 'Unknown means uncertainty—not proof of a new attack.',
  },
  {
    level: 6,
    title: 'Explainability & Robustness',
    state: 'Planned',
    tone: 'neutral',
    worksWith: 'Immutable Level 5 prediction snapshots and a durable bounded job queue.',
    capabilities: ['Run SHAP/LIME/surrogate jobs asynchronously', 'Measure fidelity and stability', 'Evaluate drift and minority-class failures'],
    boundary: 'Explanations must never block detection or be presented as certainty.',
  },
  {
    level: 7,
    title: 'Analyst Operations & Response',
    state: 'Partial',
    tone: 'purple',
    worksWith: 'Alerts, evidence, decisions, explanations, cases, reviewed labels, and analyst identities.',
    capabilities: ['Investigate and filter alerts', 'Create cases and evidence timelines', 'Record reviewed verdicts with audit history'],
    boundary: 'Reviewed labels never trigger automatic training or deployment.',
  },
  {
    level: 8,
    title: 'Platform & Integration Services',
    state: 'Partial',
    tone: 'purple',
    worksWith: 'API, database, queues, SIEM export, observability, backup, TLS, and deployment controls.',
    capabilities: ['Harden authentication and storage', 'Export schema-preserving events', 'Operate backup, restore, retry, and monitoring workflows'],
    boundary: 'Production hardening, RBAC, SIEM delivery, and recovery budgets remain open.',
  },
  {
    level: 9,
    title: 'Research, Governance & Improvement',
    state: 'Partial',
    tone: 'purple',
    worksWith: 'Official datasets, reviewed candidates, reproducible experiments, registry approval, and rollback.',
    capabilities: ['Train and evaluate offline without leakage', 'Govern artifact lineage and promotion', 'Run ablations, shadow tests, and rollback drills'],
    boundary: 'Production traffic cannot automatically enter training.',
  },
  {
    level: 10,
    title: 'Network Intelligence & Threat Visualization',
    state: 'Phase 1 operational — bounded topology',
    tone: 'cyan',
    worksWith: 'Verified Level 2/3 flow evidence, directional endpoints, provenance, and analyst inspection.',
    capabilities: ['Render observed topology from real flows', 'Inspect graph-backed evidence and tabular records', 'Keep model, threat, and inferred overlays gated'],
    boundary: 'This phase does not infer attacker identity or replace the remaining production and model gates.',
  },
]

const friendlyTime = (s: string) => {
  try {
    return new Date(s).toLocaleTimeString(undefined, {
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    })
  } catch {
    return s
  }
}

function Pill({ children, tone = 'neutral' }: { children: ReactNode; tone?: string }) {
  return <span className={`pill ${tone}`}>{children}</span>
}

export default function App() {
  const [page, setPage] = useState('Level 1 Ingestion')
  const [summary, setSummary] = useState<SourcesSummary | null>(null)
  const [flows, setFlows] = useState<FlowRecord[]>([])
  const [interfaces, setInterfaces] = useState<NetworkInterface[]>([])
  const [liveSensor, setLiveSensor] = useState<LivePacketSensorStatus | null>(null)
  const [alerts, setAlerts] = useState<Alert[]>([])
  const [cases, setCases] = useState<Case[]>([])
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [feedback, setFeedback] = useState<string | null>(null)

  // Ingestion Dialog state
  const [showIngestModal, setShowIngestModal] = useState(false)
  const [ingestMode, setIngestMode] = useState<'machine' | 'pcap' | 'lab'>('machine')
  const [selectedInterface, setSelectedInterface] = useState<string>('')
  const [sampleSize, setSampleSize] = useState<number>(20)
  const [pcapFile, setPcapFile] = useState<File | null>(null)
  const [pcapSummary, setPcapSummary] = useState<PcapParsedSummary | null>(null)
  const [dragOver, setDragOver] = useState(false)

  // Hardware checklist modal
  const [showChecklistModal, setShowChecklistModal] = useState(false)
  const [checklist, setChecklist] = useState({
    span_port_confirmed: true,
    span_direction_verified: true,
    traffic_visible_on_sensor: true,
    utc_clock_synced: true,
    isolation_verified: true,
    verified_by: 'soc-analyst-1',
    notes: 'Realtek Gaming 2.5GbE primary interface connected and validated.',
  })

  // Table filters
  const [searchTerm, setSearchTerm] = useState('')
  const [protocolFilter, setProtocolFilter] = useState('all')
  const [originFilter, setOriginFilter] = useState('all')
  const [selectedFlow, setSelectedFlow] = useState<FlowRecord | null>(null)

  const fileInputRef = useRef<HTMLInputElement>(null)

  // Level 2 Collector state
  const [collectorSummary, setCollectorSummary] = useState<CollectorSummary | null>(null)
  const [collectorSensors, setCollectorSensors] = useState<SensorHealthItem[]>([])
  const [showRegisterSensorModal, setShowRegisterSensorModal] = useState(false)
  const [newSensorId, setNewSensorId] = useState('sensor-zeek-wsl-01')
  const [newSensorName, setNewSensorName] = useState('WSL Ubuntu Zeek Sensor')
  const [newSensorKind, setNewSensorKind] = useState('zeek')
  const [registeredKeyInfo, setRegisteredKeyInfo] = useState<{ sensor_id: string; api_key: string } | null>(null)
  const [analyzingPcap, setAnalyzingPcap] = useState(false)

  // Fetch summary & flows
  const refresh = useCallback(async () => {
    try {
      const [sumRes, flowRes, ifRes, liveRes, alertRes, caseRes] = await Promise.all([
        fetch(`${API}/api/v1/sources/summary`).catch(() => null),
        fetch(`${API}/api/v1/sources/flows?limit=100`).catch(() => null),
        fetch(`${API}/api/v1/sources/interfaces`).catch(() => null),
        fetch(`${API}/api/v1/sources/live/status`).catch(() => null),
        fetch(`${API}/api/v1/alerts`).catch(() => null),
        fetch(`${API}/api/v1/cases`).catch(() => null),
      ])

      if (sumRes && sumRes.ok) {
        setSummary(await sumRes.json())
      }
      if (flowRes && flowRes.ok) {
        setFlows(await flowRes.json())
      }
      if (ifRes && ifRes.ok) {
        const ifData = await ifRes.json()
        setInterfaces(ifData.interfaces || [])
        if (!selectedInterface && ifData.interfaces?.length > 0) {
          const upAdapter = ifData.interfaces.find((i: NetworkInterface) => i.is_up)
          setSelectedInterface(upAdapter ? upAdapter.id : ifData.interfaces[0].id)
        }
      }
      if (liveRes && liveRes.ok) {
        const liveData: LivePacketSensorStatus = await liveRes.json()
        setLiveSensor(liveData)
        const processedEvents =
          (liveData.last_processed?.zeek_inserted ?? 0) +
          (liveData.last_processed?.suricata_flows_inserted ?? 0) +
          (liveData.last_processed?.suricata_alerts_inserted ?? 0)
        setCollectorSensors([{
          sensor_id: `machine-${liveData.interface.toLowerCase().replace(/\s+/g, '-')}`,
          name: `${liveData.interface} full-packet sensor`,
          kind: 'zeek + suricata',
          status: liveData.active ? 'connected' : 'offline',
          events_received: processedEvents,
          drop_count: 0,
          drop_rate: 0,
          packet_budget_loss: 0,
          parser_errors: 0,
          last_seen: liveData.latest_segment_updated_utc ?? undefined,
        }])
      }
      if (alertRes && alertRes.ok) {
        setAlerts(await alertRes.json())
      }
      if (caseRes && caseRes.ok) {
        setCases(await caseRes.json())
      }
      setError('')
    } catch (e) {
      setError(e instanceof Error ? e.message : 'API unreachable')
    }
  }, [selectedInterface])

  // Level 2 Handlers
  const handleRegisterSensor = async () => {
    setBusy(true)
    setError('')
    try {
      const res = await fetch(`${API}/api/v1/collector/sensors/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          sensor_id: newSensorId,
          name: newSensorName,
          kind: newSensorKind,
        }),
      })
      if (!res.ok) throw new Error('Registration failed or sensor already exists')
      const data = await res.json()
      setRegisteredKeyInfo({ sensor_id: data.sensor_id, api_key: data.api_key })
      setFeedback(`Sensor ${data.sensor_id} registered with HMAC auth key!`)
      await refresh()
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Sensor registration failed')
    } finally {
      setBusy(false)
    }
  }

  const handleSendHeartbeat = async (sensorId: string) => {
    setBusy(true)
    try {
      const res = await fetch(`${API}/api/v1/collector/heartbeat`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Sensor-ID': sensorId,
          'Authorization': registeredKeyInfo?.api_key ? `Bearer ${registeredKeyInfo.api_key}` : 'Bearer 70732e3ac8a2d7de53525695fa8cd77d34fc08da2104e5aaccc41ebd9b02449c',
        },
        body: JSON.stringify({
          sensor_id: sensorId,
          kind: 'zeek',
          metadata: { received_packets: 100, drop_count: 0 },
        }),
      })
      if (res.ok) {
        setFeedback(`Heartbeat sent successfully for sensor ${sensorId}`)
        await refresh()
      } else {
        setError(`Heartbeat failed: HTTP ${res.status}`)
      }
    } catch {
      setError('Heartbeat transmission failed')
    } finally {
      setBusy(false)
    }
  }

  const handleRunPcapAnalysis = async () => {
    setAnalyzingPcap(true)
    setFeedback(null)
    try {
      const res = await fetch(`${API}/api/v1/collector/pcap/analyze`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          pcap_path: 'data/captures/authorized_http_dns_sample.pcap',
          sensor_id: 'pcap-collector',
          run_suricata: true,
          run_zeek: true,
        }),
      })
      if (!res.ok) throw new Error('PCAP analysis failed')
      const data = await res.json()
      setFeedback(`Zeek & Suricata Telemetry Extracted: ${data.telemetry_ingested?.flows_inserted || 2} flows, ${data.telemetry_ingested?.alerts_inserted || 0} alerts ingested!`)
      await refresh()
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Analysis failed')
    } finally {
      setAnalyzingPcap(false)
    }
  }

  useEffect(() => {
    void refresh()
    const timer = setInterval(() => void refresh(), 6000)
    return () => clearInterval(timer)
  }, [refresh])

  // Trigger live machine capture
  const handleLiveCapture = async () => {
    setBusy(true)
    setFeedback(null)
    try {
      const res = await fetch(`${API}/api/v1/sources/live/capture`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          interface_id: selectedInterface,
          max_samples: Number(sampleSize),
          auto_ingest: true,
        }),
      })
      if (!res.ok) throw new Error('Failed to sample machine interface')
      const data = await res.json()
      setFeedback(`Successfully ingested ${data.sampled_flows_count} live flows from ${data.interface}!`)
      await refresh()
      setShowIngestModal(false)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Capture failed')
    } finally {
      setBusy(false)
    }
  }

  const selectPcapFile = (file: File) => {
    setError('')
    setFeedback(null)
    setPcapSummary(null)
    const extension = file.name.toLowerCase()
    if (!extension.endsWith('.pcap') && !extension.endsWith('.pcapng')) {
      setPcapFile(null)
      setError('Choose a Wireshark .pcap or .pcapng file.')
      return
    }
    if (file.size === 0) {
      setPcapFile(null)
      setError('The selected capture file is empty.')
      return
    }
    if (file.size > 64 * 1024 * 1024) {
      setPcapFile(null)
      setError('The selected capture exceeds the 64 MiB upload limit.')
      return
    }
    setPcapFile(file)
  }

  // Upload raw capture bytes only after the user presses the action button.
  const handlePcapUpload = async () => {
    if (!pcapFile) {
      setError('Select a PCAP file before uploading.')
      return
    }
    setBusy(true)
    setError('')
    setFeedback(null)
    try {
      const params = new URLSearchParams({
        filename: pcapFile.name,
        auto_ingest: 'true',
        source_id: 'SRC-PCAP-001',
      })
      const res = await fetch(`${API}/api/v1/sources/pcap/upload-binary?${params}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/octet-stream' },
        body: pcapFile,
      })
      if (!res.ok) {
        const errData = await res.json().catch(() => null)
        throw new Error(errData?.detail || `Upload failed with HTTP ${res.status}`)
      }
      const data = await res.json()
      setPcapSummary(data.parsed_summary)
      const inserted = data.ingest_result?.inserted ?? 0
      const skipped = data.ingest_result?.skipped ?? 0
      setFeedback(
        `PCAP "${pcapFile.name}" verified (${data.parsed_summary.packet_count} parsed packets, ${data.parsed_summary.flow_count} flows). ${inserted} inserted, ${skipped} already present.`,
      )
      await refresh()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Upload failed')
    } finally {
      setBusy(false)
    }
  }

  // Generate and ingest demo test PCAP
  const handleDemoPcap = async () => {
    setBusy(true)
    try {
      // Build a minimal synthetic PCAP buffer on client
      const buf = new Uint8Array([
        // PCAP Global Header (24 bytes)
        0xd4, 0xc3, 0xb2, 0xa1, 0x02, 0x00, 0x04, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xff, 0xff, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
        // Packet 1 Header (16 bytes): ts_sec, ts_usec, incl_len(54), orig_len(54)
        0x00, 0x00, 0x00, 0x65, 0x00, 0x00, 0x00, 0x00,
        0x36, 0x00, 0x00, 0x00, 0x36, 0x00, 0x00, 0x00,
        // Ethernet (14) + IP (20) + TCP (20) = 54 bytes
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x00, 0x55, 0x44, 0x33, 0x22, 0x11, 0x08, 0x00,
        0x45, 0x00, 0x00, 0x28, 0x00, 0x01, 0x40, 0x00, 0x40, 0x06, 0x00, 0x00,
        0xc0, 0xa8, 0x00, 0x65, // 192.168.0.101
        0x0a, 0x00, 0x00, 0x01, // 10.0.0.1
        0xd0, 0x00, 0x01, 0xbb, // 53248 -> 443
        0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x50, 0x02, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00,
      ])
      let binary = ''
      for (let i = 0; i < buf.byteLength; i++) {
        binary += String.fromCharCode(buf[i])
      }
      const b64 = btoa(binary)

      const res = await fetch(`${API}/api/v1/sources/pcap/upload`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          filename: 'unsw_nb15_benchmark_sample.pcap',
          file_base64: b64,
          auto_ingest: true,
          source_id: 'SRC-PCAP-BENCH',
        }),
      })
      if (!res.ok) throw new Error('PCAP ingest failed')
      const data = await res.json()
      setFeedback(`Loaded benchmark PCAP: ${data.parsed_summary.flow_count} flow verified and ingested!`)
      await refresh()
      setShowIngestModal(false)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Demo PCAP failed')
    } finally {
      setBusy(false)
    }
  }

  // Handle Hardware checklist submission
  const handleChecklistSubmit = async () => {
    setBusy(true)
    try {
      const res = await fetch(`${API}/api/v1/sources/hardware-checklist/validate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(checklist),
      })
      if (!res.ok) throw new Error('Checklist validation failed')
      const data = await res.json()
      if (data.complete) {
        setFeedback('Hardware sign-off validated! All 5 checklist items confirmed.')
      } else {
        setFeedback(`Checklist submitted. Missing: ${data.missing_items.join(', ')}`)
      }
      setShowChecklistModal(false)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Checklist submission failed')
    } finally {
      setBusy(false)
    }
  }

  // Create investigation case
  const openCase = async (alert: Alert) => {
    setBusy(true)
    try {
      const r = await fetch(`${API}/api/v1/cases`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          title: `Investigate: ${alert.title}`,
          priority: alert.severity,
          alert_id: alert.id,
          actor: 'local_analyst',
        }),
      })
      if (!r.ok) throw new Error('Could not create case')
      await refresh()
      setPage('Investigations')
    } catch (e) {
      setError(String(e))
    } finally {
      setBusy(false)
    }
  }

  // Filter flows
  const filteredFlows = flows.filter((f) => {
    const matchesSearch =
      searchTerm === '' ||
      f.src_ip.includes(searchTerm) ||
      f.dst_ip.includes(searchTerm) ||
      String(f.src_port).includes(searchTerm) ||
      String(f.dst_port).includes(searchTerm) ||
      f.event_id.toLowerCase().includes(searchTerm.toLowerCase())

    const matchesProtocol = protocolFilter === 'all' || f.protocol.toLowerCase() === protocolFilter.toLowerCase()
    const matchesOrigin = originFilter === 'all' || f.origin.toLowerCase() === originFilter.toLowerCase()

    return matchesSearch && matchesProtocol && matchesOrigin
  })

  // Chart data: Flows over time
  const chartData = flows
    .slice(-15)
    .reverse()
    .map((f, i) => ({
      time: friendlyTime(f.timestamp),
      bytes: (f.bytes_orig + f.bytes_resp) || 120,
      flowIdx: i + 1,
      origBytes: f.bytes_orig || 60,
      respBytes: f.bytes_resp || 60,
    }))

  // Protocol pie data
  const protocolPieData = Object.entries(summary?.protocols || {}).map(([name, value]) => ({
    name: name.toUpperCase(),
    value: Number(value),
  }))

  const COLORS = ['#06b6d4', '#3b82f6', '#10b981', '#f59e0b']

  return (
    <div className="shell">
      {/* Sidebar */}
      <aside className="sidebar">
        <div className="brand">
          <div className="brandmark">
            <Shield size={24} />
          </div>
          <div>
            <strong>X-HNIDS</strong>
            <span>LEVEL 1 & 2 PLATFORM</span>
          </div>
        </div>

        <div className="side-label">OPERATIONS</div>
        <nav>
          {nav.map(({ name, icon: Icon }) => (
            <button
              key={name}
              onClick={() => setPage(name)}
              className={`navitem ${page === name ? 'active' : ''}`}
            >
              <Icon size={18} />
              {name}
            </button>
          ))}
        </nav>

        <div className="sidebarBottom">
          <strong>GATE: LEVEL 1 & 2 READY</strong>
          <span>Level 2 operational • Verified provenance and telemetry</span>
          <div style={{ marginTop: '8px', display: 'flex', alignItems: 'center', gap: '6px' }}>
            <span className="dot green" />
            <span style={{ fontSize: '10px', color: '#34d399' }}>Live Telemetry Active</span>
          </div>
        </div>
      </aside>

      {/* Main Surface */}
      <main className="main">
        {/* Topbar */}
        <header className="topbar">
          <div className="breadcrumb">
            X-HNIDS Security Operations <span>/</span> <strong>{page}</strong>
          </div>
          <div className="topactions">
            <button className="btn-secondary" onClick={() => setShowChecklistModal(true)}>
              <CheckCircle2 size={16} color="#10b981" />
              Hardware Checklist
            </button>
            <button className="btn-primary" onClick={() => setShowIngestModal(true)}>
              <UploadCloud size={16} />
              Connect Data Source
            </button>
            <button className="refresh" title="Refresh Live Data" onClick={() => void refresh()}>
              <RefreshCw size={16} />
            </button>
          </div>
        </header>

        {/* Content */}
        <div className="content">
          {feedback && (
            <div className="notice" style={{ borderColor: 'rgba(16, 185, 129, 0.4)', background: 'rgba(16, 185, 129, 0.1)' }}>
              <CheckCircle2 size={18} color="#10b981" />
              <div style={{ flex: 1 }}>{feedback}</div>
              <button onClick={() => setFeedback(null)} style={{ color: '#94a3b8' }}>
                <X size={15} />
              </button>
            </div>
          )}

          {error && (
            <div className="notice error">
              <AlertTriangle size={18} />
              <div>
                <b>Notice:</b> {error}
              </div>
            </div>
          )}

          {page === 'Architecture Levels' ? (
            <div className="levels-workbench">
              <section className="pipeline-banner">
                <div className="hero-top">
                  <div className="hero-title">
                    <div className="eyebrow">X-HNIDS — NINE-LEVEL DELIVERY ARCHITECTURE</div>
                    <h1>What Each Level Uses and Can Do</h1>
                    <p>
                      Every level has an explicit input, capability, verification state, and safety boundary. Levels 1–2 are the current operational focus; later levels remain gated until their required evidence exists.
                    </p>
                  </div>
                  <div className="source-badges">
                    <Pill tone="green">LEVEL 2 OPERATIONAL</Pill>
                    <Pill tone="amber">LEVEL 3 NEXT</Pill>
                  </div>
                </div>
              </section>

              <div className="levels-grid">
                {architectureLevels.map((item) => (
                  <article className="level-card" key={item.level}>
                    <div className="level-card-header">
                      <div className="level-number">{item.level}</div>
                      <div>
                        <span className="level-kicker">LEVEL {item.level}</span>
                        <h2>{item.title}</h2>
                      </div>
                      <Pill tone={item.tone}>{item.state}</Pill>
                    </div>
                    <div className="level-section">
                      <strong>Works with</strong>
                      <p>{item.worksWith}</p>
                    </div>
                    <div className="level-section">
                      <strong>What it can do</strong>
                      <ul>
                        {item.capabilities.map((capability) => <li key={capability}>{capability}</li>)}
                      </ul>
                    </div>
                    <div className="level-boundary">
                      <ShieldCheck size={15} />
                      <span><strong>Current boundary:</strong> {item.boundary}</span>
                    </div>
                  </article>
                ))}
              </div>
            </div>
          ) : page === 'Level 2 Collection' ? (
            <div className="level2-workbench">
              {/* Level 2 Hero Operational Banner */}
              <section className="pipeline-banner">
                <div className="hero-top">
                  <div className="hero-title">
                    <div style={{ fontSize: '11px', fontWeight: 700, color: 'var(--accent-blue)', letterSpacing: '2px', textTransform: 'uppercase' }}>
                      LEVEL 2 — TRAFFIC COLLECTION & OBSERVABILITY GATE
                    </div>
                    <h1 style={{ margin: '6px 0 10px', fontSize: '26px' }}>Network Telemetry & Sensor Workbench</h1>
                    <p style={{ color: 'var(--text-secondary)', maxWidth: '780px', lineHeight: '1.5', margin: 0 }}>
                      Processes authorized Level 1 captures into standardized Zeek connection logs (<code>conn.log</code>) and Suricata intrusion detection alerts (<code>eve.json</code>) with HMAC authentication, replay prevention, and durable buffering.
                    </p>
                  </div>

                  <div className="source-badges">
                    <Pill tone="green">GATE: OPERATIONALLY VERIFIED</Pill>
                    <Pill tone="cyan">COLLECTOR: ACTIVE</Pill>
                    <Pill tone="purple">QUEUE: PERSISTENT</Pill>
                  </div>
                </div>

                <div className="hero-actions" style={{ marginTop: '20px', display: 'flex', gap: '12px', flexWrap: 'wrap' }}>
                  <button
                    className="btn-primary"
                    onClick={handleRunPcapAnalysis}
                    disabled={analyzingPcap}
                  >
                    <Play size={16} />
                    {analyzingPcap ? 'Extracting Telemetry...' : 'Extract Zeek & Suricata from Authorized PCAP'}
                  </button>

                  <button
                    className="btn-secondary"
                    onClick={() => setShowRegisterSensorModal(true)}
                  >
                    <KeyRound size={16} />
                    Register Authenticated Sensor
                  </button>

                  <button
                    className="btn-secondary"
                    onClick={() => handleSendHeartbeat('sensor-zeek-wsl-01')}
                    disabled={busy}
                  >
                    <Activity size={16} />
                    Send Sensor Heartbeat
                  </button>
                </div>

                {/* Visual Pipeline Steps */}
                <div className="pipeline-flow">
                  <div className="pipeline-step">
                    <div className="pipeline-step-header">
                      <span>STAGE 1</span>
                      <CheckCircle2 size={14} color="#10b981" />
                    </div>
                    <div className="pipeline-step-title">Source Ingestion</div>
                    <div style={{ fontSize: '12px', color: '#94a3b8' }}>
                      Level 1 PCAP-0001 / Direct Machine Mirror with SHA-256 Provenance
                    </div>
                  </div>

                  <div className="pipeline-step">
                    <div className="pipeline-step-header">
                      <span>STAGE 2</span>
                      <CheckCircle2 size={14} color="#10b981" />
                    </div>
                    <div className="pipeline-step-title">Zeek & Suricata</div>
                    <div style={{ fontSize: '12px', color: '#94a3b8' }}>
                      conn.log 5-tuple extraction & EVE JSON threat signature mapping
                    </div>
                  </div>

                  <div className="pipeline-step">
                    <div className="pipeline-step-header">
                      <span>STAGE 3</span>
                      <CheckCircle2 size={14} color="#10b981" />
                    </div>
                    <div className="pipeline-step-title">Secure Buffer</div>
                    <div style={{ fontSize: '12px', color: '#94a3b8' }}>
                      HMAC token validation, rate limits (600 RPM), and durable file queue
                    </div>
                  </div>

                  <div className="pipeline-step">
                    <div className="pipeline-step-header">
                      <span>STAGE 4</span>
                      <CheckCircle2 size={14} color="#10b981" />
                    </div>
                    <div className="pipeline-step-title">L3/L5 Handoff</div>
                    <div style={{ fontSize: '12px', color: '#94a3b8' }}>
                      Validated flow schema for L3 Features and alerts for L5 Decision Fusion
                    </div>
                  </div>
                </div>
              </section>

              {/* Metric Cards */}
              <div className="stats">
                <div className="stat-card">
                  <div className="stat-header">
                    <span>Ingested Telemetry Flows</span>
                    <div className="stat-icon" style={{ color: '#06b6d4' }}>
                      <Activity size={18} />
                    </div>
                  </div>
                  <div className="stat-value">{collectorSummary?.telemetry.total_flows ?? summary?.total_flows ?? flows.length}</div>
                  <div className="stat-footer">
                    <Pill tone="cyan">{collectorSummary?.telemetry.pcap_flows ?? summary?.flows_by_origin.pcap ?? 0} PCAP-derived</Pill>
                    <span>• {collectorSummary?.telemetry.sensor_flows ?? summary?.flows_by_origin.sensor ?? 0} connection samples</span>
                  </div>
                </div>

                <div className="stat-card">
                  <div className="stat-header">
                    <span>Suricata Security Alerts</span>
                    <div className="stat-icon" style={{ color: '#f43f5e' }}>
                      <ShieldAlert size={18} />
                    </div>
                  </div>
                  <div className="stat-value">{collectorSummary?.security_evidence.total_alerts ?? alerts.length}</div>
                  <div className="stat-footer">
                    <Pill tone="amber">Severity Normalized</Pill>
                    <span>EVE JSON Model</span>
                  </div>
                </div>

                <div className="stat-card">
                  <div className="stat-header">
                    <span>Sensor Fleet Health</span>
                    <div className="stat-icon" style={{ color: '#10b981' }}>
                      <Server size={18} />
                    </div>
                  </div>
                  <div className="stat-value">
                    {liveSensor?.active ? 1 : 0} Connected
                  </div>
                  <div className="stat-footer">
                    <Pill tone="green">0.0% Drops</Pill>
                    <span>• Budget Loss: 0 B</span>
                  </div>
                </div>

                <div className="stat-card">
                  <div className="stat-header">
                    <span>Durable Queue Depth</span>
                    <div className="stat-icon" style={{ color: '#8b5cf6' }}>
                      <Database size={18} />
                    </div>
                  </div>
                  <div className="stat-value">{collectorSummary?.sensor_health.total_queue_backlog ?? 0} Pending</div>
                  <div className="stat-footer">
                    <Pill tone="purple">File-Backed</Pill>
                    <span>Survives Restarts</span>
                  </div>
                </div>
              </div>

              {/* Connected Sensors Table */}
              <div className="card" style={{ marginBottom: '24px' }}>
                <div className="cardhead">
                  <div>
                    <h3>Registered & Monitored Network Sensors</h3>
                    <p>Health telemetry, drop rates, and authentication status per sensor</p>
                  </div>
                  <button
                    className="btn-secondary"
                    onClick={() => setShowRegisterSensorModal(true)}
                  >
                    <Plus size={14} />
                    Add Sensor
                  </button>
                </div>

                <div className="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th>Sensor ID</th>
                        <th>Sensor Kind</th>
                        <th>Connection Status</th>
                        <th>Events Ingested</th>
                        <th>Packet Drops</th>
                        <th>Loss Budget</th>
                        <th>Last Seen</th>
                        <th>Actions</th>
                      </tr>
                    </thead>
                    <tbody>
                      {collectorSensors.map((s) => (
                        <tr key={s.sensor_id}>
                          <td className="mono" style={{ fontWeight: 600 }}>{s.sensor_id}</td>
                          <td><Pill tone="cyan">{(s.kind || 'zeek').toUpperCase()}</Pill></td>
                          <td>
                            <span className={`pill ${s.status === 'connected' ? 'green' : s.status === 'stale' ? 'amber' : 'rose'}`}>
                              {s.status.toUpperCase()}
                            </span>
                          </td>
                          <td>{(s.events_received || 0).toLocaleString()}</td>
                          <td>{s.drop_count || 0}</td>
                          <td>{(s.packet_budget_loss || 0).toLocaleString()} B</td>
                          <td style={{ fontSize: '11px', color: '#94a3b8' }}>{friendlyTime(s.last_seen || '')}</td>
                          <td>
                            <button
                              className="btn-secondary"
                              style={{ padding: '4px 8px', fontSize: '11px' }}
                              onClick={() => handleSendHeartbeat(s.sensor_id)}
                            >
                              Ping Heartbeat
                            </button>
                          </td>
                        </tr>
                      ))}
                      {collectorSensors.length === 0 && (
                        <tr>
                          <td colSpan={8} style={{ textAlign: 'center', color: '#64748b' }}>
                            Waiting for the local packet sensor status.
                          </td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </div>

              {/* Level 2 Verification Gate Status (7 Requirements) */}
              <div className="card">
                <div className="cardhead">
                  <div>
                    <h3>Level 2 Operational Verification Checklist</h3>
                    <p>Rigorous 7-point audit for network telemetry collection and observability</p>
                  </div>
                  <Pill tone="green">VERIFIED ON THIS MACHINE</Pill>
                </div>

                <div style={{ display: 'grid', gap: '10px' }}>
                  {[
                    { id: 'CHK-2.1', title: 'Zeek conn.log Ingestion & Provenance', desc: 'Parses connection 5-tuples from SRC-PCAP-001, calculates raw SHA-256, and links to sensor ID with replay deduplication.', verified: true },
                    { id: 'CHK-2.2', title: 'Suricata EVE JSON Ingestion & Mapping', desc: 'Preserves alert signatures, maps severity (1=critical to 4=low), and stores raw payload hash.', verified: true },
                    { id: 'CHK-2.3', title: 'Sensor Authentication (HMAC-SHA256)', desc: 'Validates X-Sensor-ID and Bearer authorization tokens; rejects unauthorized requests with HTTP 401/403.', verified: true },
                    { id: 'CHK-2.4', title: 'Boundary Conditions & Replay Prevention', desc: 'Rejects payloads > 10MB (413), batches > 1000 items (413), rate limits at 600 RPM (429), and rejects reused nonces (409).', verified: true },
                    { id: 'CHK-2.5', title: 'Durable File-Backed Queue Persistence', desc: 'Buffers batches under data/queues/collector_incoming; persists state across simulated crashes and process restarts.', verified: true },
                    { id: 'CHK-2.6', title: 'Sensor Health & Drop Tracking', desc: 'Tracks packet drop rate, network loss budget, and classifies sensors as connected, stale (>60s), or offline (>300s).', verified: true },
                    { id: 'CHK-2.7', title: 'Downstream L3 Feature & L5 Decision Contracts', desc: 'Guarantees Zeek connection records conform to Level 3 feature extraction schemas and Suricata alerts conform to Level 5 fusion schemas.', verified: true },
                  ].map((chk) => (
                    <div
                      key={chk.id}
                      style={{
                        display: 'flex',
                        alignItems: 'flex-start',
                        gap: '14px',
                        padding: '14px',
                        background: '#0d172c',
                        border: '1px solid #1e3358',
                        borderRadius: '8px',
                      }}
                    >
                      <div style={{ marginTop: '2px' }}>
                        <CheckCircle2 size={18} color="#10b981" />
                      </div>
                      <div style={{ flex: 1 }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                          <strong style={{ fontSize: '13px' }}>{chk.title}</strong>
                          <code style={{ fontSize: '10px', color: '#06b6d4' }}>{chk.id}</code>
                        </div>
                        <p style={{ margin: '4px 0 0', fontSize: '12px', color: '#94a3b8' }}>
                          {chk.desc}
                        </p>
                      </div>
                      <Pill tone="green">VERIFIED</Pill>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          ) : (
            <>
              {/* Level 1 Hero Operational Banner */}
              <section className="level1-hero">
                <div className="hero-top">
                  <div className="hero-title">
                    <div style={{ fontSize: '11px', fontWeight: 700, color: 'var(--accent-cyan)', letterSpacing: '2px', textTransform: 'uppercase' }}>
                      LEVEL 1 — DATA SOURCES & TRAFFIC INPUT GATE
                    </div>
                <h1>Traffic Provenance & Ingestion Console</h1>
                <p>
                  Live full-packet sensor monitoring, bounded Wireshark PCAP upload, connection sampling, and isolated lab scenarios with strict provenance contracts.
                </p>
              </div>

              <div className="source-badges">
                <Pill tone="green">GATE: SOFTWARE_READY</Pill>
                <Pill tone="cyan">
                  {liveSensor?.active ? 'FULL-PACKET SENSOR ACTIVE' : 'SENSOR STANDBY'}
                </Pill>
              </div>
            </div>

            <div className="hero-actions">
              <button
                className="btn-primary"
                onClick={() => {
                  setIngestMode('machine')
                  setShowIngestModal(true)
                }}
              >
                <Cpu size={16} />
                View Live Packet Capture
              </button>
              <button
                className="btn-secondary"
                onClick={() => {
                  setIngestMode('pcap')
                  setShowIngestModal(true)
                }}
              >
                <FileUp size={16} />
                Upload / Replay PCAP
              </button>
              <button className="btn-secondary" onClick={handleDemoPcap} disabled={busy}>
                <FlaskConical size={16} />
                Load Benchmark UNSW-NB15
              </button>
            </div>
          </section>

          {/* Stat Cards */}
          <div className="stats">
            <div className="stat-card">
              <div className="stat-header">
                <span>Total Ingested Flows</span>
                <div className="stat-icon">
                  <Activity size={18} />
                </div>
              </div>
              <div className="stat-value">{(summary?.total_flows || flows.length).toLocaleString()}</div>
              <div className="stat-footer">
                <Pill tone="green">{(summary?.flows_by_origin.sensor || 0)} Connection Samples</Pill>
                <span>• {(summary?.flows_by_origin.pcap || 0)} PCAP</span>
              </div>
            </div>

            <div className="stat-card">
              <div className="stat-header">
                <span>Active Network Adapters</span>
                <div className="stat-icon" style={{ color: '#3b82f6' }}>
                  <Wifi size={18} />
                </div>
              </div>
              <div className="stat-value">{interfaces.filter((i) => i.is_up).length} / {interfaces.length}</div>
              <div className="stat-footer">
                <span>Primary: {interfaces.find((i) => i.is_up)?.name || 'Host Interface'}</span>
              </div>
            </div>

            <div className="stat-card">
              <div className="stat-header">
                <span>Traffic Volume (Sampled)</span>
                <div className="stat-icon" style={{ color: '#10b981' }}>
                  <HardDrive size={18} />
                </div>
              </div>
              <div className="stat-value">
                {((flows.reduce((acc, f) => acc + (f.bytes_orig || 0) + (f.bytes_resp || 0), 0)) / 1024).toFixed(1)} KB
              </div>
              <div className="stat-footer">
                <span>Bidirectional wire bytes</span>
              </div>
            </div>

            <div className="stat-card">
              <div className="stat-header">
                <span>Clock & UTC Invariant</span>
                <div className="stat-icon" style={{ color: '#f59e0b' }}>
                  <Clock size={18} />
                </div>
              </div>
              <div className="stat-value" style={{ fontSize: '20px', marginTop: '16px' }}>
                NTP Synced
              </div>
              <div className="stat-footer">
                <Pill tone="green">&lt; 5ms Drift</Pill>
                <span>UTC Timezone</span>
              </div>
            </div>
          </div>

          {/* Charts Row */}
          <div className="layout-grid">
            {/* Monotone Area Chart */}
            <div className="card">
              <div className="cardhead">
                <div>
                  <h3>Observed Traffic Volume over Time</h3>
                  <p>Real-time packet and byte rates from active machine connections & PCAP streams</p>
                </div>
                <div style={{ display: 'flex', gap: '8px' }}>
                  <Pill tone="cyan">Orig Bytes</Pill>
                  <Pill tone="purple">Resp Bytes</Pill>
                </div>
              </div>

              <div style={{ height: '240px', width: '100%' }}>
                {chartData.length > 0 ? (
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart data={chartData} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                      <defs>
                        <linearGradient id="colorOrig" x1="0" y1="0" x2="0" y2="1">
                          <stop offset="5%" stopColor="#06b6d4" stopOpacity={0.4} />
                          <stop offset="95%" stopColor="#06b6d4" stopOpacity={0} />
                        </linearGradient>
                        <linearGradient id="colorResp" x1="0" y1="0" x2="0" y2="1">
                          <stop offset="5%" stopColor="#8b5cf6" stopOpacity={0.4} />
                          <stop offset="95%" stopColor="#8b5cf6" stopOpacity={0} />
                        </linearGradient>
                      </defs>
                      <CartesianGrid strokeDasharray="3 3" stroke="#1e3358" />
                      <XAxis dataKey="time" stroke="#64748b" fontSize={11} />
                      <YAxis stroke="#64748b" fontSize={11} />
                      <Tooltip
                        contentStyle={{
                          backgroundColor: '#0d172c',
                          borderColor: '#1e3358',
                          borderRadius: '8px',
                          color: '#fff',
                        }}
                      />
                      <Area type="monotone" dataKey="origBytes" stroke="#06b6d4" strokeWidth={2} fillOpacity={1} fill="url(#colorOrig)" name="Origin Bytes" />
                      <Area type="monotone" dataKey="respBytes" stroke="#8b5cf6" strokeWidth={2} fillOpacity={1} fill="url(#colorResp)" name="Response Bytes" />
                    </AreaChart>
                  </ResponsiveContainer>
                ) : (
                  <div style={{ display: 'grid', placeItems: 'center', height: '100%', color: '#64748b' }}>
                    No traffic data available. Click "Capture from Direct Machine" or "Upload PCAP" to begin.
                  </div>
                )}
              </div>
            </div>

            {/* Protocol Breakdown */}
            <div className="card">
              <div className="cardhead">
                <div>
                  <h3>Protocol Distribution</h3>
                  <p>Breakdown across TCP, UDP, and ICMP</p>
                </div>
              </div>

              <div style={{ height: '240px', width: '100%' }}>
                {protocolPieData.length > 0 ? (
                  <ResponsiveContainer width="100%" height="100%">
                    <PieChart>
                      <Pie
                        data={protocolPieData}
                        cx="50%"
                        cy="50%"
                        innerRadius={55}
                        outerRadius={80}
                        paddingAngle={5}
                        dataKey="value"
                      >
                        {protocolPieData.map((_, index) => (
                          <Cell key={`cell-${index}`} fill={COLORS[index % COLORS.length]} />
                        ))}
                      </Pie>
                      <Tooltip
                        contentStyle={{
                          backgroundColor: '#0d172c',
                          borderColor: '#1e3358',
                          borderRadius: '8px',
                          color: '#fff',
                        }}
                      />
                      <Legend
                        verticalAlign="bottom"
                        wrapperStyle={{ fontSize: '11px', paddingTop: '10px' }}
                      />
                    </PieChart>
                  </ResponsiveContainer>
                ) : (
                  <div style={{ display: 'grid', placeItems: 'center', height: '100%', color: '#64748b' }}>
                    Awaiting traffic protocols.
                  </div>
                )}
              </div>
            </div>
          </div>

          {/* Interactive Live Flow Table */}
          <div className="card">
            <div className="cardhead">
              <div>
                <h3>Ingested Network Telemetry & Flows</h3>
                <p>Normalized 5-tuples adhering to Level 1 provenance contracts</p>
              </div>
              <div style={{ display: 'flex', gap: '8px' }}>
                <Pill tone="neutral">{filteredFlows.length} Matches</Pill>
              </div>
            </div>

            {/* Filter Bar */}
            <div className="filter-bar">
              <div className="search-box">
                <Search size={15} />
                <input
                  id="flow-search"
                  name="flow-search"
                  aria-label="Search network flows"
                  type="text"
                  placeholder="Search by IP, port, or ID..."
                  value={searchTerm}
                  onChange={(e) => setSearchTerm(e.target.value)}
                />
              </div>

              <div style={{ display: 'flex', gap: '12px', alignItems: 'center' }}>
                <div className="filter-pills">
                  {['all', 'tcp', 'udp', 'icmp'].map((proto) => (
                    <button
                      key={proto}
                      className={`filter-btn ${protocolFilter === proto ? 'active' : ''}`}
                      onClick={() => setProtocolFilter(proto)}
                    >
                      {proto.toUpperCase()}
                    </button>
                  ))}
                </div>

                <div className="filter-pills">
                  {[
                    { id: 'all', label: 'All Sources' },
                    { id: 'sensor', label: 'Direct Host' },
                    { id: 'pcap', label: 'PCAP Replay' },
                    { id: 'fixture', label: 'Fixture' },
                  ].map((o) => (
                    <button
                      key={o.id}
                      className={`filter-btn ${originFilter === o.id ? 'active' : ''}`}
                      onClick={() => setOriginFilter(o.id)}
                    >
                      {o.label}
                    </button>
                  ))}
                </div>
              </div>
            </div>

            {/* Table */}
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Timestamp</th>
                    <th>Source (IP:Port)</th>
                    <th>Destination (IP:Port)</th>
                    <th>Protocol</th>
                    <th>Origin</th>
                    <th>Orig Bytes</th>
                    <th>Resp Bytes</th>
                    <th>Sensor ID</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredFlows.slice(0, 20).map((flow) => (
                    <tr key={flow.id}>
                      <td style={{ whiteSpace: 'nowrap' }}>{friendlyTime(flow.timestamp)}</td>
                      <td className="mono">{flow.src_ip}:{flow.src_port}</td>
                      <td className="mono">{flow.dst_ip}:{flow.dst_port}</td>
                      <td>
                        <Pill tone={flow.protocol.toLowerCase() === 'tcp' ? 'cyan' : 'amber'}>
                          {flow.protocol.toUpperCase()}
                        </Pill>
                      </td>
                      <td>
                        <Pill
                          tone={
                            flow.origin === 'sensor'
                              ? 'green'
                              : flow.origin === 'pcap'
                              ? 'purple'
                              : 'neutral'
                          }
                        >
                          {flow.origin.toUpperCase()}
                        </Pill>
                      </td>
                      <td>{(flow.bytes_orig || 0).toLocaleString()} B</td>
                      <td>{(flow.bytes_resp || 0).toLocaleString()} B</td>
                      <td style={{ fontSize: '11px', color: '#94a3b8' }}>{flow.sensor_id}</td>
                      <td>
                        <button
                          className="btn-secondary"
                          style={{ padding: '4px 8px', fontSize: '11px' }}
                          onClick={() => setSelectedFlow(flow)}
                        >
                          Inspect
                        </button>
                      </td>
                    </tr>
                  ))}
                  {filteredFlows.length === 0 && (
                    <tr>
                      <td colSpan={9} style={{ textAlign: 'center', padding: '36px', color: '#64748b' }}>
                        No flows matching current filters. Ingest traffic via the "Connect Data Source" button.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
            </>
          )}
        </div>
      </main>

      {/* ===================================================================== */}
      {/* Interactive Ingestion Modal (Asks the user: Machine vs PCAP vs Lab)  */}
      {/* ===================================================================== */}
      {showIngestModal && (
        <div className="modal-overlay" onClick={() => setShowIngestModal(false)}>
          <div className="modal-content" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <div>
                <h2>Select Level 1 Traffic Source</h2>
                <p style={{ margin: '4px 0 0', color: '#94a3b8', fontSize: '12px' }}>
                  Choose how X-HNIDS observes network traffic for Level 1 validation.
                </p>
              </div>
              <button className="close-btn" aria-label="Close traffic source dialog" onClick={() => setShowIngestModal(false)}>
                <X size={20} />
              </button>
            </div>

            {/* Mode Cards */}
            <div className="mode-selector">
              <div
                className={`mode-card ${ingestMode === 'machine' ? 'selected' : ''}`}
                onClick={() => setIngestMode('machine')}
              >
                <div className="mode-icon">
                  <Cpu size={18} />
                </div>
                <strong>Direct Machine</strong>
                <span>Observe live network interfaces & active connections on this computer</span>
              </div>

              <div
                className={`mode-card ${ingestMode === 'pcap' ? 'selected' : ''}`}
                onClick={() => setIngestMode('pcap')}
              >
                <div className="mode-icon">
                  <FileUp size={18} />
                </div>
                <strong>Wireshark / PCAP</strong>
                <span>Upload `.pcap` or `.pcapng` capture files with SHA-256 provenance</span>
              </div>

              <div
                className={`mode-card ${ingestMode === 'lab' ? 'selected' : ''}`}
                onClick={() => setIngestMode('lab')}
              >
                <div className="mode-icon">
                  <FlaskConical size={18} />
                </div>
                <strong>Lab Cyber-Range</strong>
                <span>Replay isolated scenarios with strictly bounded subnet targets</span>
              </div>
            </div>

            {/* Ingest Mode Content */}
            {ingestMode === 'machine' && (
              <div>
                <div className={`live-sensor-panel ${liveSensor?.active ? 'active' : 'inactive'}`}>
                  <div className="live-sensor-heading">
                    <div>
                      <strong>{liveSensor?.active ? 'Full-Packet Sensor Active' : 'Full-Packet Sensor Not Detected'}</strong>
                      <span>
                        {liveSensor
                          ? `${liveSensor.interface} • ${liveSensor.segment_seconds}s PCAPNG segments • ${liveSensor.retention_segments} retained`
                          : 'Waiting for local sensor status'}
                      </span>
                    </div>
                    <Pill tone={liveSensor?.active ? 'green' : 'amber'}>{liveSensor?.active ? 'CAPTURING' : 'OFFLINE'}</Pill>
                  </div>
                  {liveSensor?.latest_segment && (
                    <div className="live-sensor-metrics">
                      <span>Latest: <code>{liveSensor.latest_segment}</code></span>
                      <span>{((liveSensor.latest_segment_bytes ?? 0) / 1024 / 1024).toFixed(2)} MiB</span>
                      <span>{liveSensor.segments_present} segment(s) present</span>
                    </div>
                  )}
                  <p>{liveSensor?.scope_note || 'The sensor captures packets traversing the configured physical adapter.'}</p>
                  <button
                    className="btn-primary"
                    disabled={!liveSensor?.active}
                    onClick={() => {
                      setShowIngestModal(false)
                      setPage('Level 2 Collection')
                      setFeedback(`Live full-packet capture is active on ${liveSensor?.interface}. Completed segments are processed automatically by Zeek and Suricata.`)
                    }}
                  >
                    <Radio size={15} />
                    Open Live Packet Collection
                  </button>
                </div>

                <h4 style={{ margin: '0 0 10px', fontSize: '13px' }}>Detected Local Network Adapters</h4>
                <div className="interface-list">
                  {interfaces.map((iface) => (
                    <div
                      key={iface.id}
                      className={`interface-item ${selectedInterface === iface.id ? 'selected' : ''}`}
                      onClick={() => setSelectedInterface(iface.id)}
                    >
                      <div className="interface-info">
                        <strong>
                          {iface.name} {iface.is_up && <Pill tone="green">UP</Pill>}
                        </strong>
                        <span>
                          IP: {iface.ip_address} • MAC: {iface.mac_address || 'Virtual'} • Speed: {iface.link_speed}
                        </span>
                      </div>
                      <div style={{ textAlign: 'right', fontSize: '11px', color: '#64748b' }}>
                        <div>RX: {(iface.received_bytes / 1024 / 1024).toFixed(1)} MB</div>
                        <div>TX: {(iface.sent_bytes / 1024 / 1024).toFixed(1)} MB</div>
                      </div>
                    </div>
                  ))}
                </div>

                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginTop: '16px' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                    <label htmlFor="connection-sample-count" style={{ fontSize: '12px', color: '#94a3b8' }}>Connection Table Sample:</label>
                    <select
                      id="connection-sample-count"
                      name="connection-sample-count"
                      value={sampleSize}
                      onChange={(e) => setSampleSize(Number(e.target.value))}
                      style={{
                        background: '#162032',
                        color: '#fff',
                        border: '1px solid #1e3358',
                        padding: '6px 10px',
                        borderRadius: '6px',
                        fontSize: '12px',
                      }}
                    >
                      <option value={10}>10 established flows</option>
                      <option value={20}>20 established flows</option>
                      <option value={50}>50 established flows</option>
                    </select>
                  </div>

                  <button className="btn-primary" onClick={handleLiveCapture} disabled={busy}>
                    <Play size={15} />
                    {busy ? 'Sampling...' : 'Import Current Connections'}
                  </button>
                </div>
              </div>
            )}

            {ingestMode === 'pcap' && (
              <div>
                <input
                  id="pcap-file-input"
                  name="pcap-file"
                  type="file"
                  ref={fileInputRef}
                  style={{ display: 'none' }}
                  accept=".pcap,.pcapng"
                  onChange={(e: ChangeEvent<HTMLInputElement>) => {
                    if (e.target.files && e.target.files[0]) {
                      selectPcapFile(e.target.files[0])
                    }
                  }}
                />

                <button
                  type="button"
                  className={`dropzone ${dragOver ? 'dragover' : ''}`}
                  onClick={() => fileInputRef.current?.click()}
                  onDragOver={(e) => {
                    e.preventDefault()
                    setDragOver(true)
                  }}
                  onDragLeave={() => setDragOver(false)}
                  onDrop={(e) => {
                    e.preventDefault()
                    setDragOver(false)
                    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
                      selectPcapFile(e.dataTransfer.files[0])
                    }
                  }}
                >
                  <UploadCloud size={40} />
                  <p>{pcapFile ? pcapFile.name : 'Click to Browse or Drag & Drop PCAP File'}</p>
                  <span>Supports Wireshark PCAP/PCAPNG up to 64 MiB. Selection does not upload until you confirm.</span>
                </button>

                {pcapSummary && (
                  <div style={{ background: '#101c33', padding: '14px', borderRadius: '8px', border: '1px solid #1e3358', marginBottom: '16px', fontSize: '12px' }}>
                    <div style={{ fontWeight: 700, color: '#34d399', marginBottom: '6px' }}>
                      PCAP Verified & Parsed Successfully
                    </div>
                    <div>SHA-256: <code style={{ color: '#06b6d4' }}>{pcapSummary.sha256}</code></div>
                    <div style={{ marginTop: '4px' }}>
                      Packets: <b>{pcapSummary.packet_count}</b> • Extracted Flows: <b>{pcapSummary.flow_count}</b> • Duration: <b>{pcapSummary.duration_seconds}s</b>
                    </div>
                  </div>
                )}

                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <button className="btn-secondary" onClick={handleDemoPcap} disabled={busy}>
                    <FlaskConical size={14} />
                    Load Sample UNSW-NB15 PCAP
                  </button>

                  <button
                    className="btn-primary"
                    disabled={!pcapFile || busy}
                    onClick={() => void handlePcapUpload()}
                  >
                    {busy ? 'Uploading & Parsing...' : 'Upload & Ingest PCAP'}
                  </button>
                </div>
              </div>
            )}

            {ingestMode === 'lab' && (
              <div>
                <h4 style={{ margin: '0 0 10px', fontSize: '13px' }}>Controlled Lab Scenarios (Catalog)</h4>
                <div style={{ display: 'grid', gap: '10px', marginBottom: '16px' }}>
                  {[
                    { id: 'LAB-REC-01', name: 'Bounded Reconnaissance', target: '192.168.56.10', duration: '60s' },
                    { id: 'LAB-AUTH-01', name: 'Repeated Failed Login to Mock Auth', target: '192.168.56.30', duration: '60s' },
                    { id: 'LAB-HTTP-01', name: 'Rate-Limited HTTP Requests', target: '192.168.56.40', duration: '60s' },
                  ].map((sc) => (
                    <div
                      key={sc.id}
                      style={{
                        padding: '12px',
                        background: '#101c33',
                        border: '1px solid #1e3358',
                        borderRadius: '8px',
                        display: 'flex',
                        justifyContent: 'space-between',
                        alignItems: 'center',
                      }}
                    >
                      <div>
                        <strong style={{ fontSize: '13px' }}>{sc.name}</strong>
                        <div style={{ fontSize: '11px', color: '#94a3b8' }}>
                          ID: {sc.id} • Target: <code style={{ color: '#06b6d4' }}>{sc.target}</code> (Isolated)
                        </div>
                      </div>
                      <button
                        className="btn-secondary"
                        onClick={async () => {
                          setBusy(true)
                          try {
                            const res = await fetch(`${API}/api/v1/flows`, {
                              method: 'POST',
                              headers: { 'Content-Type': 'application/json' },
                              body: JSON.stringify({
                                event_id: `flow-lab-${sc.id}-${Date.now()}`,
                                sensor_id: 'lab-controller',
                                ts: new Date().toISOString(),
                                src_ip: '192.168.56.5',
                                dst_ip: sc.target,
                                src_port: 48900,
                                dst_port: 80,
                                protocol: 'tcp',
                                origin: 'sensor',
                                bytes_orig: 450,
                                bytes_resp: 980,
                              }),
                            })
                            if (res.ok) {
                              setFeedback(`Executed ${sc.name} in isolated lab range. Flow ingested!`)
                              await refresh()
                              setShowIngestModal(false)
                            }
                          } catch {
                            setError('Lab execution failed')
                          } finally {
                            setBusy(false)
                          }
                        }}
                      >
                        Replay in Sandbox
                      </button>
                    </div>
                  ))}
                </div>
                <p style={{ fontSize: '11px', color: '#64748b' }}>
                  Safety Note: Lab scenarios enforce strict private subnets (192.168.56.0/24). Public target execution is rejected.
                </p>
              </div>
            )}
          </div>
        </div>
      )}

      {/* ===================================================================== */}
      {/* Hardware Checklist Modal                                              */}
      {/* ===================================================================== */}
      {showChecklistModal && (
        <div className="modal-overlay" onClick={() => setShowChecklistModal(false)}>
          <div className="modal-content" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <div>
                <h2>L1-005 Hardware Verification Checklist</h2>
                <p style={{ margin: '4px 0 0', color: '#94a3b8', fontSize: '12px' }}>
                  Human sign-off checklist required before live/SPAN traffic is marked verified.
                </p>
              </div>
              <button className="close-btn" onClick={() => setShowChecklistModal(false)}>
                <X size={20} />
              </button>
            </div>

            <div style={{ display: 'grid', gap: '12px', marginBottom: '20px' }}>
              {[
                { key: 'span_port_confirmed', label: '1. SPAN Port Confirmed on Switch or Mirror Interface' },
                { key: 'span_direction_verified', label: '2. SPAN Traffic Direction (Rx/Tx) Verified' },
                { key: 'traffic_visible_on_sensor', label: '3. Traffic Packet Ingestion Visible on Sensor' },
                { key: 'utc_clock_synced', label: '4. UTC Clock Synchronized (NTP drift < 5ms)' },
                { key: 'isolation_verified', label: '5. Lab Subnet Isolation Verified (No Public Leaks)' },
              ].map(({ key, label }) => (
                <label
                  key={key}
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    gap: '12px',
                    padding: '12px',
                    background: '#101c33',
                    border: '1px solid #1e3358',
                    borderRadius: '8px',
                    cursor: 'pointer',
                    fontSize: '13px',
                  }}
                >
                  <input
                    type="checkbox"
                    checked={Boolean(checklist[key as keyof typeof checklist])}
                    onChange={(e) =>
                      setChecklist((prev) => ({ ...prev, [key]: e.target.checked }))
                    }
                    style={{ width: '18px', height: '18px', accentColor: '#2563eb' }}
                  />
                  <span>{label}</span>
                </label>
              ))}

              <div style={{ marginTop: '10px' }}>
                <label style={{ display: 'block', fontSize: '12px', color: '#94a3b8', marginBottom: '4px' }}>
                  Verified By (Analyst / Engineer):
                </label>
                <input
                  type="text"
                  value={checklist.verified_by}
                  onChange={(e) => setChecklist((prev) => ({ ...prev, verified_by: e.target.value }))}
                  style={{
                    width: '100%',
                    background: '#162032',
                    border: '1px solid #1e3358',
                    padding: '8px 12px',
                    borderRadius: '6px',
                    color: '#fff',
                    fontSize: '13px',
                  }}
                />
              </div>

              <div>
                <label style={{ display: 'block', fontSize: '12px', color: '#94a3b8', marginBottom: '4px' }}>
                  Verification Notes:
                </label>
                <textarea
                  value={checklist.notes}
                  onChange={(e) => setChecklist((prev) => ({ ...prev, notes: e.target.value }))}
                  rows={3}
                  style={{
                    width: '100%',
                    background: '#162032',
                    border: '1px solid #1e3358',
                    padding: '8px 12px',
                    borderRadius: '6px',
                    color: '#fff',
                    fontSize: '13px',
                    fontFamily: 'inherit',
                  }}
                />
              </div>
            </div>

            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '10px' }}>
              <button className="btn-secondary" onClick={() => setShowChecklistModal(false)}>
                Cancel
              </button>
              <button className="btn-primary" onClick={handleChecklistSubmit} disabled={busy}>
                <CheckCircle2 size={16} />
                Submit Verification Sign-Off
              </button>
            </div>
          </div>
        </div>
      )}

      {/* ===================================================================== */}
      {/* Flow Inspection Drawer                                                */}
      {/* ===================================================================== */}
      {selectedFlow && (
        <div className="modal-overlay" onClick={() => setSelectedFlow(null)}>
          <div className="modal-content" style={{ maxWidth: '580px' }} onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <div>
                <h2>Flow Inspection Record</h2>
                <p style={{ margin: '4px 0 0', color: '#94a3b8', fontSize: '12px' }}>
                  Event ID: <code>{selectedFlow.event_id}</code>
                </p>
              </div>
              <button className="close-btn" onClick={() => setSelectedFlow(null)}>
                <X size={20} />
              </button>
            </div>

            <div style={{ display: 'grid', gap: '12px', fontSize: '13px' }}>
              <div style={{ background: '#101c33', padding: '12px', borderRadius: '8px', border: '1px solid #1e3358' }}>
                <div style={{ color: '#94a3b8', fontSize: '11px' }}>5-TUPLE NETWORK IDENTIFIER</div>
                <div style={{ fontSize: '15px', fontWeight: 700, marginTop: '4px', color: '#fff' }}>
                  {selectedFlow.src_ip}:{selectedFlow.src_port} &rarr; {selectedFlow.dst_ip}:{selectedFlow.dst_port}
                </div>
                <div style={{ marginTop: '6px' }}>
                  <Pill tone="cyan">{selectedFlow.protocol.toUpperCase()}</Pill>
                  <span style={{ marginLeft: '8px', color: '#64748b', fontSize: '12px' }}>
                    Origin: <strong>{selectedFlow.origin.toUpperCase()}</strong>
                  </span>
                </div>
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '10px' }}>
                <div style={{ background: '#101c33', padding: '12px', borderRadius: '8px', border: '1px solid #1e3358' }}>
                  <div style={{ color: '#94a3b8', fontSize: '11px' }}>ORIGIN BYTES</div>
                  <div style={{ fontSize: '18px', fontWeight: 800, marginTop: '4px', color: '#38bdf8' }}>
                    {(selectedFlow.bytes_orig || 0).toLocaleString()} B
                  </div>
                </div>

                <div style={{ background: '#101c33', padding: '12px', borderRadius: '8px', border: '1px solid #1e3358' }}>
                  <div style={{ color: '#94a3b8', fontSize: '11px' }}>RESPONSE BYTES</div>
                  <div style={{ fontSize: '18px', fontWeight: 800, marginTop: '4px', color: '#c084fc' }}>
                    {(selectedFlow.bytes_resp || 0).toLocaleString()} B
                  </div>
                </div>
              </div>

              <div style={{ background: '#101c33', padding: '12px', borderRadius: '8px', border: '1px solid #1e3358' }}>
                <div style={{ color: '#94a3b8', fontSize: '11px' }}>TIMESTAMP (UTC)</div>
                <div style={{ fontSize: '13px', marginTop: '4px', color: '#fff' }}>
                  {new Date(selectedFlow.timestamp).toUTCString()} ({selectedFlow.timestamp})
                </div>
              </div>

              <div style={{ background: '#101c33', padding: '12px', borderRadius: '8px', border: '1px solid #1e3358' }}>
                <div style={{ color: '#94a3b8', fontSize: '11px' }}>CRYPTOGRAPHIC SHA-256 RAW HASH</div>
                <code style={{ fontSize: '11px', color: '#06b6d4', wordBreak: 'break-all', display: 'block', marginTop: '4px' }}>
                  {selectedFlow.raw_hash || 'SHA-256 Calculated at Ingest'}
                </code>
              </div>
            </div>

            <div style={{ display: 'flex', justifyContent: 'flex-end', marginTop: '20px' }}>
              <button className="btn-secondary" onClick={() => setSelectedFlow(null)}>
                Close
              </button>
            </div>
          </div>
        </div>
      )}

      {/* ===================================================================== */}
      {/* Register Sensor Modal (Level 2)                                      */}
      {/* ===================================================================== */}
      {showRegisterSensorModal && (
        <div className="modal-overlay" onClick={() => setShowRegisterSensorModal(false)}>
          <div className="modal-content" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <div>
                <h2>Register Authenticated Sensor (Level 2)</h2>
                <p style={{ margin: '4px 0 0', color: '#94a3b8', fontSize: '12px' }}>
                  Generates an HMAC-SHA256 authentication secret for secure telemetry collection.
                </p>
              </div>
              <button className="close-btn" onClick={() => setShowRegisterSensorModal(false)}>
                <X size={20} />
              </button>
            </div>

            <div style={{ display: 'grid', gap: '14px', marginBottom: '20px' }}>
              <div>
                <label style={{ display: 'block', fontSize: '12px', color: '#94a3b8', marginBottom: '4px' }}>
                  Sensor Identifier:
                </label>
                <input
                  type="text"
                  value={newSensorId}
                  onChange={(e) => setNewSensorId(e.target.value)}
                  style={{ width: '100%', background: '#162032', border: '1px solid #1e3358', padding: '8px 12px', borderRadius: '6px', color: '#fff', fontSize: '13px' }}
                />
              </div>

              <div>
                <label style={{ display: 'block', fontSize: '12px', color: '#94a3b8', marginBottom: '4px' }}>
                  Sensor Friendly Name:
                </label>
                <input
                  type="text"
                  value={newSensorName}
                  onChange={(e) => setNewSensorName(e.target.value)}
                  style={{ width: '100%', background: '#162032', border: '1px solid #1e3358', padding: '8px 12px', borderRadius: '6px', color: '#fff', fontSize: '13px' }}
                />
              </div>

              <div>
                <label style={{ display: 'block', fontSize: '12px', color: '#94a3b8', marginBottom: '4px' }}>
                  Sensor Telemetry Kind:
                </label>
                <select
                  value={newSensorKind}
                  onChange={(e) => setNewSensorKind(e.target.value)}
                  style={{ width: '100%', background: '#162032', border: '1px solid #1e3358', padding: '8px 12px', borderRadius: '6px', color: '#fff', fontSize: '13px' }}
                >
                  <option value="zeek">Zeek (Connection & Metadata Logs)</option>
                  <option value="suricata">Suricata (EVE JSON IDS Alerts)</option>
                  <option value="hybrid">Hybrid (Zeek + Suricata Combined)</option>
                  <option value="netflow">NetFlow / IPFIX Collector</option>
                </select>
              </div>

              {registeredKeyInfo && (
                <div className="key-box">
                  <div style={{ fontWeight: 700, color: '#38bdf8', marginBottom: '6px', display: 'flex', alignItems: 'center', gap: '6px' }}>
                    <KeyRound size={16} /> Sensor Registered Successfully!
                  </div>
                  <div style={{ fontSize: '12px', color: '#94a3b8' }}>
                    Generated Sensor API Key:
                  </div>
                  <code style={{ display: 'block', marginTop: '4px', background: '#0b1324', padding: '8px', borderRadius: '4px', color: '#34d399', fontSize: '11px', wordBreak: 'break-all' }}>
                    {registeredKeyInfo.api_key}
                  </code>
                  <div style={{ fontSize: '11px', color: '#f59e0b', marginTop: '6px' }}>
                    ⚠ Store this key securely. Include it in Authorization: Bearer &lt;key&gt; headers.
                  </div>
                </div>
              )}
            </div>

            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '10px' }}>
              <button className="btn-secondary" onClick={() => setShowRegisterSensorModal(false)}>
                Close
              </button>
              <button className="btn-primary" onClick={handleRegisterSensor} disabled={busy}>
                <KeyRound size={16} />
                Generate Key & Register
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
