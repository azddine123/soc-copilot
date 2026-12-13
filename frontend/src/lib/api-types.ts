/**
 * Types des réponses de l'API, recopiés de backend/api/schemas.py, de LLMOutput
 * (backend/src/llm/schemas.py) et de IncidentReport. Le test api-types.test.ts compare leurs
 * clés à un exemple réel versionné, pour qu'une dérive du backend se voie.
 */

export type CaseOrigin = "ui" | "evaluation" | "demo";
export type CaseStatus = "open" | "analyzed" | "validated" | "false_positive" | "closed";
export type Severity = "Critical" | "High" | "Medium" | "Low";
export type Verdict = "TP" | "FP" | "BTP" | "Undetermined";
export type Mode = "llm" | "rag";
export type AnalyzeMode = Mode | "compare";
export type ModelChoice = "analysis" | "dev";
export type ReportStatus = "ok" | "invalid" | "error";

export interface CaseSummaryItem {
  id: string;
  title: string;
  origin: CaseOrigin;
  status: CaseStatus;
  severity: Severity | null;
  created_at: string;
  updated_at: string;
  events: number;
  detections: number;
}

export interface CasePage {
  items: CaseSummaryItem[];
  total: number;
}

export interface SourceFileItem {
  filename: string;
  file_format: string;
  size_bytes: number;
  event_count: number;
}

export interface AlertItem {
  rule_title: string;
  rule_level: string;
  attack_tags: string[];
  event_refs: string[];
}

export interface ReportItem {
  id: string;
  mode: Mode;
  status: ReportStatus;
  model: string;
  created_at: string;
  from_cache: boolean;
}

export interface MessageItem {
  role: "user" | "assistant";
  content: string;
  mode: Mode | null;
  report_id: string | null;
  created_at: string;
}

export interface CaseDetail extends CaseSummaryItem {
  case_summary: Record<string, unknown> | null;
  alert_source: string | null;
  files: SourceFileItem[];
  alerts: AlertItem[];
  selected_refs: string[];
  reports: ReportItem[];
  messages: MessageItem[];
}

export interface EventItem {
  event_ref: string;
  timestamp: string | null;
  channel: string | null;
  event_code: string | null;
  host_name: string | null;
  user_name: string | null;
  selected: boolean;
  duplicates: number;
  fields: Record<string, unknown>;
  raw: string;
}

export interface EventPage {
  items: EventItem[];
  total: number;
}

export interface RetrievalItem {
  rank: number;
  doc_id: string;
  source: string;
  score: number;
  excerpt: string;
  in_context: boolean;
}

export interface FeedbackItem {
  action: "validated" | "false_positive";
  comment: string | null;
  created_at: string;
}

// --- Sortie du modèle (LLMOutput) et rapport (IncidentReport) ---------------------------

export interface Evidence {
  event_ref: string;
  field: string;
  value: string;
  explanation: string;
}

export interface TtpMapping {
  technique_id: string;
  technique: string;
  tactic: string;
  evidence: Evidence[];
}

export interface LLMOutput {
  triage: {
    verdict: Verdict;
    severity: Severity;
    priority: "P1" | "P2" | "P3" | "P4";
    confidence_score: number;
    escalation: { required: boolean; reason: string };
  };
  executive_summary: string;
  scope: { affected_hosts: string[]; affected_accounts: string[]; blast_radius: string };
  iocs: Record<string, string[]>;
  ioas: { behavior: string; related_ttp: string }[];
  observables: { command_lines: { event_ref: string; value: string }[] };
  timeline: { timestamp: string; event_code: string; event_ref: string; action: string }[];
  attack_hypotheses: { hypothesis: string; likelihood: "High" | "Medium" | "Low" }[];
  ttp_mapping: TtpMapping[];
  references: { type: string; id: string; title: string }[];
  response_actions: {
    containment: string[];
    eradication: string[];
    recovery: string[];
    detection_engineering: string[];
  };
}

export type EvidenceStatus = "verified" | "verified_normalized" | "partial" | "unverified";

export interface ItemCheck {
  kind: string;
  value: string;
  event_ref: string | null;
  field: string | null;
  technique_id: string | null;
  status: EvidenceStatus;
  status_case: EvidenceStatus;
}

export interface Verification {
  evidence: ItemCheck[];
  iocs: ItemCheck[];
  timeline: ItemCheck[];
  command_lines: ItemCheck[];
  scope: ItemCheck[];
  rates: Record<string, Record<string, Record<string, number>>>;
  verified_refs_by_technique: Record<string, string[]>;
}

export interface GraphNode {
  id: string;
  type: string;
  label: string;
  badges: { technique: string; verified: boolean }[];
  event_refs: string[];
}

export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  kind: string;
}

export interface AttackGraphData {
  nodes: GraphNode[];
  edges: GraphEdge[];
  main_path: string[];
  process_tree: Record<string, unknown>[];
}

export interface IncidentReport {
  output: LLMOutput;
  case_id: string | null;
  alert_source: string;
  mode: Mode;
  model: string;
  prompt_version: string;
  kill_chain: Record<string, string | null>;
  process_tree: Record<string, unknown>[];
  verification: Verification;
  metrics: Record<string, unknown>;
  clipped: Record<string, number>;
  graph: AttackGraphData | Record<string, never>;
}

export interface ReportDetail {
  id: string;
  case_id: string;
  mode: Mode;
  status: ReportStatus;
  model: string;
  prompt_version: string;
  created_at: string;
  from_cache: boolean;
  report: IncidentReport | null;
  verification: Verification | null;
  error: string | null;
  metrics: Record<string, unknown>;
  retrievals: RetrievalItem[];
  feedback: FeedbackItem | null;
}

// --- Événements SSE (cadrage § 5.13) -----------------------------------------------------

export interface StageEvent {
  id: string;
  label: string;
  status: "running" | "done";
  mode: Mode;
  duration_ms: number | null;
}

export interface RateLimitEvent {
  model: string;
  wait_seconds: number;
  remaining_requests_today: number | null;
}

export interface ReportEvent {
  mode: Mode;
  report_id: string;
  status: "ok";
  from_cache: boolean;
  report: IncidentReport;
}

export interface ErrorEvent {
  message: string;
  action: string;
  mode?: Mode;
  report_id?: string | null;
}

export interface TokenEvent {
  text: string;
}

/* --- Évaluation (Phase 6, backend/api/routes/evaluation.py) --- */

export interface EvalRun {
  id: string;
  name: string;
  official: boolean;
  label: string;
  status: string;
  created_at: string;
  counts: Record<string, number>;
  judgments_done: number;
}

export interface MetricStat {
  mean: number | null;
  ci_low: number | null;
  ci_high: number | null;
  n: number;
}

export interface MetricInfo {
  key: string;
  label: string;
  higher_is_better: boolean;
}

export interface PairedTest {
  p_value: number | null;
  [key: string]: number | null | undefined;
}

export interface JudgeCriterion {
  llm_mean: number | null;
  rag_mean: number | null;
  p_value: number | null;
}

export interface JudgeSummary {
  pairs: number;
  ties: number;
  sign_test: { wins: number; losses: number; win_rate: number | null; p_value: number | null };
  criteria: Record<"summary" | "hypotheses" | "recommendations", JudgeCriterion>;
  position_consistency: { pairs: number; consistent: number; rate: number | null };
  calibration: {
    pairs: number;
    weighted_kappa: number | null;
    preference_agreement: number | null;
  };
}

export interface GalleryEntry {
  source_ref: string;
  reason: "mapping" | "verdict";
  llm: number;
  rag: number;
}

export interface EvalSummary {
  run: { name: string; official: boolean; label: string };
  counts: Record<Mode, Record<string, number>>;
  by_mode: Record<Mode, Record<string, MetricStat>>;
  tests: Record<string, PairedTest>;
  confusion: Record<Mode, Record<string, Record<string, number>>>;
  without_artifacts: {
    cases: number;
    excluded: string[];
    by_mode: Record<Mode, Record<string, MetricStat>>;
  };
  gallery: { corrections: GalleryEntry[]; regressions: GalleryEntry[] };
  judge: JudgeSummary;
  metrics: MetricInfo[];
}

export interface JudgeScores {
  summary: number;
  hypotheses: number;
  recommendations: number;
}

export interface CalibrationPair {
  judgment_id: string;
  remaining: number;
  total: number;
  case_text: string;
  expected: string[];
  report_x: Record<string, unknown>;
  report_y: Record<string, unknown>;
}

export interface CalibrationVerdict {
  x: JudgeScores;
  y: JudgeScores;
  preference: "X" | "Y" | "tie";
  justification: string;
}
