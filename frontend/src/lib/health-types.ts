/** Types de /api/health, reproduisant backend/src/core/health.py. */

export type CheckStatus = "ok" | "error";

export interface CheckResult {
  status: CheckStatus;
  latency_ms: number | null;
  detail: string | null;
}

export interface HealthResponse {
  status: "ok" | "degraded";
  version: string;
  environment: string;
  checks: Record<string, CheckResult>;
  models: Record<string, string>;
  api_keys: Record<string, boolean>;
  request_budget: { tokens: number; tpm_limit: number | null };
}
