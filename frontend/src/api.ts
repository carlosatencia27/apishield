export type Decision = "allow" | "block" | "modify";
export interface Traffic {
  legit: number; legit_blocked: number; legit_failed: number; attacks: number; attacks_succeeded: number;
  attacks_stopped_by_gateway: number; sensitive_leaks: number; by_kind?: Record<string, { total: number; succeeded: number }>;
}
export interface RunRef { id: number; kind: "fuzz" | "traffic"; label: string; created_at: string; summary: Record<string, unknown>; report?: unknown }
export interface Summary {
  requests: number; by_decision: Partial<Record<Decision, number>>; by_rule: Record<string, number>;
  top_blocked_clients: { client: string; blocked: number }[]; active_blocks: number; avg_latency_ms: number;
  latest_runs: Record<string, RunRef>;
}
export interface Finding { category: string; method: string; path: string; owasp: string; severity: string; title: string; detail: string }
export interface FuzzReport { findings: Finding[]; requests: number; summary: { findings: number; checks: number } }
export interface Ev {
  id: number; ts: string; client: string; subject: string | null; method: string; path: string; route: string | null;
  status: number; decision: Decision; rule: string; reason: string; latency_ms: number;
}
export interface BlockRow { id: number; client: string; reason: string; created_at: string; until: string; active: boolean; released_by: string | null; release_reason: string | null }
export interface Op { method: string; path: string; secured: boolean; role: string | null; owner_field: string | null; login: boolean; validates_body: boolean; documented_response: boolean; allowed: number; modified: number; blocked: number }

async function req<T>(path: string, init?: RequestInit): Promise<T> {
  const r = await fetch(path, init);
  if (!r.ok) {
    let msg = `${r.status}`;
    try { const j = await r.json(); msg = typeof j.detail === "string" ? j.detail : JSON.stringify(j.detail); } catch { /* sin cuerpo */ }
    throw new Error(msg);
  }
  return r.json() as Promise<T>;
}

export const api = {
  summary: () => req<Summary>("/api/summary"),
  events: (decision: string) => req<Ev[]>(`/api/events?limit=150${decision ? `&decision=${decision}` : ""}`),
  blocks: () => req<BlockRow[]>("/api/blocks"),
  contract: () => req<Op[]>("/api/contract"),
  run: (id: number) => req<RunRef & { report: FuzzReport }>(`/api/runs/${id}`),
  release: (id: number, reason: string, token: string) => req<BlockRow>(`/api/blocks/${id}/release`, {
    method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${token}` },
    body: JSON.stringify({ reason }),
  }),
};
