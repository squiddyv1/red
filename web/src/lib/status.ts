// Centralised status → color/label semantics, reused across the whole app.
// Spec §8.3: intent / coverage / task / severity each have a consistent color set.

export type Tone =
  | "neutral"
  | "blue"
  | "green"
  | "amber"
  | "red"
  | "rose"
  | "violet"
  | "slate"
  | "brand"
  | "ochre"
  | "steel";

// Direction A uses colour as a signal, not decoration: severity gets the solid
// red / warm tints, success stays sage, failures get the accent tint, work in
// progress the steel tint and warnings the ochre tint; only the remaining statuses
// fall back to a quiet neutral outline.
export const toneClasses: Record<Tone, string> = {
  neutral: "border-border bg-transparent text-muted-foreground",
  blue: "border-transparent bg-steel text-steel-strong",
  green: "border-transparent bg-sage text-sage-strong",
  amber: "border-transparent bg-ochre text-ochre-strong",
  red: "border-transparent bg-accent text-accent-foreground",
  // rose = "Critical": the only solid red chip besides the primary button.
  rose: "border-transparent bg-primary text-primary-foreground",
  violet: "border-border bg-transparent text-muted-foreground",
  slate: "border-border bg-transparent text-muted-foreground",
  brand: "border-transparent bg-sev-high text-sev-high-strong",
  ochre: "border-transparent bg-ochre text-ochre-strong",
  steel: "border-transparent bg-steel text-steel-strong",
};

export const toneDot: Record<Tone, string> = {
  neutral: "bg-muted-foreground",
  blue: "bg-steel-strong",
  green: "bg-sage-strong",
  amber: "bg-ochre-strong",
  red: "bg-accent-foreground",
  rose: "bg-primary-foreground",
  violet: "bg-muted-foreground",
  slate: "bg-muted-foreground",
  brand: "bg-sev-high-strong",
  ochre: "bg-ochre-strong",
  steel: "bg-steel-strong",
};

interface StatusMeta {
  label: string;
  tone: Tone;
}

const intent: Record<string, StatusMeta> = {
  open: { label: "Open", tone: "slate" },
  running: { label: "Running", tone: "blue" },
  paused: { label: "Paused", tone: "amber" },
  done: { label: "Completed", tone: "green" },
  // blocked = model/API/network failures exhausted the retries; this intent barely explored anything (not an interception).
  blocked: { label: "Error", tone: "red" },
  // exhausted = the step/time budget cut the run short midway, only partial results written back (not "direction exhausted").
  exhausted: { label: "Budget exhausted", tone: "violet" },
  // stopped = legacy soft-deleted state (kept for historical data).
  stopped: { label: "Stopped", tone: "slate" },
  // deleted = the user soft-deleted this intent (nodes and lineage kept; see delete_reason for the reason).
  deleted: { label: "Deleted", tone: "slate" },
};

const task: Record<string, StatusMeta> = {
  created: { label: "Created", tone: "slate" },
  queued: { label: "Queued", tone: "amber" },
  running: { label: "Running", tone: "blue" },
  paused: { label: "Paused", tone: "amber" },
  done: { label: "Completed", tone: "green" },
  failed: { label: "Failed", tone: "red" },
  timeout: { label: "Timed out", tone: "amber" },
};

const severity: Record<string, StatusMeta> = {
  critical: { label: "Critical", tone: "rose" },
  high: { label: "High", tone: "brand" },
  medium: { label: "Medium", tone: "ochre" },
  low: { label: "Low", tone: "steel" },
};

const finding: Record<string, StatusMeta> = {
  pending: { label: "Pending", tone: "amber" },
  in_progress: { label: "In progress", tone: "blue" },
  confirmed: { label: "Confirmed", tone: "green" },
  resolved: { label: "Resolved", tone: "green" },
  fixed: { label: "Fixed", tone: "green" },
  false_positive: { label: "False positive", tone: "slate" },
  ignored: { label: "Ignored", tone: "neutral" },
  duplicate: { label: "Duplicate", tone: "neutral" },
  risk_accepted: { label: "Risk accepted", tone: "violet" },
};

// Automated verification outcome (S1), distinct from the human triage status:
// whether the reported proof was reproduced from the bound evidence.
const verification: Record<string, StatusMeta> = {
  verified: { label: "Verified", tone: "green" },
  unverified: { label: "Unverified", tone: "slate" },
  blocked: { label: "Blocked", tone: "amber" },
  not_assessed: { label: "Not assessed", tone: "neutral" },
  false_positive: { label: "False positive", tone: "red" },
};

// Report-stage workflow after triage (findings.report_state), distinct from the
// verdict: a finding can be confirmed and submitted at the same time.
const report: Record<string, StatusMeta> = {
  none: { label: "Not submitted", tone: "slate" },
  submitted: { label: "Submitted", tone: "amber" },
  accepted: { label: "Accepted", tone: "green" },
  rejected: { label: "Rejected", tone: "red" },
  duplicate: { label: "Duplicate report", tone: "neutral" },
};

const engine: Record<string, StatusMeta> = {
  exploring: { label: "Exploring", tone: "green" },
  paused: { label: "Paused", tone: "amber" },
  stalled: { label: "Stalled", tone: "red" },
  idle: { label: "Idle", tone: "neutral" },
};

const goal: Record<string, StatusMeta> = {
  open: { label: "In progress", tone: "blue" },
  met: { label: "Met", tone: "green" },
  abandoned: { label: "Abandoned", tone: "slate" },
};

const audit: Record<string, StatusMeta> = {
  allow: { label: "Allow", tone: "green" },
  block: { label: "Block", tone: "red" },
};

const node: Record<string, StatusMeta> = {
  observed: { label: "Observed", tone: "slate" },
  confirmed: { label: "Confirmed", tone: "green" },
  tombstoned: { label: "Tombstoned", tone: "neutral" },
};

// Notification delivery states. sending uses blue rather than amber: it is not "a problem"
// but "claimed and sending now", which must stay distinguishable from pending's waiting.
const delivery: Record<string, StatusMeta> = {
  pending: { label: "Pending", tone: "amber" },
  sending: { label: "Sending", tone: "blue" },
  sent: { label: "Sent", tone: "green" },
  failed: { label: "Failed", tone: "red" },
  skipped: { label: "Skipped", tone: "neutral" },
};

// Planner recovery states shown on the task detail page (planner_progress).
const planning: Record<string, StatusMeta> = {
  stalled: { label: "Planning stalled", tone: "amber" },
  retrying: { label: "Planning retrying", tone: "amber" },
  needs_attention: { label: "Planning needs attention", tone: "red" },
};

// Capture rewrite rules: an enabled rule is in the running snapshot, unless it
// failed to load.
const rewrite: Record<string, StatusMeta> = {
  enabled: { label: "Enabled", tone: "green" },
  disabled: { label: "Disabled", tone: "slate" },
  not_loaded: { label: "Not loaded", tone: "red" },
};

const maps = {
  intent,
  task,
  severity,
  finding,
  verification,
  report,
  engine,
  goal,
  audit,
  node,
  delivery,
  planning,
  rewrite,
} as const;

export type StatusDomain = keyof typeof maps;

export function statusMeta(domain: StatusDomain, key: string): StatusMeta {
  return maps[domain][key] ?? { label: key, tone: "neutral" };
}

// httpStatusTone maps an HTTP response code to the shared tone vocabulary, so
// the traffic list, the replay result and any other HTTP status chip agree.
export function httpStatusTone(status: number): Tone {
  if (status >= 500) return "red";
  if (status >= 400) return "amber";
  if (status >= 300) return "blue";
  if (status >= 200) return "green";
  return "neutral";
}

// httpStatusChipClass is the filled chip treatment for an HTTP status code.
export function httpStatusChipClass(status: number): string {
  return toneClasses[httpStatusTone(status)];
}
