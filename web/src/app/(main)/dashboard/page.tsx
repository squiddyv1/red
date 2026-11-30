"use client";

import * as React from "react";

import Link from "next/link";

import {
  ActivityIcon,
  ArrowUpRightIcon,
  BugIcon,
  ClockIcon,
  NetworkIcon,
  ShieldCheckIcon,
  TargetIcon,
  ZapIcon,
} from "lucide-react";
import { Bar, BarChart, CartesianGrid, XAxis, YAxis } from "recharts";

import { StatusBadge } from "@/components/status-badge";
import { PageHeader } from "@/components/page-header";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader } from "@/components/ui/card";
import { type ChartConfig, ChartContainer, ChartTooltip, ChartTooltipContent } from "@/components/ui/chart";
import { Progress } from "@/components/ui/progress";
import { api } from "@/lib/api";
import type {
  Activity,
  Agent,
  ConvTokenSummary,
  Finding,
  InterceptPending,
  LLMProfile,
  MCPServer,
  Settings,
  SkillItem,
  Stats,
  Task,
  TokenTotal,
  Tool,
  TrafficExchange,
  UsageStats,
} from "@/lib/types";
import { cn } from "@/lib/utils";

// ── chart constants ───────────────────────────────────────────────────────────

const dailyTrendConfig = {
  input: { label: "Input", color: "var(--chart-1)" },
  output: { label: "Output", color: "var(--chart-4)" },
  cacheRead: { label: "Cache read", color: "var(--chart-3)" },
} satisfies ChartConfig;

// ── helpers ──────────────────────────────────────────────────────────────────

function fmtRel(ts?: string | number): string {
  if (!ts) return "Unknown";
  const ms = Date.now() - (typeof ts === "number" ? ts * 1000 : Date.parse(ts as string));
  const s = Math.floor(ms / 1000);
  if (s < 60) return `${s}s ago`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ago`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h ago`;
  return `${Math.floor(h / 24)}d ago`;
}

function fmtTokens(n: number): string {
  if (n >= 1_000_000) return (n / 1_000_000).toFixed(1) + "M";
  if (n >= 1000) return (n / 1000).toFixed(1) + "k";
  return String(n);
}

const ASSET_TYPE_LABELS: Record<string, string> = {
  root_domain: "Root domain",
  ip: "IP",
  subdomain: "Subdomain",
  app: "App",
  service: "Service",
  endpoint: "Endpoint",
};

const ASSET_COLORS: Record<string, string> = {
  root_domain: "bg-chart-1",
  ip: "bg-chart-4",
  subdomain: "bg-chart-2",
  app: "bg-chart-3",
  service: "bg-chart-5",
  endpoint: "bg-primary",
};

function statusColor(code: number): string {
  if (code < 300) return "text-sage-strong";
  if (code < 400) return "text-steel-strong";
  if (code < 500) return "text-ochre-strong";
  return "text-destructive";
}

function statusBg(code: number): string {
  if (code < 300) return "bg-sage";
  if (code < 400) return "bg-steel";
  if (code < 500) return "bg-ochre";
  return "bg-destructive";
}

// ── sub-components ────────────────────────────────────────────────────────────

function LiveDot({ className }: { className?: string }) {
  return <span className={cn("inline-block size-1.5 shrink-0 rounded-full bg-sage", className)} />;
}

function SectionTitle({
  icon: Icon,
  children,
  sub,
}: {
  icon: React.ElementType;
  children: React.ReactNode;
  sub?: React.ReactNode;
}) {
  return (
    <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
      <div className="flex items-center gap-1.5 text-[13px] font-medium">
        <Icon className="size-3.5 text-muted-foreground" />
        {children}
      </div>
      {sub && <span className="text-xs text-muted-foreground">{sub}</span>}
    </div>
  );
}

// ── page ─────────────────────────────────────────────────────────────────────

export default function DashboardPage() {
  // data state
  const [tasks, setTasks] = React.useState<Task[]>([]);
  const [findings, setFindings] = React.useState<Finding[]>([]);
  const [stats, setStats] = React.useState<Stats | null>(null);
  const [settings, setSettings] = React.useState<Settings | null>(null);
  const [pending, setPending] = React.useState<InterceptPending[]>([]);
  const [activity, setActivity] = React.useState<Activity[]>([]);
  const [tokens, setTokens] = React.useState<TokenTotal | null>(null);
  const [convTokens, setConvTokens] = React.useState<ConvTokenSummary[]>([]);
  const [usageStats, setUsageStats] = React.useState<UsageStats | null>(null);
  const [assetCounts, setAssetCounts] = React.useState<Record<string, number>>({});
  const [traffic, setTraffic] = React.useState<TrafficExchange[]>([]);
  const [agents, setAgents] = React.useState<Agent[]>([]);
  const [mcpServers, setMcpServers] = React.useState<MCPServer[]>([]);
  const [skills, setSkills] = React.useState<SkillItem[]>([]);
  const [tools, setTools] = React.useState<Tool[]>([]);
  const [llmProfiles, setLLMProfiles] = React.useState<LLMProfile[]>([]);

  // The task list is the most expensive dashboard source. Poll it independently
  // so a large history cannot hold back every other dashboard panel.
  React.useEffect(() => {
    let alive = true;
    let loading = false;
    let signature = "";
    const load = async () => {
      if (loading) return;
      loading = true;
      try {
        const tr = await api.tasks();
        if (!alive) return;
        const nextSignature = JSON.stringify(tr.tasks);
        if (nextSignature !== signature) {
          signature = nextSignature;
          setTasks(tr.tasks);
        }
      } catch {
        /* transient errors, next poll retries */
      } finally {
        loading = false;
      }
    };
    void load();
    const t = setInterval(load, 5000);
    return () => {
      alive = false;
      clearInterval(t);
    };
  }, []);

  // The remaining fast sources stay batched so one poll causes a single render.
  React.useEffect(() => {
    let alive = true;
    let loading = false;
    const load = async () => {
      if (loading) return;
      loading = true;
      try {
        const [findings, stats, settings, pending, activity, tokens, conversationTokens] = await Promise.all([
          api.findings(),
          api.stats(),
          api.settings(),
          api.interceptPending(),
          api.activity(undefined, { limit: 30 }),
          api.tokenStats(),
          api.conversationTokens(),
        ]);
        if (!alive) return;
        setFindings(findings);
        setStats(stats);
        setSettings(settings);
        setPending(pending);
        setActivity(activity.items);
        setTokens(tokens.total ?? null);
        setConvTokens(conversationTokens);
      } catch {
        // Preserve stale data and retry on the next interval.
      } finally {
        loading = false;
      }
    };
    void load();
    const timer = setInterval(load, 5000);
    return () => {
      alive = false;
      clearInterval(timer);
    };
  }, []);

  // slow poll: traffic, assets, system-static (every 15s)
  React.useEffect(() => {
    let alive = true;
    const load = async () => {
      try {
        const [traf, counts, agentList, mcpList, skillList, toolList, profileList, usage] = await Promise.all([
          api.traffic(0, 50),
          api.assetCounts(),
          api.agents(),
          api.mcpServers(),
          api.skills(),
          api.tools(),
          api.llmProfiles(),
          api.usageStats(365),
        ]);
        if (!alive) return;
        setTraffic(traf.exchanges ?? []);
        setAssetCounts(counts ?? {});
        setAgents(agentList);
        setMcpServers(mcpList);
        setSkills(skillList);
        setTools(toolList);
        setLLMProfiles(profileList);
        setUsageStats(usage);
      } catch {
        /* transient errors */
      }
    };
    void load();
    const t = setInterval(load, 15000);
    return () => {
      alive = false;
      clearInterval(t);
    };
  }, []);

  // ── derived ───────────────────────────────────────────────────────────────

  const tasksByStatus = React.useMemo(() => {
    const m: Record<string, number> = {};
    for (const t of tasks) m[t.status] = (m[t.status] ?? 0) + 1;
    return m;
  }, [tasks]);

  const findingsBySev = React.useMemo(() => {
    const m = { critical: 0, high: 0, medium: 0, low: 0 };
    for (const f of findings) {
      if (f.severity in m) m[f.severity as keyof typeof m]++;
    }
    return m;
  }, [findings]);

  const sortedTasks = React.useMemo(
    () =>
      [...tasks]
        .sort((a, b) => (b.last_activity_unix ?? b.created_unix ?? 0) - (a.last_activity_unix ?? a.created_unix ?? 0))
        .slice(0, 5),
    [tasks],
  );

  const recentFindings = React.useMemo(
    () => [...findings].sort((a, b) => Date.parse(b.ts) - Date.parse(a.ts)).slice(0, 8),
    [findings],
  );

  const recentActivity = React.useMemo(
    () =>
      [...activity]
        .filter((a) => a.kind !== "usage")
        .sort((a, b) => b.seq - a.seq)
        .slice(0, 6),
    [activity],
  );

  const totalAssets = React.useMemo(() => Object.values(assetCounts).reduce((a, b) => a + b, 0), [assetCounts]);

  // asset type breakdown
  const assetByType = React.useMemo(() => {
    return Object.entries(assetCounts)
      .filter(([, n]) => n > 0)
      .sort(([, a], [, b]) => b - a)
      .slice(0, 8);
  }, [assetCounts]);

  const assetMax = assetByType[0]?.[1] ?? 1;

  // traffic status code breakdown
  const trafficByCodes = React.useMemo(() => {
    const m: Record<number, number> = {};
    for (const e of traffic) {
      const bucket = Math.floor(e.status / 100) * 100;
      m[bucket] = (m[bucket] ?? 0) + 1;
    }
    return Object.entries(m)
      .sort(([a], [b]) => Number(a) - Number(b))
      .map(([code, n]) => ({ code: Number(code), n }));
  }, [traffic]);

  const trafficMax = Math.max(...trafficByCodes.map((x) => x.n), 1);
  const recentTraffic = [...traffic].sort((a, b) => Date.parse(b.ts) - Date.parse(a.ts)).slice(0, 5);

  // system
  const activeProfile = llmProfiles.find((p) => p.is_default);
  const enabledTools = tools.filter((t) => t.enabled);
  const pendingCount = pending.length;

  // ── token stats per LLM profile ──────────────────────────────────────────
  // tasks whose llm_profile_id is null/undefined used the active default profile
  const defaultProfileId = activeProfile ? Number(activeProfile.id) : null;

  // Data source toggle: old = activity (task.tokens + conversations), new = the llm_usage metering ledger.
  const [tokenVersion, setTokenVersion] = React.useState<"old" | "new">("old");
  // selected profile tab: "all" = all; number = specific profile id
  const [tokenTab, setTokenTab] = React.useState<number | null | "all">("all");
  // day range for the daily bar chart
  const [tokenDays, setTokenDays] = React.useState<7 | 30 | 90 | 180 | 365>(30);

  // profile name → id, mapping llm_usage profile_name to the existing profile tabs.
  const profileIdByName = React.useMemo(() => {
    const m = new Map<string, number>();
    for (const p of llmProfiles) m.set(p.name, Number(p.id));
    return m;
  }, [llmProfiles]);

  type Bucket = { input: number; output: number; cacheRead: number; cacheWrite: number; taskCount: number };

  // Old: bucketed by profile (task.tokens from activity + conversation usage).
  const tokenByProfileOld = React.useMemo<Map<number | null, Bucket>>(() => {
    const m = new Map<number | null, Bucket>();
    const fold = (key: number | null, inp: number, out: number, cr: number, cw: number, addTask: boolean) => {
      const prev = m.get(key) ?? { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, taskCount: 0 };
      m.set(key, {
        input: prev.input + inp,
        output: prev.output + out,
        cacheRead: prev.cacheRead + cr,
        cacheWrite: prev.cacheWrite + cw,
        taskCount: prev.taskCount + (addTask ? 1 : 0),
      });
    };
    for (const t of tasks) {
      fold(
        t.llm_profile_id ?? defaultProfileId,
        t.tokens?.input_tokens ?? 0,
        t.tokens?.output_tokens ?? 0,
        t.tokens?.cache_read_tokens ?? 0,
        t.tokens?.cache_write_tokens ?? 0,
        true,
      );
    }
    for (const c of convTokens) {
      fold(
        c.llm_profile_id ?? defaultProfileId,
        c.input_tokens,
        c.output_tokens,
        c.cache_read_tokens,
        c.cache_write_tokens,
        false,
      );
    }
    return m;
  }, [tasks, convTokens, defaultProfileId]);

  // New: bucketed by profile (from the llm_usage global aggregate, exact per call).
  const tokenByProfileNew = React.useMemo<Map<number | null, Bucket>>(() => {
    const m = new Map<number | null, Bucket>();
    for (const p of usageStats?.by_profile ?? []) {
      // No matching profile (renamed/deleted/empty name) → falls into the default bucket, still counted in "All".
      const key = profileIdByName.get(p.profile_name) ?? defaultProfileId;
      const prev = m.get(key) ?? { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, taskCount: 0 };
      m.set(key, {
        input: prev.input + p.input_tokens,
        output: prev.output + p.output_tokens,
        cacheRead: prev.cacheRead + p.cache_read_tokens,
        cacheWrite: prev.cacheWrite + p.cache_write_tokens,
        taskCount: prev.taskCount + p.tasks,
      });
    }
    return m;
  }, [usageStats, profileIdByName, defaultProfileId]);

  const tokenByProfile = tokenVersion === "new" ? tokenByProfileNew : tokenByProfileOld;

  const displayedTokens = React.useMemo(() => {
    if (tokenTab === "all") {
      let input = 0,
        output = 0,
        cacheRead = 0,
        cacheWrite = 0,
        taskCount = 0;
      for (const v of tokenByProfile.values()) {
        input += v.input;
        output += v.output;
        cacheRead += v.cacheRead;
        cacheWrite += v.cacheWrite;
        taskCount += v.taskCount;
      }
      return { input, output, cacheRead, cacheWrite, taskCount };
    }
    const v = tokenByProfile.get(tokenTab as number | null);
    return v
      ? { input: v.input, output: v.output, cacheRead: v.cacheRead, cacheWrite: v.cacheWrite, taskCount: v.taskCount }
      : { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, taskCount: 0 };
  }, [tokenTab, tokenByProfile]);

  // Old daily: buckets each task/conversation's total by its creation date (approximate, not real daily spend).
  const dailyTokenDataOld = React.useMemo(() => {
    const now = new Date();
    now.setDate(now.getDate() - tokenDays);
    const cutoff = now.toISOString().slice(0, 10);
    const m = new Map<string, { input: number; output: number; cacheRead: number }>();
    const fold = (date: string, inp: number, out: number, cr: number) => {
      if (date < cutoff) return;
      const prev = m.get(date) ?? { input: 0, output: 0, cacheRead: 0 };
      m.set(date, { input: prev.input + inp, output: prev.output + out, cacheRead: prev.cacheRead + cr });
    };
    for (const t of tasks) {
      if (tokenTab !== "all" && (t.llm_profile_id ?? defaultProfileId) !== tokenTab) continue;
      fold(
        t.created_at.slice(0, 10),
        t.tokens?.input_tokens ?? 0,
        t.tokens?.output_tokens ?? 0,
        t.tokens?.cache_read_tokens ?? 0,
      );
    }
    for (const c of convTokens) {
      if (tokenTab !== "all" && (c.llm_profile_id ?? defaultProfileId) !== tokenTab) continue;
      fold(c.created_at.slice(0, 10), c.input_tokens, c.output_tokens, c.cache_read_tokens);
    }
    return [...m.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([date, v]) => ({ date: date.slice(5), ...v }));
  }, [tasks, convTokens, tokenDays, tokenTab, defaultProfileId]);

  // New daily: real daily spend from llm_usage (ts is the actual call time).
  const dailyTokenDataNew = React.useMemo(() => {
    const now = new Date();
    now.setDate(now.getDate() - tokenDays);
    const cutoff = now.toISOString().slice(0, 10);
    const m = new Map<string, { input: number; output: number; cacheRead: number }>();
    for (const d of usageStats?.daily ?? []) {
      if (d.date < cutoff) continue;
      if (tokenTab !== "all" && (profileIdByName.get(d.profile_name) ?? defaultProfileId) !== tokenTab) continue;
      const prev = m.get(d.date) ?? { input: 0, output: 0, cacheRead: 0 };
      m.set(d.date, {
        input: prev.input + d.input_tokens,
        output: prev.output + d.output_tokens,
        cacheRead: prev.cacheRead + d.cache_read_tokens,
      });
    }
    return [...m.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([date, v]) => ({ date: date.slice(5), ...v }));
  }, [usageStats, tokenDays, tokenTab, profileIdByName, defaultProfileId]);

  const dailyTokenData = tokenVersion === "new" ? dailyTokenDataNew : dailyTokenDataOld;

  // activity kind label
  function kindLabel(a: Activity): string {
    if (a.kind === "tool_use") return a.tool ?? "tool_use";
    if (a.kind === "tool_result") return "tool_result";
    return a.kind;
  }

  function workerColor(w: string): string {
    if (w === "planner") return "text-ochre-strong";
    if (w === "mainagent") return "text-steel-strong";
    return "text-primary";
  }

  function workerBg(w: string): string {
    if (w === "planner") return "bg-ochre/12 text-ochre-strong border-ochre/20";
    if (w === "mainagent") return "bg-steel/10 text-steel-strong border-steel/20";
    return "bg-primary/10 text-primary border-primary/20";
  }

  // ── render ────────────────────────────────────────────────────────────────

  return (
    <div className="mx-auto flex w-full min-w-0 max-w-[1600px] flex-1 flex-col gap-6 px-1 pb-6 sm:px-0">
      <PageHeader title="Overview" description="System-wide status and live workspace activity." />

      {/* ── Row 1: 5 stat cards ── */}
      <div className="grid min-w-0 grid-cols-2 gap-4 sm:grid-cols-3 lg:grid-cols-5">
        {/* Active tasks */}
        <Card className="min-w-0 gap-1">
          <CardHeader className="pb-0">
            <div className="flex items-center gap-1.5 text-xs font-medium text-muted-foreground">
              <TargetIcon className="size-3.5" /> Active tasks
            </div>
            <div className="flex items-baseline gap-1.5">
              <span className="text-[28px] font-semibold tabular-nums tracking-[-0.03em]">{tasksByStatus.running ?? 0}</span>
              <span className="text-xs text-muted-foreground">/ {tasks.length}</span>
            </div>
          </CardHeader>
          <CardContent className="flex flex-wrap gap-x-3 gap-y-0.5 text-xs">
            {(tasksByStatus.running ?? 0) > 0 && (
              <span className="text-sage-strong">Exploring {tasksByStatus.running}</span>
            )}
            {(tasksByStatus.paused ?? 0) > 0 && (
              <span className="text-ochre-strong">Paused {tasksByStatus.paused}</span>
            )}
            {(tasksByStatus.done ?? 0) > 0 && <span className="text-sage-strong">Completed {tasksByStatus.done}</span>}
            {tasks.length === 0 && <span className="text-muted-foreground">No tasks</span>}
          </CardContent>
        </Card>

        {/* Confirmed findings */}
        <Card className="min-w-0 gap-1">
          <CardHeader className="pb-0">
            <div className="flex items-center gap-1.5 text-xs font-medium text-muted-foreground">
              <BugIcon className="size-3.5" /> Confirmed findings
            </div>
            <div className="text-[28px] font-semibold tabular-nums tracking-[-0.03em]">{findings.length}</div>
          </CardHeader>
          <CardContent className="flex flex-wrap gap-x-3 gap-y-0.5 text-xs">
            <span className="text-destructive">Critical {findingsBySev.critical}</span>
            <span className="text-primary">High {findingsBySev.high}</span>
            <span className="text-ochre-strong">Medium {findingsBySev.medium}</span>
            <span className="text-steel-strong">Low {findingsBySev.low}</span>
          </CardContent>
        </Card>

        {/* Asset nodes */}
        <Card className="min-w-0 gap-1">
          <CardHeader className="pb-0">
            <div className="flex items-center gap-1.5 text-xs font-medium text-muted-foreground">
              <NetworkIcon className="size-3.5" /> Asset nodes
            </div>
            <div className="text-[28px] font-semibold tabular-nums tracking-[-0.03em]">{totalAssets}</div>
          </CardHeader>
          <CardContent className="text-xs text-muted-foreground">Shared across tasks</CardContent>
        </Card>

        {/* Traffic exchanges */}
        <Card className="min-w-0 gap-1">
          <CardHeader className="pb-0">
            <div className="flex items-center gap-1.5 text-xs font-medium text-muted-foreground">
              <ActivityIcon className="size-3.5" /> Traffic exchanges
            </div>
            <div className="text-[28px] font-semibold tabular-nums tracking-[-0.03em]">{traffic.length}</div>
          </CardHeader>
          <CardContent className="flex items-center gap-1.5 text-xs text-muted-foreground">
            {settings?.traffic_capture ? (
              <>
                <LiveDot />
                <span>Recording</span>
              </>
            ) : (
              <span>Capture is off</span>
            )}
          </CardContent>
        </Card>

        {/* LLM usage */}
        <Card className="min-w-0 gap-1">
          <CardHeader className="pb-0">
            <div className="flex items-center gap-1.5 text-xs font-medium text-muted-foreground">
              <ZapIcon className="size-3.5" /> Token usage
            </div>
            <div className="text-[28px] font-semibold tabular-nums tracking-[-0.03em]">
              {fmtTokens(displayedTokens.input + displayedTokens.output) || "0"}
            </div>
          </CardHeader>
          <CardContent className="text-xs text-muted-foreground">
            In {fmtTokens(displayedTokens.input)} (incl. cache {fmtTokens(displayedTokens.cacheRead)}) · Out{" "}
            {fmtTokens(displayedTokens.output)}
          </CardContent>
        </Card>
      </div>

      {/* ── Row 2: LLM token usage ── */}
      <Card className="min-w-0 px-5 [--card-spacing:--spacing(5)] md:px-6">
        {/* Header */}
        <div className="mb-4 flex flex-col gap-3 xl:flex-row xl:items-center xl:justify-between">
          <div className="flex flex-wrap items-center gap-2 text-sm font-medium">
            <ZapIcon className="size-3.5 text-muted-foreground" />
            LLM token usage
            {/* Data source toggle: old = activity stats (includes historical tasks), new = the llm_usage metering ledger (more accurate, only covers data since it was enabled) */}
            <div className="ml-1 flex gap-0.5 rounded-md bg-muted/60 p-0.5">
              {(
                [
                  { v: "old", label: "Legacy" },
                  { v: "new", label: "Metered" },
                ] as const
              ).map(({ v, label }) => (
                <button
                  type="button"
                  key={v}
                  onClick={() => setTokenVersion(v)}
                  title={
                    v === "new"
                      ? "New: from the llm_usage metering ledger, exact per call and including aborted runs; only covers data since it was enabled"
                      : "Old: from activity stats (includes historical tasks); aborted runs are not counted and it cannot break down by model"
                  }
                  className={cn(
                    "min-h-11 rounded-[9px] border px-3 py-1 text-xs font-medium transition-colors md:min-h-0",
                    tokenVersion === v
                      ? "border-primary/20 bg-accent text-accent-foreground"
                      : "border-transparent text-muted-foreground hover:text-foreground",
                  )}
                >
                  {label}
                </button>
              ))}
            </div>
            <span className="text-[11px] font-normal text-muted-foreground">
              {tokenVersion === "new" ? "llm_usage" : "activity"}
            </span>
          </div>
          {/* Profile tabs */}
          <div className="flex flex-wrap items-center gap-1">
            <button
              type="button"
              onClick={() => setTokenTab("all")}
              className={cn(
                "min-h-11 rounded-[9px] border px-3 py-1 text-xs font-medium transition-colors md:min-h-0",
                tokenTab === "all"
                  ? "border-primary/20 bg-accent text-accent-foreground"
                  : "border-transparent bg-muted/60 text-muted-foreground hover:text-foreground",
              )}
            >
              All
            </button>
            {llmProfiles.map((p) => {
              const key = Number(p.id);
              const hasData = tokenByProfile.has(key) || (p.is_default && tokenByProfile.has(defaultProfileId));
              const resolvedKey = tokenByProfile.has(key) ? key : p.is_default ? defaultProfileId : key;
              return (
                <button
                  type="button"
                  key={p.id}
                  onClick={() => setTokenTab(resolvedKey)}
                  className={cn(
                    "flex min-h-11 items-center gap-1 rounded-[9px] border px-3 py-1 text-xs font-medium transition-colors md:min-h-0",
                    tokenTab === resolvedKey
                      ? "border-primary/20 bg-accent text-accent-foreground"
                      : "border-transparent bg-muted/60 text-muted-foreground hover:text-foreground",
                    !hasData && "opacity-40",
                  )}
                >
                  {p.name}
                  {p.is_default && (
                    <span className="rounded bg-sage/12 px-1 py-0 text-[11px] text-sage-strong">Default</span>
                  )}
                </button>
              );
            })}
          </div>
        </div>

        {/* Body: metrics left + bar chart right */}
        <div className="grid min-w-0 grid-cols-1 gap-6 lg:grid-cols-[220px_1fr]">
          {/* Left: key metrics */}
          <div className="flex min-w-0 flex-col gap-4">
            {/* Total */}
            <div>
              <div className="text-xs text-muted-foreground">Total (input+output)</div>
              <div className="mt-1 text-3xl font-medium tabular-nums tracking-tight">
                {fmtTokens(displayedTokens.input + displayedTokens.output) || "0"}
              </div>
              <div className="mt-0.5 text-xs text-muted-foreground">{displayedTokens.taskCount} tasks</div>
            </div>

            {/* Per-type bars */}
            <div className="space-y-3">
              {(() => {
                // input already includes cache; split into three non-overlapping segments: uncached input + cache hits + output = total.
                const total = displayedTokens.input + displayedTokens.output;
                return [
                  {
                    label: "Input (uncached)",
                    value: displayedTokens.input - displayedTokens.cacheRead,
                    barColor: dailyTrendConfig.input.color!,
                    text: "text-primary",
                  },
                  {
                    label: "Cache hits",
                    value: displayedTokens.cacheRead,
                    barColor: dailyTrendConfig.cacheRead.color!,
                    text: "text-ochre-strong",
                  },
                  {
                    label: "Output",
                    value: displayedTokens.output,
                    barColor: dailyTrendConfig.output.color!,
                    text: "text-steel-strong",
                  },
                ].map(({ label, value, barColor, text }) => {
                  const pct = total > 0 ? (value / total) * 100 : 0;
                  return (
                    <div key={label}>
                      <div className="mb-1 flex items-center justify-between text-xs">
                        <span className="text-muted-foreground">{label}</span>
                        <span className={cn("font-mono font-medium tabular-nums", text)}>{fmtTokens(value)}</span>
                      </div>
                      <div className="h-1.5 overflow-hidden rounded-full bg-muted">
                        <div
                          className="h-full rounded-full transition-all duration-500"
                          style={{ width: `${pct}%`, background: barColor }}
                        />
                      </div>
                    </div>
                  );
                });
              })()}
            </div>

            {/* Cache hit rate */}
            {(() => {
              // input already includes cache → hit rate = cache hits / total input.
              const denominator = displayedTokens.input;
              const hitPct = denominator > 0 ? Math.round((displayedTokens.cacheRead / denominator) * 100) : 0;
              return (
                <div className="flex items-center justify-between rounded-lg border border-border/70 bg-muted/30 px-3 py-2 text-xs">
                  <span className="text-muted-foreground">Cache hit rate</span>
                  <span
                    className={cn("font-medium tabular-nums", hitPct > 50 ? "text-sage-strong" : "text-ochre-strong")}
                  >
                    {hitPct}%
                  </span>
                </div>
              );
            })()}
          </div>

          {/* Right: daily bar chart */}
          <div className="flex min-h-0 min-w-0 flex-col">
            <div className="mb-2 flex min-w-0 flex-wrap items-center justify-between gap-2">
              <div className="flex gap-3 text-xs text-muted-foreground">
                {(["input", "output", "cacheRead"] as const).map((k) => (
                  <span key={k} className="flex items-center gap-1">
                    <span
                      className="inline-block size-2 rounded-sm"
                      style={{ background: dailyTrendConfig[k].color }}
                    />
                    {dailyTrendConfig[k].label}
                  </span>
                ))}
              </div>
              <div className="flex gap-0.5 rounded-md bg-muted/60 p-0.5">
                {(
                  [
                    { days: 7, label: "7d" },
                    { days: 30, label: "30d" },
                    { days: 90, label: "3mo" },
                    { days: 180, label: "6mo" },
                    { days: 365, label: "1y" },
                  ] as const
                ).map(({ days, label }) => (
                  <button
                    type="button"
                    key={days}
                    onClick={() => setTokenDays(days)}
                    className={cn(
                      "min-h-11 rounded-[9px] border px-3 py-1 text-xs font-medium transition-colors md:min-h-0",
                      tokenDays === days
                        ? "border-primary/20 bg-accent text-accent-foreground"
                        : "border-transparent text-muted-foreground hover:text-foreground",
                    )}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>

            {dailyTokenData.length === 0 ? (
              <div
                className="flex flex-1 flex-col items-center justify-center gap-2 rounded-[12px] border border-dashed border-border/70 bg-muted/20 px-6 text-center text-muted-foreground"
                style={{ minHeight: 200 }}
              >
                <ZapIcon className="size-5" />
                <p className="font-medium text-foreground">No daily usage in this {tokenDays}-day range</p>
                <p className="max-w-64 text-xs leading-5">Summary totals include activity outside the chart's date range.</p>
              </div>
            ) : (
              <ChartContainer config={dailyTrendConfig} className="h-[200px] w-full min-w-0">
                <BarChart data={dailyTokenData} margin={{ top: 4, right: 4, bottom: 0, left: 0 }} maxBarSize={40}>
                  <CartesianGrid vertical={false} />
                  <XAxis
                    dataKey="date"
                    tickLine={false}
                    axisLine={false}
                    tick={{ fontSize: 10 }}
                    tickMargin={6}
                    interval="preserveStartEnd"
                  />
                  <YAxis
                    tickFormatter={(v) => fmtTokens(Number(v))}
                    tickLine={false}
                    axisLine={false}
                    tick={{ fontSize: 10 }}
                    width={44}
                  />
                  <ChartTooltip
                    cursor={false}
                    content={
                      <ChartTooltipContent
                        indicator="line"
                        formatter={(value, name) => (
                          <div className="flex w-full items-center justify-between gap-4">
                            <span>
                              {(dailyTrendConfig as Record<string, { label: string }>)[String(name)]?.label ??
                                String(name)}
                            </span>
                            <span className="font-mono font-medium tabular-nums">{fmtTokens(Number(value))}</span>
                          </div>
                        )}
                      />
                    }
                  />
                  <Bar dataKey="input" stackId="1" fill="var(--color-input)" radius={[0, 0, 0, 0]} />
                  <Bar dataKey="output" stackId="1" fill="var(--color-output)" radius={[0, 0, 0, 0]} />
                  <Bar dataKey="cacheRead" stackId="1" fill="var(--color-cacheRead)" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ChartContainer>
            )}
          </div>
        </div>
      </Card>

      {/* ── Row 3: Activity feed | Findings ── */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {/* Activity feed */}
        <Card className="min-w-0 px-5 [--card-spacing:--spacing(5)] md:px-6">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-1.5 text-[13px] font-medium">
              <ActivityIcon className="size-3.5 text-muted-foreground" />
              Activity feed
            </div>
            <div className="flex items-center gap-2">
              <span className="text-xs text-muted-foreground">
                {activity.filter((a) => a.kind !== "usage").length} events
              </span>
              <Link
                href="/function/tasks"
                className="flex items-center gap-0.5 text-xs text-muted-foreground hover:text-foreground"
              >
                View tasks <ArrowUpRightIcon className="size-3" />
              </Link>
            </div>
          </div>

          <div className="mb-2.5 flex flex-wrap gap-1.5">
            {(["tool_use", "tool_result", "text", "thinking", "result"] as const).map((kind) => {
              const count = activity.filter((a) => a.kind === kind).length;
              if (count === 0) return null;
              return (
                <span
                  key={kind}
                  className="rounded border border-border/70 bg-muted/40 px-1.5 py-0.5 text-[11px] text-muted-foreground"
                >
                  {kind} <strong className="font-medium text-foreground/70">{count}</strong>
                </span>
              );
            })}
          </div>

          <div className="divide-y divide-border/70">
            {recentActivity.length === 0 ? (
              <div className="flex flex-col items-center gap-1.5 py-6 text-center text-xs text-muted-foreground">
                <ActivityIcon className="size-4 opacity-60" />
                No activity yet. Task events will appear here while a task runs.
              </div>
            ) : (
              recentActivity.map((a) => (
                <div key={a.seq} className="flex flex-col gap-2 py-3 sm:flex-row sm:gap-2.5">
                  <span
                    className={cn(
                      "shrink-0 self-start rounded border px-1.5 py-0.5 font-mono text-[11px]",
                      workerBg(a.worker),
                    )}
                  >
                    {a.worker}
                  </span>
                  <div className="min-w-0 flex-1">
                    <div className="text-xs font-medium">{kindLabel(a)}</div>
                    <div className="mt-0.5 line-clamp-2 break-words text-xs leading-5 text-muted-foreground">{a.summary}</div>
                  </div>
                  <div className="shrink-0 sm:text-right">
                    <Badge
                      variant="outline"
                      className="border-border/70 bg-muted/40 px-1.5 py-0 text-[11px] text-muted-foreground"
                    >
                      {a.kind}
                    </Badge>
                    <div className="mt-0.5 text-xs tabular-nums text-muted-foreground">{fmtRel(a.ts)}</div>
                  </div>
                </div>
              ))
            )}
          </div>
        </Card>

        {/* Findings */}
        <Card className="min-w-0 px-5 [--card-spacing:--spacing(5)] md:px-6">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-1.5 text-[13px] font-medium">
              <BugIcon className="size-3.5 text-muted-foreground" />
              Findings
            </div>
            <Link
              href="/function/findings"
              className="flex items-center gap-0.5 text-xs text-muted-foreground hover:text-foreground"
            >
              All <ArrowUpRightIcon className="size-3" />
            </Link>
          </div>

          <div className="divide-y divide-border/70">
            {recentFindings.length === 0 ? (
              <div className="flex flex-col items-center gap-1.5 py-6 text-center text-xs text-muted-foreground">
                <BugIcon className="size-4 opacity-60" />
                No confirmed findings yet. Results from tasks will appear here.
              </div>
            ) : (
              recentFindings.map((f) => (
                <div key={f.id} className="flex flex-col gap-2 py-3 sm:flex-row sm:items-start sm:gap-3">
                  <StatusBadge
                    domain="severity"
                    value={f.severity}
                    className="mt-0.5 w-16 shrink-0 justify-center px-1.5 py-0 text-[11px]"
                  />
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-x-1.5 gap-y-0.5">
                      <span className="text-xs font-medium">{f.vulnclass}</span>
                      {f.task_description && (
                        <span className="line-clamp-1 max-w-64 text-xs text-muted-foreground">
                          {f.task_description}
                        </span>
                      )}
                    </div>
                    <div className="mt-1 line-clamp-2 break-words text-xs leading-relaxed text-muted-foreground">
                      {f.summary}
                    </div>
                  </div>
                  <span className="shrink-0 text-xs tabular-nums text-muted-foreground">{fmtRel(f.ts)}</span>
                </div>
              ))
            )}
          </div>
        </Card>
      </div>

      {/* ── Row 4: Task table ── */}
      <Card className="[--card-spacing:0]">
        <div className="flex items-center justify-between border-b px-4 py-3">
          <div className="flex items-center gap-1.5 text-[13px] font-medium">
            <ClockIcon className="size-3.5 text-muted-foreground" />
            Tasks
          </div>
          <div className="flex items-center gap-2">
            <span className="text-xs text-muted-foreground">{tasks.length} tasks</span>
            <Link
              href="/function/tasks"
              className="flex items-center gap-0.5 text-xs text-muted-foreground hover:text-foreground"
            >
              All <ArrowUpRightIcon className="size-3" />
            </Link>
          </div>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full min-w-[42rem] border-collapse text-xs">
            <thead>
              <tr className="border-b">
                {["Task", "Status", "Engine", "Goal progress", "In flight", "Last activity"].map((h) => (
                  <th key={h} className="label-caps px-4 py-2 text-left first:pl-4">
                    {h}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {sortedTasks.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-6 text-center text-xs text-muted-foreground">
                    No tasks
                  </td>
                </tr>
              ) : (
                sortedTasks.map((t) => {
                  const goalsPct = t.goals_total ? Math.round(((t.goals_met ?? 0) / t.goals_total) * 100) : null;
                  return (
                    <tr key={t.id} className="border-b last:border-0 transition-colors hover:bg-muted/30">
                      <td className="max-w-xs px-4 py-3">
                        <Link href={`/function/tasks/detail?id=${t.id}`} className="group flex flex-col">
                          <span className="truncate font-medium group-hover:underline">{t.description}</span>
                          <span className="mt-0.5 truncate font-mono text-[11px] text-muted-foreground">{t.id}</span>
                        </Link>
                      </td>
                      <td className="px-4 py-3">
                        <StatusBadge domain="task" value={t.status} dot className="px-1.5 py-0 text-[11px]" />
                      </td>
                      <td className="px-4 py-3">
                        <StatusBadge
                          domain="engine"
                          value={t.engine_mode ?? "idle"}
                          className="px-1.5 py-0 text-[11px]"
                        />
                      </td>
                      <td className="px-4 py-3">
                        {goalsPct !== null ? (
                          <div className="flex items-center gap-2">
                            <Progress value={goalsPct} className="h-1 w-14" />
                            <span className="tabular-nums text-muted-foreground">
                              {t.goals_met ?? 0}/{t.goals_total}
                            </span>
                          </div>
                        ) : (
                          <span className="text-muted-foreground">No goals</span>
                        )}
                      </td>
                      <td className="px-4 py-3 tabular-nums">
                        {(t.in_flight ?? 0) > 0 ? (
                          <span className="font-medium">{t.in_flight}</span>
                        ) : (
                          <span className="text-muted-foreground">0</span>
                        )}
                      </td>
                      <td className="px-4 py-3 tabular-nums text-muted-foreground">
                        {fmtRel(t.last_activity_unix ?? t.created_unix)}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </Card>

      {/* ── Row 5: Asset distribution | Traffic status codes | Interception & pending approvals ── */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        {/* Asset distribution */}
        <Card className="min-w-0 px-5 [--card-spacing:--spacing(5)] md:px-6">
          <SectionTitle icon={NetworkIcon} sub="By type">
            Asset distribution
          </SectionTitle>

          {assetByType.length === 0 ? (
            <div className="flex flex-col items-center gap-1.5 py-6 text-center text-xs text-muted-foreground">
              <NetworkIcon className="size-4 opacity-60" />
              No assets recorded yet. Discovered assets will appear after a task runs.
            </div>
          ) : (
            <div className="flex flex-col gap-2">
              {assetByType.map(([type, count]) => (
                <div key={type} className="flex items-center gap-2 text-xs">
                  <span className="w-16 shrink-0 truncate text-right text-xs text-muted-foreground">
                    {ASSET_TYPE_LABELS[type] ?? type}
                  </span>
                  <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-muted">
                    <div
                      className={cn("h-full rounded-full", ASSET_COLORS[type] ?? "bg-steel")}
                      style={{ width: `${(count / assetMax) * 100}%` }}
                    />
                  </div>
                  <span className="shrink-0 whitespace-nowrap text-right font-medium tabular-nums">{count}</span>
                </div>
              ))}
            </div>
          )}

          <div className="mt-3 border-t border-border/70 pt-3 text-xs text-muted-foreground">
            {totalAssets} nodes in total
          </div>
        </Card>

        {/* Traffic status codes */}
        <Card className="min-w-0 px-5 [--card-spacing:--spacing(5)] md:px-6">
          <SectionTitle icon={ActivityIcon} sub={`${traffic.length} requests`}>
            Traffic status codes
          </SectionTitle>

          {/* bar chart */}
          {trafficByCodes.length === 0 ? (
            <div className="flex flex-col items-center gap-1.5 py-6 text-center text-xs text-muted-foreground">
              <ActivityIcon className="size-4 opacity-60" />
              No captured requests yet. Enable traffic capture to record exchanges.
            </div>
          ) : (
            <>
              <div className="mb-3 flex items-end gap-2" style={{ height: 52 }}>
                {trafficByCodes.map(({ code, n }) => (
                  <div key={code} className="flex flex-1 flex-col items-center gap-1">
                    <span className="text-[11px] tabular-nums text-muted-foreground">{n}</span>
                    <div
                      className={cn("w-full min-h-1 rounded-sm", statusBg(code), "opacity-80")}
                      style={{ height: Math.max(4, (n / trafficMax) * 36) }}
                    />
                    <span className={cn("font-mono text-[11px]", statusColor(code))}>{code}</span>
                  </div>
                ))}
              </div>

              <div className="border-t border-border/70 pt-2.5">
                <div className="mb-1.5 text-xs text-muted-foreground">Recent requests</div>
                <div className="flex flex-col gap-1.5">
                  {recentTraffic.map((e) => (
                    <div key={e.id} className="flex items-center gap-1.5 text-xs">
                      <span
                        className={cn(
                          "shrink-0 rounded border px-1 py-0 font-mono text-[11px]",
                          e.method === "GET"
                            ? "border-sage/25 bg-sage/12 text-sage-strong"
                            : "border-steel/25 bg-steel/10 text-steel-strong",
                        )}
                      >
                        {e.method}
                      </span>
                      <span className="min-w-0 flex-1 truncate text-muted-foreground">
                        {e.host}
                        {e.url.replace(/^https?:\/\/[^/]+/, "").substring(0, 30)}
                      </span>
                      <span className={cn("shrink-0 font-mono text-[11px]", statusColor(e.status))}>{e.status}</span>
                    </div>
                  ))}
                </div>
              </div>
            </>
          )}
        </Card>

        {/* System status & pending approvals */}
        <Card className="min-w-0 px-5 [--card-spacing:--spacing(5)] md:px-6">
          <SectionTitle icon={ShieldCheckIcon}>System status</SectionTitle>

          <div className="flex flex-col gap-2">
            <div className="flex items-center justify-between rounded-lg border border-border/70 bg-muted/30 px-3 py-2">
              <div className="text-xs text-muted-foreground">LLM config</div>
              <Badge
                variant="outline"
                className={cn(
                  "text-[11px]",
                  stats?.llm_configured
                    ? "border-sage/25 bg-sage/12 text-sage-strong"
                    : "border-destructive/25 bg-destructive/10 text-destructive",
                )}
              >
                {stats?.llm_configured ? "Configured" : "Not configured"}
              </Badge>
            </div>

            <div className="flex items-center justify-between rounded-lg border border-border/70 bg-muted/30 px-3 py-2">
              <div className="text-xs text-muted-foreground">Traffic capture</div>
              <Badge
                variant="outline"
                className={cn(
                  "text-[11px]",
                  settings?.traffic_capture
                    ? "border-steel/25 bg-steel/10 text-steel-strong"
                    : "border-border/70 text-muted-foreground",
                )}
              >
                {settings?.traffic_capture ? "On" : "Off"}
              </Badge>
            </div>

            {activeProfile && (
              <div className="flex items-center justify-between rounded-lg border border-border/70 bg-muted/30 px-3 py-2">
                <div className="text-xs text-muted-foreground">Active model</div>
                <span className="font-mono text-xs">{activeProfile.model}</span>
              </div>
            )}
          </div>

          {/* pending approvals */}
          {pendingCount > 0 && (
            <div className="mt-3">
              <div className="mb-1.5 text-xs font-medium text-ochre-strong">Pending approvals ({pendingCount})</div>
              <div className="flex flex-col gap-1.5">
                {pending.slice(0, 3).map((p) => (
                  <Link
                    key={p.id}
                    href="/system/intercept/approvals"
                    className="flex items-center justify-between rounded-lg border border-ochre/20 bg-ochre/10 px-2.5 py-2 transition-colors hover:bg-ochre/12"
                  >
                    <div className="min-w-0">
                      <div className="text-xs font-medium">{p.tool_name}</div>
                      <div className="text-[11px] text-muted-foreground">{p.agent_name}</div>
                    </div>
                    <ArrowUpRightIcon className="size-3 shrink-0 text-ochre-strong" />
                  </Link>
                ))}
                {pendingCount > 3 && (
                  <Link
                    href="/system/intercept/approvals"
                    className="text-center text-xs text-muted-foreground hover:text-foreground"
                  >
                    {pendingCount - 3} more…
                  </Link>
                )}
              </div>
            </div>
          )}

          {pendingCount === 0 && (
            <div className="mt-3 flex flex-col items-center gap-1.5 rounded-lg border border-dashed border-border/70 px-3 py-4 text-center text-xs text-muted-foreground">
              <ShieldCheckIcon className="size-4 opacity-60" />
              No pending interception approvals
            </div>
          )}
        </Card>
      </div>
    </div>
  );
}
