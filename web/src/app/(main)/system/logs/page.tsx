"use client";

import * as React from "react";

import { PageHeader } from "@/components/page-header";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { auth } from "@/lib/auth";
import { MOCK } from "@/lib/mock/enabled";
import { openSSE } from "@/lib/sse";
import { toneClasses } from "@/lib/status";
import type { LogLine } from "@/lib/types";
import { cn } from "@/lib/utils";

// Mock demo: no backend SSE, so stuff in a few sample log lines.
const MOCK_LOGS: LogLine[] = [
  {
    seq: 1,
    ts: "2026-07-26T03:55:00Z",
    level: "info",
    tag: "engine",
    text: "Red v0.1.0 backend listening on :8787 (workers=3)",
  },
  {
    seq: 2,
    ts: "2026-07-26T03:55:01Z",
    level: "info",
    tag: "config",
    text: "LLM configured from DB: anthropic / claude-opus-4-8",
  },
  {
    seq: 3,
    ts: "2026-07-26T03:56:10Z",
    level: "info",
    tag: "planner",
    text: "task t-acme-web: planning round 3, generated intent i-4",
  },
  {
    seq: 4,
    ts: "2026-07-26T03:57:00Z",
    level: "warn",
    tag: "guard",
    text: "block bash: target out of bounds, out.evil.example is not in scope",
  },
  {
    seq: 5,
    ts: "2026-07-26T03:57:30Z",
    level: "info",
    tag: "work#1",
    text: "report_finding: Default Credentials (high) saved to database",
  },
  {
    seq: 6,
    ts: "2026-07-26T03:58:20Z",
    level: "error",
    tag: "work#3",
    text: "intercept: mysqldump matched a destructive rule, awaiting manual approval",
  },
];

const levelTone: Record<LogLine["level"], string> = {
  info: "text-foreground/80",
  warn: "text-ochre-strong",
  error: "text-accent-foreground",
};
// Level chips use the shared status tones: warn = ochre, error = accent tint, info = quiet neutral.
const levelChip: Record<LogLine["level"], string> = {
  info: toneClasses.neutral,
  warn: toneClasses.amber,
  error: toneClasses.red,
};

function fmtTime(ts: string) {
  const d = new Date(ts);
  if (isNaN(d.getTime())) return "";
  const p = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

export default function LogsPage() {
  const [lines, setLines] = React.useState<LogLine[]>([]);
  const [q, setQ] = React.useState("");
  const [level, setLevel] = React.useState<"all" | LogLine["level"]>("all");
  const [paused, setPaused] = React.useState(false);
  const [loadingHistory, setLoadingHistory] = React.useState(false);
  const [hasMore, setHasMore] = React.useState(false);
  const bottom = React.useRef<HTMLDivElement>(null);
  const stick = React.useRef(true);
  const pausedRef = React.useRef(false);
  pausedRef.current = paused;

  // Minimum db_id seen — used as the cursor for loading older history.
  const minDbId = React.useMemo(() => {
    let min = 0;
    for (const l of lines) {
      if (l.db_id && (min === 0 || l.db_id < min)) min = l.db_id;
    }
    return min;
  }, [lines]);

  // Live tail via SSE. on connect, replays whatever is in the ring (includes
  // DB-restored history from the last 100 rows written before restart).
  React.useEffect(() => {
    if (MOCK) {
      setLines(MOCK_LOGS);
      return;
    }
    const es = openSSE("/api/logs/stream?since=0");
    es.onmessage = (e) => {
      if (pausedRef.current) return;
      try {
        const l = JSON.parse(e.data) as LogLine;
        setLines((prev) => (prev.some((x) => x.seq === l.seq) ? prev : [...prev, l].slice(-3000)));
      } catch {
        /* ignore malformed frame */
      }
    };
    return () => es.close();
  }, []);

  // Mark "has more" once we have any db_id in view.
  React.useEffect(() => {
    if (minDbId > 1) setHasMore(true);
  }, [minDbId]);

  async function loadOlderHistory() {
    if (loadingHistory) return;
    setLoadingHistory(true);
    try {
      const params = minDbId > 0 ? `?before=${minDbId}&limit=200` : `?limit=200`;
      const token = auth.getToken();
      const res = await fetch(`/api/logs/history${params}`, {
        headers: token ? { Authorization: `Bearer ${token}` } : {},
      });
      if (!res.ok) return;
      const data = (await res.json()) as { items: LogLine[]; has_more: boolean };
      if (data.items?.length) {
        // Assign synthetic seq numbers below current minimum to keep dedup working.
        setLines((prev) => {
          const minSeq = prev.reduce((m, l) => Math.min(m, l.seq ?? 0), 0);
          const older = data.items.map((l, i) => ({
            ...l,
            seq: minSeq - data.items.length + i,
          }));
          // Prepend, dedup by db_id, cap at 5000.
          const merged = [...older, ...prev];
          const seen = new Set<number>();
          const deduped = merged.filter((l) => {
            if (!l.db_id) return true;
            if (seen.has(l.db_id)) return false;
            seen.add(l.db_id);
            return true;
          });
          return deduped.slice(-5000);
        });
      }
      setHasMore(data.has_more ?? false);
    } finally {
      setLoadingHistory(false);
    }
  }

  const filtered = React.useMemo(() => {
    const needle = q.trim().toLowerCase();
    return lines.filter(
      (l) =>
        (level === "all" || l.level === level) &&
        (!needle || l.text.toLowerCase().includes(needle) || l.tag.toLowerCase().includes(needle)),
    );
  }, [lines, q, level]);

  // biome-ignore lint/correctness/useExhaustiveDependencies: re-run when new lines render so the view stays pinned to the bottom
  React.useEffect(() => {
    if (stick.current && !paused) bottom.current?.scrollIntoView();
  }, [filtered, paused]);

  const counts = React.useMemo(() => {
    let warn = 0,
      error = 0;
    for (const l of lines) {
      if (l.level === "warn") warn++;
      else if (l.level === "error") error++;
    }
    return { warn, error, total: lines.length };
  }, [lines]);

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <PageHeader title="System logs" subtitle="Live backend log stream (planner / worker / database / traffic …)" />
      <div className="flex flex-1 flex-col gap-3">
        <div className="flex flex-wrap items-center gap-2 rounded-2xl bg-muted/50 p-2">
          <Input
            placeholder="Filter (text / tag)…"
            value={q}
            onChange={(e) => setQ(e.target.value)}
            className="h-[38px] max-w-xs"
            aria-label="Filter logs"
          />
          <ToggleGroup
            type="single"
            value={level}
            onValueChange={(value) => value && setLevel(value as "all" | LogLine["level"])}
            variant="outline"
            spacing={0}
          >
            {(["all", "info", "warn", "error"] as const).map((lv) => (
              <ToggleGroupItem key={lv} value={lv} className="h-[38px] px-3" aria-label={`Show ${lv} logs`}>
                {lv === "all" ? "All" : lv}
              </ToggleGroupItem>
            ))}
          </ToggleGroup>
          <Button
            size="sm"
            variant={paused ? "default" : "outline"}
            className="h-[38px]"
            onClick={() => setPaused((p) => !p)}
          >
            {paused ? "Paused" : "Pause"}
          </Button>
          <Button size="sm" variant="outline" className="h-[38px]" onClick={() => setLines([])}>
            Clear
          </Button>
          <span className="ml-auto flex items-center gap-1.5 text-xs">
            <span className="text-muted-foreground rounded-full bg-background px-2.5 py-1 tabular-nums">
              {counts.total} lines
            </span>
            <span className={cn("rounded-full px-2.5 py-1 tabular-nums", toneClasses.amber)}>
              {counts.warn} {counts.warn === 1 ? "warning" : "warnings"}
            </span>
            <span className={cn("rounded-full px-2.5 py-1 tabular-nums", toneClasses.red)}>
              {counts.error} {counts.error === 1 ? "error" : "errors"}
            </span>
          </span>
        </div>

        <div
          onScroll={(e) => {
            const el = e.currentTarget;
            stick.current = el.scrollHeight - el.scrollTop - el.clientHeight < 40;
          }}
          className="bg-card h-[calc(100vh-16rem)] overflow-auto rounded-[20px] p-3 font-mono text-xs leading-relaxed"
        >
          {hasMore && (
            <div className="flex justify-center py-2">
              <Button
                size="sm"
                variant="outline"
                className="h-7 text-xs"
                disabled={loadingHistory}
                onClick={loadOlderHistory}
              >
                {loadingHistory ? "Loading…" : "Load older logs"}
              </Button>
            </div>
          )}
          {filtered.length === 0 ? (
            <p className="py-10 text-center text-muted-foreground">No logs yet.</p>
          ) : (
            filtered.map((l) => {
              const body =
                l.tag && l.text.startsWith("[" + l.tag + "]") ? l.text.slice(l.tag.length + 2).trimStart() : l.text;
              return (
                <div
                  key={l.seq}
                  className="flex flex-col gap-1 rounded-lg px-2 py-1.5 transition-colors hover:bg-muted/40 sm:flex-row sm:items-start sm:gap-2"
                >
                  <div className="flex shrink-0 items-center gap-2">
                    <span className="text-muted-foreground tabular-nums">{fmtTime(l.ts)}</span>
                    <Badge
                      variant="outline"
                      className={cn("h-4 shrink-0 px-1.5 text-[10px] font-medium", levelChip[l.level])}
                    >
                      {l.level}
                    </Badge>
                    {l.tag && (
                      <span className="text-foreground/70 shrink-0 rounded-full bg-muted px-2 text-[11px]">
                        {l.tag}
                      </span>
                    )}
                  </div>
                  <span className={cn("min-w-0 break-words whitespace-pre-wrap", levelTone[l.level])}>{body}</span>
                </div>
              );
            })
          )}
          <div ref={bottom} />
        </div>
      </div>
    </div>
  );
}
