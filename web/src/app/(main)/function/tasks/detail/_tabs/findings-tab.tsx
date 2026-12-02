"use client";

import * as React from "react";

import Link from "next/link";

import { ArrowDownIcon, ArrowUpIcon, ArrowUpRightIcon, ChevronRightIcon, ShieldCheckIcon } from "lucide-react";
import { toast } from "sonner";

import { StatusBadge } from "@/components/status-badge";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent } from "@/components/ui/card";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger } from "@/components/ui/select";
import { VerificationBadge } from "@/components/verification-badge";
import { api } from "@/lib/api";
import { useStoredSortPreference } from "@/lib/sort-preference";
import { statusMeta } from "@/lib/status";
import type { Finding, FindingDuplicateReview, FindingStatus } from "@/lib/types";
import { cn } from "@/lib/utils";

import { DuplicateReviewCard } from "./duplicate-review-card";

type FindingSortField = "time";

const FINDING_SORT_FIELDS: readonly FindingSortField[] = ["time"];
const FINDING_SORT_PREFERENCE_KEY = "artex_task_findings_sort";

function findingLabel(finding: Finding): string {
  if (finding.name?.trim()) return finding.name;
  if (finding.vulnclass?.trim()) return finding.vulnclass;
  return "Uncategorized";
}

const FINDING_STATUSES: FindingStatus[] = [
  "pending",
  "in_progress",
  "confirmed",
  "resolved",
  "fixed",
  "false_positive",
  "ignored",
  "duplicate",
  "risk_accepted",
];

function fmtTs(ts: string): string {
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return "—";
  const p = (n: number) => String(n).padStart(2, "0");
  return `${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
}

function Row({
  f,
  contextTaskId,
  onStatus,
}: {
  f: Finding;
  contextTaskId: string;
  onStatus: (f: Finding, next: FindingStatus) => void;
}) {
  const [open, setOpen] = React.useState(false);
  const assets = f.assets ?? [];
  return (
    <div className="border-border/60 border-b last:border-b-0">
      <div className="hover:bg-muted/40 flex w-full items-center gap-3 px-4 py-2.5 text-sm transition-colors">
        <button
          type="button"
          onClick={() => setOpen((o) => !o)}
          className="flex min-w-0 flex-1 items-center gap-3 text-left"
        >
          <ChevronRightIcon
            className={cn("size-4 shrink-0 text-muted-foreground transition-transform", open && "rotate-90")}
          />
          <span className="flex shrink-0 sm:w-[76px]">
            <StatusBadge domain="severity" value={f.severity} dot />
          </span>
          <div className="flex min-w-0 flex-1 flex-col gap-0.5">
            <div className="flex min-w-0 items-center gap-2">
              <span className="truncate text-[13px] font-medium">{findingLabel(f)}</span>
              {(f.traffic_count ?? 0) > 0 && (
                <span
                  className="shrink-0 font-mono text-[11px] text-muted-foreground tabular-nums"
                  title="Linked traffic evidence"
                >
                  {f.traffic_count} evidence
                </span>
              )}
              {f.inherited && f.source_task_id && (
                <Badge variant="outline" className="shrink-0">
                  Source #{f.source_task_id} · read-only
                </Badge>
              )}
            </div>
            <span className="truncate text-xs text-muted-foreground">{f.summary}</span>
          </div>
        </button>
        <div className="hidden w-44 shrink-0 flex-wrap justify-end gap-1 lg:flex">
          {assets.slice(0, 2).map((a) => (
            <code
              key={a.id}
              className="bg-muted max-w-[9rem] truncate rounded-full px-2 py-0.5 font-mono text-[11px]"
              title={`${a.type} · ${a.label}`}
            >
              {a.label}
            </code>
          ))}
          {assets.length > 2 && <span className="text-xs text-muted-foreground">+{assets.length - 2}</span>}
        </div>
        <span className="flex shrink-0 flex-col items-start justify-start gap-1 sm:w-28">
          {f.finding_id && !f.inherited ? (
            <Select value={f.status} onValueChange={(v) => onStatus(f, v as FindingStatus)}>
              <SelectTrigger
                size="sm"
                className="h-6 w-fit gap-1 rounded-full bg-transparent px-0 shadow-none hover:bg-transparent focus-visible:ring-2 [&_svg]:size-3"
              >
                <StatusBadge domain="finding" value={f.status} dot />
              </SelectTrigger>
              <SelectContent position="popper" align="end">
                <SelectGroup>
                  {FINDING_STATUSES.map((st) => (
                    <SelectItem key={st} value={st}>
                      {statusMeta("finding", st).label}
                    </SelectItem>
                  ))}
                </SelectGroup>
              </SelectContent>
            </Select>
          ) : (
            <StatusBadge domain="finding" value={f.status} dot />
          )}
          <VerificationBadge finding={f} />
        </span>
        <span className="hidden w-28 shrink-0 text-right font-mono text-[11px] text-muted-foreground tabular-nums md:block">
          {fmtTs(f.ts)}
        </span>
        {f.finding_id ? (
          <Link
            href={
              f.inherited
                ? `/function/findings/detail?id=${f.finding_id}&context_task=${contextTaskId}&from_task=${contextTaskId}`
                : `/function/findings/detail?id=${f.finding_id}&from_task=${contextTaskId}`
            }
            className="text-muted-foreground hover:text-primary hidden w-16 shrink-0 items-center justify-end gap-0.5 text-xs sm:inline-flex"
            title="View vulnerability details"
          >
            <span className="hidden sm:inline">Details</span>
            <ArrowUpRightIcon className="size-3" />
          </Link>
        ) : (
          <span className="hidden w-16 shrink-0 sm:block" />
        )}
      </div>
      {open && (
        <div className="bg-muted/40 px-4 pb-4 pl-11">
          <div className="mb-1.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted-foreground">
            <span className="font-medium">Evidence / PoC</span>
            <span className="tabular-nums">Traffic evidence {f.traffic_count ?? 0}</span>
            {assets.length > 2 && <span>{assets.length} linked assets</span>}
          </div>
          <pre className="bg-card overflow-auto rounded-lg p-3 font-mono text-xs whitespace-pre-wrap">{f.evidence}</pre>
        </div>
      )}
    </div>
  );
}

export function FindingsTab({ taskId }: { taskId: string }) {
  const [findings, setFindings] = React.useState<Finding[]>([]);
  const [duplicateReviews, setDuplicateReviews] = React.useState<FindingDuplicateReview[]>([]);
  const [reloadKey, setReloadKey] = React.useState(0);
  const [sortPreference, setSortPreference] = useStoredSortPreference(
    FINDING_SORT_PREFERENCE_KEY,
    FINDING_SORT_FIELDS,
    "time",
    "desc",
  );

  React.useEffect(() => {
    let active = true;
    void reloadKey; // Re-run the loader immediately after a duplicate review is resolved.
    const load = () => {
      api
        .findings(taskId)
        .then((fs) => {
          if (active) setFindings(fs);
        })
        .catch(() => {
          // Keep the last successful snapshot during transient refresh failures.
        });
      api
        .findingDuplicates(taskId)
        .then((reviews) => {
          if (active) setDuplicateReviews(reviews);
        })
        .catch(() => {
          // Duplicate reviews are best-effort; a failure never blocks the findings list.
        });
    };
    load();
    const t = setInterval(load, 3000);
    return () => {
      active = false;
      clearInterval(t);
    };
  }, [taskId, reloadKey]);

  // After a review is resolved, drop its card immediately and reload findings + pending reviews.
  const onDuplicateResolved = React.useCallback((id: string) => {
    setDuplicateReviews((cur) => cur.filter((review) => review.id !== id));
    setReloadKey((key) => key + 1);
  }, []);

  const onStatus = React.useCallback(async (f: Finding, next: FindingStatus) => {
    if (f.inherited || !f.finding_id || next === f.status) return;
    const prev = f.status;
    setFindings((cur) => cur.map((x) => (x.id === f.id ? { ...x, status: next } : x)));
    try {
      await api.setFindingStatus(f.finding_id, next);
      toast.success(`Marked as "${statusMeta("finding", next).label}"`);
    } catch (e) {
      setFindings((cur) => cur.map((x) => (x.id === f.id ? { ...x, status: prev } : x)));
      toast.error("Update failed: " + (e as Error).message);
    }
  }, []);

  const items = findings
    .filter((f) => f.task_id === taskId || f.inherited)
    .sort((a, b) => {
      const compared = Date.parse(a.ts) - Date.parse(b.ts);
      if (compared !== 0) return sortPreference.direction === "asc" ? compared : -compared;
      return b.id.localeCompare(a.id, undefined, { numeric: true });
    });

  return (
    <div className="flex flex-col gap-4">
      {duplicateReviews.map((review) => (
        <DuplicateReviewCard key={review.id} review={review} contextTaskId={taskId} onResolved={onDuplicateResolved} />
      ))}
      <Card className="overflow-hidden py-0">
        <CardContent className="px-0">
          <div className="border-border/60 flex items-center gap-3 border-b px-4 py-2 text-xs text-muted-foreground">
            <span className="hidden w-4 shrink-0 sm:block" />
            <span className="shrink-0 sm:w-[76px]">Severity</span>
            <span className="min-w-0 flex-1 truncate">Finding</span>
            <span className="hidden w-44 shrink-0 text-right lg:block">Asset</span>
            <span className="shrink-0 sm:w-28">Status</span>
            <button
              type="button"
              className="hidden w-28 shrink-0 items-center justify-end gap-1 outline-none focus-visible:underline md:flex"
              aria-label={`Discovery time currently ${sortPreference.direction === "asc" ? "ascending" : "descending"}, click to toggle sort direction`}
              onClick={() =>
                setSortPreference((current) => ({
                  field: "time",
                  direction: current.direction === "asc" ? "desc" : "asc",
                }))
              }
            >
              <span>Found</span>
              {sortPreference.direction === "asc" ? (
                <ArrowUpIcon className="size-3" />
              ) : (
                <ArrowDownIcon className="size-3" />
              )}
            </button>
            <span className="hidden w-16 shrink-0 sm:block" />
          </div>
          {items.map((f) => (
            <Row key={f.id} f={f} contextTaskId={taskId} onStatus={onStatus} />
          ))}
          {items.length === 0 && (
            <div className="flex flex-col items-center gap-2 px-4 py-10">
              <span className="bg-muted text-muted-foreground flex size-8 items-center justify-center rounded-full">
                <ShieldCheckIcon className="size-4" />
              </span>
              <p className="text-center text-muted-foreground text-sm">
                No confirmed findings yet for this task or its directly linked tasks.
              </p>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
