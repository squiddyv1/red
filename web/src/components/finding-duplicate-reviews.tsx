"use client";

import * as React from "react";

import { ArrowRightIcon, CopyCheckIcon } from "lucide-react";
import { toast } from "sonner";

import { StatusBadge } from "@/components/status-badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Spinner } from "@/components/ui/spinner";
import { api } from "@/lib/api";
import type { Finding, FindingDuplicateReview } from "@/lib/types";

interface FindingDuplicateReviewsProps {
  taskId?: string;
  onResolved?: () => void;
}

function findingLabel(finding: Finding): string {
  if (finding.name?.trim()) return finding.name;
  if (finding.vulnclass?.trim()) return finding.vulnclass;
  return "Uncategorized";
}

function findingTaskLabel(finding: Finding): string {
  if (finding.task_description?.trim()) return finding.task_description;
  if (finding.task_id) return `Task #${finding.task_id}`;
  return "";
}

function CompactFinding({ finding, showTask }: { finding: Finding; showTask: boolean }) {
  const taskLabel = showTask ? findingTaskLabel(finding) : "";
  return (
    <div className="min-w-0 flex-1 rounded-md border bg-background p-3">
      <div className="flex min-w-0 flex-wrap items-center gap-2">
        <StatusBadge domain="severity" value={finding.severity} dot />
        <span className="min-w-0 [overflow-wrap:anywhere] text-sm font-medium">{findingLabel(finding)}</span>
      </div>
      {finding.summary.trim() && (
        <p className="mt-1 line-clamp-2 text-xs break-words text-muted-foreground [overflow-wrap:anywhere]">
          {finding.summary}
        </p>
      )}
      {taskLabel && <p className="mt-1 truncate text-xs text-muted-foreground">{taskLabel}</p>}
    </div>
  );
}

export function FindingDuplicateReviews({ taskId, onResolved }: FindingDuplicateReviewsProps) {
  const [reviews, setReviews] = React.useState<FindingDuplicateReview[]>([]);
  const [busy, setBusy] = React.useState<Record<string, "consolidate" | "keep">>({});
  const mounted = React.useRef(true);
  const headingID = React.useId();

  React.useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  React.useEffect(() => {
    let active = true;
    let inFlight = false;
    let timer: ReturnType<typeof setTimeout>;
    const tick = async () => {
      if (inFlight) return;
      inFlight = true;
      try {
        const items = await api.findingDuplicateReviews(taskId);
        if (active) setReviews(items);
      } catch {
        // The findings pages already surface API health; duplicate polling is silent.
      } finally {
        inFlight = false;
        if (active) timer = setTimeout(tick, 4000);
      }
    };
    void tick();
    return () => {
      active = false;
      clearTimeout(timer);
    };
  }, [taskId]);

  const resolve = React.useCallback(
    async (review: FindingDuplicateReview, action: "consolidate" | "keep") => {
      if (busy[review.id]) return;
      setBusy((current) => ({ ...current, [review.id]: action }));
      try {
        const result = await api.resolveFindingDuplicateReview(review.id, action);
        if (mounted.current) {
          setReviews((current) => current.filter((item) => item.id !== review.id));
          toast.success(
            action === "consolidate"
              ? `Consolidated into finding #${result.primary_finding_id ?? "?"}`
              : "Kept both findings",
          );
        }
        onResolved?.();
      } catch (error) {
        if (mounted.current) {
          toast.error((error as Error).message);
          try {
            const items = await api.findingDuplicateReviews(taskId);
            if (mounted.current) setReviews(items);
          } catch {
            // Keep the current list; the polling loop will retry.
          }
        }
      } finally {
        if (mounted.current) {
          setBusy((current) => {
            const next = { ...current };
            delete next[review.id];
            return next;
          });
        }
      }
    },
    [busy, onResolved, taskId],
  );

  if (reviews.length === 0) return null;

  return (
    <div aria-live="polite" className="flex flex-col gap-3">
      {reviews.map((review) => {
        const pending = busy[review.id];
        return (
          <Card key={review.id} className="gap-3 border-ochre/25 bg-ochre/5 py-4">
            <CardContent className="flex flex-col gap-3 px-4">
              <section aria-labelledby={`${headingID}-${review.id}`} className="flex flex-col gap-1">
                <h2
                  id={`${headingID}-${review.id}`}
                  className="flex items-center gap-2 text-sm font-medium text-ochre-strong"
                >
                  <CopyCheckIcon className="size-4 shrink-0" aria-hidden="true" />
                  Possible duplicate
                </h2>
                <p className="text-sm text-muted-foreground">
                  These two findings look similar. Consolidate them into one finding?
                </p>
              </section>

              <div className="flex flex-col gap-2 md:flex-row md:items-stretch">
                <CompactFinding finding={review.primary} showTask={!taskId} />
                <span className="flex shrink-0 items-center justify-center text-muted-foreground" aria-hidden="true">
                  <ArrowRightIcon className="size-4 rotate-90 md:rotate-0" />
                </span>
                <CompactFinding finding={review.duplicate} showTask={!taskId} />
              </div>

              <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
                <p className="min-w-0 [overflow-wrap:anywhere] text-xs text-muted-foreground">
                  <span className="font-medium text-foreground tabular-nums">
                    {Math.round(review.score * 100)}% match
                  </span>
                  {review.reason ? ` · ${review.reason}` : ""}
                </p>
                <div className="flex flex-col gap-2 sm:flex-row sm:shrink-0">
                  <Button
                    size="sm"
                    className="w-full sm:w-auto"
                    disabled={Boolean(pending)}
                    onClick={() => void resolve(review, "consolidate")}
                  >
                    {pending === "consolidate" ? <Spinner /> : <CopyCheckIcon />}
                    Yes, consolidate
                  </Button>
                  <Button
                    size="sm"
                    variant="outline"
                    className="w-full sm:w-auto"
                    disabled={Boolean(pending)}
                    onClick={() => void resolve(review, "keep")}
                  >
                    {pending === "keep" ? <Spinner /> : null}
                    No, keep both
                  </Button>
                </div>
              </div>
            </CardContent>
          </Card>
        );
      })}
    </div>
  );
}
