"use client";

import * as React from "react";

import Link from "next/link";

import { CopyIcon } from "lucide-react";

import { StatusBadge } from "@/components/status-badge";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Spinner } from "@/components/ui/spinner";
import { api } from "@/lib/api";
import type { FindingDuplicateReview, FindingDuplicateSummary } from "@/lib/types";

type ResolveAction = "consolidate" | "keep";

function findingLabel(finding: FindingDuplicateSummary): string {
  return finding.name.trim() || finding.vulnclass.trim() || "Uncategorized";
}

function relativeTime(iso: string): string {
  const ts = Date.parse(iso);
  if (!Number.isFinite(ts)) return "";
  const seconds = Math.max(0, Math.floor((Date.now() - ts) / 1000));
  if (seconds < 60) return "just now";
  if (seconds < 3600) return `${Math.floor(seconds / 60)} min ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)} h ago`;
  const days = Math.floor(seconds / 86400);
  if (days < 30) return `${days} d ago`;
  if (days < 365) return `${Math.floor(days / 30)} mo ago`;
  return `${Math.floor(days / 365)} y ago`;
}

function FindingRef({ finding, contextTaskId }: { finding: FindingDuplicateSummary; contextTaskId: string }) {
  return (
    <span className="inline-flex max-w-full flex-wrap items-center gap-1.5 align-middle">
      <Link
        href={`/function/findings/detail?id=${finding.id}&context_task=${encodeURIComponent(contextTaskId)}`}
        className="wrap-break-word min-w-0 font-medium text-foreground underline-offset-2 hover:underline"
      >
        {findingLabel(finding)}
      </Link>
      <StatusBadge domain="severity" value={finding.severity} dot />
      <span className="text-muted-foreground text-xs tabular-nums">{relativeTime(finding.created_at)}</span>
    </span>
  );
}

export function DuplicateReviewCard({
  review,
  contextTaskId,
  onResolved,
}: {
  review: FindingDuplicateReview;
  contextTaskId: string;
  onResolved: (id: string) => void;
}) {
  const [pending, setPending] = React.useState<ResolveAction | null>(null);
  const [error, setError] = React.useState("");

  const resolve = async (action: ResolveAction) => {
    if (pending) return;
    setPending(action);
    setError("");
    try {
      await api.resolveFindingDuplicate(review.id, action);
      // The parent removes the card and reloads the tab's findings.
      onResolved(review.id);
    } catch (e) {
      setError((e as Error).message || "Request failed");
      setPending(null);
    }
  };

  return (
    <Card className="bg-accent/40 py-0" aria-busy={pending !== null}>
      <CardContent className="flex flex-col gap-2.5 px-5 py-4">
        <div className="flex flex-wrap items-center gap-2">
          <span className="bg-primary/10 text-primary flex size-6 shrink-0 items-center justify-center rounded-full">
            <CopyIcon className="size-3.5" />
          </span>
          <span className="text-[15px] font-medium">Possible duplicate</span>
          <Badge variant="outline" className="bg-card border-transparent tabular-nums">
            {Math.round(review.score * 100)}% match
          </Badge>
        </div>
        <p className="text-muted-foreground text-sm">
          <FindingRef finding={review.duplicate} contextTaskId={contextTaskId} /> looks like{" "}
          <FindingRef finding={review.primary} contextTaskId={contextTaskId} />.
        </p>
        {review.reason ? <p className="text-muted-foreground break-words text-sm">{review.reason}</p> : null}
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-muted-foreground text-sm">Consolidate into the older finding?</span>
          <div className="flex flex-wrap gap-2">
            <Button size="sm" disabled={pending !== null} onClick={() => void resolve("consolidate")}>
              {pending === "consolidate" ? <Spinner className="size-3.5" /> : null}
              Yes, consolidate
            </Button>
            <Button size="sm" variant="outline" disabled={pending !== null} onClick={() => void resolve("keep")}>
              {pending === "keep" ? <Spinner className="size-3.5" /> : null}
              No, keep both
            </Button>
          </div>
        </div>
        {error ? (
          <p className="break-words text-destructive text-xs" role="alert">
            {error}
          </p>
        ) : null}
      </CardContent>
    </Card>
  );
}
