"use client";

import * as React from "react";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";

import { ArchiveIcon, ArrowLeftIcon, BrainIcon, CheckIcon, CircleAlertIcon, PauseIcon, PlayIcon } from "lucide-react";
import { toast } from "sonner";

import { PageHeader } from "@/components/page-header";
import { StatusBadge } from "@/components/status-badge";
import { TaskLLMProfileChain } from "@/components/task-llm-profile-chain";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import {
  Popover,
  PopoverContent,
  PopoverDescription,
  PopoverHeader,
  PopoverTitle,
  PopoverTrigger,
} from "@/components/ui/popover";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { Spinner } from "@/components/ui/spinner";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { useQueryState } from "@/hooks/use-query-state";
import { api } from "@/lib/api";
import type { LLMProfile, Stats, Task } from "@/lib/types";

import { AssetsTab } from "./_tabs/assets-tab";
import { BroadcastTab } from "./_tabs/broadcast-tab";
import { CoverageGraphTab } from "./_tabs/coverage-graph-tab";
import { CredentialsTab } from "./_tabs/credentials-tab";
import { FindingsTab } from "./_tabs/findings-tab";
import { GraphTab } from "./_tabs/graph-tab";
import { InterceptTab } from "./_tabs/intercept-tab";
import { OverviewTab } from "./_tabs/overview-tab";
import { ReportTab } from "./_tabs/report-tab";
import { RetestsTab } from "./_tabs/retests-tab";
import { SessionsTab } from "./_tabs/sessions-tab";

const TABS = [
  { value: "sessions", label: "Sessions" },
  { value: "overview", label: "Overview" },
  { value: "graph", label: "Exploration graph" },
  { value: "broadcast", label: "Broadcast" },
  { value: "findings", label: "Findings" },
  { value: "retests", label: "Retests" },
  { value: "assets", label: "Test assets" },
  { value: "credentials", label: "Credentials" },
  { value: "coverage", label: "Asset coverage" },
  { value: "intercept", label: "Interception approval" },
  { value: "report", label: "Report" },
];

function taskProfileIDs(task: Task): string[] {
  if (task.llm_profile_ids && task.llm_profile_ids.length > 0) {
    return task.llm_profile_ids.map(String);
  }
  return task.llm_profile_id ? [String(task.llm_profile_id)] : [];
}

function TaskLLMControl({ task, profiles, onUpdated }: { task: Task; profiles: LLMProfile[]; onUpdated: () => void }) {
  const [open, setOpen] = React.useState(false);
  const [profileIDs, setProfileIDs] = React.useState<string[]>(() => taskProfileIDs(task));
  const [llmRotate, setLLMRotate] = React.useState(task.llm_rotate ?? false);
  const [activeProfileID, setActiveProfileID] = React.useState(
    task.active_llm_profile_id ? String(task.active_llm_profile_id) : (taskProfileIDs(task)[0] ?? ""),
  );
  const [saving, setSaving] = React.useState(false);
  const popoverContentRef = React.useRef<HTMLDivElement>(null);

  const chain = taskProfileIDs(task);
  const exhausted = task.llm_failover_state === "chain_exhausted";
  // The chain can be edited in any state, terminal included: after the task ends the main agent conversation still uses this chain,
  // and a broken model on it must be replaceable, or a completed task could no longer be interacted with.
  const terminal = ["done", "failed", "timeout"].includes(task.status);
  // A null active profile on an exhausted, non-empty chain is a persisted end
  // cursor. Keep the status display honest; choosing the first profile is only
  // the editor's reset draft and does not mean it is currently active.
  let activeID = chain[0] ?? "";
  if (exhausted) activeID = "";
  if (task.active_llm_profile_id) activeID = String(task.active_llm_profile_id);
  const activeProfile = profiles.find((profile) => profile.id === activeID);
  const currentLabel = exhausted
    ? "Configuration chain exhausted"
    : task.llm_rotate
      ? `Worker rotation (${chain.length})`
      : (activeProfile?.name ?? (activeID ? `Config #${activeID}` : "Follow default config"));
  const activeIndex = chain.indexOf(activeID);
  const backupCount = activeIndex >= 0 ? Math.max(0, chain.length - activeIndex - 1) : 0;
  const currentTitle = [currentLabel, activeProfile?.model, backupCount > 0 ? `${backupCount} backups` : ""]
    .filter(Boolean)
    .join(" · ");
  let editorDescription =
    "Rotation changes apply to new worker intents. Profile changes apply to subsequent LLM calls; in-flight calls keep their provider. Saving resets exhausted profiles.";
  if (terminal) editorDescription = "The task has ended; changes only affect subsequent main agent conversations.";
  let saveLabel = "Save";
  if (exhausted) saveLabel = "Save and reset";
  if (saving) saveLabel = "Saving";

  const syncDraft = React.useCallback(() => {
    const next = taskProfileIDs(task);
    setLLMRotate(task.llm_rotate ?? false);
    setProfileIDs(next);
    setActiveProfileID(task.active_llm_profile_id ? String(task.active_llm_profile_id) : (next[0] ?? ""));
  }, [task]);

  const handleOpenChange = (next: boolean) => {
    setOpen(next);
    if (next) syncDraft();
  };

  const handleProfileIDsChange = (next: string[]) => {
    setProfileIDs(next);
    setActiveProfileID((current) => (next.includes(current) ? current : (next[0] ?? "")));
  };

  const save = async () => {
    setSaving(true);
    try {
      const result = await api.updateTaskLLMProfiles(
        task.id,
        profileIDs.map(Number),
        activeProfileID ? Number(activeProfileID) : undefined,
        llmRotate,
      );
      if (result.switch_event) {
        toast.info(result.switch_event.summary, { id: `task-${task.id}-llm-${result.switch_event.seq}` });
      } else {
        toast.success(
          result.reopened_intents > 0
            ? `LLM configs updated and ${result.reopened_intents} quota-blocked intents reopened`
            : "LLM configs updated",
        );
      }
      setOpen(false);
      onUpdated();
    } catch (error) {
      toast.error("Update failed: " + (error as Error).message);
    } finally {
      setSaving(false);
    }
  };

  return (
    <Popover open={open} onOpenChange={handleOpenChange}>
      <PopoverTrigger asChild>
        <Button
          size="sm"
          variant={exhausted ? "destructive" : "outline"}
          aria-label="View or switch the task LLM config"
          title={currentTitle}
          className="h-9"
        >
          <BrainIcon data-icon="inline-start" />
          <span className="max-w-36 truncate">{currentLabel}</span>
          {!task.llm_rotate && backupCount > 0 && (
            <span className="hidden text-muted-foreground xl:inline">+{backupCount}</span>
          )}
        </Button>
      </PopoverTrigger>
      <PopoverContent ref={popoverContentRef} align="start" className="w-[min(28rem,calc(100vw-2rem))] gap-4 p-4">
        <PopoverHeader>
          <PopoverTitle>Task LLM config chain{task.llm_rotate ? " · Worker rotation on" : ""}</PopoverTitle>
          <PopoverDescription>{editorDescription}</PopoverDescription>
        </PopoverHeader>

        {exhausted && (
          <Alert variant="destructive">
            <CircleAlertIcon />
            <AlertTitle>Configuration chain quota exhausted</AlertTitle>
            <AlertDescription>
              {task.llm_failover_reason ??
                "All selected configs were judged to be out of quota. Saving the chain resets the failure state."}
            </AlertDescription>
          </Alert>
        )}

        <TaskLLMProfileChain
          profiles={profiles}
          value={profileIDs}
          rotate={llmRotate}
          onRotateChange={setLLMRotate}
          onValueChange={handleProfileIDsChange}
          activeProfileId={activeProfileID}
          onActiveProfileChange={setActiveProfileID}
          inputId="task-llm-profiles"
          disabled={saving}
          portalContainer={popoverContentRef}
        />

        <div className="flex justify-end gap-2">
          <Button type="button" variant="outline" size="sm" onClick={() => setOpen(false)}>
            Close
          </Button>
          <Button type="button" size="sm" onClick={save} disabled={saving}>
            {saving && <Spinner data-icon="inline-start" />}
            {saveLabel}
          </Button>
        </div>
      </PopoverContent>
    </Popover>
  );
}

function TaskDetailInner() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const id = searchParams.get("id") ?? "";
  const [task, setTask] = React.useState<Task | null>(null);
  const [stats, setStats] = React.useState<Stats | null>(null);
  const [paused, setPaused] = React.useState(false);
  const [loaded, setLoaded] = React.useState(false);
  const [tab, setTab] = useQueryState(
    "tab",
    "sessions",
    TABS.map((t) => t.value),
  );
  const [interceptPendingCount, setInterceptPendingCount] = React.useState(0);
  const [profiles, setProfiles] = React.useState<LLMProfile[]>([]);
  const [archiving, setArchiving] = React.useState(false);
  const [resumingPlanning, setResumingPlanning] = React.useState(false);

  React.useEffect(() => {
    api
      .llmProfiles()
      .then(setProfiles)
      .catch(() => setProfiles([]));
  }, []);

  React.useEffect(() => {
    let alive = true;
    const load = () =>
      api
        .interceptTask(id)
        .then((rows) => {
          if (alive) setInterceptPendingCount(rows.filter((r) => r.status === "pending").length);
        })
        .catch(() => {
          // Polling is best-effort; the next interval retries automatically.
        });
    void load();
    const t = setInterval(load, 5000);
    return () => {
      alive = false;
      clearInterval(t);
    };
  }, [id]);

  const taskLoadInFlight = React.useRef<string | null>(null);
  const load = React.useCallback(() => {
    if (taskLoadInFlight.current === id) return;
    taskLoadInFlight.current = id;
    Promise.all([api.task(id), api.stats(id).catch(() => null)])
      .then(([task, s]) => {
        if (taskLoadInFlight.current !== id) return;
        const base = { ...task };
        setStats(s);
        const at = s?.active_task;
        if (at) {
          base.in_flight = at.in_flight;
          base.goals_total = at.goals_total;
          base.goals_met = at.goals_met;
          base.engine_mode = s?.engine_mode ?? at.engine_mode;
          base.paused = at.paused;
        }
        setTask(base);
        setPaused(at?.paused ?? base.paused ?? false);
      })
      .catch(() => {
        // Keep the last rendered task state during a transient poll failure.
      })
      .finally(() => {
        if (taskLoadInFlight.current === id) {
          taskLoadInFlight.current = null;
          setLoaded(true);
        }
      });
  }, [id]);
  React.useEffect(() => {
    load();
    const timer = setInterval(load, 5000);
    return () => clearInterval(timer);
  }, [load]);

  async function togglePause() {
    if (task && ["done", "failed", "timeout"].includes(task.status)) return;
    const next = !paused;
    try {
      await api.controlTask(id, next ? "pause" : "resume");
      setPaused(next);
      toast.success(next ? "Exploration paused" : "Exploration resumed");
    } catch (e) {
      toast.error("Operation failed: " + (e as Error).message);
    }
  }

  // resume_planning clears the planner recovery state of a running task; the
  // server turns it into the full resume for a paused one.
  async function resumePlanning() {
    setResumingPlanning(true);
    try {
      await api.controlTask(id, "resume_planning");
      setPaused(false);
      toast.success("Exploration resumed");
      load();
    } catch (e) {
      toast.error("Operation failed: " + (e as Error).message);
    } finally {
      setResumingPlanning(false);
    }
  }

  async function archiveTask() {
    if (!task || archiving) return;
    setArchiving(true);
    try {
      await api.archiveTask(task.id);
      toast.success("Task queued for archiving");
      router.push("/function/tasks");
    } catch (error) {
      toast.error(`Archive failed: ${(error as Error).message}`);
      setArchiving(false);
    }
  }

  if (!task) {
    return (
      <div className="flex flex-1 flex-col items-center justify-center gap-3 p-10 text-center">
        <span className="flex size-9 items-center justify-center rounded-lg border bg-card text-muted-foreground">
          {loaded ? <ArchiveIcon className="size-4" /> : <Spinner className="size-4" />}
        </span>
        <p className="text-muted-foreground text-sm">
          {loaded ? `Task ${id} was deleted, archived, or does not exist` : "Loading…"}
        </p>
        {loaded && (
          <Button asChild variant="outline">
            <Link href="/function/tasks">
              <ArrowLeftIcon /> Back to task list
            </Link>
          </Button>
        )}
      </div>
    );
  }

  const completed = task.status === "done";
  const terminal = ["done", "failed", "timeout"].includes(task.status);
  const archiveLifecycleEligible = terminal || paused || task.status === "paused";
  const canArchive = archiveLifecycleEligible && !task.archive_blocked_by_task_id;
  let archiveDisabledReason = task.queued ? "Queued tasks must be paused first" : "Running tasks must be paused first";
  if (archiveLifecycleEligible && task.archive_blocked_by_task_id) {
    archiveDisabledReason = `The task is directly inherited by unarchived task #${task.archive_blocked_by_task_id}; archive the dependent task first`;
  }
  const engineMode = paused ? "paused" : (task.engine_mode ?? "idle");
  // Planner recovery states worth an operator's eye; a terminal task no longer plans.
  const planning =
    !terminal && task.planning && ["stalled", "retrying", "needs_attention"].includes(task.planning.state)
      ? task.planning
      : null;
  let controlVariant: "default" | "secondary" | "outline" = "outline";
  let controlIcon = <PauseIcon data-icon="inline-start" />;
  let controlLabel = "Pause";
  if (terminal) {
    controlVariant = "secondary";
    controlIcon = <CheckIcon data-icon="inline-start" />;
    controlLabel = completed ? "Completed" : "Ended";
  } else if (paused) {
    controlVariant = "default";
    controlIcon = <PlayIcon data-icon="inline-start" />;
    controlLabel = "Resume";
  }
  const archiveTrigger = (
    <Button
      size="icon-lg"
      variant="ghost"
      className="text-muted-foreground hover:text-foreground"
      disabled={!canArchive || archiving}
      aria-label={canArchive ? "Archive task" : archiveDisabledReason}
    >
      {archiving ? <Spinner /> : <ArchiveIcon />}
    </Button>
  );

  const taskTitle = task.name || task.description;
  // The shell's main area is a scroll container that never scrolls on its own, so
  // `position: sticky` inside it never latches. Giving the task page its own scroll
  // port lets the tab row stick while the title scrolls away.
  return (
    <div className="h-dvh overflow-y-auto">
      <Tabs value={tab} onValueChange={setTab} className="flex flex-1 flex-col gap-0">
        <div className="bg-background px-4 pt-4 lg:px-6">
          <div className="flex min-w-0 items-center gap-1.5">
            <SidebarTrigger className="-ml-1 text-muted-foreground" />
            <nav aria-label="Breadcrumb" className="flex min-w-0 items-center gap-1 text-xs text-muted-foreground">
              <Link href="/function/tasks" className="shrink-0 transition-colors hover:text-foreground">
                Tasks
              </Link>
              <span className="shrink-0">/</span>
              <span className="truncate">{taskTitle}</span>
            </nav>
          </div>
          <PageHeader
            className="mt-3"
            title={taskTitle}
            titleClassName="break-words"
            actions={
              <>
                <TaskLLMControl task={task} profiles={profiles} onUpdated={load} />
                <StatusBadge domain={terminal ? "task" : "engine"} value={terminal ? task.status : engineMode} dot />
                {planning && (
                  <>
                    <Tooltip>
                      <TooltipTrigger asChild>
                        <span className="inline-flex">
                          <StatusBadge domain="planning" value={planning.state} dot />
                        </span>
                      </TooltipTrigger>
                      <TooltipContent className="max-w-sm break-words">{planning.reason}</TooltipContent>
                    </Tooltip>
                    {/* A paused task has the normal resume in the control button. */}
                    {!paused && (
                      <Button
                        size="sm"
                        variant="outline"
                        onClick={() => void resumePlanning()}
                        disabled={resumingPlanning}
                      >
                        {resumingPlanning ? (
                          <Spinner data-icon="inline-start" />
                        ) : (
                          <PlayIcon data-icon="inline-start" />
                        )}
                        Resume planning
                      </Button>
                    )}
                  </>
                )}
                {canArchive ? (
                  <AlertDialog>
                    <AlertDialogTrigger asChild>{archiveTrigger}</AlertDialogTrigger>
                    <AlertDialogContent>
                      <AlertDialogHeader>
                        <AlertDialogTitle>Archive task #{task.id}?</AlertDialogTitle>
                        <AlertDialogDescription>
                          The task graph, related records, exclusive assets and traffic, working files, and LLM history
                          will be compressed into cold storage. Once archiving completes, restore it from the "Archived"
                          tab of the task list.
                        </AlertDialogDescription>
                      </AlertDialogHeader>
                      <AlertDialogFooter>
                        <AlertDialogCancel>Cancel</AlertDialogCancel>
                        <AlertDialogAction onClick={() => void archiveTask()}>Confirm archive</AlertDialogAction>
                      </AlertDialogFooter>
                    </AlertDialogContent>
                  </AlertDialog>
                ) : (
                  <Tooltip>
                    <TooltipTrigger asChild>
                      <span className="inline-flex">{archiveTrigger}</span>
                    </TooltipTrigger>
                    <TooltipContent>{archiveDisabledReason}</TooltipContent>
                  </Tooltip>
                )}
                <Button variant={controlVariant} onClick={togglePause} disabled={terminal}>
                  {controlIcon}
                  {controlLabel}
                </Button>
              </>
            }
          />
        </div>
        {/* Tabs: sticky so they stay reachable while a long tab body scrolls. */}
        <div className="sticky top-0 z-20 bg-background px-4 pt-3 pb-2 lg:px-6">
          <div className="no-scrollbar min-w-0 overflow-x-auto">
            <TabsList variant="line" className="h-9 min-w-max">
              {TABS.map((t) => (
                <TabsTrigger key={t.value} value={t.value} className="px-3 text-[13px]">
                  {t.label}
                  {t.value === "intercept" && interceptPendingCount > 0 && (
                    <span className="ml-1.5 inline-flex h-4 min-w-[16px] items-center justify-center rounded-full bg-primary px-1 text-[10px] font-semibold text-primary-foreground leading-none tabular-nums">
                      {interceptPendingCount > 99 ? "99+" : interceptPendingCount}
                    </span>
                  )}
                </TabsTrigger>
              ))}
            </TabsList>
          </div>
        </div>

        {/* Tab content */}
        <div className="flex flex-1 flex-col gap-5 p-4 lg:p-6">
          <TabsContent value="sessions" className="mt-0">
            <SessionsTab taskId={id} taskPaused={task?.status === "paused"} />
          </TabsContent>
          <TabsContent value="overview" className="mt-0">
            <OverviewTab taskId={id} task={task} stats={stats} />
          </TabsContent>
          <TabsContent value="graph" className="mt-0">
            <GraphTab taskId={id} />
          </TabsContent>
          <TabsContent value="broadcast" className="mt-0">
            <BroadcastTab taskId={id} />
          </TabsContent>
          <TabsContent value="findings" className="mt-0">
            <FindingsTab taskId={id} />
          </TabsContent>
          <TabsContent value="retests" className="mt-0">
            <RetestsTab key={id} taskId={id} />
          </TabsContent>
          <TabsContent value="assets" className="mt-0">
            <AssetsTab taskId={id} />
          </TabsContent>
          <TabsContent value="credentials" className="mt-0">
            <CredentialsTab taskId={id} />
          </TabsContent>
          <TabsContent value="coverage" className="mt-0">
            <CoverageGraphTab taskId={id} coverageEnabled={task?.coverage_enabled !== false} />
          </TabsContent>
          <TabsContent value="intercept" className="mt-0">
            <InterceptTab taskId={id} />
          </TabsContent>
          <TabsContent value="report" className="mt-0">
            <ReportTab taskId={id} />
          </TabsContent>
        </div>
      </Tabs>
    </div>
  );
}

// useSearchParams must sit under a Suspense boundary for static export.
export default function TaskDetailPage() {
  return (
    <React.Suspense fallback={null}>
      <TaskDetailInner />
    </React.Suspense>
  );
}
