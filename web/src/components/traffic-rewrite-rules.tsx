"use client";

import * as React from "react";

import { CircleAlertIcon, Loader2Icon, PencilIcon, PlusIcon, RefreshCwIcon, Trash2Icon, XIcon } from "lucide-react";
import { toast } from "sonner";

import { StatusBadge } from "@/components/status-badge";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Separator } from "@/components/ui/separator";
import { Sheet, SheetContent, SheetDescription, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type {
  TrafficRewriteAction,
  TrafficRewriteActionType,
  TrafficRewriteMatchers,
  TrafficRewritePhase,
  TrafficRewriteRule,
  TrafficRewriteRuleInput,
} from "@/lib/types";

// Per-action-type field requirements. The order here is also the order of the
// action type dropdown.
type ActionSpec = {
  label: string;
  needsName?: boolean;
  needsRegex?: boolean;
  needsValue?: boolean;
  valueArea?: boolean;
  sensitive?: boolean; // the value can be marked secret
  phase?: TrafficRewritePhase; // request/response-only action
};

const ACTION_ORDER: TrafficRewriteActionType[] = [
  "set_method",
  "set_path_query",
  "replace_url",
  "set_header",
  "replace_header",
  "delete_header",
  "set_body",
  "replace_body",
  "set_status",
];

const ACTION_SPEC: Record<TrafficRewriteActionType, ActionSpec> = {
  set_method: { label: "Set method", needsValue: true },
  set_path_query: { label: "Set path and query", needsValue: true, sensitive: true },
  replace_url: { label: "Rewrite URL", needsRegex: true, needsValue: true, sensitive: true },
  set_header: { label: "Set header", needsName: true, needsValue: true, sensitive: true },
  replace_header: { label: "Replace header", needsName: true, needsRegex: true, needsValue: true, sensitive: true },
  delete_header: { label: "Delete header", needsName: true },
  set_body: { label: "Set body", needsValue: true, valueArea: true, sensitive: true },
  replace_body: { label: "Replace body", needsRegex: true, needsValue: true, valueArea: true, sensitive: true },
  set_status: { label: "Set status", needsValue: true, phase: "response" },
};

const VALUE_PLACEHOLDERS: Partial<Record<TrafficRewriteActionType, string>> = {
  set_method: "POST",
  set_path_query: "/new/path?q=1",
  replace_url: "/v2/orders",
  set_header: "New header value",
  replace_header: "Replacement value ($1 reuses the match)",
  set_body: "New request or response body",
  replace_body: "Replacement text ($1 reuses the match)",
  set_status: "200",
};

// Match and action summaries are one line each in the table; the full text is
// still available in the title attribute.
function matchSummary(m: TrafficRewriteMatchers, phase: TrafficRewritePhase): string {
  const parts: string[] = [];
  if (m.methods?.length) parts.push(m.methods.join(" / "));
  if (m.host) parts.push(m.host);
  if (m.url_regex) parts.push(`url ~ ${m.url_regex}`);
  for (const h of m.headers ?? []) parts.push(`header ${h.name}${h.value_regex ? ` ~ ${h.value_regex}` : ""}`);
  if (m.body_regex) parts.push(`request body ~ ${m.body_regex}`);
  if (m.status?.length) parts.push(`status ${m.status.join(" / ")}`);
  for (const h of m.resp_headers ?? [])
    parts.push(`response header ${h.name}${h.value_regex ? ` ~ ${h.value_regex}` : ""}`);
  if (m.resp_body_regex) parts.push(`response body ~ ${m.resp_body_regex}`);
  if (parts.length > 0) return parts.join(" · ");
  return phase === "response" ? "Every response" : "Every request";
}

function actionLabel(a: TrafficRewriteAction): string {
  switch (a.type) {
    case "set_method":
      return `Set method ${a.value ?? ""}`.trim();
    case "set_path_query":
      return "Set path and query";
    case "replace_url":
      return "Rewrite URL";
    case "set_header":
      return a.sensitive ? `Set header ${a.name ?? ""} (sensitive)` : `Set header ${a.name ?? ""}`;
    case "replace_header":
      return a.sensitive ? `Replace header ${a.name ?? ""} (sensitive)` : `Replace header ${a.name ?? ""}`;
    case "delete_header":
      return `Delete header ${a.name ?? ""}`.trim();
    case "set_body":
      return a.sensitive ? "Set body (sensitive)" : "Set body";
    case "replace_body":
      return a.sensitive ? "Replace body (sensitive)" : "Replace body";
    case "set_status":
      return `Set status ${a.value ?? ""}`.trim();
    default:
      return a.type;
  }
}

function actionSummary(actions: TrafficRewriteAction[]): string {
  return actions.map(actionLabel).join(" · ");
}

// ruleStatus feeds the StatusBadge: a rule with a load error is enabled but
// left out of the running snapshot, which is what the user needs to see.
function ruleStatus(rule: TrafficRewriteRule): string {
  if (rule.load_error) return "not_loaded";
  return rule.enabled ? "enabled" : "disabled";
}

// ---- form state ----

type HeaderRow = { id: number; name: string; valueRegex: string };

type FormAction = {
  id: number;
  type: TrafficRewriteActionType;
  name: string;
  regex: string;
  value: string;
  sensitive: boolean;
  // stored is true for an existing sensitive action whose value the API never
  // returned; leaving the value empty keeps it.
  stored: boolean;
};

type RuleForm = {
  name: string;
  enabled: boolean;
  phase: TrafficRewritePhase;
  priority: string;
  methods: string;
  host: string;
  urlRegex: string;
  bodyRegex: string;
  headers: HeaderRow[];
  status: string;
  respHeaders: HeaderRow[];
  respBodyRegex: string;
  actions: FormAction[];
  note: string;
};

let formRowID = 0;
const nextRowID = () => ++formRowID;

function emptyAction(type: TrafficRewriteActionType = "set_header"): FormAction {
  return { id: nextRowID(), type, name: "", regex: "", value: "", sensitive: false, stored: false };
}

function blankForm(): RuleForm {
  return {
    name: "",
    enabled: false,
    phase: "request",
    priority: "0",
    methods: "",
    host: "",
    urlRegex: "",
    bodyRegex: "",
    headers: [],
    status: "",
    respHeaders: [],
    respBodyRegex: "",
    actions: [emptyAction()],
    note: "",
  };
}

function formFromRule(rule: TrafficRewriteRule): RuleForm {
  return {
    name: rule.name,
    enabled: rule.enabled,
    phase: rule.phase,
    priority: String(rule.priority),
    methods: (rule.matchers.methods ?? []).join(", "),
    host: rule.matchers.host ?? "",
    urlRegex: rule.matchers.url_regex ?? "",
    bodyRegex: rule.matchers.body_regex ?? "",
    headers: (rule.matchers.headers ?? []).map((h) => ({
      id: nextRowID(),
      name: h.name,
      valueRegex: h.value_regex ?? "",
    })),
    status: (rule.matchers.status ?? []).join(", "),
    respHeaders: (rule.matchers.resp_headers ?? []).map((h) => ({
      id: nextRowID(),
      name: h.name,
      valueRegex: h.value_regex ?? "",
    })),
    respBodyRegex: rule.matchers.resp_body_regex ?? "",
    actions: rule.actions.map((a) => ({
      id: nextRowID(),
      type: a.type,
      name: a.name ?? "",
      regex: a.regex ?? "",
      value: a.value ?? "",
      sensitive: !!a.sensitive,
      stored: !!a.sensitive && !!a.value_set,
    })),
    note: rule.note,
  };
}

const splitList = (raw: string) =>
  raw
    .split(/[\s,]+/)
    .map((item) => item.trim())
    .filter(Boolean);

function buildMatchers(form: RuleForm): TrafficRewriteMatchers {
  const matchers: TrafficRewriteMatchers = {};
  const methods = [...new Set(splitList(form.methods).map((m) => m.toUpperCase()))];
  if (methods.length > 0) matchers.methods = methods;
  if (form.host.trim()) matchers.host = form.host.trim();
  if (form.urlRegex.trim()) matchers.url_regex = form.urlRegex.trim();
  if (form.bodyRegex.trim()) matchers.body_regex = form.bodyRegex.trim();
  const headers = form.headers
    .filter((h) => h.name.trim())
    .map((h) => ({ name: h.name.trim(), value_regex: h.valueRegex.trim() || undefined }));
  if (headers.length > 0) matchers.headers = headers;
  if (form.phase === "response") {
    const status = splitList(form.status);
    if (status.length > 0) matchers.status = status;
    const respHeaders = form.respHeaders
      .filter((h) => h.name.trim())
      .map((h) => ({ name: h.name.trim(), value_regex: h.valueRegex.trim() || undefined }));
    if (respHeaders.length > 0) matchers.resp_headers = respHeaders;
    if (form.respBodyRegex.trim()) matchers.resp_body_regex = form.respBodyRegex.trim();
  }
  return matchers;
}

function buildActions(form: RuleForm): TrafficRewriteAction[] {
  return form.actions.map((a) => {
    const spec = ACTION_SPEC[a.type];
    const action: TrafficRewriteAction = { type: a.type };
    if (spec.needsName) action.name = a.name.trim();
    if (spec.needsRegex) action.regex = a.regex;
    if (spec.needsValue && a.value !== "") action.value = a.value;
    if (a.sensitive) action.sensitive = true;
    return action;
  });
}

function buildInput(form: RuleForm, enabled: boolean): TrafficRewriteRuleInput {
  return {
    name: form.name.trim(),
    enabled,
    phase: form.phase,
    priority: Number.parseInt(form.priority, 10) || 0,
    matchers: buildMatchers(form),
    actions: buildActions(form),
    note: form.note.trim(),
  };
}

// Client-side checks the server would reject anyway; they only catch the
// obvious mistakes before a round trip. Everything else is the server's call.
function formProblem(form: RuleForm): string | null {
  if (!form.name.trim()) return "Enter a name for the rule";
  if (form.actions.length === 0) return "A rule needs at least one action";
  for (let i = 0; i < form.actions.length; i++) {
    const a = form.actions[i];
    const spec = ACTION_SPEC[a.type];
    if (spec.needsName && !a.name.trim()) return `Action ${i + 1} needs a header name`;
    if (spec.needsRegex && !a.regex.trim()) return `Action ${i + 1} needs a regular expression`;
  }
  return null;
}

function Field({ label, hint, children }: { label: string; hint?: string; children: React.ReactNode }) {
  return (
    <div className="space-y-1.5">
      <Label className="font-medium text-muted-foreground text-xs">{label}</Label>
      {children}
      {hint ? <p className="text-muted-foreground text-xs">{hint}</p> : null}
    </div>
  );
}

function HeaderRows({
  label,
  hint,
  rows,
  onChange,
}: {
  label: string;
  hint: string;
  rows: HeaderRow[];
  onChange: (rows: HeaderRow[]) => void;
}) {
  const update = (id: number, patch: Partial<HeaderRow>) =>
    onChange(rows.map((row) => (row.id === id ? { ...row, ...patch } : row)));
  return (
    <div className="space-y-2">
      <div className="flex items-end justify-between gap-2">
        <div>
          <Label className="font-medium text-muted-foreground text-xs">{label}</Label>
          <p className="text-muted-foreground text-xs">{hint}</p>
        </div>
        <Button
          type="button"
          variant="outline"
          size="sm"
          className="h-7"
          onClick={() => onChange([...rows, { id: nextRowID(), name: "", valueRegex: "" }])}
        >
          <PlusIcon className="size-3.5" />
          Add header
        </Button>
      </div>
      {rows.map((row) => (
        <div key={row.id} className="flex items-center gap-2">
          <Input
            placeholder="Header name"
            value={row.name}
            onChange={(e) => update(row.id, { name: e.target.value })}
            className="h-8 flex-1"
          />
          <Input
            placeholder="Value regex (optional)"
            value={row.valueRegex}
            onChange={(e) => update(row.id, { valueRegex: e.target.value })}
            className="h-8 flex-1"
          />
          <Button
            type="button"
            variant="ghost"
            size="icon"
            className="size-8 shrink-0"
            aria-label="Remove header matcher"
            onClick={() => onChange(rows.filter((r) => r.id !== row.id))}
          >
            <XIcon className="size-3.5" />
          </Button>
        </div>
      ))}
    </div>
  );
}

// ---- panel ----

export function TrafficRewriteRules() {
  const [rules, setRules] = React.useState<TrafficRewriteRule[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [busyID, setBusyID] = React.useState<number | null>(null);
  const [open, setOpen] = React.useState(false);
  const [editing, setEditing] = React.useState<TrafficRewriteRule | null>(null);
  const [deleting, setDeleting] = React.useState<TrafficRewriteRule | null>(null);
  const [removing, setRemoving] = React.useState(false);
  const [form, setForm] = React.useState<RuleForm>(blankForm);
  const [saving, setSaving] = React.useState(false);

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      setRules(await api.trafficRewriteRules());
    } catch (e) {
      toast.error(`Failed to load rewrite rules: ${(e as Error).message}`);
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  const set = (patch: Partial<RuleForm>) => setForm((previous) => ({ ...previous, ...patch }));

  const openNew = () => {
    setEditing(null);
    setForm(blankForm());
    setOpen(true);
  };

  const openEdit = (rule: TrafficRewriteRule) => {
    setEditing(rule);
    setForm(formFromRule(rule));
    setOpen(true);
  };

  const changePhase = (phase: TrafficRewritePhase) => {
    setForm((previous) => {
      if (phase === previous.phase) return previous;
      const actions = previous.actions.filter((a) => phase === "response" || ACTION_SPEC[a.type].phase !== "response");
      return {
        ...previous,
        phase,
        status: phase === "response" ? previous.status : "",
        respHeaders: phase === "response" ? previous.respHeaders : [],
        respBodyRegex: phase === "response" ? previous.respBodyRegex : "",
        actions: actions.length > 0 ? actions : [emptyAction()],
      };
    });
  };

  const updateAction = (index: number, patch: Partial<FormAction>) =>
    setForm((previous) => ({
      ...previous,
      actions: previous.actions.map((action, i) => (i === index ? { ...action, ...patch } : action)),
    }));

  const save = async () => {
    const problem = formProblem(form);
    if (problem) {
      toast.error(problem);
      return;
    }
    setSaving(true);
    try {
      if (editing) {
        await api.trafficRewriteUpdate(editing.id, buildInput(form, form.enabled));
        toast.success("Rule saved");
      } else {
        await api.trafficRewriteCreate(buildInput(form, false));
        toast.success("Rule created — it starts disabled; enable it from the list");
      }
      setOpen(false);
      await load();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setSaving(false);
    }
  };

  const toggle = async (rule: TrafficRewriteRule, enabled: boolean) => {
    setBusyID(rule.id);
    try {
      await api.trafficRewriteToggle(rule.id, enabled);
      setRules((previous) => previous.map((r) => (r.id === rule.id ? { ...r, enabled } : r)));
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusyID(null);
    }
  };

  const confirmDelete = async () => {
    if (!deleting) return;
    setRemoving(true);
    try {
      await api.trafficRewriteDelete(deleting.id);
      toast.success("Rule deleted");
      setDeleting(null);
      await load();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setRemoving(false);
    }
  };

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <p className="max-w-3xl text-muted-foreground text-xs">
          Rules run on the recording proxy and apply to captures from the next exchange. Rules run in ascending priority
          order, so a higher number applies last and sees the earlier rules' changes. Replays only use them when{" "}
          <span className="font-medium text-foreground">Apply rules</span> is on.
        </p>
        <div className="flex shrink-0 items-center gap-2">
          <Button variant="outline" size="sm" className="h-8" disabled={loading} onClick={() => void load()}>
            {loading ? <Loader2Icon className="size-3.5 animate-spin" /> : <RefreshCwIcon className="size-3.5" />}
            Refresh
          </Button>
          <Button size="sm" className="h-8" onClick={openNew}>
            <PlusIcon className="size-3.5" />
            New rule
          </Button>
        </div>
      </div>

      <Card className="py-0">
        <CardContent className="p-0">
          {loading ? <p className="p-6 text-muted-foreground text-sm">Loading rewrite rules…</p> : null}
          {!loading && rules.length === 0 ? (
            <div className="flex flex-col items-center justify-center gap-2 py-16 text-center">
              <p className="text-muted-foreground text-sm">No rewrite rules yet</p>
              <Button size="sm" variant="outline" onClick={openNew}>
                <PlusIcon className="size-3.5" />
                Create the first rule
              </Button>
            </div>
          ) : null}
          {!loading && rules.length > 0 ? (
            <Table>
              <TableHeader>
                <TableRow className="hover:bg-transparent">
                  <TableHead>Name</TableHead>
                  <TableHead className="w-24">Phase</TableHead>
                  <TableHead className="w-16 text-right">Priority</TableHead>
                  <TableHead>Matches</TableHead>
                  <TableHead>Actions</TableHead>
                  <TableHead className="w-28">Status</TableHead>
                  <TableHead className="w-16 text-center">Enabled</TableHead>
                  <TableHead className="w-20" />
                </TableRow>
              </TableHeader>
              <TableBody>
                {rules.map((rule) => {
                  const status = ruleStatus(rule);
                  const matchText = matchSummary(rule.matchers, rule.phase);
                  const actionText = actionSummary(rule.actions);
                  return (
                    <TableRow key={rule.id} className={!rule.enabled ? "opacity-60" : ""}>
                      <TableCell className="max-w-56">
                        <div className="truncate font-medium text-sm">{rule.name}</div>
                        {rule.note ? (
                          <div className="truncate text-muted-foreground text-xs" title={rule.note}>
                            {rule.note}
                          </div>
                        ) : null}
                      </TableCell>
                      <TableCell>
                        <Badge variant="outline">{rule.phase === "request" ? "Request" : "Response"}</Badge>
                      </TableCell>
                      <TableCell className="text-right font-mono text-xs tabular-nums">{rule.priority}</TableCell>
                      <TableCell className="max-w-0">
                        <span className="block truncate font-mono text-muted-foreground text-xs" title={matchText}>
                          {matchText}
                        </span>
                      </TableCell>
                      <TableCell className="max-w-0">
                        <span className="block truncate text-xs" title={actionText}>
                          {actionText}
                        </span>
                        {rule.last_error ? (
                          <span
                            className="mt-0.5 flex items-center gap-1 text-[11px] text-ochre-strong"
                            title={`Last run error: ${rule.last_error.class} · ${new Date(rule.last_error.at).toLocaleString()} · seen ${rule.last_error.count} time(s)`}
                          >
                            <CircleAlertIcon className="size-3 shrink-0" />
                            {rule.last_error.class}
                          </span>
                        ) : null}
                      </TableCell>
                      <TableCell>
                        <span title={rule.load_error}>
                          <StatusBadge domain="rewrite" value={status} dot />
                        </span>
                      </TableCell>
                      <TableCell className="text-center">
                        <Switch
                          aria-label={rule.enabled ? `Disable ${rule.name}` : `Enable ${rule.name}`}
                          checked={rule.enabled}
                          disabled={busyID === rule.id}
                          onCheckedChange={(checked) => void toggle(rule, checked)}
                        />
                      </TableCell>
                      <TableCell>
                        <div className="flex items-center justify-end gap-0.5">
                          <Button
                            size="icon"
                            variant="ghost"
                            className="size-7"
                            aria-label={`Edit ${rule.name}`}
                            onClick={() => openEdit(rule)}
                          >
                            <PencilIcon className="size-3.5" />
                          </Button>
                          <Button
                            size="icon"
                            variant="ghost"
                            className="size-7 text-destructive hover:text-destructive"
                            aria-label={`Delete ${rule.name}`}
                            onClick={() => setDeleting(rule)}
                          >
                            <Trash2Icon className="size-3.5" />
                          </Button>
                        </div>
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          ) : null}
        </CardContent>
      </Card>

      <Sheet open={open} onOpenChange={setOpen}>
        <SheetContent side="right" className="flex w-full flex-col gap-0 p-0 sm:max-w-xl">
          <SheetHeader className="border-b px-6 py-4">
            <SheetTitle>{editing ? "Edit rewrite rule" : "New rewrite rule"}</SheetTitle>
            <SheetDescription className="text-xs">
              {editing
                ? "The compiled rules replace the running set as soon as you save."
                : "New rules are created disabled, so you can review one before it touches traffic."}
            </SheetDescription>
          </SheetHeader>

          <div className="min-h-0 flex-1 space-y-5 overflow-y-auto px-6 py-5">
            <div className="grid grid-cols-[1fr_7rem] gap-3">
              <Field label="Name">
                <Input
                  placeholder="Admin API — inject session"
                  value={form.name}
                  onChange={(e) => set({ name: e.target.value })}
                />
              </Field>
              <Field label="Priority">
                <Input type="number" value={form.priority} onChange={(e) => set({ priority: e.target.value })} />
              </Field>
            </div>

            <div className="grid grid-cols-2 gap-3">
              <Field label="Phase">
                <Select value={form.phase} onValueChange={(value) => changePhase(value as TrafficRewritePhase)}>
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="request">Request — before it reaches the target</SelectItem>
                    <SelectItem value="response">Response — before it is recorded</SelectItem>
                  </SelectContent>
                </Select>
              </Field>
              {editing ? (
                <div className="flex items-end gap-3 pb-1">
                  <Switch id="rewrite-enabled" checked={form.enabled} onCheckedChange={(enabled) => set({ enabled })} />
                  <Label htmlFor="rewrite-enabled" className="cursor-pointer">
                    Enable this rule
                  </Label>
                </div>
              ) : (
                <p className="self-end pb-1 text-muted-foreground text-xs">
                  It starts disabled. Enable it from the list after saving.
                </p>
              )}
            </div>

            <Separator />
            <div>
              <p className="font-medium text-sm">Matches</p>
              <p className="text-muted-foreground text-xs">Every matcher must match; leave a field empty to skip it.</p>
            </div>

            <div className="grid grid-cols-2 gap-3">
              <Field label="Methods" hint="Comma separated, e.g. GET, POST.">
                <Input
                  placeholder="Any method"
                  value={form.methods}
                  onChange={(e) => set({ methods: e.target.value })}
                />
              </Field>
              <Field label="Host" hint="Exact host or a suffix glob such as *.example.com.">
                <Input
                  placeholder="api.example.com"
                  value={form.host}
                  onChange={(e) => set({ host: e.target.value })}
                />
              </Field>
            </div>

            <Field label="URL regex" hint="Matched against the request URI (path and query).">
              <Input
                placeholder="^/v1/orders"
                value={form.urlRegex}
                onChange={(e) => set({ urlRegex: e.target.value })}
                className="font-mono"
              />
            </Field>

            <Field label="Request body regex">
              <Input
                placeholder="Optional regular expression"
                value={form.bodyRegex}
                onChange={(e) => set({ bodyRegex: e.target.value })}
                className="font-mono"
              />
            </Field>

            <HeaderRows
              label="Request headers"
              hint="Match by name, optionally by a value regex."
              rows={form.headers}
              onChange={(headers) => set({ headers })}
            />

            {form.phase === "response" ? (
              <>
                <Separator />
                <div>
                  <p className="font-medium text-sm">Response matchers</p>
                  <p className="text-muted-foreground text-xs">
                    Only available in the response phase; the request matchers still see the request as sent.
                  </p>
                </div>
                <Field label="Status" hint="Codes or classes, comma separated, e.g. 404, 5xx.">
                  <Input placeholder="404, 5xx" value={form.status} onChange={(e) => set({ status: e.target.value })} />
                </Field>
                <HeaderRows
                  label="Response headers"
                  hint="Match by name, optionally by a value regex."
                  rows={form.respHeaders}
                  onChange={(respHeaders) => set({ respHeaders })}
                />
                <Field label="Response body regex">
                  <Input
                    placeholder="Optional regular expression"
                    value={form.respBodyRegex}
                    onChange={(e) => set({ respBodyRegex: e.target.value })}
                    className="font-mono"
                  />
                </Field>
              </>
            ) : null}

            <Separator />
            <div className="flex items-end justify-between gap-3">
              <div>
                <p className="font-medium text-sm">Actions</p>
                <p className="text-muted-foreground text-xs">
                  Within a rule, actions run in a fixed order (method and URL, headers, body, status).
                </p>
              </div>
              <Button
                type="button"
                variant="outline"
                size="sm"
                className="h-7"
                onClick={() => set({ actions: [...form.actions, emptyAction()] })}
              >
                <PlusIcon className="size-3.5" />
                Add action
              </Button>
            </div>

            {form.actions.map((action, index) => {
              const spec = ACTION_SPEC[action.type];
              const sensitiveEnabled = !!spec.sensitive;
              return (
                <div key={action.id} className="space-y-3 rounded-2xl bg-muted/40 p-3">
                  <div className="flex items-center gap-2">
                    <span className="font-medium text-muted-foreground text-xs">Action {index + 1}</span>
                    <div className="ml-auto flex items-center gap-1.5">
                      <Select
                        value={action.type}
                        onValueChange={(value) => updateAction(index, { type: value as TrafficRewriteActionType })}
                      >
                        <SelectTrigger size="sm" className="h-7 w-44">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          {ACTION_ORDER.filter(
                            (type) => !ACTION_SPEC[type].phase || ACTION_SPEC[type].phase === form.phase,
                          ).map((type) => (
                            <SelectItem key={type} value={type}>
                              {ACTION_SPEC[type].label}
                            </SelectItem>
                          ))}
                        </SelectContent>
                      </Select>
                      <Button
                        type="button"
                        variant="ghost"
                        size="icon"
                        className="size-7"
                        aria-label="Remove action"
                        disabled={form.actions.length === 1}
                        onClick={() => set({ actions: form.actions.filter((_, i) => i !== index) })}
                      >
                        <Trash2Icon className="size-3.5" />
                      </Button>
                    </div>
                  </div>

                  {spec.needsName ? (
                    <Input
                      placeholder="Header name (e.g. Authorization)"
                      value={action.name}
                      onChange={(e) => updateAction(index, { name: e.target.value })}
                      className="font-mono"
                    />
                  ) : null}

                  {spec.needsRegex ? (
                    <Input
                      placeholder="Regular expression to match"
                      value={action.regex}
                      onChange={(e) => updateAction(index, { regex: e.target.value })}
                      className="font-mono"
                    />
                  ) : null}

                  {spec.needsValue && spec.valueArea ? (
                    <Textarea
                      rows={3}
                      placeholder={VALUE_PLACEHOLDERS[action.type]}
                      value={action.value}
                      onChange={(e) => updateAction(index, { value: e.target.value })}
                      className="resize-y font-mono text-xs"
                    />
                  ) : null}

                  {spec.needsValue && !spec.valueArea ? (
                    <Input
                      placeholder={
                        action.stored && action.sensitive
                          ? "•••••• stored — type a new value to replace it"
                          : VALUE_PLACEHOLDERS[action.type]
                      }
                      value={action.value}
                      onChange={(e) => updateAction(index, { value: e.target.value })}
                      className="font-mono"
                    />
                  ) : null}

                  {sensitiveEnabled ? (
                    <div className="flex items-center gap-2">
                      <Switch
                        id={`rewrite-action-sensitive-${action.id}`}
                        checked={action.sensitive}
                        onCheckedChange={(sensitive) => updateAction(index, { sensitive })}
                      />
                      <Label
                        htmlFor={`rewrite-action-sensitive-${action.id}`}
                        className="cursor-pointer text-muted-foreground text-xs"
                      >
                        Sensitive — the saved value is never shown again and is kept on save when left empty
                      </Label>
                    </div>
                  ) : null}

                  {action.stored && action.sensitive ? (
                    <p className="text-muted-foreground text-xs">
                      A stored value already exists for this action. Leave the field empty to keep it; the value only
                      moves to a new destination if the host matcher stays the same.
                    </p>
                  ) : null}
                </div>
              );
            })}

            <Separator />
            <Field label="Note">
              <Textarea
                rows={2}
                placeholder="Why this rule exists (optional)"
                value={form.note}
                onChange={(e) => set({ note: e.target.value })}
                className="resize-none"
              />
            </Field>
          </div>

          <SheetFooter className="flex-row justify-end gap-2 border-t px-6 py-4">
            <Button variant="outline" onClick={() => setOpen(false)}>
              Cancel
            </Button>
            <Button onClick={() => void save()} disabled={saving}>
              {saving ? "Saving…" : "Save rule"}
            </Button>
          </SheetFooter>
        </SheetContent>
      </Sheet>

      <AlertDialog open={deleting !== null} onOpenChange={(isOpen) => !isOpen && setDeleting(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Delete this rewrite rule?</AlertDialogTitle>
            <AlertDialogDescription>
              <span className="font-medium text-foreground">{deleting?.name}</span> will stop applying to captured
              traffic immediately. This cannot be undone.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={removing}>Cancel</AlertDialogCancel>
            <AlertDialogAction
              disabled={removing}
              className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
              onClick={(e) => {
                e.preventDefault();
                void confirmDelete();
              }}
            >
              {removing ? "Deleting…" : "Delete rule"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
