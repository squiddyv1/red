"use client";

import * as React from "react";

import {
  AlertTriangleIcon,
  ChevronRightIcon,
  FilePlusIcon,
  FileTextIcon,
  FileUpIcon,
  FolderIcon,
  FolderOpenIcon,
  FolderPlusIcon,
  PlusIcon,
  Trash2Icon,
  UploadIcon,
  XIcon,
} from "lucide-react";
import { toast } from "sonner";

import { PageHeader } from "@/components/page-header";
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
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Sheet, SheetContent, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { Agent, MCPServer, MissingSkill, SkillCall, SkillItem } from "@/lib/types";
import { cn } from "@/lib/utils";

function fmtTime(ts?: string) {
  if (!ts) return "Never called";
  return new Date(ts).toLocaleString("zh-CN", {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

// ── Import helpers ────────────────────────────────────────────────────────
type ImportMeta = { name: string; description: string };

function fmtBytes(n: number) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}

// Mirrors the backend's validSkillName: 1–64 characters, starts with a lowercase
// ASCII letter or a non-ASCII letter, then letters/digits/hyphens. No spaces, dots,
// separators, leading/trailing hyphens or repeated hyphens.
function skillNameError(raw: string): string | null {
  const name = raw.trim();
  if (!name) return "No skill name found — add a name: line to the frontmatter.";
  const chars = [...name];
  if (chars.length > 64) return "The name must be 64 characters or fewer.";
  const isLetter = (ch: string) => {
    const cp = ch.codePointAt(0) ?? 0;
    return (cp >= 97 && cp <= 122) || (cp > 127 && /\p{L}/u.test(ch));
  };
  const isDigit = (ch: string) => {
    const cp = ch.codePointAt(0) ?? 0;
    return (cp >= 48 && cp <= 57) || (cp > 127 && /\p{Nd}/u.test(ch));
  };
  if (!isLetter(chars[0])) return "The name must start with a letter (ASCII names are lowercase).";
  if (chars[chars.length - 1] === "-" || name.includes("--"))
    return "Hyphens cannot repeat or sit at the end of the name.";
  for (const ch of chars) {
    if (!isLetter(ch) && !isDigit(ch) && ch !== "-")
      return "Use lowercase letters, digits, hyphens or non-ASCII letters only — no spaces, dots or separators.";
  }
  return null;
}

function parseFrontmatter(text: string): ImportMeta {
  // Mirrors the backend scan: everything between the first two `---` lines, keys are
  // case-sensitive (name / description), surrounding quotes trimmed.
  const lines = text
    .replace(/^\uFEFF/, "")
    .replace(/\r\n/g, "\n")
    .split("\n");
  const out: ImportMeta = { name: "", description: "" };
  let inFrontmatter = false;
  for (const line of lines) {
    const trimmed = line.trim();
    if (trimmed === "---") {
      if (!inFrontmatter) {
        inFrontmatter = true;
        continue;
      }
      break;
    }
    if (!inFrontmatter) continue;
    const m = /^(name|description)\s*:\s*(.*)$/.exec(trimmed);
    if (!m) continue;
    let value = m[2].trim();
    if (
      value.length >= 2 &&
      ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'")))
    ) {
      value = value.slice(1, -1);
    }
    out[m[1] as keyof ImportMeta] = value;
  }
  return out;
}

// ── Tree node ──────────────────────────────────────────────────────────────
interface TreeNode {
  name: string;
  path: string; // relative to skill root, dirs WITHOUT trailing slash
  type: "file" | "dir";
  children: TreeNode[];
}

// Backend returns dirs as "scripts/" (trailing slash) and files as "scripts/a.py".
function buildTree(entries: string[]): TreeNode[] {
  const root: TreeNode[] = [];
  const dirMap = new Map<string, TreeNode>();

  function ensureDir(dirPath: string, parentNodes: TreeNode[]): TreeNode[] {
    if (dirMap.has(dirPath)) return dirMap.get(dirPath)!.children;
    const parts = dirPath.split("/");
    let nodes = root;
    let cur = "";
    for (const part of parts) {
      cur = cur ? `${cur}/${part}` : part;
      if (!dirMap.has(cur)) {
        const d: TreeNode = { name: part, path: cur, type: "dir", children: [] };
        nodes.push(d);
        dirMap.set(cur, d);
      }
      nodes = dirMap.get(cur)!.children;
    }
    return nodes;
  }

  for (const entry of [...entries].sort()) {
    if (entry.endsWith("/")) {
      // Explicit directory entry — ensure the node exists (may already be created)
      ensureDir(entry.slice(0, -1), root);
    } else {
      // File — ensure parent dirs exist, then push file node
      const parts = entry.split("/");
      let nodes = root;
      let cur = "";
      for (let i = 0; i < parts.length - 1; i++) {
        cur = cur ? `${cur}/${parts[i]}` : parts[i];
        if (!dirMap.has(cur)) {
          const d: TreeNode = { name: parts[i], path: cur, type: "dir", children: [] };
          nodes.push(d);
          dirMap.set(cur, d);
        }
        nodes = dirMap.get(cur)!.children;
      }
      const fname = parts[parts.length - 1];
      if (fname) nodes.push({ name: fname, path: entry, type: "file", children: [] });
    }
  }
  sortNodes(root);
  return root;
}

// sortNodes orders every level like a file explorer: directories before files,
// then case-insensitive by name. Recurses into children.
function sortNodes(nodes: TreeNode[]): void {
  nodes.sort((a, b) => {
    if (a.type !== b.type) return a.type === "dir" ? -1 : 1;
    return a.name.localeCompare(b.name, undefined, { sensitivity: "base" });
  });
  for (const n of nodes) {
    if (n.children.length > 0) sortNodes(n.children);
  }
}

// ── State types ───────────────────────────────────────────────────────────
type Selected = { skill: string; path: null } | { skill: string; path: string };

type Creating = {
  skill: string;
  inDir: string;
  kind: "file" | "dir";
} | null;

type PendingDelete =
  | { kind: "skill"; skill: string }
  | { kind: "file"; skill: string; path: string }
  | { kind: "dir"; skill: string; path: string }
  | null;

// ── Overview (empty-state) ──────────────────────────────────────────────────
// Shown when nothing is selected: a library-wide snapshot from data already loaded
// (the skill list carries per-skill usage; missing is fetched alongside). No extra
// requests — this is pure aggregation over props.
function SkillsOverview({
  skills,
  missing,
  onSelect,
  onCreate,
}: {
  skills: SkillItem[];
  missing: MissingSkill[];
  onSelect: (name: string) => void;
  onCreate: () => void;
}) {
  const agg = React.useMemo(() => {
    const totalCalls = skills.reduce((n, s) => n + s.calls, 0);
    const used = skills.filter((s) => s.calls > 0);
    const ranked = [...used].sort((a, b) => b.calls - a.calls);
    const neverUsed = skills.filter((s) => s.calls === 0);
    const recent = skills
      .filter((s) => s.last_used)
      .sort((a, b) => (a.last_used! < b.last_used! ? 1 : -1))
      .slice(0, 6);
    const missingCalls = missing.reduce((n, m) => n + m.calls, 0);
    return {
      totalCalls,
      usedCount: used.length,
      ranked,
      topCalls: ranked[0]?.calls ?? 0,
      neverUsed,
      recent,
      missingCalls,
    };
  }, [skills, missing]);

  if (skills.length === 0) {
    return (
      <div className="flex h-full items-center justify-center">
        <div className="flex w-full max-w-sm flex-col items-center gap-3 rounded-[20px] bg-muted/40 px-6 py-10 text-center">
          <span className="flex size-9 items-center justify-center rounded-full bg-background text-muted-foreground">
            <FolderIcon className="size-4" />
          </span>
          <p className="text-[13px] text-muted-foreground">
            No skills yet — click "Create" or "Upload archive" on the left to get started
          </p>
          <Button size="sm" variant="outline" onClick={onCreate}>
            <PlusIcon className="size-3.5" />
            Create skill
          </Button>
        </div>
      </div>
    );
  }

  const stats: { label: string; value: React.ReactNode; hint?: string }[] = [
    { label: "Total skills", value: skills.length, hint: `${agg.usedCount} have been called` },
    { label: "Total calls", value: agg.totalCalls },
    {
      label: "Unused",
      value: agg.neverUsed.length,
      hint: agg.neverUsed.length > 0 ? "never loaded by any agent" : "all used",
    },
    {
      label: "Missed calls",
      value: agg.missingCalls,
      hint: missing.length > 0 ? `${missing.length} missing ${missing.length === 1 ? "skill" : "skills"}` : "none",
    },
  ];

  return (
    <div className="mx-auto w-full max-w-3xl space-y-6">
      <div className="space-y-1">
        <h2 className="text-base font-medium">Skill library overview</h2>
        <p className="text-[13px] text-muted-foreground">
          Select a skill on the left to view details and call history, or get a quick picture of overall usage here.
        </p>
      </div>

      {/* stat cards */}
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        {stats.map((s) => (
          <div key={s.label} className="rounded-2xl bg-muted/40 p-4">
            <p className="text-2xl leading-none font-medium tabular-nums">{s.value}</p>
            <p className="mt-1 text-[11px] font-medium text-muted-foreground">{s.label}</p>
            {s.hint && <p className="mt-0.5 text-[11px] text-muted-foreground">{s.hint}</p>}
          </div>
        ))}
      </div>

      {/* call ranking */}
      <div className="space-y-2">
        <p className="text-xs font-medium text-muted-foreground">Call ranking</p>
        {agg.ranked.length === 0 ? (
          <p className="rounded-2xl bg-muted/40 px-4 py-6 text-center text-[13px] text-muted-foreground">
            No skill call records yet.
          </p>
        ) : (
          <div className="space-y-1">
            {agg.ranked.slice(0, 8).map((s) => (
              <button
                key={s.name}
                type="button"
                onClick={() => onSelect(s.name)}
                className="group flex h-8 w-full items-center gap-3 rounded-lg px-2 text-left transition-colors hover:bg-muted/50"
              >
                <span className="w-40 shrink-0 truncate font-mono text-xs" title={s.name}>
                  {s.name}
                </span>
                <span className="relative h-1.5 flex-1 overflow-hidden rounded-full bg-muted">
                  <span
                    className="absolute inset-y-0 left-0 rounded-full bg-primary/70"
                    style={{ width: `${agg.topCalls > 0 ? (s.calls / agg.topCalls) * 100 : 0}%` }}
                  />
                </span>
                <span className="w-16 shrink-0 text-right text-[11px] text-muted-foreground tabular-nums">
                  {s.calls} calls
                </span>
              </button>
            ))}
          </div>
        )}
      </div>

      <div className="grid gap-6 sm:grid-cols-2">
        {/* recent calls */}
        <div className="space-y-2">
          <p className="text-xs font-medium text-muted-foreground">Recent calls</p>
          {agg.recent.length === 0 ? (
            <p className="text-[13px] text-muted-foreground">No records yet.</p>
          ) : (
            <div className="space-y-0.5">
              {agg.recent.map((s) => (
                <button
                  key={s.name}
                  type="button"
                  onClick={() => onSelect(s.name)}
                  className="flex h-8 w-full items-center gap-2 rounded-lg px-2 text-left transition-colors hover:bg-muted/50"
                >
                  <span className="min-w-0 flex-1 truncate font-mono text-xs" title={s.name}>
                    {s.name}
                  </span>
                  <span className="shrink-0 font-mono text-[11px] text-muted-foreground tabular-nums">
                    {fmtTime(s.last_used)}
                  </span>
                </button>
              ))}
            </div>
          )}
        </div>

        {/* unused (candidates for cleanup / exposure) */}
        <div className="space-y-2">
          <p className="text-xs font-medium text-muted-foreground">
            Unused skills
            {agg.neverUsed.length > 0 && <span className="ml-1 font-normal"> ({agg.neverUsed.length})</span>}
          </p>
          {agg.neverUsed.length === 0 ? (
            <p className="text-[13px] text-muted-foreground">All skills have been called.</p>
          ) : (
            <div className="flex flex-wrap gap-1.5">
              {agg.neverUsed.map((s) => (
                <button key={s.name} type="button" onClick={() => onSelect(s.name)} title={s.name}>
                  <Badge
                    variant="outline"
                    className="max-w-[12rem] cursor-pointer truncate font-mono font-normal text-[11px] hover:bg-muted/50"
                  >
                    {s.name}
                  </Badge>
                </button>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

// ── Page ──────────────────────────────────────────────────────────────────
export default function SkillsPage() {
  const [skills, setSkills] = React.useState<SkillItem[]>([]);
  const [agents, setAgents] = React.useState<Agent[]>([]);
  const [selected, setSelected] = React.useState<Selected | null>(null);
  const [visibility, setVisibility] = React.useState<Record<string, string[]>>({});
  const [expanded, setExpanded] = React.useState<Set<string>>(new Set());

  // file editor
  const [fileContent, setFileContent] = React.useState("");
  const [fileLoading, setFileLoading] = React.useState(false);
  const [dirty, setDirty] = React.useState(false);
  const [saving, setSaving] = React.useState(false);

  // inline create — using a ref to avoid stale closure in onBlur
  const [creating, setCreating] = React.useState<Creating>(null);
  const [newEntryName, setNewEntryName] = React.useState("");
  const inlineRef = React.useRef<HTMLInputElement>(null);
  // cancelRef prevents onBlur from committing when Escape was pressed
  const cancelRef = React.useRef(false);

  // new skill dialog
  const [newOpen, setNewOpen] = React.useState(false);
  const [newName, setNewName] = React.useState("");
  const [newDesc, setNewDesc] = React.useState("");
  const [newLicense, setNewLicense] = React.useState("");
  const [newCompat, setNewCompat] = React.useState("");
  const [newInst, setNewInst] = React.useState("");
  const [newMcps, setNewMcps] = React.useState<string[]>([]);
  const [newVisibility, setNewVisibility] = React.useState<string[]>([]);
  const [mcpOptions, setMcpOptions] = React.useState<MCPServer[]>([]);
  const [creatingSkill, setCreatingSkill] = React.useState(false);
  const [uploading, setUploading] = React.useState(false);
  const uploadRef = React.useRef<HTMLInputElement>(null);

  // import skill dialog
  const [importOpen, setImportOpen] = React.useState(false);
  const [importFile, setImportFile] = React.useState<File | null>(null);
  const [importKind, setImportKind] = React.useState<"markdown" | "zip">("markdown");
  const [importMeta, setImportMeta] = React.useState<ImportMeta | null>(null);
  const [importReading, setImportReading] = React.useState(false);
  const [importOverwrite, setImportOverwrite] = React.useState(false);
  const [importing, setImporting] = React.useState(false);
  const [importError, setImportError] = React.useState<string | null>(null);
  const [importConflict, setImportConflict] = React.useState(false);
  const [importDragging, setImportDragging] = React.useState(false);
  const importRef = React.useRef<HTMLInputElement>(null);

  // skill detail — MCP edit state (optimistic, rolls back on error)
  const [detailMcps, setDetailMcps] = React.useState<string[]>([]);

  // delete confirmation
  const [pendingDelete, setPendingDelete] = React.useState<PendingDelete>(null);
  const [deleting, setDeleting] = React.useState(false);

  // Call stats: counts/last-used come back with api.skills(); selecting a skill fetches its
  // recent call details. missing = skills invoked by name that do not exist (wanted but absent).
  const [usageCalls, setUsageCalls] = React.useState<SkillCall[]>([]);
  const [usageLoading, setUsageLoading] = React.useState(false);
  const [missing, setMissing] = React.useState<MissingSkill[]>([]);

  // ── Data ──────────────────────────────────────────────────────────────────
  const load = React.useCallback(() => {
    api
      .agents()
      .then(setAgents)
      .catch(() => {
        /* keep the previous agent list when the refresh fails */
      });
    api
      .mcpServers()
      .then(setMcpOptions)
      .catch(() => {
        /* keep the previous MCP options when the refresh fails */
      });
    api
      .missingSkills()
      .then(setMissing)
      .catch(() => {
        /* keep the previous missing-skill list when the refresh fails */
      });
    api
      .skills()
      .then((ss) => {
        setSkills(ss);
        ss.forEach((s) => {
          void api
            .skillVisibility(s.name)
            .then((ids) => setVisibility((v) => ({ ...v, [s.name]: ids })))
            .catch(() => {
              /* defaults to nothing visible when the visibility read fails */
            });
        });
      })
      .catch(() => {
        /* keep the previous skill list when the refresh fails */
      });
  }, []);

  React.useEffect(() => {
    load();
  }, [load]);

  // ── Upload a .zip skill ───────────────────────────────────────────────────
  async function uploadZip(file: File, overwrite = false) {
    setUploading(true);
    try {
      const r = await api.uploadSkill(file, overwrite);
      toast.success(`Skill installed: ${r.name} (${r.files} files)`);
      load();
    } catch (e) {
      const msg = (e as Error).message;
      // offer overwrite when the skill already exists
      if (!overwrite && msg.includes("already exists")) {
        if (window.confirm(`${msg}\n\nOverwrite the skill with the same name?`)) {
          await uploadZip(file, true);
          return;
        }
      } else {
        toast.error("Upload failed: " + msg);
      }
    } finally {
      setUploading(false);
    }
  }
  function onUploadPick(e: React.ChangeEvent<HTMLInputElement>) {
    const f = e.target.files?.[0];
    e.target.value = ""; // reset so picking the same file again re-fires
    if (f) void uploadZip(f);
  }

  // ── Import a skill (.md / .markdown / .zip) ───────────────────────────────
  function resetImport() {
    setImportFile(null);
    setImportKind("markdown");
    setImportMeta(null);
    setImportReading(false);
    setImportOverwrite(false);
    setImportError(null);
    setImportConflict(false);
    setImportDragging(false);
    if (importRef.current) importRef.current.value = "";
  }

  async function prepareImport(file: File) {
    const isMarkdown = /\.(md|markdown)$/i.test(file.name) || file.type === "text/markdown";
    const isZip = /\.zip$/i.test(file.name) || file.type === "application/zip";
    if (!isMarkdown && !isZip) {
      setImportFile(null);
      setImportMeta(null);
      setImportError("Choose a .md, .markdown or .zip file.");
      return;
    }

    setImportError(null);
    setImportConflict(false);
    setImportOverwrite(false);
    setImportFile(file);
    setImportKind(isMarkdown ? "markdown" : "zip");

    if (!isMarkdown) {
      setImportMeta(null);
      return;
    }

    setImportReading(true);
    try {
      const fm = parseFrontmatter(await file.text());
      const fallback = file.name.replace(/\.(md|markdown)$/i, "");
      setImportMeta({
        name: fm.name.trim() || fallback,
        description: fm.description.trim(),
      });
    } catch {
      setImportMeta({ name: file.name.replace(/\.(md|markdown)$/i, ""), description: "" });
      setImportError("Could not read the file. Try choosing it again.");
    } finally {
      setImportReading(false);
    }
  }

  function onImportPick(e: React.ChangeEvent<HTMLInputElement>) {
    const f = e.target.files?.[0];
    e.target.value = ""; // allow re-picking the same file
    if (f) void prepareImport(f);
  }

  function onImportDragOver(e: React.DragEvent) {
    if (!e.dataTransfer.types.includes("Files")) return;
    e.preventDefault();
    e.dataTransfer.dropEffect = "copy";
    setImportDragging(true);
  }

  function onImportDragLeave(e: React.DragEvent) {
    if (e.currentTarget.contains(e.relatedTarget as Node | null)) return;
    setImportDragging(false);
  }

  function onImportDrop(e: React.DragEvent) {
    if (!e.dataTransfer.types.includes("Files")) return;
    e.preventDefault();
    setImportDragging(false);
    const f = e.dataTransfer.files?.[0];
    if (f) void prepareImport(f);
  }

  async function submitImport() {
    if (!importFile) return;
    setImporting(true);
    setImportError(null);
    try {
      const r = await api.uploadSkill(importFile, importOverwrite);
      toast.success(
        importKind === "zip" && typeof r.files === "number"
          ? `Skill imported: ${r.name} (${r.files} files)`
          : `Skill imported: ${r.name}`,
      );
      setImportOpen(false);
      resetImport();
      load();
      setSelected({ skill: r.name, path: null });
    } catch (e) {
      const msg = (e as Error).message;
      const conflict = !importOverwrite && msg.includes("already exists");
      setImportConflict(conflict);
      setImportError(conflict ? `${msg} — tick the overwrite box below and import again.` : msg);
      toast.error(`Import failed: ${msg}`);
    } finally {
      setImporting(false);
    }
  }

  const importNameError = importKind === "markdown" && importMeta ? skillNameError(importMeta.name) : null;
  const importExists = importKind === "markdown" && importMeta ? skills.some((s) => s.name === importMeta.name) : false;
  const importCanSubmit =
    !!importFile &&
    !importing &&
    !importReading &&
    (importKind === "zip" ||
      (!!importMeta && !importNameError && ((!importExists && !importConflict) || importOverwrite)));

  React.useEffect(() => {
    if (creating) {
      // Small timeout so the element is actually in the DOM before focusing
      setTimeout(() => inlineRef.current?.focus(), 20);
    }
  }, [creating]);

  // Sync detail-panel MCP state when the selected skill changes.
  React.useEffect(() => {
    if (!selected || selected.path !== null) return;
    const sk = skills.find((s) => s.name === selected.skill);
    setDetailMcps(sk?.mcps ?? []);
  }, [selected, skills]);

  // Recent calls for the selected skill (detail panel only).
  React.useEffect(() => {
    if (!selected || selected.path !== null) {
      setUsageCalls([]);
      return;
    }
    const name = selected.skill;
    setUsageLoading(true);
    api
      .skillUsage(name, 20)
      .then((calls) => setUsageCalls(calls))
      .catch(() => setUsageCalls([]))
      .finally(() => setUsageLoading(false));
  }, [selected]);

  React.useEffect(() => {
    if (!selected || selected.path === null) {
      setFileContent("");
      setDirty(false);
      return;
    }
    setFileLoading(true);
    api
      .readSkillFile(selected.skill, selected.path)
      .then((c) => {
        setFileContent(c);
        setDirty(false);
      })
      .catch(() => toast.error("Failed to read the file"))
      .finally(() => setFileLoading(false));
  }, [selected]);

  // ── Expand helpers ────────────────────────────────────────────────────────
  function toggleExpanded(key: string) {
    setExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  }
  function ensureExpanded(skill: string, dirPath: string) {
    setExpanded((prev) => {
      const next = new Set(prev);
      next.add(skill);
      if (dirPath) {
        let cur = "";
        for (const part of dirPath.split("/")) {
          cur = cur ? `${cur}/${part}` : part;
          next.add(`${skill}:${cur}`);
        }
      }
      return next;
    });
  }

  // ── Inline create ─────────────────────────────────────────────────────────
  function startCreate(skill: string, inDir: string, kind: "file" | "dir") {
    cancelRef.current = false;
    ensureExpanded(skill, inDir);
    setCreating({ skill, inDir, kind });
    setNewEntryName("");
  }

  // Use a ref snapshot so commitCreate reads the latest creating value
  // without depending on potentially stale closure state.
  const creatingRef = React.useRef<Creating>(null);
  React.useEffect(() => {
    creatingRef.current = creating;
  }, [creating]);
  const newEntryRef = React.useRef("");
  React.useEffect(() => {
    newEntryRef.current = newEntryName;
  }, [newEntryName]);

  async function commitCreate() {
    if (cancelRef.current) {
      cancelRef.current = false;
      return;
    }
    const c = creatingRef.current;
    const name = newEntryRef.current.trim();
    setCreating(null);
    setNewEntryName("");
    if (!c || !name) return;

    const fullPath = c.inDir ? `${c.inDir}/${name}` : name;
    try {
      if (c.kind === "dir") {
        await api.createSkillDir(c.skill, fullPath);
        toast.success(`Folder created: ${fullPath}`);
        ensureExpanded(c.skill, fullPath);
      } else {
        await api.writeSkillFile(c.skill, fullPath, "");
        toast.success(`File created: ${fullPath}`);
        setSelected({ skill: c.skill, path: fullPath });
        ensureExpanded(c.skill, c.inDir);
      }
      load();
    } catch (e) {
      toast.error("Create failed: " + (e as Error).message);
    }
  }

  function cancelCreate() {
    cancelRef.current = true;
    setCreating(null);
    setNewEntryName("");
  }

  async function deletePath(skill: string, path: string) {
    try {
      await api.deleteSkillPath(skill, path);
      toast.success(`Deleted: ${path}`);
      if (selected?.skill === skill && selected.path === path) setSelected(null);
      load();
    } catch (e) {
      toast.error("Delete failed: " + (e as Error).message);
    }
  }

  async function deleteSkill(name: string) {
    try {
      await api.deleteSkill(name);
      toast.success(`Skill deleted: ${name}`);
      if (selected?.skill === name) setSelected(null);
      load();
    } catch (e) {
      toast.error("Delete failed: " + (e as Error).message);
    }
  }

  async function runPendingDelete() {
    const p = pendingDelete;
    if (!p) return;
    setDeleting(true);
    try {
      if (p.kind === "skill") await deleteSkill(p.skill);
      else await deletePath(p.skill, p.path);
    } finally {
      setDeleting(false);
      setPendingDelete(null);
    }
  }

  async function saveFile() {
    if (!selected || selected.path === null) return;
    setSaving(true);
    try {
      await api.writeSkillFile(selected.skill, selected.path, fileContent);
      toast.success("Saved");
      setDirty(false);
    } catch (e) {
      toast.error("Save failed: " + (e as Error).message);
    } finally {
      setSaving(false);
    }
  }

  async function toggleSkillMcp(skillName: string, mcpName: string, mcpOn: boolean) {
    const next = mcpOn ? [...detailMcps, mcpName] : detailMcps.filter((n) => n !== mcpName);
    setDetailMcps(next);
    try {
      await api.updateSkillMeta(skillName, { mcps: next });
      toast.success(`${mcpOn ? "Linked" : "Unlinked"} "${mcpName}"`);
      load();
    } catch (e) {
      // roll back on error
      setDetailMcps(detailMcps);
      toast.error("Operation failed: " + (e as Error).message);
    }
  }

  async function toggleVisibility(skillName: string, agentId: string, agentName: string) {
    const on = (visibility[skillName] ?? []).includes(agentId);
    try {
      await api.toggleSkillVisibility(agentId, skillName, !on);
      toast.success(`${on ? "Revoked" : "Granted"} visibility to "${agentName}"`);
      const ids = await api.skillVisibility(skillName);
      setVisibility((v) => ({ ...v, [skillName]: ids }));
    } catch (e) {
      toast.error("Operation failed: " + (e as Error).message);
    }
  }

  async function createNewSkill() {
    if (!newName.trim()) {
      toast.error("Please fill in the name");
      return;
    }
    if (!newDesc.trim()) {
      toast.error("description is required");
      return;
    }
    setCreatingSkill(true);
    try {
      const name = newName.trim();
      await api.createSkill({
        name,
        description: newDesc.trim(),
        license: newLicense.trim() || undefined,
        compatibility: newCompat.trim() || undefined,
        mcps: newMcps.length ? newMcps : undefined,
        instructions: newInst.trim() || undefined,
      });
      // apply initial visibility (fire-and-forget per agent; best-effort)
      await Promise.all(newVisibility.map((id) => api.toggleSkillVisibility(id, name, true)));
      toast.success("Skill created");
      setNewOpen(false);
      setNewName("");
      setNewDesc("");
      setNewLicense("");
      setNewCompat("");
      setNewInst("");
      setNewMcps([]);
      setNewVisibility([]);
      load();
    } catch (e) {
      toast.error("Create failed: " + (e as Error).message);
    } finally {
      setCreatingSkill(false);
    }
  }

  // ── Inline input JSX helper (NOT a React component — avoids remount on re-render) ──
  // Defined as a plain function returning JSX so React never sees a new component type.
  function inlineInputJSX(indent: number) {
    return (
      <div key="__inline_create__" className="flex items-center gap-1 py-0.5 pr-2" style={{ paddingLeft: indent }}>
        {creating?.kind === "dir" ? (
          <FolderIcon className="size-3.5 shrink-0 text-muted-foreground" />
        ) : (
          <FileTextIcon className="size-3.5 shrink-0 text-muted-foreground" />
        )}
        <Input
          ref={inlineRef}
          className="h-7 flex-1 px-1.5 py-0 font-mono text-xs"
          placeholder={creating?.kind === "dir" ? "folder-name" : "filename.py"}
          value={newEntryName}
          onChange={(e) => setNewEntryName(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter") {
              cancelRef.current = false;
              void commitCreate();
            }
            if (e.key === "Escape") cancelCreate();
          }}
          onBlur={() => {
            void commitCreate();
          }}
        />
      </div>
    );
  }

  // ── Recursive tree renderer ───────────────────────────────────────────────
  function renderTree(nodes: TreeNode[], skill: string, depth: number): React.ReactNode {
    // depth+1: the skill root sits at 8px (px-2); its children indent one step
    // further in so the tree reads as nested under the skill folder.
    const baseIndent = 8 + (depth + 1) * 14;
    return nodes.map((node) => {
      if (node.type === "dir") {
        const key = `${skill}:${node.path}`;
        const open = expanded.has(key);
        return (
          <div key={node.path}>
            {/* biome-ignore lint/a11y/useSemanticElements: the row holds nested action buttons, so a <button> would nest interactive controls; the div keeps the existing layout */}
            <div
              role="button"
              tabIndex={0}
              className="group relative flex h-8 cursor-pointer select-none items-center gap-1.5 rounded-lg pr-1 text-sm transition-colors hover:bg-muted/50"
              style={{ paddingLeft: baseIndent }}
              onClick={() => toggleExpanded(key)}
              onKeyDown={(e) => {
                if (e.target !== e.currentTarget) return;
                if (e.key === "Enter" || e.key === " ") {
                  e.preventDefault();
                  toggleExpanded(key);
                }
              }}
            >
              <ChevronRightIcon className={cn("size-3.5 shrink-0 transition-transform", open && "rotate-90")} />
              {open ? (
                <FolderOpenIcon className="size-3.5 shrink-0 text-muted-foreground" />
              ) : (
                <FolderIcon className="size-3.5 shrink-0 text-muted-foreground" />
              )}
              <span className="min-w-0 flex-1 truncate" title={node.path}>
                {node.name}
              </span>
              {/* Absolute so a long name can never push the actions out of view */}
              <span className="absolute inset-y-0 right-1 hidden items-center gap-0.5 rounded-md bg-muted/70 pl-1 group-hover:flex">
                <Button
                  size="icon"
                  variant="ghost"
                  className="size-5"
                  title="New file"
                  onClick={(e) => {
                    e.stopPropagation();
                    startCreate(skill, node.path, "file");
                  }}
                >
                  <FilePlusIcon className="size-3 text-muted-foreground" />
                </Button>
                <Button
                  size="icon"
                  variant="ghost"
                  className="size-5"
                  title="New folder"
                  onClick={(e) => {
                    e.stopPropagation();
                    startCreate(skill, node.path, "dir");
                  }}
                >
                  <FolderPlusIcon className="size-3 text-muted-foreground" />
                </Button>
                <Button
                  size="icon"
                  variant="ghost"
                  className="size-5"
                  title="Delete folder"
                  onClick={(e) => {
                    e.stopPropagation();
                    setPendingDelete({ kind: "dir", skill, path: node.path });
                  }}
                >
                  <Trash2Icon className="size-3 text-destructive" />
                </Button>
              </span>
            </div>
            {open && (
              <>
                {renderTree(node.children, skill, depth + 1)}
                {creating?.skill === skill && creating.inDir === node.path && inlineInputJSX(baseIndent + 14)}
              </>
            )}
          </div>
        );
      }

      // file node
      const isSelected = selected?.skill === skill && selected.path === node.path;
      return (
        // biome-ignore lint/a11y/useSemanticElements: the row holds a nested delete button, so a <button> would nest interactive controls; the div keeps the existing layout
        <div
          key={node.path}
          role="button"
          tabIndex={0}
          className={cn(
            "group relative flex h-8 cursor-pointer select-none items-center gap-1.5 rounded-lg pr-1 text-sm transition-colors",
            isSelected ? "bg-accent text-accent-foreground" : "hover:bg-muted/60",
          )}
          style={{ paddingLeft: baseIndent + 16 }}
          onClick={() => setSelected({ skill, path: node.path })}
          onKeyDown={(e) => {
            if (e.target !== e.currentTarget) return;
            if (e.key === "Enter" || e.key === " ") {
              e.preventDefault();
              setSelected({ skill, path: node.path });
            }
          }}
        >
          <FileTextIcon
            className={cn("size-3.5 shrink-0", isSelected ? "text-accent-foreground/70" : "text-muted-foreground")}
          />
          <span className="min-w-0 flex-1 truncate font-mono text-xs" title={node.path}>
            {node.name}
          </span>
          <span
            className={cn(
              "absolute inset-y-0 right-1 hidden items-center rounded-md pl-1 group-hover:flex",
              isSelected ? "bg-accent" : "bg-muted/70",
            )}
          >
            <Button
              size="icon"
              variant="ghost"
              className="size-5"
              title="Delete file"
              onClick={(e) => {
                e.stopPropagation();
                setPendingDelete({ kind: "file", skill, path: node.path });
              }}
            >
              <Trash2Icon className="size-3 text-destructive" />
            </Button>
          </span>
        </div>
      );
    });
  }

  const selectedSkill = selected ? (skills.find((s) => s.name === selected.skill) ?? null) : null;

  return (
    <div data-content-padding="false" className="flex flex-1 flex-col overflow-hidden">
      <div className="border-border border-b px-4 py-4 lg:px-6">
        <PageHeader
          title="Skills"
          subtitle="Skill library · agentskills.io spec · visibility granted per agent"
          actions={
            // Gap list: skills agents invoke by name but missing from the library — direct evidence of what to add.
            missing.length > 0 && (
              <Popover>
                <PopoverTrigger asChild>
                  <Button size="sm" variant="outline" className="shrink-0">
                    <AlertTriangleIcon className="size-3.5 text-ochre-strong" />
                    <span className="tabular-nums">
                      {missing.length} missed {missing.length === 1 ? "call" : "calls"}
                    </span>
                  </Button>
                </PopoverTrigger>
                <PopoverContent align="end" className="w-80">
                  <p className="mb-2 text-muted-foreground text-xs">
                    Skills agents invoke by name that do not exist in the library. Sorted by invocation count.
                  </p>
                  <div className="space-y-1">
                    {missing.map((m) => (
                      <div key={m.skill} className="flex items-center gap-2 text-sm">
                        <code className="min-w-0 flex-1 truncate font-mono text-xs" title={m.skill}>
                          {m.skill}
                        </code>
                        <span className="shrink-0 text-muted-foreground text-xs tabular-nums">{m.calls} calls</span>
                        <span className="shrink-0 font-mono text-muted-foreground text-xs tabular-nums">
                          {fmtTime(m.last_used)}
                        </span>
                      </div>
                    ))}
                  </div>
                </PopoverContent>
              </Popover>
            )
          }
        />
      </div>
      <div className="flex flex-1 flex-col gap-4 overflow-y-auto px-4 py-4 lg:flex-row lg:gap-5 lg:overflow-hidden lg:px-5">
        {/* ── left file tree ── */}
        <div className="flex max-h-[45vh] w-full shrink-0 flex-col overflow-hidden rounded-[20px] bg-card lg:max-h-none lg:w-64">
          <div className="flex flex-col gap-2 border-border border-b p-3">
            <Button size="sm" variant="outline" className="w-full" onClick={() => setNewOpen(true)}>
              <PlusIcon className="size-3.5" />
              Create skill
            </Button>
            <Button size="sm" variant="outline" className="w-full" onClick={() => setImportOpen(true)}>
              <FileUpIcon className="size-3.5" />
              Import skill
            </Button>
            <input
              ref={uploadRef}
              type="file"
              accept=".zip,application/zip"
              className="hidden"
              onChange={onUploadPick}
            />
            <Button
              size="sm"
              variant="outline"
              className="w-full"
              disabled={uploading}
              onClick={() => uploadRef.current?.click()}
              title="Upload a .zip archive containing SKILL.md"
            >
              <UploadIcon className="size-3.5" />
              {uploading ? "Uploading…" : "Upload archive"}
            </Button>
          </div>
          {/* Radix viewport wraps children in a display:table div that grows with
              content — force it to block so long names truncate instead of
              widening the rows past the sidebar. */}
          <ScrollArea className="[&>[data-slot=scroll-area-viewport]>div]:!block min-h-0 flex-1">
            <div className="p-1.5">
              {skills.map((s) => {
                const isOpen = expanded.has(s.name);
                const tree = buildTree(s.files);
                const isSkillSelected = selected?.skill === s.name && selected.path === null;
                return (
                  <div key={s.name}>
                    {/* skill root node */}
                    {/* biome-ignore lint/a11y/useSemanticElements: the row holds nested action buttons, so a <button> would nest interactive controls; the div keeps the existing layout */}
                    <div
                      role="button"
                      tabIndex={0}
                      className={cn(
                        "group relative flex h-8 cursor-pointer select-none items-center gap-1.5 rounded-lg px-2 text-sm transition-colors",
                        isSkillSelected ? "bg-accent text-accent-foreground" : "hover:bg-muted/60",
                      )}
                      onClick={() => {
                        toggleExpanded(s.name);
                        setSelected({ skill: s.name, path: null });
                      }}
                      onKeyDown={(e) => {
                        if (e.target !== e.currentTarget) return;
                        if (e.key === "Enter" || e.key === " ") {
                          e.preventDefault();
                          toggleExpanded(s.name);
                          setSelected({ skill: s.name, path: null });
                        }
                      }}
                    >
                      {isSkillSelected && (
                        <span className="absolute inset-y-1.5 left-0 w-0.5 rounded-full bg-accent-foreground" />
                      )}
                      <ChevronRightIcon
                        className={cn("size-3.5 shrink-0 transition-transform", isOpen && "rotate-90")}
                      />
                      {isOpen ? (
                        <FolderOpenIcon className="size-3.5 shrink-0 text-muted-foreground" />
                      ) : (
                        <FolderIcon className="size-3.5 shrink-0 text-muted-foreground" />
                      )}
                      <span className="min-w-0 flex-1 truncate font-medium" title={s.name}>
                        {s.name}
                      </span>
                      {s.calls > 0 && (
                        <span
                          className="shrink-0 text-[11px] text-muted-foreground tabular-nums"
                          title={`Called ${s.calls} times · last ${fmtTime(s.last_used)}`}
                        >
                          {s.calls}
                        </span>
                      )}
                      <span
                        className={cn(
                          "absolute inset-y-0 right-1 hidden items-center gap-0.5 rounded-md pl-1 group-hover:flex",
                          isSkillSelected ? "bg-accent" : "bg-muted/70",
                        )}
                      >
                        <Button
                          size="icon"
                          variant="ghost"
                          className="size-5"
                          title="New file"
                          onClick={(e) => {
                            e.stopPropagation();
                            startCreate(s.name, "", "file");
                          }}
                        >
                          <FilePlusIcon className="size-3 text-muted-foreground" />
                        </Button>
                        <Button
                          size="icon"
                          variant="ghost"
                          className="size-5"
                          title="New folder"
                          onClick={(e) => {
                            e.stopPropagation();
                            startCreate(s.name, "", "dir");
                          }}
                        >
                          <FolderPlusIcon className="size-3 text-muted-foreground" />
                        </Button>
                        <Button
                          size="icon"
                          variant="ghost"
                          className="size-5"
                          title="Delete skill"
                          onClick={(e) => {
                            e.stopPropagation();
                            setPendingDelete({ kind: "skill", skill: s.name });
                          }}
                        >
                          <Trash2Icon className="size-3 text-destructive" />
                        </Button>
                      </span>
                    </div>

                    {/* expanded: recursive file tree */}
                    {isOpen && (
                      <>
                        {renderTree(tree, s.name, 0)}
                        {creating?.skill === s.name && creating.inDir === "" && inlineInputJSX(22)}
                      </>
                    )}
                  </div>
                );
              })}

              {skills.length === 0 && (
                <div className="flex flex-col items-center gap-3 px-3 py-8 text-center">
                  <span className="flex size-8 items-center justify-center rounded-lg bg-muted text-muted-foreground">
                    <FolderIcon className="size-3.5" />
                  </span>
                  <p className="text-[13px] text-muted-foreground">No skills yet — click "Create" to get started</p>
                  <Button size="sm" variant="outline" onClick={() => setNewOpen(true)}>
                    <PlusIcon className="size-3.5" />
                    Create skill
                  </Button>
                </div>
              )}
            </div>
          </ScrollArea>
        </div>

        {/* ── right panel ── */}
        <div className="flex min-h-0 flex-1 flex-col overflow-auto rounded-[20px] bg-card p-4 lg:p-5">
          {!selected && (
            <SkillsOverview
              skills={skills}
              missing={missing}
              onSelect={(name) => setSelected({ skill: name, path: null })}
              onCreate={() => setNewOpen(true)}
            />
          )}

          {selected && selected.path === null && selectedSkill && (
            <div className="max-w-5xl space-y-6">
              <div>
                <h2 className="font-medium font-mono text-base">{selectedSkill.name}</h2>
                {selectedSkill.description && (
                  <p className="mt-1.5 text-[13px] text-muted-foreground leading-relaxed">
                    {selectedSkill.description}
                  </p>
                )}
                <div className="mt-2.5 flex flex-wrap gap-2">
                  {selectedSkill.license && (
                    <Badge variant="outline" className="font-normal text-[11px]">
                      License: {selectedSkill.license}
                    </Badge>
                  )}
                  {selectedSkill.compatibility && (
                    <Badge variant="secondary" className="font-normal text-[11px]">
                      {selectedSkill.compatibility}
                    </Badge>
                  )}
                </div>
              </div>

              {/* Two columns: config (MCP/visibility) primary on the left, call stats secondary on the right.
                  Below lg they fall back to one column via flex-row-reverse — stats come first in DOM order,
                  so on narrow screens they land above the config (same top-down order as before the redesign). */}
              <div className="flex flex-col gap-6 lg:flex-row-reverse lg:items-start">
                {/* ── right: call stats ── */}
                <div className="space-y-2 lg:w-80 lg:shrink-0">
                  <p className="text-xs font-medium text-muted-foreground">Call stats</p>
                  <div className="grid grid-cols-2 gap-2">
                    <div className="rounded-2xl bg-muted/40 p-3">
                      <p className="text-lg font-medium tabular-nums">{selectedSkill.calls}</p>
                      <p className="text-[11px] text-muted-foreground">Total calls</p>
                    </div>
                    <div className="rounded-2xl bg-muted/40 p-3">
                      <p className="text-lg font-medium tabular-nums">{selectedSkill.tasks}</p>
                      <p className="text-[11px] text-muted-foreground">Tasks covered</p>
                    </div>
                    <div className="col-span-2 rounded-2xl bg-muted/40 p-3">
                      <p
                        className="truncate font-mono text-[13px] tabular-nums"
                        title={fmtTime(selectedSkill.last_used)}
                      >
                        {fmtTime(selectedSkill.last_used)}
                      </p>
                      <p className="text-[11px] text-muted-foreground">Last called</p>
                    </div>
                  </div>
                  {selectedSkill.usage_agents.length > 0 && (
                    <div className="flex flex-wrap items-center gap-1">
                      <span className="text-[11px] text-muted-foreground">Called by:</span>
                      {selectedSkill.usage_agents.map((k) => (
                        <Badge key={k} variant="outline" className="font-mono font-normal">
                          {k}
                        </Badge>
                      ))}
                    </div>
                  )}
                  {usageLoading ? (
                    <p className="text-[13px] text-muted-foreground">Loading call details…</p>
                  ) : usageCalls.length > 0 ? (
                    <div className="rounded-2xl bg-muted/40">
                      <div className="border-border border-b px-3 py-2 text-[11px] font-medium text-muted-foreground">
                        Last {usageCalls.length} calls
                      </div>
                      <div className="max-h-56 overflow-y-auto">
                        {usageCalls.map((c, i) => (
                          <div
                            key={`${c.ts}-${i}`}
                            className="flex items-center gap-2 border-border border-b px-3 py-1.5 text-[11px] last:border-b-0"
                          >
                            <span className="font-mono text-muted-foreground tabular-nums">{fmtTime(c.ts)}</span>
                            <Badge variant="outline" className="font-mono font-normal">
                              {c.agent_key || "—"}
                            </Badge>
                            <span className="ml-auto text-muted-foreground tabular-nums">
                              {c.task_id > 0 ? `Task #${c.task_id}` : c.session_id ? "Chat session" : "—"}
                            </span>
                          </div>
                        ))}
                      </div>
                    </div>
                  ) : (
                    <p className="text-[13px] text-muted-foreground">No call records yet.</p>
                  )}
                </div>

                {/* ── left: linked MCP + visibility ── */}
                <div className="space-y-6 lg:min-w-0 lg:flex-1">
                  <div className="space-y-2">
                    <div className="flex flex-wrap items-baseline gap-1.5">
                      <p className="text-xs font-medium text-muted-foreground">Linked MCP</p>
                      <span className="text-[11px] text-muted-foreground">
                        (tools are disclosed/unlocked only when the skill loads)
                      </span>
                    </div>
                    {mcpOptions.length === 0 ? (
                      <p className="text-[13px] text-muted-foreground">
                        No MCP servers yet; add one on the "MCP" page.
                      </p>
                    ) : (
                      <div className="flex flex-wrap gap-x-4 gap-y-2">
                        {mcpOptions.map((m) => (
                          <label
                            key={m.id}
                            htmlFor={`skill-detail-mcp-${m.id}`}
                            className="flex cursor-pointer items-center gap-2 text-sm"
                          >
                            <Checkbox
                              id={`skill-detail-mcp-${m.id}`}
                              checked={detailMcps.includes(m.name)}
                              onCheckedChange={(on) => toggleSkillMcp(selectedSkill.name, m.name, !!on)}
                            />
                            {m.name}
                          </label>
                        ))}
                      </div>
                    )}
                  </div>

                  <div className="space-y-2">
                    <p className="text-xs font-medium text-muted-foreground">Visibility (granted per agent)</p>
                    <div className="space-y-2">
                      {agents.map((a) => (
                        <label
                          key={a.key}
                          htmlFor={`skill-detail-vis-${a.key}`}
                          className="flex cursor-pointer items-center gap-2 text-sm"
                        >
                          <Checkbox
                            id={`skill-detail-vis-${a.key}`}
                            checked={(visibility[selectedSkill.name] ?? []).includes(a.id)}
                            onCheckedChange={() => toggleVisibility(selectedSkill.name, a.id, a.name)}
                          />
                          {a.name}
                        </label>
                      ))}
                      {agents.length === 0 && <span className="text-[13px] text-muted-foreground">(no agents)</span>}
                    </div>
                  </div>
                </div>
              </div>
            </div>
          )}

          {selected && selected.path !== null && (
            <div className="flex h-full flex-col gap-3">
              <div className="flex items-center gap-2 border-border border-b pb-3 text-[11px] text-muted-foreground">
                <span className="font-medium text-foreground">{selected.skill}</span>
                <span>/</span>
                <span className="truncate font-mono">{selected.path}</span>
                <Button size="sm" className="ml-auto shrink-0" onClick={saveFile} disabled={!dirty || saving}>
                  {saving ? "Saving…" : "Save"}
                </Button>
              </div>
              {fileLoading ? (
                <p className="text-[13px] text-muted-foreground">Loading…</p>
              ) : (
                <Textarea
                  className="flex-1 resize-none font-mono text-[13px] leading-relaxed"
                  value={fileContent}
                  onChange={(e) => {
                    setFileContent(e.target.value);
                    setDirty(true);
                  }}
                />
              )}
            </div>
          )}
        </div>
      </div>

      {/* ── import skill dialog ── */}
      <Dialog
        open={importOpen}
        onOpenChange={(o) => {
          setImportOpen(o);
          if (!o) resetImport();
        }}
      >
        <DialogContent
          className={cn("max-w-lg sm:max-w-lg", importDragging && "ring-2 ring-primary/30")}
          onDragOver={onImportDragOver}
          onDragLeave={onImportDragLeave}
          onDrop={onImportDrop}
        >
          <DialogHeader>
            <DialogTitle>Import skill</DialogTitle>
            <DialogDescription>
              Bring in a single markdown skill or a .zip archive exported from another library.
            </DialogDescription>
          </DialogHeader>

          <input ref={importRef} type="file" accept=".md,.markdown,.zip" className="hidden" onChange={onImportPick} />

          <div className="space-y-3">
            <button
              type="button"
              onClick={() => importRef.current?.click()}
              aria-label="Choose a skill file to import"
              className={cn(
                "flex w-full flex-col items-center justify-center gap-1.5 rounded-[20px] border border-dashed px-4 py-7 text-center transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/50",
                importDragging ? "border-primary bg-accent" : "border-border bg-muted/20 hover:bg-muted/40",
              )}
            >
              <span
                className={cn(
                  "flex size-9 items-center justify-center rounded-lg",
                  importDragging ? "bg-primary/15 text-primary" : "bg-muted text-muted-foreground",
                )}
              >
                <UploadIcon className="size-4" />
              </span>
              <span className="font-medium text-[13px]">
                {importDragging ? "Drop to import" : "Drop a file here, or click to browse"}
              </span>
              <span className="text-[11px] text-muted-foreground">Markdown (.md, .markdown) or archive (.zip)</span>
            </button>

            {importFile && (
              <div className="rounded-2xl bg-muted/40 p-3">
                <div className="flex items-start gap-2">
                  <FileTextIcon className="mt-0.5 size-4 shrink-0 text-muted-foreground" />
                  <div className="min-w-0 flex-1">
                    <p className="truncate font-medium text-[13px]" title={importFile.name}>
                      {importFile.name}
                    </p>
                    <p className="text-[11px] text-muted-foreground tabular-nums">{fmtBytes(importFile.size)}</p>
                  </div>
                  <Button
                    size="icon-sm"
                    variant="ghost"
                    className="-mt-1 -mr-1"
                    aria-label="Remove selected file"
                    disabled={importing}
                    onClick={resetImport}
                  >
                    <XIcon />
                  </Button>
                </div>

                {importKind === "zip" && (
                  <p className="mt-2 border-border border-t pt-2 text-[11px] text-muted-foreground leading-relaxed">
                    The archive's SKILL.md sets the skill name and its files; contents are installed as-is.
                  </p>
                )}
                {importKind === "markdown" && importReading && (
                  <p className="mt-2 border-border border-t pt-2 text-[11px] text-muted-foreground">
                    Reading frontmatter…
                  </p>
                )}
                {importKind === "markdown" && !importReading && importMeta && (
                  <dl className="mt-2 space-y-1.5 border-border border-t pt-2">
                    <div className="flex gap-3">
                      <dt className="w-24 shrink-0 text-[11px] text-muted-foreground leading-5">Skill name</dt>
                      <dd className="min-w-0 flex-1 truncate font-mono text-xs leading-5" title={importMeta.name}>
                        {importMeta.name}
                      </dd>
                    </div>
                    <div className="flex gap-3">
                      <dt className="w-24 shrink-0 text-[11px] text-muted-foreground leading-5">Description</dt>
                      <dd
                        className={cn(
                          "min-w-0 flex-1 text-[13px] leading-5",
                          !importMeta.description && "text-muted-foreground",
                        )}
                      >
                        {importMeta.description || "No description"}
                      </dd>
                    </div>
                    <div className="flex gap-3">
                      <dt className="w-24 shrink-0 text-[11px] text-muted-foreground leading-5">Target</dt>
                      <dd className="min-w-0 flex-1 truncate font-mono text-xs leading-5">{`skills/${importMeta.name}`}</dd>
                    </div>
                  </dl>
                )}

                {importKind === "markdown" && importNameError && (
                  <p
                    role="alert"
                    className="mt-2 flex items-start gap-1.5 border-border border-t pt-2 text-[11px] text-destructive leading-relaxed"
                  >
                    <AlertTriangleIcon className="mt-0.5 size-3 shrink-0" />
                    <span>{importNameError}</span>
                  </p>
                )}
              </div>
            )}

            {importFile && (importKind === "zip" || importExists || importConflict) && (
              <div className="rounded-2xl bg-muted/40 p-3">
                <label htmlFor="import-overwrite" className="flex cursor-pointer items-start gap-2">
                  <Checkbox
                    id="import-overwrite"
                    className="mt-0.5"
                    checked={importOverwrite}
                    onCheckedChange={(on) => setImportOverwrite(on === true)}
                    disabled={importing}
                  />
                  <span className="space-y-0.5">
                    <span className="block font-medium text-[13px]">
                      {importKind === "zip"
                        ? "Overwrite if the skill already exists"
                        : `Overwrite existing skill ${importMeta?.name}`}
                    </span>
                    <span className="block text-[11px] text-muted-foreground leading-relaxed">
                      {importKind === "zip"
                        ? "Off by default. If the archive's skill is already installed, the import stops instead of replacing it."
                        : "Tick to replace the existing directory and its files. This cannot be undone."}
                    </span>
                  </span>
                </label>
              </div>
            )}

            {importError && (
              <div
                role="alert"
                className="flex items-start gap-2 rounded-2xl bg-accent px-3 py-2 text-[12px] text-accent-foreground leading-relaxed"
              >
                <AlertTriangleIcon className="mt-0.5 size-3.5 shrink-0" />
                <span>{importError}</span>
              </div>
            )}
          </div>

          <DialogFooter>
            <Button
              variant="outline"
              onClick={() => {
                setImportOpen(false);
                resetImport();
              }}
              disabled={importing}
            >
              Cancel
            </Button>
            <Button onClick={() => void submitImport()} disabled={!importCanSubmit}>
              {importing ? "Importing…" : "Import skill"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* ── delete confirmation ── */}
      <AlertDialog
        open={!!pendingDelete}
        onOpenChange={(o) => {
          if (!o) setPendingDelete(null);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {pendingDelete?.kind === "skill" && `Delete skill "${pendingDelete.skill}"?`}
              {pendingDelete?.kind === "dir" && `Delete folder "${pendingDelete.path}"?`}
              {pendingDelete?.kind === "file" && `Delete file "${pendingDelete.path}"?`}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {pendingDelete?.kind === "skill"
                ? "This deletes all of the skill's files, MCP links and visibility config. This action cannot be undone."
                : pendingDelete?.kind === "dir"
                  ? "This also deletes all files under the folder. This action cannot be undone."
                  : "This action cannot be undone."}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={deleting}>Cancel</AlertDialogCancel>
            <AlertDialogAction
              disabled={deleting}
              onClick={(e) => {
                e.preventDefault();
                void runPendingDelete();
              }}
            >
              {deleting ? "Deleting…" : "Delete"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* ── create skill dialog ── */}
      <Sheet open={newOpen} onOpenChange={setNewOpen}>
        <SheetContent side="right" className="flex w-full flex-col gap-0 data-[side=right]:sm:max-w-xl">
          <SheetHeader className="px-4 pt-4">
            <SheetTitle>Create skill</SheetTitle>
          </SheetHeader>
          <Tabs defaultValue="basic" className="flex min-h-0 flex-1 flex-col">
            <TabsList className="mx-4 mt-3 shrink-0 justify-start">
              <TabsTrigger value="basic">Basics</TabsTrigger>
              <TabsTrigger value="mcp">
                Linked MCP
                {newMcps.length > 0 && (
                  <span className="ml-1.5 rounded-full bg-primary px-1.5 py-0.5 text-[10px] text-primary-foreground leading-none">
                    {newMcps.length}
                  </span>
                )}
              </TabsTrigger>
              <TabsTrigger value="visibility">
                Visibility
                {newVisibility.length > 0 && (
                  <span className="ml-1.5 rounded-full bg-primary px-1.5 py-0.5 text-[10px] text-primary-foreground leading-none">
                    {newVisibility.length}
                  </span>
                )}
              </TabsTrigger>
            </TabsList>

            {/* basics */}
            <TabsContent
              value="basic"
              className="flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto px-4 pt-4 pb-4 data-[state=inactive]:hidden"
            >
              <div className="grid gap-1.5">
                <Label htmlFor="sk-name">
                  Name <span className="text-destructive">*</span>
                </Label>
                <Input
                  id="sk-name"
                  placeholder="sqli-deepdive"
                  value={newName}
                  onChange={(e) => setNewName(e.target.value)}
                />
                <p className="text-[11px] text-muted-foreground">
                  Lowercase letters / digits / hyphens, 1–64 characters
                </p>
              </div>
              <div className="grid gap-1.5">
                <Label htmlFor="sk-desc">
                  Description <span className="text-destructive">*</span>
                </Label>
                <Textarea
                  id="sk-desc"
                  rows={2}
                  className="resize-none"
                  placeholder="What this skill does and when to use it."
                  value={newDesc}
                  onChange={(e) => setNewDesc(e.target.value)}
                />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div className="grid gap-1.5">
                  <Label>license</Label>
                  <Input
                    placeholder="MIT / Proprietary"
                    value={newLicense}
                    onChange={(e) => setNewLicense(e.target.value)}
                  />
                </div>
                <div className="grid gap-1.5">
                  <Label>compatibility</Label>
                  <Input
                    placeholder="Requires sqlmap, python3"
                    value={newCompat}
                    onChange={(e) => setNewCompat(e.target.value)}
                  />
                </div>
              </div>
              <div className="flex min-h-0 flex-1 flex-col gap-1.5">
                <Label htmlFor="sk-inst">
                  Body <span className="font-normal text-[11px]">(skeleton generated automatically when empty)</span>
                </Label>
                <Textarea
                  id="sk-inst"
                  className="min-h-40 flex-1 resize-none font-mono text-sm leading-relaxed"
                  placeholder={
                    "## How to run\n\n1. Probe for errors first\n2. Distinguish blind injection types\n\nScripts go in the scripts/ directory."
                  }
                  value={newInst}
                  onChange={(e) => setNewInst(e.target.value)}
                />
              </div>
            </TabsContent>

            {/* linked MCP */}
            <TabsContent value="mcp" className="overflow-y-auto px-4 pt-4 pb-4 data-[state=inactive]:hidden">
              <p className="mb-3 text-[13px] text-muted-foreground">
                The selected MCP's tools are disclosed and unlocked only when the skill loads.
              </p>
              {mcpOptions.length === 0 ? (
                <p className="text-[13px] text-muted-foreground">No MCP servers yet; add one on the "MCP" page.</p>
              ) : (
                <div className="flex flex-col gap-2">
                  {mcpOptions.map((m) => (
                    <label
                      key={m.id}
                      htmlFor={`skill-new-mcp-${m.id}`}
                      className="flex cursor-pointer items-center gap-2 text-sm"
                    >
                      <Checkbox
                        id={`skill-new-mcp-${m.id}`}
                        checked={newMcps.includes(m.name)}
                        onCheckedChange={(on) =>
                          setNewMcps((cur) => (on ? [...cur, m.name] : cur.filter((n) => n !== m.name)))
                        }
                      />
                      {m.name}
                    </label>
                  ))}
                </div>
              )}
            </TabsContent>

            {/* visibility */}
            <TabsContent value="visibility" className="overflow-y-auto px-4 pt-4 pb-4 data-[state=inactive]:hidden">
              <p className="mb-3 text-[13px] text-muted-foreground">
                The selected agents will see this skill once it is created.
              </p>
              {agents.length === 0 ? (
                <p className="text-[13px] text-muted-foreground">(no agents)</p>
              ) : (
                <div className="flex flex-col gap-2">
                  {agents.map((a) => (
                    <label
                      key={a.key}
                      htmlFor={`skill-new-vis-${a.key}`}
                      className="flex cursor-pointer items-center gap-2 text-sm"
                    >
                      <Checkbox
                        id={`skill-new-vis-${a.key}`}
                        checked={newVisibility.includes(a.id)}
                        onCheckedChange={(on) =>
                          setNewVisibility((cur) => (on ? [...cur, a.id] : cur.filter((id) => id !== a.id)))
                        }
                      />
                      {a.name}
                    </label>
                  ))}
                </div>
              )}
            </TabsContent>
          </Tabs>

          <SheetFooter className="flex-row justify-end gap-2 border-t px-4 py-3">
            <Button variant="outline" onClick={() => setNewOpen(false)}>
              Cancel
            </Button>
            <Button onClick={createNewSkill} disabled={creatingSkill}>
              {creatingSkill ? "Creating…" : "Create"}
            </Button>
          </SheetFooter>
        </SheetContent>
      </Sheet>
    </div>
  );
}
