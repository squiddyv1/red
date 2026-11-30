# Frontend refactoring analysis — `web/src`

Read-only analysis of the Next.js + TypeScript frontend (`web/`), scope limited to `web/src`
(excluding `node_modules`, `out`, `.ui-artifacts`, generated files). No source file was modified;
this report is the only artifact written.

Date: 2026-11-30 · Analysis base: working tree as-is · 195 files, 56,013 lines under `web/src`.

---

## 0. Baseline

### TypeScript

```
$ cd web && npx tsc --noEmit -p tsconfig.json 2>&1 | tail -40
(no output; exit status 0)
```

The tree is type-clean. **Any type error introduced by a refactor is a real regression, not
pre-existing noise.** This is the strongest available guard rail for the mechanical findings below.

### Biome

```
$ cd web && npx biome check src 2>&1 | tail -40
Checked 131 files in 1393ms. No fixes applied.
Found 172 errors.
Found 141 warnings.
Found 722 infos.
check ━━━ Some errors were emitted while running checks.
```

(131 files, not 186: `biome.json` excludes `src/components/ui` and `src/components/calendar`.)

Breakdown of the 172 errors — 91 of them are purely mechanical (fixable in one commit):

| Category | Count | Notes |
|---|---|---|
| `format` (files that would be reformatted) | 64 | `lineWidth: 120`; whole-file diffs |
| `assist/source/organizeImports` | 27 | import group ordering |
| `lint/style/useTemplate` | 103 (warn/info tier) | mostly `"a" + b` string concat |
| `lint/nursery/useSortedClasses` | 618 (info) | tailwind class order, `level: "on"` |
| `lint/style/noNestedTernary` | 60 (warn) | worst: `intercept`/`findings`/`tasks` pages |
| `lint/suspicious/noUnnecessaryConditions` | 25 | e.g. `if (approvalFocus.state \|\| ...)` — always truthy |
| `lint/suspicious/noEmptyBlockStatements` | 22 | every one is a `catch {}` swallow |
| `lint/nursery/noFloatingPromises` | 20 | `intercept/page.tsx` (7), `intercept/assets` (4), `agent-editor` (5) |
| `lint/suspicious/noArrayIndexKey` | 12 | |
| `lint/suspicious/noExplicitAny` | 9 | see W16 |
| `lint/style/noNonNullAssertion` | 9 | see W17/W13 |
| `lint/correctness/noUnusedImports` / `noUnusedVariables` | 8 / 7 | dead local code, see W14 |

Two consequences worth stating up front:

1. **Do not "fix the baseline" and refactor in the same pass.** 64 whole-file format diffs would
   bury every semantic change in review. Land `biome check --write` first (or not at all), then refactor.
2. Biome's `useExhaustiveDependencies` only fires 3 times, and each time it asks to *remove* deps
   (`llm-records/page.tsx:195,200`, `logs/page.tsx:128`) where the deps are the trigger. There is no
   missing-dependency backlog — the effect problems are of a different kind (W18).

### Existing test harness (usable as the refactor safety net)

```
$ node --test src/lib/*.test.mjs
# tests 7 / # pass 7 / # fail 0
```

Plus `NEXT_PUBLIC_MOCK=1` (`src/lib/mock/enabled.ts:3`) runs the entire UI against
`src/lib/mock/{data,handler}.ts` with no backend. **That is the verification harness to use** for
every UI-touching change below; see §Verification.

---

## 1. Findings

| ID | Title | Files:lines | Kind | Effort | Risk | Value |
|---|---|---|---|---|---|---|
| W1 | `SessionsTab` is one 1,727-line component | `tasks/detail/_tabs/sessions-tab.tsx:481-2208` | oversized component | L | low | high |
| W2 | `tasks/page.tsx` holds 4 large panels inline | `function/tasks/page.tsx:307-3476` | oversized page | M | low | high |
| W3 | Five other pages > 1,000 lines with single giant components | `findings/page.tsx`, `dashboard/page.tsx`, `overview-tab.tsx`, `skills/page.tsx`, `assets/page.tsx` | oversized pages | M | low | med |
| W4 | `SortableTaskHead` duplicates the existing `SortableHead` | `tasks/page.tsx:1021-1068` vs `components/ui/sortable-head.tsx:14-60` | duplicated UI | S | low | high |
| W5 | 20+ copies of `fmtBytes` / `fmtTokens` / `fmtTime` / `statusTone` | 12 files (list in §W5) | duplicated utils | S | low | high |
| W6 | `mergeBySeq` re-implements the tested `mergeActivities` | `sessions-tab.tsx:154-166` vs `lib/activity-merge.ts:5` | duplicated logic | S | low | med |
| W7 | Chat composer + attachment chips duplicated in the sessions tab | `chat/page.tsx:147-280` vs `sessions-tab.tsx:1914-1990` | duplicated UI | M | low | high |
| W8 | Table loading/empty row markup repeated in 9 tables | 9 files, 10 sites | duplicated UI | S | low | med |
| W9 | 178 `(e as Error).message` sites; no error helper; 22 silent catches | all pages | duplicated error handling | S | low | high |
| W10 | 29 hand-rolled `setInterval` pollers, no `usePolling`; load/finally boilerplate in ~15 pages | `hooks/` has no data hook | duplicated effect logic | M | med | high |
| W11 | `lib/api.ts` is a single 249-method, 1,316-line object | `lib/api.ts:236-1316` | structural | M | med | med |
| W12 | Four separate "stat tile" implementations | `notify/_components/stat-tile.tsx`, `dashboard/page.tsx:504-587`, `findings/page.tsx:754-847`, `overview-tab.tsx:82-104` | duplicated UI | S | low | med |
| W13 | Dead files: 6 modules (~730 lines) + 17 unused `ui/` primitives (2,078 lines) | see §W13 | dead code | S | low | high |
| W14 | Dead / over-exported symbols and props | see §W14 | dead code | S | low | med |
| W15 | 16 dependencies not reachable from `src` | `package.json` | dead deps | S | low | med |
| W16 | The only `any`s: JSON-Schema handling in the tools page (+ 3 in `types.ts`); 8 inert `eslint-disable` directives | `system/tools/page.tsx:58-120`, `lib/types.ts:1244-1349` | type safety | S | low | med |
| W17 | Non-null assertions on `ChartConfig. *color*` | `dashboard/page.tsx:700,706,712` | type safety | S | low | med |
| W18 | Page-reset effects and ref-mirroring effects that should be derived | 5 files (+`skills/page.tsx:456-458`) | state smell | S | low | med |
| W19 | Raw NUL bytes inside a template literal | `components/exploration-graph.tsx:162` | hygiene | S | low | low |
| W20 | The only direct `fetch()` bypasses the API client (and its 401 handling) | `system/logs/page.tsx:88-92` | duplicated API path | S | low | med |
| W21 | Preference option lists hard-coded five times over unused constants | `_components/sidebar/layout-controls.tsx:142-262`, `lib/preferences/layout.ts:2-34` | duplication | S | low | low |

**Negative result — prop drilling:** no prop chain deeper than 3 levels exists. The widest surface is
`FindingsTable` (17 props, `findings-table.tsx:91-112`) but it is a single hop from
`findings/page.tsx:777-793`. The real smell there is the *width* of the prop object, not drilling;
see W3 and W18. Reporting it as a drill would be a fabricated finding.

---

## 2. Findings in detail

### W1 — `SessionsTab` is one 1,727-line component

**Evidence.** `src/app/(main)/function/tasks/detail/_tabs/sessions-tab.tsx`

| Region | Lines | What it is |
|---|---|---|
| module-level helpers/types | 76-480 | ~400 lines of pure functions (`fmtTokens`, `intentToSession`, `statusIcon`, …) |
| `SessionsTab` body — state | 481-660 | **28** `useState` + **10** `useRef` in one function |
| `SessionsTab` body — data/SSE | 661-1120 | `patchStore`, `loadSession`, `loadEarlier`, 9 `useEffect`s, the SSE dispatcher |
| `SessionsTab` body — derived | 1120-1566 | 20 `useMemo`/`useCallback` |
| `SessionsTab` body — JSX | 1567-2208 | 641 lines of JSX in one `return` |

Every state transition of the whole tab lives in one closure, which is why the SSE effect at
`878-1050` (172 lines) has to reach into eight refs to stay correct:

```ts
// sessions-tab.tsx:649-660
const snapshotRef = React.useRef(0);            // task-level snapshot cursor → SSE since=
const esRef = React.useRef<EventSource | null>(null);
const activeKeyRef = React.useRef(mainSessionKey(0));
const reqTokenRef = React.useRef<Record<string, number>>({});
const loadingKeysRef = React.useRef<Set<string>>(new Set());
```

**Proposed change** (file-per-concern, same directory):

1. `_tabs/sessions/use-session-history.ts` — `patchStore`, `loadSession`, `loadEarlier`, the SSE
   effect, `store`/`sseLive`/`snapshotRef`/request tokens. Input `{ taskId }`, output
   `{ store: SessionStore, sseLive, loadSession, loadEarlier, patchStore }`. This is the only
   genuinely stateful part and it is already written as a self-contained machine.
2. `_tabs/sessions/session-list-pane.tsx` — JSX `1579-1735` (`listOpen` header + `ScrollArea` +
   role grouping + worker "load older"). Props: `grouped`, `activeId`, `sessionMeta`, `onSelect`,
   `open`, `onToggleOpen`, `intentsHasMore`, `onLoadOlder`.
3. `_tabs/sessions/session-transcript-pane.tsx` — JSX `1736-2207` (header, `Transcript`,
   `SideQuestionWorkspace`, composer). Props: `session`, `activity`, `isMain`, … (see W7 — the
   composer half of this block should not be duplicated at all).
4. `_tabs/sessions/session-model.ts` — the pure module-level helpers `76-480`, keeping
   `fmtTokens`/`fmtBytes` deleted in favour of `lib/format.ts` (W5).

Sessions-tab then becomes ~150 lines of wiring. Note the file is *already* internally layered by the
`// ── store helpers ──`, `// ── first load + single task SSE ──`, `// ── worker (intent) session list ──`
section comments — those boundaries are the extraction seams; nothing has to be redesigned.

**Behavior-preserving verification**

- `npx tsc --noEmit` must stay at exit 0; the hook's public type is the current closure's, so any
  missed ref shows up as a compile error, not a runtime bug.
- Manual, with `NEXT_PUBLIC_MOCK=1 npm run dev` → `/function/tasks/detail?id=t-acme-web` → Sessions tab:
  1. open the tab (latest page loads, "Live" pill green),
  2. scroll the transcript to the top (older page prepends, no duplicate rows, no gap),
  3. switch main → planner → a worker session and back (each keeps its own scroll/unread state),
  4. kill/restore the SSE (devtools → offline) → "Reconnecting" appears, then recovers,
  5. send a message from the main composer (round-trip renders).
- The merge semantics have unit tests once W6 is done — run `node --test src/lib/*.test.mjs`.

---

### W2 — `tasks/page.tsx` holds four large panels inline

**Evidence.** `src/app/(main)/function/tasks/page.tsx` (3,476 lines; no `_components/` directory
exists next to it, unlike `findings/`):

| Function | Lines | Size |
|---|---|---|
| `TasksPage` | 307-1019 | 713 |
| `TaskArchivesPanel` | 1651-2014 | 364 |
| `CategoryManagementSheet` | 2742-3064 | 323 |
| `CreateTaskSheet` | 3065-3476 | 412 |
| 8 dialogs (`ArchiveConfirmDialog`, `DeleteTaskDialog`, `MoveTasksCategoryDialog`, `BulkDeleteTasksDialog`, `SourceTaskPicker`, `CategoryPicker`, …) | 1478-2741 | ~1,260 |

`CreateTaskSheet` alone owns 30 `useState` (files, LLM profile chain, intercept rules,
credentials, template seed, company picker, category picker) and is only reachable from one place.

**Proposed change.** Create `tasks/_components/` and move, verbatim:

- `archive-panel.tsx` ← `TaskArchivesPanel` + its 6 helpers (`archiveStateLabel`,
  `FormatArchiveBytes`, `archiveCompressionLabel`, `archiveDataTotal`, `archiveDate`,
  `ArchiveDeleteDialog`) at `1478-2014`.
- `category-management-sheet.tsx` ← `2742-3064` + `DraggableCategoryTask`/`CategoryTaskDragPreview`.
- `create-task-sheet.tsx` ← `3065-3476` + `appendUploads`/`UPLOAD_MARKER`/`CaptionRow`
  (only the sheet uses them).
- `task-dialogs.tsx` ← the delete/move/bulk/archive-confirm dialogs `2035-2441`.
- `task-table.tsx` ← `TaskRow`, `SortableTaskHead` (replaced per W4), `TaskNameEditor`,
  `TaskPinAction`, `TaskControlButton`, `taskDuration`/`compareTasks`.

`TasksPage` keeps: filter/sort state, the poll loop, selection, and the toolbar.

**Behavior-preserving verification.** `tsc` clean; then in mock mode `/function/tasks`:
create a task (with an upload + an intercept rule), rename inline, pin, pause/resume, drag a task
between categories, bulk-delete with all four delete options, archive + restore + permanent-delete
from the archives panel. Compare against the pre-refactor build side by side (two tabs, same
scenario). No API call shape changes — this is pure code motion, so a diff of
`git diff --stat` plus `tsc` is 90% of the assurance.

---

### W3 — Five other pages > 1,000 lines with a single giant component

**Evidence** (component spans measured by brace depth):

| File | Lines | Giant component | Render starts | Extraction targets |
|---|---|---|---|---|
| `function/findings/page.tsx` | 1,263 | `FindingsPage` 131-1263 | 818 | stat bar 754-847 → `_components/findings-stats.tsx`; filter/toolbar 845-1000 → `findings-toolbar.tsx`; export dialog 1180-1263 → `findings-export-dialog.tsx`; deepen dialog ~1120-1180 |
| `dashboard/page.tsx` | 1,211 | `DashboardPage` 132-1211 | 496 | 5 stat cards 504-587 → `_components/stat-row.tsx`; LLM token panel 589-846 (257 lines) → `token-usage-panel.tsx`; activity/findings row 847-955; task table 956-1043; asset/status/intercept row 1044-1211 |
| `tasks/detail/_tabs/overview-tab.tsx` | 1,322 | `OverviewTab` 106-1068 | 435 | goals 453-574 → `overview/goals-card.tsx`; constraints 575-736 → `constraints-card.tsx`; token usage 737-807 → `token-usage-card.tsx`; test scope 808-893 → `scope-card.tsx`; work set 894-1042 → `work-set-card.tsx`; `TaskInterceptRulesCard` 1069-1322 is already separate |
| `system/skills/page.tsx` | 1,127 | `SkillsPage` 296-1127 | 703 | `SkillsOverview` 147-295 (stat cards/ranking) is already a component — move to file; `SkillFileTree` 737-835; `SkillDetailPanel` 836-985; `NewSkillDialog` 1015-1127 |
| `function/assets/page.tsx` | 1,216 | `AssetsPage` 110-811 | ~380 | the three company dialogs 975-1216 are already separate functions — move to `_components/`; the tabs (assets / companies / scope) each → `assets-table.tsx`, `companies-panel.tsx`, `scope-panel.tsx` |

Note `OverviewTab` re-renders all six cards on every poll tick (`403`) because the poll state lives in
the top component; splitting immediately lets each card memoize.

**Behavior-preserving verification.** Per page: `tsc` clean, then walk the page in mock mode and
compare visual output + network calls (devtools → Network, filter `/api`) before/after. Capture the
request list for one poll cycle in both builds; the sets must be identical (same count, same paths).

---

### W4 — `SortableTaskHead` duplicates the existing shared `SortableHead`

**Evidence.** `components/ui/sortable-head.tsx:14-60` already exports a generic sortable header and
is used by exactly one caller (`traffic/page.tsx:40`). `tasks/page.tsx` carries its own copy:

```ts
// tasks/page.tsx:1021-1027
function taskSortIcon(active: boolean, direction: SortDirection) {
  if (!active) {
    return <ArrowUpDownIcon className="size-3.5 opacity-40 transition-opacity group-hover/sort:opacity-100" />;
  }
  if (direction === "asc") return <ArrowUpIcon className="size-3.5" />;
  return <ArrowDownIcon className="size-3.5" />;
}

// tasks/page.tsx:1029-1068
function SortableTaskHead({ field, label, activeField, direction, align = "left", className, onSort }: {...}) {
```

`SortableTaskHead` is character-for-character the same as `SortableHead` (`aria-sort` computation,
`actionLabel` strings, button classes, `group-hover/sort:opacity-100`) except
`activeField: TaskSortField` vs `activeField: Field | null` and the inlined icon. Note
`SortableHead` accepts `activeField: Field | null` — the *looser* type, so the call sites type-check
unchanged.

**Proposed change.** Delete `taskSortIcon` + `SortableTaskHead`; import
`SortableHead` from `@/components/ui/sortable-head` and rename the tag at its 4 call sites
(`tasks/page.tsx`, table header around `~860-980`). Keep `TaskSortField` as the generic parameter.

**Behavior-preserving verification.** Both render `TableHead` + a button with the same
`aria-label` strings; keyboard focus and click behavior are identical. Verify with `tsc` plus a
manual click on every sortable column header (ID / created / duration / status) confirming the
arrow glyph and `aria-sort` flip, and that the persisted preference
(`useStoredSortPreference`, `lib/sort-preference.ts:14`) still round-trips after reload.

---

### W5 — 20+ copies of the same formatters and HTTP-status color map

**Evidence.** Exact duplicates (byte-identical function bodies):

| Function | Copies |
|---|---|
| `fmtBytes(n)` — `B/KB/MB`, `(n/(1<<20)).toFixed(1)` | `components/transcript.tsx:557`, `chat/page.tsx:65`, `sessions-tab.tsx:81`, `tasks/page.tsx:142` — and two *divergent* variants: `traffic/page.tsx:59` (adds `GB`, handles `n<=0`), `assets-tab.tsx:113` (`MB` cap, `—` for 0) |
| `fmtTokens(n)` — `1.2k / 2M` with `>=10M → 0 decimals` | `chat/page.tsx:72`, `tasks/page.tsx:170`, `overview-tab.tsx:45`, `sessions-tab.tsx:190` — plus 3 divergent variants (`dashboard:66`, `intercept:65` always 1 decimal; `llm-records:66` has no `M` branch) |
| `fmtTime(ts)` — `toLocaleString("zh-CN", {month,day,hour,minute,second})` | `findings/_components/findings-table.tsx:80`, `traffic/page.tsx:49`, `commands/page.tsx:19` — plus 5 other shapes (`approval-records:39`, `logs:32`, `skills:48`, `findings/detail:43`, `workspace:53`) |
| `statusTone(code)` — 5xx red / 4xx amber / 3xx blue / 2xx emerald | `traffic/page.tsx:69`, `assets/page.tsx:90`, `assets-tab.tsx:105`, `components/http-code-block.tsx:11` (byte-identical ×4); `dashboard/page.tsx:90-103` has `statusColor`+`statusBg` with the same thresholds but `-400/-500` shades |
| `Chips({items, mono})` | `assets/page.tsx:930`, `assets-tab.tsx:120` — already drifted: `key={i}` + `text-[10px]` vs `key={item}` + no size class |

The divergence is the real cost: the same size shown in the traffic table and the tasks table can
differ in the GB range, because only one copy knows about `GB`.

**Proposed change.** New `src/lib/format.ts`:

```ts
export function formatBytes(n: number, opts?: { zero?: string; maxUnit?: "MB" | "GB" }): string
export function formatTokens(n: number): string          // the 4-way-identical version
export function formatTime(ts: string | number, precision?: "minute" | "second"): string
export function formatDuration(sec: number): string
export function httpStatusTone(code: number): string
```

Import per call site. Where variants differ, keep the difference **explicit in the call**
(`formatBytes(x, { maxUnit: "GB" })`) rather than in a second function body. Do it one formatter per
commit.

**Behavior-preserving verification.** These are pure functions — add a table-driven test next to
`node --test` (e.g. `src/lib/format.test.mjs`: `0, 1, 1023, 1024, 1<<20, 3.4e9` for bytes;
`999, 1000, 12_345, 9_999_999, 10_000_000` for tokens). Copy the assertions *from the old bodies* so
the test proves equivalence, then diff rendered tables before/after on the traffic, assets, tasks
and commands pages (same rows, same strings).

---

### W6 — `mergeBySeq` re-implements the tested `mergeActivities`

**Evidence.**

```ts
// sessions-tab.tsx:154-166
function mergeBySeq(current: Activity[], incoming: Activity[]): Activity[] {
  if (!incoming.length) return current;
  const bySeq = new Map<number, Activity>();
  for (const a of current) bySeq.set(a.seq, a);
  for (const a of incoming) bySeq.set(a.seq, a);
  return [...bySeq.values()].sort((p, q) => p.seq - q.seq);
}
```

```ts
// lib/activity-merge.ts:5-10
export function mergeActivities(current: Activity[], incoming: Activity[]): Activity[] {
  const bySeq = new Map<number, Activity>();
  for (const activity of current) bySeq.set(activity.seq, activity);
  for (const activity of incoming) bySeq.set(activity.seq, activity);
  return [...bySeq.values()].sort((left, right) => left.seq - right.seq);
}
```

Same semantics (the `incoming.length` early return is a pure optimization). `mergeActivities` has
4 tests in `lib/activity-merge.test.mjs`, including dedup of replayed `result` rows so token totals
are not double-counted — the exact failure mode the sessions tab cares about. Only
`chat/page.tsx:56` imports the tested one.

**Proposed change.** Delete `mergeBySeq`, import `mergeActivities` (`sessions-tab.tsx` uses it at
`684, 694, 726, 761, 960, 1014`). Keep the call sites unchanged — same arity and order.

**Behavior-preserving verification.** `node --test src/lib/*.test.mjs` (7/7) plus the W1 manual
scroll/SSE scenario; in particular send a message while an older page is loading and confirm no
duplicate transcript rows and a stable token total in the task-total tooltip.

---

### W7 — Chat composer + attachment chips duplicated between chat and sessions

**Evidence.** `chat/page.tsx:147-280` is an exported-shaped, self-contained `Composer` — props
`value, onChange, onSend, disabled, placeholder, leftSlot, running, onStop, stopDisabled,
attachments, onPickFiles, onRemoveAttachment, uploading, allowBtw` — but it is module-private to the
chat page. The sessions tab re-implements the same UI inline:

| Element | chat | sessions-tab |
|---|---|---|
| attachment chip row (`PaperclipIcon` / name / `fmtBytes` / remove `XIcon`) | `191-209` | `1916-1936` |
| hidden `<input type="file" multiple>` | `218-230` | `1938-1944` |
| paperclip button + spinner | `231-241` | `1959-1972` |
| `/btw` side-question send button | `242-246` | `1973-1977` |
| running → stop button | `248-258` | `1978-1990` |

Divergence already present: the chat copy snapshots `Array.from(e.target.files)` and clears
`e.target.value` *in the change handler* (with a comment explaining a real bug:
`chat/page.tsx:222-226`); the sessions copy passes the live `FileList` into `pickFiles` and clears
it later (`pickFiles`, `551-560`). The chat version is the correct one — the sessions version is
one refactor away from the same bug.

**Proposed change.** Move `Composer` to `src/components/chat-composer.tsx` (unchanged body), import
it in `chat/page.tsx` and in the sessions transcript pane (W1). Also extract the chip row as
`<AttachmentChips attachments onRemove />` (used by both and by `transcript.tsx:600-620`, which
renders chips for sent messages).

**Behavior-preserving verification.** In mock mode: `/chat` — attach 2 files, remove one, send;
then in a task's Sessions tab — attach, remove, send. Check the uploaded paths in the outgoing
request body (devtools) match the pre-refactor payloads, and that re-picking the *same* file a
second time still fires (the `e.target.value = ""` behaviour).

---

### W8 — Table loading/empty row markup repeated in 9 tables

**Evidence.** Ten copies of the same two-row pattern (spinner row, then empty row), all inside
`<TableBody>`:

| File | spinner | empty |
|---|---|---|
| `function/commands/page.tsx` | 219 | 225 |
| `function/assets/page.tsx` | 408 | 872 |
| `function/traffic/page.tsx` | — | 711 |
| `function/llm-records/page.tsx` | 396 | — |
| `function/workspace/page.tsx` | — | 228 |
| `function/findings/_components/findings-table.tsx` | 446 | 446 |
| `system/notify/_components/delivery-list.tsx` | — | 117 |
| `components/traffic-picker-dialog.tsx` | 232 | 232 |
| `dashboard/page.tsx` | 989 (raw `<td>`, not `TableCell`) | 989 |
| `tasks/detail/_tabs/assets-tab.tsx` | ~630 | ~640 |

Padding and wording drift already (`py-12` vs `py-10` vs `py-8`; "No tool execution records yet" vs
"Empty directory").

**Proposed change.** `components/ui/table-state-row.tsx`:

```tsx
export function TableStateRow({ colSpan, loading, loadingLabel?, emptyLabel }: {...})
```

renders the spinner row when `loading`, else the muted `colSpan` row. Replace all 10 sites — each
becomes one line. The dashboard's raw `<td>` copy should use the same component inside its `<tr>`
(or migrate to `TableCell`).

**Behavior-preserving verification.** Visual diff of each table in the three states: loading
(mock has a small artificial delay), populated, empty (filter that matches nothing). Text and
padding are the only intended changes — take a before/after screenshot of `commands` and
`assets` to confirm.

---

### W9 — 178 `(e as Error).message` sites, no helper, 22 silent catches

**Evidence.**

- `grep -c "as Error"` over `src`: **178**, spread over every page. Shapes vary:
  `toast.error("Delete failed: " + (e as Error).message)` (`tasks/page.tsx:541`),
  `toast.error(\`Upload failed: ${(e as Error).message}\`)` (`sessions-tab.tsx:556`),
  `failed.push({ id, message: (e as Error).message })` (`tasks/page.tsx:644`).
- No helper exists: `lib/utils.ts` exports only `cn`, `radixOverlayWasOpenAtPointerDown`,
  `copyText`, `getInitials`, `formatCurrency`.
- 22 sites swallow errors entirely and biome flags all of them
  (`noEmptyBlockStatements`): `skills/page.tsx:345-355`, `mcp/page.tsx:63-75`,
  `tools/page.tsx:378-379`, `agent-editor.tsx:73-76`, `llm-records/page.tsx:171-248`,
  `lineage.tsx:26`, `sessions-tab.tsx:~700`. Example (`mcp/page.tsx:62-76`):

  ```ts
  api.agents().then(setAgents).catch(() => {});
  api.mcpServers().then(ss => {...}).catch(() => {});
  ```

  A misconfigured backend makes the MCP page render an empty list with no error — indistinguishable
  from "no servers".

**Proposed change.**

1. `src/lib/errors.ts` → `export function errorMessage(e: unknown, fallback?: string): string`
   handling `Error`, `{ error }` payloads, strings, and unknown. This is also the right place for the
   `http()` error shape (`lib/api.ts:172-186` already throws `new Error(trimmed)`).
2. Mechanical replacement of `(e|error|err) as Error).message` → `errorMessage(e)` — a codemod-able
   one-liner (`ast-grep` rule: `(e as Error).message` → `errorMessage(e)`).
3. For the 22 empty catches, **do not silently add `toast.error`** (that changes behavior). Keep the
   swallow but make it intentional: `.catch(() => {})` → `.catch(ignore)` with
   `const ignore = () => {}` in `lib/errors.ts`, *or* route through the page's existing error state.
   Decide per site; the finding is that they are currently invisible, not that they must all toasts.

**Behavior-preserving verification.** `errorMessage(new Error("x")) === "x"` and non-`Error`
throwables degrade to the fallback — unit test it. All existing toast strings must stay identical:
grep the rendered strings before/after. Then trigger one failing call per page in mock mode (mock
`handler.ts` throws on e.g. `DELETE /traffic/hosts`) and compare the toast text.

---

### W10 — 29 hand-rolled pollers; no `usePolling`; load/finally boilerplate in ~15 pages

**Evidence.** `src/hooks/` contains only `use-current-user`, `use-lg`, `use-mobile`,
`use-side-questions` — **no data-fetching hook**. 29 `setInterval` call sites, each with its own
cleanup idiom:

```
approval-records.tsx:718  5000    dashboard/page.tsx:175  5000    dashboard/page.tsx:214  5000
dashboard/page.tsx:250   15000    llm/page.tsx:128       10000    findings/page.tsx:550   5000
findings/page.tsx:583     5000    traffic/page.tsx:230   ~5000    broadcast-tab.tsx:522   8000
overview-tab.tsx:403      ...      credentials-tab.tsx:42 15000   assets-tab.tsx:418    10000
graph-tab.tsx:41         20000    findings-tab.tsx:162    3000    sessions-tab.tsx:797    5000
sessions-tab.tsx:820      2000    sessions-tab.tsx:839   10000    sessions-tab.tsx:858    5000
sessions-tab.tsx:868      1500    sessions-tab.tsx:1062   5000    sessions-tab.tsx:1102   5000
tasks/detail/page.tsx:238 5000    tasks/detail/page.tsx:276 5000  tasks/page.tsx:488    10000
tasks/page.tsx:526        1000    tasks/page.tsx:1697    2000    nav-main.tsx:177        5000
```

Three different cancellation idioms coexist: `let alive = true` (35 sites), `let active = true`
(5), `let cancelled = false` (4), plus ~20 plain `.catch(() => {})` (W9). Example of the full
repeated shape (`llm-records/page.tsx:198-217`): `let alive` + `setLoading(true)` + two parallel
calls + `.finally(() => alive && setLoading(false))` + `return () => { alive = false }`.

**Proposed change.** Two small hooks in `src/hooks/`:

```ts
// use-polling.ts
export function usePolling(fn: () => void | Promise<void>, ms: number | null): void

// use-async-data.ts
export function useAsyncData<T>(load: (signal: AbortSignal) => Promise<T>, deps: unknown[]):
  { data: T | null; error: string | null; loading: boolean; reload: () => void }
```

`usePolling` is a strict, mechanical replacement (interval + immediate first call + cleanup). Adopt it
page by page; do not attempt `useAsyncData` everywhere at once — pages differ in whether they merge
or replace state.

**Behavior-preserving verification.** `usePolling` starts with an immediate invocation (all 29 sites
do `load()` then `setInterval`), so the request timeline is unchanged: verify with devtools Network
"preserve log" that the first request fires at t=0 and then every `ms`, and that navigating away
stops the requests (leak check: no requests after unmount). Add a unit test for the hook with fake
timers if the repo adopts jsdom; otherwise rely on the network-timeline check.

Note `traffic/page.tsx:230` and `overview-tab.tsx:403` use the interval body for more than a fetch
(tick counters) — those two stay on raw `setInterval` or `usePolling(() => setTick(t => t+1), ms)`.

---

### W11 — `lib/api.ts` is one 249-method object

**Evidence.** `lib/api.ts` (1,316 lines) = `http<T>` + helpers (`get/post/put/patch/del/arr/tq`,
`115-213`) then a single `export const api = { ... }` from `236` to the end with **249 methods**
(`grep -cE "^  [a-zA-Z]+: \("` ). Every module that talks to the backend imports the same object, so
every import graph edge points at one 66 KB module.

**Proposed change.** Keep `http`/`sseUrl`/`api` re-export in `lib/api.ts` (zero call-site churn) and
split the object into `lib/api/{tasks,findings,assets,traffic,intercept,llm,notify,system,chat,explore}.ts`,
each exporting a slice; `lib/api.ts` becomes:

```ts
export const api = { ...tasksApi, ...findingsApi, ... };
```

Method names and signatures do not change — this is a file split, and the compiler proves it.

**Behavior-preserving verification.** `tsc` is the whole test (the merged object's type is checked
against every call site). Then confirm the mock path still resolves: `http()` short-circuits to
`mockHandle` (`lib/api.ts:116`) before any split module code runs, so mock mode must behave
identically — smoke the dashboard, tasks list and findings list.

Caveat: with 249 methods this is a 2-3 hour mechanical job; treat it as optional cleanup after W1-W10
rather than a prerequisite.

---

### W12 — Four separate "stat tile" implementations

**Evidence.**

| Implementation | File:lines | Style |
|---|---|---|
| `StatTile` | `system/notify/_components/stat-tile.tsx:3-12` | `Card size="sm"`, string `tone` prop, `text-rose-600` when `tone==="red"` |
| `StatCard` | `overview-tab.tsx:82-104` | `Card` + `CardHeader`/`CardTitle` + icon + `sub` |
| inline `statCards.map` | `findings/page.tsx:754-765` + render `834-847` | `Card` + icon + `tone` class strings |
| 5 hand-written cards | `dashboard/page.tsx:504-587` | `Card` + `CardHeader` + `text-[10px]` labels + `CardContent` sub-line |

The findings page's severity tone strings (`text-rose-600`, `text-red-500`, `text-amber-500`,
`text-slate-500`, `754-760`) duplicate the tone table in `lib/status.ts:57-62` (`severity` map with
`rose/red/amber/slate`), which already exists to be the single source.

**Proposed change.** One `components/stat-tile.tsx` with `{ label, value, tone?, icon?, sub? }`
using `statusMeta` tones for the severity variant, then delete the three local copies. Dashboard's
five cards need a `children` slot for their sub-lines — add `footer?: ReactNode`.

**Behavior-preserving verification.** Visual diff of `/dashboard`, `/function/findings`,
`/system/notify`, and a task's Overview tab. Tone classes must come out identical; where the
dashboard uses `-400` shades and findings uses `-500`, keep the dashboard's explicit class or accept
the unified shade **only as a separate, visual reviewed commit**.

---

### W13 — Dead files: 6 modules (~730 lines) + 17 unused `ui/` primitives (2,078 lines)

**Evidence.** Verified by resolving every import specifier in `src` and finding zero importers
(script: parse `from "…"`/`import("…")`/`require("…")`, resolve `@/`→`src/` and relative paths,
then subtract Next.js convention entry points `page/layout/route/not-found/proxy`):

| File | Lines | Notes |
|---|---|---|
| `components/calendar/event-calendar-views.tsx` | 498 | imports `@fullcalendar/react`; nothing imports this file. Also the only consumer of that dependency. Different code style (single quotes, no semicolons) — looks vendored and abandoned |
| `_components/sidebar/nav-documents.tsx` | 84 | `NavDocuments` unused (`app-sidebar.tsx` imports only `nav-main`, `nav-user`) |
| `_components/sidebar/nav-secondary.tsx` | 44 | `NavSecondary` unused |
| `components/date-range-picker.tsx` | 61 | `DateRangePicker` unused; only consumer of `date-fns` |
| `hooks/use-lg.ts` | 20 | `useIsLg` exported, zero call sites (`use-mobile.ts` is the one in use) |
| `proxy.disabled.ts` | 26 | explicitly "rename to proxy.ts to enable"; `src/proxy.ts` exists |

Unused `ui/` primitives (shadcn boilerplate; `biome.json` explicitly excludes `src/components/ui`
from checking, so they are also outside the lint baseline): `accordion` 82, `aspect-ratio` 12,
`attachment` 205, `breadcrumb` 123, `bubble` 126, `button-group` 84, `carousel` 243,
`context-menu` 264, `direction` 23, `input-otp` 88, `kbd` 27, `marker` 70, `menubar` 281,
`message-scroller` 132, `message` 93, `navigation-menu` 165, `slider` 60 — 17 files, 2,078 lines.

**Proposed change.** Delete the 6 non-`ui` files (and `src/components/calendar/` if empty). For the
`ui/` set, delete only the ones whose dependencies then become dead too (`carousel` →
`embla-carousel-react`, `input-otp` → `input-otp`, `message-scroller` → `@shadcn/react`), or keep
them deliberately as a shadcn component library and say so in `components.json`/AGENTS docs —
either way, decide once. Prefer deleting `event-calendar-views.tsx` first: it removes `@fullcalendar/react`
from the bundle path entirely.

**Behavior-preserving verification.** For dead files, "verification" is the absence of a call site:
`tsc` clean + `NEXT_EXPORT=1 next build` succeeds (unused modules are not in the route graph). Grep
the built `out/` (already present, or a fresh static export) for a distinctive string from each
deleted file (e.g. `calendar-views`-only class `listItemEventClass`) to confirm it was never
reachable.

---

### W14 — Dead / over-exported symbols

**Evidence.** Every `export` in `src` was counted against all other files (self-references excluded).
Genuinely unused externally:

| Symbol | Where | Note |
|---|---|---|
| `formatCurrency` | `lib/utils.ts:91` | 0 uses |
| `deleteClientCookie` | `lib/cookie.client.ts:22` | 0 uses (only `getClientCookie` is used) |
| `ToneDot` | `components/status-badge.tsx:38` | 0 uses |
| `getTask`, `activityForTask` | `lib/mock/data.ts:196,2755` | 0 uses; the mock handler builds its own lookups |
| `SIDEBAR_VARIANT_OPTIONS`, `SIDEBAR_COLLAPSIBLE_OPTIONS`, `CONTENT_LAYOUT_OPTIONS`, `NAVBAR_STYLE_OPTIONS` | `lib/preferences/layout.ts:2,11,19,27` | only the derived `*_VALUES`/types are used → the option lists are duplicated by hand in `layout-controls.tsx` (W21) |
| `THEME_MODE_OPTIONS`, `resolveThemeMode` | `lib/preferences/theme.ts:1`, `theme-utils.ts:3` | used only inside their own module → drop the `export` |

Over-exported (used only inside their own file — must keep the function, drop `export`):
`buildAssetTree` (`findings/_components/asset-tree.tsx:106`, used at `:200`),
`RETRY_LAYERS`, `ZERO_RULE`, `RetryRuleFields` (`system/llm/_components/retry.tsx:23,53,166`),
`ASSET_INTERCEPT_KIND_OPTIONS` (`components/asset-intercept-rules-editor.tsx:14`),
`fmtTime`, `findingRowKey`, `isSameFinding`, `FindingEdit`, `FindingReport`
(`findings-table.tsx`), `SortPreference` (`sort-preference.ts:9`), `SideModel`
(`side-questions.ts:3`), `MentionKind`, `CHAT_SEND_MODE_KEY`, `DEFAULT_CHAT_SEND_MODE`,
`CompanyScopeTextIssue`, `COMPANY_SCOPE_KINDS`, `MAX_COMPANY_SCOPE_VALUE_LENGTH`.

Also 30 unused type exports in `lib/types.ts` (`EngineMode`, `AssetNode`, `AssetRel`,
`TaskAssetRef`, `GoalState`, `IntentState`, `FindingState`, `ProfileUsage`, `AuditEntry`, …) —
low value to chase; mention for the type-module owner, don't spend a PR on it.

**Proposed change.** Delete the 7 dead symbols; de-`export` the 15 over-exported ones. Both are
`tsc`-verified: removing a live `export` fails compilation at the call site.

**Behavior-preserving verification.** `tsc` exit 0 after each group. For `formatCurrency` /
`deleteClientCookie` confirm with `grep -rn "formatCurrency\|deleteClientCookie" src` returning only
the definition before deleting.

---

### W15 — 16 dependencies unreachable from `src`

**Evidence.** Each `package.json` dependency grepped for `from "<dep>"` / `import("<dep>")` across
`src`:

Zero direct imports: `@antv/graphin`, `@dnd-kit/modifiers`, `@dnd-kit/sortable`,
`@hookform/resolvers`, `@tanstack/react-table`, `d3-geo`, `react-hook-form`, `react-is`, `shadcn`,
`temporal-polyfill`, `topojson-client`, and devDeps `@types/d3-geo`, `@types/topojson-client`.

Imported **only from files that are themselves dead** (W13): `@fullcalendar/react`
(`event-calendar-views.tsx:1`), `date-fns` (`date-range-picker.tsx`), `embla-carousel-react`
(`ui/carousel.tsx`), `input-otp` (`ui/input-otp.tsx`), `@shadcn/react` (`ui/message-scroller.tsx`).

`@tanstack/react-table` not being used at all is worth flagging explicitly: the tables in this app are
hand-rolled (`ui/table` + manual `sort` state + `TablePagination` in only 3 of 9 tables). Either adopt
it for W8's tables or drop the dep.

**Proposed change.** Remove the 12 hard-unused deps now; remove the 5 transitive ones together with
W13's files. Keep `lucide-react`, `radix-ui`, `class-variance-authority`, `sonner`, `recharts`,
`@antv/g6`, `@xyflow/react`, `zustand`, etc.

**Behavior-preserving verification.** `npm ci && npx tsc --noEmit` clean, then
`NEXT_EXPORT=1 npm run build` succeeds. Grep the generated `out/` for a package-unique string
(`fullcalendar`, `recharts` is expected to remain) to catch a runtime-only import. Bundle gain can be
measured from the `next build` route table before/after.

---

### W16 — The only `any`s are the JSON-Schema editor; the suppressions are inert

**Evidence.** 9 `any` total (`grep` for `: any`, `<any>`, `as any`, `Record<string, any>`), and they
are one cluster:

- `system/tools/page.tsx:59,76,78,113,120` — `toRows`/`applyRows` walking `schema.properties` and
  `items.properties`.
- `lib/types.ts:1245,1250` — `Tool.schema: Record<string, any>`, `Tool.exec?: Record<string, any>`;
  `types.ts:1349` — `AuditEntry.tool_input: Record<string, any>`.

Each of the 8 is preceded by a `// eslint-disable-next-line @typescript-eslint/no-explicit-any`
comment — **and the repo has no ESLint** (no eslint config, no eslint dep; lint is Biome). The
directives are inert, which is why Biome still reports them as errors.

**Proposed change.**

1. Replace the suppressions with `// biome-ignore lint/suspicious/noExplicitAny: <reason>` so the
   intent is actually enforced by the configured linter (or fix the types and drop them).
2. Type the schema properly: a local
   `interface JSONSchemaNode { type?: string; properties?: Record<string, JSONSchemaNode>; items?: JSONSchemaNode; required?: string[]; default?: unknown; description?: string }`
   in `types.ts`, `Tool.schema: JSONSchemaNode`, removes all 6 `any`s in the tools page and the
   `as Record<string, unknown>` / `as any` dance at `76-78,120`.
3. `AuditEntry.tool_input: Record<string, unknown>` — reads go through `JSON.stringify`, so
   `unknown` is sufficient.

The 3 inert `@next/next/no-img-element` comments
(`app-sidebar.tsx:46`, `login/page.tsx:97`, `setup/page.tsx:71`) should become
`// biome-ignore lint/performance/noImgElement: …`, since `noImgElement` is a Biome warning.

**Behavior-preserving verification.** Types only: `tsc --noEmit` clean. Then open `/system/tools`,
select a custom tool with an array-of-object parameter, edit a sub-field default, save, reopen —
the round-trip through `toRows`→`applyRows` must produce byte-identical JSON in the request body
(capture it in devtools before/after; mock mode also stores it).

---

### W17 — Non-null assertions on `ChartConfig.*.color`

**Evidence.**

```ts
// dashboard/page.tsx:46 (ChartConfig values have optional color)
const dailyTrendConfig = { input: { label: "...", color: "..." }, ... };
// dashboard/page.tsx:700, 706, 712
barColor: dailyTrendConfig.input.color!,
barColor: dailyTrendConfig.cacheRead.color!,
barColor: dailyTrendConfig.output.color!,
```

`ChartConfig` is `Record<string, { label?; icon? } & ({ color?: string; theme?: never } | {...})>`
(`ui/chart.tsx:15-24`), so `color` is `string | undefined` and the `!` silences it. It is safe today
because the object literal is right there — but the type says otherwise, so a future reordering of
the config silently yields `undefined` into a CSS `background`.

Compare `dashboard/page.tsx:761` where the same field is read through an index without an
assertion, and `:828` where a cast lies about the shape (`as Record<string, { label: string }>` —
the values have no `label`-only guarantee).

Other non-null assertions are lower risk: `skills/page.tsx:72,83,104` (`dirMap.get(...)!` right
after the `has()` check — provable but better as a local lookup), `skills/page.tsx:163`
(`a.last_used! < b.last_used!` inside a filter on `last_used`), `tools/page.tsx:633`,
`dashboard/page.tsx:706,712`.

**Proposed change.** Declare the config as a narrowed literal type:
`satisfies ChartConfig` plus a `const`-typed tuple for the three series, or read via a small
helper `seriesColor(key)` that returns `string` and throws/falls back once. Prefer
`const dailyTrendConfig = {...} as const satisfies ChartConfig` — then
`dailyTrendConfig.input.color` is `string`, no `!` needed, and `ChartContainer` still accepts it.

**Behavior-preserving verification.** Bar colors are literally the same strings. Verify with a
screenshot diff of the dashboard's daily bar chart (light + dark) and `tsc` clean.

---

### W18 — Page-reset and ref-mirroring effects that should be derived

**Evidence.**

1. **`setPage(0)` on filter change**, five pages, same four-line effect:

   ```ts
   // assets/page.tsx:243
   React.useEffect(() => setPage(0), [tab, size, query]);
   ```

   Also `assets-tab.tsx:376` (identical), `llm-records/page.tsx:195-197`,
   `traffic/page.tsx:194-196`, `commands/page.tsx:79-81`. Each costs a render pass with a stale page
   (a flash of the wrong rows) and biome flags three of them as "more dependencies than necessary"
   because the effect body does not mention the deps.

2. **Ref mirroring of state** (`skills/page.tsx:456-458`):

   ```ts
   React.useEffect(() => { creatingRef.current = creating; }, [creating]);
   React.useEffect(() => { newEntryRef.current = newEntryName; }, [newEntryName]);
   ```

   Both exist only so `onBlur` handlers read fresh values. The idiomatic fix is to read from a
   functional `setState` or move the value into the input's own `onBlur` argument — the effect is a
   render-then-copy step that React explicitly documents as unnecessary.

3. **Derived session selection** in `sessions-tab.tsx:508-511`: `focusSession` is pure over
   `approvalFocus.state?.source` but is copied into `locatedSession` state, and the retained value is
   read back with `locatedSession?.taskId === taskId ? ... : undefined` (`513`). A
   `useMemo` keyed on `(taskId, source)` plus one `useState` for the *dismissed* flag removes the
   double source of truth.

**Proposed change.** (1) reset the page inside the filter setter
(`setQuery(v => { setPage(0); return v; })`) or fold page+filter into one
`useReducer`/`usePagedFilters` hook; (2) delete the two mirroring effects, read the current value
from the event/`setState` callback; (3) derive the retained session.

**Behavior-preserving verification.** For (1): the observable contract is "changing a filter shows
page 1". Verify each of the 5 pages in mock mode: on page 3, change the search box → the first request
after typing has `page=0` (devtools) and the table shows the first page. For (2): create a skill
inline, press Escape (cancel) and blur (commit) — the `cancelRef` path at `skills/page.tsx:311` must
still cancel.

Related but **not** a finding: biome's 3 `useExhaustiveDependencies` complaints are false positives
for this pattern (it wants the trigger deps removed); do not "fix" them by removing the deps.

---

### W19 — Raw NUL bytes inside a template literal

**Evidence.** `components/exploration-graph.tsx` is detected as binary by grep/diff tooling:

```
$ file src/components/exploration-graph.tsx
src/components/exploration-graph.tsx: data
$ python3 -c '...'   # first NUL at byte 5679, line 162, 2 NULs total
```

```ts
// exploration-graph.tsx:162  (shown with cat -v)
const key = `${src}^@${e.rel}^@${dst}`;
```

**Proposed change.** Use a printable separator or the escape sequence —
`${src}\u0000${e.rel}\u0000${dst}` (or `"\x1f"`). Semantics identical: the value is only used as a
`Set` dedup key (`seen.has(key)`, next lines).

**Behavior-preserving verification.** `tsc` clean; open a task's Exploration graph tab in mock mode
and confirm edges are deduped exactly as before (node/edge counts in the rendered graph equal the
pre-change counts). After the change `grep`/`git diff` treat the file as text, which is the point.

---

### W20 — The only direct `fetch()` bypasses the API client

**Evidence.** `grep -rn "fetch("` outside `lib/api.ts` returns exactly one hit:

```ts
// system/logs/page.tsx:88-92
const res = await fetch(`/api/logs/history${params}`);
if (!res.ok) return;
const data = await res.json() as { items: LogLine[]; has_more: boolean };
```

Consequences vs. using `http()`/`api`: no `Authorization` header (works only because the cookie is
sent on a same-origin request — the SSE path deliberately passes `?token=`, `api.ts:190-199`), no
401 → re-login handling, no `MOCK` support, no error message extraction, and failures are silent
(`if (!res.ok) return;` then `finally { setLoadingHistory(false) }`), so "load older" just does
nothing.

**Proposed change.** Add `logsHistory: (p: { before?: number; limit?: number }) => get<{ items: LogLine[]; has_more: boolean }>("/logs/history" + …)` to `lib/api.ts` (or its `system` slice, W11) and call
it. This is the only place `fetch` is used directly, so after the change `grep fetch( src` returns
`lib/api.ts` only.

**Behavior-preserving verification.** Mock mode: `/system/logs`, scroll up in the pane twice →
`has_more` handling and the synthetic `seq` numbering (`95-112`) unchanged; request URL identical
(`/api/logs/history?before=…&limit=200`) in devtools. Also verify a 401 expiring mid-session now
redirects to `/login` (new behavior, intended).

---

### W21 — Preference options hard-coded five times over unused constants

**Evidence.** `lib/preferences/layout.ts` exports `SIDEBAR_VARIANT_OPTIONS`,
`SIDEBAR_COLLAPSIBLE_OPTIONS`, `CONTENT_LAYOUT_OPTIONS`, `NAVBAR_STYLE_OPTIONS` — none are imported
anywhere (W14). Meanwhile `layout-controls.tsx:142-262` spells the same five groups as hand-written
`ToggleGroupItem`s:

```tsx
// layout-controls.tsx:182-190
<ToggleGroupItem value="centered" aria-label="Toggle centered">Centered</ToggleGroupItem>
<ToggleGroupItem value="full-width" aria-label="Toggle full-width">Full Width</ToggleGroupItem>
```

…and the theme-mode group (`~158-176`) hard-codes `light/dark/system` while
`lib/preferences/theme.ts:1` exports `THEME_MODE_OPTIONS` with the same values. Adding a variant
means editing the type-derived `*_VALUES` (to keep `tsc` happy) **and** the markup — the compiler
cannot catch a missing option.

**Proposed change.** Map the constants:

```tsx
{CONTENT_LAYOUT_OPTIONS.map((o) => <ToggleGroupItem key={o.value} value={o.value}>{o.label}</ToggleGroupItem>)}
```

and pass `PREFERENCE_*` option lists (or the existing `*_OPTIONS`) into a small
`<OptionToggleGroup options value onChange label />`. Values are already `as const`, so
`onValueChange` keeps its narrow type.

**Behavior-preserving verification.** Open the preferences popover, cycle every option, reload —
the persisted preference (`persistPreference`) must survive, and the labels/order must match the
current UI (compare screenshot before/after).

---

## 3. Suggested order of work

Each batch is independently shippable and `tsc`-clean:

1. **Zero-risk cleanup** — W13 (dead files), W15 (deps), W14 (dead exports), W19 (NUL bytes),
   W4 (duplicate sortable header). Net ~2,800 deleted lines, no behavior change.
2. **Dedup primitives** — W5 (`lib/format.ts` + tests), W6 (`mergeActivities`), W9
   (`errorMessage`), W8 (`TableStateRow`). Small diffs, wide reach, unit tests available.
3. **Big-component splits** — W1 (sessions tab) first, then W2, then W3 per page. Land the
   formatter baseline (`biome check --write`) *before* this batch so review diffs stay readable.
4. **Effect/state normalization** — W10 (`usePolling`), W18, W20, W21.
5. **Optional** — W11 (`api.ts` split), W12 (stat tiles), W16/W17 (type tightening).

## 4. Verification recipe (applies to every finding)

```bash
cd web
npx tsc --noEmit -p tsconfig.json          # must print nothing, exit 0
node --test src/lib/*.test.mjs             # 7/7 pass; add tests for new pure helpers
npx biome check src                        # no NEW diagnostics vs the baseline in §0
NEXT_PUBLIC_MOCK=1 npm run dev             # full UI against src/lib/mock, no backend
NEXT_EXPORT=1 npm run build                # optional, for anything touching imports/routes
```

Manual pass per touched page, in mock mode: load → loading state → empty state (filter matching
nothing) → populated → one mutation. For UI-splitting findings (W1-W3, W7, W8, W12), also diff the
`/api` request list of one poll cycle before vs after — a split must not change the request set.
