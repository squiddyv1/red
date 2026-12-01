"use client";

import * as React from "react";

import type { Graph as G6Graph } from "@antv/g6";
import { AppWindow, Building2, Globe, Link2, type LucideIcon, Radio, RefreshCw, Server, Waypoints } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Sheet, SheetContent, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { api } from "@/lib/api";
import { readThemeColors, type ThemeColors, useThemeColors, withAlpha } from "@/lib/theme-colors";
import type { CoverageAssetRef, CoverageAssetRefs, CoverageGraphEdge, CoverageGraphNode } from "@/lib/types";
import { cn } from "@/lib/utils";

// Default number of children shown per kind under each parent; the rest fold away, and "Show more" pulls in this many each time.
const FOLD_LIMIT = 20;
const FOLD_STEP = 20;

type Kind = CoverageGraphNode["kind"];

type KindMeta = {
  label: string;
  icon: LucideIcon;
  /** Legend/header swatch classes; mirror `fill` so the overlay matches the canvas. */
  iconBg: string;
  iconFg: string;
  /** Palette token for the G6 canvas fill, resolved at runtime. */
  fill: keyof ThemeColors;
  size: number;
};

const kindMeta: Record<Kind, KindMeta> = {
  company: { label: "Company", icon: Building2, iconBg: "bg-chart-5", iconFg: "text-card", fill: "chart5", size: 46 },
  root_domain: {
    label: "Root domain",
    icon: Globe,
    iconBg: "bg-primary",
    iconFg: "text-primary-foreground",
    fill: "primary",
    size: 38,
  },
  subdomain: {
    label: "Subdomain",
    icon: Waypoints,
    iconBg: "bg-sage-strong",
    iconFg: "text-card",
    fill: "sageStrong",
    size: 30,
  },
  ip: { label: "IP", icon: Server, iconBg: "bg-ochre-strong", iconFg: "text-card", fill: "ochreStrong", size: 28 },
  service: { label: "Service", icon: Radio, iconBg: "bg-chart-1", iconFg: "text-card", fill: "chart1", size: 26 },
  app: { label: "App", icon: AppWindow, iconBg: "bg-chart-4", iconFg: "text-card", fill: "chart4", size: 26 },
  endpoint: {
    label: "Endpoint",
    icon: Link2,
    iconBg: "bg-accent-foreground",
    iconFg: "text-card",
    fill: "accentForeground",
    size: 20,
  },
};

// G6 node icons use the platform's lucide icons: render lucide SVG paths (v1.22) as
// data URIs for node iconSrc. The stroke colour is the card colour, which contrasts
// with every kind's strong fill in both themes. Hand-inlined to avoid react-dom/server
// issues in the React19/Next client bundle.
function svgUri(inner: string, color: string, filled = false): string {
  const attrs = filled
    ? `fill="${color}" stroke="none"`
    : `fill="none" stroke="${color}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"`;
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" ${attrs}>${inner}</svg>`;
  return `data:image/svg+xml,${encodeURIComponent(svg)}`;
}

const KIND_ICON_PATH: Record<Kind, string> = {
  company:
    '<path d="M10 12h4"/><path d="M10 8h4"/><path d="M14 21v-3a2 2 0 0 0-4 0v3"/><path d="M6 10H4a2 2 0 0 0-2 2v7a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2V9a2 2 0 0 0-2-2h-2"/><path d="M6 21V5a2 2 0 0 1 2-2h8a2 2 0 0 1 2 2v16"/>',
  root_domain:
    '<circle cx="12" cy="12" r="10"/><path d="M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20"/><path d="M2 12h20"/>',
  subdomain:
    '<path d="m10.586 5.414-5.172 5.172"/><path d="m18.586 13.414-5.172 5.172"/><path d="M6 12h12"/><circle cx="12" cy="20" r="2"/><circle cx="12" cy="4" r="2"/><circle cx="20" cy="12" r="2"/><circle cx="4" cy="12" r="2"/>',
  ip: '<rect width="20" height="8" x="2" y="2" rx="2" ry="2"/><rect width="20" height="8" x="2" y="14" rx="2" ry="2"/><line x1="6" x2="6.01" y1="6" y2="6"/><line x1="6" x2="6.01" y1="18" y2="18"/>',
  service:
    '<path d="M16.247 7.761a6 6 0 0 1 0 8.478"/><path d="M19.075 4.933a10 10 0 0 1 0 14.134"/><path d="M4.925 19.067a10 10 0 0 1 0-14.134"/><path d="M7.753 16.239a6 6 0 0 1 0-8.478"/><circle cx="12" cy="12" r="2"/>',
  app: '<rect x="2" y="4" width="20" height="16" rx="2"/><path d="M10 4v4"/><path d="M2 8h20"/><path d="M6 4v4"/>',
  endpoint:
    '<path d="M9 17H7A5 5 0 0 1 7 7h2"/><path d="M15 7h2a5 5 0 1 1 0 10h-2"/><line x1="8" x2="16" y1="12" y2="12"/>',
};

const FOLD_ICON_PATH =
  '<circle cx="5" cy="12" r="1.6"/><circle cx="12" cy="12" r="1.6"/><circle cx="19" cy="12" r="1.6"/>';

// Icon colour follows the theme's card colour, so the glyph contrasts with every
// strong kind fill in both light and dark.
function buildKindIcons(color: string): Record<Kind | "fold", string> {
  const icons = {} as Record<Kind | "fold", string>;
  for (const kind of Object.keys(KIND_ICON_PATH) as Kind[]) icons[kind] = svgUri(KIND_ICON_PATH[kind], color);
  icons.fold = svgUri(FOLD_ICON_PATH, color, true);
  return icons;
}

// ---------------------------------------------------------------------------
// Folding: full graph → currently-visible node/edge set (top-down cascading fold).
// ---------------------------------------------------------------------------
type FoldNode = {
  fold: true;
  key: string;
  groupId: string;
  parentKey: string;
  kind: Kind;
  hidden: CoverageGraphNode[];
};
type AssetRenderNode = { fold: false; key: string; kind: Kind; node: CoverageGraphNode };
type RenderNode = AssetRenderNode | FoldNode;

function sortChildren(a: CoverageGraphNode, b: CoverageGraphNode): number {
  if (a.tested !== b.tested) return a.tested ? -1 : 1;
  return (a.label || "").localeCompare(b.label || "");
}

function computeVisible(
  nodes: CoverageGraphNode[],
  edges: CoverageGraphEdge[],
  expanded: Map<string, number>,
): { renderNodes: RenderNode[]; renderEdges: CoverageGraphEdge[] } {
  const byKey = new Map(nodes.map((n) => [n.key, n]));
  const parentOf = new Map<string, string>();
  const childrenOf = new Map<string, string[]>();
  for (const e of edges) {
    if (!byKey.has(e.src) || !byKey.has(e.dst)) continue;
    if (!parentOf.has(e.src)) parentOf.set(e.src, e.dst);
    const arr = childrenOf.get(e.dst);
    if (arr) arr.push(e.src);
    else childrenOf.set(e.dst, [e.src]);
  }

  const renderNodes: RenderNode[] = [];
  const visible = new Set<string>();
  const foldNodes: FoldNode[] = [];

  const queue: string[] = [];
  for (const n of nodes) {
    if (!parentOf.has(n.key)) {
      queue.push(n.key);
      visible.add(n.key);
    }
  }

  for (let qi = 0; qi < queue.length; qi++) {
    const parent = queue[qi];
    const kids = childrenOf.get(parent) ?? [];
    if (kids.length === 0) continue;
    const groups = new Map<Kind, CoverageGraphNode[]>();
    for (const ck of kids) {
      const cn = byKey.get(ck);
      if (!cn) continue;
      const g = groups.get(cn.kind);
      if (g) g.push(cn);
      else groups.set(cn.kind, [cn]);
    }
    for (const [kind, arr] of groups) {
      arr.sort(sortChildren);
      const groupId = `${parent}::${kind}`;
      const shown = expanded.get(groupId) ?? FOLD_LIMIT;
      const visibleChildren = arr.slice(0, shown);
      const hidden = arr.slice(shown);
      for (const c of visibleChildren) {
        if (!visible.has(c.key)) {
          visible.add(c.key);
          queue.push(c.key);
        }
      }
      if (hidden.length > 0) {
        foldNodes.push({ fold: true, key: `fold:${groupId}`, groupId, parentKey: parent, kind, hidden });
      }
    }
  }

  for (const n of nodes) {
    if (visible.has(n.key)) renderNodes.push({ fold: false, key: n.key, kind: n.kind, node: n });
  }
  const renderEdges: CoverageGraphEdge[] = edges.filter((e) => visible.has(e.src) && visible.has(e.dst));
  for (const f of foldNodes) {
    renderNodes.push(f);
    renderEdges.push({ src: f.key, dst: f.parentKey });
  }
  return { renderNodes, renderEdges };
}

// ---------------------------------------------------------------------------
// G6 data mapping. Custom fields go at the node top level (G6 v5 official force example convention: style/layout callbacks read d.<field> directly).
// ---------------------------------------------------------------------------
type G6NodeDatum = {
  id: string;
  kind: Kind;
  fold: boolean;
  tested: boolean;
  inScope: boolean;
  lbl: string;
  size: number;
};

function trunc(s: string, n = 26): string {
  return s.length > n ? `${s.slice(0, n - 1)}…` : s;
}

// Node text in the graph: services omit the full URL and show only port·title·status code; endpoints show only the path.
// Other kinds reuse the backend-provided label.
function graphLabel(n: CoverageGraphNode): string {
  if (n.kind === "service") {
    const parts: string[] = [];
    if (n.port) parts.push(`:${n.port}`);
    if (n.page_title) parts.push(n.page_title);
    if (n.status_code) parts.push(String(n.status_code));
    // biome-ignore lint/nursery/useNullishCoalescing: empty domain/ip strings must fall through to the next label
    return parts.length ? parts.join(" · ") : n.domain || n.ip || n.label;
  }
  if (n.kind === "endpoint" && n.url) {
    try {
      return new URL(n.url).pathname || "/";
    } catch {
      /* invalid URL: fall back to the full label */
    }
  }
  return n.label;
}

function toG6Nodes(renderNodes: RenderNode[]): G6NodeDatum[] {
  return renderNodes.map((rn) => {
    if (rn.fold) {
      return {
        id: rn.key,
        kind: rn.kind,
        fold: true,
        tested: false,
        inScope: false,
        lbl: `${rn.hidden.length} more ${kindMeta[rn.kind].label}`,
        size: 24,
      };
    }
    return {
      id: rn.key,
      kind: rn.kind,
      fold: false,
      tested: rn.node.tested,
      inScope: rn.node.in_scope,
      lbl: trunc(graphLabel(rn.node) || kindMeta[rn.kind].label),
      size: kindMeta[rn.kind].size,
    };
  });
}

// G6's types put custom fields under data, but the official force examples (and the runtime) read d.<field> at the top level.
// Callback parameters use unknown to satisfy the G6 signature; nd() casts back to our top-level shape internally.
const nd = (d: unknown) => d as G6NodeDatum;

// Tested = the kind's strong colour; in scope but untested = mid grey; folded/out of
// scope = tonal surface with a dashed stroke, so coverage reads at a glance.
function nodeFill(d: G6NodeDatum, colors: ThemeColors): string {
  if (d.fold) return colors.muted;
  if (!d.inScope) return colors.sand;
  if (d.tested) return colors[kindMeta[d.kind].fill];
  return colors.chart2;
}
function nodeStroke(d: G6NodeDatum, colors: ThemeColors): string {
  if (d.fold || !d.inScope) return colors.chart2;
  return colors.foreground;
}

// Shared by the initial build and the theme-change repaint, so both resolve the same tokens.
function nodeStyle(colors: ThemeColors, icons: Record<Kind | "fold", string>) {
  return {
    size: (d: unknown) => nd(d).size,
    fill: (d: unknown) => nodeFill(nd(d), colors),
    stroke: (d: unknown) => nodeStroke(nd(d), colors),
    lineWidth: (d: unknown) => (nd(d).fold || !nd(d).inScope ? 1 : 1.5),
    lineDash: (d: unknown) => (nd(d).fold || !nd(d).inScope ? [3, 3] : [0]),
    iconSrc: (d: unknown) => (nd(d).fold ? icons.fold : icons[nd(d).kind]),
    iconWidth: (d: unknown) => Math.max(12, nd(d).size * 0.55),
    iconHeight: (d: unknown) => Math.max(12, nd(d).size * 0.55),
    labelText: (d: unknown) => nd(d).lbl,
    labelFontSize: 10,
    labelPlacement: "bottom" as const,
    labelFill: colors.foreground,
    labelBackground: true,
    labelBackgroundFill: withAlpha(colors.card, 0.85),
    labelBackgroundRadius: 3,
    labelPadding: [1, 3],
  };
}

// ---------------------------------------------------------------------------
// Drawers: asset nodes show details; fold nodes show the hidden list + "Show more".
// ---------------------------------------------------------------------------
function DetailRow({ label, children }: { label: string; children: React.ReactNode }) {
  if (children === undefined || children === null || children === "") return null;
  return (
    <div className="flex items-start gap-3 py-1 text-sm">
      <span className="text-muted-foreground w-16 shrink-0">{label}</span>
      <span className="text-foreground min-w-0 flex-1 break-words">{children}</span>
    </div>
  );
}

function RefList({ title, items }: { title: string; items: CoverageAssetRef[] }) {
  if (items.length === 0) return null;
  return (
    <div>
      <h4 className="text-muted-foreground mb-1 text-xs font-medium">
        {title} ({items.length})
      </h4>
      <div className="flex flex-col gap-1">
        {items.map((r) => (
          <div
            key={`${r.kind}-${r.id}`}
            className="flex flex-wrap items-start gap-2 rounded-lg bg-muted/60 px-2 py-1.5 text-xs"
          >
            <span className="shrink-0 font-mono text-muted-foreground">#{r.id}</span>
            {r.state && <span className="shrink-0 text-muted-foreground">{r.state}</span>}
            <span className="min-w-32 flex-1 break-words text-foreground">{r.summary || "—"}</span>
            {r.inherited && r.source_task_id && (
              <Badge variant="outline" className="shrink-0">
                Source #{r.source_task_id} · read-only
              </Badge>
            )}
          </div>
        ))}
      </div>
    </div>
  );
}

function AssetSheet({
  node,
  taskId,
  onOpenChange,
}: {
  node: CoverageGraphNode | null;
  taskId: string;
  onOpenChange: (open: boolean) => void;
}) {
  const meta = node ? kindMeta[node.kind] : null;
  const Icon = meta?.icon;
  const raw = node ? JSON.stringify(node, null, 2) : "";
  const [refs, setRefs] = React.useState<CoverageAssetRefs | null>(null);

  React.useEffect(() => {
    setRefs(null);
    if (!node?.asset_id) return;
    let cancelled = false;
    api
      .taskAssetRefs(taskId, node.asset_id)
      .then((r) => {
        if (!cancelled) setRefs(r);
      })
      .catch(() => {
        /* no refs or an error occurred: skip this section */
      });
    return () => {
      cancelled = true;
    };
  }, [node, taskId]);
  return (
    <Sheet open={node !== null} onOpenChange={onOpenChange}>
      <SheetContent side="right" className="flex w-full flex-col gap-0 p-0 data-[side=right]:sm:max-w-md">
        {node && meta && Icon && (
          <>
            <SheetHeader className="border-b p-4">
              <div className="flex items-center gap-2.5 pr-8">
                <span
                  className={cn("flex size-8 shrink-0 items-center justify-center rounded-lg shadow-sm", meta.iconBg)}
                >
                  <Icon className={cn("size-4", meta.iconFg)} />
                </span>
                <div className="min-w-0">
                  <SheetTitle className="leading-tight">{meta.label}</SheetTitle>
                  <span className="text-muted-foreground truncate font-mono text-xs" title={node.label}>
                    {node.label}
                  </span>
                </div>
              </div>
            </SheetHeader>
            <ScrollArea className="min-h-0 flex-1">
              <div className="flex w-full min-w-0 flex-col gap-4 p-4">
                <section>
                  <h4 className="text-muted-foreground mb-1 text-xs font-medium">Properties</h4>
                  <DetailRow label="Type">{meta.label}</DetailRow>
                  <DetailRow label="Test status">
                    {node.in_scope ? (
                      node.tested ? (
                        <span className="text-sage-strong">Tested</span>
                      ) : (
                        <span className="text-steel-strong">Untested</span>
                      )
                    ) : (
                      <span className="text-muted-foreground">Out of scope (connecting node)</span>
                    )}
                  </DetailRow>
                  <DetailRow label="Domain">{node.domain}</DetailRow>
                  <DetailRow label="Root domain">{node.root_domain}</DetailRow>
                  <DetailRow label="IP">{node.ip}</DetailRow>
                  <DetailRow label="Port">{node.port ? node.port : undefined}</DetailRow>
                  <DetailRow label="URL">
                    {node.url ? <span className="font-mono text-xs break-all">{node.url}</span> : undefined}
                  </DetailRow>
                  <DetailRow label="Title">{node.page_title}</DetailRow>
                  <DetailRow label="Status code">{node.status_code ? node.status_code : undefined}</DetailRow>
                  <DetailRow label="App">{node.app_name}</DetailRow>
                  <DetailRow label="Asset ID">
                    {node.asset_id ? <span className="font-mono text-xs">{node.asset_id}</span> : undefined}
                  </DetailRow>
                </section>
                {refs && (refs.intents.length > 0 || refs.facts.length > 0 || refs.findings.length > 0) && (
                  <section className="flex flex-col gap-3 border-t pt-3">
                    <RefList title="Related intents" items={refs.intents} />
                    <RefList title="Related facts" items={refs.facts} />
                    <RefList title="Related findings" items={refs.findings} />
                  </section>
                )}
                <section className="border-t pt-3">
                  <h4 className="text-muted-foreground mb-1.5 text-xs font-medium">Raw data</h4>
                  <pre className="bg-muted/60 text-foreground max-w-full overflow-hidden rounded-xl p-3 font-mono text-xs leading-relaxed break-all whitespace-pre-wrap">
                    {raw}
                  </pre>
                </section>
              </div>
            </ScrollArea>
          </>
        )}
      </SheetContent>
    </Sheet>
  );
}

function FoldSheet({
  fold,
  onOpenChange,
  onShowMore,
  onPick,
}: {
  fold: FoldNode | null;
  onOpenChange: (open: boolean) => void;
  onShowMore: (groupId: string) => void;
  onPick: (n: CoverageGraphNode) => void;
}) {
  const meta = fold ? kindMeta[fold.kind] : null;
  const Icon = meta?.icon;
  return (
    <Sheet open={fold !== null} onOpenChange={onOpenChange}>
      <SheetContent side="right" className="flex w-full flex-col gap-0 p-0 data-[side=right]:sm:max-w-md">
        {fold && meta && Icon && (
          <>
            <SheetHeader className="border-b p-4">
              <SheetTitle className="text-base">
                Hidden {meta.label} ({fold.hidden.length})
              </SheetTitle>
              <p className="text-muted-foreground text-xs">
                Tested items are shown first. Click "Show more" to pull the next batch into the graph.
              </p>
            </SheetHeader>
            <ScrollArea className="min-h-0 flex-1">
              <div className="flex flex-col gap-1 p-3">
                {fold.hidden.map((n) => (
                  <button
                    key={n.key}
                    type="button"
                    onClick={() => onPick(n)}
                    className="hover:bg-accent flex items-center gap-2 rounded-lg px-2 py-1.5 text-left text-sm"
                  >
                    <span
                      className={cn(
                        "flex size-5 shrink-0 items-center justify-center rounded",
                        n.tested ? meta.iconBg : "bg-chart-2",
                        n.tested ? meta.iconFg : "text-card",
                      )}
                    >
                      <Icon className="size-3" />
                    </span>
                    <span className="min-w-0 flex-1 truncate font-mono text-xs" title={n.label}>
                      {n.label}
                    </span>
                    {n.tested && <span className="size-1.5 shrink-0 rounded-full bg-sage-strong" />}
                  </button>
                ))}
              </div>
            </ScrollArea>
            <div className="border-t p-3">
              <Button className="w-full" variant="outline" onClick={() => onShowMore(fold.groupId)}>
                Show more (+{FOLD_STEP})
              </Button>
            </div>
          </>
        )}
      </SheetContent>
    </Sheet>
  );
}

// ---------------------------------------------------------------------------
function GraphInner({ taskId, coverageEnabled = true }: { taskId: string; coverageEnabled?: boolean }) {
  const [data, setData] = React.useState<{
    nodes: CoverageGraphNode[];
    edges: CoverageGraphEdge[];
  } | null>(null);
  const [expanded, setExpanded] = React.useState<Map<string, number>>(new Map());
  const [selectedAsset, setSelectedAsset] = React.useState<CoverageGraphNode | null>(null);
  const [selectedFoldId, setSelectedFoldId] = React.useState<string | null>(null);
  const [loading, setLoading] = React.useState(true);

  const containerRef = React.useRef<HTMLDivElement>(null);
  const graphRef = React.useRef<G6Graph | null>(null);
  const colors = useThemeColors();
  const icons = React.useMemo(() => buildKindIcons(colors.card), [colors.card]);
  // The click handler needs the latest key→RenderNode map (G6 event callbacks read it via ref).
  const renderMapRef = React.useRef<Map<string, RenderNode>>(new Map());
  const gDataRef = React.useRef<{ nodes: G6NodeDatum[]; edges: { source: string; target: string }[] }>({
    nodes: [],
    edges: [],
  });

  const fetchGraph = React.useCallback(() => {
    setLoading(true);
    api
      .taskCoverageGraph(taskId)
      .then((g) => {
        // Asset coverage disabled (B1): the graph still renders (in-scope assets/company links remain visible), but
        // tested state is flattened away — no test progress and no tested highlight.
        const nodes = coverageEnabled ? (g.nodes ?? []) : (g.nodes ?? []).map((n) => ({ ...n, tested: false }));
        setData({ nodes, edges: g.edges ?? [] });
      })
      .catch(() => {
        /* keep the previous data */
      })
      .finally(() => setLoading(false));
  }, [taskId, coverageEnabled]);

  React.useEffect(() => {
    fetchGraph();
  }, [fetchGraph]);

  const { renderNodes, renderEdges } = React.useMemo(
    () =>
      data
        ? computeVisible(data.nodes, data.edges, expanded)
        : { renderNodes: [] as RenderNode[], renderEdges: [] as CoverageGraphEdge[] },
    [data, expanded],
  );

  // Structure signature: rebuild the graph and re-run layout only when the visible node/edge set changes, to avoid needless jitter.
  const sig = React.useMemo(
    () =>
      `${renderNodes
        .map((n) => `${n.key}:${n.fold ? "f" : n.node.tested ? "t" : "u"}`)
        .sort()
        .join(",")}|${renderEdges.length}`,
    [renderNodes, renderEdges],
  );

  // Maintain gDataRef + renderMapRef (read by events and graph data application).
  gDataRef.current = {
    nodes: toG6Nodes(renderNodes),
    edges: renderEdges.map((e) => ({ source: e.src, target: e.dst })),
  };
  const rmap = new Map<string, RenderNode>();
  for (const rn of renderNodes) rmap.set(rn.key, rn);
  renderMapRef.current = rmap;

  const applyData = React.useCallback(() => {
    const graph = graphRef.current;
    if (!graph || graph.destroyed) return;
    graph.setData(gDataRef.current);
    // render() runs the d3-force layout asynchronously; if the component unmounts/destroys before
    // the layout lands, g6 throws accessing transform on the cleared context (see runtime/layout transformDataAfterLayout). This is a pure
    // teardown race — swallow it, functionality is unaffected; real render errors (graph not destroyed) are still logged.
    void graph.render().catch((err) => {
      if (!graph.destroyed) console.error("[coverage-graph] render:", err);
    });
  }, []);

  // Build the graph (once). Dynamic import avoids the window dependency during SSR/static export.
  React.useEffect(() => {
    let destroyed = false;
    let graph: G6Graph | null = null;
    void (async () => {
      const { Graph } = await import("@antv/g6");
      if (destroyed || !containerRef.current) return;
      // Read the tokens synchronously so the first frame is already themed (state lands a tick later).
      const initial = readThemeColors();
      graph = new Graph({
        container: containerRef.current,
        autoResize: true,
        autoFit: "view",
        // The canvas stays transparent so the card surface behind it supplies the theme background.
        node: { style: nodeStyle(initial, buildKindIcons(initial.card)) },
        edge: {
          style: { stroke: initial.border, lineWidth: 1, endArrow: false },
        },
        layout: {
          type: "d3-force",
          collide: { radius: (d: unknown) => (nd(d).size ? nd(d).size : 20) + 8 },
          link: {
            distance: (edge: unknown) => {
              // Top levels (company/root domain) sit farther from child nodes, leaves closer. edge.source may be an id or an already-resolved node.
              const s = (edge as { source: string | { id?: string } }).source;
              const srcId = typeof s === "string" ? s : (s?.id ?? "");
              const src = renderMapRef.current.get(srcId);
              const k = src && !src.fold ? src.kind : "endpoint";
              return k === "company" || k === "root_domain" ? 120 : 60;
            },
          },
          manyBody: {
            strength: (d: unknown) => (nd(d).kind === "endpoint" || nd(d).fold ? -60 : -200),
          },
        },
        behaviors: ["drag-element-force", "drag-canvas", "zoom-canvas"],
      });
      graph.on("node:click", (evt: unknown) => {
        const id = (evt as { target?: { id?: string } }).target?.id;
        if (!id) return;
        const rn = renderMapRef.current.get(id);
        if (!rn) return;
        if (rn.fold) setSelectedFoldId(rn.key);
        else setSelectedAsset(rn.node);
      });
      graphRef.current = graph;
      applyData();
    })();
    return () => {
      destroyed = true;
      // Stop the layout before destroying: shrink the race window between "layout in flight" and "context cleared".
      try {
        graph?.stopLayout();
      } catch {
        /* the graph may not be built yet or may have no layout context */
      }
      graph?.destroy();
      graphRef.current = null;
    };
  }, [applyData]);

  // Theme flip → repaint canvas styles from the re-read tokens (light ↔ dark without a reload).
  React.useEffect(() => {
    // First render still holds the fallback palette; the graph build reads the real tokens itself.
    if (colors.foreground === "currentColor") return;
    const graph = graphRef.current;
    if (!graph || graph.destroyed) return;
    graph.setOptions({
      node: { style: nodeStyle(colors, icons) },
      edge: { style: { stroke: colors.border, lineWidth: 1, endArrow: false } },
    });
    void graph.draw().catch((err) => {
      if (!graph.destroyed) console.error("[coverage-graph] theme:", err);
    });
  }, [colors, icons]);

  // Visible set changed → re-feed data + layout. sig is only a re-layout trigger (applyData reads gDataRef).
  // biome-ignore lint/correctness/useExhaustiveDependencies: sig is a deliberate re-layout trigger dependency
  React.useEffect(() => {
    applyData();
  }, [sig, applyData]);

  const showMore = React.useCallback((groupId: string) => {
    setExpanded((prev) => {
      const m = new Map(prev);
      m.set(groupId, (m.get(groupId) ?? FOLD_LIMIT) + FOLD_STEP);
      return m;
    });
  }, []);

  const selectedFold =
    selectedFoldId != null
      ? ((renderNodes.find((n) => n.fold && n.key === selectedFoldId) as FoldNode | undefined) ?? null)
      : null;
  React.useEffect(() => {
    if (selectedFoldId != null && !selectedFold) setSelectedFoldId(null);
  }, [selectedFoldId, selectedFold]);

  const total = data?.nodes.length ?? 0;
  const tested = data?.nodes.filter((n) => n.in_scope && n.tested).length ?? 0;
  const inScope = data?.nodes.filter((n) => n.in_scope).length ?? 0;

  return (
    <div className="relative h-full w-full">
      <div ref={containerRef} className="bg-card h-full w-full" />

      {/* Legend + stats + refresh (overlay) */}
      <div className="bg-card/95 pointer-events-auto absolute top-3 left-3 flex max-w-[340px] flex-col gap-2.5 rounded-2xl p-3.5 text-xs shadow-sm backdrop-blur">
        <div className="flex items-center justify-between gap-3">
          {total > 0 ? (
            <span className="text-muted-foreground">
              In scope <span className="text-foreground font-semibold tabular-nums">{inScope}</span>
              {coverageEnabled && (
                <>
                  {" "}
                  · Tested <span className="font-semibold tabular-nums text-sage-strong">{tested}</span>
                </>
              )}
            </span>
          ) : (
            <span className="text-muted-foreground">
              {loading ? "Loading…" : "No in-scope assets yet (anchor the task scope first)"}
            </span>
          )}
          <Button variant="ghost" size="icon" className="size-6" onClick={fetchGraph} title="Refresh">
            <RefreshCw className={cn("size-3.5", loading && "animate-spin")} />
          </Button>
        </div>
        <div className="flex flex-wrap gap-x-3 gap-y-1.5">
          {(Object.keys(kindMeta) as Kind[]).map((k) => {
            const m = kindMeta[k];
            const Icon = m.icon;
            return (
              <span key={k} className="text-foreground inline-flex items-center gap-1.5">
                <span className={cn("flex size-4 items-center justify-center rounded", m.iconBg)}>
                  <Icon className={cn("size-2.5", m.iconFg)} />
                </span>
                {m.label}
              </span>
            );
          })}
        </div>
        <div className="border-border/60 text-muted-foreground flex flex-wrap gap-x-3 gap-y-1.5 border-t pt-2">
          {coverageEnabled && (
            <>
              <span className="inline-flex items-center gap-1.5">
                <span className="size-3 rounded-full bg-sage-strong" /> Tested (highlighted)
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="size-3 rounded-full bg-chart-2" /> Untested
              </span>
            </>
          )}
          <span className="inline-flex items-center gap-1.5">
            <span className="size-3 rounded-full border border-dashed border-chart-2 bg-sand" /> Out of scope
          </span>
        </div>
        <p className="text-muted-foreground/80 border-border/60 border-t pt-2 leading-relaxed">
          Force-directed layout; drag nodes and scroll to zoom. The gray "⋯" is a fold node — click it to expand more.
        </p>
      </div>

      <AssetSheet node={selectedAsset} taskId={taskId} onOpenChange={(o) => !o && setSelectedAsset(null)} />
      <FoldSheet
        fold={selectedFold}
        onOpenChange={(o) => !o && setSelectedFoldId(null)}
        onShowMore={showMore}
        onPick={(n) => {
          setSelectedFoldId(null);
          setSelectedAsset(n);
        }}
      />
    </div>
  );
}

export function CoverageGraphTab({ taskId, coverageEnabled = true }: { taskId: string; coverageEnabled?: boolean }) {
  return (
    <Card>
      <CardContent className="p-0">
        <div className="h-[72vh] w-full overflow-hidden rounded-xl">
          <GraphInner taskId={taskId} coverageEnabled={coverageEnabled} />
        </div>
      </CardContent>
    </Card>
  );
}
