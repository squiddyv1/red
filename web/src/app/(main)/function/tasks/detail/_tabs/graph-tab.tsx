"use client";

import * as React from "react";

import dynamic from "next/dynamic";

import { Card, CardContent } from "@/components/ui/card";
import { api } from "@/lib/api";
import type { Edge, TaskNode } from "@/lib/types";

// @xyflow/react is ~188 KB raw; only load it when the graph tab mounts.
const ExplorationGraph = dynamic(() => import("@/components/exploration-graph").then((m) => m.ExplorationGraph), {
  ssr: false,
  loading: () => <div className="h-[72vh]" />,
});

export function GraphTab({ taskId }: { taskId: string }) {
  const [nodes, setNodes] = React.useState<TaskNode[]>([]);
  const [edges, setEdges] = React.useState<Edge[]>([]);
  // Signature of the previous graph data: polling skips setState on identical data to avoid
  // rebuilding the whole graph (so dragging is not jarred by the 20s poll). Only render-affecting fields count.
  const sigRef = React.useRef("");
  // Validator of the last 200 response; sent back so an unchanged graph costs a bodyless 304.
  const etagRef = React.useRef<string | null>(null);

  React.useEffect(() => {
    let cancelled = false;
    sigRef.current = ""; // task switch: force the next refresh
    etagRef.current = null;
    const load = () => {
      api
        .explorationGraphConditional(taskId, etagRef.current)
        .then((result) => {
          if (cancelled) return;
          if (result.etag) etagRef.current = result.etag;
          if (result.notModified || !result.data) return;
          const ns = result.data.nodes ?? [];
          const es = result.data.edges ?? [];
          const sig = JSON.stringify([
            ns.map((n) => [n.id, n.type, n.state, n.priority, n.payload]),
            es.map((e) => [e.src, e.dst, e.rel]),
          ]);
          if (sig === sigRef.current) return; // unchanged → do not rebuild
          sigRef.current = sig;
          setNodes(ns);
          setEdges(es);
        })
        .catch(() => {
          /* keep last good data */
        });
    };
    load();
    const timer = setInterval(load, 20000);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [taskId]);

  return (
    <Card>
      <CardContent className="p-0">
        <ExplorationGraph nodes={nodes} edges={edges} className="h-[72vh]" />
      </CardContent>
    </Card>
  );
}
