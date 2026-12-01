"use client";

import * as React from "react";

import Link from "next/link";
import { useSearchParams } from "next/navigation";

import { ArrowLeftIcon } from "lucide-react";

import { AgentEditor } from "@/components/agent-editor";
import { PageHeader } from "@/components/page-header";
import { Button } from "@/components/ui/button";

// Deep-link editor page for one agent. The primary flow is the drawer on
// /system/agents; this page reuses the same AgentEditor component full-width so a
// direct URL (or an external link) still opens the editor.
function AgentDetailInner() {
  const searchParams = useSearchParams();
  const key = searchParams.get("key") ?? "";

  return (
    <div className="flex flex-1 flex-col gap-4">
      <div className="flex items-start gap-2">
        <Button asChild variant="ghost" size="icon-sm" className="mt-1">
          <Link href="/system/agents" aria-label="Back to agents">
            <ArrowLeftIcon className="size-4" />
          </Link>
        </Button>
        <PageHeader
          title="Agent"
          subtitle={key ? <span className="font-mono text-xs">{key}</span> : "Agent not specified"}
        />
      </div>
      <div className="flex min-h-0 flex-1 flex-col rounded-[20px] bg-card">
        <AgentEditor agentKey={key} />
      </div>
    </div>
  );
}

// useSearchParams must sit under a Suspense boundary for static export.
export default function AgentDetailPage() {
  return (
    <React.Suspense fallback={null}>
      <AgentDetailInner />
    </React.Suspense>
  );
}
