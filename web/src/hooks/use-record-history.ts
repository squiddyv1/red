"use client";

import * as React from "react";

import { usePathname } from "next/navigation";

import { useQueryState } from "@/hooks/use-query-state";

// Inspectors (traffic, commands, LLM records) have no detail route. Cache the
// rows visited here in memory so back/forward can reopen one even after the
// filter or page changed. Payloads never go into history.state, localStorage or
// the URL; a reload resolves the id against the rows currently loaded.
const visited = new Map<string, { id: string | number }>();

export function useRecordHistory<T extends { id: string | number }>(key: string, rows: readonly T[]) {
  const pathname = usePathname();
  const [id, setID] = useQueryState(key, "");
  const prefix = `${pathname}:${key}:`;
  const selected = (visited.get(prefix + id) as T | undefined) ?? rows.find((row) => String(row.id) === id) ?? null;
  const select = React.useCallback(
    (row: T | null) => {
      if (row) {
        const cacheKey = prefix + String(row.id);
        // Re-insert so the most recent selection is last in insertion order.
        visited.delete(cacheKey);
        visited.set(cacheKey, row);
        // Bound retention while an operator walks a large log.
        if (visited.size > 100) {
          const oldest = visited.keys().next().value;
          if (oldest !== undefined) visited.delete(oldest);
        }
      }
      setID(row === null ? "" : String(row.id));
    },
    [prefix, setID],
  );
  return [selected, select] as const;
}
