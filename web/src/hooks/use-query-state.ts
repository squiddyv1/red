"use client";

import * as React from "react";

import { usePathname } from "next/navigation";

import { NAVIGATION_EVENT, readQuery, updateQuery } from "@/lib/navigation";

function subscribe(notify: () => void) {
  window.addEventListener("popstate", notify);
  window.addEventListener(NAVIGATION_EVENT, notify);
  return () => {
    window.removeEventListener("popstate", notify);
    window.removeEventListener(NAVIGATION_EVENT, notify);
  };
}

const snapshot = () => window.location.search;
// A stable server snapshot keeps static export working without a Suspense
// wrapper: the first paint uses the fallback, the subscription then reads the
// real URL. Back/forward re-reads it instead of mirroring state into history.
const serverSnapshot = () => "";

export function useQueryState(key: string, fallback: string, allowed?: readonly string[]) {
  usePathname(); // Re-read when a Next client navigation changes the page.
  const search = React.useSyncExternalStore(subscribe, snapshot, serverSnapshot);
  const value = readQuery(search, key, fallback, allowed);
  const setValue = React.useCallback(
    (next: React.SetStateAction<string>) => {
      const current = readQuery(window.location.search, key, fallback, allowed);
      const resolved = typeof next === "function" ? next(current) : next;
      if (resolved === current) return;
      if (!allowed || allowed.includes(resolved)) updateQuery({ [key]: resolved });
    },
    [key, fallback, allowed],
  );
  return [value, setValue] as const;
}
