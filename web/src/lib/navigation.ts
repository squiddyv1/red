// Only an explicit navigation writes history. Rendering and polling never do.
export const NAVIGATION_EVENT = "artex:navigation";

// Write view state into the URL so back/forward restore it. `push` for a user
// action, `replace` for normalization (a stored default, a server-corrected
// path) that must not add an entry of its own.
export function updateQuery(values: Record<string, string | null>, mode: "push" | "replace" = "push") {
  const url = new URL(window.location.href);
  for (const [key, value] of Object.entries(values)) {
    if (value === null) url.searchParams.delete(key);
    else url.searchParams.set(key, value);
  }
  if (url.href === window.location.href) return;
  // Next patches these native methods to retain its router state, so the
  // client router stays in sync. Never copy Next's private history flags.
  window.history[mode === "push" ? "pushState" : "replaceState"](null, "", url);
  window.dispatchEvent(new Event(NAVIGATION_EVENT));
}

export function readQuery(search: string, key: string, fallback: string, allowed?: readonly string[]): string {
  const value = new URLSearchParams(search).get(key);
  return value !== null && (!allowed || allowed.includes(value)) ? value : fallback;
}

// A finding opened from a task belongs back in that task's Findings tab, not
// the cross-task list.
export function findingReturnHref(task: string | null) {
  return task ? `/function/tasks/detail?id=${encodeURIComponent(task)}&tab=findings` : "/function/findings";
}
