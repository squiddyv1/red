import { type ClassValue, clsx } from "clsx";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

// safeFetchInit pins the two fetch options every API call must keep whatever the
// caller passed: credentials stay same-origin, and a redirect is an error rather
// than a silent hop to another origin.
export function safeFetchInit(init?: RequestInit): RequestInit {
  return { ...init, credentials: "same-origin", redirect: "error" };
}

// A card that stays mounted while its task changes cannot trust an async response
// that arrives later: a late read for the previous task would paint that task's
// rules into the new card, and a late write could clear its half-typed form.
// createTaskRequestGuard names the task the card shows now (begin() fails to stay
// current once it moved) and drops a response a newer request has replaced.
export interface TaskRequestTicket {
  task: string;
  request: number;
}

export function createTaskRequestGuard(initialTask: string) {
  let task = initialTask;
  let request = 0;
  return {
    show(next: string) {
      task = next;
    },
    begin(): TaskRequestTicket {
      return { task, request: ++request };
    },
    // current: the ticket belongs to the task shown now and no newer request exists.
    current(ticket: TaskRequestTicket): boolean {
      return ticket.task === task && ticket.request === request;
    },
    // sameTask: the ticket belongs to the task shown now, whatever newer requests exist.
    sameTask(ticket: TaskRequestTicket): boolean {
      return ticket.task === task;
    },
  };
}

// Helper for onInteractOutside close decisions in sheets/dialogs (Sheet/Dialog).
//
// Background: Radix popovers inside a sheet (Select dropdowns, DropdownMenu, Popover, etc.)
// portal outside the sheet. With a popover open, clicking the overlay or outside the sheet
// to dismiss it makes this one pointerdown get handled by both the Select and the Sheet
// DismissableLayers; Select closes first as a discrete event React flushes synchronously, so
// by the time Sheet's handler runs the popover's data-state has long flipped to closed — detecting "right now" whether a popover is open is inherently unreliable (verified empirically).
//
// Correct approach: Radix listens for pointerdown in the bubble phase; we record in the
// capture phase (earlier) whether any popover is open right now, and onInteractOutside reads that recorded value to decide whether to allow closing.
function isRadixOverlayOpenNow(): boolean {
  if (typeof document === "undefined") return false;
  return !!document.querySelector(
    [
      "[data-slot='select-trigger'][data-state='open']",
      "[data-slot='select-content'][data-state='open']",
      "[role='listbox'][data-state='open']",
      "[data-radix-popper-content-wrapper]",
      // Base UI Combobox popup (New task sheet etc.): open state is data-open, not data-state.
      "[data-slot='combobox-content'][data-open]",
      // An open menu-type trigger (DropdownMenu etc.). Only triggers that announce a popup count: the trigger of the
      // open sheet/dialog itself (aria-haspopup="dialog") and an expanded Collapsible/Accordion (no aria-haspopup) also
      // carry aria-expanded + data-state=open, and counting them would stop every overlay click from closing that sheet/dialog.
      // A Popover trigger is aria-haspopup="dialog" too; its open content is already matched by the popper wrapper above.
      "[aria-haspopup]:not([aria-haspopup='dialog'])[aria-expanded='true'][data-state='open']",
    ].join(","),
  );
}

let overlayOpenAtLastPointerDown = false;
if (typeof document !== "undefined") {
  document.addEventListener(
    "pointerdown",
    () => {
      overlayOpenAtLastPointerDown = isRadixOverlayOpenNow();
    },
    true, // capture: record before Radix's bubble-phase pointerdown handlers
  );
}

// radixOverlayWasOpenAtPointerDown returns whether a Radix popover was open at the most
// recent pointerdown. Sheets/dialogs use it: overlay click with a popover open → dismiss only the popover, keep themselves open.
export function radixOverlayWasOpenAtPointerDown(): boolean {
  return overlayOpenAtLastPointerDown;
}

// overlayDismissBlocked is the onInteractOutside decision of a sheet or dialog: the
// only interaction that closes it is a click on its own overlay while no popover is
// open. Everything else (a popover option, a focus move after the popover closes, or
// the sheet's own trigger) is prevented. Callers still run their own handler.
export function overlayDismissBlocked(e: { detail: { originalEvent: { target: unknown } } }, slot: string): boolean {
  const target = e.detail.originalEvent.target as Element | null;
  const onOverlay = !!target?.closest?.(`[data-slot='${slot}']`);
  return !onOverlay || radixOverlayWasOpenAtPointerDown();
}

// copyText writes text to the clipboard and returns whether it succeeded.
// Background: navigator.clipboard is only available in secure contexts (HTTPS /
// localhost); it is undefined when accessed via IP + HTTP, so we fall back to execCommand("copy").
export async function copyText(text: string): Promise<boolean> {
  if (navigator.clipboard && window.isSecureContext) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // continue with the fallback
    }
  }
  try {
    const textarea = document.createElement("textarea");
    textarea.value = text;
    textarea.style.position = "fixed";
    textarea.style.left = "-9999px";
    textarea.style.top = "0";
    document.body.appendChild(textarea);
    textarea.focus();
    textarea.select();
    const ok = document.execCommand("copy");
    document.body.removeChild(textarea);
    return ok;
  } catch {
    return false;
  }
}

export const getInitials = (str: string): string => {
  if (typeof str !== "string" || !str.trim()) return "?";

  return (
    str
      .trim()
      .split(/\s+/)
      .filter(Boolean)
      .map((word) => word[0])
      .join("")
      .toUpperCase() || "?"
  );
};

export function formatCurrency(
  amount: number,
  opts?: {
    currency?: string;
    locale?: string;
    minimumFractionDigits?: number;
    maximumFractionDigits?: number;
    noDecimals?: boolean;
  },
) {
  const { currency = "USD", locale = "en-US", minimumFractionDigits, maximumFractionDigits, noDecimals } = opts ?? {};

  const formatOptions: Intl.NumberFormatOptions = {
    style: "currency",
    currency,
    minimumFractionDigits: noDecimals ? 0 : minimumFractionDigits,
    maximumFractionDigits: noDecimals ? 0 : maximumFractionDigits,
  };

  return new Intl.NumberFormat(locale, formatOptions).format(amount);
}

// A stored secret (proxy, token) reaches the client masked: the server replaces
// the whole value with "__masked…". Send it back verbatim on write and the server
// keeps the stored value; never render it in an input, where it would look like
// placeholder text the user should delete.
export function isMaskedSecret(v: string | undefined | null): boolean {
  return typeof v === "string" && v.startsWith("__masked__");
}
