// Guard tests for cards and sheets. No DOM: a stub document records the
// capture-phase pointerdown listener and answers querySelector from fake elements.
import assert from "node:assert/strict";
import test from "node:test";

let elements = [];
let onPointerDown = null;
globalThis.document = {
  documentElement: {},
  addEventListener(type, fn, capture) {
    if (type === "pointerdown" && capture === true) onPointerDown = fn;
  },
  querySelector: (selector) => elements.find((el) => matchesAny(el, selector)) ?? null,
};

const { createTaskRequestGuard, overlayDismissBlocked } = await import("./utils.ts");

// Supports exactly the selector forms the guard uses: [a], [a='v'] and :not([a='v']), compounded,
// joined by commas. Anything else throws, so a new selector form fails this test instead of silently not matching.
function matchesAny(attrs, selectorList) {
  return selectorList.split(",").some((raw) => {
    const compound = raw.trim();
    const parts = [...compound.matchAll(/(:not\()?\[([\w-]+)(?:='([^']*)')?\]\)?/g)];
    if (parts.map((m) => m[0]).join("") !== compound) throw new Error(`unsupported selector: ${compound}`);
    return parts.every(([, negated, name, value]) => {
      const has = value === undefined ? name in attrs : attrs[name] === value;
      return negated ? !has : has;
    });
  });
}

// Runs one outside interaction: the elements present at pointerdown, then the guard on a target
// that is either the overlay or something else. Returns whether the guard blocked the close.
function blocked(present, { onOverlay = true, slot = "sheet-overlay" } = {}) {
  elements = present;
  onPointerDown();
  const target = { closest: (sel) => (onOverlay && sel === `[data-slot='${slot}']` ? {} : null) };
  return overlayDismissBlocked({ detail: { originalEvent: { target } } }, slot);
}

const sheetTrigger = {
  "aria-haspopup": "dialog",
  "aria-expanded": "true",
  "data-state": "open",
  "data-slot": "button",
};

test("a response started for another task never becomes current", () => {
  const guard = createTaskRequestGuard("A");
  const forA = guard.begin();
  assert.equal(guard.current(forA), true);
  assert.equal(guard.sameTask(forA), true);

  guard.show("B");
  assert.equal(guard.current(forA), false);
  assert.equal(guard.sameTask(forA), false);
});

test("only the newest request for the current task is current", () => {
  const guard = createTaskRequestGuard("A");
  const first = guard.begin();
  const second = guard.begin();
  assert.equal(guard.current(first), false);
  assert.equal(guard.current(second), true);
  assert.equal(guard.sameTask(first), true);

  // A newer request started after a switch belongs to the new task only.
  guard.show("B");
  const forB = guard.begin();
  assert.equal(guard.current(second), false);
  assert.equal(guard.current(forB), true);
});

test("overlay click with nothing open closes the sheet and the dialog", () => {
  assert.equal(blocked([]), false);
  assert.equal(blocked([], { slot: "dialog-overlay" }), false);
});

test("a click that is not on the overlay never closes", () => {
  assert.equal(blocked([], { onOverlay: false }), true);
});

test("overlay click with an open Radix Select only closes the Select", () => {
  assert.equal(blocked([{ "data-slot": "select-content", "data-state": "open" }]), true);
  assert.equal(blocked([{ role: "listbox", "data-state": "open" }]), true);
});

test("overlay click with an open Radix popper (Popover, DropdownMenu content) only closes it", () => {
  assert.equal(blocked([{ "data-radix-popper-content-wrapper": "" }]), true);
});

test("overlay click with an open Base UI Combobox only closes the Combobox", () => {
  assert.equal(blocked([{ "data-slot": "combobox-content", "data-open": "" }]), true);
  assert.equal(blocked([{ "data-slot": "combobox-content", "data-closed": "" }]), false);
});

test("an open menu trigger counts as an open popup", () => {
  assert.equal(blocked([{ "aria-haspopup": "menu", "aria-expanded": "true", "data-state": "open" }]), true);
});

test("the trigger of the open sheet/dialog does not block its own overlay close", () => {
  assert.equal(blocked([sheetTrigger]), false);
  assert.equal(blocked([sheetTrigger], { slot: "dialog-overlay" }), false);
});

test("an expanded Collapsible (sidebar group) does not block the overlay close", () => {
  assert.equal(blocked([{ "aria-expanded": "true", "data-state": "open", "data-slot": "collapsible-trigger" }]), false);
});
