// Task cards stay mounted while the operator switches task, so a response started
// for task A can land after the card shows task B. createTaskRequestGuard decides
// whether that response may still write.
import assert from "node:assert/strict";
import test from "node:test";

const { createTaskRequestGuard } = await import("./utils.ts");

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
