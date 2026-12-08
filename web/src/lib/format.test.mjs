import assert from "node:assert/strict";
import test from "node:test";

const { formatBytes } = await import("./format.ts");

test("formatBytes moves to the next unit instead of rounding up to 1024.0", () => {
  assert.equal(formatBytes(1024 ** 2 - 1), "1.0 MB");
  assert.equal(formatBytes(1024 ** 3 - 1), "1.0 GB");
  assert.equal(formatBytes(1023), "1023 B");
});

test("formatBytes handles missing and empty sizes", () => {
  assert.equal(formatBytes(0), "0 B");
  assert.equal(formatBytes(0, { empty: "—" }), "—");
  assert.equal(formatBytes(null, { empty: "—" }), "—");
  assert.equal(formatBytes(1536), "1.5 KB");
});
