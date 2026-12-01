// Pager state-machine tests for the traffic Stream tab, run with:
//   node --test web/scripts/traffic-stream.test.mjs
// The pager is plain TypeScript with a type-only import, so it transpiles and
// runs without a browser, React or the API client.

import ts from "typescript";

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { test } from "node:test";
import { setImmediate } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

const web = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

function loadPager() {
  const file = path.join(web, "src/lib/traffic-stream.ts");
  const output = ts.transpileModule(fs.readFileSync(file, "utf8"), {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
  }).outputText;
  const exports = {};
  vm.runInNewContext(output, { exports, Error, Promise, setTimeout });
  return exports.createTrafficStreamPager;
}

const createTrafficStreamPager = loadPager();
const flush = () => setImmediate();
const plain = (value) => JSON.parse(JSON.stringify(value));

function message(seq, direction = "c2s") {
  return { seq, direction, ts: seq, kind: 1, type: "text", size: 1, payload: String(seq) };
}

function pendingPager() {
  const calls = [];
  let state;
  const pager = createTrafficStreamPager(
    (...args) =>
      new Promise((resolve, reject) => {
        calls.push({ args, resolve, reject });
      }),
    (next) => {
      state = next;
    },
  );
  return { pager, calls, state: () => state };
}

test("changing the direction resets pagination and discards a stale response", async () => {
  const p = pendingPager();
  p.pager.select("ws", "c2s");
  p.calls[0].resolve({ items: [message(1), message(3)], total: 60, message_total: 60 });
  await flush();
  p.pager.loadMore();
  assert.deepEqual(p.calls[1].args, ["ws", 2, 50, "c2s"]);

  p.pager.select("ws", "s2c");
  assert.deepEqual(plain(p.state().items), []);
  assert.equal(p.state().total, 0);
  assert.equal(p.state().messageTotal, 0);
  assert.equal(p.state().loadingMore, false);
  assert.deepEqual(p.calls[2].args, ["ws", 0, 50, "s2c"]);
  // The old filtered page must not land after the filter changed.
  p.calls[1].resolve({ items: [message(5)], total: 60, message_total: 60 });
  await flush();
  assert.deepEqual(plain(p.state().items), []);
  assert.equal(p.state().loading, true);

  p.calls[2].resolve({ items: [message(2, "s2c")], total: 1, message_total: 1 });
  await flush();
  assert.deepEqual(plain(p.state().items.map((item) => item.seq)), [2]);
  assert.equal(p.state().total, 1);
  assert.equal(p.state().messageTotal, 1);
});

test("Load more uses the filtered offset, and Refresh discards a pending page and its error", async () => {
  const p = pendingPager();
  p.pager.select("ws", "s2c");
  p.calls[0].resolve({ items: [message(2, "s2c"), message(4, "s2c")], total: 4, message_total: 3 });
  await flush();
  p.pager.loadMore();
  p.pager.loadMore();
  assert.equal(p.calls.length, 2);
  assert.deepEqual(p.calls[1].args, ["ws", 2, 50, "s2c"]);

  p.pager.refresh();
  assert.deepEqual(p.calls[2].args, ["ws", 0, 50, "s2c"]);
  p.calls[1].reject(new Error("old page failed"));
  await flush();
  assert.equal(p.state().error, null);
  assert.equal(p.state().loading, true);

  p.calls[2].resolve({ items: [message(2, "s2c")], total: 2, message_total: 1 });
  await flush();
  assert.equal(p.state().messageTotal, 1);
  // All messages are loaded, but the meta warning still needs fetching.
  p.pager.loadMore();
  assert.deepEqual(p.calls[3].args, ["ws", 1, 50, "s2c"]);
  p.calls[3].resolve({ items: [{ ...message(121, "meta"), type: "meta" }], total: 2, message_total: 1 });
  await flush();
  assert.deepEqual(plain(p.state().items.map((item) => item.seq)), [2, 121]);
  assert.equal(p.state().messageTotal, 1);
  p.pager.loadMore();
  assert.equal(p.calls.length, 4);
});

test("cancellation suppresses late results, and a current error can be refreshed", async () => {
  const p = pendingPager();
  p.pager.select("ws", "");
  p.pager.cancel();
  p.calls[0].resolve({ items: [message(1)], total: 1, message_total: 1 });
  await flush();
  assert.deepEqual(plain(p.state().items), []);

  p.pager.select("sse", "c2s");
  p.calls[1].reject(new Error("connection lost"));
  await flush();
  assert.equal(p.state().error, "connection lost");
  assert.equal(p.state().loading, false);

  p.pager.refresh();
  p.calls[2].resolve({ items: [], total: 0, message_total: 0 });
  await flush();
  assert.equal(p.state().error, null);
  assert.equal(p.state().loading, false);
  assert.equal(p.state().total, 0);
  assert.equal(p.state().messageTotal, 0);
});
