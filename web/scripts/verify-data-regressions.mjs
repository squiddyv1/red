import { chromium } from "playwright-core";

import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const webRoot = dirname(here);
const repoRoot = dirname(webRoot);
const baseURL = process.env.UI_BASE_URL ?? "http://127.0.0.1:3000";

const chromiumCandidates = [
  process.env.CHROMIUM_PATH,
  "/usr/bin/chromium",
  "/usr/bin/chromium-browser",
  "/usr/bin/google-chrome",
  "/home/clark-vm/.cache/ms-playwright/chromium-1234/chrome-linux/chrome",
].filter(Boolean);
const executablePath = chromiumCandidates.find((candidate) => existsSync(candidate));
if (!executablePath) throw new Error("Set CHROMIUM_PATH to a Chromium or Chrome executable.");

const results = [];
function assert(condition, message) {
  if (!condition) throw new Error(message);
}
async function check(name, fn) {
  try {
    await page.goto("about:blank").catch(() => {
      // A closing page can reject the reset; the next goto still starts a fresh document.
    });
    const details = await fn();
    results.push({ name, passed: true, details });
    console.log(`PASS ${name}${details ? ` ${JSON.stringify(details)}` : ""}`);
  } catch (error) {
    results.push({ name, passed: false, error: error.message });
    console.log(`FAIL ${name}: ${error.message}`);
  }
}

function read(path) {
  return readFileSync(path, "utf8");
}

function parseGoQuotedList(raw) {
  return [...raw.matchAll(/"([^"]+)"/g)].map((match) => match[1]);
}

// F5: mock notification metadata must match the real channel implementations.
function expectedNotifyKinds() {
  const kinds = ["dingtalk", "feishu", "wecom", "webhook", "telegram", "email"];
  const expected = {};
  for (const kind of kinds) {
    const source = read(join(repoRoot, "notify", `${kind}.go`));
    const rate = source.match(/DefaultRatePerMin\(\) int \{ return (\d+) \}/);
    const secrets = source.match(/SecretKeys\(\) \[\]string \{ return \[\]string\{([^}]*)\} \}/);
    assert(rate, `${kind}.go is missing a parseable DefaultRatePerMin`);
    assert(secrets, `${kind}.go is missing a parseable SecretKeys`);
    expected[kind] = {
      default_rate_per_min: Number(rate[1]),
      secret_keys: parseGoQuotedList(secrets[1]).sort(),
    };
  }
  return expected;
}

function actualNotifyKinds() {
  const source = read(join(webRoot, "src/lib/mock/handler.ts"));
  const block = source.match(/const mockNotifyKinds[\s\S]*?= \[([\s\S]*?)\n\];/);
  assert(block, "mockNotifyKinds block not found");
  const actual = {};
  for (const line of block[1].split("\n")) {
    const match = line.match(/kind: "([^"]+)",\s*default_rate_per_min: (\d+),\s*secret_keys: \[([^\]]*)\]/);
    if (!match) continue;
    actual[match[1]] = {
      default_rate_per_min: Number(match[2]),
      secret_keys: parseGoQuotedList(match[3]).sort(),
    };
  }
  return actual;
}

const browser = await chromium.launch({ executablePath, headless: true, args: ["--no-sandbox"] });
const page = await browser.newPage({ viewport: { width: 1440, height: 1000 } });

await check("F5 notify kinds mirror notify/*.go", async () => {
  const expected = expectedNotifyKinds();
  const actual = actualNotifyKinds();
  assert(Object.keys(actual).length === 6, `expected six mock kinds, found ${Object.keys(actual).length}`);
  for (const [kind, want] of Object.entries(expected)) {
    assert(actual[kind], `mock kind ${kind} is missing`);
    assert(
      actual[kind].default_rate_per_min === want.default_rate_per_min,
      `${kind}.default_rate_per_min: mock ${actual[kind].default_rate_per_min} != backend ${want.default_rate_per_min}`,
    );
    assert(
      JSON.stringify(actual[kind].secret_keys) === JSON.stringify(want.secret_keys),
      `${kind}.secret_keys: mock ${JSON.stringify(actual[kind].secret_keys)} != backend ${JSON.stringify(want.secret_keys)}`,
    );
  }
  return { kinds: Object.keys(actual) };
});

await check("F1 chat POST persists the user message across re-entry", async () => {
  const message = `regression persistence probe ${Date.now()}`;
  await page.goto(`${baseURL}/chat`, { waitUntil: "networkidle", timeout: 60000 });
  await page.getByRole("button", { name: /New conversation/ }).click();
  await page.waitForTimeout(600);
  await page.locator("main button[role=combobox]").filter({ hasText: "Select an agent" }).first().click();
  await page.waitForTimeout(300);
  await page
    .getByRole("option", { name: /Finding retest/ })
    .first()
    .click();
  await page.waitForTimeout(400);
  const composer = page.locator("main textarea");
  await composer.fill(message);
  await page.getByRole("button", { name: "Send message" }).click();
  await page.waitForURL(/\/chat\?c=\d+/, { timeout: 10000 });
  await page.waitForTimeout(1200);
  const live = await page.getByText(message, { exact: true }).count();
  assert(live > 0, "sent message is absent before reload");
  const url = page.url();
  await page.evaluate(() => window.next.router.push("/dashboard"));
  await page.waitForTimeout(800);
  await page.evaluate((target) => window.next.router.push(target), url);
  await page.waitForTimeout(1500);
  const reloaded = await page.getByText(message, { exact: true }).count();
  assert(reloaded > 0, "sent message is absent after re-entering the conversation (GET returned no stored message)");
  return { url, live, reloaded };
});

await check("F2 findings tab ignores a delayed response from the previous task", async () => {
  await page.goto(`${baseURL}/function/tasks/detail?id=t-acme-web`, { waitUntil: "networkidle", timeout: 60000 });
  await page.evaluate(() => {
    window.__holdMockDelays = true;
    window.__heldMockDelays = [];
    if (!window.__mockDelayPatched) {
      const original = window.setTimeout;
      window.setTimeout = (fn, ms, ...args) => {
        if (ms === 120 && window.__holdMockDelays) {
          window.__heldMockDelays.push(() => fn(...args));
          return 0;
        }
        return original(fn, ms, ...args);
      };
      window.__mockDelayPatched = true;
    }
  });
  await page.getByRole("tab", { name: "Findings" }).click();
  await page.waitForTimeout(350);
  const held = await page.evaluate(() => window.__heldMockDelays.length);
  assert(held > 0, "no mock response was held; cannot exercise the race");
  await page.evaluate(() => {
    window.__holdMockDelays = false;
    window.next.router.push("/function/tasks/detail?id=t-shop-pay");
  });
  const taskBFinding = "shop uses an outdated component with a known RCE";
  await page.getByText(taskBFinding, { exact: false }).waitFor({ state: "visible", timeout: 20000 });
  await page.evaluate(() => {
    window.__holdMockDelays = false;
    const pending = window.__heldMockDelays.splice(0);
    for (const resolve of pending) resolve();
  });
  await page.waitForTimeout(900);
  const stillB = await page.getByText(taskBFinding, { exact: false }).count();
  assert(stillB > 0, "a delayed task A response overwrote the task B findings list");
  return { held, stillB };
});

await check("F3 duplicate review pairs findings from the same task and class", async () => {
  await page.goto(`${baseURL}/function/findings`, { waitUntil: "networkidle", timeout: 60000 });
  await page.getByText("Possible duplicate").first().waitFor({ state: "visible", timeout: 20000 });
  const reviews = await page.evaluate(() => {
    const h2 = [...document.querySelectorAll("h2")].find((element) =>
      element.textContent?.includes("Possible duplicate"),
    );
    if (!h2) return null;
    const fiberKey = Object.keys(h2).find((key) => key.startsWith("__reactFiber$"));
    let fiber = h2[fiberKey];
    while (fiber && !(fiber.type && fiber.type.name === "FindingDuplicateReviews")) fiber = fiber.return;
    if (!fiber) return null;
    let hook = fiber.memoizedState;
    while (hook) {
      const state = hook.memoizedState;
      if (Array.isArray(state) && state.length > 0 && state[0]?.primary) return state;
      hook = hook.next;
    }
    return null;
  });
  assert(reviews && reviews.length > 0, "duplicate review state not found");
  const review = reviews[0];
  assert(review.primary.id !== review.duplicate.id, "primary and duplicate use the same finding id");
  assert(review.primary.task_id === review.duplicate.task_id, "duplicate review spans two different tasks");
  assert(
    review.primary.vulnclass === review.duplicate.vulnclass,
    `duplicate review classes differ: ${review.primary.vulnclass} vs ${review.duplicate.vulnclass}`,
  );
  assert(!(review.primary.id === "f-1" && review.duplicate.id === "f-2"), "stale f-1/f-2 fixture is still in use");
  assert(review.score > 0 && review.score <= 1, `invalid score ${review.score}`);
  assert(review.reason && review.reason.trim().length > 0, "duplicate review has no reason");
  return {
    pair: [review.primary.id, review.duplicate.id],
    task: review.primary.task_id,
    vulnclass: review.primary.vulnclass,
  };
});

await check("F6 asset-view duplicate resolution refreshes the asset tree", async () => {
  await page.goto(`${baseURL}/function/findings`, { waitUntil: "networkidle", timeout: 60000 });
  await page.getByRole("tab", { name: "By asset" }).click({ timeout: 30000 });
  await page.getByText("Possible duplicate").first().waitFor({ state: "visible", timeout: 20000 });
  await page.waitForTimeout(900);
  const calls = await page.evaluate(() => {
    window.__holdMockDelays = true;
    window.__heldMockDelays = [];
    if (!window.__mockDelayPatched) {
      const original = window.setTimeout;
      window.setTimeout = (fn, ms, ...args) => {
        if (ms === 120 && window.__holdMockDelays) {
          window.__heldMockDelays.push(() => fn(...args));
          return 0;
        }
        return original(fn, ms, ...args);
      };
      window.__mockDelayPatched = true;
    }
    const h2 = [...document.querySelectorAll("h2")].find((element) =>
      element.textContent?.includes("Possible duplicate"),
    );
    if (!h2) return { error: "duplicate card missing" };
    const fiberKey = Object.keys(h2).find((key) => key.startsWith("__reactFiber$"));
    let fiber = h2[fiberKey];
    while (fiber && !(fiber.type && fiber.type.name === "FindingDuplicateReviews")) fiber = fiber.return;
    if (!fiber) return { error: "component fiber missing" };
    fiber.memoizedProps.onResolved();
    return { invoked: true };
  });
  assert(calls.invoked, calls.error ?? "callback was not invoked");
  await page.waitForTimeout(350);
  const held = await page.evaluate(() => {
    const count = window.__heldMockDelays.length;
    window.__holdMockDelays = false;
    const pending = window.__heldMockDelays.splice(0);
    for (const resolve of pending) resolve();
    return count;
  });
  assert(held >= 3, `duplicate resolution requested ${held} refreshes; expected flat + stats + asset tree`);
  return { refreshes: held };
});

await check("F8 task tokens keep In, Cache and Out visible", async () => {
  await page.goto(`${baseURL}/function/tasks`, { waitUntil: "networkidle", timeout: 60000 });
  const row = page.locator("tbody tr").filter({ hasText: "t-acme-web" }).first();
  await row.waitFor({ state: "visible", timeout: 20000 });
  const text = await row.innerText();
  assert(/In\s+1\.3M/.test(text), `input tokens are not visible: ${JSON.stringify(text)}`);
  assert(/Cache\s+890k/.test(text), `cache tokens are not visible: ${JSON.stringify(text)}`);
  assert(/Out\s+96k/.test(text), `output tokens are not visible: ${JSON.stringify(text)}`);
  return { tokens: "In 1.3M / Cache 890k / Out 96k" };
});

await check("050 finding detail f-17 has no duplicate React key", async () => {
  const errors = [];
  const listener = (message) => {
    if (message.type() === "error" && message.text().includes("same key")) errors.push(message.text());
  };
  page.on("console", listener);
  await page.goto(`${baseURL}/function/findings/detail?id=f-17`, { waitUntil: "networkidle", timeout: 60000 });
  await page.waitForTimeout(1500);
  page.off("console", listener);
  assert(errors.length === 0, `duplicate key warning: ${errors.join(" | ")}`);
  return { duplicateKeyErrors: 0 };
});

await browser.close();

const failures = results.filter((item) => !item.passed);
console.log(`\n${results.length - failures.length}/${results.length} checks passed`);
if (failures.length > 0) {
  for (const failure of failures) console.log(`FAILED: ${failure.name}: ${failure.error}`);
  process.exitCode = 1;
}
