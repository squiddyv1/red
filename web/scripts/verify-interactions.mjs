import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { chromium } from "playwright-core";

const baseURL = (process.env.UI_BASE_URL ?? "http://127.0.0.1:3000").replace(/\/+$/, "");
const artifactDir = process.env.UI_ARTIFACT_DIR ?? join(process.cwd(), ".ui-artifacts", "interactions");
const failureDir = join(artifactDir, "failures");
const chromiumCandidates = [
  process.env.CHROMIUM_PATH,
  "/usr/bin/chromium",
  "/usr/bin/chromium-browser",
  "/usr/bin/google-chrome",
  "/home/clark-vm/.cache/ms-playwright/chromium-1234/chrome-linux/chrome",
].filter(Boolean);
const executablePath = chromiumCandidates.find((candidate) => existsSync(candidate));

if (!executablePath) {
  throw new Error("Set CHROMIUM_PATH to a Chromium or Chrome executable before running UI interaction checks.");
}

mkdirSync(failureDir, { recursive: true });

const results = [];
const consoleLogs = [];
let sequence = 0;
let consoleCaptureVerified = false;
let activePage = null;
let env = { viewport: "1440x1000", theme: "light" };

function slug(value) {
  return value
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 80);
}

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

async function screenshotFailure(name) {
  if (!activePage || activePage.isClosed()) return null;
  const path = join(failureDir, `${String(sequence).padStart(3, "0")}-${slug(name) || "failure"}.png`);
  try {
    await activePage.screenshot({ path, fullPage: true });
    return path;
  } catch {
    return null;
  }
}

function record(area, name, status, details = {}) {
  sequence += 1;
  const entry = {
    id: String(sequence).padStart(3, "0"),
    area,
    name,
    status,
    viewport: env.viewport,
    theme: env.theme,
    details,
  };
  results.push(entry);
  console.log(`${status.padEnd(4)} [${env.viewport}/${env.theme}] ${area} :: ${name} ${JSON.stringify(details)}`);
  return entry;
}

async function step(area, name, fn) {
  try {
    const details = (await fn()) ?? {};
    record(area, name, "PASS", details);
  } catch (error) {
    const screenshot = await screenshotFailure(`${area}-${name}`);
    record(area, name, "FAIL", { error: error.message, screenshot });
  }
}

function skip(area, name, reason) {
  record(area, name, "SKIP", { reason });
}

async function goto(page, path) {
  await page.goto(`${baseURL}${path}`, { waitUntil: "domcontentloaded" });
  await page.locator("main").waitFor({ state: "visible", timeout: 20000 });
  await page.waitForTimeout(550);
}

async function openSidebarForMobile(page) {
  const dialogCount = await page.getByRole("dialog").count();
  if (dialogCount === 0) {
    await page.getByRole("button", { name: "Toggle Sidebar" }).click();
    await page.getByRole("dialog").waitFor({ state: "visible", timeout: 5000 });
    await page.waitForTimeout(350);
  }
}

async function closeMobileSidebar(page) {
  if ((await page.getByRole("dialog").count()) > 0) {
    await page.keyboard.press("Escape");
    await page.waitForTimeout(350);
  }
}

async function ensureTheme(page, desired) {
  let guard = 0;
  while (guard < 4) {
    const mode = await page.evaluate(() => document.documentElement.dataset.themeMode);
    if (mode === desired) return mode;
    await page.getByRole("button", { name: /Current theme/ }).click();
    await page.waitForTimeout(300);
    guard += 1;
  }
  return page.evaluate(() => document.documentElement.dataset.themeMode);
}

function attachConsoleCapture(page, bucket) {
  page.on("pageerror", (error) => bucket.push(`pageerror: ${error.message}`));
  page.on("console", (message) => {
    if (message.type() === "error") bucket.push(`console: ${message.text()}`);
  });
}

async function runArea(area, viewport, theme, fn) {
  const context = await chromium_browser.newContext({
    viewport: { width: viewport.width, height: viewport.height },
    colorScheme: theme,
  });
  const page = await context.newPage();
  const errors = [];
  attachConsoleCapture(page, errors);
  activePage = page;
  env = { viewport: `${viewport.width}x${viewport.height}`, theme };
  try {
    await fn(page);
  } catch (error) {
    const screenshot = await screenshotFailure(`${area}-area-crash`);
    record(area, "area completed without unexpected crash", "FAIL", { error: error.message, screenshot });
  } finally {
    const probe = "__interaction_console_probe__";
    try {
      await page.evaluate((marker) => console.error(marker), probe);
      await page.waitForTimeout(120);
      if (errors.some((item) => item.includes(probe))) consoleCaptureVerified = true;
      for (let index = errors.length - 1; index >= 0; index -= 1) {
        if (errors[index].includes(probe)) errors.splice(index, 1);
      }
    } catch {
      /* page may already be closed after a fatal navigation error */
    }
    const filtered = errors.filter((item) => !item.includes(probe));
    consoleLogs.push({ area, viewport: env.viewport, theme: env.theme, errors: filtered });
    const screenshot = filtered.length > 0 ? await screenshotFailure(`${area}-console-errors`) : null;
    record(area, "no pageerror / console errors during interactions", filtered.length === 0 ? "PASS" : "FAIL", {
      errors: filtered.slice(0, 25),
      count: filtered.length,
      screenshot,
    });
    await context.close();
  }
}

async function shellSuite() {
  await runArea("Shell", { width: 1440, height: 1000 }, "light", async (page) => {
    await goto(page, "/dashboard");
    await ensureTheme(page, "light");

    const navLinks = await page.locator('[data-slot="sidebar"] a[href]').evaluateAll((elements) =>
      elements
        .map((element) => ({ href: element.getAttribute("href"), title: element.innerText.trim() }))
        .filter((item) => item.href && item.title && item.title !== "Red"),
    );

    for (const item of navLinks) {
      await step("Shell", `sidebar destination "${item.title}" navigates`, async () => {
        await page.locator('[data-slot="sidebar"]').getByRole("link", { name: item.title, exact: true }).click();
        await page.waitForURL((url) => url.pathname.replace(/\/+$/, "") === item.href.replace(/\/+$/, ""), {
          timeout: 8000,
        });
        await page.waitForTimeout(400);
        const heading = await page.locator("main h1").first().innerText({ timeout: 8000 });
        return { href: item.href, heading: heading.replace(/\s+/g, " ").trim() };
      });
    }

    await goto(page, "/dashboard");

    await step("Shell", "search dialog opens and filters destinations", async () => {
      await page.getByRole("button", { name: /^Search/ }).first().click();
      const dialog = page.getByRole("dialog");
      await dialog.waitFor({ state: "visible", timeout: 5000 });
      const input = page.getByPlaceholder("Search dashboards, users, and more…");
      await input.waitFor({ state: "visible", timeout: 5000 });
      await input.fill("tasks");
      await page.waitForTimeout(450);
      const items = (await page.locator('[role="dialog"] [cmdk-item]').allTextContents()).map((value) => value.trim());
      assert(items.includes("Tasks"), `expected a Tasks result, got ${JSON.stringify(items)}`);
      assert(!items.includes("Dashboard"), `query "tasks" should not include Dashboard, got ${JSON.stringify(items)}`);
      return { query: "tasks", items };
    });

    await step("Shell", "search dialog shows the no-results state", async () => {
      const input = page.getByPlaceholder("Search dashboards, users, and more…");
      await input.fill("zzzz-does-not-exist");
      await page.waitForTimeout(450);
      const empty = page.getByText("No results found.", { exact: true });
      await empty.waitFor({ state: "visible", timeout: 5000 });
      return { text: "No results found." };
    });

    await step("Shell", "search dialog closes on Escape", async () => {
      await page.keyboard.press("Escape");
      await page.waitForTimeout(450);
      assert((await page.getByRole("dialog").count()) === 0, "search dialog is still open after Escape");
      return { dialogs: 0 };
    });

    await step("Shell", "display preferences opens", async () => {
      await page.getByRole("button", { name: "Open display preferences" }).click();
      const content = page.locator('[data-slot="popover-content"]');
      await content.waitFor({ state: "visible", timeout: 5000 });
      const text = await content.innerText();
      assert(text.includes("Preferences"), `preferences content missing heading: ${text.slice(0, 120)}`);
      return { heading: "Preferences" };
    });

    await step("Shell", "display preferences closes on Escape", async () => {
      await page.keyboard.press("Escape");
      await page.waitForTimeout(450);
      assert((await page.locator('[data-slot="popover-content"]').count()) === 0, "preferences popover is still open");
      return { popovers: 0 };
    });

    await step("Shell", "theme cycles light → dark → system and restores", async () => {
      const button = page.getByRole("button", { name: /Current theme/ });
      const initial = await page.evaluate(() => ({
        mode: document.documentElement.dataset.themeMode,
        dark: document.documentElement.classList.contains("dark"),
        background: getComputedStyle(document.body).backgroundColor,
      }));
      assert(initial.mode === "light", `expected initial light mode, got ${initial.mode}`);
      await button.click();
      await page.waitForTimeout(450);
      const dark = await page.evaluate(() => ({
        mode: document.documentElement.dataset.themeMode,
        dark: document.documentElement.classList.contains("dark"),
        background: getComputedStyle(document.body).backgroundColor,
      }));
      assert(dark.mode === "dark", `expected dark after one click, got ${dark.mode}`);
      assert(dark.dark, "html.dark class is missing in dark mode");
      assert(dark.background !== initial.background, "dark mode did not change the page background");
      await button.click();
      await page.waitForTimeout(450);
      const system = await page.evaluate(() => document.documentElement.dataset.themeMode);
      assert(system === "system", `expected system after two clicks, got ${system}`);
      await button.click();
      await page.waitForTimeout(450);
      const restored = await page.evaluate(() => ({
        mode: document.documentElement.dataset.themeMode,
        dark: document.documentElement.classList.contains("dark"),
        background: getComputedStyle(document.body).backgroundColor,
      }));
      assert(restored.mode === "light", `expected light after full cycle, got ${restored.mode}`);
      assert(restored.background === initial.background, "background was not restored after the theme cycle");
      return { modes: [initial.mode, dark.mode, system, restored.mode], darkBackground: dark.background, lightBackground: initial.background };
    });

    await page.setViewportSize({ width: 390, height: 844 });
    env = { viewport: "390x844", theme: "light" };
    await goto(page, "/dashboard");

    await step("Shell", "mobile sidebar opens and closes on Escape", async () => {
      await page.getByRole("button", { name: "Toggle Sidebar" }).click();
      const dialog = page.getByRole("dialog");
      await dialog.waitFor({ state: "visible", timeout: 5000 });
      const text = await dialog.innerText();
      assert(/Sidebar/.test(text) && /Functions/.test(text), `unexpected mobile sidebar content: ${text.slice(0, 120)}`);
      await page.keyboard.press("Escape");
      await page.waitForTimeout(500);
      assert((await page.getByRole("dialog").count()) === 0, "mobile sidebar is still open after Escape");
      return { opened: true, closedByEscape: true };
    });

    await step("Shell", "mobile sidebar closes after navigating to a destination", async () => {
      await page.getByRole("button", { name: "Toggle Sidebar" }).click();
      const dialog = page.getByRole("dialog");
      await dialog.waitFor({ state: "visible", timeout: 5000 });
      await dialog.getByRole("link", { name: "Tasks", exact: true }).click();
      await page.waitForURL((url) => url.pathname.replace(/\/+$/, "") === "/function/tasks", { timeout: 8000 });
      await page.waitForTimeout(900);
      const stillOpen = (await page.getByRole("dialog").count()) > 0;
      assert(!stillOpen, "mobile sidebar stayed open after selecting Tasks");
      return { navigatedTo: "/function/tasks", sidebarOpen: stillOpen };
    });
  });
}

async function tasksSuite() {
  await runArea("Tasks", { width: 1440, height: 1000 }, "light", async (page) => {
    await goto(page, "/function/tasks");

    await step("Tasks", "Current/Archived tabs switch views", async () => {
      await page.getByRole("tab", { name: "Archived" }).click();
      await page.waitForTimeout(700);
      const archived = await page.getByRole("tab", { name: "Archived" }).getAttribute("aria-selected");
      assert(archived === "true", "Archived tab did not become selected");
      await page.getByText("No task archives").waitFor({ state: "visible", timeout: 6000 });
      await page.getByRole("tab", { name: "Current tasks" }).click();
      await page.waitForTimeout(600);
      const rows = await page.locator("tbody tr").count();
      assert(rows > 0, "current task list is empty after returning to Current tasks");
      return { archivedEmpty: true, currentRows: rows };
    });

    await step("Tasks", "search filters the list", async () => {
      const search = page.getByPlaceholder("Search description / goal / ID");
      await search.fill("shop");
      await page.waitForTimeout(500);
      const text = await page.locator("main").innerText();
      const match = text.match(/(\d+)\/(\d+) tasks/);
      assert(match, "task count indicator not found");
      assert(match[1] === "1", `search for "shop" did not narrow to 1 task: ${match[0]}`);
      return { query: "shop", counter: match[0] };
    });

    await step("Tasks", "search shows the no-results state", async () => {
      const search = page.getByPlaceholder("Search description / goal / ID");
      await search.fill("zzzz-does-not-exist");
      await page.waitForTimeout(600);
      await page.getByText("No matching tasks.").waitFor({ state: "visible", timeout: 5000 });
      await search.fill("");
      await page.waitForTimeout(500);
      return { text: "No matching tasks." };
    });

    await step("Tasks", "category filter narrows the list", async () => {
      const category = page.locator("main button[role=combobox]").nth(1);
      await category.click();
      await page.waitForTimeout(300);
      const options = await page.getByRole("option").allTextContents();
      assert(options.includes("External assessment"), `category options missing External assessment: ${JSON.stringify(options)}`);
      await page.getByRole("option", { name: "External assessment", exact: true }).click();
      await page.waitForTimeout(650);
      const text = await page.locator("main").innerText();
      const match = text.match(/(\d+)\/(\d+) tasks/);
      assert(match && match[1] === "2", `expected 2 filtered tasks, got ${match?.[0]}`);
      await page.locator("main button[role=combobox]").nth(1).click();
      await page.waitForTimeout(300);
      await page.getByRole("option", { name: "All categories", exact: true }).click();
      await page.waitForTimeout(500);
      return { selected: "External assessment", counter: match[0] };
    });

    await step("Tasks", "New task sheet opens and closes on Escape", async () => {
      await page.getByRole("button", { name: /New task/ }).click();
      const sheet = page.getByRole("dialog");
      await sheet.waitFor({ state: "visible", timeout: 6000 });
      const text = await sheet.innerText();
      assert(text.includes("New task"), `New task sheet did not open: ${text.slice(0, 100)}`);
      await page.keyboard.press("Escape");
      await page.waitForTimeout(500);
      assert((await page.getByRole("dialog").count()) === 0, "New task sheet is still open after Escape");
      return { title: "New task" };
    });

    await step("Tasks", "concurrency dialog opens and closes", async () => {
      await page.getByRole("button", { name: "Task concurrency settings" }).click();
      const dialog = page.getByRole("dialog");
      await dialog.waitFor({ state: "visible", timeout: 6000 });
      const text = await dialog.innerText();
      assert(text.includes("Task concurrency limit"), `wrong concurrency dialog: ${text.slice(0, 100)}`);
      await page.keyboard.press("Escape");
      await page.waitForTimeout(450);
      assert((await page.getByRole("dialog").count()) === 0, "concurrency dialog is still open");
      return { title: "Task concurrency limit" };
    });

    await step("Tasks", "category management sheet opens and closes", async () => {
      await page.getByRole("button", { name: /Category management/ }).click();
      const sheet = page.getByRole("dialog");
      await sheet.waitFor({ state: "visible", timeout: 6000 });
      const text = await sheet.innerText();
      assert(text.includes("Task category management"), `wrong category sheet: ${text.slice(0, 100)}`);
      await page.keyboard.press("Escape");
      await page.waitForTimeout(450);
      assert((await page.getByRole("dialog").count()) === 0, "category management sheet is still open");
      return { title: "Task category management" };
    });

    await step("Tasks", "pagination control changes the page size", async () => {
      const pageSize = page.locator("main button[role=combobox]").last();
      const before = (await pageSize.innerText()).trim();
      assert(before === "20", `expected default page size 20, got ${before}`);
      await pageSize.click();
      await page.waitForTimeout(300);
      await page.getByRole("option", { name: "10", exact: true }).click();
      await page.waitForTimeout(500);
      const after = (await pageSize.innerText()).trim();
      assert(after === "10", `page size did not change to 10, got ${after}`);
      const footer = await page.locator("main").innerText();
      assert(/1–4 \/ 4 total/.test(footer), "pagination range did not update after page size change");
      return { before, after, range: "1–4 / 4 total" };
    });

    await step("Tasks", "selecting a task reveals the bulk toolbar", async () => {
      const checkbox = page.getByRole("checkbox", { name: /^Select task / }).first();
      await checkbox.click();
      await page.waitForTimeout(400);
      await page.getByText("1 selected", { exact: true }).waitFor({ state: "visible", timeout: 5000 });
      const deleteButton = page.getByRole("button", { name: /Delete selected 1/ });
      await deleteButton.waitFor({ state: "visible", timeout: 5000 });
      await checkbox.click();
      await page.waitForTimeout(300);
      return { selected: 1, actions: ["Delete selected 1"] };
    });

    await step("Tasks", "task detail link resolves", async () => {
      const link = page.locator('a[aria-label="View task details"]').first();
      const href = await link.getAttribute("href");
      assert(href?.includes("/function/tasks/detail?id="), `unexpected detail href: ${href}`);
      await link.click();
      await page.waitForURL(/\/function\/tasks\/detail\?id=/, { timeout: 8000 });
      await page.waitForTimeout(900);
      const heading = await page.locator("h1").first().innerText({ timeout: 8000 });
      assert(heading.trim().length > 0 && heading.trim() !== "Tasks", `detail page heading looks wrong: ${heading}`);
      return { href, heading: heading.replace(/\s+/g, " ").trim().slice(0, 90) };
    });
  });
}

async function findingsSuite() {
  await runArea("Findings", { width: 1440, height: 1000 }, "light", async (page) => {
    await goto(page, "/function/findings");

    await step("Findings", "search shows the no-results state", async () => {
      const search = page.getByPlaceholder("Search findings");
      await search.fill("zzzz-does-not-exist");
      await page.waitForTimeout(900);
      await page.getByText("No matching findings.").waitFor({ state: "visible", timeout: 6000 });
      const text = await page.locator("main").innerText();
      assert(/0 total/.test(text), "findings pagination still reports nonzero total after no-results search");
      await search.fill("");
      await page.waitForTimeout(800);
      return { text: "No matching findings.", total: "0 total" };
    });

    await step("Findings", "All findings / By task / By asset views switch", async () => {
      const counts = {};
      await page.getByRole("tab", { name: "All findings" }).click();
      await page.waitForTimeout(800);
      counts.flat = await page.locator("tbody tr").count();
      assert(counts.flat === 17, `expected 17 flat finding rows, got ${counts.flat}`);

      await page.getByRole("tab", { name: "By task" }).click();
      await page.waitForTimeout(1000);
      const groupedActive = await page.getByRole("tab", { name: "By task" }).getAttribute("aria-selected");
      const groupedRows = await page.locator("tbody tr").count();
      const cards = await page.locator('main [data-slot="card"]').count();
      assert(groupedActive === "true" && groupedRows === 0 && cards >= 9, `By task view did not render groups (rows=${groupedRows}, cards=${cards})`);
      counts.groupedCards = cards;

      await page.getByRole("tab", { name: "By asset" }).click();
      await page.waitForTimeout(1000);
      await page.getByRole("button", { name: "All assets", exact: true }).waitFor({ state: "visible", timeout: 6000 });
      counts.assetRows = await page.locator("tbody tr").count();
      assert(counts.assetRows === 17, `expected 17 rows in By asset view, got ${counts.assetRows}`);

      await page.getByRole("tab", { name: "All findings" }).click();
      await page.waitForTimeout(700);
      return counts;
    });

    await step("Findings", "severity filter narrows the list and resets", async () => {
      await page.getByRole("radio", { name: "Filter by Low severity" }).click();
      await page.waitForTimeout(700);
      const lowRows = await page.locator("tbody tr").count();
      assert(lowRows === 2, `expected 2 low findings, got ${lowRows}`);
      await page.getByRole("radio", { name: "Filter by All severity" }).click();
      await page.waitForTimeout(700);
      const allRows = await page.locator("tbody tr").count();
      assert(allRows === 17, `expected 17 rows after reset, got ${allRows}`);
      return { lowRows, allRows };
    });

    await step("Findings", "status filter narrows the list and resets", async () => {
      const status = page.locator("main button[role=combobox]").nth(0);
      await status.click();
      await page.waitForTimeout(300);
      await page.getByRole("option", { name: "Confirmed", exact: true }).click();
      await page.waitForTimeout(700);
      const confirmedRows = await page.locator("tbody tr").count();
      assert(confirmedRows === 2, `expected 2 confirmed findings, got ${confirmedRows}`);
      await page.locator("main button[role=combobox]").nth(0).click();
      await page.waitForTimeout(300);
      await page.getByRole("option", { name: "All statuses", exact: true }).click();
      await page.waitForTimeout(700);
      return { confirmedRows, resetRows: await page.locator("tbody tr").count() };
    });

    await step("Findings", "vulnerability type filter narrows the list and resets", async () => {
      const type = page.locator("main button[role=combobox]").nth(1);
      await type.click();
      await page.waitForTimeout(300);
      const option = page.getByRole("option", { name: "SQL Injection", exact: true });
      assert((await option.count()) > 0, "SQL Injection option is missing");
      await option.click();
      await page.waitForTimeout(700);
      const sqlRows = await page.locator("tbody tr").count();
      assert(sqlRows === 1, `expected 1 SQL injection finding, got ${sqlRows}`);
      await page.locator("main button[role=combobox]").nth(1).click();
      await page.waitForTimeout(300);
      await page.getByRole("option", { name: "All types", exact: true }).click();
      await page.waitForTimeout(600);
      return { sqlRows, resetRows: await page.locator("tbody tr").count() };
    });

    await step("Findings", "finding detail link resolves", async () => {
      const link = page.locator('a[href^="/function/findings/detail"]').first();
      const href = await link.getAttribute("href");
      assert(href, "finding detail link has no href");
      await link.click();
      await page.waitForURL(/\/function\/findings\/detail\?id=/, { timeout: 8000 });
      await page.waitForTimeout(900);
      const heading = await page.locator("main h1").first().innerText({ timeout: 8000 });
      assert(heading.trim() !== "Findings", `detail page kept the list heading: ${heading}`);
      const tabs = await page.getByRole("tab").allTextContents();
      assert(tabs.includes("Overview") && tabs.includes("Exploration graph"), `unexpected detail tabs: ${JSON.stringify(tabs)}`);
      return { href, heading: heading.replace(/\s+/g, " ").trim().slice(0, 90), tabs };
    });

    await goto(page, "/function/findings");

    await step("Findings", "duplicate-review card is present and non-modal", async () => {
      await page.getByText("Possible duplicate").first().waitFor({ state: "visible", timeout: 6000 });
      const consolidate = page.getByRole("button", { name: "Yes, consolidate" });
      const keep = page.getByRole("button", { name: "No, keep both" });
      assert((await consolidate.isVisible()) && (await keep.isVisible()), "duplicate review actions are missing");
      return { card: "Possible duplicate", actions: ["Yes, consolidate", "No, keep both"], clicked: false };
    });

    skip("Findings", "duplicate-review open/close controls", "inline review card has no open/close control; exercising it would mutate findings");
  });
}

async function dashboardSuite() {
  await runArea("Dashboard", { width: 1440, height: 1000 }, "light", async (page) => {
    await goto(page, "/dashboard");

    await step("Dashboard", "Legacy/Metered source toggle changes the source label", async () => {
      await page.getByText("activity", { exact: true }).waitFor({ state: "visible", timeout: 6000 });
      await page.getByRole("button", { name: "Metered", exact: true }).click();
      await page.waitForTimeout(700);
      await page.getByText("llm_usage", { exact: true }).waitFor({ state: "visible", timeout: 5000 });
      assert(!(await page.getByText("activity", { exact: true }).isVisible()), "activity label is still visible in Metered mode");
      const meteredText = await page
        .locator('main [data-slot="card"]')
        .filter({ hasText: "LLM token usage" })
        .innerText();
      await page.getByRole("button", { name: "Legacy", exact: true }).click();
      await page.waitForTimeout(700);
      await page.getByText("activity", { exact: true }).waitFor({ state: "visible", timeout: 5000 });
      return { label: "llm_usage", meteredSample: meteredText.match(/Total \(input\+output\)\s*\n?([\d.]+[kM]?)/)?.[1] ?? "n/a" };
    });

    await step("Dashboard", "chart range switch updates the chart or empty state", async () => {
      await page.getByText(/No daily usage in this 30-day range/).waitFor({ state: "visible", timeout: 6000 });
      await page.getByRole("button", { name: "7d", exact: true }).click();
      await page.waitForTimeout(700);
      await page.getByText(/No daily usage in this 7-day range/).waitFor({ state: "visible", timeout: 5000 });
      await page.getByRole("button", { name: "1y", exact: true }).click();
      await page.waitForTimeout(1000);
      const wrappers = await page.locator(".recharts-wrapper").count();
      const bars = await page.locator(".recharts-bar-rectangle").count();
      assert(wrappers > 0 && bars > 0, `1y range did not render a chart (wrappers=${wrappers}, bars=${bars})`);
      await page.getByRole("button", { name: "30d", exact: true }).click();
      await page.waitForTimeout(700);
      return { empty30d: true, empty7d: true, chart1y: { wrappers, bars } };
    });

    await step("Dashboard", "activity 'View tasks' link resolves", async () => {
      await page.locator('main a[href="/function/tasks"]').first().click();
      await page.waitForURL((url) => url.pathname.replace(/\/+$/, "") === "/function/tasks", { timeout: 8000 });
      await page.waitForTimeout(600);
      const heading = await page.locator("main h1").first().innerText();
      return { target: "/function/tasks", heading };
    });

    await goto(page, "/dashboard");

    await step("Dashboard", "findings panel 'All' link resolves", async () => {
      await page.locator('main a[href="/function/findings"]').first().click();
      await page.waitForURL((url) => url.pathname.replace(/\/+$/, "") === "/function/findings", { timeout: 8000 });
      await page.waitForTimeout(700);
      const heading = await page.locator("main h1").first().innerText();
      return { target: "/function/findings", heading };
    });

    await goto(page, "/dashboard");

    await step("Dashboard", "tasks panel 'All' link resolves", async () => {
      await page.locator('main a[href="/function/tasks"]').nth(1).click();
      await page.waitForURL((url) => url.pathname.replace(/\/+$/, "") === "/function/tasks", { timeout: 8000 });
      await page.waitForTimeout(600);
      return { target: "/function/tasks", heading: await page.locator("main h1").first().innerText() };
    });

    await goto(page, "/dashboard");

    await step("Dashboard", "task row detail link resolves", async () => {
      const link = page.locator('main a[href^="/function/tasks/detail?id="]').first();
      const href = await link.getAttribute("href");
      assert(href, "task detail link has no href");
      await link.click();
      await page.waitForURL(/\/function\/tasks\/detail\?id=/, { timeout: 8000 });
      await page.waitForTimeout(900);
      const heading = await page.locator("h1").first().innerText();
      return { href, heading: heading.replace(/\s+/g, " ").trim().slice(0, 90) };
    });
  });
}

async function chatSuite() {
  await runArea("Chat", { width: 1440, height: 1000 }, "light", async (page) => {
    await goto(page, "/chat");

    await step("Chat", "New conversation clears to a draft chat", async () => {
      await page.getByRole("button", { name: /New conversation/ }).click();
      await page.waitForTimeout(700);
      await page.getByText(/Start a conversation with/).waitFor({ state: "visible", timeout: 6000 });
      const composer = page.locator("main textarea");
      const disabled = await composer.isDisabled();
      assert(disabled, "draft composer should be disabled until an agent is selected");
      return { draftVisible: true, composerDisabled: true };
    });

    await step("Chat", "selecting an agent enables the composer", async () => {
      const picker = page.locator("main button[role=combobox]").filter({ hasText: "Select an agent" }).first();
      await picker.click();
      await page.waitForTimeout(400);
      const options = await page.getByRole("option").allTextContents();
      assert(options.some((value) => value.includes("Finding retest")), `agent options missing Finding retest: ${JSON.stringify(options)}`);
      await page.getByRole("option", { name: /Finding retest/ }).first().click();
      await page.waitForTimeout(500);
      const composer = page.locator("main textarea");
      assert(!(await composer.isDisabled()), "composer is still disabled after selecting an agent");
      return { options };
    });

    await step("Chat", "one mock send creates a conversation", async () => {
      const composer = page.locator("main textarea");
      await composer.fill("interaction smoke message");
      await page.getByRole("button", { name: "Send message" }).click();
      await page.waitForURL(/\/chat\?c=\d+/, { timeout: 10000 });
      await page.waitForTimeout(2200);
      const toast = await page.locator("[data-sonner-toast]").allTextContents();
      assert(!toast.some((value) => /Send failed/i.test(value)), `send reported an error: ${JSON.stringify(toast)}`);
      return { url: page.url(), conversationCreated: true, toasts: toast };
    });

    await step("Chat", "sent message appears in the conversation transcript", async () => {
      const count = await page.getByText("interaction smoke message", { exact: true }).count();
      assert(count > 0, "sent message is not rendered in the transcript (mock POST accepts but GET returns no messages)");
      return { occurrences: count };
    });
  });
}

async function skillsSuite() {
  await runArea("Skills", { width: 1440, height: 1000 }, "light", async (page) => {
    await goto(page, "/system/skills");

    skip("Skills", "primary page tabs", "Skill page has no primary tab control");
    skip("Skills", "page-level filters", "Skill page has no filter control");

    await step("Skills", "Create skill sheet opens, switches tabs, and closes", async () => {
      await page.getByRole("button", { name: "Create skill", exact: true }).first().click();
      const sheet = page.getByRole("dialog");
      await sheet.waitFor({ state: "visible", timeout: 6000 });
      assert((await sheet.innerText()).includes("Create skill"), "Create skill sheet did not open");
      const tabs = await page.getByRole("tab").allTextContents();
      assert(tabs.includes("Basics") && tabs.includes("Visibility"), `unexpected create-skill tabs: ${JSON.stringify(tabs)}`);
      for (const name of ["Linked MCP", "Visibility", "Basics"]) {
        await page.getByRole("tab", { name }).click();
        await page.waitForTimeout(250);
      }
      await page.keyboard.press("Escape");
      await page.waitForTimeout(450);
      assert((await page.getByRole("dialog").count()) === 0, "Create skill sheet is still open");
      return { tabs };
    });

    await step("Skills", "Import skill dialog opens and closes", async () => {
      await page.getByRole("button", { name: "Import skill", exact: true }).first().click();
      const dialog = page.getByRole("dialog");
      await dialog.waitFor({ state: "visible", timeout: 6000 });
      assert((await dialog.innerText()).includes("Import skill"), "Import skill dialog did not open");
      await page.keyboard.press("Escape");
      await page.waitForTimeout(450);
      assert((await page.getByRole("dialog").count()) === 0, "Import skill dialog is still open");
      return { title: "Import skill" };
    });

    await step("Skills", "selecting a skill opens its detail view", async () => {
      await page.getByText("api-recon", { exact: true }).first().click();
      await page.waitForTimeout(800);
      const text = await page.locator("main").innerText();
      assert(text.includes("api-recon") && /calls/i.test(text), "skill detail view did not render call information");
      return { skill: "api-recon", detail: true };
    });
  });
}

async function toolsSuite() {
  await runArea("Tools", { width: 1440, height: 1000 }, "light", async (page) => {
    await goto(page, "/system/tools");

    await step("Tools", "System tools / Custom tools tabs switch", async () => {
      await page.getByRole("tab", { name: "Custom tools" }).click();
      await page.waitForTimeout(700);
      const customText = await page.locator("main").innerText();
      assert(customText.includes("Create custom tool"), "Custom tools tab content did not render");
      await page.getByRole("tab", { name: "System tools" }).click();
      await page.waitForTimeout(600);
      const systemActive = await page.getByRole("tab", { name: "System tools" }).getAttribute("aria-selected");
      assert(systemActive === "true", "System tools tab did not become active");
      return { tabs: ["System tools", "Custom tools"] };
    });

    await step("Tools", "search filters the tool cards", async () => {
      const search = page.getByPlaceholder(/Search tool name/);
      await search.fill("bash");
      await page.waitForTimeout(500);
      const text = await page.locator("main").innerText();
      assert(/1 \/ 4 matching/.test(text), "expected '1 / 4 matching' after searching bash");
      await search.fill("");
      await page.waitForTimeout(500);
      assert(/4 total/.test(await page.locator("main").innerText()), "tool list did not reset after clearing search");
      return { query: "bash", matching: "1 / 4" };
    });

    await step("Tools", "system tool detail sheet opens and closes", async () => {
      await page.locator("main button").filter({ hasText: "bash" }).first().click();
      const sheet = page.getByRole("dialog");
      await sheet.waitFor({ state: "visible", timeout: 6000 });
      const heading = (await sheet.innerText()).slice(0, 40);
      assert(heading.includes("bash"), `tool sheet did not open for bash: ${heading}`);
      await page.keyboard.press("Escape");
      await page.waitForTimeout(450);
      assert((await page.getByRole("dialog").count()) === 0, "tool sheet is still open");
      return { title: "bash" };
    });

    await step("Tools", "custom tool editor opens and closes", async () => {
      await page.getByRole("tab", { name: "Custom tools" }).click();
      await page.waitForTimeout(500);
      await page.getByRole("button", { name: /Create custom tool/ }).click();
      const sheet = page.getByRole("dialog");
      await sheet.waitFor({ state: "visible", timeout: 6000 });
      assert((await sheet.innerText()).includes("Create custom tool"), "custom tool editor did not open");
      await page.keyboard.press("Escape");
      await page.waitForTimeout(450);
      return { title: "Create custom tool" };
    });
  });
}

async function notifySuite() {
  await runArea("Notifications", { width: 1440, height: 1000 }, "light", async (page) => {
    await goto(page, "/system/notify");

    await step("Notifications", "Channels / Delivery log tabs switch", async () => {
      await page.getByRole("tab", { name: "Delivery log" }).click();
      await page.waitForTimeout(800);
      const text = await page.locator("main").innerText();
      assert(/Delivery log|in total/.test(text), "delivery log content did not render");
      await page.getByRole("tab", { name: "Channels" }).click();
      await page.waitForTimeout(500);
      return { tabs: ["Channels", "Delivery log"] };
    });

    await step("Notifications", "delivery status filter narrows the log", async () => {
      await page.getByRole("tab", { name: "Delivery log" }).click();
      await page.waitForTimeout(700);
      const status = page.locator("main button[role=combobox]").filter({ hasText: "All statuses" }).first();
      await status.click();
      await page.waitForTimeout(300);
      await page.getByRole("option", { name: "Failed", exact: true }).click();
      await page.waitForTimeout(700);
      const text = await page.locator("main").innerText();
      assert(/1 in total/.test(text), `expected 1 failed delivery, got ${text.slice(-160).replace(/\n/g, " | ")}`);
      await page.locator("main button[role=combobox]").filter({ hasText: "Failed" }).first().click();
      await page.waitForTimeout(300);
      await page.getByRole("option", { name: "All statuses", exact: true }).click();
      await page.waitForTimeout(500);
      return { filter: "Failed", total: "1 in total" };
    });

    await step("Notifications", "master switch toggles and restores", async () => {
      const master = page.getByRole("switch", { name: "Push master switch" });
      const before = await master.getAttribute("data-state");
      await master.click();
      await page.waitForTimeout(700);
      const during = await master.getAttribute("data-state");
      assert(during !== before, "master switch did not change state");
      await master.click();
      await page.waitForTimeout(700);
      const after = await master.getAttribute("data-state");
      assert(after === before, `master switch did not restore (${before} → ${during} → ${after})`);
      return { before, during, after };
    });

    await step("Notifications", "Add channel sheet reports missing required input", async () => {
      await page.getByRole("tab", { name: "Channels" }).click();
      await page.waitForTimeout(500);
      await page.getByText("Add channel", { exact: true }).click();
      const sheet = page.getByRole("dialog");
      await sheet.waitFor({ state: "visible", timeout: 6000 });
      assert((await sheet.innerText()).includes("Add notification channel"), "Add channel sheet did not open");
      await sheet.getByRole("button", { name: "Add", exact: true }).click();
      await page.waitForTimeout(700);
      const toast = await page.locator("[data-sonner-toast]").allTextContents();
      assert(toast.some((value) => value.includes("Please fill in a channel name")), `missing validation message: ${JSON.stringify(toast)}`);
      await page.keyboard.press("Escape");
      await page.waitForTimeout(450);
      return { validation: "Please fill in a channel name" };
    });
  });
}

async function mcpSuite() {
  await runArea("MCP", { width: 1440, height: 1000 }, "light", async (page) => {
    await goto(page, "/system/mcp");

    skip("MCP", "primary page tabs", "MCP page has no page-level tab control");
    skip("MCP", "page-level filters", "MCP page has no filter control");

    await step("MCP", "Add MCP sheet opens and closes", async () => {
      await page.getByText("Add MCP", { exact: true }).click();
      const sheet = page.getByRole("dialog");
      await sheet.waitFor({ state: "visible", timeout: 6000 });
      assert((await sheet.innerText()).includes("Add MCP server"), "Add MCP sheet did not open");
      await page.keyboard.press("Escape");
      await page.waitForTimeout(450);
      assert((await page.getByRole("dialog").count()) === 0, "Add MCP sheet is still open");
      return { title: "Add MCP server" };
    });

    await step("MCP", "server edit sheet Config/Tools tabs switch", async () => {
      await page.getByText("shodan", { exact: true }).first().click();
      const sheet = page.getByRole("dialog");
      await sheet.waitFor({ state: "visible", timeout: 6000 });
      const tabs = await page.getByRole("tab").allTextContents();
      assert(tabs.some((value) => value.startsWith("Config")) && tabs.some((value) => value.startsWith("Tools")), `unexpected MCP tabs: ${JSON.stringify(tabs)}`);
      await page.getByRole("tab", { name: /Tools/ }).click();
      await page.waitForTimeout(600);
      const text = await sheet.innerText();
      assert(text.includes("3 tools") && text.includes("host_info"), "MCP tools tab did not list tools");
      await page.keyboard.press("Escape");
      await page.waitForTimeout(450);
      return { tabs, tools: 3 };
    });
  });
}

async function settingsSuite() {
  await runArea("Settings", { width: 1440, height: 1000 }, "light", async (page) => {
    await goto(page, "/system/settings");

    skip("Settings", "primary page tabs", "System settings page has no tab control");
    skip("Settings", "page-level filters", "System settings page has no filter control");

    await step("Settings", "a toggle switch flips and restores", async () => {
      const toggle = page.getByRole("switch").first();
      const before = await toggle.getAttribute("data-state");
      await toggle.click();
      await page.waitForTimeout(500);
      const during = await toggle.getAttribute("data-state");
      assert(during !== before, "settings switch did not change state");
      await toggle.click();
      await page.waitForTimeout(500);
      const after = await toggle.getAttribute("data-state");
      assert(after === before, `settings switch did not restore (${before} → ${during} → ${after})`);
      return { before, during, after };
    });

    await step("Settings", "web-search form action accepts fixture input", async () => {
      await page.getByRole("button", { name: "Test search" }).click();
      await page.waitForTimeout(1600);
      const toast = await page.locator("[data-sonner-toast]").allTextContents();
      assert(toast.some((value) => /Search test succeeded/.test(value)), `no success feedback from Test search: ${JSON.stringify(toast)}`);
      return { toast: toast.find((value) => /Search test succeeded/.test(value)) };
    });
  });
}

async function interceptSuite() {
  await runArea("Interception", { width: 1440, height: 1000 }, "light", async (page) => {
    await goto(page, "/system/intercept");

    await step("Interception", "Interception rules / Model config tabs switch", async () => {
      await page.getByRole("tab", { name: "Model config" }).click();
      await page.waitForTimeout(800);
      const modelActive = await page.getByRole("tab", { name: "Model config" }).getAttribute("aria-selected");
      assert(modelActive === "true", "Model config tab did not become active");
      await page.getByRole("tab", { name: "Interception rules" }).click();
      await page.waitForTimeout(600);
      return { tabs: ["Interception rules", "Model config"] };
    });

    skip("Interception", "page-level filters", "Interception page has no filter control");

    await step("Interception", "Create rule sheet opens and closes", async () => {
      await page.getByRole("button", { name: "Create rule" }).click();
      const sheet = page.getByRole("dialog");
      await sheet.waitFor({ state: "visible", timeout: 6000 });
      assert((await sheet.innerText()).includes("Create rule"), "Create rule sheet did not open");
      await page.keyboard.press("Escape");
      await page.waitForTimeout(450);
      assert((await page.getByRole("dialog").count()) === 0, "Create rule sheet is still open");
      return { title: "Create rule" };
    });

    await step("Interception", "Adjust scope dialog opens and closes", async () => {
      await page.getByRole("button", { name: "Adjust scope" }).click();
      const dialog = page.getByRole("dialog");
      await dialog.waitFor({ state: "visible", timeout: 6000 });
      assert((await dialog.innerText()).includes("Interception scope"), "scope dialog did not open");
      await page.keyboard.press("Escape");
      await page.waitForTimeout(450);
      assert((await page.getByRole("dialog").count()) === 0, "scope dialog is still open");
      return { title: "Interception scope" };
    });
  });
}

async function approvalsSuite() {
  await runArea("Approvals", { width: 1440, height: 1000 }, "light", async (page) => {
    await goto(page, "/system/intercept/approvals");

    skip("Approvals", "primary page tabs", "Approval records page has no tab control");

    await step("Approvals", "status filter narrows the records", async () => {
      const status = page.locator("main button[role=combobox]").filter({ hasText: "All statuses" }).first();
      await status.click();
      await page.waitForTimeout(300);
      const options = await page.getByRole("option").allTextContents();
      assert(options.includes("Allowed"), `status options missing Allowed: ${JSON.stringify(options)}`);
      await page.getByRole("option", { name: "Allowed", exact: true }).click();
      await page.waitForTimeout(800);
      const text = await page.locator("main").innerText();
      assert(/1–2 \/ 2 total/.test(text), "expected 2 allowed records after filtering");
      await page.locator("main button[role=combobox]").filter({ hasText: "Allowed" }).first().click();
      await page.waitForTimeout(300);
      await page.getByRole("option", { name: "All statuses", exact: true }).click();
      await page.waitForTimeout(700);
      return { filter: "Allowed", matched: 2 };
    });

    await step("Approvals", "source filter narrows the records", async () => {
      const source = page.locator("main button[role=combobox]").filter({ hasText: "All sources" }).first();
      await source.click();
      await page.waitForTimeout(300);
      const options = await page.getByRole("option").allTextContents();
      assert(options.includes("Model decision"), `source options missing Model decision: ${JSON.stringify(options)}`);
      await page.getByRole("option", { name: "Model decision", exact: true }).click();
      await page.waitForTimeout(800);
      const text = await page.locator("main").innerText();
      assert(/total/.test(text), "records did not render after source filter");
      await page.locator("main button[role=combobox]").filter({ hasText: "Model decision" }).first().click();
      await page.waitForTimeout(300);
      await page.getByRole("option", { name: "All sources", exact: true }).click();
      await page.waitForTimeout(600);
      return { filter: "Model decision", options };
    });

    await step("Approvals", "record expands and collapses", async () => {
      const expand = page.getByRole("button", { name: "Expand approval #94" });
      await expand.click();
      await page.waitForTimeout(600);
      const collapse = page.getByRole("button", { name: "Collapse approval #94" });
      await collapse.waitFor({ state: "visible", timeout: 5000 });
      const expanded = await page.locator("main").innerText();
      assert(expanded.includes("reports/summary.md"), "expanded record does not show its execution result");
      await collapse.click();
      await page.waitForTimeout(500);
      const stillExpanded = (await page.getByRole("button", { name: "Collapse approval #94" }).count()) > 0;
      assert(!stillExpanded, "record did not collapse");
      return { approval: 94, expanded: true, collapsed: true };
    });

    await step("Approvals", "Refresh reloads the record list", async () => {
      await page.getByRole("button", { name: "Refresh" }).click();
      await page.waitForTimeout(1200);
      await page.getByRole("heading", { name: "Approval records" }).waitFor({ state: "visible", timeout: 6000 });
      return { refreshed: true };
    });
  });
}

async function matrixSuite(width, height, theme) {
  const area = `Matrix ${width}x${height} ${theme}`;
  await runArea(area, { width, height }, theme, async (page) => {
    const mobile = width < 768;
    await goto(page, "/dashboard");
    const mode = await ensureTheme(page, theme);
    await step(area, `theme precondition is ${theme}`, async () => {
      assert(mode === theme, `expected ${theme} theme, got ${mode}`);
      const state = await page.evaluate(() => ({
        mode: document.documentElement.dataset.themeMode,
        dark: document.documentElement.classList.contains("dark"),
        background: getComputedStyle(document.body).backgroundColor,
      }));
      assert(theme === "dark" ? state.dark : !state.dark, `theme class mismatch for ${theme}`);
      return state;
    });

    await step(area, "search dialog opens, filters, and closes", async () => {
      await page.getByRole("button", { name: /^Search/ }).first().click();
      await page.getByPlaceholder("Search dashboards, users, and more…").waitFor({ state: "visible", timeout: 5000 });
      await page.getByPlaceholder("Search dashboards, users, and more…").fill("findings");
      await page.waitForTimeout(450);
      const items = await page.locator('[role="dialog"] [cmdk-item]').allTextContents();
      assert(items.some((value) => value.includes("Findings")), `search did not return Findings: ${JSON.stringify(items)}`);
      await page.keyboard.press("Escape");
      await page.waitForTimeout(400);
      assert((await page.getByRole("dialog").count()) === 0, "search dialog stayed open");
      return { results: items.map((value) => value.trim()) };
    });

    await step(area, "display preferences opens and closes", async () => {
      await page.getByRole("button", { name: "Open display preferences" }).click();
      await page.locator('[data-slot="popover-content"]').waitFor({ state: "visible", timeout: 5000 });
      await page.keyboard.press("Escape");
      await page.waitForTimeout(400);
      return { opened: true, closed: true };
    });

    await step(area, "sidebar navigation reaches Tasks and Findings", async () => {
      if (mobile) await openSidebarForMobile(page);
      const sidebar = mobile ? page.getByRole("dialog") : page.locator('[data-slot="sidebar"]').first();
      await sidebar.getByRole("link", { name: "Tasks", exact: true }).click();
      await page.waitForURL((url) => url.pathname.replace(/\/+$/, "") === "/function/tasks", { timeout: 8000 });
      await page.waitForTimeout(500);
      if (mobile) await closeMobileSidebar(page);
      if (mobile) await openSidebarForMobile(page);
      const sidebar2 = mobile ? page.getByRole("dialog") : page.locator('[data-slot="sidebar"]').first();
      await sidebar2.getByRole("link", { name: "Findings", exact: true }).click();
      await page.waitForURL((url) => url.pathname.replace(/\/+$/, "") === "/function/findings", { timeout: 8000 });
      await page.waitForTimeout(500);
      if (mobile) await closeMobileSidebar(page);
      return { destinations: ["/function/tasks", "/function/findings"] };
    });

    await goto(page, "/function/tasks");

    await step(area, "tasks tabs, no-results search, and New task sheet", async () => {
      await page.getByRole("tab", { name: "Archived" }).click();
      await page.waitForTimeout(650);
      await page.getByText("No task archives").waitFor({ state: "visible", timeout: 5000 });
      await page.getByRole("tab", { name: "Current tasks" }).click();
      await page.waitForTimeout(500);
      const search = page.getByPlaceholder("Search description / goal / ID");
      await search.fill("zzzz-does-not-exist");
      await page.waitForTimeout(550);
      await page.getByText("No matching tasks.").waitFor({ state: "visible", timeout: 5000 });
      await search.fill("");
      await page.waitForTimeout(400);
      await page.getByRole("button", { name: /New task/ }).click();
      await page.getByRole("dialog").waitFor({ state: "visible", timeout: 5000 });
      await page.keyboard.press("Escape");
      await page.waitForTimeout(400);
      assert((await page.getByRole("dialog").count()) === 0, "New task sheet stayed open");
      return { archived: true, noResults: true, sheetClosed: true };
    });

    await goto(page, "/function/findings");

    await step(area, "findings no-results search and severity filter", async () => {
      const search = page.getByPlaceholder("Search findings");
      await search.fill("zzzz-does-not-exist");
      await page.waitForTimeout(700);
      await page.getByText("No matching findings.").waitFor({ state: "visible", timeout: 5000 });
      await search.fill("");
      await page.waitForTimeout(600);
      await page.getByRole("radio", { name: "Filter by Low severity" }).click();
      await page.waitForTimeout(650);
      const rows = await page.locator("tbody tr").count();
      assert(rows === 2, `expected 2 low findings at this viewport, got ${rows}`);
      await page.getByRole("radio", { name: "Filter by All severity" }).click();
      await page.waitForTimeout(500);
      return { noResults: true, lowRows: rows };
    });

    await goto(page, "/dashboard");

    await step(area, "dashboard source toggle and chart range", async () => {
      await page.getByRole("button", { name: "Metered", exact: true }).click();
      await page.waitForTimeout(600);
      await page.getByText("llm_usage", { exact: true }).waitFor({ state: "visible", timeout: 5000 });
      await page.getByRole("button", { name: "1y", exact: true }).click();
      await page.waitForTimeout(900);
      const bars = await page.locator(".recharts-bar-rectangle").count();
      assert(bars > 0, "1y chart did not render bars");
      await page.getByRole("button", { name: "Legacy", exact: true }).click();
      await page.getByRole("button", { name: "30d", exact: true }).click();
      await page.waitForTimeout(500);
      return { source: "llm_usage", bars };
    });

    await goto(page, "/chat");

    await step(area, "chat New conversation enters draft mode", async () => {
      await page.getByRole("button", { name: /New conversation/ }).click();
      await page.waitForTimeout(600);
      await page.getByText(/Start a conversation with/).waitFor({ state: "visible", timeout: 5000 });
      return { draft: true };
    });

    await goto(page, "/system/skills");

    await step(area, "Skills Create skill sheet opens and closes", async () => {
      await page.getByRole("button", { name: "Create skill", exact: true }).first().click();
      await page.getByRole("dialog").waitFor({ state: "visible", timeout: 5000 });
      await page.keyboard.press("Escape");
      await page.waitForTimeout(400);
      assert((await page.getByRole("dialog").count()) === 0, "Skills sheet stayed open");
      return { opened: true, closed: true };
    });

    await goto(page, "/system/notify");

    await step(area, "Notifications Add channel sheet opens and closes", async () => {
      await page.getByText("Add channel", { exact: true }).click();
      await page.getByRole("dialog").waitFor({ state: "visible", timeout: 5000 });
      await page.keyboard.press("Escape");
      await page.waitForTimeout(400);
      assert((await page.getByRole("dialog").count()) === 0, "Notifications sheet stayed open");
      return { opened: true, closed: true };
    });

    await goto(page, "/system/intercept");

    await step(area, "Interception scope dialog opens and closes", async () => {
      await page.getByRole("button", { name: "Adjust scope" }).click();
      await page.getByRole("dialog").waitFor({ state: "visible", timeout: 5000 });
      await page.keyboard.press("Escape");
      await page.waitForTimeout(400);
      assert((await page.getByRole("dialog").count()) === 0, "Interception scope dialog stayed open");
      return { opened: true, closed: true };
    });
  });
}

let chromium_browser;
try {
  chromium_browser = await chromium.launch({ executablePath, headless: true, args: ["--no-sandbox"] });

  await shellSuite();
  await tasksSuite();
  await findingsSuite();
  await dashboardSuite();
  await chatSuite();
  await skillsSuite();
  await toolsSuite();
  await notifySuite();
  await mcpSuite();
  await settingsSuite();
  await interceptSuite();
  await approvalsSuite();

  for (const combo of [
    { width: 1440, height: 1000, theme: "light" },
    { width: 1440, height: 1000, theme: "dark" },
    { width: 390, height: 844, theme: "light" },
    { width: 390, height: 844, theme: "dark" },
  ]) {
    await matrixSuite(combo.width, combo.height, combo.theme);
  }
} finally {
  if (chromium_browser) await chromium_browser.close();
}

record("Runner", "Playwright console/pageerror capture verified with a probe error", consoleCaptureVerified ? "PASS" : "FAIL", {
  method: "page.on('console') + page.on('pageerror')",
  probeObserved: consoleCaptureVerified,
});

const failures = results.filter((result) => result.status === "FAIL");
const skipped = results.filter((result) => result.status === "SKIP");
const passed = results.filter((result) => result.status === "PASS");
const report = {
  schemaVersion: 1,
  generatedAt: new Date().toISOString(),
  baseURL,
  executablePath,
  artifactDir,
  consoleCapture: {
    method: "Playwright page.on('console') and page.on('pageerror')",
    verified: consoleCaptureVerified,
  },
  summary: {
    total: results.length,
    passed: passed.length,
    failed: failures.length,
    skipped: skipped.length,
    consoleScenarios: consoleLogs.length,
    consoleScenariosWithErrors: consoleLogs.filter((entry) => entry.errors.length > 0).length,
  },
  results,
  failures,
  skipped,
  console: consoleLogs,
};

writeFileSync(join(artifactDir, "interactions-report.json"), JSON.stringify(report, null, 2));

console.log(`\n${passed.length}/${results.length} checks passed, ${failures.length} failed, ${skipped.length} skipped`);
console.log(`Report: ${join(artifactDir, "interactions-report.json")}`);
if (failures.length > 0) process.exitCode = 1;
