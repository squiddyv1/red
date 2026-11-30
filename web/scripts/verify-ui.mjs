import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { chromium } from "playwright-core";

const baseURL = process.env.UI_BASE_URL ?? "http://127.0.0.1:3000";
const artifactDir = process.env.UI_ARTIFACT_DIR;
const routes = [
  "/dashboard",
  "/chat",
  "/function/tasks",
  "/function/findings",
  "/function/traffic",
  "/function/commands",
  "/function/llm-records",
  "/function/assets",
  "/function/sync",
  "/function/workspace",
  "/system/llm",
  "/system/agents",
  "/system/mcp",
  "/system/skills",
  "/system/tools",
  "/system/notify",
  "/system/intercept",
  "/system/intercept/assets",
  "/system/intercept/approvals",
  "/system/logs",
  "/system/settings",
];
const chromiumCandidates = [
  process.env.CHROMIUM_PATH,
  "/usr/bin/chromium",
  "/usr/bin/chromium-browser",
  "/usr/bin/google-chrome",
  "/home/clark-vm/.cache/ms-playwright/chromium-1234/chrome-linux/chrome",
].filter(Boolean);
const executablePath = chromiumCandidates.find((candidate) => existsSync(candidate));

if (!executablePath) {
  throw new Error("Set CHROMIUM_PATH to a Chromium or Chrome executable before running the UI checks.");
}

if (artifactDir) mkdirSync(artifactDir, { recursive: true });

const browser = await chromium.launch({ executablePath, headless: true, args: ["--no-sandbox"] });
const results = [];
const failures = [];

function check(name, passed, details) {
  results.push({ name, passed, details });
  if (!passed) failures.push({ name, details });
}

async function dashboardInset(page, label) {
  const cards = page.locator('[data-slot="card"]').filter({ hasText: label });
  const card = label === "Findings" ? cards.last() : cards.first();
  return card.evaluate((element) => {
    const child = element.firstElementChild;
    if (!child) return { inset: 0, child: null };
    const cardRect = element.getBoundingClientRect();
    const childRect = child.getBoundingClientRect();
    const childPaddingLeft = Number.parseFloat(getComputedStyle(child).paddingLeft) || 0;
    const cardPaddingLeft = Number.parseFloat(getComputedStyle(element).paddingLeft) || 0;
    return {
      inset: Math.round((childRect.left - cardRect.left + cardPaddingLeft + childPaddingLeft) * 100) / 100,
      child: child.tagName,
      cardPaddingLeft: getComputedStyle(element).paddingLeft,
      childPaddingLeft: getComputedStyle(child).paddingLeft,
    };
  });
}

try {
  const context = await browser.newContext({ viewport: { width: 1440, height: 1000 } });
  const page = await context.newPage();
  const runtimeErrors = [];
  page.on("pageerror", (error) => runtimeErrors.push(error.message));
  page.on("console", (message) => {
    if (message.type() === "error") runtimeErrors.push(message.text());
  });

  await page.goto(`${baseURL}/dashboard`, { waitUntil: "domcontentloaded" });
  await page.getByRole("heading", { name: "Overview", exact: true }).waitFor();
  await page.waitForTimeout(1200);

  for (const label of ["LLM token usage", "Activity feed", "Findings"]) {
    const details = await dashboardInset(page, label);
    check(`dashboard ${label} content has a readable inset`, details.inset >= 16, details);
  }
  check("dashboard has no runtime or console errors", runtimeErrors.length === 0, runtimeErrors);

  if (artifactDir) {
    await page.screenshot({ path: join(artifactDir, "dashboard-desktop.png"), fullPage: true });
  }

  for (const width of [260, 280, 320, 360, 390, 412, 768, 1440]) {
    await page.setViewportSize({ width, height: 900 });
    await page.waitForTimeout(150);
    const dimensions = await page.evaluate(() => ({
      viewport: window.innerWidth,
      page: document.documentElement.scrollWidth,
      body: document.body.scrollWidth,
    }));
    check(
      `dashboard has no page-level horizontal overflow at ${width}px`,
      dimensions.page <= dimensions.viewport + 1 && dimensions.body <= dimensions.viewport + 1,
      dimensions,
    );
  }

  await page.setViewportSize({ width: 390, height: 844 });
  await page.waitForTimeout(200);
  const smallTargets = await page.locator("main > header button:visible").evaluateAll((buttons) =>
    buttons
      .map((button) => {
        const rect = button.getBoundingClientRect();
        return {
          label: button.getAttribute("aria-label") || button.textContent?.trim() || "Unlabelled button",
          width: Math.round(rect.width),
          height: Math.round(rect.height),
        };
      })
      .filter((target) => target.width < 44 || target.height < 44),
  );
  check("mobile header controls meet the 44px touch target", smallTargets.length === 0, smallTargets);

  if (artifactDir) {
    await page.screenshot({ path: join(artifactDir, "dashboard-mobile.png"), fullPage: true });
  }
  await page.close();

  const requestedRoutes = process.env.UI_ROUTES
    ? routes.filter((route) => process.env.UI_ROUTES?.split(",").includes(route))
    : routes;
  for (const route of process.env.UI_QUICK === "1" ? [] : requestedRoutes) {
    for (const width of [390, 1440]) {
      const auditPage = await context.newPage();
      await auditPage.setViewportSize({ width, height: 900 });
      const routeErrors = [];
      auditPage.on("pageerror", (error) => routeErrors.push(error.message));
      auditPage.on("console", (message) => {
        if (message.type() === "error") routeErrors.push(message.text());
      });
      await auditPage.goto(`${baseURL}${route}`, { waitUntil: "domcontentloaded" });
      await auditPage.locator("main").waitFor({ state: "visible" });
      await auditPage.waitForTimeout(400);
      const dimensions = await auditPage.evaluate(() => ({
        viewport: window.innerWidth,
        page: document.documentElement.scrollWidth,
        body: document.body.scrollWidth,
      }));
      check(
        `${route} has no page-level horizontal overflow at ${width}px`,
        dimensions.page <= dimensions.viewport + 1 && dimensions.body <= dimensions.viewport + 1,
        dimensions,
      );
      check(`${route} has no runtime or console errors at ${width}px`, routeErrors.length === 0, routeErrors);
      if (width === 1440 && route !== "/chat") {
        const heading = auditPage.locator("main h1").first();
        const headingSize = (await heading.count())
          ? Number.parseFloat(await heading.evaluate((element) => getComputedStyle(element).fontSize))
          : 0;
        check(`${route} uses the shared desktop page-title scale`, headingSize >= 24, { fontSize: headingSize });
        if (route === "/function/tasks") {
          const nameCell = auditPage.locator("tbody tr").first().locator("td").nth(2);
          const goalCell = auditPage.locator("tbody tr").first().locator("td").nth(3);
          const nameStyle = await nameCell.evaluate((element) => ({
            width: Math.round(element.getBoundingClientRect().width),
            whiteSpace: getComputedStyle(element).whiteSpace,
          }));
          const goalWhiteSpace = await goalCell.evaluate((element) => getComputedStyle(element).whiteSpace);
          check("task names have enough width and wrap instead of clipping", nameStyle.width >= 240 && nameStyle.whiteSpace === "normal", nameStyle);
          check("task goals wrap instead of clipping", goalWhiteSpace === "normal", { whiteSpace: goalWhiteSpace });
        }
      }
      await auditPage.close();
    }
  }

  if (artifactDir) {
    writeFileSync(join(artifactDir, "report.json"), JSON.stringify({ results, failures }, null, 2));
  }

  await context.close();
} finally {
  await browser.close();
}

for (const result of results) {
  console.log(`${result.passed ? "PASS" : "FAIL"} ${result.name} ${JSON.stringify(result.details)}`);
}
console.log(`\n${results.length - failures.length}/${results.length} checks passed`);
if (failures.length > 0) process.exitCode = 1;
