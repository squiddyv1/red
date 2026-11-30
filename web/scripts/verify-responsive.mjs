// Durable responsive checks for the pages fixed in the visual-QA pass.
//
// Focused on the reported symptoms only: fixed-viewport page overflow (F1), the
// Skills master/detail squeeze (VQ-02), Notifications card-header clipping
// (VQ-03) and status-text contrast (VQ-06). Every check reports its measured
// values so a run records "before" and "after" numbers.
//
// Before-fix baseline (1440x900 unless stated):
//   /function/assets    document 916 (viewport 900), root 804 tall inside an 836 box
//   /function/traffic   document 1024
//   /function/commands  document 908
//   /function/llm-records document 908
//   /system/logs        document 922
//   /system/skills      detail pane 74px wide at 390px
//   /system/notify      Delete button right edge 791 vs card right 744 at 768px
//   contrast            traffic 200/302/401/500 and Recording, llm On/Healthy,
//                       logs warnings/errors, intercept Ask all < 4.5:1 in light
//
// Run: node scripts/verify-responsive.mjs
// Environment: UI_BASE_URL, CHROMIUM_PATH, UI_ARTIFACT_DIR (same as verify-ui.mjs).

import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { chromium } from "playwright-core";

const baseURL = process.env.UI_BASE_URL ?? "http://127.0.0.1:3000";
const artifactDir = process.env.UI_ARTIFACT_DIR;
const chromiumCandidates = [
  process.env.CHROMIUM_PATH,
  "/usr/bin/chromium",
  "/usr/bin/chromium-browser",
  "/usr/bin/google-chrome",
  "/home/clark-vm/.cache/ms-playwright/chromium-1234/chrome-linux/chrome",
  "/home/clark-vm/bin/chromium",
].filter(Boolean);
const executablePath = chromiumCandidates.find((candidate) => existsSync(candidate));

if (!executablePath) {
  throw new Error("Set CHROMIUM_PATH to a Chromium or Chrome executable before running the responsive checks.");
}
if (artifactDir) mkdirSync(artifactDir, { recursive: true });

const results = [];
const failures = [];

function check(name, passed, details) {
  results.push({ name, passed, details });
  if (!passed) failures.push({ name, details });
}

// Routes that must fit the viewport without page-level scrolling (F1).
const fitRoutes = [
  "/function/assets",
  "/function/traffic",
  "/function/commands",
  "/function/llm-records",
  "/system/logs",
];

// Every owned route: horizontal overflow and console-error sweep (F5).
const ownedRoutes = [
  ...fitRoutes,
  "/system/skills",
  "/system/notify",
  "/system/llm",
  "/system/intercept",
];

const viewports = [
  { width: 390, height: 844 },
  { width: 768, height: 1024 },
  { width: 1024, height: 1000 },
  { width: 1440, height: 900 },
];

// In-page geometry probe, shared by all checks.
const pageMetrics = () => {
  const main = document.querySelector("main");
  const content = main?.lastElementChild;
  const root = content?.firstElementChild;
  const rect = (element) => {
    if (!element) return null;
    const box = element.getBoundingClientRect();
    return {
      left: Math.round(box.left),
      top: Math.round(box.top),
      right: Math.round(box.right),
      bottom: Math.round(box.bottom),
      width: Math.round(box.width),
      height: Math.round(box.height),
    };
  };
  const scroller = (element) =>
    element
      ? {
          ...rect(element),
          clientHeight: element.clientHeight,
          scrollHeight: element.scrollHeight,
          clientWidth: element.clientWidth,
          scrollWidth: element.scrollWidth,
        }
      : null;
  return {
    viewportWidth: window.innerWidth,
    viewportHeight: window.innerHeight,
    documentHeight: document.documentElement.scrollHeight,
    documentWidth: document.documentElement.scrollWidth,
    bodyWidth: document.body.scrollWidth,
    main: scroller(main),
    content: scroller(content),
    root: scroller(root),
  };
};

// Accepts test ids that only some routes render.
const measureTestId = (testId) => {
  const element = document.querySelector(`[data-testid="${testId}"]`);
  if (!element) return null;
  const box = element.getBoundingClientRect();
  return {
    left: Math.round(box.left),
    top: Math.round(box.top),
    right: Math.round(box.right),
    bottom: Math.round(box.bottom),
    width: Math.round(box.width),
    height: Math.round(box.height),
    clientHeight: element.clientHeight,
    scrollHeight: element.scrollHeight,
    clientWidth: element.clientWidth,
    scrollWidth: element.scrollWidth,
    overflowY: getComputedStyle(element).overflowY,
    paddingLeft: Number.parseFloat(getComputedStyle(element).paddingLeft) || 0,
    paddingRight: Number.parseFloat(getComputedStyle(element).paddingRight) || 0,
  };
};

// Normalises any CSS color (lab/oklab/color-mix/rgba) to unpremultiplied RGBA
// through a canvas, then composites the ancestor background stack.
const measureContrast = (spec) => {
  const canvas = document.createElement("canvas");
  canvas.width = 1;
  canvas.height = 1;
  const context = canvas.getContext("2d", { willReadFrequently: true });
  const toRgba = (css) => {
    context.clearRect(0, 0, 1, 1);
    context.fillStyle = "rgba(0,0,0,0)";
    context.fillStyle = css;
    context.fillRect(0, 0, 1, 1);
    const data = context.getImageData(0, 0, 1, 1).data;
    return [data[0], data[1], data[2], data[3] / 255];
  };
  const over = (top, bottom) => {
    const alpha = top[3] + bottom[3] * (1 - top[3]);
    if (alpha === 0) return [0, 0, 0, 0];
    return [
      (top[0] * top[3] + bottom[0] * bottom[3] * (1 - top[3])) / alpha,
      (top[1] * top[3] + bottom[1] * bottom[3] * (1 - top[3])) / alpha,
      (top[2] * top[3] + bottom[2] * bottom[3] * (1 - top[3])) / alpha,
      alpha,
    ];
  };

  const pattern = new RegExp(spec.patternSource);
  const scope = document.querySelectorAll(spec.scope);
  const element = [...scope].find(
    (candidate) =>
      candidate.children.length <= 1 &&
      pattern.test(candidate.textContent.trim()) &&
      (!spec.requireMonospace || getComputedStyle(candidate).fontFamily.toLowerCase().includes("mono")),
  );
  if (!element) return { found: false, pattern: pattern.source, scope: spec.scope };

  const own = getComputedStyle(element);
  const color = toRgba(own.color);
  const stack = [];
  for (let node = element; node; node = node.parentElement) {
    const background = toRgba(getComputedStyle(node).backgroundColor);
    if (background[3] > 0) stack.push(background);
  }
  let background = [255, 255, 255, 1];
  for (let index = stack.length - 1; index >= 0; index -= 1) background = over(stack[index], background);
  const text = over(color, background);

  const channel = (value) => {
    const c = value / 255;
    return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  };
  const luminance = (rgba) => 0.2126 * channel(rgba[0]) + 0.7152 * channel(rgba[1]) + 0.0722 * channel(rgba[2]);
  const lighter = Math.max(luminance(text), luminance(background));
  const darker = Math.min(luminance(text), luminance(background));

  return {
    found: true,
    text: element.textContent.trim().slice(0, 24),
    fontSize: own.fontSize,
    weight: own.fontWeight,
    color: own.color,
    background: `rgb(${[background[0], background[1], background[2]].map(Math.round).join(", ")})`,
    ratio: Math.round(((lighter + 0.05) / (darker + 0.05)) * 100) / 100,
  };
};

const contrastTargets = [
  { route: "/function/traffic", label: "traffic status 200", scope: "main table tbody span", pattern: /^200$/ },
  { route: "/function/traffic", label: "traffic status 302", scope: "main table tbody span", pattern: /^302$/ },
  { route: "/function/traffic", label: "traffic status 401", scope: "main table tbody span", pattern: /^401$/ },
  { route: "/function/traffic", label: "traffic status 500", scope: "main table tbody span", pattern: /^500$/ },
  { route: "/function/traffic", label: "traffic Recording pill", scope: '[data-slot="page-header"] span', pattern: /^Recording$/ },
  { route: "/system/llm", label: "llm pool On badge", scope: '[data-slot="page-header"] [data-slot="badge"]', pattern: /^On$/ },
  { route: "/system/llm", label: "llm Healthy badge", scope: '[data-slot="badge"]', pattern: /^Healthy$/ },
  { route: "/system/logs", label: "logs warning count", scope: "main span", pattern: /^\d+ warnings$/ },
  { route: "/system/logs", label: "logs error count", scope: "main span", pattern: /^\d+ errors$/ },
  { route: "/system/intercept", label: "intercept Ask badge", scope: '[data-slot="badge"]', pattern: /^Ask$/ },
];

const browser = await chromium.launch({ executablePath, headless: true, args: ["--no-sandbox"] });

try {
  const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  const page = await context.newPage();
  const runtimeErrors = [];
  page.on("pageerror", (error) => runtimeErrors.push(error.message));
  page.on("console", (message) => {
    if (message.type() === "error") runtimeErrors.push(message.text());
  });
  // Generous timeouts: a cold dev server compiles a route on its first request.
  const load = async (route, viewport) => {
    await page.setViewportSize(viewport);
    for (let attempt = 0; attempt < 2; attempt += 1) {
      try {
        await page.goto(`${baseURL}${route}`, { waitUntil: "domcontentloaded", timeout: 90_000 });
        await page.locator("main").waitFor({ state: "visible", timeout: 60_000 });
        break;
      } catch (error) {
        if (attempt === 1) throw error;
      }
    }
    await page.waitForTimeout(700);
  };

  // ---- F1: the page fits the viewport and keeps its internal scrollers ----
  const fitViewports = [
    { width: 1440, height: 900 },
    { width: 1440, height: 1080 },
    { width: 390, height: 844 },
  ];
  for (const route of fitRoutes) {
    for (const viewport of fitViewports) {
      const label = `${viewport.width}x${viewport.height}`;
      await load(route, viewport);
      if (route === "/function/assets") {
        // The company tab has no table pagination; the data tabs do.
        await page.getByRole("tab", { name: /Endpoints/ }).click();
        await page.waitForTimeout(600);
      }
      const metrics = await page.evaluate(pageMetrics);
      const fits = (element) => element !== null && element.bottom <= metrics.viewportHeight + 1;
      const pagination = await page.evaluate(measureTestId, "pagination");
      const scroller = await page.evaluate(measureTestId, "page-scroller");

      check(
        `${route} does not scroll the page at ${label}`,
        metrics.documentHeight <= metrics.viewportHeight + 1 && metrics.main.height <= metrics.viewportHeight + 1,
        {
          documentHeight: metrics.documentHeight,
          mainHeight: metrics.main.height,
          viewportHeight: metrics.viewportHeight,
        },
      );
      check(
        `${route} root box fits its content at ${label}`,
        metrics.root !== null && metrics.root.scrollHeight <= metrics.root.clientHeight + 1,
        { root: metrics.root && { clientHeight: metrics.root.clientHeight, scrollHeight: metrics.root.scrollHeight } },
      );
      if (pagination) {
        check(`${route} pagination stays reachable at ${label}`, fits(pagination), {
          paginationBottom: pagination.bottom,
          viewportHeight: metrics.viewportHeight,
        });
      }
      if (scroller) {
        // The bounded box must keep scrolling internally instead of growing the page.
        check(
          `${route} keeps an internal scroller at ${label}`,
          scroller.overflowY === "auto" || scroller.overflowY === "scroll",
          { overflowY: scroller.overflowY, clientHeight: scroller.clientHeight },
        );
      }
      if (artifactDir) {
        await page.screenshot({ path: join(artifactDir, `${route.replaceAll("/", "_")}-${label}.png`) });
      }
    }
  }

  // ---- VQ-02: Skills stacks master/detail below lg ----
  for (const viewport of [
    { width: 390, height: 844 },
    { width: 768, height: 1024 },
    { width: 1024, height: 1000 },
    { width: 1440, height: 900 },
  ]) {
    await load("/system/skills", viewport);
    const tree = await page.evaluate(measureTestId, "skills-tree");
    const detail = await page.evaluate(measureTestId, "skills-detail");
    const layout = await page.evaluate(measureTestId, "skills-layout");
    const metrics = await page.evaluate(pageMetrics);
    const stacked = viewport.width < 1024;
    // Widths are compared against the layout box, not the viewport: the sidebar
    // takes 248px from md upward, so viewport-derived minima would be wrong.
    const contentWidth = layout.width - layout.paddingLeft - layout.paddingRight;
    const expectedDetail = stacked ? contentWidth : contentWidth - 256 - 24;

    check(`skills detail is readable at ${viewport.width}px`, detail !== null && detail.width >= expectedDetail - 1, {
      detailWidth: detail?.width ?? null,
      contentWidth,
      expectedMinimum: expectedDetail - 1,
    });
    check(`skills detail does not clip at ${viewport.width}px`, detail !== null && detail.width >= 300 && detail.scrollWidth <= detail.clientWidth + 1, {
      detailWidth: detail?.width,
      clientWidth: detail?.clientWidth,
      scrollWidth: detail?.scrollWidth,
    });
    check(`skills tree keeps its column at ${viewport.width}px`, tree !== null && (stacked ? tree.width >= contentWidth - 1 : Math.abs(tree.width - 256) <= 2), {
      treeWidth: tree?.width,
      contentWidth,
      stacked,
    });
    if (stacked) {
      check(`skills detail sits below the tree at ${viewport.width}px`, detail !== null && tree !== null && detail.top >= tree.bottom - 1, {
        treeBottom: tree?.bottom,
        detailTop: detail?.top,
      });
    }
    check(`skills has no page-level horizontal overflow at ${viewport.width}px`, metrics.documentWidth <= metrics.viewportWidth + 1, {
      documentWidth: metrics.documentWidth,
      viewportWidth: metrics.viewportWidth,
    });
    if (artifactDir) {
      await page.screenshot({ path: join(artifactDir, `skills-${viewport.width}.png`) });
    }
  }

  // ---- VQ-03: Notifications cards keep their actions inside the card ----
  for (const viewport of viewports) {
    await load("/system/notify", viewport);
    const cards = await page.evaluate(() => {
      const rect = (element) => {
        const box = element.getBoundingClientRect();
        return {
          left: Math.round(box.left),
          right: Math.round(box.right),
          width: Math.round(box.width),
          top: Math.round(box.top),
          bottom: Math.round(box.bottom),
        };
      };
      return [...document.querySelectorAll('[data-testid="notify-card"]')].map((card) => {
        const header = card.querySelector('[data-slot="card-header"]');
        const row = header?.firstElementChild;
        const remove = card.querySelector('button[aria-label="Delete"]');
        const toggle = card.querySelector('button[aria-label="Enable"]') ?? card.querySelector('[role="switch"]');
        return {
          card: rect(card),
          header: header ? rect(header) : null,
          row: row ? { ...rect(row), clientWidth: row.clientWidth, scrollWidth: row.scrollWidth } : null,
          remove: remove ? rect(remove) : null,
          toggle: toggle ? rect(toggle) : null,
          cardScrollWidth: card.scrollWidth,
          cardClientWidth: card.clientWidth,
        };
      });
    });

    check(`notify renders channel cards at ${viewport.width}px`, cards.length > 0, { cards: cards.length });
    for (const [index, card] of cards.entries()) {
      const label = `notify card ${index + 1} at ${viewport.width}px`;
      check(`${label}: delete stays inside the card`, card.remove !== null && card.remove.right <= card.card.right + 1, {
        deleteRight: card.remove?.right,
        cardRight: card.card.right,
      });
      check(`${label}: toggle stays inside the card`, card.toggle !== null && card.toggle.right <= card.card.right + 1, {
        toggleRight: card.toggle?.right,
        cardRight: card.card.right,
      });
      check(`${label}: no horizontal overflow`, card.cardScrollWidth <= card.cardClientWidth + 1, {
        clientWidth: card.cardClientWidth,
        scrollWidth: card.cardScrollWidth,
      });
      check(
        `${label}: header row does not overflow`,
        card.row !== null && card.row.scrollWidth <= card.row.clientWidth + 1,
        { rowClientWidth: card.row?.clientWidth, rowScrollWidth: card.row?.scrollWidth },
      );
    }
    if (artifactDir) {
      await page.screenshot({ path: join(artifactDir, `notify-${viewport.width}.png`), fullPage: true });
    }
  }

  // ---- VQ-06: status text contrast on its real computed background ----
  for (const scheme of ["light", "dark"]) {
    for (const target of contrastTargets) {
      await load(target.route, { width: 1440, height: 900 });
      await page.evaluate((mode) => document.documentElement.classList.toggle("dark", mode === "dark"), scheme);
      await page.waitForTimeout(120);
      const measured = await page.evaluate(measureContrast, {
        patternSource: target.pattern.source,
        scope: target.scope,
      });
      check(`${target.label} reaches 4.5:1 in ${scheme} mode`, measured.found === true && measured.ratio >= 4.5, measured);
    }
  }

  // ---- F5: no horizontal page overflow or runtime errors on owned routes ----
  for (const route of ownedRoutes) {
    for (const viewport of viewports) {
      await load(route, viewport);
      const metrics = await page.evaluate(pageMetrics);
      check(
        `${route} has no page-level horizontal overflow at ${viewport.width}px`,
        metrics.documentWidth <= metrics.viewportWidth + 1 && metrics.bodyWidth <= metrics.viewportWidth + 1,
        { documentWidth: metrics.documentWidth, bodyWidth: metrics.bodyWidth, viewportWidth: metrics.viewportWidth },
      );
    }
  }
  check("owned routes produce no runtime or console errors", runtimeErrors.length === 0, runtimeErrors.slice(0, 8));
} finally {
  if (artifactDir) {
    writeFileSync(join(artifactDir, "verify-responsive.json"), JSON.stringify({ results, failures }, null, 2));
  }
  await browser.close();
}

for (const result of results) {
  console.log(`${result.passed ? "PASS" : "FAIL"} ${result.name} ${JSON.stringify(result.details)}`);
}
console.log(`\n${results.length - failures.length}/${results.length} checks passed`);
if (failures.length > 0) process.exitCode = 1;
