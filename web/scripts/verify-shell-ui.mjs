// Focused shell/UI regression checks: mobile navigation, header density, chat
// responsiveness, touch-target sizing, status token contrast and heading semantics.
// Run against a mock dev server: UI_BASE_URL=http://127.0.0.1:3000 node scripts/verify-shell-ui.mjs

import { chromium } from "playwright-core";

import { existsSync } from "node:fs";

const baseURL = (process.env.UI_BASE_URL ?? "http://127.0.0.1:3000").replace(/\/+$/, "");
const chromiumCandidates = [
  process.env.CHROMIUM_PATH,
  "/usr/bin/chromium",
  "/usr/bin/chromium-browser",
  "/usr/bin/google-chrome",
  "/home/clark-vm/bin/chromium",
  "/home/clark-vm/.cache/ms-playwright/chromium-1234/chrome-linux/chrome",
].filter(Boolean);
const executablePath = chromiumCandidates.find((candidate) => existsSync(candidate));

if (!executablePath) {
  throw new Error("Set CHROMIUM_PATH to a Chromium or Chrome executable before running the shell UI checks.");
}

const results = [];

function check(name, passed, details = {}) {
  results.push({ name, passed, details });
  const payload = JSON.stringify(details);
  console.log(`${passed ? "PASS" : "FAIL"} ${name} ${payload.length > 320 ? `${payload.slice(0, 317)}...` : payload}`);
}

const browser = await chromium.launch({ executablePath, headless: true, args: ["--no-sandbox"] });

async function withPage({ width, height = 900, theme = "light", preset = null }, run) {
  const context = await browser.newContext({ viewport: { width, height } });
  const page = await context.newPage();
  const errors = [];
  page.on("pageerror", (error) => errors.push(error.message));
  page.on("console", (message) => {
    if (message.type() === "error") errors.push(message.text());
  });
  try {
    await page.goto(`${baseURL}/dashboard`, { waitUntil: "domcontentloaded" });
    if (theme === "dark" || preset) {
      await page.evaluate(
        ({ mode, presetName }) => {
          document.documentElement.classList.toggle("dark", mode === "dark");
          document.documentElement.dataset.themeMode = mode;
          if (presetName) document.documentElement.setAttribute("data-theme-preset", presetName);
        },
        { mode: theme, presetName: preset },
      );
    }
    await run(page);
  } finally {
    check(`no console errors in flow at ${width}px ${theme}${preset ? ` ${preset}` : ""}`, errors.length === 0, {
      errors: errors.slice(0, 3),
    });
    await context.close();
  }
}

async function applyTheme(page, theme, preset) {
  await page.evaluate(
    ({ mode, presetName }) => {
      document.documentElement.classList.toggle("dark", mode === "dark");
      document.documentElement.dataset.themeMode = mode;
      if (presetName) document.documentElement.setAttribute("data-theme-preset", presetName);
    },
    { mode: theme, presetName: preset },
  );
  await page.waitForTimeout(350);
}

// Reads the visible header title width at the current viewport.
async function headerTitleWidth(page) {
  return page.evaluate(() => {
    const title = document.querySelector('[data-slot="page-title"]');
    return title ? Math.round(title.getBoundingClientRect().width) : null;
  });
}

// Measures the desktop sidebar's vertical budget: every rendered destination
// rect against the SidebarContent box (whose bottom edge is the footer
// boundary), plus the scroll geometry used by the short-viewport fallback.
async function sidebarFit(page) {
  return page.evaluate(() => {
    const content = document.querySelector('[data-sidebar="content"]');
    const footer = document.querySelector('[data-sidebar="footer"]');
    if (!content || !footer) return null;
    const contentRect = content.getBoundingClientRect();
    const footerRect = footer.getBoundingClientRect();
    const round = (value) => Math.round(value * 10) / 10;
    const links = [
      ...content.querySelectorAll('a[data-slot="sidebar-menu-button"], a[data-slot="sidebar-menu-sub-button"]'),
    ].map((link) => {
      const rect = link.getBoundingClientRect();
      return {
        label: (link.textContent || "").trim().replace(/\s+/g, " ").slice(0, 32),
        href: link.getAttribute("href"),
        top: round(rect.top),
        bottom: round(rect.bottom),
        height: round(rect.height),
      };
    });
    const menuButtons = content.querySelectorAll('[data-slot="sidebar-menu-button"]');
    const last = links[links.length - 1] ?? null;
    return {
      content: { top: round(contentRect.top), bottom: round(contentRect.bottom), height: round(contentRect.height) },
      footer: { top: round(footerRect.top), bottom: round(footerRect.bottom) },
      clientHeight: content.clientHeight,
      scrollHeight: content.scrollHeight,
      scrollTop: content.scrollTop,
      overflowY: getComputedStyle(content).overflowY,
      destinations: menuButtons.length,
      last,
      links,
    };
  });
}

// Desktop sidebar density: at 1440x1000 the expanded sidebar must show every
// destination, Approval Records included, above the content/footer boundary
// without scrolling. Shorter viewports keep a working scroll fallback, and the
// collapsed desktop plus mobile sheet states must stay intact.
await withPage({ width: 1440, height: 1000 }, async (page) => {
  await page.goto(`${baseURL}/dashboard`, { waitUntil: "networkidle" });
  await page.locator('[data-slot="page-title"]').waitFor({ state: "visible", timeout: 8000 });
  await page.waitForTimeout(700);

  const fit = await sidebarFit(page);
  const approval = fit?.links.find((link) => link.label === "Approval Records") ?? null;
  const belowBoundary = fit?.links.filter((link) => link.bottom > fit.content.bottom + 1) ?? [];

  check(
    "desktop sidebar renders every destination at 1440x1000",
    Boolean(fit) && fit.destinations >= 21,
    { destinations: fit?.destinations ?? null },
  );
  check(
    "expanded sidebar fits all destinations without scroll at 1440x1000",
    Boolean(fit) &&
      fit.scrollTop === 0 &&
      fit.scrollHeight <= fit.clientHeight + 1 &&
      fit.links.every((link) => link.top >= fit.content.top - 1 && link.bottom <= fit.content.bottom + 1),
    {
      scrollHeight: fit?.scrollHeight ?? null,
      clientHeight: fit?.clientHeight ?? null,
      content: fit?.content ?? null,
      overflow: fit ? fit.scrollHeight - fit.clientHeight : null,
      belowBoundary: belowBoundary.slice(0, 4),
    },
  );
  check(
    "Approval Records sits above the content/footer boundary at 1440x1000",
    Boolean(fit && approval) && approval.bottom <= fit.content.bottom && approval.bottom <= fit.footer.top + 1,
    { approval, content: fit?.content ?? null, footer: fit?.footer ?? null },
  );
  check(
    "sidebar content does not overlap the footer at 1440x1000",
    Boolean(fit) && fit.content.bottom <= fit.footer.top + 1,
    { content: fit?.content ?? null, footer: fit?.footer ?? null },
  );
});

// Short viewport: the density fix must not remove the scroll fallback. Whatever
// does not fit has to be reachable by scrolling the content pane, and the row
// must be fully visible once scrolled to the bottom.
await withPage({ width: 1440, height: 900 }, async (page) => {
  await page.goto(`${baseURL}/dashboard`, { waitUntil: "networkidle" });
  await page.waitForTimeout(700);
  const before = await sidebarFit(page);
  const overflow = before ? before.scrollHeight - before.clientHeight : null;
  const scrollable = Boolean(before) && overflow > 1 && ["auto", "scroll"].includes(before.overflowY);

  const after = await page.evaluate(() => {
    const content = document.querySelector('[data-sidebar="content"]');
    if (!content) return null;
    content.scrollTop = content.scrollHeight;
    const rect = content.getBoundingClientRect();
    const links = [...content.querySelectorAll('a[data-slot="sidebar-menu-button"]')];
    const target = links.find((link) => link.textContent.trim() === "Approval Records") ?? null;
    const targetRect = target?.getBoundingClientRect();
    return {
      scrollTop: content.scrollTop,
      content: { top: Math.round(rect.top), bottom: Math.round(rect.bottom) },
      approval: targetRect
        ? { top: Math.round(targetRect.top), bottom: Math.round(targetRect.bottom) }
        : null,
    };
  });

  check(
    "sidebar keeps a scroll fallback at 900px height",
    Boolean(before) && (overflow <= 1 || (scrollable && before.overflowY !== "hidden")),
    { overflow, overflowY: before?.overflowY ?? null, scrollHeight: before?.scrollHeight ?? null, clientHeight: before?.clientHeight ?? null },
  );
  check(
    "Approval Records is fully visible after scrolling at 900px height",
    Boolean(after?.approval) &&
      after.scrollTop > 0 &&
      after.approval.top >= after.content.top - 1 &&
      after.approval.bottom <= after.content.bottom + 1,
    after ?? {},
  );
});

// Collapsed desktop rail: the compact density must not clip the icon rail, and
// the destination count stays intact.
await withPage({ width: 1440, height: 1000 }, async (page) => {
  await page.goto(`${baseURL}/dashboard`, { waitUntil: "networkidle" });
  await page.waitForTimeout(700);
  await page.getByRole("button", { name: "Toggle Sidebar" }).click();
  await page.waitForTimeout(500);
  const fit = await sidebarFit(page);
  const clipped = fit?.links.filter((link) => link.bottom > fit.content.bottom + 1) ?? [];
  check(
    "collapsed desktop sidebar keeps destinations inside the rail",
    Boolean(fit) && fit.destinations >= 21 && clipped.length === 0,
    {
      destinations: fit?.destinations ?? null,
      clipped: clipped.slice(0, 4),
      scrollHeight: fit?.scrollHeight ?? null,
      clientHeight: fit?.clientHeight ?? null,
    },
  );
});

// Mobile sheet: compacting desktop rows must not shrink the 44px touch targets.
await withPage({ width: 390, height: 844 }, async (page) => {
  await page.goto(`${baseURL}/dashboard`, { waitUntil: "networkidle" });
  await page.waitForTimeout(600);
  await page.getByRole("button", { name: "Toggle Sidebar" }).click();
  const sheet = page.getByRole("dialog");
  await sheet.waitFor({ state: "visible", timeout: 5000 });
  await page.waitForTimeout(400);
  const targets = await page.evaluate(() => {
    const content = document.querySelector('[data-sidebar="content"]');
    if (!content) return null;
    return [...content.querySelectorAll('a[data-slot="sidebar-menu-button"]')].map((link) => {
      const rect = link.getBoundingClientRect();
      return {
        label: (link.textContent || "").trim().slice(0, 24),
        width: Math.round(rect.width),
        height: Math.round(rect.height),
      };
    });
  });
  const small = (targets ?? []).filter((target) => target.height < 44 || target.width < 44);
  check(
    "mobile sidebar keeps 44px targets after desktop density change",
    Boolean(targets) && targets.length >= 21 && small.length === 0,
    { count: targets?.length ?? null, small: small.slice(0, 4), first: targets?.[0] ?? null },
  );
});

// 390px: the mobile sidebar must close once a destination is selected, and the
// header must keep the breadcrumb title readable while every target stays 44px.
await withPage({ width: 390, height: 844 }, async (page) => {
  await page.goto(`${baseURL}/dashboard`, { waitUntil: "networkidle" });
  await page.locator('[data-slot="page-title"]').waitFor({ state: "visible", timeout: 8000 });
  await page.waitForTimeout(400);

  const titleWidth = await headerTitleWidth(page);
  check("mobile header title keeps at least 80px at 390", titleWidth !== null && titleWidth >= 80, { titleWidth });

  const search = page.getByRole("button", { name: "Search" });
  const searchCount = await search.count();
  const searchMeta = searchCount
    ? await search.first().evaluate((element) => {
        const rect = element.getBoundingClientRect();
        return {
          label: element.getAttribute("aria-label"),
          text: element.innerText.trim(),
          width: Math.round(rect.width),
          height: Math.round(rect.height),
        };
      })
    : null;
  check(
    "mobile Search is icon-only with a persistent aria-label",
    Boolean(searchMeta) && searchMeta.label === "Search" && searchMeta.text === "",
    searchMeta ?? {},
  );

  const headerTargets = await page.locator("main > header button:visible").evaluateAll((buttons) =>
    buttons.map((button) => {
      const rect = button.getBoundingClientRect();
      return {
        label: (button.getAttribute("aria-label") || button.textContent || "unlabelled").trim().slice(0, 36),
        width: Math.round(rect.width),
        height: Math.round(rect.height),
      };
    }),
  );
  const tooSmall = headerTargets.filter((target) => target.width < 44 || target.height < 44);
  check("mobile header targets stay at least 44px", tooSmall.length === 0, { tooSmall, count: headerTargets.length });

  await page.getByRole("button", { name: "Toggle Sidebar" }).click();
  const sidebar = page.getByRole("dialog");
  await sidebar.waitFor({ state: "visible", timeout: 5000 });
  await sidebar.getByRole("link", { name: "Tasks", exact: true }).click();
  await page.waitForURL((url) => url.pathname.replace(/\/+$/, "") === "/function/tasks", { timeout: 8000 });
  await page.waitForTimeout(900);
  const sidebarStillOpen = (await page.getByRole("dialog").count()) > 0;
  check("mobile sidebar closes after selecting a destination", !sidebarStillOpen, {
    url: new URL(page.url()).pathname,
    sidebarStillOpen,
  });
});

// Chat: the conversation pane and composer must stay usable at 768-1024 with the
// desktop sidebar open. The list splits only when the pane has room.
for (const width of [768, 900, 1024]) {
  await withPage({ width, height: 900 }, async (page) => {
    await page.goto(`${baseURL}/chat`, { waitUntil: "networkidle" });
    await page.locator("textarea").first().waitFor({ state: "visible", timeout: 8000 });
    await page.waitForTimeout(900);
    const metrics = await page.evaluate(() => {
      const textarea = document.querySelector("textarea");
      const main = document.querySelector("main");
      const grid = document.querySelector("main .grid");
      const rect = textarea?.getBoundingClientRect();
      return {
        textarea: rect ? { width: Math.round(rect.width), height: Math.round(rect.height) } : null,
        docScrollWidth: document.documentElement.scrollWidth,
        viewportWidth: window.innerWidth,
        mainScrollWidth: main?.scrollWidth ?? null,
        mainClientWidth: main?.clientWidth ?? null,
        gridColumns: grid ? getComputedStyle(grid).gridTemplateColumns : null,
      };
    });
    check(
      `chat composer keeps at least 240px width at ${width}px`,
      metrics.textarea !== null && metrics.textarea.width >= 240,
      metrics,
    );
    check(
      `chat composer keeps a usable height at ${width}px`,
      metrics.textarea !== null && metrics.textarea.height >= 40 && metrics.textarea.height <= 120,
      metrics.textarea ?? {},
    );
    check(
      `chat has no horizontal overflow at ${width}px`,
      metrics.docScrollWidth <= metrics.viewportWidth + 1 && metrics.mainScrollWidth <= metrics.mainClientWidth + 1,
      metrics,
    );
  });
}

// Tabs: 44px touch triggers must fit inside their list box, and a list wider than
// the viewport must become horizontally scrollable instead of clipped.
for (const width of [320, 360, 390, 412]) {
  await withPage({ width, height: 900 }, async (page) => {
    for (const route of ["/function/tasks", "/function/tasks/detail?id=t-vpn-edge"]) {
      await page.goto(`${baseURL}${route}`, { waitUntil: "networkidle" });
      await page.locator('[data-slot="tabs-list"]').first().waitFor({ state: "visible", timeout: 8000 });
      await page.waitForTimeout(600);
      const report = await page.evaluate(() => {
        const lists = [...document.querySelectorAll('[data-slot="tabs-list"]')];
        return {
          lists: lists.map((list) => {
            const listRect = list.getBoundingClientRect();
            const style = getComputedStyle(list);
            const triggers = [...list.querySelectorAll("[data-slot=tabs-trigger]")].map((trigger) => {
              const rect = trigger.getBoundingClientRect();
              return { height: Math.round(rect.height), top: rect.top, bottom: rect.bottom };
            });
            let scroller = list.parentElement;
            let scrollableAncestor = false;
            while (scroller) {
              const scrollerStyle = getComputedStyle(scroller);
              if (
                ["auto", "scroll"].includes(scrollerStyle.overflowX) &&
                scroller.scrollWidth > scroller.clientWidth + 1
              ) {
                scrollableAncestor = true;
                break;
              }
              scroller = scroller.parentElement;
            }
            return {
              height: Math.round(listRect.height),
              width: Math.round(listRect.width),
              left: Math.round(listRect.left),
              right: Math.round(listRect.right),
              scrollWidth: list.scrollWidth,
              clientWidth: list.clientWidth,
              overflowX: style.overflowX,
              scrollableAncestor,
              triggerHeights: triggers.map((trigger) => trigger.height),
              clipped: triggers.some(
                (trigger) => trigger.top < listRect.top - 1 || trigger.bottom > listRect.bottom + 1,
              ),
              parentRight: list.parentElement ? Math.round(list.parentElement.getBoundingClientRect().right) : null,
            };
          }),
          docScrollWidth: document.documentElement.scrollWidth,
          viewportWidth: window.innerWidth,
        };
      });
      const bad = report.lists.filter(
        (list) =>
          list.height < 44 ||
          list.clipped ||
          list.triggerHeights.some((height) => height < 44) ||
          (list.right > report.viewportWidth + 1 && !list.scrollableAncestor) ||
          list.left < -1 ||
          (list.scrollWidth > list.clientWidth + 1 && !["auto", "scroll"].includes(list.overflowX)),
      );
      check(`tab list keeps 44px triggers inside its box at ${width}px ${route}`, bad.length === 0, {
        bad,
        lists: report.lists,
      });
      check(
        `tabs do not force horizontal page overflow at ${width}px ${route}`,
        report.docScrollWidth <= report.viewportWidth + 1,
        { docScrollWidth: report.docScrollWidth, viewportWidth: report.viewportWidth },
      );
    }
  });
}

// Checkbox: the 16px visual square is fine, but the effective hit area must still
// be a dependable touch target (>= 44x44).
await withPage({ width: 390, height: 844 }, async (page) => {
  await page.goto(`${baseURL}/function/tasks`, { waitUntil: "networkidle" });
  await page.locator('[data-slot="checkbox"]').first().waitFor({ state: "visible", timeout: 8000 });
  await page.waitForTimeout(400);
  const hit = await page.evaluate(() => {
    const checkbox = document.querySelector("[data-slot=checkbox]");
    if (!checkbox) return null;
    const rect = checkbox.getBoundingClientRect();
    // The expanded touch area is the ::after overlay, which extends past the
    // 16px visual square. Hallucinating a 16px target would be the bug here, not
    // the square itself, so measure the overlay box.
    const after = getComputedStyle(checkbox, "::after");
    const insetX = (Number.parseFloat(after.left) || 0) + (Number.parseFloat(after.right) || 0);
    const insetY = (Number.parseFloat(after.top) || 0) + (Number.parseFloat(after.bottom) || 0);
    return {
      visual: { width: Math.round(rect.width), height: Math.round(rect.height) },
      overlay: { left: after.left, top: after.top },
      effective: {
        width: Math.round(rect.width - insetX),
        height: Math.round(rect.height - insetY),
      },
    };
  });
  check(
    "checkbox keeps a real 44px touch hit area",
    Boolean(hit) && hit.effective.width >= 44 && hit.effective.height >= 44,
    hit ?? {},
  );
});

// Contrast helper runs in the page so CSS color spaces (oklch/lab/oklab) resolve
// through the browser's own canvas parser.
const CONTRAST_HELPER = `
  (() => {
    const canvas = document.createElement("canvas");
    canvas.width = 1;
    canvas.height = 1;
    const ctx = canvas.getContext("2d", { willReadFrequently: true });
    const parse = (value) => {
      ctx.clearRect(0, 0, 1, 1);
      ctx.fillStyle = "#000";
      ctx.fillRect(0, 0, 1, 1);
      ctx.clearRect(0, 0, 1, 1);
      ctx.fillStyle = value;
      ctx.fillRect(0, 0, 1, 1);
      const data = ctx.getImageData(0, 0, 1, 1).data;
      return [data[0], data[1], data[2], data[3] / 255];
    };
    const blend = (fg, bg) => [0, 1, 2].map((i) => Math.round(fg[i] * fg[3] + bg[i] * (1 - fg[3])));
    const layers = (el) => {
      const chain = [];
      let node = el;
      while (node) {
        const color = parse(getComputedStyle(node).backgroundColor);
        if (color[3] > 0) chain.push(color);
        if (color[3] >= 0.999) break;
        node = node.parentElement;
      }
      return chain;
    };
    const background = (el) => {
      let out = [255, 255, 255];
      for (const color of layers(el).reverse()) out = blend(color, out);
      return out;
    };
    const luminance = (rgb) => {
      const channel = (value) => {
        const v = value / 255;
        return v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4;
      };
      return 0.2126 * channel(rgb[0]) + 0.7152 * channel(rgb[1]) + 0.0722 * channel(rgb[2]);
    };
    const ratio = (a, b) => {
      const la = luminance(a);
      const lb = luminance(b);
      return (Math.max(la, lb) + 0.05) / (Math.min(la, lb) + 0.05);
    };
    window.__shellContrast = {
      textOnBackground(el) {
        const backgroundRgb = background(el);
        const text = blend(parse(getComputedStyle(el).color), backgroundRgb);
        return { ratio: Math.round(ratio(text, backgroundRgb) * 100) / 100, text, background: backgroundRgb };
      },
      elementOnBackground(el) {
        const backgroundRgb = background(el.parentElement ?? el);
        const fill = blend(parse(getComputedStyle(el).backgroundColor), backgroundRgb);
        return { ratio: Math.round(ratio(fill, backgroundRgb) * 100) / 100, fill, background: backgroundRgb };
      },
    };
  })();
`;

// Critical severity badge: dark mode uses the light red fill, so its foreground
// must switch to a dark ink to clear 4.5:1 (and keep light mode unchanged).
for (const preset of ["default", "scandinavian"]) {
  for (const theme of ["light", "dark"]) {
    await withPage({ width: 1440, height: 900, theme, preset }, async (page) => {
      await page.goto(`${baseURL}/function/findings`, { waitUntil: "networkidle" });
      await page.locator("tbody tr").first().waitFor({ state: "visible", timeout: 8000 });
      await page.waitForTimeout(900);
      await applyTheme(page, theme, preset);
      await page.evaluate(CONTRAST_HELPER);
      const badge = await page.evaluate(() => {
        const spans = [...document.querySelectorAll("span")].filter(
          (span) => span.textContent.trim() === "Critical" && span.className.toString().includes("inline-flex"),
        );
        const target = spans[0];
        if (!target) return null;
        return { text: window.__shellContrast.textOnBackground(target), bg: getComputedStyle(target).backgroundColor };
      });
      check(`critical badge meets 4.5:1 ${preset} ${theme}`, Boolean(badge) && badge.text.ratio >= 4.5, badge ?? {});
    });
  }
}

// Status tokens: Live dot and semantic chips must resolve under every preset, not
// only the Red Modern preset that defines sage/ochre/steel.
for (const preset of ["default", "scandinavian"]) {
  for (const theme of ["light", "dark"]) {
    await withPage({ width: 1440, height: 900, theme, preset }, async (page) => {
      await page.goto(`${baseURL}/dashboard`, { waitUntil: "networkidle" });
      await page.locator('[data-slot="card"]').first().waitFor({ state: "visible", timeout: 8000 });
      await page.waitForTimeout(900);
      await applyTheme(page, theme, preset);
      await page.evaluate(CONTRAST_HELPER);
      const dot = await page.evaluate(() => {
        const node = [...document.querySelectorAll("span")].find((span) =>
          span.className.toString().includes("bg-sage"),
        );
        if (!node) return null;
        const rect = node.getBoundingClientRect();
        const paint = window.__shellContrast.elementOnBackground(node);
        return { width: Math.round(rect.width), fillAlpha: getComputedStyle(node).backgroundColor, ...paint };
      });
      check(`live dot is visible ${preset} ${theme}`, Boolean(dot) && dot.ratio >= 3 && dot.width >= 4, dot ?? {});

      await page.goto(`${baseURL}/function/tasks`, { waitUntil: "networkidle" });
      await page.locator("tbody tr").first().waitFor({ state: "visible", timeout: 8000 });
      await page.waitForTimeout(900);
      await applyTheme(page, theme, preset);
      await page.evaluate(CONTRAST_HELPER);
      const chip = await page.evaluate(() => {
        const spans = [...document.querySelectorAll("span")].filter(
          (span) =>
            ["Completed", "Running", "Queued"].includes(span.textContent.trim()) &&
            span.className.toString().includes("border"),
        );
        const target = spans[0];
        if (!target) return null;
        const bg = getComputedStyle(target).backgroundColor;
        return { label: target.textContent.trim(), bg, ...window.__shellContrast.textOnBackground(target) };
      });
      check(`status chip keeps readable contrast ${preset} ${theme}`, Boolean(chip) && chip.ratio >= 4.5, chip ?? {});
    });
  }
}

// Page heading semantics: the approvals panel embedded in task detail must not add
// a second page-scale h1; the standalone approvals page keeps its h1.
await withPage({ width: 1440, height: 900 }, async (page) => {
  await page.goto(`${baseURL}/function/tasks/detail?id=t-vpn-edge`, { waitUntil: "networkidle" });
  await page.locator('[data-slot="tabs-list"]').first().waitFor({ state: "visible", timeout: 8000 });
  await page.waitForTimeout(600);
  const tab = page.getByRole("tab", { name: /Interception approval/i });
  await tab.click();
  await page.waitForTimeout(1200);
  const embedded = await page.evaluate(() => ({
    h1: [...document.querySelectorAll("h1")].map((heading) => heading.textContent.replace(/\s+/g, " ").trim()),
    panelHeadings: [...document.querySelectorAll('[data-slot="page-header"] h1, [data-slot="page-header"] h2')].map(
      (heading) => ({
        tag: heading.tagName,
        text: heading.textContent.replace(/\s+/g, " ").trim().slice(0, 40),
      }),
    ),
  }));
  check("embedded approvals panel adds no second h1", embedded.h1.length === 1, embedded);
  check(
    "embedded approvals panel uses a compact h2 heading",
    embedded.panelHeadings.length > 0 && embedded.panelHeadings.every((heading) => heading.tag === "H2"),
    embedded.panelHeadings,
  );

  await page.goto(`${baseURL}/system/intercept/approvals`, { waitUntil: "networkidle" });
  await page.getByRole("heading", { name: "Approval records" }).waitFor({ state: "visible", timeout: 8000 });
  await page.waitForTimeout(600);
  const standalone = await page.evaluate(() => ({
    h1: [...document.querySelectorAll("h1")].map((heading) => heading.textContent.replace(/\s+/g, " ").trim()),
    panelHeadings: [...document.querySelectorAll('[data-slot="page-header"] h1, [data-slot="page-header"] h2')].map(
      (heading) => heading.tagName,
    ),
  }));
  check(
    "standalone approvals page keeps its single h1",
    standalone.h1.length === 1 && standalone.h1[0] === "Approval records",
    standalone,
  );
  check(
    "standalone approvals page keeps page-scale heading",
    standalone.panelHeadings.includes("H1"),
    standalone.panelHeadings,
  );
});

// Chat model label: the muted token at 70% alpha fell below 4.5:1 in both themes.
for (const theme of ["light", "dark"]) {
  await withPage({ width: 1440, height: 900, theme }, async (page) => {
    await page.goto(`${baseURL}/chat`, { waitUntil: "networkidle" });
    const newConversation = page.getByRole("button", { name: /New conversation/ });
    await newConversation.waitFor({ state: "visible", timeout: 8000 });
    await page.waitForTimeout(500);
    await newConversation.click();
    await page.waitForTimeout(800);
    await applyTheme(page, theme, "scandinavian");
    await page.evaluate(CONTRAST_HELPER);
    const label = await page.evaluate(() => {
      const node = document.querySelector('[data-slot="chat-model-label"]');
      if (!node) return null;
      return { text: node.textContent.trim(), ...window.__shellContrast.textOnBackground(node) };
    });
    check(`chat model label meets 4.5:1 ${theme}`, Boolean(label) && label.ratio >= 4.5, label ?? {});
  });
}

await browser.close();

const failures = results.filter((result) => !result.passed);
console.log(`\n${results.length - failures.length}/${results.length} shell checks passed, ${failures.length} failed`);
if (failures.length > 0) process.exitCode = 1;
