#!/usr/bin/env node
// Per-route first-load JS for the static export.
//
// Usage:
//   cd web && npm run build:static && node ../scripts/perf/web-firstload.mjs
//
// Next 16 (Turbopack) does not print the First Load JS column in its build
// output, so read it off the export instead: every route's index.html lists the
// chunks the browser fetches before it hydrates. Sums raw bytes and gzip -9
// bytes (what a compressing reverse proxy sends). Only <script src> entries are
// counted; lazily imported chunks (e.g. @antv/g6 behind the coverage tab) are
// fetched later and are not part of first load.

import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";

const out = process.argv[2] ?? "out";
const files = [];
(function walk(dir) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) {
      if (e.name === "_next" || e.name === "media") continue;
      walk(p);
    } else if (e.name === "index.html") {
      files.push(p);
    }
  }
})(out);

const rows = [];
for (const f of files) {
  const html = fs.readFileSync(f, "utf8");
  const srcs = [...html.matchAll(/<script[^>]+src="([^"]+\.js)"/g)].map((m) => m[1]);
  const uniq = [...new Set(srcs)];
  let raw = 0;
  let gz = 0;
  const chunks = [];
  for (const s of uniq) {
    const fp = path.join(out, s.replace(/^\//, "").split("?")[0]);
    if (!fs.existsSync(fp)) continue;
    const b = fs.readFileSync(fp);
    raw += b.length;
    gz += zlib.gzipSync(b, { level: 9 }).length;
    chunks.push([path.basename(fp), b.length]);
  }
  const route = `/${path.relative(out, path.dirname(f))}`;
  rows.push({
    route: route === "/." ? "/" : route,
    chunks: uniq.length,
    rawKB: +(raw / 1024).toFixed(1),
    gzKB: +(gz / 1024).toFixed(1),
    top: chunks
      .sort((a, b) => b[1] - a[1])
      .slice(0, 3)
      .map(([n, s]) => `${n}:${(s / 1024).toFixed(0)}k`),
  });
}

rows.sort((a, b) => b.rawKB - a.rawKB);
for (const r of rows) {
  console.log(
    `${r.rawKB.toString().padStart(7)} KB raw ${r.gzKB.toString().padStart(6)} KB gz  ${String(r.chunks).padStart(2)} chunks  ${r.route.padEnd(34)} ${r.top.join(" ")}`,
  );
}
