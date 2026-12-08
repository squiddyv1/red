// Markdown renders agent and target text. An image there is fetched by the operator's
// browser as soon as it renders, so off-origin images must not render an <img>.
import assert from "node:assert/strict";
import test from "node:test";

const { sameOriginImageSrc } = await import("../lib/markdown-image.ts");

test("sameOriginImageSrc allows only same-origin /api/ and /uploads/ paths", () => {
  const origin = "http://127.0.0.1:8080";
  const allow = sameOriginImageSrc;
  assert.equal(allow("/api/a.png", origin), "/api/a.png");
  assert.equal(allow("/uploads/a.png#x", origin), "/uploads/a.png#x");
  assert.equal(allow("http://127.0.0.1:8080/api/a.png", origin), "/api/a.png");
  assert.equal(allow("/uploads/../api/a.png", origin), "/api/a.png");
  assert.equal(allow("/api/a.png", undefined), "/api/a.png");

  for (const src of [
    undefined,
    "",
    "http://127.0.0.1:8081/api/a.png",
    "https://127.0.0.1:8080/api/a.png",
    "http://127.0.0.1:8080/logo.png",
    "//127.0.0.2/api/a.png",
    "/\t/evil.example/api/a.png",
    "/\\evil.example/api/a.png",
    "\\\\evil.example/api/a.png",
    "/api\\..\\..\\evil.png",
    "javascript:alert(1)",
    "data:image/png;base64,AAAA",
    `blob:${origin}/0b6e6c1e-0000-4000-8000-000000000000`,
    "/api/..%2f..%2fevil.png",
    "http://user:pass@127.0.0.1:8080/api/a.png",
    "http://user@127.0.0.1:8080/api/a.png",
  ]) {
    assert.equal(allow(src, origin), undefined, String(src));
  }
  // Without a known page origin an absolute URL is never trusted.
  assert.equal(allow("http://127.0.0.1:8080/api/a.png", undefined), undefined);
});
