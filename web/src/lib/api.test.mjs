// The API client must keep two fetch options no caller can widen, and every path
// that ends a session must leave no route-guard cookie behind.
import assert from "node:assert/strict";
import test from "node:test";

const { safeFetchInit } = await import("./utils.ts");
const { tokenClearCookie } = await import("./auth.ts");

test("safeFetchInit pins same-origin credentials and refuses redirects", () => {
  const init = safeFetchInit({ method: "POST", credentials: "include", redirect: "follow" });
  assert.equal(init.credentials, "same-origin");
  assert.equal(init.redirect, "error");
  assert.equal(init.method, "POST");

  const bare = safeFetchInit();
  assert.equal(bare.credentials, "same-origin");
  assert.equal(bare.redirect, "error");
});

test("clearing the auth cookie keeps the attributes setToken used", () => {
  assert.equal(tokenClearCookie(false), "artex_token=; path=/; max-age=0; SameSite=Lax");
  assert.equal(tokenClearCookie(true), "artex_token=; path=/; max-age=0; SameSite=Lax; Secure");
});
