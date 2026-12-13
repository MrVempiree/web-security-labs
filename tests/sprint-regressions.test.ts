import { test } from "node:test";
import assert from "node:assert/strict";
import { evaluateBind } from "../src/config.ts";
import { escapeJsString } from "../src/security.ts";

test("PORT with trailing junk is rejected, not truncated", () => {
  assert.throws(() => evaluateBind({ PORT: "8080abc" }), /PORT must be/);
});
test("PORT with decimal point is rejected", () => {
  assert.throws(() => evaluateBind({ PORT: "8080.9" }), /PORT must be/);
});
test("127.0.0.0/8 loopback range is allowed", () => {
  assert.equal(evaluateBind({ HOST: "127.0.0.2" }).allowed, true);
});
test("HOST is case-insensitive and brackets are stripped", () => {
  assert.equal(evaluateBind({ HOST: "LOCALHOST" }).allowed, true);
  assert.equal(evaluateBind({ HOST: "[::1]" }).allowed, true);
});
test("escapeJsString escapes newlines and single quotes", () => {
  assert.equal(escapeJsString("a\nb"), "a\\nb");
  assert.equal(escapeJsString("a'b"), "a\\'b");
  assert.ok(!escapeJsString("x\r\ny").includes("\n"));
});
