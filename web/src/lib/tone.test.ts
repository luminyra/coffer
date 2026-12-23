import assert from "node:assert/strict";
import { test } from "node:test";

import { toneOf } from "./tone.ts";

test("a word has a tone, and an unknown one is quiet", () => {
  assert.equal(toneOf("success"), "ok");
  assert.equal(toneOf("waiting"), "warn");
  assert.equal(toneOf("unknown"), "bad");
  assert.equal(toneOf("constructor"), "off");
  assert.equal(toneOf(undefined), "off");
});
