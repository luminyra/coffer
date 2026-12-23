import assert from "node:assert/strict";
import { test } from "node:test";

import { hiddenIn, length, lines, pieces } from "./marks.ts";

test("marks stand where coffer counts them, after characters of two units", () => {
  assert.deepEqual(pieces("😀a\u200bb", { count: 1, marks: [{ at: 2, code: "U+200B" }] }), [{ text: "😀a" }, { text: "\u200b", code: "U+200B" }, { text: "b" }]);
});

test("what coffer did not name is found all the same", () => {
  const text = "x\u200b".repeat(150);
  const marks = Array.from({ length: 100 }, (_, i) => ({ at: 2 * i + 1, code: "U+200B" }));
  assert.equal(pieces(text, { count: 150, marks }).filter((p) => p.code).length, 150);
  assert.equal(hiddenIn(text), 150);
  assert.equal(hiddenIn("plain", { count: 3, marks: [] }), 3);
});

test("a mark of coffer's counts even where the console sees nothing odd", () => {
  assert.deepEqual(pieces("abc", { count: 1, marks: [{ at: 1, code: "U+0062" }] }), [{ text: "a" }, { text: "b", code: "U+0062" }, { text: "c" }]);
});

test("every kind that may not show is marked, and usual text is not", () => {
  for (const c of [0x00, 0x1b, 0x7f, 0xa0, 0xad, 0x034f, 0x115f, 0x17b4, 0x180e, 0x2003, 0x200b, 0x200d, 0x200e, 0x2028, 0x202e, 0x2066, 0x2800, 0x2d7f, 0x3000, 0x3164, 0xe000, 0xfe0f, 0xfeff, 0xffa0, 0xfffc, 0xfffd, 0x16fe4, 0x1d159, 0xe0041, 0xe0100, 0x0378]) {
    assert.equal(hiddenIn(`a${String.fromCodePoint(c)}b`), 1, c.toString(16));
  }
  for (const text of ["Fixed in #8.\n\tSee `x`.", "中文，标点。", "é 한국어 العربية 😀", "a\r\nb"]) assert.equal(hiddenIn(text), 0, text);
  assert.equal(hiddenIn("a\rb"), 1);
});

test("lines keep empty ones, and marks in their place", () => {
  assert.deepEqual(lines("a\r\n\nb\u200bc"), [[{ text: "a" }], [], [{ text: "b" }, { text: "\u200b", code: "U+200B" }, { text: "c" }]]);
  assert.deepEqual(lines(""), [[]]);
});

test("length counts characters, not units", () => {
  assert.equal(length("😀a"), 2);
});
