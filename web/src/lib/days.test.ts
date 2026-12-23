import assert from "node:assert/strict";
import { test } from "node:test";

import { ahead, endOf, soon, span } from "./days.ts";

test("span covers both days whole, in the browser's time zone", () => {
  assert.deepEqual(span("2026-03-01", "2026-03-01"), { since: new Date(2026, 2, 1).toISOString(), until: new Date(2026, 2, 2).toISOString() });
  assert.deepEqual(span(undefined, "nonsense"), { since: undefined, until: undefined });
});

test("ahead counts days over the end of a month", () => {
  assert.equal(ahead(3, new Date(2026, 11, 30, 23)), "2027-01-02");
});

test("endOf is the end of the day, but never past the limit", () => {
  const now = new Date(2026, 0, 1, 12).getTime();
  assert.equal(endOf("2026-01-02", 90, now), new Date(2026, 0, 3).toISOString());
  assert.equal(endOf("2027-01-01", 90, now), new Date(now + 90 * 86_400_000 - 60_000).toISOString());
  assert.equal(endOf("2026-01-02"), new Date(2026, 0, 3).toISOString());
  assert.equal(endOf(""), undefined);
});

test("soon", () => {
  const now = Date.parse("2026-01-01T00:00:00Z");
  assert.equal(soon("2026-01-10T00:00:00Z", 14, now), true);
  assert.equal(soon("2025-01-10T00:00:00Z", 14, now), true);
  assert.equal(soon("2026-03-10T00:00:00Z", 14, now), false);
  assert.equal(soon(undefined, 14, now), false);
});
