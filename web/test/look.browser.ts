/*
 * Every page in both languages and schemes, at three widths, through axe,
 * and with an API that fails, is slow or has nothing.
 *
 *   pnpm exec playwright install chromium && pnpm test:browser
 */
import assert from "node:assert/strict";
import { describe, test } from "node:test";
import type { BrowserContextOptions } from "playwright";

import { audit, open, sound, uid } from "./console.ts";

const plain = uid(31);
const sneaky = uid(32);
const long = uid(33);
const pages = ["", `approvals/${plain}`, `approvals/${sneaky}`, `approvals/${long}`, "credentials", `credentials/${uid(11)}`, `credentials/${uid(15)}`, "grants", "invocations", `invocations/${uid(34)}`, `invocations/${uid(35)}`, `invocations/${uid(40)}`, "audit", "nowhere"];
const looks = [
  { locale: "en-US", colorScheme: "light", viewport: { width: 1440, height: 900 } },
  { locale: "zh-CN", colorScheme: "light", viewport: { width: 1024, height: 768 } },
  { locale: "zh-CN", colorScheme: "dark", viewport: { width: 390, height: 844 } },
  { locale: "en-US", colorScheme: "dark", viewport: { width: 1440, height: 900 } },
] satisfies BrowserContextOptions[];

for (const look of looks) {
  describe(`${look.locale} ${look.colorScheme} ${look.viewport.width}`, { concurrency: 4 }, () => {
    for (const address of pages) {
      test(`/${address}`, async () => {
        const opened = await open(address, look);
        if (/^\w+\/./.test(address)) await opened.page.locator("[data-slot=record] section").first().waitFor();
        await sound(opened);
        await opened.close();
      });
    }
    for (const state of ["empty", "error", "slow", "denied"]) {
      test(`when the API is ${state}`, async () => {
        for (const address of state === "denied" ? [""] : ["", "grants", `approvals/${plain}`]) {
          const opened = await open(address, look, state);
          await opened.page.waitForTimeout(state === "error" ? 1500 : 200);
          if (state !== "slow") await sound(opened);
          await opened.close();
        }
      });
    }
    test("the dialogs", async () => {
      const zh = look.locale === "zh-CN";
      for (const [address, name] of [
        [`approvals/${plain}`, zh ? "批准" : "Approve"],
        [`approvals/${plain}`, zh ? "拒绝" : "Deny"],
        ["credentials", zh ? "登记凭据" : "Register credential"],
        [`credentials/${uid(11)}`, zh ? "轮换" : "Rotate"],
        [`credentials/${uid(11)}`, zh ? "停用" : "Disable"],
        ["grants", zh ? "新建授权" : "New grant"],
        [`invocations/${uid(35)}`, zh ? "记录核对结果" : "Record a check"],
      ]) {
        const opened = await open(address, look);
        await opened.page.getByRole("button", { name, exact: true }).click();
        await opened.page.locator(/\//.test(address) ? "[data-nested]:is([role=dialog],[role=alertdialog])" : "[role=dialog],[role=alertdialog]").waitFor();
        assert.deepEqual(await audit(opened.page), [], `${address} ${name}`);
        assert.deepEqual(opened.problems, []);
        await opened.close();
      }
    });
  });
}

describe("beside the sidebar at 1024", { concurrency: 4 }, () => {
  for (const locale of ["en-US", "zh-CN"]) {
    for (const [address, sought] of [["", "a[role=button], td:last-child a"], ["credentials", ".pill"], [`credentials/${uid(11)}`, ".pill, button"], ["grants", ".pill, button"], ["invocations", ".pill"]]) {
      test(`${locale} /${address} shows every state and action without scrolling`, async () => {
        const { page, close } = await open(address, { locale, viewport: { width: 1024, height: 768 } });
        const part = address.includes("/") ? "[data-slot=record] " : "";
        await page.locator(`${part}tbody tr`).first().waitFor();
        await page.waitForLoadState("networkidle");
        const [count, unseen] = await page.evaluate(([sought, part]) => {
          const found = [...document.querySelectorAll<HTMLElement>(`${part}tbody td`)].flatMap((td) => [...td.querySelectorAll<HTMLElement>(sought)]).filter((e) => e.getClientRects().length > 0);
          const seen = (e: HTMLElement) => {
            e.scrollIntoView({ block: "center", inline: "nearest" });
            document.querySelector(`${part}[data-slot=table-container]`)!.scrollLeft = 0;
            const { left, right, top, bottom } = e.getBoundingClientRect();
            return [left + 1, right - 1].every((x) => e.contains(document.elementFromPoint(x, (top + bottom) / 2)));
          };
          return [found.length, found.filter((e) => !seen(e)).map((e) => e.outerHTML.slice(0, 200))];
        }, [sought, part] as const);
        assert.ok(count > 0);
        assert.deepEqual(unseen, []);
        await close();
      });
    }
  }
});
