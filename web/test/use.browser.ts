/*
 * What a manager sees of a call and what a decision sends, where a secret
 * goes, who gets in, and a walk by the keyboard.
 */
import assert from "node:assert/strict";
import { describe, test } from "node:test";
import type { Page } from "playwright";

import { audit, base, browser, open, uid } from "./console.ts";

const plain = uid(31);
const sneaky = uid(32);
const long = uid(33);

describe("a decision", { concurrency: 3 }, () => {
  test("shows all of the text as it was written, and renders none of it", async () => {
    const { page, close } = await open(`approvals/${plain}`);
    const body = page.getByRole("group", { name: "Text" });
    for (const line of ["## 建议", "2. 给 **过期** 的情况补一条测试", "[复现步骤](https://example.com/steps)", "![截图](https://example.com/shot.png)", "<details><summary>日志</summary>", "    2026-12-23T08:14:02Z total=128.00 coupon=EXPIRED"]) {
      assert.ok((await body.innerText()).includes(line), line);
    }
    assert.equal(await body.locator("a, img, strong, h2, ol, li, details, code, button").count(), 0);
    await close();
  });

  test("names every hidden character in its place and says how many there are", async () => {
    const { page, close } = await open(`approvals/${sneaky}`);
    assert.match(await page.locator("[data-slot=record] [role=alert]").first().innerText(), /11 characters that do not show/);
    const marks = page.getByRole("group", { name: "Text" }).locator("mark");
    assert.deepEqual(await marks.allInnerTexts(), ["U+200B", "U+200B", "U+00A0", "U+E0064", "U+E0065", "U+E0070", "U+E006C", "U+E006F", "U+E0079"]);
    const text = await page.locator("[data-slot=record]").innerText();
    assert.match(text, /Merging can wait\s*U\+00A0\s*until Monday/);
    assert.match(text, /release\s*U\+200B\s*-bot\s*U\+202E\s*gnp\.exe/);
    assert.doesNotMatch(await page.content(), /[\u200b\u202e\u{e0000}-\u{e007f}]/u, "none of them is on the page itself");
    await close();
  });

  test("a pile of accents is named rather than drawn over other text", async () => {
    const { page, close } = await open("credentials");
    await page.route(`**/v1/invocations/${plain}`, async (route) => {
      const json = await (await route.fetch()).json();
      await route.fulfill({ json: { ...json, params: { ...json.params, body: `first line\nx${"\u0335\u20e0\u030a".repeat(20)}y\nlast line` } } });
    });
    await page.goto(`${base}/#/approvals/${plain}`);
    await page.getByText("This call holds 57 characters that do not show").waitFor();
    assert.equal(await page.locator("[data-slot=record] mark[data-hidden]").count(), 57);
    assert.doesNotMatch(await page.getByRole("group", { name: "Text" }).innerText(), /\p{M}{4}/u);
    await close();
  });

  test("text from right to left comes with a warning about its order", async () => {
    const { page, close } = await open(`approvals/${plain}`);
    const warning = page.getByText("The order on the screen may differ from the text");
    assert.equal(await warning.count(), 0);
    await page.route(`**/v1/invocations/${plain}`, async (route) => {
      const json = await (await route.fetch()).json();
      await route.fulfill({ json: { ...json, params: { ...json.params, body: "\u05e9\u05dc\u05dd 100 (50)" } } });
    });
    await page.reload();
    await warning.waitFor();
    await close();
  });

  test("a long text is there from its first line to its last", async () => {
    const { page, close } = await open(`approvals/${long}`, { viewport: { width: 390, height: 844 } });
    const body = page.getByRole("group", { name: "Text" });
    const text = await body.innerText();
    assert.ok(text.includes("第 1 处") && text.includes("第 220 处"));
    const last = body.locator("> div").last();
    await last.scrollIntoViewIfNeeded();
    assert.ok(await last.isVisible());
    // Nothing scrolls or is cut inside the page.
    assert.ok(await body.evaluate((e) => e.scrollHeight <= e.clientHeight + 1 && e.scrollWidth <= e.clientWidth));
    const approve = await page.getByRole("button", { name: "Approve", exact: true }).boundingBox();
    const end = await body.boundingBox();
    assert.ok(approve!.y > end!.y + end!.height, "the decision is under the text");
    await close();
  });

  test("an approval is confirmed, and sends the digest alone", async () => {
    const { page, sent, close } = await open(`approvals/${plain}`);
    await page.getByRole("button", { name: "Approve", exact: true }).click();
    const dialog = page.getByRole("alertdialog");
    await dialog.waitFor();
    assert.equal(sent.length, 0);
    await dialog.getByRole("button", { name: "Cancel" }).click();
    await dialog.waitFor({ state: "hidden" });
    assert.equal(sent.length, 0);
    await page.getByRole("button", { name: "Approve", exact: true }).click();
    await dialog.getByRole("button", { name: "Approve" }).dblclick();
    await dialog.waitFor({ state: "hidden" });
    assert.deepEqual(sent, [{ path: `/v1/approvals/${plain}/approve`, body: { digest: (31).toString(16).padStart(64, "0") } }]);
    await close();
  });

  test("content that changed has to be read again first", async () => {
    const { page, sent, close } = await open(`approvals/${plain}`);
    const approve = page.getByRole("button", { name: "Approve", exact: true });
    await approve.click();
    // The page reads the call again by itself while the question is open.
    await page.route(`**/v1/invocations/${plain}`, async (route) => {
      const res = await route.fetch();
      const v = await res.json();
      v.approval.digest = "f".repeat(64);
      v.params.body = "Something else";
      await route.fulfill({ response: res, json: v });
    });
    await page.getByText("The content has changed", { exact: true }).first().waitFor({ state: "attached", timeout: 25_000 });
    await page.getByRole("alertdialog").getByRole("button", { name: "Approve" }).click();
    await page.getByRole("alertdialog").getByText("The content has changed").waitFor();
    await page.getByRole("alertdialog").getByRole("button", { name: "Cancel" }).click();
    await page.getByRole("alertdialog").waitFor({ state: "hidden" });
    assert.equal(sent.length, 0);
    assert.ok(await approve.isDisabled());
    await page.getByText("Something else").waitFor();
    await page.getByRole("button", { name: "I have read it again" }).click();
    await approve.click();
    await page.getByRole("alertdialog").getByRole("button", { name: "Approve" }).click();
    await page.getByRole("alertdialog").waitFor({ state: "hidden" });
    assert.deepEqual(sent.map((s) => s.body), [{ digest: "f".repeat(64) }]);
    await close();
  });

  test("what cannot be shown cannot be approved", async () => {
    const context = await browser.newContext({ locale: "en-US", reducedMotion: "reduce" });
    const page = await context.newPage();
    await page.route(`**/v1/invocations/${plain}`, async (route) => {
      const res = await route.fetch();
      const v = await res.json();
      delete v.params;
      await route.fulfill({ response: res, json: v });
    });
    await page.goto(`${base}/#/approvals/${plain}`);
    const approve = page.getByRole("button", { name: "Approve", exact: true });
    await approve.waitFor();
    assert.ok(await approve.isDisabled());
    assert.ok(await page.getByRole("button", { name: "Deny", exact: true }).isEnabled());
    await context.close();
  });

  test("a denial is confirmed and sends one line of reason", async () => {
    const { page, sent, close } = await open(`approvals/${plain}`);
    await page.getByRole("button", { name: "Deny", exact: true }).click();
    const dialog = page.getByRole("alertdialog");
    await dialog.getByLabel("Reason, optional").fill("x".repeat(501));
    await dialog.getByRole("button", { name: "Deny" }).click();
    await dialog.getByRole("alert").first().waitFor();
    assert.equal(sent.length, 0);
    await dialog.getByLabel("Reason, optional").fill("Not now.");
    await dialog.getByRole("button", { name: "Deny" }).click();
    await dialog.waitFor({ state: "hidden" });
    assert.deepEqual(sent, [{ path: `/v1/approvals/${plain}/deny`, body: { reason: "Not now." } }]);
    await close();
  });
});

describe("changes that cannot be undone", { concurrency: 3 }, () => {
  for (const [name, address, button, path] of [
    ["disabling", `credentials/${uid(11)}`, "Disable", `/v1/credentials/${uid(11)}/disable`],
    ["destroying", `credentials/${uid(11)}`, "Destroy version 2", `/v1/credentials/${uid(11)}/versions/2/destroy`],
    ["activating", `credentials/${uid(11)}`, "Activate version 4", `/v1/credentials/${uid(11)}/activate`],
    ["revoking", "grants", `Revoke: Comment on an issue, ${uid(1)}`, `/v1/grants/${uid(21)}/revoke`],
  ]) {
    test(`${name} is confirmed first`, async () => {
      const { page, sent, close } = await open(address);
      await page.getByRole("button", { name: button, exact: true }).click();
      const dialog = page.getByRole("alertdialog");
      await dialog.waitFor();
      assert.equal(sent.length, 0);
      await dialog.getByRole("button").last().click();
      await dialog.waitFor({ state: "hidden" });
      assert.deepEqual(sent.map((s) => s.path), [path]);
      await close();
    });
  }

  test("a check of an unknown outcome records what was found", async () => {
    const { page, sent, close } = await open(`invocations/${uid(35)}`);
    await page.getByRole("button", { name: "Record a check", exact: true }).click();
    const dialog = page.locator("[role=dialog][data-nested]");
    await dialog.getByRole("combobox").click();
    await page.getByRole("option").first().click();
    await dialog.getByRole("textbox").fill("comment-42");
    await dialog.locator("button[type=submit]").click();
    await dialog.waitFor({ state: "hidden" });
    assert.deepEqual(sent.map((s) => [s.path, s.body]), [[`/v1/invocations/${uid(35)}/resolve`, { finding: "observed", evidence_ref: "comment-42" }]]);
    await close();
  });

  test("the audit says that the result of a call cut off is unknown, and what is under way is", async () => {
    const { page, close } = await open("audit?outcome=pending");
    const row = (name: string) => page.getByRole("row").filter({ hasText: name });
    await row("Call finished").getByText("Result unknown", { exact: true }).waitFor();
    await row("Approval asked for").getByText("Under way", { exact: true }).waitFor();
    assert.equal(await page.getByText("Under way", { exact: true }).count(), 1);
    await close();
  });

  test("a disabled credential offers nothing but removing its secrets", async () => {
    const { page, close } = await open(`credentials/${uid(15)}`);
    await page.getByRole("button", { name: "Destroy version 1" }).waitFor();
    for (const name of ["Test", "Rotate", "Disable"]) assert.equal(await page.getByRole("button", { name, exact: true }).count(), 0, name);
    await close();
  });

  test("a grant to write without approval says so before it is made", async () => {
    const { page, sent, close } = await open("grants");
    await page.getByRole("button", { name: "New grant" }).click();
    const dialog = page.getByRole("dialog");
    await dialog.getByLabel("Machine", { exact: true }).fill(uid(1));
    await dialog.getByLabel("Credential", { exact: true }).click();
    await page.getByRole("option", { name: /github-bookstore/ }).click();
    await dialog.getByLabel("Action", { exact: true }).click();
    await page.getByRole("option", { name: "Comment on an issue" }).click();
    assert.ok(await dialog.getByRole("switch").isChecked(), "writes are approved unless said otherwise");
    assert.equal(await dialog.getByText("Writes without approval").count(), 0);
    await dialog.getByRole("switch").click();
    await dialog.getByText("Nobody sees what the machine writes").waitFor();
    await dialog.getByLabel("Repository").fill("shanyu/bookstore");
    await dialog.getByRole("button", { name: "Grant without approval" }).click();
    await dialog.waitFor({ state: "hidden" });
    assert.equal(sent.length, 1);
    const { expires_at, ...rest } = sent[0].body;
    assert.deepEqual(rest, { subject: uid(1), credential_id: uid(11), action: "github.issues.comment", constraints: { repository: ["shanyu/bookstore"] }, approval: false });
    assert.ok(Date.parse(String(expires_at)) > Date.now());
    await close();
  });
});

describe("a secret", { concurrency: 3 }, () => {
  const secret = "github_pat_NOT_A_REAL_ONE_0123456789";
  // held looks for the secret wherever the page keeps things.
  const held = (page: Page) =>
    page.evaluate((s) => {
      const values = [...document.querySelectorAll("input, textarea")].some((e) => (e as HTMLInputElement).value.includes(s));
      return [document.documentElement.outerHTML.includes(s) && "markup", values && "fields", JSON.stringify({ ...localStorage }).includes(s) && "localStorage", JSON.stringify({ ...sessionStorage }).includes(s) && "sessionStorage", location.href.includes(s) && "address", document.cookie.includes(s) && "cookies"].filter(Boolean);
    }, secret);

  // remembered counts the texts with the secret that the page's memory holds.
  const remembered = async (page: Page) => {
    const devtools = await page.context().newCDPSession(page);
    const chunks: string[] = [];
    devtools.on("HeapProfiler.addHeapSnapshotChunk", ({ chunk }) => chunks.push(chunk));
    await devtools.send("HeapProfiler.enable");
    await devtools.send("HeapProfiler.collectGarbage");
    await devtools.send("HeapProfiler.takeHeapSnapshot", { reportProgress: false });
    await devtools.detach();
    return chunks.join("").split(secret).length - 1;
  };

  test("is written, sent once and nowhere to be found after", async () => {
    const { page, problems, sent, close } = await open("credentials");
    const said: string[] = [];
    page.on("console", (m) => said.push(m.text()));
    await page.getByRole("button", { name: "Register credential" }).click();
    const dialog = page.getByRole("dialog", { name: "Register credential" });
    const field = dialog.getByLabel("Secret", { exact: true });
    assert.equal(await field.getAttribute("autocomplete"), "off");
    assert.equal(await field.evaluate((e) => getComputedStyle(e).getPropertyValue("-webkit-text-security")), "disc", "it shows dots");
    await dialog.getByLabel("Name").fill("github-new");
    await field.fill(`${secret} with spaces`);
    await dialog.getByRole("button", { name: "Register credential" }).click();
    assert.ok(!(await dialog.innerText()).includes("github_pat"), "what is wrong with it is said without it");
    assert.equal(sent.length, 0);
    await field.fill(secret);
    await dialog.getByRole("button", { name: "Register credential" }).click();
    // The form goes away, and the new credential opens in its place.
    await page.locator("[data-slot=record]").waitFor();
    await page.waitForFunction(() => document.querySelectorAll("[role=dialog]").length === 1);
    assert.deepEqual(sent.map((s) => [s.path, s.body.secret]), [["/v1/credentials", secret]]);
    assert.deepEqual(await held(page), []);
    assert.ok(!said.join("\n").includes(secret));
    assert.deepEqual(problems, []);
    await close();
  });

  test("is gone from a form that was closed, and stays out of an error", async () => {
    const { page, close } = await open(`credentials/${uid(11)}`);
    // A server that repeats what it got is not coffer; the console does not
    // pass it on either.
    await page.route("**/versions", (route) => route.fulfill({ status: 500, contentType: "application/problem+json", body: JSON.stringify({ detail: `bad secret ${secret}` }) }));
    await page.getByRole("button", { name: "Rotate", exact: true }).click();
    const dialog = page.locator("[role=dialog][data-nested]");
    await dialog.getByLabel("Secret", { exact: true }).fill(secret);
    await dialog.getByRole("button", { name: "Store" }).click();
    await dialog.getByText("coffer failed").waitFor();
    assert.deepEqual(await held(page), ["fields"], "to try again");
    await dialog.getByRole("button", { name: "Cancel" }).click();
    await dialog.waitFor({ state: "hidden" });
    assert.deepEqual(await held(page), []);
    assert.equal(await remembered(page), 0, "nor in memory");
    await page.getByRole("button", { name: "Rotate", exact: true }).click();
    assert.equal(await dialog.getByLabel("Secret", { exact: true }).inputValue(), "");
    await close();
  });
});

describe("who is signed in", { concurrency: 3 }, () => {
  test("someone who manages nothing sees no page and nothing to press but the ways out", async () => {
    const { page, close } = await open(`approvals/${plain}`, {}, "denied");
    await page.getByRole("heading", { name: "No access here" }).waitFor();
    await page.getByRole("button", { name: "Go to Harbor Logistics Partner Portal" }).waitFor();
    const buttons = await page.getByRole("button").allInnerTexts();
    assert.ok(!buttons.some((b) => /approve|deny|credential|grant/i.test(b)), buttons.join());
    assert.equal(await page.getByRole("navigation").count(), 0);
    await close();
  });

  test("someone without access here goes on to where they have it", async () => {
    const context = await browser.newContext({ locale: "en-US", reducedMotion: "reduce" });
    const page = await context.newPage();
    let manager = false;
    await page.route("**/v1/me", (route) => route.fulfill({ json: { id: uid(99), organization_id: "01a2a202-0000-7000-8000-000000000001", manager } }));
    await page.goto(`${base}/#/grants`);
    const go = page.getByRole("button", { name: "Go to Harbor Logistics Partner Portal" });
    await go.waitFor();
    manager = true;
    await go.click();
    await page.getByRole("heading", { name: "Approvals" }).waitFor();
    await context.close();
  });

  test("a manager who stops being one loses the console with the next refusal", async () => {
    const { page, close } = await open("credentials");
    await page.route("**/v1/grants*", (route) => route.fulfill({ status: 403, contentType: "application/problem+json", body: "{}" }));
    await page.route("**/v1/me", (route) => route.fulfill({ json: { id: uid(99), manager: false } }));
    await page.getByRole("link", { name: "Grants" }).click();
    await page.getByRole("heading", { name: "No access here" }).waitFor();
    await close();
  });

  test("the organization is picked in the sidebar and kept for the next tab", async () => {
    const { page, close } = await open("credentials");
    const asked: (string | null)[] = [];
    page.context().on("request", (r) => r.url().endsWith("/oauth2/token") && asked.push(new URLSearchParams(r.postData() ?? "").get("organization")));
    await page.getByRole("button", { name: /Credentials of/ }).click();
    assert.deepEqual(await audit(page), []);
    await page.getByRole("menuitem", { name: "Harbor Logistics" }).click();
    await page.getByRole("heading", { name: "Approvals" }).waitFor();
    assert.deepEqual(asked, ["01a2a202-0000-7000-8000-000000000002"]);
    const next = await page.context().newPage();
    await next.goto(`${base}/#/approvals/${plain}`);
    await next.getByRole("button", { name: "Approve", exact: true }).waitFor();
    assert.deepEqual(asked.slice(1), [null, "01a2a202-0000-7000-8000-000000000002"], "after the sign-in, the same organization");
    await close();
  });

  test("a session that ward ends leads to the sign-in page, with its language and scheme", async () => {
    const context = await browser.newContext({ locale: "en-US", reducedMotion: "reduce" });
    await context.addCookies([{ name: "look", value: "refused", url: base }]);
    const page = await context.newPage();
    await page.goto(`${base}/#/grants`);
    await page.getByRole("button", { name: "Go to the login page" }).waitFor();
    await page.getByText("ward no longer accepts this session").waitFor();
    assert.deepEqual(await audit(page), []);
    assert.ok((await page.getByRole("button").count()) >= 3, "the page has the menus for the language and the scheme");
    await context.close();
  });
});

describe("by the keyboard", { concurrency: 3 }, () => {
  test("every control of a decision is reached in turn, and shows that it has the focus", async () => {
    const { page, close } = await open(`approvals/${plain}`);
    await page.getByRole("button", { name: "Approve", exact: true }).waitFor();
    const reached: string[] = [];
    for (let i = 0; i < 40; i++) {
      await page.keyboard.press("Tab");
      const at = await page.evaluate(() => {
        const e = document.activeElement as HTMLElement;
        if (!e || e === document.body) return null;
        const s = getComputedStyle(e);
        const seen = (s.outlineStyle !== "none" && s.outlineWidth !== "0px") || s.boxShadow.replace(/rgba\(0, 0, 0, 0\)[^,]*,?/g, "").trim() !== "";
        return { name: (e.getAttribute("aria-label") ?? e.textContent ?? "").trim() || e.tagName, seen };
      });
      if (!at) break;
      assert.ok(at.seen, `${at.name} shows the focus`);
      reached.push(at.name);
    }
    for (const name of ["Approve", "Deny", "Close"]) assert.ok(reached.some((r) => r.includes(name)), `${name} is reached, of ${reached}`);
    await close();
  });

  test("an approval is given by keys alone, and Escape leaves it", async () => {
    const { page, sent, close } = await open(`approvals/${plain}`);
    const approve = page.getByRole("button", { name: "Approve", exact: true });
    await approve.focus();
    await page.keyboard.press("Enter");
    const dialog = page.getByRole("alertdialog");
    await dialog.waitFor();
    await page.keyboard.press("Escape");
    await dialog.waitFor({ state: "hidden" });
    assert.equal(sent.length, 0);
    assert.ok(await approve.evaluate((e) => e === document.activeElement), "the focus is back");
    await page.keyboard.press("Enter");
    await dialog.waitFor();
    for (let i = 0; i < 6 && !(await dialog.getByRole("button", { name: "Approve" }).evaluate((e) => e === document.activeElement)); i++) await page.keyboard.press("Tab");
    await page.keyboard.press("Enter");
    await dialog.waitFor({ state: "hidden" });
    assert.equal(sent.length, 1);
    await close();
  });

  test("the search finds a credential and opens a call by its ID", async () => {
    const { page, close } = await open("");
    await page.keyboard.press("ControlOrMeta+k");
    await page.locator("[role=combobox]:focus").waitFor();
    await page.keyboard.type("mirror");
    await page.getByRole("option", { name: /github-mirror/ }).waitFor();
    await page.keyboard.press("Enter");
    await page.getByRole("heading", { name: "github-mirror" }).waitFor();
    await page.getByRole("combobox").waitFor({ state: "hidden" });
    await page.keyboard.press("ControlOrMeta+k");
    await page.locator("[role=combobox]:focus").waitFor();
    await page.keyboard.type(plain);
    await page.getByRole("option", { name: /Open the invocation/ }).waitFor();
    await page.keyboard.press("Enter");
    await page.getByRole("heading", { name: "Comment on an issue" }).waitFor();
    await close();
  });
});
