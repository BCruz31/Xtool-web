import { test, expect } from "@playwright/test";
import fs from "node:fs";
test.use({
  viewport: { width: 390, height: 844 },
  isMobile: true,
  hasTouch: true,
  ...(process.env.SYSTEM_CHROME
    ? { launchOptions: { executablePath: "/usr/bin/chromium" } }
    : {}),
});
test("owner flow on a phone", async ({ page }) => {
  const origin = "https://xtool-signing.onrender.com";
  let verified = false;
  const calls = [];
  await page.route(origin + "/**", async (route) => {
    const req = route.request(),
      path = new URL(req.url()).pathname;
    if (req.method() === "GET")
      return route.fulfill({
        path: "studio/" + (path === "/" ? "owner.html" : path.slice(1)),
      });
    calls.push(path);
    expect(req.headers()["x-xtool-csrf"]).toBe("1");
    expect(req.headers().authorization).toBeUndefined();
    const data = req.postDataJSON();
    const responses = {
      begin: {
        state: "waiting",
        profile: "/device/fixture/xtool.mobileconfig",
      },
      result: { state: "received", udid: "00008110-123456789ABCDEF0" },
      ready: { storage: "passed", checks: { vault_configuration: "passed" } },
      inventory: data.cursor
        ? { artifacts: [{ key: "fixture", uploaded: new Date(), bytes: 2048 }] }
        : { artifacts: [], cursor: "page2" },
      preview: { name: "LEGACY", version: "1", bundle: "org.app" },
      start: { id: "job" },
      status: verified
        ? { done: true, stage: "complete" }
        : { done: false, stage: "two_factor_required" },
      "2fa": {},
      links: {
        download: "https://example.com/signed",
        manifest: origin + "/manifest/test.plist",
      },
    };
    if (path.endsWith("/2fa")) verified = true;
    return route.fulfill({ json: responses[path.split("/").pop()] });
  });
  await page.goto(origin);
  await expect(page.locator("#appleID")).toBeDisabled();
  await page.getByRole("button", { name: /LEGACY/ }).click();
  await page.fill("#appleID", "test@example.com");
  await page.fill("#password", "fixture");
  await page.getByRole("button", { name: "Detect my UDID" }).click();
  await expect(
    page.getByRole("link", { name: "Download UDID profile" }),
  ).toHaveAttribute("href", "/device/fixture/xtool.mobileconfig");
  await page.getByRole("button", { name: "Check for my UDID" }).click();
  await expect(page.locator("#udid")).toHaveValue("00008110-123456789ABCDEF0");
  expect(calls).not.toContain("/signing/start");
  await page.check("#consent");
  await page.getByText("Authenticate and sign").click();
  await expect(page.locator("#password")).toHaveValue("");
  await page.fill("#code", "123456");
  await page.getByRole("button", { name: "Verify", exact: true }).click();
  await page.locator("#links").click();
  await expect(page.locator("#install")).toHaveAttribute(
    "href",
    /^itms-services:/,
  );
  await expect(page.locator("#download")).toHaveAttribute(
    "href",
    "https://example.com/signed",
  );
  expect(calls.filter((p) => p.endsWith("inventory"))).toHaveLength(2);
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= innerWidth,
    ),
  ).toBeTruthy();
});
test("Pages entry directs sign-in to Render", () => {
  expect(fs.readFileSync("index.html", "utf8")).toContain(
    "https://xtool-signing.onrender.com/auth/github",
  );
});

test("Settings return uses a one-time receipt and clears it from the URL", async ({
  page,
}) => {
  const origin = "https://xtool-signing.onrender.com";
  const receipt = "x".repeat(43);
  await page.route(origin + "/**", (route) => {
    const req = route.request(),
      path = new URL(req.url()).pathname;
    if (req.method() === "GET")
      return route.fulfill({
        path: "studio/" + (path === "/" ? "owner.html" : path.slice(1)),
      });
    if (path === "/device/result") {
      expect(req.postDataJSON()).toEqual({ receipt });
      expect(req.headers()["x-xtool-csrf"]).toBe("1");
      return route.fulfill({
        json: { state: "received", udid: "00008110-123456789ABCDEF0" },
      });
    }
    return route.fulfill({
      json: {
        storage: "passed",
        checks: { vault_configuration: "passed" },
        artifacts: [],
      },
    });
  });
  await page.goto(origin + "/#device-return=" + receipt);
  await expect(page.locator("#udid")).toHaveValue("00008110-123456789ABCDEF0");
  await expect(page).toHaveURL(origin + "/");
});
