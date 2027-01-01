import { expect, test } from "./fixtures/authenticated.fixture";

const PAGES: Array<{ path: string; heading: string }> = [
  { path: "/overview", heading: "Platform data" },
  { path: "/audit-map", heading: "Audit Map" },
  { path: "/console", heading: "Console" },
  { path: "/credentials", heading: "Credentials" },
  { path: "/users", heading: "Users" },
  { path: "/remediation", heading: "Operations" },
  { path: "/trends", heading: "Operations data" },
  { path: "/audit-logs", heading: "Audit log" },
  { path: "/aag/generate", heading: "Generate" },
  { path: "/aag/remediation", heading: "Fixes" },
  { path: "/network/remediation", heading: "Operations" },
  { path: "/audit-map/designs", heading: "Audit Map: three design options" },
];

test.describe("Previously unvisited screens", () => {
  for (const pageCase of PAGES) {
    test(`opens ${pageCase.path}`, async ({ page }) => {
      await page.goto(pageCase.path);
      await expect(page.getByRole("heading", { name: pageCase.heading }).first()).toBeVisible({
        timeout: 15_000,
      });
    });
  }
});
