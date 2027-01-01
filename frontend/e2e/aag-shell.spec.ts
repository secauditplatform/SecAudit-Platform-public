import { expect, test } from "./fixtures/authenticated.fixture";

test("AAG group is visible while the AI contour is off", async ({ page }) => {
  await expect(page.locator(".pf-sidebar")).toBeVisible();
  await expect(page.getByRole("link", { name: "Explain" })).toBeVisible();
  await expect(page.getByRole("link", { name: "Search" })).toHaveCount(0);
  await expect(page.getByRole("link", { name: "Brief" })).toHaveCount(0);
  await expect(page.getByRole("link", { name: "Drafts" })).toHaveCount(0);
});

test("AAG explain screen stays closed without touching check results", async ({ page }) => {
  await page.goto("/aag/explain?runId=1");
  await expect(page.getByText("AI contour is off")).toBeVisible();
  await expect(page.getByText("Opened from a report")).toBeVisible();
});

test("AAG connection screen opens for admins", async ({ page }) => {
  await page.goto("/aag/connection");
  await expect(page.getByRole("heading", { name: "Connection" })).toBeVisible();
});
