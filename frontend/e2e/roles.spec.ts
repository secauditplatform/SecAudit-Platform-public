import { expect, test } from "@playwright/test";
import { E2E_AUDITOR, E2E_OPERATOR } from "./constants";
import { loginLocal } from "./helpers/auth";

test.describe("Operator and auditor", () => {
  test("operator opens jobs and is turned away from user admin", async ({ page }) => {
    await loginLocal(page, E2E_OPERATOR);
    await page.goto("/jobs");
    await expect(page).toHaveURL(/\/jobs/);
    await expect(page.getByRole("heading", { name: "Operations" })).toBeVisible();

    await page.goto("/users");
    await expect(page).toHaveURL(/\/$/);
  });

  test("auditor opens reports and is turned away from jobs", async ({ page }) => {
    await loginLocal(page, E2E_AUDITOR);
    await page.goto("/reports");
    await expect(page).toHaveURL(/\/reports/);

    await page.goto("/jobs");
    await expect(page).toHaveURL(/\/$/);
    await expect(page.getByRole("link", { name: "Operations" })).toHaveCount(0);
  });
});
