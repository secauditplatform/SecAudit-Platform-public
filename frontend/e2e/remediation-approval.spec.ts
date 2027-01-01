import { expect, test } from "@playwright/test";
import { E2E_ADMIN, E2E_APPROVER, E2E_DATA } from "./constants";
import { loginLocal, logout } from "./helpers/auth";

test.describe("Remediation approval", () => {
  test("admin requests a run from the UI, another admin approves, and the run leaves the gate", async ({
    page,
  }) => {
    await loginLocal(page, E2E_ADMIN);
    await page.goto("/remediation");
    await expect(page.getByRole("heading", { name: "Operations" })).toBeVisible({ timeout: 20_000 });
    await expect(page.getByRole("cell", { name: E2E_DATA.remediationJobName })).toBeVisible({ timeout: 15_000 });

    await page.locator("#remediation-change-ticket").fill(E2E_DATA.remediationTicket);
    await page
      .getByRole("row", { name: new RegExp(E2E_DATA.remediationJobName) })
      .getByRole("button", { name: "Run" })
      .click();
    await page.getByRole("button", { name: "Yes, confirm launch" }).click();

    await expect(page.getByText(/Awaiting approval/i).first()).toBeVisible({ timeout: 20_000 });
    await expect(page.getByText(new RegExp(`Requested by ${E2E_ADMIN.username}`, "i"))).toBeVisible();

    await logout(page);
    await loginLocal(page, E2E_APPROVER);
    await page.goto("/remediation");
    await expect(page.getByRole("cell", { name: E2E_DATA.remediationJobName })).toBeVisible({ timeout: 15_000 });
    await page.getByRole("cell", { name: E2E_DATA.remediationJobName }).click();
    await expect(page.getByText(/Awaiting approval/i).first()).toBeVisible({ timeout: 20_000 });

    await page.getByRole("button", { name: "Approve" }).click();
    await page.getByRole("button", { name: "Approve" }).last().click();

    await expect(page.getByText(new RegExp(`Approved by ${E2E_APPROVER.username}`, "i"))).toBeVisible({
      timeout: 20_000,
    });
    await expect(page.getByText(/Awaiting approval/i)).toHaveCount(0);
  });
});
