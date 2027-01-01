import path from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test } from "./fixtures/authenticated.fixture";
import { E2E_DATA } from "./constants";

const FIXTURE_CFG = path.join(
  path.dirname(fileURLToPath(import.meta.url)),
  "fixtures",
  E2E_DATA.networkConfigFilename
);

test.describe("P1 critical flows", () => {
  test("AuditFlow: import inventory host and save session template", async ({ page }) => {
    const templateName = `${E2E_DATA.auditFlowTemplateName} ${Date.now()}`;

    await page.goto("/audit-flow");
    await expect(page.getByRole("heading", { name: "AuditFlow" })).toBeVisible();

    await page.getByRole("button", { name: "Import from inventory" }).click();
    await expect(page.getByRole("button", { name: "Cancel" })).toBeVisible({ timeout: 10_000 });
    await expect(page.locator("#host-picker-search")).toBeVisible({ timeout: 20_000 });
    await page.locator("#host-picker-search").fill(E2E_DATA.hostName);
    await expect(page.getByText(E2E_DATA.hostName)).toBeVisible({ timeout: 15_000 });

    const hostCard = page.locator(".pf-host-picker__card", { hasText: E2E_DATA.hostName });
    await hostCard.locator('input[type="checkbox"]').check();
    await page.getByRole("button", { name: "Add to targets" }).click();

    await expect(page.locator('input[value="10.0.0.10"]')).toBeVisible({ timeout: 10_000 });

    await page.getByRole("button", { name: "Save as template" }).first().click();
    await page.locator("#af-template-name").fill(templateName);
    await page.getByRole("button", { name: "Save template" }).click();

    await expect(page.getByText("AuditFlow template saved")).toBeVisible({ timeout: 15_000 });
    await expect(page.getByText(templateName)).toBeVisible({ timeout: 15_000 });
  });

  test("Network: upload device configuration for seeded network job", async ({ page }) => {
    await page.goto("/network/jobs");
    await expect(page.getByText("Device configuration")).toBeVisible({ timeout: 15_000 });

    await page.locator("#network-config-job").selectOption({ label: E2E_DATA.networkJobName });
    await page.locator("#network-config-file").setInputFiles(FIXTURE_CFG);
    await page.getByRole("button", { name: "Upload configuration" }).click();

    await expect(page.getByText("Configuration uploaded")).toBeVisible({ timeout: 15_000 });
    await expect(page.getByText(E2E_DATA.networkConfigFilename).first()).toBeVisible({
      timeout: 15_000,
    });
  });

  test("Playbooks: quick-run seeded playbook against inventory host", async ({ page }) => {
    await page.goto("/playbooks");
    await expect(page.getByText(E2E_DATA.playbookName)).toBeVisible({ timeout: 15_000 });

    const playbookRow = page.getByRole("row", { name: new RegExp(E2E_DATA.playbookName) });
    await playbookRow.getByRole("button", { name: "Run" }).click();

    await expect(page.getByText(new RegExp(`Run .*${E2E_DATA.playbookName}`))).toBeVisible({
      timeout: 10_000,
    });

    const hostCard = page.locator(".pf-host-picker__card", { hasText: E2E_DATA.hostName });
    await expect(hostCard).toBeVisible({ timeout: 15_000 });
    await hostCard.locator('input[type="checkbox"]').check();

    await page.getByRole("button", { name: "Start run" }).click();
    await expect(page.getByText("Playbook run started")).toBeVisible({ timeout: 20_000 });
  });

  test("Waivers: request from FAIL check then approve in queue", async ({ page }) => {
    await page.goto("/jobs");

    const complianceRunRow = page
      .getByRole("row")
      .filter({ hasText: E2E_DATA.jobName })
      .filter({ has: page.getByRole("link", { name: /^#\d+$/ }) })
      .first();
    await expect(complianceRunRow).toBeVisible({ timeout: 15_000 });
    await complianceRunRow.getByRole("link", { name: /^#\d+$/ }).click();
    await expect(page).toHaveURL(/\/reports\?run=\d+/);

    await expect(page.getByText(E2E_DATA.failRule).first()).toBeVisible({ timeout: 15_000 });

    const failRow = page
      .getByRole("row")
      .filter({ hasText: E2E_DATA.failRule })
      .filter({ has: page.getByRole("button", { name: "Request waiver" }) })
      .first();
    await expect(failRow).toBeVisible({ timeout: 15_000 });
    await failRow.getByRole("button", { name: "Request waiver" }).click();

    await page.locator("textarea.pf-confirm-prompt").fill(E2E_DATA.waiverReason);
    await page.locator(".pf-confirm-shell").getByRole("button", { name: "Request waiver" }).click();

    await expect(page.getByRole("heading", { name: /Change ticket/i })).toBeVisible({
      timeout: 10_000,
    });
    await page.locator(".pf-confirm-shell").getByRole("button", { name: /^Save$/i }).click();

    await expect(page.getByText("Waiver requested")).toBeVisible({ timeout: 15_000 });

    await page.goto("/waivers");
    const waiverRow = page
      .getByRole("row")
      .filter({ hasText: E2E_DATA.failRule })
      .filter({ has: page.getByRole("button", { name: "Approve" }) })
      .first();
    await expect(waiverRow).toBeVisible({ timeout: 15_000 });
    await waiverRow.getByRole("button", { name: "Approve" }).click();
    await expect(page.getByText("Waiver approved")).toBeVisible({ timeout: 15_000 });
    await expect(
      page.getByRole("row").filter({ hasText: E2E_DATA.failRule }).getByText("Approved").first()
    ).toBeVisible({ timeout: 10_000 });
  });
});
