import { expect, type Page } from "@playwright/test";
import { E2E_ADMIN, LOCALE_STORAGE_KEY } from "../constants";

type LocalUser = { username: string; password: string };

export async function forceEnglishLocale(page: Page) {
  await page.addInitScript((key) => {
    localStorage.setItem(key, "en");
  }, LOCALE_STORAGE_KEY);
}

export async function loginLocal(page: Page, user: LocalUser = E2E_ADMIN) {
  await forceEnglishLocale(page);
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "SecAudit" })).toBeVisible();

  await page.getByRole("button", { name: /local sign-in|локальный вход/i }).click();
  await page.locator("#local-username").fill(user.username);
  await page.locator("#local-password").fill(user.password);
  await page.locator(".pf-login-local__submit").click();

  await expect(page.locator("#app-sidebar")).toBeVisible({ timeout: 15_000 });
}

export async function logout(page: Page) {
  const logoutButton = page.getByRole("button", { name: /log out|выйти/i });
  if (await logoutButton.isVisible()) {
    await logoutButton.click();
    await expect(page.getByRole("heading", { name: "SecAudit" })).toBeVisible();
  }
}
