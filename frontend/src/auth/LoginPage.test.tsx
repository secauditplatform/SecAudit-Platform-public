import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useEffect } from "react";
import { describe, expect, it, vi } from "vitest";
import { I18nProvider, useTranslation } from "../i18n/I18nProvider";
import { LoginPage } from "./LoginPage";

function ArabicProbe() {
  const { setLocale } = useTranslation();
  useEffect(() => {
    setLocale("ar");
  }, [setLocale]);
  return <p>arabic</p>;
}

describe("LoginPage", () => {
  it("exposes named controls and submits the local form", async () => {
    const user = userEvent.setup();
    const onLocalLogin = vi.fn(async () => undefined);
    render(
      <I18nProvider>
        <LoginPage
          showKeycloak
          showLocal
          onKeycloakLogin={() => undefined}
          onLocalLogin={onLocalLogin}
          onMfaVerify={async () => undefined}
        />
      </I18nProvider>,
    );

    expect(await screen.findByRole("heading", { name: "SecAudit" })).toBeTruthy();
    await user.click(await screen.findByRole("button", { name: /local sign-in/i }));
    const username = screen.getByRole("textbox", { name: "Username" });
    expect(username.getAttribute("aria-label") ?? username.id).toBeTruthy();
    await user.type(username, "dev");
    await user.type(screen.getByPlaceholderText("Enter your password"), "secret");
    await user.click(screen.getByRole("button", { name: "Sign in" }));
    expect(onLocalLogin).toHaveBeenCalledWith("dev", "secret");
  });

  it("sets the document to RTL for Arabic", async () => {
    render(
      <I18nProvider>
        <ArabicProbe />
      </I18nProvider>,
    );
    expect(await screen.findByText("arabic")).toBeTruthy();
    expect(document.documentElement.dir).toBe("rtl");
    expect(document.documentElement.lang).toBe("ar-SA");
  });
});
