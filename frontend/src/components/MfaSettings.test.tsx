import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { I18nProvider } from "../i18n/I18nProvider";
import { MfaSettings } from "./MfaSettings";
import { ToastProvider } from "./ui/Toast";

vi.mock("../auth/AuthProvider", () => ({
  useAuth: () => ({ authMode: "none" }),
}));

describe("MfaSettings", () => {
  beforeEach(() => {
    localStorage.setItem("secaudit_locale", "en");
  });

  it("explains that SSO owns two-factor settings", async () => {
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={client}>
        <I18nProvider>
          <ToastProvider>
            <MfaSettings />
          </ToastProvider>
        </I18nProvider>
      </QueryClientProvider>,
    );
    expect(await screen.findByText("Two-factor authentication")).toBeTruthy();
    expect(screen.getByText("Managed in your identity provider.")).toBeTruthy();
  });
});
