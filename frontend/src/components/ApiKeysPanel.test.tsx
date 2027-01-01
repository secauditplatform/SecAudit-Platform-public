import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { I18nProvider } from "../i18n/I18nProvider";
import { ApiKeysPanel } from "./ApiKeysPanel";
import { ConfirmProvider } from "./ui/ConfirmDialog";
import { ToastProvider } from "./ui/Toast";

const apiKeys = vi.fn();

vi.mock("../api/client", async () => {
  const actual = await vi.importActual<typeof import("../api/client")>("../api/client");
  return {
    ...actual,
    api: {
      ...actual.api,
      apiKeys: (...args: unknown[]) => apiKeys(...args),
    },
  };
});

describe("ApiKeysPanel", () => {
  beforeEach(() => {
    apiKeys.mockReset();
    localStorage.setItem("secaudit_locale", "en");
  });

  it("lists a stored service-account key", async () => {
    apiKeys.mockResolvedValue([
      {
        id: 3,
        name: "gitlab-ci",
        key_prefix: "sa_ab",
        scopes: ["jobs:run"],
        created_by: "admin",
        is_active: true,
        expires_at: null,
        revoked_at: null,
        last_used_at: null,
        created_at: "2026-01-01T00:00:00Z",
      },
    ]);
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={client}>
        <I18nProvider>
          <ToastProvider>
            <ConfirmProvider>
              <ApiKeysPanel />
            </ConfirmProvider>
          </ToastProvider>
        </I18nProvider>
      </QueryClientProvider>,
    );
    expect(await screen.findByText("API keys / service accounts")).toBeTruthy();
    expect(await screen.findByText("gitlab-ci")).toBeTruthy();
  });

  it("warns that API keys skip MFA when creating a key", async () => {
    apiKeys.mockResolvedValue([
      {
        id: 3,
        name: "gitlab-ci",
        key_prefix: "sa_ab",
        scopes: ["jobs:run"],
        created_by: "admin",
        is_active: true,
        expires_at: null,
        revoked_at: null,
        last_used_at: null,
        created_at: "2026-01-01T00:00:00Z",
      },
    ]);
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={client}>
        <I18nProvider>
          <ToastProvider>
            <ConfirmProvider>
              <ApiKeysPanel />
            </ConfirmProvider>
          </ToastProvider>
        </I18nProvider>
      </QueryClientProvider>,
    );
    fireEvent.click(await screen.findByRole("button", { name: "Create key" }));
    expect(
      await screen.findByText("API keys skip MFA. Store the secret like a password and rotate it if it leaks."),
    ).toBeTruthy();
  });
});
