import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { I18nProvider } from "../i18n/I18nProvider";
import { FindingCampaignsPanel } from "./FindingCampaignsPanel";
import { ConfirmProvider } from "./ui/ConfirmDialog";
import { ToastProvider } from "./ui/Toast";

const findingCampaigns = vi.fn();
const findingCampaignsPage = vi.fn();
const profiles = vi.fn();

vi.mock("../api/client", async () => {
  const actual = await vi.importActual<typeof import("../api/client")>("../api/client");
  return {
    ...actual,
    api: {
      ...actual.api,
      findingCampaigns: (...args: unknown[]) => findingCampaigns(...args),
      findingCampaignsPage: (...args: unknown[]) => findingCampaignsPage(...args),
      profiles: (...args: unknown[]) => profiles(...args),
    },
  };
});

vi.mock("../auth/AuthProvider", () => ({
  useAuth: () => ({ isAdmin: true }),
}));

describe("FindingCampaignsPanel", () => {
  beforeEach(() => {
    findingCampaigns.mockReset();
    findingCampaignsPage.mockReset();
    profiles.mockReset();
    findingCampaigns.mockResolvedValue([]);
    findingCampaignsPage.mockResolvedValue({ items: [], total: 0, offset: 0, limit: 50 });
    profiles.mockResolvedValue([]);
    localStorage.setItem("secaudit_locale", "en");
  });

  it("shows the empty campaign state", async () => {
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={client}>
        <I18nProvider>
          <ToastProvider>
            <ConfirmProvider>
              <FindingCampaignsPanel canOperate />
            </ConfirmProvider>
          </ToastProvider>
        </I18nProvider>
      </QueryClientProvider>,
    );
    expect(await screen.findByText("No campaigns yet")).toBeTruthy();
  });
});
