import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { I18nProvider } from "../i18n/I18nProvider";
import { HostHistoryPanel } from "./HostHistoryPanel";

const hostHistory = vi.fn();

vi.mock("../api/client", async () => {
  const actual = await vi.importActual<typeof import("../api/client")>("../api/client");
  return {
    ...actual,
    api: {
      ...actual.api,
      hostHistory: (...args: unknown[]) => hostHistory(...args),
    },
  };
});

describe("HostHistoryPanel", () => {
  beforeEach(() => {
    hostHistory.mockReset();
    localStorage.setItem("secaudit_locale", "en");
  });

  it("renders a finished run from host history", async () => {
    hostHistory.mockResolvedValue({
      profiles: [{ id: 1, name: "Linux" }],
      rules: ["R1"],
      runs: [
        {
          id: 9,
          job_id: 3,
          job_name: "weekly",
          job_scope: "standard",
          job_platform: "linux",
          profile_id: 1,
          profile_name: "Linux",
          status: "completed",
          at: "2026-12-25T00:00:00Z",
          pass_count: 4,
          fail_count: 1,
        },
      ],
      timeline: [],
    });
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <MemoryRouter>
        <QueryClientProvider client={client}>
          <I18nProvider>
            <HostHistoryPanel hostId={7} hostName="edge-a" onClose={() => undefined} />
          </I18nProvider>
        </QueryClientProvider>
      </MemoryRouter>,
    );
    expect(await screen.findByText("weekly")).toBeTruthy();
  });
});
