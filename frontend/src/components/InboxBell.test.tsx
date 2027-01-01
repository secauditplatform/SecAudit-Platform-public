import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { I18nProvider } from "../i18n/I18nProvider";
import { InboxBell } from "./InboxBell";

const inbox = vi.fn();
const clearInbox = vi.fn();

vi.mock("../api/client", async () => {
  const actual = await vi.importActual<typeof import("../api/client")>("../api/client");
  return {
    ...actual,
    api: {
      ...actual.api,
      inbox: (...args: unknown[]) => inbox(...args),
      clearInbox: (...args: unknown[]) => clearInbox(...args),
      markInboxRead: vi.fn(),
      markInboxReadAll: vi.fn(),
    },
  };
});

function renderBell() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <MemoryRouter>
      <QueryClientProvider client={client}>
        <I18nProvider>
          <InboxBell />
        </I18nProvider>
      </QueryClientProvider>
    </MemoryRouter>,
  );
}

describe("InboxBell", () => {
  beforeEach(() => {
    inbox.mockReset();
    clearInbox.mockReset();
    localStorage.setItem("secaudit_locale", "en");
  });

  it("shows unread count and the seeded notice", async () => {
    inbox.mockResolvedValue({
      unread: 1,
      items: [
        {
          id: 4,
          event_type: "run_completed",
          job_name: "weekly",
          run_id: 9,
          href: "/jobs",
          created_at: "2026-12-25T00:00:00Z",
          read: false,
        },
      ],
    });
    renderBell();
    expect(await screen.findByText("1")).toBeTruthy();
    await userEvent.click(screen.getByRole("button", { name: "Notifications" }));
    expect(await screen.findByText(/weekly/)).toBeTruthy();
  });
});
