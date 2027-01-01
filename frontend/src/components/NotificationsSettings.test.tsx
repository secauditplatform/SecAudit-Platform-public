import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { I18nProvider } from "../i18n/I18nProvider";
import { NotificationsSettings } from "./NotificationsSettings";
import { ToastProvider } from "./ui/Toast";

const notificationChannels = vi.fn();
const createNotificationChannel = vi.fn();

vi.mock("../api/client", async () => {
  const actual = await vi.importActual<typeof import("../api/client")>("../api/client");
  return {
    ...actual,
    api: {
      ...actual.api,
      notificationChannels: (...args: unknown[]) => notificationChannels(...args),
      createNotificationChannel: (...args: unknown[]) => createNotificationChannel(...args),
      updateNotificationChannel: vi.fn(),
      deleteNotificationChannel: vi.fn(),
      testNotificationChannel: vi.fn(),
    },
  };
});

vi.mock("../auth/AuthProvider", () => ({
  useAuth: () => ({ canSeeObjectOwners: false }),
}));

function renderSettings() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <I18nProvider>
        <ToastProvider>
          <NotificationsSettings />
        </ToastProvider>
      </I18nProvider>
    </QueryClientProvider>
  );
}

describe("NotificationsSettings", () => {
  beforeEach(() => {
    notificationChannels.mockReset();
    createNotificationChannel.mockReset();
    notificationChannels.mockResolvedValue([]);
    createNotificationChannel.mockResolvedValue({ id: 1 });
  });

  it("keeps an invalid Telegram channel off the API and submits a valid one", async () => {
    const user = userEvent.setup();
    renderSettings();

    const addButtons = await screen.findAllByRole("button", { name: "Add notification channel" });
    await user.click(addButtons[0]);
    await user.click(screen.getByRole("button", { name: "Telegram" }));
    await user.type(screen.getByLabelText("Name"), "ops-telegram");
    await user.type(screen.getByLabelText("Chat ID"), "not-a-chat");
    await user.type(screen.getByLabelText("Bot token"), "123456:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    await user.click(screen.getByRole("button", { name: "Create" }));

    expect(await screen.findByText("Chat ID must be a number or an @channel name")).toBeTruthy();
    expect(createNotificationChannel).not.toHaveBeenCalled();

    await user.clear(screen.getByLabelText("Chat ID"));
    await user.type(screen.getByLabelText("Chat ID"), "-1001234567890");
    await user.click(screen.getByRole("button", { name: "Create" }));

    expect(createNotificationChannel.mock.calls[0][0]).toEqual(
      expect.objectContaining({
        name: "ops-telegram",
        channel_type: "telegram",
        config_json: { chat_id: "-1001234567890" },
        secret: "123456:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      })
    );
  });
});
