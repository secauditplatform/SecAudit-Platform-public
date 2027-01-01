import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { SystemHealth } from "../api/client";
import { I18nProvider } from "../i18n/I18nProvider";
import { SystemHealthSettings } from "./SystemHealthSettings";
import { ToastProvider } from "./ui/Toast";

const systemHealth = vi.fn();
const updateSystemHealthSettings = vi.fn();

vi.mock("../api/client", async () => {
  const actual = await vi.importActual<typeof import("../api/client")>("../api/client");
  return {
    ...actual,
    api: {
      ...actual.api,
      systemHealth: (...args: unknown[]) => systemHealth(...args),
      updateSystemHealthSettings: (...args: unknown[]) => updateSystemHealthSettings(...args),
      exportAuditLogs: vi.fn(),
    },
  };
});

function health(remediation_approval_required: boolean): SystemHealth {
  const up = { status: "ok", detail: "up" } as const;
  return {
    status: "ok",
    components: { postgres: up, redis: up, worker: up, beat: up },
    queues: {},
    retention_days: 30,
    remediation_approval_required,
  };
}

function renderSettings() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <I18nProvider>
        <ToastProvider>
          <SystemHealthSettings />
        </ToastProvider>
      </I18nProvider>
    </QueryClientProvider>
  );
}

describe("SystemHealthSettings remediation approval", () => {
  beforeEach(() => {
    systemHealth.mockReset();
    updateSystemHealthSettings.mockReset();
    systemHealth.mockResolvedValue(health(true));
  });

  it("switches from a second administrator to one and saves it", async () => {
    const user = userEvent.setup();
    updateSystemHealthSettings.mockResolvedValue(health(false));
    renderSettings();

    const twoAdmins = await screen.findByRole("radio", { name: /Second administrator/ });
    const oneAdmin = screen.getByRole("radio", { name: /One administrator/ });
    expect(twoAdmins.getAttribute("aria-checked")).toBe("true");
    expect(oneAdmin.getAttribute("aria-checked")).toBe("false");

    await user.click(oneAdmin);

    expect(updateSystemHealthSettings).toHaveBeenCalledWith({ remediation_approval_required: false });
    expect(await screen.findByText("Remediation approval setting updated")).toBeTruthy();
    expect(oneAdmin.getAttribute("aria-checked")).toBe("true");
    expect(twoAdmins.getAttribute("aria-checked")).toBe("false");
  });

  it("sends nothing when the active option is clicked", async () => {
    const user = userEvent.setup();
    renderSettings();

    await user.click(await screen.findByRole("radio", { name: /Second administrator/ }));

    expect(updateSystemHealthSettings).not.toHaveBeenCalled();
  });
});
