import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { ProfilesCatalogEntry, ProfilesCatalogSyncStatus } from "../api/client";
import { I18nProvider } from "../i18n/I18nProvider";
import { ToastProvider } from "./ui/Toast";
import { ProfilesCatalogPanel } from "./ProfilesCatalogPanel";

const streamProfilesCatalog = vi.fn();
const profilesCatalogSyncStatus = vi.fn();
const importProfilesBulk = vi.fn();
const previewCatalogRules = vi.fn();

vi.mock("../api/client", async () => {
  const actual = await vi.importActual<typeof import("../api/client")>("../api/client");
  return {
    ...actual,
    api: {
      ...actual.api,
      streamProfilesCatalog: (...args: unknown[]) => streamProfilesCatalog(...args),
      profilesCatalogSyncStatus: (...args: unknown[]) => profilesCatalogSyncStatus(...args),
      importProfilesBulk: (...args: unknown[]) => importProfilesBulk(...args),
      previewCatalogRules: (...args: unknown[]) => previewCatalogRules(...args),
    },
  };
});

function entry(partial: Partial<ProfilesCatalogEntry> & Pick<ProfilesCatalogEntry, "package_path" | "profile_name">): ProfilesCatalogEntry {
  return {
    version: "1.0",
    profile_family: "custom",
    category_slug: "linux",
    platform: "linux",
    imported: false,
    ...partial,
  };
}

const syncStatus: ProfilesCatalogSyncStatus = {
  enabled: false,
  interval_seconds: 3600,
  update_existing: false,
  mount_path: "/profiles",
  mount_available: true,
  pending_imports: 0,
  pending_updates: 0,
  last_run_at: null,
  last_run_skipped: false,
  last_imported_count: 0,
  last_updated_count: 0,
  last_skipped_count: 0,
  last_error_count: 0,
};

function renderPanel() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <I18nProvider>
        <ToastProvider>
          <ProfilesCatalogPanel />
        </ToastProvider>
      </I18nProvider>
    </QueryClientProvider>
  );
}

describe("ProfilesCatalogPanel", () => {
  beforeEach(() => {
    streamProfilesCatalog.mockReset();
    profilesCatalogSyncStatus.mockReset();
    importProfilesBulk.mockReset();
    previewCatalogRules.mockReset();
    profilesCatalogSyncStatus.mockResolvedValue(syncStatus);
    streamProfilesCatalog.mockImplementation(async function* () {
      yield entry({
        package_path: "/catalog/linux-ssh",
        profile_name: "linux-ssh",
        summary: "SSH baseline",
        benchmark_ref: "SSH",
      });
      yield entry({
        package_path: "/catalog/windows-base",
        profile_name: "windows-base",
        summary: "Windows baseline",
        platform: "windows",
        benchmark_ref: "WIN",
      });
      yield { type: "done" };
    });
    importProfilesBulk.mockResolvedValue({ imported: [], skipped: [], errors: [] });
  });

  it("filters the catalog table and imports only the selected package", async () => {
    const user = userEvent.setup();
    renderPanel();

    expect(await screen.findByText("linux-ssh")).toBeTruthy();
    expect(screen.getByText("windows-base")).toBeTruthy();

    await user.type(screen.getByPlaceholderText("Search OS or benchmark…"), "windows");
    expect(screen.queryByText("linux-ssh")).toBeNull();
    expect(screen.getByText("windows-base")).toBeTruthy();

    await user.click(screen.getByRole("checkbox", { name: "Select windows-base" }));
    await user.click(screen.getByRole("button", { name: "Import selected (1)" }));

    expect(importProfilesBulk).toHaveBeenCalledWith(["/catalog/windows-base"], true, true);
  });
});
