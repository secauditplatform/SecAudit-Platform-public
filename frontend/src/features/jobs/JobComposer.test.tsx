import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { I18nProvider } from "../../i18n/I18nProvider";
import { JobComposer, type JobComposerProps } from "./JobComposer";
import { DEFAULT_SCHEDULE } from "../../utils/jobSchedule";

function renderComposer(overrides: Partial<JobComposerProps> = {}) {
  const props: JobComposerProps = {
    panelRef: { current: null },
    t: (key) => key,
    isEditing: false,
    name: "",
    setName: vi.fn(),
    isNetwork: false,
    jobType: "ssh",
    setJobType: vi.fn(),
    operationsPlatform: "linux",
    networkCheckMode: "both",
    setNetworkCheckMode: vi.fn(),
    availableProfiles: [],
    profileIds: [],
    setProfileIds: vi.fn(),
    setProfileId: vi.fn(),
    profileVersionId: "",
    setProfileVersionId: vi.fn(),
    setAutoEnforceRules: vi.fn(),
    profileMenuOpen: false,
    setProfileMenuOpen: vi.fn(),
    profileVersions: [],
    driftedScripts: [],
    playbookId: "",
    setPlaybookId: vi.fn(),
    playbooks: [],
    hostPickerTotal: 0,
    hostIds: [],
    targetMode: "hosts",
    setTargetMode: vi.fn(),
    dynamicFilter: { tags: [], active_only: true },
    setDynamicFilter: vi.fn(),
    toggleHost: vi.fn(),
    selectAllHosts: vi.fn(),
    clearHosts: vi.fn(),
    setHostPickerTotal: vi.fn(),
    profileId: "",
    isScheduled: false,
    setIsScheduled: vi.fn(),
    scheduleConfig: DEFAULT_SCHEDULE,
    setScheduleConfig: vi.fn(),
    autoEnforceEnabled: false,
    setAutoEnforceEnabled: vi.fn(),
    safeEnforceRules: [],
    autoEnforceRules: [],
    preflightPending: false,
    onPreflight: vi.fn(),
    isFormValid: false,
    updatePending: false,
    createPending: false,
    saveTemplatePending: false,
    onUpdate: vi.fn(),
    onCancelEdit: vi.fn(),
    onCreate: vi.fn(),
    onSaveTemplate: vi.fn(),
    ...overrides,
  };
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <I18nProvider>
        <JobComposer {...props} />
      </I18nProvider>
    </QueryClientProvider>,
  );
}

describe("JobComposer", () => {
  it("creates a job from the composer actions", async () => {
    const user = userEvent.setup();
    const onCreate = vi.fn();
    renderComposer({ name: "weekly", isFormValid: true, onCreate });
    expect(await screen.findByLabelText(/Name|jobs.jobName/)).toBeTruthy();
    await user.click(screen.getByRole("button", { name: /Create job|jobs.createButton/ }));
    expect(onCreate).toHaveBeenCalledTimes(1);
  });
});
