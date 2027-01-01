import { describe, expect, it, vi } from "vitest";
import { remediationImpactModel } from "./remediationImpact";

const t = vi.fn((key: string) => key);

const impact = { hosts: 42, safe: 100, service_restart: 12, reboot_required: 0, unknown: 0 };

describe("remediationImpactModel", () => {
  it("names the hosts, service restarts and reboots before the launch", () => {
    expect(remediationImpactModel(t, { hosts: impact.hosts }, impact)).toEqual({
      stats: [{ label: "remediation.impactHosts", value: 42, variant: "info" }],
      effects: [{ label: "remediation.impactRestart", value: 12, tone: "warning" }],
      // A zero is said plainly instead of being listed as a count.
      calm: ["remediation.impactNoReboots"],
    });
  });

  it("counts rules without an assessed risk apart instead of calling them safe", () => {
    const model = remediationImpactModel(t, { hosts: impact.hosts }, { ...impact, unknown: 7 });

    expect(model.effects).toEqual([
      {
        label: "remediation.impactUnknown",
        value: 7,
        hint: "remediation.impactUnknownHint",
        tone: "warning",
      },
      { label: "remediation.impactRestart", value: 12, tone: "warning" },
    ]);
    // An unassessed rule may restart something, so nothing is promised to be calm.
    expect(model.calm).toEqual([]);
  });
});
