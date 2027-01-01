import { describe, expect, it } from "vitest";
import { mergeInventoryHostsIntoTargets } from "./auditFlowInventoryImport";

describe("mergeInventoryHostsIntoTargets", () => {
  it("adds hostnames and skips address duplicates", () => {
    const result = mergeInventoryHostsIntoTargets(["10.0.0.1"], [
      { hostname: "10.0.0.1", name: "gw" },
      { hostname: "10.0.0.2", name: "app" },
    ]);
    expect(result.targets).toEqual(["10.0.0.1", "10.0.0.2"]);
    expect(result.added).toBe(1);
    expect(result.skippedDuplicate).toBe(1);
  });

  it("dedups by ssh fingerprint across aliases", () => {
    const fp = "SHA256:abcdef";
    const result = mergeInventoryHostsIntoTargets([], [
      { hostname: "10.0.0.5", ssh_host_key_fingerprint: fp },
      { hostname: "host.lab.local", ssh_host_key_fingerprint: "SHA256:abcdef=" },
    ]);
    expect(result.targets).toEqual(["10.0.0.5"]);
    expect(result.added).toBe(1);
    expect(result.skippedFingerprint).toBe(1);
  });

  it("respects max target limit", () => {
    const hosts = Array.from({ length: 5 }, (_, i) => ({ hostname: `10.0.0.${i + 1}` }));
    const result = mergeInventoryHostsIntoTargets(["192.168.1.0/24"], hosts, 3);
    expect(result.targets).toHaveLength(3);
    expect(result.truncated).toBe(true);
    expect(result.added).toBe(2);
  });
});
