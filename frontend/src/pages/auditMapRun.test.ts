import { describe, expect, it } from "vitest";
import type { Job, JobTemplate } from "../api/client";
import { existingAuditJob, readyAuditJob, readyAuditTemplate, reusableAuditJob } from "./auditMapRun";

function template(overrides: Partial<JobTemplate> & Pick<JobTemplate, "id" | "name">): JobTemplate {
  return {
    description: null,
    profile_id: 7,
    playbook_id: null,
    execution_type: "ssh",
    host_ids: [4],
    dynamic_filter: null,
    is_scheduled: false,
    is_active: true,
    cron_expression: null,
    profile_name: "Linux",
    playbook_name: null,
    created_at: "2026-01-01T00:00:00Z",
    updated_at: "2026-01-01T00:00:00Z",
    owner_sub: null,
    ...overrides,
  };
}

function job(overrides: Partial<Job> & Pick<Job, "id" | "name">): Job {
  return {
    profile_id: 7,
    playbook_id: null,
    execution_type: "ssh",
    host_ids: [4],
    is_scheduled: false,
    is_active: true,
    ...overrides,
  };
}

const host = { credential_id: 3, credential_ids: [3] };
const node = { host_id: 4, os_type: "linux" };

describe("readyAuditJob", () => {
  it("starts the newest job that already has a profile, executor, and this host", () => {
    const older = job({ id: 4, name: "older" });
    const newer = job({ id: 9, name: "newer" });
    expect(readyAuditJob([older, newer], node, "", host)?.id).toBe(9);
  });

  it("does not start a job that cannot run this host", () => {
    expect(readyAuditJob([job({ id: 1, name: "win", execution_type: "winrm" })], node, "", host)).toBeNull();
    expect(readyAuditJob([job({ id: 2, name: "ready" })], node, "", { credential_id: null })).toBeNull();
    expect(readyAuditJob([job({ id: 3, name: "other", profile_id: 8 })], node, "7", host)).toBeNull();
  });
});

describe("readyAuditTemplate", () => {
  it("uses the newest active template that already includes the host", () => {
    const older = template({ id: 1, name: "old", updated_at: "2026-01-01T00:00:00Z" });
    const newer = template({ id: 2, name: "new", updated_at: "2026-06-01T00:00:00Z" });
    expect(readyAuditTemplate([older, newer], node, "", host)?.id).toBe(2);
  });

  it("keeps the profile selected on the map", () => {
    const other = template({ id: 1, name: "other", profile_id: 8 });
    const current = template({ id: 2, name: "current", profile_id: 7 });
    expect(readyAuditTemplate([other, current], node, "7", host)?.id).toBe(2);
    expect(readyAuditTemplate([other], node, "7", host)).toBeNull();
  });

  it("does not start when the host has no credential or the template cannot run", () => {
    const ready = template({ id: 1, name: "ready" });
    expect(readyAuditTemplate([ready], node, "", { credential_id: null, credential_ids: [] })).toBeNull();
    expect(readyAuditTemplate([template({ id: 2, name: "bare", profile_id: null, execution_type: null })], node, "", host)).toBeNull();
    expect(readyAuditTemplate([template({ id: 3, name: "win", execution_type: "winrm" })], node, "", host)).toBeNull();
  });
});

describe("reusableAuditJob", () => {
  it("reuses only the unscheduled job that targets this host alone", () => {
    const current = template({ id: 1, name: "weekly" });
    const single = job({ id: 10, name: "weekly" });
    const fleet = job({ id: 11, name: "fleet", host_ids: [4, 5] });
    expect(reusableAuditJob([fleet, single], current, 4)?.id).toBe(10);
    expect(reusableAuditJob([job({ id: 12, name: "scheduled", is_scheduled: true })], current, 4)).toBeNull();
  });
});

describe("existingAuditJob", () => {
  it("opens the newest active task that includes the host", () => {
    const older = job({ id: 2, name: "older" });
    const newer = job({ id: 9, name: "newer" });
    expect(existingAuditJob([older, newer], 4, "")?.id).toBe(9);
    expect(existingAuditJob([job({ id: 3, name: "other", profile_id: 8 })], 4, "7")?.id).toBe(3);
  });
});
