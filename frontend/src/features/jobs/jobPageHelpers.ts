import type { DynamicHostFilter, Job, ProfileApplicabilityHost } from "../../api/client";
import { EMPTY_DYNAMIC_FILTER, type TargetMode } from "../../components/DynamicHostFilterFields";
import { parseCronExpression, type ScheduleConfig } from "../../utils/jobSchedule";

export function canViewRunReport(status: string): boolean {
  return status !== "pending" && status !== "running";
}

export function parseJobEditId(value: string | null): number | null {
  if (!value) return null;
  const id = Number(value);
  return Number.isInteger(id) && id > 0 ? id : null;
}

export function populateFormFromJob(
  job: Job,
  setters: {
    setEditingId: (id: number) => void;
    setSelectedJobId: (id: number) => void;
    setName: (name: string) => void;
    setJobType: (type: "ssh" | "winrm" | "python" | "playbook" | "ansible") => void;
    setProfileId: (id: number | "") => void;
    setProfileIds: (ids: number[]) => void;
    setProfileVersionId: (id: number | "") => void;
    setPlaybookId: (id: number | "") => void;
    setHostIds: (ids: number[]) => void;
    setTargetMode: (mode: TargetMode) => void;
    setDynamicFilter: (filter: DynamicHostFilter) => void;
    setIsScheduled: (scheduled: boolean) => void;
    setScheduleConfig: (config: ScheduleConfig) => void;
    setAutoEnforceEnabled: (enabled: boolean) => void;
    setAutoEnforceRules: (rules: string[]) => void;
    setNetworkCheckMode?: (mode: "remote" | "config_upload" | "both") => void;
  },
) {
  setters.setEditingId(job.id);
  setters.setSelectedJobId(job.id);
  setters.setName(job.name);
  if (job.playbook_id) {
    setters.setJobType("playbook");
    setters.setPlaybookId(job.playbook_id);
    setters.setProfileId("");
    setters.setProfileIds([]);
  } else {
    const exec = job.execution_type;
    setters.setJobType(
      exec === "ansible" ? "ansible" : exec === "winrm" ? "winrm" : exec === "python" ? "python" : "ssh",
    );
    const ids = job.profile_ids?.length ? job.profile_ids : job.profile_id ? [job.profile_id] : [];
    setters.setProfileIds(ids);
    setters.setProfileId(ids[0] ?? "");
    setters.setProfileVersionId(job.profile_version_id ?? "");
    setters.setPlaybookId("");
  }
  setters.setHostIds(job.host_ids);
  setters.setTargetMode(job.dynamic_filter ? "dynamic" : "hosts");
  setters.setDynamicFilter(job.dynamic_filter ?? EMPTY_DYNAMIC_FILTER);
  setters.setIsScheduled(job.is_scheduled);
  setters.setScheduleConfig(parseCronExpression(job.cron_expression));
  setters.setAutoEnforceEnabled(job.auto_enforce_enabled ?? false);
  setters.setAutoEnforceRules(job.auto_enforce_rules ?? []);
  if (setters.setNetworkCheckMode && job.network_check_mode) {
    setters.setNetworkCheckMode(job.network_check_mode);
  }
}

export function applicabilityVerdictText(
  hosts: ProfileApplicabilityHost[] | undefined,
  t: (key: string, values?: Record<string, string | number>) => string,
): string | null {
  if (!hosts?.length) return null;
  const counts = { match: 0, version_mismatch: 0, distro_mismatch: 0, unknown_os: 0 };
  for (const host of hosts) {
    const reason = host.reason;
    if (
      reason === "match" ||
      reason === "version_mismatch" ||
      reason === "distro_mismatch" ||
      reason === "unknown_os"
    ) {
      counts[reason] += 1;
    } else if (host.applicable) {
      counts.match += 1;
    } else {
      counts.distro_mismatch += 1;
    }
  }
  if (counts.version_mismatch + counts.distro_mismatch + counts.unknown_os === 0) return null;
  return t("preflight.applicabilityVerdicts", {
    match: counts.match,
    version: counts.version_mismatch,
    distro: counts.distro_mismatch,
    unknown: counts.unknown_os,
  });
}
