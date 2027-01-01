/** Shared React Query keys. Call sites use these helpers instead of raw arrays. */
export const qk = {
  jobs: (scope?: unknown, limit?: unknown) =>
    scope === undefined && limit === undefined ? (["jobs"] as const) : (["jobs", scope, limit] as const),
  jobRuns: (...parts: unknown[]) => ["job-runs", ...parts] as const,
  jobRunDetail: (id: unknown) => ["run-detail", id] as const,
  jobRunResults: (...parts: unknown[]) => ["run-results", ...parts] as const,
  jobRunHosts: (id: unknown) => ["run-hosts", id] as const,
  jobRunRerunTargets: (id: unknown) => ["job-run-rerun-targets", id] as const,
  jobTemplates: () => ["job-templates"] as const,
  profiles: (...parts: unknown[]) => (parts.length ? (["profiles", ...parts] as const) : (["profiles"] as const)),
  profileDetail: (id: unknown) => ["profile-detail", id] as const,
  profileRules: (id: unknown) => ["profile-rules", id] as const,
  profileVersions: (id: unknown) => ["profile-versions", id] as const,
  profileCatalog: () => ["profiles-catalog"] as const,
  playbooks: (...parts: unknown[]) => ["playbooks", ...parts] as const,
  remediations: (...parts: unknown[]) => ["remediations", ...parts] as const,
  remediationRuns: (...parts: unknown[]) => ["remediation-runs", ...parts] as const,
  remediationRun: (id?: unknown) => (id === undefined ? (["remediation-run"] as const) : (["remediation-run", id] as const)),
  hosts: (...parts: unknown[]) => (parts.length ? (["hosts", ...parts] as const) : (["hosts"] as const)),
  credentials: () => ["credentials"] as const,
  waivers: (...parts: unknown[]) => (parts.length ? (["waivers", ...parts] as const) : (["waivers"] as const)),
  summary: (id: unknown) => ["summary", id] as const,
  scheduledReports: (...parts: unknown[]) =>
    parts.length ? (["scheduled-reports", ...parts] as const) : (["scheduled-reports"] as const),
  findingCampaigns: (...parts: unknown[]) =>
    parts.length ? (["finding-campaigns", ...parts] as const) : (["finding-campaigns"] as const),
  categories: () => ["categories"] as const,
  users: () => ["users"] as const,
  inbox: () => ["inbox"] as const,
  systemHealth: () => ["system-health"] as const,
  auditLogs: (...parts: unknown[]) => ["audit-logs", ...parts] as const,
  of: (...parts: unknown[]) => parts,
};
