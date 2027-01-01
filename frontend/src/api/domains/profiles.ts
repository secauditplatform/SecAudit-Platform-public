import { API_BASE, ApiError, authToken, buildQuery, request } from "../http";
import type { Profile, ProfileApplicability, ProfileDependencies, ProfileDeleteOptions, ProfilesBulkActionResult, ProfileSyncResult, ProfilesCatalogEntry, ProfilesCatalogSyncStatus, ScapProfilePreview, ProfilesBulkImportResult, CheckScript, ProfileDetail, ProfileRule, ProfileRuleUpdate, ProfileRuleChangelogEntry, ProfileRuleUpdateResult, ProfileVersion, ProfileVersionDetail, ProfileVersionDependencies, CheckScriptContent, CheckScriptVersionList, CheckScriptVersionContent, AuditFlowRun, ProfileCompliancePoint } from "../types";
export const profilesApi = {
  profiles: (params?: {
    categoryId?: number;
    osName?: string;
    osVersion?: string;
    os?: string;
  }) =>
    request<Profile[]>(
      `/profiles${buildQuery({
        category_id: params?.categoryId,
        os_name: params?.osName,
        os_version: params?.osVersion,
        os: params?.os,
      })}`
    ),
  discoverProfiles: () => request<string[]>("/profiles/discover"),
  profilesCatalog: (family?: string, platform?: string) =>
    request<ProfilesCatalogEntry[]>(
      `/profiles/catalog${buildQuery({
        family: family || undefined,
        platform: platform || undefined,
      })}`
    ),
  streamProfilesCatalog: async function* (
    family?: string,
    platform?: string,
    signal?: AbortSignal
  ): AsyncGenerator<ProfilesCatalogEntry | { type: "done" }, void, unknown> {
    const response = await fetch(
      `${API_BASE}/profiles/catalog/stream${buildQuery({
        family: family || undefined,
        platform: platform || undefined,
      })}`,
      {
        headers: {
          ...(authToken ? { Authorization: `Bearer ${authToken}` } : {}),
        },
        signal,
      }
    );
    if (!response.ok) {
      const detail = await response.text();
      throw new ApiError(response.status, detail || `HTTP ${response.status}`);
    }
    if (!response.body) {
      throw new Error("Streaming response body is empty");
    }

    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";

    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const lines = buffer.split("\n");
      buffer = lines.pop() ?? "";
      for (const line of lines) {
        const trimmed = line.trim();
        if (!trimmed) continue;
        const parsed = JSON.parse(trimmed) as ProfilesCatalogEntry | { type: "done" };
        yield parsed;
      }
    }

    const trailing = buffer.trim();
    if (trailing) {
      yield JSON.parse(trailing) as ProfilesCatalogEntry | { type: "done" };
    }
  },
  profilesCatalogSyncStatus: () =>
    request<ProfilesCatalogSyncStatus>("/profiles/catalog/sync-status"),
  previewCatalogRules: (packagePath: string, limit = 200) =>
    request<ProfileRule[]>(
      `/profiles/catalog/preview-rules${buildQuery({
        package_path: packagePath,
        limit,
      })}`
    ),
  importProfilesBulk: (packagePaths: string[], skipExisting = true, updateExisting = false) =>
    request<ProfilesBulkImportResult>("/profiles/import/bulk", {
      method: "POST",
      body: JSON.stringify({
        package_paths: packagePaths,
        skip_existing: skipExisting,
        update_existing: updateExisting,
      }),
    }),
  previewScapProfiles: (files: File[]) => {
    const formData = new FormData();
    for (const file of files) {
      const path = (file as File & { webkitRelativePath?: string }).webkitRelativePath;
      formData.append("files", file, path || file.name);
    }
    return request<ScapProfilePreview[]>("/profiles/import/preview-profiles", {
      method: "POST",
      body: formData,
    });
  },
  importProfile: (packagePath: string, categoryId?: number) => {
    const params = new URLSearchParams({ package_path: packagePath });
    if (categoryId != null) params.set("category_id", String(categoryId));
    return request<Profile>(`/profiles/import?${params.toString()}`, { method: "POST" });
  },
  importProfilePackage: (
    files: File[],
    categoryId?: number,
    scapProfileId?: string,
    compliancePlaybook?: File | null
  ) => {
    const formData = new FormData();
    for (const file of files) {
      const path = (file as File & { webkitRelativePath?: string }).webkitRelativePath;
      formData.append("files", file, path || file.name);
    }
    if (compliancePlaybook) {
      formData.append("compliance_playbook", compliancePlaybook, compliancePlaybook.name);
    }
    const params = new URLSearchParams();
    if (categoryId != null) params.set("category_id", String(categoryId));
    if (scapProfileId) params.set("scap_profile_id", scapProfileId);
    const query = params.toString() ? `?${params.toString()}` : "";
    return request<Profile>(`/profiles/import/upload${query}`, {
      method: "POST",
      body: formData,
    });
  },
  getProfile: (id: number) => request<ProfileDetail>(`/profiles/${id}`),
  getProfileRules: (id: number) => request<ProfileRule[]>(`/profiles/${id}/rules`),
  getProfileVersions: (id: number) => request<ProfileVersion[]>(`/profiles/${id}/versions`),
  getProfileVersion: (id: number, versionId: number) =>
    request<ProfileVersionDetail>(`/profiles/${id}/versions/${versionId}`),
  createProfileVersion: (
    id: number,
    data: {
      label?: string | null;
      requirement_ids: string[];
      activate?: boolean;
      variable_values?: Record<string, string | number | boolean> | null;
    }
  ) =>
    request<ProfileVersionDetail>(`/profiles/${id}/versions`, {
      method: "POST",
      body: JSON.stringify(data),
    }),
  activateProfileVersion: (id: number, versionId: number) =>
    request<ProfileVersion>(`/profiles/${id}/versions/${versionId}/activate`, {
      method: "POST",
    }),
  deleteProfileVersion: (id: number, versionId: number, cascade = false) =>
    request<void>(
      `/profiles/${id}/versions/${versionId}${cascade ? "?cascade=true" : ""}`,
      { method: "DELETE" }
    ),
  getProfileVersionDependencies: (id: number, versionId: number) =>
    request<ProfileVersionDependencies>(`/profiles/${id}/versions/${versionId}/dependencies`),
  getProfileRuleChangelog: (id: number, limit = 100) =>
    request<ProfileRuleChangelogEntry[]>(`/profiles/${id}/rules/changelog${buildQuery({ limit })}`),
  updateProfileRule: (id: number, requirementId: string, data: ProfileRuleUpdate) =>
    request<ProfileRuleUpdateResult>(
      `/profiles/${id}/rules/${encodeURIComponent(requirementId)}`,
      {
        method: "PATCH",
        body: JSON.stringify(data),
      }
    ),
  getCheckScriptContent: (profileId: number, scriptId: number) =>
    request<CheckScriptContent>(`/profiles/${profileId}/scripts/${scriptId}/content`),
  updateCheckScriptContent: (profileId: number, scriptId: number, content: string) =>
    request<CheckScriptContent>(`/profiles/${profileId}/scripts/${scriptId}/content`, {
      method: "PUT",
      body: JSON.stringify({ content }),
    }),
  getCheckScriptVersions: (profileId: number, scriptId: number) =>
    request<CheckScriptVersionList>(`/profiles/${profileId}/scripts/${scriptId}/versions`),
  getScriptHashes: (profileId: number) =>
    request<{ hashes: Record<string, string> }>(`/profiles/${profileId}/script-hashes`),
  getCheckScriptVersionContent: (profileId: number, scriptId: number, versionId: number) =>
    request<CheckScriptVersionContent>(
      `/profiles/${profileId}/scripts/${scriptId}/versions/${versionId}/content`
    ),
  uploadCheckScripts: (
    profileId: number,
    kind: "audit" | "remediation" | "remediation_restore",
    files: File[],
    rulesFrom?: string
  ) => {
    const formData = new FormData();
    formData.append("script_kind", kind);
    if (rulesFrom) formData.append("rules_from", rulesFrom);
    for (const file of files) formData.append("files", file, file.name);
    return request<CheckScript[]>(`/profiles/${profileId}/scripts`, {
      method: "POST",
      body: formData,
    });
  },
  deleteCheckScript: (profileId: number, scriptId: number) =>
    request<void>(`/profiles/${profileId}/scripts/${scriptId}`, { method: "DELETE" }),
  setCheckScriptPrimary: (profileId: number, scriptId: number) =>
    request<CheckScript>(`/profiles/${profileId}/scripts/${scriptId}/primary`, {
      method: "POST",
    }),
  deleteProfile: (id: number, options?: ProfileDeleteOptions) => {
    const params = new URLSearchParams();
    if (options?.cascade) params.set("cascade", "true");
    if (options?.delete_playbooks != null) {
      params.set("delete_playbooks", String(Boolean(options.delete_playbooks)));
    }
    if (options?.delete_jobs != null) {
      params.set("delete_jobs", String(Boolean(options.delete_jobs)));
    }
    if (options?.delete_reports != null) {
      params.set("delete_reports", String(Boolean(options.delete_reports)));
    }
    const query = params.toString() ? `?${params}` : "";
    return request<void>(`/profiles/${id}${query}`, { method: "DELETE" });
  },
  getProfileDependencies: (id: number) =>
    request<ProfileDependencies>(`/profiles/${id}/dependencies`),
  syncProfile: (id: number) =>
    request<ProfileSyncResult>(`/profiles/${id}/sync`, { method: "POST" }),
  bulkEnableProfiles: (profileIds: number[]) =>
    request<ProfilesBulkActionResult>("/profiles/bulk/enable", {
      method: "POST",
      body: JSON.stringify({ profile_ids: profileIds }),
    }),
  bulkDisableProfiles: (profileIds: number[]) =>
    request<ProfilesBulkActionResult>("/profiles/bulk/disable", {
      method: "POST",
      body: JSON.stringify({ profile_ids: profileIds }),
    }),
  bulkDeleteProfiles: (profileIds: number[], options?: ProfileDeleteOptions) =>
    request<ProfilesBulkActionResult>("/profiles/bulk/delete", {
      method: "POST",
      body: JSON.stringify({
        profile_ids: profileIds,
        cascade: Boolean(options?.cascade),
        delete_playbooks: options?.delete_playbooks,
        delete_jobs: options?.delete_jobs,
        delete_reports: options?.delete_reports,
      }),
    }),
  bulkSyncProfiles: (profileIds: number[]) =>
    request<ProfilesBulkActionResult>("/profiles/bulk/sync", {
      method: "POST",
      body: JSON.stringify({ profile_ids: profileIds }),
    }),
  profileApplicability: (
    profileId: number,
    data: { host_ids: number[]; profile_version_id?: number | null }
  ) =>
    request<ProfileApplicability>(`/profiles/${profileId}/applicability`, {
      method: "POST",
      body: JSON.stringify(data),
    }),
  complianceByProfile: (params: { days?: number; date_from?: string; date_to?: string } = {}) => {
    const query = new URLSearchParams();
    if (params.days != null) query.set("days", String(params.days));
    if (params.date_from) query.set("date_from", params.date_from);
    if (params.date_to) query.set("date_to", params.date_to);
    const qs = query.toString();
    return request<ProfileCompliancePoint[]>(`/reports/trends/by-profile${qs ? `?${qs}` : ""}`);
  },
  addAuditFlowCatalogCredential: (id: number, data: { credential_id: number; host_id?: number }) =>
    request<AuditFlowRun>(`/audit-flow/runs/${id}/credentials/from-catalog`, {
      method: "POST",
      body: JSON.stringify(data),
    }),
};
