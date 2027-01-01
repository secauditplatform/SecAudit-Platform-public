import { API_BASE, ApiError, authToken, buildQuery, downloadFile, request } from "../http";
import type { Category, UserRole, PlatformUser, ApiKeyScope, ApiKey, ApiKeyCreated, NotificationChannelType, NotificationEventType, NotificationChannel, NotificationTestResponse, NetworkVendor, DriftReport, DiffReport, MultiRunCompareReport, RemediationRun, CollectorImportResult, SystemHealth, AuditOverview, SearchResponse } from "../types";
export const systemApi = {
  health: (signal?: AbortSignal) => request<{ status: string; app_name: string }>("/health", signal ? { signal } : undefined),
  systemHealth: (signal?: AbortSignal) => request<SystemHealth>("/health/system", signal ? { signal } : undefined),
  updateSystemHealthSettings: (payload: {
    retention_days?: number;
    remediation_approval_required?: boolean;
  }) =>
    request<{ retention_days: number; remediation_approval_required: boolean }>(
      "/health/system/settings",
      {
        method: "PATCH",
        body: JSON.stringify(payload),
      },
    ),
  categories: () => request<Category[]>("/categories"),
  search: (params: { q: string; limit?: number; per_type?: number }) =>
    request<SearchResponse>(`/search${buildQuery(params)}`),
  users: () => request<PlatformUser[]>("/users"),
  createUser: (data: {
    username: string;
    email: string;
    full_name?: string;
    role: UserRole;
    password: string;
    access_sites?: string[];
    access_environments?: string[];
    access_tags?: string[];
  }) => request<PlatformUser>("/users", { method: "POST", body: JSON.stringify(data) }),
  updateUser: (
    id: number,
    data: {
      username?: string;
      email?: string;
      full_name?: string | null;
      role?: UserRole;
      is_active?: boolean;
      password?: string;
      access_sites?: string[];
      access_environments?: string[];
      access_tags?: string[];
    }
  ) => request<PlatformUser>(`/users/${id}`, { method: "PATCH", body: JSON.stringify(data) }),
  deleteUser: (id: number) => request<void>(`/users/${id}`, { method: "DELETE" }),
  apiKeys: () => request<ApiKey[]>("/api-keys"),
  createApiKey: (data: {
    name: string;
    scopes: ApiKeyScope[];
    expires_at?: string | null;
  }) => request<ApiKeyCreated>("/api-keys", { method: "POST", body: JSON.stringify(data) }),
  updateApiKey: (
    id: number,
    data: {
      name?: string;
      scopes?: ApiKeyScope[];
      expires_at?: string | null;
      is_active?: boolean;
    }
  ) => request<ApiKey>(`/api-keys/${id}`, { method: "PATCH", body: JSON.stringify(data) }),
  rotateApiKey: (id: number) =>
    request<ApiKeyCreated>(`/api-keys/${id}/rotate`, { method: "POST" }),
  revokeApiKey: (id: number) =>
    request<ApiKey>(`/api-keys/${id}/revoke`, { method: "POST" }),
  deleteApiKey: (id: number) => request<void>(`/api-keys/${id}`, { method: "DELETE" }),
  notificationChannels: () => request<NotificationChannel[]>("/notifications"),
  createNotificationChannel: (data: {
    name: string;
    channel_type: NotificationChannelType;
    is_active?: boolean;
    events: NotificationEventType[];
    config_json?: Record<string, unknown> | null;
    secret?: string;
  }) => request<NotificationChannel>("/notifications", { method: "POST", body: JSON.stringify(data) }),
  updateNotificationChannel: (
    id: number,
    data: {
      name?: string;
      channel_type?: NotificationChannelType;
      is_active?: boolean;
      events?: NotificationEventType[];
      config_json?: Record<string, unknown> | null;
      secret?: string;
    }
  ) => request<NotificationChannel>(`/notifications/${id}`, { method: "PATCH", body: JSON.stringify(data) }),
  deleteNotificationChannel: (id: number) => request<void>(`/notifications/${id}`, { method: "DELETE" }),
  testNotificationChannel: (id: number) =>
    request<NotificationTestResponse>(`/notifications/${id}/test`, { method: "POST" }),
  logout: () => request<void>("/auth/logout", { method: "POST" }),
  refreshLocalToken: (refresh_token: string) =>
    request<{
      access_token: string;
      refresh_token: string;
      token_type: string;
      expires_in: number;
    }>("/auth/refresh", {
      method: "POST",
      body: JSON.stringify({ refresh_token }),
    }),
  getRunDrift: (runId: number, baselineRunId: number) =>
    request<DriftReport>(`/reports/runs/${runId}/drift?baseline_run_id=${baselineRunId}`),
  getRunsDiff: (leftRunId: number, rightRunId: number) =>
    request<DiffReport>(`/reports/diff?left_run_id=${leftRunId}&right_run_id=${rightRunId}`),
  getRunsCompare: (runIds: number[]) =>
    request<MultiRunCompareReport>(
      `/reports/compare${buildQuery({ run_ids: runIds.join(",") })}`
    ),
  downloadRunsCompareCsv: (runIds: number[]) =>
    downloadFile(
      `/reports/compare.csv${buildQuery({ run_ids: runIds.join(",") })}`,
      `compare-${runIds.join("-")}.csv`
    ),
  continueCanary: (runId: number) =>
    request<RemediationRun>(`/remediations/runs/${runId}/canary-continue`, { method: "POST" }),
  downloadCollector: (profileId: number, os: "linux" | "windows") =>
    downloadFile(
      `/profiles/${profileId}/collector/download?os=${os}`,
      `secaudit-collector-${profileId}-${os}.${os === "windows" ? "zip" : "tar.gz"}`,
    ),
  importCollectorBundle: (profileId: number, file: File, confirmNewHost?: boolean) =>
    request<CollectorImportResult>(
      `/profiles/${profileId}/collector/import${confirmNewHost ? "?confirm_new_host=true" : ""}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/octet-stream" },
        body: file,
      },
    ),
  auditOverview: (params?: { days?: number; top?: number; signal?: AbortSignal }) =>
    request<AuditOverview>(
      `/audit-logs/overview${buildQuery({ days: params?.days, top: params?.top })}`,
      params?.signal ? { signal: params.signal } : undefined,
    ),
  listNetworkConfigs: (jobId: number) =>
    request<Array<{ id: number; job_id: number; host_id?: number | null; vendor: NetworkVendor; filename: string; created_at: string }>>(
      `/network/jobs/${jobId}/configs`
    ),
  uploadNetworkConfig: async (
    jobId: number,
    file: File,
    opts?: { hostId?: number; vendor?: NetworkVendor }
  ) => {
    const form = new FormData();
    form.append("file", file);
    if (opts?.hostId != null) form.append("host_id", String(opts.hostId));
    if (opts?.vendor) form.append("vendor", opts.vendor);
    const response = await fetch(`${API_BASE}/network/jobs/${jobId}/configs/upload`, {
      method: "POST",
      headers: authToken ? { Authorization: `Bearer ${authToken}` } : {},
      body: form,
    });
    if (!response.ok) {
      throw new ApiError(response.status, await response.text());
    }
    return response.json();
  },
};
