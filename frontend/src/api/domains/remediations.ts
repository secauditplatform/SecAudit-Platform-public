import { buildQuery, downloadFile, listQuery, request , type ListParams } from "../http";
import type { RemediationSuggestion, RemediationFromRunResult, RemediationWorkflow, PaginatedResponse, NetworkVendor, DynamicHostFilter, WebhookEventKey, OperationsScope, RemediationJob, RemediationImpact, RemediationRun, RemediationRunDetail, MaintenanceWindow } from "../types";
export const remediationsApi = {
  getRemediationSuggestions: (runId: number) =>
    request<RemediationSuggestion>(`/reports/runs/${runId}/remediation-suggestions`),
  createRemediationFromRun: (data: {
    source_run_id: number;
    name?: string;
    remediation_script_id?: number;
    run_remediation?: boolean;
    set_baseline?: boolean;
    rule_tech_names?: string[];
    check_mode?: boolean;
    auto_recheck_failed?: boolean;
    change_ticket?: string | null;
  }) =>
    request<RemediationFromRunResult>("/remediations/from-run", {
      method: "POST",
      body: JSON.stringify(data),
    }),
  getRemediationWorkflow: (sourceRunId: number, signal?: AbortSignal) =>
    request<RemediationWorkflow>(`/remediations/workflow/${sourceRunId}`, signal ? { signal } : undefined),
  setRemediationWorkflowReaudit: (sourceRunId: number, reauditRunId: number) =>
    request<RemediationWorkflow>(`/remediations/workflow/${sourceRunId}/reaudit`, {
      method: "PATCH",
      body: JSON.stringify({ reaudit_run_id: reauditRunId }),
    }),
  remediations: (scope?: OperationsScope) =>
    request<RemediationJob[]>(`/remediations${scope ? buildQuery({ scope }) : ""}`),
  createRemediation: (data: {
    name: string;
    profile_id: number;
    profile_ids?: number[];
    remediation_script_id?: number | null;
    execution_type: "ssh" | "winrm" | "python" | "ansible";
    host_ids: number[];
    dynamic_filter?: DynamicHostFilter | null;
    is_scheduled?: boolean;
    cron_expression?: string;
    webhook_enabled?: boolean;
    webhook_events?: WebhookEventKey[];
    webhook_url?: string;
    canary_enabled?: boolean;
    canary_environment?: string | null;
    canary_percent?: number;
    canary_stop_percent?: number;
  }) => request<RemediationJob>("/remediations", { method: "POST", body: JSON.stringify(data) }),
  updateRemediation: (
    id: number,
    data: {
      name?: string;
      profile_id?: number;
      profile_ids?: number[];
      remediation_script_id?: number | null;
      execution_type?: "ssh" | "winrm" | "python" | "ansible";
      host_ids?: number[];
      dynamic_filter?: DynamicHostFilter | null;
      is_scheduled?: boolean;
      cron_expression?: string | null;
      webhook_enabled?: boolean;
      webhook_events?: WebhookEventKey[];
      webhook_url?: string;
      clear_webhook_url?: boolean;
      canary_enabled?: boolean;
      canary_environment?: string | null;
      canary_percent?: number;
      canary_stop_percent?: number;
    }
  ) => request<RemediationJob>(`/remediations/${id}`, { method: "PATCH", body: JSON.stringify(data) }),
  remediationRuns: (params?: ListParams) =>
    request<PaginatedResponse<RemediationRun>>(
      `/remediations/runs${listQuery(params)}`,
      params?.signal ? { signal: params.signal } : undefined,
    ),
  runRemediation: (jobId: number, data?: { change_ticket?: string | null }) =>
    request<RemediationRun>(`/remediations/${jobId}/run`, {
      method: "POST",
      body: JSON.stringify(data ?? {}),
    }),
  getRemediationImpact: (jobId: number) =>
    request<RemediationImpact>(`/remediations/${jobId}/impact`),
  decideRemediationApproval: (runId: number, data: { approve: boolean; change_ticket?: string | null }) =>
    request<RemediationRunDetail>(`/remediations/runs/${runId}/approval`, {
      method: "POST",
      body: JSON.stringify(data),
    }),
  stopRemediationRun: (runId: number) =>
    request<RemediationRun>(`/remediations/runs/${runId}/stop`, { method: "POST" }),
  deleteRemediationRun: (runId: number) =>
    request<void>(`/remediations/runs/${runId}`, { method: "DELETE" }),
  deleteRemediation: (jobId: number) =>
    request<void>(`/remediations/${jobId}`, { method: "DELETE" }),
  getRemediationRun: (runId: number, signal?: AbortSignal) =>
    request<RemediationRunDetail>(`/remediations/runs/${runId}`, signal ? { signal } : undefined),
  rollbackRemediationRun: (runId: number, hostId?: number) =>
    request<RemediationRunDetail>(
      `/remediations/runs/${runId}/rollback${hostId != null ? buildQuery({ host_id: hostId }) : ""}`,
      { method: "POST" },
    ),
  downloadRemediationBackup: (runId: number, artifactId: number, filename?: string) =>
    downloadFile(
      `/remediations/runs/${runId}/backups/${artifactId}/download`,
      filename ?? `remediation-${runId}-backup-${artifactId}.txt`,
    ),
  maintenanceWindows: () => request<MaintenanceWindow[]>("/maintenance-windows"),
  createMaintenanceWindow: (data: Omit<MaintenanceWindow, "id" | "created_at" | "updated_at">) =>
    request<MaintenanceWindow>("/maintenance-windows", { method: "POST", body: JSON.stringify(data) }),
  updateMaintenanceWindow: (
    id: number,
    data: Partial<Omit<MaintenanceWindow, "id" | "created_at" | "updated_at">>,
  ) => request<MaintenanceWindow>(`/maintenance-windows/${id}`, { method: "PUT", body: JSON.stringify(data) }),
  deleteMaintenanceWindow: (id: number) =>
    request<void>(`/maintenance-windows/${id}`, { method: "DELETE" }),
  generateNetworkRemediationConfig: (
    runId: number,
    data: {
      vendor: NetworkVendor;
      host_id?: number;
      hostname?: string;
      commands?: string[];
      content?: string;
      filename?: string;
    }
  ) =>
    request<{ id: number; filename: string }>(`/network/remediations/runs/${runId}/configs/generate`, {
      method: "POST",
      body: JSON.stringify(data),
    }),
  downloadNetworkRemediationConfig: async (runId: number, configId: number, filename: string) => {
    await downloadFile(`/network/remediations/runs/${runId}/configs/${configId}/download`, filename);
  },
};
