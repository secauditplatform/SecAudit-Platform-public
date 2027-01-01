import { buildQuery, downloadFile, request } from "../http";
import type { PaginatedResponse, AuditFlowRun, AuditFlowTemplate, AuditFlowInventoryDriftReport, AuditFlowLogEntry, AuditLog, AuditMapService, AuditMapViewName, AuditMapPayload } from "../types";
export const auditApi = {
  exportAuditLogs: (format: "csv" | "json" = "csv") =>
    downloadFile(`/audit-logs/export${buildQuery({ format })}`, `audit-logs.${format}`),
  auditMap: (params?: { site?: string; environment?: string; criticality?: string; tag?: string; profile?: string }) =>
    request<AuditMapPayload>(`/audit-map${buildQuery(params)}`),
  saveAuditMapLayout: (
    view: AuditMapViewName,
    positions: Array<{ host_id: number; x: number; y: number }>
  ) =>
    request<Partial<Record<AuditMapViewName, { host_id: number; x: number; y: number }[]>>>(
      "/audit-map/layout",
      {
        method: "PUT",
        body: JSON.stringify({ view, positions }),
      }
    ),
  confirmAuditMapService: (hostId: number, port: number) =>
    request<AuditMapService>("/audit-map/services", {
      method: "POST",
      body: JSON.stringify({ host_id: hostId, port }),
    }),
  deleteAuditMapService: (serviceId: number) =>
    request<void>(`/audit-map/services/${serviceId}`, { method: "DELETE" }),
  createAuditMapEdge: (data: {
    source_host_id: number;
    source_port: number;
    target_host_id: number;
    target_port: number;
  }) => request<AuditMapPayload["edges"][number]>("/audit-map/edges", { method: "POST", body: JSON.stringify(data) }),
  deleteAuditMapEdge: (edgeId: number) =>
    request<void>(`/audit-map/edges/${edgeId}`, { method: "DELETE" }),
  auditLogs: (params?: {
    offset?: number;
    limit?: number;
    action?: string;
    resource_type?: string;
    actor_username?: string;
    outcome?: string;
    from?: string;
    to?: string;
    signal?: AbortSignal;
  }) =>
    request<PaginatedResponse<AuditLog>>(
      `/audit-logs${buildQuery({
        offset: params?.offset,
        limit: params?.limit,
        action: params?.action,
        resource_type: params?.resource_type,
        actor_username: params?.actor_username,
        outcome: params?.outcome,
        from: params?.from,
        to: params?.to,
      })}`,
      params?.signal ? { signal: params.signal } : undefined,
    ),
  listAuditFlowRuns: (signal?: AbortSignal) =>
    request<AuditFlowRun[]>("/audit-flow/runs", signal ? { signal } : undefined),
  startAuditFlow: (data: {
    targets: string[];
    credentials: Array<{
      label?: string;
      credential_type: "ssh_password" | "ssh_key" | "winrm";
      username: string;
      secret: string;
      key_passphrase?: string;
      service_username?: string;
      service_secret?: string;
      skip_become?: boolean;
    }>;
    save_to_inventory?: boolean;
  }) => request<AuditFlowRun>("/audit-flow/runs", { method: "POST", body: JSON.stringify(data) }),
  listAuditFlowTemplates: () => request<AuditFlowTemplate[]>("/audit-flow/templates"),
  createAuditFlowTemplate: (data: {
    name: string;
    description?: string;
    targets: string[];
    credentials: Array<{
      label?: string;
      credential_type: "ssh_password" | "ssh_key" | "winrm";
      username: string;
      secret: string;
      key_passphrase?: string;
      service_username?: string;
      service_secret?: string;
      skip_become?: boolean;
    }>;
    save_to_inventory?: boolean;
    inventory_scope?: { tags: string[]; site?: string | null } | null;
    cron_expression?: string;
    is_scheduled?: boolean;
    auto_execute?: boolean;
    is_active?: boolean;
  }) => request<AuditFlowTemplate>("/audit-flow/templates", { method: "POST", body: JSON.stringify(data) }),
  updateAuditFlowTemplate: (
    id: number,
    data: {
      name?: string;
      description?: string;
      targets?: string[];
      credentials?: Array<{
        label?: string;
        credential_type: "ssh_password" | "ssh_key" | "winrm";
        username: string;
        secret: string;
        key_passphrase?: string;
        service_username?: string;
        service_secret?: string;
        skip_become?: boolean;
      }>;
      save_to_inventory?: boolean;
      inventory_scope?: { tags: string[]; site?: string | null } | null;
      cron_expression?: string | null;
      is_scheduled?: boolean;
      auto_execute?: boolean;
      is_active?: boolean;
    }
  ) => request<AuditFlowTemplate>(`/audit-flow/templates/${id}`, { method: "PATCH", body: JSON.stringify(data) }),
  deleteAuditFlowTemplate: (id: number) =>
    request<void>(`/audit-flow/templates/${id}`, { method: "DELETE" }),
  runAuditFlowTemplate: (id: number) =>
    request<AuditFlowRun>(`/audit-flow/templates/${id}/run`, { method: "POST" }),
  getAuditFlowRun: (id: number, signal?: AbortSignal) =>
    request<AuditFlowRun>(`/audit-flow/runs/${id}`, signal ? { signal } : undefined),
  compareAuditFlowRuns: (leftRunId: number, rightRunId: number) =>
    request<AuditFlowInventoryDriftReport>(
      `/audit-flow/runs/compare?left_run_id=${leftRunId}&right_run_id=${rightRunId}`
    ),
  getAuditFlowLogs: (id: number, signal?: AbortSignal) =>
    request<AuditFlowLogEntry[]>(`/audit-flow/runs/${id}/logs`, signal ? { signal } : undefined),
  cancelAuditFlowRun: (id: number) =>
    request<AuditFlowRun>(`/audit-flow/runs/${id}/cancel`, { method: "POST" }),
  reprobeAuditFlow: (
    id: number,
    data?: { host_ids?: number[]; credential_id?: number }
  ) =>
    request<AuditFlowRun>(`/audit-flow/runs/${id}/reprobe`, {
      method: "POST",
      body: JSON.stringify(data ?? {}),
    }),
  executeAuditFlow: (id: number) =>
    request<AuditFlowRun>(`/audit-flow/runs/${id}/execute`, { method: "POST" }),
  deleteAuditFlowRun: (id: number) => request<void>(`/audit-flow/runs/${id}`, { method: "DELETE" }),
};
