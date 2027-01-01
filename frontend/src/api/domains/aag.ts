import { buildQuery, listQuery, request , type ListParams } from "../http";
import type { PaginatedResponse, AagStatus, AagUsage, AagConnection, AagConnectionInput, AagConnectionTestResult, AagCallLogEntry, AagTaskKind, AagTaskInput, AagExplainCandidate, AagPackageDraft, AagArtifact } from "../types";
export const aagApi = {
  aagStatus: () => request<AagStatus>("/aag/status"),
  aagUsage: () => request<AagUsage>("/aag/usage"),
  aagConnection: () => request<AagConnection>("/aag/connection"),
  aagProviders: () => request<AagConnection[]>("/aag/providers"),
  saveAagConnection: (data: AagConnectionInput) =>
    request<AagConnection>("/aag/connection", { method: "PUT", body: JSON.stringify(data) }),
  selectAagProvider: (id: number) =>
    request<AagConnection>(`/aag/providers/${id}/select`, { method: "POST" }),
  deleteAagProvider: (id: number) => request<void>(`/aag/providers/${id}`, { method: "DELETE" }),
  testAagConnection: (providerId?: number) =>
    request<AagConnectionTestResult>(
      `/aag/connection/test${providerId != null ? buildQuery({ provider_id: providerId }) : ""}`,
      { method: "POST" },
    ),
  aagCalls: (params?: ListParams) =>
    request<PaginatedResponse<AagCallLogEntry>>(`/aag/calls${listQuery(params)}`),
  deleteAagCall: (id: number) => request<void>(`/aag/calls/${id}`, { method: "DELETE" }),
  aagTasks: (params?: { kind?: AagTaskKind; offset?: number; limit?: number; signal?: AbortSignal }) =>
    request<PaginatedResponse<AagArtifact>>(
      `/aag/tasks${buildQuery({ kind: params?.kind, offset: params?.offset, limit: params?.limit })}`,
      params?.signal ? { signal: params.signal } : undefined,
    ),
  createAagTask: (data: AagTaskInput) =>
    request<AagArtifact>("/aag/tasks", { method: "POST", body: JSON.stringify(data) }),
  deleteAagTask: (id: number) => request<void>(`/aag/tasks/${id}`, { method: "DELETE" }),
  cancelAagTask: (id: number) => request<AagArtifact>(`/aag/tasks/${id}/cancel`, { method: "POST" }),
  retryAagTask: (id: number) => request<AagArtifact>(`/aag/tasks/${id}/retry`, { method: "POST" }),
  aagExplainCandidates: (runId: number) =>
    request<AagExplainCandidate[]>(`/aag/explain/candidates${buildQuery({ run_id: runId })}`),
  saveAagPackage: (id: number, data: AagPackageDraft) =>
    request<AagArtifact>(`/aag/tasks/${id}/draft`, { method: "PUT", body: JSON.stringify(data) }),
  acceptAagPackage: (id: number) => request<AagArtifact>(`/aag/tasks/${id}/accept`, { method: "POST" }),
};
