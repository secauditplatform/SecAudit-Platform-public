import { buildQuery, request } from "../http";
import type { PlaybookKind, Playbook, PlaybookChangelogEntry, PlaybookContentUpdateResult, OperationsScope, PlaybookConnectionMode, PlaybookTemplate, PlaybookRun } from "../types";
export const playbooksApi = {
  playbooks: (
    scope?: OperationsScope,
    platform?: "linux" | "windows" | "unix" | "network",
    kind?: PlaybookKind
  ) => request<Playbook[]>(`/playbooks${buildQuery({ scope, platform, kind })}`),
  playbookTemplates: (scope?: OperationsScope) =>
    request<PlaybookTemplate[]>(`/playbooks/templates${scope ? buildQuery({ scope }) : ""}`),
  playbookRuns: (params?: {
    playbookId?: number;
    limit?: number;
    scope?: OperationsScope;
    platform?: "linux" | "windows" | "unix" | "network";
    signal?: AbortSignal;
  }) =>
    request<PlaybookRun[]>(
      `/playbooks/runs${buildQuery({
        playbook_id: params?.playbookId,
        limit: params?.limit,
        scope: params?.scope,
        platform: params?.platform,
      })}`,
      params?.signal ? { signal: params.signal } : undefined,
    ),
  runPlaybook: (
    playbookId: number,
    hostIds: number[],
    connectionMode: PlaybookConnectionMode = "auto",
    checkMode = false
  ) =>
    request<PlaybookRun>(`/playbooks/${playbookId}/run`, {
      method: "POST",
      body: JSON.stringify({
        host_ids: hostIds,
        connection_mode: connectionMode,
        check_mode: checkMode,
      }),
    }),
  createPlaybook: (data: {
    name: string;
    description?: string;
    content: string;
    scope?: OperationsScope;
    platform?: "linux" | "windows" | "unix" | "network";
  }) => request<Playbook>("/playbooks", { method: "POST", body: JSON.stringify(data) }),
  updatePlaybook: (
    id: number,
    data: Partial<{
      name: string;
      description: string;
      content: string;
      platform: "linux" | "windows" | "unix" | "network";
    }>
  ) => request<Playbook>(`/playbooks/${id}`, { method: "PUT", body: JSON.stringify(data) }),
  updatePlaybookContent: (id: number, content: string) =>
    request<PlaybookContentUpdateResult>(`/playbooks/${id}/content`, {
      method: "PATCH",
      body: JSON.stringify({ content }),
    }),
  getPlaybookChangelog: (id: number, limit = 100) =>
    request<PlaybookChangelogEntry[]>(`/playbooks/${id}/changelog${buildQuery({ limit })}`),
  validatePlaybook: (data: { name: string; description?: string; content: string }) =>
    request<{ valid: boolean; message: string }>("/playbooks/validate", {
      method: "POST",
      body: JSON.stringify(data),
    }),
  deletePlaybook: (id: number) => request<void>(`/playbooks/${id}`, { method: "DELETE" }),
};
