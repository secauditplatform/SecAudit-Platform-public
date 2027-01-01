import { buildQuery, request , type ListParams } from "../http";
import type { PaginatedResponse, HostsSummary, PreflightProbeResponse, Credential, HostCriticality, HostCsvImportResult, Host, HostHistory, AuditFlowRun, InventoryScan, InventoryScanDetail, DirectorySource, DirectorySourceInput, InventorySourceKind, InventorySource, InventorySourceInput, InventorySourceSync, DirectorySync, JobRunHostState, HostCompliancePoint } from "../types";
export const hostsApi = {
  credentials: () => request<Credential[]>("/credentials"),
  createCredential: (data: {
    name: string;
    credential_type: string;
    username?: string;
    secret: string;
    key_passphrase?: string;
    service_username?: string;
    service_secret?: string;
    become_method?: string | null;
    become_username?: string;
    become_password?: string;
    snmp_priv_protocol?: string | null;
    winrm_auth?: string | null;
    description?: string;
  }) => request<Credential>("/credentials", { method: "POST", body: JSON.stringify(data) }),
  deleteCredential: (id: number) => request<void>(`/credentials/${id}`, { method: "DELETE" }),
  updateCredential: (
    id: number,
    data: {
      name?: string;
      credential_type?: string;
      username?: string;
      secret?: string;
      key_passphrase?: string;
      service_username?: string;
      service_secret?: string;
      become_method?: string | null;
      become_username?: string | null;
      become_password?: string;
      snmp_priv_protocol?: string | null;
      description?: string;
    }
  ) => request<Credential>(`/credentials/${id}`, { method: "PATCH", body: JSON.stringify(data) }),
  scanLimits: () =>
    request<{ max_cidr_prefix_len: number; max_targets: number }>("/inventory/scan-limits"),
  hosts: (
    params?: ListParams & {
      site?: string;
      environment?: string;
      tag?: string | string[];
      os_type?: string;
      platform?: "linux" | "windows" | "unix" | "network";
      criticality?: string;
      active_only?: boolean;
      is_active?: boolean;
      search?: string;
      ids?: number[];
    },
  ) => {
    const { tag, ids, signal, ...rest } = params ?? {};
    const tags = (Array.isArray(tag) ? tag : tag ? tag.split(",") : [])
      .map((item: string) => item.trim())
      .filter(Boolean);
    const query = new URLSearchParams(buildQuery({ ...rest, ids: ids?.join(",") }).replace(/^\?/, ""));
    for (const item of tags) query.append("tag", item);
    const qs = query.toString();
    return request<PaginatedResponse<Host>>(`/hosts${qs ? `?${qs}` : ""}`, signal ? { signal } : undefined);
  },
  hostsSummary: () => request<HostsSummary>("/hosts/summary"),
  getHost: (id: number) => request<Host>(`/hosts/${id}`),
  hostHistory: (id: number, profileId?: number, rule?: string) =>
    request<HostHistory>(
      `/hosts/${id}/history${buildQuery({
        profile_id: profileId,
        rule: rule || undefined,
      })}`,
    ),
  hostTags: () => request<{ id: number; name: string; created_at: string }[]>("/hosts/tags"),
  setHostTags: (hostId: number, tagNames: string[]) =>
    request<Host>(`/hosts/${hostId}/tags`, { method: "PUT", body: JSON.stringify({ tag_names: tagNames }) }),
  importHostsCsv: (file: File, apply = false) => {
    const body = new FormData();
    body.append("file", file);
    return request<HostCsvImportResult>(
      `/hosts/import/csv${buildQuery({ apply: apply ? "true" : undefined })}`,
      { method: "POST", body }
    );
  },
  createHost: (data: Omit<Host, "id">) =>
    request<Host>("/hosts", { method: "POST", body: JSON.stringify(data) }),
  updateHost: (id: number, data: Partial<Omit<Host, "id">> & { clear_ssh_host_key?: boolean }) =>
    request<Host>(`/hosts/${id}`, { method: "PATCH", body: JSON.stringify(data) }),
  linkHostCredential: (hostId: number, credentialId: number) =>
    request<Host>(`/hosts/${hostId}/credentials`, {
      method: "POST",
      body: JSON.stringify({ credential_id: credentialId }),
    }),
  unlinkHostCredential: (hostId: number, credentialId: number) =>
    request<Host>(`/hosts/${hostId}/credentials/${credentialId}`, { method: "DELETE" }),
  deleteHost: (id: number) => request<void>(`/hosts/${id}`, { method: "DELETE" }),
  scanHostSshFingerprint: (id: number) =>
    request<{ fingerprint: string; saved: boolean }>(`/hosts/${id}/scan-ssh-fingerprint`, {
      method: "POST",
    }),
  preflightHost: (id: number, credentialId?: number) =>
    request<PreflightProbeResponse>(
      `/hosts/${id}/preflight${buildQuery({ credential_id: credentialId })}`,
      { method: "POST" }
    ),
  preflightCredential: (credentialId: number, hostId: number) =>
    request<PreflightProbeResponse>(`/credentials/${credentialId}/preflight`, {
      method: "POST",
      body: JSON.stringify({ host_id: hostId }),
    }),
  bulkDeleteHosts: (hostIds: number[]) =>
    request<{ deleted: number[]; conflicts: { host_id: number; detail: string }[] }>(
      "/hosts/bulk-delete",
      { method: "POST", body: JSON.stringify({ host_ids: hostIds }) }
    ),
  bulkClassifyHosts: (data: {
    host_ids: number[];
    site?: string;
    environment?: string;
    criticality?: HostCriticality;
  }) =>
    request<{ updated: number[]; skipped: { host_id: number; detail: string }[] }>(
      "/hosts/bulk-classify",
      { method: "POST", body: JSON.stringify(data) }
    ),
  inventoryScans: (signal?: AbortSignal) => request<InventoryScan[]>("/inventory/scans", signal ? { signal } : undefined),
  startInventoryScan: (data: {
    target: string;
    method?: "nmap" | "snmp";
    nmap_flags?: string;
    credential_id?: number;
    snmp_port?: number;
  }) =>
    request<InventoryScan>("/inventory/scans", { method: "POST", body: JSON.stringify(data) }),
  getInventoryScan: (scanId: number, signal?: AbortSignal) =>
    request<InventoryScanDetail>(`/inventory/scans/${scanId}`, signal ? { signal } : undefined),
  deleteInventoryScan: (scanId: number) =>
    request<void>(`/inventory/scans/${scanId}`, { method: "DELETE" }),
  stopInventoryScan: (scanId: number) =>
    request<InventoryScan>(`/inventory/scans/${scanId}/stop`, { method: "POST" }),
  directorySources: () => request<DirectorySource[]>("/directory/sources"),
  createDirectorySource: (data: DirectorySourceInput) =>
    request<DirectorySource>("/directory/sources", { method: "POST", body: JSON.stringify(data) }),
  updateDirectorySource: (id: number, data: Partial<DirectorySourceInput>) =>
    request<DirectorySource>(`/directory/sources/${id}`, { method: "PATCH", body: JSON.stringify(data) }),
  deleteDirectorySource: (id: number) =>
    request<void>(`/directory/sources/${id}`, { method: "DELETE" }),
  testDirectorySource: (data: {
    server: string;
    port: number;
    use_ssl: boolean;
    start_tls: boolean;
    verify_tls: boolean;
    base_dn: string;
    bind_dn: string;
    bind_password?: string;
    enabled_only: boolean;
    computer_filter?: string | null;
    source_id?: number;
  }) =>
    request<{ computers: number; sample: string[]; truncated: boolean }>("/directory/sources/test", {
      method: "POST",
      body: JSON.stringify(data),
    }),
  directorySyncs: (signal?: AbortSignal) => request<DirectorySync[]>("/directory/syncs", signal ? { signal } : undefined),
  startDirectorySync: (sourceId: number) =>
    request<DirectorySync>(`/directory/sources/${sourceId}/sync`, { method: "POST" }),
  inventorySources: () => request<InventorySource[]>("/inventory-sources/sources"),
  createInventorySource: (data: InventorySourceInput) =>
    request<InventorySource>("/inventory-sources/sources", { method: "POST", body: JSON.stringify(data) }),
  updateInventorySource: (id: number, data: Partial<InventorySourceInput>) =>
    request<InventorySource>(`/inventory-sources/sources/${id}`, { method: "PATCH", body: JSON.stringify(data) }),
  deleteInventorySource: (id: number) =>
    request<void>(`/inventory-sources/sources/${id}`, { method: "DELETE" }),
  testInventorySource: (data: {
    kind: InventorySourceKind;
    base_url: string;
    username?: string | null;
    secret?: string;
    verify_tls: boolean;
    source_id?: number;
  }) =>
    request<{ assets: number; sample: string[]; truncated: boolean }>("/inventory-sources/sources/test", {
      method: "POST",
      body: JSON.stringify(data),
    }),
  inventorySourceSyncs: (signal?: AbortSignal) =>
    request<InventorySourceSync[]>("/inventory-sources/syncs", signal ? { signal } : undefined),
  startInventorySourceSync: (sourceId: number) =>
    request<InventorySourceSync>(`/inventory-sources/sources/${sourceId}/sync`, { method: "POST" }),
  runHosts: (runId: number, signal?: AbortSignal) =>
    request<JobRunHostState[]>(`/jobs/runs/${runId}/hosts`, signal ? { signal } : undefined),
  complianceByHost: (runId: number) =>
    request<HostCompliancePoint[]>(`/reports/trends/by-host?run_id=${runId}`),
  patchAuditFlowHosts: (
    id: number,
    hosts: Array<{
      id: number;
      selected?: boolean;
      profile_id?: number | null;
      credential_id?: number | null;
      extra_profiles?: Array<{ profile_id: number; selected: boolean }>;
    }>
  ) =>
    request<AuditFlowRun>(`/audit-flow/runs/${id}/hosts`, {
      method: "PATCH",
      body: JSON.stringify({ hosts }),
    }),
  addAuditFlowCredential: (
    id: number,
    data: {
      label?: string;
      credential_type: "ssh_password" | "ssh_key" | "winrm";
      username: string;
      secret: string;
      key_passphrase?: string;
      service_username?: string;
      service_secret?: string;
      skip_become?: boolean;
      host_id?: number;
    }
  ) =>
    request<AuditFlowRun>(`/audit-flow/runs/${id}/credentials`, {
      method: "POST",
      body: JSON.stringify(data),
    }),
};
