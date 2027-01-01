import { buildQuery, request , type ListParams } from "../http";
import type { PaginatedResponse, JobPreflightStatus, DynamicHostFilter, WebhookEventKey, OperationsScope, NetworkCheckMode, Job, JobTemplate, JobRunSubset, JobRun, InboxList, JobRunRerunTargets, CheckResult, JobRunDetail, JobRunLogEntry, JobBaseline } from "../types";
export const jobsApi = {
  preflightJob: (jobId: number) =>
    request<JobPreflightStatus>(`/jobs/${jobId}/preflight`, { method: "POST" }),
  preflightJobStatus: (taskId: string) =>
    request<JobPreflightStatus>(`/jobs/preflight/${encodeURIComponent(taskId)}`),
  jobs: async (scope?: OperationsScope) => {
    const items: Job[] = [];
    let offset = 0;
    for (;;) {
      const page = await request<PaginatedResponse<Job>>(
        `/jobs${buildQuery({ scope, offset, limit: 200 })}`
      );
      items.push(...page.items);
      offset += page.items.length;
      if (page.items.length === 0 || offset >= page.total) return items;
    }
  },
  jobsPage: (params?: { scope?: OperationsScope; offset?: number; limit?: number }) =>
    request<PaginatedResponse<Job>>(
      `/jobs${buildQuery({ scope: params?.scope, offset: params?.offset ?? 0, limit: params?.limit ?? 50 })}`
    ),
  createJob: (data: {
    name: string;
    profile_id?: number;
    profile_ids?: number[];
    profile_version_id?: number | null;
    playbook_id?: number;
    execution_type?: "ssh" | "winrm" | "python" | "ansible";
    scope?: OperationsScope;
    network_check_mode?: NetworkCheckMode;
    host_ids: number[];
    dynamic_filter?: DynamicHostFilter | null;
    is_scheduled?: boolean;
    cron_expression?: string;
    auto_enforce_enabled?: boolean;
    auto_enforce_rules?: string[];
    webhook_enabled?: boolean;
    webhook_events?: WebhookEventKey[];
    webhook_url?: string;
  }) => request<Job>("/jobs", { method: "POST", body: JSON.stringify(data) }),
  updateJob: (
    id: number,
    data: {
      name?: string;
      profile_id?: number | null;
      profile_ids?: number[];
      profile_version_id?: number | null;
      playbook_id?: number | null;
      execution_type?: "ssh" | "winrm" | "python" | "ansible" | null;
      network_check_mode?: NetworkCheckMode;
      host_ids?: number[];
      dynamic_filter?: DynamicHostFilter | null;
      is_scheduled?: boolean;
      cron_expression?: string | null;
      auto_enforce_enabled?: boolean;
      auto_enforce_rules?: string[] | null;
      webhook_enabled?: boolean;
      webhook_events?: WebhookEventKey[];
      webhook_url?: string;
      clear_webhook_url?: boolean;
    }
  ) => request<Job>(`/jobs/${id}`, { method: "PATCH", body: JSON.stringify(data) }),
  inbox: (signal?: AbortSignal) => request<InboxList>("/inbox", signal ? { signal } : undefined),
  markInboxRead: (id: number) => request<void>(`/inbox/${id}/read`, { method: "POST" }),
  markInboxReadAll: () => request<void>("/inbox/read-all", { method: "POST" }),
  clearInbox: () => request<void>("/inbox/clear", { method: "POST" }),
  jobRuns: (params?: ListParams & { job_id?: number; subset_kind?: string; signal?: AbortSignal }) =>
    request<PaginatedResponse<JobRun>>(
      `/jobs/runs${buildQuery({
        offset: params?.offset,
        limit: params?.limit,
        job_id: params?.job_id,
        subset_kind: params?.subset_kind,
      })}`,
      params?.signal ? { signal: params.signal } : undefined,
    ),
  runJob: (jobId: number) =>
    request<JobRun>(`/jobs/${jobId}/run`, {
      method: "POST",
      headers: { "Idempotency-Key": crypto.randomUUID() },
    }),
  getJobRunRerunTargets: (runId: number) =>
    request<JobRunRerunTargets>(`/jobs/runs/${runId}/rerun-targets`),
  rerunJobRun: (runId: number, body: { subset: JobRunSubset; host_ids?: number[] }) =>
    request<JobRun>(`/jobs/runs/${runId}/rerun`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  stopJobRun: (runId: number) => request<JobRun>(`/jobs/runs/${runId}/stop`, { method: "POST" }),
  deleteJobRun: (runId: number) => request<void>(`/jobs/runs/${runId}`, { method: "DELETE" }),
  deleteJob: (jobId: number) => request<void>(`/jobs/${jobId}`, { method: "DELETE" }),
  jobTemplates: () => request<JobTemplate[]>("/job-templates"),
  createJobTemplate: (data: {
    name: string;
    description?: string;
    profile_id?: number;
    playbook_id?: number;
    execution_type?: "ssh" | "winrm" | "python";
    host_ids?: number[];
    dynamic_filter?: DynamicHostFilter | null;
    is_scheduled?: boolean;
    cron_expression?: string;
    is_active?: boolean;
  }) => request<JobTemplate>("/job-templates", { method: "POST", body: JSON.stringify(data) }),
  updateJobTemplate: (
    id: number,
    data: {
      name?: string;
      description?: string | null;
      profile_id?: number | null;
      playbook_id?: number | null;
      execution_type?: "ssh" | "winrm" | "python" | null;
      host_ids?: number[];
      dynamic_filter?: DynamicHostFilter | null;
      is_scheduled?: boolean;
      cron_expression?: string | null;
      is_active?: boolean;
    }
  ) => request<JobTemplate>(`/job-templates/${id}`, { method: "PATCH", body: JSON.stringify(data) }),
  deleteJobTemplate: (id: number) => request<void>(`/job-templates/${id}`, { method: "DELETE" }),
  applyJobTemplate: (
    id: number,
    data?: { name?: string; host_ids?: number[]; dynamic_filter?: DynamicHostFilter | null; run_after_create?: boolean }
  ) => request<Job>(`/job-templates/${id}/apply`, { method: "POST", body: JSON.stringify(data ?? {}) }),
  getJobRun: (runId: number, opts?: { include_raw?: boolean; include_results?: boolean; signal?: AbortSignal }) =>
    request<JobRunDetail>(
      `/jobs/runs/${runId}${buildQuery({
        include_raw: opts?.include_raw ? true : undefined,
        include_results: opts?.include_results === false ? false : undefined,
      })}`,
      opts?.signal ? { signal: opts.signal } : undefined,
    ),
  getJobRunResults: (
    runId: number,
    params?: {
      offset?: number;
      limit?: number;
      host_id?: number;
      rule?: string;
      status?: string;
      severity?: string;
      message?: string;
      sort?: string;
      order?: string;
    }
  ) => request<PaginatedResponse<CheckResult>>(`/jobs/runs/${runId}/results${buildQuery(params)}`),
  getJobRunLogs: (runId: number, signal?: AbortSignal) =>
    request<JobRunLogEntry[]>(`/ws/job-runs/${runId}/logs`, signal ? { signal } : undefined),
  getJobBaseline: (jobId: number) => request<JobBaseline>(`/reports/jobs/${jobId}/baseline`),
  setJobBaseline: (jobId: number, runId: number) =>
    request<JobBaseline>(`/reports/jobs/${jobId}/baseline`, {
      method: "PUT",
      body: JSON.stringify({ run_id: runId }),
    }),
  clearJobBaseline: (jobId: number) =>
    request<void>(`/reports/jobs/${jobId}/baseline`, { method: "DELETE" }),
};
