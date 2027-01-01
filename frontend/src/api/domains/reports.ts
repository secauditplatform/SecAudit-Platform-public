import { API_BASE, ApiError, authToken, buildQuery, downloadFile, request } from "../http";
import type { PaginatedResponse, ScheduledReportFormat, ScheduledReportDelivery, ScheduledReport, ScheduledReportDeliverResponse, CveFeedEntryInput, CveFeedStatus, WaiverStatus, ComplianceWaiver, WaiverHistoryEntry, WaiversBulkActionResult, ReportSummary, ComplianceTimelinePoint, ComplianceOpsOverview, FindingCampaignStatus, FindingCampaign, FindingCampaignRemediateResult } from "../types";
export const reportsApi = {
  scheduledReports: async () => {
    const items: ScheduledReport[] = [];
    let offset = 0;
    for (;;) {
      const page = await request<PaginatedResponse<ScheduledReport>>(
        `/scheduled-reports${buildQuery({ offset, limit: 200 })}`
      );
      items.push(...page.items);
      offset += page.items.length;
      if (page.items.length === 0 || offset >= page.total) return items;
    }
  },
  scheduledReportsPage: (offset = 0, limit = 50) =>
    request<PaginatedResponse<ScheduledReport>>(`/scheduled-reports${buildQuery({ offset, limit })}`),
  createScheduledReport: (data: {
    name: string;
    job_id?: number | null;
    scope_site?: string | null;
    scope_environment?: string | null;
    profile_id?: number | null;
    cron_expression: string;
    is_active?: boolean;
    report_format?: ScheduledReportFormat;
    delivery_type: ScheduledReportDelivery;
    config_json?: Record<string, unknown> | null;
    secret?: string;
  }) => request<ScheduledReport>("/scheduled-reports", { method: "POST", body: JSON.stringify(data) }),
  updateScheduledReport: (
    id: number,
    data: {
      name?: string;
      job_id?: number | null;
      scope_site?: string | null;
      scope_environment?: string | null;
      profile_id?: number | null;
      cron_expression?: string;
      is_active?: boolean;
      report_format?: ScheduledReportFormat;
      delivery_type?: ScheduledReportDelivery;
      config_json?: Record<string, unknown> | null;
      secret?: string;
    }
  ) => request<ScheduledReport>(`/scheduled-reports/${id}`, { method: "PATCH", body: JSON.stringify(data) }),
  deleteScheduledReport: (id: number) => request<void>(`/scheduled-reports/${id}`, { method: "DELETE" }),
  deliverScheduledReport: (id: number, runId?: number) =>
    request<ScheduledReportDeliverResponse>(
      `/scheduled-reports/${id}/deliver${runId != null ? `?run_id=${runId}` : ""}`,
      { method: "POST" }
    ),
  runSummary: (runId: number) => request<ReportSummary>(`/reports/runs/${runId}/summary`),
  complianceTimeline: (params?: {
    job_id?: number;
    profile_id?: number;
    days?: number;
    date_from?: string;
    date_to?: string;
    limit?: number;
  }) => {
    const query = new URLSearchParams();
    if (params?.job_id != null) query.set("job_id", String(params.job_id));
    if (params?.profile_id != null) query.set("profile_id", String(params.profile_id));
    if (params?.days != null) query.set("days", String(params.days));
    if (params?.date_from) query.set("date_from", params.date_from);
    if (params?.date_to) query.set("date_to", params.date_to);
    if (params?.limit != null) query.set("limit", String(params.limit));
    const qs = query.toString();
    return request<ComplianceTimelinePoint[]>(`/reports/trends/compliance${qs ? `?${qs}` : ""}`);
  },
  complianceOperations: (params: { days?: number; date_from?: string; date_to?: string } = {}) => {
    const query = new URLSearchParams();
    if (params.days != null) query.set("days", String(params.days));
    if (params.date_from) query.set("date_from", params.date_from);
    if (params.date_to) query.set("date_to", params.date_to);
    const qs = query.toString();
    return request<ComplianceOpsOverview>(`/reports/trends/operations${qs ? `?${qs}` : ""}`);
  },
  downloadReportHtml: (runId: number, locale = "en") =>
    downloadFile(
      `/reports/runs/${runId}/report.html?locale=${encodeURIComponent(locale)}`,
      `report-${runId}.html`,
      locale
    ),
  downloadReportPdf: (runId: number, locale = "en", mode: "executive" | "full" = "executive") =>
    downloadFile(
      `/reports/runs/${runId}/report.pdf?locale=${encodeURIComponent(locale)}&mode=${mode}`,
      `report-${runId}-${mode}.pdf`,
      locale
    ),
  getReportArtifact: (artifactId: number) =>
    request<{
      id: number;
      job_run_id: number;
      kind: string;
      mode: string;
      locale: string;
      status: string;
      error_message?: string | null;
    }>(`/reports/artifacts/${artifactId}`),
  downloadReportArtifact: (artifactId: number, runId: number) =>
    downloadFile(`/reports/artifacts/${artifactId}/download`, `report-${runId}-pack.zip`),
  cveFeedStatus: () => request<CveFeedStatus>("/cve-feed"),
  replaceCveFeed: (payload: unknown) =>
    request<CveFeedStatus>("/cve-feed", { method: "PUT", body: JSON.stringify(payload) }),
  clearCveFeed: () => request<CveFeedStatus>("/cve-feed", { method: "DELETE" }),
  createCveFeedEntry: (payload: CveFeedEntryInput) =>
    request<CveFeedStatus>("/cve-feed/entries", { method: "POST", body: JSON.stringify(payload) }),
  updateCveFeedEntry: (id: number, payload: CveFeedEntryInput) =>
    request<CveFeedStatus>(`/cve-feed/entries/${id}`, { method: "PATCH", body: JSON.stringify(payload) }),
  deleteCveFeedEntry: (id: number) =>
    request<CveFeedStatus>(`/cve-feed/entries/${id}`, { method: "DELETE" }),
  downloadReportCsv: (
    runId: number,
    filters?: { status?: string; severity?: string; host_id?: number | string; rule?: string }
  ) =>
    downloadFile(
      `/reports/runs/${runId}/report.csv${buildQuery(filters)}`,
      `report-${runId}.csv`
    ),
  downloadReportSarif: (
    runId: number,
    filters?: { status?: string; severity?: string; host_id?: number | string; rule?: string }
  ) =>
    downloadFile(
      `/reports/runs/${runId}/report.sarif${buildQuery(filters)}`,
      `report-${runId}.sarif`
    ),
  downloadReportXlsx: (
    runId: number,
    filters?: { status?: string; severity?: string; host_id?: number | string; rule?: string }
  ) =>
    downloadFile(
      `/reports/runs/${runId}/report.xlsx${buildQuery(filters)}`,
      `report-${runId}.xlsx`
    ),
  downloadReportPack: async (runId: number, locale = "en") => {
    const headers: Record<string, string> = {
      ...(authToken ? { Authorization: `Bearer ${authToken}` } : {}),
      "Accept-Language": locale,
    };
    const path = `/reports/runs/${runId}/report.pack.zip?locale=${encodeURIComponent(locale)}`;
    const response = await fetch(`${API_BASE}${path}`, { headers });
    if (response.status === 202) {
      const artifact = (await response.json()) as { id: number; status: string };
      const deadline = Date.now() + 10 * 60 * 1000;
      while (Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, 2000));
        const status = await reportsApi.getReportArtifact(artifact.id);
        if (status.status === "ready") {
          await reportsApi.downloadReportArtifact(artifact.id, runId);
          return;
        }
        if (status.status === "failed") {
          throw new Error(status.error_message || "Pack build failed");
        }
      }
      throw new Error("Pack build timed out");
    }
    if (!response.ok) {
      const detail = await response.text();
      throw new ApiError(response.status, detail || `HTTP ${response.status}`);
    }
    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `report-${runId}-pack.zip`;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    URL.revokeObjectURL(url);
  },
  waivers: (params?: {
    profile_id?: number;
    host_id?: number;
    job_id?: number;
    status?: WaiverStatus;
    active_only?: boolean;
  }) =>
    (async () => {
      const items: ComplianceWaiver[] = [];
      let offset = 0;
      for (;;) {
        const page = await request<PaginatedResponse<ComplianceWaiver>>(
          `/waivers${buildQuery({
            profile_id: params?.profile_id,
            host_id: params?.host_id,
            job_id: params?.job_id,
            status: params?.status,
            active_only:
              params?.active_only == null ? undefined : params.active_only ? "true" : "false",
            offset,
            limit: 200,
          })}`
        );
        items.push(...page.items);
        offset += page.items.length;
        if (page.items.length === 0 || offset >= page.total) return items;
      }
    })(),
  waiversPage: (params?: {
    profile_id?: number;
    host_id?: number;
    job_id?: number;
    status?: WaiverStatus;
    active_only?: boolean;
    offset?: number;
    limit?: number;
  }) =>
    request<PaginatedResponse<ComplianceWaiver>>(
      `/waivers${buildQuery({
        profile_id: params?.profile_id,
        host_id: params?.host_id,
        job_id: params?.job_id,
        status: params?.status,
        active_only:
          params?.active_only == null ? undefined : params.active_only ? "true" : "false",
        offset: params?.offset ?? 0,
        limit: params?.limit ?? 50,
      })}`
    ),
  createWaiver: (data: {
    profile_id: number;
    rule_tech_name: string;
    rule_tech_names?: string[] | null;
    host_id?: number | null;
    job_id?: number | null;
    scope_site?: string | null;
    scope_environment?: string | null;
    scope_tag?: string | null;
    reason: string;
    change_ticket?: string | null;
    expires_at?: string | null;
    auto_approve?: boolean;
  }) => request<ComplianceWaiver>("/waivers", { method: "POST", body: JSON.stringify(data) }),
  approveWaiver: (id: number, changeTicket?: string | null) =>
    request<ComplianceWaiver>(`/waivers/${id}/approve`, {
      method: "POST",
      body: JSON.stringify({ change_ticket: changeTicket?.trim() || null }),
    }),
  rejectWaiver: (id: number, reason?: string) =>
    request<ComplianceWaiver>(`/waivers/${id}/reject`, {
      method: "POST",
      body: JSON.stringify({ reason: reason ?? null }),
    }),
  bulkApproveWaivers: (waiverIds: number[], changeTicket?: string | null) =>
    request<WaiversBulkActionResult>("/waivers/bulk/approve", {
      method: "POST",
      body: JSON.stringify({
        waiver_ids: waiverIds,
        change_ticket: changeTicket?.trim() || null,
      }),
    }),
  bulkRejectWaivers: (waiverIds: number[], reason?: string | null) =>
    request<WaiversBulkActionResult>("/waivers/bulk/reject", {
      method: "POST",
      body: JSON.stringify({
        waiver_ids: waiverIds,
        reason: reason?.trim() || null,
      }),
    }),
  revokeWaiver: (id: number) =>
    request<ComplianceWaiver>(`/waivers/${id}/revoke`, { method: "POST" }),
  reopenWaiver: (id: number) =>
    request<ComplianceWaiver>(`/waivers/${id}/reopen`, { method: "POST" }),
  deleteWaiver: (id: number) => request<void>(`/waivers/${id}`, { method: "DELETE" }),
  renewWaiver: (id: number, expiresAt: string) =>
    request<ComplianceWaiver>(`/waivers/${id}/renew`, {
      method: "POST",
      body: JSON.stringify({ expires_at: expiresAt }),
    }),
  waiverHistory: (id: number) => request<WaiverHistoryEntry[]>(`/waivers/${id}/history`),
  downloadWaiversCsv: (params?: { profile_id?: number; host_id?: number; status?: string }) =>
    downloadFile(`/waivers/export.csv${buildQuery(params ?? {})}`, "waivers.csv"),
  downloadWaiversPdf: (params?: { profile_id?: number; host_id?: number; status?: string }) =>
    downloadFile(`/waivers/export.pdf${buildQuery(params ?? {})}`, "waivers.pdf"),
  findingCampaigns: async () => {
    const items: FindingCampaign[] = [];
    let offset = 0;
    for (;;) {
      const page = await request<PaginatedResponse<FindingCampaign>>(
        `/finding-campaigns${buildQuery({ offset, limit: 200 })}`
      );
      items.push(...page.items);
      offset += page.items.length;
      if (page.items.length === 0 || offset >= page.total) return items;
    }
  },
  findingCampaignsPage: (offset = 0, limit = 50) =>
    request<PaginatedResponse<FindingCampaign>>(`/finding-campaigns${buildQuery({ offset, limit })}`),
  createFindingCampaign: (data: {
    profile_id: number;
    rule_tech_name: string;
    scope_site?: string | null;
    scope_environment?: string | null;
    scope_tags?: string[];
  }) => request<FindingCampaign>("/finding-campaigns", { method: "POST", body: JSON.stringify(data) }),
  updateFindingCampaign: (
    id: number,
    data: {
      status?: FindingCampaignStatus;
      scope_site?: string | null;
      scope_environment?: string | null;
      scope_tags?: string[] | null;
    },
  ) => request<FindingCampaign>(`/finding-campaigns/${id}`, { method: "PATCH", body: JSON.stringify(data) }),
  deleteFindingCampaign: (id: number) =>
    request<void>(`/finding-campaigns/${id}`, { method: "DELETE" }),
  remediateFindingCampaign: (id: number, change_ticket?: string | null) =>
    request<FindingCampaignRemediateResult>(`/finding-campaigns/${id}/remediate`, {
      method: "POST",
      body: JSON.stringify({ change_ticket: change_ticket ?? null }),
    }),
};
