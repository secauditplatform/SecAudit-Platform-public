import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import "../components/table-filters.css";
import { useEffect, useMemo, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { api, type DiffRow, type DriftChange, type CheckResult, type JobRun } from "../api/client";
import { CveFeedPanel } from "../components/CveFeedPanel";
import { FindingCampaignsPanel } from "../components/FindingCampaignsPanel";
import { ScheduledReportsPanel } from "../components/ScheduledReportsPanel";
import { ReportsRunsPanel } from "../components/ReportsRunsPanel";
import { RemediationWorkflowPanel } from "../components/RemediationWorkflowPanel";
import { CheckDistributionInsight, ComplianceSummaryInsight } from "../components/InsightSummary";
import { ReportCheckDetails, type CheckResultFilterState, type CheckSortKey } from "../components/ReportCheckDetails";
import { DEFAULT_PAGE_SIZE } from "../components/ui/Pagination";
import { Badge } from "../components/ui/Badge";
import { Button } from "../components/ui/Button";
import { EmptyState } from "../components/ui/EmptyState";
import { IconCheck } from "../components/ui/Icons";
import { PageHeader } from "../components/ui/PageHeader";
import { Panel } from "../components/ui/Panel";
import { Spinner } from "../components/ui/Spinner";
import { useToast } from "../components/ui/Toast";
import { useAuth } from "../auth/AuthProvider";
import { useTranslation } from "../i18n/I18nProvider";
import { useConfirm } from "../components/ui/ConfirmDialog";

import { checkStatusVariant, driftChangeVariant } from "../utils/statusVariant";
import { findCheckResultHostId, parseRunId } from "../utils/reportDeepLink";
import { qk } from "../api/queryKeys";


function defaultBaselineRunId(
  jobRuns: JobRun[],
  currentRunId: number,
  jobBaselineRunId: number | null | undefined
): number | null {
  const completed = jobRuns
    .filter((run) => run.status === "completed" && !run.is_partial && run.id !== currentRunId)
    .sort((a, b) => (b.finished_at ?? "").localeCompare(a.finished_at ?? ""));

  if (jobBaselineRunId != null && jobBaselineRunId !== currentRunId) {
    return jobBaselineRunId;
  }
  return completed[0]?.id ?? null;
}

const DRIFT_CHANGE_KEYS: DriftChange[] = ["improved", "regressed", "unchanged", "new", "removed"];

function runStatusLabel(t: (key: string) => string, status: string): string {
  const key = `runStatus.${status}` as const;
  const translated = t(key);
  return translated === key ? status : translated;
}

function formatRunDuration(startedAt?: string, finishedAt?: string): string | null {
  if (!startedAt || !finishedAt) return null;
  const ms = new Date(finishedAt).getTime() - new Date(startedAt).getTime();
  if (!Number.isFinite(ms) || ms < 0) return null;
  const seconds = Math.round(ms / 1000);
  if (seconds < 60) return `${seconds}s`;
  const minutes = Math.floor(seconds / 60);
  const rest = seconds % 60;
  return rest > 0 ? `${minutes}m ${rest}s` : `${minutes}m`;
}

export function ReportsPage() {
  const { t, locale, dateLocale } = useTranslation();
  const { canOperate, canAccessRemediation } = useAuth();
  const canManageScheduledReports = canOperate;
  const { prompt } = useConfirm();
  const toast = useToast();
  const queryClient = useQueryClient();
  const [searchParams, setSearchParams] = useSearchParams();
  const reportPanelRef = useRef<HTMLDivElement>(null);
  const checkDetailsRef = useRef<HTMLDivElement>(null);
  const [checkHostFilter, setCheckHostFilter] = useState("all");
  const [checkRuleFilter, setCheckRuleFilter] = useState("");
  const [checkStatusFilter, setCheckStatusFilter] = useState("all");
  const [checkSeverityFilter, setCheckSeverityFilter] = useState("all");
  const [checkMessageFilter, setCheckMessageFilter] = useState("");
  const [checksPage, setChecksPage] = useState(1);
  const [checksSort, setChecksSort] = useState<{ key: CheckSortKey; direction: "asc" | "desc" }>({
    key: "host",
    direction: "asc",
  });
  const [downloadError, setDownloadError] = useState<string | null>(null);
  const [downloading, setDownloading] = useState<"html" | "pdf" | "csv" | "sarif" | "xlsx" | "pack" | null>(null);
  const [compareBaselineRunId, setCompareBaselineRunId] = useState<number | null>(null);
  const [driftChangeFilter, setDriftChangeFilter] = useState("all");
  const [driftHostFilter, setDriftHostFilter] = useState("all");
  const [driftRuleFilter, setDriftRuleFilter] = useState("");
  const [multiCompareIds, setMultiCompareIds] = useState<number[]>([]);
  const [multiCompareActive, setMultiCompareActive] = useState(false);
  const [multiCompareSeverityFilter, setMultiCompareSeverityFilter] = useState("all");
  const [multiCompareRuleFilter, setMultiCompareRuleFilter] = useState("");

  const urlRunId = parseRunId(searchParams.get("run"));
  const urlHost = (searchParams.get("host") || "").trim();
  const urlHostId = (searchParams.get("host_id") || "").trim();
  const urlFocusChecks = searchParams.get("focus") === "checks";
  const [selectedRunId, setSelectedRunId] = useState<number | null>(urlRunId);

  const runs = useQuery({
    queryKey: qk.of("job-runs", "reports-detail", 200),
    queryFn: ({ signal }) => api.jobRuns({ offset: 0, limit: 200, signal }),
    refetchInterval: 15000,
  });
  const jobs = useQuery({ queryKey: qk.of("jobs"), queryFn: () => api.jobs() });
  const jobNameById = useMemo(() => {
    const map = new Map<number, string>();
    jobs.data?.forEach((j) => map.set(j.id, j.name));
    return map;
  }, [jobs.data]);

  const runsTotal = runs.data?.total ?? runs.data?.items?.length ?? 0;

  useEffect(() => {
    if (urlRunId != null) {
      setSelectedRunId(urlRunId);
    }
  }, [urlRunId]);

  const activeRunId = selectedRunId;

  const selectRun = (runId: number) => {
    setSelectedRunId(runId);
    setSearchParams({ run: String(runId) }, { replace: true });
    requestAnimationFrame(() => {
      reportPanelRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
    });
  };

  const summary = useQuery({
    queryKey: qk.of("summary", activeRunId),
    queryFn: () => api.runSummary(activeRunId!),
    enabled: activeRunId !== null,
  });

  const detail = useQuery({
    queryKey: qk.of("run-detail", activeRunId),
    queryFn: () => api.getJobRun(activeRunId!, { include_results: false }),
    enabled: activeRunId !== null,
  });

  const runHosts = useQuery({
    queryKey: qk.of("run-hosts", activeRunId),
    queryFn: () => api.runHosts(activeRunId!),
    enabled: activeRunId !== null,
  });

  const resultHostIds = useMemo(
    () => [...new Set((runHosts.data ?? []).map((row) => row.host_id))].sort((a, b) => a - b),
    [runHosts.data],
  );
  const hosts = useQuery({
    queryKey: qk.of("hosts", "reports-labels", resultHostIds),
    queryFn: () => api.hosts({ ids: resultHostIds }),
    enabled: resultHostIds.length > 0,
  });

  const hostLabelById = useMemo(() => {
    const map = new Map<number, string>();
    hosts.data?.items?.forEach((host) => {
      const label = (host.name || host.hostname || "").trim();
      if (label) map.set(host.id, label);
    });
    runHosts.data?.forEach((row) => {
      const label = row.host_name?.trim();
      if (label) map.set(row.host_id, label);
    });
    return map;
  }, [hosts.data, runHosts.data]);

  const hostLabel = (hostId: number) => hostLabelById.get(hostId) ?? `#${hostId}`;

  const deleteRunMutation = useMutation({
    mutationFn: api.deleteJobRun,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: qk.of("job-runs") });
      setSelectedRunId(null);
      setSearchParams({}, { replace: true });
      toast.success(t("toast.jobRunDeleted"));
    },
    onError: (err) => toast.error(err instanceof Error ? err.message : t("toast.genericError")),
  });

  const handleDeleteRun = (run: JobRun) => {
    if (run.status === "pending" || run.status === "running") {
      toast.error(t("reports.stopFirst"));
      return;
    }
    deleteRunMutation.mutate(run.id);
  };

  const handleDownload = async (format: "html" | "pdf" | "csv" | "sarif" | "xlsx" | "pack") => {
    if (activeRunId == null) return;
    setDownloadError(null);
    setDownloading(format);
    try {
      if (format === "html") {
        await api.downloadReportHtml(activeRunId, locale);
      } else if (format === "pdf") {
        await api.downloadReportPdf(activeRunId, locale);
      } else if (format === "pack") {
        await api.downloadReportPack(activeRunId, locale);
      } else {
        const filters = {
          status: checkStatusFilter !== "all" ? checkStatusFilter : undefined,
          severity: checkSeverityFilter !== "all" ? checkSeverityFilter : undefined,
          host_id: checkHostFilter !== "all" ? checkHostFilter : undefined,
          rule: checkRuleFilter.trim() || undefined,
        };
        if (format === "sarif") await api.downloadReportSarif(activeRunId, filters);
        else if (format === "xlsx") await api.downloadReportXlsx(activeRunId, filters);
        else await api.downloadReportCsv(activeRunId, filters);
      }
    } catch (err) {
      setDownloadError(err instanceof Error ? err.message : t("reports.downloadError"));
    } finally {
      setDownloading(null);
    }
  };

  const selectedRun =
    runs.data?.items?.find((run) => run.id === activeRunId) ??
    (detail.data && detail.data.id === activeRunId ? detail.data : undefined);
  const selectedJobName = selectedRun
    ? (jobNameById.get(selectedRun.job_id) ?? `Job #${selectedRun.job_id}`)
    : null;

  const sameJobRuns = useMemo(() => {
    if (!selectedRun || !runs.data?.items) return [];
    return runs.data.items.filter((run) => run.job_id === selectedRun.job_id);
  }, [selectedRun, runs.data]);

  const completedSameJobRuns = useMemo(
    () =>
      sameJobRuns
        .filter((run) => run.status === "completed" && run.id !== activeRunId)
        .sort((a, b) => (b.finished_at ?? "").localeCompare(a.finished_at ?? "")),
    [sameJobRuns, activeRunId]
  );

  const jobBaseline = useQuery({
    queryKey: qk.of("job-baseline", selectedRun?.job_id),
    queryFn: () => api.getJobBaseline(selectedRun!.job_id),
    enabled: selectedRun != null,
  });

  useEffect(() => {
    if (activeRunId == null) {
      setCompareBaselineRunId(null);
      return;
    }
    setCompareBaselineRunId(
      defaultBaselineRunId(sameJobRuns, activeRunId, jobBaseline.data?.baseline_run_id)
    );
    setDriftChangeFilter("all");
    setDriftHostFilter("all");
    setDriftRuleFilter("");
  }, [activeRunId, sameJobRuns, jobBaseline.data?.baseline_run_id]);

  const drift = useQuery({
    queryKey: qk.of("run-diff", compareBaselineRunId, activeRunId),
    queryFn: () => api.getRunsDiff(compareBaselineRunId!, activeRunId!),
    enabled: activeRunId != null && compareBaselineRunId != null && activeRunId !== compareBaselineRunId,
  });

  const setBaselineMutation = useMutation({
    mutationFn: (runId: number) => api.setJobBaseline(selectedRun!.job_id, runId),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: qk.of("job-baseline", selectedRun?.job_id) });
      toast.success(t("reports.baselineSet"));
    },
    onError: (err) => toast.error(err instanceof Error ? err.message : t("toast.genericError")),
  });

  const selectedJob = useMemo(() => {
    if (!selectedRun || !jobs.data) return null;
    return jobs.data.find((job) => job.id === selectedRun.job_id) ?? null;
  }, [selectedRun, jobs.data]);

  const profileId = selectedJob?.profile_id ?? null;

  const profileRules = useQuery({
    queryKey: qk.of("profile-rules", profileId),
    queryFn: () => api.getProfileRules(profileId!),
    enabled: profileId != null && activeRunId != null,
  });

  useEffect(() => {
    if (!urlHost && !urlHostId) {
      setCheckHostFilter("all");
    }
    setCheckRuleFilter("");
    setCheckStatusFilter("all");
    setCheckSeverityFilter("all");
    setCheckMessageFilter("");
    setChecksPage(1);
    setChecksSort({ key: "host", direction: "asc" });
    setMultiCompareIds(activeRunId != null ? [activeRunId] : []);
    setMultiCompareActive(false);
    setMultiCompareSeverityFilter("all");
    setMultiCompareRuleFilter("");
  }, [activeRunId, urlHost, urlHostId]);

  useEffect(() => {
    if (!urlHost && !urlHostId) return;
    if (!runHosts.data?.length) return;
    const matchedHostId = findCheckResultHostId(runHosts.data, hostLabelById, {
      hostId: urlHostId,
      host: urlHost,
    });
    if (matchedHostId != null) {
      setCheckHostFilter(String(matchedHostId));
    }
  }, [urlHost, urlHostId, runHosts.data, hostLabelById]);

  useEffect(() => {
    if (urlRunId == null || activeRunId !== urlRunId) return;
    if (urlFocusChecks) {
      if (!detail.data) return;
      const target = checkDetailsRef.current;
      if (!target) return;
      requestAnimationFrame(() => {
        target.scrollIntoView({ behavior: "smooth", block: "start" });
      });
      return;
    }
    const target = reportPanelRef.current;
    if (!target) return;
    requestAnimationFrame(() => {
      target.scrollIntoView({ behavior: "smooth", block: "start" });
    });
  }, [urlRunId, activeRunId, urlFocusChecks, detail.data, checkHostFilter]);

  const results = useQuery({
    queryKey: qk.of(
      "run-results",
      activeRunId,
      checksPage,
      checkHostFilter,
      checkRuleFilter,
      checkStatusFilter,
      checkSeverityFilter,
      checkMessageFilter,
      checksSort,
    ),
    queryFn: () =>
      api.getJobRunResults(activeRunId!, {
        offset: (checksPage - 1) * DEFAULT_PAGE_SIZE,
        limit: DEFAULT_PAGE_SIZE,
        host_id: checkHostFilter !== "all" ? Number(checkHostFilter) : undefined,
        rule: checkRuleFilter.trim() || undefined,
        status: checkStatusFilter !== "all" ? checkStatusFilter : undefined,
        severity: checkSeverityFilter !== "all" ? checkSeverityFilter : undefined,
        message: checkMessageFilter.trim() || undefined,
        sort: checksSort.key,
        order: checksSort.direction,
      }),
    enabled: activeRunId !== null,
  });

  const checkFilters: CheckResultFilterState = {
    host: checkHostFilter,
    rule: checkRuleFilter,
    status: checkStatusFilter,
    severity: checkSeverityFilter,
    message: checkMessageFilter,
  };

  const patchCheckFilters = (patch: Partial<CheckResultFilterState>) => {
    if (patch.host !== undefined) setCheckHostFilter(patch.host);
    if (patch.rule !== undefined) setCheckRuleFilter(patch.rule);
    if (patch.status !== undefined) setCheckStatusFilter(patch.status);
    if (patch.severity !== undefined) setCheckSeverityFilter(patch.severity);
    if (patch.message !== undefined) setCheckMessageFilter(patch.message);
    setChecksPage(1);
  };

  const clearCheckFilters = () => {
    setCheckHostFilter("all");
    setCheckRuleFilter("");
    setCheckStatusFilter("all");
    setCheckSeverityFilter("all");
    setCheckMessageFilter("");
    setChecksPage(1);
  };

  const toggleChecksSort = (key: CheckSortKey) => {
    setChecksSort((prev) =>
      prev.key === key ? { key, direction: prev.direction === "asc" ? "desc" : "asc" } : { key, direction: "asc" }
    );
    setChecksPage(1);
  };

  const requestWaiver = (row: CheckResult) => {
    if (profileId == null || selectedRun == null) return;
    void (async () => {
      const reason = await prompt({
        title: t("waivers.requestTitle"),
        subtitle: row.rule_tech_name,
        message: t("waivers.requestMessage"),
        label: t("waivers.reason"),
        placeholder: t("waivers.reasonPlaceholder"),
        confirmLabel: t("reports.requestWaiver"),
      });
      if (!reason) return;
      const changeTicket = await prompt({
        title: t("waivers.changeTicketPrompt"),
        subtitle: row.rule_tech_name,
        message: t("waivers.changeTicketMessage"),
        label: t("waivers.changeTicket"),
        placeholder: t("waivers.changeTicketPlaceholder"),
        confirmLabel: t("common.save"),
        required: false,
      });
      try {
        await api.createWaiver({
          profile_id: profileId,
          rule_tech_name: row.rule_tech_name,
          host_id: row.host_id,
          job_id: selectedRun.job_id,
          reason,
          change_ticket: changeTicket?.trim() || null,
        });
        toast.success(t("waivers.requested"));
        queryClient.invalidateQueries({ queryKey: qk.of("waivers") });
        queryClient.invalidateQueries({ queryKey: qk.of("run-detail", activeRunId) });
        queryClient.invalidateQueries({ queryKey: qk.of("summary", activeRunId) });
      } catch (err) {
        toast.error(err instanceof Error ? err.message : t("toast.genericError"));
      }
    })();
  };

  const multiCompareCandidates = useMemo(
    () =>
      sameJobRuns
        .filter((run) => run.status === "completed")
        .sort((a, b) => (b.finished_at ?? "").localeCompare(a.finished_at ?? "")),
    [sameJobRuns]
  );

  const multiCompareQuery = useQuery({
    queryKey: qk.of("runs-compare", [...multiCompareIds].sort((a, b) => a - b).join(",")),
    queryFn: () => api.getRunsCompare(multiCompareIds),
    enabled: multiCompareActive && multiCompareIds.length >= 2 && multiCompareIds.length <= 8,
    retry: false,
  });

  const filteredMultiRows = useMemo(() => {
    const rows = multiCompareQuery.data?.rows ?? [];
    const ruleQuery = multiCompareRuleFilter.trim().toLowerCase();
    return rows.filter((row) => {
      if (
        multiCompareSeverityFilter !== "all" &&
        (row.severity || "unknown").toLowerCase() !== multiCompareSeverityFilter.toLowerCase()
      ) {
        return false;
      }
      if (ruleQuery && !row.rule_tech_name.toLowerCase().includes(ruleQuery)) return false;
      return true;
    });
  }, [multiCompareQuery.data, multiCompareSeverityFilter, multiCompareRuleFilter]);

  const toggleMultiCompareId = (runId: number) => {
    setMultiCompareIds((prev) => {
      if (prev.includes(runId)) return prev.filter((id) => id !== runId);
      if (prev.length >= 8) return prev;
      return [...prev, runId];
    });
  };

  useEffect(() => {
    setMultiCompareActive(multiCompareIds.length >= 2 && multiCompareIds.length <= 8);
  }, [multiCompareIds]);

  const handleMultiCompareCsv = async () => {
    if (multiCompareIds.length < 2) return;
    setDownloadError(null);
    try {
      await api.downloadRunsCompareCsv(multiCompareIds);
    } catch (err) {
      setDownloadError(err instanceof Error ? err.message : t("reports.downloadError"));
    }
  };

  const multiCompareCanExport = multiCompareIds.length >= 2;
  const multiSelectedLabel = t("reports.multiCompareSelected", {
    count: multiCompareIds.length,
    max: 8,
  });
  const multiCompareHasActiveFilters =
    multiCompareSeverityFilter !== "all" || multiCompareRuleFilter.trim() !== "";

  const clearMultiCompareFilters = () => {
    setMultiCompareSeverityFilter("all");
    setMultiCompareRuleFilter("");
  };

  const driftHostOptions = useMemo(() => {
    if (!drift.data) return [];
    return [...new Set(drift.data.items.map((row) => row.host_id))].sort((a, b) => a - b);
  }, [drift.data]);

  const filteredDriftItems = useMemo((): DiffRow[] => {
    if (!drift.data) return [];
    const ruleQuery = driftRuleFilter.trim().toLowerCase();
    return drift.data.items.filter((row) => {
      if (driftChangeFilter !== "all" && row.change !== driftChangeFilter) return false;
      if (driftHostFilter !== "all" && String(row.host_id) !== driftHostFilter) return false;
      if (ruleQuery && !row.rule_tech_name.toLowerCase().includes(ruleQuery)) return false;
      return true;
    });
  }, [drift.data, driftChangeFilter, driftHostFilter, driftRuleFilter]);

  const hasActiveDriftFilters =
    driftChangeFilter !== "all" || driftHostFilter !== "all" || driftRuleFilter.trim() !== "";

  const clearDriftFilters = () => {
    setDriftChangeFilter("all");
    setDriftHostFilter("all");
    setDriftRuleFilter("");
  };

  const handleDriftCardClick = (change: DriftChange) => {
    setDriftChangeFilter((current) => (current === change ? "all" : change));
    document.getElementById("drift-table")?.scrollIntoView({ behavior: "smooth", block: "start" });
  };

  const showDriftSection =
    activeRunId != null && compareBaselineRunId != null && activeRunId !== compareBaselineRunId;

  return (
    <>
      <PageHeader title={t("reports.title")} description={t("reports.description")} />

      <CveFeedPanel />

      {(canManageScheduledReports || canOperate) && (
        <Panel title={t("scheduledReports.title")} description={t("scheduledReports.description")} noPadding>
          <ScheduledReportsPanel canManage={canManageScheduledReports} />
        </Panel>
      )}

      {canAccessRemediation && (
        <Panel title={t("campaigns.title")} description={t("campaigns.description")}>
          <FindingCampaignsPanel canOperate={canOperate} />
        </Panel>
      )}

      <Panel title={t("reports.runs")} noPadding>
        <ReportsRunsPanel
          selectedRunId={activeRunId}
          onSelectComplianceRun={selectRun}
          onDeleteComplianceRun={handleDeleteRun}
          canOperate={canOperate}
          canAccessRemediation={canAccessRemediation}
          deletePending={deleteRunMutation.isPending}
        />
      </Panel>

      {!activeRunId && runsTotal > 0 && (
        <Panel title={t("reports.report")}>
          <EmptyState title={t("reports.selectRun")} description={t("reports.selectRunDesc")} />
        </Panel>
      )}

      {activeRunId && (
        <div ref={reportPanelRef}>
          <Panel
            title={t("reports.reportForRun", { id: activeRunId })}
            toolbar={
              <div className="pf-report-toolbar">
                <Button variant="secondary" className="pf-btn--sm" onClick={() => handleDownload("html")} disabled={downloading !== null}>
                  {downloading === "html" ? t("reports.downloading") : t("reports.downloadHtml")}
                </Button>
                <Button variant="secondary" className="pf-btn--sm" onClick={() => handleDownload("pdf")} disabled={downloading !== null}>
                  {downloading === "pdf" ? t("reports.downloading") : t("reports.downloadExecutivePdf")}
                </Button>
                <Button variant="secondary" className="pf-btn--sm" onClick={() => handleDownload("csv")} disabled={downloading !== null}>
                  {downloading === "csv" ? t("reports.downloading") : t("reports.downloadCsv")}
                </Button>
                <Button variant="secondary" className="pf-btn--sm" onClick={() => handleDownload("sarif")} disabled={downloading !== null}>
                  {downloading === "sarif" ? t("reports.downloading") : t("reports.downloadSarif")}
                </Button>
                <Button variant="secondary" className="pf-btn--sm" onClick={() => handleDownload("xlsx")} disabled={downloading !== null}>
                  {downloading === "xlsx" ? t("reports.downloading") : t("reports.downloadXlsx")}
                </Button>
                <Button variant="secondary" className="pf-btn--sm" onClick={() => handleDownload("pack")} disabled={downloading !== null}>
                  {downloading === "pack" ? t("reports.packBuilding") : t("reports.downloadPack")}
                </Button>
                {canOperate && selectedRun?.status === "completed" && !selectedRun.is_partial && (
                  <Button
                    variant="secondary"
                    className="pf-btn--sm"
                    onClick={() => setBaselineMutation.mutate(activeRunId)}
                    disabled={setBaselineMutation.isPending}
                  >
                    {t("reports.setAsBaseline")}
                  </Button>
                )}
              </div>
            }
          >
            {selectedRun && (
              <div className="pf-report-run-meta">
                <div className="pf-report-run-meta__main">
                  <span className="pf-insight-compliance__meta-label">{t("reports.jobLabel")}</span>
                  <div className="pf-report-run-meta__row">
                    <span className="pf-report-run-meta__job">{selectedJobName}</span>
                    <Badge variant={checkStatusVariant(selectedRun.status)}>
                      {runStatusLabel(t, selectedRun.status)}
                    </Badge>
                    {selectedRun.is_partial && (
                      <span title={t("jobs.partialRunHint", { id: selectedRun.source_run_id ?? "—" })}>
                        <Badge variant="warning">{t("jobs.partialRunBadge")}</Badge>
                      </span>
                    )}
                    {summary.data?.ingress ? (
                      <Badge
                        variant={
                          summary.data.ingress === "collector_signed"
                            ? "success"
                            : summary.data.ingress === "collector_token"
                              ? "info"
                              : "warning"
                        }
                      >
                        {t(
                          summary.data.ingress === "collector_signed"
                            ? "reports.ingressSigned"
                            : summary.data.ingress === "collector_token"
                              ? "reports.ingressToken"
                              : "reports.ingressUnverified"
                        )}
                      </Badge>
                    ) : null}
                  </div>
                  <p className="pf-report-run-meta__times">
                    {t("reports.started")}:{" "}
                    {selectedRun.started_at
                      ? new Date(selectedRun.started_at).toLocaleString(dateLocale)
                      : t("common.dash")}
                    {" · "}
                    {t("reports.finished")}:{" "}
                    {selectedRun.finished_at
                      ? new Date(selectedRun.finished_at).toLocaleString(dateLocale)
                      : t("common.dash")}
                    {selectedRun.is_partial && selectedRun.host_ids?.length
                      ? ` · ${t("jobs.hostsCol")}: ${selectedRun.host_ids.length}`
                      : null}
                  </p>
                </div>
              </div>
            )}

            {downloadError && <div className="pf-alert pf-alert--error">{downloadError}</div>}

            {selectedRun?.error_message && (
              <div className="pf-alert pf-alert--warning">{selectedRun.error_message}</div>
            )}

            {summary.isLoading && (
              <div className="pf-dashboard-empty pf-dashboard-empty--centered">
                <Spinner />
              </div>
            )}
            {summary.isError && <div className="pf-alert pf-alert--error">{t("reports.summaryError")}</div>}
          </Panel>

          {summary.data && (
            <div className="pf-dashboard-grid pf-dashboard-grid--insights pf-report-insight-grid">
              <Panel title={t("dashboard.compliance")} className="pf-dashboard-panel pf-dashboard-panel--insight">
                <ComplianceSummaryInsight
                  summary={summary.data}
                  complianceLevelLabel={t("dashboard.complianceLevel")}
                  metaLabel={t("reports.report")}
                  runId={activeRunId}
                  jobName={selectedJobName}
                  totalChecksLabel={t("dashboard.totalChecks", { count: summary.data.total_checks })}
                />
              </Panel>

              <Panel title={t("reports.checkDistribution")} className="pf-dashboard-panel pf-dashboard-panel--insight">
                <CheckDistributionInsight
                  summary={summary.data}
                  totalLabel={t("reports.totalChecks")}
                  barAriaLabel={t("reports.checkDistribution")}
                />
              </Panel>
            </div>
          )}

          {summary.data && Object.keys(summary.data.script_hashes ?? {}).length > 0 ? (
            <Panel title={t("reports.executedScripts")}>
              <div className="pf-form__hint" style={{ display: "grid", gap: "0.35rem" }}>
                {Object.entries(summary.data.script_hashes ?? {}).map(([file, sha]) => (
                  <div key={file} className="pf-table__mono" style={{ fontSize: "0.78rem" }}>
                    {file} · {sha.slice(0, 12)}
                  </div>
                ))}
              </div>
            </Panel>
          ) : null}
          {canAccessRemediation && selectedRun && activeRunId != null ? (
            <RemediationWorkflowPanel
              runId={activeRunId}
              jobId={selectedRun.job_id}
              runStatus={selectedRun.status}
              canOperate={canAccessRemediation}
              profileRules={profileRules.data}
              onReauditComplete={(reauditRunId) => {
                if (activeRunId != null) {
                  setCompareBaselineRunId(activeRunId);
                }
                setSelectedRunId(reauditRunId);
                setSearchParams({ run: String(reauditRunId) });
              }}
            />
          ) : null}
        </div>
      )}

      {showDriftSection && (
        <Panel
          title={t("reports.driftTitle")}
          toolbar={
            <div className="pf-report-toolbar">
              <label className="pf-drift-baseline-picker" htmlFor="drift-baseline-select">
                <span className="pf-drift-baseline-picker__label">{t("reports.compareTo")}</span>
                <select
                  id="drift-baseline-select"
                  className="pf-select"
                  value={compareBaselineRunId ?? ""}
                  onChange={(event) => setCompareBaselineRunId(Number(event.target.value))}
                >
                  {jobBaseline.data?.baseline_run_id != null &&
                    jobBaseline.data.baseline_run_id !== activeRunId && (
                      <option value={jobBaseline.data.baseline_run_id}>
                        {t("reports.jobBaseline", { id: jobBaseline.data.baseline_run_id })}
                      </option>
                    )}
                  {completedSameJobRuns.map((run) => (
                    <option key={run.id} value={run.id}>
                      {t("reports.runOption", { id: run.id })}
                    </option>
                  ))}
                </select>
              </label>
            </div>
          }
        >
          {drift.isLoading && (
            <div className="pf-dashboard-empty pf-dashboard-empty--centered">
              <Spinner />
            </div>
          )}
          {drift.isError && <div className="pf-alert pf-alert--error">{t("reports.driftError")}</div>}
          {drift.data && (
            <>
              <div className="pf-drift-summary-meta">
                <span>
                  {t("reports.complianceDelta")}:{" "}
                  <strong
                    className={
                      drift.data.summary.compliance_delta > 0
                        ? "pf-drift-delta--positive"
                        : drift.data.summary.compliance_delta < 0
                          ? "pf-drift-delta--negative"
                          : undefined
                    }
                  >
                    {drift.data.summary.compliance_delta > 0 ? "+" : ""}
                    {drift.data.summary.compliance_delta}%
                  </strong>
                </span>
                <span className="pf-drift-summary-meta__sep">·</span>
                <span>
                  {t("reports.leftCompliance", {
                    percent: drift.data.summary.left_compliance_percent,
                  })}
                </span>
                <span className="pf-drift-summary-meta__sep">·</span>
                <span>
                  {t("reports.rightCompliance", {
                    percent: drift.data.summary.right_compliance_percent,
                  })}
                </span>
                {drift.data.summary.closed_fail_percent != null ? (
                  <>
                    <span className="pf-drift-summary-meta__sep">·</span>
                    <span>
                      {t("reports.closedFailPercent", {
                        percent: drift.data.summary.closed_fail_percent,
                        closed: drift.data.summary.closed_failed ?? 0,
                        baseline: drift.data.summary.baseline_failed ?? 0,
                      })}
                    </span>
                  </>
                ) : null}
              </div>

              <div className="pf-drift-cards">
                {DRIFT_CHANGE_KEYS.map((change) => {
                  const count = drift.data.summary[change];
                  const isClickable = count > 0;
                  return (
                    <button
                      key={change}
                      type="button"
                      className={`pf-drift-card pf-drift-card--${change}${isClickable ? " pf-drift-card--clickable" : ""}${driftChangeFilter === change ? " pf-drift-card--active" : ""}`}
                      onClick={isClickable ? () => handleDriftCardClick(change) : undefined}
                      disabled={!isClickable}
                    >
                      <span className="pf-drift-card__count">{count}</span>
                      <span className="pf-drift-card__label">{t(`reports.drift.${change}`)}</span>
                    </button>
                  );
                })}
              </div>
            </>
          )}
        </Panel>
      )}

      {showDriftSection && drift.data && (
        <div id="drift-table">
        <Panel title={t("reports.driftDetails")} noPadding>
          <div className="pf-filters">
            <div className="pf-filters__grid pf-filters__grid--checks">
              <div className="pf-filters__group">
                <label htmlFor="drift-filter-change">{t("reports.driftChange")}</label>
                <select
                  id="drift-filter-change"
                  className="pf-select"
                  value={driftChangeFilter}
                  onChange={(event) => setDriftChangeFilter(event.target.value)}
                >
                  <option value="all">{t("reports.allDriftChanges")}</option>
                  {DRIFT_CHANGE_KEYS.map((change) => (
                    <option key={change} value={change}>
                      {t(`reports.drift.${change}`)}
                    </option>
                  ))}
                </select>
              </div>
              <div className="pf-filters__group">
                <label htmlFor="drift-filter-host">{t("reports.hostId")}</label>
                <select
                  id="drift-filter-host"
                  className="pf-select"
                  value={driftHostFilter}
                  onChange={(event) => setDriftHostFilter(event.target.value)}
                >
                  <option value="all">{t("reports.allHosts")}</option>
                  {driftHostOptions.map((hostId) => (
                    <option key={hostId} value={String(hostId)}>
                      {hostId}
                    </option>
                  ))}
                </select>
              </div>
              <div className="pf-filters__group">
                <label htmlFor="drift-filter-rule">{t("reports.rule")}</label>
                <input
                  id="drift-filter-rule"
                  className="pf-input"
                  type="search"
                  value={driftRuleFilter}
                  onChange={(event) => setDriftRuleFilter(event.target.value)}
                  placeholder={t("reports.filterRulePlaceholder")}
                />
              </div>
            </div>
            <div className="pf-filters__footer">
              <p className="pf-filters__summary">
                {hasActiveDriftFilters
                  ? t("reports.filterResultsActive", {
                      count: filteredDriftItems.length,
                      total: drift.data.items.length,
                    })
                  : t("reports.filterShown", {
                      count: filteredDriftItems.length,
                      total: drift.data.items.length,
                    })}
              </p>
              {hasActiveDriftFilters && (
                <Button variant="secondary" className="pf-btn--sm" onClick={clearDriftFilters}>
                  {t("profiles.clearFilters")}
                </Button>
              )}
            </div>
          </div>

          {filteredDriftItems.length === 0 ? (
            <EmptyState
              title={t("reports.noFilterResults")}
              description={t("reports.noFilterResultsDesc")}
            />
          ) : (
            <div className="pf-table-wrap pf-diff-table-wrap">
              <table className="pf-table pf-diff-table">
                <thead>
                  <tr>
                    <th rowSpan={2} className="pf-diff-table__key">
                      {t("reports.diffHostRule")}
                    </th>
                    <th colSpan={2} className="pf-diff-table__col-head pf-diff-table__col-head--left">
                      {t("reports.diffRunA", { id: drift.data.summary.left_run_id })}
                    </th>
                    <th colSpan={2} className="pf-diff-table__col-head pf-diff-table__col-head--right">
                      {t("reports.diffRunB", { id: drift.data.summary.right_run_id })}
                    </th>
                    <th rowSpan={2}>{t("reports.driftChange")}</th>
                  </tr>
                  <tr>
                    <th className="pf-diff-table__subhead">{t("reports.diffStatus")}</th>
                    <th className="pf-diff-table__subhead">{t("reports.diffMessage")}</th>
                    <th className="pf-diff-table__subhead">{t("reports.diffStatus")}</th>
                    <th className="pf-diff-table__subhead">{t("reports.diffMessage")}</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredDriftItems.map((row) => (
                    <tr
                      key={row.key}
                      className={
                        row.change !== "unchanged"
                          ? `pf-diff-row pf-diff-row--${row.change}`
                          : "pf-diff-row"
                      }
                    >
                      <td className="pf-diff-table__key-cell">
                        <span className="pf-table__mono">{row.host_id}</span>
                        <span className="pf-diff-table__rule pf-table__mono">{row.rule_tech_name}</span>
                      </td>
                      <td className="pf-diff-cell pf-diff-cell--left">
                        {row.left_status ? (
                          <Badge variant={checkStatusVariant(row.left_status)}>
                            {row.left_status}
                          </Badge>
                        ) : (
                          <span className="pf-diff-absent">{t("common.dash")}</span>
                        )}
                      </td>
                      <td className="pf-diff-cell pf-diff-cell--left pf-diff-cell--message">
                        {row.left_message || t("common.dash")}
                      </td>
                      <td className="pf-diff-cell pf-diff-cell--right">
                        {row.right_status ? (
                          <Badge variant={checkStatusVariant(row.right_status)}>
                            {row.right_status}
                          </Badge>
                        ) : (
                          <span className="pf-diff-absent">{t("common.dash")}</span>
                        )}
                      </td>
                      <td className="pf-diff-cell pf-diff-cell--right pf-diff-cell--message">
                        {row.right_message || t("common.dash")}
                      </td>
                      <td>
                        <Badge variant={driftChangeVariant(row.change)}>
                          {t(`reports.drift.${row.change}`)}
                        </Badge>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Panel>
        </div>
      )}

      {activeRunId && detail.data && (summary.data?.total_checks ?? 0) > 0 && (
        <div ref={checkDetailsRef}>
          <ReportCheckDetails
            rows={results.data?.items ?? []}
            profileRules={profileRules.data}
            hostLabel={hostLabel}
            filters={checkFilters}
            onFiltersChange={patchCheckFilters}
            onClearFilters={clearCheckFilters}
            resetKey={activeRunId}
            canOperate={canOperate}
            profileId={profileId}
            runId={activeRunId}
            onRequestWaiver={requestWaiver}
            server={{
              total: results.data?.total ?? 0,
              unfilteredTotal: summary.data?.total_checks ?? 0,
              hostIds: resultHostIds,
              page: checksPage,
              pageSize: DEFAULT_PAGE_SIZE,
              onPageChange: setChecksPage,
              sort: checksSort,
              onSort: toggleChecksSort,
            }}
          />
        </div>
      )}


      {activeRunId && detail.data && (summary.data?.total_checks ?? 0) === 0 && !summary.isLoading && (
        <Panel title={t("reports.checkDetails")}>
          <p className="pf-table__muted">{t("reports.noCheckResults")}</p>
        </Panel>
      )}

      {activeRunId && multiCompareCandidates.length >= 2 && (
        <Panel title={t("reports.multiCompareTitle")} noPadding>
          <div className="pf-multi-compare">
            <div className="pf-multi-compare__head">
              <p className="pf-multi-compare__desc">{t("reports.multiCompareDesc")}</p>
            </div>

            <div className="pf-multi-compare__picker">
              <div className="pf-multi-compare__picker-toolbar">
                <div className="pf-multi-compare__picker-copy">
                  <span className="pf-multi-compare__picker-label">{t("reports.multiCompareRunsLabel")}</span>
                  <span
                    className={`pf-multi-compare__picker-badge${multiCompareCanExport ? " is-ready" : ""}`}
                  >
                    {multiSelectedLabel}
                  </span>
                </div>
                <Button
                  variant="secondary"
                  className="pf-btn--sm"
                  onClick={() => void handleMultiCompareCsv()}
                  disabled={!multiCompareCanExport}
                >
                  {t("reports.downloadCompareCsv")}
                </Button>
              </div>

              {!multiCompareCanExport ? (
                <p className="pf-multi-compare__hint">{t("reports.multiCompareNeedMore")}</p>
              ) : null}

              <div className="pf-multi-compare__tiles" role="group" aria-label={t("reports.multiCompareRunsLabel")}>
                {multiCompareCandidates.map((run) => {
                  const checked = multiCompareIds.includes(run.id);
                  const selectionIndex = multiCompareIds.indexOf(run.id);
                  const isCurrent = run.id === activeRunId;
                  const duration = formatRunDuration(run.started_at, run.finished_at);
                  const finishedLabel = run.finished_at
                    ? new Date(run.finished_at).toLocaleString(dateLocale)
                    : t("common.dash");

                  return (
                    <button
                      key={run.id}
                      type="button"
                      className={`pf-multi-compare__tile${checked ? " is-selected" : ""}${isCurrent ? " is-current" : ""}`}
                      aria-pressed={checked}
                      aria-label={
                        checked
                          ? `${t("reports.runOption", { id: run.id })}, ${t("reports.multiCompareOrder", { order: selectionIndex + 1 })}`
                          : t("reports.runOption", { id: run.id })
                      }
                      disabled={!checked && multiCompareIds.length >= 8}
                      onClick={() => toggleMultiCompareId(run.id)}
                    >
                      <span className="pf-multi-compare__tile-badge" aria-hidden>
                        {checked ? selectionIndex + 1 : `#${run.id}`}
                      </span>
                      <span className="pf-multi-compare__tile-copy">
                        <span className="pf-multi-compare__tile-title">
                          {t("reports.runOption", { id: run.id })}
                          {isCurrent ? <Badge variant="info">{t("reports.currentRun")}</Badge> : null}
                        </span>
                        <span className="pf-multi-compare__tile-meta">{finishedLabel}</span>
                        {duration ? (
                          <span className="pf-multi-compare__tile-sub">{duration}</span>
                        ) : null}
                      </span>
                      <span className="pf-multi-compare__tile-check" aria-hidden>
                        {checked ? <IconCheck /> : <span className="pf-multi-compare__tile-ring" />}
                      </span>
                    </button>
                  );
                })}
              </div>
            </div>

            {multiCompareActive && multiCompareIds.length >= 2 ? (
              <div className="pf-multi-compare__results">
                {multiCompareQuery.isLoading ? (
                  <div className="pf-multi-compare__state">
                    <Spinner />
                  </div>
                ) : null}

                {multiCompareQuery.isError ? (
                  <div className="pf-multi-compare__state">
                    <div className="pf-alert pf-alert--error">
                      {multiCompareQuery.error instanceof Error
                        ? multiCompareQuery.error.message
                        : t("reports.multiCompareError")}
                    </div>
                  </div>
                ) : null}

                {multiCompareQuery.data ? (
                  <>
                    <div className="pf-multi-compare__summary">
                      {multiCompareQuery.data.runs.map((run, index) => {
                        const pct = Math.max(0, Math.min(100, run.compliance_percent));
                        const prev = multiCompareQuery.data.runs[index - 1];
                        const delta =
                          prev != null
                            ? Number((run.compliance_percent - prev.compliance_percent).toFixed(2))
                            : null;
                        return (
                          <div key={run.run_id} className="pf-multi-compare__metric">
                            <div className="pf-multi-compare__metric-top">
                              <span className="pf-multi-compare__metric-label">
                                {t("reports.runOption", { id: run.run_id })}
                                {run.run_id === activeRunId ? (
                                  <Badge variant="info">{t("reports.currentRun")}</Badge>
                                ) : null}
                              </span>
                              {delta != null ? (
                                <span
                                  className={
                                    delta > 0
                                      ? "pf-multi-compare__delta pf-multi-compare__delta--up"
                                      : delta < 0
                                        ? "pf-multi-compare__delta pf-multi-compare__delta--down"
                                        : "pf-multi-compare__delta"
                                  }
                                >
                                  {delta > 0 ? "+" : ""}
                                  {delta}%
                                </span>
                              ) : null}
                            </div>
                            <div className="pf-multi-compare__metric-value">
                              {run.compliance_percent.toFixed(1)}%
                            </div>
                            <div className="pf-multi-compare__meter" role="presentation" aria-hidden>
                              <span className="pf-multi-compare__meter-fill" style={{ width: `${pct}%` }} />
                            </div>
                            <div className="pf-multi-compare__metric-foot">
                              <span>
                                {t("reports.multiComparePassTotal", {
                                  passed: run.passed,
                                  total: run.total_checks,
                                })}
                              </span>
                              <span className="pf-multi-compare__metric-split">
                                {t("reports.multiCompareFailSkip", {
                                  failed: run.failed,
                                  skipped: run.skipped,
                                })}
                              </span>
                            </div>
                          </div>
                        );
                      })}
                    </div>

                    <div className="pf-check-details__filters pf-multi-compare__filters">
                      <div className="pf-multi-compare__filters-grid">
                        <label className="pf-check-details__field" htmlFor="multi-filter-severity">
                          <span className="pf-check-details__field-label">{t("reports.severity")}</span>
                          <select
                            id="multi-filter-severity"
                            className={`pf-select${multiCompareSeverityFilter !== "all" ? " is-filtered" : ""}`}
                            value={multiCompareSeverityFilter}
                            onChange={(e) => setMultiCompareSeverityFilter(e.target.value)}
                          >
                            <option value="all">{t("reports.allSeverities")}</option>
                            {[
                              ...new Set(
                                (multiCompareQuery.data.rows ?? [])
                                  .map((r) => (r.severity || "").toLowerCase())
                                  .filter(Boolean)
                              ),
                            ]
                              .sort()
                              .map((sev) => (
                                <option key={sev} value={sev}>
                                  {sev}
                                </option>
                              ))}
                          </select>
                        </label>
                        <label
                          className="pf-check-details__field pf-check-details__field--grow"
                          htmlFor="multi-filter-rule"
                        >
                          <span className="pf-check-details__field-label">{t("reports.rule")}</span>
                          <input
                            id="multi-filter-rule"
                            className={`pf-input${multiCompareRuleFilter.trim() ? " is-filtered" : ""}`}
                            type="search"
                            value={multiCompareRuleFilter}
                            onChange={(e) => setMultiCompareRuleFilter(e.target.value)}
                            placeholder={t("reports.filterRulePlaceholder")}
                          />
                        </label>
                      </div>

                      <div className="pf-check-details__filters-meta">
                        <p className="pf-filters__summary">
                          {multiCompareHasActiveFilters
                            ? t("reports.filterResultsActive", {
                                count: filteredMultiRows.length,
                                total: multiCompareQuery.data.rows.length,
                              })
                            : t("reports.filterShown", {
                                count: filteredMultiRows.length,
                                total: multiCompareQuery.data.rows.length,
                              })}
                        </p>

                        {multiCompareHasActiveFilters ? (
                          <div className="pf-check-details__chips" aria-label={t("profiles.clearFilters")}>
                            {multiCompareSeverityFilter !== "all" ? (
                              <button
                                type="button"
                                className="pf-check-details__chip"
                                onClick={() => setMultiCompareSeverityFilter("all")}
                              >
                                <span className="pf-check-details__chip-key">{t("reports.severity")}</span>
                                <span className="pf-check-details__chip-val">{multiCompareSeverityFilter}</span>
                                <span className="pf-check-details__chip-x" aria-hidden>
                                  ×
                                </span>
                              </button>
                            ) : null}
                            {multiCompareRuleFilter.trim() ? (
                              <button
                                type="button"
                                className="pf-check-details__chip"
                                onClick={() => setMultiCompareRuleFilter("")}
                              >
                                <span className="pf-check-details__chip-key">{t("reports.rule")}</span>
                                <span className="pf-check-details__chip-val">{multiCompareRuleFilter.trim()}</span>
                                <span className="pf-check-details__chip-x" aria-hidden>
                                  ×
                                </span>
                              </button>
                            ) : null}
                            <button
                              type="button"
                              className="pf-check-details__clear"
                              onClick={clearMultiCompareFilters}
                            >
                              {t("profiles.clearFilters")}
                            </button>
                          </div>
                        ) : null}
                      </div>
                    </div>

                    {filteredMultiRows.length === 0 ? (
                      <div className="pf-multi-compare__state">
                        <EmptyState
                          title={t("reports.noFilterResults")}
                          description={t("reports.noFilterResultsDesc")}
                        />
                      </div>
                    ) : (
                      <div className="pf-table-wrap">
                        <table className="pf-table pf-table--multi-compare">
                          <thead>
                            <tr>
                              <th>{t("reports.hostId")}</th>
                              <th>{t("reports.rule")}</th>
                              <th>{t("reports.severity")}</th>
                              {multiCompareQuery.data.runs.map((run) => (
                                <th key={run.run_id} className="pf-multi-compare__run-col">
                                  #{run.run_id}
                                </th>
                              ))}
                            </tr>
                          </thead>
                          <tbody>
                            {filteredMultiRows.map((row) => (
                              <tr key={`${row.host_id}-${row.rule_tech_name}`}>
                                <td className="pf-table__mono">{row.host_id}</td>
                                <td className="pf-table__mono">{row.rule_tech_name}</td>
                                <td>
                                  <span className="pf-multi-compare__sev">
                                    {row.severity || t("common.dash")}
                                  </span>
                                </td>
                                {row.cells.map((cell) => (
                                  <td key={cell.run_id} className="pf-multi-compare__run-col">
                                    {cell.status ? (
                                      <Badge variant={checkStatusVariant(cell.status)}>{cell.status}</Badge>
                                    ) : (
                                      t("common.dash")
                                    )}
                                  </td>
                                ))}
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </>
                ) : null}
              </div>
            ) : null}
          </div>
        </Panel>
      )}
    </>
  );
}
