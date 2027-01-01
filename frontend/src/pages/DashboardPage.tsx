import { useQueries, useQuery, useQueryClient } from "@tanstack/react-query";
import "./dashboard.css";
import "./hosts-scan.css";
import { useEffect, useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { api, type Job, type JobRun, type ReportSummary } from "../api/client";
import { useAuth } from "../auth/AuthProvider";
import { scrollAppToTop } from "../components/ScrollToTop";
import { complianceColor, MiniComplianceRing } from "../components/InsightSummary";
import { RunProgress } from "../components/RunProgress";
import { Badge } from "../components/ui/Badge";
import {
  IconAudit,
  IconCredentials,
  IconGridView,
  IconHosts,
  IconJobs,
  IconListView,
  IconPlaybook,
  IconRemediation,
  IconReports,
} from "../components/ui/Icons";
import { Panel } from "../components/ui/Panel";
import { Spinner } from "../components/ui/Spinner";
import { useTranslation } from "../i18n/I18nProvider";
import { runStatusVariant } from "../utils/statusVariant";
import { qk } from "../api/queryKeys";

// -v2: reset the stored view so the new "cards" default applies to everyone once.
const RUNS_VIEW_STORAGE_KEY = "secaudit-dashboard-runs-view-v2";

type RunsView = "list" | "cards";

function readRunsView(): RunsView {
  try {
    return localStorage.getItem(RUNS_VIEW_STORAGE_KEY) === "list" ? "list" : "cards";
  } catch {
    return "cards";
  }
}

function jobHref(job: Job | undefined, jobId: number): string {
  if (job?.scope === "network") return `/network/jobs?job=${jobId}`;
  const platform = (job?.execution_type || "").toLowerCase() === "winrm" ? "windows" : "linux";
  return `/jobs?platform=${platform}&job=${jobId}`;
}

function RecentJobCard({
  run,
  jobName,
  jobTo,
  summary,
  summaryLoading,
  dateLocale,
}: {
  run: JobRun;
  jobName: string;
  jobTo?: string;
  summary?: ReportSummary;
  summaryLoading: boolean;
  dateLocale: string;
}) {
  const { t } = useTranslation();
  const timestamp = run.started_at
    ? new Date(run.started_at).toLocaleString(dateLocale, {
        day: "2-digit",
        month: "short",
        hour: "2-digit",
        minute: "2-digit",
      })
    : t("common.dash");

  const reportTo = `/reports?run=${run.id}`;
  return (
    <article className="pf-job-card">
      <Link to={reportTo} className="pf-job-card__open" aria-label={`${t("dashboard.viewReport")}: ${jobName}`} />
      <div className="pf-job-card__header">
        {jobTo ? (
          <Link to={jobTo} className="pf-job-card__run pf-job-card__run--link" aria-label={`${t("dashboard.job")}: ${jobName}`}>
            #{run.id}
          </Link>
        ) : (
          <span className="pf-job-card__run">#{run.id}</span>
        )}
        <Badge variant={runStatusVariant(run.status)}>{run.status}</Badge>
      </div>
      <h3 className="pf-job-card__title">{jobName}</h3>
      <p className="pf-job-card__time">{timestamp}</p>
      <div className="pf-job-card__stats">
        {run.status === "completed" ? (
          summaryLoading ? (
            <span className="pf-job-card__loading">{t("common.loading")}</span>
          ) : summary ? (
            <>
              <MiniComplianceRing percent={summary.compliance_percent} />
              <div className="pf-job-card__checks">
                <span className="pf-job-card__pass">PASS {summary.passed}</span>
                <span className="pf-job-card__fail">FAIL {summary.failed}</span>
              </div>
            </>
          ) : (
            <span className="pf-table__muted">{t("dashboard.noSummary")}</span>
          )
        ) : (
          <span className="pf-table__muted">{t("dashboard.noSummary")}</span>
        )}
      </div>
      <span className="pf-job-card__link">{t("dashboard.viewReport")} →</span>
    </article>
  );
}

function formatRunTime(run: JobRun, dateLocale: string, dash: string) {
  return run.started_at
    ? new Date(run.started_at).toLocaleString(dateLocale, {
        day: "2-digit",
        month: "short",
        hour: "2-digit",
        minute: "2-digit",
      })
    : dash;
}

function RunRow({
  run,
  jobName,
  jobTo,
  summary,
  summaryLoading,
  dateLocale,
}: {
  run: JobRun;
  jobName: string;
  jobTo?: string;
  summary?: ReportSummary;
  summaryLoading: boolean;
  dateLocale: string;
}) {
  const { t } = useTranslation();
  return (
    <div className="pf-dash-runs__row">
      <Link
        to={`/reports?run=${run.id}`}
        className="pf-dash-runs__open"
        aria-label={`${t("dashboard.viewReport")}: ${jobName}`}
      />
      {jobTo ? (
        <Link to={jobTo} className="pf-dash-runs__run pf-dash-runs__run--link" aria-label={`${t("dashboard.job")}: ${jobName}`}>
          #{run.id}
        </Link>
      ) : (
        <span className="pf-dash-runs__run">#{run.id}</span>
      )}
      <span className="pf-dash-runs__job">{jobName}</span>
      <span className="pf-dash-runs__time">{formatRunTime(run, dateLocale, t("common.dash"))}</span>
      <span className="pf-dash-runs__compliance">
        {run.status === "completed" && summary ? (
          <>
            <span className="pf-dash-runs__bar">
              <span
                className="pf-dash-runs__bar-fill"
                style={{ width: `${Math.round(summary.compliance_percent)}%`, background: complianceColor(summary.compliance_percent) }}
              />
            </span>
            <span className="pf-dash-runs__percent">{Math.round(summary.compliance_percent)}%</span>
          </>
        ) : summaryLoading ? (
          <span className="pf-job-card__loading">{t("common.loading")}</span>
        ) : (
          <span className="pf-table__muted">{t("dashboard.noSummary")}</span>
        )}
      </span>
      <span className="pf-dash-runs__checks">
        {summary ? t("dashboard.passFail", { pass: summary.passed, fail: summary.failed }) : "—"}
      </span>
      <span className="pf-dash-runs__status">
        <Badge variant={runStatusVariant(run.status)}>{run.status}</Badge>
        <RunProgress run={run} interactive={false} />
      </span>
    </div>
  );
}

export function DashboardPage() {
  const { t, dateLocale } = useTranslation();
  const { isAuditorPortal, canOperate, canAccessRemediation } = useAuth();
  const queryClient = useQueryClient();
  const [runsView, setRunsView] = useState<RunsView>(readRunsView);
  const health = useQuery({ queryKey: qk.of("health"), queryFn: ({ signal }) => api.health(signal), refetchInterval: 30000 });
  const profiles = useQuery({ queryKey: qk.of("profiles"), queryFn: () => api.profiles() });
  const hostsSummary = useQuery({ queryKey: qk.of("hosts-summary"), queryFn: api.hostsSummary });
  const jobs = useQuery({ queryKey: qk.of("jobs"), queryFn: () => api.jobs() });
  const remediations = useQuery({
    queryKey: qk.of("remediations"),
    queryFn: () => api.remediations(),
    enabled: canAccessRemediation,
  });
  const playbooks = useQuery({
    queryKey: qk.of("playbooks"),
    queryFn: () => api.playbooks(),
    enabled: !isAuditorPortal,
  });
  const credentials = useQuery({
    queryKey: qk.of("credentials"),
    queryFn: api.credentials,
    enabled: canOperate,
  });
  const runs = useQuery({
    queryKey: qk.of("job-runs"),
    queryFn: ({ signal }) => api.jobRuns({ limit: 200, signal }),
    refetchInterval: 10000,
  });

  const dataLoadError =
    profiles.isError ||
    hostsSummary.isError ||
    jobs.isError ||
    runs.isError ||
    (canAccessRemediation && remediations.isError) ||
    (!isAuditorPortal && playbooks.isError) ||
    (canOperate && credentials.isError);

  const dataLoading =
    profiles.isLoading ||
    hostsSummary.isLoading ||
    jobs.isLoading ||
    runs.isLoading ||
    (canAccessRemediation && remediations.isLoading) ||
    (!isAuditorPortal && playbooks.isLoading) ||
    (canOperate && credentials.isLoading);

  const runItems = runs.data?.items ?? [];

  const apiOnline = health.data?.status === "ok";
  const prevApiOnline = useRef<boolean | null>(null);

  const retryDashboard = () => {
    void queryClient.invalidateQueries({ queryKey: qk.of("profiles") });
    void queryClient.invalidateQueries({ queryKey: qk.of("hosts-summary") });
    void queryClient.invalidateQueries({ queryKey: qk.of("jobs") });
    void queryClient.invalidateQueries({ queryKey: qk.of("job-runs") });
    void queryClient.invalidateQueries({ queryKey: qk.of("remediations") });
    void queryClient.invalidateQueries({ queryKey: qk.of("playbooks") });
    void queryClient.invalidateQueries({ queryKey: qk.of("credentials") });
    void queryClient.invalidateQueries({ queryKey: qk.of("dashboard-summary") });
  };

  useEffect(() => {
    const wasOffline = prevApiOnline.current === false;
    prevApiOnline.current = apiOnline;
    if (!apiOnline || !wasOffline) return;
    retryDashboard();
  }, [apiOnline, queryClient]);

  const statValue = (loading: boolean, errored: boolean, value: number | string) => {
    if (loading) return "…";
    if (errored) return "—";
    return value;
  };
  const activeHosts = hostsSummary.data?.active ?? 0;
  const activeJobs = jobs.data?.filter((j) => j.is_active).length ?? 0;
  const scheduledJobs = jobs.data?.filter((j) => j.is_scheduled).length ?? 0;
  const activeRemediations = remediations.data?.filter((j) => j.is_active).length ?? 0;
  const scheduledRemediations = remediations.data?.filter((j) => j.is_scheduled).length ?? 0;

  const runStats = useMemo(() => {
    const list = runItems;
    return {
      total: list.length,
      running: list.filter((r) => r.status === "running").length,
      completed: list.filter((r) => r.status === "completed").length,
      failed: list.filter((r) => r.status === "failed" || r.status === "cancelled").length,
      pending: list.filter((r) => r.status === "pending").length,
    };
  }, [runItems]);

  const recentRuns = useMemo(() => runItems.slice(0, 12), [runItems]);

  const summaryQueries = useQueries({
    queries: recentRuns
      .filter((r) => r.status === "completed")
      .map((run) => ({
        queryKey: qk.of("dashboard-summary", run.id),
        queryFn: () => api.runSummary(run.id),
        staleTime: 60_000,
      })),
  });

  const summaryByRunId = useMemo(() => {
    const map = new Map<number, ReportSummary>();
    recentRuns
      .filter((r) => r.status === "completed")
      .forEach((run, index) => {
        const data = summaryQueries[index]?.data;
        if (data) map.set(run.id, data);
      });
    return map;
  }, [recentRuns, summaryQueries]);

  const summaryLoadingByRunId = useMemo(() => {
    const map = new Map<number, boolean>();
    recentRuns
      .filter((r) => r.status === "completed")
      .forEach((run, index) => {
        map.set(run.id, summaryQueries[index]?.isLoading ?? false);
      });
    return map;
  }, [recentRuns, summaryQueries]);

  const jobNameById = useMemo(() => {
    const map = new Map<number, string>();
    jobs.data?.forEach((j) => map.set(j.id, j.name));
    return map;
  }, [jobs.data]);

  const jobHrefById = useMemo(() => {
    const map = new Map<number, string>();
    jobs.data?.forEach((job) => map.set(job.id, jobHref(job, job.id)));
    return map;
  }, [jobs.data]);

  const changeRunsView = (view: RunsView) => {
    setRunsView(view);
    try {
      localStorage.setItem(RUNS_VIEW_STORAGE_KEY, view);
    } catch {
      // private mode — view just won't persist
    }
  };

  const kpiSegments: {
    label: string;
    value: string | number;
    sublabel?: string;
    to?: string;
    alert?: boolean;
    icon: typeof IconHosts;
  }[] = [
    {
      label: t("dashboard.hosts"),
      value: statValue(hostsSummary.isLoading, hostsSummary.isError, activeHosts),
      sublabel: t("dashboard.hostsTotal", { count: hostsSummary.data?.total ?? 0 }),
      to: isAuditorPortal ? undefined : "/hosts",
      icon: IconHosts,
    },
  ];
  if (!isAuditorPortal) {
    kpiSegments.push(
      {
        label: t("dashboard.jobs"),
        value: statValue(jobs.isLoading, jobs.isError, activeJobs),
        sublabel: t("dashboard.jobsScheduled", { count: scheduledJobs }),
        to: "/jobs",
        icon: IconJobs,
      },
      ...(canAccessRemediation
        ? [
            {
              label: t("dashboard.remediations"),
              value: statValue(remediations.isLoading, remediations.isError, activeRemediations),
              sublabel: t("dashboard.remediationsScheduled", { count: scheduledRemediations }),
              to: "/remediation",
              icon: IconRemediation,
            },
          ]
        : [])
    );
  }
  kpiSegments.push({
    label: t("dashboard.profiles"),
    value: statValue(profiles.isLoading, profiles.isError, profiles.data?.length ?? 0),
    to: isAuditorPortal ? undefined : "/profiles",
    icon: IconAudit,
  });
  if (!isAuditorPortal) {
    kpiSegments.push({
      label: t("nav.playbooks"),
      value: statValue(
        playbooks.isLoading,
        playbooks.isError,
        new Set(
          (playbooks.data ?? [])
            .filter((pb) => pb.kind === "compliance_template" && pb.profile_id != null)
            .map((pb) => pb.profile_id as number)
        ).size
      ),
      to: "/playbooks",
      icon: IconPlaybook,
    });
  }
  if (canOperate) {
    kpiSegments.push({
      label: t("dashboard.credentials"),
      value: statValue(credentials.isLoading, credentials.isError, credentials.data?.length ?? 0),
      to: "/credentials",
      icon: IconCredentials,
    });
  }
  kpiSegments.push({
    label: t("dashboard.activeRuns"),
    value: statValue(runs.isLoading, runs.isError, runStats.running + runStats.pending),
    sublabel: t("dashboard.runsCompleted", { count: runStats.completed }),
    to: isAuditorPortal ? "/reports" : "/jobs?runs=active",
    alert: runStats.running > 0,
    icon: IconReports,
  });

  return (
    <>
      {dataLoadError ? (
        <div className="pf-alert pf-alert--error pf-dashboard-load-error">
          <p>{t("dashboard.loadError")}</p>
          <button type="button" className="pf-btn pf-btn--secondary pf-btn--sm" onClick={retryDashboard}>
            {t("dashboard.retryLoad")}
          </button>
        </div>
      ) : null}

      <header className={`pf-dashboard-hero${apiOnline ? " pf-dashboard-hero--online" : ""}`}>
        <div className="pf-dashboard-hero__brand">
          {isAuditorPortal ? (
            <span className="pf-brand-mark" aria-hidden />
          ) : (
            <Link
              to="/overview"
              className="pf-brand-mark pf-brand-mark--link"
              aria-label={t("dashboard.openInfographic")}
              onClick={() => scrollAppToTop()}
            />
          )}
          <div className="pf-dashboard-hero__content">
            <div className="pf-dashboard-hero__badge">
              <span className={`pf-dashboard-hero__dot${apiOnline ? " pf-dashboard-hero__dot--live" : ""}`} />
              {apiOnline ? t("dashboard.platformOnline") : t("dashboard.checkingApi")}
            </div>
            <h1 className="pf-dashboard-hero__title">{health.data?.app_name ?? "SecAudit Platform"}</h1>
          </div>
        </div>
      </header>
      <nav
        className="pf-dash-kpi"
        aria-label={t("dashboard.title")}
        style={{ ["--dash-kpi-cols" as string]: String(kpiSegments.length) }}
      >
        {kpiSegments.map((seg) =>
          seg.to ? (
            <Link key={seg.label} to={seg.to} className={`pf-dash-kpi__segment${seg.alert ? " pf-dash-kpi__segment--alert" : ""}`}>
              <span className="pf-dash-kpi__head">
                <seg.icon className="pf-dash-kpi__icon" />
                <span className="pf-dash-kpi__label">{seg.label}</span>
              </span>
              <span className="pf-dash-kpi__value">{seg.value}</span>
              {seg.sublabel ? <span className="pf-dash-kpi__sublabel">{seg.sublabel}</span> : null}
              <span className="pf-dash-kpi__go" aria-hidden="true">
                →
              </span>
            </Link>
          ) : (
            <div key={seg.label} className="pf-dash-kpi__segment">
              <span className="pf-dash-kpi__head">
                <seg.icon className="pf-dash-kpi__icon" />
                <span className="pf-dash-kpi__label">{seg.label}</span>
              </span>
              <span className="pf-dash-kpi__value">{seg.value}</span>
              {seg.sublabel ? <span className="pf-dash-kpi__sublabel">{seg.sublabel}</span> : null}
            </div>
          )
        )}
      </nav>

      <Panel
        title={t("dashboard.latestJobs")}
        description={t("dashboard.latestJobsDesc")}
        toolbar={
          <div className="pf-dash-runs-toolbar">
            <div className="pf-segmented pf-dash-viewtoggle" role="tablist" aria-label={t("dashboard.latestJobs")}>
              <button
                type="button"
                role="tab"
                aria-selected={runsView === "list"}
                className={`pf-segmented__option${runsView === "list" ? " is-active" : ""}`}
                onClick={() => changeRunsView("list")}
              >
                <IconListView className="pf-segmented__icon" />
                <span className="pf-segmented__label">{t("dashboard.viewList")}</span>
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={runsView === "cards"}
                className={`pf-segmented__option${runsView === "cards" ? " is-active" : ""}`}
                onClick={() => changeRunsView("cards")}
              >
                <IconGridView className="pf-segmented__icon" />
                <span className="pf-segmented__label">{t("dashboard.viewCards")}</span>
              </button>
            </div>
            <Link to="/reports" className="pf-link">
              {isAuditorPortal ? t("auditorPortal.allReports") : t("dashboard.allJobs")}
            </Link>
          </div>
        }
      >
        {runs.isLoading || dataLoading ? (
          <Spinner />
        ) : runs.isError ? (
          <p className="pf-dashboard-empty">{t("dashboard.loadError")}</p>
        ) : recentRuns.length === 0 ? (
          <p className="pf-dashboard-empty">{t("dashboard.noRunsYet")}</p>
        ) : runsView === "list" ? (
          <div className="pf-dash-runs">
            <div className="pf-dash-runs__row pf-dash-runs__row--head">
              <span>{t("dashboard.run")}</span>
              <span>{t("dashboard.job")}</span>
              <span>{t("dashboard.time")}</span>
              <span>{t("dashboard.compliance")}</span>
              <span>{t("dashboard.checks")}</span>
              <span>{t("dashboard.status")}</span>
            </div>
            {recentRuns.map((run) => (
              <RunRow
                key={run.id}
                run={run}
                jobName={jobNameById.get(run.job_id) ?? `Job #${run.job_id}`}
                jobTo={isAuditorPortal ? undefined : jobHrefById.get(run.job_id) ?? `/jobs?job=${run.job_id}`}
                summary={summaryByRunId.get(run.id)}
                summaryLoading={summaryLoadingByRunId.get(run.id) ?? false}
                dateLocale={dateLocale}
              />
            ))}
          </div>
        ) : (
          <div className="pf-job-card-grid">
            {recentRuns.map((run) => (
              <RecentJobCard
                key={run.id}
                run={run}
                jobName={jobNameById.get(run.job_id) ?? `Job #${run.job_id}`}
                jobTo={isAuditorPortal ? undefined : jobHrefById.get(run.job_id) ?? `/jobs?job=${run.job_id}`}
                summary={summaryByRunId.get(run.id)}
                summaryLoading={summaryLoadingByRunId.get(run.id) ?? false}
                dateLocale={dateLocale}
              />
            ))}
          </div>
        )}
      </Panel>

      {!isAuditorPortal ? (
        <Panel title={t("dashboard.quickStart")} className="pf-dashboard-quick-start">
          <ol className="pf-steps pf-steps--wide">
            <li>
              <div className="pf-steps__body">
                <span className="pf-steps__title">{t("dashboard.step1")}</span>
                <p className="pf-steps__desc">{t("dashboard.step1Desc")}</p>
              </div>
              <Link to="/profiles" className="pf-steps__link">
                {t("nav.profiles")}
              </Link>
            </li>
            <li>
              <div className="pf-steps__body">
                <span className="pf-steps__title">{t("dashboard.step2")}</span>
                <p className="pf-steps__desc">{t("dashboard.step2Desc")}</p>
              </div>
              <span className="pf-steps__links">
                <Link to="/credentials" className="pf-steps__link">
                  {t("nav.credentials")}
                </Link>
                <Link to="/hosts" className="pf-steps__link">
                  {t("nav.hosts")}
                </Link>
              </span>
            </li>
            <li>
              <div className="pf-steps__body">
                <span className="pf-steps__title">{t("dashboard.step3")}</span>
                <p className="pf-steps__desc">{t("dashboard.step3Desc")}</p>
              </div>
              <Link to="/jobs" className="pf-steps__link">
                {t("nav.jobs")}
              </Link>
            </li>
            <li>
              <div className="pf-steps__body">
                <span className="pf-steps__title">{t("dashboard.step4")}</span>
                <p className="pf-steps__desc">{t("dashboard.step4Desc")}</p>
              </div>
              <Link to="/reports" className="pf-steps__link">
                {t("nav.reports")}
              </Link>
            </li>
          </ol>
        </Panel>
      ) : null}
    </>
  );
}
