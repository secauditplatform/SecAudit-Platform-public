import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { ApiError, api, type Job, type JobRun } from "../api/client";
import { useAuth } from "../auth/AuthProvider";
import { runStatusLabel, runStatusVariant } from "../utils/statusVariant";
import type { OperationsPlatform } from "./OperationsTabs";
import { profileMatchesOperationsPlatform } from "./OperationsTabs";
import { Badge } from "./ui/Badge";
import { Button } from "./ui/Button";
import { useConfirm } from "./ui/ConfirmDialog";
import { EmptyState } from "./ui/EmptyState";
import { IconDownload, IconImport, IconRefresh } from "./ui/Icons";
import { Panel } from "./ui/Panel";
import { Spinner } from "./ui/Spinner";
import { useToast } from "./ui/Toast";
import { useTranslation } from "../i18n/I18nProvider";
import { qk } from "../api/queryKeys";

export const OFFLINE_JOB_PREFIX = "Offline import — ";

export function isOfflineImportJob(name: string): boolean {
  return name.startsWith(OFFLINE_JOB_PREFIX);
}

function canViewRunReport(status: string): boolean {
  return status !== "pending" && status !== "running";
}

const OS_BY_PLATFORM: Record<string, "linux" | "windows"> = {
  linux: "linux",
  unix: "linux",
  windows: "windows",
};

const COLLECTOR_KEY_BY_PLATFORM: Record<string, "collectorSh" | "collectorPs1"> = {
  linux: "collectorSh",
  unix: "collectorSh",
  windows: "collectorPs1",
};

export function OfflineJobsPanel({ platform }: { platform: OperationsPlatform }) {
  const { t, dateLocale } = useTranslation();
  const navigate = useNavigate();
  const { canOperate, canExecute } = useAuth();
  const { confirm } = useConfirm();
  const toast = useToast();
  const queryClient = useQueryClient();
  const bundleFileRef = useRef<HTMLInputElement>(null);
  const [selectedProfileId, setSelectedProfileId] = useState<number | "">("");
  const [selectedJobId, setSelectedJobId] = useState<number | null>(null);

  const os = OS_BY_PLATFORM[platform] ?? "linux";
  const collectorLabelKey = COLLECTOR_KEY_BY_PLATFORM[platform] ?? "collectorSh";

  const profiles = useQuery({ queryKey: qk.of("profiles"), queryFn: () => api.profiles() });
  const availableProfiles = (profiles.data ?? []).filter((profile) =>
    profileMatchesOperationsPlatform(profile.category_name, platform)
  );
  const selectedProfile = availableProfiles.find((profile) => profile.id === selectedProfileId);

  useEffect(() => {
    setSelectedProfileId("");
    setSelectedJobId(null);
  }, [platform]);

  const jobs = useQuery({ queryKey: qk.of("jobs", "standard"), queryFn: () => api.jobs("standard") });
  const runs = useQuery({
    queryKey: qk.of("offline-runs", platform),
    queryFn: () => api.jobRuns({ subset_kind: "collector", offset: 0, limit: 50 }),
  });

  const profileName = (profileId: number | null | undefined) =>
    availableProfiles.find((profile) => profile.id === profileId)?.profile_name ??
    (profileId != null ? `#${profileId}` : t("common.dash"));

  const offlineJobs = useMemo(() => {
    const profileIds = new Set(availableProfiles.map((profile) => profile.id));
    return (jobs.data ?? [])
      .filter(
        (job) =>
          job.name.startsWith(OFFLINE_JOB_PREFIX) &&
          job.profile_id != null &&
          profileIds.has(job.profile_id)
      )
      .sort((a, b) => b.id - a.id);
  }, [jobs.data, availableProfiles]);

  const jobById = useMemo(() => new Map(offlineJobs.map((job) => [job.id, job])), [offlineJobs]);

  const offlineRuns = useMemo(() => {
    const ids = new Set(offlineJobs.map((job) => job.id));
    return (runs.data?.items ?? [])
      .filter((run) => ids.has(run.job_id))
      .sort((a, b) => b.id - a.id);
  }, [runs.data?.items, offlineJobs]);

  const shownRuns = useMemo(
    () =>
      selectedJobId == null
        ? offlineRuns
        : offlineRuns.filter((run) => run.job_id === selectedJobId),
    [offlineRuns, selectedJobId]
  );

  const invalidateRuns = () => {
    queryClient.invalidateQueries({ queryKey: qk.of("offline-runs", platform) });
    queryClient.invalidateQueries({ queryKey: qk.of("jobs") });
    queryClient.invalidateQueries({ queryKey: qk.of("job-runs") });
  };

  const deleteJobMutation = useMutation({
    mutationFn: api.deleteJob,
    onSuccess: (_data, jobId) => {
      if (selectedJobId === jobId) setSelectedJobId(null);
      invalidateRuns();
      toast.success(t("toast.jobDeleted"));
    },
    onError: (err) => toast.error(err instanceof Error ? err.message : t("toast.genericError")),
  });

  const deleteRunMutation = useMutation({
    mutationFn: api.deleteJobRun,
    onSuccess: () => {
      invalidateRuns();
      toast.success(t("toast.jobRunDeleted"));
    },
    onError: (err) => toast.error(err instanceof Error ? err.message : t("toast.genericError")),
  });

  const stopRunMutation = useMutation({
    mutationFn: api.stopJobRun,
    onSuccess: () => {
      invalidateRuns();
      toast.success(t("toast.jobRunStopped"));
    },
    onError: (err) => toast.error(err instanceof Error ? err.message : t("toast.genericError")),
  });

  const restartRunMutation = useMutation({
    mutationFn: (run: JobRun) => api.rerunJobRun(run.id, { subset: "all" }),
    onSuccess: () => {
      invalidateRuns();
      toast.success(t("toast.jobRunStarted"));
    },
    onError: (err) => toast.error(err instanceof Error ? err.message : t("toast.genericError")),
  });

  const confirmDeleteJob = async (job: Job) => {
    const ok = await confirm({
      title: t("common.delete"),
      message: t("jobs.deleteConfirm", { name: job.name }),
      variant: "danger",
      confirmLabel: t("common.delete"),
    });
    if (ok) deleteJobMutation.mutate(job.id);
  };

  const confirmDeleteRun = async (run: JobRun) => {
    const ok = await confirm({
      title: t("common.delete"),
      message: t("jobs.deleteRunConfirm", { id: run.id }),
      variant: "danger",
      confirmLabel: t("common.delete"),
    });
    if (ok) deleteRunMutation.mutate(run.id);
  };

  const confirmRestartRun = async (run: JobRun) => {
    if (!jobById.get(run.job_id)) {
      toast.error(t("jobs.restartMissingJob"));
      return;
    }
    const ok = await confirm({
      title: t("jobs.restartRun"),
      message: t("jobs.restartModalTitle", { id: run.id }),
      confirmLabel: t("jobs.restartRun"),
    });
    if (ok) restartRunMutation.mutate(run);
  };

  const confirmStopRun = async (run: JobRun) => {
    const ok = await confirm({
      title: t("common.stop"),
      message: t("jobs.stopConfirm", { id: run.id }),
      variant: "warning",
      confirmLabel: t("common.stop"),
    });
    if (ok) stopRunMutation.mutate(run.id);
  };

  const formatWhen = (value: string | null | undefined) =>
    value ? new Date(value).toLocaleString(dateLocale) : t("common.dash");

  const importMutation = useMutation({
    mutationFn: (payload: { file: File; confirmNewHost?: boolean }) => {
      if (!canOperate || !selectedProfile) {
        return Promise.reject(new Error("Forbidden"));
      }
      return api.importCollectorBundle(selectedProfile.id, payload.file, payload.confirmNewHost);
    },
    onSuccess: (result) => {
      invalidateRuns();
      toast.success(
        t("profiles.collectorImported", {
          run: result.run_id,
          host: result.host_id,
          count: result.results_count,
          status: result.status,
        })
      );
    },
    onError: async (err, payload) => {
      // A bundle for an unknown host needs an explicit confirmation before its host is created.
      if (err instanceof ApiError && err.status === 409) {
        const ok = await confirm({
          title: t("offlineJobs.confirmHostTitle"),
          message: err.message,
          variant: "warning",
          confirmLabel: t("common.confirm"),
        });
        if (ok) {
          importMutation.mutate({ file: payload.file, confirmNewHost: true });
          return;
        }
      }
      toast.error(err instanceof Error ? err.message : t("toast.genericError"));
    },
  });

  if (profiles.isLoading) {
    return <Spinner />;
  }

  return (
    <div className="pf-offline-jobs">
      <Panel title={t("offlineJobs.title")}>
        <div className="pf-offline-jobs__form">
          <div className="pf-form__group">
            <label htmlFor="offline-profile">{t("jobs.profile")}</label>
            <select
              id="offline-profile"
              className="pf-select"
              value={selectedProfileId}
              onChange={(event) =>
                setSelectedProfileId(event.target.value ? Number(event.target.value) : "")
              }
            >
              <option value="">{t("jobs.selectProfile")}</option>
              {availableProfiles.map((profile) => (
                <option key={profile.id} value={profile.id}>
                  {profile.profile_name}
                </option>
              ))}
            </select>
          </div>
          {canOperate ? (
            <div className="pf-offline-jobs__steps">
              <article className="pf-offline-jobs__step">
                <div className="pf-offline-jobs__step-head">
                  <span className="pf-offline-jobs__index" aria-hidden>
                    1
                  </span>
                  <div>
                    <h3 className="pf-offline-jobs__step-title">{t("offlineJobs.collectorStep")}</h3>
                    <p className="pf-offline-jobs__step-hint">{t("offlineJobs.collectorStepHint")}</p>
                  </div>
                </div>
                <Button
                  disabled={!selectedProfile}
                  onClick={() => selectedProfile && api.downloadCollector(selectedProfile.id, os)}
                >
                  <IconDownload className="pf-btn__icon" />
                  {t(`profiles.${collectorLabelKey}`)}
                </Button>
              </article>
              <article className="pf-offline-jobs__step">
                <div className="pf-offline-jobs__step-head">
                  <span className="pf-offline-jobs__index" aria-hidden>
                    2
                  </span>
                  <div>
                    <h3 className="pf-offline-jobs__step-title">{t("offlineJobs.bundleStep")}</h3>
                    <p className="pf-offline-jobs__step-hint">{t("offlineJobs.bundleStepHint")}</p>
                  </div>
                </div>
                <Button
                  variant="secondary"
                  disabled={!selectedProfile}
                  loading={importMutation.isPending}
                  onClick={() => bundleFileRef.current?.click()}
                >
                  <IconImport className="pf-btn__icon" />
                  {t("profiles.collectorImport")}
                </Button>
                <input
                  ref={bundleFileRef}
                  type="file"
                  accept=".tar.gz,.tgz,.zip,.secaudit-bundle,application/gzip,application/zip,application/json"
                  hidden
                  onChange={(event) => {
                    const file = event.target.files?.[0];
                    event.target.value = "";
                    if (file) importMutation.mutate({ file });
                  }}
                />
              </article>
            </div>
          ) : (
            <p className="pf-form__hint">{t("profiles.collectorHint")}</p>
          )}
        </div>
      </Panel>

      <Panel title={t("jobs.jobList")} noPadding>
        {jobs.isLoading ? (
          <Spinner />
        ) : offlineJobs.length === 0 ? (
          <EmptyState title={t("offlineJobs.noRuns")} />
        ) : (
          <div className="pf-table-wrap">
            <table className="pf-table pf-ops-table">
              <thead>
                <tr>
                  <th>{t("common.id")}</th>
                  <th>{t("common.name")}</th>
                  <th>{t("jobs.profileCol")}</th>
                  {canOperate ? (
                    <th className="pf-ops-table__actions">{t("common.actions")}</th>
                  ) : null}
                </tr>
              </thead>
              <tbody>
                {offlineJobs.map((job) => (
                  <tr
                    key={job.id}
                    className={`pf-table__row--clickable${job.id === selectedJobId ? " pf-table__row--selected" : ""}`}
                    onClick={() =>
                      setSelectedJobId((current) => (current === job.id ? null : job.id))
                    }
                  >
                    <td className="pf-table__mono">{job.id}</td>
                    <td>
                      <button
                        type="button"
                        className="pf-btn pf-btn--link pf-btn--sm"
                        onClick={(event) => {
                          event.stopPropagation();
                          setSelectedJobId((current) => (current === job.id ? null : job.id));
                        }}
                      >
                        {job.name}
                      </button>
                    </td>
                    <td>
                      {job.profile_id != null ? (
                        <Link
                          to={`/profiles?id=${job.profile_id}`}
                          onClick={(event) => event.stopPropagation()}
                        >
                          {profileName(job.profile_id)}
                        </Link>
                      ) : (
                        t("common.dash")
                      )}
                    </td>
                    {canOperate ? (
                      <td className="pf-ops-table__actions" onClick={(event) => event.stopPropagation()}>
                        <Button
                          variant="danger-secondary"
                          className="pf-btn--sm"
                          onClick={() => void confirmDeleteJob(job)}
                          disabled={deleteJobMutation.isPending}
                        >
                          {t("common.delete")}
                        </Button>
                      </td>
                    ) : null}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      <Panel title={t("jobs.recentRuns")} noPadding>
        {runs.isLoading ? (
          <Spinner />
        ) : shownRuns.length === 0 ? (
          <EmptyState title={t("offlineJobs.noRuns")} />
        ) : (
          <div className="pf-table-wrap">
            <OfflineRunsTable
              runs={shownRuns}
              jobById={jobById}
              profileName={profileName}
              formatWhen={formatWhen}
              canOperate={canOperate}
              canExecute={canExecute}
              restartPending={restartRunMutation.isPending}
              stopPendingId={stopRunMutation.isPending ? stopRunMutation.variables ?? null : null}
              deletePending={deleteRunMutation.isPending}
              onOpen={(runId) => navigate(`/reports?run=${runId}`)}
              onSelectJob={(jobId) =>
                setSelectedJobId((current) => (current === jobId ? null : jobId))
              }
              onRestart={(run) => void confirmRestartRun(run)}
              onStop={(run) => void confirmStopRun(run)}
              onDelete={(run) => void confirmDeleteRun(run)}
            />
          </div>
        )}
      </Panel>
    </div>
  );
}

function OfflineRunsTable({
  runs,
  jobById,
  profileName,
  formatWhen,
  canOperate,
  canExecute,
  restartPending,
  stopPendingId,
  deletePending,
  onOpen,
  onSelectJob,
  onRestart,
  onStop,
  onDelete,
}: {
  runs: JobRun[];
  jobById: Map<number, Job>;
  profileName: (profileId: number | null | undefined) => string;
  formatWhen: (value: string | null | undefined) => string;
  canOperate: boolean;
  canExecute: boolean;
  restartPending: boolean;
  stopPendingId: number | null;
  deletePending: boolean;
  onOpen: (runId: number) => void;
  onSelectJob: (jobId: number) => void;
  onRestart: (run: JobRun) => void;
  onStop: (run: JobRun) => void;
  onDelete: (run: JobRun) => void;
}) {
  const { t } = useTranslation();
  return (
    <table className="pf-table pf-ops-table">
      <thead>
        <tr>
          <th>{t("jobs.runId")}</th>
          <th>{t("jobs.jobId")}</th>
          <th>{t("common.name")}</th>
          <th>{t("jobs.profileCol")}</th>
          <th>{t("common.status")}</th>
          <th>{t("jobs.started")}</th>
          <th>{t("jobs.finished")}</th>
          <th className="pf-ops-table__actions">{t("common.actions")}</th>
        </tr>
      </thead>
      <tbody>
        {runs.map((run) => {
          const job = jobById.get(run.job_id);
          const openable = canViewRunReport(run.status);
          const running = run.status === "pending" || run.status === "running";
          return (
            <tr
              key={run.id}
              className={openable ? "pf-table__row--clickable" : undefined}
              onClick={openable ? () => onOpen(run.id) : undefined}
            >
              <td className="pf-table__mono">
                {openable ? (
                  <Link to={`/reports?run=${run.id}`} onClick={(event) => event.stopPropagation()}>
                    #{run.id}
                  </Link>
                ) : (
                  run.id
                )}
              </td>
              <td className="pf-table__mono">
                <button
                  type="button"
                  className="pf-btn pf-btn--link pf-btn--sm"
                  onClick={(event) => {
                    event.stopPropagation();
                    onSelectJob(run.job_id);
                  }}
                >
                  {run.job_id}
                </button>
              </td>
              <td>
                {job ? (
                  <button
                    type="button"
                    className="pf-btn pf-btn--link pf-btn--sm"
                    onClick={(event) => {
                      event.stopPropagation();
                      onSelectJob(job.id);
                    }}
                  >
                    {job.name}
                  </button>
                ) : (
                  t("common.dash")
                )}
              </td>
              <td>
                {job?.profile_id != null ? (
                  <Link
                    to={`/profiles?id=${job.profile_id}`}
                    onClick={(event) => event.stopPropagation()}
                  >
                    {profileName(job.profile_id)}
                  </Link>
                ) : (
                  t("common.dash")
                )}
              </td>
              <td>
                <Badge variant={runStatusVariant(run.status)}>{runStatusLabel(t, run.status)}</Badge>
              </td>
              <td>{formatWhen(run.started_at)}</td>
              <td>{formatWhen(run.finished_at)}</td>
              <td className="pf-ops-table__actions" onClick={(event) => event.stopPropagation()}>
                <div className="pf-ops-row-actions">
                  {openable ? (
                    <Button variant="secondary" className="pf-btn--sm" onClick={() => onOpen(run.id)}>
                      {t("common.open")}
                    </Button>
                  ) : null}
                  {canOperate ? (
                    <Button
                      variant="secondary"
                      className="pf-btn--sm"
                      onClick={() => onRestart(run)}
                      disabled={!canExecute || restartPending || running || !job}
                      title={job ? t("jobs.restartRun") : t("jobs.restartMissingJob")}
                    >
                      <IconRefresh className="pf-btn__icon" />
                      {t("jobs.restartRun")}
                    </Button>
                  ) : null}
                  {canOperate && running ? (
                    <Button
                      variant="secondary"
                      className="pf-btn--sm"
                      onClick={() => onStop(run)}
                      disabled={stopPendingId === run.id}
                      loading={stopPendingId === run.id}
                    >
                      {t("common.stop")}
                    </Button>
                  ) : null}
                  {canOperate && openable ? (
                    <Button
                      variant="danger-secondary"
                      className="pf-btn--sm"
                      onClick={() => onDelete(run)}
                      disabled={deletePending}
                    >
                      {t("common.delete")}
                    </Button>
                  ) : null}
                </div>
              </td>
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}
