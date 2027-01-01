import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api/client";
import { useTranslation } from "../i18n/I18nProvider";
import { checkStatusVariant, runStatusLabel, runStatusVariant } from "../utils/statusVariant";
import { Badge } from "./ui/Badge";
import { Button } from "./ui/Button";
import { Panel } from "./ui/Panel";
import { QueryErrorState } from "./ui/QueryErrorState";
import { Spinner } from "./ui/Spinner";
import { qk } from "../api/queryKeys";

function RunScore({
  passCount,
  failCount,
  dash,
  passLabel,
  failLabel,
}: {
  passCount: number;
  failCount: number;
  dash: string;
  passLabel: string;
  failLabel: string;
}) {
  const total = passCount + failCount;
  if (total === 0) return <>{dash}</>;
  const passShare = `${Math.round((passCount / total) * 100)}%`;
  return (
    <div className="pf-host-history__score">
      <span className="pf-host-history__meter" style={{ ["--pass" as string]: passShare }} aria-hidden />
      <span className="pf-job-card__checks">
        <span className="pf-job-card__pass">
          {passLabel} {passCount}
        </span>
        <span className="pf-job-card__fail">
          {failLabel} {failCount}
        </span>
      </span>
    </div>
  );
}

function jobHref(jobId: number, scope: string, platform: string): string {
  if (scope === "network" || platform === "network") return `/network/jobs?job=${jobId}`;
  const tab = platform === "windows" || platform === "unix" ? platform : "linux";
  return `/jobs?platform=${tab}&job=${jobId}`;
}

export function HostHistoryPanel({
  hostId,
  hostName,
  onClose,
}: {
  hostId: number;
  hostName: string;
  onClose: () => void;
}) {
  const { t, dateLocale } = useTranslation();
  const cardRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    cardRef.current?.scrollIntoView({ block: "start" });
  }, [hostId]);
  const [profileId, setProfileId] = useState<number | "">("");
  const [rule, setRule] = useState("");
  const history = useQuery({
    queryKey: qk.of("host-history", hostId, profileId, rule),
    queryFn: () => api.hostHistory(hostId, profileId === "" ? undefined : profileId, rule),
    placeholderData: keepPreviousData,
  });

  return (
    <div ref={cardRef}>
    <Panel
      title={t("hosts.historyTitle", { name: hostName })}
      toolbar={
        <Button type="button" variant="secondary" className="pf-btn--sm" onClick={onClose}>
          {t("hosts.historyClose")}
        </Button>
      }
    >
      {history.isLoading && !history.data ? (
        <Spinner />
      ) : history.isError || !history.data ? (
        <QueryErrorState title={t("common.listLoadError")} onRetry={() => history.refetch()} />
      ) : (
        <>
          <div className="pf-host-history__filters">
            <div className="pf-form__group">
              <label htmlFor="host-history-profile">{t("hosts.historyProfile")}</label>
              <select
                id="host-history-profile"
                className="pf-select"
                value={profileId}
                onChange={(event) => {
                  setProfileId(event.target.value ? Number(event.target.value) : "");
                  setRule("");
                }}
              >
                <option value="">{t("hosts.historyProfileAll")}</option>
                {history.data.profiles.map((profile) => (
                  <option key={profile.id} value={profile.id}>
                    {profile.name}
                  </option>
                ))}
              </select>
            </div>
            <div className="pf-form__group">
              <label htmlFor="host-history-rule">{t("hosts.historyRule")}</label>
              <select
                id="host-history-rule"
                className="pf-select"
                value={rule}
                onChange={(event) => setRule(event.target.value)}
              >
                <option value="">{t("hosts.historyRuleAll")}</option>
                {history.data.rules.map((name) => (
                  <option key={name} value={name}>
                    {name}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <section className="pf-host-history__section">
            <h3>{t("hosts.historyRuns")}</h3>
            {history.data.runs.length === 0 ? (
              <p>{t("hosts.historyRunsEmpty")}</p>
            ) : (
              <div className="pf-table-wrap">
                <table className="pf-table">
                  <thead>
                    <tr>
                      <th>{t("hosts.historyWhen")}</th>
                      <th>{t("hosts.historyRun")}</th>
                      <th>{t("hosts.historyJob")}</th>
                      <th>{t("hosts.historyProfile")}</th>
                      <th>
                        {t("auditMap.legend.pass")} / {t("auditMap.legend.fail")}
                      </th>
                      <th>{t("common.status")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {history.data.runs.map((run) => (
                      <tr key={run.id}>
                        <td>{new Date(run.at).toLocaleString(dateLocale)}</td>
                        <td>
                          <Link to={`/reports?run=${run.id}`}>#{run.id}</Link>
                        </td>
                        <td>
                          <Link to={jobHref(run.job_id, run.job_scope, run.job_platform)}>{run.job_name}</Link>
                        </td>
                        <td>
                          {run.profile_id != null ? (
                            <Link to={`/profiles?id=${run.profile_id}`}>{run.profile_name}</Link>
                          ) : (
                            t("common.dash")
                          )}
                        </td>
                        <td>
                          <RunScore passCount={run.pass_count} failCount={run.fail_count} dash={t("common.dash")} passLabel={t("auditMap.legend.pass")} failLabel={t("auditMap.legend.fail")} />
                        </td>
                        <td>
                          <Badge variant={runStatusVariant(run.status)}>{runStatusLabel(t, run.status)}</Badge>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          <section className="pf-host-history__section">
            <h3>{t("hosts.historyTimeline")}</h3>
            {history.data.timeline.length === 0 ? (
              <p>{t("common.dash")}</p>
            ) : (
              <div className="pf-table-wrap">
                <table className="pf-table">
                  <thead>
                    <tr>
                      <th>{t("hosts.historyWhen")}</th>
                      <th>{t("hosts.historyRun")}</th>
                      <th>{t("hosts.historyResult")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {history.data.timeline.map((point) => (
                      <tr key={`${point.job_run_id}-${point.at}`}>
                        <td>{new Date(point.at).toLocaleString(dateLocale)}</td>
                        <td>
                          <Link to={`/reports?run=${point.job_run_id}`}>#{point.job_run_id}</Link>
                        </td>
                        <td>
                          {point.waived ? (
                            <Badge variant="warning">{t("hosts.historyWaiver")}</Badge>
                          ) : (
                            <Badge variant={checkStatusVariant(point.status)}>
                              {runStatusLabel(t, point.status)}
                            </Badge>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </>
      )}
    </Panel>
    </div>
  );
}
