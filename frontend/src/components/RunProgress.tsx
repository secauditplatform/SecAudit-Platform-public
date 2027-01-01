import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { api, type JobRun } from "../api/client";
import { useTranslation } from "../i18n/I18nProvider";
import { qk } from "../api/queryKeys";

export function RunProgress({ run, interactive = true }: { run: JobRun; interactive?: boolean }) {
  const { t } = useTranslation();
  const [open, setOpen] = useState(false);
  const total = run.hosts_total ?? 0;
  const active = run.status === "running" || run.status === "pending";
  const hosts = useQuery({
    queryKey: qk.of("run-hosts", run.id),
    queryFn: ({ signal }) => api.runHosts(run.id, signal),
    enabled: open && total > 0,
    refetchInterval: open && run.status === "running" ? 3000 : false,
  });
  if (!total || !active) return null;
  const done = run.hosts_done ?? 0;
  const failed = run.hosts_failed ?? 0;
  const pct = Math.min(100, Math.round((done / total) * 100));
  const waiting = run.status === "running" && done === 0;
  let eta: number | null = null;
  if (run.status === "running" && done > 0 && done < total && run.started_at) {
    const elapsed = Date.now() - new Date(run.started_at).getTime();
    eta = Math.max(1, Math.round(((elapsed / done) * (total - done)) / 60000));
  }
  const label = t("jobs.runProgress", { done, total });
  const track = (
    <>
      <span className="pf-run-progress__fill" style={{ width: `${pct}%` }} />
      {waiting ? <span className="pf-run-progress__sheen" /> : null}
    </>
  );
  return (
    <div className={`pf-run-progress${interactive ? "" : " pf-run-progress--static"}`} onClick={(event) => event.stopPropagation()}>
      <div className="pf-run-progress__row">
        {interactive ? (
          <button
            type="button"
            className={`pf-run-progress__bar${waiting ? " pf-run-progress__bar--wait" : ""}`}
            onClick={() => setOpen((value) => !value)}
            aria-expanded={open}
            role="progressbar"
            aria-valuemin={0}
            aria-valuemax={total}
            aria-valuenow={done}
            aria-label={label}
          >
            {track}
          </button>
        ) : (
          <span className={`pf-run-progress__bar${waiting ? " pf-run-progress__bar--wait" : ""}`} aria-hidden>
            {track}
          </span>
        )}
        <span className="pf-run-progress__count" aria-hidden={interactive}>
          <span className="pf-run-progress__done">{done}</span>
          <span className="pf-run-progress__sep">/</span>
          <span className="pf-run-progress__total">{total}</span>
        </span>
      </div>
      {failed > 0 || eta != null ? (
        <span className="pf-run-progress__meta">
          {failed > 0 ? t("jobs.runFailed", { count: failed }) : ""}
          {failed > 0 && eta != null ? " · " : ""}
          {eta != null ? t("jobs.runEta", { minutes: eta }) : ""}
        </span>
      ) : null}
      {interactive && open ? (
        <ul className="pf-run-progress__hosts">
          {(hosts.data ?? []).map((host) => (
            <li key={host.host_id}>
              <span>{host.host_name}</span>
              <span>{t(`jobs.host${host.status === "done" ? "Done" : host.status === "failed" ? "Failed" : "Pending"}`)}</span>
            </li>
          ))}
        </ul>
      ) : null}
    </div>
  );
}
