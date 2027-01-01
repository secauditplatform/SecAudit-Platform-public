import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { api, type SystemHealth } from "../api/client";
import { Badge } from "./ui/Badge";
import { Button } from "./ui/Button";
import { IconCheck, IconDownload, IconUserRound, IconUsers } from "./ui/Icons";
import { Spinner } from "./ui/Spinner";
import { useToast } from "./ui/Toast";
import { useTranslation } from "../i18n/I18nProvider";
import { qk } from "../api/queryKeys";

const COMPONENT_ORDER = ["postgres", "redis", "worker", "beat"] as const;
const QUEUE_ORDER = ["compliance", "remediation", "inventory", "aag", "maintenance"] as const;

const APPROVAL_OPTIONS = [
  {
    required: true,
    icon: <IconUsers />,
    labelKey: "settings.remediationApprovalSecond",
    hintKey: "settings.remediationApprovalSecondHint",
  },
  {
    required: false,
    icon: <IconUserRound />,
    labelKey: "settings.remediationApprovalSingle",
    hintKey: "settings.remediationApprovalSingleHint",
  },
] as const;

function statusVariant(status: string): "success" | "danger" | "neutral" {
  if (status === "ok") return "success";
  if (status === "error") return "danger";
  return "neutral";
}

function componentLabel(t: (key: string) => string, key: string): string {
  const map: Record<string, string> = {
    postgres: t("settings.healthPostgres"),
    redis: t("settings.healthRedis"),
    worker: t("settings.healthWorker"),
    beat: t("settings.healthBeat"),
  };
  return map[key] ?? key;
}

export function SystemHealthSettings() {
  const { t } = useTranslation();
  const toast = useToast();
  const queryClient = useQueryClient();
  const [retentionDays, setRetentionDays] = useState("0");

  const health = useQuery({
    queryKey: qk.of("system-health"),
    queryFn: ({ signal }) => api.systemHealth(signal),
    refetchInterval: 10_000,
  });

  useEffect(() => {
    if (health.data) {
      setRetentionDays(String(health.data.retention_days));
    }
  }, [health.data]);

  const saveRetention = useMutation({
    mutationFn: (days: number) => api.updateSystemHealthSettings({ retention_days: days }),
    onSuccess: (result) => {
      setRetentionDays(String(result.retention_days));
      queryClient.setQueryData<SystemHealth>(["system-health"], (prev) =>
        prev ? { ...prev, retention_days: result.retention_days } : prev
      );
      toast.success(t("settings.healthRetentionSaved"));
    },
    onError: (err) => toast.error(err instanceof Error ? err.message : t("toast.genericError")),
  });

  const saveApproval = useMutation({
    mutationFn: (required: boolean) =>
      api.updateSystemHealthSettings({ remediation_approval_required: required }),
    onSuccess: (result) => {
      queryClient.setQueryData<SystemHealth>(["system-health"], (prev) =>
        prev ? { ...prev, remediation_approval_required: result.remediation_approval_required } : prev
      );
      toast.success(t("settings.remediationApprovalSaved"));
    },
    onError: (err) => toast.error(err instanceof Error ? err.message : t("toast.genericError")),
  });

  const onExport = async (format: "csv" | "json") => {
    try {
      await api.exportAuditLogs(format);
      toast.success(t("settings.healthExportStarted"));
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("toast.genericError"));
    }
  };

  const onApplyRetention = () => {
    const parsed = Number.parseInt(retentionDays, 10);
    if (!Number.isFinite(parsed) || parsed < 0 || parsed > 3650) {
      toast.error(t("settings.healthRetentionInvalid"));
      return;
    }
    saveRetention.mutate(parsed);
  };

  const stepRetention = (delta: number) => {
    const current = Number.parseInt(retentionDays, 10);
    const base = Number.isFinite(current) ? current : 0;
    setRetentionDays(String(Math.min(3650, Math.max(0, base + delta))));
  };

  if (health.isLoading) {
    return (
      <div className="pf-settings-health pf-settings-health--loading">
        <Spinner />
      </div>
    );
  }

  if (health.isError || !health.data) {
    return (
      <div className="pf-settings-health">
        <p className="pf-settings-block__desc">{t("settings.healthLoadError")}</p>
        <Button variant="secondary" onClick={() => void health.refetch()}>
          {t("common.retry")}
        </Button>
      </div>
    );
  }

  const data: SystemHealth = health.data;
  const dirty = Number.parseInt(retentionDays, 10) !== data.retention_days;

  return (
    <div className="pf-settings-health">
      <section className="pf-settings-block" aria-labelledby="settings-health-status">
        <div className="pf-settings-block__head">
          <h3 id="settings-health-status" className="pf-settings-block__title">
            {t("settings.healthComponents")}
          </h3>
          <p className="pf-settings-block__desc">{t("settings.healthComponentsDesc")}</p>
        </div>
        <ul className="pf-settings-health__list">
          {COMPONENT_ORDER.map((key) => {
            const item = data.components[key];
            if (!item) return null;
            return (
              <li key={key} className="pf-settings-health__row">
                <span className="pf-settings-health__name">{componentLabel(t, key)}</span>
                <Badge variant={statusVariant(item.status)}>{item.status}</Badge>
                <span className="pf-settings-health__detail">{item.detail || "—"}</span>
              </li>
            );
          })}
        </ul>
      </section>

      <section className="pf-settings-block" aria-labelledby="settings-health-queues">
        <div className="pf-settings-block__head">
          <h3 id="settings-health-queues" className="pf-settings-block__title">
            {t("settings.healthQueues")}
          </h3>
          <p className="pf-settings-block__desc">{t("settings.healthQueuesDesc")}</p>
        </div>
        <ul className="pf-settings-health__list">
          {QUEUE_ORDER.map((queue) => (
            <li key={queue} className="pf-settings-health__row">
              <span className="pf-settings-health__name">{queue}</span>
              <span className="pf-settings-health__depth">{data.queues[queue] ?? 0}</span>
            </li>
          ))}
        </ul>
      </section>

      <section
        className="pf-settings-block pf-settings-block--retention"
        aria-labelledby="settings-health-retention"
      >
        <div className="pf-settings-health__retention-head">
          <div className="pf-settings-block__head">
            <h3 id="settings-health-retention" className="pf-settings-block__title">
              {t("settings.healthRetention")}
            </h3>
            <p className="pf-settings-block__desc">{t("settings.healthRetentionEditDesc")}</p>
          </div>
          <Badge variant={data.retention_days > 0 ? "success" : "neutral"}>
            {data.retention_days > 0
              ? t("settings.healthRetentionActive", { days: data.retention_days })
              : t("settings.healthRetentionIdle")}
          </Badge>
        </div>
        <div className="pf-settings-health__retention-row">
          <label className="pf-settings-health__retention-label" htmlFor="health-retention-days">
            {t("settings.healthRetentionLabel")}
          </label>
          <div className="pf-settings-health__stepper">
            <button
              type="button"
              className="pf-settings-health__step"
              aria-label={t("settings.healthRetentionDecrease")}
              disabled={saveRetention.isPending}
              onClick={() => stepRetention(-1)}
            >
              −
            </button>
            <input
              id="health-retention-days"
              className="pf-settings-health__retention-input"
              type="number"
              min={0}
              max={3650}
              step={1}
              value={retentionDays}
              onChange={(event) => setRetentionDays(event.target.value)}
              aria-describedby="health-retention-hint"
            />
            <span className="pf-settings-health__retention-unit">{t("settings.healthRetentionUnit")}</span>
            <button
              type="button"
              className="pf-settings-health__step"
              aria-label={t("settings.healthRetentionIncrease")}
              disabled={saveRetention.isPending}
              onClick={() => stepRetention(1)}
            >
              +
            </button>
          </div>
          <Button
            className="pf-btn--sm"
            variant="primary"
            onClick={onApplyRetention}
            disabled={!dirty || saveRetention.isPending}
            loading={saveRetention.isPending}
          >
            {t("settings.healthRetentionApply")}
          </Button>
        </div>
        <p id="health-retention-hint" className="pf-settings-health__retention-hint">
          {data.retention_days > 0
            ? t("settings.healthRetentionDays", { days: data.retention_days })
            : t("settings.healthRetentionOff")}
        </p>
      </section>

      <section className="pf-settings-block" aria-labelledby="settings-remediation-approval">
        <div className="pf-settings-block__head">
          <h3 id="settings-remediation-approval" className="pf-settings-block__title">
            {t("settings.remediationApproval")}
          </h3>
          <p className="pf-settings-block__desc">{t("settings.remediationApprovalDesc")}</p>
        </div>
        <div
          className="pf-theme-tiles pf-theme-tiles--two"
          role="radiogroup"
          aria-label={t("settings.remediationApproval")}
        >
          {APPROVAL_OPTIONS.map((option) => {
            const active = data.remediation_approval_required === option.required;
            return (
              <button
                key={String(option.required)}
                type="button"
                role="radio"
                aria-checked={active}
                className={`pf-theme-tile${active ? " is-active" : ""}`}
                disabled={saveApproval.isPending}
                onClick={() => {
                  if (!active) saveApproval.mutate(option.required);
                }}
              >
                <span className="pf-theme-tile__icon" aria-hidden>
                  {option.icon}
                </span>
                <span className="pf-theme-tile__copy">
                  <span className="pf-theme-tile__label">{t(option.labelKey)}</span>
                  <span className="pf-theme-tile__hint">{t(option.hintKey)}</span>
                </span>
                <span className="pf-theme-tile__check" aria-hidden>
                  {active ? <IconCheck /> : null}
                </span>
              </button>
            );
          })}
        </div>
      </section>

      <section className="pf-settings-block" aria-labelledby="settings-health-export">
        <div className="pf-settings-block__head">
          <h3 id="settings-health-export" className="pf-settings-block__title">
            {t("settings.healthExport")}
          </h3>
          <p className="pf-settings-block__desc">{t("settings.healthExportDesc")}</p>
        </div>
        <div className="pf-theme-tiles pf-theme-tiles--two">
          <button type="button" className="pf-theme-tile pf-theme-tile--action" onClick={() => void onExport("csv")}>
            <span className="pf-theme-tile__icon" aria-hidden>
              <IconDownload />
            </span>
            <span className="pf-theme-tile__copy">
              <span className="pf-theme-tile__label">{t("settings.healthExportCsv")}</span>
              <span className="pf-theme-tile__hint">{t("settings.healthExportCsvHint")}</span>
            </span>
          </button>
          <button type="button" className="pf-theme-tile pf-theme-tile--action" onClick={() => void onExport("json")}>
            <span className="pf-theme-tile__icon" aria-hidden>
              <IconDownload />
            </span>
            <span className="pf-theme-tile__copy">
              <span className="pf-theme-tile__label">{t("settings.healthExportJson")}</span>
              <span className="pf-theme-tile__hint">{t("settings.healthExportJsonHint")}</span>
            </span>
          </button>
        </div>
      </section>
    </div>
  );
}
