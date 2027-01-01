import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import "../components/table-filters.css";
import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { api, type ComplianceWaiver, type WaiverHistoryEntry, type WaiverStatus } from "../api/client";
import { useAuth } from "../auth/AuthProvider";
import {
  findProfileRule,
  hasProfileRuleMetadata,
  ProfileRuleMetadata,
  ProfileRuleSeverityChip,
  profileRuleDisplayName,
} from "../components/ProfileRuleDetail";
import { Badge } from "../components/ui/Badge";
import { Button } from "../components/ui/Button";
import { useConfirm } from "../components/ui/ConfirmDialog";
import { EmptyState } from "../components/ui/EmptyState";
import { PageHeader } from "../components/ui/PageHeader";
import { Panel } from "../components/ui/Panel";
import { Spinner } from "../components/ui/Spinner";
import { useToast } from "../components/ui/Toast";
import { useTranslation } from "../i18n/I18nProvider";
import { useHostsByIds } from "../hooks/useHostsByIds";
import { qk } from "../api/queryKeys";


const STATUS_OPTIONS: Array<WaiverStatus | "all"> = [
  "all",
  "pending",
  "approved",
  "rejected",
  "expired",
  "revoked",
];

type ExpiryFilter = "all" | "no_expiry" | "with_expiry" | "expired";

function statusVariant(status: WaiverStatus): "success" | "warning" | "danger" | "info" | "neutral" {
  switch (status) {
    case "approved":
      return "success";
    case "pending":
      return "warning";
    case "rejected":
    case "revoked":
    case "expired":
      return "danger";
    default:
      return "neutral";
  }
}

function isWaiverExpired(row: ComplianceWaiver): boolean {
  if (!row.expires_at) return false;
  return new Date(row.expires_at).getTime() < Date.now();
}

function waiverRules(row: ComplianceWaiver): string[] {
  const names = (row.rule_tech_names ?? []).map((item) => item.trim()).filter(Boolean);
  if (names.length) return names;
  return row.rule_tech_name ? [row.rule_tech_name] : [];
}

function historyKind(action: string): "success" | "danger" | "warning" | "info" {
  const name = action.replace(/^waiver\./, "");
  if (name === "approve" || name === "renew" || name === "create" || name === "bulk_approve") return "success";
  if (name === "reject" || name === "revoke" || name === "delete" || name === "bulk_reject") return "danger";
  if (name === "reopen" || name === "update" || name === "update_approved") return "warning";
  return "info";
}

function historyDetail(item: WaiverHistoryEntry, formatWhen: (value: string) => string): string {
  const meta = item.metadata_json ?? {};
  const parts: string[] = [];
  const ticket = typeof meta.change_ticket === "string" ? meta.change_ticket.trim() : "";
  const reason = typeof meta.reason === "string" ? meta.reason.trim() : "";
  const expires = typeof meta.expires_at === "string" ? meta.expires_at : "";
  if (ticket) parts.push(ticket);
  if (expires) {
    const parsed = new Date(expires);
    parts.push(Number.isNaN(parsed.getTime()) ? expires : formatWhen(expires));
  }
  if (reason) parts.push(reason.length > 160 ? `${reason.slice(0, 157)}…` : reason);
  return parts.join(" · ");
}

const emptyWaiverDraft = {
  profileId: "",
  rules: "",
  site: "",
  environment: "",
  tag: "",
  reason: "",
  ticket: "",
  expires: "",
};

export function WaiversPage() {
  const { t, dateLocale } = useTranslation();
  const toast = useToast();
  const queryClient = useQueryClient();
  const { confirm, prompt } = useConfirm();
  const { isAdmin, canOperate, roles } = useAuth();
  const canApprove = isAdmin || roles.includes("security_approver");
  const canDelete = canOperate;
  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState<WaiverStatus | "all">("all");
  const [profileFilter, setProfileFilter] = useState("all");
  const [hostFilter, setHostFilter] = useState("all");
  const [expiryFilter, setExpiryFilter] = useState<ExpiryFilter>("all");
  const [rejectReasonById, setRejectReasonById] = useState<Record<number, string>>({});
  const [selectedIds, setSelectedIds] = useState<Set<number>>(new Set());
  const [bulkChangeTicket, setBulkChangeTicket] = useState("");
  const [bulkRejectReason, setBulkRejectReason] = useState("");
  const [showCreate, setShowCreate] = useState(false);
  const [draft, setDraft] = useState(emptyWaiverDraft);
  const [historyId, setHistoryId] = useState<number | null>(null);
  const [openCheck, setOpenCheck] = useState<string | null>(null);

  const apiProfileId = profileFilter === "all" ? undefined : Number(profileFilter);
  const apiHostId =
    hostFilter === "all" || hostFilter === "global" || hostFilter === ""
      ? undefined
      : Number(hostFilter);

  const [waiversLimit, setWaiversLimit] = useState(50);
  const waiversQuery = useQuery({
    queryKey: qk.of("waivers", statusFilter, apiProfileId, apiHostId, waiversLimit),
    queryFn: () =>
      api.waiversPage({
        status: statusFilter === "all" ? undefined : statusFilter,
        profile_id: apiProfileId,
        host_id: apiHostId,
        offset: 0,
        limit: Math.min(200, waiversLimit),
      }).then(async (first) => {
        const items = [...first.items];
        let offset = items.length;
        while (items.length < waiversLimit && offset < first.total) {
          const page = await api.waiversPage({
            status: statusFilter === "all" ? undefined : statusFilter,
            profile_id: apiProfileId,
            host_id: apiHostId,
            offset,
            limit: Math.min(200, waiversLimit - items.length),
          });
          items.push(...page.items);
          offset += page.items.length;
          if (page.items.length === 0) break;
        }
        return { ...first, items };
      }),
  });
  const waivers = { ...waiversQuery, data: waiversQuery.data?.items };

  const profiles = useQuery({ queryKey: qk.of("profiles"), queryFn: () => api.profiles() });
  const waiverHostIds = useMemo(() => {
    const ids: number[] = [];
    for (const row of waivers.data ?? []) {
      if (row.host_id != null) ids.push(row.host_id);
    }
    return ids;
  }, [waivers.data]);
  const hosts = useHostsByIds(waiverHostIds);

  const profileLabel = useMemo(() => {
    const map = new Map<number, string>();
    profiles.data?.forEach((profile) => map.set(profile.id, profile.profile_name));
    return map;
  }, [profiles.data]);

  const hostLabel = useMemo(() => {
    const map = new Map<number, string>();
    hosts.data?.items?.forEach((host) => map.set(host.id, host.name || host.hostname));
    return map;
  }, [hosts.data]);

  const hostOptions = useMemo(() => {
    const ids = new Set<number>();
    for (const row of waivers.data ?? []) {
      if (row.host_id != null) ids.add(row.host_id);
    }
    return [...ids]
      .sort((left, right) =>
        (hostLabel.get(left) ?? String(left)).localeCompare(hostLabel.get(right) ?? String(right))
      )
      .map((id) => ({ id, label: hostLabel.get(id) ?? `#${id}` }));
  }, [waivers.data, hostLabel]);

  const filteredRows = useMemo(() => {
    const query = search.trim().toLowerCase();
    return (waivers.data ?? []).filter((row) => {
      if (hostFilter === "global" && row.host_id != null) return false;
      if (expiryFilter === "no_expiry" && row.expires_at) return false;
      if (expiryFilter === "with_expiry" && !row.expires_at) return false;
      if (expiryFilter === "expired" && !isWaiverExpired(row)) return false;
      if (!query) return true;
      const profileName = profileLabel.get(row.profile_id) ?? "";
      const hostName = row.host_id != null ? hostLabel.get(row.host_id) ?? String(row.host_id) : "";
      const haystack = [
        waiverRules(row).join(" "),
        row.reason,
        row.change_ticket ?? "",
        row.requested_by,
        row.approved_by ?? "",
        row.rejected_by ?? "",
        profileName,
        hostName,
        row.host_id != null ? String(row.host_id) : "",
      ]
        .join(" ")
        .toLowerCase();
      return haystack.includes(query);
    });
  }, [waivers.data, search, hostFilter, expiryFilter, profileLabel, hostLabel]);

  const pendingSelectable = useMemo(
    () => filteredRows.filter((row) => row.status === "pending" && row.is_active),
    [filteredRows]
  );

  const selectedPendingIds = useMemo(
    () => pendingSelectable.filter((row) => selectedIds.has(row.id)).map((row) => row.id),
    [pendingSelectable, selectedIds]
  );

  const allPendingSelected =
    pendingSelectable.length > 0 && pendingSelectable.every((row) => selectedIds.has(row.id));

  const hasActiveFilters =
    search.trim() !== "" ||
    statusFilter !== "all" ||
    profileFilter !== "all" ||
    hostFilter !== "all" ||
    expiryFilter !== "all";

  const invalidate = () => queryClient.invalidateQueries({ queryKey: qk.of("waivers") });

  const exportParams = {
    profile_id: apiProfileId,
    host_id: apiHostId,
    status: statusFilter === "all" ? undefined : statusFilter,
  };

  const history = useQuery({
    queryKey: qk.of("waiver-history", historyId),
    queryFn: () => api.waiverHistory(historyId!),
    enabled: historyId != null,
  });
  const historyProfileId = (waivers.data ?? []).find((row) => row.id === historyId)?.profile_id;
  const historyJobId = (waivers.data ?? []).find((row) => row.id === historyId)?.job_id ?? null;
  const historyProfileRules = useQuery({
    queryKey: qk.of("profile-rules", historyProfileId),
    queryFn: () => api.getProfileRules(historyProfileId!),
    enabled: historyProfileId != null,
  });
  const historyJobs = useQuery({
    queryKey: qk.of("jobs"),
    queryFn: () => api.jobs(),
    enabled: historyJobId != null,
  });
  const historyRuns = useQuery({
    queryKey: qk.of("job-runs", "waiver-history", historyJobId),
    queryFn: () => api.jobRuns({ job_id: historyJobId!, limit: 20 }),
    enabled: historyJobId != null,
  });

  const createMutation = useMutation({
    mutationFn: api.createWaiver,
    onSuccess: () => {
      toast.success(t("waivers.created"));
      setDraft(emptyWaiverDraft);
      setShowCreate(false);
      invalidate();
    },
    onError: (err) => toast.error(err instanceof Error ? err.message : t("toast.genericError")),
  });

  const renewMutation = useMutation({
    mutationFn: ({ id, expiresAt }: { id: number; expiresAt: string }) => api.renewWaiver(id, expiresAt),
    onSuccess: () => {
      toast.success(t("waivers.renewed"));
      invalidate();
      if (historyId != null) {
        queryClient.invalidateQueries({ queryKey: qk.of("waiver-history", historyId) });
      }
    },
    onError: (err) => toast.error(err instanceof Error ? err.message : t("toast.genericError")),
  });

  const submitCreate = () => {
    const rules = draft.rules
      .split(/\r?\n/)
      .map((item) => item.trim())
      .filter(Boolean);
    if (!draft.profileId || rules.length === 0) {
      toast.error(t("waivers.rulesRequired"));
      return;
    }
    if (!draft.reason.trim()) {
      toast.error(t("waivers.reasonPrompt"));
      return;
    }
    createMutation.mutate({
      profile_id: Number(draft.profileId),
      rule_tech_name: rules[0],
      rule_tech_names: rules,
      scope_site: draft.site.trim() || null,
      scope_environment: draft.environment.trim() || null,
      scope_tag: draft.tag.trim() || null,
      reason: draft.reason.trim(),
      change_ticket: draft.ticket.trim() || null,
      expires_at: draft.expires ? new Date(`${draft.expires}T23:59:59`).toISOString() : null,
    });
  };

  const handleRenew = async (row: ComplianceWaiver) => {
    const raw = await prompt({
      title: t("waivers.renewTitle"),
      subtitle: waiverRules(row).join(", "),
      message: t("waivers.renewLabel"),
      label: t("waivers.renewLabel"),
      placeholder: "2027-12-31",
      confirmLabel: t("waivers.renew"),
    });
    if (!raw) return;
    const parsed = raw.includes("T") ? new Date(raw) : new Date(`${raw.trim()}T23:59:59`);
    if (Number.isNaN(parsed.getTime())) {
      toast.error(t("waivers.renewLabel"));
      return;
    }
    renewMutation.mutate({ id: row.id, expiresAt: parsed.toISOString() });
  };

  const downloadExport = async (kind: "csv" | "pdf") => {
    try {
      if (kind === "csv") await api.downloadWaiversCsv(exportParams);
      else await api.downloadWaiversPdf(exportParams);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("toast.genericError"));
    }
  };

  const clearSelection = () => setSelectedIds(new Set());

  const toggleRow = (id: number) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const toggleSelectAllPending = () => {
    if (allPendingSelected) {
      setSelectedIds((prev) => {
        const next = new Set(prev);
        for (const row of pendingSelectable) next.delete(row.id);
        return next;
      });
      return;
    }
    setSelectedIds((prev) => {
      const next = new Set(prev);
      for (const row of pendingSelectable) next.add(row.id);
      return next;
    });
  };

  const reopenMutation = useMutation({
    mutationFn: (id: number) => api.reopenWaiver(id),
    onSuccess: () => {
      toast.success(t("waivers.reopened"));
      queryClient.invalidateQueries({ queryKey: qk.of("waivers") });
    },
    onError: (err) => toast.error(err instanceof Error ? err.message : t("toast.genericError")),
  });

  const approveMutation = useMutation({
    mutationFn: ({ id, changeTicket }: { id: number; changeTicket?: string }) =>
      api.approveWaiver(id, changeTicket),
    onSuccess: () => {
      toast.success(t("waivers.approved"));
      invalidate();
    },
    onError: (err) => toast.error(err instanceof Error ? err.message : t("toast.genericError")),
  });

  const rejectMutation = useMutation({
    mutationFn: ({ id, reason }: { id: number; reason?: string }) => api.rejectWaiver(id, reason),
    onSuccess: () => {
      toast.success(t("waivers.rejected"));
      invalidate();
    },
    onError: (err) => toast.error(err instanceof Error ? err.message : t("toast.genericError")),
  });

  const revokeMutation = useMutation({
    mutationFn: api.revokeWaiver,
    onSuccess: () => {
      toast.success(t("waivers.revoked"));
      invalidate();
    },
    onError: (err) => toast.error(err instanceof Error ? err.message : t("toast.genericError")),
  });

  const deleteMutation = useMutation({
    mutationFn: api.deleteWaiver,
    onSuccess: () => {
      toast.success(t("waivers.deleted"));
      invalidate();
    },
    onError: (err) => toast.error(err instanceof Error ? err.message : t("toast.genericError")),
  });

  const bulkApproveMutation = useMutation({
    mutationFn: ({ ids, changeTicket }: { ids: number[]; changeTicket?: string }) =>
      api.bulkApproveWaivers(ids, changeTicket),
    onSuccess: (result) => {
      const failed = result.failed.length;
      if (failed === 0) {
        toast.success(t("waivers.bulkApproved", { count: result.succeeded.length }));
      } else {
        toast.success(
          t("waivers.bulkApprovedPartial", {
            ok: result.succeeded.length,
            failed,
          })
        );
      }
      clearSelection();
      setBulkChangeTicket("");
      invalidate();
    },
    onError: (err) => toast.error(err instanceof Error ? err.message : t("toast.genericError")),
  });

  const bulkRejectMutation = useMutation({
    mutationFn: ({ ids, reason }: { ids: number[]; reason?: string }) =>
      api.bulkRejectWaivers(ids, reason),
    onSuccess: (result) => {
      const failed = result.failed.length;
      if (failed === 0) {
        toast.success(t("waivers.bulkRejected", { count: result.succeeded.length }));
      } else {
        toast.success(
          t("waivers.bulkRejectedPartial", {
            ok: result.succeeded.length,
            failed,
          })
        );
      }
      clearSelection();
      setBulkRejectReason("");
      invalidate();
    },
    onError: (err) => toast.error(err instanceof Error ? err.message : t("toast.genericError")),
  });

  const bulkPending =
    approveMutation.isPending ||
    rejectMutation.isPending ||
    bulkApproveMutation.isPending ||
    bulkRejectMutation.isPending;

  const clearFilters = () => {
    setSearch("");
    setStatusFilter("all");
    setProfileFilter("all");
    setHostFilter("all");
    setExpiryFilter("all");
  };

  const handleDelete = async (row: ComplianceWaiver) => {
    const ok = await confirm({
      title: t("waivers.deleteTitle"),
      message: t("waivers.deleteConfirm", { rule: row.rule_tech_name }),
      variant: "danger",
      confirmLabel: t("common.delete"),
    });
    if (!ok) return;
    deleteMutation.mutate(row.id);
  };

  const handleBulkApprove = async () => {
    if (selectedPendingIds.length === 0) return;
    const ticket = bulkChangeTicket.trim();
    const ok = await confirm({
      title: t("waivers.bulkApproveTitle"),
      message: ticket
        ? t("waivers.bulkApproveConfirmTicket", {
            count: selectedPendingIds.length,
            ticket,
          })
        : t("waivers.bulkApproveConfirm", { count: selectedPendingIds.length }),
      confirmLabel: t("waivers.bulkApprove"),
    });
    if (!ok) return;
    bulkApproveMutation.mutate({
      ids: selectedPendingIds,
      changeTicket: ticket || undefined,
    });
  };

  const handleBulkReject = async () => {
    if (selectedPendingIds.length === 0) return;
    const ok = await confirm({
      title: t("waivers.bulkRejectTitle"),
      message: t("waivers.bulkRejectConfirm", { count: selectedPendingIds.length }),
      variant: "danger",
      confirmLabel: t("waivers.bulkReject"),
    });
    if (!ok) return;
    bulkRejectMutation.mutate({
      ids: selectedPendingIds,
      reason: bulkRejectReason.trim() || undefined,
    });
  };

  const totalRows = waivers.data?.length ?? 0;
  const historyRow = (waivers.data ?? []).find((row) => row.id === historyId);
  const historyRunsList = historyRuns.data?.items ?? [];
  const historyResultRun =
    historyRunsList.find((item) => item.status === "completed") ??
    historyRunsList.find((item) => item.status === "failed");
  const historyJobTo = historyResultRun
    ? `/reports?run=${historyResultRun.id}&focus=checks`
    : historyRow?.job_id != null
      ? `/jobs?job=${historyRow.job_id}`
      : "";

  return (
    <>
      <PageHeader title={t("waivers.title")} description={t("waivers.description")} />

      <Panel
        title={t("waivers.list")}
        noPadding
        toolbar={
          <>
            <Button variant="secondary" className="pf-btn--sm" type="button" onClick={() => void downloadExport("csv")}>
              {t("waivers.exportCsv")}
            </Button>
            <Button variant="secondary" className="pf-btn--sm" type="button" onClick={() => void downloadExport("pdf")}>
              {t("waivers.exportPdf")}
            </Button>
            {canOperate ? (
              <Button className="pf-btn--sm" type="button" onClick={() => setShowCreate((open) => !open)}>
                {t("waivers.create")}
              </Button>
            ) : null}
          </>
        }
      >
        {showCreate && canOperate ? (
        <div className="pf-filters">
          <div className="pf-form__row">
            <div className="pf-form__group">
              <label htmlFor="waiver-profile">{t("waivers.profile")}</label>
              <select
                id="waiver-profile"
                className="pf-select"
                value={draft.profileId}
                onChange={(e) => setDraft({ ...draft, profileId: e.target.value })}
              >
                <option value="">{t("waivers.chooseProfile")}</option>
                {profiles.data?.map((profile) => (
                  <option key={profile.id} value={profile.id}>
                    {profile.profile_name}
                  </option>
                ))}
              </select>
            </div>
            <div className="pf-form__group">
              <label htmlFor="waiver-expires">{t("waivers.expires")}</label>
              <input
                id="waiver-expires"
                className="pf-input"
                type="date"
                value={draft.expires}
                onChange={(e) => setDraft({ ...draft, expires: e.target.value })}
              />
            </div>
          </div>
          <div className="pf-form__group">
            <label htmlFor="waiver-rules">{t("waivers.rules")}</label>
            <textarea
              id="waiver-rules"
              className="pf-input"
              rows={4}
              value={draft.rules}
              placeholder={t("waivers.rulesPlaceholder")}
              onChange={(e) => setDraft({ ...draft, rules: e.target.value })}
            />
            <p className="pf-form__hint">{t("waivers.rulesHint")}</p>
          </div>
          <div className="pf-form__row">
            <div className="pf-form__group">
              <label htmlFor="waiver-site">{t("waivers.site")}</label>
              <input
                id="waiver-site"
                className="pf-input"
                value={draft.site}
                onChange={(e) => setDraft({ ...draft, site: e.target.value })}
              />
            </div>
            <div className="pf-form__group">
              <label htmlFor="waiver-environment">{t("waivers.environment")}</label>
              <input
                id="waiver-environment"
                className="pf-input"
                value={draft.environment}
                onChange={(e) => setDraft({ ...draft, environment: e.target.value })}
              />
            </div>
            <div className="pf-form__group">
              <label htmlFor="waiver-tag">{t("waivers.tag")}</label>
              <input
                id="waiver-tag"
                className="pf-input"
                value={draft.tag}
                onChange={(e) => setDraft({ ...draft, tag: e.target.value })}
              />
            </div>
          </div>
          <div className="pf-form__group">
            <label htmlFor="waiver-reason">{t("waivers.reason")}</label>
            <textarea
              id="waiver-reason"
              className="pf-input"
              rows={2}
              value={draft.reason}
              onChange={(e) => setDraft({ ...draft, reason: e.target.value })}
            />
          </div>
          <div className="pf-form__group">
            <label htmlFor="waiver-ticket">{t("waivers.changeTicket")}</label>
            <input
              id="waiver-ticket"
              className="pf-input"
              value={draft.ticket}
              placeholder={t("waivers.changeTicketPlaceholder")}
              onChange={(e) => setDraft({ ...draft, ticket: e.target.value })}
            />
          </div>
          <Button className="pf-btn--sm" type="button" onClick={submitCreate} loading={createMutation.isPending}>
            {t("common.save")}
          </Button>
        </div>
        ) : null}
        <div className="pf-filters">
          <div className="pf-filters__grid pf-filters__grid--waivers">
            <div className="pf-filters__group">
              <label htmlFor="waivers-filter-search">{t("waivers.listSearchLabel")}</label>
              <input
                id="waivers-filter-search"
                className="pf-input"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder={t("waivers.listSearch")}
              />
            </div>
            <div className="pf-filters__group">
              <label htmlFor="waivers-filter-profile">{t("waivers.profile")}</label>
              <select
                id="waivers-filter-profile"
                className="pf-select"
                value={profileFilter}
                onChange={(e) => setProfileFilter(e.target.value)}
              >
                <option value="all">{t("reports.allProfiles")}</option>
                {(profiles.data ?? []).map((profile) => (
                  <option key={profile.id} value={String(profile.id)}>
                    {profile.profile_name}
                  </option>
                ))}
              </select>
            </div>
            <div className="pf-filters__group">
              <label htmlFor="waivers-filter-host">{t("waivers.listHostFilter")}</label>
              <select
                id="waivers-filter-host"
                className="pf-select"
                value={hostFilter}
                onChange={(e) => setHostFilter(e.target.value)}
              >
                <option value="all">{t("waivers.listHostAll")}</option>
                <option value="global">{t("waivers.listHostGlobal")}</option>
                {hostOptions.map((host) => (
                  <option key={host.id} value={String(host.id)}>
                    {host.label}
                  </option>
                ))}
              </select>
            </div>
            <div className="pf-filters__group">
              <label htmlFor="waivers-filter-status">{t("common.status")}</label>
              <select
                id="waivers-filter-status"
                className="pf-select"
                value={statusFilter}
                onChange={(e) => setStatusFilter(e.target.value as WaiverStatus | "all")}
              >
                {STATUS_OPTIONS.map((status) => (
                  <option key={status} value={status}>
                    {status === "all" ? t("waivers.allStatuses") : t(`waivers.status.${status}`)}
                  </option>
                ))}
              </select>
            </div>
            <div className="pf-filters__group">
              <label htmlFor="waivers-filter-expiry">{t("waivers.listExpiryFilter")}</label>
              <select
                id="waivers-filter-expiry"
                className="pf-select"
                value={expiryFilter}
                onChange={(e) => setExpiryFilter(e.target.value as ExpiryFilter)}
              >
                <option value="all">{t("waivers.listExpiryAll")}</option>
                <option value="no_expiry">{t("waivers.noExpiry")}</option>
                <option value="with_expiry">{t("waivers.listExpirySet")}</option>
                <option value="expired">{t("waivers.listExpiryExpired")}</option>
              </select>
            </div>
          </div>
          <div className="pf-filters__footer">
            <p className="pf-filters__summary">
              {hasActiveFilters
                ? t("profiles.filterResultsActive", {
                    count: filteredRows.length,
                    total: totalRows,
                  })
                : t("profiles.filterShown", {
                    count: filteredRows.length,
                    total: totalRows,
                  })}
            </p>
            {hasActiveFilters ? (
              <Button variant="secondary" className="pf-btn--sm" type="button" onClick={clearFilters}>
                {t("profiles.clearFilters")}
              </Button>
            ) : null}
          </div>
        </div>

        {canApprove && pendingSelectable.length > 0 ? (
          <div className="pf-waivers-bulk">
            <div className="pf-waivers-bulk__start">
              <Button
                variant="secondary"
                className="pf-btn--sm"
                type="button"
                disabled={bulkPending}
                onClick={toggleSelectAllPending}
              >
                {allPendingSelected ? t("waivers.clearSelection") : t("waivers.selectAllPending")}
              </Button>
              <span className="pf-waivers-bulk__meta">
                {t("waivers.selectedPending", { count: selectedPendingIds.length })}
              </span>
            </div>
            <div className="pf-waivers-bulk__fields">
              <input
                className="pf-input"
                value={bulkChangeTicket}
                onChange={(e) => setBulkChangeTicket(e.target.value)}
                placeholder={t("waivers.changeTicketPlaceholder")}
                aria-label={t("waivers.changeTicket")}
                disabled={bulkPending || selectedPendingIds.length === 0}
              />
              <input
                className="pf-input"
                value={bulkRejectReason}
                onChange={(e) => setBulkRejectReason(e.target.value)}
                placeholder={t("waivers.rejectReason")}
                aria-label={t("waivers.rejectReason")}
                disabled={bulkPending || selectedPendingIds.length === 0}
              />
            </div>
            <div className="pf-waivers-bulk__actions">
              <Button
                variant="secondary"
                className="pf-btn--sm"
                type="button"
                disabled={bulkPending || selectedPendingIds.length === 0}
                onClick={() => void handleBulkApprove()}
              >
                {t("waivers.bulkApprove")}
              </Button>
              <Button
                variant="danger-secondary"
                className="pf-btn--sm"
                type="button"
                disabled={bulkPending || selectedPendingIds.length === 0}
                onClick={() => void handleBulkReject()}
              >
                {t("waivers.bulkReject")}
              </Button>
            </div>
          </div>
        ) : null}

        {waivers.isLoading ? (
          <Spinner />
        ) : totalRows === 0 ? (
          <EmptyState title={t("waivers.empty")} description={t("waivers.emptyDesc")} />
        ) : filteredRows.length === 0 ? (
          <EmptyState title={t("jobs.noFilterResults")} description={t("jobs.noFilterResultsDesc")} />
        ) : (
          <div className="pf-table-wrap">
            <table className="pf-table">
              <thead>
                <tr>
                  {canApprove ? (
                    <th className="pf-table__check" scope="col" aria-label={t("waivers.selectColumn")} />
                  ) : null}
                  <th>{t("waivers.rule")}</th>
                  <th>{t("waivers.profile")}</th>
                  <th>{t("reports.hostId")}</th>
                  <th>{t("common.status")}</th>
                  <th>{t("waivers.requestedBy")}</th>
                  <th>{t("waivers.changeTicket")}</th>
                  <th>{t("waivers.expires")}</th>
                  <th>{t("waivers.reason")}</th>
                  <th className="pf-table__col-actions">{t("common.actions")}</th>
                </tr>
              </thead>
              <tbody>
                {filteredRows.map((row: ComplianceWaiver) => {
                  const isPending = row.status === "pending" && row.is_active;
                  return (
                    <tr key={row.id} className={historyId === row.id ? "pf-table__row--selected" : undefined}>
                      {canApprove ? (
                        <td className="pf-table__check">
                          {isPending ? (
                            <input
                              type="checkbox"
                              className="pf-checkbox-control"
                              checked={selectedIds.has(row.id)}
                              disabled={bulkPending}
                              onChange={() => toggleRow(row.id)}
                              aria-label={t("waivers.selectRow", { rule: row.rule_tech_name })}
                            />
                          ) : null}
                        </td>
                      ) : null}
                      <td className="pf-table__mono">{waiverRules(row).join(", ")}</td>
                      <td>{profileLabel.get(row.profile_id) ?? `#${row.profile_id}`}</td>
                      <td className="pf-table__mono">
                        {row.host_id != null
                          ? hostLabel.get(row.host_id) ?? row.host_id
                          : t("waivers.allHosts")}
                        {row.scope_site ? ` · ${t("waivers.scopeSite", { name: row.scope_site })}` : ""}
                        {row.scope_environment
                          ? ` · ${t("waivers.scopeEnvironment", { name: row.scope_environment })}`
                          : ""}
                        {row.scope_tag ? ` · ${t("waivers.scopeTag", { name: row.scope_tag })}` : ""}
                      </td>
                      <td>
                        <Badge variant={statusVariant(row.status)}>
                          {t(`waivers.status.${row.status}`)}
                        </Badge>
                      </td>
                      <td>{row.requested_by}</td>
                      <td className="pf-table__mono">{row.change_ticket || t("common.dash")}</td>
                      <td>
                        {row.expires_at
                          ? new Date(row.expires_at).toLocaleString(dateLocale)
                          : t("waivers.noExpiry")}
                      </td>
                      <td>{row.reason}</td>
                      <td className="pf-table__col-actions">
                        <div className="pf-table__actions pf-table__actions--allow-wrap">
                          {canApprove && isPending && (
                            <>
                              <Button
                                variant="secondary"
                                className="pf-btn--sm"
                                onClick={() =>
                                  approveMutation.mutate({
                                    id: row.id,
                                    changeTicket: bulkChangeTicket.trim() || undefined,
                                  })
                                }
                                disabled={bulkPending}
                              >
                                {t("waivers.approve")}
                              </Button>
                              <input
                                className="pf-input"
                                style={{ width: "8rem" }}
                                placeholder={t("waivers.rejectReason")}
                                value={rejectReasonById[row.id] ?? ""}
                                onChange={(e) =>
                                  setRejectReasonById((prev) => ({
                                    ...prev,
                                    [row.id]: e.target.value,
                                  }))
                                }
                              />
                              <Button
                                variant="danger-secondary"
                                className="pf-btn--sm"
                                onClick={() =>
                                  rejectMutation.mutate({
                                    id: row.id,
                                    reason: rejectReasonById[row.id]?.trim() || undefined,
                                  })
                                }
                                disabled={bulkPending}
                              >
                                {t("waivers.reject")}
                              </Button>
                            </>
                          )}
                          {canOperate && row.status === "approved" && row.is_active && (
                            <Button
                              variant="secondary"
                              className="pf-btn--sm"
                              onClick={() => reopenMutation.mutate(row.id)}
                              disabled={reopenMutation.isPending}
                            >
                              {t("waivers.reopen")}
                            </Button>
                          )}
                          {canApprove && row.status === "approved" && row.is_active && (
                            <>
                              <Button
                                variant="secondary"
                                className="pf-btn--sm"
                                onClick={() => void handleRenew(row)}
                                disabled={renewMutation.isPending}
                              >
                                {t("waivers.renew")}
                              </Button>
                              <Button
                                variant="danger-secondary"
                                className="pf-btn--sm"
                                onClick={() => revokeMutation.mutate(row.id)}
                                disabled={revokeMutation.isPending}
                              >
                                {t("waivers.revoke")}
                              </Button>
                            </>
                          )}
                          <Button
                            variant="secondary"
                            className="pf-btn--sm"
                            aria-pressed={historyId === row.id}
                            onClick={() => {
                              setOpenCheck(null);
                              setHistoryId(historyId === row.id ? null : row.id);
                            }}
                          >
                            {t("waivers.history")}
                          </Button>
                          {canDelete ? (
                            <Button
                              variant="danger-secondary"
                              className="pf-btn--sm"
                              onClick={() => void handleDelete(row)}
                              disabled={deleteMutation.isPending}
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
          </div>
        )}
        {(waiversQuery.data?.total ?? 0) > (waivers.data?.length ?? 0) ? (
          <Button variant="link" className="pf-btn--sm" type="button" onClick={() => setWaiversLimit((value) => value + 50)}>
            {t("jobs.showMoreRows", { count: (waiversQuery.data?.total ?? 0) - (waivers.data?.length ?? 0) })}
          </Button>
        ) : null}
      </Panel>
      {historyId != null && historyRow ? (
        <Panel title={t("waivers.history")}>
          <div className="pf-waiver-history__subject">
            <div className="pf-waiver-history__facts">
              <Link className="pf-waiver-history__fact" to={`/profiles?id=${historyRow.profile_id}`}>
                <span className="pf-waiver-history__kicker">{t("waivers.profile")}</span>
                <span className="pf-waiver-history__fact-name">
                  {profileLabel.get(historyRow.profile_id) ?? `#${historyRow.profile_id}`}
                </span>
              </Link>
              {historyRow.job_id != null ? (
                <Link className="pf-waiver-history__fact" to={historyJobTo}>
                  <span className="pf-waiver-history__kicker">{t("scheduledReports.job")}</span>
                  <span className="pf-waiver-history__fact-name">
                    {historyJobs.data?.find((job) => job.id === historyRow.job_id)?.name ??
                      `#${historyRow.job_id}`}
                  </span>
                </Link>
              ) : null}
            </div>
            {historyProfileRules.isLoading ? (
              <Spinner />
            ) : historyProfileRules.isError ? (
              <p className="pf-waiver-history__missing">
                {(historyProfileRules.error as Error).message}
              </p>
            ) : (
              <div className="pf-profile-rules">
                {waiverRules(historyRow).map((name, index) => {
                  const rule = findProfileRule(historyProfileRules.data, name);
                  const expanded = openCheck === name;
                  const displayName = rule ? profileRuleDisplayName(rule) : name;
                  const canExpand = Boolean(rule && hasProfileRuleMetadata(rule));
                  return (
                    <div
                      key={name}
                      className={`pf-profile-rule${expanded ? " pf-profile-rule--expanded" : ""}`}
                    >
                      <div className="pf-profile-rule__head">
                        <button
                          type="button"
                          className="pf-profile-rule__toggle pf-profile-rule__toggle--lead"
                          onClick={() => setOpenCheck(expanded ? null : name)}
                          aria-expanded={expanded}
                          disabled={!canExpand}
                        >
                          <span className="pf-profile-rule__chevron" aria-hidden />
                          <span className="pf-profile-rule__number">{index + 1}</span>
                          <span className="pf-profile-rule__title">{displayName}</span>
                        </button>
                        <span className="pf-profile-rule__tags">
                          {name !== displayName ? (
                            <span className="pf-profile-rule__id pf-table__mono">{name}</span>
                          ) : null}
                          {rule ? <ProfileRuleSeverityChip rule={rule} /> : null}
                        </span>
                      </div>
                      {!rule ? (
                        <p className="pf-waiver-history__missing">{t("waivers.historyCheckMissing")}</p>
                      ) : null}
                      {expanded && rule ? (
                        <div className="pf-profile-rule__body">
                          <ProfileRuleMetadata
                            rule={rule}
                            labels={{
                              description: t("profiles.ruleDescription"),
                              risk: t("profiles.ruleRisk"),
                              location: t("profiles.ruleLocation"),
                              backupPaths: t("profiles.ruleBackupPaths"),
                              scapRuleId: t("profiles.scapRuleId"),
                            }}
                          />
                        </div>
                      ) : null}
                    </div>
                  );
                })}
              </div>
            )}
          </div>
          {history.isLoading ? (
            <Spinner />
          ) : history.data?.length ? (
            <ol className="pf-waiver-history">
              {history.data.map((item) => {
                const kind = historyKind(item.action);
                const actionKey = `waivers.historyAction.${item.action.replace(/^waiver\./, "")}`;
                const actionLabel = t(actionKey);
                const detail = historyDetail(item, (value) => new Date(value).toLocaleString(dateLocale));
                return (
                  <li key={item.id} className="pf-waiver-history__item">
                    <span className={`pf-waiver-history__dot pf-waiver-history__dot--${kind}`} aria-hidden />
                    <div className="pf-waiver-history__body">
                      <div className="pf-waiver-history__head">
                        <Badge variant={kind}>{actionLabel === actionKey ? item.action : actionLabel}</Badge>
                        <span className="pf-waiver-history__meta">
                          <span className="pf-waiver-history__actor">{item.actor_username}</span>
                          <time className="pf-waiver-history__time" dateTime={item.created_at}>
                            {new Date(item.created_at).toLocaleString(dateLocale)}
                          </time>
                        </span>
                      </div>
                      {detail ? <p className="pf-waiver-history__detail">{detail}</p> : null}
                    </div>
                  </li>
                );
              })}
            </ol>
          ) : (
            <p className="pf-waiver-history__empty">{t("waivers.historyEmpty")}</p>
          )}
        </Panel>
      ) : null}
    </>
  );
}
