import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import "../components/table-filters.css";
import "./hosts-scan.css";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { api, type Host, type HostCriticality, type InventoryScan, type NetworkVendor } from "../api/client";

const NETWORK_VENDORS: NetworkVendor[] = [
  "cisco_ios",
  "cisco_nxos",
  "cisco_asa",
  "juniper_junos",
  "arista_eos",
  "huawei",
  "h3c",
  "fortinet",
  "palo_alto",
  "check_point",
  "eltex",
  "mikrotik",
  "usergate",
  "continent",
  "qtech",
  "generic",
];
import { HostCredentialPopover } from "../components/HostCredentialPopover";
import { HostHistoryPanel } from "../components/HostHistoryPanel";
import { DirectoryDiscoveryPanel } from "../components/DirectoryDiscoveryPanel";
import { InventoryConnectorsPanel } from "../components/InventoryConnectorsPanel";
import { HostCsvImportPanel } from "../components/HostCsvImportPanel";
import { HostSelectionToolbar } from "../components/HostSelectionToolbar";
import { isUnixOsType } from "../components/OperationsTabs";
import { OpsListExpandFooter } from "../components/OpsListExpandFooter";
import { Badge } from "../components/ui/Badge";
import { Button } from "../components/ui/Button";
import { EmptyState } from "../components/ui/EmptyState";
import { QueryErrorState } from "../components/ui/QueryErrorState";
import { PageHeader } from "../components/ui/PageHeader";
import { Panel } from "../components/ui/Panel";
import { Pagination } from "../components/ui/Pagination";
import { SortableTh } from "../components/ui/SortableTh";
import { Spinner } from "../components/ui/Spinner";
import { useConfirm } from "../components/ui/ConfirmDialog";
import { useToast } from "../components/ui/Toast";
import { useTranslation } from "../i18n/I18nProvider";
import { detectTargetType } from "./scanTargets";
import { useAuth } from "../auth/AuthProvider";
import { ObjectOwnerCell } from "../components/ObjectOwnerCell";
import { useTableSort } from "../hooks/useTableSort";
import { sliceOpsList } from "../utils/opsListLimit";
import { hostCriticalityVariant } from "../utils/statusVariant";
import { qk } from "../api/queryKeys";


function useDebouncedValue<T>(value: T, delayMs: number): T {
  const [debounced, setDebounced] = useState(value);
  useEffect(() => {
    const timer = window.setTimeout(() => setDebounced(value), delayMs);
    return () => window.clearTimeout(timer);
  }, [value, delayMs]);
  return debounced;
}

function supportsSshFingerprint(osType: string | undefined): boolean {
  return (osType ?? "linux").toLowerCase() === "linux" || isUnixOsType(osType);
}

function scanMethodLabel(
  scan: Pick<InventoryScan, "method" | "nmap_flags" | "snmp_port">,
  t: (key: string, params?: Record<string, string | number>) => string,
): string {
  if ((scan.method ?? "nmap") === "snmp") {
    return t("hosts.scanMethodSnmpUsed", { port: scan.snmp_port ?? 161 });
  }
  return `${t("hosts.scanNmapFlagsUsed")}: ${formatNmapFlagsDisplay(scan.nmap_flags, t("hosts.scanNmapFlagsDefault"))}`;
}

function formatNmapFlagsDisplay(raw: string | null | undefined, fallback: string): string {
  if (!raw) return fallback;
  try {
    const data = JSON.parse(raw) as { mode?: string; flags?: string[]; discovery?: string[]; port_scan?: string[] };
    if (data.mode === "custom") {
      return data.flags?.join(" ") || fallback;
    }
    const discovery = data.discovery?.join(" ") ?? "-sn";
    const portScan = data.port_scan?.join(" ") ?? "-Pn -sT -F -T4 --max-retries 1 --host-timeout 30s --open";
    return `${discovery}; ${portScan}`;
  } catch {
    return raw;
  }
}

function parseHostEditId(value: string | null): number | null {
  if (!value) return null;
  const id = Number(value);
  return Number.isInteger(id) && id > 0 ? id : null;
}

function formatHostDeleteError(message: string, t: (key: string) => string): string {
  const normalized = message.toLowerCase();
  if (normalized.includes("active run")) return t("hosts.deleteBlockedActiveRun");
  if (normalized.includes("not found")) return t("hosts.deleteNotFound");
  if (normalized.includes("related data") || normalized.includes("server error")) {
    return t("hosts.deleteFailed");
  }
  return message;
}

function scanStatusVariant(status: string): "success" | "danger" | "warning" | "info" | "neutral" {
  switch (status) {
    case "completed":
      return "success";
    case "failed":
      return "danger";
    case "running":
      return "info";
    case "pending":
      return "warning";
    case "cancelled":
      return "danger";
    default:
      return "neutral";
  }
}

function ScanTaskRow({
  scan,
  expanded,
  onToggle,
  onStop,
  onDelete,
  hostNameById,
  onEditHost,
  stopPending,
  deletePending,
}: {
  scan: InventoryScan;
  expanded: boolean;
  onToggle: () => void;
  onStop: () => void;
  onDelete: () => void;
  hostNameById: Map<number, string>;
  onEditHost?: (hostId: number) => void;
  stopPending: boolean;
  deletePending: boolean;
}) {
  const { t, dateLocale } = useTranslation();
  const queryClient = useQueryClient();
  const detail = useQuery({
    queryKey: qk.of("inventory-scan", scan.id),
    queryFn: ({ signal }) => api.getInventoryScan(scan.id, signal),
    enabled: expanded,
    refetchInterval: (query) => {
      const status = query.state.data?.status;
      return status === "pending" || status === "running" ? 3000 : false;
    },
  });

  useEffect(() => {
    if ((detail.data?.hosts_created ?? 0) > 0) {
      queryClient.invalidateQueries({ queryKey: qk.of("hosts") });
    }
  }, [detail.data?.hosts_created, queryClient]);

  const live = detail.data ?? scan;
  const isLive = live.status === "pending" || live.status === "running";
  const activeCount = detail.data?.results.filter((r) => r.is_active).length;
  const results = detail.data?.results ?? [];
  const linkedCount = results.filter((r) => r.host_id != null).length;
  const skippedExisting = Math.max(0, linkedCount - (live.hosts_created ?? 0));

  useEffect(() => {
    if (!isLive || !detail.data) return;
    queryClient.setQueryData(["inventory-scans"], (prev: InventoryScan[] | undefined) => {
      if (!prev) return prev;
      return prev.map((item) =>
        item.id === detail.data!.id
          ? {
              ...item,
              status: detail.data!.status,
              hosts_found: detail.data!.hosts_found,
              hosts_created: detail.data!.hosts_created,
              error_message: detail.data!.error_message,
            }
          : item
      );
    });
  }, [
    isLive,
    detail.data?.id,
    detail.data?.status,
    detail.data?.hosts_found,
    detail.data?.hosts_created,
    detail.data?.error_message,
    detail.data,
    queryClient,
  ]);

  return (
    <div className={`pf-scan-task${expanded ? " pf-scan-task--expanded" : ""}`}>
      <div className="pf-scan-task__header">
        <button type="button" className="pf-scan-task__toggle" onClick={onToggle} aria-expanded={expanded}>
          <span className="pf-scan-task__chevron" aria-hidden />
          <div className="pf-scan-task__main">
            <span className="pf-scan-task__target">
              #{scan.id} · {scan.target}
            </span>
            <div className="pf-scan-task__meta">
              <Badge variant={scanStatusVariant(live.status)} literal>
                {live.status}
              </Badge>
              <span>
                {t("hosts.scanFound")}: <strong>{live.hosts_found}</strong>
              </span>
              {detail.data && (live.status === "completed" || isLive) && (
                <span>
                  {t("hosts.scanActive")}: <strong>{activeCount ?? 0}</strong>
                </span>
              )}
              <span>
                {t("hosts.scanCreated")}: <strong>{live.hosts_created}</strong>
              </span>
              {skippedExisting > 0 ? (
                <span>
                  {t("hosts.scanSkippedExisting")}: <strong>{skippedExisting}</strong>
                </span>
              ) : null}
              <span className="pf-scan-task__flags" title={scanMethodLabel(scan, t)}>
                {scanMethodLabel(scan, t)}
              </span>
              <span>{new Date(scan.created_at).toLocaleString(dateLocale)}</span>
            </div>
          </div>
        </button>
        <div className="pf-scan-task__actions pf-table__actions">
          {(live.status === "pending" || live.status === "running") && (
            <Button variant="secondary" className="pf-btn--sm" onClick={onStop} disabled={stopPending}>
              {t("common.stop")}
            </Button>
          )}
          <Button variant="danger-secondary" className="pf-btn--sm" onClick={onDelete} disabled={deletePending}>
            {t("common.delete")}
          </Button>
        </div>
      </div>
      {expanded && (
        <div className="pf-scan-task__body">
          <p className="pf-scan-task__flags-detail">
            <span className="pf-table__muted">{scanMethodLabel(live, t)}</span>
          </p>
          {isLive && (
            <p className="pf-table__muted">
              {(live.method ?? "nmap") === "snmp" || results.length === 0
                ? t("hosts.scanInProgressDiscovery")
                : t("hosts.scanInProgressPorts")}
            </p>
          )}
          {detail.isLoading ? (
            <Spinner />
          ) : detail.data?.error_message ? (
            <div className="pf-alert pf-alert--error">{detail.data.error_message}</div>
          ) : results.length === 0 ? (
            <p className="pf-table__muted">{isLive ? t("hosts.scanWaitingResults") : t("hosts.scanEmpty")}</p>
          ) : (
            <div className="pf-table-wrap">
              <table className="pf-table pf-table--compact">
                <thead>
                  <tr>
                    <th>{t("hosts.scanIp")}</th>
                    <th>{t("hosts.scanHostname")}</th>
                    <th>{t("hosts.scanPorts")}</th>
                    <th>{t("hosts.scanHostLink")}</th>
                    <th>{t("common.status")}</th>
                  </tr>
                </thead>
                <tbody>
                  {results.map((row) => {
                    const portsPending = isLive && row.ports_scanned === false;
                    return (
                      <tr key={row.id}>
                        <td className="pf-table__mono">{row.ip_address}</td>
                        <td>
                          {row.resolved_hostname || t("common.dash")}
                          {row.platform_hint ? (
                            <div className="pf-table__muted" title={row.platform_hint}>
                              {row.platform_hint.split("\n")[0]}
                            </div>
                          ) : null}
                        </td>
                        <td className="pf-table__mono">
                          {row.open_ports.length > 0
                            ? row.open_ports.join(", ")
                            : portsPending
                              ? t("hosts.scanPortsPending")
                              : t("hosts.scanNoPorts")}
                        </td>
                        <td>
                          {row.host_id ? (
                            onEditHost ? (
                              <Button
                                variant="link"
                                className="pf-btn--sm"
                                onClick={() => onEditHost(row.host_id!)}
                              >
                                {hostNameById.get(row.host_id) ??
                                  row.resolved_hostname ??
                                  `#${row.host_id}`}
                              </Button>
                            ) : (
                              hostNameById.get(row.host_id) ??
                              row.resolved_hostname ??
                              `#${row.host_id}`
                            )
                          ) : (
                            t("common.dash")
                          )}
                        </td>
                        <td>
                          <Badge variant={row.is_active ? "success" : "neutral"}>
                            {row.is_active
                              ? t("hosts.scanActive")
                              : portsPending
                                ? t("hosts.scanPortsPending")
                                : t("hosts.scanNoPorts")}
                          </Badge>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

function parseTagInput(value: string): string[] {
  return [...new Set(value.split(",").map((tag) => tag.trim()).filter(Boolean))];
}

function hostHasCredential(host: Host): boolean {
  return (host.linked_credentials?.length ?? 0) > 0 || host.credential_id != null;
}

const HOSTS_PAGE_SIZE = 50;
const SCAN_STATUS_OPTIONS = ["all", "pending", "running", "completed", "failed", "cancelled"] as const;
type ScanStatusFilter = (typeof SCAN_STATUS_OPTIONS)[number];
type HostStatusFilter = "all" | "active" | "inactive";
type HostCredentialFilter = "all" | "with" | "without";

export function HostsPage() {
  const { t } = useTranslation();
  const { canSeeObjectOwners, canOperate, canDiscover } = useAuth();
  const { confirm } = useConfirm();
  const toast = useToast();
  const queryClient = useQueryClient();
  const [searchParams, setSearchParams] = useSearchParams();
  const emptyHostForm = () => ({
    name: "",
    hostname: "",
    port: "22",
    os_type: "linux",
    site: "",
    environment: "",
    zone: "",
    criticality: "" as HostCriticality | "",
    network_vendor: "" as NetworkVendor | "",
    network_transport: "cli",
    os_family: "",
    credential_id: "" as number | "",
    is_active: true,
    tags: "",
  });
  const [form, setForm] = useState(emptyHostForm);
  const [editingId, setEditingId] = useState<number | null>(null);
  const [scanTarget, setScanTarget] = useState("127.0.0.1");
  const [scanMethod, setScanMethod] = useState<"nmap" | "snmp">("nmap");
  const [scanNmapFlags, setScanNmapFlags] = useState("");
  const [scanCredentialId, setScanCredentialId] = useState<number | "">("");
  const [scanSnmpPort, setScanSnmpPort] = useState("161");
  const [expandedScanId, setExpandedScanId] = useState<number | null>(null);
  const [scanHistoryCollapsed, setScanHistoryCollapsed] = useState(false);
  const [scanListExpanded, setScanListExpanded] = useState(false);
  const [scanSearch, setScanSearch] = useState("");
  const [scanStatusFilter, setScanStatusFilter] = useState<ScanStatusFilter>("all");
  const [hostSearch, setHostSearch] = useState("");
  const [hostOsFilter, setHostOsFilter] = useState("all");
  const [hostStatusFilter, setHostStatusFilter] = useState<HostStatusFilter>("all");
  const [hostCredentialFilter, setHostCredentialFilter] = useState<HostCredentialFilter>("all");
  const [hostSiteFilter, setHostSiteFilter] = useState("all");
  const [hostEnvironmentFilter, setHostEnvironmentFilter] = useState("all");
  const [hostCriticalityFilter, setHostCriticalityFilter] = useState<HostCriticality | "all">("all");
  const [selectedHostIds, setSelectedHostIds] = useState<number[]>([]);
  const [historyHost, setHistoryHost] = useState<Host | null>(null);
  const [bulkSite, setBulkSite] = useState("");
  const [bulkEnvironment, setBulkEnvironment] = useState("");
  const [bulkCriticality, setBulkCriticality] = useState<HostCriticality | "">("");
  const [bulkCredentialId, setBulkCredentialId] = useState<number | "">("");
  const hostFormPanelRef = useRef<HTMLDivElement | null>(null);
  const urlEditHostId = parseHostEditId(searchParams.get("edit"));
  const debouncedHostSearch = useDebouncedValue(hostSearch, 300);
  const [hostsPage, setHostsPage] = useState(1);

  const serverOsType =
    hostOsFilter !== "all" && hostOsFilter !== "unix" ? hostOsFilter : undefined;
  const serverIsActive =
    hostStatusFilter === "active" ? true : hostStatusFilter === "inactive" ? false : undefined;

  useEffect(() => {
    setHostsPage(1);
  }, [
    debouncedHostSearch,
    serverOsType,
    serverIsActive,
    hostSiteFilter,
    hostEnvironmentFilter,
    hostCriticalityFilter,
  ]);

  const hostsOffset = (hostsPage - 1) * HOSTS_PAGE_SIZE;
  const hosts = useQuery({
    queryKey: qk.of(
      "hosts",
      hostsOffset,
      HOSTS_PAGE_SIZE,
      debouncedHostSearch,
      serverOsType,
      serverIsActive,
      hostSiteFilter,
      hostEnvironmentFilter,
      hostCriticalityFilter,
    ),
    queryFn: () =>
      api.hosts({
        offset: hostsOffset,
        limit: HOSTS_PAGE_SIZE,
        search: debouncedHostSearch.trim() || undefined,
        os_type: serverOsType,
        is_active: serverIsActive,
        site: hostSiteFilter !== "all" ? hostSiteFilter : undefined,
        environment: hostEnvironmentFilter !== "all" ? hostEnvironmentFilter : undefined,
        criticality: hostCriticalityFilter !== "all" ? hostCriticalityFilter : undefined,
      }),
  });
  const hostsTotal = hosts.data?.total ?? 0;
  const credentials = useQuery({ queryKey: qk.of("credentials"), queryFn: api.credentials });
  const hostTagSuggestions = useQuery({ queryKey: qk.of("host-tags"), queryFn: api.hostTags });
  const scans = useQuery({
    queryKey: qk.of("inventory-scans"),
    queryFn: ({ signal }) => api.inventoryScans(signal),
    refetchInterval: (query) => {
      const hasActive = query.state.data?.some((s) => s.status === "pending" || s.status === "running");
      return hasActive ? 3000 : false;
    },
  });

  const parsedPort = Number(form.port);
  const portValid = Number.isInteger(parsedPort) && parsedPort >= 1 && parsedPort <= 65535;

  const hostNameById = useMemo(
    () => new Map(hosts.data?.items?.map((h) => [h.id, h.name])),
    [hosts.data]
  );
  const hostById = useMemo(
    () => new Map(hosts.data?.items?.map((h) => [h.id, h])),
    [hosts.data]
  );

  const scrollToHostForm = useCallback(() => {
    requestAnimationFrame(() => {
      hostFormPanelRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
      document.getElementById("host-name")?.focus();
    });
  }, []);

  const startEdit = useCallback(
    (host: Host, options?: { updateUrl?: boolean }) => {
      setEditingId(host.id);
      setForm({
        name: host.name,
        hostname: host.hostname,
        port: String(host.port ?? 22),
        os_type: host.os_type ?? "linux",
        site: host.site ?? "",
        environment: host.environment ?? "",
        zone: host.zone ?? "",
        criticality: host.criticality ?? "",
        network_vendor: host.network_vendor ?? "",
        network_transport: host.network_transport ?? "cli",
        os_family: host.os_family ?? "",
        credential_id: host.credential_id ?? "",
        is_active: host.is_active,
        tags: (host.tags ?? []).join(", "),
      });
      if (options?.updateUrl !== false) {
        setSearchParams({ edit: String(host.id) }, { replace: true });
      }
      scrollToHostForm();
    },
    [scrollToHostForm, setSearchParams]
  );

  const startEditById = useCallback(
    async (hostId: number, options?: { updateUrl?: boolean }) => {
      const cached = hostById.get(hostId);
      if (cached) {
        startEdit(cached, options);
        return;
      }
      try {
        const host = await api.getHost(hostId);
        startEdit(host, options);
      } catch (err) {
        toast.error(err instanceof Error ? err.message : t("toast.genericError"));
      }
    },
    [hostById, startEdit, t, toast]
  );

  useEffect(() => {
    if (urlEditHostId == null || editingId === urlEditHostId) return;
    void startEditById(urlEditHostId, { updateUrl: false });
  }, [urlEditHostId, editingId, startEditById]);

  const createMutation = useMutation({
    mutationFn: async ({ data, tags }: { data: Omit<Host, "id">; tags: string[] }) => {
      const host = await api.createHost(data);
      if (tags.length > 0) await api.setHostTags(host.id, tags);
      return host;
    },
    onSuccess: (_host, { tags }) => {
      queryClient.invalidateQueries({ queryKey: qk.of("hosts") });
      queryClient.invalidateQueries({ queryKey: qk.of("host-tags") });
      setForm(emptyHostForm());
      toast.success(t("toast.hostCreated"));
      if (tags.length > 0) toast.success(t("hosts.tagsSaved"));
    },
    onError: (err) => toast.error(err instanceof Error ? err.message : t("toast.genericError")),
  });

  const updateMutation = useMutation({
    mutationFn: async ({
      id,
      data,
      tags,
    }: {
      id: number;
      data: Partial<Omit<Host, "id">>;
      tags: string[];
    }) => {
      const host = await api.updateHost(id, data);
      await api.setHostTags(id, tags);
      return host;
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: qk.of("hosts") });
      queryClient.invalidateQueries({ queryKey: qk.of("host-tags") });
      setEditingId(null);
      setForm(emptyHostForm());
      if (searchParams.has("edit")) {
        setSearchParams({}, { replace: true });
      }
      toast.success(t("toast.hostUpdated"));
    },
    onError: (err) => toast.error(err instanceof Error ? err.message : t("toast.genericError")),
  });

  const bulkClassifyMutation = useMutation({
    mutationFn: api.bulkClassifyHosts,
    onSuccess: (result) => {
      queryClient.invalidateQueries({ queryKey: qk.of("hosts") });
      setBulkSite("");
      setBulkEnvironment("");
      setBulkCriticality("");
      setSelectedHostIds([]);
      toast.success(t("hosts.bulkClassifyDone", { count: result.updated.length }));
      if (result.skipped.length > 0) {
        toast.error(t("hosts.bulkClassifySkipped", { count: result.skipped.length }));
      }
    },
    onError: (err) => toast.error(err instanceof Error ? err.message : t("toast.genericError")),
  });

  const bulkDeleteMutation = useMutation({
    mutationFn: api.bulkDeleteHosts,
    onSuccess: (result) => {
      queryClient.invalidateQueries({ queryKey: qk.of("hosts") });
      setSelectedHostIds([]);
      if (result.deleted.length > 0) toast.success(t("toast.hostDeleted"));
      if (result.conflicts.length > 0) {
        toast.error(
          `${t("hosts.bulkDeleteConflicts", { count: result.conflicts.length })} ${result.conflicts
            .map((c) => `#${c.host_id} ${formatHostDeleteError(c.detail, t)}`)
            .join("; ")}`,
        );
      }
    },
    onError: (err) => toast.error(err instanceof Error ? err.message : t("toast.genericError")),
  });

  const bulkBindCredentialMutation = useMutation({
    mutationFn: ({ hostIds, credentialId }: { hostIds: number[]; credentialId: number }) =>
      Promise.allSettled(hostIds.map((id) => api.linkHostCredential(id, credentialId))),
    onSuccess: (results) => {
      queryClient.invalidateQueries({ queryKey: qk.of("hosts") });
      const failed = results.filter((r) => r.status === "rejected").length;
      const params = { count: results.length - failed, failed };
      if (failed > 0) toast.error(t("hosts.bulkBindDone", params));
      else toast.success(t("hosts.bulkBindDone", params));
      setBulkCredentialId("");
      setSelectedHostIds([]);
    },
  });

  const bulkClearSshMutation = useMutation({
    mutationFn: (hostIds: number[]) =>
      Promise.allSettled(hostIds.map((id) => api.updateHost(id, { clear_ssh_host_key: true }))),
    onSuccess: (results) => {
      queryClient.invalidateQueries({ queryKey: qk.of("hosts") });
      const failed = results.filter((r) => r.status === "rejected").length;
      const params = { count: results.length - failed, failed };
      if (failed > 0) toast.error(t("hosts.bulkClearDone", params));
      else toast.success(t("hosts.bulkClearDone", params));
      setSelectedHostIds([]);
    },
  });

  const deleteMutation = useMutation({
    mutationFn: api.deleteHost,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: qk.of("hosts") });
      toast.success(t("toast.hostDeleted"));
    },
    onError: (err) =>
      toast.error(
        err instanceof Error ? formatHostDeleteError(err.message, t) : t("toast.genericError")
      ),
  });

  const scanFingerprintMutation = useMutation({
    mutationFn: api.scanHostSshFingerprint,
    onSuccess: (result) => {
      queryClient.invalidateQueries({ queryKey: qk.of("hosts") });
      toast.success(t("hosts.sshFingerprintSaved", { fingerprint: result.fingerprint }));
    },
    onError: (err) => toast.error(err instanceof Error ? err.message : t("toast.genericError")),
  });

  const preflightMutation = useMutation({
    mutationFn: (hostId: number) => api.preflightHost(hostId),
    onSuccess: (result) => {
      const failed = result.checks.filter((c) => c.status === "fail").map((c) => c.name);
      if (result.ok) {
        toast.success(
          t("preflight.ok", { target: result.target, ms: result.duration_ms })
        );
      } else {
        toast.error(
          t("preflight.fail", {
            target: result.target,
            checks: failed.join(", ") || result.error || "auth",
          })
        );
      }
    },
    onError: (err) => toast.error(err instanceof Error ? err.message : t("toast.genericError")),
  });

  const scanMutation = useMutation({
    mutationFn: api.startInventoryScan,
    onSuccess: (scan) => {
      queryClient.invalidateQueries({ queryKey: qk.of("inventory-scans") });
      setExpandedScanId(scan.id);
      setScanHistoryCollapsed(false);
    },
  });

  const stopScanMutation = useMutation({
    mutationFn: api.stopInventoryScan,
    onSuccess: () => queryClient.invalidateQueries({ queryKey: qk.of("inventory-scans") }),
  });

  const deleteScanMutation = useMutation({
    mutationFn: api.deleteInventoryScan,
    onSuccess: (_data, scanId) => {
      queryClient.invalidateQueries({ queryKey: qk.of("inventory-scans") });
      if (expandedScanId === scanId) {
        setExpandedScanId(null);
      }
    },
  });

  const handleDelete = (id: number) => {
    deleteMutation.mutate(id);
  };

  const cancelEdit = () => {
    setEditingId(null);
    setForm(emptyHostForm());
    if (searchParams.has("edit")) {
      setSearchParams({}, { replace: true });
    }
  };

  const isEditing = editingId !== null;

  const hostRows = hosts.data?.items ?? [];

  const filteredScans = useMemo(() => {
    if (!scans.data) return [];
    const query = scanSearch.trim().toLowerCase();
    return scans.data.filter((scan) => {
      if (scanStatusFilter !== "all" && scan.status !== scanStatusFilter) return false;
      if (!query) return true;
      return (
        scan.target.toLowerCase().includes(query) ||
        String(scan.id).includes(query) ||
        formatNmapFlagsDisplay(scan.nmap_flags, "").toLowerCase().includes(query) ||
        (scan.method ?? "nmap").includes(query)
      );
    });
  }, [scans.data, scanSearch, scanStatusFilter]);

  const visibleScans = useMemo(
    () => sliceOpsList(filteredScans, scanListExpanded),
    [filteredScans, scanListExpanded]
  );

  const hasActiveScanFilters = scanSearch.trim() !== "" || scanStatusFilter !== "all";

  // Server already applies search/os/status/site/environment/criticality; only credential + unix stay local.
  const filteredHostRows = useMemo(() => {
    return hostRows.filter((host) => {
      if (hostOsFilter === "unix" && !isUnixOsType(host.os_type)) return false;
      if (hostCredentialFilter === "with" && !hostHasCredential(host)) return false;
      if (hostCredentialFilter === "without" && hostHasCredential(host)) return false;
      return true;
    });
  }, [hostRows, hostOsFilter, hostCredentialFilter]);

  const hostSiteOptions = useMemo(() => {
    const values = new Set(
      hostRows.map((host) => host.site?.trim()).filter(Boolean) as string[]
    );
    if (hostSiteFilter !== "all") values.add(hostSiteFilter);
    return [...values].sort((a, b) => a.localeCompare(b));
  }, [hostRows, hostSiteFilter]);

  const hostEnvironmentOptions = useMemo(() => {
    const values = new Set(
      hostRows.map((host) => host.environment?.trim()).filter(Boolean) as string[]
    );
    if (hostEnvironmentFilter !== "all") values.add(hostEnvironmentFilter);
    return [...values].sort((a, b) => a.localeCompare(b));
  }, [hostRows, hostEnvironmentFilter]);

  const hasActiveHostFilters =
    hostSearch.trim() !== "" ||
    hostOsFilter !== "all" ||
    hostStatusFilter !== "all" ||
    hostCredentialFilter !== "all" ||
    hostSiteFilter !== "all" ||
    hostEnvironmentFilter !== "all" ||
    hostCriticalityFilter !== "all";

  type HostSortKey =
    | "name"
    | "hostname"
    | "port"
    | "os_type"
    | "site"
    | "environment"
    | "criticality"
    | "is_active";
  const hostAccessor = useCallback((host: Host, key: HostSortKey) => {
    if (key === "is_active") return host.is_active;
    return host[key];
  }, []);
  const { sortedRows: sortedHosts, sort: hostSort, toggleSort: toggleHostSort } = useTableSort<
    Host,
    HostSortKey
  >(filteredHostRows, { key: "name", direction: "asc" }, hostAccessor);

  const filteredHostIdKey = sortedHosts.map((host) => host.id).join(",");
  useEffect(() => {
    const allowed = new Set(
      filteredHostIdKey
        .split(",")
        .filter(Boolean)
        .map((value) => Number(value))
    );
    setSelectedHostIds((prev) => {
      const next = prev.filter((id) => allowed.has(id));
      return next.length === prev.length ? prev : next;
    });
  }, [filteredHostIdKey]);

  const clearScanFilters = () => {
    setScanSearch("");
    setScanStatusFilter("all");
    setScanListExpanded(false);
  };

  const clearHostFilters = () => {
    setHostSearch("");
    setHostOsFilter("all");
    setHostStatusFilter("all");
    setHostCredentialFilter("all");
    setHostSiteFilter("all");
    setHostEnvironmentFilter("all");
    setHostCriticalityFilter("all");
  };

  const handleStopScan = async (id: number, target: string) => {
    const ok = await confirm({
      title: t("common.stop"),
      message: t("hosts.scanStopConfirm", { target }),
      variant: "warning",
    });
    if (ok) stopScanMutation.mutate(id);
  };

  const handleDeleteScan = (id: number) => {
    deleteScanMutation.mutate(id);
  };

  const allFilteredSelected =
    sortedHosts.length > 0 && sortedHosts.every((host) => selectedHostIds.includes(host.id));

  const toggleHostSelected = (hostId: number) => {
    setSelectedHostIds((prev) =>
      prev.includes(hostId) ? prev.filter((id) => id !== hostId) : [...prev, hostId]
    );
  };

  const applyBulkDelete = async () => {
    const ok = await confirm({
      title: t("hosts.deleteSelected"),
      message: t("hosts.bulkDeleteConfirm", { count: selectedHostIds.length }),
      variant: "danger",
    });
    if (ok) bulkDeleteMutation.mutate(selectedHostIds);
  };

  const applyBulkClearSsh = async () => {
    const ok = await confirm({
      title: t("hosts.bulkClearSshKey"),
      message: t("hosts.bulkClearSshConfirm", { count: selectedHostIds.length }),
      variant: "warning",
    });
    if (ok) bulkClearSshMutation.mutate(selectedHostIds);
  };

  const applyBulkClassify = () => {
    const site = bulkSite.trim();
    const environment = bulkEnvironment.trim();
    if (!site && !environment && !bulkCriticality) {
      toast.error(t("hosts.bulkClassifyNeedField"));
      return;
    }
    bulkClassifyMutation.mutate({
      host_ids: selectedHostIds,
      ...(site ? { site } : {}),
      ...(environment ? { environment } : {}),
      ...(bulkCriticality ? { criticality: bulkCriticality } : {}),
    });
  };

  return (
    <>
      <PageHeader title={t("hosts.title")} description={t("hosts.description")} />

      {historyHost ? (
        <HostHistoryPanel
          hostId={historyHost.id}
          hostName={historyHost.name}
          onClose={() => setHistoryHost(null)}
        />
      ) : null}
      {canOperate ? (
      <div ref={hostFormPanelRef}>
      <Panel title={isEditing ? t("hosts.editTitle", { name: form.name }) : t("hosts.addHost")}>
        <div className="pf-form pf-form--wide">
          <div className="pf-form__row pf-form__row--host-primary">
            <div className="pf-form__group">
              <label htmlFor="host-name">{t("hosts.name")}</label>
              <input
                id="host-name"
                className="pf-input"
                value={form.name}
                onChange={(e) => setForm({ ...form, name: e.target.value })}
                placeholder="prod-db-01"
              />
            </div>
            <div className="pf-form__group">
              <label htmlFor="host-hostname">{t("hosts.hostname")}</label>
              <input
                id="host-hostname"
                className="pf-input"
                value={form.hostname}
                onChange={(e) => setForm({ ...form, hostname: e.target.value })}
                placeholder="10.0.0.15 or host.example.com"
              />
            </div>
            <div className="pf-form__group">
              <label htmlFor="host-port">{t("hosts.port")}</label>
              <input
                id="host-port"
                className="pf-input"
                type="number"
                min={1}
                max={65535}
                value={form.port}
                onChange={(e) => setForm({ ...form, port: e.target.value })}
              />
            </div>
          </div>
          <div className="pf-form__row pf-form__row--host-secondary">
            <div className="pf-form__group">
              <label htmlFor="host-os">{t("hosts.osType")}</label>
              <select
                id="host-os"
                className="pf-select"
                value={form.os_type}
                onChange={(e) => setForm({ ...form, os_type: e.target.value })}
              >
                <option value="linux">{t("hosts.osLinux")}</option>
                <option value="windows">{t("hosts.osWindows")}</option>
                <option value="freebsd">{t("hosts.osFreebsd")}</option>
                <option value="openbsd">{t("hosts.osOpenbsd")}</option>
                <option value="netbsd">{t("hosts.osNetbsd")}</option>
                <option value="unix">{t("hosts.osUnix")}</option>
                <option value="network">{t("hosts.osNetwork")}</option>
              </select>
            </div>
            {form.os_type === "network" ? (
              <div className="pf-form__group">
                <label htmlFor="host-network-vendor">{t("hosts.networkVendor")}</label>
                <select
                  id="host-network-vendor"
                  className="pf-select"
                  value={form.network_vendor}
                  onChange={(e) =>
                    setForm({
                      ...form,
                      network_vendor: e.target.value as NetworkVendor | "",
                    })
                  }
                >
                  <option value="">{t("common.dash")}</option>
                  {NETWORK_VENDORS.map((vendor) => (
                    <option key={vendor} value={vendor}>
                      {vendor}
                    </option>
                  ))}
                </select>
              </div>
            ) : null}
            {form.os_type === "network" ? (
              <div className="pf-form__group">
                <label htmlFor="host-network-transport">{t("hosts.networkTransport")}</label>
                <select
                  id="host-network-transport"
                  className="pf-select"
                  value={form.network_transport}
                  onChange={(e) => setForm({ ...form, network_transport: e.target.value })}
                >
                  <option value="cli">{t("hosts.networkTransportCli")}</option>
                  <option value="netconf">{t("hosts.networkTransportNetconf")}</option>
                  <option value="restconf">{t("hosts.networkTransportRestconf")}</option>
                  <option value="rest">{t("hosts.networkTransportRest")}</option>
                </select>
              </div>
            ) : null}
            <div className="pf-form__group">
              <label htmlFor="host-site">{t("hosts.site")}</label>
              <input
                id="host-site"
                className="pf-input"
                value={form.site}
                onChange={(e) => setForm({ ...form, site: e.target.value })}
                placeholder={t("hosts.sitePlaceholder")}
              />
            </div>
            <div className="pf-form__group">
              <label htmlFor="host-environment">{t("hosts.environment")}</label>
              <input
                id="host-environment"
                className="pf-input"
                value={form.environment}
                onChange={(e) => setForm({ ...form, environment: e.target.value })}
                placeholder={t("hosts.environmentPlaceholder")}
              />
            </div>
            <div className="pf-form__group">
              <label htmlFor="host-zone" className="pf-host-zone__label">
                {t("hosts.zone")}
                <span className="pf-canary__help">
                  <button
                    type="button"
                    className="pf-canary__help-btn"
                    aria-describedby="host-zone-tip"
                    aria-label={t("hosts.zoneHint")}
                  >
                    ?
                  </button>
                  <span id="host-zone-tip" className="pf-canary__tip" role="tooltip">
                    {t("hosts.zoneHint")}
                  </span>
                </span>
              </label>
              <input
                id="host-zone"
                className="pf-input"
                value={form.zone}
                onChange={(e) => setForm({ ...form, zone: e.target.value })}
                placeholder={t("hosts.zonePlaceholder")}
              />
            </div>
            <div className="pf-form__group">
              <label htmlFor="host-criticality">{t("hosts.criticality")}</label>
              <select
                id="host-criticality"
                className="pf-select"
                value={form.criticality}
                onChange={(e) =>
                  setForm({ ...form, criticality: e.target.value as HostCriticality | "" })
                }
              >
                <option value="">{t("hosts.criticalityUnset")}</option>
                <option value="low">{t("hosts.criticalityLabel.low")}</option>
                <option value="medium">{t("hosts.criticalityLabel.medium")}</option>
                <option value="high">{t("hosts.criticalityLabel.high")}</option>
                <option value="critical">{t("hosts.criticalityLabel.critical")}</option>
              </select>
            </div>
            <div className="pf-form__group pf-form__group--host-credential">
              <label htmlFor="host-cred">{t("hosts.credential")}</label>
              <select
                id="host-cred"
                className="pf-select"
                value={form.credential_id}
                onChange={(e) =>
                  setForm({ ...form, credential_id: e.target.value ? Number(e.target.value) : "" })
                }
              >
                <option value="">{t("hosts.notSelected")}</option>
                {credentials.data
                  ?.filter((c) => c.credential_type !== "snmp_v2c" && c.credential_type !== "snmp_v3")
                  .map((c) => (
                  <option key={c.id} value={c.id}>
                    {c.name}
                    {c.username ? ` (${c.username})` : ""} · {c.credential_type}
                  </option>
                ))}
              </select>
            </div>
            <div className="pf-form__group">
              <label htmlFor="host-tags">{t("hosts.tags")}</label>
              <input
                id="host-tags"
                className="pf-input"
                value={form.tags}
                onChange={(e) => setForm({ ...form, tags: e.target.value })}
                placeholder={t("hosts.tagsPlaceholder")}
              />
              <div className="pf-host-tags">
                {(hostTagSuggestions.data ?? [])
                  .filter((tag) => !parseTagInput(form.tags).includes(tag.name))
                  .slice(0, 12)
                  .map((tag) => (
                    <button
                      key={tag.id}
                      type="button"
                      className="pf-btn pf-btn--link pf-btn--sm"
                      onClick={() =>
                        setForm({ ...form, tags: [...parseTagInput(form.tags), tag.name].join(", ") })
                      }
                    >
                      {tag.name}
                    </button>
                  ))}
              </div>
            </div>
          </div>
          <div className="pf-form__actions">
            {isEditing ? (
              <label className="pf-form__checkbox-label" htmlFor="host-active">
                <input
                  id="host-active"
                  type="checkbox"
                  className="pf-checkbox-control"
                  checked={form.is_active}
                  onChange={(e) => setForm({ ...form, is_active: e.target.checked })}
                />
                {t("hosts.isActive")}
              </label>
            ) : null}
            <div className="pf-form__actions-buttons">
            {isEditing ? (
              <>
                <Button
                  onClick={() =>
                    updateMutation.mutate({
                      id: editingId,
                      data: {
                        name: form.name,
                        hostname: form.hostname,
                        port: parsedPort,
                        os_type: form.os_type,
                        site: form.site.trim() || null,
                        environment: form.environment.trim() || null,
                        zone: form.zone.trim() || null,
                        criticality: form.criticality || null,
                        network_vendor: form.os_type === "network" ? form.network_vendor || null : null,
                        network_transport: form.os_type === "network" ? form.network_transport || "cli" : null,
                        os_family: form.os_type === "network" ? form.os_family.trim() || null : null,
                        credential_id: form.credential_id === "" ? null : form.credential_id,
                        is_active: form.is_active,
                      },
                      tags: parseTagInput(form.tags),
                    })
                  }
                  disabled={!form.name || !form.hostname || !portValid || updateMutation.isPending}
                >
                  {t("hosts.saveChanges")}
                </Button>
                <Button variant="secondary" onClick={cancelEdit}>
                  {t("common.cancel")}
                </Button>
              </>
            ) : (
              <Button
                onClick={() =>
                  createMutation.mutate({
                    data: {
                      name: form.name,
                      hostname: form.hostname,
                      port: parsedPort,
                      os_type: form.os_type,
                      site: form.site.trim() || null,
                      environment: form.environment.trim() || null,
                      zone: form.zone.trim() || null,
                      criticality: form.criticality || null,
                      network_vendor: form.os_type === "network" ? form.network_vendor || null : null,
                      network_transport: form.os_type === "network" ? form.network_transport || "cli" : null,
                      os_family: form.os_type === "network" ? form.os_family.trim() || null : null,
                      credential_id: form.credential_id === "" ? undefined : form.credential_id,
                      is_active: true,
                    },
                    tags: parseTagInput(form.tags),
                  })
                }
                disabled={!form.name || !form.hostname || !portValid || createMutation.isPending}
              >
                {t("hosts.addButton")}
              </Button>
            )}
            </div>
          </div>
          {(createMutation.isError || updateMutation.isError) && (
            <div className="pf-alert pf-alert--error">
              {((createMutation.error || updateMutation.error) as Error).message}
            </div>
          )}
        </div>
      </Panel>
      </div>
      ) : null}

      <Panel title={t("hosts.list")} noPadding>
        {hosts.isLoading ? (
          <Spinner />
        ) : hosts.isError ? (
          <QueryErrorState
            title={t("common.listLoadError")}
            message={hosts.error instanceof Error ? hosts.error.message : undefined}
            onRetry={() => hosts.refetch()}
          />
        ) : hostsTotal === 0 ? (
          <EmptyState title={t("hosts.empty")} description={t("hosts.emptyDesc")} />
        ) : (
          <>
            <div className="pf-filters">
              <div className="pf-filters__grid pf-filters__grid--hosts">
                <div className="pf-filters__group">
                  <label htmlFor="hosts-filter-search">{t("hosts.listSearchLabel")}</label>
                  <input
                    id="hosts-filter-search"
                    className="pf-input"
                    value={hostSearch}
                    onChange={(e) => setHostSearch(e.target.value)}
                    placeholder={t("hosts.listSearch")}
                  />
                </div>
                <div className="pf-filters__group">
                  <label htmlFor="hosts-filter-os">{t("hosts.listOsFilter")}</label>
                  <select
                    id="hosts-filter-os"
                    className="pf-select"
                    value={hostOsFilter}
                    onChange={(e) => setHostOsFilter(e.target.value)}
                  >
                    <option value="all">{t("hosts.listOsAll")}</option>
                    <option value="linux">{t("hosts.osLinux")}</option>
                    <option value="windows">{t("hosts.osWindows")}</option>
                    <option value="freebsd">{t("hosts.osFreebsd")}</option>
                    <option value="openbsd">{t("hosts.osOpenbsd")}</option>
                    <option value="netbsd">{t("hosts.osNetbsd")}</option>
                    <option value="unix">{t("hosts.osUnix")}</option>
                    <option value="network">{t("hosts.osNetwork")}</option>
                  </select>
                </div>
                <div className="pf-filters__group">
                  <label htmlFor="hosts-filter-site">{t("hosts.site")}</label>
                  <select
                    id="hosts-filter-site"
                    className="pf-select"
                    value={hostSiteFilter}
                    onChange={(e) => setHostSiteFilter(e.target.value)}
                  >
                    <option value="all">{t("hosts.listSiteAll")}</option>
                    {hostSiteOptions.map((value) => (
                      <option key={value} value={value}>
                        {value}
                      </option>
                    ))}
                  </select>
                </div>
                <div className="pf-filters__group">
                  <label htmlFor="hosts-filter-environment">{t("hosts.environment")}</label>
                  <select
                    id="hosts-filter-environment"
                    className="pf-select"
                    value={hostEnvironmentFilter}
                    onChange={(e) => setHostEnvironmentFilter(e.target.value)}
                  >
                    <option value="all">{t("hosts.listEnvironmentAll")}</option>
                    {hostEnvironmentOptions.map((value) => (
                      <option key={value} value={value}>
                        {value}
                      </option>
                    ))}
                  </select>
                </div>
                <div className="pf-filters__group">
                  <label htmlFor="hosts-filter-criticality">{t("hosts.criticality")}</label>
                  <select
                    id="hosts-filter-criticality"
                    className="pf-select"
                    value={hostCriticalityFilter}
                    onChange={(e) =>
                      setHostCriticalityFilter(e.target.value as HostCriticality | "all")
                    }
                  >
                    <option value="all">{t("hosts.listCriticalityAll")}</option>
                    <option value="low">{t("hosts.criticalityLabel.low")}</option>
                    <option value="medium">{t("hosts.criticalityLabel.medium")}</option>
                    <option value="high">{t("hosts.criticalityLabel.high")}</option>
                    <option value="critical">{t("hosts.criticalityLabel.critical")}</option>
                  </select>
                </div>
                <div className="pf-filters__group">
                  <label htmlFor="hosts-filter-status">{t("hosts.listStatusFilter")}</label>
                  <select
                    id="hosts-filter-status"
                    className="pf-select"
                    value={hostStatusFilter}
                    onChange={(e) => setHostStatusFilter(e.target.value as HostStatusFilter)}
                  >
                    <option value="all">{t("hosts.listStatusAll")}</option>
                    <option value="active">{t("hosts.listStatusActive")}</option>
                    <option value="inactive">{t("hosts.listStatusInactive")}</option>
                  </select>
                </div>
                <div className="pf-filters__group">
                  <label htmlFor="hosts-filter-credential">{t("hosts.listCredentialFilter")}</label>
                  <select
                    id="hosts-filter-credential"
                    className="pf-select"
                    value={hostCredentialFilter}
                    onChange={(e) => setHostCredentialFilter(e.target.value as HostCredentialFilter)}
                  >
                    <option value="all">{t("hosts.listCredentialAll")}</option>
                    <option value="with">{t("hosts.listCredentialWith")}</option>
                    <option value="without">{t("hosts.listCredentialWithout")}</option>
                  </select>
                </div>
              </div>
              <div className="pf-filters__footer">
                <p className="pf-filters__summary">
                  {hasActiveHostFilters
                    ? t("profiles.filterResultsActive", {
                        count: filteredHostRows.length,
                        total: hostsTotal,
                      })
                    : t("profiles.filterShown", {
                        count: filteredHostRows.length,
                        total: hostsTotal,
                      })}
                </p>
                {hasActiveHostFilters ? (
                  <Button variant="secondary" className="pf-btn--sm" type="button" onClick={clearHostFilters}>
                    {t("profiles.clearFilters")}
                  </Button>
                ) : null}
              </div>
            </div>
            {canOperate && sortedHosts.length > 0 ? (
              <div className="pf-host-bulk">
                <HostSelectionToolbar
                  selectedCount={selectedHostIds.length}
                  onSelectAll={() => setSelectedHostIds(sortedHosts.map((host) => host.id))}
                  onClear={() => setSelectedHostIds([])}
                  emptyHintKey="hostSelection.listHint"
                  variant="panel"
                />
                {selectedHostIds.length > 0 ? (
                  <div className="pf-form pf-host-bulk__form">
                    <p className="pf-host-bulk__hint">{t("hosts.bulkClassifyHint")}</p>
                    <div className="pf-host-bulk__fields">
                      <div className="pf-form__group">
                        <label htmlFor="host-bulk-site">{t("hosts.site")}</label>
                        <input
                          id="host-bulk-site"
                          className="pf-input"
                          value={bulkSite}
                          onChange={(e) => setBulkSite(e.target.value)}
                          placeholder={t("hosts.bulkClassifyKeep")}
                        />
                      </div>
                      <div className="pf-form__group">
                        <label htmlFor="host-bulk-environment">{t("hosts.environment")}</label>
                        <input
                          id="host-bulk-environment"
                          className="pf-input"
                          value={bulkEnvironment}
                          onChange={(e) => setBulkEnvironment(e.target.value)}
                          placeholder={t("hosts.bulkClassifyKeep")}
                        />
                      </div>
                      <div className="pf-form__group">
                        <label htmlFor="host-bulk-criticality">{t("hosts.criticality")}</label>
                        <select
                          id="host-bulk-criticality"
                          className="pf-select"
                          value={bulkCriticality}
                          onChange={(e) =>
                            setBulkCriticality(e.target.value as HostCriticality | "")
                          }
                        >
                          <option value="">{t("hosts.bulkClassifyKeep")}</option>
                          <option value="low">{t("hosts.criticalityLabel.low")}</option>
                          <option value="medium">{t("hosts.criticalityLabel.medium")}</option>
                          <option value="high">{t("hosts.criticalityLabel.high")}</option>
                          <option value="critical">{t("hosts.criticalityLabel.critical")}</option>
                        </select>
                      </div>
                      <div className="pf-host-bulk__apply">
                        <Button
                          type="button"
                          onClick={applyBulkClassify}
                          disabled={bulkClassifyMutation.isPending}
                        >
                          {t("hosts.bulkClassifyApply")}
                        </Button>
                      </div>
                    </div>
                    <div className="pf-host-bulk__fields">
                      <div className="pf-form__group">
                        <label htmlFor="host-bulk-credential">{t("hosts.credential")}</label>
                        <select
                          id="host-bulk-credential"
                          className="pf-select"
                          value={bulkCredentialId}
                          onChange={(e) =>
                            setBulkCredentialId(e.target.value ? Number(e.target.value) : "")
                          }
                        >
                          <option value="">{t("hosts.notSelected")}</option>
                          {credentials.data
                            ?.filter(
                              (c) => c.credential_type !== "snmp_v2c" && c.credential_type !== "snmp_v3",
                            )
                            .map((c) => (
                              <option key={c.id} value={c.id}>
                                {c.name}
                                {c.username ? ` (${c.username})` : ""} · {c.credential_type}
                              </option>
                            ))}
                        </select>
                      </div>
                      <div className="pf-host-bulk__apply pf-host-bulk__apply--wide">
                        <Button
                          type="button"
                          onClick={() =>
                            bulkBindCredentialMutation.mutate({
                              hostIds: selectedHostIds,
                              credentialId: Number(bulkCredentialId),
                            })
                          }
                          disabled={bulkCredentialId === "" || bulkBindCredentialMutation.isPending}
                        >
                          {t("hosts.bulkBindCredential")}
                        </Button>
                        <Button
                          type="button"
                          variant="secondary"
                          onClick={applyBulkClearSsh}
                          disabled={bulkClearSshMutation.isPending}
                        >
                          {t("hosts.bulkClearSshKey")}
                        </Button>
                        <Button
                          type="button"
                          variant="danger-secondary"
                          onClick={applyBulkDelete}
                          disabled={bulkDeleteMutation.isPending}
                        >
                          {t("hosts.deleteSelected")}
                        </Button>
                      </div>
                    </div>
                  </div>
                ) : null}
              </div>
            ) : null}
            {filteredHostRows.length === 0 ? (
              <EmptyState title={t("jobs.noFilterResults")} description={t("jobs.noFilterResultsDesc")} />
            ) : (
              <>
            <div className="pf-table-wrap pf-hosts-table-wrap">
              <table className="pf-table pf-hosts-table">
                <thead>
                  <tr>
                    {canOperate ? (
                      <th className="pf-hosts-table__check">
                        <input
                          type="checkbox"
                          className="pf-checkbox-control"
                          checked={allFilteredSelected}
                          ref={(element) => {
                            if (element) {
                              element.indeterminate =
                                selectedHostIds.length > 0 && !allFilteredSelected;
                            }
                          }}
                          onChange={() =>
                            setSelectedHostIds(
                              allFilteredSelected ? [] : sortedHosts.map((host) => host.id)
                            )
                          }
                          aria-label={t("hostSelection.selectAll")}
                        />
                      </th>
                    ) : null}
                    <SortableTh<HostSortKey>
                      label={t("hosts.name")}
                      sortKey="name"
                      activeKey={hostSort.key}
                      direction={hostSort.direction}
                      onSort={toggleHostSort}
                    />
                    <SortableTh<HostSortKey>
                      label={t("hosts.hostname")}
                      sortKey="hostname"
                      activeKey={hostSort.key}
                      direction={hostSort.direction}
                      onSort={toggleHostSort}
                    />
                    <SortableTh<HostSortKey>
                      label={t("hosts.port")}
                      sortKey="port"
                      activeKey={hostSort.key}
                      direction={hostSort.direction}
                      onSort={toggleHostSort}
                    />
                    <SortableTh<HostSortKey>
                      label={t("hosts.os")}
                      sortKey="os_type"
                      activeKey={hostSort.key}
                      direction={hostSort.direction}
                      onSort={toggleHostSort}
                    />
                    <SortableTh<HostSortKey>
                      label={t("hosts.site")}
                      sortKey="site"
                      activeKey={hostSort.key}
                      direction={hostSort.direction}
                      onSort={toggleHostSort}
                    />
                    <SortableTh<HostSortKey>
                      label={t("hosts.environment")}
                      sortKey="environment"
                      activeKey={hostSort.key}
                      direction={hostSort.direction}
                      onSort={toggleHostSort}
                    />
                    <SortableTh<HostSortKey>
                      label={t("hosts.criticality")}
                      sortKey="criticality"
                      activeKey={hostSort.key}
                      direction={hostSort.direction}
                      onSort={toggleHostSort}
                    />
                    <th className="pf-hosts-table__credential">{t("hosts.credential")}</th>
                    <th>{t("hosts.sshFingerprint")}</th>
                    <th>{t("hosts.zone")}</th>
                    <SortableTh<HostSortKey>
                      label={t("common.status")}
                      sortKey="is_active"
                      activeKey={hostSort.key}
                      direction={hostSort.direction}
                      onSort={toggleHostSort}
                    />
                    {canSeeObjectOwners ? <th className="pf-hosts-table__owner">{t("objectRbac.owner")}</th> : null}
                    {canOperate ? <th className="pf-table__col-actions">{t("common.actions")}</th> : null}
                  </tr>
                </thead>
                <tbody>
                  {sortedHosts.map((host) => (
                    <tr
                      key={host.id}
                      className={
                        editingId === host.id ||
                        selectedHostIds.includes(host.id) ||
                        historyHost?.id === host.id
                          ? "pf-table__row--selected"
                          : undefined
                      }
                    >
                      {canOperate ? (
                        <td className="pf-hosts-table__check">
                          <input
                            type="checkbox"
                            className="pf-checkbox-control"
                            checked={selectedHostIds.includes(host.id)}
                            onChange={() => toggleHostSelected(host.id)}
                            aria-label={host.name}
                          />
                        </td>
                      ) : null}
                      <td>
                        <button
                          type="button"
                          className="pf-btn pf-btn--link pf-btn--sm"
                          aria-label={t("hosts.historyOpen", { name: host.name })}
                          aria-expanded={historyHost?.id === host.id}
                          onClick={() =>
                            setHistoryHost((current) => (current?.id === host.id ? null : host))
                          }
                        >
                          {host.name}
                        </button>
                        {host.tags?.length ? (
                          <div className="pf-host-tags">
                            {host.tags.map((tag) => (
                              <Badge key={tag} variant="neutral" literal>
                                {tag}
                              </Badge>
                            ))}
                          </div>
                        ) : null}
                      </td>
                      <td className="pf-table__mono">{host.hostname}</td>
                      <td>{host.port}</td>
                      <td>
                        <Badge variant="info" literal>
                          {host.os_type ?? t("common.dash")}
                        </Badge>
                      </td>
                      <td>
                        {host.site ? (
                          <Badge variant="info" literal>
                            {host.site}
                          </Badge>
                        ) : (
                          t("common.dash")
                        )}
                      </td>
                      <td>
                        {host.environment ? (
                          <Badge variant="info" literal>
                            {host.environment}
                          </Badge>
                        ) : (
                          t("common.dash")
                        )}
                      </td>
                      <td>
                        {host.criticality ? (
                          <Badge variant={hostCriticalityVariant(host.criticality)} literal>
                            {t(`hosts.criticalityLabel.${host.criticality}`)}
                          </Badge>
                        ) : (
                          t("common.dash")
                        )}
                      </td>
                      <td className="pf-hosts-table__credential">
                        <HostCredentialPopover
                          host={host}
                          credentials={credentials.data ?? []}
                        />
                      </td>
                      <td className="pf-table__mono pf-host-fingerprint">
                        {host.ssh_host_key_fingerprint ? (
                          <span title={host.ssh_host_key_fingerprint}>
                            {host.ssh_host_key_fingerprint.slice(0, 20)}…
                          </span>
                        ) : (
                          t("common.dash")
                        )}
                      </td>
                      <td>
                        {host.zone ? (
                          <span title={t("hosts.zoneHint")}>
                            <Badge variant="neutral" literal>
                              {host.zone}
                            </Badge>
                          </span>
                        ) : (
                          t("common.dash")
                        )}
                      </td>
                      <td>
                        <Badge
                          variant={
                            host.power_state === "powered_off"
                              ? "warning"
                              : host.is_active
                                ? "success"
                                : "danger"
                          }
                        >
                          {host.power_state === "powered_off"
                            ? t("hosts.poweredOff")
                            : host.is_active
                              ? t("common.active")
                              : t("common.inactive")}
                        </Badge>
                      </td>
                      {canSeeObjectOwners ? (
                        <td className="pf-hosts-table__owner">
                          <ObjectOwnerCell ownerSub={host.owner_sub} />
                        </td>
                      ) : null}
                      {canOperate ? (
                      <td className="pf-table__col-actions">
                        <div className="pf-table__actions pf-host-row-actions">
                          <Button
                            variant="secondary"
                            className="pf-btn--sm"
                            onClick={() => preflightMutation.mutate(host.id)}
                            disabled={preflightMutation.isPending || !hostHasCredential(host)}
                            title={
                              hostHasCredential(host)
                                ? t("preflight.checkAccess")
                                : t("preflight.needCredential")
                            }
                          >
                            {t("preflight.checkAccess")}
                          </Button>
                          <Button
                            variant="secondary"
                            className="pf-btn--sm"
                            onClick={() => scanFingerprintMutation.mutate(host.id)}
                            disabled={
                              scanFingerprintMutation.isPending ||
                              !supportsSshFingerprint(host.os_type)
                            }
                            title={
                              supportsSshFingerprint(host.os_type)
                                ? t("hosts.scanSshFingerprint")
                                : t("hosts.scanSshFingerprintLinuxOnly")
                            }
                          >
                            {t("hosts.scanSshFingerprint")}
                          </Button>
                          <Button
                            variant="secondary"
                            className="pf-btn--sm"
                            onClick={() => startEdit(host)}
                          >
                            {t("common.edit")}
                          </Button>
                          <Button
                            variant="danger-secondary"
                            className="pf-btn--sm"
                            onClick={() => handleDelete(host.id)}
                            disabled={deleteMutation.isPending}
                          >
                            {t("common.delete")}
                          </Button>
                        </div>
                      </td>
                      ) : null}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <Pagination
              page={hostsPage}
              pageSize={HOSTS_PAGE_SIZE}
              total={hostsTotal}
              onPageChange={setHostsPage}
            />
              </>
            )}
          </>
        )}
      </Panel>

      {canOperate ? (
        <>
          <Panel title={t("hosts.inventoryTitle")}>
        <div className="pf-form pf-form--wide">
          <div className="pf-form__row">
            <div className="pf-form__group">
              <label htmlFor="scan-target">{t("hosts.scanTarget")}</label>
              <input
                id="scan-target"
                className="pf-input"
                value={scanTarget}
                onChange={(e) => setScanTarget(e.target.value)}
                placeholder="192.168.1.0/24"
              />
              <p className="pf-form__hint">{t("hosts.scanTargetHint")}</p>
              {detectTargetType(scanTarget) === "ipv6prefix" ? (
                <div className="pf-alert pf-alert--error">{t("hosts.ipv6PrefixRejected")}</div>
              ) : null}
            </div>
            <div className="pf-form__group">
              <label htmlFor="scan-method">{t("hosts.scanMethod")}</label>
              <select
                id="scan-method"
                className="pf-select"
                value={scanMethod}
                onChange={(e) => setScanMethod(e.target.value === "snmp" ? "snmp" : "nmap")}
              >
                <option value="nmap">{t("hosts.scanMethodNmap")}</option>
                <option value="snmp">{t("hosts.scanMethodSnmp")}</option>
              </select>
            </div>
            {scanMethod === "nmap" ? (
              <div className="pf-form__group">
                <label htmlFor="scan-nmap-flags">{t("hosts.scanNmapFlags")}</label>
                <input
                  id="scan-nmap-flags"
                  className="pf-input"
                  value={scanNmapFlags}
                  onChange={(e) => setScanNmapFlags(e.target.value)}
                  placeholder="-sT -p 22,80,443"
                />
                <p className="pf-form__hint">{t("hosts.scanNmapFlagsHint")}</p>
              </div>
            ) : (
              <>
                <div className="pf-form__group">
                  <label htmlFor="scan-snmp-credential">{t("hosts.scanSnmpCredential")}</label>
                  <select
                    id="scan-snmp-credential"
                    className="pf-select"
                    value={scanCredentialId}
                    onChange={(e) => setScanCredentialId(e.target.value ? Number(e.target.value) : "")}
                  >
                    <option value="">{t("hosts.scanSnmpCredentialEmpty")}</option>
                    {(credentials.data ?? [])
                      .filter((cred) => cred.credential_type === "snmp_v2c" || cred.credential_type === "snmp_v3")
                      .map((cred) => (
                        <option key={cred.id} value={cred.id}>
                          {cred.name}
                        </option>
                      ))}
                  </select>
                </div>
                <div className="pf-form__group">
                  <label htmlFor="scan-snmp-port">{t("hosts.scanSnmpPort")}</label>
                  <input
                    id="scan-snmp-port"
                    className="pf-input"
                    value={scanSnmpPort}
                    onChange={(e) => setScanSnmpPort(e.target.value)}
                    inputMode="numeric"
                  />
                  <p className="pf-form__hint">{t("hosts.scanSnmpHint")}</p>
                </div>
              </>
            )}
          </div>
          <div className="pf-form__actions">
            <Button
              onClick={() => {
                if (detectTargetType(scanTarget) === "ipv6prefix") {
                  toast.error(t("hosts.ipv6PrefixRejected"));
                  return;
                }
                scanMutation.mutate(
                  scanMethod === "snmp"
                    ? {
                        target: scanTarget.trim(),
                        method: "snmp",
                        credential_id: Number(scanCredentialId),
                        ...(scanSnmpPort.trim() && scanSnmpPort.trim() !== "161"
                          ? { snmp_port: Number(scanSnmpPort) }
                          : {}),
                      }
                    : {
                        target: scanTarget.trim(),
                        method: "nmap",
                        ...(scanNmapFlags.trim() ? { nmap_flags: scanNmapFlags.trim() } : {}),
                      },
                );
              }}
              disabled={
                !canDiscover ||
                !scanTarget.trim() ||
                detectTargetType(scanTarget) === "ipv6prefix" ||
                scanMutation.isPending ||
                (scanMethod === "snmp" && scanCredentialId === "")
              }
              title={!canDiscover ? t("common.demoActionDisabled") : undefined}
            >
              {t("hosts.scanStart")}
            </Button>
          </div>
          {scanMutation.isError && (
            <div className="pf-alert pf-alert--error">
              {(scanMutation.error as Error).message}
            </div>
          )}
        </div>
      </Panel>

      <Panel
        title={t("hosts.scanHistory")}
        noPadding
        collapsed={scanHistoryCollapsed}
        onCollapsedChange={setScanHistoryCollapsed}
      >
        {scans.isLoading ? (
          <Spinner />
        ) : scans.data?.length === 0 ? (
          <EmptyState title={t("hosts.scanEmpty")} description={t("hosts.scanEmptyDesc")} />
        ) : (
          <>
            <div className="pf-filters">
              <div className="pf-filters__grid pf-filters__grid--scans">
                <div className="pf-filters__group">
                  <label htmlFor="scan-filter-search">{t("hosts.scanListSearchLabel")}</label>
                  <input
                    id="scan-filter-search"
                    className="pf-input"
                    value={scanSearch}
                    onChange={(e) => setScanSearch(e.target.value)}
                    placeholder={t("hosts.scanListSearch")}
                  />
                </div>
                <div className="pf-filters__group">
                  <label htmlFor="scan-filter-status">{t("hosts.scanListStatusFilter")}</label>
                  <select
                    id="scan-filter-status"
                    className="pf-select"
                    value={scanStatusFilter}
                    onChange={(e) => setScanStatusFilter(e.target.value as ScanStatusFilter)}
                  >
                    {SCAN_STATUS_OPTIONS.map((status) => (
                      <option key={status} value={status}>
                        {status === "all" ? t("hosts.scanListStatusAll") : status}
                      </option>
                    ))}
                  </select>
                </div>
              </div>
              <div className="pf-filters__footer">
                <p className="pf-filters__summary">
                  {hasActiveScanFilters
                    ? t("profiles.filterResultsActive", {
                        count: filteredScans.length,
                        total: scans.data?.length ?? 0,
                      })
                    : t("profiles.filterShown", {
                        count: filteredScans.length,
                        total: scans.data?.length ?? 0,
                      })}
                </p>
                {hasActiveScanFilters ? (
                  <Button variant="secondary" className="pf-btn--sm" type="button" onClick={clearScanFilters}>
                    {t("profiles.clearFilters")}
                  </Button>
                ) : null}
              </div>
            </div>
            {filteredScans.length === 0 ? (
              <EmptyState title={t("jobs.noFilterResults")} description={t("jobs.noFilterResultsDesc")} />
            ) : (
              <>
                <div className="pf-scan-list">
                  {visibleScans.map((scan) => (
                    <ScanTaskRow
                      key={scan.id}
                      scan={scan}
                      expanded={expandedScanId === scan.id}
                      onToggle={() => setExpandedScanId(expandedScanId === scan.id ? null : scan.id)}
                      onStop={() => handleStopScan(scan.id, scan.target)}
                      onDelete={() => handleDeleteScan(scan.id)}
                      hostNameById={hostNameById}
                      onEditHost={canOperate ? startEditById : undefined}
                      stopPending={stopScanMutation.isPending}
                      deletePending={deleteScanMutation.isPending}
                    />
                  ))}
                </div>
                <OpsListExpandFooter
                  shown={visibleScans.length}
                  total={filteredScans.length}
                  expanded={scanListExpanded}
                  onToggle={() => setScanListExpanded((value) => !value)}
                />
              </>
            )}
          </>
        )}
      </Panel>

      <DirectoryDiscoveryPanel canExecute={canDiscover} />

      <InventoryConnectorsPanel canExecute={canDiscover} />

      {canOperate ? <HostCsvImportPanel canExecute={canDiscover} /> : null}

        </>
      ) : null}

    </>
  );
}
