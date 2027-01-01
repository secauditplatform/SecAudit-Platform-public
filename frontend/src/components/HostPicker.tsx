import { useEffect, useId, useMemo, useRef, useState } from "react";
import "./host-picker.css";
import { useQuery } from "@tanstack/react-query";
import { api, type Host, type HostCriticality } from "../api/client";
import { useTranslation } from "../i18n/I18nProvider";
import { hostCriticalityVariant } from "../utils/statusVariant";
import { HostSelectionToolbar } from "./HostSelectionToolbar";
import { Badge } from "./ui/Badge";
import { Button } from "./ui/Button";
import { Pagination } from "./ui/Pagination";
import { Spinner } from "./ui/Spinner";
import { qk } from "../api/queryKeys";

const PICKER_PAGE_SIZE = 50;

export type HostPickerProps = {
  hosts?: Host[];
  platform?: "linux" | "windows" | "unix" | "network";
  activeOnly?: boolean;
  tag?: string;
  selectedIds: number[];
  onToggle: (id: number) => void;
  onSelectAll: (hostIds: number[]) => void;
  onClearAll: () => void;
  hint?: string;
  onTotalChange?: (total: number) => void;
  onHostsLoaded?: (hosts: Host[]) => void;
};

type PickerFilters = {
  search: string;
  tags: string;
  site: string;
  environment: string;
  criticality: HostCriticality | "all";
};

function uniqueSorted(values: Array<string | null | undefined>): string[] {
  return [...new Set(values.map((value) => value?.trim()).filter(Boolean) as string[])].sort((a, b) =>
    a.localeCompare(b)
  );
}

function filterHosts(hosts: Host[], filters: PickerFilters): Host[] {
  const search = filters.search.trim().toLowerCase();
  const tagList = filters.tags
    .split(",")
    .map((tag) => tag.trim().toLowerCase())
    .filter(Boolean);

  return hosts.filter((host) => {
    if (filters.site !== "all" && (host.site ?? "") !== filters.site) return false;
    if (filters.environment !== "all" && (host.environment ?? "") !== filters.environment) {
      return false;
    }
    if (filters.criticality !== "all" && (host.criticality ?? "") !== filters.criticality) {
      return false;
    }
    if (search) {
      const haystack = [
        host.name,
        host.hostname,
        host.site ?? "",
        host.environment ?? "",
        host.criticality ?? "",
      ]
        .join(" ")
        .toLowerCase();
      if (!haystack.includes(search)) return false;
    }
    if (tagList.length > 0) {
      const hostTags = (host.tags ?? []).map((tag) => tag.toLowerCase());
      if (!tagList.some((tag) => hostTags.includes(tag))) return false;
    }
    return true;
  });
}

function tagList(value: string): string[] {
  return value
    .split(",")
    .map((tag) => tag.trim())
    .filter(Boolean);
}

export function HostPicker(props: HostPickerProps) {
  if (props.hosts !== undefined) return <LocalHostPicker {...props} hosts={props.hosts} />;
  return <RemoteHostPicker {...props} />;
}

function LocalHostPicker({
  hosts,
  selectedIds,
  onToggle,
  onSelectAll,
  onClearAll,
  hint,
}: HostPickerProps & { hosts: Host[] }) {
  const { t } = useTranslation();
  const [filters, setFilters] = useState<PickerFilters>({
    search: "",
    tags: "",
    site: "all",
    environment: "all",
    criticality: "all",
  });
  const siteOptions = useMemo(() => uniqueSorted(hosts.map((host) => host.site)), [hosts]);
  const environmentOptions = useMemo(
    () => uniqueSorted(hosts.map((host) => host.environment)),
    [hosts]
  );
  const filteredHosts = useMemo(() => filterHosts(hosts, filters), [hosts, filters]);
  const hasFilters =
    filters.search.trim() !== "" ||
    filters.tags.trim() !== "" ||
    filters.site !== "all" ||
    filters.environment !== "all" ||
    filters.criticality !== "all";

  if (hosts.length === 0) {
    return <p className="pf-host-picker__empty">{t("jobs.noHosts")}</p>;
  }

  return (
    <HostPickerFrame
      filters={filters}
      onFilters={setFilters}
      siteOptions={siteOptions}
      environmentOptions={environmentOptions}
      selectedIds={selectedIds}
      visibleHosts={filteredHosts}
      onToggle={onToggle}
      onSelectAll={onSelectAll}
      onClearAll={onClearAll}
      hint={
        hint ??
        (hasFilters
          ? t("hostSelection.filtered", { shown: filteredHosts.length, total: hosts.length })
          : undefined)
      }
    />
  );
}

function RemoteHostPicker({
  platform,
  activeOnly,
  tag,
  selectedIds,
  onToggle,
  onSelectAll,
  onClearAll,
  hint,
  onTotalChange,
  onHostsLoaded,
}: HostPickerProps) {
  const { t } = useTranslation();
  const [filters, setFilters] = useState<PickerFilters>({
    search: "",
    tags: "",
    site: "all",
    environment: "all",
    criticality: "all",
  });
  const [debouncedSearch, setDebouncedSearch] = useState("");
  const [debouncedTags, setDebouncedTags] = useState("");
  const [page, setPage] = useState(1);
  const [siteOptions, setSiteOptions] = useState<string[]>([]);
  const [environmentOptions, setEnvironmentOptions] = useState<string[]>([]);
  const onTotalRef = useRef(onTotalChange);
  const onLoadedRef = useRef(onHostsLoaded);
  onTotalRef.current = onTotalChange;
  onLoadedRef.current = onHostsLoaded;

  useEffect(() => {
    const timer = window.setTimeout(() => setDebouncedSearch(filters.search.trim()), 300);
    return () => window.clearTimeout(timer);
  }, [filters.search]);

  useEffect(() => {
    const timer = window.setTimeout(() => setDebouncedTags(filters.tags), 300);
    return () => window.clearTimeout(timer);
  }, [filters.tags]);

  useEffect(() => {
    setPage(1);
  }, [debouncedSearch, debouncedTags, filters.site, filters.environment, filters.criticality, platform, activeOnly, tag]);

  const tags = [...(tag ? [tag] : []), ...tagList(debouncedTags)];
  const hostsQuery = useQuery({
    queryKey: qk.of(
      "hosts",
      "picker",
      page,
      debouncedSearch,
      tags.join("\n"),
      filters.site,
      filters.environment,
      filters.criticality,
      platform ?? "",
      Boolean(activeOnly),
    ),
    queryFn: () =>
      api.hosts({
        offset: (page - 1) * PICKER_PAGE_SIZE,
        limit: PICKER_PAGE_SIZE,
        search: debouncedSearch || undefined,
        tag: tags.length > 0 ? tags : undefined,
        site: filters.site === "all" ? undefined : filters.site,
        environment: filters.environment === "all" ? undefined : filters.environment,
        criticality: filters.criticality === "all" ? undefined : filters.criticality,
        platform,
        active_only: activeOnly || undefined,
      }),
  });

  useEffect(() => {
    const data = hostsQuery.data;
    if (!data) return;
    onTotalRef.current?.(data.total);
    onLoadedRef.current?.(data.items);
    setSiteOptions((current) => uniqueSorted([...current, ...data.items.map((host) => host.site)]));
    setEnvironmentOptions((current) =>
      uniqueSorted([...current, ...data.items.map((host) => host.environment)])
    );
  }, [hostsQuery.data]);

  const visibleHosts = hostsQuery.data?.items ?? [];
  const total = hostsQuery.data?.total ?? 0;
  const hasFilters =
    debouncedSearch !== "" ||
    debouncedTags.trim() !== "" ||
    Boolean(tag) ||
    filters.site !== "all" ||
    filters.environment !== "all" ||
    filters.criticality !== "all";

  if (hostsQuery.isError && !hostsQuery.data) {
    return (
      <div className="pf-host-picker__empty">
        <p>{hostsQuery.error instanceof Error ? hostsQuery.error.message : t("common.listLoadError")}</p>
        <Button type="button" variant="secondary" className="pf-btn--sm" onClick={() => void hostsQuery.refetch()}>
          {t("common.retry")}
        </Button>
      </div>
    );
  }

  if (!hostsQuery.isFetching && total === 0 && !hasFilters) {
    return <p className="pf-host-picker__empty">{t("jobs.noHosts")}</p>;
  }

  return (
    <HostPickerFrame
      filters={filters}
      onFilters={setFilters}
      siteOptions={filters.site !== "all" ? uniqueSorted([...siteOptions, filters.site]) : siteOptions}
      environmentOptions={
        filters.environment !== "all"
          ? uniqueSorted([...environmentOptions, filters.environment])
          : environmentOptions
      }
      selectedIds={selectedIds}
      visibleHosts={visibleHosts}
      onToggle={onToggle}
      onSelectAll={onSelectAll}
      onClearAll={onClearAll}
      hint={
        hint ??
        (hasFilters ? t("hostSelection.filtered", { shown: visibleHosts.length, total }) : undefined)
      }
      loading={hostsQuery.isFetching && visibleHosts.length === 0}
      page={page}
      total={total}
      onPageChange={setPage}
    />
  );
}

function HostPickerFrame({
  filters,
  onFilters,
  siteOptions,
  environmentOptions,
  selectedIds,
  visibleHosts,
  onToggle,
  onSelectAll,
  onClearAll,
  hint,
  loading,
  page,
  total,
  onPageChange,
}: {
  filters: PickerFilters;
  onFilters: (filters: PickerFilters) => void;
  siteOptions: string[];
  environmentOptions: string[];
  selectedIds: number[];
  visibleHosts: Host[];
  onToggle: (id: number) => void;
  onSelectAll: (hostIds: number[]) => void;
  onClearAll: () => void;
  hint?: string;
  loading?: boolean;
  page?: number;
  total?: number;
  onPageChange?: (page: number) => void;
}) {
  const { t } = useTranslation();
  const idPrefix = useId().replace(/:/g, "");

  return (
    <div className="pf-host-picker">
      <div className="pf-host-picker__filters">
        <div className="pf-form__group">
          <label htmlFor={`${idPrefix}-search`}>{t("jobs.dynamicSearch")}</label>
          <input
            id={`${idPrefix}-search`}
            className="pf-input"
            value={filters.search}
            onChange={(event) => onFilters({ ...filters, search: event.target.value })}
            placeholder={t("jobs.dynamicSearch")}
          />
        </div>
        <div className="pf-form__group">
          <label htmlFor={`${idPrefix}-tags`}>{t("jobs.dynamicTags")}</label>
          <input
            id={`${idPrefix}-tags`}
            className="pf-input"
            value={filters.tags}
            onChange={(event) => onFilters({ ...filters, tags: event.target.value })}
            placeholder={t("jobs.dynamicTags")}
          />
        </div>
        <div className="pf-form__group">
          <label htmlFor={`${idPrefix}-site`}>{t("hosts.site")}</label>
          <select
            id={`${idPrefix}-site`}
            className="pf-select"
            value={filters.site}
            onChange={(event) => onFilters({ ...filters, site: event.target.value })}
          >
            <option value="all">{t("hosts.listSiteAll")}</option>
            {siteOptions.map((value) => (
              <option key={value} value={value}>
                {value}
              </option>
            ))}
          </select>
        </div>
        <div className="pf-form__group">
          <label htmlFor={`${idPrefix}-environment`}>{t("hosts.environment")}</label>
          <select
            id={`${idPrefix}-environment`}
            className="pf-select"
            value={filters.environment}
            onChange={(event) => onFilters({ ...filters, environment: event.target.value })}
          >
            <option value="all">{t("hosts.listEnvironmentAll")}</option>
            {environmentOptions.map((value) => (
              <option key={value} value={value}>
                {value}
              </option>
            ))}
          </select>
        </div>
        <div className="pf-form__group">
          <label htmlFor={`${idPrefix}-criticality`}>{t("hosts.criticality")}</label>
          <select
            id={`${idPrefix}-criticality`}
            className="pf-select"
            value={filters.criticality}
            onChange={(event) =>
              onFilters({ ...filters, criticality: event.target.value as HostCriticality | "all" })
            }
          >
            <option value="all">{t("hosts.listCriticalityAll")}</option>
            <option value="low">{t("hosts.criticalityLow")}</option>
            <option value="medium">{t("hosts.criticalityMedium")}</option>
            <option value="high">{t("hosts.criticalityHigh")}</option>
            <option value="critical">{t("hosts.criticalityCritical")}</option>
          </select>
        </div>
      </div>

      <HostSelectionToolbar
        selectedCount={selectedIds.length}
        onSelectAll={() => onSelectAll(visibleHosts.map((host) => host.id))}
        onClear={onClearAll}
        customHint={hint}
      />

      {loading ? (
        <Spinner />
      ) : visibleHosts.length === 0 ? (
        <p className="pf-host-picker__empty">{t("hostSelection.noMatches")}</p>
      ) : (
        <div className="pf-host-picker__grid">
          {visibleHosts.map((host) => {
            const selected = selectedIds.includes(host.id);
            return (
              <label
                key={host.id}
                className={`pf-host-picker__card${selected ? " pf-host-picker__card--selected" : ""}${!host.is_active ? " pf-host-picker__card--inactive" : ""}`}
              >
                <input
                  type="checkbox"
                  className="pf-checkbox-control pf-host-picker__checkbox"
                  checked={selected}
                  onChange={() => onToggle(host.id)}
                />
                <span className="pf-host-picker__card-body">
                  <span className="pf-host-picker__name" title={host.name}>
                    {host.name}
                  </span>
                  <span className="pf-host-picker__meta" title={`${host.hostname}:${host.port}`}>
                    {host.hostname}:{host.port}
                  </span>
                  <span className="pf-host-picker__tags">
                    {host.os_type ? <Badge variant="info">{host.os_type}</Badge> : null}
                    <Badge variant={host.is_active ? "success" : "neutral"}>
                      {host.is_active ? t("common.active") : t("common.inactive")}
                    </Badge>
                    {host.site ? (
                      <Badge variant="info" literal>
                        {host.site}
                      </Badge>
                    ) : null}
                    {host.environment ? (
                      <Badge variant="info" literal>
                        {host.environment}
                      </Badge>
                    ) : null}
                    {host.criticality ? (
                      <Badge variant={hostCriticalityVariant(host.criticality)} literal>
                        {t(`hosts.criticalityLabel.${host.criticality}`)}
                      </Badge>
                    ) : null}
                  </span>
                </span>
              </label>
            );
          })}
        </div>
      )}
      {page != null && total != null && onPageChange ? (
        <Pagination page={page} pageSize={PICKER_PAGE_SIZE} total={total} onPageChange={onPageChange} />
      ) : null}
    </div>
  );
}
