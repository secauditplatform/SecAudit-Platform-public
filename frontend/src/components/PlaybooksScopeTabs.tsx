import { useQuery } from "@tanstack/react-query";
import { api } from "../api/client";
import { usePlatformHostTotals } from "../hooks/usePlatformHostTotals";
import { useTranslation } from "../i18n/I18nProvider";
import { operationsScopeForPlatform } from "./OperationsTabs";
import { IconJobs, IconLinux, IconNetwork, IconPlaybook, IconUnix, IconWindows } from "./ui/Icons";
import { OPS_LIST_MAX } from "../utils/opsListLimit";
import { qk } from "../api/queryKeys";

export type PlaybookPlatformScope = "linux" | "windows" | "unix" | "network";
export type PlaybookPageView = "catalog" | "jobs";

const PLATFORMS: PlaybookPlatformScope[] = ["linux", "windows", "unix", "network"];

const PLATFORM_LABEL: Record<PlaybookPlatformScope, string> = {
  linux: "playbooks.scopeLinux",
  windows: "playbooks.scopeWindows",
  unix: "playbooks.scopeUnix",
  network: "playbooks.scopeNetwork",
};

const PLATFORM_DESCRIPTION: Record<PlaybookPlatformScope, string> = {
  linux: "playbooks.scopeLinuxDescription",
  windows: "playbooks.scopeWindowsDescription",
  unix: "playbooks.scopeUnixDescription",
  network: "playbooks.scopeNetworkDescription",
};

const PLATFORM_ICON: Record<PlaybookPlatformScope, typeof IconLinux> = {
  linux: IconLinux,
  windows: IconWindows,
  unix: IconUnix,
  network: IconNetwork,
};

type PlaybooksPageHeaderProps = {
  platform: PlaybookPlatformScope;
  onPlatformChange: (platform: PlaybookPlatformScope) => void;
  pageView: PlaybookPageView;
  onPageViewChange: (view: PlaybookPageView) => void;
};

export function PlaybooksPageHeader({
  platform,
  onPlatformChange,
  pageView,
  onPageViewChange,
}: PlaybooksPageHeaderProps) {
  const { t } = useTranslation();
  const scope = operationsScopeForPlatform(platform);
  const hostTotals = usePlatformHostTotals();
  // Each platform is counted in its own scope. Network playbooks live in scope=network,
  // so reusing the open tab's scope made the other cards drop to 0 after a switch.
  const playbooksCounts = useQuery({
    queryKey: qk.of("playbooks-counts"),
    queryFn: async () => {
      const lists = await Promise.all(
        PLATFORMS.map(async (item) => {
          const items = await api.playbooks(operationsScopeForPlatform(item), item);
          return [item, items.length] as const;
        }),
      );
      return Object.fromEntries(lists) as Record<PlaybookPlatformScope, number>;
    },
  });
  // Same cache key as the page's run list, so the count never triggers a second fetch there.
  const playbookRuns = useQuery({
    queryKey: qk.of("playbook-runs-all", scope, platform, OPS_LIST_MAX),
    queryFn: () => api.playbookRuns({ limit: OPS_LIST_MAX, scope, platform }),
  });

  const playbookCountFor = (item: PlaybookPlatformScope) => playbooksCounts.data?.[item];

  const platformMeta = (item: PlaybookPlatformScope) => {
    const parts: string[] = [];
    if (hostTotals.data && hostTotals.data[item] != null) {
      parts.push(
        item === "network"
          ? t("operations.devicesCount", { count: hostTotals.data[item] })
          : t("operations.hostsCount", { count: hostTotals.data[item] }),
      );
    }
    const playbookCount = playbookCountFor(item);
    if (playbookCount != null) {
      parts.push(t("playbooks.playbooksCount", { count: playbookCount }));
    }
    return parts.length > 0 ? parts.join(" · ") : "…";
  };

  const viewTabs: {
    id: PlaybookPageView;
    labelKey: string;
    meta: string | null;
  }[] = [
    {
      id: "catalog",
      labelKey: "playbooks.list",
      meta:
        playbookCountFor(platform) != null
          ? t("playbooks.playbooksCount", { count: playbookCountFor(platform) as number })
          : "…",
    },
    {
      id: "jobs",
      labelKey: "playbooks.jobsList",
      meta: playbookRuns.data
        ? t("playbooks.runsCount", { count: playbookRuns.data.length })
        : "…",
    },
  ];

  return (
    <div className="pf-playbooks-header">
      <header className="pf-page-header">
        <div className="pf-page-header__main">
          <h1 className="pf-page-header__title">{t("playbooks.title")}</h1>
          <p className="pf-page-header__description">{t(PLATFORM_DESCRIPTION[platform])}</p>
        </div>
      </header>

      <nav className="pf-playbooks-platform-tiles" aria-label={t("playbooks.scopeTabsAria")}>
        <div className="pf-tile-row" role="tablist">
          {PLATFORMS.map((item) => {
            const Icon = PLATFORM_ICON[item];
            const isActive = platform === item;
            return (
              <button
                key={item}
                type="button"
                role="tab"
                aria-selected={isActive}
                data-platform={item}
                className={`pf-tile${isActive ? " is-active" : ""}`}
                onClick={() => onPlatformChange(item)}
              >
                <span className="pf-tile__icon" aria-hidden>
                  <Icon />
                </span>
                <span className="pf-tile__body">
                  <span className="pf-tile__name">{t(PLATFORM_LABEL[item])}</span>
                  <span className="pf-tile__meta">{platformMeta(item)}</span>
                </span>
              </button>
            );
          })}
        </div>
      </nav>

      <nav className="pf-playbooks-view-tiles" aria-label={t("playbooks.viewTabsAria")}>
        <div className="pf-tile-row" role="tablist">
          {viewTabs.map((tab) => {
            const isActive = pageView === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                role="tab"
                aria-selected={isActive}
                className={`pf-tile pf-tile--sm${isActive ? " is-active" : ""}`}
                onClick={() => onPageViewChange(tab.id)}
              >
                <span className="pf-tile__icon" aria-hidden>
                  {tab.id === "catalog" ? <IconPlaybook /> : <IconJobs />}
                </span>
                <span className="pf-tile__body">
                  <span className="pf-tile__name">{t(tab.labelKey)}</span>
                  <span className="pf-tile__meta">{tab.meta ?? "…"}</span>
                </span>
              </button>
            );
          })}
        </div>
      </nav>
    </div>
  );
}
