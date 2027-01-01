import { lazy, type ComponentType } from "react";

function lazyPage(load: () => Promise<Record<string, unknown>>, name: string) {
  return lazy(() => load().then((mod) => ({ default: mod[name] as ComponentType })));
}

export const DashboardPage = lazyPage(() => import("./pages/DashboardPage"), "DashboardPage");
export const PlatformOverviewPage = lazyPage(() => import("./pages/PlatformOverviewPage"), "PlatformOverviewPage");
export const ProfilesPage = lazyPage(() => import("./pages/ProfilesPage"), "ProfilesPage");
export const PlaybooksPage = lazyPage(() => import("./pages/PlaybooksPage"), "PlaybooksPage");
export const AuditFlowPage = lazyPage(() => import("./pages/AuditFlowPage"), "AuditFlowPage");
export const ConsolePage = lazyPage(() => import("./pages/ConsolePage"), "ConsolePage");
export const HostsPage = lazyPage(() => import("./pages/HostsPage"), "HostsPage");
export const AuditMapPage = lazyPage(() => import("./pages/AuditMapPage"), "AuditMapPage");
export const AuditMapDesignsPage = lazyPage(() => import("./pages/AuditMapDesignsPage"), "AuditMapDesignsPage");
export const CredentialsPage = lazyPage(() => import("./pages/CredentialsPage"), "CredentialsPage");
export const UsersPage = lazyPage(() => import("./pages/UsersPage"), "UsersPage");
export const JobsPage = lazyPage(() => import("./pages/JobsPage"), "JobsPage");
export const NetworkJobsPage = lazyPage(() => import("./pages/NetworkJobsPage"), "NetworkJobsPage");
export const RemediationPage = lazyPage(() => import("./pages/RemediationPage"), "RemediationPage");
export const NetworkRemediationPage = lazyPage(
  () => import("./pages/NetworkRemediationPage"),
  "NetworkRemediationPage",
);
export const ReportsPage = lazyPage(() => import("./pages/ReportsPage"), "ReportsPage");
export const WaiversPage = lazyPage(() => import("./pages/WaiversPage"), "WaiversPage");
export const TrendsPage = lazyPage(() => import("./pages/TrendsPage"), "TrendsPage");
export const AuditLogsPage = lazyPage(() => import("./pages/AuditLogsPage"), "AuditLogsPage");

const aagPages = () => import("./pages/aag/AagPages");
export const AagConnectionPage = lazyPage(aagPages, "AagConnectionPage");
export const AagExplainPage = lazyPage(aagPages, "AagExplainPage");
export const AagGeneratePage = lazyPage(aagPages, "AagGeneratePage");
export const AagRemediationPage = lazyPage(aagPages, "AagRemediationPage");
