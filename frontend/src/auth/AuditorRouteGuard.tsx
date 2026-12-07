import { type ReactNode, useEffect, useRef } from "react";
import { Navigate, useLocation } from "react-router-dom";
import { useToast } from "../components/ui/Toast";
import { useTranslation } from "../i18n/I18nProvider";
import { useAuth } from "./AuthProvider";

const AUDITOR_ALLOWED_EXACT = new Set(["/"]);
const AUDITOR_ALLOWED_PREFIXES = [
  "/overview",
  "/trends",
  "/reports",
  "/audit-map",
  "/aag/explain",
  "/aag/brief",
  "/aag/search",
  "/aag/drafts",
  "/waivers",
];

const OPERATOR_ONLY_PATHS = new Set([
  "/console",
  "/credentials",
  "/audit-flow",
  "/playbooks",
]);

const REMEDIATION_PATHS = ["/remediation", "/network/remediation"];

const ADMIN_ONLY_PATHS = new Set(["/users", "/aag/connection", "/aag/generate"]);

const AUDIT_ACCESS_PATHS = new Set(["/audit-logs"]);

function matchesPathPrefix(pathname: string, prefix: string): boolean {
  return pathname === prefix || pathname.startsWith(`${prefix}/`);
}

function isAuditorAllowedPath(pathname: string): boolean {
  if (AUDITOR_ALLOWED_EXACT.has(pathname)) return true;
  return AUDITOR_ALLOWED_PREFIXES.some((prefix) => matchesPathPrefix(pathname, prefix));
}

function isRemediationPath(pathname: string): boolean {
  return REMEDIATION_PATHS.some((prefix) => matchesPathPrefix(pathname, prefix));
}

export function AuditorRouteGuard({ children }: { children: ReactNode }) {
  const { isAuditorPortal, canOperate, isAdmin, canViewAuditLogs, canAccessRemediation } = useAuth();
  const { pathname } = useLocation();
  const toast = useToast();
  const { t } = useTranslation();
  const toasted = useRef<string | null>(null);

  let deniedTo: string | null = null;
  if (isAuditorPortal && !isAuditorAllowedPath(pathname)) deniedTo = "/";
  else if (!canOperate && OPERATOR_ONLY_PATHS.has(pathname)) deniedTo = "/";
  else if (!canAccessRemediation && isRemediationPath(pathname)) deniedTo = "/jobs";
  else if (!isAdmin && ADMIN_ONLY_PATHS.has(pathname)) deniedTo = "/";
  else if (!canViewAuditLogs && AUDIT_ACCESS_PATHS.has(pathname)) deniedTo = "/";

  useEffect(() => {
    if (!deniedTo) {
      toasted.current = null;
      return;
    }
    const key = `${pathname}->${deniedTo}`;
    if (toasted.current === key) return;
    toasted.current = key;
    toast.error(t("routeErrors.denied"));
  }, [deniedTo, pathname, t, toast]);

  if (deniedTo) return <Navigate to={deniedTo} replace />;
  return children;
}
