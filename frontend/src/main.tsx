import { QueryClientProvider, useQueryClient } from "@tanstack/react-query";
import { StrictMode, useEffect, useRef } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import {
  AagConnectionPage,
  AagExplainPage,
  AagGeneratePage,
  AagRemediationPage,
  AuditFlowPage,
  AuditLogsPage,
  AuditMapDesignsPage,
  AuditMapPage,
  ConsolePage,
  CredentialsPage,
  DashboardPage,
  HostsPage,
  JobsPage,
  NetworkJobsPage,
  NetworkRemediationPage,
  PlatformOverviewPage,
  PlaybooksPage,
  ProfilesPage,
  RemediationPage,
  ReportsPage,
  TrendsPage,
  UsersPage,
  WaiversPage,
} from "./appPages";
import { setAuthToken } from "./api/client";
import { shouldClearQueryCacheOnIdentityChange } from "./auth/clearAuthArtifacts";
import { AuthProvider, useAuth } from "./auth/AuthProvider";
import { AppErrorBoundary, NotFoundPage } from "./components/AppErrorBoundary";
import { Layout } from "./components/Layout";
import { ConfirmProvider } from "./components/ui/ConfirmDialog";
import { ToastProvider } from "./components/ui/Toast";
import { I18nProvider } from "./i18n/I18nProvider";
import { queryClient } from "./queryClient";
import { ThemeProvider } from "./theme/ThemeProvider";
import "./fonts";
import "./index.css";

function TokenSync({ children }: { children: React.ReactNode }) {
  const { token, username, authenticated } = useAuth();
  const client = useQueryClient();
  const prevIdentity = useRef<string | null | undefined>(undefined);

  // Stable across JWT refresh; null when logged out.
  const identity = token && authenticated ? username : null;

  // Set synchronously so child useQuery hooks include Bearer on first mount,
  // and so a null token never leaves a stale module-level bearer.
  setAuthToken(token);

  useEffect(() => {
    if (shouldClearQueryCacheOnIdentityChange(prevIdentity.current, identity)) {
      client.clear();
    }
    prevIdentity.current = identity;
  }, [identity, client]);

  return <>{children}</>;
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <I18nProvider>
      <ThemeProvider>
        <QueryClientProvider client={queryClient}>
        <AuthProvider>
          <ToastProvider>
            <ConfirmProvider>
              <TokenSync>
                <BrowserRouter>
                  <AppErrorBoundary>
                  <Routes>
                    <Route element={<Layout />}>
                      <Route index element={<DashboardPage />} />
                      <Route path="overview" element={<PlatformOverviewPage />} />
                      <Route path="profiles" element={<ProfilesPage />} />
                      <Route path="playbooks" element={<PlaybooksPage />} />
                      <Route path="audit-flow" element={<AuditFlowPage />} />
                      <Route path="console" element={<ConsolePage />} />
                      <Route path="hosts" element={<HostsPage />} />
                      <Route path="audit-map" element={<AuditMapPage />} />
                      <Route path="audit-map/designs" element={<AuditMapDesignsPage />} />
                      <Route path="audit-map/coverage" element={<Navigate to="/audit-map" replace />} />
                      <Route path="credentials" element={<CredentialsPage />} />
                      <Route path="users" element={<UsersPage />} />
                      <Route path="jobs" element={<JobsPage />} />
                      <Route path="network/jobs" element={<NetworkJobsPage />} />
                      <Route path="remediation" element={<RemediationPage />} />
                      <Route path="network/remediation" element={<NetworkRemediationPage />} />
                      <Route path="reports" element={<ReportsPage />} />
                      <Route path="waivers" element={<WaiversPage />} />
                      <Route path="trends" element={<TrendsPage />} />
                      <Route path="audit-logs" element={<AuditLogsPage />} />
                      <Route path="aag" element={<Navigate to="/aag/connection" replace />} />
                      <Route path="aag/connection" element={<AagConnectionPage />} />
                      <Route path="aag/explain" element={<AagExplainPage />} />
                      <Route path="aag/brief" element={<Navigate to="/aag/explain" replace />} />
                      <Route path="aag/search" element={<Navigate to="/aag/explain" replace />} />
                      <Route path="aag/drafts" element={<Navigate to="/aag/explain" replace />} />
                      <Route path="aag/generate" element={<AagGeneratePage />} />
                      <Route path="aag/remediation" element={<AagRemediationPage />} />
                      <Route path="*" element={<NotFoundPage />} />
                    </Route>
                  </Routes>
                  </AppErrorBoundary>
                </BrowserRouter>
              </TokenSync>
            </ConfirmProvider>
          </ToastProvider>
        </AuthProvider>
      </QueryClientProvider>
      </ThemeProvider>
    </I18nProvider>
  </StrictMode>
);
