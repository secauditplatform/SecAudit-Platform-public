import { render, screen } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { ToastProvider } from "../components/ui/Toast";
import { I18nProvider } from "../i18n/I18nProvider";
import { AuditorRouteGuard } from "./AuditorRouteGuard";

const auth = vi.hoisted(() => ({
  isAuditorPortal: false,
  canOperate: true,
  isAdmin: true,
  canViewAuditLogs: true,
  canAccessRemediation: true,
}));

vi.mock("./AuthProvider", () => ({
  useAuth: () => auth,
}));

function renderAt(path: string) {
  return render(
    <I18nProvider>
      <ToastProvider>
        <MemoryRouter initialEntries={[path]}>
          <Routes>
            <Route path="/" element={<p>home</p>} />
            <Route path="/jobs" element={<p>jobs</p>} />
            <Route
              path="/reports"
              element={
                <AuditorRouteGuard>
                  <p>reports</p>
                </AuditorRouteGuard>
              }
            />
            <Route
              path="/users"
              element={
                <AuditorRouteGuard>
                  <p>users</p>
                </AuditorRouteGuard>
              }
            />
            <Route
              path="/credentials"
              element={
                <AuditorRouteGuard>
                  <p>credentials</p>
                </AuditorRouteGuard>
              }
            />
            <Route
              path="/remediation"
              element={
                <AuditorRouteGuard>
                  <p>remediation</p>
                </AuditorRouteGuard>
              }
            />
          </Routes>
        </MemoryRouter>
      </ToastProvider>
    </I18nProvider>,
  );
}

describe("AuditorRouteGuard", () => {
  beforeEach(() => {
    auth.isAuditorPortal = false;
    auth.canOperate = true;
    auth.isAdmin = true;
    auth.canViewAuditLogs = true;
    auth.canAccessRemediation = true;
  });

  it("lets an auditor open reports and sends them home from admin pages", async () => {
    auth.isAuditorPortal = true;
    auth.canOperate = false;
    auth.isAdmin = false;
    auth.canViewAuditLogs = false;
    auth.canAccessRemediation = false;
    renderAt("/reports");
    expect(await screen.findByText("reports")).toBeTruthy();

    renderAt("/users");
    expect(await screen.findByText("home")).toBeTruthy();
  });

  it("sends a non-operator away from credentials", async () => {
    auth.canOperate = false;
    auth.isAdmin = false;
    renderAt("/credentials");
    expect(await screen.findByText("home")).toBeTruthy();
  });

  it("sends remediation without access to jobs", async () => {
    auth.canAccessRemediation = false;
    auth.isAdmin = false;
    renderAt("/remediation");
    expect(await screen.findByText("jobs")).toBeTruthy();
  });
});
