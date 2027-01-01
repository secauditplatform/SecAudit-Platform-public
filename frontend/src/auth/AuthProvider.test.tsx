import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { I18nProvider } from "../i18n/I18nProvider";
import { AuthProvider, useAuth } from "./AuthProvider";

vi.mock("../api/client", () => ({
  api: {
    localLogin: vi.fn(),
    logout: vi.fn(async () => undefined),
  },
  setAuthToken: vi.fn(),
  setAuthRefreshHandler: vi.fn(),
}));

import { api } from "../api/client";

function RoleProbe() {
  const { username, primaryRole, canOperate, isAuditorPortal } = useAuth();
  return (
    <p>
      {username}:{primaryRole}:{String(canOperate)}:{String(isAuditorPortal)}
    </p>
  );
}

function token(roles: string[]) {
  const payload = btoa(JSON.stringify({ realm_access: { roles }, exp: 4_102_444_800 }));
  return `h.${payload}.s`;
}

describe("AuthProvider", () => {
  beforeEach(() => {
    sessionStorage.clear();
    vi.mocked(api.localLogin).mockReset();
  });

  it("signs in an operator and then an auditor", async () => {
    const user = userEvent.setup();
    vi.mocked(api.localLogin).mockResolvedValueOnce({
      access_token: token(["operator"]),
      refresh_token: "refresh",
      token_type: "bearer",
      username: "op",
    });

    const view = render(
      <I18nProvider>
        <AuthProvider>
          <RoleProbe />
        </AuthProvider>
      </I18nProvider>,
    );

    await user.click(await screen.findByRole("button", { name: /local sign-in/i }));
    await user.type(screen.getByRole("textbox", { name: "Username" }), "op");
    await user.type(screen.getByPlaceholderText("Enter your password"), "secret");
    await user.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByText("op:operator:true:false")).toBeTruthy();

    view.unmount();
    sessionStorage.clear();
    vi.mocked(api.localLogin).mockResolvedValueOnce({
      access_token: token(["auditor"]),
      refresh_token: "refresh",
      token_type: "bearer",
      username: "aud",
    });
    render(
      <I18nProvider>
        <AuthProvider>
          <RoleProbe />
        </AuthProvider>
      </I18nProvider>,
    );
    await user.click(await screen.findByRole("button", { name: /local sign-in/i }));
    await user.type(screen.getByRole("textbox", { name: "Username" }), "aud");
    await user.type(screen.getByPlaceholderText("Enter your password"), "secret");
    await user.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByText("aud:auditor:false:true")).toBeTruthy();
  });
});
