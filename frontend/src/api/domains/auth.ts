import { request } from "../http";
import type { PlatformUser } from "../types";
export const authApi = {
  localLogin: (username: string, password: string) =>
    request<{
      access_token?: string | null;
      refresh_token?: string | null;
      token_type: string;
      username: string;
      expires_in?: number | null;
      mfa_required?: boolean;
      mfa_token?: string | null;
      mfa_enrollment_required?: boolean;
    }>("/auth/local", {
      method: "POST",
      body: JSON.stringify({ username, password }),
    }),
  verifyMfa: (mfaToken: string, code: string) =>
    request<{
      access_token: string;
      refresh_token: string;
      token_type: string;
      username: string;
      expires_in: number;
      mfa_required?: boolean;
    }>("/auth/mfa/verify", {
      method: "POST",
      body: JSON.stringify({ mfa_token: mfaToken, code }),
    }),
  mfaStatus: () =>
    request<{ enabled: boolean; recovery_codes_remaining: number; required_by_policy?: boolean }>(
      "/auth/mfa/status",
    ),
  mfaSetup: () => request<{ secret: string; otpauth_uri: string }>("/auth/mfa/setup", { method: "POST" }),
  mfaConfirm: (code: string) =>
    request<{ enabled: boolean; recovery_codes: string[] }>("/auth/mfa/confirm", {
      method: "POST",
      body: JSON.stringify({ code }),
    }),
  mfaDisable: (password: string, code: string) =>
    request<void>("/auth/mfa/disable", {
      method: "POST",
      body: JSON.stringify({ password, code }),
    }),
  resetUserMfa: (id: number) =>
    request<PlatformUser>(`/users/${id}/mfa/reset`, { method: "POST" }),
  demoLogin: () =>
    request<{
      access_token: string;
      refresh_token: string;
      token_type: string;
      username: string;
      expires_in: number;
    }>("/auth/demo", {
      method: "POST",
      body: "{}",
    }),
  demoLogout: () => request<void>("/auth/demo/logout", { method: "POST" }),
};
