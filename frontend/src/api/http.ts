import { getRequestLocale, setRequestLocale } from "./requestLocale";

export { setRequestLocale };

export const API_BASE = import.meta.env.VITE_API_URL
  ? `${import.meta.env.VITE_API_URL}/api/v1`
  : "/api/v1";

export let authToken: string | null = null;
let authRefreshHandler: (() => Promise<boolean>) | null = null;
let refreshInFlight: Promise<boolean> | null = null;

export function setAuthToken(token: string | null) {
  authToken = token;
}

export function setAuthRefreshHandler(handler: (() => Promise<boolean>) | null) {
  authRefreshHandler = handler;
}

async function refreshAuthOnce(): Promise<boolean> {
  if (!authRefreshHandler) return false;
  if (!refreshInFlight) {
    refreshInFlight = authRefreshHandler().finally(() => {
      refreshInFlight = null;
    });
  }
  return refreshInFlight;
}

async function errorMessageFromResponse(response: Response): Promise<string> {
  const detail = await response.text();
  let message = detail || `HTTP ${response.status}`;
  try {
    const parsed = JSON.parse(detail) as { detail?: unknown; code?: string; params?: Record<string, unknown> };
    if (parsed.code) {
      const { translateApiError } = await import("./errorMessages");
      const translated = translateApiError(parsed.code, getRequestLocale(), parsed.params);
      if (translated) {
        const original = typeof parsed.detail === "string" ? parsed.detail : "";
        return original && original !== translated ? `${translated} (${original})` : translated;
      }
    }
    if (typeof parsed.detail === "string") {
      message = parsed.detail;
    } else if (Array.isArray(parsed.detail)) {
      const parts = parsed.detail
        .map((item) => {
          if (!item || typeof item !== "object") return null;
          const entry = item as { msg?: string; loc?: unknown[] };
          const field = Array.isArray(entry.loc)
            ? entry.loc.filter((part) => part !== "body").join(".")
            : "";
          if (!entry.msg) return null;
          return field ? `${field}: ${entry.msg}` : entry.msg;
        })
        .filter((part): part is string => Boolean(part));
      if (parts.length > 0) {
        message = parts.join("; ");
      }
    } else if (parsed.detail && typeof parsed.detail === "object") {
      const obj = parsed.detail as { message?: string; code?: string };
      message = obj.message || obj.code || message;
    }
  } catch {
    if (detail.startsWith("Traceback")) {
      message = `HTTP ${response.status}: server error`;
    }
  }
  return message;
}

export class ApiError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

export async function request<T>(path: string, options?: RequestInit, allowRefresh = true): Promise<T> {
  const isFormData = options?.body instanceof FormData;
  const headers = new Headers(options?.headers);
  if (!isFormData && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  if (authToken && !headers.has("Authorization")) {
    headers.set("Authorization", `Bearer ${authToken}`);
  }
  if (!headers.has("Accept-Language")) {
    headers.set("Accept-Language", getRequestLocale());
  }
  const response = await fetch(`${API_BASE}${path}`, { ...options, headers });
  if (
    response.status === 401 &&
    allowRefresh &&
    !path.startsWith("/auth/") &&
    (await refreshAuthOnce())
  ) {
    return request<T>(path, options, false);
  }
  if (!response.ok) {
    throw new ApiError(response.status, await errorMessageFromResponse(response));
  }
  if (response.status === 204) {
    return undefined as T;
  }
  return response.json() as Promise<T>;
}

export type ListParams = { offset?: number; limit?: number; signal?: AbortSignal };

export function listQuery(params?: ListParams): string {
  if (!params) return "";
  const query = new URLSearchParams();
  if (params.offset != null) query.set("offset", String(params.offset));
  if (params.limit != null) query.set("limit", String(params.limit));
  const qs = query.toString();
  return qs ? `?${qs}` : "";
}

export function buildQuery(params?: Record<string, string | number | boolean | undefined | null>): string {
  if (!params) return "";
  const query = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === "") continue;
    query.set(key, String(value));
  }
  const qs = query.toString();
  return qs ? `?${qs}` : "";
}

export async function downloadFile(path: string, filename: string, locale?: string): Promise<void> {
  const headers: Record<string, string> = {
    ...(authToken ? { Authorization: `Bearer ${authToken}` } : {}),
  };
  if (locale) {
    headers["Accept-Language"] = locale;
  }
  const response = await fetch(`${API_BASE}${path}`, { headers });
  if (!response.ok) {
    const detail = await response.text();
    throw new ApiError(response.status, detail || `HTTP ${response.status}`);
  }
  const blob = await response.blob();
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
}

