import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError, api, setAuthToken } from "./client";

afterEach(() => {
  setAuthToken(null);
  vi.unstubAllGlobals();
});

describe("api client", () => {
  it("sends the bearer token and reads a string error", async () => {
    setAuthToken("tok");
    const fetchMock = vi.fn(
      async () => new Response(JSON.stringify({ detail: "nope" }), { status: 403 }),
    );
    vi.stubGlobal("fetch", fetchMock);

    await expect(api.health()).rejects.toMatchObject({ name: "ApiError", status: 403, message: "nope" });
    const [url, init] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toContain("/api/v1/health");
    expect(new Headers(init.headers).get("Authorization")).toBe("Bearer tok");
    expect(new Headers(init.headers).get("Content-Type")).toBe("application/json");
  });

  it("returns the JSON body on success", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response(JSON.stringify({ status: "ok", app_name: "SecAudit" }), { status: 200 })),
    );
    await expect(api.health()).resolves.toEqual({ status: "ok", app_name: "SecAudit" });
  });

  it("exposes the status on ApiError", () => {
    const error = new ApiError(404, "missing");
    expect(error.status).toBe(404);
    expect(error.message).toBe("missing");
  });
});
