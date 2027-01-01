import { describe, expect, it } from "vitest";
import { translateApiError } from "./errorMessages";

describe("translateApiError", () => {
  it("returns a locale string for a known code", () => {
    expect(translateApiError("job_not_found", "ru")).toBe("Задание не найдено");
    expect(translateApiError("forbidden", "ja")).toContain("権限");
    expect(translateApiError("missing_code", "en")).toBeNull();
  });
});
