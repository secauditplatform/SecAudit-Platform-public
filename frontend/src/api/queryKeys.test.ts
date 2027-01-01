import { describe, expect, it } from "vitest";
import { qk } from "./queryKeys";

describe("query key factory", () => {
  it("builds stable keys for jobs and run detail", () => {
    expect(qk.jobs()).toEqual(["jobs"]);
    expect(qk.jobs("standard", 50)).toEqual(["jobs", "standard", 50]);
    expect(qk.jobRunDetail(9)).toEqual(["run-detail", 9]);
    expect(qk.of("jobs", "network")).toEqual(["jobs", "network"]);
  });
});
