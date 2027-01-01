import { describe, expect, it } from "vitest";
import {
  filterNavGroups,
  isNavItemActive,
  isOperationsPath,
  NAV_GROUPS,
  ROUTE_BREADCRUMBS,
} from "../navigation/appNavigation";

describe("filterNavGroups", () => {
  it("hides operator-only items without operate permission", () => {
    const groups = filterNavGroups(NAV_GROUPS, false, false, false, false);
    const ids = groups.flatMap((g) => g.items.map((i) => i.id));
    expect(ids).not.toContain("console");
    expect(ids).not.toContain("auditFlow");
    expect(ids).not.toContain("credentials");
    expect(ids).not.toContain("auditLogs");
    expect(ids).toContain("jobs");
    expect(ids).toContain("reports");
    expect(ids).toContain("auditMap");
    expect(ids).not.toContain("auditMapCoverage");
  });

  it("hides audit logs for operator without audit access", () => {
    const groups = filterNavGroups(NAV_GROUPS, false, false, true, false);
    const ids = groups.flatMap((g) => g.items.map((i) => i.id));
    expect(ids).toContain("console");
    expect(ids).not.toContain("auditLogs");
  });

  it("shows audit logs for roles with audit access", () => {
    const groups = filterNavGroups(NAV_GROUPS, false, true, true, true);
    const ids = groups.flatMap((g) => g.items.map((i) => i.id));
    expect(ids).toContain("auditLogs");
  });

  it("places Audit Map in the Audit section, under AuditFlow", () => {
    const audit = NAV_GROUPS.find((group) => group.id === "audit");
    const ids = audit?.items.map((item) => item.id) ?? [];
    expect(ids.indexOf("auditMap")).toBe(ids.indexOf("auditFlow") + 1);
    expect(NAV_GROUPS.map((group) => group.id)).not.toContain("auditMap");
  });

  it("shows overview, audit map, and reports for auditor portal", () => {
    const groups = filterNavGroups(NAV_GROUPS, true, false, false, false);
    const ids = groups.flatMap((g) => g.items.map((i) => i.id));
    expect(ids).toContain("dashboard");
    expect(ids).toContain("overview");
    expect(ids).toContain("auditMap");
    expect(ids).not.toContain("auditMapCoverage");
    expect(ids).toContain("trends");
    expect(ids).toContain("reports");
    expect(ids).toContain("waivers");
    expect(ids).not.toContain("auditLogs");
    expect(ids).not.toContain("console");
  });

  it("exposes the AAG group without brief, search, or drafts", () => {
    const aag = NAV_GROUPS.find((group) => group.id === "aag");
    expect(aag?.items.map((item) => item.id)).toEqual([
      "aagConnection",
      "aagExplain",
      "aagGenerate",
      "aagRemediation",
    ]);
  });

  it("restricts AAG connection and generation to admins", () => {
    const groups = filterNavGroups(NAV_GROUPS, false, false, true, true);
    const ids = groups.flatMap((g) => g.items.map((i) => i.id));
    expect(ids).not.toContain("aagConnection");
    expect(ids).not.toContain("aagGenerate");
    expect(ids).toContain("aagExplain");
    expect(ids).not.toContain("aagSearch");
  });

  it("shows only explain to the auditor portal", () => {
    const groups = filterNavGroups(NAV_GROUPS, true, false, false, false);
    const aag = groups.find((group) => group.id === "aag");
    expect(aag?.items.map((item) => item.id)).toEqual(["aagExplain"]);
  });

  it("has AAG breadcrumbs under the AAG group", () => {
    for (const path of [
      "/aag/connection",
      "/aag/explain",
      "/aag/generate",
    ]) {
      expect(ROUTE_BREADCRUMBS[path]?.groupKey).toBe("nav.groups.aag");
    }
  });
});

describe("isOperationsPath", () => {
  it("matches compliance and remediation routes for all platforms", () => {
    expect(isOperationsPath("/jobs")).toBe(true);
    expect(isOperationsPath("/remediation")).toBe(true);
    expect(isOperationsPath("/network/jobs")).toBe(true);
    expect(isOperationsPath("/network/remediation")).toBe(true);
  });

  it("ignores unrelated routes", () => {
    expect(isOperationsPath("/playbooks")).toBe(false);
    expect(isOperationsPath("/network")).toBe(false);
  });
});

describe("isNavItemActive", () => {
  const jobsItem = { id: "jobs" as const, to: "/jobs" };

  it("highlights Operations on network routes", () => {
    expect(isNavItemActive(jobsItem, "/network/jobs")).toBe(true);
    expect(isNavItemActive(jobsItem, "/network/remediation")).toBe(true);
  });

  it("highlights Operations on linux and windows routes", () => {
    expect(isNavItemActive(jobsItem, "/jobs")).toBe(true);
    expect(isNavItemActive(jobsItem, "/remediation")).toBe(true);
  });

  it("keeps default matching for other nav items", () => {
    expect(isNavItemActive({ id: "profiles", to: "/profiles" }, "/profiles")).toBe(true);
    expect(isNavItemActive({ id: "profiles", to: "/profiles" }, "/playbooks")).toBe(false);
    expect(isNavItemActive({ id: "dashboard", to: "/", end: true }, "/")).toBe(true);
    expect(isNavItemActive({ id: "dashboard", to: "/", end: true }, "/overview")).toBe(false);
  });
});
