import { useState } from "react";
import { MemoryRouter } from "react-router-dom";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import type { CheckResult } from "../api/client";
import { I18nProvider } from "../i18n/I18nProvider";
import { ReportCheckDetails, type CheckResultFilterState } from "./ReportCheckDetails";

const rows: CheckResult[] = [
  {
    id: 1,
    host_id: 10,
    rule_tech_name: "RULE-PASS",
    status: "pass",
    message: "all good",
    cve_refs: [{ cve_id: "CVE-2020-0001", summary: "must stay hidden", matched_by: "rule" }],
  },
  {
    id: 2,
    host_id: 20,
    rule_tech_name: "RULE-FAIL",
    status: "fail",
    message: "ssh root",
    cve_refs: [{ cve_id: "CVE-2024-1000", summary: "root login", matched_by: "rule" }],
  },
];

function Harness() {
  const [filters, setFilters] = useState<CheckResultFilterState>({
    host: "all",
    rule: "",
    status: "all",
    severity: "all",
    message: "",
  });
  return (
    <MemoryRouter>
      <I18nProvider>
        <ReportCheckDetails
          rows={rows}
          hostLabel={(id) => (id === 10 ? "web-a" : "db-b")}
          filters={filters}
          onFiltersChange={(patch) => setFilters((current) => ({ ...current, ...patch }))}
          onClearFilters={() =>
            setFilters({ host: "all", rule: "", status: "all", severity: "all", message: "" })
          }
          resetKey={1}
          canOperate
          profileId={4}
          runId={9}
          onRequestWaiver={vi.fn()}
        />
      </I18nProvider>
    </MemoryRouter>
  );
}

describe("ReportCheckDetails", () => {
  it("filters the check table and shows CVE notes only beside FAIL", async () => {
    const user = userEvent.setup();
    render(<Harness />);

    expect(await screen.findByText("RULE-PASS")).toBeTruthy();
    expect(screen.getByText("RULE-FAIL")).toBeTruthy();
    expect(screen.getByText("CVE-2024-1000")).toBeTruthy();
    expect(screen.queryByText("CVE-2020-0001")).toBeNull();
    expect(screen.getByRole("button", { name: "Request waiver" })).toBeTruthy();
    expect(
      screen.getByRole("link", { name: "Explain in AAG" }).getAttribute("href")
    ).toBe("/aag/explain?runId=9&checks=2");

    await user.selectOptions(screen.getByLabelText("Status"), "fail");

    expect(screen.queryByText("RULE-PASS")).toBeNull();
    expect(screen.getByText("RULE-FAIL")).toBeTruthy();
    expect(screen.getByText("CVE-2024-1000")).toBeTruthy();
    expect(screen.getByText("Matched 1 of 2")).toBeTruthy();

    await user.click(screen.getByRole("button", { name: "Clear filters" }));
    expect(screen.getByText("RULE-PASS")).toBeTruthy();
    expect(screen.queryByText("CVE-2020-0001")).toBeNull();

    await user.type(screen.getByLabelText("Rule"), "PASS");
    expect(screen.getByText("RULE-PASS")).toBeTruthy();
    expect(screen.queryByText("RULE-FAIL")).toBeNull();
    expect(screen.queryByText("CVE-2024-1000")).toBeNull();
  });
});
