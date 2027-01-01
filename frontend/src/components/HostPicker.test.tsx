import { useState } from "react";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import type { Host } from "../api/client";
import { I18nProvider } from "../i18n/I18nProvider";
import { HostPicker } from "./HostPicker";

function host(partial: Partial<Host> & Pick<Host, "id" | "name" | "hostname">): Host {
  return {
    port: 22,
    is_active: true,
    tags: [],
    ...partial,
  };
}

function Harness({ hosts }: { hosts: Host[] }) {
  const [selected, setSelected] = useState<number[]>([]);
  return (
    <I18nProvider>
      <HostPicker
        hosts={hosts}
        selectedIds={selected}
        onToggle={(id) =>
          setSelected((current) => (current.includes(id) ? current.filter((item) => item !== id) : [...current, id]))
        }
        onSelectAll={(ids) => setSelected(ids)}
        onClearAll={() => setSelected([])}
      />
    </I18nProvider>
  );
}

describe("HostPicker", () => {
  const hosts = [
    host({ id: 1, name: "edge-a", hostname: "10.0.0.1", site: "dc1", environment: "prod", tags: ["edge"] }),
    host({ id: 2, name: "db-b", hostname: "10.0.0.2", site: "dc2", environment: "dev", tags: ["db"] }),
  ];

  it("filters by site and selects only the visible hosts", async () => {
    const user = userEvent.setup();
    render(<Harness hosts={hosts} />);

    expect(await screen.findByText("edge-a")).toBeTruthy();
    expect(screen.getByText("db-b")).toBeTruthy();

    await user.selectOptions(screen.getByLabelText("Site"), "dc1");

    expect(screen.getByText("edge-a")).toBeTruthy();
    expect(screen.queryByText("db-b")).toBeNull();
    expect(screen.getByText("1 of 2 hosts match filters")).toBeTruthy();

    await user.click(screen.getByRole("button", { name: "Select all" }));
    expect(screen.getByText("1 selected")).toBeTruthy();
    expect((screen.getByRole("checkbox", { name: /edge-a/ }) as HTMLInputElement).checked).toBe(true);

    await user.click(screen.getByRole("button", { name: "Clear selection" }));
    expect(screen.getByText("1 of 2 hosts match filters")).toBeTruthy();
    expect((screen.getByRole("checkbox", { name: /edge-a/ }) as HTMLInputElement).checked).toBe(false);
  });
});
