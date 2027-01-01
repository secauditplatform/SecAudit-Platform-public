import { useQuery } from "@tanstack/react-query";
import { useCallback, useRef, useState } from "react";
import { api, type Host } from "../api/client";
import { HostPicker } from "./HostPicker";
import { Button } from "./ui/Button";
import { useTranslation } from "../i18n/I18nProvider";
import { mergeInventoryHostsIntoTargets } from "../utils/auditFlowInventoryImport";
import { qk } from "../api/queryKeys";

type AuditFlowInventoryImportProps = {
  currentTargets: string[];
  onImport: (targets: string[], summary: { added: number; skipped: number; truncated: boolean }) => void;
};

export function AuditFlowInventoryImport({ currentTargets, onImport }: AuditFlowInventoryImportProps) {
  const { t } = useTranslation();
  const [open, setOpen] = useState(false);
  const [selectedIds, setSelectedIds] = useState<number[]>([]);
  const [tagFilter, setTagFilter] = useState<string | null>(null);

  const knownHosts = useRef(new Map<number, Host>());
  const rememberHosts = useCallback((loaded: Host[]) => {
    for (const host of loaded) knownHosts.current.set(host.id, host);
  }, []);
  const tagsQuery = useQuery({
    queryKey: qk.of("host-tags"),
    queryFn: api.hostTags,
    enabled: open,
    retry: 1,
  });

  const toggleHost = (id: number) => {
    setSelectedIds((current) =>
      current.includes(id) ? current.filter((item) => item !== id) : [...current, id]
    );
  };

  const applyImport = () => {
    const selectedHosts = selectedIds
      .map((id) => knownHosts.current.get(id))
      .filter((host): host is Host => host != null);
    const result = mergeInventoryHostsIntoTargets(currentTargets, selectedHosts);
    onImport(result.targets, {
      added: result.added,
      skipped: result.skippedDuplicate + result.skippedFingerprint,
      truncated: result.truncated,
    });
    setSelectedIds([]);
    setOpen(false);
    setTagFilter(null);
  };

  const tags = tagsQuery.data ?? [];
  const isBusy = tagsQuery.isPending;

  return (
    <div className="pf-audit-flow-inventory-import">
      <div className="pf-audit-flow-inventory-import__bar">
        <div className="pf-audit-flow-inventory-import__copy">
          <strong className="pf-audit-flow-inventory-import__title">
            {t("auditFlow.importFromInventory")}
          </strong>
          <p className="pf-audit-flow-inventory-import__hint">
            {t("auditFlow.importFromInventoryHint")}
          </p>
        </div>
        <Button
          type="button"
          variant="secondary"
          className="pf-btn--sm"
          onClick={() => setOpen((value) => !value)}
        >
          {open ? t("common.cancel") : t("auditFlow.importFromInventory")}
        </Button>
      </div>

      {open ? (
        <div className="pf-audit-flow-inventory-import__panel">
          {tags.length > 0 ? (
            <div className="pf-audit-flow-inventory-import__tags" role="group" aria-label={t("jobs.dynamicTags")}>
              <button
                type="button"
                className={`pf-audit-flow-inventory-import__tag${tagFilter == null ? " is-active" : ""}`}
                onClick={() => setTagFilter(null)}
              >
                {t("auditFlow.importAllTags")}
              </button>
              {tags.map((tag) => (
                <button
                  key={tag.id}
                  type="button"
                  className={`pf-audit-flow-inventory-import__tag${
                    tagFilter === tag.name ? " is-active" : ""
                  }`}
                  onClick={() => setTagFilter(tag.name)}
                >
                  {tag.name}
                </button>
              ))}
            </div>
          ) : null}

          {isBusy ? (
            <p className="pf-form__hint">{t("common.loading")}</p>
          ) : (
            <HostPicker
              activeOnly
              tag={tagFilter ?? undefined}
              selectedIds={selectedIds}
              onToggle={toggleHost}
              onSelectAll={(ids) => setSelectedIds(ids)}
              onClearAll={() => setSelectedIds([])}
              onHostsLoaded={rememberHosts}
              hint={t("auditFlow.importPickerHint")}
            />
          )}

          <div className="pf-audit-flow-inventory-import__actions">
            <span className="pf-form__hint">
              {t("auditFlow.importSelectedCount", { count: selectedIds.length })}
            </span>
            <Button
              type="button"
              className="pf-btn--sm"
              disabled={selectedIds.length === 0 || isBusy}
              onClick={applyImport}
            >
              {t("auditFlow.importApply")}
            </Button>
          </div>
        </div>
      ) : null}
    </div>
  );
}
