import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState } from "react";
import {
  api,
  type InventorySource,
  type InventorySourceInput,
  type InventorySourceKind,
} from "../api/client";
import { useTranslation } from "../i18n/I18nProvider";
import { Badge } from "./ui/Badge";
import { Button } from "./ui/Button";
import { useConfirm } from "./ui/ConfirmDialog";
import { Panel } from "./ui/Panel";
import { PasswordInput } from "./ui/PasswordInput";
import { useToast } from "./ui/Toast";
import { qk } from "../api/queryKeys";

const KINDS: InventorySourceKind[] = ["freeipa", "aldpro", "netbox", "proxmox", "vsphere"];

type ConnectorForm = Omit<InventorySourceInput, "secret"> & { secret: string };

const EMPTY_FORM: ConnectorForm = {
  name: "",
  kind: "netbox",
  base_url: "",
  username: "",
  secret: "",
  verify_tls: true,
  is_active: true,
  is_scheduled: false,
  cron_expression: "",
};

function statusVariant(status: string): "success" | "danger" | "warning" | "info" | "neutral" {
  switch (status) {
    case "completed":
      return "success";
    case "failed":
    case "cancelled":
      return "danger";
    case "running":
      return "info";
    case "pending":
      return "warning";
    default:
      return "neutral";
  }
}

export function InventoryConnectorsPanel({ canExecute }: { canExecute: boolean }) {
  const { t } = useTranslation();
  const toast = useToast();
  const { confirm } = useConfirm();
  const queryClient = useQueryClient();
  const [form, setForm] = useState<ConnectorForm>(EMPTY_FORM);
  const [editingId, setEditingId] = useState<number | null>(null);
  const syncStatus = useRef(new Map<number, string>());

  const sources = useQuery({
    queryKey: qk.of("inventory-sources"),
    queryFn: api.inventorySources,
  });
  const syncs = useQuery({
    queryKey: qk.of("inventory-source-syncs"),
    queryFn: ({ signal }) => api.inventorySourceSyncs(signal),
    refetchInterval: (query) => {
      const live = query.state.data?.some((item) => item.status === "pending" || item.status === "running");
      return live ? 3000 : false;
    },
  });

  const sourceName = useMemo(() => {
    const map = new Map<number, string>();
    for (const source of sources.data ?? []) map.set(source.id, source.name);
    return map;
  }, [sources.data]);

  useEffect(() => {
    let refreshHosts = false;
    for (const sync of syncs.data ?? []) {
      const previous = syncStatus.current.get(sync.id);
      if (
        previous &&
        previous !== sync.status &&
        (sync.status === "completed" || sync.status === "failed")
      ) {
        refreshHosts = true;
      }
      syncStatus.current.set(sync.id, sync.status);
    }
    if (refreshHosts) {
      void queryClient.invalidateQueries({ queryKey: qk.of("hosts") });
    }
  }, [syncs.data, queryClient]);

  const payload = (): InventorySourceInput => {
    const body: InventorySourceInput = {
      name: form.name.trim(),
      kind: form.kind,
      base_url: form.base_url.trim(),
      username: (form.username || "").trim() || null,
      verify_tls: form.verify_tls,
      is_active: form.is_active,
      is_scheduled: form.is_scheduled,
      cron_expression: form.is_scheduled ? (form.cron_expression || "").trim() || null : null,
    };
    if (form.secret.trim()) body.secret = form.secret;
    return body;
  };

  const invalidate = async () => {
    await queryClient.invalidateQueries({ queryKey: qk.of("inventory-sources") });
    await queryClient.invalidateQueries({ queryKey: qk.of("inventory-source-syncs") });
    await queryClient.invalidateQueries({ queryKey: qk.of("hosts") });
  };

  const saveMutation = useMutation({
    mutationFn: async () => {
      const body = payload();
      if (editingId == null) {
        if (!body.secret) throw new Error(t("hosts.connectorSecret"));
        return api.createInventorySource(body);
      }
      return api.updateInventorySource(editingId, body);
    },
    onSuccess: async () => {
      toast.success(t("hosts.connectorSaved"));
      setForm(EMPTY_FORM);
      setEditingId(null);
      await invalidate();
    },
    onError: (err) => toast.error(err instanceof Error ? err.message : t("toast.genericError")),
  });

  const testMutation = useMutation({
    mutationFn: () => {
      const body = payload();
      return api.testInventorySource({
        kind: body.kind,
        base_url: body.base_url,
        username: body.username,
        verify_tls: body.verify_tls,
        ...(body.secret ? { secret: body.secret } : {}),
        ...(editingId != null ? { source_id: editingId } : {}),
      });
    },
    onSuccess: (result) => {
      const summary =
        result.assets === 0
          ? t("hosts.connectorTestEmpty")
          : t("hosts.connectorTestOk", { count: result.assets });
      const sample = result.sample.length
        ? ` ${t("hosts.connectorTestSample", { sample: result.sample.join(", ") })}`
        : "";
      toast.success(`${summary}${sample}`);
    },
    onError: (err) => toast.error(err instanceof Error ? err.message : t("toast.genericError")),
  });

  const syncMutation = useMutation({
    mutationFn: (sourceId: number) => api.startInventorySourceSync(sourceId),
    onSuccess: async () => {
      toast.success(t("hosts.connectorSyncStarted"));
      await queryClient.invalidateQueries({ queryKey: qk.of("inventory-source-syncs") });
    },
    onError: (err) => toast.error(err instanceof Error ? err.message : t("toast.genericError")),
  });

  const deleteMutation = useMutation({
    mutationFn: (sourceId: number) => api.deleteInventorySource(sourceId),
    onSuccess: async () => {
      toast.success(t("hosts.connectorDeleted"));
      if (editingId != null) {
        setEditingId(null);
        setForm(EMPTY_FORM);
      }
      await invalidate();
    },
    onError: (err) => toast.error(err instanceof Error ? err.message : t("toast.genericError")),
  });

  const editSource = (source: InventorySource) => {
    setEditingId(source.id);
    setForm({
      name: source.name,
      kind: source.kind,
      base_url: source.base_url,
      username: source.username ?? "",
      secret: "",
      verify_tls: source.verify_tls,
      is_active: source.is_active,
      is_scheduled: source.is_scheduled,
      cron_expression: source.cron_expression ?? "",
    });
  };

  const kindLabel = (kind: InventorySourceKind) => {
    switch (kind) {
      case "freeipa":
        return t("hosts.connectorKindFreeipa");
      case "aldpro":
        return t("hosts.connectorKindAldpro");
      case "netbox":
        return t("hosts.connectorKindNetbox");
      case "proxmox":
        return t("hosts.connectorKindProxmox");
      case "vsphere":
        return t("hosts.connectorKindVsphere");
    }
  };

  const formReady = Boolean(
    form.name.trim() &&
      form.base_url.trim() &&
      (!form.is_scheduled || (form.cron_expression || "").trim())
  );
  const busy = saveMutation.isPending || testMutation.isPending;
  const urlPlaceholder =
    form.kind === "proxmox"
      ? "https://pve.example:8006"
      : form.kind === "vsphere"
        ? "https://vcenter.example"
        : form.kind === "freeipa" || form.kind === "aldpro"
          ? "https://ipa.example"
          : "https://netbox.example";

  return (
    <Panel
      title={
        <span className="pf-panel__title-with-help">
          {t("hosts.connectorTitle")}
          <span
            className="pf-canary__help"
            onClick={(event) => event.stopPropagation()}
            onKeyDown={(event) => event.stopPropagation()}
          >
            <button
              type="button"
              className="pf-canary__help-btn"
              aria-describedby="inventory-connectors-tip"
              aria-label={t("hosts.connectorEmptyDesc")}
            >
              ?
            </button>
            <span id="inventory-connectors-tip" className="pf-canary__tip pf-canary__tip--wide" role="tooltip" aria-hidden="true">
              {t("hosts.connectorEmptyDesc")}
            </span>
          </span>
        </span>
      }
    >
      <div className="pf-directory">
        {sources.isError ? (
          <div className="pf-alert pf-alert--error">
            {sources.error instanceof Error ? sources.error.message : t("toast.genericError")}
          </div>
        ) : null}
        <div className="pf-form pf-form--wide pf-directory__form">
          <div className="pf-directory__grid">
            <div className="pf-form__group pf-directory__col-4">
              <label htmlFor="connector-name">{t("hosts.directoryName")}</label>
              <input
                id="connector-name"
                className="pf-input"
                value={form.name}
                autoComplete="off"
                onChange={(event) => setForm({ ...form, name: event.target.value })}
              />
            </div>
            <div className="pf-form__group pf-directory__col-3">
              <label htmlFor="connector-kind">{t("hosts.connectorKind")}</label>
              <select
                id="connector-kind"
                className="pf-input"
                value={form.kind}
                onChange={(event) => setForm({ ...form, kind: event.target.value as InventorySourceKind })}
              >
                {KINDS.map((kind) => (
                  <option key={kind} value={kind}>
                    {kindLabel(kind)}
                  </option>
                ))}
              </select>
            </div>
            <div className="pf-form__group pf-directory__col-5">
              <label htmlFor="connector-url">{t("hosts.connectorUrl")}</label>
              <input
                id="connector-url"
                className="pf-input pf-directory__mono"
                value={form.base_url}
                placeholder={urlPlaceholder}
                autoComplete="off"
                spellCheck={false}
                onChange={(event) => setForm({ ...form, base_url: event.target.value })}
              />
            </div>
            <div className="pf-form__group pf-directory__col-6">
              <label htmlFor="connector-username">{t("hosts.connectorUsername")}</label>
              <input
                id="connector-username"
                className="pf-input"
                value={form.username ?? ""}
                autoComplete="off"
                onChange={(event) => setForm({ ...form, username: event.target.value })}
              />
            </div>
            <div className="pf-form__group pf-directory__col-6">
              <label htmlFor="connector-secret">{t("hosts.connectorSecret")}</label>
              <PasswordInput
                id="connector-secret"
                autoComplete="new-password"
                value={form.secret}
                onChange={(event) => setForm({ ...form, secret: event.target.value })}
              />
              {editingId != null ? <p className="pf-form__hint">{t("hosts.connectorSecretKeep")}</p> : null}
            </div>
          </div>
          <div className="pf-directory__options">
            <div
              className="pf-directory__option-card pf-directory__col-12"
              role="group"
              aria-labelledby="connector-group-conn"
            >
              <div id="connector-group-conn" className="pf-directory__option-title">
                {t("hosts.directoryConnection")}
              </div>
              <div className="pf-directory__option-items pf-directory__option-items--row">
                <label className="pf-directory__toggle" htmlFor="connector-verify">
                  <input
                    id="connector-verify"
                    type="checkbox"
                    className="pf-checkbox-control"
                    checked={form.verify_tls}
                    onChange={(event) => setForm({ ...form, verify_tls: event.target.checked })}
                  />
                  <span>{t("hosts.directoryVerifyTls")}</span>
                </label>
                <label className="pf-directory__toggle" htmlFor="connector-active">
                  <input
                    id="connector-active"
                    type="checkbox"
                    className="pf-checkbox-control"
                    checked={form.is_active}
                    onChange={(event) => setForm({ ...form, is_active: event.target.checked })}
                  />
                  <span>{t("hosts.directoryActive")}</span>
                </label>
                <label className="pf-directory__toggle" htmlFor="connector-scheduled">
                  <input
                    id="connector-scheduled"
                    type="checkbox"
                    className="pf-checkbox-control"
                    checked={form.is_scheduled}
                    onChange={(event) => setForm({ ...form, is_scheduled: event.target.checked })}
                  />
                  <span>{t("hosts.directoryScheduled")}</span>
                </label>
              </div>
              {form.is_scheduled ? (
                <div className="pf-form__group pf-directory__field">
                  <label htmlFor="connector-cron">{t("hosts.directoryCron")}</label>
                  <input
                    id="connector-cron"
                    className="pf-input pf-directory__mono"
                    value={form.cron_expression ?? ""}
                    placeholder="0 2 * * *"
                    autoComplete="off"
                    spellCheck={false}
                    onChange={(event) => setForm({ ...form, cron_expression: event.target.value })}
                  />
                </div>
              ) : null}
            </div>
          </div>
          {canExecute ? (
            <div className="pf-directory__actions">
              {editingId != null ? (
                <Button
                  variant="secondary"
                  onClick={() => {
                    setEditingId(null);
                    setForm(EMPTY_FORM);
                  }}
                >
                  {t("common.cancel")}
                </Button>
              ) : null}
              <Button
                variant="secondary"
                disabled={!form.base_url.trim() || busy}
                onClick={() => testMutation.mutate()}
              >
                {t("hosts.connectorTest")}
              </Button>
              <Button disabled={!formReady || busy} onClick={() => saveMutation.mutate()}>
                {t("hosts.connectorSave")}
              </Button>
            </div>
          ) : null}
        </div>

        {(sources.data ?? []).length === 0 ? null : (
          <div className="pf-table-wrap">
            <table className="pf-table">
              <thead>
                <tr>
                  <th>{t("hosts.directoryName")}</th>
                  <th>{t("hosts.connectorKind")}</th>
                  <th>{t("hosts.connectorUrl")}</th>
                  <th>{t("common.status")}</th>
                  {canExecute ? <th className="pf-table__col-actions">{t("common.actions")}</th> : null}
                </tr>
              </thead>
              <tbody>
                {(sources.data ?? []).map((source) => (
                  <tr key={source.id}>
                    <td>{source.name}</td>
                    <td>{kindLabel(source.kind)}</td>
                    <td className="pf-directory__mono">{source.base_url}</td>
                    <td>
                      <Badge variant={source.is_active ? "success" : "neutral"}>
                        {source.is_active ? t("common.active") : t("common.inactive")}
                      </Badge>
                    </td>
                    {canExecute ? (
                      <td className="pf-table__col-actions">
                        <div className="pf-table__actions">
                          <Button
                            variant="secondary"
                            className="pf-btn--sm"
                            disabled={!source.is_active || syncMutation.isPending}
                            onClick={() => syncMutation.mutate(source.id)}
                          >
                            {t("hosts.connectorSync")}
                          </Button>
                          <Button variant="secondary" className="pf-btn--sm" onClick={() => editSource(source)}>
                            {t("common.edit")}
                          </Button>
                          <Button
                            variant="danger"
                            className="pf-btn--sm"
                            onClick={async () => {
                              const ok = await confirm({
                                title: t("hosts.connectorTitle"),
                                message: t("hosts.connectorDeleteConfirm", { name: source.name }),
                              });
                              if (ok) deleteMutation.mutate(source.id);
                            }}
                          >
                            {t("common.delete")}
                          </Button>
                        </div>
                      </td>
                    ) : null}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {(syncs.data ?? []).length > 0 ? (
          <>
            <h3 className="pf-directory__history">{t("hosts.connectorHistory")}</h3>
            <div className="pf-table-wrap">
              <table className="pf-table">
                <thead>
                  <tr>
                    <th>{t("hosts.directoryName")}</th>
                    <th>{t("common.status")}</th>
                    <th>{t("hosts.directoryFound")}</th>
                    <th>{t("hosts.directoryCreated")}</th>
                    <th>{t("hosts.directoryUpdated")}</th>
                    <th>{t("hosts.directoryMatched")}</th>
                  </tr>
                </thead>
                <tbody>
                  {(syncs.data ?? []).map((sync) => (
                    <tr key={sync.id}>
                      <td>{sourceName.get(sync.source_id) ?? sync.source_id}</td>
                      <td>
                        <Badge variant={statusVariant(sync.status)}>{sync.status}</Badge>
                        {sync.error_message ? <div className="pf-muted">{sync.error_message}</div> : null}
                      </td>
                      <td>{sync.hosts_found}</td>
                      <td>{sync.hosts_created}</td>
                      <td>{sync.hosts_updated}</td>
                      <td>{sync.hosts_matched}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        ) : null}
      </div>
    </Panel>
  );
}
