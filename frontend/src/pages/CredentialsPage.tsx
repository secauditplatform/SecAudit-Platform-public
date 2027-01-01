import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import "../components/table-filters.css";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api, type Credential } from "../api/client";
import { OpsListExpandFooter } from "../components/OpsListExpandFooter";
import { Badge } from "../components/ui/Badge";
import { Button } from "../components/ui/Button";
import { EmptyState } from "../components/ui/EmptyState";
import { PageHeader } from "../components/ui/PageHeader";
import { Panel } from "../components/ui/Panel";
import { PasswordInput, SecretTextarea } from "../components/ui/PasswordInput";
import { Spinner } from "../components/ui/Spinner";
import { useToast } from "../components/ui/Toast";
import { useTranslation } from "../i18n/I18nProvider";
import { sliceOpsList } from "../utils/opsListLimit";
import { qk } from "../api/queryKeys";

type CredentialForm = {
  name: string;
  credential_type: string;
  username: string;
  secret: string;
  key_passphrase: string;
  service_username: string;
  service_secret: string;
  become_method: string;
  become_username: string;
  become_password: string;
  snmp_priv_protocol: string;
  winrm_auth: string;
  description: string;
};

const emptyForm = (): CredentialForm => ({
  name: "",
  credential_type: "ssh_password",
  username: "",
  secret: "",
  key_passphrase: "",
  service_username: "",
  service_secret: "",
  become_method: "",
  become_username: "",
  become_password: "",
  snmp_priv_protocol: "",
  winrm_auth: "ntlm",
  description: "",
});

const BECOME_METHODS = ["sudo", "doas", "su", "dzdo"] as const;

const SNMP_AUTH_PROTOCOLS = ["MD5", "SHA", "SHA224", "SHA256", "SHA384", "SHA512"] as const;
const SNMP_PRIV_PROTOCOLS = ["DES", "AES", "AES192", "AES256"] as const;

function isSnmpType(type: string): boolean {
  return type === "snmp_v2c" || type === "snmp_v3";
}

export function CredentialsPage() {
  const { t, dateLocale } = useTranslation();
  const toast = useToast();
  const queryClient = useQueryClient();
  const [form, setForm] = useState<CredentialForm>(emptyForm());
  const [editingId, setEditingId] = useState<number | null>(null);
  const [listSearch, setListSearch] = useState("");
  const [typeFilter, setTypeFilter] = useState("all");
  const [listExpanded, setListExpanded] = useState(false);
  const credentialFormPanelRef = useRef<HTMLDivElement | null>(null);

  const scrollToCredentialForm = useCallback(() => {
    requestAnimationFrame(() => {
      credentialFormPanelRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
      document.getElementById("cred-name")?.focus();
    });
  }, []);

  const credentialTypes = [
    { value: "ssh_password", label: t("credentials.typeSshPassword") },
    { value: "ssh_key", label: t("credentials.typeSshKey") },
    { value: "winrm", label: t("credentials.typeWinrm") },
    { value: "snmp_v2c", label: t("credentials.typeSnmpV2c") },
    { value: "snmp_v3", label: t("credentials.typeSnmpV3") },
  ];

  const credentials = useQuery({ queryKey: qk.of("credentials"), queryFn: api.credentials });
  const [openProbeId, setOpenProbeId] = useState<number | null>(null);
  const [probeQuery, setProbeQuery] = useState("");
  const [probeQueryDebounced, setProbeQueryDebounced] = useState("");
  useEffect(() => {
    const timer = window.setTimeout(() => setProbeQueryDebounced(probeQuery.trim()), 300);
    return () => window.clearTimeout(timer);
  }, [probeQuery]);
  const hosts = useQuery({
    queryKey: qk.of("hosts", "credentials-preflight", probeQueryDebounced),
    queryFn: () =>
      api.hosts({
        limit: 50,
        active_only: true,
        search: probeQueryDebounced || undefined,
      }),
    enabled: openProbeId !== null,
  });
  const [probeHostByCred, setProbeHostByCred] = useState<Record<number, number | "">>({});
  const [probeNameByCred, setProbeNameByCred] = useState<Record<number, string>>({});

  const createMutation = useMutation({
    mutationFn: api.createCredential,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: qk.of("credentials") });
      setForm(emptyForm());
      toast.success(t("toast.credentialCreated"));
    },
    onError: (err) => toast.error(err instanceof Error ? err.message : t("toast.genericError")),
  });

  const preflightMutation = useMutation({
    mutationFn: ({ credentialId, hostId }: { credentialId: number; hostId: number }) =>
      api.preflightCredential(credentialId, hostId),
    onSuccess: (result) => {
      const failed = result.checks.filter((c) => c.status === "fail").map((c) => c.name);
      if (result.ok) {
        toast.success(t("preflight.ok", { target: result.target, ms: result.duration_ms }));
      } else {
        toast.error(
          t("preflight.fail", {
            target: result.target,
            checks: failed.join(", ") || result.error || "auth",
          })
        );
      }
    },
    onError: (err) => toast.error(err instanceof Error ? err.message : t("toast.genericError")),
  });

  const updateMutation = useMutation({
    mutationFn: ({
      id,
      data,
    }: {
      id: number;
      data: Parameters<typeof api.updateCredential>[1];
    }) => api.updateCredential(id, data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: qk.of("credentials") });
      setEditingId(null);
      setForm(emptyForm());
      toast.success(t("toast.credentialUpdated"));
    },
    onError: (err) => toast.error(err instanceof Error ? err.message : t("toast.genericError")),
  });

  const deleteMutation = useMutation({
    mutationFn: api.deleteCredential,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: qk.of("credentials") });
      queryClient.invalidateQueries({ queryKey: qk.of("hosts") });
      if (editingId != null) {
        setEditingId(null);
        setForm(emptyForm());
      }
      toast.success(t("toast.credentialDeleted"));
    },
    onError: (err) => toast.error(err instanceof Error ? err.message : t("toast.genericError")),
  });

  const startEdit = (cred: Credential) => {
    setEditingId(cred.id);
    setForm({
      name: cred.name,
      credential_type: cred.credential_type,
      username: cred.username ?? "",
      secret: "",
      key_passphrase: "",
      service_username: cred.service_username ?? (cred.credential_type === "snmp_v3" ? "SHA256" : ""),
      service_secret: "",
      become_method: cred.become_method ?? "",
      become_username: cred.become_username ?? "",
      become_password: "",
      snmp_priv_protocol: cred.snmp_priv_protocol ?? "",
      winrm_auth: cred.winrm_auth ?? "ntlm",
      description: cred.description ?? "",
    });
    scrollToCredentialForm();
  };

  const cancelEdit = () => {
    setEditingId(null);
    setForm(emptyForm());
  };

  const isEditing = editingId !== null;
  const snmp = isSnmpType(form.credential_type);
  const snmpV3 = form.credential_type === "snmp_v3";
  const editingCredential = credentials.data?.find((item) => item.id === editingId);
  const credentialRows = credentials.data ?? [];

  const filteredCredentials = useMemo(() => {
    const query = listSearch.trim().toLowerCase();
    return credentialRows.filter((cred) => {
      if (typeFilter !== "all" && cred.credential_type !== typeFilter) return false;
      if (!query) return true;
      return (
        cred.name.toLowerCase().includes(query) ||
        (cred.username ?? "").toLowerCase().includes(query) ||
        (cred.service_username ?? "").toLowerCase().includes(query) ||
        (cred.description ?? "").toLowerCase().includes(query) ||
        cred.credential_type.toLowerCase().includes(query)
      );
    });
  }, [credentialRows, listSearch, typeFilter]);

  const visibleCredentials = useMemo(
    () => sliceOpsList(filteredCredentials, listExpanded),
    [filteredCredentials, listExpanded]
  );

  const hasActiveFilters = listSearch.trim() !== "" || typeFilter !== "all";

  const clearFilters = () => {
    setListSearch("");
    setTypeFilter("all");
    setListExpanded(false);
  };

  return (
    <>
      <PageHeader title={t("credentials.title")} description={t("credentials.description")} />

      <div ref={credentialFormPanelRef}>
      <Panel title={isEditing ? t("credentials.editTitle", { name: form.name }) : t("credentials.add")}>
        <div className="pf-form pf-form--wide">
          <div className="pf-form__row">
            <div className="pf-form__group">
              <label htmlFor="cred-name">{t("hosts.name")}</label>
              <input
                id="cred-name"
                className="pf-input"
                value={form.name}
                onChange={(e) => setForm({ ...form, name: e.target.value })}
                placeholder="prod-ssh-key"
              />
            </div>
            <div className="pf-form__group">
              <label htmlFor="cred-type">{t("credentials.type")}</label>
              <select
                id="cred-type"
                className="pf-select"
                value={form.credential_type}
                onChange={(e) => setForm({ ...form, credential_type: e.target.value })}
              >
                {credentialTypes.map((type) => (
                  <option key={type.value} value={type.value}>
                    {type.label}
                  </option>
                ))}
              </select>
            </div>
            {form.credential_type === "winrm" ? (
              <div className="pf-form__group">
                <label htmlFor="cred-winrm-auth">{t("credentials.winrmAuth")}</label>
                <select
                  id="cred-winrm-auth"
                  className="pf-select"
                  value={form.winrm_auth}
                  onChange={(e) => setForm({ ...form, winrm_auth: e.target.value })}
                >
                  <option value="ntlm">{t("credentials.winrmAuthNtlm")}</option>
                  <option value="kerberos">{t("credentials.winrmAuthKerberos")}</option>
                  <option value="credssp">{t("credentials.winrmAuthCredssp")}</option>
                </select>
              </div>
            ) : null}
            {form.credential_type !== "snmp_v2c" ? (
              <div className="pf-form__group">
                <label htmlFor="cred-user">{snmpV3 ? t("credentials.snmpUser") : t("credentials.user")}</label>
                <input
                  id="cred-user"
                  className="pf-input"
                  value={form.username}
                  onChange={(e) => setForm({ ...form, username: e.target.value })}
                  placeholder={snmpV3 ? "snmp-ro" : "root"}
                />
              </div>
            ) : null}
          </div>
          <div className="pf-form__group">
            <label htmlFor="cred-secret">
              {form.credential_type === "ssh_key"
                ? t("credentials.privateKey")
                : form.credential_type === "snmp_v2c"
                  ? t("credentials.snmpCommunity")
                  : snmpV3
                    ? t("credentials.snmpAuthSecret")
                    : t("credentials.passwordSecret")}
            </label>
            {form.credential_type === "ssh_key" ? (
              <SecretTextarea
                id="cred-secret"
                rows={6}
                value={form.secret}
                onChange={(e) => setForm({ ...form, secret: e.target.value })}
                placeholder={
                  isEditing ? t("credentials.keepKeyEmpty") : "-----BEGIN OPENSSH PRIVATE KEY-----"
                }
                style={{ fontFamily: "monospace", resize: "vertical" }}
              />
            ) : (
              <PasswordInput
                id="cred-secret"
                value={form.secret}
                onChange={(e) => setForm({ ...form, secret: e.target.value })}
                placeholder={isEditing ? t("credentials.keepPasswordEmpty") : "••••••••"}
              />
            )}
          </div>
          {form.credential_type === "ssh_key" || snmpV3 ? (
            <div className="pf-form__group">
              <label htmlFor="cred-key-passphrase">
                {snmpV3 ? t("credentials.snmpPrivSecret") : t("credentials.keyPassphrase")}
              </label>
              <PasswordInput
                id="cred-key-passphrase"
                value={form.key_passphrase}
                onChange={(e) => setForm({ ...form, key_passphrase: e.target.value })}
                placeholder={
                  isEditing
                    ? snmpV3
                      ? t("credentials.keepPasswordEmpty")
                      : t("credentials.keepKeyPassphraseEmpty")
                    : t("common.optional")
                }
              />
            </div>
          ) : null}
          {snmpV3 ? (
            <div className="pf-form__row">
              <div className="pf-form__group">
                <label htmlFor="cred-snmp-auth">{t("credentials.snmpAuthProtocol")}</label>
                <select
                  id="cred-snmp-auth"
                  className="pf-select"
                  value={form.service_username || "SHA256"}
                  onChange={(e) => setForm({ ...form, service_username: e.target.value })}
                >
                  {SNMP_AUTH_PROTOCOLS.map((proto) => (
                    <option key={proto} value={proto}>
                      {proto}
                    </option>
                  ))}
                </select>
              </div>
              <div className="pf-form__group">
                <label htmlFor="cred-snmp-priv">{t("credentials.snmpPrivProtocol")}</label>
                <select
                  id="cred-snmp-priv"
                  className="pf-select"
                  value={form.snmp_priv_protocol}
                  onChange={(e) => setForm({ ...form, snmp_priv_protocol: e.target.value })}
                >
                  <option value="">{t("credentials.snmpPrivNone")}</option>
                  {SNMP_PRIV_PROTOCOLS.map((proto) => (
                    <option key={proto} value={proto}>
                      {proto}
                    </option>
                  ))}
                </select>
              </div>
            </div>
          ) : null}
          {!snmp ? (
          <>
          <div className="pf-form__group pf-form__group--divider">
            <div className="pf-form__hint">{t("credentials.serviceSection")}</div>
          </div>
          <div className="pf-form__row">
            <div className="pf-form__group">
              <label htmlFor="cred-service-user">{t("credentials.serviceUser")}</label>
              <input
                id="cred-service-user"
                className="pf-input"
                value={form.service_username}
                onChange={(e) => setForm({ ...form, service_username: e.target.value })}
                placeholder="postgres"
              />
            </div>
            <div className="pf-form__group">
              <label htmlFor="cred-service-secret">{t("credentials.serviceSecret")}</label>
              <PasswordInput
                id="cred-service-secret"
                value={form.service_secret}
                onChange={(e) => setForm({ ...form, service_secret: e.target.value })}
                placeholder={
                  isEditing && editingCredential?.has_service_secret
                    ? t("credentials.keepServiceSecretEmpty")
                    : t("common.optional")
                }
              />
            </div>
          </div>
          {(form.credential_type === "ssh_password" || form.credential_type === "ssh_key") ? (
            <>
              <div className="pf-form__group pf-form__group--divider">
                <div className="pf-form__hint">{t("credentials.becomeSection")}</div>
              </div>
              <div className="pf-form__row">
                <div className="pf-form__group">
                  <label htmlFor="cred-become-method">{t("credentials.becomeMethod")}</label>
                  <select
                    id="cred-become-method"
                    className="pf-select"
                    value={form.become_method}
                    onChange={(e) => setForm({ ...form, become_method: e.target.value })}
                  >
                    <option value="">{t("credentials.becomeNone")}</option>
                    {BECOME_METHODS.map((method) => (
                      <option key={method} value={method}>
                        {method}
                      </option>
                    ))}
                  </select>
                </div>
                <div className="pf-form__group">
                  <label htmlFor="cred-become-user">{t("credentials.becomeUser")}</label>
                  <input
                    id="cred-become-user"
                    className="pf-input"
                    value={form.become_username}
                    onChange={(e) => setForm({ ...form, become_username: e.target.value })}
                    placeholder="root"
                    disabled={!form.become_method}
                  />
                </div>
                <div className="pf-form__group">
                  <label htmlFor="cred-become-secret">{t("credentials.becomeSecret")}</label>
                  <PasswordInput
                    id="cred-become-secret"
                    value={form.become_password}
                    onChange={(e) => setForm({ ...form, become_password: e.target.value })}
                    disabled={!form.become_method}
                    placeholder={
                      isEditing && editingCredential?.has_become_password
                        ? t("credentials.keepBecomeSecretEmpty")
                        : t("common.optional")
                    }
                  />
                </div>
              </div>
            </>
          ) : null}
          </>
          ) : null}
          <div className="pf-form__group">
            <label htmlFor="cred-desc">{t("credentials.descriptionField")}</label>
            <input
              id="cred-desc"
              className="pf-input"
              value={form.description}
              onChange={(e) => setForm({ ...form, description: e.target.value })}
              placeholder={t("common.optional")}
            />
          </div>
          <div className="pf-form__actions">
            {isEditing ? (
              <>
                <Button
                  onClick={() =>
                    updateMutation.mutate({
                      id: editingId,
                      data: {
                        name: form.name,
                        credential_type: form.credential_type,
                        username: form.username || undefined,
                        description: form.description || undefined,
                        ...(form.credential_type === "winrm" ? { winrm_auth: form.winrm_auth } : {}),
                        ...(form.secret ? { secret: form.secret } : {}),
                        ...(form.key_passphrase ? { key_passphrase: form.key_passphrase } : {}),
                        ...(snmpV3
                          ? {
                              service_username: form.service_username || "SHA256",
                              snmp_priv_protocol: form.snmp_priv_protocol || null,
                            }
                          : {
                              ...(form.service_username ? { service_username: form.service_username } : {}),
                              ...(form.service_secret ? { service_secret: form.service_secret } : {}),
                              become_method: form.become_method || null,
                              become_username: form.become_method
                                ? form.become_username.trim() || null
                                : null,
                              ...(form.become_password ? { become_password: form.become_password } : {}),
                            }),
                      },
                    })
                  }
                  disabled={!form.name || updateMutation.isPending}
                >
                  {t("credentials.saveChanges")}
                </Button>
                <Button variant="secondary" onClick={cancelEdit}>
                  {t("common.cancel")}
                </Button>
              </>
            ) : (
              <Button
                onClick={() =>
                  createMutation.mutate({
                    name: form.name,
                    credential_type: form.credential_type,
                    username: form.credential_type === "snmp_v2c" ? undefined : form.username,
                    secret: form.secret,
                    description: form.description,
                    ...(form.credential_type === "winrm" ? { winrm_auth: form.winrm_auth } : {}),
                    ...(form.key_passphrase ? { key_passphrase: form.key_passphrase } : {}),
                    ...(snmpV3
                      ? {
                          service_username: form.service_username || "SHA256",
                          snmp_priv_protocol: form.snmp_priv_protocol || null,
                        }
                      : {
                          ...(form.service_username ? { service_username: form.service_username } : {}),
                          ...(form.service_secret ? { service_secret: form.service_secret } : {}),
                          ...(form.become_method
                            ? {
                                become_method: form.become_method,
                                ...(form.become_username.trim()
                                  ? { become_username: form.become_username.trim() }
                                  : {}),
                                ...(form.become_password
                                  ? { become_password: form.become_password }
                                  : {}),
                              }
                            : {}),
                        }),
                  })
                }
                disabled={
                  !form.name ||
                  !form.secret ||
                  (snmpV3 && !form.username.trim()) ||
                  (snmpV3 && !!form.snmp_priv_protocol && !form.key_passphrase) ||
                  createMutation.isPending
                }
              >
                {t("common.save")}
              </Button>
            )}
          </div>
          {(createMutation.isError || updateMutation.isError) && (
            <div className="pf-alert pf-alert--error">
              {((createMutation.error || updateMutation.error) as Error).message}
            </div>
          )}
        </div>
      </Panel>
      </div>

      <Panel title={t("credentials.list")} noPadding>
        {credentials.isLoading ? (
          <Spinner />
        ) : credentialRows.length === 0 ? (
          <EmptyState title={t("credentials.empty")} description={t("credentials.emptyDesc")} />
        ) : (
          <>
            <div className="pf-filters">
              <div className="pf-filters__grid pf-filters__grid--credentials">
                <div className="pf-filters__group">
                  <label htmlFor="credentials-filter-search">{t("credentials.listSearchLabel")}</label>
                  <input
                    id="credentials-filter-search"
                    className="pf-input"
                    value={listSearch}
                    onChange={(e) => setListSearch(e.target.value)}
                    placeholder={t("credentials.listSearch")}
                  />
                </div>
                <div className="pf-filters__group">
                  <label htmlFor="credentials-filter-type">{t("credentials.type")}</label>
                  <select
                    id="credentials-filter-type"
                    className="pf-select"
                    value={typeFilter}
                    onChange={(e) => setTypeFilter(e.target.value)}
                  >
                    <option value="all">{t("credentials.listTypeAll")}</option>
                    {credentialTypes.map((type) => (
                      <option key={type.value} value={type.value}>
                        {type.label}
                      </option>
                    ))}
                  </select>
                </div>
              </div>
              <div className="pf-filters__footer">
                <p className="pf-filters__summary">
                  {hasActiveFilters
                    ? t("profiles.filterResultsActive", {
                        count: filteredCredentials.length,
                        total: credentialRows.length,
                      })
                    : t("profiles.filterShown", {
                        count: filteredCredentials.length,
                        total: credentialRows.length,
                      })}
                </p>
                {hasActiveFilters ? (
                  <Button variant="secondary" className="pf-btn--sm" type="button" onClick={clearFilters}>
                    {t("profiles.clearFilters")}
                  </Button>
                ) : null}
              </div>
            </div>
            {filteredCredentials.length === 0 ? (
              <EmptyState title={t("jobs.noFilterResults")} description={t("jobs.noFilterResultsDesc")} />
            ) : (
              <>
                <div className="pf-table-wrap">
                  <table className="pf-table pf-credentials-table">
                    <colgroup>
                      <col className="pf-credentials-table__name" />
                      <col className="pf-credentials-table__type" />
                      <col className="pf-credentials-table__user" />
                      <col className="pf-credentials-table__service" />
                      <col className="pf-credentials-table__become" />
                      <col className="pf-credentials-table__created" />
                      <col className="pf-credentials-table__probe" />
                      <col className="pf-credentials-table__actions" />
                    </colgroup>
                    <thead>
                      <tr>
                        <th>{t("hosts.name")}</th>
                        <th>{t("credentials.type")}</th>
                        <th>{t("credentials.user")}</th>
                        <th>{t("credentials.serviceUser")}</th>
                        <th>{t("credentials.becomeMethod")}</th>
                        <th>{t("credentials.created")}</th>
                        <th className="pf-cred-probe-cell">{t("preflight.probeHost")}</th>
                        <th className="pf-table__col-actions">{t("common.actions")}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {visibleCredentials.map((cred) => (
                        <tr key={cred.id} className={editingId === cred.id ? "pf-table__row--selected" : undefined}>
                          <td className="pf-credentials-table__clip" title={cred.name}>
                            {cred.name}
                          </td>
                          <td>
                            <Badge variant="info" literal>
                              {cred.credential_type}
                            </Badge>
                          </td>
                          <td className="pf-credentials-table__clip" title={cred.username || undefined}>
                            {cred.username || t("common.dash")}
                          </td>
                          <td>
                            {cred.service_username || cred.has_service_secret ? (
                              <span title={cred.has_service_secret ? t("credentials.serviceSecretSet") : undefined}>
                                {cred.service_username || t("credentials.serviceSecretSet")}
                              </span>
                            ) : (
                              t("common.dash")
                            )}
                          </td>
                          <td>
                            {cred.become_method ? (
                              <span title={cred.has_become_password ? t("credentials.becomeSecretSet") : undefined}>
                                {cred.become_method}
                                {cred.become_username ? ` → ${cred.become_username}` : ""}
                              </span>
                            ) : (
                              t("common.dash")
                            )}
                          </td>
                          <td
                            className="pf-credentials-table__clip"
                            title={new Date(cred.created_at).toLocaleString(dateLocale)}
                          >
                            {new Date(cred.created_at).toLocaleString(dateLocale, {
                              dateStyle: "short",
                              timeStyle: "short",
                            })}
                          </td>
                          <td className="pf-cred-probe-cell">
                            <div className="pf-cred-probe">
                              <div className="pf-cred-probe__host">
                                <input
                                  className="pf-input"
                                  role="combobox"
                                  aria-expanded={openProbeId === cred.id}
                                  aria-label={t("preflight.probeHost")}
                                  placeholder={t("preflight.pickHost")}
                                  value={openProbeId === cred.id ? probeQuery : (probeNameByCred[cred.id] ?? "")}
                                  onFocus={() => {
                                    setOpenProbeId(cred.id);
                                    setProbeQuery("");
                                  }}
                                  onBlur={() => setOpenProbeId((current) => (current === cred.id ? null : current))}
                                  onChange={(event) => {
                                    setOpenProbeId(cred.id);
                                    setProbeQuery(event.target.value);
                                  }}
                                />
                                {openProbeId === cred.id ? (
                                  <ul className="pf-cred-probe__list" role="listbox">
                                    {(hosts.data?.items ?? []).map((host) => (
                                      <li key={host.id}>
                                        <button
                                          type="button"
                                          role="option"
                                          onMouseDown={(event) => {
                                            event.preventDefault();
                                            setProbeHostByCred((prev) => ({ ...prev, [cred.id]: host.id }));
                                            setProbeNameByCred((prev) => ({ ...prev, [cred.id]: host.name }));
                                            setOpenProbeId(null);
                                          }}
                                        >
                                          {host.name}
                                        </button>
                                      </li>
                                    ))}
                                  </ul>
                                ) : null}
                              </div>
                              <Button
                                variant="secondary"
                                className="pf-btn--sm"
                                onClick={() => {
                                  const hostId = probeHostByCred[cred.id];
                                  if (!hostId) return;
                                  preflightMutation.mutate({ credentialId: cred.id, hostId });
                                }}
                                disabled={preflightMutation.isPending || !probeHostByCred[cred.id]}
                                title={t("preflight.checkAccess")}
                              >
                                {t("preflight.checkAccess")}
                              </Button>
                            </div>
                          </td>
                          <td className="pf-table__col-actions">
                            <div className="pf-table__actions">
                              <Button variant="secondary" className="pf-btn--sm" onClick={() => startEdit(cred)}>
                                {t("common.edit")}
                              </Button>
                              <Button
                                variant="danger-secondary"
                                className="pf-btn--sm"
                                onClick={() => deleteMutation.mutate(cred.id)}
                                disabled={deleteMutation.isPending}
                              >
                                {t("common.delete")}
                              </Button>
                            </div>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                <OpsListExpandFooter
                  shown={visibleCredentials.length}
                  total={filteredCredentials.length}
                  expanded={listExpanded}
                  onToggle={() => setListExpanded((value) => !value)}
                />
              </>
            )}
          </>
        )}
        {deleteMutation.isError && (
          <div className="pf-alert pf-alert--error" style={{ margin: "1rem" }}>
            {(deleteMutation.error as Error).message}
          </div>
        )}
      </Panel>
    </>
  );
}
