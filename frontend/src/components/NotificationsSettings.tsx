import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useMemo, useState } from "react";
import {
  api,
  type NotificationChannel,
  type NotificationChannelType,
  type NotificationEventType,
} from "../api/client";
import { useAuth } from "../auth/AuthProvider";
import { ObjectOwnerCell } from "./ObjectOwnerCell";
import { Badge } from "./ui/Badge";
import { Button } from "./ui/Button";
import { EmptyState } from "./ui/EmptyState";
import { PasswordInput } from "./ui/PasswordInput";
import { Spinner } from "./ui/Spinner";
import { useToast } from "./ui/Toast";
import { useTranslation } from "../i18n/I18nProvider";
import { qk } from "../api/queryKeys";

type UiChannelType = "email" | "slack" | "telegram" | "siem";
type SiemFormat = "json" | "ecs" | "cef" | "leef";
type SiemMode = "summary" | "findings" | "delta_only";
type SiemTransport = "webhook" | "syslog";

type ChannelForm = {
  name: string;
  channel_type: UiChannelType;
  is_active: boolean;
  events: NotificationEventType[];
  to_addresses: string;
  smtp_host: string;
  smtp_port: string;
  from_address: string;
  chat_id: string;
  secret: string;
  siem_format: SiemFormat;
  siem_mode: SiemMode;
  siem_transport: SiemTransport;
  siem_host: string;
  siem_port: string;
  siem_protocol: "udp" | "tcp" | "tls";
};

const CHANNEL_TYPES: UiChannelType[] = ["email", "slack", "telegram", "siem"];
const TELEGRAM_CHAT_ID = /^(-?\d{1,20}|@[A-Za-z][A-Za-z0-9_]{4,31})$/;
const TELEGRAM_BOT_TOKEN = /^\d{6,16}:[A-Za-z0-9_-]{30,64}$/;
const TELEGRAM_BOT_URL =
  /^https:\/\/api\.telegram\.org\/bot\d{6,16}:[A-Za-z0-9_-]{30,64}(?:\/sendMessage)?\/?$/;

const RUN_EVENTS: NotificationEventType[] = [
  "run_failed",
  "run_completed",
  "run_stale",
  "dispatch_failed",
  "worker_heartbeat_stale",
  "worker_heartbeat_recovered",
  "compliance_regressed",
  "waiver_expiring",
  "inventory_host_new",
  "inventory_port_new",
];

const SIEM_EVENTS: NotificationEventType[] = [
  "finding_failed",
  "finding_regressed",
  "finding_resolved",
  "audit_event",
  "audit_failed",
  "inventory_host_new",
  "inventory_port_new",
];

const emptyForm = (): ChannelForm => ({
  name: "",
  channel_type: "email",
  is_active: true,
  events: ["run_failed", "run_stale", "dispatch_failed", "worker_heartbeat_stale"],
  to_addresses: "",
  smtp_host: "",
  smtp_port: "",
  from_address: "",
  chat_id: "",
  secret: "",
  siem_format: "json",
  siem_mode: "summary",
  siem_transport: "webhook",
  siem_host: "",
  siem_port: "514",
  siem_protocol: "udp",
});

function asUiChannelType(type: NotificationChannelType): UiChannelType {
  if (type === "slack" || type === "telegram" || type === "siem") return type;
  return "email";
}

function asSiemFormat(value: unknown): SiemFormat {
  return value === "ecs" || value === "cef" || value === "leef" || value === "json" ? value : "json";
}

function asSiemMode(value: unknown): SiemMode {
  return value === "findings" || value === "delta_only" || value === "summary" ? value : "summary";
}

function asSiemProtocol(value: unknown): "udp" | "tcp" | "tls" {
  return value === "tcp" || value === "tls" ? value : "udp";
}

function isTelegramBotToken(value: string): boolean {
  const text = value.trim();
  return TELEGRAM_BOT_TOKEN.test(text) || TELEGRAM_BOT_URL.test(text);
}

function formFromChannel(channel: NotificationChannel): ChannelForm {
  const config = channel.config_json ?? {};
  const recipients = Array.isArray(config.to_addresses) ? config.to_addresses.join(", ") : "";
  return {
    name: channel.name,
    channel_type: asUiChannelType(channel.channel_type),
    is_active: channel.is_active,
    events: channel.events.length ? channel.events : ["run_failed"],
    to_addresses: recipients,
    smtp_host: String(config.smtp_host ?? ""),
    smtp_port: config.smtp_port != null && config.smtp_port !== "" ? String(config.smtp_port) : "",
    from_address: String(config.from_address ?? ""),
    chat_id: String(config.chat_id ?? ""),
    secret: "",
    siem_format: asSiemFormat(config.format),
    siem_mode: asSiemMode(config.mode),
    siem_transport: config.transport === "syslog" ? "syslog" : "webhook",
    siem_host: String(config.host ?? ""),
    siem_port: config.port != null && config.port !== "" ? String(config.port) : "514",
    siem_protocol: asSiemProtocol(config.protocol),
  };
}

function buildPayload(form: ChannelForm) {
  const config_json: Record<string, unknown> = {};
  if (form.channel_type === "email") {
    config_json.to_addresses = form.to_addresses
      .split(",")
      .map((item) => item.trim())
      .filter(Boolean);
    if (form.smtp_host.trim()) config_json.smtp_host = form.smtp_host.trim();
    if (form.smtp_port.trim()) config_json.smtp_port = Number(form.smtp_port.trim());
    if (form.from_address.trim()) config_json.from_address = form.from_address.trim();
  }
  if (form.channel_type === "telegram") {
    config_json.chat_id = form.chat_id.trim();
  }
  if (form.channel_type === "siem") {
    config_json.format = form.siem_format;
    config_json.mode = form.siem_mode;
    config_json.transport = form.siem_transport;
    if (form.siem_transport === "syslog") {
      config_json.host = form.siem_host.trim();
      config_json.port = Number(form.siem_port.trim() || "514");
      config_json.protocol = form.siem_protocol;
    }
  }
  return {
    name: form.name.trim(),
    channel_type: form.channel_type as NotificationChannelType,
    is_active: form.is_active,
    events: form.events,
    config_json: Object.keys(config_json).length ? config_json : null,
    secret: form.secret || undefined,
  };
}

function eventLabelKey(event: NotificationEventType) {
  return `notifications.eventNames.${event}` as const;
}

export function NotificationsSettings() {
  const { t } = useTranslation();
  const { canSeeObjectOwners } = useAuth();
  const toast = useToast();
  const queryClient = useQueryClient();
  const [form, setForm] = useState<ChannelForm>(emptyForm());
  const [editingId, setEditingId] = useState<number | null>(null);
  const [showForm, setShowForm] = useState(false);
  const [showSmtpAdvanced, setShowSmtpAdvanced] = useState(false);

  const channelTypeLabels = useMemo(
    () =>
      ({
        email: t("notifications.typeEmail"),
        slack: t("notifications.typeSlack"),
        telegram: t("notifications.typeTelegram"),
        siem: t("notifications.typeSiem"),
      }) satisfies Record<UiChannelType, string>,
    [t]
  );

  const channels = useQuery({ queryKey: qk.of("notification-channels"), queryFn: api.notificationChannels });

  const createMutation = useMutation({
    mutationFn: api.createNotificationChannel,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: qk.of("notification-channels") });
      setForm(emptyForm());
      setShowForm(false);
      setShowSmtpAdvanced(false);
      toast.success(t("toast.notificationChannelCreated"));
    },
    onError: (err) => toast.error(err instanceof Error ? err.message : t("toast.genericError")),
  });

  const updateMutation = useMutation({
    mutationFn: ({ id, data }: { id: number; data: ReturnType<typeof buildPayload> }) =>
      api.updateNotificationChannel(id, data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: qk.of("notification-channels") });
      setEditingId(null);
      setForm(emptyForm());
      setShowForm(false);
      setShowSmtpAdvanced(false);
      toast.success(t("toast.notificationChannelUpdated"));
    },
    onError: (err) => toast.error(err instanceof Error ? err.message : t("toast.genericError")),
  });

  const deleteMutation = useMutation({
    mutationFn: api.deleteNotificationChannel,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: qk.of("notification-channels") });
      if (editingId != null) {
        setEditingId(null);
        setForm(emptyForm());
        setShowForm(false);
        setShowSmtpAdvanced(false);
      }
      toast.success(t("toast.notificationChannelDeleted"));
    },
    onError: (err) => toast.error(err instanceof Error ? err.message : t("toast.genericError")),
  });

  const testMutation = useMutation({
    mutationFn: api.testNotificationChannel,
    onSuccess: (result) => {
      if (result.errors.length) {
        toast.error(result.errors.join("; "));
        return;
      }
      toast.success(t("toast.notificationTestSent"));
    },
    onError: (err) => toast.error(err instanceof Error ? err.message : t("toast.genericError")),
  });

  const isEditing = editingId !== null;
  const hasChannels = Boolean(channels.data?.length);
  const isSaving = createMutation.isPending || updateMutation.isPending;
  const selectedEventsCount = form.events.length;

  const selectChannelType = (type: UiChannelType) => {
    setForm({
      ...form,
      channel_type: type,
      secret: "",
      events:
        type === "siem"
          ? ["finding_failed", "finding_regressed", "finding_resolved"]
          : ["run_failed", "run_stale", "dispatch_failed", "worker_heartbeat_stale"],
    });
    if (type !== "email") setShowSmtpAdvanced(false);
  };

  const toggleEvent = (event: NotificationEventType) => {
    setForm((current) => ({
      ...current,
      events: current.events.includes(event)
        ? current.events.filter((item) => item !== event)
        : [...current.events, event],
    }));
  };

  const cancelForm = () => {
    setEditingId(null);
    setForm(emptyForm());
    setShowForm(false);
    setShowSmtpAdvanced(false);
  };

  const startCreate = () => {
    setEditingId(null);
    setForm(emptyForm());
    setShowSmtpAdvanced(false);
    setShowForm(true);
  };

  const startEdit = (channel: NotificationChannel) => {
    const next = formFromChannel(channel);
    setEditingId(channel.id);
    setForm(next);
    setShowSmtpAdvanced(Boolean(next.smtp_host || next.smtp_port || next.from_address));
    setShowForm(true);
  };

  const submit = () => {
    const payload = buildPayload(form);
    if (!payload.name) return;
    if (!payload.events.length) {
      toast.error(t("notifications.eventsRequired"));
      return;
    }
    if (form.channel_type === "slack" && !payload.secret && !isEditing) {
      toast.error(t("notifications.secretRequired"));
      return;
    }
    if (form.channel_type === "email" && !form.to_addresses.trim()) {
      toast.error(t("notifications.recipientsRequired"));
      return;
    }
    if (form.channel_type === "siem") {
      if (form.siem_transport === "syslog" && !form.siem_host.trim()) {
        toast.error(t("notifications.siemHostRequired"));
        return;
      }
      if (form.siem_transport === "webhook" && !form.secret.trim() && !isEditing) {
        toast.error(t("notifications.secretRequired"));
        return;
      }
    }
    if (form.channel_type === "telegram") {
      const chatId = form.chat_id.trim();
      if (!chatId) {
        toast.error(t("notifications.chatIdRequired"));
        return;
      }
      if (!TELEGRAM_CHAT_ID.test(chatId)) {
        toast.error(t("notifications.chatIdInvalid"));
        return;
      }
      if (!form.secret.trim()) {
        if (!isEditing) {
          toast.error(t("notifications.botTokenRequired"));
          return;
        }
      } else if (!isTelegramBotToken(form.secret)) {
        toast.error(t("notifications.botTokenInvalid"));
        return;
      }
    }
    if (isEditing && editingId != null) {
      updateMutation.mutate({ id: editingId, data: payload });
      return;
    }
    createMutation.mutate(payload);
  };

  const typeLabel = (type: NotificationChannelType) => {
    if (type === "email" || type === "slack" || type === "telegram" || type === "siem") return channelTypeLabels[type];
    return type;
  };
  const visibleEvents = form.channel_type === "siem" ? SIEM_EVENTS : RUN_EVENTS;

  return (
    <div className="pf-notifications-settings">
      {showForm ? (
        <div className="pf-notifications-settings__composer">
          <div className="pf-notifications-settings__composer-head">
            <div className="pf-notifications-settings__composer-head-copy">
              <h4 className="pf-notifications-settings__composer-title">
                {isEditing ? t("notifications.editTitle", { name: form.name }) : t("notifications.add")}
              </h4>
              <p className="pf-notifications-settings__composer-hint">{t("notifications.formHint")}</p>
            </div>
          </div>

          <div className="pf-notifications-settings__composer-body">
            <div className="pf-notifications-settings__form-grid">
              <section className="pf-notify-block pf-notify-block--type">
                <div className="pf-notify-block__head">
                  <h5 className="pf-notify-block__title">{t("notifications.type")}</h5>
                </div>
                <div className="pf-notify-type-tiles" role="group" aria-label={t("notifications.type")}>
                  {CHANNEL_TYPES.map((type) => (
                    <button
                      key={type}
                      type="button"
                      className={`pf-notify-type-tile${form.channel_type === type ? " is-active" : ""}`}
                      onClick={() => selectChannelType(type)}
                      aria-pressed={form.channel_type === type}
                      disabled={isSaving}
                    >
                      {channelTypeLabels[type]}
                    </button>
                  ))}
                </div>

                <div className="pf-form__group">
                  <label htmlFor="settings-channel-name">{t("common.name")}</label>
                  <input
                    id="settings-channel-name"
                    className="pf-input"
                    value={form.name}
                    onChange={(e) => setForm({ ...form, name: e.target.value })}
                    placeholder={
                      form.channel_type === "slack"
                        ? "ops-slack"
                        : form.channel_type === "telegram"
                          ? "ops-telegram"
                          : form.channel_type === "siem"
                            ? "ops-siem"
                            : "ops-email"
                    }
                    disabled={isSaving}
                  />
                </div>
              </section>

              <section className="pf-notify-block pf-notify-block--events">
                <div className="pf-notify-block__head">
                  <h5 className="pf-notify-block__title">
                    {t("notifications.events")}
                    <span className="pf-notify-block__meta">
                      {selectedEventsCount}/{visibleEvents.length}
                    </span>
                  </h5>
                </div>
                <div className="pf-notify-event-grid">
                  {visibleEvents.map((event) => {
                    const active = form.events.includes(event);
                    return (
                      <button
                        key={event}
                        type="button"
                        className={`pf-notify-event-chip${active ? " is-active" : ""}`}
                        onClick={() => toggleEvent(event)}
                        aria-pressed={active}
                        disabled={isSaving}
                      >
                        <span className="pf-notify-event-chip__mark" aria-hidden />
                        <span className="pf-notify-event-chip__text">{t(eventLabelKey(event))}</span>
                      </button>
                    );
                  })}
                </div>
              </section>

              <section className="pf-notify-block pf-notify-block--delivery">
              <div className="pf-notify-block__head">
                <h5 className="pf-notify-block__title">{channelTypeLabels[form.channel_type]}</h5>
                {form.channel_type === "email" ? (
                  <p className="pf-notify-block__desc">{t("notifications.smtpHint")}</p>
                ) : null}
              </div>

              {form.channel_type === "email" ? (
                <>
                  <div className="pf-form__group">
                    <label htmlFor="settings-channel-recipients">{t("notifications.recipients")}</label>
                    <input
                      id="settings-channel-recipients"
                      className="pf-input"
                      value={form.to_addresses}
                      onChange={(e) => setForm({ ...form, to_addresses: e.target.value })}
                      placeholder="soc@company.com, admin@company.com"
                      disabled={isSaving}
                    />
                  </div>
                  <Button
                    type="button"
                    variant="link"
                    className="pf-btn--sm pf-notify-form__advanced-toggle"
                    aria-expanded={showSmtpAdvanced}
                    onClick={() => setShowSmtpAdvanced((value) => !value)}
                  >
                    {showSmtpAdvanced ? t("notifications.hideSmtp") : t("notifications.showSmtp")}
                  </Button>
                  {showSmtpAdvanced ? (
                    <div className="pf-notify-smtp">
                      <div className="pf-form__row">
                        <div className="pf-form__group">
                          <label htmlFor="settings-channel-from">{t("notifications.fromAddress")}</label>
                          <input
                            id="settings-channel-from"
                            className="pf-input"
                            value={form.from_address}
                            onChange={(e) => setForm({ ...form, from_address: e.target.value })}
                            placeholder="secaudit@localhost"
                            disabled={isSaving}
                          />
                        </div>
                        <div className="pf-form__group">
                          <label htmlFor="settings-channel-smtp-host">{t("notifications.smtpHost")}</label>
                          <input
                            id="settings-channel-smtp-host"
                            className="pf-input"
                            value={form.smtp_host}
                            onChange={(e) => setForm({ ...form, smtp_host: e.target.value })}
                            placeholder="mailpit"
                            disabled={isSaving}
                          />
                        </div>
                      </div>
                      <div className="pf-form__row">
                        <div className="pf-form__group">
                          <label htmlFor="settings-channel-smtp-port">{t("notifications.smtpPort")}</label>
                          <input
                            id="settings-channel-smtp-port"
                            className="pf-input"
                            value={form.smtp_port}
                            onChange={(e) => setForm({ ...form, smtp_port: e.target.value })}
                            placeholder="1025"
                            disabled={isSaving}
                          />
                        </div>
                        <div className="pf-form__group">
                          <label htmlFor="settings-channel-secret">{t("notifications.smtpPassword")}</label>
                          <PasswordInput
                            id="settings-channel-secret"
                            value={form.secret}
                            onChange={(e) => setForm({ ...form, secret: e.target.value })}
                            placeholder={isEditing ? t("notifications.keepSecretEmpty") : t("common.optional")}
                            disabled={isSaving}
                          />
                        </div>
                      </div>
                    </div>
                  ) : null}
                </>
              ) : form.channel_type === "siem" ? (
                <>
                  <div className="pf-form__row">
                    <div className="pf-form__group">
                      <label htmlFor="settings-channel-siem-format">{t("notifications.siemFormat")}</label>
                      <select
                        id="settings-channel-siem-format"
                        className="pf-select"
                        value={form.siem_format}
                        onChange={(e) => setForm({ ...form, siem_format: e.target.value as SiemFormat })}
                        disabled={isSaving}
                      >
                        <option value="json">{t("notifications.siemFormatJson")}</option>
                        <option value="ecs">{t("notifications.siemFormatEcs")}</option>
                        <option value="cef">{t("notifications.siemFormatCef")}</option>
                        <option value="leef">{t("notifications.siemFormatLeef")}</option>
                      </select>
                    </div>
                    <div className="pf-form__group">
                      <label htmlFor="settings-channel-siem-mode">{t("notifications.siemMode")}</label>
                      <select
                        id="settings-channel-siem-mode"
                        className="pf-select"
                        value={form.siem_mode}
                        onChange={(e) => setForm({ ...form, siem_mode: e.target.value as SiemMode })}
                        disabled={isSaving}
                      >
                        <option value="summary">{t("notifications.siemModeSummary")}</option>
                        <option value="findings">{t("notifications.siemModeFindings")}</option>
                        <option value="delta_only">{t("notifications.siemModeDelta")}</option>
                      </select>
                    </div>
                  </div>
                  <div className="pf-form__group">
                    <label htmlFor="settings-channel-siem-transport">{t("notifications.siemTransport")}</label>
                    <select
                      id="settings-channel-siem-transport"
                      className="pf-select"
                      value={form.siem_transport}
                      onChange={(e) => setForm({ ...form, siem_transport: e.target.value as SiemTransport })}
                      disabled={isSaving}
                    >
                      <option value="webhook">{t("notifications.siemTransportWebhook")}</option>
                      <option value="syslog">{t("notifications.siemTransportSyslog")}</option>
                    </select>
                  </div>
                  {form.siem_transport === "syslog" ? (
                    <div className="pf-form__row">
                      <div className="pf-form__group">
                        <label htmlFor="settings-channel-siem-host">{t("notifications.siemHost")}</label>
                        <input
                          id="settings-channel-siem-host"
                          className="pf-input"
                          value={form.siem_host}
                          onChange={(e) => setForm({ ...form, siem_host: e.target.value })}
                          placeholder="siem.example.com"
                          disabled={isSaving}
                        />
                      </div>
                      <div className="pf-form__group">
                        <label htmlFor="settings-channel-siem-port">{t("notifications.siemPort")}</label>
                        <input
                          id="settings-channel-siem-port"
                          className="pf-input"
                          value={form.siem_port}
                          onChange={(e) => setForm({ ...form, siem_port: e.target.value })}
                          placeholder="514"
                          disabled={isSaving}
                        />
                      </div>
                      <div className="pf-form__group">
                        <label htmlFor="settings-channel-siem-protocol">{t("notifications.siemProtocol")}</label>
                        <select
                          id="settings-channel-siem-protocol"
                          className="pf-select"
                          value={form.siem_protocol}
                          onChange={(e) =>
                            setForm({ ...form, siem_protocol: e.target.value as "udp" | "tcp" | "tls" })
                          }
                          disabled={isSaving}
                        >
                          <option value="udp">UDP</option>
                          <option value="tcp">TCP</option>
                          <option value="tls">TLS</option>
                        </select>
                      </div>
                    </div>
                  ) : (
                    <div className="pf-form__group">
                      <label htmlFor="settings-channel-secret">{t("notifications.siemWebhookUrl")}</label>
                      <PasswordInput
                        id="settings-channel-secret"
                        value={form.secret}
                        onChange={(e) => setForm({ ...form, secret: e.target.value })}
                        placeholder={isEditing ? t("notifications.keepSecretEmpty") : "https://siem.example.com/ingest"}
                        disabled={isSaving}
                      />
                    </div>
                  )}
                </>
              ) : form.channel_type === "telegram" ? (
                <>
                  <div className="pf-form__group">
                    <label htmlFor="settings-channel-chat-id">{t("notifications.chatId")}</label>
                    <input
                      id="settings-channel-chat-id"
                      className="pf-input"
                      value={form.chat_id}
                      onChange={(e) => setForm({ ...form, chat_id: e.target.value })}
                      placeholder="-1001234567890"
                      disabled={isSaving}
                    />
                    <p className="pf-form__hint">{t("notifications.chatIdHint")}</p>
                  </div>
                  <div className="pf-form__group">
                    <label htmlFor="settings-channel-secret">{t("notifications.botToken")}</label>
                    <PasswordInput
                      id="settings-channel-secret"
                      value={form.secret}
                      onChange={(e) => setForm({ ...form, secret: e.target.value })}
                      placeholder={isEditing ? t("notifications.keepSecretEmpty") : "123456789:AAH..."}
                      disabled={isSaving}
                    />
                    <p className="pf-form__hint">{t("notifications.telegramHint")}</p>
                  </div>
                </>
              ) : (
                <div className="pf-form__group">
                  <label htmlFor="settings-channel-secret">{t("notifications.webhookUrl")}</label>
                  <PasswordInput
                    id="settings-channel-secret"
                    value={form.secret}
                    onChange={(e) => setForm({ ...form, secret: e.target.value })}
                    placeholder={isEditing ? t("notifications.keepSecretEmpty") : "https://hooks.slack.com/services/..."}
                    disabled={isSaving}
                  />
                  <p className="pf-form__hint">{t("notifications.slackHint")}</p>
                </div>
              )}
            </section>
            </div>
          </div>

          <div className="pf-notifications-settings__composer-foot">
            <label className="pf-notify-switch">
              <input
                type="checkbox"
                checked={form.is_active}
                onChange={(e) => setForm({ ...form, is_active: e.target.checked })}
                disabled={isSaving}
              />
              <span className="pf-notify-switch__track" aria-hidden />
              <span className="pf-notify-switch__label">{t("notifications.active")}</span>
            </label>
            <div className="pf-form__actions">
              <Button onClick={submit} loading={isSaving} disabled={isSaving}>
                {isEditing ? t("notifications.saveChanges") : t("common.create")}
              </Button>
              <Button variant="secondary" onClick={cancelForm} disabled={isSaving}>
                {t("common.cancel")}
              </Button>
            </div>
          </div>
        </div>
      ) : (
        <>
          <div className="pf-notifications-settings__toolbar">
            <div className="pf-notifications-settings__toolbar-copy">
              <span className="pf-notifications-settings__toolbar-label">{t("notifications.list")}</span>
              {hasChannels ? (
                <span className="pf-notifications-settings__toolbar-meta">
                  {channels.data?.length ?? 0}
                </span>
              ) : null}
            </div>
            <Button className="pf-btn--sm" onClick={startCreate}>
              {t("notifications.add")}
            </Button>
          </div>

          <div className="pf-notifications-settings__list">
            {channels.isLoading ? (
              <Spinner />
            ) : !hasChannels ? (
              <div className="pf-notifications-settings__empty">
                <EmptyState title={t("notifications.empty")} description={t("notifications.emptyDesc")} />
                <div className="pf-notifications-settings__empty-action">
                  <Button onClick={startCreate}>{t("notifications.add")}</Button>
                </div>
              </div>
            ) : (
              <div className="pf-notify-channel-cards">
                {channels.data?.map((channel) => (
                  <article key={channel.id} className="pf-notify-channel-card">
                    <div className="pf-notify-channel-card__main">
                      <div className="pf-notify-channel-card__title-row">
                        <h5 className="pf-notify-channel-card__name">{channel.name}</h5>
                        <Badge variant={channel.is_active ? "success" : "neutral"}>
                          {channel.is_active ? t("common.active") : t("common.inactive")}
                        </Badge>
                      </div>
                      <div className="pf-notify-channel-card__meta">
                        <span className="pf-notify-channel-card__type">{typeLabel(channel.channel_type)}</span>
                        {canSeeObjectOwners ? <ObjectOwnerCell ownerSub={channel.owner_sub} /> : null}
                      </div>
                      <div className="pf-notify-channel-card__events">
                        {channel.events.map((event) => (
                          <Badge key={event} variant="info">
                            {t(eventLabelKey(event))}
                          </Badge>
                        ))}
                      </div>
                    </div>
                    <div className="pf-notify-channel-card__actions">
                      <Button
                        variant="secondary"
                        className="pf-btn--sm"
                        onClick={() => testMutation.mutate(channel.id)}
                      >
                        {t("notifications.test")}
                      </Button>
                      <Button variant="secondary" className="pf-btn--sm" onClick={() => startEdit(channel)}>
                        {t("common.edit")}
                      </Button>
                      <Button
                        variant="danger-secondary"
                        className="pf-btn--sm"
                        onClick={() => deleteMutation.mutate(channel.id)}
                      >
                        {t("common.delete")}
                      </Button>
                    </div>
                  </article>
                ))}
              </div>
            )}
          </div>
        </>
      )}
    </div>
  );
}
