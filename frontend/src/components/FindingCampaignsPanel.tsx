import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useMemo, useState } from "react";
import { api, type FindingCampaign } from "../api/client";
import { useAuth } from "../auth/AuthProvider";
import { Badge } from "./ui/Badge";
import { Button } from "./ui/Button";
import { EmptyState } from "./ui/EmptyState";
import { ObjectOwnerCell } from "./ObjectOwnerCell";
import { Spinner } from "./ui/Spinner";
import { useConfirm } from "./ui/ConfirmDialog";
import { useToast } from "./ui/Toast";
import { useTranslation } from "../i18n/I18nProvider";
import { qk } from "../api/queryKeys";

const STATUS_VARIANT: Record<string, "neutral" | "info" | "success"> = {
  open: "neutral",
  in_progress: "info",
  closed: "success",
};

export function FindingCampaignsPanel({ canOperate }: { canOperate: boolean }) {
  const { t } = useTranslation();
  const { isAdmin } = useAuth();
  const { confirm, prompt } = useConfirm();
  const toast = useToast();
  const queryClient = useQueryClient();

  const [creating, setCreating] = useState(false);
  const [newProfileId, setNewProfileId] = useState<number | "">("");
  const [newRule, setNewRule] = useState("");
  const [newSite, setNewSite] = useState("");
  const [newEnvironment, setNewEnvironment] = useState("");
  const [newTags, setNewTags] = useState("");

  const [campaignsLimit, setCampaignsLimit] = useState(50);
  const campaignsQuery = useQuery({
    queryKey: qk.of("finding-campaigns", campaignsLimit),
    queryFn: async () => {
      const items: FindingCampaign[] = [];
      let offset = 0;
      let total = 0;
      while (items.length < campaignsLimit) {
        const page = await api.findingCampaignsPage(offset, Math.min(200, campaignsLimit - items.length));
        items.push(...page.items);
        total = page.total;
        offset += page.items.length;
        if (page.items.length === 0 || offset >= page.total) break;
      }
      return { items, total, offset: 0, limit: campaignsLimit };
    },
  });
  const campaigns = { ...campaignsQuery, data: campaignsQuery.data?.items };
  const profiles = useQuery({ queryKey: qk.of("profiles"), queryFn: () => api.profiles() });
  const newProfileRules = useQuery({
    queryKey: qk.of("profile-rules", newProfileId),
    queryFn: () => api.getProfileRules(newProfileId as number),
    enabled: newProfileId !== "",
  });

  const invalidate = () =>
    queryClient.invalidateQueries({ queryKey: qk.of("finding-campaigns") });

  const createMutation = useMutation({
    mutationFn: () =>
      api.createFindingCampaign({
        profile_id: newProfileId as number,
        rule_tech_name: newRule,
        scope_site: newSite.trim() || null,
        scope_environment: newEnvironment.trim() || null,
        scope_tags: newTags
          .split(",")
          .map((tag) => tag.trim())
          .filter(Boolean),
      }),
    onSuccess: () => {
      void invalidate();
      setCreating(false);
      setNewProfileId("");
      setNewRule("");
      setNewSite("");
      setNewEnvironment("");
      setNewTags("");
      toast.success(t("campaigns.created"));
    },
    onError: (err) => toast.error(err instanceof Error ? err.message : t("toast.genericError")),
  });

  const statusMutation = useMutation({
    mutationFn: ({ id, status }: { id: number; status: FindingCampaign["status"] }) =>
      api.updateFindingCampaign(id, { status }),
    onSuccess: () => {
      void invalidate();
      toast.success(t("campaigns.updated"));
    },
    onError: (err) => toast.error(err instanceof Error ? err.message : t("toast.genericError")),
  });

  const deleteMutation = useMutation({
    mutationFn: (id: number) => api.deleteFindingCampaign(id),
    onSuccess: () => {
      void invalidate();
      toast.success(t("campaigns.deleted"));
    },
    onError: (err) => toast.error(err instanceof Error ? err.message : t("toast.genericError")),
  });

  const remediateMutation = useMutation({
    mutationFn: ({ id, ticket }: { id: number; ticket: string | null }) =>
      api.remediateFindingCampaign(id, ticket),
    onSuccess: (result) => {
      void invalidate();
      toast.success(
        result.approval_pending ? t("campaigns.approvalPending") : t("campaigns.remediationQueued")
      );
    },
    onError: (err) => toast.error(err instanceof Error ? err.message : t("toast.genericError")),
  });

  const profileNameById = useMemo(
    () => new Map((profiles.data ?? []).map((profile) => [profile.id, profile.profile_name])),
    [profiles.data]
  );

  const handleDelete = async (campaign: FindingCampaign) => {
    const ok = await confirm({
      title: t("common.delete"),
      message: t("campaigns.deleteConfirm", { rule: campaign.rule_tech_name }),
      variant: "danger",
      confirmLabel: t("common.delete"),
    });
    if (ok) deleteMutation.mutate(campaign.id);
  };

  const handleRemediate = async (campaign: FindingCampaign) => {
    const ok = await confirm({
      title: t("campaigns.runRemediation"),
      message: t("campaigns.runConfirm", { rule: campaign.rule_tech_name }),
      variant: "warning",
      confirmLabel: t("campaigns.runRemediation"),
    });
    if (!ok) return;
    const ticket = await prompt({
      title: t("campaigns.runRemediation"),
      message: t("remediation.changeTicketHint"),
      label: t("remediation.changeTicket"),
      placeholder: t("remediation.changeTicketPlaceholder"),
      required: false,
      confirmLabel: t("campaigns.runRemediation"),
    });
    if (ticket === null) return;
    remediateMutation.mutate({ id: campaign.id, ticket: ticket.trim() || null });
  };

  if (campaigns.isLoading) {
    return <Spinner />;
  }
  if (campaigns.isError) {
    return (
      <p className="pf-form__hint pf-form__hint--error">
        {campaigns.error instanceof Error ? campaigns.error.message : t("toast.genericError")}
      </p>
    );
  }

  const items = campaigns.data ?? [];

  return (
    <div className="pf-campaigns">
      {isAdmin ? (
        creating ? (
          <div className="pf-campaigns__composer">
            <div className="pf-form__row">
              <div className="pf-form__group">
                <label htmlFor="campaign-profile">{t("jobs.profile")}</label>
                <select
                  id="campaign-profile"
                  className="pf-select"
                  value={newProfileId}
                  onChange={(event) => {
                    setNewProfileId(event.target.value ? Number(event.target.value) : "");
                    setNewRule("");
                  }}
                >
                  <option value="">{t("jobs.selectProfile")}</option>
                  {(profiles.data ?? []).map((profile) => (
                    <option key={profile.id} value={profile.id}>
                      {profile.profile_name}
                    </option>
                  ))}
                </select>
              </div>
              <div className="pf-form__group">
                <label htmlFor="campaign-rule">{t("campaigns.rule")}</label>
                <select
                  id="campaign-rule"
                  className="pf-select"
                  value={newRule}
                  disabled={newProfileId === ""}
                  onChange={(event) => setNewRule(event.target.value)}
                >
                  <option value="">{t("campaigns.selectRule")}</option>
                  {(newProfileRules.data ?? []).map((rule) => (
                    <option key={rule.tech_name} value={rule.tech_name}>
                      {rule.tech_name}
                    </option>
                  ))}
                </select>
              </div>
              <div className="pf-form__group">
                <label htmlFor="campaign-site">{t("campaigns.site")}</label>
                <input
                  id="campaign-site"
                  className="pf-input"
                  value={newSite}
                  onChange={(event) => setNewSite(event.target.value)}
                  autoComplete="off"
                />
              </div>
              <div className="pf-form__group">
                <label htmlFor="campaign-environment">{t("campaigns.environment")}</label>
                <input
                  id="campaign-environment"
                  className="pf-input"
                  value={newEnvironment}
                  onChange={(event) => setNewEnvironment(event.target.value)}
                  autoComplete="off"
                />
              </div>
              <div className="pf-form__group">
                <label htmlFor="campaign-tags">{t("campaigns.tags")}</label>
                <input
                  id="campaign-tags"
                  className="pf-input"
                  value={newTags}
                  onChange={(event) => setNewTags(event.target.value)}
                  placeholder="tag1, tag2"
                  autoComplete="off"
                />
              </div>
            </div>
            <div className="pf-form__actions">
              <Button
                onClick={() => createMutation.mutate()}
                disabled={newProfileId === "" || newRule === "" || createMutation.isPending}
                loading={createMutation.isPending}
              >
                {t("common.create")}
              </Button>
              <Button variant="secondary" onClick={() => setCreating(false)}>
                {t("common.cancel")}
              </Button>
            </div>
          </div>
        ) : (
          <div className="pf-form__actions pf-campaigns__toolbar">
            <Button variant="secondary" onClick={() => setCreating(true)}>
              {t("campaigns.create")}
            </Button>
          </div>
        )
      ) : null}

      {items.length === 0 ? (
        <EmptyState title={t("campaigns.empty")} description={t("campaigns.description")} />
      ) : (
        <div className="pf-campaigns__list">
          {items.map((campaign) => (
            <div key={campaign.id} className="pf-campaigns__card">
              <div className="pf-campaigns__head">
                <span className="pf-campaigns__rule">{campaign.rule_tech_name}</span>
                <Badge variant={STATUS_VARIANT[campaign.status] ?? "neutral"}>
                  {t(`campaigns.status_${campaign.status}`)}
                </Badge>
              </div>
              <div className="pf-campaigns__meta">
                <span>{profileNameById.get(campaign.profile_id) ?? `#${campaign.profile_id}`}</span>
                {campaign.scope_site ? <span>{campaign.scope_site}</span> : null}
                {campaign.scope_environment ? <span>{campaign.scope_environment}</span> : null}
                {campaign.scope_tags.map((tag) => (
                  <Badge key={tag} variant="neutral">
                    {tag}
                  </Badge>
                ))}
                <ObjectOwnerCell ownerSub={campaign.owner_sub} />
              </div>
              <div className="pf-campaigns__progress">
                {t("campaigns.progress", {
                  fail: campaign.progress.fail,
                  pass: campaign.progress.pass_count,
                  waived: campaign.progress.waived,
                })}
                {" · "}
                {t("campaigns.hostsInScope", { count: campaign.progress.hosts_total })}
              </div>
              {isAdmin ? (
                <div className="pf-campaigns__actions">
                  <select
                    className="pf-select"
                    value={campaign.status}
                    onChange={(event) =>
                      statusMutation.mutate({
                        id: campaign.id,
                        status: event.target.value as FindingCampaign["status"],
                      })
                    }
                    aria-label={t("campaigns.status")}
                  >
                    <option value="open">{t("campaigns.status_open")}</option>
                    <option value="in_progress">{t("campaigns.status_in_progress")}</option>
                    <option value="closed">{t("campaigns.status_closed")}</option>
                  </select>
                  {canOperate && campaign.progress.fail > 0 ? (
                    <Button
                      variant="secondary"
                      className="pf-btn--sm"
                      loading={
                        remediateMutation.isPending &&
                        remediateMutation.variables?.id === campaign.id
                      }
                      onClick={() => void handleRemediate(campaign)}
                    >
                      {t("campaigns.runRemediation")}
                    </Button>
                  ) : null}
                  <Button
                    variant="secondary"
                    className="pf-btn--sm"
                    loading={
                      deleteMutation.isPending && deleteMutation.variables === campaign.id
                    }
                    onClick={() => void handleDelete(campaign)}
                  >
                    {t("common.delete")}
                  </Button>
                </div>
              ) : null}
            </div>
          ))}
        </div>
      )}
      {(campaignsQuery.data?.total ?? 0) > items.length ? (
        <Button variant="link" className="pf-btn--sm" type="button" onClick={() => setCampaignsLimit((value) => value + 50)}>
          {t("jobs.showMoreRows", { count: (campaignsQuery.data?.total ?? 0) - items.length })}
        </Button>
      ) : null}
    </div>
  );
}
