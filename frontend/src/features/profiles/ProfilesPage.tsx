import { MonacoEditor } from "../../components/MonacoEditor";
import "../../components/table-filters.css";
import "../../pages/profiles.css";
import { useUnsavedChanges } from "../../hooks/useUnsavedChanges";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";
import {
  ApiError,
  api,
  type CheckScript,
  type ProfileDeleteOptions,
  type ProfileDependencies,
  type ProfileRule,
  type ProfileRuleChangelogEntry,
  type ProfileRuleUpdate,
  type ProfileVariable,
  type ProfileVersion,
  type RemediationRisk,
} from "../../api/client";
import { useAuth } from "../../auth/AuthProvider";
import {
  ProfileRuleMetadata,
  ProfileRuleRemediationRiskChip,
  ProfileRuleSeverityChip,
  hasProfileRuleMetadata,
  profileRuleDisplayName,
} from "../../components/ProfileRuleDetail";
import { ProfilesCatalogPanel } from "../../components/ProfilesCatalogPanel";
import {
  monacoEditorOptionsForViewport,
  useIsMobileViewport,
} from "../../components/PlaybookYamlEditor";
import { scriptEditorLanguage } from "../../components/ScriptCodeEditor";
import { Badge } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { EmptyState } from "../../components/ui/EmptyState";
import { FileUploadZone } from "../../components/ui/FileUploadZone";
import { PageHeader } from "../../components/ui/PageHeader";
import { Panel } from "../../components/ui/Panel";
import { Spinner } from "../../components/ui/Spinner";
import { StatTile } from "../../components/ui/StatTile";
import { useConfirm } from "../../components/ui/ConfirmDialog";
import { useToast } from "../../components/ui/Toast";
import { useTranslation } from "../../i18n/I18nProvider";
import { buildUnifiedDiff } from "../../utils/textDiff";
import { summarizeProfileRuleSeverities } from "../../utils/profileRuleSeverity";
import { qk } from "../../api/queryKeys";

// Every option is always visible: one click sets the fix cost, no dropdown hunting.
const REMEDIATION_IMPACT_OPTIONS: { value: "" | RemediationRisk; labelKey: string }[] = [
  { value: "", labelKey: "profiles.remediationRiskUnset" },
  { value: "safe", labelKey: "profiles.remediationRiskSafe" },
  { value: "service_restart", labelKey: "profiles.remediationRiskServiceRestart" },
  { value: "reboot_required", labelKey: "profiles.remediationRiskReboot" },
];

function parseProfileId(value: string | null): number | null {
  if (!value) return null;
  const id = Number(value);
  return Number.isInteger(id) && id > 0 ? id : null;
}

function formatExecutionType(type: string): string {
  return type.toLowerCase();
}

function scriptContentErrorMessage(error: Error, t: (key: string) => string): string {
  if (error instanceof ApiError && error.status === 403) {
    return t("profiles.scriptAccessDenied");
  }
  if (error instanceof ApiError && error.status === 404) {
    return t("profiles.fileNotFound");
  }
  if (error.message) {
    return error.message;
  }
  return t("profiles.fileNotFound");
}

function profileRuleKey(rule: ProfileRule, index: number): string {
  return `${rule.num ?? index + 1}:${rule.requirement_id}`;
}

function ruleIdentityKeys(requirementId: string): string[] {
  const raw = requirementId.trim().toUpperCase();
  const keys = [raw];
  const numbered = raw.match(/^RULE0*(\d+)$/);
  if (numbered) keys.push(`RULE${Number(numbered[1])}`);
  else if (/^\d+$/.test(raw)) keys.push(`RULE${Number(raw)}`);
  return keys;
}

function variablesForRule(
  byRule: Map<string, ProfileVariable[]>,
  requirementId: string
): ProfileVariable[] {
  const seen = new Set<string>();
  const matched: ProfileVariable[] = [];
  for (const key of ruleIdentityKeys(requirementId)) {
    for (const item of byRule.get(key) ?? []) {
      if (seen.has(item.name)) continue;
      seen.add(item.name);
      matched.push(item);
    }
  }
  return matched;
}

function ruleEditDraft(rule: ProfileRule): ProfileRuleUpdate {
  return {
    title: rule.title ?? "",
    explanation: rule.explanation ?? "",
    impact: rule.impact ?? "",
    scope: rule.scope ?? "",
    backup_paths: (rule.backup_paths ?? []).join("\n"),
    remediation_risk: rule.remediation_risk ?? null,
  };
}

function formatChangelogAt(value: string): string {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return date.toLocaleString();
}

const SCRIPT_SOURCE_LABELS: Record<string, string> = {
  editor: "profiles.scriptSourceEditor",
  upload: "profiles.scriptSourceUpload",
  import: "profiles.scriptSourceImport",
  resync: "profiles.scriptSourceResync",
  ai: "profiles.scriptSourceAi",
};

const SCRIPT_SOURCE_VARIANTS: Record<string, "info" | "neutral" | "warning" | "success"> = {
  editor: "info",
  upload: "neutral",
  import: "neutral",
  resync: "warning",
  ai: "success",
};

const RULE_FIELD_LABELS = {
  title: "ruleSummary",
  explanation: "ruleDescription",
  impact: "ruleRisk",
  scope: "ruleLocation",
  backup_paths: "ruleBackupPaths",
  remediation_risk: "ruleRemediationRisk",
} as const;

type ChangelogGroup = {
  version: string;
  entries: ProfileRuleChangelogEntry[];
};

function groupChangelogByVersion(entries: ProfileRuleChangelogEntry[]): ChangelogGroup[] {
  const groups = new Map<string, ChangelogGroup>();
  for (const entry of entries) {
    const version = entry.profile_version_after?.trim() || entry.profile_version_before?.trim() || "—";
    const existing = groups.get(version);
    if (existing) {
      existing.entries.push(entry);
    } else {
      groups.set(version, { version, entries: [entry] });
    }
  }
  return Array.from(groups.values());
}

const COMPLIANCE_PLAYBOOK_NAME = /_compliance\.(ya?ml)$/i;

function splitCompliancePlaybook(files: File[]): { files: File[]; playbook: File | null } {
  const index = files.findIndex((file) => COMPLIANCE_PLAYBOOK_NAME.test(file.name));
  if (index < 0 || files.length === 1) return { files, playbook: null };
  return {
    files: files.filter((_, fileIndex) => fileIndex !== index),
    playbook: files[index],
  };
}

export function ProfilesPage() {
  const { t } = useTranslation();
  const { confirm, confirmChoices } = useConfirm();
  const toast = useToast();
  const { isAdmin, canOperate } = useAuth();
  const isMobile = useIsMobileViewport();
  const queryClient = useQueryClient();
  const [searchParams, setSearchParams] = useSearchParams();
  const detailPanelRef = useRef<HTMLElement>(null);
  const [showImport, setShowImport] = useState(false);
  const [showCatalog, setShowCatalog] = useState(false);
  const [importFiles, setImportFiles] = useState<File[]>([]);
  const [scapProfiles, setScapProfiles] = useState<
    Array<{ profile_id: string; title: string; profile_family: string; benchmark_title: string }>
  >([]);
  const [selectedScapProfileId, setSelectedScapProfileId] = useState("");
  const [filterName, setFilterName] = useState("");
  const [filterCategory, setFilterCategory] = useState("all");
  const [filterVersion, setFilterVersion] = useState("");
  const [filterStatus, setFilterStatus] = useState<"all" | "active" | "inactive">("all");
  const [selectedProfileIds, setSelectedProfileIds] = useState<Set<number>>(new Set());
  const [bulkPending, setBulkPending] = useState(false);
  const [viewingScript, setViewingScript] = useState<CheckScript | null>(null);
  const [editedContent, setEditedContent] = useState("");
  const [isDirty, setIsDirty] = useState(false);
  useUnsavedChanges(isDirty, t("common.unsavedLeave"));
  const [saveStatus, setSaveStatus] = useState<"success" | "error" | null>(null);
  const [showScriptHistory, setShowScriptHistory] = useState(false);
  const [historyDiffId, setHistoryDiffId] = useState<number | null>(null);
  const [expandedRuleKey, setExpandedRuleKey] = useState<string | null>(null);
  const [editingRuleKey, setEditingRuleKey] = useState<string | null>(null);
  const [ruleDraft, setRuleDraft] = useState<ProfileRuleUpdate | null>(null);
  const [showRuleChangelog, setShowRuleChangelog] = useState(false);
  const [showVersions, setShowVersions] = useState(false);
  const [selectedRequirementIds, setSelectedRequirementIds] = useState<Set<string>>(new Set());
  const [baseRequirementIds, setBaseRequirementIds] = useState<Set<string>>(new Set());
  const [selectionMode, setSelectionMode] = useState(false);
  const [versionLabelDraft, setVersionLabelDraft] = useState("");
  const [variableDraft, setVariableDraft] = useState<Record<string, string>>({});
  const [versionActivateDraft, setVersionActivateDraft] = useState(true);
  const [deletingVersionId, setDeletingVersionId] = useState<number | null>(null);
  const [scriptUploadKind, setScriptUploadKind] = useState<
    "audit" | "remediation" | "remediation_restore" | null
  >(null);
  const [scriptUploadFiles, setScriptUploadFiles] = useState<File[]>([]);
  const [scriptRulesFrom, setScriptRulesFrom] = useState("");

  const urlProfileId = parseProfileId(searchParams.get("id"));
  const [selectedProfileId, setSelectedProfileId] = useState<number | null>(urlProfileId);

  const profiles = useQuery({
    queryKey: qk.of("profiles"),
    queryFn: () => api.profiles(),
  });

  // Empty categories (e.g. UNIX Platform before the first import) are not in `profiles`.
  const categories = useQuery({
    queryKey: qk.of("categories"),
    queryFn: api.categories,
    enabled: canOperate,
  });

  const categoryOptions = useMemo(() => {
    const names = new Set<string>();
    profiles.data?.forEach((std) => {
      if (std.category_name) names.add(std.category_name);
    });
    categories.data?.forEach((category) => names.add(category.name));
    return Array.from(names).sort((a, b) => a.localeCompare(b));
  }, [profiles.data, categories.data]);

  const filteredProfiles = useMemo(() => {
    const list = profiles.data ?? [];
    const nameQuery = filterName.trim().toLowerCase();
    const versionQuery = filterVersion.trim().toLowerCase();

    return list.filter((std) => {
      if (nameQuery && !std.profile_name.toLowerCase().includes(nameQuery)) return false;
      if (filterCategory !== "all" && std.category_name !== filterCategory) return false;
      if (versionQuery && !std.version.toLowerCase().includes(versionQuery)) return false;
      if (filterStatus === "active" && !std.is_active) return false;
      if (filterStatus === "inactive" && std.is_active) return false;
      return true;
    });
  }, [profiles.data, filterName, filterCategory, filterVersion, filterStatus]);

  const hasActiveFilters =
    filterName.trim() !== "" ||
    filterCategory !== "all" ||
    filterVersion.trim() !== "" ||
    filterStatus !== "all";

  const clearFilters = () => {
    setFilterName("");
    setFilterCategory("all");
    setFilterVersion("");
    setFilterStatus("all");
  };

  const toggleProfileSelection = (profileId: number) => {
    setSelectedProfileIds((prev) => {
      const next = new Set(prev);
      if (next.has(profileId)) next.delete(profileId);
      else next.add(profileId);
      return next;
    });
  };

  const toggleSelectAllFiltered = () => {
    const ids = filteredProfiles.map((std) => std.id);
    const allSelected = ids.length > 0 && ids.every((id) => selectedProfileIds.has(id));
    if (allSelected) {
      setSelectedProfileIds(new Set());
      return;
    }
    setSelectedProfileIds(new Set(ids));
  };

  const invalidateAfterProfileDelete = () => {
    queryClient.invalidateQueries({ queryKey: qk.of("profiles") });
    queryClient.invalidateQueries({ queryKey: qk.of("profiles-catalog") });
    queryClient.invalidateQueries({ queryKey: qk.of("jobs") });
    queryClient.invalidateQueries({ queryKey: qk.of("job-runs") });
    queryClient.invalidateQueries({ queryKey: qk.of("runs") });
    queryClient.invalidateQueries({ queryKey: qk.of("remediations") });
    queryClient.invalidateQueries({ queryKey: qk.of("remediation-runs") });
    queryClient.invalidateQueries({ queryKey: qk.of("waivers") });
    queryClient.invalidateQueries({ queryKey: qk.of("scheduled-reports") });
    queryClient.invalidateQueries({ queryKey: qk.of("job-templates") });
    queryClient.invalidateQueries({ queryKey: qk.of("playbooks") });
  };

  const hasDeleteDependencies = (deps: ProfileDependencies) =>
    deps.jobs > 0 ||
    deps.remediation_jobs > 0 ||
    deps.waivers > 0 ||
    (deps.playbooks ?? 0) > 0 ||
    deps.job_runs + deps.remediation_runs > 0;

  const confirmProfileDeleteChoices = async (
    deps: ProfileDependencies,
    options: { name?: string; count?: number }
  ): Promise<ProfileDeleteOptions | null> => {
    const jobsTotal = deps.jobs + deps.remediation_jobs;
    const reportsTotal = deps.job_runs + deps.remediation_runs;
    const playbooksTotal = deps.playbooks ?? 0;
    const selected = await confirmChoices({
      title: t("common.confirm"),
      message:
        options.name != null
          ? t("profiles.deleteWithChoices", { name: options.name })
          : t("profiles.bulkDeleteWithChoices", { count: options.count ?? 0 }),
      subtitle: t("profiles.deleteChoicesHint"),
      confirmLabel: t("profiles.deleteConfirmAction"),
      cancelLabel: t("common.cancel"),
      variant: "danger",
      choices: [
        {
          id: "playbooks",
          label: t("profiles.deleteChoicePlaybooks", { count: playbooksTotal }),
          hint: t("profiles.deleteChoicePlaybooksHint"),
          defaultChecked: playbooksTotal > 0,
          disabled: playbooksTotal === 0,
        },
        {
          id: "jobs",
          label: t("profiles.deleteChoiceJobs", { count: jobsTotal }),
          hint: t("profiles.deleteChoiceJobsHint"),
          defaultChecked: jobsTotal > 0,
          disabled: jobsTotal === 0,
        },
        {
          id: "reports",
          label: t("profiles.deleteChoiceReports", { count: reportsTotal }),
          hint: t("profiles.deleteChoiceReportsHint"),
          defaultChecked: reportsTotal > 0,
          disabled: reportsTotal === 0,
        },
      ],
    });
    if (!selected) return null;
    const deleteJobs = Boolean(selected.jobs);
    return {
      delete_playbooks: Boolean(selected.playbooks),
      delete_jobs: deleteJobs,
      // Runs are removed with jobs; keep the reports flag only when jobs are kept.
      delete_reports: deleteJobs || Boolean(selected.reports),
    };
  };

  const runBulkAction = async (
    action: "enable" | "disable" | "delete" | "sync"
  ) => {
    const ids = Array.from(selectedProfileIds);
    if (ids.length === 0) return;

    let deleteOptions: ProfileDeleteOptions | undefined;
    if (action === "delete") {
      try {
        const depsList = await Promise.all(ids.map((id) => api.getProfileDependencies(id)));
        const aggregated: ProfileDependencies = {
          jobs: 0,
          remediation_jobs: 0,
          waivers: 0,
          playbooks: 0,
          job_runs: 0,
          check_results: 0,
          remediation_runs: 0,
          active_runs: 0,
        };
        for (const deps of depsList) {
          aggregated.jobs += deps.jobs;
          aggregated.remediation_jobs += deps.remediation_jobs;
          aggregated.waivers += deps.waivers;
          aggregated.playbooks += deps.playbooks ?? 0;
          aggregated.job_runs += deps.job_runs;
          aggregated.check_results += deps.check_results;
          aggregated.remediation_runs += deps.remediation_runs;
          aggregated.active_runs += deps.active_runs;
        }
        if (aggregated.active_runs > 0) {
          toast.error(t("profiles.deleteActiveRunsBlock"));
          return;
        }
        if (hasDeleteDependencies(aggregated)) {
          const chosen = await confirmProfileDeleteChoices(aggregated, { count: ids.length });
          if (!chosen) return;
          deleteOptions = chosen;
        } else {
          const ok = await confirm({
            title: t("common.confirm"),
            message: t("profiles.bulkDeleteConfirm", { count: ids.length }),
            variant: "danger",
            confirmLabel: t("common.delete"),
          });
          if (!ok) return;
          deleteOptions = {
            delete_playbooks: false,
            delete_jobs: false,
            delete_reports: false,
          };
        }
      } catch (err) {
        toast.error(err instanceof Error ? err.message : t("toast.genericError"));
        return;
      }
    }

    setBulkPending(true);
    try {
      const result =
        action === "enable"
          ? await api.bulkEnableProfiles(ids)
          : action === "disable"
            ? await api.bulkDisableProfiles(ids)
            : action === "delete"
              ? await api.bulkDeleteProfiles(ids, deleteOptions)
              : await api.bulkSyncProfiles(ids);

      if (action === "delete") {
        invalidateAfterProfileDelete();
      } else {
        queryClient.invalidateQueries({ queryKey: qk.of("profiles") });
        queryClient.invalidateQueries({ queryKey: qk.of("profiles-catalog") });
        queryClient.invalidateQueries({ queryKey: qk.of("profile-rules") });
        queryClient.invalidateQueries({ queryKey: qk.of("profile-detail") });
      }
      setSelectedProfileIds(new Set());
      if (result.failed.length > 0) {
        toast.error(
          t("profiles.bulkPartial", {
            succeeded: result.succeeded.length,
            failed: result.failed.length,
          })
        );
      } else {
        toast.success(t(`profiles.bulkSuccess.${action}`, { count: result.succeeded.length }));
      }
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("toast.genericError"));
    } finally {
      setBulkPending(false);
    }
  };

  const activeProfileId = useMemo(() => {
    if (selectedProfileId == null) return null;
    if ((profiles.data ?? []).some((std) => std.id === selectedProfileId)) {
      return selectedProfileId;
    }
    return null;
  }, [selectedProfileId, profiles.data]);

  useEffect(() => {
    if (urlProfileId == null || !profiles.data) return;
    if (!profiles.data.some((std) => std.id === urlProfileId)) return;
    setSelectedProfileId(urlProfileId);
  }, [urlProfileId, profiles.data]);

  useEffect(() => {
    if (urlProfileId == null || activeProfileId !== urlProfileId) return;
    requestAnimationFrame(() => {
      detailPanelRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
    });
  }, [urlProfileId, activeProfileId]);

  const selectProfile = (profileId: number) => {
    setSelectedProfileId(profileId);
    setSearchParams({ id: String(profileId) }, { replace: true });
    requestAnimationFrame(() => {
      detailPanelRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
    });
  };

  const detail = useQuery({
    queryKey: qk.of("profile-detail", activeProfileId),
    queryFn: () => api.getProfile(activeProfileId!),
    enabled: activeProfileId !== null,
  });

  const profileRules = useQuery({
    queryKey: qk.of("profile-rules", activeProfileId),
    queryFn: () => api.getProfileRules(activeProfileId!),
    enabled: activeProfileId !== null,
  });

  const ruleSeverityStats = useMemo(
    () => summarizeProfileRuleSeverities(profileRules.data ?? []),
    [profileRules.data]
  );

  const visibleRequirementIds = useMemo(
    () => new Set((profileRules.data ?? []).map((rule) => rule.requirement_id)),
    [profileRules.data]
  );

  const ruleChangelog = useQuery({
    queryKey: qk.of("profile-rule-changelog", activeProfileId),
    queryFn: () => api.getProfileRuleChangelog(activeProfileId!),
    enabled: activeProfileId !== null && showRuleChangelog,
  });

  const profileVersions = useQuery({
    queryKey: qk.of("profile-versions", activeProfileId),
    queryFn: () => api.getProfileVersions(activeProfileId!),
    enabled: activeProfileId !== null,
  });

  const variablesByRule = useMemo(() => {
    const map = new Map<string, ProfileVariable[]>();
    for (const item of detail.data?.variable_schema ?? []) {
      for (const requirementId of item.requirement_ids ?? []) {
        for (const key of ruleIdentityKeys(requirementId)) {
          const list = map.get(key) ?? [];
          if (!list.some((entry) => entry.name === item.name)) list.push(item);
          map.set(key, list);
        }
      }
    }
    return map;
  }, [detail.data?.variable_schema]);

  const activeVersion = useMemo(
    () => (profileVersions.data ?? []).find((version) => version.is_active) ?? null,
    [profileVersions.data]
  );

  const selectionDirty = useMemo(() => {
    if (selectedRequirementIds.size !== baseRequirementIds.size) return true;
    for (const id of selectedRequirementIds) {
      if (!baseRequirementIds.has(id)) return true;
    }
    return false;
  }, [selectedRequirementIds, baseRequirementIds]);

  const selectedVisibleCount = useMemo(
    () =>
      (profileRules.data ?? []).filter((rule) => selectedRequirementIds.has(rule.requirement_id))
        .length,
    [profileRules.data, selectedRequirementIds]
  );

  const selectAllRef = useRef<HTMLInputElement>(null);
  const visibleRequirementTotal = profileRules.data?.length ?? 0;
  const allVisibleSelected =
    visibleRequirementTotal > 0 && selectedVisibleCount === visibleRequirementTotal;
  const someVisibleSelected = selectedVisibleCount > 0 && !allVisibleSelected;

  useEffect(() => {
    if (selectAllRef.current) selectAllRef.current.indeterminate = someVisibleSelected;
  }, [someVisibleSelected, selectionMode]);

  const scriptContent = useQuery({
    queryKey: qk.of("profile-script-content", activeProfileId, viewingScript?.id),
    queryFn: () => api.getCheckScriptContent(activeProfileId!, viewingScript!.id),
    enabled: activeProfileId !== null && viewingScript !== null && isAdmin,
    retry: false,
  });

  const scriptVersions = useQuery({
    queryKey: qk.of("profile-script-versions", activeProfileId, viewingScript?.id),
    queryFn: () => api.getCheckScriptVersions(activeProfileId!, viewingScript!.id),
    enabled: activeProfileId !== null && viewingScript !== null && showScriptHistory,
    retry: false,
  });

  const versionContent = useQuery({
    queryKey: qk.of("profile-script-version", activeProfileId, viewingScript?.id, historyDiffId),
    queryFn: () =>
      api.getCheckScriptVersionContent(activeProfileId!, viewingScript!.id, historyDiffId!),
    enabled: activeProfileId !== null && viewingScript !== null && historyDiffId !== null,
    retry: false,
  });

  useEffect(() => {
    setViewingScript(null);
    setEditedContent("");
    setIsDirty(false);
    setSaveStatus(null);
    setExpandedRuleKey(null);
    setEditingRuleKey(null);
    setRuleDraft(null);
    setShowRuleChangelog(false);
    setScriptUploadKind(null);
    setScriptUploadFiles([]);
    setScriptRulesFrom("");
    setShowVersions(false);
    setShowScriptHistory(false);
    setHistoryDiffId(null);
    setSelectedRequirementIds(new Set());
    setBaseRequirementIds(new Set());
    setSelectionMode(false);
    setVersionLabelDraft("");
    setVersionActivateDraft(true);
  }, [activeProfileId]);

  useEffect(() => {
    if (scriptContent.data) {
      setEditedContent(scriptContent.data.content);
      setIsDirty(false);
      setSaveStatus(null);
    }
  }, [scriptContent.data]);

  useEffect(() => {
    if (!showRuleChangelog && !showVersions) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        setShowRuleChangelog(false);
        setShowVersions(false);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [showRuleChangelog, showVersions]);

  const scriptSourceLabel = (source: string) => {
    const key = SCRIPT_SOURCE_LABELS[source];
    return key ? t(key) : source;
  };

  const scriptSourceVariant = (source: string) =>
    SCRIPT_SOURCE_VARIANTS[source] ?? "neutral";

  const historyLines = useMemo(
    () =>
      historyDiffId !== null && versionContent.data && scriptContent.data
        ? buildUnifiedDiff(scriptContent.data.content, versionContent.data.content)
        : null,
    [historyDiffId, versionContent.data, scriptContent.data]
  );

  const restoreHistoryVersion = () => {
    if (!versionContent.data) return;
    setEditedContent(versionContent.data.content);
    setIsDirty(true);
    setSaveStatus(null);
    setShowScriptHistory(false);
    setHistoryDiffId(null);
  };

  const saveScriptMutation = useMutation({
    mutationFn: () => {
      if (!isAdmin || activeProfileId == null || viewingScript == null) {
        return Promise.reject(new Error("Forbidden"));
      }
      return api.updateCheckScriptContent(activeProfileId, viewingScript.id, editedContent);
    },
    onSuccess: (data) => {
      queryClient.setQueryData(
        ["profile-script-content", activeProfileId, viewingScript?.id],
        data
      );
      queryClient.invalidateQueries({
        queryKey: qk.of("profile-script-versions", activeProfileId, viewingScript?.id),
      });
      setEditedContent(data.content);
      setIsDirty(false);
      setSaveStatus("success");
    },
    onError: () => {
      setSaveStatus("error");
    },
  });

  const uploadScriptsMutation = useMutation({
    mutationFn: (payload: {
      kind: "audit" | "remediation" | "remediation_restore";
      files: File[];
      rulesFrom: string;
    }) =>
      api.uploadCheckScripts(
        activeProfileId!,
        payload.kind,
        payload.files,
        payload.kind === "audit" && payload.rulesFrom ? payload.rulesFrom : undefined
      ),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: qk.of("profile-detail", activeProfileId) });
      queryClient.invalidateQueries({ queryKey: qk.of("profiles") });
      setScriptUploadKind(null);
      setScriptUploadFiles([]);
      setScriptRulesFrom("");
      toast.success(t("profiles.uploadScriptsSuccess"));
    },
    onError: (err) =>
      toast.error(err instanceof Error ? err.message : t("toast.genericError")),
  });

  const deleteScriptMutation = useMutation({
    mutationFn: (scriptId: number) => api.deleteCheckScript(activeProfileId!, scriptId),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: qk.of("profile-detail", activeProfileId) });
      queryClient.invalidateQueries({ queryKey: qk.of("profiles") });
      toast.success(t("profiles.deleteScriptSuccess"));
    },
    onError: (err) =>
      toast.error(err instanceof Error ? err.message : t("toast.genericError")),
  });

  const handleDeleteScript = async (script: CheckScript) => {
    const ok = await confirm({
      title: t("common.confirm"),
      message: t("profiles.deleteScriptConfirm", { name: script.script_file }),
      confirmLabel: t("common.delete"),
      variant: "danger",
    });
    if (!ok) return;
    deleteScriptMutation.mutate(script.id);
  };

  const saveRuleMutation = useMutation({
    mutationFn: ({
      requirementId,
      data,
    }: {
      requirementId: string;
      data: ProfileRuleUpdate;
    }) => {
      if (!canOperate || activeProfileId == null) {
        return Promise.reject(new Error("Forbidden"));
      }
      return api.updateProfileRule(activeProfileId, requirementId, data);
    },
    onSuccess: () => {
      setEditingRuleKey(null);
      setRuleDraft(null);
      queryClient.invalidateQueries({ queryKey: qk.of("profile-rules", activeProfileId) });
      queryClient.invalidateQueries({ queryKey: qk.of("profile-detail", activeProfileId) });
      queryClient.invalidateQueries({ queryKey: qk.of("profiles") });
      queryClient.invalidateQueries({ queryKey: qk.of("profile-rule-changelog", activeProfileId) });
      toast.success(t("profiles.saveRuleSuccess"));
    },
    onError: (err) =>
      toast.error(err instanceof Error ? err.message : t("profiles.saveRuleFailed")),
  });

  const createVersionMutation = useMutation({
    mutationFn: () => {
      if (!canOperate || activeProfileId == null) {
        return Promise.reject(new Error("Forbidden"));
      }
      const schema = detail.data?.variable_schema ?? [];
      const variableValues: Record<string, string | number | boolean> = {};
      for (const item of schema) {
        const raw = variableDraft[item.name] ?? "";
        if (item.type === "int") variableValues[item.name] = Number(raw);
        else if (item.type === "bool") variableValues[item.name] = raw === "true";
        else variableValues[item.name] = raw;
      }
      return api.createProfileVersion(activeProfileId, {
        label: versionLabelDraft.trim() || null,
        requirement_ids: Array.from(selectedRequirementIds),
        activate: versionActivateDraft,
        variable_values: schema.length ? variableValues : null,
      });
    },
    onSuccess: () => {
      setVersionLabelDraft("");
      setVersionActivateDraft(true);
      setSelectionMode(false);
      setSelectedRequirementIds(new Set());
      setBaseRequirementIds(new Set());
      queryClient.invalidateQueries({ queryKey: qk.of("profile-versions", activeProfileId) });
      toast.success(t("profiles.versionCreated"));
    },
    onError: (err) =>
      toast.error(err instanceof Error ? err.message : t("toast.genericError")),
  });

  const activateVersionMutation = useMutation({
    mutationFn: (versionId: number) => {
      if (!canOperate || activeProfileId == null) {
        return Promise.reject(new Error("Forbidden"));
      }
      return api.activateProfileVersion(activeProfileId, versionId);
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: qk.of("profile-versions", activeProfileId) });
      setShowVersions(false);
      setSelectionMode(false);
      setSelectedRequirementIds(new Set());
      setBaseRequirementIds(new Set());
      toast.success(t("profiles.versionActivated"));
    },
    onError: (err) =>
      toast.error(err instanceof Error ? err.message : t("toast.genericError")),
  });

  const deleteVersionMutation = useMutation({
    mutationFn: ({ versionId, cascade }: { versionId: number; cascade: boolean }) => {
      if (!canOperate || activeProfileId == null) {
        return Promise.reject(new Error("Forbidden"));
      }
      return api.deleteProfileVersion(activeProfileId, versionId, cascade);
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: qk.of("profile-versions", activeProfileId) });
      // A cascade delete removes the pinned jobs with their runs and results.
      queryClient.invalidateQueries({ queryKey: qk.of("jobs") });
      queryClient.invalidateQueries({ queryKey: qk.of("job-runs") });
      queryClient.invalidateQueries({ queryKey: qk.of("runs") });
      queryClient.invalidateQueries({ queryKey: qk.of("scheduled-reports") });
      queryClient.invalidateQueries({ queryKey: qk.of("waivers") });
      toast.success(t("profiles.versionDeleted"));
    },
    onError: (err) =>
      toast.error(err instanceof Error ? err.message : t("toast.genericError")),
    onSettled: () => setDeletingVersionId(null),
  });

  const handleDeleteVersion = async (version: ProfileVersion) => {
    if (activeProfileId == null || !canOperate) return;
    setDeletingVersionId(version.id);
    try {
      const dependencies = await api.getProfileVersionDependencies(
        activeProfileId,
        version.id
      );
      if (dependencies.active_runs > 0) {
        toast.error(t("profiles.deleteVersionActiveRuns"));
        setDeletingVersionId(null);
        return;
      }
      const cascade = dependencies.jobs > 0;
      const ok = await confirm({
        title: t("common.confirm"),
        message: cascade
          ? t("profiles.deleteVersionCascadeConfirm", {
              number: version.number,
              jobs: dependencies.jobs,
              runs: dependencies.job_runs,
              results: dependencies.check_results,
            })
          : t("profiles.deleteVersionConfirm", { number: version.number }),
        confirmLabel: t("common.delete"),
        variant: "danger",
      });
      if (!ok) {
        setDeletingVersionId(null);
        return;
      }
      deleteVersionMutation.mutate({ versionId: version.id, cascade });
    } catch (err) {
      setDeletingVersionId(null);
      toast.error(err instanceof Error ? err.message : t("toast.genericError"));
    }
  };

  const toggleRequirement = (requirementId: string) => {
    setSelectedRequirementIds((prev) => {
      const next = new Set(prev);
      if (next.has(requirementId)) next.delete(requirementId);
      else next.add(requirementId);
      return next;
    });
  };

  const selectAllRequirements = () => {
    setSelectedRequirementIds(new Set((profileRules.data ?? []).map((rule) => rule.requirement_id)));
  };

  const clearAllRequirements = () => setSelectedRequirementIds(new Set());

  const startVersionSelection = async () => {
    if (activeProfileId == null || !canOperate) return;
    let ids: Set<string>;
    if (activeVersion) {
      try {
        const detail = await api.getProfileVersion(activeProfileId, activeVersion.id);
        // A resync can retire requirements an older version still lists; keep the visible ones.
        ids = new Set(detail.requirement_ids.filter((id) => visibleRequirementIds.has(id)));
      } catch (err) {
        toast.error(err instanceof Error ? err.message : t("toast.genericError"));
        return;
      }
    } else {
      ids = new Set((profileRules.data ?? []).map((rule) => rule.requirement_id));
    }
    setSelectedRequirementIds(new Set(ids));
    setBaseRequirementIds(ids);
    setVersionLabelDraft("");
    setVersionActivateDraft(true);
    const schema = detail.data?.variable_schema ?? [];
    const nextDraft: Record<string, string> = {};
    for (const item of schema) {
      nextDraft[item.name] =
        item.type === "bool" ? (item.default ? "true" : "false") : String(item.default ?? "");
    }
    setVariableDraft(nextDraft);
    setSelectionMode(true);
  };

  const cancelVersionSelection = () => {
    setSelectionMode(false);
    setSelectedRequirementIds(new Set());
    setBaseRequirementIds(new Set());
    setVersionLabelDraft("");
    setVersionActivateDraft(true);
  };

  const loadVersionAsBase = async (version: ProfileVersion) => {
    if (activeProfileId == null || !canOperate) return;
    try {
      const detail = await api.getProfileVersion(activeProfileId, version.id);
      const ids = new Set(
        detail.requirement_ids.filter((id) => visibleRequirementIds.has(id))
      );
      setSelectedRequirementIds(new Set(ids));
      setBaseRequirementIds(ids);
      setVersionLabelDraft("");
      setVersionActivateDraft(true);
      setSelectionMode(true);
      setShowVersions(false);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("toast.genericError"));
    }
  };

  const importMutation = useMutation({
    mutationFn: (payload: { files: File[]; scapProfileId?: string }) => {
      const split = splitCompliancePlaybook(payload.files);
      return api.importProfilePackage(
        split.files,
        undefined,
        payload.scapProfileId,
        split.playbook
      );
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: qk.of("profiles") });
      queryClient.invalidateQueries({ queryKey: qk.of("profiles-catalog") });
      queryClient.invalidateQueries({ queryKey: qk.of("playbooks") });
      setImportFiles([]);
      setScapProfiles([]);
      setSelectedScapProfileId("");
      setShowImport(false);
      toast.success(t("toast.profileImported"));
    },
    onError: (err) => toast.error(err instanceof Error ? err.message : t("toast.genericError")),
  });

  const deleteMutation = useMutation({
    mutationFn: ({ id, options }: { id: number; options: ProfileDeleteOptions }) =>
      api.deleteProfile(id, options),
    onSuccess: (_data, variables) => {
      invalidateAfterProfileDelete();
      if (activeProfileId === variables.id) {
        setSelectedProfileId(null);
        setSearchParams({}, { replace: true });
      }
      toast.success(t("toast.profileDeleted"));
    },
    onError: (err) => toast.error(err instanceof Error ? err.message : t("toast.genericError")),
  });

  const handleDelete = async (id: number, name: string) => {
    try {
      const deps = await api.getProfileDependencies(id);
      if (deps.active_runs > 0) {
        toast.error(t("profiles.deleteActiveRunsBlock"));
        return;
      }
      if (hasDeleteDependencies(deps)) {
        const options = await confirmProfileDeleteChoices(deps, { name });
        if (!options) return;
        deleteMutation.mutate({ id, options });
        return;
      }
      const ok = await confirm({
        title: t("common.confirm"),
        message: t("profiles.deleteConfirm", { name }),
        confirmLabel: t("common.delete"),
        variant: "danger",
      });
      if (!ok) return;
      deleteMutation.mutate({
        id,
        options: { delete_playbooks: false, delete_jobs: false, delete_reports: false },
      });
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("toast.genericError"));
    }
  };

  const canImport = importFiles.length > 0;

  const handleImportFilesChange = async (files: File[]) => {
    setImportFiles(files);
    setScapProfiles([]);
    setSelectedScapProfileId("");
    if (files.length === 0) return;
    const hasScap = files.some((file) => /\.(xml|xccdf|zip)$/i.test(file.name));
    if (!hasScap) return;
    try {
      const profiles = await api.previewScapProfiles(files);
      setScapProfiles(profiles);
      if (profiles.length === 1) {
        setSelectedScapProfileId(profiles[0].profile_id);
      }
    } catch {
      setScapProfiles([]);
    }
  };

  const selectedProfile = profiles.data?.find((std) => std.id === activeProfileId);

  const openScriptViewer = (script: CheckScript) => {
    if (!isAdmin) return;
    setViewingScript(script);
    setEditedContent("");
    setIsDirty(false);
    setSaveStatus(null);
  };

  const closeScriptViewer = async () => {
    if (isDirty) {
      const ok = await confirm({
        title: t("common.confirm"),
        message: t("profiles.unsavedChanges"),
        variant: "warning",
      });
      if (!ok) return;
    }
    setViewingScript(null);
    setEditedContent("");
    setIsDirty(false);
    setSaveStatus(null);
    setShowScriptHistory(false);
    setHistoryDiffId(null);
  };

  useEffect(() => {
    if (!viewingScript) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") closeScriptViewer();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [viewingScript, isDirty]);

  const primaryScriptMutation = useMutation({
    mutationFn: (scriptId: number) => api.setCheckScriptPrimary(activeProfileId!, scriptId),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: qk.of("profile-detail", activeProfileId) });
    },
    onError: (err) =>
      toast.error(err instanceof Error ? err.message : t("toast.genericError")),
  });

  const renderScriptRows = (
    scripts: CheckScript[],
    kind: "audit" | "remediation" | "remediation_restore"
  ) => {
    const isAudit = kind === "audit";
    const total = scripts.length;
    return scripts.map((script) => (
      <tr key={script.id}>
        <td className="pf-table__mono">{script.id}</td>
        <td>{script.name}</td>
        <td>
          {script.is_primary ? (
            <Badge variant="success">{t("profiles.scriptActive")}</Badge>
          ) : (
            <span className="pf-table__muted">{t("common.dash")}</span>
          )}
        </td>
        <td>
          <Badge variant={isAudit ? "info" : "warning"} literal>
            {formatExecutionType(script.execution_type)}
          </Badge>
        </td>
        <td className="pf-table__mono">
          <Button variant="link" className="pf-btn--sm" onClick={() => openScriptViewer(script)}>
            {script.script_file}
          </Button>
        </td>
        {isAudit ? <td>{script.description || t("common.dash")}</td> : null}
        <td className="pf-table__col-actions">
          <div className="pf-profiles-row-actions">
            {!script.is_primary && total > 1 ? (
              <Button
                variant="link"
                className="pf-btn--sm"
                disabled={primaryScriptMutation.isPending}
                onClick={() => primaryScriptMutation.mutate(script.id)}
              >
                {t("profiles.scriptRunOnly")}
              </Button>
            ) : null}
            <Button variant="secondary" className="pf-btn--sm" onClick={() => openScriptViewer(script)}>
              {t("profiles.editScript")}
            </Button>
            <Button
              variant="danger-secondary"
              className="pf-btn--sm"
              disabled={deleteScriptMutation.isPending}
              onClick={() => handleDeleteScript(script)}
            >
              {t("common.delete")}
            </Button>
          </div>
        </td>
      </tr>
    ));
  };

  const scriptUploadForm = scriptUploadKind ? (
    <div className="pf-import-panel__section" style={{ margin: "1rem" }}>
      <p className="pf-form__hint">
        {scriptUploadKind === "remediation"
          ? t("profiles.uploadRemediationScriptsHint")
          : scriptUploadKind === "remediation_restore"
            ? t("profiles.uploadRemediationRestoreScriptsHint")
            : t("profiles.uploadAuditScriptsHint")}
      </p>
      {scriptUploadKind === "audit" && (
        <div className="pf-form__group">
          <label htmlFor="script-rules-from">{t("profiles.uploadRulesFrom")}</label>
          <select
            id="script-rules-from"
            className="pf-select"
            value={scriptRulesFrom}
            onChange={(event) => setScriptRulesFrom(event.target.value)}
            disabled={uploadScriptsMutation.isPending}
          >
            {(detail.data?.check_scripts ?? []).length === 0 && (
              <option value="">{t("profiles.uploadRulesFromNone")}</option>
            )}
            {(detail.data?.check_scripts ?? []).map((script) => (
              <option key={script.id} value={script.name}>
                {script.name}
              </option>
            ))}
          </select>
          <p className="pf-form__hint">{t("profiles.uploadRulesFromHint")}</p>
        </div>
      )}
      <FileUploadZone
        id="script-variant-files"
        label={t("profiles.uploadScripts")}
        accept=".sh,.py,.ps1"
        formatLabels={[".sh", ".py", ".ps1"]}
        files={scriptUploadFiles}
        onFilesChange={setScriptUploadFiles}
        disabled={uploadScriptsMutation.isPending}
      />
      <div className="pf-form__actions">
        <Button
          onClick={() =>
            uploadScriptsMutation.mutate({
              kind: scriptUploadKind,
              files: scriptUploadFiles,
              rulesFrom: scriptRulesFrom,
            })
          }
          disabled={scriptUploadFiles.length === 0 || uploadScriptsMutation.isPending}
          loading={uploadScriptsMutation.isPending}
        >
          {t("profiles.upload")}
        </Button>
        <Button
          variant="secondary"
          onClick={() => {
            setScriptUploadKind(null);
            setScriptUploadFiles([]);
            setScriptRulesFrom("");
          }}
        >
          {t("common.cancel")}
        </Button>
      </div>
    </div>
  ) : null;

  return (
    <>
      <PageHeader title={t("profiles.title")} description={t("profiles.description")} />

      <Panel
        title={t("profiles.imported")}
        toolbar={
          <Button variant="secondary" className="pf-btn--sm" onClick={() => setShowImport((open) => !open)}>
            {showImport ? t("profiles.hideImport") : t("profiles.importPackage")}
          </Button>
        }
        noPadding
      >
        {showImport && (
          <div className="pf-import-panel">
            <section className="pf-import-panel__section" aria-labelledby="import-package-heading">
              <div className="pf-import-panel__section-head">
                <h3 id="import-package-heading" className="pf-import-panel__section-title">
                  {t("profiles.importPackageSection")}
                </h3>
                <p className="pf-import-panel__section-desc">{t("profiles.uploadPackageHint")}</p>
              </div>

              <FileUploadZone
                id="import-files"
                label={t("profiles.uploadPackage")}
                accept=".zip,.tar,.tar.gz,.tgz,.xml,.xccdf,.json,.sh,.py,.ps1,.yml,.yaml"
                formatLabels={[
                  t("profiles.uploadFormatArchive"),
                  t("profiles.uploadFormatScap"),
                  t("profiles.uploadFormatPackage"),
                  t("profiles.uploadFormatPlaybook"),
                ]}
                files={importFiles}
                onFilesChange={handleImportFilesChange}
                disabled={importMutation.isPending}
                variant="profiles"
              />
            </section>

            <section
              className="pf-import-panel__section pf-import-panel__section--requirements"
              aria-label={t("profiles.packageStructureTitle")}
            >
              <div className="pf-import-panel__section-head">
                <h3 className="pf-import-panel__section-title">{t("profiles.packageStructureTitle")}</h3>
              </div>
              <div className="pf-import-panel__requirements">
                <div className="pf-import-panel__req-row">
                  <span className="pf-import-panel__req-label">{t("profiles.packageStructureRequired")}</span>
                  <div className="pf-import-panel__chips">
                    <span className="pf-import-panel__chip" title={t("profiles.packageFileDescription")}>
                      description.json
                    </span>
                    <span className="pf-import-panel__chip" title={t("profiles.packageFileRules")}>
                      profile_rules.json
                    </span>
                    <span className="pf-import-panel__chip" title={t("profiles.packageFileScript")}>
                      *.sh / *.py / *.ps1
                    </span>
                  </div>
                </div>
                <div className="pf-import-panel__req-row">
                  <span className="pf-import-panel__req-label">{t("profiles.packageStructureOptional")}</span>
                  <div className="pf-import-panel__chips">
                    <span
                      className="pf-import-panel__chip pf-import-panel__chip--muted"
                      title={t("profiles.packageFileRemediation")}
                    >
                      *_remediation*
                    </span>
                    <span
                      className="pf-import-panel__chip pf-import-panel__chip--muted"
                      title={t("profiles.packageFileCompliancePlaybook")}
                    >
                      *_compliance.yml
                    </span>
                    <span
                      className="pf-import-panel__chip pf-import-panel__chip--muted"
                      title={t("profiles.packageFileVariables")}
                    >
                      variables.json
                    </span>
                  </div>
                </div>
              </div>
            </section>

            {scapProfiles.length > 0 && (
              <section className="pf-import-panel__section" aria-labelledby="import-options-heading">
                <div className="pf-import-panel__section-head">
                  <h3 id="import-options-heading" className="pf-import-panel__section-title">
                    {t("profiles.importOptionsSection")}
                  </h3>
                </div>

                <div className="pf-import-panel__fields">
                  <div className="pf-form__group">
                    <label htmlFor="scap-profile-select">{t("profiles.scapProfileSelect")}</label>
                    <select
                      id="scap-profile-select"
                      className="pf-select"
                      value={selectedScapProfileId}
                      onChange={(event) => setSelectedScapProfileId(event.target.value)}
                      disabled={importMutation.isPending}
                    >
                      <option value="">{t("profiles.scapProfileDefault")}</option>
                      {scapProfiles.map((profile) => (
                        <option key={profile.profile_id} value={profile.profile_id}>
                          {profile.title} ({t(`profiles.profileFamily.${profile.profile_family}`)})
                        </option>
                      ))}
                    </select>
                    <p className="pf-form__hint">{t("profiles.scapProfileHint")}</p>
                  </div>
                </div>
              </section>
            )}

            <div className="pf-import-panel__footer">
              <div className="pf-form__actions pf-import-panel__actions">
                <Button
                  onClick={() =>
                    importMutation.mutate({
                      files: importFiles,
                      scapProfileId: selectedScapProfileId || undefined,
                    })
                  }
                  disabled={!canImport || importMutation.isPending}
                  loading={importMutation.isPending}
                >
                  {importMutation.isPending ? t("profiles.importing") : t("profiles.import")}
                </Button>
                <Button variant="secondary" onClick={() => setShowImport(false)}>
                  {t("common.cancel")}
                </Button>
              </div>

              {importMutation.isError && (
                <div className="pf-alert pf-alert--error">{(importMutation.error as Error).message}</div>
              )}
              {importMutation.isSuccess && (
                <div className="pf-alert pf-alert--success">{t("profiles.importSuccess")}</div>
              )}
            </div>
          </div>
        )}

        {profiles.isLoading ? (
          <Spinner />
        ) : profiles.data?.length === 0 ? (
          <EmptyState title={t("profiles.noneImported")} description={t("profiles.noneImportedDesc")} />
        ) : (
          <>
            <div className="pf-filters pf-filters--profiles">
              <div className="pf-filters__grid pf-filters__grid--profiles">
                <div className="pf-filters__group">
                  <label htmlFor="profiles-filter-name">{t("common.name")}</label>
                  <input
                    id="profiles-filter-name"
                    className="pf-input"
                    type="search"
                    value={filterName}
                    onChange={(event) => setFilterName(event.target.value)}
                    placeholder={t("profiles.filterNamePlaceholder")}
                  />
                </div>
                <div className="pf-filters__group">
                  <label htmlFor="profiles-filter-category">{t("profiles.category").replace(" *", "")}</label>
                  <select
                    id="profiles-filter-category"
                    className="pf-select"
                    value={filterCategory}
                    onChange={(event) => setFilterCategory(event.target.value)}
                  >
                    <option value="all">{t("profiles.allCategories")}</option>
                    {categoryOptions.map((name) => (
                      <option key={name} value={name}>
                        {name}
                      </option>
                    ))}
                  </select>
                </div>
                <div className="pf-filters__group">
                  <label htmlFor="profiles-filter-version">{t("profiles.version")}</label>
                  <input
                    id="profiles-filter-version"
                    className="pf-input"
                    type="search"
                    value={filterVersion}
                    onChange={(event) => setFilterVersion(event.target.value)}
                    placeholder={t("profiles.filterVersionPlaceholder")}
                  />
                </div>
                <div className="pf-filters__group">
                  <label htmlFor="profiles-filter-status">{t("common.status")}</label>
                  <select
                    id="profiles-filter-status"
                    className="pf-select"
                    value={filterStatus}
                    onChange={(event) =>
                      setFilterStatus(event.target.value as "all" | "active" | "inactive")
                    }
                  >
                    <option value="all">{t("profiles.allStatuses")}</option>
                    <option value="active">{t("common.active")}</option>
                    <option value="inactive">{t("common.inactive")}</option>
                  </select>
                </div>
              </div>

              <div className="pf-profiles-imported__toolbar">
                <div className="pf-profiles-imported__toolbar-start">
                  {canOperate && filteredProfiles.length > 0 && (
                    <Button
                      variant="secondary"
                      className="pf-btn--sm"
                      disabled={bulkPending}
                      onClick={toggleSelectAllFiltered}
                    >
                      {filteredProfiles.every((std) => selectedProfileIds.has(std.id))
                        ? t("profiles.catalogClearSelection")
                        : t("profiles.selectAllFiltered")}
                    </Button>
                  )}
                  <p className="pf-profiles-imported__meta">
                    {canOperate && filteredProfiles.length > 0 ? (
                      <>
                        <span>{t("hostSelection.selected", { count: selectedProfileIds.size })}</span>
                        <span className="pf-profiles-imported__meta-sep" aria-hidden="true">
                          ·
                        </span>
                      </>
                    ) : null}
                    <span>
                      {hasActiveFilters
                        ? t("profiles.filterResultsActive", {
                            count: filteredProfiles.length,
                            total: profiles.data?.length ?? 0,
                          })
                        : t("profiles.filterShown", {
                            count: filteredProfiles.length,
                            total: profiles.data?.length ?? 0,
                          })}
                    </span>
                  </p>
                </div>

                <div className="pf-profiles-imported__toolbar-end">
                  {hasActiveFilters && (
                    <Button variant="secondary" className="pf-btn--sm" onClick={clearFilters}>
                      {t("profiles.clearFilters")}
                    </Button>
                  )}
                  {canOperate && filteredProfiles.length > 0 && (
                    <div className="pf-profiles-imported__bulk-group" role="group" aria-label={t("profiles.imported")}>
                      <Button
                        variant="secondary"
                        className="pf-btn--sm"
                        disabled={selectedProfileIds.size === 0 || bulkPending}
                        onClick={() => runBulkAction("enable")}
                      >
                        {t("profiles.bulkEnable")}
                      </Button>
                      <Button
                        variant="secondary"
                        className="pf-btn--sm"
                        disabled={selectedProfileIds.size === 0 || bulkPending}
                        onClick={() => runBulkAction("disable")}
                      >
                        {t("profiles.bulkDisable")}
                      </Button>
                      <Button
                        variant="secondary"
                        className="pf-btn--sm"
                        disabled={selectedProfileIds.size === 0 || bulkPending}
                        onClick={() => runBulkAction("sync")}
                      >
                        {t("profiles.bulkSync")}
                      </Button>
                      <Button
                        variant="danger-secondary"
                        className="pf-btn--sm"
                        disabled={selectedProfileIds.size === 0 || bulkPending}
                        onClick={() => runBulkAction("delete")}
                      >
                        {t("profiles.bulkDelete")}
                      </Button>
                    </div>
                  )}
                </div>
              </div>
            </div>

            {filteredProfiles.length === 0 ? (
              <EmptyState
                title={t("profiles.noFilterResults")}
                description={t("profiles.noFilterResultsDesc")}
              />
            ) : (
              <div className="pf-table-wrap">
                <table className="pf-table pf-profiles-imported-table">
                  <thead>
                    <tr>
                      {canOperate && (
                        <th scope="col" className="pf-profiles-imported-table__check" aria-label={t("profiles.catalogSelectColumn")} />
                      )}
                      <th className="pf-profiles-imported-table__name">{t("common.name")}</th>
                      <th className="pf-profiles-imported-table__category">{t("profiles.category").replace(" *", "")}</th>
                      <th className="pf-profiles-imported-table__version-col">{t("profiles.version")}</th>
                      <th className="pf-profiles-imported-table__source">{t("profiles.sourceFormat")}</th>
                      <th className="pf-profiles-imported-table__status">{t("common.status")}</th>
                      <th className="pf-profiles-imported-table__actions" scope="col">
                        {t("common.actions")}
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredProfiles.map((std) => (
                      <tr
                        key={std.id}
                        className={`pf-table__row--clickable${std.id === activeProfileId ? " pf-table__row--selected" : ""}`}
                        onClick={() => selectProfile(std.id)}
                      >
                        {canOperate && (
                          <td className="pf-profiles-imported-table__check" onClick={(e) => e.stopPropagation()}>
                            <input
                              type="checkbox"
                              className="pf-checkbox-control"
                              checked={selectedProfileIds.has(std.id)}
                              disabled={bulkPending}
                              onChange={() => toggleProfileSelection(std.id)}
                              aria-label={t("profiles.catalogSelect", { name: std.profile_name })}
                            />
                          </td>
                        )}
                        <td className="pf-profiles-imported-table__name">
                          <span className="pf-profiles-imported-table__name-text" title={std.profile_name}>
                            {std.profile_name}
                          </span>
                        </td>
                        <td className="pf-profiles-imported-table__category">
                          <span
                            className="pf-profiles-imported-table__category-text"
                            title={std.category_name ?? undefined}
                          >
                            {std.category_name ?? t("common.dash")}
                          </span>
                        </td>
                        <td className="pf-profiles-imported-table__version-col">
                          <div className="pf-profiles-imported-table__version">
                            <span className="pf-profiles-imported-table__version-value">{std.version}</span>
                            {std.needs_update ? (
                              <Badge variant="warning">{t("profiles.catalogUpdateAvailable")}</Badge>
                            ) : null}
                          </div>
                        </td>
                        <td className="pf-profiles-imported-table__source">
                          <Badge variant={std.source_format === "xccdf" ? "info" : "neutral"} literal>
                            {std.source_format === "xccdf"
                              ? t("profiles.sourceFormatXccdf")
                              : t("profiles.sourceFormatCustom")}
                          </Badge>
                        </td>
                        <td className="pf-profiles-imported-table__status">
                          <Badge variant={std.is_active ? "success" : "danger"}>
                            {std.is_active ? t("common.active") : t("common.inactive")}
                          </Badge>
                        </td>
                        <td className="pf-profiles-imported-table__actions" onClick={(e) => e.stopPropagation()}>
                          <div className="pf-profiles-row-actions">
                            <Button variant="secondary" className="pf-btn--sm" onClick={() => selectProfile(std.id)}>
                              {t("common.open")}
                            </Button>
                            <Button
                              variant="danger-secondary"
                              className="pf-btn--sm"
                              onClick={() => handleDelete(std.id, std.profile_name)}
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
            )}
          </>
        )}
        {deleteMutation.isError && (
          <div className="pf-alert pf-alert--error" style={{ margin: "1rem" }}>
            {(deleteMutation.error as Error).message}
          </div>
        )}
      </Panel>

      <Panel
        title={t("profiles.catalogTitle")}
        toolbar={
          <Button variant="link" className="pf-btn--sm" onClick={() => setShowCatalog((open) => !open)}>
            {showCatalog ? t("profiles.hideCatalog") : t("profiles.showCatalog")}
          </Button>
        }
        noPadding
      >
        {showCatalog ? (
          <ProfilesCatalogPanel />
        ) : (
          <div className="pf-profiles-catalog pf-profiles-catalog--dormant">
            <p className="pf-profiles-catalog__hint">{t("profiles.catalogHint")}</p>
            <Button variant="secondary" className="pf-btn--sm" onClick={() => setShowCatalog(true)}>
              {t("profiles.showCatalog")}
            </Button>
          </div>
        )}
      </Panel>

      {!activeProfileId && (filteredProfiles.length ?? 0) > 0 && (
        <Panel title={t("profiles.detail")}>
          <EmptyState title={t("profiles.selectProfile")} description={t("profiles.selectProfileDesc")} />
        </Panel>
      )}

      {activeProfileId && (
        <Panel
          ref={detailPanelRef}
          title={t("profiles.detailTitle", { name: selectedProfile?.profile_name ?? activeProfileId })}
        >
          {detail.isLoading && <Spinner />}
          {detail.isError && (
            <div className="pf-alert pf-alert--error">{(detail.error as Error).message}</div>
          )}

          {detail.data && (
            <div className="pf-profile-detail">
              {detail.data.summary ? (
                <p className="pf-profile-detail__summary">{detail.data.summary}</p>
              ) : null}

              <dl className="pf-profile-detail__meta">
                <div className="pf-profile-detail__meta-item">
                  <dt>{t("profiles.category").replace(" *", "")}</dt>
                  <dd>{detail.data.category_name ?? t("common.dash")}</dd>
                </div>
                <div className="pf-profile-detail__meta-item">
                  <dt>{t("profiles.version")}</dt>
                  <dd>{detail.data.version}</dd>
                </div>
                <div className="pf-profile-detail__meta-item">
                  <dt>{t("common.status")}</dt>
                  <dd>
                    <Badge variant={detail.data.is_active ? "success" : "danger"}>
                      {detail.data.is_active ? t("common.active") : t("common.inactive")}
                    </Badge>
                  </dd>
                </div>
                <div className="pf-profile-detail__meta-item">
                  <dt>{t("profiles.sourceFormat")}</dt>
                  <dd>
                    <Badge variant={detail.data.source_format === "xccdf" ? "info" : "neutral"} literal>
                      {detail.data.source_format === "xccdf"
                        ? t("profiles.sourceFormatXccdf")
                        : t("profiles.sourceFormatCustom")}
                    </Badge>
                  </dd>
                </div>
              </dl>

              <section className="pf-profile-detail__checks" aria-label={t("profiles.detailChecksTitle")}>
                <h4 className="pf-profile-detail__checks-title">{t("profiles.detailChecksTitle")}</h4>
                {profileRules.isLoading ? (
                  <Spinner />
                ) : profileRules.isError ? (
                  <div className="pf-alert pf-alert--error">
                    {(profileRules.error as Error).message}
                  </div>
                ) : (
                  <div className="pf-stat-grid pf-profile-detail__stats">
                    <StatTile
                      label={t("profiles.detailChecksTotal")}
                      value={ruleSeverityStats.total}
                    />
                    <StatTile
                      label={t("profiles.detailSeverityHigh")}
                      value={ruleSeverityStats.high}
                      variant="danger"
                    />
                    <StatTile
                      label={t("profiles.detailSeverityMedium")}
                      value={ruleSeverityStats.medium}
                      variant="warning"
                    />
                    <StatTile
                      label={t("profiles.detailSeverityLow")}
                      value={ruleSeverityStats.low}
                      variant="info"
                    />
                    {ruleSeverityStats.other > 0 ? (
                      <StatTile
                        label={t("profiles.detailSeverityOther")}
                        value={ruleSeverityStats.other}
                      />
                    ) : null}
                  </div>
                )}
              </section>
            </div>
          )}
        </Panel>
      )}

      {activeProfileId && (
        <Panel
          className="pf-profile-rules__panel"
          title={t("profiles.checkItems")}
          toolbar={
            <div className="pf-profile-rules__toolbar">
              {detail.data?.version ? (
                <span className="pf-profile-rules__version" title={t("profiles.version")}>
                  <span className="pf-profile-rules__version-label">{t("profiles.version")}</span>
                  <span className="pf-profile-rules__version-value">{detail.data.version}</span>
                </span>
              ) : null}
              <span
                className="pf-profile-rules__version"
                title={t("profiles.requirementsVersionHint")}
              >
                <span className="pf-profile-rules__version-label">
                  {t("profiles.requirementsVersion")}
                </span>
                <span
                  className={`pf-profile-rules__version-value${
                    activeVersion ? "" : " pf-profile-rules__version-value--muted"
                  }`}
                >
                  {activeVersion ? (
                    <>
                      <span className="pf-profile-rules__version-tag">
                        v{activeVersion.number}
                      </span>
                      {activeVersion.label ? (
                        <span className="pf-profile-rules__version-name">
                          {activeVersion.label}
                        </span>
                      ) : null}
                    </>
                  ) : (
                    t("profiles.allChecks")
                  )}
                </span>
              </span>
              {profileRules.data ? (
                <span className="pf-profile-rules__count">
                  {t("profiles.checkItemsCount", { count: profileRules.data.length })}
                </span>
              ) : null}
              <span className="pf-profile-rules__toolbar-sep" aria-hidden="true" />
              <Button
                variant="secondary"
                className="pf-btn--sm pf-profile-rules__changelog-btn"
                onClick={() => setShowVersions(true)}
              >
                {t("profiles.versions")}
              </Button>
              <Button
                variant="secondary"
                className="pf-btn--sm pf-profile-rules__changelog-btn"
                onClick={() => setShowRuleChangelog(true)}
              >
                {t("profiles.ruleChangelogShow")}
              </Button>

              {canOperate && !selectionMode ? (
                <Button
                  className="pf-btn--sm"
                  onClick={startVersionSelection}
                  disabled={profileVersions.isLoading}
                >
                  {t("profiles.createVersionAction")}
                </Button>
              ) : null}
            </div>
          }
          noPadding
        >
          {profileRules.isLoading && <Spinner />}
          {profileRules.isError && (
            <div className="pf-alert pf-alert--error" style={{ margin: "1rem" }}>
              {(profileRules.error as Error).message}
            </div>
          )}
          {profileRules.data && profileRules.data.length === 0 && !profileRules.isLoading && (
            <p className="pf-table__muted" style={{ padding: "1rem" }}>
              {t("profiles.noCheckItems")}
            </p>
          )}
          {profileRules.data && profileRules.data.length > 0 && (
            <>
              {selectionMode ? (
                <div className="pf-profile-rules__editor">
                  <label className="pf-checkbox pf-profile-rules__master">
                    <input
                      ref={selectAllRef}
                      type="checkbox"
                      className="pf-checkbox-control"
                      checked={allVisibleSelected}
                      onChange={() =>
                        allVisibleSelected ? clearAllRequirements() : selectAllRequirements()
                      }
                      aria-label={
                        allVisibleSelected
                          ? t("profiles.checksClearAll")
                          : t("profiles.checksSelectAll")
                      }
                    />
                    <span>
                      {t("profiles.checksSelected", {
                        selected: selectedVisibleCount,
                        total: profileRules.data.length,
                      })}
                    </span>
                  </label>
                  <input
                    className="pf-input pf-profile-rules__editor-name"
                    placeholder={t("profiles.versionLabel")}
                    aria-label={t("profiles.versionLabel")}
                    maxLength={128}
                    value={versionLabelDraft}
                    onChange={(event) => setVersionLabelDraft(event.target.value)}
                  />
                  <label className="pf-checkbox pf-profile-rules__editor-active">
                    <input
                      type="checkbox"
                      className="pf-checkbox-control"
                      checked={versionActivateDraft}
                      onChange={(event) => setVersionActivateDraft(event.target.checked)}
                    />
                    <span>{t("profiles.versionMakeActive")}</span>
                  </label>
                  {selectionDirty ? (
                    <span className="pf-profile-rules__editor-dirty">
                      {t("profiles.checksChanged")}
                    </span>
                  ) : null}
                  <div className="pf-profile-rules__editor-actions">
                    <Button
                      variant="secondary"
                      className="pf-btn--sm"
                      onClick={cancelVersionSelection}
                    >
                      {t("common.cancel")}
                    </Button>
                    <Button
                      className="pf-btn--sm"
                      onClick={() => createVersionMutation.mutate()}
                      loading={createVersionMutation.isPending}
                      disabled={selectedVisibleCount === 0}
                    >
                      {t("profiles.createVersion")}
                    </Button>
                  </div>
                </div>
              ) : null}
              <div className="pf-profile-rules">
              {profileRules.data.map((rule, index) => {
                const ruleKey = profileRuleKey(rule, index);
                const expanded = expandedRuleKey === ruleKey;
                const editing = editingRuleKey === ruleKey;
                const displayNumber = rule.num?.trim() || String(index + 1);
                const hasDetails = hasProfileRuleMetadata(rule);
                const canExpand = hasDetails || canOperate;
                const displayName = profileRuleDisplayName(rule);
                const selected = selectedRequirementIds.has(rule.requirement_id);
                const rowVariables = selectionMode
                  ? variablesForRule(variablesByRule, rule.requirement_id)
                  : [];

                return (
                  <div
                    key={ruleKey}
                    className={`pf-profile-rule${
                      selectionMode && !selected ? " pf-profile-rule--excluded" : ""
                    }${expanded ? " pf-profile-rule--expanded" : ""}${
                      editing ? " pf-profile-rule--editing" : ""
                    }`}
                  >
                    <div className="pf-profile-rule__head">
                      {selectionMode ? (
                        <label className="pf-profile-rule__pick">
                          <input
                            type="checkbox"
                            className="pf-checkbox-control"
                            checked={selected}
                            onChange={() => toggleRequirement(rule.requirement_id)}
                            aria-label={t("profiles.pickCheck", { name: displayName })}
                          />
                        </label>
                      ) : null}
                      <button
                        type="button"
                        className="pf-profile-rule__toggle pf-profile-rule__toggle--lead"
                        onClick={() => {
                          if (editing) return;
                          setExpandedRuleKey(expanded ? null : ruleKey);
                        }}
                        aria-expanded={expanded}
                        disabled={!canExpand}
                      >
                      <span className="pf-profile-rule__chevron" aria-hidden />
                      <span className="pf-profile-rule__number">{displayNumber}</span>
                      <span className="pf-profile-rule__title">{displayName}</span>
                      </button>
                      {rowVariables.length > 0 ? (
                        <span className="pf-profile-rule__vars">
                          {rowVariables.map((item) => (
                            <label key={item.name} className="pf-profile-rule__var">
                              <span>{item.name}</span>
                              {item.type === "bool" ? (
                                <input
                                  type="checkbox"
                                  className="pf-checkbox-control"
                                  checked={variableDraft[item.name] === "true"}
                                  title={item.description || item.name}
                                  onClick={(event) => event.stopPropagation()}
                                  onChange={(event) =>
                                    setVariableDraft((current) => ({
                                      ...current,
                                      [item.name]: event.target.checked ? "true" : "false",
                                    }))
                                  }
                                />
                              ) : item.type === "enum" ? (
                                <select
                                  className="pf-select"
                                  value={variableDraft[item.name] ?? ""}
                                  title={item.description || item.name}
                                  onClick={(event) => event.stopPropagation()}
                                  onChange={(event) =>
                                    setVariableDraft((current) => ({
                                      ...current,
                                      [item.name]: event.target.value,
                                    }))
                                  }
                                >
                                  {(item.enum ?? []).map((choice) => (
                                    <option key={choice} value={choice}>
                                      {choice}
                                    </option>
                                  ))}
                                </select>
                              ) : (
                                <input
                                  className="pf-input"
                                  type={item.type === "int" ? "number" : "text"}
                                  min={item.min ?? undefined}
                                  max={item.max ?? undefined}
                                  value={variableDraft[item.name] ?? ""}
                                  title={item.description || item.name}
                                  aria-label={item.name}
                                  onClick={(event) => event.stopPropagation()}
                                  onChange={(event) =>
                                    setVariableDraft((current) => ({
                                      ...current,
                                      [item.name]: event.target.value,
                                    }))
                                  }
                                />
                              )}
                            </label>
                          ))}
                        </span>
                      ) : null}
                      {(rule.requirement_id && rule.requirement_id !== displayName) ||
                      rule.criticality?.trim() ? (
                        <span className="pf-profile-rule__tags">
                          {rule.requirement_id && rule.requirement_id !== displayName ? (
                            <span className="pf-profile-rule__id pf-table__mono">
                              {rule.requirement_id}
                            </span>
                          ) : null}
                          <ProfileRuleSeverityChip rule={rule} />
                        </span>
                      ) : null}
                    </div>
                    {expanded && canExpand && (
                      <div className="pf-profile-rule__body">
                        {editing && ruleDraft ? (
                          <div className="pf-profile-rule__editor">
                            <div className="pf-profile-rule__editor-head">
                              <div className="pf-profile-rule__editor-head-text">
                                <p className="pf-profile-rule__editor-kicker">{t("profiles.ruleEditing")}</p>
                                <p className="pf-profile-rule__editor-id pf-table__mono">
                                  {rule.requirement_id}
                                </p>
                              </div>
                              <div className="pf-profile-rule__editor-actions">
                                <Button
                                  variant="secondary"
                                  className="pf-btn--sm"
                                  onClick={() => {
                                    setEditingRuleKey(null);
                                    setRuleDraft(null);
                                  }}
                                  disabled={saveRuleMutation.isPending}
                                >
                                  {t("profiles.cancelEditRule")}
                                </Button>
                                <Button
                                  variant="primary"
                                  className="pf-btn--sm"
                                  loading={saveRuleMutation.isPending}
                                  onClick={() => {
                                    if (!ruleDraft) return;
                                    saveRuleMutation.mutate({
                                      requirementId: rule.requirement_id,
                                      data: {
                                        title: ruleDraft.title ?? "",
                                        explanation: ruleDraft.explanation ?? "",
                                        impact: ruleDraft.impact ?? "",
                                        scope: ruleDraft.scope ?? "",
                                        backup_paths: ruleDraft.backup_paths ?? "",
                                        remediation_risk: ruleDraft.remediation_risk ?? null,
                                      },
                                    });
                                  }}
                                >
                                  {t("profiles.saveRule")}
                                </Button>
                              </div>
                            </div>
                            <div className="pf-profile-rule__editor-fields">
                              <div className="pf-profile-rule__field">
                                <label htmlFor={`rule-summary-${ruleKey}`}>{t("profiles.ruleSummary")}</label>
                                <input
                                  id={`rule-summary-${ruleKey}`}
                                  value={ruleDraft.title ?? ""}
                                  onChange={(event) =>
                                    setRuleDraft((prev) =>
                                      prev ? { ...prev, title: event.target.value } : prev
                                    )
                                  }
                                />
                              </div>
                              <div className="pf-profile-rule__field">
                                <label htmlFor={`rule-description-${ruleKey}`}>
                                  {t("profiles.ruleDescription")}
                                </label>
                                <textarea
                                  id={`rule-description-${ruleKey}`}
                                  rows={5}
                                  value={ruleDraft.explanation ?? ""}
                                  onChange={(event) =>
                                    setRuleDraft((prev) =>
                                      prev ? { ...prev, explanation: event.target.value } : prev
                                    )
                                  }
                                />
                              </div>
                              <div className="pf-profile-rule__field-grid">
                                <div className="pf-profile-rule__field pf-profile-rule__field--risk">
                                  <label htmlFor={`rule-risk-${ruleKey}`}>{t("profiles.ruleRisk")}</label>
                                  <textarea
                                    id={`rule-risk-${ruleKey}`}
                                    rows={4}
                                    value={ruleDraft.impact ?? ""}
                                    onChange={(event) =>
                                      setRuleDraft((prev) =>
                                        prev ? { ...prev, impact: event.target.value } : prev
                                      )
                                    }
                                  />
                                </div>
                                <div className="pf-profile-rule__field pf-profile-rule__field--location">
                                  <label htmlFor={`rule-location-${ruleKey}`}>
                                    {t("profiles.ruleLocation")}
                                  </label>
                                  <textarea
                                    id={`rule-location-${ruleKey}`}
                                    rows={4}
                                    value={ruleDraft.scope ?? ""}
                                    onChange={(event) =>
                                      setRuleDraft((prev) =>
                                        prev ? { ...prev, scope: event.target.value } : prev
                                      )
                                    }
                                  />
                                </div>
                              </div>
                              <div className="pf-profile-rule__field-grid pf-profile-rule__field-grid--inputs">
                                <div className="pf-profile-rule__field pf-profile-rule__field--paths">
                                  <label htmlFor={`rule-backup-paths-${ruleKey}`}>
                                    {t("profiles.ruleBackupPaths")}
                                  </label>
                                  <textarea
                                    id={`rule-backup-paths-${ruleKey}`}
                                    rows={4}
                                    value={ruleDraft.backup_paths ?? ""}
                                    onChange={(event) =>
                                      setRuleDraft((prev) =>
                                        prev ? { ...prev, backup_paths: event.target.value } : prev
                                      )
                                    }
                                  />
                                  <p className="pf-form__hint">{t("profiles.ruleBackupPathsHint")}</p>
                                </div>
                                <div className="pf-profile-rule__field">
                                  <label id={`rule-remediation-risk-label-${ruleKey}`}>
                                    {t("profiles.ruleRemediationRisk")}
                                  </label>
                                  <div
                                    className="pf-segmented pf-rule-impact"
                                    role="radiogroup"
                                    aria-label={t("profiles.ruleRemediationRisk")}
                                  >
                                    {REMEDIATION_IMPACT_OPTIONS.map((option) => {
                                      const active = (ruleDraft.remediation_risk ?? "") === option.value;
                                      return (
                                        <button
                                          key={option.value || "unset"}
                                          type="button"
                                          role="radio"
                                          aria-checked={active}
                                          className={`pf-segmented__option pf-rule-impact__option pf-rule-impact__option--${option.value || "unset"}${active ? " is-active" : ""}`}
                                          onClick={() =>
                                            setRuleDraft((prev) =>
                                              prev
                                                ? { ...prev, remediation_risk: option.value || null }
                                                : prev
                                            )
                                          }
                                        >
                                          <span className="pf-rule-impact__dot" aria-hidden />
                                          {t(option.labelKey)}
                                        </button>
                                      );
                                    })}
                                  </div>
                                  <p className="pf-form__hint">{t("profiles.ruleRemediationRiskHint")}</p>
                                </div>
                              </div>
                            </div>
                          </div>
                        ) : (
                          <ProfileRuleMetadata
                            rule={rule}
                            toolbar={
                              <div className="pf-profile-rule__meta-toolbar">
                                <div className="pf-profile-rule__meta-tags">
                                  <span className="pf-profile-rule__meta-kicker">
                                    {rule.requirement_id}
                                  </span>
                                  <ProfileRuleSeverityChip rule={rule} />
                                  <ProfileRuleRemediationRiskChip rule={rule} />
                                </div>
                                {canOperate ? (
                                  <Button
                                    variant="secondary"
                                    className="pf-btn--sm pf-profile-rule__edit-btn"
                                    onClick={() => {
                                      setEditingRuleKey(ruleKey);
                                      setRuleDraft(ruleEditDraft(rule));
                                    }}
                                  >
                                    {t("profiles.editRule")}
                                  </Button>
                                ) : null}
                              </div>
                            }
                            labels={{
                              description: t("profiles.ruleDescription"),
                              risk: t("profiles.ruleRisk"),
                              location: t("profiles.ruleLocation"),
                              backupPaths: t("profiles.ruleBackupPaths"),
                              scapRuleId: t("profiles.scapRuleId"),
                            }}
                          />
                        )}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
            </>
          )}
        </Panel>
      )}

      {activeProfileId && showRuleChangelog && (
        <div
          className="pf-modal pf-modal--changelog"
          role="presentation"
          onClick={() => setShowRuleChangelog(false)}
        >
          <div
            className="pf-modal__panel pf-modal__panel--changelog"
            role="dialog"
            aria-modal="true"
            aria-labelledby="profile-rule-changelog-title"
            onClick={(event) => event.stopPropagation()}
          >
            <div className="pf-modal__header">
              <div>
                <h3 id="profile-rule-changelog-title" className="pf-modal__title">
                  {t("profiles.ruleChangelog")}
                </h3>
                <p className="pf-modal__subtitle">
                  {t("profiles.ruleChangelogSubtitle")}
                  {detail.data?.version
                    ? ` · ${t("profiles.ruleVersionLabel", { version: detail.data.version })}`
                    : ""}
                </p>
              </div>
              <Button
                variant="secondary"
                className="pf-btn--sm"
                onClick={() => setShowRuleChangelog(false)}
              >
                {t("profiles.close")}
              </Button>
            </div>

            {ruleChangelog.isLoading && <Spinner />}
            {ruleChangelog.isError && (
              <div className="pf-alert pf-alert--error">
                {(ruleChangelog.error as Error).message}
              </div>
            )}
            {ruleChangelog.data && ruleChangelog.data.length === 0 && !ruleChangelog.isLoading && (
              <p className="pf-profile-rule-changelog__empty">{t("profiles.ruleChangelogEmpty")}</p>
            )}
            {ruleChangelog.data && ruleChangelog.data.length > 0 && (
              <div className="pf-profile-rule-changelog">
                {groupChangelogByVersion(ruleChangelog.data).map((group) => (
                  <section key={group.version} className="pf-profile-rule-changelog__group">
                    <header className="pf-profile-rule-changelog__group-head">
                      <span className="pf-profile-rule-changelog__version">
                        {t("profiles.ruleChangelogVersion", { version: group.version })}
                      </span>
                      <span className="pf-profile-rule-changelog__group-count">
                        {group.entries.length}
                      </span>
                    </header>
                    <div className="pf-profile-rule-changelog__group-body">
                      {group.entries.map((entry) => (
                        <article key={entry.id} className="pf-profile-rule-changelog__entry">
                          <div className="pf-profile-rule-changelog__head">
                            <span className="pf-profile-rule-changelog__req">{entry.requirement_id}</span>
                            <span className="pf-profile-rule-changelog__meta">
                              {formatChangelogAt(entry.at)}
                              {entry.actor ? ` · ${entry.actor}` : ""}
                              {entry.profile_version_before &&
                              entry.profile_version_after &&
                              entry.profile_version_before !== entry.profile_version_after
                                ? ` · ${t("profiles.ruleVersionBump", {
                                    from: entry.profile_version_before,
                                    to: entry.profile_version_after,
                                  })}`
                                : ""}
                            </span>
                          </div>
                          <ul className="pf-profile-rule-changelog__changes">
                            {Object.entries(entry.changes).map(([field, change]) => (
                              <li key={field} className="pf-profile-rule-changelog__change">
                                <span className="pf-profile-rule-changelog__field">
                                  {t(
                                    `profiles.${
                                      RULE_FIELD_LABELS[field as keyof typeof RULE_FIELD_LABELS] ??
                                      field
                                    }`
                                  )}
                                </span>
                                <div className="pf-profile-rule-changelog__diff">
                                  <span className="pf-profile-rule-changelog__from">
                                    {change.from || t("common.dash")}
                                  </span>
                                  <span className="pf-profile-rule-changelog__arrow" aria-hidden>
                                    →
                                  </span>
                                  <span className="pf-profile-rule-changelog__to">
                                    {change.to || t("common.dash")}
                                  </span>
                                </div>
                              </li>
                            ))}
                          </ul>
                        </article>
                      ))}
                    </div>
                  </section>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {activeProfileId && showVersions && (
        <div
          className="pf-modal pf-modal--versions"
          role="presentation"
          onClick={() => setShowVersions(false)}
        >
          <div
            className="pf-modal__panel pf-modal__panel--versions"
            role="dialog"
            aria-modal="true"
            aria-labelledby="profile-versions-title"
            onClick={(event) => event.stopPropagation()}
          >
            <div className="pf-modal__header">
              <div>
                <h3 id="profile-versions-title" className="pf-modal__title">
                  {t("profiles.versions")}
                </h3>
                <p className="pf-modal__subtitle">{t("profiles.requirementsVersionHint")}</p>
              </div>
              <Button
                variant="secondary"
                className="pf-btn--sm"
                onClick={() => setShowVersions(false)}
              >
                {t("profiles.close")}
              </Button>
            </div>

            {(profileVersions.data ?? []).length === 0 ? (
              <div className="pf-profile-versions__empty">
                <span className="pf-profile-versions__empty-icon" aria-hidden>
                  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6">
                    <path d="M4 7.5 12 3l8 4.5-8 4.5-8-4.5Z" />
                    <path d="m4 12 8 4.5 8-4.5" />
                    <path d="m4 16.5 8 4.5 8-4.5" />
                  </svg>
                </span>
                <p>{t("profiles.versionsEmpty")}</p>
              </div>
            ) : (
              <div className="pf-profile-version-list">
                {(profileVersions.data ?? [])
                  .slice()
                  .reverse()
                  .map((version) => (
                    <article
                      key={version.id}
                      className={`pf-profile-version${
                        version.is_active ? " pf-profile-version--active" : ""
                      }`}
                    >
                      <span className="pf-profile-version__badge">v{version.number}</span>
                      <div className="pf-profile-version__body">
                        <div className="pf-profile-version__head">
                          {version.label ? (
                            <span className="pf-profile-version__label">{version.label}</span>
                          ) : null}
                          {version.is_active ? (
                            <Badge variant="success">{t("profiles.activeVersion")}</Badge>
                          ) : null}
                        </div>
                        <p className="pf-profile-version__meta">
                          {t("profiles.checkItemsCount", { count: version.enabled_count })}
                          {version.created_at ? ` · ${formatChangelogAt(version.created_at)}` : ""}
                          {version.created_by ? ` · ${version.created_by}` : ""}
                        </p>
                      </div>
                      {canOperate ? (
                        <div className="pf-profile-version__actions">
                          <Button
                            variant="secondary"
                            className="pf-btn--sm"
                            onClick={() => loadVersionAsBase(version)}
                          >
                            {t("profiles.useVersionAsBase")}
                          </Button>
                          {!version.is_active ? (
                            <>
                              <Button
                                className="pf-btn--sm"
                                loading={activateVersionMutation.isPending}
                                onClick={() => activateVersionMutation.mutate(version.id)}
                              >
                                {t("profiles.activateVersion")}
                              </Button>
                              <Button
                                variant="danger-secondary"
                                className="pf-btn--sm"
                                loading={deletingVersionId === version.id}
                                disabled={
                                  deletingVersionId !== null && deletingVersionId !== version.id
                                }
                                onClick={() => handleDeleteVersion(version)}
                              >
                                {t("profiles.deleteVersion")}
                              </Button>
                            </>
                          ) : null}
                        </div>
                      ) : null}
                    </article>
                  ))}
              </div>
            )}
          </div>
        </div>
      )}

      {isAdmin && activeProfileId && detail.data && (
        <Panel
          title={t("profiles.checkScripts")}
          toolbar={
            <Button
              variant="secondary"
              className="pf-btn--sm"
              onClick={() => {
                setScriptUploadKind(scriptUploadKind === "audit" ? null : "audit");
                setScriptUploadFiles([]);
                setScriptRulesFrom((detail.data?.check_scripts ?? [])[0]?.name ?? "");
              }}
            >
              {t("profiles.uploadScripts")}
            </Button>
          }
          noPadding
        >
          {scriptUploadKind === "audit" && scriptUploadForm}
          {detail.data.check_scripts.length === 0 ? (
            <p className="pf-table__muted" style={{ padding: "1rem" }}>
              {t("profiles.noCheckScripts")}
            </p>
          ) : (
            <div className="pf-table-wrap">
              <table className="pf-table">
                <thead>
                  <tr>
                    <th>{t("common.id")}</th>
                    <th>{t("common.name")}</th>
                    <th>{t("common.status")}</th>
                    <th>{t("profiles.executionType")}</th>
                    <th>{t("profiles.scriptFile")}</th>
                    <th>{t("profiles.summary")}</th>
                    <th className="pf-table__col-actions">{t("common.actions")}</th>
                  </tr>
                </thead>
                <tbody>{renderScriptRows(detail.data.check_scripts, "audit")}</tbody>
              </table>
            </div>
          )}
        </Panel>
      )}

      {isAdmin && activeProfileId && detail.data && (
        <Panel
          title={t("remediation.remediationScripts")}
          toolbar={
            <Button
              variant="secondary"
              className="pf-btn--sm"
              onClick={() => {
                setScriptUploadKind(scriptUploadKind === "remediation" ? null : "remediation");
                setScriptUploadFiles([]);
              }}
            >
              {t("profiles.uploadScripts")}
            </Button>
          }
          noPadding
        >
          {scriptUploadKind === "remediation" && scriptUploadForm}
          {(detail.data.remediation_scripts?.length ?? 0) === 0 ? (
            <p className="pf-table__muted" style={{ padding: "1rem" }}>
              {t("profiles.noRemediationScripts")}
            </p>
          ) : (
            <div className="pf-table-wrap">
              <table className="pf-table">
                <thead>
                  <tr>
                    <th>{t("common.id")}</th>
                    <th>{t("common.name")}</th>
                    <th>{t("common.status")}</th>
                    <th>{t("profiles.executionType")}</th>
                    <th>{t("profiles.scriptFile")}</th>
                    <th className="pf-table__col-actions">{t("common.actions")}</th>
                  </tr>
                </thead>
                <tbody>{renderScriptRows(detail.data.remediation_scripts ?? [], "remediation")}</tbody>
              </table>
            </div>
          )}
          {(detail.data.remediation_backup_scripts?.length ?? 0) > 0 ? (
            <div className="pf-table-wrap" style={{ marginTop: "1rem" }}>
              <p className="pf-form__hint" style={{ padding: "0.75rem 1rem 0" }}>
                {t("remediation.backupScriptsTitle")}
              </p>
              <table className="pf-table">
                <thead>
                  <tr>
                    <th>{t("common.id")}</th>
                    <th>{t("common.name")}</th>
                    <th>{t("common.status")}</th>
                    <th>{t("profiles.executionType")}</th>
                    <th>{t("profiles.scriptFile")}</th>
                    <th className="pf-table__col-actions">{t("common.actions")}</th>
                  </tr>
                </thead>
                <tbody>
                  {renderScriptRows(detail.data.remediation_backup_scripts ?? [], "remediation")}
                </tbody>
              </table>
            </div>
          ) : null}
        </Panel>
      )}

      {isAdmin && activeProfileId && detail.data && (
        <Panel
          title={t("remediation.restoreScriptsTitle")}
          toolbar={
            <Button
              variant="secondary"
              className="pf-btn--sm"
              onClick={() => {
                setScriptUploadKind(
                  scriptUploadKind === "remediation_restore" ? null : "remediation_restore"
                );
                setScriptUploadFiles([]);
              }}
            >
              {t("profiles.uploadScripts")}
            </Button>
          }
          noPadding
        >
          {scriptUploadKind === "remediation_restore" && scriptUploadForm}
          {(detail.data.remediation_restore_scripts?.length ?? 0) === 0 ? (
            <p className="pf-table__muted" style={{ padding: "1rem" }}>
              {t("profiles.noRemediationRestoreScripts")}
            </p>
          ) : (
            <div className="pf-table-wrap">
              <table className="pf-table">
                <thead>
                  <tr>
                    <th>{t("common.id")}</th>
                    <th>{t("common.name")}</th>
                    <th>{t("common.status")}</th>
                    <th>{t("profiles.executionType")}</th>
                    <th>{t("profiles.scriptFile")}</th>
                    <th className="pf-table__col-actions">{t("common.actions")}</th>
                  </tr>
                </thead>
                <tbody>
                  {renderScriptRows(detail.data.remediation_restore_scripts ?? [], "remediation_restore")}
                </tbody>
              </table>
            </div>
          )}
        </Panel>
      )}

      {isAdmin && viewingScript && (
        <div className="pf-modal pf-modal--script" role="presentation" onClick={closeScriptViewer}>
          <div
            className="pf-modal__panel pf-modal__panel--script"
            role="dialog"
            aria-modal="true"
            aria-label={t("profiles.scriptContent")}
            onClick={(event) => event.stopPropagation()}
          >
            <div className="pf-modal__header">
              <div>
                <h3 className="pf-modal__title">{t("profiles.editScript")}</h3>
                <p className="pf-modal__subtitle">
                  {viewingScript.name}
                  {" · "}
                  <span className="pf-table__mono">{viewingScript.script_file}</span>
                </p>
              </div>
              <div style={{ display: "flex", gap: "0.5rem" }}>
                <Button
                  variant="secondary"
                  className="pf-btn--sm"
                  onClick={() => {
                    setShowScriptHistory((value) => !value);
                    setHistoryDiffId(null);
                  }}
                >
                  {t("profiles.scriptHistory")}
                </Button>
                <Button
                  onClick={() => saveScriptMutation.mutate()}
                  loading={saveScriptMutation.isPending}
                  disabled={!isDirty || scriptContent.isLoading}
                >
                  {saveScriptMutation.isPending ? t("common.saving") : t("profiles.saveScript")}
                </Button>
                <Button variant="secondary" className="pf-btn--sm" onClick={closeScriptViewer}>
                  {t("common.cancel")}
                </Button>
              </div>
            </div>

            {saveStatus === "success" && (
              <div className="pf-alert pf-alert--success">{t("profiles.saveSuccess")}</div>
            )}
            {saveStatus === "error" && (
              <div className="pf-alert pf-alert--error">{t("profiles.saveFailed")}</div>
            )}

            {showScriptHistory && (
              <div className="pf-script-history">
                <div className="pf-script-history__head">
                  {t("profiles.scriptHistory")}
                  {scriptVersions.data && (
                    <Badge variant="info">{scriptVersions.data.versions.length}</Badge>
                  )}
                </div>
                {scriptVersions.isLoading && (
                  <div className="pf-script-history__empty">
                    <Spinner />
                  </div>
                )}
                {scriptVersions.isError && (
                  <div className="pf-alert pf-alert--error" style={{ margin: "0.75rem" }}>
                    {scriptContentErrorMessage(scriptVersions.error as Error, t)}
                  </div>
                )}
                {scriptVersions.data && scriptVersions.data.versions.length === 0 && (
                  <div className="pf-script-history__empty">
                    <EmptyState
                      title={t("profiles.scriptHistoryEmpty")}
                      description={t("profiles.scriptHistoryHint")}
                    />
                  </div>
                )}
                {(scriptVersions.data?.versions ?? []).map((version) => (
                  <div className="pf-script-history__row" key={version.id}>
                    <code className="pf-script-history__hash">{version.sha256.slice(0, 12)}</code>
                    <Badge variant={scriptSourceVariant(version.source)}>
                      {scriptSourceLabel(version.source)}
                    </Badge>
                    {version.sha256 === scriptVersions.data?.current_sha256 && (
                      <Badge variant="success">{t("profiles.scriptHistoryCurrent")}</Badge>
                    )}
                    <span className="pf-script-history__time">
                      {formatChangelogAt(version.created_at)}
                    </span>
                    {version.created_by && (
                      <span className="pf-script-history__user">{version.created_by}</span>
                    )}
                    <Button
                      variant="secondary"
                      className="pf-btn--sm"
                      onClick={() =>
                        setHistoryDiffId(historyDiffId === version.id ? null : version.id)
                      }
                    >
                      {t("profiles.scriptHistoryDiff")}
                    </Button>
                    {historyDiffId === version.id && (
                      <div className="pf-script-history__diff">
                        {versionContent.isLoading && <Spinner />}
                        {versionContent.data && (
                          <div className="pf-script-history__diffbox">
                            <div className="pf-script-history__difftar">
                              <span>
                                {t("profiles.scriptHistoryDiffTitle", {
                                  hash: version.sha256.slice(0, 12),
                                })}
                              </span>
                              <Button className="pf-btn--sm" onClick={restoreHistoryVersion}>
                                {t("profiles.scriptHistoryRestore")}
                              </Button>
                            </div>
                            {historyLines === null || historyLines.length === 0 ? (
                              <div className="pf-script-history__nochanges">
                                {t("profiles.scriptHistoryNoChanges")}
                              </div>
                            ) : (
                              <pre className="pf-aag-diff">
                                {historyLines.map((line, index) => (
                                  <span
                                    key={index}
                                    className={
                                      line.kind === "add"
                                        ? "is-add"
                                        : line.kind === "del"
                                          ? "is-del"
                                          : undefined
                                    }
                                  >
                                    {line.text || " "}
                                  </span>
                                ))}
                              </pre>
                            )}
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}

            {scriptContent.isLoading && <Spinner />}
            {scriptContent.isError && (
              <div className="pf-alert pf-alert--error">
                {scriptContentErrorMessage(scriptContent.error as Error, t)}
              </div>
            )}
            {scriptContent.data && !showScriptHistory && (
              <div className="pf-modal__editor pf-modal__editor--script">
                <MonacoEditor
                  height="calc(100dvh - 10.5rem)"
                  language={scriptEditorLanguage(viewingScript.execution_type)}
                  theme="vs-dark"
                  value={editedContent}
                  onChange={(value) => {
                    setEditedContent(value ?? "");
                    setIsDirty(true);
                    setSaveStatus(null);
                  }}
                  options={{
                    ...monacoEditorOptionsForViewport(isMobile),
                  }}
                />
              </div>
            )}
          </div>
        </div>
      )}
    </>
  );
}
