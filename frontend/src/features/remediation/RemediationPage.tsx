import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import "../../components/table-filters.css";
import { useUnsavedChanges } from "../../hooks/useUnsavedChanges";
import { useEffect, useMemo, useRef, useState } from "react";
import { Navigate, useSearchParams } from "react-router-dom";
import {
  api,
  type CheckScript,
  type DynamicHostFilter,
  type RemediationApproval,
  type RemediationImpact,
  type RemediationJob,
} from "../../api/client";
import {
  DynamicHostFilterFields,
  EMPTY_DYNAMIC_FILTER,
  TargetModeToggle,
  type TargetMode,
} from "../../components/DynamicHostFilterFields";
import { useAuth } from "../../auth/AuthProvider";
import { HostPicker } from "../../components/HostPicker";
import { ProfileMultiSelect } from "../../components/ProfileMultiSelect";
import { useHostsByIds } from "../../hooks/useHostsByIds";
import {
  OperationsPageHeader,
  jobMatchesOperationsPlatform,
  operationsScopeForPlatform,
  parseOperationsPlatform,
  profileMatchesOperationsPlatform,
  type OperationsPlatform,
  type OperationsScope,
} from "../../components/OperationsTabs";
import { NetworkRemediationConfigPanel } from "../../components/NetworkRemediationConfigPanel";
import { JobSchedulePicker, useScheduleLabels } from "../../components/JobSchedulePicker";
import { RemediationRunLogs } from "../../components/RemediationRunLogs";
import { ObjectOwnerCell } from "../../components/ObjectOwnerCell";
import { ScriptCodeEditor } from "../../components/ScriptCodeEditor";
import { Badge } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { EmptyState } from "../../components/ui/EmptyState";
import { QueryErrorState } from "../../components/ui/QueryErrorState";
import { IconRemediation } from "../../components/ui/Icons";
import { OpsListExpandFooter } from "../../components/OpsListExpandFooter";
import { Panel } from "../../components/ui/Panel";
import { Spinner } from "../../components/ui/Spinner";
import { useConfirm } from "../../components/ui/ConfirmDialog";
import { useToast } from "../../components/ui/Toast";
import { useTranslation } from "../../i18n/I18nProvider";
import { sliceOpsList, OPS_LIST_MAX } from "../../utils/opsListLimit";
import { RUN_STATUS_KEYS, checkStatusVariant, runStatusLabel, runStatusVariant } from "../../utils/statusVariant";
import { RemediationImpactSummary } from "../../components/RemediationImpactSummary";
import { qk } from "../../api/queryKeys";

import {
  buildCronExpression,
  DEFAULT_SCHEDULE,
  formatScheduleLabel,
  parseCronExpression,
  type ScheduleConfig,
} from "../../utils/jobSchedule";

function parseRemediationEditId(value: string | null): number | null {
  if (!value) return null;
  const id = Number(value);
  return Number.isInteger(id) && id > 0 ? id : null;
}

export function RemediationPage({
  operationsScope: operationsScopeProp,
  platform: platformProp,
}: {
  operationsScope?: OperationsScope;
  platform?: OperationsPlatform;
} = {}) {
  const { t, dateLocale } = useTranslation();
  const { confirm, prompt } = useConfirm();
  const toast = useToast();
  const { isAdmin, canSeeObjectOwners, canExecute, canAccessRemediation, username } = useAuth();
  const scheduleLabels = useScheduleLabels();
  const queryClient = useQueryClient();
  const [searchParams, setSearchParams] = useSearchParams();

  const [name, setName] = useState("");
  const [profileId, setProfileId] = useState<number | "">("");
  const [profileIds, setProfileIds] = useState<number[]>([]);
  const [profileMenuOpen, setProfileMenuOpen] = useState(false);
  const [remediationScriptId, setRemediationScriptId] = useState<number | "">("");
  const [jobType, setJobType] = useState<"ssh" | "winrm" | "python" | "ansible">("ssh");
  const [hostIds, setHostIds] = useState<number[]>([]);
  const [targetMode, setTargetMode] = useState<TargetMode>("hosts");
  const [dynamicFilter, setDynamicFilter] = useState<DynamicHostFilter>(EMPTY_DYNAMIC_FILTER);
  const [isScheduled, setIsScheduled] = useState(false);
  const [canaryEnabled, setCanaryEnabled] = useState(false);
  const [canaryEnvironment, setCanaryEnvironment] = useState("");
  const [canaryPercent, setCanaryPercent] = useState(10);
  const [canaryStopPercent, setCanaryStopPercent] = useState(10);
  const [scheduleConfig, setScheduleConfig] = useState<ScheduleConfig>(DEFAULT_SCHEDULE);
  const [selectedJobId, setSelectedJobId] = useState<number | null>(null);
  const [editingId, setEditingId] = useState<number | null>(null);
  const [, setLastRunId] = useState<number | null>(null);
  const [editorScriptId, setEditorScriptId] = useState<number | null>(null);
  const [editedContent, setEditedContent] = useState("");
  const [isDirty, setIsDirty] = useState(false);
  useUnsavedChanges(isDirty, t("common.unsavedLeave"));
  const [saveStatus, setSaveStatus] = useState<"success" | "error" | null>(null);
  const [changeTicket, setChangeTicket] = useState("");
  const jobFormPanelRef = useRef<HTMLElement>(null);
  const selectedJobPanelRef = useRef<HTMLElement>(null);
  const pendingScrollToJobIdRef = useRef<number | null>(null);

  const urlEditJobId = parseRemediationEditId(searchParams.get("edit"));

  const operationsPlatform: OperationsPlatform =
    platformProp ??
    (operationsScopeProp === "network"
      ? "network"
      : parseOperationsPlatform(searchParams.get("platform"), "linux"));
  const operationsScope = operationsScopeProp ?? operationsScopeForPlatform(operationsPlatform);
  const isNetwork = operationsScope === "network";

  useEffect(() => {
    if (isNetwork) return;
    if (searchParams.get("platform") === operationsPlatform) return;
    const next = new URLSearchParams(searchParams);
    next.set("platform", operationsPlatform);
    setSearchParams(next, { replace: true });
  }, [isNetwork, operationsPlatform, searchParams, setSearchParams]);

  const presetHosts = searchParams.get("hosts");

  useEffect(() => {
    setHostIds([]);
    setProfileId("");
    setProfileIds([]);
    setRemediationScriptId("");
    setSelectedJobId(null);
    if (operationsPlatform === "windows") setJobType("winrm");
    else if (operationsPlatform === "network") setJobType("python");
    else setJobType("ssh");
  }, [operationsPlatform]);

  useEffect(() => {
    if (!presetHosts) return;
    const ids = presetHosts
      .split(",")
      .map((part) => Number(part))
      .filter((id) => Number.isInteger(id) && id > 0);
    if (ids.length > 0) setHostIds(ids);
  }, [presetHosts, operationsPlatform]);

  useEffect(() => {
    if (
      (operationsPlatform === "linux" || operationsPlatform === "unix") &&
      jobType !== "ssh" &&
      jobType !== "ansible"
    ) {
      setJobType("ssh");
    } else if (operationsPlatform === "windows" && jobType !== "winrm" && jobType !== "ansible") {
      setJobType("winrm");
    } else if (operationsPlatform === "network" && jobType !== "python") {
      setJobType("python");
    }
  }, [operationsPlatform, jobType]);

  const jobs = useQuery({
    queryKey: qk.of("remediations", operationsScope),
    queryFn: () => api.remediations(operationsScope),
  });
  const profiles = useQuery({ queryKey: qk.of("profiles"), queryFn: () => api.profiles() });
  const [jobSearch, setJobSearch] = useState("");
  const [jobProfileFilter, setJobProfileFilter] = useState("all");
  const [jobScheduleFilter, setJobScheduleFilter] = useState<"all" | "scheduled" | "manual">("all");
  const [jobsListExpanded, setJobsListExpanded] = useState(false);
  const [runSearch, setRunSearch] = useState("");
  const [runStatusFilter, setRunStatusFilter] = useState("all");
  const [runsListExpanded, setRunsListExpanded] = useState(false);

  const runs = useQuery({
    queryKey: qk.of("remediation-runs", operationsScope, OPS_LIST_MAX),
    queryFn: ({ signal }) => api.remediationRuns({ offset: 0, limit: OPS_LIST_MAX, signal }),
    refetchInterval: (query) => {
      const items = query.state.data?.items ?? [];
      // A run waiting for approval is pending by design; nothing moves until someone decides.
      const hasActive = items.some(
        (run) =>
          run.status === "running" || (run.status === "pending" && run.approval?.status !== "pending")
      );
      return hasActive ? 3000 : false;
    },
  });

  useEffect(() => {
    setJobSearch("");
    setJobProfileFilter("all");
    setJobScheduleFilter("all");
    setJobsListExpanded(false);
    setRunSearch("");
    setRunStatusFilter("all");
    setRunsListExpanded(false);
  }, [operationsPlatform]);

  const jobHostIds = useMemo(
    () => (jobs.data ?? []).flatMap((job) => job.host_ids ?? []),
    [jobs.data]
  );
  const jobHosts = useHostsByIds(jobHostIds);

  const jobList = useMemo(() => {
    const all = jobs.data ?? [];
    const profileCategoryById = new Map(
      (profiles.data ?? []).map((profile) => [profile.id, profile.category_name] as const)
    );
    const hostOsById = new Map(
      (jobHosts.data?.items ?? []).map((host) => [host.id, host.os_type] as const)
    );
    return all.filter(
      (job) =>
        job.id === urlEditJobId ||
        jobMatchesOperationsPlatform(job, operationsPlatform, { profileCategoryById, hostOsById })
    );
  }, [jobs.data, profiles.data, jobHosts.data, operationsPlatform, urlEditJobId]);

  const sortedJobs = useMemo(
    () => [...jobList].sort((a, b) => b.id - a.id),
    [jobList]
  );

  const filteredJobs = useMemo(() => {
    const query = jobSearch.trim().toLowerCase();
    return sortedJobs.filter((job) => {
      if (query) {
        const haystack = `${job.name} ${job.id}`.toLowerCase();
        if (!haystack.includes(query)) return false;
      }
      const ids = job.profile_ids?.length ? job.profile_ids : [job.profile_id];
      if (jobProfileFilter !== "all" && !ids.map(String).includes(jobProfileFilter)) return false;
      if (jobScheduleFilter === "scheduled" && !job.is_scheduled) return false;
      if (jobScheduleFilter === "manual" && job.is_scheduled) return false;
      return true;
    });
  }, [sortedJobs, jobSearch, jobProfileFilter, jobScheduleFilter]);

  const visibleJobs = useMemo(
    () => sliceOpsList(filteredJobs, jobsListExpanded),
    [filteredJobs, jobsListExpanded]
  );

  const hasActiveJobFilters =
    jobSearch.trim() !== "" || jobProfileFilter !== "all" || jobScheduleFilter !== "all";

  const jobNameById = useMemo(() => {
    const map = new Map<number, string>();
    jobList.forEach((job) => map.set(job.id, job.name));
    return map;
  }, [jobList]);

  const runList = useMemo(() => {
    const visibleJobIds = new Set(jobList.map((job) => job.id));
    return (runs.data?.items ?? [])
      .filter((run) => visibleJobIds.has(run.remediation_job_id))
      .sort(
        (a, b) =>
          new Date(b.finished_at ?? b.started_at ?? 0).getTime() -
          new Date(a.finished_at ?? a.started_at ?? 0).getTime()
      );
  }, [runs.data?.items, jobList]);

  const filteredRuns = useMemo(() => {
    const query = runSearch.trim().toLowerCase();
    return runList.filter((run) => {
      if (runStatusFilter !== "all" && run.status !== runStatusFilter) return false;
      if (!query) return true;
      const jobName = jobNameById.get(run.remediation_job_id) ?? "";
      const haystack = `${run.id} ${run.remediation_job_id} ${jobName}`.toLowerCase();
      return haystack.includes(query);
    });
  }, [runList, runSearch, runStatusFilter, jobNameById]);

  const visibleRuns = useMemo(
    () => sliceOpsList(filteredRuns, runsListExpanded),
    [filteredRuns, runsListExpanded]
  );

  const hasActiveRunFilters = runSearch.trim() !== "" || runStatusFilter !== "all";

  const availableProfiles = (profiles.data ?? []).filter((profile) =>
    profileMatchesOperationsPlatform(profile.category_name, operationsPlatform)
  );

  const activeProfileId = profileId !== "" ? profileId : null;
  const profileDetail = useQuery({
    queryKey: qk.of("profile-detail", activeProfileId),
    queryFn: () => api.getProfile(activeProfileId!),
    enabled: activeProfileId != null,
  });

  const remediationScripts = useMemo(
    () => profileDetail.data?.remediation_scripts ?? [],
    [profileDetail.data]
  );

  const filteredRemediationScripts = useMemo(
    () =>
      remediationScripts.filter((script) =>
        script.execution_type === (isNetwork ? "python" : jobType)
      ),
    [remediationScripts, jobType, isNetwork]
  );

  const activeJobId = selectedJobId ?? jobList[0]?.id ?? null;
  const selectedJob = jobList.find((j) => j.id === activeJobId);

  useEffect(() => {
    const pendingId = pendingScrollToJobIdRef.current;
    if (pendingId == null || selectedJob?.id !== pendingId) return;
    pendingScrollToJobIdRef.current = null;
    requestAnimationFrame(() => {
      selectedJobPanelRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
    });
  }, [selectedJob?.id]);

  useEffect(() => {
    setLastRunId(null);
  }, [activeJobId]);

  const selectedRunId = useMemo(() => {
    if (!activeJobId) return null;
    const jobRuns = runs.data?.items?.filter((r) => r.remediation_job_id === activeJobId) ?? [];
    if (jobRuns.length === 0) return null;
    return jobRuns[0]?.id ?? null;
  }, [activeJobId, runs.data]);

  const runDetail = useQuery({
    queryKey: qk.of("remediation-run", selectedRunId),
    queryFn: ({ signal }) => api.getRemediationRun(selectedRunId!, signal),
    enabled: selectedRunId != null,
    refetchInterval: (query) => {
      const run = query.state.data;
      const active =
        run != null &&
        (run.status === "running" || (run.status === "pending" && run.approval?.status !== "pending"));
      return active ? 3000 : false;
    },
  });

  // Shares the Settings → System cache; tells whether the requester may approve their own request.
  const systemHealth = useQuery({
    queryKey: qk.of("system-health"),
    queryFn: ({ signal }) => api.systemHealth(signal),
    enabled: isAdmin,
  });

  const resultHostIds = useMemo(
    () => (runDetail.data?.results ?? []).map((result) => result.host_id),
    [runDetail.data]
  );
  const namedHosts = useHostsByIds(resultHostIds);
  const hostNameById = useMemo(() => {
    const map = new Map<number, string>();
    namedHosts.data?.items.forEach((host) => map.set(host.id, host.name));
    return map;
  }, [namedHosts.data]);

  const editorScript = useMemo(() => {
    if (editorScriptId == null) return null;
    return remediationScripts.find((script) => script.id === editorScriptId) ?? null;
  }, [editorScriptId, remediationScripts]);

  const scriptContent = useQuery({
    queryKey: qk.of("remediation-script-content", activeProfileId, editorScriptId),
    queryFn: () => api.getCheckScriptContent(activeProfileId!, editorScriptId!),
    enabled: activeProfileId != null && editorScriptId != null && isAdmin,
  });

  useEffect(() => {
    if (scriptContent.data) {
      setEditedContent(scriptContent.data.content);
      setIsDirty(false);
    }
  }, [scriptContent.data]);

  useEffect(() => {
    if (filteredRemediationScripts.length === 0) {
      setEditorScriptId(null);
      return;
    }
    if (editorScriptId == null || !filteredRemediationScripts.some((s) => s.id === editorScriptId)) {
      setEditorScriptId(filteredRemediationScripts[0]?.id ?? null);
    }
  }, [filteredRemediationScripts, editorScriptId]);

  const createMutation = useMutation({
    mutationFn: api.createRemediation,
    onSuccess: (job) => {
      queryClient.setQueryData<RemediationJob[]>(["remediations", operationsScope], (current) => {
        const list = current ?? [];
        if (list.some((item) => item.id === job.id)) return list;
        return [job, ...list];
      });
      void queryClient.invalidateQueries({ queryKey: qk.of("remediations") });
      setSelectedJobId(job.id);
      setEditingId(null);
      pendingScrollToJobIdRef.current = job.id;
      resetForm();
      toast.success(t("toast.remediationCreated"));
    },
    onError: (err) => toast.error(err instanceof Error ? err.message : t("toast.genericError")),
  });

  const updateMutation = useMutation({
    mutationFn: ({ id, data }: { id: number; data: Parameters<typeof api.updateRemediation>[1] }) =>
      api.updateRemediation(id, data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: qk.of("remediations") });
      setEditingId(null);
      resetForm();
      toast.success(t("toast.remediationUpdated"));
    },
    onError: (err) => toast.error(err instanceof Error ? err.message : t("toast.genericError")),
  });

  const saveScriptMutation = useMutation({
    mutationFn: () => {
      if (!isAdmin || activeProfileId == null || editorScriptId == null) {
        return Promise.reject(new Error("Forbidden"));
      }
      return api.updateCheckScriptContent(activeProfileId, editorScriptId, editedContent);
    },
    onSuccess: (data) => {
      queryClient.setQueryData(["remediation-script-content", activeProfileId, editorScriptId], data);
      setIsDirty(false);
      setSaveStatus("success");
    },
    onError: () => setSaveStatus("error"),
  });

  const runMutation = useMutation({
    mutationFn: (jobId: number) =>
      api.runRemediation(jobId, { change_ticket: changeTicket.trim() || null }),
    onSuccess: (run) => {
      setLastRunId(run.id);
      setSelectedJobId(run.remediation_job_id);
      queryClient.invalidateQueries({ queryKey: qk.of("remediation-runs") });
      queryClient.invalidateQueries({ queryKey: qk.of("remediation-run") });
      toast.success(
        run.approval?.status === "pending"
          ? t("toast.remediationApprovalRequested")
          : t("toast.remediationRunStarted")
      );
    },
    onError: (err) => toast.error(err instanceof Error ? err.message : t("toast.genericError")),
  });

  const continueCanaryMutation = useMutation({
    mutationFn: (runId: number) => api.continueCanary(runId),
    onSuccess: (run) => {
      setLastRunId(run.id);
      queryClient.invalidateQueries({ queryKey: qk.of("remediation-runs") });
      queryClient.invalidateQueries({ queryKey: qk.of("remediation-run") });
      toast.success(t("remediation.canaryContinued"));
    },
    onError: (err) => toast.error(err instanceof Error ? err.message : t("toast.genericError")),
  });

  const rollbackMutation = useMutation({
    mutationFn: (runId: number) => api.rollbackRemediationRun(runId),
    onSuccess: (detail) => {
      queryClient.invalidateQueries({ queryKey: qk.of("remediation-run") });
      queryClient.invalidateQueries({ queryKey: qk.of("remediation-runs") });
      toast.success(
        detail.approval?.kind === "rollback" && detail.approval.status === "pending"
          ? t("toast.remediationRollbackApprovalRequested")
          : t("remediation.rollbackQueued")
      );
    },
    onError: (err) => toast.error(err instanceof Error ? err.message : t("toast.genericError")),
  });

  const decideApprovalMutation = useMutation({
    mutationFn: ({ approve, changeTicket }: { approve: boolean; changeTicket?: string | null }) =>
      api.decideRemediationApproval(selectedRunId!, { approve, change_ticket: changeTicket ?? null }),
    onSuccess: (_detail, { approve }) => {
      queryClient.invalidateQueries({ queryKey: qk.of("remediation-run") });
      queryClient.invalidateQueries({ queryKey: qk.of("remediation-runs") });
      toast.success(
        approve ? t("toast.remediationApprovalApproved") : t("toast.remediationApprovalRejected")
      );
    },
    onError: (err) => toast.error(err instanceof Error ? err.message : t("toast.genericError")),
  });

  const windowsQuery = useQuery({
    queryKey: qk.of("maintenance-windows"),
    queryFn: () => api.maintenanceWindows(),
    enabled: isAdmin,
  });
  const [mwSite, setMwSite] = useState("");
  const [mwEnv, setMwEnv] = useState("prod");
  const [mwDays, setMwDays] = useState("0,1,2,3,4");
  const [mwStart, setMwStart] = useState("22:00");
  const [mwEnd, setMwEnd] = useState("06:00");
  const createWindowMutation = useMutation({
    mutationFn: () =>
      api.createMaintenanceWindow({
        site: mwSite.trim() || null,
        environment: mwEnv.trim() || null,
        days_of_week: mwDays.trim() || "0,1,2,3,4",
        start_time: mwStart.trim() || "00:00",
        end_time: mwEnd.trim() || "23:59",
        tz: "UTC",
        enabled: true,
      }),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: qk.of("maintenance-windows") });
      toast.success(t("remediation.mwSaved"));
    },
    onError: (err) => toast.error(err instanceof Error ? err.message : t("toast.genericError")),
  });
  const deleteWindowMutation = useMutation({
    mutationFn: api.deleteMaintenanceWindow,
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: qk.of("maintenance-windows") });
      toast.success(t("remediation.mwDeleted"));
    },
    onError: (err) => toast.error(err instanceof Error ? err.message : t("toast.genericError")),
  });

  const stopRunMutation = useMutation({
    mutationFn: api.stopRemediationRun,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: qk.of("remediation-runs") });
      toast.success(t("toast.remediationRunStopped"));
    },
    onError: (err) => toast.error(err instanceof Error ? err.message : t("toast.genericError")),
  });

  const deleteRunMutation = useMutation({
    mutationFn: api.deleteRemediationRun,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: qk.of("remediation-runs") });
      toast.success(t("toast.remediationRunDeleted"));
    },
    onError: (err) => toast.error(err instanceof Error ? err.message : t("toast.genericError")),
  });

  const deleteJobMutation = useMutation({
    mutationFn: api.deleteRemediation,
    onSuccess: (_data, jobId) => {
      queryClient.invalidateQueries({ queryKey: qk.of("remediations") });
      queryClient.invalidateQueries({ queryKey: qk.of("remediation-runs") });
      if (selectedJobId === jobId) setSelectedJobId(null);
      if (editingId === jobId) {
        setEditingId(null);
        resetForm();
      }
      toast.success(t("toast.remediationDeleted"));
    },
    onError: (err) => toast.error(err instanceof Error ? err.message : t("toast.genericError")),
  });

  const resetForm = () => {
    setName("");
    setProfileId("");
    setProfileIds([]);
    setRemediationScriptId("");
    setJobType("ssh");
    setHostIds([]);
    setTargetMode("hosts");
    setDynamicFilter(EMPTY_DYNAMIC_FILTER);
    setIsScheduled(false);
    setScheduleConfig(DEFAULT_SCHEDULE);
    setCanaryEnabled(false);
    setCanaryEnvironment("");
    setCanaryPercent(10);
    setCanaryStopPercent(10);
  };

  const startEdit = (job: RemediationJob, options?: { updateUrl?: boolean; scroll?: boolean }) => {
    setEditingId(job.id);
    setSelectedJobId(job.id);
    setName(job.name);
    const ids = job.profile_ids?.length ? job.profile_ids : [job.profile_id];
    setProfileIds(ids);
    setProfileId(ids[0] ?? "");
    setRemediationScriptId(job.remediation_script_id ?? "");
    setJobType(job.execution_type);
    setHostIds(job.host_ids);
    setTargetMode(job.dynamic_filter ? "dynamic" : "hosts");
    setDynamicFilter(job.dynamic_filter ?? EMPTY_DYNAMIC_FILTER);
    setIsScheduled(job.is_scheduled);
    setCanaryEnabled(Boolean(job.canary_enabled));
    setCanaryEnvironment(job.canary_environment ?? "");
    setCanaryPercent(job.canary_percent ?? 10);
    setCanaryStopPercent(job.canary_stop_percent ?? 10);
    setScheduleConfig(parseCronExpression(job.cron_expression));
    if (options?.updateUrl !== false) {
      const next = new URLSearchParams(searchParams);
      next.set("edit", String(job.id));
      if (!isNetwork) next.set("platform", operationsPlatform);
      setSearchParams(next, { replace: true });
    }
    if (options?.scroll !== false) {
      requestAnimationFrame(() => {
        jobFormPanelRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
      });
    }
  };

  useEffect(() => {
    if (urlEditJobId == null || !jobs.data || editingId === urlEditJobId) return;
    const job = jobs.data.find((item) => item.id === urlEditJobId);
    if (!job) return;
    startEdit(job, { updateUrl: false, scroll: true });
  }, [urlEditJobId, jobs.data, editingId]);

  const cancelEdit = () => {
    setEditingId(null);
    resetForm();
    if (searchParams.has("edit")) {
      const next = new URLSearchParams(searchParams);
      next.delete("edit");
      setSearchParams(next, { replace: true });
    }
  };

  const isEditing = editingId !== null;
  const cronExpression = buildCronExpression(scheduleConfig);
  const hasTarget = targetMode === "dynamic" || hostIds.length > 0;
  const isFormValid = !!name && profileIds.length > 0 && hasTarget;

  const buildPayload = () => ({
    name,
    profile_id: profileIds[0],
    profile_ids: profileIds,
    remediation_script_id:
      profileIds.length > 1 ? null : remediationScriptId !== "" ? remediationScriptId : undefined,
    // Network Platform remediations use Python (Netmiko) on the worker — not Ansible.
    execution_type: isNetwork ? ("python" as const) : jobType,
    scope: operationsScope,
    ...(targetMode === "dynamic"
      ? { host_ids: [] as number[], dynamic_filter: dynamicFilter }
      : { host_ids: hostIds, dynamic_filter: null }),
    is_scheduled: isScheduled,
    cron_expression: isScheduled ? cronExpression : undefined,
    canary_enabled: canaryEnabled,
    canary_environment: canaryEnabled ? canaryEnvironment.trim() || null : null,
    canary_percent: canaryPercent,
    canary_stop_percent: canaryStopPercent,
  });

  const profileNameById = useMemo(() => {
    const map = new Map<number, string>();
    profiles.data?.forEach((s) => map.set(s.id, s.profile_name));
    return map;
  }, [profiles.data]);

  const selectScriptInEditor = async (script: CheckScript) => {
    if (!isAdmin) return;
    if (isDirty) {
      const ok = await confirm({
        title: t("common.confirm"),
        message: t("remediation.discardScriptChanges"),
        variant: "warning",
      });
      if (!ok) return;
    }
    setEditorScriptId(script.id);
    setSaveStatus(null);
  };

  const handleRunJob = async (job: RemediationJob) => {
    let impact: RemediationImpact | null = null;
    try {
      impact = await api.getRemediationImpact(job.id);
    } catch {
      // The preview is advisory: the launch still asks for confirmation without it.
    }
    // Dry-runs and network snapshot jobs change nothing on the host.
    const showImpact = Boolean(impact) && !job.check_mode && job.scope !== "network";
    const ok = await confirm({
      title: t("remediation.runConfirmTitle"),
      message: [
        t("remediation.runConfirmMessage"),
        impact?.requires_approval ? t("remediation.runConfirmApprovalHint") : "",
      ]
        .filter(Boolean)
        .join(" "),
      content:
        showImpact && impact ? (
          <RemediationImpactSummary scope={{ hosts: impact.hosts }} impact={impact} />
        ) : undefined,
      subtitle: job.name,
      variant: "warning",
      confirmLabel: t("remediation.runConfirmButton"),
      icon: <IconRemediation />,
    });
    if (ok) {
      setSelectedJobId(job.id);
      runMutation.mutate(job.id);
    }
  };

  const handleDecideApproval = async (approval: RemediationApproval, approve: boolean) => {
    let changeTicket: string | null = null;
    if (approve && approval.kind === "run" && !runDetail.data?.change_ticket) {
      // A scheduled request has no ticket; prod hosts need one before the run may start.
      changeTicket = await prompt({
        title: t("waivers.approve"),
        message: t("remediation.approvalTicketPrompt"),
        label: t("remediation.changeTicket"),
        placeholder: t("remediation.changeTicketPlaceholder"),
        required: false,
        confirmLabel: t("waivers.approve"),
      });
      if (changeTicket === null) return;
    } else if (approve) {
      const ok = await confirm({
        title: t("waivers.approve"),
        message:
          approval.kind === "rollback"
            ? t("remediation.rollback")
            : t("remediation.runConfirmMessage"),
        subtitle: selectedJob?.name,
        variant: "warning",
        confirmLabel: t("waivers.approve"),
      });
      if (!ok) return;
    }
    decideApprovalMutation.mutate({ approve, changeTicket });
  };

  const approval = runDetail.data?.approval;
  // Unless System settings switched to one administrator, the backend refuses self-approval.
  const selfApprovalBlocked = systemHealth.data?.remediation_approval_required !== false;
  const formatWhen = (value?: string | null) =>
    value ? new Date(value).toLocaleString(dateLocale) : t("common.dash");

  const changeTicketField = canExecute ? (
    <section className="pf-remediation-ticket">
      <div className="pf-remediation-card__head">
        <h3 className="pf-remediation-card__title">{t("remediation.changeTicket")}</h3>
      </div>
      <div className="pf-remediation-card__body">
        <input
          id="remediation-change-ticket"
          className="pf-input"
          value={changeTicket}
          onChange={(event) => setChangeTicket(event.target.value)}
          placeholder={t("remediation.changeTicketPlaceholder")}
          autoComplete="off"
          aria-label={t("remediation.changeTicket")}
        />
      </div>
    </section>
  ) : null;

  const handleDeleteJob = async (job: RemediationJob) => {
    const ok = await confirm({
      title: t("common.delete"),
      message: t("remediation.deleteConfirm", { name: job.name }),
      variant: "danger",
      confirmLabel: t("common.delete"),
    });
    if (ok) deleteJobMutation.mutate(job.id);
  };

  if (!canAccessRemediation) {
    return <Navigate to="/jobs" replace />;
  }

  return (
    <>
      <OperationsPageHeader task="remediation" platform={operationsPlatform} />

      <Panel
        ref={jobFormPanelRef}
        title={isEditing ? t("remediation.editTitle", { name }) : t("remediation.createJob")}
        toolbar={
          <div className="pf-canary-toggle">
            <label className="pf-canary__label">
              <input
                type="checkbox"
                className="pf-checkbox-control"
                checked={canaryEnabled}
                onChange={(event) => setCanaryEnabled(event.target.checked)}
              />
              <span className="pf-canary__title">{t("remediation.canary")}</span>
            </label>
            <span className="pf-canary__help">
              <button
                type="button"
                className="pf-canary__help-btn"
                aria-describedby="canary-launch-tip"
                aria-label={t("remediation.canaryHint")}
              >
                ?
              </button>
              <span id="canary-launch-tip" className="pf-canary__tip" role="tooltip">
                {t("remediation.canaryHint")}
              </span>
            </span>
          </div>
        }
      >
        <div className="pf-form pf-form--wide pf-job-composer">
          <div className="pf-form__row">
            <div className="pf-form__group">
              <label htmlFor="remediation-name">{t("remediation.jobName")}</label>
              <input
                id="remediation-name"
                className="pf-input"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder={t("remediation.namePlaceholder")}
              />
            </div>
            <div className="pf-form__group">
              <label>{t("remediation.jobType")}</label>
              <select
                className="pf-select"
                value={isNetwork ? "python" : jobType}
                disabled={isNetwork}
                onChange={(e) =>
                  setJobType(e.target.value as "ssh" | "winrm" | "python" | "ansible")
                }
              >
                {(operationsPlatform === "linux" || operationsPlatform === "unix") && (
                  <>
                    <option value="ssh">{t("jobs.typeSsh")}</option>
                    <option value="ansible">{t("jobs.typePlaybook")}</option>
                  </>
                )}
                {operationsPlatform === "windows" && (
                  <>
                    <option value="winrm">{t("jobs.typeWinrm")}</option>
                    <option value="ansible">{t("jobs.typePlaybook")}</option>
                  </>
                )}
                {isNetwork && <option value="python">{t("jobs.typePython")}</option>}
              </select>
            </div>
            <div className="pf-form__group">
              <label htmlFor="remediation-profile">{t("jobs.profile")}</label>
              <ProfileMultiSelect
                id="remediation-profile"
                options={availableProfiles}
                value={profileIds}
                placeholder={t("jobs.selectProfile")}
                onOpenChange={setProfileMenuOpen}
                onChange={(ids) => {
                  setProfileIds(ids);
                  const next = ids[0] ?? "";
                  if (next !== profileId) setRemediationScriptId("");
                  setProfileId(next);
                }}
              />
              {!profileMenuOpen && profileIds.length > 1 ? (
                <p className="pf-form__hint">{t("jobs.profilesHint")}</p>
              ) : null}
            </div>
            {profileMenuOpen || profileIds.length <= 1 ? (
            <div className="pf-form__group">
              <label htmlFor="remediation-script">{t("remediation.script")}</label>
              <select
                id="remediation-script"
                className="pf-select"
                value={remediationScriptId}
                onChange={(e) =>
                  setRemediationScriptId(e.target.value ? Number(e.target.value) : "")
                }
                disabled={!activeProfileId || filteredRemediationScripts.length === 0}
              >
                <option value="">{t("remediation.activeScript")}</option>
                {filteredRemediationScripts.map((script) => (
                  <option key={script.id} value={script.id}>
                    {script.name}
                  </option>
                ))}
              </select>
            </div>
            ) : null}
          </div>

          <TargetModeToggle
            mode={targetMode}
            onChange={setTargetMode}
            hostsLabel={t("jobs.targetHosts")}
            dynamicLabel={t("jobs.targetDynamic")}
          />
          {targetMode === "dynamic" ? (
            <DynamicHostFilterFields value={dynamicFilter} onChange={setDynamicFilter} idPrefix="remediation-dynamic" />
          ) : (
            <HostPicker
              platform={operationsPlatform}
              selectedIds={hostIds}
              onToggle={(id) =>
                setHostIds((prev) => (prev.includes(id) ? prev.filter((h) => h !== id) : [...prev, id]))
              }
              onSelectAll={(ids) => setHostIds(ids)}
              onClearAll={() => setHostIds([])}
            />
          )}

          {canaryEnabled ? (
            <section className="pf-remediation-ticket">
              <div className="pf-remediation-card__head">
                <h3 className="pf-remediation-card__title">{t("remediation.canary")}</h3>
              </div>
              <div className="pf-remediation-card__body">
                <div className="pf-form__row">
                  <div className="pf-form__group">
                    <label htmlFor="canary-environment">{t("remediation.canaryEnvironment")}</label>
                    <input
                      id="canary-environment"
                      className="pf-input"
                      value={canaryEnvironment}
                      onChange={(event) => setCanaryEnvironment(event.target.value)}
                      placeholder={t("remediation.canaryEnvironmentPlaceholder")}
                      autoComplete="off"
                    />
                  </div>
                  <div className="pf-form__group">
                    <label htmlFor="canary-percent">{t("remediation.canaryPercent")}</label>
                    <input
                      id="canary-percent"
                      className="pf-input"
                      type="number"
                      min={1}
                      max={100}
                      value={canaryPercent}
                      onChange={(event) => {
                        const next = Number(event.target.value);
                        if (Number.isFinite(next)) setCanaryPercent(Math.max(1, Math.min(100, next)));
                      }}
                    />
                  </div>
                  <div className="pf-form__group">
                    <label htmlFor="canary-stop-percent">{t("remediation.canaryStop")}</label>
                    <input
                      id="canary-stop-percent"
                      className="pf-input"
                      type="number"
                      min={0}
                      max={100}
                      value={canaryStopPercent}
                      onChange={(event) => {
                        const next = Number(event.target.value);
                        if (Number.isFinite(next)) setCanaryStopPercent(Math.max(0, Math.min(100, next)));
                      }}
                    />
                  </div>
                </div>
              </div>
            </section>
          ) : null}

          {changeTicketField}

          <JobSchedulePicker
            enabled={isScheduled}
            onEnabledChange={setIsScheduled}
            config={scheduleConfig}
            onConfigChange={setScheduleConfig}
          />

          <div className="pf-form__actions">
            {isEditing ? (
              <>
                <Button
                  onClick={() => updateMutation.mutate({ id: editingId, data: buildPayload() })}
                  disabled={!isFormValid || updateMutation.isPending}
                >
                  {t("jobs.saveChanges")}
                </Button>
                <Button variant="secondary" onClick={cancelEdit}>
                  {t("common.cancel")}
                </Button>
              </>
            ) : (
              <Button
                onClick={() => createMutation.mutate(buildPayload())}
                disabled={!isFormValid || createMutation.isPending}
              >
                {t("remediation.createButton")}
              </Button>
            )}
          </div>
        </div>
      </Panel>

      {isAdmin && activeProfileId && (
        <Panel
          title={t("remediation.scriptEditor")}
          description={t("remediation.scriptEditorDesc")}
        >
          {profileDetail.isLoading ? (
            <Spinner />
          ) : filteredRemediationScripts.length === 0 ? (
            <EmptyState
              title={t("remediation.noScripts")}
              description={t("remediation.noScriptsDesc")}
            />
          ) : (
            <div className="pf-remediation-editor">
              <div className="pf-remediation-editor__toolbar">
                <select
                  className="pf-select"
                  value={editorScriptId ?? ""}
                  onChange={(e) => {
                    const script = filteredRemediationScripts.find(
                      (item) => item.id === Number(e.target.value)
                    );
                    if (script) selectScriptInEditor(script);
                  }}
                >
                  {filteredRemediationScripts.map((script) => (
                    <option key={script.id} value={script.id}>
                      {script.name} ({script.script_file})
                    </option>
                  ))}
                </select>
                <Button
                  onClick={() => saveScriptMutation.mutate()}
                  loading={saveScriptMutation.isPending}
                  disabled={!isDirty || !editorScript}
                >
                  {saveScriptMutation.isPending ? t("common.saving") : t("common.save")}
                </Button>
                {saveStatus === "success" && (
                  <span className="pf-form__hint pf-form__hint--success">{t("remediation.scriptSaved")}</span>
                )}
                {saveStatus === "error" && (
                  <span className="pf-form__hint pf-form__hint--error">{t("remediation.scriptSaveError")}</span>
                )}
              </div>
              {scriptContent.isLoading ? (
                <Spinner />
              ) : scriptContent.isError ? (
                <p className="pf-form__hint pf-form__hint--error">
                  {scriptContent.error instanceof Error
                    ? scriptContent.error.message || t("profiles.fileNotFound")
                    : t("profiles.fileNotFound")}
                </p>
              ) : editorScript ? (
                <ScriptCodeEditor
                  value={editedContent}
                  onChange={(value) => {
                    setEditedContent(value);
                    setIsDirty(true);
                    setSaveStatus(null);
                  }}
                  executionType={editorScript.execution_type}
                  readOnly={false}
                />
              ) : null}
            </div>
          )}
        </Panel>
      )}

      {selectedJob && (
        <Panel
          ref={selectedJobPanelRef}
          title={t("jobs.selectedJob", { name: selectedJob.name })}
          toolbar={
            <div className="pf-panel-toolbar-actions">
              <Button variant="secondary" className="pf-btn--sm" onClick={() => startEdit(selectedJob)}>
                {t("common.edit")}
              </Button>
              <Button
                variant="danger-secondary"
                className="pf-btn--sm"
                onClick={() => void handleDeleteJob(selectedJob)}
                disabled={deleteJobMutation.isPending}
              >
                {t("common.delete")}
              </Button>
              <Button
                variant="secondary"
                className="pf-btn--sm pf-selected-job__run"
                onClick={() => void handleRunJob(selectedJob)}
                disabled={!canExecute || runMutation.isPending}
                title={!canExecute ? t("common.demoActionDisabled") : undefined}
              >
                <IconRemediation />
                {t("remediation.runJob")}
              </Button>
            </div>
          }
        >
          <div className="pf-selected-job">
            <div className="pf-selected-job__meta">
              <Badge variant="neutral">ID {selectedJob.id}</Badge>
              <Badge variant="info">
                {(selectedJob.profile_ids?.length ? selectedJob.profile_ids : [selectedJob.profile_id])
                  .map((id) => profileNameById.get(id) ?? `#${id}`)
                  .join(", ")}
              </Badge>
              <Badge variant={selectedJob.is_scheduled ? "warning" : "neutral"}>
                {selectedJob.is_scheduled
                  ? formatScheduleLabel(selectedJob.cron_expression, scheduleLabels)
                  : t("jobs.manualRun")}
              </Badge>
              <Badge variant={selectedJob.dynamic_filter || selectedJob.host_ids.length === 0 ? "neutral" : "info"}>
                {selectedJob.dynamic_filter
                  ? t("common.all")
                  : t("remediation.hostsCount", { count: selectedJob.host_ids.length })}
              </Badge>
            </div>
            <p className="pf-selected-job__hint">{t("remediation.selectedJobHint")}</p>
          </div>
        </Panel>
      )}

      <Panel title={t("remediation.jobList")} noPadding>
        <div className="pf-filters">
          <div className="pf-filters__grid pf-filters__grid--ops-jobs">
            <div className="pf-filters__group">
              <label htmlFor="remediation-jobs-filter-search">{t("jobs.jobListSearchLabel")}</label>
              <input
                id="remediation-jobs-filter-search"
                className="pf-input"
                value={jobSearch}
                onChange={(e) => {
                  setJobSearch(e.target.value);
                  setJobsListExpanded(false);
                }}
                placeholder={t("jobs.jobListSearch")}
              />
            </div>
            <div className="pf-filters__group">
              <label htmlFor="remediation-jobs-filter-profile">{t("jobs.profile")}</label>
              <select
                id="remediation-jobs-filter-profile"
                className="pf-select"
                value={jobProfileFilter}
                onChange={(e) => {
                  setJobProfileFilter(e.target.value);
                  setJobsListExpanded(false);
                }}
              >
                <option value="all">{t("reports.allProfiles")}</option>
                {availableProfiles.map((profile) => (
                  <option key={profile.id} value={String(profile.id)}>
                    {profile.profile_name}
                  </option>
                ))}
              </select>
            </div>
            <div className="pf-filters__group">
              <label htmlFor="remediation-jobs-filter-schedule">{t("jobs.jobListScheduleFilter")}</label>
              <select
                id="remediation-jobs-filter-schedule"
                className="pf-select"
                value={jobScheduleFilter}
                onChange={(e) => {
                  setJobScheduleFilter(e.target.value as "all" | "scheduled" | "manual");
                  setJobsListExpanded(false);
                }}
              >
                <option value="all">{t("jobs.jobListScheduleAll")}</option>
                <option value="scheduled">{t("jobs.jobListScheduleScheduled")}</option>
                <option value="manual">{t("jobs.jobListScheduleManual")}</option>
              </select>
            </div>
          </div>
          <div className="pf-filters__footer">
            <p className="pf-filters__summary">
              {hasActiveJobFilters
                ? t("profiles.filterResultsActive", {
                    count: filteredJobs.length,
                    total: jobList.length,
                  })
                : t("profiles.filterShown", {
                    count: filteredJobs.length,
                    total: jobList.length,
                  })}
            </p>
            {hasActiveJobFilters ? (
              <Button
                variant="secondary"
                className="pf-btn--sm"
                type="button"
                onClick={() => {
                  setJobSearch("");
                  setJobProfileFilter("all");
                  setJobScheduleFilter("all");
                  setJobsListExpanded(false);
                }}
              >
                {t("profiles.clearFilters")}
              </Button>
            ) : null}
          </div>
        </div>
        {jobs.isLoading ? (
          <Spinner />
        ) : jobs.isError ? (
          <QueryErrorState
            title={t("common.listLoadError")}
            message={jobs.error instanceof Error ? jobs.error.message : undefined}
            onRetry={() => jobs.refetch()}
          />
        ) : jobList.length === 0 ? (
          <EmptyState title={t("remediation.noJobs")} description={t("remediation.noJobsDesc")} />
        ) : filteredJobs.length === 0 ? (
          <EmptyState title={t("jobs.noFilterResults")} description={t("jobs.noFilterResultsDesc")} />
        ) : (
          <div className="pf-table-wrap">
            <table className="pf-table pf-ops-table">
              <thead>
                <tr>
                  <th>{t("common.id")}</th>
                  <th>{t("common.name")}</th>
                  <th>{t("jobs.profile")}</th>
                  <th>{t("remediation.script")}</th>
                  <th>{t("jobs.schedule")}</th>
                  {canSeeObjectOwners ? <th>{t("objectRbac.owner")}</th> : null}
                  <th className="pf-ops-table__actions" scope="col">
                    {t("common.actions")}
                  </th>
                </tr>
              </thead>
              <tbody>
                {visibleJobs.map((job) => (
                  <tr
                    key={job.id}
                    className={`pf-table__row--clickable${job.id === activeJobId ? " pf-table__row--selected" : ""}`}
                    onClick={() => setSelectedJobId(job.id)}
                  >
                    <td className="pf-table__mono">{job.id}</td>
                    <td>{job.name}</td>
                    <td>
                      {(job.profile_ids?.length ? job.profile_ids : [job.profile_id])
                        .map((id) => profileNameById.get(id) ?? `#${id}`)
                        .join(", ")}
                    </td>
                    <td className="pf-table__mono">
                      {job.remediation_script_id ? `#${job.remediation_script_id}` : t("remediation.activeScript")}
                    </td>
                    <td>
                      {job.is_scheduled
                        ? formatScheduleLabel(job.cron_expression, scheduleLabels)
                        : t("jobs.manualRun")}
                    </td>
                    {canSeeObjectOwners ? (
                      <td>
                        <ObjectOwnerCell ownerSub={job.owner_sub} />
                      </td>
                    ) : null}
                    <td className="pf-ops-table__actions" onClick={(e) => e.stopPropagation()}>
                      <div className="pf-ops-row-actions">
                        <Button variant="secondary" className="pf-btn--sm" onClick={() => startEdit(job)}>
                          {t("common.edit")}
                        </Button>
                        <Button
                          variant="secondary"
                          className="pf-btn--sm"
                          onClick={() => void handleRunJob(job)}
                          disabled={!canExecute || runMutation.isPending}
                          title={!canExecute ? t("common.demoActionDisabled") : undefined}
                        >
                          {t("common.run")}
                        </Button>
                        <Button
                          variant="danger-secondary"
                          className="pf-btn--sm"
                          onClick={() => void handleDeleteJob(job)}
                          disabled={deleteJobMutation.isPending}
                        >
                          {t("common.delete")}
                        </Button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            <OpsListExpandFooter
              shown={visibleJobs.length}
              total={filteredJobs.length}
              expanded={jobsListExpanded}
              onToggle={() => setJobsListExpanded((value) => !value)}
            />
          </div>
        )}
      </Panel>

      <Panel title={t("remediation.recentRuns")} noPadding>
        <div className="pf-filters">
          <div className="pf-filters__grid pf-filters__grid--ops-runs">
            <div className="pf-filters__group">
              <label htmlFor="remediation-runs-filter-search">{t("jobs.runListSearchLabel")}</label>
              <input
                id="remediation-runs-filter-search"
                className="pf-input"
                value={runSearch}
                onChange={(e) => {
                  setRunSearch(e.target.value);
                  setRunsListExpanded(false);
                }}
                placeholder={t("jobs.runListSearch")}
              />
            </div>
            <div className="pf-filters__group">
              <label htmlFor="remediation-runs-filter-status">{t("jobs.runListStatusFilter")}</label>
              <select
                id="remediation-runs-filter-status"
                className="pf-select"
                value={runStatusFilter}
                onChange={(e) => {
                  setRunStatusFilter(e.target.value);
                  setRunsListExpanded(false);
                }}
              >
                <option value="all">{t("reports.allStatuses")}</option>
                {RUN_STATUS_KEYS.map((status) => (
                  <option key={status} value={status}>
                    {runStatusLabel(t, status)}
                  </option>
                ))}
              </select>
            </div>
          </div>
          <div className="pf-filters__footer">
            <p className="pf-filters__summary">
              {hasActiveRunFilters
                ? t("profiles.filterResultsActive", {
                    count: filteredRuns.length,
                    total: runList.length,
                  })
                : t("profiles.filterShown", {
                    count: filteredRuns.length,
                    total: runList.length,
                  })}
            </p>
            {hasActiveRunFilters ? (
              <Button
                variant="secondary"
                className="pf-btn--sm"
                type="button"
                onClick={() => {
                  setRunSearch("");
                  setRunStatusFilter("all");
                  setRunsListExpanded(false);
                }}
              >
                {t("profiles.clearFilters")}
              </Button>
            ) : null}
          </div>
        </div>
        {runs.isLoading ? (
          <Spinner />
        ) : runs.isError ? (
          <QueryErrorState
            title={t("common.listLoadError")}
            message={runs.error instanceof Error ? runs.error.message : undefined}
            onRetry={() => runs.refetch()}
          />
        ) : runList.length === 0 ? (
          <EmptyState title={t("remediation.noRuns")} description={t("remediation.noRunsDesc")} />
        ) : filteredRuns.length === 0 ? (
          <EmptyState title={t("jobs.noFilterResults")} description={t("jobs.noFilterResultsDesc")} />
        ) : (
          <div className="pf-table-wrap">
            <table className="pf-table">
              <thead>
                <tr>
                  <th>{t("jobs.runId")}</th>
                  <th>{t("jobs.jobId")}</th>
                  <th>{t("common.status")}</th>
                  <th>{t("jobs.started")}</th>
                  <th>{t("jobs.finished")}</th>
                  <th className="pf-table__col-actions">{t("common.actions")}</th>
                </tr>
              </thead>
              <tbody>
                {visibleRuns.map((run) => (
                  <tr key={run.id}>
                    <td className="pf-table__mono">{run.id}</td>
                    <td className="pf-table__mono">{run.remediation_job_id}</td>
                    <td>
                      <Badge variant={runStatusVariant(run.status)}>{runStatusLabel(t, run.status)}</Badge>
                      {run.approval?.status === "pending" ? (
                        <>
                          {" "}
                          <Badge variant="warning">
                            {run.approval.kind === "rollback"
                              ? t("remediation.approvalRollbackPending")
                              : t("remediation.approvalPending")}
                          </Badge>
                        </>
                      ) : null}
                      {run.backup_status && run.backup_status !== "none" ? (
                        <>
                          {" "}
                          <Badge variant={run.backup_status === "ok" ? "success" : run.backup_status === "failed" ? "danger" : "neutral"}>
                            {t("remediation.backupStatus")}: {run.backup_status}
                          </Badge>
                        </>
                      ) : null}
                    </td>
                    <td>
                      {run.started_at ? new Date(run.started_at).toLocaleString(dateLocale) : t("common.dash")}
                    </td>
                    <td>
                      {run.finished_at ? new Date(run.finished_at).toLocaleString(dateLocale) : t("common.dash")}
                    </td>
                    <td className="pf-ops-table__actions">
                      <div className="pf-ops-row-actions">
                        {(run.status === "pending" || run.status === "running") && (
                          <Button
                            variant="secondary"
                            className="pf-btn--sm"
                            onClick={async () => {
                              const ok = await confirm({
                                title: t("common.stop"),
                                message: t("remediation.stopConfirm", { id: run.id }),
                                variant: "warning",
                              });
                              if (ok) stopRunMutation.mutate(run.id);
                            }}
                          >
                            {t("common.stop")}
                          </Button>
                        )}
                        {run.status !== "pending" && run.status !== "running" && (
                          <Button
                            variant="danger-secondary"
                            className="pf-btn--sm"
                            onClick={() => deleteRunMutation.mutate(run.id)}
                          >
                            {t("common.delete")}
                          </Button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            <OpsListExpandFooter
              shown={visibleRuns.length}
              total={filteredRuns.length}
              expanded={runsListExpanded}
              onToggle={() => setRunsListExpanded((value) => !value)}
            />
          </div>
        )}
      </Panel>

      {isAdmin ? (
        <Panel title={t("remediation.mwTitle")} description={t("remediation.mwLead")}>
          <div className="pf-form pf-form--wide pf-mw-form">
            <div className="pf-form__row pf-mw-form__row">
              <div className="pf-form__group">
                <label htmlFor="mw-site">{t("hosts.site")}</label>
                <input
                  id="mw-site"
                  className="pf-input"
                  value={mwSite}
                  onChange={(e) => setMwSite(e.target.value)}
                  placeholder="*"
                  autoComplete="off"
                />
              </div>
              <div className="pf-form__group">
                <label htmlFor="mw-env">{t("hosts.environment")}</label>
                <input
                  id="mw-env"
                  className="pf-input"
                  value={mwEnv}
                  onChange={(e) => setMwEnv(e.target.value)}
                  autoComplete="off"
                />
              </div>
              <div className="pf-form__group pf-mw-form__days">
                <label htmlFor="mw-days">{t("remediation.mwDays")}</label>
                <input
                  id="mw-days"
                  className="pf-input"
                  value={mwDays}
                  onChange={(e) => setMwDays(e.target.value)}
                  autoComplete="off"
                />
              </div>
              <div className="pf-form__group">
                <label htmlFor="mw-start">{t("remediation.mwStart")}</label>
                <input
                  id="mw-start"
                  className="pf-input"
                  type="time"
                  value={mwStart}
                  onChange={(e) => setMwStart(e.target.value)}
                />
              </div>
              <div className="pf-form__group">
                <label htmlFor="mw-end">{t("remediation.mwEnd")}</label>
                <input
                  id="mw-end"
                  className="pf-input"
                  type="time"
                  value={mwEnd}
                  onChange={(e) => setMwEnd(e.target.value)}
                />
              </div>
            </div>
            <div className="pf-form__actions">
              <Button
                onClick={() => createWindowMutation.mutate()}
                disabled={createWindowMutation.isPending}
                loading={createWindowMutation.isPending}
              >
                {t("remediation.mwAdd")}
              </Button>
            </div>
            {(windowsQuery.data ?? []).length > 0 ? (
              <div className="pf-table-wrap pf-mw-form__list">
                <table className="pf-table">
                  <thead>
                    <tr>
                      <th>{t("hosts.site")}</th>
                      <th>{t("hosts.environment")}</th>
                      <th>{t("remediation.mwDays")}</th>
                      <th>{t("remediation.mwStart")}</th>
                      <th>{t("remediation.mwEnd")}</th>
                      <th className="pf-table__col-actions">{t("common.actions")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(windowsQuery.data ?? []).map((w) => (
                      <tr key={w.id}>
                        <td>{w.site || "*"}</td>
                        <td>{w.environment || "*"}</td>
                        <td className="pf-table__mono">{w.days_of_week}</td>
                        <td className="pf-table__mono">{w.start_time}</td>
                        <td className="pf-table__mono">
                          {w.end_time}
                          <span className="pf-table__muted"> {w.tz}</span>
                        </td>
                        <td className="pf-ops-table__actions">
                          <Button
                            variant="danger-secondary"
                            className="pf-btn--sm"
                            onClick={() => deleteWindowMutation.mutate(w.id)}
                            disabled={deleteWindowMutation.isPending}
                          >
                            {t("common.delete")}
                          </Button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : null}
          </div>
        </Panel>
      ) : null}

      {selectedRunId != null && runDetail.data ? (
        <Panel title={t("remediation.backupTitle")}>
          <div className="pf-backup-panel">
            <div className="pf-backup-panel__meta">
              <div className="pf-backup-panel__status">
                <span className="pf-backup-panel__label">{t("remediation.backupStatus")}</span>
                <Badge
                  variant={
                    runDetail.data.backup_status === "ok"
                      ? "success"
                      : runDetail.data.backup_status === "failed"
                        ? "danger"
                        : runDetail.data.backup_status === "skipped"
                          ? "warning"
                          : "neutral"
                  }
                >
                  {runDetail.data.backup_status || "none"}
                </Badge>
              </div>
              {runDetail.data.wave_index ? (
                <div className="pf-backup-panel__ticket">
                  <span className="pf-backup-panel__label">{t("remediation.canary")}</span>
                  <span>
                    {t("remediation.canaryWave", {
                      current: runDetail.data.wave_index,
                      total: runDetail.data.wave_count ?? runDetail.data.wave_index,
                    })}
                    {" · "}
                    {t("remediation.canaryHosts", { count: runDetail.data.host_ids?.length ?? 0 })}
                    {" · "}
                    {t("remediation.canaryErrors", { count: runDetail.data.error_host_count ?? 0 })}
                  </span>
                  {runDetail.data.canary_stopped ? (
                    <Badge variant="danger">{t("remediation.canaryStopped")}</Badge>
                  ) : null}
                  {runDetail.data.canary_stopped && !runDetail.data.canary_next_started ? (
                    <Button
                      variant="secondary"
                      className="pf-btn--sm"
                      loading={continueCanaryMutation.isPending}
                      onClick={() => continueCanaryMutation.mutate(runDetail.data!.id)}
                    >
                      {t("remediation.canaryContinue")}
                    </Button>
                  ) : null}
                </div>
              ) : null}
              {runDetail.data.change_ticket ? (
                <div className="pf-backup-panel__ticket">
                  <span className="pf-backup-panel__label">{t("remediation.changeTicket")}</span>
                  <span className="pf-table__mono">{runDetail.data.change_ticket}</span>
                </div>
              ) : null}
              {runDetail.data.backup_status === "skipped" ? (
                <p className="pf-form__hint pf-backup-panel__skip-hint">
                  {t("remediation.backupSkippedHint")}
                </p>
              ) : null}
              {!isNetwork &&
              runDetail.data.backup_status === "ok" &&
              (runDetail.data.status === "completed" || runDetail.data.status === "failed") &&
              !(approval?.kind === "rollback" && approval.status === "pending") ? (
                <div className="pf-backup-panel__actions">
                  <Button
                    variant="secondary"
                    className="pf-btn--sm"
                    loading={rollbackMutation.isPending}
                    onClick={() => rollbackMutation.mutate(selectedRunId)}
                  >
                    {t("remediation.rollback")}
                  </Button>
                </div>
              ) : null}
            </div>
            {approval ? (
              <div className="pf-remediation-approval">
                <Badge
                  variant={
                    approval.status === "pending"
                      ? "warning"
                      : approval.status === "approved"
                        ? "success"
                        : "danger"
                  }
                >
                  {approval.status === "pending"
                    ? t(
                        approval.kind === "rollback"
                          ? "remediation.approvalRollbackPending"
                          : "remediation.approvalPending"
                      )
                    : t(
                        approval.status === "approved"
                          ? "remediation.approvalApproved"
                          : "remediation.approvalRejected",
                        { name: approval.decided_by ?? "", when: formatWhen(approval.decided_at) }
                      )}
                </Badge>
                <span className="pf-form__hint">
                  {t("remediation.approvalRequested", {
                    name: approval.requested_by,
                    when: formatWhen(approval.requested_at),
                  })}
                </span>
                {approval.status === "pending" && canExecute ? (
                  <div className="pf-backup-panel__actions">
                    <Button
                      variant="primary"
                      className="pf-btn--sm"
                      disabled={
                        (approval.requested_by === username && selfApprovalBlocked) ||
                        decideApprovalMutation.isPending
                      }
                      onClick={() => void handleDecideApproval(approval, true)}
                    >
                      {t("waivers.approve")}
                    </Button>
                    <Button
                      variant="danger-secondary"
                      className="pf-btn--sm"
                      disabled={decideApprovalMutation.isPending}
                      onClick={() => void handleDecideApproval(approval, false)}
                    >
                      {t("waivers.reject")}
                    </Button>
                    {approval.requested_by === username && selfApprovalBlocked ? (
                      <span className="pf-form__hint">{t("remediation.approvalSelfDenied")}</span>
                    ) : null}
                  </div>
                ) : null}
              </div>
            ) : null}
            {(runDetail.data.backup_artifacts ?? []).length > 0 ? (
              <div className="pf-table-wrap">
                <table className="pf-table">
                  <thead>
                    <tr>
                      <th>{t("profiles.ruleLocation")}</th>
                      <th className="pf-table__col-actions">{t("common.actions")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(runDetail.data.backup_artifacts ?? []).map((art) => (
                      <tr key={art.id}>
                        <td>
                          <div className="pf-backup-panel__artifact">
                            <span className="pf-backup-panel__artifact-meta">
                              {art.platform} · {art.kind}
                            </span>
                            <span className="pf-table__mono">{art.path_or_key}</span>
                          </div>
                        </td>
                        <td className="pf-ops-table__actions">
                          <Button
                            variant="secondary"
                            className="pf-btn--sm"
                            onClick={() => {
                              void api
                                .downloadRemediationBackup(selectedRunId, art.id)
                                .catch((err) =>
                                  toast.error(
                                    err instanceof Error ? err.message : t("toast.genericError"),
                                  ),
                                );
                            }}
                          >
                            {t("remediation.downloadSnapshot")}
                          </Button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : null}
          </div>
        </Panel>
      ) : null}


      <RemediationRunLogs key={selectedRunId ?? "none"} runId={selectedRunId} />
      {selectedRunId != null && (
        <Panel title={t("remediation.resultsTitle")} noPadding>
          {runDetail.isLoading ? (
            <Spinner />
          ) : runDetail.isError ? (
            <QueryErrorState
              title={t("common.listLoadError")}
              message={runDetail.error instanceof Error ? runDetail.error.message : undefined}
              onRetry={() => runDetail.refetch()}
            />
          ) : (runDetail.data?.results.length ?? 0) === 0 ? (
            <EmptyState title={t("remediation.noResults")} />
          ) : (
            <div className="pf-table-wrap">
              <table className="pf-table">
                <thead>
                  <tr>
                    <th>{t("remediation.host")}</th>
                    <th>{t("remediation.script")}</th>
                    <th>{t("remediation.rule")}</th>
                    <th>{t("remediation.status")}</th>
                    <th>{t("remediation.message")}</th>
                  </tr>
                </thead>
                <tbody>
                  {runDetail.data!.results.map((result) => (
                    <tr key={result.id}>
                      <td>{hostNameById.get(result.host_id) ?? result.host_id}</td>
                      <td className="pf-table__mono">{result.script_name}</td>
                      <td className="pf-table__mono">
                        {result.rule_tech_name?.trim() ? result.rule_tech_name : t("common.dash")}
                      </td>
                      <td>
                        <Badge variant={checkStatusVariant(result.status)}>
                          {runStatusLabel(t, result.status)}
                        </Badge>
                      </td>
                      <td>
                        {result.message ?? t("common.dash")}
                        {result.raw_output ? (
                          <details>
                            <summary>{t("remediation.rawOutput")}</summary>
                            <pre style={{ whiteSpace: "pre-wrap", maxHeight: "16rem", overflow: "auto" }}>
                              {result.raw_output}
                            </pre>
                          </details>
                        ) : null}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Panel>
      )}
      {isNetwork && selectedRunId ? <NetworkRemediationConfigPanel runId={selectedRunId} /> : null}
    </>
  );
}
