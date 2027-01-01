import type { Dispatch, SetStateAction } from "react";
import type { DynamicHostFilter, ProfileApplicabilityHost, ProfileRule, ProfileVersion } from "../../api/client";
import {
  DynamicHostFilterFields,
  TargetModeToggle,
  type TargetMode,
} from "../../components/DynamicHostFilterFields";
import { HostPicker } from "../../components/HostPicker";
import { JobSchedulePicker } from "../../components/JobSchedulePicker";
import type { OperationsPlatform } from "../../components/OperationsTabs";
import { ProfileMultiSelect } from "../../components/ProfileMultiSelect";
import { Button } from "../../components/ui/Button";
import { CollapsibleFormField } from "../../components/ui/CollapsibleFormField";
import { Panel } from "../../components/ui/Panel";
import { applicabilityVerdictText } from "./jobPageHelpers";
import type { ScheduleConfig } from "../../utils/jobSchedule";

export type JobComposerProps = {
  panelRef: React.Ref<HTMLElement>;
  t: (key: string, values?: Record<string, string | number>) => string;
  isEditing: boolean;
  name: string;
  setName: (value: string) => void;
  isNetwork: boolean;
  jobType: "ssh" | "winrm" | "python" | "playbook" | "ansible";
  setJobType: (value: "ssh" | "winrm" | "python" | "playbook" | "ansible") => void;
  operationsPlatform: OperationsPlatform;
  networkCheckMode: "remote" | "config_upload" | "both";
  setNetworkCheckMode: (value: "remote" | "config_upload" | "both") => void;
  availableProfiles: { id: number; profile_name: string }[];
  profileIds: number[];
  setProfileIds: (ids: number[]) => void;
  setProfileId: (id: number | "") => void;
  profileVersionId: number | "";
  setProfileVersionId: (id: number | "") => void;
  setAutoEnforceRules: Dispatch<SetStateAction<string[]>>;
  profileMenuOpen: boolean;
  setProfileMenuOpen: (open: boolean) => void;
  profileVersions: ProfileVersion[] | undefined;
  driftedScripts: string[];
  playbookId: number | "";
  setPlaybookId: (id: number | "") => void;
  playbooks: { id: number; name: string }[] | undefined;
  hostPickerTotal: number;
  hostIds: number[];
  targetMode: TargetMode;
  setTargetMode: (mode: TargetMode) => void;
  dynamicFilter: DynamicHostFilter;
  setDynamicFilter: (filter: DynamicHostFilter) => void;
  toggleHost: (id: number) => void;
  selectAllHosts: (ids: number[]) => void;
  clearHosts: () => void;
  setHostPickerTotal: (total: number) => void;
  applicability?: {
    rules_count: number;
    hosts_applicable: number;
    hosts_inapplicable: number;
    hosts: ProfileApplicabilityHost[];
  };
  profileId: number | "";
  isScheduled: boolean;
  setIsScheduled: (value: boolean) => void;
  scheduleConfig: ScheduleConfig;
  setScheduleConfig: (config: ScheduleConfig) => void;
  autoEnforceEnabled: boolean;
  setAutoEnforceEnabled: (value: boolean) => void;
  safeEnforceRules: ProfileRule[];
  autoEnforceRules: string[];
  preflightPending: boolean;
  onPreflight: () => void;
  isFormValid: boolean;
  updatePending: boolean;
  createPending: boolean;
  saveTemplatePending: boolean;
  onUpdate: () => void;
  onCancelEdit: () => void;
  onCreate: () => void;
  onSaveTemplate: () => void;
};

export function JobComposer(props: JobComposerProps) {
  const { t } = props;
  return (
    <Panel
      ref={props.panelRef}
      title={props.isEditing ? t("jobs.editTitle", { name: props.name }) : t("jobs.createJob")}
    >
      <div className="pf-form pf-form--wide pf-job-composer">
        <div className="pf-form__row pf-form__row--job-basics">
          <div className="pf-form__group">
            <label htmlFor="job-name">{t("jobs.jobName")}</label>
            <input
              id="job-name"
              className="pf-input"
              value={props.name}
              onChange={(e) => props.setName(e.target.value)}
              placeholder="AlterOS weekly audit"
            />
          </div>
          <div className="pf-form__group">
            <label>{t("jobs.jobType")}</label>
            <select
              className="pf-select"
              value={props.isNetwork ? "python" : props.jobType}
              disabled={props.isNetwork}
              onChange={(e) =>
                props.setJobType(e.target.value as JobComposerProps["jobType"])
              }
            >
              {(props.operationsPlatform === "linux" || props.operationsPlatform === "unix") && (
                <>
                  <option value="ssh">{t("jobs.typeSsh")}</option>
                  <option value="playbook">{t("jobs.typePlaybook")}</option>
                </>
              )}
              {props.operationsPlatform === "windows" && (
                <>
                  <option value="winrm">{t("jobs.typeWinrm")}</option>
                  <option value="playbook">{t("jobs.typePlaybook")}</option>
                </>
              )}
              {props.isNetwork && <option value="python">{t("jobs.typePython")}</option>}
            </select>
          </div>
          {props.isNetwork && (
            <div className="pf-form__group">
              <label htmlFor="job-network-mode">{t("network.checkMode")}</label>
              <select
                id="job-network-mode"
                className="pf-select"
                value={props.networkCheckMode}
                onChange={(e) =>
                  props.setNetworkCheckMode(e.target.value as JobComposerProps["networkCheckMode"])
                }
              >
                <option value="config_upload">{t("network.modeConfigUpload")}</option>
                <option value="remote">{t("network.modeRemote")}</option>
                <option value="both">{t("network.modeBoth")}</option>
              </select>
            </div>
          )}
          {props.jobType !== "playbook" || props.isNetwork ? (
            <>
              <div className="pf-form__group">
                <label htmlFor="job-profile">{t("jobs.profile")}</label>
                <ProfileMultiSelect
                  id="job-profile"
                  options={props.availableProfiles}
                  value={props.profileIds}
                  placeholder={t("jobs.selectProfile")}
                  onOpenChange={props.setProfileMenuOpen}
                  onChange={(ids) => {
                    props.setProfileIds(ids);
                    props.setProfileId(ids[0] ?? "");
                    props.setProfileVersionId("");
                    props.setAutoEnforceRules([]);
                  }}
                />
                {!props.profileMenuOpen && props.profileIds.length > 1 ? (
                  <p className="pf-form__hint">{t("jobs.profilesHint")}</p>
                ) : null}
              </div>
              {props.profileMenuOpen || props.profileIds.length <= 1 ? (
                <div className="pf-form__group">
                  <label htmlFor="job-profile-version">{t("profiles.requirementsVersion")}</label>
                  <select
                    id="job-profile-version"
                    className="pf-select"
                    value={props.profileVersionId}
                    onChange={(e) =>
                      props.setProfileVersionId(e.target.value ? Number(e.target.value) : "")
                    }
                  >
                    <option value="">{t("profiles.activeVersion")}</option>
                    {props.profileVersions?.map((version) => (
                      <option key={version.id} value={version.id}>
                        v{version.number}
                        {version.label ? ` — ${version.label}` : ""} ({version.enabled_count})
                      </option>
                    ))}
                  </select>
                  {props.driftedScripts.length > 0 ? (
                    <div className="pf-alert pf-alert--warning" role="status">
                      {t("jobs.scriptDriftWarning", { files: props.driftedScripts.join(", ") })}
                    </div>
                  ) : null}
                </div>
              ) : null}
            </>
          ) : (
            <div className="pf-form__group">
              <label htmlFor="job-playbook">{t("jobs.playbook")}</label>
              <select
                id="job-playbook"
                className="pf-select"
                value={props.playbookId}
                onChange={(e) => props.setPlaybookId(e.target.value ? Number(e.target.value) : "")}
              >
                <option value="">{t("jobs.selectPlaybook")}</option>
                {props.playbooks?.map((playbook) => (
                  <option key={playbook.id} value={playbook.id}>
                    {playbook.name}
                  </option>
                ))}
              </select>
            </div>
          )}
        </div>

        <CollapsibleFormField
          id="job-hosts-field"
          label={t("jobs.hosts")}
          summary={t("jobs.hostsSummary", {
            total: props.hostPickerTotal,
            selected: props.hostIds.length,
          })}
        >
          <TargetModeToggle
            mode={props.targetMode}
            onChange={props.setTargetMode}
            hostsLabel={t("jobs.targetHosts")}
            dynamicLabel={t("jobs.targetDynamic")}
          />
          {props.targetMode === "dynamic" ? (
            <DynamicHostFilterFields
              value={props.dynamicFilter}
              onChange={props.setDynamicFilter}
              idPrefix="job-dynamic"
            />
          ) : (
            <HostPicker
              platform={props.operationsPlatform}
              selectedIds={props.hostIds}
              onToggle={props.toggleHost}
              onSelectAll={props.selectAllHosts}
              onClearAll={props.clearHosts}
              onTotalChange={props.setHostPickerTotal}
            />
          )}
        </CollapsibleFormField>

        {props.applicability && props.hostIds.length > 0 && props.profileId !== "" ? (
          <div
            className={`pf-alert ${
              props.applicability.hosts_inapplicable > 0 ? "pf-alert--warning" : "pf-alert--info"
            }`}
            role="status"
          >
            {t("preflight.applicabilityBanner", {
              rules: props.applicability.rules_count,
              applicable: props.applicability.hosts_applicable,
              inapplicable: props.applicability.hosts_inapplicable,
            })}
            {applicabilityVerdictText(props.applicability.hosts, t) ? (
              <div>{applicabilityVerdictText(props.applicability.hosts, t)}</div>
            ) : null}
          </div>
        ) : null}

        <JobSchedulePicker
          enabled={props.isScheduled}
          onEnabledChange={props.setIsScheduled}
          config={props.scheduleConfig}
          onConfigChange={props.setScheduleConfig}
        />

        {!props.isNetwork && props.jobType !== "playbook" ? (
          <div className={`pf-schedule${props.autoEnforceEnabled ? " pf-schedule--open" : ""}`}>
            <label className="pf-form__checkbox-label pf-schedule__toggle">
              <input
                type="checkbox"
                className="pf-checkbox-control"
                checked={props.autoEnforceEnabled}
                onChange={(event) => props.setAutoEnforceEnabled(event.target.checked)}
              />
              <span className="pf-schedule__toggle-text">{t("jobs.autoEnforce")}</span>
            </label>
            {props.autoEnforceEnabled ? (
              <div className="pf-schedule__body">
                {props.safeEnforceRules.length > 0 ? (
                  <>
                    <div className="pf-form__group pf-job-auto-enforce__group">
                      <label htmlFor="auto-enforce-rules">{t("jobs.autoEnforceRules")}</label>
                      <div id="auto-enforce-rules" className="pf-job-auto-enforce__rules">
                        {props.safeEnforceRules.map((rule) => (
                          <label key={rule.tech_name} className="pf-form__checkbox-label">
                            <input
                              type="checkbox"
                              className="pf-checkbox-control"
                              checked={props.autoEnforceRules.includes(rule.tech_name)}
                              onChange={(event) =>
                                props.setAutoEnforceRules((prev) =>
                                  event.target.checked
                                    ? [...prev, rule.tech_name]
                                    : prev.filter((ruleName) => ruleName !== rule.tech_name),
                                )
                              }
                            />
                            <span className="pf-job-auto-enforce__rule-name">{rule.tech_name}</span>
                            {rule.title ? (
                              <span className="pf-job-auto-enforce__rule-title">{rule.title}</span>
                            ) : null}
                          </label>
                        ))}
                      </div>
                    </div>
                    <p className="pf-form__hint">{t("jobs.autoEnforceHint")}</p>
                  </>
                ) : (
                  <p className="pf-form__hint">{t("jobs.autoEnforceNoSafeRules")}</p>
                )}
              </div>
            ) : null}
          </div>
        ) : null}

        <div className="pf-form__actions">
          {props.hostIds.length > 0 ? (
            <Button
              variant="secondary"
              onClick={props.onPreflight}
              disabled={props.preflightPending}
              title={t("preflight.checkSelectedHostsHint")}
            >
              {t("preflight.checkSelectedHosts")}
            </Button>
          ) : null}
          <div className="pf-form__actions-buttons">
            {props.isEditing ? (
              <>
                <Button onClick={props.onUpdate} disabled={!props.isFormValid || props.updatePending}>
                  {t("jobs.saveChanges")}
                </Button>
                <Button variant="secondary" onClick={props.onCancelEdit}>
                  {t("common.cancel")}
                </Button>
              </>
            ) : (
              <>
                <Button onClick={props.onCreate} disabled={!props.isFormValid || props.createPending}>
                  {t("jobs.createButton")}
                </Button>
                <Button
                  variant="secondary"
                  onClick={props.onSaveTemplate}
                  disabled={!props.isFormValid || props.saveTemplatePending}
                >
                  {t("jobTemplates.saveAsTemplate")}
                </Button>
              </>
            )}
          </div>
        </div>
      </div>
    </Panel>
  );
}
